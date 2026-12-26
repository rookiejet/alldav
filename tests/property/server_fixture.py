"""Live-server fixture for the property harnesses.

Starts one alldav adapter on a loopback port with a scratch
store, waits for it to answer, and stops it on exit. Shared by
the framing property pilot; the descriptor-stability check of
tests/interop/framing_matrix.py uses the same /proc probe shape
inline (that harness predates this module).

The path is a property: the store lives under build/ (the gate's
build stages wipe build*/, so scratch stores never collide with
tracked state) and is removed on a clean stop. A failed run
keeps its workdir and prints it, so the failing store can be
inspected after the fact.
"""
import http.client
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Server:
    def __init__(self, name="standalone", bindir=None, workdir=None,
                 path="/prop.bin", users=(), per_user=False):
        self.name = name
        self._starts = 0
        self.bindir = bindir or ("build-clang" if os.path.exists(
            os.path.join(ROOT, "build-clang", "alldavd-standalone"))
            else "build")
        self.workdir = workdir or tempfile.mkdtemp(
            prefix=f"alldav-prop-{name}-", dir=os.path.join(ROOT, "build"))
        self.store = os.path.join(self.workdir, f"store-{name}")
        os.makedirs(self.store, exist_ok=True)
        self.port = free_port()
        self.path = path
        self.proc = None
        self._conn = None
        self.ok = False
        # Per-user mode (state-model variant): two principals over
        # files_root delegates. Standalone takes the env stub
        # (shared basic password per user); the h2o daemon takes
        # minted app passwords. creds maps user -> Authorization
        # header value ("Basic …").
        self.users = list(users)
        self.per_user = per_user
        self.creds = {}
        self.files_root = os.path.join(self.workdir, f"files-{name}")
        self._env = {}
        if per_user:
            os.makedirs(self.files_root, exist_ok=True)
            for u in self.users:
                os.makedirs(os.path.join(self.files_root, u), exist_ok=True)
            if name == "standalone":
                import base64
                self._env = {
                    "ALLDAV_NEXTCLOUD": "1",
                    "ALLDAV_UIDS": ",".join(self.users),
                    "ALLDAV_BASIC_PASS": "pw-shared",
                    "ALLDAV_PER_USER_FILES": "1",
                    "ALLDAV_FILES_ROOT": self.files_root,
                    "ALLDAV_NC_USER": self.users[0] if self.users else "alice",
                }
                for u in self.users:
                    tok = base64.b64encode(f"{u}:pw-shared".encode()).decode()
                    self.creds[u] = f"Basic {tok}"
            else:
                self._mint_app_passwords()

    def _mint_app_passwords(self):
        # h2o per-user mode: the daemon has no basic-auth backend,
        # so mint one app password per user with alldav-admin.
        import base64
        ap_dir = os.path.join(self.workdir, f"apppw-{self.name}")
        os.makedirs(ap_dir, exist_ok=True)
        self._ap_dir = ap_dir
        admin = os.path.join(ROOT, self.bindir, "alldav-admin")
        for u in self.users:
            out = subprocess.run(
                [admin, "--store-dir", ap_dir, "app-password", "add", u,
                 "prop-peruser"], capture_output=True, text=True)
            pw = None
            for line in out.stdout.splitlines():
                if line.startswith("app-password: "):
                    pw = line.split(": ", 1)[1].strip()
            if pw is None:
                raise RuntimeError(
                    f"minting app password for {u} failed: "
                    f"rc={out.returncode} out={out.stdout!r} err={out.stderr!r}")
            tok = base64.b64encode(f"{u}:{pw}".encode()).decode()
            self.creds[u] = f"Basic {tok}"

    def auth_header(self, user):
        return {"Authorization": self.creds[user]}

    def _ready_token(self):
        # Per-process nonce written through the server: a reused
        # port answering from a dying predecessor cannot produce
        # it, so readiness proves THIS process bound the port.
        import secrets
        return secrets.token_hex(8)

    def __enter__(self):
        self._starts += 1
        env = dict(os.environ, **self._env) if self._env else None
        if self.name == "standalone":
            argv = [os.path.join(ROOT, self.bindir, "alldavd-standalone"),
                    self.store, str(self.port)]
        else:
            cfg = os.path.join(self.workdir, f"h2o-{self.name}.ini")
            if self.per_user:
                storage = (f"root = {self.store}\n"
                           f"files_root = {self.files_root}\n"
                           "per_user_files = yes\n")
                nc = ("[nextcloud]\nenabled = yes\n"
                      f"user = {self.users[0]}\n"
                      f"public_links_dir = {self.workdir}/links-{self.name}\n")
                ap = ("[auth_app_password]\nenabled = yes\n"
                      f"store_dir = {self._ap_dir}\n")
            else:
                storage = f"root = {self.store}\nper_user_files = no\n"
                nc = ap = ""
            os.makedirs(os.path.join(self.workdir, f"links-{self.name}"),
                        exist_ok=True)
            with open(cfg, "w") as f:
                f.write("[server]\n"
                        f"host = 127.0.0.1\nport = {self.port}\n"
                        "workers = 2\njob_workers = 2\n"
                        f"[storage]\n{storage}"
                        "[dav]\nmount = /\n"
                        f"{nc}{ap}"
                        "[limits]\nmax_body_bytes = 67108864\n"
                        "shutdown_timeout = 1\n"
                        "[log]\nlevel = error\n")
            argv = [os.path.join(ROOT, self.bindir, "alldavd"), cfg]
        self.proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, env=env)
        # ~60 s budget with identity-verified readiness: under
        # load (the state-model harness resets per generated
        # case, shrinking replays each case several times) a
        # cold start can take seconds, and on a reused port a
        # dying predecessor can answer PROPFIND first - which
        # poisoned resets (the new server then never binds and
        # later requests hit the zombie backlog). So readiness
        # is a nonce round-trip through THIS store: PUT a token
        # file, GET it back. The process must also still be
        # alive. Connection failures are not-ready, with a
        # small backoff so a resetting backlog drains.
        token = self._ready_token()
        probe = f"/ready-{token}"
        # Per-user mode: probe authenticated as the first user
        # (the delegate needs an identity; an anon PUT is 401).
        probe_headers = self.auth_header(self.users[0]) if self.per_user else None
        deadline = time.time() + 60
        delay = 0.05
        while time.time() < deadline:
            if self.proc.poll() is not None:
                break
            self.close_conn()
            try:
                st, _ = self.request("PUT", probe, token.encode(),
                                     headers=probe_headers,
                                     idempotent_put=True)
                if st in (201, 204):
                    st2, got = self.request("GET", probe,
                                            headers=probe_headers)
                    if st2 == 200 and got == token.encode() \
                            and self.proc.poll() is None:
                        self.request("DELETE", probe,
                                     headers=probe_headers)
                        self.ok = True
                        break
            except Exception:
                pass
            time.sleep(delay)
            delay = min(delay * 1.5, 0.5)
        self.close_conn()
        return self

    def __exit__(self, exc_type, exc, tb):
        self._stop_proc()
        if exc_type is None and not getattr(self, "keep", False):
            shutil.rmtree(self.workdir, ignore_errors=True)
        elif exc_type is not None:
            print(f"workdir kept for inspection: {self.workdir}",
                  file=sys.stderr)
        return False

    def wipe_store(self):
        """Reset to a fresh server with an empty store.

        Restarting (rather than deleting files under a running
        server) is required for purity: lock records live in
        store sidecars/journal state that file deletion alone
        does not clear (a LOCK after a file wipe answers 500 on
        both adapters), and a dirty lock table makes replayed
        sequences diverge. Restart cost is the readiness wait
        only; the port is re-drawn per restart.
        """
        self._stop_proc()
        shutil.rmtree(self.store, ignore_errors=True)
        os.makedirs(self.store, exist_ok=True)
        if self.per_user:
            # Delegates live under files_root, not the root store;
            # a wipe must clear both or the next case inherits
            # the previous one's tree.
            shutil.rmtree(self.files_root, ignore_errors=True)
            for u in self.users:
                os.makedirs(os.path.join(self.files_root, u), exist_ok=True)
        # Fresh port per restart: reusing a just-closed port can
        # land the new listener behind the predecessor's dying
        # backlog, whose queued connections answer resets for
        # the whole run (observed as mass -1s). A fresh draw
        # sidesteps it.
        self.port = free_port()
        self.proc = None
        self._conn = None
        self.ok = False
        self.__enter__()
        if not self.ok:
            # Retry on another port before declaring failure: a
            # start failure here aborts a whole Hypothesis
            # generation, which is far costlier than a restart.
            self._stop_proc()
            self.port = free_port()
            self.__enter__()

    def _stop_proc(self):
        self.close_conn()
        if self.proc is not None:
            # SIGTERM, then SIGKILL after a short grace: the
            # adapters bound their shutdown drain but a wedged
            # drain used to stall resets for the full timeout.
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            self.proc = None

    # One persistent connection per server, like framing_matrix:
    # fresh connections at churn rates collide server-side
    # TIME_WAIT sockets on loopback and produce spurious resets
    # on healthy servers.
    def _get_conn(self):
        if self._conn is None:
            self._conn = http.client.HTTPConnection(
                "127.0.0.1", self.port, timeout=60)
        return self._conn

    def close_conn(self):
        if self._conn is not None:
            try:
                self._conn.close()
            except OSError:
                pass
            self._conn = None

    def request(self, method, path, body=None, headers=None, framing="cl", want_headers=False,
                idempotent_put=False, fresh_conn=False):
        """(status, data); status -1 when the connection died.

        GET/HEAD always retry once on a fresh connection (stale
        pooled connection resets are spurious). Other methods
        retry only when the caller marks idempotent_put: a
        stale pooled connection resets on loopback before the
        server reads headers, so re-sending the identical
        request converges to the same state and cannot mask
        truncation (the framing harness, whose whole point is
        PUT integrity, never sets the flag and keeps its own
        no-retry copy). The flag means "this exact request is
        safe to re-send once after a pre-response death"."""
        if fresh_conn:
            # One-off connection closed after the response: used
            # where pooled-connection header reads proved flaky
            # under churn (SEARCH pagination headers, state model).
            c = http.client.HTTPConnection("127.0.0.1", self.port,
                                           timeout=60)
            try:
                c.request(method, path, body=body, headers=headers or {})
                r = c.getresponse()
                data = r.read()
                if want_headers:
                    return r.status, data, {k.lower(): v
                                             for k, v in r.getheaders()}
                return r.status, data
            except (ConnectionResetError, BrokenPipeError,
                    http.client.RemoteDisconnected,
                    http.client.BadStatusLine, ConnectionRefusedError,
                    OSError):
                return (-1, b"", {}) if want_headers else (-1, b"")
            finally:
                c.close()
        # RemoteDisconnected/BadStatusLine are raised by
        # getresponse() before any status line arrives: the
        # pooled socket died idle (standalone child timeout) or
        # the accept backlog reset the connect. In the dominant
        # stale-socket case the request never reached the
        # server, so one retry is safe for every method; if it
        # DID land, the retry's status diverges and the caller's
        # model assert fires loudly (never silently). Other
        # resets (mid-response) keep the conservative rule:
        # retry only GET/HEAD/PROPFIND and idempotent_put.
        attempts = 3 if (method in ("GET", "HEAD", "PROPFIND")
                         or idempotent_put) else 1
        for attempt in range(attempts):
            try:
                return self._once(method, path, body, headers, framing,
                                    want_headers)
            except (http.client.RemoteDisconnected,
                    http.client.BadStatusLine):
                self.close_conn()
                if attempt + 1 < 2:
                    continue
                return -1, b""
            except (ConnectionResetError, BrokenPipeError,
                    ConnectionRefusedError):
                self.close_conn()
                if attempt + 1 >= attempts:
                    return -1, b""
            except OSError:
                self.close_conn()
                return -1, b""
        return -1, b""

    def _once(self, method, path, body, headers, framing,
                want_headers=False):
        c = self._get_conn()
        if framing == "cl":
            c.request(method, path, body=body, headers=headers or {})
        elif framing == "expect":
            h = dict(headers or {})
            h["Expect"] = "100-continue"
            c.request(method, path, body=body, headers=h)
        elif framing == "chunked":
            c.putrequest(method, path)
            for k, v in (headers or {}).items():
                c.putheader(k, v)
            c.putheader("Transfer-Encoding", "chunked")
            c.endheaders()
            data = body or b""
            for i in range(0, len(data), 8192):
                ch = data[i:i + 8192]
                c.send(b"%X\r\n" % len(ch) + ch + b"\r\n")
            c.send(b"0\r\n\r\n")
        else:
            raise ValueError(framing)
        r = c.getresponse()
        data = r.read()
        if want_headers:
            return r.status, data, {k.lower(): v for k, v in r.getheaders()}
        return r.status, data

    def raw_put(self, path, body, write_sizes, pause=0.0):
        """Raw-socket PUT with drawn write fragmentation. Returns
        the full response bytes."""
        head = (f"PUT {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
        s = socket.create_connection(("127.0.0.1", self.port), timeout=30)
        try:
            s.sendall(head)
            if pause:
                time.sleep(pause)
            sizes = iter(write_sizes)
            off = 0
            while off < len(body):
                try:
                    step = next(sizes)
                except StopIteration:
                    step = 997
                if step <= 0:
                    step = 997
                s.sendall(body[off:off + step])
                off += step
            out = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                out += d
            return out
        finally:
            s.close()
