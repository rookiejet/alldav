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
                 path="/prop.bin"):
        self.name = name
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

    def __enter__(self):
        if self.name == "standalone":
            argv = [os.path.join(ROOT, self.bindir, "alldavd-standalone"),
                    self.store, str(self.port)]
        else:
            cfg = os.path.join(self.workdir, f"h2o-{self.name}.ini")
            with open(cfg, "w") as f:
                f.write("[server]\n"
                        f"host = 127.0.0.1\nport = {self.port}\n"
                        "workers = 2\njob_workers = 2\n"
                        f"[storage]\nroot = {self.store}\n"
                        "[dav]\nmount = /\n"
                        "[limits]\nmax_body_bytes = 67108864\n"
                        "[log]\nlevel = error\n")
            argv = [os.path.join(ROOT, self.bindir, "alldavd"), cfg]
        self.proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        for _ in range(300):
            try:
                st, _ = self.request("PROPFIND", "/", b"", {"Depth": "0"})
            except Exception:
                st = -1
            if st in (207, 401):
                self.ok = True
                break
            time.sleep(0.05)
        self.close_conn()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close_conn()
        if self.proc is not None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
            self.proc = None
        if exc_type is None and not getattr(self, "keep", False):
            shutil.rmtree(self.workdir, ignore_errors=True)
        elif exc_type is not None:
            print(f"workdir kept for inspection: {self.workdir}",
                  file=sys.stderr)
        return False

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

    def request(self, method, path, body=None, headers=None, framing="cl"):
        """(status, data); status -1 when the connection died.
        GET/HEAD retry once on a fresh connection (stale pooled
        connection resets are spurious); PUTs are never retried,
        a retry could mask the corruption under test."""
        try:
            return self._once(method, path, body, headers, framing)
        except (ConnectionResetError, BrokenPipeError,
                http.client.RemoteDisconnected,
                http.client.BadStatusLine):
            self.close_conn()
            if method in ("GET", "HEAD"):
                try:
                    return self._once(method, path, body, headers, framing)
                except OSError:
                    self.close_conn()
                    return -1, b""
            return -1, b""
        except OSError:
            self.close_conn()
            return -1, b""

    def _once(self, method, path, body, headers, framing):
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
        return r.status, r.read()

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
