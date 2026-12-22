#!/usr/bin/env python3
"""HTTP framing and body-integrity matrix (DESIGN Sec. 14 gate).

A 2xx PUT must store exactly the bytes sent. This matrix drives
PUT/GET round-trips across body sizes straddling the adapter read
chunk (16 KiB) and every request framing either adapter accepts -
Content-Length, Expect: 100-continue, chunked transfer coding
(including 1-byte dribble chunks and a raw-socket slow-drip that
forces the protocol layer to dispatch with a partial entity) -
on both adapters, comparing what GET returns against what was
sent. It also covers the non-PUT materialize path (a >16 KiB
PROPFIND body), a >16 KiB calendar-object PUT, a PROXY-protocol
listener phase (preamble coalesced with request bytes in one
write, straddling the old whole-buffer bound), a seeded
randomized differential phase (random sizes, framings, chunk
draws and write fragmentation; seed printed per failure), and a
descriptor-stability phase (open-fd count of the server process
tree must not grow across churn cycles; Linux /proc probe,
skipped where /proc is absent).

Regression origin: the h2o adapter once treated the first entity
fragment of an early-dispatched request as the complete body,
silently truncating every PUT larger than one read chunk, and
the standalone adapter ignored chunked framing and stored an
empty body. Small-body suites cannot see either failure; the
sizes here straddle the chunk boundaries on purpose.

Run: python3 tests/interop/framing_matrix.py
Requires the build-clang (gate) or build/ (manual) server trees.
Exit 0 iff every check passes on both adapters.
"""
import http.client
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PORTS = {"standalone": 18341, "h2o": 18342, "h2o-proxy": 18343}
SIZES = [0, 1, 4095, 4096, 16383, 16384, 16385, 65536, 200000, 1048576 + 12345]
FAILS = []


def check(label, cond, extra=""):
    tag = "ok" if cond else "FAIL"
    print(f"  [{tag}] {label} {extra}".rstrip())
    if not cond:
        FAILS.append(label)


def payload(n):
    # Deterministic position-dependent bytes: a shifted or spliced
    # prefix changes the hash, unlike a repeated single byte.
    out = bytearray()
    block = bytes(range(256))
    while len(out) < n:
        out += block
    return bytes(out[:n])


# One persistent connection per adapter port. Opening a fresh
# connection per request at matrix churn rates collides client
# ephemeral ports with server-side TIME_WAIT sockets on loopback,
# producing spurious resets on healthy servers (observed on both
# adapters: PUT 204, then the next GET reset). Real clients reuse
# connections; so do we.
_CONNS = {}


def _conn(port):
    c = _CONNS.get(port)
    if c is None:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        _CONNS[port] = c
    return c


def _drop_conn(port):
    c = _CONNS.pop(port, None)
    if c is not None:
        try:
            c.close()
        except OSError:
            pass


def _request_once(port, method, path, body, headers, framing):
    c = _conn(port)
    if framing == "cl":
        c.request(method, path, body=body, headers=headers or {})
    elif framing == "expect":
        h = dict(headers or {})
        h["Expect"] = "100-continue"
        c.request(method, path, body=body, headers=h)
    elif framing in ("chunked", "chunked-dribble"):
        c.putrequest(method, path)
        for k, v in (headers or {}).items():
            c.putheader(k, v)
        c.putheader("Transfer-Encoding", "chunked")
        c.endheaders()
        step = 8192 if framing == "chunked" else 1
        data = body or b""
        for i in range(0, len(data), step):
            ch = data[i:i + step]
            c.send(b"%X\r\n" % len(ch) + ch + b"\r\n")
        c.send(b"0\r\n\r\n")
    else:
        raise ValueError(framing)
    r = c.getresponse()
    data = r.read()
    return r.status, data


def request(port, method, path, body=None, headers=None, framing="cl"):
    """One request; framing selects the body encoding. Returns
    (status, data); status -1 when the connection died (after one
    reconnect retry for idempotent reads, which a stale pooled
    connection can spuriously fail). PUTs are never retried: a
    retry could overwrite a partial store and mask corruption -
    the very failure class this matrix exists to catch."""
    try:
        return _request_once(port, method, path, body, headers, framing)
    except (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected,
            http.client.BadStatusLine):
        _drop_conn(port)
        if method in ("GET", "HEAD"):
            try:
                return _request_once(port, method, path, body, headers, framing)
            except OSError:
                _drop_conn(port)
                return -1, b""
        return -1, b""
    except OSError:
        _drop_conn(port)
        return -1, b""


def close_conns():
    for port in list(_CONNS):
        _drop_conn(port)


def _fd_count(pid):
    try:
        return len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        return None


def _descendants(pid):
    """All descendant pids of pid (the standalone adapter forks a
    child per connection; the h2o adapter is one process)."""
    children = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat") as f:
                # comm may contain spaces/parens; ppid follows it.
                ppid = int(f.read().rsplit(") ", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        children.setdefault(ppid, []).append(int(name))
    out = []
    stack = list(children.get(pid, []))
    while stack:
        p = stack.pop()
        out.append(p)
        stack.extend(children.get(p, []))
    return out


def fd_snapshot(root_pid):
    """Total open descriptors over root_pid and its descendants,
    or None where /proc is unavailable (a pure-massacre count
    would be meaningless there; callers skip the phase)."""
    if not os.path.isdir("/proc"):
        return None
    total = 0
    seen = False
    for pid in [root_pid, *_descendants(root_pid)]:
        n = _fd_count(pid)
        if n is not None:
            total += n
            seen = True
    return total if seen else None


def _settle_fds(root_pid, rounds=20, interval=0.1):
    """Poll until the fd total stops changing (or rounds run out)
    and return it. Connection teardown is asynchronous on both
    adapters (the standalone child exits after its timeout, h2o
    reaps sockets on its loop), so a single read right after
    churn can catch a transient that is not a leak."""
    prev = None
    stable = 0
    for _ in range(rounds):
        cur = fd_snapshot(root_pid)
        if cur is None:
            return None
        if cur == prev:
            stable += 1
            if stable >= 2:
                return cur
        else:
            stable = 0
        prev = cur
        time.sleep(interval)
    return prev


def raw_dribble_put(port, path, body, chunk_sizes=None, pause=0.05):
    """Raw socket PUT: headers, pause, body in odd-sized writes.
    Forces early dispatch with a partial entity on any adapter
    that dispatches before the body completes. chunk_sizes, when
    given, is the exact write-size sequence (the randomized phase
    draws it from the seeded PRNG)."""
    head = (f"PUT {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode()
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    try:
        s.sendall(head)
        time.sleep(pause)
        off = 0
        sizes = iter(chunk_sizes) if chunk_sizes is not None else None
        while off < len(body):
            step = next(sizes, 997) if sizes is not None else 997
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


def descriptor_phase(name, port, proc):
    """Descriptor stability: after warmup, drive churn cycles of
    each request shape and require the server process tree to
    hold no more open descriptors than at baseline. Regression
    origin: the h2o file-response generator leaked one descriptor
    per GET (moved out of the response, never closed); the leak
    only bites after roughly ten thousand GETs, so no fixed-size
    suite counted it. Strict equality after settling: a leak of
    even one descriptor per request shape is a failure, while
    teardown transients are given time to drain first.

    Oracle note: the baseline is taken after one warmup cycle in
    an identical connection state (pooled connection open on this
    harness), so steady-state pools the server keeps per
    connection direction are already counted and only growth
    across cycles fails. Skipped (recorded, not failed) where
    /proc is unavailable, e.g. the FreeBSD gate job."""
    # Warmup in the same pooled-connection state the cycles run in,
    # so pools the server legitimately keeps per connection are
    # already in the baseline.
    request(port, "GET", "/f.bin")
    base = fd_snapshot(proc.pid)
    if base is None:
        print(f"  [{name}] descriptor phase skipped (no /proc fd probe)")
        return
    cycles = int(os.environ.get("FRAMING_FD_CYCLES", "3"))
    per_cycle = int(os.environ.get("FRAMING_FD_PER_CYCLE", "25"))
    path = "/f.bin"  # created by the fixed phase on this adapter
    for cyc in range(cycles):
        for _ in range(per_cycle):
            request(port, "GET", path)
            request(port, "PROPFIND", "/", b"",
                    {"Depth": "0", "Content-Type": "application/xml"})
            request(port, "PUT", "/fdchurn.bin", payload(70000))
            request(port, "GET", "/fdchurn.bin")
        # Fresh one-shot connections: each exercises the accept /
        # fork / close path the pooled connection never touches.
        for _ in range(5):
            s = socket.create_connection(("127.0.0.1", port), timeout=30)
            try:
                s.sendall(b"GET /f.bin HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                          b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                while s.recv(65536):
                    pass
            finally:
                s.close()
        cur = _settle_fds(proc.pid)
        check(f"{name} descriptor stability cycle {cyc + 1}/{cycles}",
              cur is not None and cur <= base,
              f"(baseline {base} after {per_cycle} pooled + 5 one-shot "
              f"cycles: {cur})" if cur is not None else "(no fd probe)")
        base = cur if cur is not None else base


def randomized_phase(name, port, seed):
    """Seeded random differential phase: sizes, framings, chunk
    draws and write fragmentation from one PRNG stream. The
    oracle is unchanged (GET bytes must equal PUT bytes); the
    seed plus per-case parameters are printed on failure so any
    hit reproduces exactly. FRAMING_ITERATIONS (default 40) and
    FRAMING_SEED override the budget/seed."""
    rng = random.Random(seed)
    iters = int(os.environ.get("FRAMING_ITERATIONS", "40"))
    print(f"  randomized: seed={seed} iterations={iters}")
    for it in range(iters):
        # Size: bias small (boundary hunting), tail to 300000.
        r = rng.random()
        if r < 0.4:
            n = rng.randint(0, 20000)
        elif r < 0.8:
            n = rng.randint(20001, 70000)
        else:
            n = rng.randint(70001, 300000)
        body = payload(n)
        mode = rng.choice(["cl", "expect", "chunked", "chunked-rand", "raw"])
        label = f"{name} rand#{it} mode={mode} len={n} seed={seed}"
        st = st2 = -1
        got = b""
        detail = ""
        try:
            if mode in ("cl", "expect"):
                st, _ = request(port, "PUT", "/rand.bin", body, framing=mode)
            elif mode == "chunked":
                st, _ = request(port, "PUT", "/rand.bin", body, framing="chunked")
            elif mode == "chunked-rand":
                step = rng.choice([1, 3, 17, 257, 4096, 16384, 65536])
                if step == 1 and n > 16000:
                    # picohttpparser's chunked decoder rejects bodies
                    # whose framing overhead reaches 100 KiB while
                    # decoded data is under 25% of bytes read; 1-byte
                    # chunks run 5:1 overhead, tripping it past
                    # ~20 KiB. No real client chunks at 1 byte; cap
                    # the size so this mode stays in legitimate
                    # client territory (the fixed 20000-byte dribble
                    # case below sits just under the same bound).
                    n = 16000
                    body = payload(n)
                c = _conn(port)
                c.putrequest("PUT", "/rand.bin")
                c.putheader("Transfer-Encoding", "chunked")
                c.endheaders()
                for i in range(0, n, step):
                    ch = body[i:i + step]
                    c.send(b"%X\r\n" % len(ch) + ch + b"\r\n")
                c.send(b"0\r\n\r\n")
                resp = c.getresponse()
                resp.read()
                st = resp.status
                detail = f"chunkstep={step}"
            else:  # raw dribble with drawn write sizes
                sizes = []
                left = n
                while left > 0:
                    s = rng.choice([1, 2, 7, 64, 999, 4093, 16381, 65535])
                    sizes.append(s)
                    left -= s
                pause = rng.choice([0.0, 0.0, 0.001, 0.02])
                resp = raw_dribble_put(port, "/rand.bin", body, sizes, pause)
                st = 201 if b" 201 " in resp else (204 if b" 204 " in resp else -1)
                detail = f"writes={len(sizes)} pause={pause}"
            st2, got = request(port, "GET", "/rand.bin")
        except Exception as e:  # connection reset etc. is a failure, recorded
            _drop_conn(port)
            detail += f" exc={type(e).__name__}:{e}"
        check(label, st in (201, 204) and st2 == 200 and got == body,
              f"(PUT {st} GET {st2} stored {len(got)} {detail})")


def run_adapter(name, bindir, workdir):
    print(f"adapter: {name}")
    store = os.path.join(workdir, f"store-{name}")
    os.makedirs(store)
    port = PORTS[name]
    if name == "standalone":
        argv = [os.path.join(bindir, "alldavd-standalone"), store, str(port)]
    else:
        cfg = os.path.join(workdir, f"h2o-{name}.ini")
        with open(cfg, "w") as f:
            f.write("[server]\n"
                    f"host = 127.0.0.1\nport = {port}\nworkers = 2\njob_workers = 2\n"
                    f"[storage]\nroot = {store}\nper_user_files = no\n"
                    "[dav]\nmount = /\n"
                    "[limits]\nmax_body_bytes = 67108864\n"
                    "[log]\nlevel = error\n")
        argv = [os.path.join(bindir, "alldavd"), cfg]
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        up = False
        for _ in range(200):
            st, _ = request(port, "PROPFIND", "/", b"", {"Depth": "0"})
            if st in (207, 401):
                up = True
                break
            time.sleep(0.05)
        check(f"{name} starts", up)
        if not up:
            return

        framings = ["cl", "expect", "chunked"]
        for framing in framings:
            for n in SIZES:
                body = payload(n)
                path = "/f.bin"
                st, _ = request(port, "PUT", path, body, framing=framing)
                st2, got = request(port, "GET", path)
                check(f"{name} PUT {framing} len={n}",
                      st in (201, 204) and st2 == 200 and got == body,
                      f"(PUT {st} GET {st2} stored {len(got)})")

        # 1-byte chunked dribble at a size past one read chunk.
        body = payload(20000)
        st, _ = request(port, "PUT", "/dribble.bin", body, framing="chunked-dribble")
        st2, got = request(port, "GET", "/dribble.bin")
        check(f"{name} PUT chunked-dribble len=20000",
              st in (201, 204) and got == body,
              f"(PUT {st} GET {st2} stored {len(got)})")

        # Raw slow-drip: partial entity at dispatch time.
        body = payload(200000)
        resp = raw_dribble_put(port, "/drip.bin", body)
        st2, got = request(port, "GET", "/drip.bin")
        check(f"{name} PUT raw-dribble len=200000",
              (b" 201 " in resp or b" 204 " in resp) and got == body,
              f"(resp {resp[:15]!r} stored {len(got)})")

        # Overwrite shrinking: no stale tail past the new length.
        big = payload(200000)
        small = payload(4109)
        request(port, "PUT", "/ov.bin", big)
        st, _ = request(port, "PUT", "/ov.bin", small)
        st2, got = request(port, "GET", "/ov.bin")
        check(f"{name} PUT overwrite shrink",
              st in (201, 204) and got == small,
              f"(PUT {st} GET {st2} stored {len(got)})")

        # Large non-PUT body (PROPFIND) takes the materialize path.
        prop = (b'<?xml version="1.0" encoding="utf-8" ?>'
                b'<D:propfind xmlns:D="DAV:"><D:prop>'
                + b"<D:getetag/>" * 4000
                + b"</D:prop></D:propfind>")
        st, _ = request(port, "PROPFIND", "/", prop,
                        {"Depth": "0", "Content-Type": "application/xml"})
        check(f"{name} PROPFIND len={len(prop)}", st == 207, f"(status {st})")

        # Large calendar-object PUT on the scheduling-capped store.
        st, _ = request(port, "MKCALENDAR", "/cal1/")
        ics = ("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//probe//EN\r\n"
               "BEGIN:VEVENT\r\nUID:probe-1@example.com\r\n"
               "DTSTAMP:20261221T120000Z\r\nDTSTART:20261222T120000Z\r\n"
               "SUMMARY:probe\r\nDESCRIPTION:" + "x" * 60000 +
               "\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").encode()
        st2, _ = request(port, "PUT", "/cal1/ev1.ics", ics)
        st3, got = request(port, "GET", "/cal1/ev1.ics")
        check(f"{name} PUT calendar-object len={len(ics)}",
              st in (201, 204) and st2 in (201, 204) and got == ics,
              f"(MKCALENDAR {st} PUT {st2} GET {st3} stored {len(got)})")
        close_conns()

        seed = int(os.environ.get("FRAMING_SEED",
                                  "20261221" if name == "standalone" else "20261222"))
        randomized_phase(name, port, seed)
        descriptor_phase(name, port, proc)
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def proxy_phase(bindir, workdir):
    """PROXY-protocol listener (production topology behind a load
    balancer): the preamble and request bytes can share one socket
    read. Regression: the preamble parser once bounded the whole
    read buffer, dropping small PUTs whose body arrived in the
    same read as the preamble (instant close, no response, no log
    line - a frontend 502 in production). One-write sends straddle
    the old 4096-byte bound on purpose."""
    print("adapter: h2o-proxy")
    store = os.path.join(workdir, "store-proxy")
    os.makedirs(store)
    port = PORTS["h2o-proxy"]
    cfg = os.path.join(workdir, "h2o-proxy.ini")
    with open(cfg, "w") as f:
        f.write("[server]\n"
                f"host = 127.0.0.1\nport = {port}\nworkers = 2\njob_workers = 2\n"
                "proxy_protocol = yes\n"
                f"[storage]\nroot = {store}\nper_user_files = no\n"
                "[dav]\nmount = /\n"
                "[log]\nlevel = error\n")
    proc = subprocess.Popen([os.path.join(bindir, "alldavd"), cfg],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def exchange(req_bytes):
        s = socket.create_connection(("127.0.0.1", port), timeout=30)
        try:
            s.sendall(req_bytes)
            out = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                out += d
            return out
        finally:
            s.close()

    def proxied(method, path, body=b"", extra=b""):
        head = (b"PROXY TCP4 203.0.113.9 10.0.0.36 54321 8080\r\n"
                + method + b" " + path + b" HTTP/1.1\r\nHost: x\r\n" + extra
                + b"Content-Length: " + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n" + body)
        return exchange(head)

    try:
        up = False
        for _ in range(200):
            try:
                if proxied(b"PROPFIND", b"/", b"", b"Depth: 0\r\n").startswith(b"HTTP/"):
                    up = True
                    break
            except OSError:
                time.sleep(0.05)
        check("h2o-proxy starts", up)
        if not up:
            return
        for n in (200, 3900, 5000, 65536, 200000):
            body = payload(n)
            resp = proxied(b"PUT", b"/px.bin", body)
            resp2 = proxied(b"GET", b"/px.bin")
            ok = (b" 201 " in resp or b" 204 " in resp) and body in resp2
            check(f"h2o-proxy one-write PUT len={n}", ok,
                  f"(PUT {resp[:15]!r} GETlen-body={body in resp2})")
        # Split preamble (header in its own write) still works.
        s = socket.create_connection(("127.0.0.1", port), timeout=30)
        try:
            s.sendall(b"PROXY TCP4 203.0.113.9 10.0.0.36 54321 8080\r\n")
            time.sleep(0.05)
            s.sendall(b"GET /px.bin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            resp = b""
            while True:
                d = s.recv(65536)
                if not d:
                    break
                resp += d
        finally:
            s.close()
        check("h2o-proxy split preamble", resp.startswith(b"HTTP/1.1 200"),
              f"({resp[:25]!r})")
        # Plain HTTP without preamble is refused (closed, no response).
        resp = exchange(b"GET /px.bin HTTP/1.1\r\nHost: x\r\n\r\n")
        check("h2o-proxy rejects plain HTTP", not resp.startswith(b"HTTP/"),
              f"({resp[:30]!r})")
        # Oversized incomplete preamble is refused, not waited on.
        resp = exchange(b"PRO" + b"X" * 5000)
        check("h2o-proxy rejects oversized preamble", not resp.startswith(b"HTTP/"),
              f"({resp[:30]!r})")
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def main():
    bindir = "build-clang" if os.path.exists(
        os.path.join(ROOT, "build-clang", "alldavd-standalone")) else "build"
    for b in ("alldavd-standalone", "alldavd"):
        if not os.path.exists(os.path.join(ROOT, bindir, b)):
            print(f"missing {bindir}/{b}; build first", file=sys.stderr)
            return 2
    os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="alldav-framing-", dir=os.path.join(ROOT, "build"))
    try:
        for name in ("standalone", "h2o"):
            run_adapter(name, bindir, workdir)
        proxy_phase(bindir, workdir)
    finally:
        if FAILS:
            print(f"workdir kept for inspection: {workdir}", file=sys.stderr)
        else:
            shutil.rmtree(workdir, ignore_errors=True)
    if FAILS:
        print(f"FRAMING MATRIX FAILED: {len(FAILS)} check(s)")
        return 1
    print("FRAMING MATRIX OK: stored bytes match sent bytes on both adapters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
