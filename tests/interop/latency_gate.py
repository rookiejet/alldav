#!/usr/bin/env python3
"""Latency smoke gate: authenticated request latency against the
production h2o daemon (alldavd), the shape real DAV clients see.

The correctness gates cannot see a latency-class regression (the
2026-12-24 iOS slowness - every request paying a full LDAP bind
plus an Argon2id verify across unshared per-worker caches - was
invisible to all of them). This stage boots alldavd with a
multi-worker pool and app-password auth, runs a fixed workload
over keep-alive connections, and asserts per-case p95 budgets
with wide headroom: it is an order-of-magnitude smoke alarm, not
a precision instrument, so CI noise does not flake it.

Budgets are environment overrides (ALLDAV_LAT_*_P95_MS) so a
loaded runner can be accommodated without weakening the default
assertions silently in code. Set ALLDAV_AUTH_CACHE=0 in the
environment to reproduce the uncached-auth shape: every request
then pays a full Argon2id verify and the budgets must fail -
that is the before/after proof this harness measures the right
thing. The gate stage runs the cached shape only.

Exit 0 iff every case is within budget. Prints the measured
percentiles either way.
"""
import base64
import http.client
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BINDIR = os.environ.get("ALLDAV_LAT_BINDIR", os.path.join(ROOT, "build-clang"))
PORT = int(os.environ.get("ALLDAV_LAT_PORT", "18793"))
USER = "alice"
WORKERS = 4
ITERS = 60


def budget_ms(name, default):
    v = os.environ.get(f"ALLDAV_LAT_{name}_P95_MS")
    return float(v) if v else default


# p95 budgets (ms). Defaults sit between the measured cached-auth
# shape (propfind_d0/d1, get, put+delete p95 <= ~7 ms on a quiet
# host) and the uncached shape (every request paying a full
# Argon2id verify: p95 35-70 ms), so the gate catches the
# auth-path regression class while keeping >=3x headroom over
# cached measurements for runner variance. The preview budget
# only guards pathology (a hung helper), not auth cost, which
# the other cases already measure. See docs/benchmarks.md.
BUDGETS = {
    "propfind_d0": budget_ms("PROPFIND_D0", 20.0),
    "propfind_d1": budget_ms("PROPFIND_D1", 30.0),
    "get_small": budget_ms("GET_SMALL", 20.0),
    "put_delete": budget_ms("PUT_DELETE", 40.0),
    "preview": budget_ms("PREVIEW", 100.0),
}


def wait_port(port, proc, timeout=20.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise RuntimeError(f"server exited early rc={proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("server did not listen in time")


def pct(samples, q):
    if not samples:
        return float("inf")
    s = sorted(samples)
    return s[min(len(s) - 1, int(q * len(s)))]


class Client:
    """One keep-alive HTTP/1.1 connection with basic auth."""

    def __init__(self, port, user, password):
        self.conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        tok = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.auth = {"Authorization": f"Basic {tok}"}

    def request(self, method, path, body=None, headers=None):
        hdrs = dict(self.auth)
        if headers:
            hdrs.update(headers)
        t0 = time.perf_counter()
        self.conn.request(method, path, body=body, headers=hdrs)
        resp = self.conn.getresponse()
        data = resp.read()
        dt = (time.perf_counter() - t0) * 1000.0
        return resp.status, resp.getheaders(), data, dt

    def close(self):
        self.conn.close()


def main():
    binary = os.path.join(BINDIR, "alldavd")
    admin = os.path.join(BINDIR, "alldav-admin")
    for b in (binary, admin):
        if not os.path.exists(b):
            print(f"missing {b}; build first", file=sys.stderr)
            return 2
    os.makedirs(os.path.join(ROOT, "build"), exist_ok=True)
    workdir = tempfile.mkdtemp(prefix="alldav-latency-", dir=os.path.join(ROOT, "build"))
    fails = []
    proc = None
    try:
        root = os.path.join(workdir, "root")
        ap_dir = os.path.join(workdir, "app_password")
        os.makedirs(root)
        os.makedirs(os.path.join(root, "docs"))
        # seed a 200-member collection for the Depth:1 case and a
        # small PNG for the preview case (1x1 transparent PNG)
        png_1x1 = bytes.fromhex(
            "89504e470d0a1a0a0000000d4948445200000001000000010806000000"
            "1f15c4890000000a49444154789c6360000000020001e221bc330000"
            "000049454e44ae426082")
        with open(os.path.join(root, "docs", "pic.png"), "wb") as f:
            f.write(png_1x1)
        for i in range(200):
            with open(os.path.join(root, "docs", f"f{i:03d}.txt"), "wb") as f:
                f.write(b"x" * 64)
        # mint the app password the workload authenticates with
        out = subprocess.run([admin, "--store-dir", ap_dir,
                              "app-password", "add", USER, "latency-gate"],
                             capture_output=True, text=True, timeout=60)
        if out.returncode != 0:
            print(f"app-password mint failed: {out.stderr}", file=sys.stderr)
            return 2
        password = None
        for ln in out.stdout.splitlines():
            if ln.startswith("app-password:"):
                password = ln.split(": ", 1)[1].strip()
        if not password:
            print(f"no app-password in admin output: {out.stdout}", file=sys.stderr)
            return 2

        cfg = os.path.join(workdir, "alldavd.ini")
        with open(cfg, "w") as f:
            f.write(
                "[server]\n"
                f"host = 127.0.0.1\nport = {PORT}\nworkers = {WORKERS}\n"
                f"[storage]\nroot = {root}\nper_user_files = no\n"
                "[rights]\ntype = authenticated\n"
                "[dav]\nmount = /\n"
                "[nextcloud]\nenabled = yes\nuser = alice\n"
                "[auth_app_password]\nenabled = yes\n"
                f"store_dir = {ap_dir}\n"
                "[log]\nlevel = error\nmetrics = yes\n"
            )
        env = dict(os.environ)
        logpath = os.path.join(workdir, "alldavd.log")
        with open(logpath, "wb") as log:
            proc = subprocess.Popen([binary, cfg], stdout=log,
                                    stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL,
                                    start_new_session=True, env=env)
        wait_port(PORT, proc)
        client = Client(PORT, USER, password)
        try:
            # warm-up: first authenticated request pays the cache
            # fill (and any lazy init); not measured
            for _ in range(3):
                client.request("PROPFIND", f"/remote.php/dav/files/{USER}/docs/pic.png",
                               headers={"Depth": "0"})
            cases = {}

            def run_case(name, fn):
                samples = []
                for _ in range(ITERS):
                    samples.append(fn())
                cases[name] = samples

            def timed(method, path, body=None, expect=(200, 201, 204, 207),
                      headers=None):
                st, _, _, dt = client.request(method, path, body=body,
                                              headers=headers)
                if st not in expect:
                    raise RuntimeError(f"{method} {path} -> {st}")
                return dt

            run_case("propfind_d0", lambda: timed(
                "PROPFIND", f"/remote.php/dav/files/{USER}/docs/pic.png",
                headers={"Depth": "0"}))
            run_case("propfind_d1", lambda: timed(
                "PROPFIND", f"/remote.php/dav/files/{USER}/docs",
                headers={"Depth": "1"}, expect=(207,)))
            run_case("get_small", lambda: timed(
                "GET", f"/remote.php/dav/files/{USER}/docs/pic.png"))

            def put_delete():
                p = f"/remote.php/dav/files/{USER}/docs/churn.bin"
                t0 = time.perf_counter()
                timed("PUT", p, body=b"y" * 1024)
                timed("DELETE", p)
                return (time.perf_counter() - t0) * 1000.0

            run_case("put_delete", put_delete)

            # preview by file= spelling (no fileId mint needed)
            run_case("preview", lambda: timed(
                "GET",
                "/index.php/core/preview.png?file=/docs/pic.png&x=32&y=32",
                expect=(200, 404)))
        finally:
            client.close()
    except Exception as e:  # noqa: BLE001
        print(f"latency harness error: {e}", file=sys.stderr)
        if proc is not None and proc.poll() is None:
            pass
        return 2
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        if fails:
            print(f"workdir kept for inspection: {workdir}", file=sys.stderr)
        else:
            shutil.rmtree(workdir, ignore_errors=True)

    for name, samples in sorted(cases.items()):
        med = statistics.median(samples)
        p95 = pct(samples, 0.95)
        top = max(samples)
        budget = BUDGETS[name]
        ok = p95 <= budget
        print(f"{name:12s} n={len(samples)} median={med:8.2f} ms "
              f"p95={p95:8.2f} ms max={top:8.2f} ms budget_p95={budget:.0f} ms "
              f"{'PASS' if ok else 'FAIL'}")
        if not ok:
            fails.append(name)
    if fails:
        print(f"LATENCY GATE FAILED: {', '.join(fails)} over p95 budget")
        return 1
    print("LATENCY GATE OK: all cases within p95 budgets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
