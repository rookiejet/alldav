#!/usr/bin/env python3
"""HTTP-level load benchmark for alldav adapters (Phase 5 baseline).

Stdlib only (http.client, keep-alive). Each worker thread owns one
persistent connection. Cases:

  get_small     GET a pre-seeded 1 KiB file (expect 200)
  propfind_d1   PROPFIND Depth:1 over a 200-member collection (207)
  churn         PUT 1 KiB then DELETE the same name (201/204)

Usage:
  bench_http.py BASE_URL [--workers N] [--iters N] [--label NAME]

BASE_URL examples:
  http://127.0.0.1:18765/        (standalone adapter, root mount)
  http://127.0.0.1:18766/dav     (h2o adapter in vdir mode is NOT
                                  suitable; use fs mode root mount)

The collection /coll with 200 members and /seed.txt are created by
this script (idempotent-ish; failures are reported, not hidden).
Latencies are per-request wall times; we report median, p95, and
the aggregate throughput across workers.
"""
import argparse
import http.client
import statistics
import sys
import threading
import time
import urllib.parse

PAYLOAD = b"x" * 1024

# Radicale mode: members must be valid iCalendar objects (Radicale
# validates by collection type), so seeds/churn use minimal VEVENTs.
ICAL_TEMPLATE = (
    b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//alldav-bench//EN\r\n"
    b"BEGIN:VEVENT\r\nUID:%s\r\nDTSTAMP:20261214T000000Z\r\n"
    b"DTSTART:20261214T010000Z\r\nDTEND:20261214T020000Z\r\n"
    b"SUMMARY:bench\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
)


def ical_payload(uid):
    return ICAL_TEMPLATE % uid.encode()
PROPFIND_BODY = (
    b'<?xml version="1.0" encoding="utf-8"?>'
    b'<D:propfind xmlns:D="DAV:"><D:prop><D:getetag/>'
    b'<D:getcontentlength/></D:prop></D:propfind>'
)


class Client:
    def __init__(self, host, port):
        self.conn = http.client.HTTPConnection(host, port, timeout=30)

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass

    def request(self, method, path, body=None, headers=None):
        t0 = time.perf_counter()
        try:
            self.conn.request(method, path, body=body, headers=headers or {})
            resp = self.conn.getresponse()
            data = resp.read()
            return resp.status, data, (time.perf_counter() - t0) * 1000.0
        except (http.client.HTTPException, OSError):
            # connection went stale: reconnect once and retry
            self.close()
            host = self.conn.host
            port = self.conn.port
            self.conn = http.client.HTTPConnection(host, port, timeout=30)
            self.conn.request(method, path, body=body, headers=headers or {})
            resp = self.conn.getresponse()
            data = resp.read()
            return resp.status, data, (time.perf_counter() - t0) * 1000.0


def pct(samples, q):
    if not samples:
        return float("nan")
    s = sorted(samples)
    k = min(len(s) - 1, int(q * len(s)))
    return s[k]


def run_case(name, base_path, workers_n, iters, fn):
    """fn(client, worker_id, i) -> (ok: bool, ms: float)"""
    lat = []
    errors = []
    lock = threading.Lock()
    barrier = threading.Barrier(workers_n)
    start = [0.0]

    def worker(wid):
        u = urllib.parse.urlparse(base_path)
        cli = Client(u.hostname, u.port)
        barrier.wait()
        if wid == 0:
            start[0] = time.perf_counter()
        local_lat = []
        local_err = 0
        for i in range(iters):
            try:
                ok, ms = fn(cli, wid, i)
            except Exception:
                ok, ms = False, 0.0
            if ok:
                local_lat.append(ms)
            else:
                local_err += 1
        with lock:
            lat.extend(local_lat)
            if local_err:
                errors.append(local_err)
        cli.close()

    threads = [threading.Thread(target=worker, args=(w,)) for w in range(workers_n)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    n_ok = len(lat)
    n_err = sum(errors)
    total = workers_n * iters
    thr = n_ok / wall if wall > 0 else 0.0
    print(
        f"{name:<12} workers={workers_n} iters={iters} "
        f"ok={n_ok}/{total} err={n_err} "
        f"median={statistics.median(lat) if lat else float('nan'):.3f} ms "
        f"p95={pct(lat, 0.95):.3f} ms "
        f"wall={wall:.2f} s throughput={thr:.0f} req/s"
    )
    return n_err == 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base_url")
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--iters", type=int, default=500)
    ap.add_argument("--label", default="")
    ap.add_argument(
        "--radicale",
        action="store_true",
        help="Radicale mode: seed under /bench with valid VEVENT bodies",
    )
    args = ap.parse_args()

    u = urllib.parse.urlparse(args.base_url)
    if not u.port:
        print("base_url must include a port", file=sys.stderr)
        return 2
    root = u.path.rstrip("/")  # "" or "/dav"

    def P(p):
        return root + p

    # --- seed (single connection, checked) ---
    rad = args.radicale
    if rad:
        # Radicale collections are depth-1: /bench itself holds the
        # 200 members (nested MKCOL under it is refused).
        coll = "/bench"
        seed_name = "/bench/seed.ics"

        def seed_body(i):
            return ical_payload(f"bench-seed-{i}@example.com")

        seed_file_body = ical_payload("bench-seed-main@example.com")
    else:
        coll = "/coll"
        seed_name = "/seed.txt"

        def seed_body(i):
            return PAYLOAD

        seed_file_body = PAYLOAD
    cli = Client(u.hostname, u.port)
    st, _, _ = cli.request("MKCOL", P("/bench" if rad else "/coll"))
    print(f"seed MKCOL parent -> {st} (405 = already exists, fine)")
    st, _, _ = cli.request("PUT", P(seed_name), seed_file_body)
    print(f"seed PUT {seed_name} -> {st}")
    if rad:
        pass  # coll == /bench, already created above
    bad = 0
    for i in range(200):
        st, _, _ = cli.request("PUT", P(f"{coll}/m{i:03d}.ics" if rad else f"{coll}/m{i:03d}.txt"), seed_body(i))
        if st not in (201, 204):
            bad += 1
    print(f"seed 200 members, failures={bad}")
    cli.close()
    if bad:
        print("seeding failed; aborting", file=sys.stderr)
        return 1

    label = args.label or args.base_url
    print(f"== bench_http label={label} workers={args.workers} iters={args.iters} ==")

    def case_get(c, wid, i):
        st, data, ms = c.request("GET", P(seed_name))
        return (st == 200 and len(data) > 0), ms

    def case_propfind(c, wid, i):
        st, data, ms = c.request(
            "PROPFIND", P(coll), PROPFIND_BODY, {"Depth": "1", "Content-Type": "application/xml"}
        )
        return st == 207, ms

    def case_churn(c, wid, i):
        if rad:
            path = P(f"/bench/churn-{wid}-{i % 50}.ics")
            body = ical_payload(f"bench-churn-{wid}-{i}@example.com")
        else:
            path = P(f"/churn-{wid}-{i % 50}.txt")
            body = PAYLOAD
        st, _, ms1 = c.request("PUT", path, body)
        if st not in (201, 204):
            return False, ms1
        st, _, ms2 = c.request("DELETE", path)
        return st in (200, 204), ms1 + ms2

    ok = True
    ok &= run_case("get_small", args.base_url, args.workers, args.iters, case_get)
    ok &= run_case("propfind_d1", args.base_url, args.workers, args.iters, case_propfind)
    ok &= run_case("churn", args.base_url, args.workers, max(50, args.iters // 2), case_churn)
    print("RESULT", "ok" if ok else "FAILURES PRESENT")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
