# Benchmarks

Published methodology and baseline numbers for Phase 5 (hardening/perf).
All figures are dispatch-level micro-benchmarks, not network numbers:
they isolate engine cost from socket and TLS overhead so regressions
are attributable.

## Harness

`tests/bench/bench_dav.c`, built with `-DALLDAV_BUILD_BENCH=ON`
(target `bench-dav`). Single-threaded, in-process `dav_dispatch()`
against a temp fs store. Each case runs 20 warm-up iterations, then N
timed iterations; the reported figure is the median wall time per
operation (CLOCK_MONOTONIC). File bodies are materialised the same
way the unit tests do.

Cases:

| Case | Operation |
|---|---|
| `put_small` | PUT 1 KiB + DELETE (includes the fsync in the real write path) |
| `get_small` | GET a pre-seeded 1 KiB file |
| `propfind_d1` | PROPFIND Depth:1 over a 200-member collection |
| `lock_churn` | LOCK + UNLOCK pair on one resource |
| `xml_parse` | `ad_xml_parse()` of a representative PROPFIND body |

## Baseline (refreshed 2026-12-24, Void x86_64, gcc -O2 RelWithDebInfo)

Host: AMD Ryzen 7 9700X under WSL2, cmake build with
`-DCMAKE_BUILD_TYPE=RelWithDebInfo -DALLDAV_BUILD_BENCH=ON` (store
on tmpfs under `/tmp`). Re-run with `./build-bench/bench-dav 2000`.
The nightly workflow runs this informationally and uploads the
results artifact (hosted runners are too noisy for a hard
threshold; the hard gate is the push-gate `latency` stage below).
The 2026-12-16 medians were: put_small 0.0350 ms,
get_small 0.0095 ms, propfind_d0 0.3242 ms, propfind_d1 1.9357 ms,
lock_churn 0.0165 ms, xml_parse 0.0005 ms. The 2026-12-24 refresh
shows no case moved by more than 9% (host load variance band);
the Nextcloud/search/preview tranches did not regress dispatch
costs.

| Case | Median | Throughput |
|---|---|---|
| put_small | 0.0380 ms | 26,336 ops/s |
| get_small | 0.0091 ms | 109,314 ops/s |
| propfind_d0 | 0.3300 ms | 3,030 ops/s |
| propfind_d1 | 2.0102 ms | 497 ops/s |
| lock_churn | 0.0154 ms | 64,855 ops/s |
| xml_parse | 0.0005 ms | 1,996,010 ops/s |

Update 2026-12-14 (fs_list single-walk optimisation): `fs_list` now
stats each entry relative to the already-open directory fd instead
of re-walking from the root per child via `fill_meta`. Medians on
the same host: `propfind_d0` 0.85 -> 0.32 ms, `propfind_d1`
3.00 -> 1.93 ms. Other cases unchanged within noise. Remaining
Depth:1 costs, in expected order: per-child lock discovery
(flock + stat pair), per-child dead-property sidecar open,
per-entry etag SHA-256 (inherent), XML serialisation. Next targets
if Depth:1 matters: batch lock discovery for listings, and a
sizes-only listing for the quota subtree walk.

Update 2026-12-24 (dead-prop listing annotation): `fs_list`
now scans the sibling `.alldav.d` directory once per listing
and annotates each meta `no_dead_props` when its `<name>.props`
sidecar is absent (absent directory: all children annotated);
prop collection skips the per-child `props_get_all` for
annotated metas. Equivalence is exact - `props_get_all`
answers empty iff the sidecar is ENOENT, which the scan
proves - and unannotated metas (sched-injected, scan failures,
overlong names) collect normally. A/B stash-swap on
bench_dav: propfind_d1 median 1.80 -> 1.31 ms (-27%), both
runs; propfind_d0 unchanged (0.174 ms; one sidecar open).
This was the largest remaining per-child cost in Depth:1.

Update 2026-12-24 (etag memo): `etag_for_stat` is memoised in
the fs store keyed by the stat tuple it hashes (dev, ino, size,
mtime) - a pure function, so hits are exact. A/B re-measure
(same minute, stash-swapped): propfind_d1 median 2.12/1.93 ms
baseline vs 1.85/1.93 ms memoised (mins 1.87/1.81 -> 1.75/1.78),
i.e. roughly +3-8% on Depth:1 and neutral elsewhere. The gprof
profile had credited SHA-256 with 17-28% of bench time, but
that is -pg instrumentation overhead on 1.8M tiny calls; the
real hash cost of a ~50-byte identity string is ~3% of
Depth:1. Kept for the small consistent win and bounded cost
(1024 slots, freed at close); not the whale the profile
suggested. Lesson recorded: rank targets by A/B medians, not
gprof self-time on call-heavy leaf functions.

Update 2026-12-24 (sizes-only quota walk + lock prune throttle):
`subtree_bytes` now prefers the store's `tree_bytes` op - an
fstatat recursion with no etags, sidecars or path strings -
instead of composing full list metas to read sizes back.
gprof on the bench (200-member Depth:1) had attributed quota
accounting ~33% of total bench time and lock discovery ~7%
(before; both inflated by instrumentation): Depth:0 median
0.3300 -> 0.1751 ms (-47%), Depth:1 2.0102 -> 1.8523 ms (-8%),
other cases unchanged. The lock table additionally throttles
expired-entry pruning to once per second with per-scan live
filters (the O(nlocks x children) sweep per listing is gone;
measured flat on the lock-free bench, protective when locks
exist). A per-request lock snapshot memo was considered and
not taken: the remaining discover floor (mutex + flock + two
freshness stats per child) is ~2% and the memo's ownership
churn across handlers outweighed it.

Update 2026-12-16 (refresh): the re-measure initially showed
propfind_d1 at 67 ms. Cause: per-owner quota reporting had made
`collect_live_props` re-walk the quota-root subtree for every
resource in a listing (quadratic in collection size). Fixed by
memoizing the quota-used walk per request
(`dav_quota_memo_t` threaded through the PROPFIND/REPORT/
Nextcloud listing handlers; reported values unchanged, write
enforcement stays uncached). After the fix propfind_d1 is back
at the 1.93 ms post-optimisation figure. put_small/get_small
medians moved up ~20-30% versus the 2026-12-14 table (host load
variance; minima are stable), all other cases match.

## Reading the numbers

- `propfind_d1` dominates: Depth:1 property collection stats every
  child and walks for quota. It was the first index/cache tuning
  target for Phase 5; the fs_list single-walk optimisation took it
  from 3.00 ms to 1.93 ms median (see update above).
- `put_small` is fsync-bound by design (durability over speed); do
  not compare it against servers that skip fsync without stating so.
- `xml_parse` shows the parser is not the bottleneck for typical
  request sizes.

## Regression rule

A change that regresses any median by more than 20 percent on the
same host and build must either explain the trade-off in its commit
message or fix the regression before merge. Network-level
comparisons against Radicale are measured below with the same
harness; no Nextcloud server is available on this host, so no
Nextcloud numbers are claimed.

## Activity journal cost (measured 2026-12-27)

`tests/bench/bench_activity.c` (target `bench-activity`, same
`-DALLDAV_BUILD_BENCH=ON` build) drives the real
`dav_nextcloud_dispatch()` files route against a temp fs store
whose per-user NDJSON activity stream is pre-seeded with N valid
rows, timing one recorded event per PUT (plus reads). The control
case is the same 1 KiB PUT at the bare DAV mount, which records
nothing. Host: AMD Ryzen 7 9700X under WSL2, RelWithDebInfo,
200 iterations per case, medians.

| Stream rows | bare_put | nc_put_new | nc_put_over | nc_put_delete | act_read |
|---|---|---|---|---|---|
| 0 | 0.025 ms | 0.29 ms | 0.83 ms | 2.39 ms | 0.87 ms |
| 1,000 | 0.021 ms | 1.93 ms | 2.46 ms | 5.53 ms | 1.86 ms |
| 10,000 | 0.022 ms | 16.35 ms | 17.25 ms | 34.50 ms | 10.60 ms |
| 100,000 | 0.022 ms | 172.60 ms | 174.22 ms | 348.07 ms | 102.47 ms |

Findings:

- The recorder is **linear in stream size with a large
  constant**: ~1.7 µs per row per append (16 ms at 10k rows,
  173 ms at 100k). `nc_put_delete` records two events and costs
  almost exactly twice one append at every size, confirming the
  append leg (not the file write) dominates.
- The cost is **parsing, not I/O**: `nc_activity_record()` runs
  two full passes over the stream per event (a validating
  pre-load outside the lock, then a torn-tail re-scan under it),
  and each pass materialises every field of every row via
  `nc_activity_parse_line()` (~10 heap copies per row). A raw
  re-read of 100k rows costs ~2 ms; the append leg itself
  (open + flock + write + fsync) is ~4 µs. The 0-row NC delta
  (~0.27 ms) is fixed wrapper overhead (version snapshot hook,
  put-post processing, id mint) plus the recorder's constant
  terms.
- Reads have the same shape: `act_read` loads and parses the
  whole stream per query (~1 µs/row), so a 100k-row stream
  makes one activity page fetch cost ~100 ms.
- There is **no retention bound**: the stream grows without
  limit, so this curve is the steady-state trajectory of any
  busy account, not a corner case. At prod's current scale
  (single-digit rows) the overhead is invisible; it becomes
  the dominant write cost somewhere between 1k and 10k rows.

Fix direction (not yet applied): make append O(1) with a
`{count, byte_offset}` sidecar under the same flock (tail-only
validation instead of two full parses, drop the per-event
`fsync`), and bound retention so the read load stays flat.

Recorder rework (same day, after): appends are now O(1) via a
`<user>.meta` sidecar (line count + valid byte length, rewritten
under the stream flock via tmp+rename) with tail-only validation
(walk back from EOF, parse at most the last few lines), no
per-event `fsync`, and retention at 100k rows (rewrite keeping
the newest half under the same lock; ids are line numbers, so a
prune rebases them and clients restart via unknown-since). The
forward-scan repair path remains for lost/torn sidecars only.
Re-measured (200 iters, medians):

| Stream rows | bare_put | nc_put_new | nc_put_over | nc_put_delete | act_read |
|---|---|---|---|---|---|
| 0 | 0.021 ms | 0.10 ms | 0.28 ms | 0.20 ms | 0.66 ms |
| 1,000 | 0.021 ms | 0.10 ms | 0.28 ms | 0.20 ms | 1.72 ms |
| 10,000 | 0.021 ms | 0.10 ms | 0.28 ms | 0.20 ms | 7.66 ms |
| 100,000 | 0.022 ms | 0.10 ms | 0.28 ms | 0.20 ms | 49.38 ms |

The write delta is flat (~0.08 ms at every size, and the
put_delete case that recorded two events now costs *less* than
put_over because put_over pays the version-snapshot copy).
Reads remain linear in stream size (~0.5 µs/row, improved ~2x
with the validation pass gone from the write path) but are now
bounded by the retention cap: worst case ~50 ms at the cap
instead of unbounded growth.
Re-run this harness after the change; the acceptance shape is
a flat curve across the row ladder.

## Latency gate (push gate, since 2026-12-24)

`tests/interop/latency_gate.py` is the hard gate for the
latency class the correctness stages cannot see: it boots the
production `alldavd` (h2o adapter, 4 workers, app-password auth,
metrics on) against a seeded store and asserts per-case p95
budgets over keep-alive connections (authenticated PROPFIND
Depth:0/1, small GET, PUT+DELETE, one preview fetch). Budgets
sit between the cached-auth shape (p95 <= ~7 ms locally) and
the uncached shape (every request paying a full Argon2id
verify, p95 35-70 ms); `ALLDAV_AUTH_CACHE=0` in the environment
reproduces the uncached shape and must fail - that is the
harness validation. Per-case budgets are env-overridable
(`ALLDAV_LAT_<CASE>_P95_MS`) for loaded runners. Measured
2026-12-24 (this host): cached propfind_d0 p95 0.96 ms,
propfind_d1 6.9 ms, get_small 0.54 ms, put_delete 3.3 ms,
preview 1.6 ms; uncached 35.4 / 39.0 / 32.0 / 69.7 / 34.2 ms.
The daemon also exposes the auth path directly:
`alldav_auth_cache_total{result="hit|miss"}`,
`alldav_auth_backend_verify_seconds` and
`alldav_auth_backend_verify_calls` on `/metrics`, so a slow
directory or KDF is visible in production, not just to clients.

## Gate results (2026-12-14)

- Fuzz (clang libFuzzer, 60 s each, seed corpora from RFC-style
  request bodies): `fuzz-xml` 136,519,608 execs, `fuzz-uri`
  107,067,055 execs, no crashes.
- TSan build (`-fsanitize=thread`) on the full unit suite: 7/7
  clean, no reports. The engine serialises per store today; TSan
  value arrives with the worker-pool adapter.
- `gcc -fanalyzer`: clean on `tests/bench/bench_dav.c` and
  `src/nextcloud/nextcloud.c` after fixing one uninitialised-response
  path in the bench harness.
- `clang-tidy` (bugprone/cert/security reading level): remaining
  findings are pre-existing classes (reserved feature-test macros,
  signed bitwise shifts in hex encoding, discarded snprintf
  returns). Tracked as baseline noise; new files must not add
  findings outside these classes.

## HTTP baselines (refreshed 2026-12-16)

Harness: `tests/bench/bench_http.py` (Python stdlib only, one
keep-alive connection per worker). Cases mirror the dispatch
micro-benchmarks: `get_small`, `propfind_d1`, and `churn`
(PUT+DELETE pair counted as one operation). Sequential runs used
300 iterations; concurrent runs used 8 workers x 300 iterations
(Radicale at 8 workers used 100 iterations; its propfind median
is in the seconds range). Stores live on tmpfs (`/tmp/...`); on
the workspace ext4 the standalone churn median rises to ~2.9 ms
(fsync cost) with other cases unchanged. Zero errors in all runs.
The 2026-12-14 figures were within noise of these (standalone
1w 0.319/2.400/0.675 ms, h2o 1w 0.337/2.436/0.592 ms).

| Adapter | Workers | get_small median | propfind_d1 median | churn median |
|---|---|---|---|---|
| standalone | 1 | 0.327 ms | 2.318 ms | 0.842 ms |
| standalone | 8 | 1.393 ms | 34.789 ms | 3.556 ms |
| h2o | 1 | 0.384 ms | 2.562 ms | 0.860 ms |
| h2o | 8 | 1.426 ms | 15.897 ms | 3.515 ms |

Throughput at 8 workers: standalone get 4,820 req/s, propfind
230 req/s, churn 2,132 pairs/s; h2o get 4,383 req/s, propfind
502 req/s, churn 2,178 pairs/s.

Reading:

- Sequentially, HTTP tracks dispatch closely: propfind_d1 costs
  2.4 ms over HTTP vs 1.93 ms in-process; the gap is socket and
  parsing overhead. Small-GET latency over HTTP (0.32 ms) is
  dominated by loopback round-trip and the Python client, not the
  engine (0.007 ms in-process).
- Under 8 workers the adapters diverge on propfind (h2o 2.3x the
  standalone throughput) while GET and churn match. Both test
  adapters dispatch synchronously, so this is connection handling,
  not engine parallelism: the standalone forks per connection
  behind a serial accept loop. The production daemon needs the
  worker pool from DESIGN Sec. 4 before concurrent numbers mean
  more than this.

Radicale comparison (refreshed 2026-12-16): Radicale 3.9.3 was
driven with the same harness (`--radicale` mode: members under
`/bench` as valid VEVENTs, since Radicale validates member
content by collection type). Two methodology caveats apply.
First, Radicale's own launcher cannot start in this sandbox (it
creates a `socketpair()` at startup, which is blocked here), so
it ran embedded under threaded `wsgiref` instead of its
production gunicorn stack. Second, member bodies differ (valid
iCalendar vs opaque bytes) because Radicale rejects the latter;
content validation is part of what is being compared. The
8-worker row ran 100 iterations per worker (propfind median is
in the seconds range).

| Server | Workers | get_small median | propfind_d1 median | churn median |
|---|---|---|---|---|
| Radicale 3.9.3 (wsgiref) | 1 | 1.296 ms | 37.102 ms | 2.986 ms |
| Radicale 3.9.3 (wsgiref) | 8 | 32.177 ms | 3521.544 ms | 27.377 ms |

Sequentially, alldav's propfind_d1 (2.3-2.6 ms) is roughly 16x
faster than Radicale's (37.1 ms) on the same 200-member listing;
GET and churn gaps are about 4x and 3.5x. The 8-worker Radicale
propfind figure (3.5 s median, 2 req/s) is dominated by
serialisation inside Radicale under threaded wsgiref and should
not be read as a production-Radicale verdict; the sequential row
is the cleaner comparison. No Nextcloud comparison has been
measured (no Nextcloud server is available here).

