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

## Baseline (2026-12-14, Void x86_64, gcc -O2 RelWithDebInfo)

Host and build details for the baseline run are in the commit that
introduced this file. Re-run with `./build/bench-dav 2000` after a
fresh cmake configure with `-DALLDAV_BUILD_BENCH=ON`.

| Case | Median | Throughput |
|---|---|---|
| put_small | 0.0291 ms | 34,382 ops/s |
| get_small | 0.0074 ms | 134,517 ops/s |
| propfind_d0 | 0.8503 ms | 1,176 ops/s |
| propfind_d1 | 3.0023 ms | 333 ops/s |
| lock_churn | 0.0160 ms | 62,696 ops/s |
| xml_parse | 0.0005 ms | 1,919,370 ops/s |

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
message or fix the regression before merge. Network-level baselines
(vs Radicale/Nextcloud) require a separate load harness and are not
claimed by these numbers.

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

## HTTP baselines (2026-12-14)

Harness: `tests/bench/bench_http.py` (Python stdlib only, one
keep-alive connection per worker). Cases mirror the dispatch
micro-benchmarks: `get_small`, `propfind_d1`, and `churn`
(PUT+DELETE pair counted as one operation). Sequential runs used
300 iterations; concurrent runs used 8 workers x 300 iterations.

| Adapter | Workers | get_small median | propfind_d1 median | churn median |
|---|---|---|---|---|
| standalone | 1 | 0.319 ms | 2.400 ms | 0.675 ms |
| standalone | 8 | 1.418 ms | 35.703 ms | 3.569 ms |
| h2o | 1 | 0.337 ms | 2.436 ms | 0.592 ms |
| h2o | 8 | 1.348 ms | 15.510 ms | 3.419 ms |

Throughput at 8 workers: standalone get 4,798 req/s, propfind
224 req/s, churn 2,108 pairs/s; h2o get 4,824 req/s, propfind
514 req/s, churn 2,188 pairs/s. Zero errors in all runs.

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

Radicale comparison (2026-12-14, corrected): Radicale 3.9.3 was
installed into a scratch venv and driven with the same harness
(`--radicale` mode: members under `/bench` as valid VEVENTs, since
Radicale validates member content by collection type). Two
methodology caveats apply. First, Radicale's own launcher cannot
start in this sandbox (it creates a `socketpair()` at startup,
which is blocked here), so it ran embedded under threaded
`wsgiref` instead of its production gunicorn stack. Second, member
bodies differ (valid iCalendar vs opaque bytes) because Radicale
rejects the latter; content validation is part of what is being
compared.

| Server | Workers | get_small median | propfind_d1 median | churn median |
|---|---|---|---|---|
| Radicale 3.9.3 (wsgiref) | 1 | 1.298 ms | 39.615 ms | 3.021 ms |
| Radicale 3.9.3 (wsgiref) | 8 | 32.563 ms | 3495.823 ms | 26.282 ms |

Sequentially, alldav's propfind_d1 (2.4 ms) is roughly 16x faster
than Radicale's (39.6 ms) on the same 200-member listing; GET and
churn gaps are 4x and 4.5x. The 8-worker Radicale propfind figure
(3.5 s median, 2 req/s) is dominated by serialisation inside
Radicale under threaded wsgiref and should not be read as a
production-Radicale verdict; the sequential row is the cleaner
comparison. No Nextcloud comparison has been measured (no
Nextcloud server is available here).

