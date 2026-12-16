# TODO - remaining work and non-goals

Recorded 2026-12-15. Local commits through `4b87438` pushed to `github/main` 2026-12-15. Items are ordered by suggested sequence within
each group, not by difficulty. `docs/gates.md` remains the authority
for the gate's known exclusions; this file is the wider remaining-work
list (gate exclusions included, since they are also targets).

## Protocol deviations (caldav-server-tester)

- ~~**`freebusy-query.floating`**~~ **done 2026-12-15**: floating
  times and DATE values are placed in the collection
  `calendar-timezone` via `ad_ical_set_default_zone()`; DATE values
  are widened to midnight datetimes before conversion because
  libical ignores the zone offset for date values. Tester grades
  `full` (152 features probed under `--verbose`).
- ~~**`scheduling`: complete RFC 6638 before advertising it.**~~
  **done 2026-12-15 (local owner)**: Sec. 5 VFREEBUSY `schedule-response`,
  Sec. 4 inbox processing (REQUEST/CANCEL into owner calendars, REPLY
  PARTSTAT/SCHEDULE-STATUS merging), `schedule-tag` persistence +
  `If-Schedule-Tag-Match`, `schedule-calendar-transp`, and implicit
  local PUT/DELETE scheduling are implemented; `calendar-auto-schedule`
  is advertised. Tester grades `scheduling` and `scheduling.schedule-tag`
  `full` (160 features probed); the cross-user sub-features grade
  `unknown` in the single-principal profile. Remaining: true
  cross-user delivery (needs a second principal in the store model),
  remote iTIP transport, filesystem-backed scheduling collections
  (inbox/outbox are vdir-only today).

## Upkeep promised by the design but not yet written

- **Nextcloud chunk-upload expiry sweep.** DESIGN Sec. 10 promises a
  24 h inactivity sweep of chunking sessions. The code touches the
  session mtime as a sliding-expiry anchor
  (`src/nextcloud/nextcloud.c`) but no sweep exists; abandoned
  sessions under `.alldav.d/uploads` accumulate forever.
- ~~**LDAP integration fixture in the gate.**~~ **done 2026-12-15**:
  `tests/unit/test_ldap.c` drives the real backend against a minimal
  BER directory fixture (`tests/fuzz/ldap_fixture.py`): service-bind
  search + user rebind, indistinguishable DENIED for unknown user vs
  bad password, UNAVAILABLE on a dead directory. Runs in ctest
  wherever libldap+python3 are present.

## Gate and CI debt (docs/gates.md exclusions, as targets)

- ~~**Run `--extended` on a schedule.**~~ **done 2026-12-15**:
  `.github/workflows/gate-nightly.yml` runs `gate.sh --extended
  --only litmus,tester` nightly (lockbomb + largefile regression
  coverage; the per-push gate stays plain).
- ~~**Pin tester deviations.**~~ **done 2026-12-15**: `stage_tester`
  pins the non-`full` feature set in `scripts/gate.sh` and fails on
  any new deviation or grade change; no substantive pinned deviation
  is left (`scheduling` grades `full`).
- ~~**Coverage reporting.**~~ **done 2026-12-16**: `stage_coverage`
  now emits per-library line percentages (ctest replay, gcc Debug
  build) into the gate log and `$WORK/logs/coverage.txt` (uploaded
  by CI with the gate logs). Measured: 65.4% overall (7946/12155).
- **Coverage goal (DESIGN Sec. 14 ratchet).** Targets: >=90% lines
  on parsers, path handling, auth, and sync logic. Measured
  2026-12-16: 68.1% overall (8281/12159). Step (1) done: REPORT
  dispatch tests (`test_report_queries`) lifted queries.c
  25.1% -> 49.8% and report.c 17.3% -> 51.1% (davcore 57.4% ->
  64.2%). Remaining gaps: davcore-fs 63.5%, adical 65.4%, vdir
  67.5%, davxml 70.5%, lockdav 72.6%, davappauth 77.5%,
  nextcloud 77.5%, davconfig 79.9%, alldav-util 81.1%. Ratchet
  plan, remaining steps: (2) add unit tests for parser/path/
  auth/sync holes (uri, xml, ldap/apppw, vdir sync) and the
  rest of queries.c/report.c (free-busy, addressbook-query,
  principal search); (3) once a library crosses 90% on the
  replay metric, make that library blocking in
  `stage_coverage` (fail below threshold, never below the
  measured floor); (4) track floors in `docs/gates.md` so a
  regression fails loudly instead of silently eroding.
- ~~**clang-tidy widening.**~~ **done 2026-12-16 (steps 1-3)**:
  the gate now runs bugprone-branch-clone,
  bugprone-assignment-in-if-condition,
  bugprone-suspicious-string-compare,
  bugprone-not-null-terminated-result,
  bugprone-unchecked-string-to-number-conversion and
  bugprone-implicit-widening-of-multiplication-result as
  warnings-as-errors alongside the cert env/msc and analyzer
  core/deadcode subset (real hits fixed, intentional parallel
  writers and checked `sscanf` parses NOLINTed with rationale).
  Remaining widening: signed-bitwise (138),
  reserved-identifier (37), easily-swappable-parameters (54),
  multi-level-implicit-pointer-conversion (49) - each needs its
  own noise decision before joining the gate.

## Deployment and Phase 6 (individually gated)

- **Production soak.** Persistent installed service on comet/redstar
  (source install is fine until then); the soak also settles the
  sync-history retention default left open in DESIGN Sec. 17.
- **Packaging.** No deb/rpm/FreeBSD port recipes; `packaging/`
  examples only (`docs/packaging.md`). Deferred until production
  readiness is proven.
- **Nextcloud Tier 2** (DESIGN Sec. 10): bulk upload, comments,
  public-link mounts, trashbin/versions. Each individually gated
  with client-contract tests. `oc:favorite` + `filter-files` and
  webcal subscriptions already shipped.
- **Performance baselines.** Phase 5 comparison numbers vs
  Radicale/Nextcloud and stated targets (`docs/benchmarks.md` has
  dispatch-level numbers only). Regression value, not a blocker.

## Non-goals for v1 (deliberate, not TODOs)

From DESIGN Sec. 0/9/10, restated so they are not re-litigated:

- DeltaV versioning (RFC 3253).
- Full RFC 3744 ACL storage/grant management (rights backends only).
- Shares/federation, comments UI, thumbnails, WOPI, web UI.
- Multi-process sharing of one storage tree.
- OCS APIs, 2FA flows (app passwords are the integration point).
- Outbound scheduling transport (remote iTIP delivery); remote
  recipients get `5.3` SCHEDULE-STATUS.
