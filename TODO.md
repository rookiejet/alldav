# TODO - remaining work and non-goals

Recorded 2026-12-15. Items are ordered by suggested sequence within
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
- **`scheduling`: complete RFC 6638 before advertising it.** v1 ships
  discovery (inbox/outbox, `calendar-user-address-set`, `free-busy-set`)
  and outbox POST delivery into the inbox, but not the rest of Sec. 2
  obligations: implicit scheduling on PUT/DELETE (Sec. 3), automatic
  processing of inbox messages into owner calendar scheduling objects
  (Sec. 4), Sec. 5 VFREEBUSY busy-time POSTs with `schedule-response`,
  REPLY partstat merging, `schedule-tag` handling. Advertising
  `calendar-auto-schedule` before these land would trade one tester
  deviation for several (`CheckSchedulingDetails`,
  `CheckSchedulingInboxDelivery`, `CheckScheduleTag`,
  `CheckFreeBusyQueryRFC6638`). Suggested order: Sec. 5, then Sec. 4,
  then advertise and let the tester drive the remainder. The
  inbox/outbox path is also vdir-only today; filesystem-backed
  principals get no scheduling collections.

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

- **Run `--extended` on a schedule.** `largefile` (2 GiB via the 16 TiB
  policy ceiling + disk spool) and `lockbomb` (~277 s, journal flock
  serialises cross-process lock ops) currently have no automated
  regression coverage: CI runs plain `scripts/gate.sh`. Add a
  scheduled workflow running `--extended` on the same GitHub runners
  (workflow-only change; the script already isolates the suites).
- **Pin tester deviations.** The tester stage fails only on nonzero
  exit or fewer than 10 probed features, so a feature silently
  degrading from `full` to `unsupported` would not fail the gate.
  Record an expected-deviation allowlist (currently `scheduling` and
  `freebusy-query.floating`) and fail on anything new.
- **Coverage reporting.** `stage_coverage` runs gcov over `src/core`
  only, discards the output, and prints no percentages, so the
  DESIGN Sec. 14 targets (>=90% lines on parsers/path/auth/sync) are
  unmeasurable from gate output. Emit per-library percentages into
  the gate log/CI artifact, then ratchet areas to blocking as each
  crosses its threshold.
- **clang-tidy widening.** The gate runs a narrow subset (cert
  env/msc, analyzer core/deadcode) against 1000+ findings in the full
  families (dominated by reserved-identifier on feature macros and
  insecureAPI on length-checked string calls). Widen family by family
  (bugprone first), keeping warnings-as-errors at each step.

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
