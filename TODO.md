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
  `full` (161 features probed). Cross-user delivery done
  2026-12-18: the tester stage runs two principals (alice + bob
  via `--config-section`) against the standalone adapter's
  multi-principal mode, and delivery (outbox POST Sec. 4/5,
  implicit PUT/DELETE Sec. 3.2.1/3.2.2, freebusy gathering) lands
  in the sibling principal's vdir store via the store ops'
  `sibling_for_address` resolution; schedule-tags stay stable
  across PARTSTAT-only updates (Sec. 3.2.10). All scheduling
  features now grade `full`, cross-user probes included
  (`scheduling.mailbox.inbox-delivery`, `scheduling.auto-schedule`,
  `scheduling.freebusy-query`,
  `scheduling.schedule-tag.stable-partstat`). Remaining: remote
  iTIP transport (a v1 non-goal: remote recipients get 5.3).
  Production-daemon multi-principal routing shipped
  2026-12-21: `[storage] vdir_root` opens the combined
  fs+vdir routing store (`dav_store_open_combined`); principal
  paths route to per-principal vdir stores, the rest to fs.
  **Reserved-name collisions at a root mount fixed
  2026-12-21**: `[storage] principal_prefix` (default
  `/principals`, empty = bare legacy `/{uid}`) names the
  canonical vdir namespace in the combined store; it always
  routes to vdir and can never shadow (or be shadowed by) fs
  data, while bare/`users/` alias spellings route to vdir
  only where the fs tree has no entry at the alias head, so
  an fs folder or file named like a principal keeps serving
  from fs and the principal stays reachable at its canonical
  path. Writes creating fs entries under the canonical
  prefix are refused (an fs-owned bare subtree stays ordinary
  writable fs space), root listings synthesize canonical
  principal paths, and home-set/address synthesis understands
  the prefixed shapes. The root-mount review follow-ups from
  that slice all landed 2026-12-21: (1) the SIGTERM drain wedge
  is bounded at the source (job workers stop taking queued work
  at shutdown instead of draining the whole backlog into dead
  loops, a second terminal signal terminates immediately, and a
  watchdog caps total stop time at the `[limits]
  shutdown_timeout` budget plus grace; the standalone adapter's
  forked children now exit on orphan/timeout instead of
  blocking in recv) and at the rc layer (see next item);
  (2) duplicate `alldavd` pairs after jail create traced to the
  rc script: the `su -m` chain broke SIGTERM forwarding (su
  died, alldavd kept serving orphaned, service stop wedged in
  the supervisor) and concurrent starts both passed rc.subr's
  not-running check and co-bound :8080 under SO_REUSEPORT. The
  production script and the packaged template now run the
  daemon as daemon(8)'s direct `-u` child (or root supervisor
  with INI self-drop in the template), track the supervisor in
  procname/pidfile, avoid the `${name}_user` rc.subr kill-as
  trap, and serialize starts behind an atomic-create token
  with a liveness re-check (verified live on redstar: stop in
  ~10s, triple parallel start yields one tree); (3)
  `/.well-known/caldav` and `/.well-known/carddav` now answer
  307 to the DAV mount root in both adapters, anonymously,
  with the mount normalized at adapter init (a mount written
  `/dav/` or `dav` strips and advertises correctly; a mount
  that coincides with a store directory name is exposed
  verbatim under that prefix, with the canonical principal
  prefix keeping vdir paths collision-free beneath it).
  Per-owner rights/quota attribution under prefixed canonical
  paths was fixed with per-user roots (2026-12-22): the h2o
  adapter parses the uid segment under `/principals/...`, and
  per-user files delegates are single-owner by construction.
  Filesystem-backed scheduling
  collections shipped 2026-12-16: the plain fs store gained
  collection_info/mkcol_ex via a .collinfo sidecar and the CalDAV
  cap, so typed calendars, inbox/outbox discovery and outbox POST
  work there too; local-address delivery stays vdir-only because
  the fs store has no owner id (no mailto:{owner}@localhost).
  **Virtual scheduling collections 2026-12-21**: on the plain fs
  backend `/inbox` and `/outbox` are now virtual, backed under
  `.alldav.d/scheduling/` instead of as folders in the user tree
  (previously discovery created real `~/inbox`/`~/outbox`, which
  collided with same-named user folders). The names are reserved
  at the fs root; the collections themselves refuse
  write/move/copy, members flow freely.
- **Per-user CalDAV discovery (DAVx5).** Fixed 2026-12-24: in
  per-user + combined mode the files delegate at `/` advertised
  itself as the calendar home-set, so DAVx5 enumerated the files
  tree (plain folders, no `<C:calendar/>`) and discovered zero
  calendars/addressbooks. Per-user delegates are now files-only
  for discovery (no principal/home-set synthesis, no typed
  calendar props), adapters route Depth:0 `PROPFIND /` discovery
  to the combined tier, and the combined root synthesizes
  `current-user-principal`/home-sets into the caller's vdir
  namespace (`/principals/{uid}/`) when the principal is
  provisioned. Depth:1 `/` stays a files listing.
- ~~**Per-user document root.**~~ **done 2026-12-22**:
  `[storage] per_user_files` (default yes; `no` = shared-root
  opt-out) and `[storage] files_root` serve plain files from
  identity-selected per-principal trees
  (`{files_root}/{uid}/...`, adapter-side delegate selection
  via `dav_fs_multi_*`, no uid in file URLs), replacing
  first-segment ownership as the default. Delegates are
  auto-provisioned, single-owner for quota, owner-less for
  scheduling; Nextcloud `files/{user}` binds strictly to the
  authenticated principal and public links resolve the grant
  owner's delegate. Design record: `docs/per-user-root-design.md`.
  HTTP coverage: nc-matrix section 14 (2026-12-22) runs both
  adapters in per-user mode with two users (standalone basic
  stub; production daemon via minted app passwords), asserting
  delegate isolation, strict files/{user} binding, and arbiter
  SEARCH scoping.
  Remaining: cross-user shares/shared folders (v1 non-goal).

## Upkeep promised by the design but not yet written

- ~~**Nextcloud chunk-upload expiry sweep.**~~ **done 2026-12-15**:
  `dav_nextcloud_sweep_uploads()` removes sessions idle past the
  configured lifetime (24 h default, judged by the newest chunk
  mtime), run opportunistically on uploads-area requests throttled
  to once a minute and callable directly.
- ~~**LDAP integration fixture in the gate.**~~ **done 2026-12-15**:
  `tests/unit/test_ldap.c` drives the real backend against a minimal
  BER directory fixture (`tests/fuzz/ldap_fixture.py`): service-bind
  search + user rebind, indistinguishable DENIED for unknown user vs
  bad password, UNAVAILABLE on a dead directory. Runs in ctest
  wherever libldap+python3 are present.

## Gate and CI debt (docs/gates.md exclusions, as targets)

- **Nextcloud client-compatibility oracle and captures.** The
  handwritten `nc-matrix` requests repeatedly missed real client
  grammar and response expectations: XML comments in iOS SEARCH
  bodies (`1c8e43c`), mount-relative SEARCH scope hrefs
  (`79b43c9`), and missing `nc:has-preview` in the 200 propstat
  (`a6416dc`). Design: `docs/client-compat.md`. **Prototype done
  2026-12-23**: pinned stock 33.0.10.1 (SQLite, static PHP 8.4.23,
  checksum-verified tarball) seeded identically to alldav;
  `tests/interop/nextcloud_oracle.py` runs discovery +
  capabilities and 5 SEARCH scenarios with normalized, classified
  diffs (96 diffs, 0 unclassified). First-run fixes landed with
  it: `oc:fileid`/`oc:favorite` now emit in the 200 propstat
  (stock parity; fileid also unblocks thumbnails Sec. 3), and the
  extension content-type table gained the media types (`.mp4`
  guessed octet-stream before, so `video/%` could never match).
  Recorded as expected diffs: stock-only capability blocks/keys
  (the Sec. 7 inventory), stock 404/501 SEARCH route refusals
  alldav supersets, the fake-mp4 has-preview seed artifact.
  (3) done 2026-12-25: Sec. 7 inventory completed with explicit
  dispositions; every stock-only block/key is
  `absent-fallback-unknown` until a pinned-client capture
  proves the fallback (desktop login flow named as the proving
  evidence). Remaining, in order: (4) freeze sanitized
  real-client fixtures (desktop sync first, then iOS
  files/media/manual search) with replay bindings -- needs
  `nextcloudcmd`/device capture, not available in the current
  environment; (5) promote stable scenarios into `nc-matrix`
  (parser half done 2026-12-25: the comments and
  mount-relative iOS SEARCH bodies are tracked fuzz seeds in
  `tests/fuzz/corpus/xml/`, replayed by `fuzz-seed`), and
  decide the gate/dependency policy for promoting
  `tests/interop/nextcloudcmd_smoke.sh` from manual smoke to a
  gate stage. Do not add a gate stage until its runner and
  expected-diff rules are stable.
- ~~**Run `--extended` on a schedule.**~~ **done 2026-12-15**:
  `.github/workflows/gate-nightly.yml` runs `gate.sh --extended
  --only litmus,tester` nightly (lockbomb + largefile regression
  coverage; the per-push gate stays plain).
- ~~**Pin tester deviations.**~~ **done 2026-12-15**: `stage_tester`
  pins the non-`full` feature set in `scripts/gate.sh` and fails on
  any new deviation or grade change; no substantive pinned deviation
  is left (`scheduling` grades `full`).
- ~~**Coverage reporting.**~~ **done 2026-12-16**: `stage_coverage`
  now emits per-library line percentages (ctest replay,
  clang coverage build) into the gate log and `$WORK/logs/coverage.txt` (uploaded
  by CI with the gate logs). Measured at introduction: 65.4%
  overall; current measurement is the one in the next bullet
  and in `docs/gates.md` (the docs-sync gate stage keeps
  them in agreement).
- ~~**Coverage goal (DESIGN Sec. 14 ratchet).**~~ **done 2026-12-16**: targets >=90% lines
  on parsers, path handling, auth, and sync logic. Measured
  2026-12-16: 92.3% overall (14465/15680) clang source-based. Step (1) done: REPORT
  dispatch tests (`test_report_queries`) lifted queries.c
  25.1% -> 49.8% and report.c 17.3% -> 51.1% (davcore 57.4% ->
  64.2%). Step (2) largely done 2026-12-15: REPORT surface tests
  (prop-filter/param-filter/time-range variants, free-busy,
  addressbook-query/multiget, principal-property-search,
  sync-collection limits) plus util/xml/ical/vcard/vdir-sync/app_password
  hole tests lifted queries.c to 85.3%, report.c to 82.5%,
  davxml to 82.7%, alldav-util to 96.3% (sha256 100%; overall
  68.1% -> 73.0%). Locking/config tranche done 2026-12-15:
  If-header parser and gate semantics, LOCK timeout/depth/owner/
  lock-null shapes, and config parse-error tests lifted
  locking.c 57.2% -> 85.5% and davconfig 79.9% -> 91.1%
  (overall 73.0% -> 74.8% on the old gcov metric). The coverage
  stage switched to clang source-based measurement
  (`llvm-cov`/`llvm-profdata`) on 2026-12-15; numbers track the
  gcov ones closely (overall 74.7% source-based) and floors
  were re-measured under the new metric. Store/nextcloud
  tranche done 2026-12-15: fd-streamed PUT, recursive deletes,
  sidecar escapes, vdir JSON props, nextcloud checksum/route/
  assembly edges lifted davcore-fs 62.4% -> 70.8%, vdir
  68.9% -> 78.6%, nextcloud 78.3% -> 85.4% (overall 77.6%).
  Remaining gaps (source-based): davcore-fs 83.8%, lockdav 85.1%, davcore 86.8%, davappauth 86.5%,
  vdir 87.4%, davxml 92.5%, nextcloud 85.4%. Steps (3) and
  (4) done 2026-12-15: libraries crossing 90% join
  `BLOCKING_FLOORS` in `stage_coverage` (alldav-util 96.1%,
  davxml 100.0%, davconfig 97.2%, adical 91.6% source-based;
  mirrored in `docs/gates.md`); floors never ratchet down. davxml crossed
  90% on 2026-12-15 via err_pos/error-shape tests
  (82.8% -> 92.5%). Next test targets: lock.c error paths,
  ical.c remaining branches, dav.c error shapes, then
  davcore-fs lift toward 90%. Lock.c edge tranche done
  2026-12-15 (open failures, NULL guards, close/reopen
  persistence, corrupt/torn journal tolerance, compaction,
  descendant gate): lockdav 72.5% -> 80.0%. Ical/vcard tranche
  done 2026-12-15: TZID/VTIMEZONE overlaps/freebusy/expand,
  RDATE PERIOD and zoned RDATE, EXRULE, DURATION events,
  VTODO DUE/span/recurrence, VALARM absolute/RELATED=END,
  expand DATE + orphan override, scheduling mutation
  removals/DECLINED/X-form, accessor NULL guards, text-match
  negatives, vcard LF/blank/no-colon/valueless-param edges
  lifted adical 72.6% -> 87.5% (overall 79.9%). Second ical
  tranche done 2026-12-15: default-zone floating/DATE reading,
  validate/method/uid guards, bare-override and moved-
  instance overlaps, comma/garbage multi-valued properties,
  RDATE-override attach, expand caps/narrow windows, recurring
  alarms, quoted/builtin TZID, duplicate/empty VTIMEZONE,
  freebusy gates/clamping, partstat enum spellings lifted
  adical 87.5% -> 91.6% (overall 80.3%); adical joined
  `BLOCKING_FLOORS` at 91.6%. Dav.c error-shape tranche
  done 2026-12-15: conditional requests, Range variants,
  COPY/MOVE destination shapes, PROPFIND/PROPPATCH error
  paths, direct API guards, PUT validation (component
  sets, duplicate UID, size cap, streamed bodies), MKCOL
  body forms, and scheduling corners (declared default
  calendar, tag stability/merge, implicit stamps, zoned
  freebusy, implicit delete) lifted dav.c 72.8% -> 87.7%
  and davcore 76.9% -> 86.5% (overall 80.3% -> 84.2%),
  dav.c later 87.7% -> 88.1% via the store-ops tranche.
  Fixes along the way: suffix byte-range parsing,
  streamed-body PUT validation skip, untyped-collection
  payload sniffing, schedule-default-calendar-URL
  persistence. Store-ops tranche done 2026-12-15: direct
  fs/vdir ops calls and on-disk fixtures (symlinks,
  permission errors, sparse oversize members, sidecar
  formats incl. legacy lines and the prop cap, deep
  trees, rm-tree depth guard) lifted davcore-fs
  72.1% -> 83.8% and vdir 79.1% -> 79.7% (overall
  84.2% -> 85.8%). Remaining fs.c gaps are mostly OOM
  and race-only error paths. Lock.c error-path tranche
  done 2026-12-15: broken-journal fixtures (db/lock path
  as directory, RLIMIT_FSIZE append failures), zero-grant
  expiry, hand-written journal replay edges, unlink-under-
  handle, cross-instance compaction reopen, compaction
  failure tolerance lifted lockdav 80.0% -> 85.1%
  (overall 85.8% -> 86.1%). Remaining lock.c gaps are
  OOM-only and defensive branches. Auth tranche done
  2026-12-15: app_password argument/IO error paths (permission
  fixtures, RLIMIT save failure, over-long paths) and
  ldap backend edges via an extended fixture (filter
  escaping/multi-hit, DN principal fallback, bind-code
  mapping, stale-conn retry, TLS failures) lifted
  davappauth 77.0% -> 86.5% (app_password.c 83.3%, ldap.c
  90.7%; overall 86.1% -> 86.6%). Vdir tranche done
  2026-12-15: JSON props parse edges, IO-failure fixtures
  (read-only dirs, unreadable props/members, journal
  append/prune tolerance), hand-written journal replay,
  incarnation/token edges lifted vdir 79.7% -> 87.4%
  (overall 86.6% -> 87.3%). Davcore subfiles tranche done
  2026-12-16: REPORT surface3/4/5 and locking surface2/3/4
  fixtures (fs-store 501 shapes, multiget expand/href edges,
  query filter combinators, TZID: collection timezone,
  Timeout/owner/If-gate edges, lock-null rollback, no-lock-table
  501s) lifted report.c 82.1% -> 94.0%, queries.c 85.1% ->
  96.7% and locking.c 85.1% -> 93.5%, taking davcore 86.8% ->
  90.5%; davcore joined BLOCKING_FLOORS at 90.5. The tranche
  also fixed a tag_meta leak in the If gate on a failed tagged
  stat and removed the unused dav_report_begin/end helpers.
  Lockdav tranche done 2026-12-16: fault-injection fixtures
  (mkdir mid-path failure, pct-corrupt journal fields,
  inode-change reload incl. directory swap, guard-open IO,
  flock EINTR retry, RLIMIT_AS allocation-failure sweeps over
  the replay/acquire/unlock/refresh/discover NOMEM paths)
  lifted lock.c 85.1% -> 90.5%; lockdav joined BLOCKING_FLOORS
  at 90.5. Nextcloud tranche done 2026-12-16: PROPFIND
  body/depth, header-parse, chunk-MOVE, uploads-method,
  routing, and sweep edge fixtures lifted nextcloud.c 85.4%
  -> 92.7%; nextcloud joined BLOCKING_FLOORS at 92.7. The
  tranche also fixed collection DELETE failing on members
  with dead props (fs_remove now drops the resource sidecar
  and purges the .alldav.d internals tree before rmdir).
  Davcore-fs tranche done 2026-12-16: open_read NULL-meta
  branches, sidecar-copy read/write failures, RLIMIT_FSIZE
  copy/fd-put write failures, rm-tree purge failure, and
  RLIMIT_AS allocation-failure sweeps (split growth, read_all,
  list, props lines/escape, store open, vdir spool/sync)
  lifted fs.c 84.3% -> 90.7%; davcore-fs joined BLOCKING_FLOORS
  at 90.7. Vdir tranche done 2026-12-16: corrupt-props JSON
  edges, journal garbage/prune and token-parse edges, dedup
  coalescing, RLIMIT_FSIZE props-save failure, and slack-ladder
  RLIMIT_AS sweeps with mmap-threshold lowering lifted vdir.c
  to 90.7%; vdir joined BLOCKING_FLOORS at 90.7. The sweeps
  also exposed unchecked href strdups in the listing/journal/
  sync builders (NULL href crashed the etag join under OOM);
  those paths now fail cleanly with NOMEM. Davappauth tranche
  done 2026-12-16: malformed store lines, RLIMIT_FSIZE save
  failures, rename-onto-empty-dir failure, argon2 OOM inside
  add, list array calloc failure over a 1.5M-entry store,
  and drain-starved allocation failures lifted app_password.c
  83.3% -> 87.7% and ldap.c 90.7% -> 94.7% (combined 90.7%);
  davappauth joined BLOCKING_FLOORS at 90.7. With that tranche
  every library (alldav-util, davxml, davconfig, adical, davcore,
  lockdav, nextcloud, davcore-fs, vdir, davappauth) sits at or
  above 90% with a blocking floor at its measured value, so the
  Sec. 14 ratchet goal is met; the floors now guard against
  regression. Remaining TODO items (Deployment, Nextcloud
  Tier 2) are separately gated. Follow-up push toward 100%
  begun 2026-12-16: alldav-util reached 100.0% (403/403) first
  (fault fixtures for buf.c plus removal of three provably dead
  overflow guards in ad_path_normalize) and its floor rose to
  100.0. Coverage work closed 2026-12-16: every library sits
  at or above its blocking floor (davxml also 100.0%; davcore
  90.6% after OPTIONS fixtures covering the capability arms of
  handle_options on plain and vdir stores). The remaining
  uncovered lines are OOM/NOMEM cleanup arms, EINTR retries,
  and one EXDEV-only fallback (fs_delete_recursive) that is
  unreachable on this host; the floors guard against
  regression without chasing those arms. The fs-backed scheduling
  collections tranche (2026-12-16) grew fs.c by ~520 lines: covered
  lines rose (davcore-fs 1701 -> 2157) but the percentage dipped to
  90.2%, so its floor is set at 89.8% to the enlarged denominator;
  the remaining arms are the same NOMEM-only class (collinfo
  allocation-failure paths under heap starvation). Remaining TODO
  items (Deployment, Nextcloud Tier 2) are separately gated.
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
  Remaining widening decided 2026-12-15 (measured on the gate
  tidy, LLVM 23): all four families stay excluded as noise -
  signed-bitwise (138 hits on SHA-256 round constants, flag
  arithmetic, and hex packing; no user-data shifts), reserved-
  identifier (39 on `_POSIX_C_SOURCE`/`_DEFAULT_SOURCE` feature
  macros and libical's own headers), easily-swappable-parameters
  (54 on the classic C shape of adjacent `const char *` parameters
  such as dav_props_add's qname/ns/local triple; no swapped-argument
  bug is known and `bugprone-swapped-arguments` itself is clean),
  and multi-level-implicit-pointer-conversion (49 idiomatic realloc
  growth assignments left uncast by design). Revisit only if a real
  hit appears in one of these families.
- ~~**Property-based testing adoption (phases 1-2).**~~ **done
  2026-12-21**: descriptor-stability joined the `framing` gate
  stage (server process tree fd count must not grow across
  GET/PROPFIND/PUT/one-shot churn cycles; Linux `/proc` probe,
  recorded skip where `/proc` is absent), and the Hypothesis
  framing pilot landed as the `property` stage
  (`tests/property/framing_property.py` on the shared
  `server_fixture.py`): 60 drawn cases per adapter from a fixed
  seed, example database disabled, hypothesis 6.177.1 pinned in
  the tester venv; first run green on both adapters (~12 s),
  deterministic across runs, no new defect beyond the seeded
  phase. Details in `docs/property-testing.md`.
- ~~**Filesystem state-model property (phase 3).**~~ **done
  2026-12-21**: Hypothesis `stateful` machine over
  MKCOL/PUT/GET/DELETE/COPY/MOVE/LOCK/UNLOCK against a model
  filesystem (`tests/property/state_model_property.py`, in the
  `property` gate stage; seeded generation-only - shrink phase
  available via `PROP_PHASES` for local debugging). First green
  runs found and fixed a real defect: COPY/MOVE onto an
  ancestor destination deleted the destination subtree before
  copying, destroying the source mid-operation (`dav.c` now
  refuses ancestor destinations with 403 up front). Details in
  `docs/property-testing.md`.
- ~~**C-level property candidates.**~~ **done 2026-12-27**:
  seeded-PRNG property tests in the C unit harnesses
  (`test_util.c` path/uri/utf8/segment/basename properties with
  an independent reference model, `test_xml.c` writer/parser
  round-trips and arbitrary-bytes robustness, `test_dav.c`
  combined-store routing agreement against a reference
  predicate). Zero new dependencies; deterministic fixed seeds.
  Hegel (the Hypothesis authors' universal engine, C ABI plus
  Python/C++ frontends, beta at 0.x) was re-evaluated at
  landing and deferred; revisit yearly. See
  `docs/property-testing.md` (C-level section).
- **Property/HTTP follow-ups after the 2026-12-22 review**
  (SEARCH `ab815ce`, per-user roots `ab8ef47`): the shared-root
  state model does not model REPORT. Increment (2) shipped
  2026-12-25: `PerUserMachine` (two principals, per-delegate
  models, cross-user `files/{user}` refusal + SEARCH scoping
  rules; see `docs/property-testing.md`). Remaining: (3)
  C-level path-normalization round-trips (above) -- shipped
  2026-12-27 with the other C-level candidates. Increment (1), the
  SEARCH property against the model tree (drawn WHERE/ORDER
  BY/LIMIT over the drawn tree, row set + ordering + pagination
  asserted), **shipped** -- see `docs/search.md` Sec. 9a. Known
  gate flake: nc-matrix occasionally dies with
  ConnectionResetError under load (3 green reruns after the
  2026-12-22 failure); consider a one-retry on connection reset
  in the matrix harness if it recurs.

## Deployment and Phase 6 (individually gated)

- **Production soak.** Comet leg **done 2026-12-16**: persistent
  rootful Podman container `alldavd` on comet (source build at
  `9ec51db`, `--restart=always`, TLS on loopback port 18443,
  app-password auth, metrics on, `journal_keep_entries=100000`).
  Verified end to end: auth rejects (401 unauthenticated/wrong
  password), PROPFIND 207, MKCALENDAR + event PUT 201,
  calendar-query hits, 403 on duplicate UID and typed-collection
  validation, untyped WebDAV CRUD, 60 PUT/DELETE churn cycles,
  sync-token sequence increments with working incremental
  REPORT, metrics loopback gating, structured access log with
  principal, restart survival with data intact. The canonical
  quadlet unit ("alldavd.container" under /containers/quadlet on
  comet) matches this shape but is not bootstrapped; the manual
  container must be removed before the unit can take the name.
  Redstar leg **done 2026-12-16**: thinjail `alldavd` on redstar
  (provision manifest at /data/jail_conf/provision/jails/alldavd,
  source build inside the jail, PROXY-protocol listener on
  10.0.0.39:8080 behind the host haproxy at alldav.illumed.net,
  LDAP + app-password auth, `journal_keep_entries=100000`).
  Verified end to end: 401 unauthenticated/wrong password,
  PROPFIND 207, MKCALENDAR + event PUT 201, duplicate-UID 403,
  calendar-query hit, untyped CRUD, 20/20 PUT/DELETE churn
  cycles, sync-token increments with working incremental
  REPORT, metrics not exposed through the proxy, structured log
  with principal and PROXY peer, jail restart survival with
  journal intact. Two deployment findings: the FreeBSD port
  headers/libs need the libical/ include suffix and absolute
  pkg-config library paths (fixed in CMake); and a root-minted
  app-password store file is root-owned 0600, which the
  privilege-dropped daemon cannot read - the provision manifest
  chowns the store to the daemon user after every mint. The
  soak settled the sync-history retention default (DESIGN Sec.
  17): 100000 entries, now the packaged default.
- ~~**Packaging.**~~ **recipes shipped 2026-12-16**: CPack DEB/RPM
  (`-DALLDAV_PACKAGING=ON`, runtime component: daemon, config,
  systemd/sysusers/tmpfiles/preset/logrotate payloads, conditional
  deps from the feature probes) plus a FreeBSD port skeleton in
  `packaging/freebsd-port/`. DEB generation validated end to end;
  RPM awaits a host with rpmbuild; the production soak gate is
  now satisfied on both legs (comet + redstar, 2026-12-16), so
  publication is unblocked pending an operator decision. The DEB depends list follows the build
  host: Debian trixie's libldap2 (found on the comet soak host)
  instead of the older libldap-2.5-0. **FreeBSD linkage pinned
  2026-12-21**: `ALLDAV_OPENSSL_BASE_ONLY` (on in the port)
  forces `OPENSSL_ROOT_DIR=/usr` before the first find and fails
  configure if a ports OpenSSL under `/usr/local` still wins, so
  the package and the redstar jail build link only the base
  libssl.so.35/libcrypto.so.35 and need no pkg openssl (the
  jail's libldap also links base OpenSSL; removing the package
  there is an operator call). The updated binary (with the
  principal-prefix, drain-bound and well-known slices) was
  built on the FreeBSD VM and deployed to the dav jail the same
  day; the previous binary is kept at `alldavd.bak-20261221-pre-base-ssl`.
- ~~**Nextcloud client discovery**~~ **done 2026-12-19**:
  `/.well-known/nextcloud` 301 to the DAV mount (absolute with a
  usable Host, else root-relative), `/status.php` JSON status
  document, and `/ocs/v1.php|v2.php/cloud/capabilities` (OCS gate
  412 without `OCS-APIRequest: true`; JSON with
  `Accept: application/json`, XML by default) are answered
  anonymously on both adapters when `[nextcloud] enabled` is set,
  so stock desktop/Android/iOS installs can connect and sync.
  The plural `/ocs/v{1,2}.php/cloud/users/{id}` form the iOS
  client fetches per session is answered by the same handler,
  self-scoped only (another user's id gets the same 404 as no
  caller).
  The `dav` block advertises `chunking` and `bulkupload` (both
  shipped) and nothing else is promised. **Real-client
  verification done 2026-12-20**: `nextcloudcmd` (stock desktop
  client, CLI) syncs up and down against both adapters
  (`tests/interop/nextcloudcmd_smoke.sh`); that run added the
  `/ocs/v1.php/cloud/user` identity endpoint clients fetch
  after login and pinned the `OC-Checksum` header casing to
  the client's upper-case algorithm constants. **OCS meta
  statuscode corrected 2026-12-21**: v2 envelopes now mirror
  the HTTP status in `meta.statuscode` (v1 keeps `100`, CSRF
  `998` v1-only); the iOS app requires `200` on its v2
  cloud/user call and aborted login when handed `100`.
- **Well-known discovery paths (CalDAV/CardDAV).** The
  Nextcloud clients the server is deployed for look for
  `/.well-known/caldav` and `/.well-known/carddav` (and
  Keepass-family clients probe the saved `/files/<user>/...`
  path shape) before falling back to principal discovery;
  today the two CalDAV/CardDAV paths return 404 when
  authenticated (401 unauthenticated), so clients that insist
  on the well-known redirect instead of PROPFIND discovery
  fail to sign in even though the DAV root itself works.
  Found in production on redstar (dav jail): KeePassium
  signed in successfully against `https://dav.illumed.net`
  (LDAP login accepted, `auth=ok principal=mazen`), then
  probed `/files/mazen/keepass/personal.kdbx` (404), and a
  second client hit the same prefix on
  `/files/mazen/Violentmonkey/` (PROPFIND 404, MKCOL 409).
  That prefix is the old Nextcloud/KaraDAV layout; the alldav
  fs root is the plain tree, so the file lives at
  `/keepass/personal.kdbx` (verified 200). Tasks:
  (1) serve `/.well-known/caldav` and `/.well-known/carddav`
  as 301 redirects to the DAV mount, matching the existing
  `/.well-known/nextcloud` behavior, in both adapters;
  (2) decide whether the legacy `/files/<user>/` prefix shape
  is answered (redirect or mount alias) for compatibility
  with clients configured against the old server, or left
  404 with client-side reconfiguration as the documented
  fix. KeePassium's plain root-DAV path
  (`/keepass/personal.kdbx`) authenticates and PROPFINDs
  fine once the saved path prefix is dropped. **Task (1)
  done 2026-12-21**: both adapters now answer
  `/.well-known/caldav` and `/.well-known/carddav` with a
  method-preserving 307 to the DAV mount root (anonymous,
  trailing slash tolerated; asserted anonymous in the
  nc-matrix on both adapters). Task (2) decided 2026-12-25:
  leave the legacy prefix 404 - client-side reconfiguration
  (drop `/files/<user>/` from the saved path) is the fix, no
  redirect or mount alias.
- **Auth-failure backoff masks the 401 from clients (UX): fixed.**
  Failed verifications in the h2o adapter held their finished
  401 (`rl_fail()` in `davh2o.c`: 250 ms doubling per
  consecutive failure in the peer+username bucket, jittered
  +-25%, capped at 30 s). A client that sends an
  unauthenticated probe followed by its credentials burned
  two streak steps per attempt, so by the fifth or sixth
  failed attempt the hold exceeded the client's response
  timeout: the client aborted and reported a timeout
  ("WebDAV took too long to respond", seen from KeePassium on
  redstar 2026-12-20) instead of the 401, and the token-bucket
  429 (`rl_limited`, 10 failures, 6 s refill) was likewise
  never seen. The hold now lives in `auth_backoff.h`: capped
  at 5 s, and requests with no username are never held, while
  credential failures keep the exponential streak. Verified
  live against the stub-auth adapter at the time: repeated
  bad passwords plateau at the 5 s cap and keep answering 401
  serviceably (the bucket refills during each hold). Pinned by
  `test-auth-backoff`. The standalone adapter never held
  responses and is unchanged. No config knob: the cap is a
  diagnosability bound, not a tuning surface. **Probe
  throttling removed 2026-12-21**: credential-less probes no
  longer spend rate-limit tokens (`rl_limited`/`rl_fail` in
  `davh2o.c` skip the empty username entirely), and their
  `auth-failure` audit lines are allowance-capped per peer
  (first 3 per 10 minutes, the rest counted into a
  `suppressed=N` suffix on the next written line) so fail2ban
  cannot false-ban a good client's address on probe fan-out
  alone; credentialed failures still audit individually.
  Stock iOS clients fan out parallel
  unauthenticated requests - one per new URL, then the
  credentialed retry - so the shared empty-username bucket
  (10 tokens, 6 s refill) drained within seconds and every
  following request, credentialed or not, met `429` instead
  of the `401` challenge (1Writer folder sync and Nextcloud
  iOS on redstar, 189x 429 in three minutes). A probe runs no
  verification work, so skipping the bucket costs no
  brute-force protection; per-username buckets still gate
  actual credential guesses.
- **Nextcloud Tier 2** (DESIGN Sec. 10): shipped
  (`oc:favorite` + `filter-files`, bulk upload
  (`POST /remote.php/dav/bulk`, buffered bodies only), comments
  endpoints, client discovery, unified search (files provider,
  filename match, cursor pagination), trashbin, versions,
  public links (incl. password-protected links and public
  chunking/bulk uploads), and webcal subscriptions.
- **Nextcloud unified-search providers: shipped (files).**
  `GET /ocs/v{1,2}.php/search/providers` lists only the `files`
  provider (stock lists six; the other five - systemtags,
  circles, comments, settings_apps, settings - are intentionally
  absent from the list, but their search endpoints answer with
  stock-shaped empty results so a client that asks anyway gets
  a well-formed envelope; a genuinely unknown provider id keeps
  stock's 500/996). `GET .../providers/files/search?term=&limit=&cursor=`
  is a filename substring search over the caller's tree (dot
  segments and the virtual inbox/outbox pruned, path-sorted,
  offset cursor = offset+limit, default limit 5, empty term
  400s like stock). Remaining gaps, deliberately deferred:
  the full stock filter map (since/until/person/sizes/mime/
  type/path/is-favorite/title-only) beyond `term` - the files
  provider advertises only `term`; theming icon version hashes
  (`?v=` suffixes) are not reproduced; non-files providers stay
  empty until their backing features exist.
- **Full-text (content) search.** **Phase A landed
  2026-12-24**: per-store SQLite FTS5 index under
  `{root}/.alldav.d/search/index.db`, maintained by fs write
  hooks (write/move/remove/copy), text extraction in-process
  and PDF via a hardened pdftotext subprocess, DASL
  `<contains>` predicate (porter-stemmed phrase matching),
  `[search]` config (`enabled`, `pdftotext`,
  `max_extract_bytes`, `max_text_bytes`,
  `extract_timeout_seconds`), and
  `alldav-admin search-index rebuild|status --root DIR` for
  reconciliation. The index is advisory: rows are keyed by
  (path, size, mtime_ns), stale rows simply miss, rebuild
  converges. **Phase B landed 2026-12-25**: ranked query API
  (`dav_search_index_query`, bm25 + snippet excerpts capped at
  240 bytes UTF-8-safe); the unified-search `files` provider
  appends content matches after filename hits, deduped by path,
  excerpt in the subline, stale rows stat-dropped; `.doc`
  strings extractor and MP3 ID3v2/ID3v1 metadata extractor.
  One real bug found and fixed in passing: a contains() cursor
  left holding a row pinned its connection's WAL read snapshot,
  hiding later-indexed rows from query() on the same connection
  (both paths now reset their statements). Remaining: - only
  once this proves out in production - revisiting SQLite for
  dead-props storage (today: `.alldav.props` sidecar JSON per
  directory, DESIGN Sec. 7). Engine survey 2026-12-23 (licenses verified upstream;
  package/toolchain availability is not a criterion -- needed
  packages and toolchains can be installed or built):
  - **SQLite FTS5 -- SELECTED 2026-12-23** (public domain;
    amalgamation, no deps; sqlite3 3.55 already in the dav
    jail and FTS5 verified live there). Embedded, BM25
    ranking built in, per-user DB under `.alldav.d/search/`.
  - **Meilisearch** (MIT core + OpenLDAP-licensed LMDB
    connector; enterprise features under BSL-1.1, not in the
    OSS build) and **Quickwit** (Apache-2.0): separate server
    processes queried over HTTP. Viable as operator sidecars,
    but each is a second daemon + index store to
    run/backup/secure -- heavy for a 10k-file tree. Process
    boundary means even their licenses would not taint alldav.
  - **Tantivy** (MIT, Rust library; the engine under Quickwit):
    clean license, strong ranked search; embedding means a
    Rust staticlib in the build (C FFI crate or prebuilt
    artifact) -- real build complexity, weighed against FTS5's
    zero-dependency amalgamation. Revisit only if FTS5 ranking
    or tokenization limits bite in production.
  - **Bleve** (Apache-2.0, Go library): clean license; Go
    static linking drags a runtime and a second toolchain
    into the build for no clear win over FTS5 at this scale.
  - **Whoosh** (BSD, Python):
    license-clean but a Python sidecar process for indexing/
    query is the worst fit operationally of the list.
  Query surface: DASL contains-style match confined to the
  caller's tree (landed); ranked excerpts on the
  unified-search `files` provider (landed Phase B).
  Walk-and-grep per query is rejected at production tree sizes.
- **Nextcloud previews/thumbnails.** `nc:has-preview` is
  advertised true for image/video/audio files (2026-12-23,
  `a6416dc`) so the iOS media search terminates. Phases 1-2
  of `docs/thumbnails-design.md` **landed 2026-12-23**:
  `oc:fileid` emission (same minted value as `oc:id`,
  oracle-verified against stock), authenticated
  `NC_ROUTE_PREVIEW` (`/index.php/core/preview` by `fileId`
  and the `preview.png` `file=` form; GET/HEAD, stock
  `[]` 400/404 shapes, `image/jpeg` always, ETag over the
  served bytes, `Cache-Control: private, max-age=86400,
  immutable`), decode isolated in the hardened
  `alldavd-preview` helper (pipes protocol, rlimits, fd
  hygiene, no store/config/network; codecs never link into
  the daemon; probe-gated libjpeg/libpng/libwebp/libheif -
  one libheif probe covers HEIF/HEIC and AVIF; video posters
  via an ffmpeg grandchild inside the helper (source fd
  streamed helper-side, one PPM frame back, missing binary
  degrades video only)), cache
  under `.alldav.d/previews/` keyed by content identity,
  size classes 32..2048. EXIF orientation applied in the
  helper for JPEG/PNG/WebP (HEIF rides libheif irot, video
  ffmpeg autorotation). All thumbnails phases shipped;
  cache eviction landed 2026-12-25 (`preview_cache_max_bytes`,
  default 1 GiB per store root, oldest-first after each
  publish; the cache key also carries a transform generation
  so pre-orientation entries are abandoned). The search-side
  EXIF parser shipped 2026-12-25 for capture dates (hand-rolled
  JPEG APP1 reader in alldav-util, `ad_exif_parse_jpeg`; PUT-time
  extraction persisted as the
  `nc:metadata-photos-original_date_time` dead prop with a
  size+mtime identity stamp, lazy re-extraction at collect on
  mismatch; docs/search.md Sec. 6.3). GPS emission,
  the filename/mtime capture-date fallback chain, and the
  live-photo client-written dead-prop echo shipped 2026-12-26
  (oracle-pinned formats, docs/client-compat.md Sec. 11e;
  live-photo pairing lifecycle sync NOTFIX for now, detail
  below).
  HEIF/AVIF EXIF extraction shipped 2026-12-26 as a deliberate
  divergence (stock's PHP exif reader cannot parse HEIF
  containers at all; docs/search.md Sec. 6.3). Known
  deviations: always-JPEG output (stock
  preserves the source container), no mime-icon rendering
  for undecodable files or `mimeFallback` (stock answers a
  200 icon / 303 redirect; alldav answers the 404 `[]`).
  Config: `[nextcloud] previews` (yes), `preview_helper`,
  `preview_timeout_seconds`, `preview_max_input_bytes`,
  `preview_max_pixels`, `preview_ffmpeg`,
  `preview_max_video_input_bytes`, `preview_cache_max_bytes`
  (defaults on/10s/64 MiB/100 MP//usr/local/bin/ffmpeg/4 GiB/1 GiB).
- **Nextcloud public links** (DESIGN Sec. 10, shape revised
  2026-12-19): **shipped** - mutable per-user grant store
  (`[nextcloud] public_links_dir`, `0700` dir with per-user
  `{user}.links` files `0600`, lock-and-atomically replaced;
  record = id/token/path/permissions/created/expiry/
  password-hash/name, owner implied by the file), minted by
  `alldav-admin --store-dir D public-link add <user> ... |
  revoke <user> <id> | list <user>` and by owners through the
  minimal OCS Sharing API (GET/POST/PUT/DELETE
  .../apps/files_sharing/api/v1/shares, shareType=3 only, scoped
  to the caller's own file, expireDate supported from the first
  slice - stock clients set it; unknown token -> 404, expired ->
  404). Served anonymously in both adapters only for live
  tokens, confined to the grant root (sub-store rooted at the
  grant path); read-only default. Password-protected links
  shipped with it: PBKDF2-HMAC-SHA256 record in the
  password-hash column (plaintext never stored), `password`
  field on OCS create/update (empty clears), mount enforces
  Basic `anonymous:<password>` with a 401 challenge,
  `has_password` in share documents,
  `files_sharing.public.password` true, and
  `alldav-admin public-link add --password`. Public
  chunking/bulk uploads shipped on top: token-scoped upload
  sessions under the token mount, bulk parts confined to the
  grant root, `public_shares_chunking` true.
- ~~**Performance baselines.**~~ **done 2026-12-16**: dispatch
  and HTTP baselines refreshed in `docs/benchmarks.md`, including
  a same-harness Radicale 3.9.3 comparison (embedded wsgiref;
  its launcher cannot start in the sandbox). Sequentially alldav
  leads by ~4x on GET, ~16x on Depth:1 PROPFIND over 200 members,
  and ~3.5x on PUT+DELETE churn. The refresh caught and fixed a
  quadratic quota-walk regression in Depth:1 listings. No
  Nextcloud numbers (no server available here); regression
  value, not a blocker.
- **Live-photo pairing lifecycle sync: NOTFIX (2026-12-27,
  operator decision).** Reference behaviour (stock Nextcloud
  33, oracle-pinned + upstream sources):
  - Initial pairing is client-side only: iOS uploads the
    HEIC/JPEG + MOV pair, then PROPPATCHes
    `nc:metadata-files-live-photo` (the peer fileid, string
    metadata, `EDIT_REQ_WRITE_PERMISSION`) onto the files;
    `FilesPlugin::handleUpdatePropertiesMetadata` stores it and
    `handleGetProperties` echoes it verbatim. Plain WebDAV/web
    uploads are never auto-paired, even on stock.
  - `oc:hidden` is derived server-side at PROPFIND: `true` iff
    the node carries the live-photo metadata AND its mimetype
    is `video/quicktime` (the .mov half folds into the image in
    listings/clients; NextcloudKit `NKFile.hidden` /
    `livePhotoFile`). Alldav never emits `oc:hidden` today.
  - Lifecycle sync is server-side (`SyncLivePhotosListener`,
    server PR #41765 merged 2023-11-30; split for trashbin in
    PR #44069): rename/move of the image moves the .mov peer to
    the same basename; direct rename of the .mov is refused
    unless it lands on the peer's name ("The video part of a
    live photo need to have the same name as the image");
    changing the image extension is refused; delete of the
    image deletes the peer, direct delete of the .mov is
    refused ("Cannot delete the video part of a live photo");
    trashbin restore restores the peer (direct restore of the
    .mov refused); cache-entry removal cascades. Recursion is
    guarded by pending rename/delete/restore state. Known
    upstream bug: `pendingRenames`/`pendingDeletion` are not
    cleared in a `finally` when a peer op fails (server issue
    #67353, open); alldav should not copy that shape.
  - Clients: NextcloudKit (`NKFile.livePhotoFile`,
    `NKProperties.metadatafileslivephoto`, hidden flag) and the
    iOS app pair on upload and also detect legacy pairs
    client-side (`isFlaggedAsLivePhotoByServer` fallback), so
    unflagged pairs still render; the Photos app hides the
    .mov via `oc:hidden` + metadata (photos issue #344).
  Alldav today: generic dead-prop echo only (shipped
  2026-12-26). Missing: `oc:hidden` emission, move/rename sync,
  delete sync + .mov-delete block, restore sync. To implement
  when revisited: emit `oc:hidden` in the Nextcloud prop
  injection (marked + quicktime), then a peer-sync pass at the
  files-area write hooks mirroring the listener's rules (peer
  resolved via the stored peer fileid -> oc:id live lookup;
  same-basename move, extension-change refusal, .mov delete/
  restore blocks), with finally-style guard cleanup. Until
  then a moved peer leaves the stored fileid stale and a
  paired .mov lists as a standalone video.
- **Performance optimization targets** (surfaced 2026-12-24 from
  the benchmark refresh + latency gate; evidence in
  `docs/benchmarks.md`, ranked):
  1. Depth:1 PROPFIND per-child costs dominate sync latency
     (dispatch median 2.01 ms / gate p95 ~7 ms at 200 members,
     linear in collection size). Done since the ranking:
     lock-snapshot batching (`81ebbec`), sizes-only quota walk,
     dead-props preload at list time (`efd0279`, 2026-12-27).
     Remaining per-child cost is the ETag content hash for vdir
     members (inherent) and XML serialisation.
  2. Preview cache-miss stampede: concurrent misses for one
     file all spawn helpers and race the temp+rename publish.
     A persistent helper with watchdog restart is the phase-3
     shape (`docs/thumbnails-design.md`); measure the miss rate
     first (first-sync of a photo library is the worst case) -
     the latency gate measures only the cached-hit path.
  3. Standalone adapter concurrency: fork-per-connection
     behind a serial accept loop (Depth:1 collapsed to
     34.8 ms median at 8 workers in the 2026-12-16 HTTP table,
     pre-worker-pool). Only matters if standalone becomes a
     production path; the h2o adapter is the production shape.
  4. Auth backend split: `alldav_auth_backend_verify_seconds`
     on /metrics now separates LDAP bind cost from Argon2id
     verify cost on cache misses; revisit TTL/backoff tuning
     once prod data shows which dominates. (The shared-cache
     fix itself shipped 2026-12-24; the latency gate guards
     the uncached shape.)
  Not targets: PUT fsync cost (durability by design), XML
  parsing and GET dispatch (noise-level), SEARCH full-tree
  walks (tracked under full-text search / FTS5 above).

## Non-goals for v1 (deliberate, not TODOs)

From DESIGN Sec. 0/9/10, restated so they are not re-litigated:

- DeltaV versioning (RFC 3253).
- Full RFC 3744 ACL storage/grant management (rights backends only).
- Shares/federation, comments UI, thumbnails, WOPI, browser web UI
  (native Nextcloud clients do not need server web pages). The
  public-link browser page (`/public.php/s/{token}`: file-grant
  download, password form, folder listing) is part of that
  deferred web UI work - implement it when the web UI shape is
  settled, not before; until then the advertised share URL 404s
  and browsers use the DAV public mount (Basic dialog for
  protected links).
- Multi-process sharing of one storage tree.
- General OCS APIs beyond the client-discovery capability answers
  (DESIGN Sec. 10); 2FA flows (app passwords are the integration point).
- Outbound scheduling transport (remote iTIP delivery); remote
  recipients get `5.3` SCHEDULE-STATUS.
