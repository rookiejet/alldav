# Dependencies

## Vendored (deps/, git-ignored - fetch manually when updating pins)

| Dep | Source | Pin | Notes |
|---|---|---|---|
| h2o | `deps/h2o` (full clone incl. picotls/quicly in-tree) | `52a347613224200d184b8272815bc5fa8cdd5878` (2.3.0-DEV, lib 0.16.0) | Built via `add_subdirectory(deps/h2o)` with `-DALLDAV_USE_H2O=ON`; evloop flavour (`H2O_USE_LIBUV=0`), mruby/brotli/zstd off. |
| litmus | `deps/litmus` (+ `neon/` submodule) | `58c1c68e8419aebe477fd8a156ff2b6703295133` (0.18) | Configured `--with-neon=/usr` against system neon; suites `basic/http/copymove/props/locks/lockbomb/largefile/protected` built. Runs over loopback TCP; note the sandbox blocks `socketpair()`, which matters for tools that need it (see benchmarks.md Radicale note). |

Fetch (from a normal shell):
```
git clone --recurse-submodules https://github.com/h2o/h2o deps/h2o
git clone --recurse-submodules https://github.com/notroj/litmus deps/litmus
```

## Host packages (Void x86_64, verified present)

gcc 14.2.1, clang 23.1.4, cmake 4.5.1, pkg-config 0.29.2, autoconf/aclocal 1.16.5,
OpenSSL 3.5.10, zlib 1.4 (pkg-config), libuv 1.52.1 (present; evloop chosen instead),
libical 3.0.20 (+ headers), expat 2.11.0 (present; own strict XML parser used, see DESIGN s13),
OpenLDAP headers + libldap.so.2 + ldapsearch (no slapd server package; the LDAP auth backend is tested against a minimal BER fixture (`tests/fuzz/ldap_fixture.py`) via ctest `ldap`),
neon 0.37.1 (system package, `/usr/bin/neon-config`).

## litmus runbook

Run from the agent WSL shell (loopback sockets OK; outbound HTTPS works once a CA bundle is provided - this distro ships no /etc/ssl/certs/ca-certificates.crt, so set SSL_CERT_FILE to a downloaded bundle for pip/curl).
raw sockets unavailable - no suite needs them):

```
cmake -S . -B build -DCMAKE_C_COMPILER=clang -DALLDAV_USE_H2O=ON && cmake --build build -j4
export no_proxy=127.0.0.1,localhost; unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY
TESTROOT=$PWD/deps/litmus ./build/litmus_run.sh ./build/alldavd-h2o 18766 h2o basic http copymove props
TESTROOT=$PWD/deps/litmus ./build/litmus_run.sh ./build/alldavd-standalone 18765 standalone basic http copymove props
```

Notes:

- The `litmus` driver is a shell wrapper: suite names come from `$TESTS`
  (space-separated), and suite binaries are found under `$TESTROOT`
  (default `/usr/local/libexec/litmus`, which we do not install into).
- `build/litmus_run.sh` wipes the server root before **every** suite:
  suites leave `/litmus` behind, and a second suite against the same root
  fails MKCOL with 405.
- Servers must be started and killed inside a single shell invocation in
  sandboxed runners; the standalone adapter forks per connection and
  exits on SIGTERM (poll-driven accept loop).

Verified baseline (2026-12-14, both adapters identical): `basic` 16/16,
`http` 4/4, `copymove` 13/13, `props` 33/33, `locks` 40/40 - 100%, zero
warnings.  `lockbomb` passes on both adapters but is slow (~270-295s for
800k lock/unlock ops; the journal flock serialises cross-process ops).
PROPFIND Depth:infinity refusal is intentional (403, documented in
DESIGN s6).

## caldav-server-tester runbook (phase 2)

Vendored/venv tooling under `build/` (git-ignored):
`build/tester-venv` holds python-caldav 3.7.0 + icalendar/vobject and a
`caldav-server-tester` install from `deps/caldav-server-tester`.  Run
against the standalone adapter in vdir mode with the env Basic stub:

```
rm -rf build/vdir-tester && mkdir -p build/vdir-tester
ALLDAV_UID=alice ALLDAV_BASIC_USER=alice ALLDAV_BASIC_PASS=secret \
  setsid ./build/alldavd-standalone build/vdir-tester 18765 /dav >build/vdir-tester-server.log 2>&1 &
sleep 0.8
CALDAV_SERVER_TESTER_LIMIT_OBJECTS=8 \
  build/tester-venv/bin/caldav-server-tester \
  --caldav-url http://127.0.0.1:18765/dav \
  --caldav-username alice --caldav-password secret >build/tester-run.log 2>&1
kill %1 2>/dev/null; sleep 0.4; kill -9 %1 2>/dev/null
```

Run 4 result (2026-12-14): only 5 profile deviations, of which 3 are
"better than profile" (server supports `search.*.comp-type-optional`
and `save-load.icalendar.olson-tzid` at `full` where the default
profile expects less).  The remaining two are understood:

- `scheduling`: `full` - RFC 6638 local scheduling is implemented
  (inbox/outbox, Sec. 5 VFREEBUSY, Sec. 4 inbox processing, schedule-tag,
  `schedule-calendar-transp`, implicit local PUT/DELETE) and the store
  advertises `calendar-auto-schedule`. The cross-user sub-features
  (`scheduling.auto-schedule`, `scheduling.freebusy-query`,
  `scheduling.mailbox.inbox-delivery`, `scheduling.schedule-tag.stable-partstat`)
  grade `unknown` in this single-principal profile.
- `freebusy-query`: graded `broken` by a python-caldav 3.7.0 client bug:
  `Calendar.freebusy_request` feeds the raw multistatus XML to its
  iCalendar parser instead of extracting `<C:calendar-data>`
  (`collection.py` `FreeBusy(self, response.raw)`), so any conformant
  RFC 4791 Sec. 7.10 response fails its parse.  Verified correct on the
  wire with a hand-built probe.

`url.encode-at.literal.principal` grades `unknown` (our principal URL
contains no '@'; nothing to probe).  `get-current-user-principal.has-calendar`
grades `?`/False when the make/delete check runs before any calendar
exists for the user - environmental, not a defect.

Probes kept under `build/`: `caldav_probe.py`, `report_probe.py`,
`putval_probe.py`, `freebusy_probe.py`, `displayname_probe.py`,
`recur_probe.py`, `list_probe.py`, `debug_probe.py`, `parse_probe.py`.

The tester venv also carries `hypothesis==6.177.1` (pinned; the
`property` gate stage's framing pilot imports it - see
`docs/property-testing.md`). The stage derives deterministically
from a fixed seed with the example database disabled, so a
hypothesis patch bump that changes draws changes gate cases;
bump the pin deliberately and re-run the stage when doing so.
On a host without the venv (or without hypothesis installed
there) the stage reports SKIP; the seeded randomized phase of
the `framing` stage covers the same oracle without the
dependency.

## Nextcloud Tier 1 (phase 4)

`libnextcloud` (src/nextcloud/nextcloud.c) is enabled in both test
adapters with `ALLDAV_NEXTCLOUD=1` (optional `ALLDAV_NC_USER=<uid>`
restricts the files/{user} and uploads/{user} segments). It is a
mount-scoped wrapper: requests under `/remote.php/dav/` are translated
to the configured store; everything else falls through to ordinary DAV
dispatch unchanged.

- `files/{user}/...` -> store root; `uploads/{user}/{id}/...` -> a
  dedicated store rooted at `<root>/.alldav.d/uploads`, so chunk
  sessions never appear in file listings.
- `oc:` live properties on PROPFIND (Depth 0/1, named-prop selection):
  `oc:id` (persisted per node as a dead property - MOVE carries it,
  COPY regenerates it), `oc:size`, `oc:etag`, `oc:permissions`,
  `oc:checksums`, `oc:quota` (unlimited: free/total `-3`) on the user
  root.
- Headers: `X-OC-MTime`/`X-OC-CTime` accepted on PUT and on the
  chunking MOVE (`accepted` echo), `OC-Checksum` verified and stored
  (MD5/SHA1/SHA256/SHA3-256/Adler32 via OpenSSL libcrypto; mismatch
  -> 400 and the file is removed), `X-Hash: all|md5|sha1|sha256`
  answered with `X-Hash-*`, `X-NC-WebDAV-AutoMkcol: 1` parent
  creation, `OC-Total-Length` parsed (507 only with a configured
  quota; none is configured yet).
- Chunking v2: `MKCOL uploads/{user}/{id}` (Destination required),
  numeric chunk PUTs 1-10000, assembly by ordered, contiguity-checked
  concatenation on `MOVE .../.file` to a files Destination; the
  session is removed after a successful assembly.

App-password storage (Argon2id) has since landed with the auth library
(`src/auth/app_password.c`, `alldav-admin app-password ...`); see
`docs/configuration.md` Sec. "App passwords" for configuration.

Unit coverage: `tests/unit/test_nextcloud.c` (ctest `nextcloud`).

