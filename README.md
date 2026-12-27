# alldav

A CalDAV / CardDAV / WebDAV server in C, built on `libh2o` (picotls or another
h2o-supported TLS backend), with a Radicale-compatible vdir backend, LDAP
authentication and Nextcloud-compatible DAV extensions.

See [DESIGN.md](DESIGN.md) for the full architecture, protocol scope
(Radicale for CalDAV/CardDAV semantics, KaraDAV for the WebDAV feature
checklist, Nextcloud clients for the `oc:` extension contract), and the
testing plan (litmus, caldav-server-tester, fuzzing, static analysis).

Status: Phases 0-4 complete (see DESIGN.md Sec. 16). All libraries
(`liballdav-util`, `libdavxml`, `libvdir`, `liblockdav`, `libadical`,
`libdavcore`, `libdavauth`, `libnextcloud`, `libdavh2o`, `libdavconfig`)
are implemented with unit tests; the h2o adapter serves HTTP/1.1, HTTP/2
and (opt-in) HTTP/3, LDAP/app-password auth, rights enforcement, worker
pools and graceful shutdown are in. litmus is 100% and
caldav-server-tester passes its full profile except the pinned
deviation set recorded in `docs/gates.md` and `TODO.md`. Quota
enforcement and journal pruning ship in. The optional Phase 6 items
are largely in: RFC 6638 scheduling (inbox/outbox with local iTIP
delivery) and webcal subscriptions are implemented; Nextcloud Tier 2
has shipped (favorites, filter-files, bulk upload, comments,
client discovery, trashbin, versions, public links, activity).

## Build

Requires CMake ≥ 3.20 and a C17 compiler. The core libraries need only
threads; the h2o adapter, libical, LDAP and Argon2 integrations are
probed at configure time and added per feature.

```sh
cmake -S . -B build -DALLDAV_USE_H2O=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
cmake --install build
```

Options: `-DALLDAV_SANITIZE=ON` (ASan+UBSan), `-DALLDAV_WERROR=ON`,
`-DALLDAV_BUILD_FUZZ=ON` (Clang libFuzzer harnesses).
