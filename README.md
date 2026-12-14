# alldav

A CalDAV / CardDAV / WebDAV server in C, built on `libh2o` (picotls or another
h2o-supported TLS backend), with a Radicale-compatible vdir backend, LDAP
authentication and Nextcloud-compatible DAV extensions.

See [DESIGN.md](DESIGN.md) for the full architecture, protocol scope
(Radicale for CalDAV/CardDAV semantics, KaraDAV for the WebDAV feature
checklist, Nextcloud clients for the `oc:` extension contract), and the
testing plan (litmus, caldav-server-tester, fuzzing, static analysis).

Status: design + phase 0/1 scaffold. `liballdav-util`, `libdavxml` and
`libvdir` are implemented with unit tests and fuzz harnesses. The h2o adapter,
LDAP backend, CalDAV/CardDAV/report engines and the daemon are in later
phases of the roadmap in DESIGN.md Sec. 16.

## Build

Requires CMake ≥ 3.20 and a C17 compiler. No third-party libraries are needed
for the current scaffold (threads only); h2o/libical/ldap dependencies are
probed and added per phase.

```sh
cmake -S . -B build
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Options: `-DALLDAV_SANITIZE=ON` (ASan+UBSan), `-DALLDAV_WERROR=ON`,
`-DALLDAV_BUILD_FUZZ=ON` (Clang libFuzzer harnesses).
