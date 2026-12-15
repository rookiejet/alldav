# Packaging and man pages

Phase 5 packaging slice (DESIGN Sec. 12). The production daemon
(`alldavd` with INI config, TLS listeners, privilege drop) is a
later-phase deliverable; what exists today is the test-adapter pair
plus written-ahead deployment examples.

## Man pages

Markdown sources live in `man/` and are the source of truth:

| Page | Binary |
|---|---|
| `alldavd-standalone(1)` | loopback HTTP/1.1 test adapter |
| `alldavd(1)` | daemon entry point (config-validated, loopback HTTP slice 1) |
| `alldavd-h2o(1)` | libh2o test adapter |

Build with lowdown when available (`-DALLDAV_BUILD_MAN=ON`, the
default): CMake renders roff via `lowdown -t man` and installs to
`man1`. Without lowdown the build warns and skips; the markdown
sources are still readable as documentation.

Validation status (2026-12-15): both pages render with lowdown
3.2.1 and pass `mandoc -T lint` and `groff -man -z` cleanly. Two
lowdown quirks are handled by `cmake/man-postprocess.awk` in the
build: lowdown emits no `.TH` header for `-t man`, so the script
prepends one; and it puts a redundant `.LP` after each `.SH`,
which the script drops. If lowdown is upgraded, re-run the lint
before assuming the post-processing is still needed.

## Service examples

`packaging/systemd/alldavd.service` and
`packaging/freebsd/alldavd` are example units for the future
daemon, written against the DESIGN Sec. 12 hardening list
(NoNewPrivileges, ProtectSystem=strict with StateDirectory,
PrivateTmp, restricted SystemCallFilter; rc.d equivalent with an
install-created pidfile directory). They are installed under
`share/doc/alldav/examples/` as documentation and are never
enabled automatically.

Both files state their ahead-of-daemon status in their headers
(the daemon binary and config parser now exist in slice-1 form;
TLS/workers/auth do not). Do not deploy them against the test adapters without adjusting
ExecStart/command and understanding that the adapters bind
loopback only and speak plain HTTP.

## Gaps carried forward

- `alldavd` slice 1 exists (strict INI config via libdavconfig,
  `-t` validation, loopback plain-HTTP serving via libdavh2o) but
  has no TLS listeners, worker pools, privilege drop, or auth;
  the service units below remain ahead of those phases. No
  `alldav-admin` CLI yet.
- No package recipes (deb/rpm/FreeBSD port); examples only.
- `systemd-analyze verify` has not been run (no systemd on the
  Void build host). The unit follows the documented keys only;
  verify on a systemd host before shipping it as more than an
  example. The rc.d script passes `sh -n` and shellcheck (with
  rc.subr-consumed-variable annotations).
