# Packaging and man pages

Packaging for the production daemon (DESIGN Sec. 12). `alldavd` with
its INI config, TLS/HTTP2/HTTP3 listeners, privilege drop and
systemd notify support exists; the systemd and FreeBSD units below are
deployment examples to adapt, installed as documentation under
`share/doc/alldav/examples/`.

## Man pages

Markdown sources live in `man/` and are the source of truth:

| Page | Binary |
|---|---|
| `alldavd-standalone(1)` | loopback HTTP/1.1 test adapter |
| `alldavd(1)` | production daemon (INI config, TLS/HTTP2/HTTP3, auth) |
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
`packaging/freebsd/alldavd` are example units for the daemon,
written against the DESIGN Sec. 12 hardening list
(NoNewPrivileges, ProtectSystem=strict with StateDirectory,
PrivateTmp, restricted SystemCallFilter; rc.d equivalent with an
install-created pidfile directory). They are installed under
`share/doc/alldav/examples/` as documentation and are never
enabled automatically.

Adapt `ExecStart`/command to your config path. The units assume
the daemon is run with a config file (`alldavd /etc/alldav/alldavd.ini`);
the test adapters (`alldavd-h2o`, `alldavd-standalone`) are not meant
to be run under them.

## Gaps carried forward

- No package recipes (deb/rpm/FreeBSD port); examples only.
- `systemd-analyze verify` has been run on a systemd host (comet,
  2026-12-15) against the unit as installed from source; it passes
  apart from the expected missing installed binary path before
  `cmake --install`. Re-run after install when the unit next changes.
  The rc.d script passes `sh -n` and shellcheck (with
  rc.subr-consumed-variable annotations).
