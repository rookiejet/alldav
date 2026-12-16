# Packaging and man pages

Packaging for the production daemon (DESIGN Sec. 12). `alldavd` with
its INI config, TLS/HTTP2/HTTP3 listeners, privilege drop and
systemd notify support exists, and packaged installs (DEB/RPM,
FreeBSD port skeleton) ship the service assets described below.
Examples-only installs from source remain available.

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

## Binary packages (DEB/RPM via CPack)

Opt-in at configure time; the default build and `cmake --install`
are unchanged:

    cmake -S . -B build-pack -DCMAKE_BUILD_TYPE=Release \
        -DALLDAV_USE_H2O=ON -DALLDAV_BUILD_TESTS=OFF \
        -DALLDAV_PACKAGING=ON \
        -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_INSTALL_SYSCONFDIR=/etc
    cmake --build build-pack -j
    (cd build-pack && cpack -G DEB)    # alldavd_<version>_<arch>.deb
    (cd build-pack && cpack -G RPM)    # needs rpmbuild on the host

The package contains the `runtime` install component only:
`alldavd` + `alldav-admin`, their man pages, the default config
(`/etc/alldav/alldavd.ini`), the systemd unit, sysusers/tmpfiles
provisioning, logrotate snippet and the preset file. Libraries,
headers and the CMake package config are the `dev` component and
install separately via a plain `cmake --install`. The test
adapters (`alldavd-h2o`, `alldavd-standalone`) are dev payload too.

Package dependencies follow the feature probes at configure time
(libical, libldap, libargon2, OpenSSL only when those backends
were built in), so a reduced build produces a reduced package.
Distribution renames are probed too: Debian trixie calls the
LDAP runtime package `libldap2` (library libldap.so.2) where
older releases ship `libldap-2.5-0`, and the DEB Depends entry
follows the build host (confirmed on the comet soak host,
Debian trixie).

Status (2026-12-16): the DEB generator path is validated end to
end (payload listing, control metadata, postinst presence). The
RPM generator needs `rpmbuild`, which the development sandbox
does not provide; its metadata follows the same variables but
first generation must be confirmed on an RPM host. Neither
package is published yet - production readiness (the soak in
TODO.md) gates publication.

Install behaviour:

- The service is **disabled by default** (preset file). The
  packaged config binds loopback and the daemon refuses
  non-loopback plaintext binds, so an installed-but-unconfigured
  daemon cannot expose credentials.
- DEB `postinst` and RPM `%post` provision the `alldav` system
  user (sysusers.d) and the state/log directories (tmpfiles.d);
  both are guarded no-ops on non-systemd systems.
- Configure, then validate, then enable:

      $EDITOR /etc/alldav/alldavd.ini
      alldavd -t /etc/alldav/alldavd.ini
      systemctl enable --now alldavd

## FreeBSD port

`packaging/freebsd-port/` carries the port skeleton (Makefile,
pkg-descr, pkg-plist); the rc.d script itself lives in
`packaging/freebsd/alldavd` and is installed by the port (and as a
documentation example by source installs). Generate `distinfo`
at release time from the sha256/size of the release tarball (see
`packaging/freebsd-port/distinfo.sample`), then build with the
usual ports machinery (`make`, `make install` in the port dir).
The skeleton is not yet submitted to the ports tree.

## Service examples

`packaging/systemd/alldavd.service.in` is the installable unit
template (configured paths substituted at build time);
`packaging/freebsd/alldavd` is the rc.d equivalent. Source
installs also place copies under
`share/doc/alldav/examples/` as documentation; they are never
enabled automatically.

Adapt `ExecStart`/command to your config path when installing by
hand. The units assume the daemon is run with a config file
(`alldavd /etc/alldav/alldavd.ini`); the test adapters
(`alldavd-h2o`, `alldavd-standalone`) are not meant to run under
them.

## Gaps carried forward

- RPM generation unconfirmed until run on a host with `rpmbuild`.
- No published packages or ports-tree submission yet; that waits
  on the production soak (TODO.md).
- `systemd-analyze verify` has been run on a systemd host (comet,
  2026-12-15) against the unit as installed from source; it passes
  apart from the expected missing installed binary path before
  `cmake --install`. Re-run after install when the unit next
  changes. The rc.d script passes `sh -n` and shellcheck (with
  rc.subr-consumed-variable annotations).
