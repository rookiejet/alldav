% ALDAVD-H2O(1) alldav | User Commands

# NAME

alldavd-h2o - libh2o adapter for the alldav DAV engine (test server)

# SYNOPSIS

**alldavd-h2o** *root-dir* *port* [*mount-prefix*]

# DESCRIPTION

**alldavd-h2o** serves libdavcore through the vendored libh2o
(evloop flavour) on 127.0.0.1 only. Like
**alldavd-standalone**(1) it is a loopback test adapter: plain HTTP,
no TLS yet, and dispatch runs synchronously in the h2o event loop.
It exists to prove the h2o integration path and to give litmus and
the benchmarking harness a second, independent adapter to measure.

Response plans are streamed back through h2o generators;
large GETs use the plan file descriptor with pread. Plain PUT
bodies stream to a spool file under the store root; other
request bodies keep h2o's buffered path. This adapter must not
be treated as the production server.

The DAV method and feature set is identical to the standalone
adapter because both dispatch into the same libdavcore engine.

# ARGUMENTS

*root-dir*
: Directory holding the served tree, created if missing. With
  **ALLDAV_UID** set, the Radicale-compatible vdir store for that
  principal is served from here instead (see ENVIRONMENT).

*port*
: TCP port number to bind on 127.0.0.1, from 1 to 65535.

*mount-prefix*
: Optional public URL prefix used for href generation. Defaults to
  the root.

# ENVIRONMENT

ALLDAV_UID
: Serve the vdir (CalDAV/CardDAV) store for this principal instead
  of the plain filesystem tree.

ALLDAV_BASIC_USER, ALLDAV_BASIC_PASS
: Test-only Basic-auth stub, same semantics as in
  **alldavd-standalone**(1): when the user variable is set, requests
  without matching credentials get 401.

ALLDAV_NEXTCLOUD
: When `1` (and built with libnextcloud), enable the Nextcloud
  Tier-1 mount under `/remote.php/dav/`; see **alldavd-standalone**(1).

ALLDAV_NC_USER
: Restrict the Nextcloud files/uploads user segment to this user
  when set.

ALLDAV_MAX_BODY
: Request-body cap in bytes. Unset or `0` means the 16 MiB
  default; values above the adapter ceiling (LONG_MAX-1) are
  clamped, and malformed values refuse startup.

# BUILD NOTE

This binary is only built when CMake is configured with
`-DALLDAV_USE_H2O=ON` and a vendored h2o checkout exists under
`deps/h2o`. See `docs/deps.md` in the source tree for the pinned
revision and fetch instructions.

# EXIT STATUS

0
: Clean shutdown (event loop exit).

1
: The store could not be opened, or listener creation failed.

2
: Usage error (wrong arguments or invalid port).

# SEE ALSO

**alldavd-standalone**(1), DESIGN.md Sec. 12 (configuration and
deployment) in the alldav source tree.
