% ALDAVD-STANDALONE(1) alldav | User Commands

# NAME

alldavd-standalone - minimal HTTP/1.1 test adapter for the alldav DAV engine

# SYNOPSIS

**alldavd-standalone** *root-dir* *port* [*mount-prefix*]

# DESCRIPTION

**alldavd-standalone** is a loopback-only test and development server
for libdavcore. It listens on 127.0.0.1 only, speaks plain HTTP/1.1
without TLS, and forks one child process per connection. It exists so
that litmus, curl, and the CalDAV server tester can exercise the DAV
engine; production serving must use the h2o adapter
(**alldavd-h2o**(1)) and, eventually, the production daemon.

The server handles the full DAV method set provided by the core:
OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND,
PROPPATCH, MKCALENDAR, REPORT, LOCK, and UNLOCK, including conditional
requests, byte ranges, dead properties, RFC 4918 locking, CalDAV and
CardDAV REPORTs, and sync tokens when the backing store supports them.

Connections are persistent (HTTP/1.1 default) and pipelining-safe.
Request bodies are buffered in memory up to a fixed limit; see
LIMITS below.

# ARGUMENTS

*root-dir*
: Directory holding the served tree. It is created if missing. When
  **ALLDAV_UID** is set, the layout switches to the Radicale-compatible
  vdir store rooted here (see ENVIRONMENT).

*port*
: TCP port number to bind on 127.0.0.1, from 1 to 65535.

*mount-prefix*
: Optional public URL prefix for href generation, for example
  `/dav` when the test harness mounts the store there. Request paths
  below the prefix are mapped onto store paths. Defaults to the root.

# ENVIRONMENT

ALLDAV_UID
: When set and non-empty, serve the vdir (CalDAV/CardDAV) store for
  this principal from *root-dir* instead of the plain filesystem
  tree. The store root becomes
  *root-dir*/collection-root/*uid*.

ALLDAV_BASIC_USER, ALLDAV_BASIC_PASS
: Test-only Basic authentication stub. When **ALLDAV_BASIC_USER** is
  set, every request must carry matching HTTP Basic credentials or
  the server answers 401 with a `WWW-Authenticate` challenge. This is
  not real authentication and must never be exposed beyond loopback
  testing.

ALLDAV_NEXTCLOUD
: When set to exactly `1` (and the binary was built with libnextcloud),
  requests under `/remote.php/dav/` are handled by the Nextcloud
  Tier-1 compatibility layer: `files/{user}/...` maps to the store
  root and `uploads/{user}/{id}/...` to the chunking-v2 assembly
  area, with oc: properties, checksum handling, and AutoMkcol
  support. All other paths use ordinary DAV dispatch.

ALLDAV_NC_USER
: Optional user restriction for the Nextcloud mount: only
  `files/{user}` and `uploads/{user}` segments naming this user are
  accepted. Unset means any user segment is accepted.

ALLDAV_NC_PREVIEWS
: Preview generation toggle for `/index.php/core/preview`:
  enabled unless exactly `0`. Decodes run in the
  `alldavd-preview` helper (sibling binary, or
  ALLDAV_NC_PREVIEW_HELPER); without a usable helper previews
  answer 404 while the rest of the mount is unaffected.

ALLDAV_NC_PREVIEW_HELPER
: Path to the `alldavd-preview` helper executable. Unset
  resolves the sibling of this binary.

# SIGNALS

SIGINT, SIGTERM
: Stop accepting new connections and exit after the current poll
  timeout. Forked connection children are not signalled by the
  parent; test harnesses should terminate the whole process group.

# EXIT STATUS

0
: Clean shutdown after SIGINT or SIGTERM.

1
: The store could not be opened, or socket, bind, or listen failed.

2
: Usage error (wrong arguments or invalid port).

# LIMITS

Request bodies are buffered up to 16 MiB; larger requests are refused
with 413. PROPFIND Depth: infinity is refused with 403 by design.
Paths are limited to 4096 bytes after normalization. XML request
bodies are capped by the parser limits in libdavxml.

# SEE ALSO

**alldavd-h2o**(1), **litmus**(1), DESIGN.md Sec. 14 (testing gates)
in the alldav source tree.
