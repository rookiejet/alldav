% ALLDAVD(1) alldav | User Commands

# NAME

alldavd - alldav DAV server daemon (CalDAV, CardDAV, WebDAV)

# SYNOPSIS

**alldavd** [*config-file*]

**alldavd** **-t** *config-file*

# DESCRIPTION

**alldavd** is the production entry point for the alldav DAV
server. It serves WebDAV, CalDAV, and CardDAV from a filesystem
store (plain files) or a Radicale-compatible vdir store, through
the libh2o adapter (libdavh2o).

Behaviour is controlled entirely by an INI configuration file
(see `docs/configuration.md` in the source tree); a worked example
is installed as `examples/alldavd.ini`. Validation is strict:
unknown sections or keys are fatal, because a typo must never
silently weaken security. Run with **-t** to validate a config
file and print a summary without serving.

Listeners support plain HTTP, TLS via `[tls]` (TLS 1.2+), and
PROXY protocol v1/v2 via `[server]
proxy_protocol`. A plaintext bind to a non-loopback host is
refused unless TLS or PROXY protocol is enabled. `[server]
user`/`group` drop privileges after bind (any failure refuses
startup). SIGHUP reloads the `[log]` settings (level, file,
`/metrics` toggle), `[limits]` (body cap and auth rate limit),
and `[rights]` (including the rights file's grants) live; an
invalid reloaded config is refused and the running settings
stay. SIGTERM/SIGINT drain gracefully (in-flight requests
finish; `[limits] shutdown_timeout`, default 10s, bounds the
wait) and the daemon notifies systemd (`READY=1`/`STOPPING=1`
over `$NOTIFY_SOCKET` when set) for `Type=notify` units.
HTTP/2 is negotiated by ALPN on TLS listeners (and
auto-detected cleartext otherwise). `[tls] http3 = yes`
additionally serves HTTP/3 (QUIC) on the same port over UDP
with the `[tls]` certificate (requires `[tls] enabled`);
connection migration across client addresses is supported
(packets forward between loop threads); QUIC keys rotate on
SIGHUP reload. `[server] workers` (0 =
online CPUs) runs that many loop threads, each with its own
h2o context on a SO_REUSEPORT listener. Requests are
deep-copied to a bounded job queue (`[server]
job_queue_capacity`, default 256) where `[server] job_workers`
threads (default: same as `workers`; `-1` disables) run
authentication and dispatch off the loop threads; a full queue
answers 503 with `Retry-After: 1` instead of blocking.
`[auth_ldap]` verifies against a directory over ldaps:// or
StartTLS; the principal is the directory's uid attribute.
Plaintext `ldap://` needs the explicit
`[auth_ldap] allow_plaintext = yes` opt-in (loopback/container
directories), and LDAP on a plaintext listener is refused at
startup unless the listener is loopback with that same opt-in.
Request bodies over `[limits] max_body_bytes` are rejected
with 413 before dispatch; writes past `[limits] quota_bytes`
(per owner, 0 = unlimited) fail with 507; `[rights]` denies unauthorised
principals with 403 (owner_only default; see
**CONFIGURATION**). Repeated auth failures from one peer and
username are throttled with 429 and logged as `auth-failure`
lines for fail2ban-style tooling. Credential-less probes are
never throttled, and their audit lines are capped at 3 per
peer per 10 minutes (further probes fold into a
`suppressed=N` suffix on the next written line), so normal
client probe fan-out cannot trip a fail2ban ban.

The structured access log (see `[log]` in **CONFIGURATION**)
emits one line per request: timestamp, effective peer (the
PROXY source address when `proxy_protocol` is on), method,
path, status, response bytes, auth outcome, and - on successful
authentication only - the principal. Passwords and bodies are
never logged.

# OPTIONS

**-t**
: Config-test mode: load and validate *config-file*, print a
  summary of the effective settings, and exit without serving or
  touching the storage tree.

# CONFIGURATION

Sections: `[server]`, `[tls]`, `[auth_ldap]`,
`[auth_app_password]`, `[rights]`, `[storage]`, `[dav]`,
`[nextcloud]`, `[limits]`, `[log]`. Key points:

- `[storage] root` is required. Setting `[storage] uid` selects
  the vdir store for that principal instead of the plain fs tree.
- Secrets use `*_file` keys only (`private_key_file`,
  `bind_password_file`, ...). The file must be a regular file
  with mode 0600 or 0400; contents are read at startup and never
  logged.
- `[rights] type` is one of `owner_only` (default),
  `owner_write`, `authenticated`, or `file`.
- `[nextcloud] enabled = yes` turns on the `/remote.php/dav`
  Tier-1 mount (files + chunking v2); `user` optionally restricts
  the user segment. `public_links_dir` (a directory outside the
  storage tree) enables public links: the per-user grant storeed
  under it, the `shareType=3` OCS surface at
  `/ocs/v{1,2}.php/apps/files_sharing/api/v1/shares`, and the
  anonymous `/public.php/dav/files/{token}` mount, confined to
  each grant's root. `activity = yes` (default) records
  file/comment/share events to the per-user activity stream and
  serves the OCS activity API v2; `activity = no` disables
  recording and reads together (routes answer 404 and the
  activity capability block is omitted; existing stream files
  are left in place). `previews = yes` (default) serves
  `/index.php/core/preview` thumbnails decoded by the
  `alldavd-preview` helper (sibling of the daemon binary, or
  `preview_helper`); `preview_timeout_seconds` (10),
  `preview_max_input_bytes` (64 MiB), and `preview_max_pixels`
  (100 MP) bound the work; `preview_cache_max_bytes` (1 GiB)
  bounds the on-disk preview cache per store root, evicting
  oldest entries first (0 = unbounded).

# ENVIRONMENT

ALLDAV_BASIC_USER, ALLDAV_BASIC_PASS
: Test-only Basic-auth stub inherited from the adapters. When
  the user variable is set, requests must present matching
  credentials (checked after LDAP and app passwords when those
  are configured). Do not expose this stub beyond loopback
  testing.

ALLDAV_WORKERS
: Test-adapter loop-thread count (alldavd-h2o only).

ALLDAV_LDAP_CACERT
: Path to a CA file pinning the LDAP server certificate
  (ldaps/StartTLS). Unset uses the system default store.

# EXIT STATUS

0
: Config test passed, or clean shutdown.

1
: Config invalid, store could not be opened, refused
  plaintext non-loopback bind, TLS setup failure, or listener
  failure.

2
: Usage error.

# FILES

`/etc/alldav/alldavd.ini`
: Conventional config path used by the example systemd unit.

# SEE ALSO

**alldavd-h2o**(1), **alldavd-standalone**(1),
`docs/configuration.md`, DESIGN.md Sec. 11-12 (authentication
and configuration) in the alldav source tree.
