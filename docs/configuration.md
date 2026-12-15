# Configuration

`alldavd` is configured by a strict INI file (DESIGN Sec. 12).
Radicale-style sections; unknown sections or keys are fatal so a
typo cannot silently weaken security. Validate before deploying:

    alldavd -t /etc/alldav/alldavd.ini

A worked example ships in `examples/alldavd.ini`.

## Semantics

- `[storage] root` is required. `[storage] uid` switches from the
  plain filesystem tree to the Radicale-compatible vdir store
  for that principal.
- Booleans are `yes`/`no` (also `true`/`false`, `1`/`0`).
  Integers are range-checked (`[server] port` 1-65535,
  `[limits] max_body_bytes` 1024-1GiB).
- Duplicate keys are fatal. Keys before any section are fatal.
- Inline comments are not supported: `#` inside a value is data.
  Full-line comments start with `#` or `;`.

## Secrets

Password material is only ever read from `*_file` secret keys
(`[auth_ldap] bind_password_file`): the file must exist, be
regular, and have mode 0600 or 0400; contents are trimmed of
trailing newlines, held in memory, and never logged. There are
no inline password keys to typo into world-readable config
files. `[tls] private_key_file` is a path, not a secret load:
when TLS is enabled the loader stats it and requires mode 0600
or 0400, and the TLS stack reads it at listener setup.

## Listeners: plain HTTP, TLS, PROXY protocol

`[server] proxy_protocol = yes` makes the listener expect a
PROXY protocol header (v1 text or v2 binary) on every
connection before TLS or HTTP; connections without a valid
header are closed. Use it when a load balancer or TLS
terminator in front of alldavd forwards the original client
address this way.

`[tls] enabled = yes` serves HTTPS (TLS 1.2+, HTTP/1.1) using
`certificate_file` and `private_key_file`. HTTP/2 is not yet
negotiated (ALPN offers `http/1.1` only).

A plaintext bind to a non-loopback `[server] host` is refused
at startup unless TLS is enabled or `proxy_protocol` is on -
expose the daemon over TLS, or bind loopback behind a
terminating proxy.

## Logging, metrics, SIGHUP

One structured access-log line per request:

    2026-12-14T20:30:00Z peer=127.0.0.1 method=GET path=/note.txt status=200 bytes=5 auth=ok principal=alice

Fields: timestamp (UTC), effective peer (the PROXY-supplied
source address when `proxy_protocol` is on, else the TCP peer),
method, path, status, response bytes (Content-Length basis),
auth outcome (`ok`/`fail`/`none`), and principal - the
authenticated username, present only on success. Passwords,
bodies, and failed-auth usernames are never logged; values are
sanitised so a crafted path or username cannot forge lines.
`[log] level` gates the access log (`info`/`debug` emit it,
`warn`/`error` suppress it); `[log] file` sinks it to a file
instead of stderr (append; an unwritable path refuses startup).

`[log] metrics = yes` enables `GET /metrics` (Prometheus text:
requests by status class, response bytes, auth outcomes,
uptime). It is served only when the effective peer is loopback;
anyone else gets the normal dispatch result - with PROXY
protocol, a remote client address correctly fails the gate.

SIGHUP reloads the `[log]` settings (level, file, metrics
toggle), `[limits] max_body_bytes`, and `[rights]` (including
re-reading the rights file) live on the serving thread; a
config that fails validation, a rights file that will not
parse, or a log file that will not open keeps the running
settings.

## Rights (authorisation)

`[rights] type` enforces per-principal access after successful
authentication (DESIGN Sec. 11.2, Radicale-compatible):

- `owner_only` (default): a principal can read and write only
  their own tree. The owning principal is the `[storage] uid`
  in vdir mode, else the first path segment (`/{uid}/...` in fs
  mode; Nextcloud `files/{user}` routes likewise). Root `/` and
  the `principals`/`.well-known` collections stay readable by
  any authenticated principal for discovery.
- `owner_write`: any authenticated principal may read anything;
  writes stay owner-only.
- `authenticated`: any authenticated principal may read and
  write everything.
- `file`: explicit grants from `[rights] file`, one per line as
  `user:collection:perms` (`#` comments allowed). `collection`
  is a store-path prefix; `perms` carries `r` and/or `w`; user
  `*` matches any authenticated principal. The first matching
  line decides; no match denies. (Radicale's INI rights format
  is not accepted - this line format is the DESIGN Sec. 11.2
  subset.)

Write methods (PUT, DELETE, MKCOL, MKCALENDAR, PROPPATCH,
POST, LOCK, MOVE/COPY destinations) require write rights;
MOVE checks source and destination, COPY checks destination
for write and source for read. Denials are 403.

Enforcement needs a principal, so it only bites when an auth
backend is configured (app passwords today; LDAP later). With
no auth backend the daemon serves open, rights included - that
mode is for loopback testing, and the plaintext non-loopback
refusal still applies.

## Request body limit

`[limits] max_body_bytes` (default 16 MiB) caps request bodies:
anything larger is rejected with 413 before dispatch, and the
attempt is access-logged and counted like any other request.
The cap is enforced in the adapter after h2o's protocol-layer
entity limit (set one byte higher so oversize attempts reach
the handler and get logged; memory stays bounded by cap+1).
CalDAV member resources keep their own tighter core cap
(10 MiB). The cap also bounds chunked uploads.

## Auth rate limiting

Failed-authentication throttling (DESIGN Sec. 11.1): a token
bucket per (effective peer, attempted username) - `peer` is the
PROXY-supplied source address when `proxy_protocol` is on.
`[limits] auth_max_failures` is the bucket capacity (default
10); one token refills every `[limits] auth_refill_seconds`
(default 6). A failed verification spends a token; a successful
one refills the bucket. With no token left, further attempts
from that key are short-circuited with 429 and `Retry-After`
*before* any password verification - which also caps Argon2
CPU burn from app-password guessing. Every failure also writes
a fail2ban-friendly line to the log sink at any log level:

    auth-failure 2026-12-14T21:05:00Z peer=203.0.113.7 user=alice

Attempts for unknown usernames consume their own bucket (keyed
by the attempted name), so enumeration is throttled too.
Buckets live in memory (1024 entries, LRU eviction) and die
with the process. Both knobs are SIGHUP-reloadable; existing
buckets keep their token counts. Response-delay exponential
backoff (as opposed to the `Retry-After` signal) needs deferred
handler responses and is not yet implemented.

## Privilege drop

`[server] user` / `[server] group` drop privileges after bind,
TLS load, and log open (DESIGN Sec. 12): supplementary groups
and gid first (`initgroups` for named users), uid last, with the
resulting ids verified. Any failure - unknown user/group,
refused setuid/setgid - refuses startup rather than serving
with the wrong privileges. Values may be names or numeric ids
(numeric suits containers without a passwd database; the
supplementary-group expansion is skipped when no passwd entry
exists). With neither key set the daemon keeps the invoking
user's privileges, which is also how the shipped systemd unit
relies on its sandbox instead. Note the drop also governs
SIGHUP reloads: the config and any new log file must be
accessible to the dropped-to user.

## App passwords

With libargon2 present at build time, `[auth_app_password]`
enables per-device credentials verified by the daemon (Argon2id
t=3, m=64MiB, p=4; hashes only, 0600 store):

    [auth_app_password]
    enabled = yes
    store_dir = /var/lib/alldav/app-passwords

Issue and revoke credentials with `alldav-admin` (see
alldav-admin(1)). Verification order in the daemon: app-password
store first, then the test-adapter Basic stub when
ALLDAV_BASIC_USER is set. Unknown users and wrong passwords are
indistinguishable (401; unknown users still pay one Argon2
verification against a dummy hash).

Without libargon2 at build time the library and admin tool are
not built; enabling app passwords in config then fails at serve
start with a clear error instead of being silently ignored.

