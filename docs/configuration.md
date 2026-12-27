# Configuration

`alldavd` is configured by a strict INI file (DESIGN Sec. 12).
Radicale-style sections; unknown sections or keys are fatal so a
typo cannot silently weaken security. Validate before deploying:

    alldavd -t /etc/alldav/alldavd.ini

A worked example ships in `examples/alldavd.ini`.

## Semantics

- `[storage] root` is required. `[storage] uid` switches from the
  plain filesystem tree to the Radicale-compatible vdir store
  for that principal. `[storage] vdir_root` instead selects the
  combined fs+vdir store (production multi-principal mode):
  plain files serve from the fs tree at `[storage] root`, and
  each vdir principal under `vdir_root` serves CalDAV/CardDAV
  at `/principals/{uid}/...`. The principal URL prefix is
  `[storage] principal_prefix` (default `/principals`; set it
  empty for the bare legacy `/{uid}` shape). Under the prefix
  the vdir store always wins, so fs top-level names stay
  usable even when a principal shares the name; the bare
  `/{uid}` and `/principals/users/{uid}` spellings remain
  aliases only where the fs tree has no entry at that path.
  Creating fs entries under the prefix is refused, so nothing
  can be planted in the reserved namespace to be shadowed
  when a principal is provisioned there. `uid` and `vdir_root`
  are mutually exclusive.
- `[storage] per_user_files` (default `yes`) serves plain files
  from a per-principal tree: the authenticated principal selects
  `{files_root}/{uid}/...` (identity, never the URL; no uid
  appears in file URLs), auto-provisioned on first use. The
  parent is `[storage] files_root` when set, else `[storage]
  root`. Each delegate is opened as its own store, so its
  `openat` walk is confined beneath that user's root, and its
  sidecar state (`.alldav.d` spool/locks/trashbin/versions/
  uploads) is per-user. A principal whose name is not a valid
  directory segment gets 403. Per-user mode requires an auth
  backend and is incompatible with `[storage] uid`; both are
  refused at load. Set `per_user_files = no` for the shared
  root (single fs tree, first-segment ownership). `files_root`
  without `per_user_files = yes` is refused. CalDAV/CardDAV
  principal paths and Nextcloud alias routes stay on the
  combined/vdir store either way; cross-user file sharing
  (including recipient access to another user's tree via
  Nextcloud shares) is not supported in per-user mode.
  Migration from shared root: move `/{uid}/...` subtrees under
  the parent and restart; clients see their tree at unchanged
  URLs, except a deployment whose files sat at shared-root
  `/...` (no uid folder) sees an empty tree until moved.
- Booleans are `yes`/`no` (also `true`/`false`, `1`/`0`).
  Integers are range-checked (`[server] port` 1-65535,
  `[limits] max_body_bytes` 1024 to 16 TiB).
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

`[tls] enabled = yes` serves HTTPS (TLS 1.2+) using
`certificate_file` and `private_key_file`, negotiating HTTP/2
or HTTP/1.1 by ALPN (`h2` preferred). `[tls] http3 = yes`
additionally serves HTTP/3 (QUIC, TLS 1.3) on the same port
over UDP, using the same certificate and key, advertised via
an `Alt-Svc: h3=":port"` response header and with stateless
session resumption (7-day tickets). HTTP/3 requires TLS
enabled. Each loop thread owns one UDP socket
(SO_REUSEPORT); packets for a connection are forwarded
between loop threads over socketpairs, so client address
migration works within the process. QUIC key material
rotates on SIGHUP reload (two generations stay decryptable).
Plaintext listeners also
accept HTTP/2 cleartext (prior-knowledge and upgrade) via h2o's
auto-detection. One handler serves all three shapes: PUT
request bodies stream to a spool file chunk by chunk (the loop
thread pulls exactly one fragment at a time, so slow storage
backpressures the client and no full-body copy sits in RAM),
while other methods' bodies are buffered whole for the core's
parsers. Dispatch itself runs on the job-worker pool (see
"Worker threads" below), so a slow stream no longer serialises
its loop thread. Uploads stay bounded by
`[limits] max_body_bytes`.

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
Above the access log, `warn` adds leveled diagnostic lines for
job-queue-full rejections, auth rate-limit hits and per-thread
LDAP open failures, and `debug` additionally logs auth-backend-
unavailable outcomes and login-flow lookup misses (the lines
that explain a bare 404/503 in the access log). Credentials,
tokens and bodies are never logged at any level. The
standalone test adapter has no leveled logging (startup lines
only).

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
settings. (`[server] workers`, `[server] job_workers`,
`[server] job_queue_capacity`, and `[auth_ldap]` need a
restart.)

SIGTERM/SIGINT shut the daemon down gracefully: listeners stop
accepting, in-flight requests on existing connections finish,
queued jobs run to completion, and the process exits once
everything drains or after `[limits] shutdown_timeout`
seconds (default 10). Under systemd (`Type=notify`) the daemon
sends `READY=1` once accepting and `STOPPING=1` when the drain
begins.

`[limits] quota_bytes` (default 0 = unlimited) caps storage per
owner: the top-level segment under the store root for shared
fs stores, the whole store for single-owner stores (vdir
delegates and per-user files delegates). PUT,
COPY, cross-owner MOVE and Nextcloud chunked assembly that
would exceed the quota fail with 507 before any bytes are
written (overwrites credit the replaced bytes; same-owner MOVE
is free). PROPFIND reports `quota-used-bytes` and
`quota-available-bytes` against the same root, and
`oc:quota` carries real free/total when a quota is set.
SIGHUP-reloadable with the rest of `[limits]`.

## Worker threads

`[server] workers = N` runs N loop threads (default 0 = number
of online CPUs, clamped 1-64), each with its own h2o context and
`SO_REUSEPORT` listener on the same bind (DESIGN Sec. 4
threading). Loop threads only do protocol work and cheap
classification: they never block on credential verification or
dispatch.

Instead, each request is deep-copied (method, path, headers,
body) into an owned job on a bounded hand-off queue, and a pool
of job workers runs authentication, rights checks, and
dispatch, then posts the finished response plan back to the
owning loop thread, which installs and streams it. A client
that disconnects mid-dispatch has its result discarded by a
pool-clear cancellation latch; the loop thread never touches a
dead request.

- `[server] job_workers = N` sizes the job pool (default 0 =
  same as `workers`; `-1` disables the hand-off and executes
  inline on the loop thread, the pre-handoff behaviour). Each
  job worker keeps its own LDAP connection and cache.
- `[server] job_queue_capacity = N` bounds queued-plus-
  executing jobs (default 256). When the bound is reached, new
  requests get an immediate `503` with `Retry-After: 1` instead
  of blocking a loop thread or growing memory without bound;
  no rate-limit token is spent (verification never ran).

Shared state (access log, rate-limit buckets, rights grants,
counters) is mutex/atomic guarded. `/metrics` exposes
`alldav_jobs_total{result="done"|"rejected"}` and the
`alldav_jobs_pending` gauge. The body-limit reload caveat
applies with multiple workers too: see below.

## Rights (authorisation)

`[rights] type` enforces per-principal access after successful
authentication (DESIGN Sec. 11.2, Radicale-compatible):

- `owner_only` (default): a principal can read and write only
  their own tree. The owning principal is the `[storage] uid`
  in vdir mode; in per-user files mode the whole delegate tree
  belongs to the authenticated principal by construction; under
  the combined canonical prefix it is the uid segment
  (`/principals/{uid}/...`); else the first path segment
  (`/{uid}/...` in shared fs mode; Nextcloud `files/{user}`
  routes likewise). Root `/` and the
  `principals`/`.well-known` collections stay readable by any
  authenticated principal for discovery.
- `owner_write`: any authenticated principal may read anything;
  writes stay owner-only. (In per-user mode reads are still
  confined to the caller's delegate: there is no route to
  another user's tree.)
- `authenticated`: any authenticated principal may read and
  write everything in the shared store. (In per-user mode this
  no longer implies cross-user file access: delegates remain
  disjoint.)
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
backend is configured (LDAP and app passwords). With
no auth backend the daemon serves open, rights included - that
mode is for loopback testing, and the plaintext non-loopback
refusal still applies.

## Request body limit

`[limits] max_body_bytes` (default 16 MiB) caps request bodies:
anything larger is rejected with 413 before dispatch, and the
attempt is access-logged and counted like any other request.
The maximum is 16 TiB (17592186044416 bytes): the largest
single-file size ext4 supports with 4 KiB blocks, and a policy
ceiling rather than a promise - the effective limit is the
minimum of this value, the filesystem limit, available space,
and quota. Internally the cap is still carried in a signed
long with h2o's protocol-layer bound at cap+1. Plain
filesystem PUTs stream to a spool file under the store root
(`.alldav.d/spool`, falling back to TMPDIR), so the effective
upload ceiling on that path is the store filesystem. The
startup protocol bound is cap+1, so oversize attempts reach
the adapter and get logged; memory stays bounded by cap+1.

That ceiling is not reachable on every path. Non-PUT bodies
and CalDAV/CardDAV/Nextcloud routes are buffered whole in
memory before dispatch, XML request bodies are capped at
4 MiB (`AD_XML_MAX_INPUT`), CalDAV/CardDAV member resources
at 10 MiB, in-memory store reads at 64 MiB, and vdir member
writes assemble the spool in memory. The cap also bounds
chunked uploads. On SIGHUP reload the adapter cap updates
live, but h2o's protocol-layer bound stays at its startup
value (it is read by every worker thread; mutating it would
race) - raising the limit beyond the startup value therefore
needs a restart to take full effect.

## Nextcloud activity journal

`[nextcloud] activity` (default `yes`) controls the per-user
activity stream behind the OCS activity API v2: file, comment,
and share events are journaled to
`{store-root}/.alldav.d/activity/{user}.ndjson` (plus a
`{user}.meta` count/bytes sidecar) and served with the stock
filters, criteria, and preview elements. Streams are capped at
100k rows (the writer keeps the newest half past the cap).
Set `activity = no` to disable journaling and reads together:
writes record nothing, the activity routes answer 404, and the
capabilities document omits the activity block (existing stream
files are left in place). Standalone/test adapters read
`ALLDAV_NC_ACTIVITY=0` for the same switch.

## Full-text search index

`[search]` configures the per-store SQLite FTS5 content index
behind DASL `<contains>` (docs/search.md Sec. 11):

- `enabled` (default true): maintain the index at write time
  and answer contains queries. With no libsqlite3 in the
  build the feature compiles out entirely.
- `pdftotext` (default: probed at `/usr/local/bin/pdftotext`,
  `/usr/bin/pdftotext`, `/usr/sbin/pdftotext`): path of the
  poppler tool used to extract PDF text, run under rlimits
  with a kill timeout. Hosts without it simply index no PDFs.
- `max_extract_bytes` (default 16777216): files larger than
  this are not indexed (PDFs exempt - only their extracted
  text is produced).
- `max_text_bytes` (default 1048576): cap on extracted text
  stored per file.
- `extract_timeout_seconds` (default 10): kill timeout for
  the pdftotext subprocess.

The index lives at `{root}/.alldav.d/search/index.db` and is
an advisory cache: `alldav-admin search-index rebuild --root
DIR` reconciles it after out-of-band changes, and
`alldav-admin search-index status --root DIR` reports its
size.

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
Requests that present no credentials at all are not throttled
and spend no token: they run no verification, so the worker
answers the plain `401` challenge (no hold). Their audit
lines are allowance-capped per peer - the first 3 per
10 minutes are written, further probes are counted and the
next written line carries a `suppressed=N` suffix - so
fail2ban-style tooling cannot act on probe fan-out alone;
credentialed failures still audit individually. Stock
clients fan out parallel unauthenticated probes - one per
new URL, then the retry with credentials - and charging
those probes to a shared bucket turned the credentialed
retries into `429`s.
Buckets live in memory (1024 entries, LRU eviction) and die
with the process. Both knobs are SIGHUP-reloadable; existing
buckets keep their token counts. On top of the bucket, every
failed verification holds its 401 for an exponentially
increasing delay (250 ms doubling per consecutive failure,
capped at 30 s, jittered +-25%; a success resets the streak).
The hold runs on the loop thread's timer with the response
already computed, so job workers stay free and a client that
disconnects cancels the wait immediately.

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
alldav-admin(1)). Verification order in the daemon: LDAP first
(when configured), then the app-password store, then the
test-adapter Basic stub when ALLDAV_BASIC_USER is set. Unknown
users and wrong passwords are indistinguishable (401; unknown
users still pay one Argon2 verification against a dummy hash).

## LDAP authentication

With libldap present at build time, `[auth_ldap]` verifies
Basic credentials against a directory (DESIGN Sec. 11.1):

    [auth_ldap]
    uri = ldaps://ldap.example.com
    base_dn = dc=example,dc=com
    bind_dn = cn=alldav,ou=services,dc=example,dc=com
    bind_password_file = /etc/alldav/ldap-bind.secret
    user_filter = (|(uid={user})(mail={user}))
    use_start_tls = yes

Flow: service-bind (or anonymous search when no `bind_dn`) ->
subtree search with `user_filter` (`{user}` is RFC 4515-escaped;
every occurrence is substituted) -> simple-bind as the found DN
with the supplied password. The principal is the entry's `uid`
attribute, never the raw login name, so mail logins canonicalise
to the uid. Unknown users pay a dummy bind to roughly match
bad-password timing; both answer the same 401. An empty password
is denied without binding (anonymous-bind semantics). Directory
failures answer 503 - after app-password/stub fallthrough, so an
app-password-only user still gets in during an outage - and
never drain the auth rate-limit bucket.

Transport rules are strict by default: `ldaps://`, or
`ldap://` with `use_start_tls = yes`. Plaintext `ldap://`
(no StartTLS) is refused at config load unless the operator
explicitly opts in with `allow_plaintext = yes` - intended for
single-host/container directories reachable only over loopback
or a private container network, where user passwords and the
service-bind secret cross an unencrypted hop that never leaves
the host. LDAP on a plaintext *listener* (no `[tls]`, no PROXY
protocol terminator) is likewise refused at serve time,
because Basic credentials cross this listener too - with one
exception: a loopback listener combined with
`allow_plaintext = yes` serves without TLS. Pin the directory CA with
the `ALLDAV_LDAP_CACERT` environment variable (path to a CA
file); otherwise the system default store is used. Referrals
are never followed; network/op timeouts are 3s/5s. Positive
results are cached for 60s keyed by HMAC-SHA256 under a
per-process random key, so a directory blip does not log out
active DAV clients (and cached successes keep working through
an outage until expiry).

Verification runs on the job-worker pool, so a slow directory
stalls only the queued jobs (up to the op timeout), never the
loop threads. `[auth_ldap]` changes need a restart (SIGHUP
reload covers `[log]`, `[limits]`, `[rights]`).

The daemon adapter adds a shared positive-auth cache in front
of the whole credential composition (LDAP, app passwords, and
the test stub): successful verifications are remembered for
60s keyed by HMAC-SHA256(user, password) under a per-process
random key, shared across all worker threads. DAV clients
authenticate on every request; without the shared cache each
request would pay full backend verification (a directory
round-trip, or an Argon2id verify plus a store-file rewrite
for app passwords), which measured at roughly 0.8s per request
against a slow directory. A password change or app-password
revocation takes effect within the 60s TTL. Failures are never
cached.

Without libargon2 at build time the library and admin tool are
not built; enabling app passwords in config then fails at serve
start with a clear error instead of being silently ignored.

