# Nextcloud previews/thumbnails -- design draft

Status: phases 1-5 implemented (2026-12-23/24). The
`NC_ROUTE_PREVIEW` route, the `alldavd-preview` helper with
probe-gated JPEG/PNG/WebP/HEIF+AVIF decode, EXIF orientation,
and ffmpeg video
posters, the on-disk cache, and the
`[nextcloud] preview*` config keys are live in both adapters;
unit, matrix, and stock-oracle coverage landed with them.
All drafted phases are in; remaining work is the Sec. 9/10
follow-ups (cache eviction, persistent helper) and the
search-side EXIF project (docs/search.md Sec. 6.3).
Target: unblank the iOS/Android media grid and the
Files thumbnails, which until now showed placeholder tiles.
`nc:has-preview` has been advertised since `a6416dc` (true for
image/video/audio files) so the iOS media search terminates;
this document covers actually serving the images the clients
ask for when they see that flag.

Implementation deviations from the draft below, recorded
oracle-side (tests/interop/nextcloud_oracle.py EXPECTED):
the helper always answers JPEG (stock preserves the source
container), requested sizes land in the 32..2048 size-class
box without a source-pixel cap (stock buckets at cached
sizes), and undecodable targets answer the stock 404 `[]`
instead of a mime-icon render or the `mimeFallback` 303
redirect.

## 1. What clients ask for

Observed contracts (NextcloudKit main, iOS 35.3.1.3 against the
redstar deployment, stock Nextcloud server behavior):

- iOS/Android (NextcloudKit `preview` in NextcloudKit+API.swift):
  `GET /index.php/core/preview?fileId={id}&x={w}&y={h}&a={crop}&mode={mode}&forceIcon={0}&mimeFallback={0}&etag={etag}`,
  standard account headers, `If-None-Match: "{etag}"` when the
  caller has one. Response must be 2xx (NK validates
  `200..<300`); a 304 answer to a conditional request is the
  cache-hit path. `fileId` is the file's `oc:fileid` prop value,
  which we do not emit yet (see Sec. 3).
- Desktop sync client: same `/index.php/core/preview` endpoint
  (with `file=` path form in older clients), plus
  `If-None-Match`. It tolerates 404 (falls back to icon).
- Web UI: `GET /index.php/core/preview.png?fileId=...&x=...`
  (the `.png` suffix form) and `/core/preview` API variants.
  Serving both spellings is cheap; do both.
- Video posters come through the same endpoint server-side
  (upstream extracts a frame with ffmpeg). Phase 2 here (Sec. 7).

Non-goal for v1: upstream also generates fixed size buckets
(32/256/1024 px) and caches mtime-keyed previews in a per-user
cache dir. We key our cache by content identity instead
(Sec. 4), which makes buckets unnecessary: any requested
`x`/`y` is served from cache or generated on demand.

## 2. Route and dispatch

New route `NC_ROUTE_PREVIEW` in the route enum
(`src/nextcloud/nextcloud.c`), matching
`{root}/index.php/core/preview` and `{root}/index.php/core/preview.png`
against the discovery root the way `/status.php` and the login
flow already match. Authenticated only: previews are per-user
objects, so the route must NOT join the anonymous discovery
bypass set (same rule as SEARCH, Sec. 5 of docs/search.md).
Unauthenticated requests get the adapters' normal 401
challenge; the handler itself never runs anonymously.

Store selection reuses the files-route resolution: the dispatch
store the adapters already selected post-auth (per-user delegate
in per-user mode, shared store otherwise). The handler never
derives a store from query parameters; `fileId` is resolved
inside the caller's own store only (Sec. 3), so cross-user
preview access is structurally impossible in per-user mode and
rights-checked in shared mode (Sec. 5).

## 3. fileId: emit it, resolve it

`oc:fileid` emission landed 2026-12-23 (oracle-verified
against stock 33.0.10; see docs/client-compat.md Sec. 11a):
`oc:id` is a persisted 8-digit numeric string minted by
`nc_ensure_id` and stored as a dead prop. NK decodes
`fileId` from `oc:fileid` as a string and echoes it back
verbatim in the preview URL, so the existing minted value can
serve as both:

- Inject `oc:fileid` with the same value as `oc:id` in
  `nc_inject_props` (nextcloud.c) -- **done**. One mint, two
  names, no new persistence. (Upstream keeps them distinct --
  `id` is the `oc:{instanceid}{fileid}` composite -- but no
  client requires the composite form; NK treats both as opaque
  strings, and the stock oracle's SEARCH rows carry both).
- Resolve `fileId -> path` inside the caller's store: walk the
  tree comparing each node's persisted `oc:id` dead prop. This
  is O(tree) on a cold cache miss; memoize id->path in a small
  per-request or per-store cache (the first preview batch warms
  it via the SEARCH/PROPFIND injection we already do, which
  mints ids for every visible node -- in practice most preview
  requests hit nodes whose ids were minted during listing).
  A persistent reverse index under `.alldav.d/` is the fallback
  if the walk proves too slow on the production tree
  (~10k media files; measure before building it).

## 4. Generation and cache

Pipeline per request (cache miss):

1. Resolve `fileId` to a store path (Sec. 3); stat it.
2. Open via `ops->open_read`; read up to a size cap
   (default 64 MiB -- phones shoot larger; cap is a config knob,
   Sec. 6) into memory. The parent does all filesystem and
   authorization work; the bytes then go to the decode helper
   (Sec. 5.1), which owns no store access at all.
3. The helper sniffs the real format from magic bytes (not the
   extension or stored content type -- clients lie; upstream
   does the same), decodes, applies EXIF orientation if cheap
   (JPEG APP1 parse is already on the table for capture-date
   metadata, docs/search.md Sec. 6.3; orientation-only parsing
   is the cheap subset), scales to fit `x`/`y` preserving
   aspect (cover-crop when `a=1`, upstream `mode` semantics),
   and encodes JPEG (quality ~85). It replies with the encoded
   bytes plus a one-line status; the parent validates the
   magic/dimensions before caching or serving (a compromised
   helper must not be able to poison the cache).
4. Store in cache, answer 200 with `Content-Type: image/jpeg`,
   `ETag` = source etag, `Cache-Control: private, max-age=...`
   (etag revalidation is what NK relies on; send both).

Cache layout: `{store_root}/.alldav.d/previews/{fileid}/{sizeclass}-{etaghash}.jpg`

Single-flight (measured 2026-12-24): concurrent misses for
the same entry coalesce on a per-fileid `flock`
(`.alldav.d/previews/{fileid}/.lock`): the first request
decodes under the lock, waiters re-check the cache after
acquiring and serve the winner's entry. Without this, 8
concurrent misses spawned 8 helpers (measured with a
counting wrapper). flock failure degrades to unlocked
decode, never to a failed request. The lock is per-fileid
(not per size class), so different sizes of one file
serialize their first decodes - acceptable, since hits are
lock-free once cached.
where etaghash is a hash of (mtime_ns, size) so an overwritten
file misses naturally without any invalidation hook. `.alldav.d`
is already hidden from DAV listings by the fs store. Cache is
best-effort: write failures degrade to serve-uncached, never to
error. A size-class bucket (the requested max dimension rounded
to a small set, e.g. 64/256/512/1024/2048) keeps the cache from
fragmenting per-request-size; clients ask for cell-size-derived
dimensions that vary with zoom/layout.

Concurrency: on a cache miss the request thread spawns the
helper (Sec. 5.1), writes the bytes, and reads the result with
a timeout; the cache makes this the rare path (grid scrolls hit
cache after first paint). Single-flight by cache path (open
temp + rename) so concurrent misses converge. Zip-bomb guard:
decoded pixel cap (e.g. 100 MP) and the input size cap above,
both config knobs, enforced in the helper as well as the parent.

## 5. Decoders: build-time probes, no new hard deps

Follow the libical pattern (ALLDAV_USE_ICAL, CMakeLists.txt):
each codec is an opt-in probe; missing libs degrade that format
to `has-preview=false`... except `nc:has-preview` is already
advertised true for image/video/audio. Resolution: keep
advertising true (the iOS search loop depends on it) and let
the endpoint 404 for formats we cannot decode -- placeholder
tiles, same as today, no regression. (Alternative: narrow
`has-preview` to decodable types once probes land; revisit when
video lands, Sec. 7.)

Candidate libraries (license is the criterion; packages and
toolchains can be installed or built as needed -- presence on
a given host at draft time is not a gate):

| format | library | license |
|---|---|---|
| JPEG | libjpeg-turbo (`turbojpeg.h`) | permissive (IJG/Zlib-style) |
| PNG | libpng | permissive (zlib-style) |
| WebP | libwebp/libwebpmux | BSD-3-Clause |
| HEIF/HEIC | libheif | LGPL-2.1-or-later |
| GIF | hand-rolled first frame, or libgif | -- |

Note on HEIF: libheif is LGPL, fine to link (dynamic or
static-with-relink-provisions); the codebase already links
LGPL libical probe-gated. FreeBSD caveat (same as libical):
ports headers/libs live under `/usr/local` with pkg-config
outside the default search path; configure needs the
include-suffix / absolute library path treatment libical got.
Base-system OpenSSL rules do not apply to image libs.
`ALLDAV_OPENSSL_BASE_ONLY` stays orthogonal.

Implementation note (phase 3, landed): one libheif probe
covers HEIF/HEIC (HEVC items) and AVIF (AV1 items) -- the
dispatch sniffs the ISOBMFF major brand, and which decoder
plugs in (aom/dav1d for AV1, x265/OpenH264 for HEVC) is the
port's linkage, not ours. The header location differs per
platform (`heif/heif.h` on Linux, `libheif/heif.h` on
FreeBSD) and the FreeBSD libheif.pc ships no Cflags, so the
probe falls back to the pc's includedir. Decode is
5-argument in libheif 1.23 (`colorspace` + `chroma`
parameters), sizes come from the decoded plane (never the
signalled ISPE size), and rows are stride-copied. Both
fixtures are embedded in the helper smoke test; builds
without libheif answer "unsupported" and the route 404s.

GIF: hand-rolled first-frame decoder landed 2026-12-24 in the
helper (bounded LZW reader, extensions skipped, interlace
handled; animated GIFs poster their first frame). Always
built - no probe, no new dependency.

TIFF/SVG/RAW: skip in v1 (no libs; SVG adds an XML-parsing
attack surface we do not want). `forceIcon=1` requests: upstream
returns a generic icon for non-previewable types; we answer
404, which clients tolerate the same way.

### 5.1 Decode sandbox: a helper process owns the codecs

Image/video decoders are the one place the daemon parses
fully attacker-controlled bytes with complex native code. A
decoder CVE must not become daemon compromise (the daemon
holds every user's files and the LDAP bind credential in
memory), so decoding runs in a separate helper process, never
in the daemon's address space:

- **Shape.** A second executable from the same build (working
  name `alldavd-preview`, installed next to `alldavd`) links
  the codec libraries from Sec. 5; the daemon itself does not.
  The daemon speaks a tiny request/response protocol over a
  `socketpair` created per cache miss: parent sends a fixed
  header (target box, pixel cap, input length) plus the file
  bytes; helper replies with a status byte plus the encoded
  JPEG (or an error code), then exits. One-shot per miss in
  v1 -- spawn cost is low single-digit ms and the cache
  amortizes it; a persistent helper with a watchdog restart
  is a phase-3 optimization only if profiling demands it.
- **Spawn safety.** The parent uses `posix_spawn` (safe from
  h2o worker threads; no fork-from-thread hazards, no locked
  malloc arenas inherited). The standalone adapter's
  fork-per-connection children are single-threaded contexts,
  so the same call works there unchanged. The parent treats
  EOF/crash/timeout uniformly as "no preview": 404, debug log,
  request proceeds. (Standalone sets `SIGCHLD=SIG_IGN`, which
  auto-reaps helpers; the protocol therefore keys on EOF, not
  `waitpid` status.)
- **Child hardening**, applied in the helper before any decode,
  portable core first: close every inherited fd except
  stdio and the socketpair; `setrlimit` on CPU time, address
  space, file size (no writes -- output returns over the pipe)
  and fds; drop to a configured unprivileged uid (a dedicated
  `alldav-preview` user when the operator creates one,
  otherwise the daemon's own dropped uid); `alarm()` as a
  backstop under the parent's timeout. Opportunistic OS
  layers where available, never required: FreeBSD Capsicum
  (`cap_enter()` after setup -- production already runs in a
  jail, so this is defense in depth, not the boundary);
  Linux seccomp allowlist (read/write/exit/mmap only).
  Network: the helper opens no sockets ever; in the jail and
  under Capsicum/seccomp that is enforceable, and by
  construction (no store access, no config read) there is
  nothing useful for it to reach even without kernel help.
- **Trust boundary.** The parent validates everything the
  helper returns (JPEG magic, coded dimensions within the
  requested box, size cap) before caching or serving, and
  enforces the input/pixel caps itself before spawn; helper
  limits are a second, independent enforcement. A fully
  compromised helper can at worst return wrong pixels for its
  own owner's files or burn its rlimits -- it cannot read the
  store, the config, other users' data, or persist anything
  (no writable path; cache writes happen parent-side).
- **Video follows the same shape.** Phase 4 frame extraction
  spawns ffmpeg *inside* the helper (same rlimits applied to
  the grandchild), so the library-vs-subprocess question from
  Sec. 9 collapses: the decoder is always a child process,
  just with one more level of nesting.

Implementation note (phase 4, landed): video bytes never
enter daemon or helper memory as a buffer. The parent opens
the source via the store's `open_read` and hands the fd to
the helper on fd 5 (protocol kind 1 in the header; the
ffmpeg path rides in helper argv[1] from
`[nextcloud] preview_ffmpeg`, default
`/usr/local/bin/ffmpeg`). The helper `poll()`-pumps fd 5
into the grandchild's stdin while draining its stdout as a
single PPM frame (`-f image2pipe -c:v ppm`, first video
stream, one frame): input is consumed sequentially, so
moov-at-end containers (the phone default) work without
seeking, and the pixel cap is checked on the PPM header
before the pixel payload is accepted. A missing ffmpeg
binary answers "unsupported" (route 404s) while images keep
working; the same `preview_timeout_seconds` bounds the
whole extraction. First decodable frame, no seek offset;
ffmpeg's own displaymatrix rotation applies to phone video.

## 6. Configuration

New keys under `[nextcloud]`, all optional with shipped
defaults:

- `previews = yes|no` (default yes when the helper binary was
  built; the route 404s cleanly when off or the helper is
  missing at its configured path).
- `preview_helper` (path to the helper executable; default
  resolved next to the running daemon binary).
- `preview_helper_user` (optional uid name for the helper to
  drop to; default: keep the daemon's dropped uid).
- `preview_timeout_seconds` (default 10; parent kills and
  404s past it).
- `preview_max_input_bytes` (default 67108864; buffered image
  path only).
- `preview_max_video_input_bytes` (default 4294967296;
  streamed video path - the source fd goes straight to the
  helper, so the cap is a stat-size sanity bound, not a
  memory bound).
- `preview_ffmpeg` (path to the ffmpeg executable the helper
  spawns for video posters; default `/usr/local/bin/ffmpeg`).
- `preview_max_pixels` (default 100000000).
- `preview_cache_max_bytes` (default 1073741824 = 1 GiB per
  store root; 0 = unbounded). After each cache publish the
  oldest entries across all file ids are evicted until the
  total fits the budget; the just-published entry is exempt.
  Cache files are keyed by content identity plus a transform
  generation, so stale generations are abandoned rather than
  returned. The operator can also delete `.alldav.d/previews/`
  wholesale - misses simply re-decode.

Header-passthrough: `If-None-Match` against the source etag
answers 304 before any decode (NK sends it routinely). Range
requests: ignore (full image), clients do not range previews.

## 7. Sequencing

1. **fileId emission + resolution** (small, independent):
   inject `oc:fileid` = `oc:id`; add `NC_ROUTE_PREVIEW` skeleton
   resolving fileId->path and answering 404s. Proves routing,
   auth, and lookup before any codec work. Test in nc-matrix:
   PROPFIND shows numeric fileid; preview URL for it 404s (no
   codec yet) rather than 401/400.
2. **Helper skeleton + JPEG decode/scale/encode + cache**
   (the bulk): `alldavd-preview` binary with the Sec. 5.1
   protocol and hardening, parent-side spawn/cache/config,
   JPEG probe in CMake (PNG follows in the same tranche if the
   probe pattern proves out). Unit tests with tiny generated
   fixtures (including a helper-crash case); nc-matrix asserts
   a real JPEG scales to the requested box and `If-None-Match`
   yields 304.
3. **WebP + HEIF (+AVIF)** (probe-gated additions inside the
   helper; HEIF is what iOS photos commonly are). Done:
   libwebp probe, and one libheif probe covering HEIF/HEIC
   and AVIF items alike.
4. **Video posters**: ffmpeg first-frame extraction inside the
   helper (Sec. 5.1) once images ship (ffmpeg is installable
   from ports; presence at draft time is not a gate). Done:
   streamed fd hand-over + poll pump + PPM frame (see the
   Sec. 5.1 implementation note); a missing ffmpeg binary
   degrades video to the placeholder 404 only.
5. **EXIF orientation** (orientation-only subset). Done:
   the helper parses the orientation tag (JPEG APP1, PNG
   eXIf, WebP EXIF chunk; one bounds-checked TIFF reader)
   from the raw bytes and remaps pixels before resampling.
   HEIF/AVIF needs no tag handling: libheif applies the irot
   transformation itself by default, and applying the same
   rotation from the Exif tag would double-rotate.
   Video relies on ffmpeg's default autorotation. Malformed
   metadata degrades to orientation 1. The full search-side
   parser (capture dates, GPS) remains docs/search.md
   Sec. 6.3, a separate project.

## 8. Security notes

- Authenticated, own-store only (Sec. 2/3). `fileId` values are
  enumerable 8-digit strings -- that is fine because resolution
  is confined to the caller's tree and rights; enumerating
  guesses other users' ids, which resolve to nothing in the
  caller's store. In shared-store mode with
  `[rights] type = authenticated`, previews follow the same
  rights as GET on the path (check before serving, Sec. 5 of
  docs/search.md applies mutatis mutandis).
- Decoders are the attack surface, isolated per Sec. 5.1:
  helper process, rlimits, no store/config/network access,
  parent-validated output. Size/pixel caps enforced on both
  sides of the boundary (Sec. 6); fuzz harness per codec in
  the existing fuzz stage against the helper's stdin protocol
  (the exact bytes an attacker controls).
- Cache poisoning: keyed by content identity inside the
  caller's own store root, written only by the parent after
  validation; a poisoned entry serves only its owner.
- CPU exhaustion: per-miss helper CPU rlimit plus parent
  timeout bound the work; the cache amortizes repeats. A
  persistent helper with queue bounds (phase 3) only if
  profiling shows spawn/timeout churn matters.

## 9. Open questions

1. Should `oc:fileid` equal `oc:id`, or mint a separate
   persistent numeric (converging with upstream shape, at the
   cost of a second dead prop and keeping the two in sync)?
   Draft says equal -- revisit only if a client is found that
   parses the composite form.
2. Cache eviction: unbounded v1 vs tracked LRU. Production
   tree is ~10k media files; worst-case cache is a few hundred
   MiB at 256px. Operator-delete is the v1 story.
3. Desktop client's `file=` path form: support in v1 or
   fileId-only? NK (the deployed client) uses fileId; `file=`
   is a one-line addition if desktop verification asks.
4. Video: ffmpeg-inside-helper is the drafted shape (Sec. 5.1);
   no open dependency question (ffmpeg can be installed or
   built). Images do not depend on it.

## 10. Effort sketch

- Phase 1 (fileid + route skeleton): half a session, mostly
  tests.
- Phase 2 (helper + JPEG/PNG + cache + config): one focused session.
- Phase 3 (WebP/HEIF+AVIF): an hour each including probes (done;
  the 1.23 decode signature and the per-platform header layout
  were the only surprises).
- Phase 4 (video): likely a session (ffmpeg subprocess inside
  the helper, Sec. 5.1) - done; the surprises were the
  image2pipe+ppm encoder pairing (no ppm muxer) and keeping
  the pump deadlock-free under poll.
- Tests: unit fixtures generated in-test (tiny JPEGs via
  libjpeg encode or canned bytes), nc-matrix end-to-end on
  both adapters, one fuzz harness for the decode entry.
