# Nextcloud previews/thumbnails -- design draft

Status: draft (2026-12-23). Not implemented. Target: unblank the
iOS/Android media grid and the Files thumbnails, which today show
placeholder tiles. `nc:has-preview` has been advertised since
`a6416dc` (true for image/video/audio files) so the iOS media
search terminates; this draft covers actually serving the images
the clients ask for when they see that flag.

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

`oc:fileid` is currently undefined everywhere (404 propstat);
`oc:id` is a persisted 8-digit numeric string minted by
`nc_ensure_id` and stored as a dead prop. NK decodes
`fileId` from `oc:fileid` as a string and echoes it back
verbatim in the preview URL, so the existing minted value can
serve as both:

- Inject `oc:fileid` with the same value as `oc:id` in
  `nc_inject_props` (nextcloud.c). One mint, two names, no new
  persistence. (Upstream keeps them distinct -- `id` is the
  `oc:{instanceid}{fileid}` composite -- but no client requires
  the composite form; NK treats both as opaque strings.)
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
   Sec. 6) into memory. Decoders in Sec. 5 work on memory
   buffers; streaming decode is a later optimization.
3. Sniff the real format from magic bytes, not the extension
   or stored content type (clients lie; upstream does the same).
4. Decode, apply EXIF orientation if cheap (JPEG APP1 parse is
   already on the table for capture-date metadata, docs/search.md
   Sec. 6.3; orientation-only parsing is the cheap subset),
   scale to fit `x`/`y` preserving aspect (cover-crop when
   `a=1`, upstream `mode` semantics), encode JPEG (quality ~85)
   or PNG/WebP passthrough when the request asks / the source
   is already small.
5. Store in cache, answer 200 with `Content-Type: image/jpeg`,
   `ETag` = source etag, `Cache-Control: private, max-age=...`
   (etag revalidation is what NK relies on; send both).

Cache layout: `{store_root}/.alldav.d/previews/{fileid}/{sizeclass}-{etaghash}.jpg`
where etaghash is a hash of (mtime_ns, size) so an overwritten
file misses naturally without any invalidation hook. `.alldav.d`
is already hidden from DAV listings by the fs store. Cache is
best-effort: write failures degrade to serve-uncached, never to
error. A size-class bucket (the requested max dimension rounded
to a small set, e.g. 64/256/512/1024/2048) keeps the cache from
fragmenting per-request-size; clients ask for cell-size-derived
dimensions that vary with zoom/layout.

Concurrency: generation happens inline on the request thread in
v1 (preview requests are small and bursty; a bounded worker
pool is phase 3 if the media tab stalls). Single-flight by
cache path (open temp + rename) so concurrent misses converge.
Zip-bomb guard: decoded pixel cap (e.g. 100 MP) and the input
size cap above, both config knobs.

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

Available now, verified on the build hosts 2026-12-23:

| format | library | WSL host | redstar jail |
|---|---|---|---|
| JPEG | libjpeg-turbo (`turbojpeg.h`) | libturbojpeg.so | jpeg-turbo-3.2.1 pkg |
| PNG | libpng | libpng16 | png-1.6.59 pkg |
| WebP | libwebp/libwebpmux | present | webp-1.6.0 pkg |
| HEIF/HEIC | libheif | libheif.so.1 | libheif-1.23.7 pkg |
| GIF | hand-rolled first frame, or libgif | -- | -- |

FreeBSD caveat (same as libical): the jail's ports headers/libs
live under `/usr/local` with pkg-config outside the default
search path; configure needs the include-suffix / absolute
library path treatment libical got. Base-system OpenSSL rules
do not apply to image libs. `ALLDAV_OPENSSL_BASE_ONLY` stays
orthogonal.

GIF: no lib on either host. Options: (a) hand-roll a minimal
GIF decoder (LZW; first frame only; ~300 lines, fuzzable),
(b) skip GIF in v1 (animated GIFs are rare in photo libraries;
they still open full-size from the Files tab). Recommend (b)
for v1, (a) as a small follow-up if wanted.

TIFF/SVG/RAW: skip in v1 (no libs; SVG adds an XML-parsing
attack surface we do not want). `forceIcon=1` requests: upstream
returns a generic icon for non-previewable types; we answer
404, which clients tolerate the same way.

## 6. Configuration

New keys under `[nextcloud]`, all optional with shipped
defaults:

- `previews = yes|no` (default yes when at least one codec was
  compiled in; the route 404s cleanly when off).
- `preview_max_input_bytes` (default 67108864).
- `preview_max_pixels` (default 100000000).
- `preview_cache_max_bytes` (default 0 = unbounded; eviction
  is a later tranche -- cache files are keyed by content
  identity, so unbounded growth is bounded by library size in
  the worst case; operator can delete `.alldav.d/previews/`).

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
2. **JPEG + PNG decode/scale/encode + cache** (the bulk):
   probes in CMake, decoder module under `src/nextcloud/`
   (codec-specific backend behind one interface), cache under
   `.alldav.d/previews/`, config keys. Unit tests with tiny
   generated fixtures; nc-matrix asserts a real JPEG scales to
   the requested box and `If-None-Match` yields 304.
3. **WebP + HEIF** (probe-gated additions to the same backend
   interface; HEIF is what iOS photos commonly are).
4. **Video posters** (separate decision): first-frame extraction
   needs ffmpeg/libav. ffmpeg exists on the WSL host; presence
   in the redstar jail unverified. Subprocess vs library is a
   security/robustness call (SEC. 8) -- defer until images ship,
   then decide. Until then video rows answer 404 (placeholder).
5. **EXIF orientation** rides the Sec. 6.3 parser work in
   docs/search.md when it lands; until then sideways photos
   stay sideways (upstream-parity gap, cosmetic).

## 8. Security notes

- Authenticated, own-store only (Sec. 2/3). `fileId` values are
  enumerable 8-digit strings -- that is fine because resolution
  is confined to the caller's tree and rights; enumerating
  guesses other users' ids, which resolve to nothing in the
  caller's store. In shared-store mode with
  `[rights] type = authenticated`, previews follow the same
  rights as GET on the path (check before serving, Sec. 5 of
  docs/search.md applies mutatis mutandis).
- Decoders are the attack surface: size/pixel caps (Sec. 6),
  fuzz harness per codec in the existing fuzz stage, decode
  from memory buffers only (no path traversal into temp files).
- Cache poisoning: keyed by content identity inside the
  caller's own store root; a poisoned entry serves only its
  owner.
- CPU exhaustion: inline generation is bounded by the caps;
  the h2o adapter's worker pool is the backpressure. Phase 3
  (worker pool with queue bound) only if profiling demands.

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
4. Video: library (libav) vs ffmpeg subprocess vs never.
   Decided at phase 4; images do not depend on it.

## 10. Effort sketch

- Phase 1 (fileid + route skeleton): half a session, mostly
  tests.
- Phase 2 (JPEG/PNG + cache + config): one focused session.
- Phase 3 (WebP/HEIF): an hour each including probes.
- Phase 4 (video): unknown until the ffmpeg-presence check;
  likely a session if subprocess, more if libav.
- Tests: unit fixtures generated in-test (tiny JPEGs via
  libjpeg encode or canned bytes), nc-matrix end-to-end on
  both adapters, one fuzz harness for the decode entry.
