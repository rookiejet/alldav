# DASL SEARCH (RFC 5323) -- implementation draft

Status: implemented (core `src/core/search.c`, Nextcloud arbiter/files
intercept, `nc:upload_time` emission, `search_supports_creation_time`
`true` since the Sec. 6.2 `creationdate` backing landed). This document is the
design record; decisions taken during implementation are noted inline
where they diverge from the draft text (scope-depth honoring, the
pagination window arithmetic, and the EXIF capture-date landing).

Target: unblock the Nextcloud iOS media tab ("search in progress"
forever), which issues `SEARCH /remote.php/dav` and previously got
`405`.

Revised after `9379755` (per-user document roots as the default
files mode): dispatch placement, scope mapping, and prop injection
all change under per-user files -- see Sec. 3 and Sec. 5.

## 1. Why

The iOS media tab does not walk folders. It sends one DASL
`basicsearch` per page (see `NCMediaNetwork.searchMediaPage` in the
iOS app, transported by NextcloudKit `searchAsync`):

- method `SEARCH`, URL `{server}/{dav}` (the arbiter root, e.g.
  `/remote.php/dav`), so the *scope href in the body*, not the
  request path, selects the subtree (`/files/{user}{path}`).
- `<d:select>` props: `oc:id`, `oc:fileid`, `oc:permissions`,
  `oc:favorite`, `D:getetag`, `D:getlastmodified`, `nc:upload_time`,
  `oc:size`, `nc:has-preview`, `nc:metadata-files-live-photo`,
  `nc:metadata-photos-gps`, and the sort property
  (`D:getlastmodified`, or `nc:metadata-photos-original_date_time`
  for capture-date sort).
- `<d:from>`: one scope, `depth=infinity`.
- `<d:where>`: `(getcontenttype like "image/%" OR like "video/%")
  AND date-range(lte/gte on the sort property)` plus optional
  `is-defined`/`not` (missing capture date), `eq oc:favorite 1`
  (favorites filter), and `or` of day-range `and`s ("on this day").
- `<d:orderby>`: sort property descending, then `D:displayname`
  descending.
- `<d:limit><d:nresults>N</d:nresults>`: page size (<= 200 per
  hand-build; the media page limit is larger).
- Pagination is *header-offset* based, not DASL-offset: the client
  repeats the identical body with `X-NC-Paginate` /
  `X-NC-Paginate-Count` / `X-NC-Paginate-Offset` request headers
  (NextcloudKit `NKRequestOptions`) and continues while the response
  carries `x-nc-paginate: true` and exactly `count` rows returned.
  The server must therefore apply limit+offset itself and stop
  advertising pagination on the last page.

Response parsing (NextcloudKit `convertDataFile`) reads only the
**first** `<d:propstat>` (index 0) of each `<d:response>`, so every
selected prop that exists must land in the 200 propstat -- the exact
trap that broke trashbin (404 propstat = blank rows).

## 2. Server semantics to mirror (Nextcloud `FileSearchBackend`)

- Arbiter path is the DAV root (`''` relative); scopes must resolve
  to collections, else the search is invalid (400-class).
- Queryable props: `displayname`, `getcontenttype`,
  `getlastmodified` (datetime), `creationdate` (datetime),
  `nc:upload_time` (datetime), `oc:size` (non-negative int),
  `oc:favorite` (bool), `oc:internal-fileid`, `oc:owner-id`
  (eq-self only, stripped from the WHERE). Select-only props are
  answered from the live prop set.
- Operators: `and` / `or` / `not`, `eq`, `gt`, `lt`, `gte`, `lte`,
  `like`, `is-defined`, `is-collection`. Anything else is a 400.
  Operator count capped (upstream: 100).
- Typed literals: datetime casts ATOM (`yyyy-MM-ddTHH:mm:ssZZZZZ`)
  or bare epoch int to epoch seconds; bool compares against `yes`;
  non-negative-int compares numerically. Note iOS sends favorite as
  `eq ... 1` (not `yes`) and capture dates as bare epoch seconds --
  the evaluator must accept both spellings per property type.
- Default limit 100 when `<d:limit>` is absent; `<d:offset>`
  (`firstResult`) honored when present.
- Sorting: nulls last ascending / first descending (upstream
  `sort()`), then limit. Multi-key, stable enough via the
  displayname tiebreak the client sends.

## 3. Current state in AllDAV

- `SEARCH` has no handler: `dav_dispatch` falls through to `405`
  (`src/core/dav.c`). Both adapters funnel through `dav_dispatch`
  for plain DAV, **but** Nextcloud files requests do not reach it
  directly -- see the next bullet.
- Per-user files (`9379755`, now the default; `[storage]
  per_user_files`, opt out with `no`): plain-files requests are
  dispatched to the authenticated principal's fs delegate
  (`dav_fs_multi_for_user`, `{files_root}/{uid}/...`, selected by
  identity post-auth, never by URL). Adapters choose the delegate
  **before** dispatch: h2o (`davh2o_store_for_job`) and standalone
  both resolve it for every non-principal path, and the Nextcloud
  layer then binds `files/{user}` strictly to that principal
  (`nc_user_ok`). Principal paths (`/principals/{uid}/...`),
  Nextcloud alias routes (`calendars/`, `addressbooks/`,
  `principals/users/`), trashbin, versions, uploads, and bulk all
  stay on the shared/combined store. Consequence for SEARCH: the
  handler must live where the delegate is already selected (Sec.
  5), not only in core `dav_dispatch`.
- `REPORT filter-files` (`src/core/report.c`) already walks a
  subtree with `dav_collect_props_memo` + `dav_write_prop_response`
  and caps output at `REPORT_MAX_LIMIT` (100000). The SEARCH walk
  reuses exactly this machinery; only the predicate differs
  (evaluated WHERE tree vs. favorite flag). Note `filter-files`
  is a core REPORT and today collects core props only -- it does
  **not** run `nc_inject_props`, so `oc:size`/`oc:id` are absent
  there unless queried as dead props. SEARCH must do better
  (Sec. 4.2) because the iOS select is mostly `oc:`/`nc:` props.
- Props available per resource via `dav_collect_props`: DAV live
  props (displayname, getcontenttype from `meta->content_type`,
  getlastmodified from `mtime_ns`, getetag, resourcetype) plus
  dead props (`oc:favorite`, `oc:id` once minted, etc.). The
  Nextcloud layer adds `oc:size`, `oc:permissions`, `oc:etag`,
  `oc:checksums`, `oc:quota` via `nc_inject_props`
  (`src/nextcloud/nextcloud.c`), called only from
  `nc_handle_propfind`. `nc:upload_time` and `creationdate` are
  collected (Sec. 6.1/6.2); `nc:metadata-photos-original_date_time`
  and `nc:metadata-photos-gps` are collected as dead props
  (Sec. 6.3); the live-photo prop round-trips as a generic
  client-written dead prop (Sec. 6.3 step 6).
- Capabilities already advertise `dav.search_supports_creation_time`
  and `dav.search_supports_upload_time` (`true`) in
  `nc_discovery_caps_body`. Once SEARCH lands these become honest;
  until then they are aspirational (clients gate *optional* use on
  them; iOS media search does not).

## 4. Design

New file `src/core/search.c` (peer of `report.c`/`queries.c`),
declared in `src/core/internal.h`:

```c
dav_err_t dav_search_handle(dav_store_t *store, const dav_request_t *req,
                            dav_response_t *resp, const char *mount);
```

Placement is **two-level** (changed by per-user files, Sec. 5):

1. Core: `dav_dispatch` gains, next to `REPORT`:

```c
if (strcmp(m, "SEARCH") == 0)
    return dav_search_handle(store, req, resp, mount_prefix);
```

   This serves plain-DAV SEARCH and every direct core caller.

2. Nextcloud: `dav_nextcloud_dispatch` intercepts `SEARCH` on the
   files area (any request routed `NC_ROUTE_FILES`, plus the bare
   arbiter `/remote.php/dav` itself -- Sec. 5) **before** the
   generic `dav_dispatch` fall-through, validates the scope user
   with `nc_user_ok`, and calls the same `dav_search_handle` with
   the already-selected delegate store, the Nextcloud public
   mount, and `nc_inject_props` enabled (Sec. 4.2). A core-only
   handler would miss `nc:` injection and would receive the
   combined store whenever adapters keep alias/principal
   requests off the delegate.

`OPTIONS`: add `SEARCH` to `Allow` (and `DAV` header stays as-is;
upstream does not advertise a search token there either).

### 4.1 Parse

Parse body with `ad_xml_parse` (existing caps: 10k nodes / 4 MiB --
a basicsearch with day-range ORs stays far below). Require root
`{DAV:}searchrequest` with exactly one `{DAV:}basicsearch` child;
anything else (unknown grammar, e.g. `DAV:sqlquery`) -> `400` with
an Agenda-free plain status (parity: our other REPORT errors are
status-only bodies).

Extract, tolerating absent optional blocks:

- `select/prop` node -> passed to `dav_write_prop_response` as the
  wanted set (same as PROPFIND/REPORT). Absent select = allprop.
- `from/scope` list (1..n): `href` text + optional `depth`
  (0 / 1 / infinity; default infinity per RFC 5323? -- upstream
  ignores scope depth and treats the folder as the search root;
  we follow: depth 0 = the scoped collection's direct members
  only is *not* what upstream does, so map: absent/infinity =
  recursive, 0 = self only (emit nothing extra), 1 = one level.
  Document the deviation; iOS always sends infinity.)
- `where` tree -> predicate AST (below). Absent where = match all.
- `orderby/order` list: `prop` + `ascending`/`descending` child
  (absent direction = ascending per RFC).
- `limit/nresults`, `limit/offset` (DASL offset; normally absent,
  pagination is header-driven).

Scope hrefs map per entry point (Sec. 4, Sec. 5):

- **Nextcloud entry** (`/remote.php/dav` arbiter, or a SEARCH
  addressed at `.../files/{nuser}/...`): strip `{mount}/files/`,
  take the first segment as scope user, require `nc_user_ok`
  (per-user mode: segment == authenticated principal, exactly as
  files routing does; absent principal never matches). The store
  is then the caller's delegate and the remainder is the scope
  path inside it (`/` for the bare `/files/{user}` href iOS
  sends, `/sub/...` below it). Arbiter-form hrefs (`/files/...`
  with no subpath) map to the delegate root. Any other
  `{mount}`-relative href (calendars/, principals/, trashbin/,
  uploads/, ...) is outside the files area: `400`.
- **Core entry** (plain DAV SEARCH): reuse `href_to_store(mount,
  ...)` (`report.c`): strip scheme/authority and mount prefix,
  normalize. On combined stores the walk must still skip (a) the
  principals prefix container subtree and (b) virtual
  scheduling collections (mirroring root-listing suppression in
  `comb_list`); the fs delegate hiding `.alldav.d` covers the
  backing trees. On per-user delegates this pruning is mostly
  moot (the delegate root has neither), but virtual
  `/inbox`/`/outbox` pruning still applies at the delegate root
  because delegates enable virtual scheduling per user.
- Output hrefs are rendered from the *public* mount
  (`dav_write_prop_response` with the NC mount on the Nextcloud
  entry, the request mount on the core entry), never from store
  paths -- the same rule trashbin/versions follow.

### 4.2 Predicate evaluation

Evaluate the WHERE tree per candidate against its collected
`dav_prop_list_t` (collected once per candidate, reused for output
-- no double collect). On the **Nextcloud entry** the collect is
`dav_collect_props_memo` **followed by `nc_inject_props`** -- the
same pair `nc_handle_propfind` runs -- because the iOS select and
WHERE reference `oc:id`, `oc:size`, `oc:favorite`,
`nc:upload_time`, etc., which core collect alone does not supply
(dead-prop `oc:id` is minted by injection on first sight). On the
core entry, collect only. (`filter-files` precedent collects
core-only today; SEARCH must not copy that omission.)

Operators (DAV ns): `and`, `or`, `not` (n-ary), comparison ops
`eq`, `ne`, `lt`, `gt`, `lte`, `gte`, `like` (binary:
`prop` + `literal` children), `is-defined` (unary prop),
`is-collection` (zero-arg: `resourcetype` contains collection).

Value resolution: find prop by (ns_uri, local) in the collected
list. Missing prop -> comparison is false, `is-defined` false,
`not` inverts. This gives the iOS missing-capture-date clause
(`not is-defined nc:metadata-photos-original_date_time OR lte ... 0`)
the right answer with no special-casing: files without the prop
(== all files today) fail `lte` but pass `not/is-defined`.

Type-aware compare, keyed by property definition table (Sec. 2):

| property | type | notes |
|---|---|---|
| `D:getcontenttype` | string | `like` with `%` wildcards at either end; `eq` exact |
| `D:displayname` | string | `like`/`eq` |
| `D:getlastmodified`, `D:creationdate`, `nc:upload_time` | datetime | literal ATOM or epoch int; prop side is epoch seconds |
| `nc:metadata-photos-original_date_time` | datetime (epoch int) | iOS sends bare epoch; EXIF -> filename -> mtime chain defines it for every image/video (Sec. 6.3) |
| `nc:metadata-photos-gps` | string (raw XML fragment) | `<latitude>/<longitude>[/<altitude>]` children, PHP float strings; from JPEG EXIF (Sec. 6.3) |
| `nc:has-preview` | bool | injected (Nextcloud layer): `true` for image/video/audio files, `false` otherwise; preview generation itself not implemented |
| `oc:size` | non-negative int | numeric compare |
| `oc:favorite` | bool | literal `1`/`true`/`yes` all true (iOS sends `1`) |
| `oc:id`, `oc:fileid`, `oc:internal-fileid`, `oc:owner-id` | string/int, select-mostly | `eq` supported; owner-id eq-self stripped |

`like` semantics: DASL pattern where `%` matches any run, `_`
matches one char (upstream/SearchDAV uses SQL LIKE against the
mimetype column: `image/%`). Implement anchored wildcard match,
case-sensitive (mimetypes are lowercase; keep strcmp semantics).

Datetime prop side: `getlastmodified` value in the prop list is
the RFC 7231 string; for comparison convert from `meta->mtime_ns`
instead of re-parsing the string (exact, no TZ surprises).
`creationdate`: from `meta->ctime_ns` (epoch seconds; undefined
when the platform reports no birth time -- Sec. 6.2).
`upload_time`: epoch seconds from the `oc:creationtime` dead prop
else mtime (Sec. 6.1).

Unknown property in WHERE/orderby -> `400` (upstream throws
`InvalidArgumentException` -> 400). Unknown operator -> `400`.
Operator count > 100 -> `400`.

### 4.3 Walk, collect, sort, page

Recursive walk from each scope (single-scope fast path covers
iOS; multi-scope = union with dedupe by store path, honoring
per-scope depth):

1. `store->ops->list` level by level (reuse `filter_walk`
   structure from `report_filter_files`, generalized: emit
   candidate + its prop list into a growable array instead of
   writing XML immediately).
2. Include collections as candidates too (upstream returns
   folders when they match, e.g. `is-collection` or name LIKE);
   the iOS media WHERE excludes them via contenttype, so this is
   inert for the motivating client but correct for `like` searches
   on displayname.
3. Hard budget: stop collecting at, say, 4× the requested page
   window past the sort stage... simpler and honest: collect all
   matches up to `REPORT_MAX_LIMIT`, sort in memory, then slice
   -- same posture as `filter-files`. A tree of the production
   size (10^5 files) sorts fine; `dav_collect_props` per file is
   the expensive part either way (quota memo already amortizes
   the root `oc:quota`).
4. Sort by the orderby keys (typed compare; missing = null rules
   per Sec. 2), stable via final href tiebreak.
5. Slice `[offset, offset+nresults)`: DASL offset + header
   pagination offset add together. Default nresults 100 (upstream)
   when no `<d:limit>`; when header count present it wins over
   body nresults for the *page size* (iOS sends both: body limit
   is the media page limit, header count 200 is the transport
   page -- hmm, see open question 2).
6. Emit one `<d:response>` per row via `dav_write_prop_response`
   with the select node. Status `207`, `Content-Type:
   application/xml; charset=utf-8`. Set pagination response
   headers (Sec. 5).
7. Errors: malformed XML / bad grammar / bad scope (not a
   collection, or href outside mount) -> `400`. Empty result ->
   `207` with empty multistatus (client distinguishes success-
   empty from failure; a 4xx here would leave the spinner up).

Scope itself: if the scope collection matches the WHERE (e.g.
`is-collection` at depth infinity), upstream *does* include the
scope node? No -- `Folder->search()` returns descendants only.
We emit strict descendants; the collection itself is never a row.

### 4.4 Response headers (pagination)

Request: `X-NC-Paginate: true`, `X-NC-Paginate-Count: N`,
`X-NC-Paginate-Offset: M` (also possibly `X-NC-Paginate-Token` --
ignore/echo).

Response, when the request paginates:

- `X-NC-Paginate: true` iff more rows remain after this page.
- `X-NC-Paginate-Token: <offset>` (offset-based token; NextcloudKit
  only echoes it back into the next request header, where we
  ignore it in favor of the numeric offset header).

When the request does not paginate, no such headers (upstream
behavior; iOS checks header `== "true"` before looping).

## 5. Interaction with Nextcloud routing and per-user files

This section supersedes the original "fall through to core"
sketch; per-user files (`9379755`) changed where SEARCH must be
handled.

Today, without SEARCH code:

- Adapters select the dispatch store **before** routing: h2o
  (`davh2o_store_for_job` / `davh2o_is_principal_path`) and
  standalone (`standalone_is_principal_path` + delegate lookup)
  hand every non-principal request the caller's per-user
  delegate; principal paths and NC alias requests
  (`dav_nextcloud_is_alias_request`) stay on the shared/combined
  store. `SEARCH /remote.php/dav` is neither a principal path
  nor an alias, so it already reaches dispatch **with the
  delegate selected** -- good -- but `dav_nextcloud_is_request`
  today answers false for the bare arbiter (no route matches
  `/remote.php/dav` itself), so the request falls to core
  `dav_dispatch` on that delegate. A core-only SEARCH handler
  would therefore *work* for the iOS media request in per-user
  mode, except for prop injection (Sec. 4.2) and public-mount
  hrefs (core mount `""` vs NC mount `/remote.php/dav`).
- In shared-root mode (`per_user_files = no`, or non-NC
  deployments) the same request reaches core dispatch on the
  shared/combined store; scope mapping per Sec. 4.1 core entry
  applies, including principals/virtual pruning.

Required routing work:

1. **New NC route for the arbiter.** `nc_route_r` must recognize
   `SEARCH` (method-aware: other methods on the bare arbiter
   keep today's behavior) at `{mount}` exactly, and any-method
   `SEARCH` under `{mount}/files/...` already routes
   `NC_ROUTE_FILES` but the files fall-through in
   `dav_nextcloud_dispatch` currently forwards unknown methods
   to `dav_dispatch` without injection. Add an explicit
   `NC_ROUTE_SEARCH`-style intercept (or a method check at the
   top of dispatch for `SEARCH` on `NC_ROUTE_FILES` + arbiter):
   validate scope user via `nc_user_ok`, then call
   `dav_search_handle` with the delegate store, NC mount, and
   injection enabled. `dav_nextcloud_is_request` then returns
   true for the arbiter SEARCH, so adapters dispatch it through
   the NC layer with `dispatch_store` (delegate) already
   selected -- no adapter changes needed. Alias check stays
   first: `NC_ROUTE_ALIAS` requests never enter SEARCH.
2. **Scope user binding.** The body scope `/files/{user}/...`
   must satisfy `nc_user_ok` against `req->principal` (stamped
   by adapters before dispatch). Cross-user scope -> decline the
   route (falls through to core, which 400s on the unknown
   mount-relative scope) or answer 403/404 -- pick decline-to-
   core for parity with files routing misses; never search
   another principal's delegate (there is no such store handle
   on this request path anyway: the delegate *is* the caller's).
3. **Unauthenticated SEARCH** in per-user mode: adapters keep
   the shared store and `nc_user_ok` never matches an absent
   principal, so the request declines to core and 400s on scope
   mapping. Acceptable (upstream requires auth for files
   search); do not add an anonymous path.
4. **Public-link mounts**: SEARCH under `/public.php/...` is not
   routed today and stays unrouted (405 via core). Out of scope.

One trap: the request path `/remote.php/dav` stats as the
delegate/shared root; tests must not assume `req->path` is the
scope. Body scope wins; request path is only the mount anchor.
Second trap: `dav_nextcloud_is_request` is also the adapters'
anon-bypass gate input via discovery checks -- ensure the new
arbiter route does **not** become anonymous (it must not be
added to `dav_nextcloud_is_discovery_request` or the public/
login-flow bypass predicates).

## 6. Missing props: what each needs

Three props the media query touches do not exist today. They are
very different sizes of work; treat them as separate tranches,
in this order.

### 6.1 `nc:upload_time` -- trivial, do with SEARCH

Emitted nowhere today, but the storage already exists:
`X-OC-CTime` on PUT is persisted as the `oc:creationtime` dead
prop (`src/nextcloud/nextcloud.c`, in the post-PUT header
handling), and dead props merge into every collect.

Work: in the Nextcloud prop-injection layer (`nc_inject_props`,
the `NC_ADD` helpers building `oc:id`/`oc:size`/... in
`src/nextcloud/nextcloud.c`), emit `nc:upload_time` (epoch
seconds; NextcloudKit reads it as a double) from the
`oc:creationtime` dead prop when present, else from
`meta->mtime_ns` seconds. No store changes, no `dav_meta_t`
changes. This also makes the already-advertised
`search_supports_upload_time: true` capability honest. Note it
must land in the 200 propstat for the SEARCH select to decode --
injection into the collected list (as `oc:id` etc. already do)
achieves that; emitting it only on the files mount (not core
dav) matches upstream, whose upload_time is a files-app prop.
Per-user note: injection runs against the caller's delegate
(dead props live in the delegate's own `.alldav.d`), so no
cross-tree concern arises; the `X-OC-CTime` chunk-upload path
(uploads MOVE) accepts-but-does-not-persist today -- persist it
there too while touching this, or accept mtime fallback for
chunked uploads (document the choice in the change).

Do not conflate with `oc:creationtime`: upstream's filecache has
no separate client-CTime column -- `upload_time` *is* the
server-side upload timestamp, and `X-OC-CTime` is how desktop
clients supply it. Our dead prop is the right backing store.

### 6.2 `D:creationdate` -- LANDED

`dav_meta_t.ctime_ns` (epoch ns, 0 = unknown) is filled by the
fs store at every stat/list site in `src/store/fs.c`
(`st_birthtim` on BSD/macOS; a raw `statx` syscall for btime on
Linux, mask bit `0x800`). The vdir member struct, the combined
store's delegated paths (its synthetic principals/container
entries carry the underlying dir birth time), and test doubles
leave it 0/undefined. `dav_collect_props` emits
`D:creationdate` (RFC 7231) next to `getlastmodified` only when
`ctime_ns > 0`, and `sp_prop_epoch` answers the SEARCH
`creationdate` def from `meta.ctime_ns` the same way it answers
`getlastmodified` from `mtime_ns`.

Fallback policy (unchanged from the draft): **omit** when birth
time is unavailable -- undefined comparisons are false and
`is-defined` is false, never fabricated from mtime. Production
storage (FreeBSD/ZFS on redstar) reports btime; some test trees
do not, so the unit test probes the on-disk birth time
in-process and asserts the iff (defined-and-equal vs omitted).
`search_supports_creation_time` is now `true`.

### 6.3 `nc:metadata-photos-*` (capture date, GPS, live photo) -- the real project

Status: **capture date landed 2026-12-25; GPS + stock fallback
chain + live-photo wire contract landed 2026-12-26** against
the stock oracle (docs/client-compat.md Sec. 11e): all three
props now match stock 33.0.10.1 byte-for-byte on real JPEGs.
**HEIF/AVIF extraction landed 2026-12-26 as a deliberate
divergence**: stock's PHP exif reader returns `false` for
HEIF containers (verified live against the pinned oracle
with a libheif-valid HEIC carrying an Exif item), so stock
HEIC files take the filename/mtime fallback with no GPS;
alldav parses the ISOBMFF Exif item and emits the real
capture stamp and coordinates instead (step 1, HEIF half).
**OffsetTimeOriginal application landed 2026-12-26**, also as
a deliberate divergence (step 1): a valid offset converts
the wall clock to the true instant instead of stock's naive
UTC reading.

1. **Parser (landed, JPEG + HEIF halves).** Hand-rolled, no new
   dependency: `ad_exif_parse_jpeg()` in `src/util/exif.c`
   (alldav-util) reads the first APP1 `Exif` segment, TIFF LE/BE,
   IFD0 + one-level ExifIFD/GPSIFD. `ad_exif_parse_heif()`
   walks the ISOBMFF box tree instead (ftyp brand gate over
   the HEIF/AVIF family, `meta` -> `iinf` infe with
   item_type `Exif` -> `iloc` first same-file extent; the
   payload's writer-specific prefix bytes before the TIFF
   magic are skipped by a bounded 16-byte scan) and feeds the
   identical TIFF core. It returns the capture epoch
   (`DateTimeOriginal` 0x9003, falling back to IFD0 `DateTime`
   0x0132 when a well-formed DTO is absent -- cameras routinely
   leave zeroed placeholder DTO values while IFD0 is real; only
   a well-formed DTO displaces the fallback), signed GPS
   coordinates, altitude (GPSAltitude 0x0006 signed by
   GPSAltitudeRef 0x0005; a zero numerator reads as absent,
   matching stock), and orientation. The epoch applies a
   valid `OffsetTimeOriginal` (0x9011) from the same ExifIFD
   when the DTO is well-formed (UTC = wall clock - offset;
   malformed offsets are ignored, the naive reading stands;
   the IFD0 fallback has no paired offset and stays naive).
   This deliberately diverges from stock, whose PHP exif
   reader surfaces the offset as an uninterpreted tag and
   whose timestamp builder parses the naive datetime
   (oracle-verified: DTO `2023:07:15 13:59:47 +02:00` yields
   1689429587 on stock, the UTC reading; alldav yields
   1689422387, the true instant). Total by construction: every read is
   bounds-checked, entry counts are clamped to the buffer,
   sub-IFD chains are one level, and malformed input yields
   absent fields, never fabricated ones. Unit fixtures
   (LE+BE, fallback, S/W, altitude, HEIF) live in
   `tests/unit/test_util.c`; `fuzz-exif` replays
   `tests/fuzz/corpus/exif/`.
2. **Where computed (landed for the date).** Extraction happens
   on PUT in the Nextcloud layer (`nc_exif_on_put`, next to the
   checksum/`X-OC-CTime` handling in `nc_put_post`), parsing the
   already-in-hand bytes, and lazily at collect
   (`nc_inject_props`) when the stored identity stamp
   (`urn:alldav:internal` `exif-stamp`, `size:mtime_ns`) is
   missing or stale -- mirroring oc:id minting for trees that
   predate the feature. The result persists as the
   `nc:metadata-photos-original_date_time` dead prop (bare epoch
   seconds, the shape iOS sends/compares), so core collect
   merges it into PROPFIND and SEARCH with no further work.
   The lazy extract reads only the file head (64 KiB cap,
   1 MiB for HEIF-family files, whose box index can sit
   deeper; PUT parses the in-hand body under the same caps).
3. **Invalidation/MOVE/COPY (landed).** PUT overwrite always
   refreshes the pair (value cleared when the new bytes carry no
   capture stamp). The stamp makes out-of-band rewrites
   detectable at collect: a mismatch re-extracts once and the
   fresh value is mirrored into the current response. MOVE/COPY
   ride the existing sidecar relocation; COPY into a new path
   inherits the value+stamp, which stay valid because the bytes
   are identical.
4. **GPS (landed).** Coordinates persist alongside the capture
   stamp as the `nc:metadata-photos-gps` dead prop, whose value
   is the raw XML fragment stock's serializer emits:
   `<latitude>..</latitude><longitude>..</longitude>` plus
   `<altitude>..</altitude>` when the file carries a nonzero
   altitude, numbers formatted as PHP float strings (precision
   14, exponent form `1.0E-5`). Absent coordinates clear the
   prop at the same invalidation points as the stamp; a fresh
   extract without a stamp still refreshes GPS. The fragment
   rides core dead-prop collect/emission verbatim (stock emits
   real child elements under the prop; ours does too).
   `nc:metadata-photos-place` (stock's reverse-geocoded place
   name) stays undefined: it needs a geocoding backend, and
   clients tolerate its absence.
5. **Fallback chain (landed, stock parity).** Stock defines
   `original_date_time` for **every** image/video file via its
   photos-app metadata provider: EXIF `DateTimeOriginal`, then
   filename patterns (`^[A-Z]{3,4}_(\d{8}_\d{6})` camera names,
   `^(\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}).+` dashed stamps,
   parsed as UTC wall clock), then file mtime (then upload
   time). Alldav mirrors the first three steps live at collect
   when no EXIF dead prop is present (nothing persisted for
   the fallback values; a later extraction supersedes them).
   One deliberate superset: stock generates the value at
   scan/PUT time into its metadata table, so an externally
   seeded file can read 404 until generation runs; alldav
   defines it synchronously. On the PUT path (how clients
   upload) the two are indistinguishable.
6. **Live photo (wire contract landed).** Stock 33 has no
   server-side initial pairing: `nc:metadata-files-live-photo`
   is a metadata-store string the client writes via PROPPATCH
   (the peer fileid) and the server echoes verbatim on PROPFIND
   (also driving stock's `oc:hidden` for .mov peers). Alldav
   needs no live-photo code: the prop round-trips through
   generic dead props, pinned by unit + matrix tests.
   Pairing *lifecycle* maintenance (stock's move/delete peer
   sync) is not mirrored; a moved peer leaves the stored
   fileid stale until the client re-pairs. Known gap,
   outside the iOS media contract.

Capture-date media search now works end to end (the matrix
asserts a `gte`/`lte` window on the bare-epoch prop over HTTP,
for JPEG and HEIF alike). HEIF files whose Exif extent lies
outside the 1 MiB head window still take the fallback chain,
matching stock there too.

### Sequencing

SEARCH v1 shipped with undefined semantics for all three
(comparisons false, `is-defined` false) **except** 6.1, which was
small enough to ride along. Flip `dav.search_supports_*` to match
reality per-tranche: `search_supports_upload_time` is `true`;
`search_supports_creation_time` went `false` until 6.2 landed,
and is `true` now. The capture-date half of 6.3 is defined since
its landing (Sec. 6.3); GPS and the live-photo echo landed
2026-12-26 in the same step. No capability exists for
metadata-photos; iOS probes it by trying and falling back,
which undefined semantics already satisfy.

## 7. Limits and safety

- Body parse caps already apply (`ad_xml_parse` defaults).
- WHERE operator cap 100 (upstream parity).
- Result budget `REPORT_MAX_LIMIT` (100000) rows collected;
  beyond that, truncate after sort (note in code comment).
- Walk prunes `.alldav.d` hidden segments implicitly via
  `store->ops->list` (fs store hides dot-segments from DAV
  listings) -- trashbin/versions/scheduling backing trees under
  `.alldav.d` never surface (each delegate has its own). Combined
  (shared-root) walks additionally prune principals + virtual
  collections per Sec. 4.1; per-user delegate walks prune only
  virtual `/inbox`/`/outbox` at the delegate root.
- **Authorization is store selection, not a walk check.** In
  per-user mode the dispatch store already *is* the caller's
  tree (adapters resolved it post-auth); the SEARCH handler must
  never re-derive a store from the body scope user. Scope user
  is validated (`nc_user_ok`), then ignored for store purposes.
  On the core entry (shared-root deployments) rights checks
  already ran at the adapter (`rights_allows_request`); SEARCH
  adds no new cross-principal surface because scopes outside the
  mount 400 and combined-store scopes stay inside the one store
  the caller was authorized for.
- No writes, no locking interaction; pure read. Concurrent
  mutation during walk -> stat races yield skipped rows, same
  posture as `filter-files`.

## 8. Testing

Unit (`tests/unit/test_dav.c`, alongside `test_filter_files`;
Nextcloud-entry cases in `tests/unit/test_nextcloud.c` alongside
the trashbin/filter-files suites, with `per_user_files = no`
fixtures where the shared tree is exercised, matching the
`9379755` fixture convention):

- media-shaped query: tree with jpg/png/mp4/txt across nested
  dirs; `like image/% or video/%` + getlastmodified range +
  orderby desc + limit -> exact href set/order.
- `like` patterns: prefix `%`, suffix, interior `%`, `_`.
- datetime literals: ATOM and bare epoch; lte/gte boundaries.
- `is-defined` / `not` on absent prop (capture-date clause shape).
- `eq oc:favorite 1` (iOS spelling) and `eq ... true`.
- pagination headers: count/offset slicing, `x-nc-paginate`
  true->false transition, token echo.
- errors: unknown operator, unknown where-prop, >100 operators,
  scope not a collection, malformed XML -> 400; unsupported
  grammar root -> 400.
- depth: scope depth 0/1 vs infinity.
- combined-store pruning: principals/virtual inbox-outbox absent
  from results when scope is root.
- select subset: only requested props in 200 propstat; missing
  prop in 404 propstat (existing writer behavior, regression-pin).
- Nextcloud entry: arbiter SEARCH with `/files/{user}` scope
  returns delegate rows with `oc:id`/`oc:size`/`nc:upload_time`
  in the 200 propstat and NC-mount hrefs; cross-user scope
  declined (no rows leak); `per_user_files` on/off both covered;
  non-files scopes (calendars/principals/trashbin) -> 400.

Interop (`tests/interop/nextcloud_matrix.py`): SEARCH media query
over real HTTP on both adapters (per-user mode on, the production
default); assert rows + pagination headers; assert empty-result
207; assert cross-user scope gets no rows.

Gate: `scripts/gate.sh` subset (format, cppcheck, builds, ctest,
docs-sync). Update DESIGN.md Sec. 10 Tier-2 list (move SEARCH from
"REPORT search/favorites" pending to shipped), TODO.md, and the
capabilities note in Sec. 6 above. Coverage floors: `search.c`
needs to land above the davcore floor like its siblings.

Deploy/verify (as usual): mercury-freebsd build, redstar deploy,
throwaway app-password SEARCH with the iOS-shaped body, then iOS
media tab smoke by operator. Also confirm the 405 -> 207 in the
server log for `SEARCH /remote.php/dav`.

## 9. Open questions

1. **Body limit vs header count.** iOS sends body
   `<d:nresults>` = media page limit (caller-supplied, can exceed
   200) *and* header paginate-count 200. Upstream applies the
   body limit as the total cap and paginates within it via
   headers. Confirm against a stock server capture before coding
   the slice arithmetic; default assumption above: window =
   [hdr_offset, hdr_offset+hdr_count) clamped to body limit+offset.
2. **Scope depth semantics.** Upstream ignores `depth` in scope
   (always subtree). Honor 0/1 (RFC) or mirror upstream? iOS
   always sends infinity, so either passes the motivating case;
   mirroring upstream is less code. Decide in implementation.
3. **`creationdate` prop now (Sec. 6.2) or capability `false`?**
   `upload_time` (6.1) rides with SEARCH either way. Touches
   `nc_discovery_caps_body` + `test_nextcloud.c` expectations.
4. **Collections as rows.** Needed for displayname LIKE searches
   (e.g. desktop client file search). Include from v1 (cheap:
   candidates already collected) -- confirm no iOS regression
   (media WHERE filters them out by contenttype).
5. **DAV header / OPTIONS `Allow`**: add `SEARCH` unconditionally
   or only when the store is an fs/files store (vdir-only
   deployments would 400 on scope anyway). Simplest: always.
6. **Arbiter route shape** (Sec. 5): dedicated `NC_ROUTE_SEARCH`
   enum vs. method check on `NC_ROUTE_FILES` + bare-mount match.
   The enum is cleaner for `dav_nextcloud_is_alias_request`
   exclusion docs; either must keep SEARCH out of the anonymous
   discovery bypass. Decide in implementation; test both the
   arbiter and `files/{user}`-addressed forms either way.

## 9a. Follow-up tranches (post-implementation, 2026-12-22)

Recorded during the 2026-12-22 test review; tracked in
`TODO.md` under "Property/HTTP follow-ups". SEARCH v1 shipped
with the deferred surfaces below still open:

1. **Model-based SEARCH property** -- SHIPPED (state-model
   harness, `tests/property/state_model_property.py`, core
   entry only): drawn WHERE/ORDER BY/LIMIT queries over the
   drawn tree, row set + ordering + pagination headers asserted
   against a Python model of `search.c`. Notes:
   - candidates are strict descendants of the scope within the
     scope depth: collections included (empty contenttype,
     contentlength "0"), lock-nulls as empty files.
   - `getlastmodified` is read back per mutation via PROPFIND
     (the server compares at second granularity, so the
     read-back second is exact); the model never trusts the
     wall clock.
   - oc:/nc: props are undefined on the core entry (no
     Nextcloud injection in the fixture), exercising undefined
     semantics: comparisons false, is-defined false, NOT
     inverting, ORDER BY null position with the href tiebreak.
     The injected-prop path on the Nextcloud entry stays with
     the nc-matrix arbiter cases.
   - typed-literal coercion mirrors `search.c` exactly,
     including unparseable numeric/datetime/bool literals
     coercing to 0 and LIKE on datetimes matching the epoch
     digit rendering.
   - `<D:contains>` is not drawn (FTS5 semantics have their own
     suites).
2. **Sec. 6.2 `creationdate` backing** -- LANDED (see Sec. 6.2:
   `dav_meta_t.ctime_ns` end to end, omit when unavailable,
   `search_supports_creation_time` now `true`).
3. **Sec. 6.3 EXIF metadata-photos** -- capture date LANDED
   2026-12-25; GPS emission, the filename/mtime fallback chain,
   and the live-photo wire contract LANDED 2026-12-26 (see
   Sec. 6.3 steps 4-6; oracle-verified formats in
   docs/client-compat.md Sec. 11e). HEIF/AVIF extraction LANDED
   2026-12-26 as a deliberate divergence (stock extracts no
   HEIF EXIF; Sec. 6.3 status).

## 10. Effort sketch

- `search.c` (~600-800 lines incl. evaluator + walk + sort):
  1 focused session.
- Wiring: core dispatch trivial; Nextcloud arbiter route +
  files intercept + scope binding (Sec. 5) is the larger half --
  budget it as part of the session, not an afterthought.
- `nc:upload_time` emission (Sec. 6.1): ~30 lines in the Nextcloud
  prop-injection layer + tests.
- Tests unit + interop: comparable to `filter-files` tranche,
  plus the per-user cases in Sec. 8.
- Docs/capabilities fixups: small.

No new config, no on-disk format changes, no schema. Reversible:
removing the dispatch branches restores the pre-SEARCH 405.
(`creationdate` 6.2 and EXIF 6.3 landed as separate follow-up
tranches after this sketch.)

## 11. Full-text content search (FTS5, Phases A and B)

`<D:contains>phrase</D:contains>` in a DASL where-clause matches
files whose extracted text contains the phrase. Backing store:
a per-store SQLite FTS5 index at
`{root}/.alldav.d/search/index.db` (`src/search/search_index.c`),
maintained by fs write hooks (finish/move/remove/copy) and
reconcilable with `alldav-admin search-index rebuild|status
--root DIR`. Rows are keyed by (path, size, mtime_ns) and the
index is advisory: a stale row simply misses, never errors.

Extraction: plain-text-ish extensions are read in-process
(bounded, NUL-sniffed, sanitized); PDF goes to a `pdftotext`
subprocess under rlimits with output caps and a kill timeout.
Phase B added two in-process extractors: `.doc` (OLE) documents
via a bounded strings pass (printable ASCII runs and UTF-16LE
runs, space-joined - crude by design, "find the document that
mentions X", not faithful text), and MP3 metadata (ID3v2
TIT2/TPE1/TALB/TYER/TPE2/TCOM/TCON frames across encodings
0-3 plus the ID3v1 trailer with genre names; a tag-less file
indexes nothing). Everything fails soft - indexing problems
never fail a DAV operation, and a build without libsqlite3
answers contains with no matches. Matching is a quoted FTS5
phrase under the porter unicode61 tokenizer, so terms stem
(`foxes` finds `fox`); that is documented behavior, exposed
as-is. The predicate matches files only and composes with the
other DASL operators (AND/NOT verified in tests).

Configuration is the `[search]` section (`enabled`,
`pdftotext`, `max_extract_bytes`, `max_text_bytes`,
`extract_timeout_seconds`; see docs/configuration.md).

Phase B also surfaced the index to the Nextcloud unified-search
`files` provider: after the (unchanged) filename hits, content
matches are appended in bm25 order, deduped by path against the
name hits, each carrying a snippet excerpt (single-line,
whitespace-collapsed, capped at 240 bytes with a UTF-8-safe
cut and trailing ellipsis) shown as the entry subline in place
of the usual "in <folder>" text. Rows whose file has vanished
since indexing are dropped by a stat check, so stale content
never renders. A query term is whitespace-tokenized into
quoted phrases joined by AND (same stemming as contains);
filenames still rank first, exactly as pinned by the existing
provider tests.
