# DASL SEARCH (RFC 5323) -- implementation draft

Status: draft for review. Not yet implemented. Target: unblock the
Nextcloud iOS media tab ("search in progress" forever), which issues
`SEARCH /remote.php/dav` and currently gets `405`.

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
  (`src/core/dav.c`). Both adapters funnel through `dav_dispatch`,
  so one core handler serves standalone + h2o + Nextcloud mounts.
- `REPORT filter-files` (`src/core/report.c`) already walks a
  subtree with `dav_collect_props_memo` + `dav_write_prop_response`
  and caps output at `REPORT_MAX_LIMIT` (100000). The SEARCH walk
  reuses exactly this machinery; only the predicate differs
  (evaluated WHERE tree vs. favorite flag).
- Props available per resource via `dav_collect_props`: DAV live
  props (displayname, getcontenttype from `meta->content_type`,
  getlastmodified from `mtime_ns`, getetag, resourcetype, size via
  `oc:size` on the Nextcloud layer) plus dead props (`oc:favorite`
  etc.). `nc:upload_time` / `creationdate` /
  `nc:metadata-photos-*` are **not** collected today -- see Sec. 6
  for what each needs.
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

`dav_dispatch` gains, next to `REPORT`:

```c
if (strcmp(m, "SEARCH") == 0)
    return dav_search_handle(store, req, resp, mount_prefix);
```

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

Scope hrefs map with the existing `href_to_store(mount, ...)`
helper (`report.c`): strip scheme/authority and mount prefix,
normalize. `/files/{user}/...` under the Nextcloud mount resolves to
the files subtree exactly like PROPFIND hrefs; `/remote.php/dav`
itself (arbiter) maps to the store root of the *files* delegate on
combined stores -- the combined store's list/stat already merge
principals, but search scope `/` must not descend into
`/principals/...` or the virtual inbox/outbox. Rule: when the store
is combined/prefixed, recursive walks skip (a) the principals
prefix container subtree and (b) virtual scheduling collections,
mirroring the root-listing suppression in `comb_list`. Simplest
correct implementation: prune those two names in the walk when
the walk root is the store root (same predicates as the listing
fix). File-store-only deployments (plain fs) search everything,
like upstream.

### 4.2 Predicate evaluation

Evaluate the WHERE tree per candidate against its collected
`dav_prop_list_t` (collected once per candidate, reused for output
-- no double collect):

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
| `nc:metadata-photos-original_date_time` | datetime (epoch int) | iOS sends bare epoch; prop absent today -> undefined |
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
`creationdate`/`upload_time`: epoch seconds (unknown today -> see
Sec. 6; treat as undefined until the props exist, which makes
`search_supports_*` advertising premature -- flip those two
capability fields to match reality in the same change, or
implement the props; see open questions).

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

## 5. Interaction with Nextcloud routing

SEARCH on `/remote.php/dav` (arbiter) is **not** a Nextcloud
route -- it must fall through `dav_nextcloud_is_request` to core
dispatch with the files store path as scope source. Verify the
h2o gate: `dav_nextcloud_is_request` returns false for non-OCS,
non-files paths, then `dav_dispatch` handles SEARCH -- the scope
href `/files/{user}/...` is body data, mapped by `href_to_store`
against the mount. Standalone adapter mirrors this. No changes
needed in `src/nextcloud/` except possibly capabilities honesty
(Sec. 6).

One trap: the request path `/remote.php/dav` stats as the
combined-store root; tests must not assume `req->path` is the
scope. Body scope wins; request path is only the mount anchor.

## 6. Missing props: what each needs

Three props the media query touches do not exist today. They are
very different sizes of work; treat them as separate tranches,
in this order.

### 6.1 `nc:upload_time` -- trivial, do with SEARCH

Emitted nowhere today, but the storage already exists:
`X-OC-CTime` on PUT is persisted as the `oc:creationtime` dead
prop (`src/nextcloud/nextcloud.c`, in the post-PUT header
handling), and dead props merge into every collect.

Work: in the Nextcloud prop-injection layer (the `NC_ADD` helpers
building `oc:id`/`oc:size`/... in `src/nextcloud/nextcloud.c`),
emit `nc:upload_time` (epoch seconds; NextcloudKit reads it as a
double) from the `oc:creationtime` dead prop when present, else
from `meta->mtime_ns` seconds. No store changes, no
`dav_meta_t` changes. This also makes the already-advertised
`search_supports_upload_time: true` capability honest. Note it
must land in the 200 propstat for the SEARCH select to decode --
injection into the collected list (as `oc:id` etc. already do)
achieves that; emitting it only on the files mount (not core
dav) matches upstream, whose upload_time is a files-app prop.

Do not conflate with `oc:creationtime`: upstream's filecache has
no separate client-CTime column -- `upload_time` *is* the
server-side upload timestamp, and `X-OC-CTime` is how desktop
clients supply it. Our dead prop is the right backing store.

### 6.2 `D:creationdate` -- small store change

Today the name appears only in the PROPPATCH read-only live-prop
list (`src/core/dav.c`); nothing emits it (PROPFIND puts it in the
404 propstat).

Work:

- Add `int64_t ctime_ns` (epoch ns, 0 = unknown) to `dav_meta_t`
  (`include/alldav/dav.h`). Touches every backend that fills
  meta: fs store stat/list sites in `src/store/fs.c`, vdir in
  `src/store/vdir.c`, combined-store synthetic entries, and any
  test doubles. Each fill records birth time when the platform
  reports it (`st_birthtim` on BSD/macOS, `statx` btime on Linux)
  and leaves 0 otherwise.
- Emit in `dav_collect_props` next to `getlastmodified`, RFC 7231
  format, only when `ctime_ns > 0`.
- Fallback policy when birth time is unavailable: **omit**
  (undefined). SEARCH comparisons against an omitted prop are
  false and `is-defined` is false, which is honest; mirroring
  mtime would fabricate data. (Upstream DB `creation_time` is
  the insertion time -- for files synced in bulk that is usually
  close to mtime anyway, but we should not guess per-file.)
- Deployed storage (FreeBSD/ZFS on redstar) reports birth time,
  verified; WSL/ext4/tmpfs test trees often do not -- unit tests
  must not assume presence.

This prop also benefits plain PROPFIND clients (it is a standard
DAV live prop we currently 404). Independent of SEARCH; can land
before or after.

### 6.3 `nc:metadata-photos-*` (capture date, GPS, live photo) -- the real project

Nothing exists: no EXIF parsing anywhere in the tree, no libexif
dependency (not present on redstar or the mercury build VM;
CMake finds only libical/libargon2/OpenSSL today),
`content_type_for()` is a small extension table.

What's needed, in dependency order:

1. **Parser.** Read `DateTimeOriginal` (ExifIFD 0x9003) +
   `OffsetTimeOriginal` (0x9011) for
   `nc:metadata-photos-original_date_time` (epoch int -- iOS
   sends/compares bare epoch seconds); GPS lat/long rationals
   for `nc:metadata-photos-gps`; `metadata-files-live-photo`
   is a content-id string for paired HEIC/JPEG+MOV live photos.
   JPEG APP1/TIFF IFD parsing is the core; HEIC/HEIF `Exif`
   boxes are a second parser of comparable size (iOS captures
   are frequently HEIC, so JPEG-only may disappoint). Options:
   hand-rolled minimal reader (no new dependency, bounded
   surface, fuzz the parser like the XML one) vs libexif
   (CMake `find_package`, packaging updates for DEB/RPM/FreeBSD
   port, new gate failure modes). Leaning hand-rolled JPEG
   first, HEIF second.
2. **Where computed.** PROPFIND-time extraction opens every
   image on every listing -- I/O and page faults per photo
   folder. Upstream indexes into the DB (files_metadata /
   `metadata-photos`) precisely to avoid this. Proper shape
   here: extract on PUT (Nextcloud layer, next to the
   checksum/`X-OC-CTime` handling) and lazily on first collect,
   persisting results as dead props (`nc:metadata-photos-*`
   in the existing `.props` sidecar mechanism, which already
   stores `oc:creationtime`/`oc:checksum`), invalidated when
   size+mtime change. A cache-miss extract reads only the file
   head (first ~64 KiB covers APP1 + ExifIFD offsets in
   practice; cap the read).
3. **Invalidation/MOVE/COPY.** Dead props already relocate with
   the sidecar logic used by trashbin/versions -- reuse, do not
   reinvent. PUT overwrite clears the cached props (same sites
   that clear `oc:checksum`).

Until this exists, capture-date media search returns no rows
and iOS falls back to modification-date search (already handled
client-side: empty capture set + successful fallback = correct
page, `complete` false only affects deletion-detection against
the cache). Cost: days, plus a dependency/format decision for
HEIF. Defer until capture-date ordering is actually wanted;
mtime ordering (with 6.1) covers the common case.

### Sequencing

SEARCH v1 ships with undefined semantics for all three
(comparisons false, `is-defined` false) **except** 6.1, which is
small enough to ride along. Flip `dav.search_supports_*` to match
reality per-tranche: `search_supports_upload_time` stays `true`
once 6.1 lands; `search_supports_creation_time` goes `false`
until 6.2 lands (it is currently advertised `true` with no prop
behind it -- fix in the SEARCH change). No capability exists for
metadata-photos; iOS probes it by trying and falling back, which
undefined semantics already satisfy.

## 7. Limits and safety

- Body parse caps already apply (`ad_xml_parse` defaults).
- WHERE operator cap 100 (upstream parity).
- Result budget `REPORT_MAX_LIMIT` (100000) rows collected;
  beyond that, truncate after sort (note in code comment).
- Walk prunes `.alldav.d` hidden segments implicitly via
  `store->ops->list` (fs store hides dot-segments from DAV
  listings) -- verify trashbin/versions/scheduling backing trees
  under `.alldav.d` never surface; combined-store pruning per
  Sec. 4.1 for principals + virtual collections.
- No writes, no locking interaction; pure read. Concurrent
  mutation during walk -> stat races yield skipped rows, same
  posture as `filter-files`.

## 8. Testing

Unit (`tests/unit/test_dav.c`, alongside `test_filter_files`):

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

Interop (`tests/interop/nextcloud_matrix.py`): SEARCH media query
over real HTTP on both adapters; assert rows + pagination headers;
assert empty-result 207.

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

## 10. Effort sketch

- `search.c` (~600-800 lines incl. evaluator + walk + sort):
  1 focused session.
- Wiring (`dav.c` dispatch + OPTIONS, `internal.h` decl): trivial.
- `nc:upload_time` emission (Sec. 6.1): ~30 lines in the Nextcloud
  prop-injection layer + tests.
- Tests unit + interop: comparable to `filter-files` tranche.
- Docs/capabilities fixups: small.

No new config, no on-disk format changes, no schema. Reversible:
removing the dispatch branch restores today's 405. (`creationdate`
6.2 and EXIF 6.3 are separate follow-up tranches, not part of this
effort sketch.)
