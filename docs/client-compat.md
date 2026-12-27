# Client compatibility: stock oracle, captures, and capabilities contract

Status: prototype landed 2026-12-23 (`tests/interop/nextcloud_oracle.py`
against pinned stock 33.0.10.1, SQLite, PHP built-in server;
see Sec. 11a/11b/11c for the first-run, unified-search, and
preview findings). Sec. 7 capabilities inventory completed
2026-12-25 (Sec. 11d); the three production-discovered iOS
SEARCH body shapes are tracked fuzz seeds.
Real-client captures and gate promotion remain open. Target: replace
feature-by-feature discovery from production client reports with
a repeatable compatibility pipeline.

The immediate evidence is the December 2026 iOS SEARCH sequence:

- `1c8e43c`: the real iOS request body contained XML comments; our
  strict parser rejected otherwise valid client input.
- `79b43c9`: iOS used a mount-relative SEARCH scope href; our
  parser required the full mounted form.
- `a6416dc`: `nc:has-preview` was absent from the 200 propstat,
  leaving the media search loop without its termination signal.

The existing `nc-matrix` SEARCH fixture now covers the third
contract, but it is still a hand-written approximation of a client
request. For example, its body omits the comments and uses the
full `/remote.php/dav/files/{user}` scope form. This draft turns
those one-off discoveries into a corpus driven by the server
contract clients actually target and by requests real clients
actually send.

## 1. Principles

1. **Stock Nextcloud is the protocol oracle.** Clients are written
   against stock-server behavior, including its permissive parser
   choices and response shapes. A pinned stock server provides
   ground truth without inferring intent from client source alone.
2. **Real-client captures are the request oracle.** A capture
   records the method, URL, headers, body, sequencing, and client
   state transitions that a handwritten fixture may miss.
3. **Compatibility is not byte equality.** AllDAV deliberately
   omits capabilities and endpoints it does not implement. The
   goal is that every omitted feature follows a tested client
   fallback, and every implemented feature matches the observable
   contract that clients consume.
4. **Unknown diffs are classified, not silently normalized away.**
   A diff becomes one of: implement, intentional omission with a
   tested fallback, test-harness normalization, or stock-version
   drift. Unclassified diffs block promotion of a corpus section
   into the blocking gate.
5. **Promotion is earned by stability.** New oracle coverage starts
   non-blocking, produces a reviewed worklist, and moves into
   `nc-matrix`, the fuzz corpus, or a new gate stage only after
   its normalization and expected-diff rules are stable.

## 2. Current coverage and gaps

Existing assets:

- `tests/interop/nextcloud_matrix.py` covers the hand-modeled
  Nextcloud contract on both adapters, including discovery,
  capabilities, file operations, chunking, comments, trashbin,
  versions, public links, login flow, DASL SEARCH, and per-user
  mode.
- `tests/interop/nextcloudcmd_smoke.sh` runs the stock desktop
  client against both adapters, but only as a manual smoke script:
  upload, download, and idempotent resync. It is not currently a
  gate stage.
- Header/pagination behavior for SEARCH is asserted in
  `nc-matrix`, including `nc:has-preview` in the first propstat.
- DESIGN Sec. 14 already calls for recorded client flows on pinned
  client versions; this draft supplies the capture and replay
  mechanism that the current hand-written matrix does not.

Gaps this design addresses:

- Request bodies and header sets are authored from our current
  understanding, so unknown client grammar is discovered only in
  production.
- Response assertions are point checks. They do not systematically
  compare propstat placement, emitted header sets, OCS envelope
  keys, status/error shapes, or capability trees against stock.
- The minimal capabilities document is intentional, but its
  fallback consequences are not represented as an enumerable
  contract. A missing capability is safe only if the client's
  fallback has been exercised.
- The desktop smoke test proves sync outcomes, not the wire shapes
  that led to them.
- Parser permissiveness bugs are fixed case by case instead of
  becoming seeded fuzz corpus entries.

## 3. Pipeline overview

```text
pinned clients + seeded accounts/files
              |
              v
     stock Nextcloud server
        |              |
        |              +--> sanitized request captures
        v
 normalized oracle responses
        |
        +--> differential runner ----> classified diff report
                     ^                         |
                     |                         v
              alldav adapters       implement / omit-with-fallback
                     |                         |
                     +--------- replay fixtures +
                               nc-matrix promotions
```

The live desktop client should also run directly against alldav
through the existing smoke script. That remains an end-to-end
client test; it does not replace capture/replay, because live
clients introduce version, timing, and local-state variability
that the gate should not have to absorb.

## 4. Stock-server oracle

### 4.1 Version and installation pin

- Pin one stock Nextcloud release line and server image/package
  digest. AllDAV advertises protocol version `33.0.0`
  (`DAV_NC_PROTOCOL_VERSION`), so the first oracle pin should be
  the corresponding stock 33.x release unless a deliberate
  target-version change is recorded.
- Seed the oracle deterministically: fixed users, app passwords or
  test credentials, directory tree, file bytes, timestamps where
  the client contract permits setting them, favorites/shares/
  comments where relevant, and capability configuration.
- Record server configuration that affects wire behavior: enabled
  apps, sharing/public-links settings, preview settings, overwrite
  behavior, and relevant `config.php` values. Oracle results are
  meaningful only beside that fixture manifest.
- Treat a stock upgrade as a test-data change: regenerate the
  expected corpus, review the diff, and update the pin in the same
  change that records it. Do not float on `latest`.

### 4.2 Corpus ownership

The oracle corpus is not one monolithic recorded session. Split it
by contract area so failures and expected diffs stay reviewable:

- discovery and capabilities (`/status.php`, OCS capabilities,
  user documents, well-known routes);
- authentication and session-adjacent endpoints actually used by
  pinned clients;
- files PROPFIND/GET/PUT/DELETE/MOVE/COPY and conditional headers;
- chunking and bulk upload;
- trashbin, versions, favorites/filter-files, comments;
- sharing/public links at the level alldav intends to support;
- DASL SEARCH, including pagination and propstat placement;
- unified search providers and search results;
- previews/avatars and other `/index.php/core/*` requests issued
  by pinned clients;
- error shapes for missing objects, forbidden writes, bad ranges,
  malformed XML, unsupported methods, and disabled features.

Each corpus entry names its client, client version, prerequisites,
seed state, request sequence, and normalization profile.

## 5. Real-client captures

### 5.1 Capture method

Capture on loopback against the seeded stock server through a
logging reverse proxy or equivalent test harness. Prefer direct
HTTP capture fixtures over TLS interception: the seeds and
credentials are synthetic, so credentials can be used over a
loopback-only test listener and then removed from stored fixtures.

Capture sessions should include the stateful sequences clients
actually perform, not isolated representative requests where
sequencing matters:

- first connection, discovery, capabilities fetch, identity fetch,
  initial PROPFIND, and login/app-password adoption;
- desktop sync up/down, conflict handling, chunked upload/download,
  and resume behavior supported by the pinned client;
- iOS/Android login, files listing, media search and pagination,
  manual/unified search, preview/avatar requests, upload, and
  background retry shapes that can be reproduced deterministically;
- browser/Web UI flows for endpoints that differ from API clients,
  especially preview URL spelling and sharing flows.

Device and emulator automation is not the gate mechanism. Capture
manually or semi-manually once per pinned client version, review
and sanitize the result, freeze it as a fixture, and replay it in
CI/local gates. Recapture on client major-version changes or when
the differential runner shows the fixture no longer represents
the pinned client.

### 5.2 Fixture format

Store captures as data, not executable client code. A fixture
should contain:

- fixture metadata: client name/version, stock version, seed
  identifier, capture date, scenario name;
- ordered requests: method, path/query, selected headers, body
  bytes or body-store reference;
- prerequisite mutations performed through the harness rather
  than by the captured client, when needed to establish state;
- expected normalized response or a reference to the oracle-run
  expectation;
- variable bindings for values learned during replay, such as
  ETags, file IDs, upload-session IDs, and pagination tokens.

Secrets, bearer/app credentials, cookies, CSRF tokens, real paths,
and personal data must be redacted or replaced with deterministic
test values before commit. Binary bodies should be referenced as
fixture files rather than embedded in a Python source file where
that improves reviewability.

### 5.3 Replay model

Replay in two modes:

1. **AllDAV replay:** send captured requests to each alldav adapter
   and compare normalized responses and final store state with the
   oracle expectation.
2. **Live-client smoke:** run `nextcloudcmd` directly against
   alldav for sync outcome coverage. Promote this script to a gate
   stage only under an explicit availability policy (Sec. 10).

Some requests cannot be replayed literally because they depend on
previous response values. The harness should support declared
bindings and substitutions instead of ad-hoc string edits in
individual tests. Where a client branches on an omitted capability
or endpoint, replay must continue through the fallback exactly as
the client would; a captured 404 followed by a successful fallback
is a valid compatibility scenario and should be asserted as such.

## 6. Differential runner and normalization

### 6.1 Comparison layers

Compare, in order:

1. HTTP status and status class.
2. Presence and values of contract headers (ETag, file ID and
   checksum headers, pagination headers, `Allow`, `WWW-Authenticate`,
   content type/range metadata, WebDAV capability headers where
   applicable).
3. Parsed body structure, not raw bytes where formatting is not a
   contract.
4. XML propstat placement: for each response resource, which
   requested properties are in the 200 propstat, which are in 404,
   and whether the first propstat contains the properties the
   client parser reads.
5. OCS JSON/XML key sets, value types, and envelope status fields.
6. Final observable state: file bytes, tree membership, relevant
   headers/metadata, trash/version/comment/share state, and
   idempotence on repeated operations.

### 6.2 Normalization profile

Normalization is explicit per scenario and should be as narrow as
possible:

- replace server-generated IDs, ETags, timestamps, upload-session
  IDs, tokens, and capability-document instance values with stable
  placeholders;
- canonicalize XML prefixes, attribute order, and insignificant
  whitespace while preserving element/propstat structure;
- parse JSON and compare typed values; optionallly canonicalize
  object ordering without hiding missing-key differences;
- sort collections only where the protocol provides no ordering
  guarantee; preserve order for SEARCH, comments, trash, versions,
  and other ordered contracts because clients observe it;
- normalize host/port/base-URL differences and URL encoding where
  equivalent;
- suppress volatile headers only by name and scenario, never by a
  global wildcard;
- compare binary download bodies byte-for-byte unless the scenario
  explicitly covers generation (for example previews), in which
  case compare format, dimensions, status, and bounded perceptual
  or fixture-specific properties rather than encoder bytes.

Every normalization rule should name why the value is volatile.
A normalization that hides a missing prop, header, key, or status
difference is a bug in the harness, not a compatibility decision.

### 6.3 Differential report

The runner emits a classified report grouped by scenario and diff
kind:

- status mismatch;
- missing or extra header;
- missing or extra body key/prop;
- propstat placement mismatch;
- value/type mismatch;
- ordering mismatch;
- final-state mismatch;
- harness/oracle instability.

Each diff receives a disposition before the scenario can be
promoted:

| Disposition | Meaning |
|---|---|
| `implement` | AllDAV should match stock for this contract. |
| `omit-with-fallback` | AllDAV intentionally omits the stock feature; the report links the exercised client fallback and the gating TODO/design. |
| `normalize` | Volatile value or representation, covered by a narrow normalization rule. |
| `stock-drift` | Expected difference caused by a stock/client version change; update the pin/corpus deliberately. |
| `harness-error` | Capture/replay does not establish equivalent state. |

Expected diffs are stored as reviewed data with a reason. They are
not a growing blanket allowlist: an expected-diff entry must be
scenario-scoped and must shrink when the corresponding feature is
implemented.

## 7. Capabilities contract

AllDAV's minimal capabilities strategy remains sound: advertise
only what is implemented so clients use documented fallbacks.
The differential corpus turns that strategy into an explicit
contract inventory.

For every stock capability key or block that pinned clients read,
record one of:

- `supported`: alldav emits the same key/type/value semantics and
  the endpoint behavior is covered;
- `absent-fallback-tested`: alldav omits the key and a captured
  client flow proves the fallback works;
- `absent-fallback-unknown`: alldav omits the key but no pinned
  client flow has proven the result -- this is a compatibility
  risk and a TODO item;
- `present-but-different`: alldav emits a key with different
  semantics; this requires the same scrutiny as a missing
  endpoint because clients may branch into code paths we have not
  implemented behind the flag.

Inventory (completed 2026-12-25 from the oracle EXPECTED list,
Sec. 11a; dispositions per the definitions above):

Supported (emitted with covered endpoint behavior):

- `activity.apiv2`: `["filters", "previews", "rich-strings"]`
  backed by the OCS activity API v2 handler over a per-user
  on-disk event stream (files-area writes record
  created/changed/moved/deleted/restored events, comment adds
  record `app=comments` rows, and public-link create/revoke
  record `app=files_sharing` rows; the iOS Details sheet
  composes its Activity tab only when this block is present).
  The stock 33+ `search`/`from`/`to`/`actor` parameters carry
  the stock validation messages and compose with every filter;
  `previews=true` emits real preview-route elements for
  existing previewable nodes. The `files_favorites` filter
  narrows by type and app like stock's type gate (the
  favorite-paths join is not implemented). The whole feature
  is gated by `[nextcloud] activity` (default yes): with it
  off, recording stops, the routes 404, and this block is not
  advertised.
- `files.comments`: true since 2026-12-26, backed by the Tier 2
  comments endpoints. Advertising it (with
  `files_sharing.api_enabled` below) is load-bearing beyond the
  comments surface: the iOS app's Details (info) sheet refuses
  to present at all unless at least one of its three capability
  gates passes, and with neither key advertised every Details
  tap fell through silently (diagnosed from the iOS app +
  NextcloudKit sources, Sec. 11f).
- `files_sharing.api_enabled`: true when a public-links dir is
  configured (the same gate as the `files_sharing.public`
  block), backed by the OCS shares routes (public-link CRUD).
  Group/user sharing keys (`group_sharing`, `resharing`,
  `default_permissions`, `sharee`, `user`) stay absent.
- `dav.chunking`, `dav.bulkupload`, `dav.public_shares_chunking`:
  chunked and bulk upload surfaces live on both adapters.
- `dav.search_supports_upload_time`: true, backed by
  `nc:upload_time` (dead prop `oc:creationtime`, else mtime).
- `dav.search_supports_creation_time`: true since the
  `D:creationdate` backing (`ctime_ns`) landed; the prop is
  omitted where the filesystem reports no birth time, and
  clients must still tolerate its absence per-resource.
- `dav.search_supports_last_activity` is the one stock dav key
  alldav omits (below).

Absent, fallback unproven (`absent-fallback-unknown`): no
pinned-client capture yet exercises the fallback branch, so
each stays a tracked risk until Sec. 5 capture lands the
named client flow:

- Whole stock-only blocks: `app_api`, `bruteforce`,
  `circles`, `downloadlimit`, `notifications`,
  `password_policy`, `provisioning_api`, `recommendations`,
  `systemtags`, `theming`, `user_status`, `weather_status`.
  Desktop/iOS clients hide these surfaces when the block is
  absent; capture of the desktop login flow is the proving
  evidence (Sec. 5.1).
- Stock-only keys inside shared blocks: `core.*` (pollinterval,
  reference-*, user locale, token creation), `dav.*` absence
  handling, `dav.search_supports_last_activity`, `files.*`
  (chunk limits, directEditing, forbidden names, version
  flags), `files_sharing.*` sub-keys beyond `api_enabled`
  (sharee/user policies, group sharing, resharing defaults).
  Absence reads as defaults/feature-off by documented client
  behavior; per-key client-branch evidence is pending capture.
- Unified-search providers `systemtags`, `circles`, `comments`,
  `settings_apps`, `settings` (files-only list; the other
  endpoints answer stock-shaped empty results, Sec. 11b) and
  the stock files-provider filter map beyond `term`.

Present-but-different:

- `core.status` embedded in the capabilities document (stock
  omits it there): clients ignore unknown keys; harmless
  superset, recorded in the oracle EXPECTED list.
- `productname` / `version.edition` carry alldav's own strings
  rather than stock's: server identity, not a contract key.

The capabilities diff is generated from the oracle, but the
inventory is curated: a key being absent from stock's document is
not a task, and a key being present in stock's document is not
automatically an implementation task. Client branch behavior is
the deciding evidence. `absent-fallback-unknown` entries move
to `absent-fallback-tested` only with a captured flow in the
Sec. 5 corpus; they never graduate by assumption.

## 8. Promoting coverage into the gate

Promotion proceeds in three steps:

1. **Capture/replay corpus:** real-client requests run against
   alldav in a non-blocking or reporting mode. Failures produce
   classified diffs and TODO/design links.
2. **Matrix promotion:** stable, deterministic scenarios move into
   `tests/interop/nextcloud_matrix.py` as explicit assertions,
   using captured bodies and the observed response contract. The
   hand-written SEARCH body should be replaced or supplemented by
   the verbatim iOS media and fallback bodies once captured.
3. **Parser hardening:** request bodies that exposed permissiveness
   requirements (comments, alternate href forms, header spellings,
   pagination variants) enter the tracked fuzz corpus for the XML
   and SEARCH-adjacent harnesses, with mutations in the existing
   fuzz stages. Differential fixtures find contract gaps; fuzz
   seeds guard the parser class that produced two of the three
   SEARCH fixes.

The desktop smoke script should become a gate stage when its
external-client dependency is priced and pinned like the tester
venv: record the required `nextcloudcmd` version/source, decide
whether absence is a loud SKIP or a failure, and include upload,
download, conflict, and idempotence checks in the stage contract.
Until then, keep it as a manual release/compatibility check and
use its captured wire flows in replay coverage.

No new gate stage is created by this draft alone. A stage name,
dependency policy, and `docs/gates.md` entry are added only when
the corresponding runner is implemented.

## 9. Versioning and maintenance

- Pin the stock server release/digest, desktop client version,
  mobile client versions, and capture fixture generation together.
  A fixture without versions is not reproducible evidence.
- Review the corpus on client major-version bumps. If recapture is
  not immediately possible, mark affected fixtures stale in the
  compatibility inventory rather than letting them imply current
  coverage.
- Oracle upgrades produce a diff review, not silent expectation
  rewrites. Expected-diff entries introduced by an upgrade need a
  disposition under Sec. 6.3.
- Client-specific quirks belong in scenario metadata, not in
  production code comments that outlive the evidence. Production
  fixes should cite the protocol/client behavior in code as they
  do today; the corpus retains the full proof.
- Keep captures synthetic. Never commit credentials or real user
  data from a production incident; reproduce the incident shape
  with seeded fixtures first.

## 10. Open decisions

1. **Oracle hosting in automation:** local container/podman,
   FreeBSD jail/package install, or CI service? Decide from the
   first harness prototype; the corpus format must not depend on
   the answer.
2. **Live desktop-client gate policy:** required, loud-SKIP, or
   manual-only? This is a dependency and runtime decision for
   `nextcloudcmd_smoke.sh` promotion.
3. **Capture tooling:** logging reverse proxy, client debug logs,
   or a small purpose-built capture runner? Prefer the option
   that records bodies and headers losslessly without requiring
   TLS interception on synthetic loopback fixtures.
4. **Mobile capture cadence:** manual recapture on major client
   releases is the draft assumption. Revisit only if a shallow
   automated mobile-client harness proves reliable.
5. **First promotion target:** discovery/capabilities and DASL
   SEARCH are the recommended first sections because they contain
   the demonstrated failures and enumerate the fallback contract.

## 11. Sequencing

1. **Oracle prototype:** boot pinned stock 33.x with the seeded
   fixture manifest; capture discovery/capabilities and one
   SEARCH scenario from the relevant client bodies.
2. **Differential runner:** normalization profiles, propstat-
   placement comparison, and classified diff reports.
3. **Capabilities inventory:** generate the stock-vs-alldav diff;
   mark each branch-relevant key supported, absent-fallback-tested,
   or absent-fallback-unknown.
4. **Client captures:** desktop sync flow first (scriptable),
   then iOS files/media/manual-search flows; freeze sanitized
   fixtures and replay bindings.
5. **Promotions:** replace hand-written SEARCH bodies with captured
   ones; add discovered parser-permissiveness bodies to fuzz seeds;
   decide and implement the `nextcloudcmd` gate-stage policy.
6. **Expand by contract area:** previews/avatars,
   sharing/public-link variants, error shapes, and
   client-version bumps enter through the same diff workflow
   instead of production bug reports. (Unified search entered
   via Sec. 11b.)

Exit criteria for the tranche: every known production-discovered
Nextcloud contract gap is either covered by a replay fixture or
listed as an intentional omission with a tested fallback, and no
capability branch used by a pinned client remains
`absent-fallback-unknown` without a tracked follow-up.

## 11a. First-run findings (2026-12-23 prototype)

Setup: stock `nextcloud-33.0.10.tar.bz2` (sha256
`427110b9...d7cae`, verified against the upstream `.sha256`),
static PHP 8.4.23, SQLite, `occ maintenance:install`, users
alice/bob, alice seeded with `media/{pic.jpg, clip.mp4,
note.txt, sub/pic2.png}` at mtime 1700000000. AllDAV side: the
standalone adapter over an identical tree. Runner:
`tests/interop/nextcloud_oracle.py` (discovery + 5 SEARCH
scenarios). Final state: 96 diffs, 0 unclassified.

Implemented from the diff (same tranche):

- `oc:fileid` and `oc:favorite` were 404-propstat on alldav,
  200-propstat on stock (`favorite` reads `0`). Both are now
  injected (`fileid` = the `oc:id` mint; `favorite` = `0`
  unless a stored dead prop says otherwise). The fileid half
  also satisfies the emission prerequisite in
  `docs/thumbnails-design.md` Sec. 3.
- The extension content-type table had no video/audio types:
  `.mp4` guessed `application/octet-stream`, so the media
  query's `video/%` arm could never match (stock: `video/mp4`).
  Table extended (mp4/m4v/mov/webm/mkv/avi, mp3/wav/m4a/ogg/
  flac, webp/bmp/tif/heic/heif/svg); the pre-existing unit
  expectation that mp4 must NOT match was flipped.

Classified expected diffs (recorded in the runner's EXPECTED
list with reasons): stock-only capability blocks (activity,
app_api, bruteforce, circles, downloadlimit, notifications,
password_policy, provisioning_api, recommendations,
systemtags, theming, user_status, weather_status) and
stock-only keys inside shared core/dav/files/files_sharing
blocks -- the Sec. 7 inventory, all `absent-fallback` pending
client-capture confirmation; alldav's extra `core.status`
embedding (harmless superset); stock 404 on the arbiter
full-mount scope and 501 on files-addressed SEARCH (alldav
superset, both forms answered); `has-preview` on the fake-bytes
seed clip.mp4 (stock `false` because it cannot decode the
seed; alldav `true` by type -- narrowing is a thumbnails
phase-4 decision); charset quoting in Content-Type
(representation normalization).

Not yet covered: real-client captures (Sec. 5), avatar
request shapes, and the `nextcloudcmd` gate-stage decision
(Sec. 10). The oracle is a prototype harness, not a gate stage.

## 11b. Unified-search findings (2026-12-23 second run)

Scope added: provider list (JSON + XML), files search
(entries, cursor pagination), the five known stock providers'
empty-result shapes, unknown-provider envelope, v1 meta,
anonymous 401. Runner state: 129 diffs, 0 unclassified.

Implemented from the live stock contract:

- `GET /ocs/v{1,2}.php/search/providers` is **not** behind the
  OCS-APIRequest gate on stock (anonymous gets 401 from auth,
  not 412) and **is** authenticated-only: alldav keeps both
  properties (never joins the anonymous discovery bypass).
- The list holds six stock providers by default. Alldav
  advertises only `files` (order 5, `triggers: ["files"]`,
  filters `{term}`). The other five search endpoints still
  answer with stock's exact empty shape (name, isPaginated,
  entries `[]`, cursor `null`; circles is paginated with
  cursor 5), so a client hard-coding a provider id gets a
  well-formed envelope instead of a 500. A genuinely unknown
  id keeps stock's 500 with meta statuscode 996 (message
  `Internal Server Error\n`).
- Files search: stock orders by internal file order; alldav
  returns path-sorted entries. The cursor echoes
  `offset+limit` on both sides (default limit 5; limit <= 0
  falls back to 5 on alldav, matching stock's observable
  behavior with `limit=0`). Ordering across pages is not
  contractual for clients, so the runner compares the walked
  union plus page count rather than per-page sets.
- Stock synthesizes `metadata-photos-original_date_time` from
  file mtime when a photo has no EXIF (observed on the
  text-bytes rootpic seed); alldav now parses JPEG EXIF capture
  dates (docs/search.md Sec. 6.3) but does not synthesize from
  mtime, so the prop 404s exactly where stock fabricates it.
  Classified expected; the iOS media search tolerates both
  placements.

Classified expected diffs (runner EXPECTED list): the five
stock-only providers in both JSON and XML lists; the ten
stock-only files-provider filters beyond `term` (JSON and
XML); theming icon `?v=` hashes (per-install, stripped by
normalization); the EXIF-less `original_date_time` placement
above. Stock's welcome files were removed from the oracle
seed so SEARCH row sets compare like-for-like (the runner's
precondition); terms for unified-search scenarios were picked
to hit only the seeded media tree on both sides.

## 11c. Preview findings (2026-12-23 third run)

Scope added: `/index.php/core/preview` (by `fileId`) and the
`preview.png` `file=` form: public shapes (success headers,
HEAD, `If-None-Match`), both seeds (`real.png` decodable by
both stacks, `pic.jpg` JPEG), undecodable targets (text
file, collection), `mimeFallback=1`, and error shapes
(unknown fileId, missing fileId, `x=0`, POST, anonymous).
Runner state: 161 diffs, 0 unclassified.

Live stock contract confirmed in the oracle (design in
`docs/thumbnails-design.md`):

- Both spellings answer 200 with the **source container
  preserved** (`image/png` for a PNG source), `ETag` over the
  served bytes, `Cache-Control: private, max-age=86400,
  immutable`, `Expires +1d`; HEAD and conditional GET behave
  identically. Sizes are bucketed server-side with **no
  upscale past the source** (a 512 request against a 64x48
  seed returns the 64x48-class bytes).
- Undecodable files (text) get a **200 mime-icon PNG**;
  undecodable images with `mimeFallback=1` get
  **303 to `/core/img/filetypes/image.svg`**; collections and
  unknown ids get **404 `[]`**; missing fileId and `x=0` get
  **400 `[]`**; POST gets **405** with no `Allow` header;
  anonymous gets 401.
- The oracle's PHP GD has no JPEG support: stock 404s the
  JPEG seed above. Alldav serves it. That is an oracle build
  artifact, not a contract difference.

Implemented deviations, all EXPECTED-classified with the
reason in the runner: alldav always transcodes to
`image/jpeg` (body container differs from stock's preserved
format and from the icon renders); alldav scales into the
requested 32..2048 size-class box, upscaletolerant (stock
caps at cached bucket sizes); alldav answers the 404 `[]`
shape for undecodable targets instead of icon/303 renders;
alldav adds `Allow: GET, HEAD` to the 405. ETag values are
volatile-normalized by the runner (different bytes and hash
namespace: md5 stock, sha256 alldav).

## 11d. Capabilities inventory and SEARCH seeds (2026-12-25)

Sec. 11 step (3) completed from the oracle EXPECTED data: the
stock-only blocks and keys of Sec. 11a now carry explicit Sec. 7
dispositions (rewritten Sec. 7). No entry claims
`absent-fallback-tested`: without a captured pinned-client flow
(step 4), every omission stays `absent-fallback-unknown` with
the proving capture named (desktop login flow for the whole
blocks). That is deliberate: the three December production
incidents were all cases where an assumed fallback was wrong.

Sec. 11 step (5), parser hardening half: the two production
SEARCH body shapes are now tracked fuzz seeds in
`tests/fuzz/corpus/xml/` (`ios-search-media-comments`,
`ios-search-media-mountrel`), replayed by the `fuzz-seed` gate
stage through `fuzz_xml`. They guard the permissiveness class
behind `1c8e43c` (XML comments in the body) and `79b43c9`
(mount-relative scope href) at the parser level; `a6416dc`
(has-preview termination) is a response-shape contract and
stays covered in `nc-matrix`. The hand-written matrix bodies
stay as they are: a seed that only the fuzzer parses does not
replace an end-to-end contract assertion.

Still open: Sec. 5 real-client captures (desktop first, then
iOS; needs `nextcloudcmd` / a device, neither is available in
the current environment), the `nextcloudcmd` gate-stage policy
decision (Sec. 10.2), and oracle hosting in automation
(Sec. 10.1).

## 11e. EXIF metadata formats (2026-12-26)

Stock 33.0.10.1 probed live (pinned oracle, Sec. 4.1); formats
recorded verbatim from `apps/photos` (`ExifMetadataProvider`,
`OriginalDateTimeMetadataProvider`) and wire captures:

- **GPS** (`nc:metadata-photos-gps`): real child elements
  under the prop, `<latitude>48.208333333333</latitude><longitude>2.3520833333333</longitude>`
  for a 48deg12'30" / 2deg21'7.5" fixture. Numbers are PHP
  float strings (precision 14; exponent form `1.0E-5`:
  uppercase E, no zero-padded exponent, mantissa always
  dotted). `<altitude>` follows when GPSAltitude is present
  (signed by GPSAltitudeRef; altitude 0 is skipped by the
  builder). An `<nc:metadata-photos-place>` reverse-geocoded
  sibling exists on stock; alldav omits it (no geocoder).
- **Capture date** (`nc:metadata-photos-original_date_time`,
  bare epoch int): EXIF `DateTimeOriginal` parsed as UTC wall
  clock; `OffsetTimeOriginal` is surfaced by PHP's exif reader
  as an uninterpreted tag and **not** applied (fixture
  `2023:07:15 13:59:47 +02:00` -> 1689429587 = the UTC reading,
  oracle-confirmed). Fallback chain for image/video mimes
  only: filename regexes `^[A-Z]{3,4}_(\d{8}_\d{6})`
  (`Ymd_Gis`) and `^(\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}).+`
  (`Y-m-d-G-i-s`, trailing `.+` required), then file mtime,
  then upload time. Stock generates these at PUT/scan time
  into its metadata table (`oc_files_metadata`); metadata
  generation is driven by `NodeWrittenEvent` on PUT, and
  `occ files:scan` only regenerates with `--generate-metadata`.
- **Live photo** (`nc:metadata-files-live-photo`): no
  server-side pairing exists in stock 33 (whole-tree search:
  only the PROPPATCH handler in `FilesPlugin` touches the key;
  it is registered `EDIT_REQ_WRITE_PERMISSION`, stored as a
  string, echoed verbatim, and drives `oc:hidden` for .mov
  peers). Initial pairing is entirely client-side (the iOS
  app PROPPATCHes the peer fileid). Alldav matches with zero
  live-photo code: generic dead props round-trip the value.
  Stock additionally syncs the pairing on move/delete via a
  listener; that lifecycle maintenance is not mirrored.

Implementation followed in alldav the same day (docs/search.md
Sec. 6.3 steps 4-6): GPS dead prop with PHP-formatted numbers,
the EXIF -> filename -> mtime chain computed live at collect,
and unit/matrix pins for the live-photo echo. The differential
runner (`tests/interop/nextcloud_oracle.py`) went from 21
unclassified diffs to 0 with the EXIF diffs closed; remaining
classified items are documented in its EXPECTED list (fuzz-seed
`gps.jpg` is rejected by PHP's exif reader but accepted by
alldav's parser; standalone-adapter auth artifacts).

## 11f. iOS Details sheet fall-through (2026-12-26)

Report: tapping Details in the Nextcloud iOS app did nothing
(no sheet, no error). Diagnosed from the iOS app and
NextcloudKit sources (no device capture; Sec. 5 status
unchanged):

- The file-list context menu always offers Details; the tap
  calls `NCCreate.createShare(page: .activity)`, which first
  re-reads the file (`readFileOrFolder` Depth:0 PROPFIND with
  the NKProperties prop list; alldav answers 207 well-formed,
  same shape class as stock) and then composes the sheet tabs
  from capabilities.
- Tab composition (`NCInfoPagingTab` = activity/sharing/
  details): activity drops when `capabilities.activity`
  (the apiv2 list) is empty; sharing drops when
  `!fileSharingApiEnabled` (`files_sharing.api_enabled`);
  details drops when governance is absent (absent on stock
  33 too). If the page list ends up empty, `createShare`
  returns before presenting: the tap falls through. A second
  guard in the sheet's `viewWillAppear` dismisses instantly
  unless sharing-API, comments, or activity is advertised.
- Alldav advertised none of the three (no activity block by
  design, `files_sharing` block without `api_enabled`,
  `files` block without `comments`), so the sheet could
  never present, while stock 33 keeps the activity tab.

Fix (capabilities only, both backed by implemented handlers):
advertise `files.comments: true` (Tier 2 comments endpoints)
and `files_sharing.api_enabled: true` under the existing
public-links-dir gate (OCS shares routes). The sheet then
presents with the sharing tab (activity and governance tabs
absent, as the app composes for any server without them).
Stock caps verified live against the pinned oracle:
`files.comments=true`, `files_sharing.api_enabled=true`,
`activity.apiv2` present, `governance` absent. Pinned in
unit caps assertions and the nc-matrix capabilities checks.
Residual: the activity tab and its API remain unimplemented
(`absent-fallback-unknown` for the block, Sec. 7); whether the
sharing tab's every sub-flow matches stock is covered only
to the extent the matrix public-links section exercises it,
not by a device capture.

Postscript (same day): iOS sign-in then broke in the wild --
the browser grant POST answered a bare 500 because a root-run
`alldav-admin` rewrite had flipped the app-password store file
to root-owned 0600, unreadable by the daemon, so the grant's
mint step failed silently. Two durable fixes landed with it:
the store saves (app-password, public-links, login-flow)
preserve the previous file's ownership across the atomic
rename (new files adopt the store directory's owner), via
`ad_file_owner_capture/restore` in alldav-util; and the
nextcloud layer gained an optional `diag` sink
(`dav_nextcloud_options_t.diag`, wired by both adapters to the
warn log / stderr) through which grant-store failures now
name the failing step. Regression: unit test drives an
unreadable store through the grant handler and asserts the
500 plus a credential-free diagnostic.

Postscript: with the sheet presenting, its Sharing tab showed
an "authentication required" banner. The tab fetches
`GET /ocs/v2.php/apps/files_sharing/api/v1/shares`, which
`dav_nextcloud_is_discovery_request` classified as anonymous
discovery, so the h2o adapter skipped authentication and the
handler's own caller check answered 401 to a properly
authenticated client (pin-user deployments masked it via the
options user). The shares route now joins unified search in
the authenticated-only carve-outs (stock 401s anonymous calls
there too); pinned by unit predicate checks and per-user
matrix checks (anon 401, authed 200) on both adapters.

Postscript 2 (same day): HEIF capture metadata. Stock's
`ExifMetadataProvider` routes every non-WebP image (HEIC
included; `image/heic` is in `IMAGE_MIMES`) through PHP
`exif_read_data`, which returns `false` for HEIF containers:
verified live against the pinned oracle (PHP 8.4.23) with a
libheif-valid HEIC carrying a proper Exif item (filename,
stream, and sections forms all false; JPEG control parses).
Stock HEIC files therefore take the filename -> mtime
fallback and never get GPS or a photos-exif array. Alldav
deliberately diverges: `ad_exif_parse_heif()` walks the
ISOBMFF item index and parses the Exif item, so HEIC/AVIF
files get true capture stamps and GPS (docs/search.md
Sec. 6.3). The differential oracle would classify the
resulting value diffs on HEIC seeds; its tracked seed set
carries no HEIC file, so no EXPECTED entry exists yet.

Postscript 3 (same day): OffsetTimeOriginal application.
Alldav now applies a valid `OffsetTimeOriginal` to a
well-formed `DateTimeOriginal` (UTC = wall clock - offset),
preferring the true instant over stock's naive UTC reading
(the 11e capture-date bullet above records the stock
behavior). Malformed offsets are ignored; the IFD0 DateTime
fallback stays naive (no paired offset tag). This is the
second deliberate divergence in this area, taken on the
same correctness-over-parity basis as HEIF extraction; the
differential oracle would classify the resulting epoch
value diffs on offset-carrying seeds (its gps.jpg entry
already covers the seed-file case).

Postscript 4 (same day): activity API v2 implemented. The
Activity tab of the Details sheet now composes (Sec. 11f
recorded the gate). `GET /ocs/v{1,2}.php/apps/activity/api/v2/`
answers the stock contract from a per-user on-disk event
stream (`<root>/.alldav.d/activity/<user>.ndjson`): files-area
writes (PUT create/change, MKCOL, MOVE/COPY, DELETE including
the trash move-in) append events at the dispatch write hooks,
and the handler serves filters (`all`/`self`/`by`/`filter`
with `object_type`+`object_id`, `files`), `since` pagination
in either sort direction, `X-Activity-Last-Given` /
`X-Activity-First-Known` / `Link` / `ETag` headers,
subject/subject_rich in the stock file shape, and preview
elements (icon placeholders for non-previewable nodes; real
preview-route URLs with the stock 250x250 parameters for
existing image/video/audio nodes). Empty pages answer 304,
unknown filters 404, exactly as stock. Not implemented: the
favorite-paths join behind `files_favorites`,
multi-user affected-user streams (single-user deployments
record under the pin user, which is also the actor the
subjects name), and non-files events beyond comment adds and
public-link create/revoke. The differential oracle's
`activity` EXPECTED entry now covers only value-level diffs;
its tracked scenario set has no activity feed yet, so no new
entry exists.

Postscript 5 (2026-12-27): the remaining activity surface
landed. The `search` / `from` / `to` / `actor` parameters
(stock 33+) validate with the stock messages (term 2-255
chars, actor at most 64, inverted range 400; timestamps clamp
to the signed 32-bit column range) and compose with every
filter, carrying into the `Link` next-page parameters;
`object_type`/`object_id` pair only when both halves are
present with a nonzero id, as stock requires. `previews=true`
emits the stock `getPreview` element shape: existing
previewable nodes resolve to the real preview route
(`/index.php/core/preview?forceIcon=0&a=0&x=250&y=250&fileId=..&c=..&mimeFallback=1`)
with the node's mime type and `isMimeTypeIcon=false`;
collections answer the `dir` icon form; other existing nodes
their real mime type with an empty source; missing objects
the mime type guessed from the path extension. Comment adds
record stock `app=comments` / `type=comments` rows ("You
commented on {file}") resolved through the persisted oc:id
walk, and comment deletes record nothing (stock publishes on
adds only); public-link creates/revokes over the OCS Sharing
API record `app=files_sharing` / `type=shared` rows ("You
shared {file} as public link", "You removed public link for
{file}"), and the `files_sharing` filter selects the
`shared` / `remote_share` / `file_downloaded` type set over
the sharing apps. The `files` filter applies stock's
change-type set (created/changed/deleted/restored; moves
surface under `all`), and `files_favorites` applies the same
type/app gate without the favorite-paths join.
