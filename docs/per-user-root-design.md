# Per-user document root -- design record

Status: implemented (2026-12-22). This note is the design record
for per-principal plain-files trees, mirroring the vdir tier's
per-principal roots (`collection-root/{uid}/...` under
`vdir_root`). Section 12 records the resolved decisions Q1-Q7;
sections 5-9 describe the shipped shape where they differ from
the original sketch (notably the `single_owner` quota op in
place of `owner_id` on delegates, Q4).

## 1. Problem and current state

Today there is one `[storage] root` and one `[dav] mount` per
daemon. That tree is shared: `/Documents/x.txt` is the same object
for every authenticated principal. Separation is a software
convention in the h2o adapter only:

- The owning principal of a path is its **first segment**
  (`rights_owner_of` in `src/server/davh2o.c`, `quota_root_for` in
  `src/core/dav.c`). `/alice/...` belongs to `alice`.
- `[rights] type = owner_only` (default) refuses cross-owner
  access with 403; `owner_write` allows reads; `authenticated`
  allows everything; a rights `file` grants by path prefix.
- The store itself (`libdavfs`, `src/store/fs.c`) is
  principal-blind: it walks `openat(O_NOFOLLOW)` from one root fd
  and knows nothing about users. The only store-internal owner
  concept is vdir `owner_id` (single-principal stores only).
- Nextcloud `files/{user}/...` is an identity mapping onto the
  same root (`src/nextcloud/nextcloud.c`): the `{user}` segment
  is validated (and pinned if `[nextcloud] user` is set) but
  stripped before dispatch, so `files/alice/Documents/x` and
  plain `/Documents/x` are the same object.
- Combined mode has a known wart: rights/quota attribution keys
  on the first segment, so under the canonical
  `/principals/{uid}/...` owner reads as `principals` (TODO.md).
  Harmless under `authenticated`, broken under `owner_only`.

Consequences:

- A folder named `Documents` at the root is shared by everyone;
  per-user privacy requires the operator to pre-create
  `/{uid}/...` trees and to pick `owner_only`. Getting the tree
  layout wrong (e.g. redstar's `/srv/data/mazen` personal tree)
  forces `type = authenticated`, i.e. no separation at all.
- Nothing enforces isolation at the storage layer: a rights bug
  or a new adapter path leaks the whole tree. There is no
  filesystem-level confinement (no per-user root fd, no
  `openat2(RESOLVE_BENEATH)` boundary per user).
- Quota is per first-segment, which only coincides with per-user
  when the tree is laid out that way.

Goal: give each principal a private document root on disk,
selected by the authenticated identity (never by the URL),
while keeping one daemon, one listener, and one mount.

## 2. Design principles

1. **Identity, not path, selects the root.** The authenticated
   principal (LDAP `uid` attribute / app-password user, already
   canonicalised by the adapter and stamped as
   `dav_request_t.principal`) picks the tree. The URL never
   contains a uid for files (see section 4).
2. **Store stays principal-blind.** `dav_store_ops_t` is
   path-only and must stay that way (core dispatch, fuzzing,
   library reuse). Per-user selection happens in a routing
   store wrapper, exactly like the combined store routes
   principals to vdir delegates today.
3. **Confinement at the fd, not just the check.** Each user's
   tree is opened as its own `dav_store_open_fs(root/{uid})`,
   so the existing `openat(O_NOFOLLOW)` walk is confined beneath
   that user's root fd. A routing bug can at worst misroute
   between users' delegate stores; it cannot escape into a
   sibling tree by path trickery, because delegate paths are
   re-rooted before they reach the walk.
4. **Default on, explicit opt-out.** `per_user_files` defaults
   to yes; shared root is the uncommon configuration and is
   selected explicitly with `per_user_files = no`. Shapes that
   cannot select by principal are refused at load (see
   section 12) rather than silently downgraded.
5. **Rights keep working.** `owner_only` etc. remain the
   authorisation policy; per-user roots make the default policy
   coincide with the storage layout instead of depending on
   operator tree discipline.

## 3. On-disk layout

Mirror the vdir shape under the existing `[storage] root`:

```
{root}/
  collection-root/            (existing, CalDAV/CardDAV)
    {uid}/...
  files-root/                 (new, plain files)  -- or {root}/{uid}/ directly, see Q1
    {uid}/
      Documents/...
      .alldav.d/              (spool, locks, props sidecars: per-user, as today per-store)
      .alldav.d/trashbin/     (Nextcloud trash, per-user)
      .alldav.d/versions/     (Nextcloud versions, per-user)
      .alldav.d/uploads/      (chunk sessions, per-user)
```

Notes:

- `.alldav.d` already lives under the store root (spool dir,
  lock table, trashbin, versions, uploads). With per-user
  stores each of those becomes naturally per-user with no code
  change in the Nextcloud layer beyond root resolution
  (section 6) -- a strict improvement: today trashbin/versions
  are shared across all users of the tree.
- The user segment on disk must pass `ad_segment_valid`
  (no leading dot, no `/`, no controls -- `src/util/uri.c`).
  LDAP uids that fail this cannot be provisioned; config
  should fail closed rather than silently flatten (see Q2).
- Provisioning: a user's files root is created lazily on first
  authenticated request (like vdir principal dirs), or eagerly
  by `alldav-admin`. Lazy creation must not create phantom
  users for arbitrary authenticated names before rights checks
  -- but authentication itself is the gate: only a successfully
  authenticated principal ever reaches routing. Unauthenticated
  requests never route to a user store (section 5).

## 4. URL space: what changes for clients

Two sub-designs; both keep `[dav] mount` semantics (mount is
stripped by the adapter before dispatch; hrefs are regenerated
with the mount prefix the client used).

### 4a. Preferred: identity-rooted mount (no uid in URL)

The DAV mount root **is** the caller's document root:

- `GET /dav/Documents/x.txt` as alice serves
  `files-root/alice/Documents/x.txt`.
- `PROPFIND /dav/` Depth 1 lists alice's top level only.
- Nextcloud `files/{user}/...` keeps its wire shape; the
  `{user}` segment is checked against the authenticated
  principal (already the behaviour when `[nextcloud] user` is
  pinned) and then selects that user's store. `files/bob/...`
  as alice is 403/404 even though bob's tree exists.

This matches how every deployed client already behaves (they
configure a server URL + credentials and discover from the
root), needs no client reconfiguration beyond the migration in
section 8, and removes the uid from file URLs entirely. CalDAV
discovery is unaffected: `current-user-principal` /
`calendar-home-set` still resolve under `/principals/{uid}/`
in combined mode, or `/` in single-principal vdir mode.

### 4b. Alternative: uid-prefixed mount

`/{uid}/...` (bare) or `/files/{uid}/...` (Nextcloud-style)
selects the tree and is stripped before dispatch -- i.e. today's
first-segment convention promoted to a routing rule, with the
segment verified against the authenticated principal.

Rejected as primary (kept as fallback spelling): it leaks uids
into URLs and hrefs, collides with real top-level folder names
(the combined store already has this exact collision problem
for bare principal aliases, solved there only by reserving a
canonical prefix), and forces every deployment to choose a
prefix. 4a has no collision because the uid never appears in
the URL.

### Anonymous and shared access

- Unauthenticated requests (discovery probes, public links)
  must not route to any user store. Discovery (`/.well-known/*`,
  `/status.php`, OCS capabilities) is answered before routing,
  as today. Public links already resolve to a grant-rooted
  sub-store (`dav_store_open_fs(subroot)`) and are unaffected.
- There is no cross-user file sharing in v1 of this design:
  a path in alice's tree is simply not visible to bob. Sharing,
  if wanted later, belongs in the rights-file layer or a
  future share surface, not in routing.

## 5. Store plumbing

### 5.1 Routing store (primary mechanism)

Add a per-user routing wrapper around `libdavfs`, modelled on
`dav_store_open_combined` (`src/store/fs.c`):

- `dav_store_open_fs_multi(fs_root)` (name TBD) holds a cache
  `uid -> dav_store_t *` of `dav_store_open_fs({fs_root}/{uid})`
  delegates, opened lazily under a mutex (same pattern as
  `comb_principal_for`), each with `dav_store_set_sched_virtual`
  semantics decided per Q4.
- The wrapper's ops need the **authenticated principal**, which
  the current `dav_store_ops_t` signatures do not carry (they
  take `(store, path, ...)` only). Options:
  1. **Request-scoped context op** (preferred): a new optional
     op or a wrapper-local thread-local/keyed by request --
     rejected, thread-locals do not survive the job-worker
     handoff cleanly and the store must not depend on adapter
     globals.
  2. **Adapter-side store selection** (see 5.2): the adapter
     picks the delegate store before dispatch and hands core
     that store directly. No store API change.
  3. **Principal-aware routing via a new op**: extend ops with
     a `route_principal` hook the adapter/core calls once per
     request. Cleanest long-term but touches every store
     signature or adds a parallel dispatch entry point.

  Recommendation: (2) for v1 -- it is exactly what the standalone
  adapter already does in multi-principal tester mode
  (`store_for_user(auth_user)` in `src/server/standalone.c`),
  and what the h2o adapter would do once per job after auth.
  The combined store remains for CalDAV/CardDAV routing; the
  two compose as: adapter selects (per-user fs store) OR
  (combined store) by URL space -- see section 5.3.

- Path rewriting: none needed in 4a. Delegate paths are the
  request's store paths unchanged, because the delegate root
  *is* the user's tree. (Contrast combined mode, which strips
  `{prefix}/{uid}`.) This is the big simplification: no
  re-rooting of member paths in listings, no alias-head checks.
- `owner_id` on a per-user fs delegate returns the uid (like
  vdir), which makes `quota_root_for` treat the whole delegate
  as the quota root (section 7) and lets core synthesise
  `mailto:{uid}@localhost` for scheduling if Q4 enables it.
- Unknown/unprovisioned uid: delegate open creates the dir
  (today's `dav_store_open_fs` does `mkdir_p_global`). That is
  acceptable post-authentication (section 3), but see Q3 on
  whether empty-tree auto-provisioning is wanted vs 404.

### 5.2 Adapter selection (h2o)

In the job worker, after successful authentication and **before**
rights/dispatch:

1. If per-user mode is on and the request is a files request
   (core DAV mount, not Nextcloud alias routes -- those select
   by their own `{user}` segment, section 6), resolve
   `principal -> delegate store` from a cache owned by the
   adapter (or a small `libdavfs` multi-root registry).
2. Rights checks then run against the delegate-relative path.
   Under `owner_only` the owner of every path in the delegate
   is the principal by construction; the first-segment owner
   extraction must be taught about per-user mode (owner =
   authenticated principal on delegate routes) or the check
   becomes vacuous-but-correct (delegate paths have no uid
   segment, so first-segment ownership would compare e.g.
   `Documents` against the principal and deny everything).
   Cleanest: `rights_owner_of` returns the principal when the
   store is a per-user delegate (mirrors today's vdir
   `[storage] uid` branch).
3. `req.principal` is already stamped for core quota; keep.

Unauthenticated/open mode (no auth backend configured): there is
no principal to select by. Per-user mode requires an auth
backend; config validation must refuse the combination (or
fall back to the shared root with a loud log line -- recommend
refuse, fail-closed like other strict config).

### 5.3 Composition with combined mode

Combined mode routes `/principals/{uid}/...` to vdir and
everything else to one fs store. With per-user files:

- `vdir_root` set + per-user files on: the fs delegate of the
  combined store becomes the per-user routing store. The
  combined router must hand the adapter-selected delegate to
  core, or the adapter must bypass combined for files paths.
  Simplest composition: adapter-level selection first (files
  requests go straight to the user delegate; CalDAV/CardDAV
  principal paths go to the combined store). The combined
  store's fs fall-through then only serves the legacy shared
  tree when per-user mode is off.
- `mount = /` + per-user files + combined: root listing merges
  become: caller's files (Depth 1) plus the hidden
  `/principals` container handling from combined mode. The
  Depth-1 merge logic in `comb_list` needs a per-user variant
  (caller tree only, no other users' top levels -- which is
  automatic since the delegate only sees its own tree).

## 6. Nextcloud layer

`libnextcloud` derives varous roots from `nc_store_root(store)`
(the first member of `fs_impl_t`): upload store
(`{root}/.alldav.d/uploads`), trashbin, versions, comment
sidecars, public-link sub-stores. With adapter-selected
per-user delegates (5.2):

- `nc_store_root(delegate)` is the user's files root, so all
  `.alldav.d` derivations become per-user for free. Upload
  sessions, trash and versions stop being shared across users
  (today they are keyed by user-in-path only where the code
  remembers to; the on-disk trees are shared).
- `files/{user}/...` routing: `{user}` must equal the
  authenticated principal (not merely `[nextcloud] user` pin).
  Mismatch -> `NC_ROUTE_NONE` (404) as today when pinned.
  Cross-user MOVE/COPY destinations in `files/{other}/...`
  likewise fail routing before dispatch.
- Chunk assembly MOVEs `uploads/{user}/{id}/.file` ->
  `files/{user}/...`: both resolve to the same delegate, so
  the rename stays intra-store (today's fast path preserved).
- Public links: token -> grant store path as today; the grant
  path is under the owner's tree, opened as its own sub-store.
  Unchanged, but note the grant's `path` is delegate-relative
  under per-user mode (migration, section 8).

## 7. Rights and quota under per-user roots

- `owner_only`: on delegate routes, owner == principal by
  construction; the check is retained as defence-in-depth
  (catches adapter mis-selection). On combined principal paths
  it still needs fixing (the `principals` first-segment wart):
  `rights_owner_of` should parse `{prefix}/{uid}` (and bare
  aliases) when it can prove the path routed to vdir. That fix
  is independent and arguably should land first.
- `owner_write` / `authenticated`: semantics unchanged inside a
  delegate; `authenticated` across delegates is meaningless
  (bob has no route to alice's tree at all), which is the
  point. Document that `authenticated` no longer implies
  cross-user file access.
- `file` grants: collection prefixes become delegate-relative
  (`user:collection:perms` with collection in the user's own
  tree). Cross-user grants (`alice:/bob/...`) stop resolving;
  a future shared-folder feature would reintroduce them
  deliberately. Migration must rewrite existing grant files.
- Quota: with delegate `owner_id == uid`, `quota_root_for`
  returns `/` (whole delegate) -- correct per-user accounting
  with no core change. PROPFIND quota props and `oc:quota`
  report against the caller's tree only. The combined-mode
  first-segment wart disappears for files entirely.

## 8. Configuration

New keys, all optional, strict-schema (unknown keys fatal):

```ini
[storage]
root = /srv/data          ; existing: the parent of per-user roots and/or shared tree
# per_user_root = yes     ; files served from {root}/{uid}/ (or files_root below)
# files_root = /srv/data/files   ; alternative: separate parent, {files_root}/{uid}/
```

Decisions needed (see open questions):

- One boolean (`per_user_files = yes`) reinterpreting `root` as
  the parent, or a separate `files_root` parent so the shared
  tree and per-user trees can coexist during migration?
  Recommendation: separate `files_root` parent, defaulting to
  `{root}` when unset types are validated mutually exclusive
  with `[storage] uid` (single-user vdir; per-user files is
  meaningless there) and combinable with `vdir_root`.
- Validation: per-user mode requires an auth backend
  (LDAP or app passwords) -- refuse at startup otherwise.
  Requires `root`/`files_root` to exist or be creatable by the
  dropped-to user (same rule as log file today).
- Example (redstar-style combined, migrated):

```ini
[storage]
root = /srv/data/shared          ; stays for any legacy shared paths
files_root = /srv/data/users     ; {files_root}/{uid}/Documents/...
vdir_root = /var/db/radicale/collections
[dav]
mount = /
[rights]
type = owner_only                ; now coincides with storage layout
```

Standalone/test adapter: `ALLDAV_PER_USER_FILES=1` (with
optional `ALLDAV_FILES_ROOT=<parent>`), plus the existing
`ALLDAV_UIDS` multi-principal mode stays as-is (vdir-only
tester mode). Shipped config uses
`[storage] per_user_files` (default yes) and
`[storage] files_root`; see section 12 for the default
decision.

## 9. Migration

1. Operator picks parent dir; per-user trees start empty (or
   seeded by moving `/{uid}/...` subtrees from the shared tree --
   a plain `mv` by the operator, since today's convention is
   already `/{uid}/`).
2. Flip config, restart (mode is store-open-time state;
   SIGHUP reload is out of scope v1, like `[auth_ldap]`).
3. Clients: none. URLs unchanged (4a). Sync clients see their
   own tree at the same URL; a client configured against the
   shared tree root (`/Documents/...` for a user whose files
   were at shared-root `/Documents/...`, redstar today) sees an
   empty tree until files are moved -- this is the one breaking
   case and must be called out in release notes / upgrade docs.
4. Rollback: flip config back; per-user trees are plain
   directories, shared tree untouched.

## 10. Non-goals (v1)

- Cross-user shares / shared folders (later layer, section 4).
- POSIX uid mapping / setuid-per-request (daemon runs as one
  user; confinement is by root fd, not credentials).
- Group trees, service accounts with no directory, anonymous
  drop folders.
- SIGHUP-live mode switching.

## 11. Implementation sketch (order of work)

1. Fix `rights_owner_of` for combined principal paths
   (independent wart; needed either way).
2. `libdavfs`: multi-root registry or
   `dav_store_open_fs_multi` + delegate cache; `owner_id` on
   delegates; unit tests (two users, disjoint trees, `..` and
   symlink escapes stay confined).
3. Config: `files_root` / `per_user_files` schema + validation
   (mutual exclusions, auth-required), `-t` output.
4. h2o adapter: post-auth delegate selection for files
   requests; rights owner = principal on delegate routes;
   standalone env mirror.
5. Nextcloud: `{user}` == principal enforcement on files/
   uploads routes when per-user mode on; verify trash/
   versions/uploads root derivation against delegates.
6. Combined composition: files bypass or delegate-of-delegate
   (section 5.3), Depth-1 root listing behaviour.
7. Docs: `docs/configuration.md`, DESIGN Sec. 3/5.2 update,
   example configs, packaging templates; gate stages
   (litmus + tester + nextcloud matrix) under per-user mode.

## 12. Decisions (resolved 2026-12-22)

- Q1 Layout: separate `[storage] files_root` parent, defaulting
  to `[storage] root`; trees at `{parent}/{uid}/...`. No magic
  `{root}/files` derivation. Opt-in boolean
  `[storage] per_user_files` (see the default decision below);
  `files_root` without it is refused; combinable with
  `vdir_root`; incompatible with `[storage] uid`.
- **Default (amended at implementation): per-user files are the
  default** (`per_user_files` defaults to yes in schema and
  view). Shared root is the explicit opt-out
  (`per_user_files = no`), since it is the uncommon
  configuration. Incompatible shapes are refused at config load
  rather than silently downgraded: `[storage] uid`, and
  no-auth-backend configs, must set `per_user_files = no`
  explicitly. Existing gate/test fixtures that exercise the
  shared tree carry the explicit opt-out.
- Q2 Uid canonicalisation: refuse. Dirname is the principal
  verbatim iff it passes `ad_segment_valid` and the 255-char
  bound (the same gate vdir applies); otherwise files routing
  fails closed (403 + debug log). No mapping file, no
  flattening. Incompatible uids are already broken for CalDAV.
- Q3 Provisioning: auto-provision lazily on first authenticated
  request (`dav_store_open_fs` mkdirs, as vdir principal dirs
  already do). Selection is post-authentication only, so no
  phantom-user risk. No `alldav-admin` command in v1; orphan
  trees are operator `rm`.
- Q4 Scheduling/quota: delegates stay owner-less
  (`owner_id`/`sibling_for_address` remain NULL; no `mailto:`
  synthesis, no principal-home promotion at the mount root).
  Virtual inbox/outbox come free per user via
  `dav_store_set_sched_virtual` on each delegate. Quota uses a
  new additive `single_owner` store op (`quota_root_for` roots
  at `/`), expressing quota semantics without the overloaded
  `owner_id` side effects.
- Q5 Shared folder exception: none in v1. Strictly private
  trees; no cross-delegate MOVE/COPY by construction;
  `[rights] file` cross-user grants stop resolving; Nextcloud
  recipient shares into another user's tree are unsupported in
  per-user mode (same-user public links unaffected). Operators
  needing a shared space use shared-root mode. Future path: a
  reserved `/shared/` delegate under rights-file control.
- Q6 Mount: works under any `[dav] mount` with no validation
  tie. Selection is mount-agnostic; hrefs are mount-relative;
  the well-known 307 target already derives from the mount.
- Q7 Public links / trash migration: delegate-relative grant
  paths are the rule, with no runtime legacy shim. Grants and
  trash minted via the Nextcloud files route are already
  delegate-relative (the `{user}` segment is stripped before
  dispatch; trash `location` is the stripped path,
  `deleted_by` stamps the owner) and resolve unchanged once
  the anonymous public handlers resolve the owner's delegate
  through the new `store_for_owner` options callback (the
  dispatch store cannot be used: it is anonymous). Migration
  remains an operator step: strip a leading `/{owner}` prefix
  from plain-DAV-minted grant paths (tokens unchanged),
  partition old shared trashbin by `deleted_by`, and accept
  that versions and in-flight upload sessions are not migrated
  in v1 (documented reset).
