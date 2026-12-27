#ifndef ALLDAV_NEXTCLOUD_H
#define ALLDAV_NEXTCLOUD_H

/*
 * Nextcloud Tier-1 file-sync compatibility (DESIGN Sec. 10).
 *
 * This is an optional mount-time feature module. Requests below
 * /remote.php/dav/ are translated to the configured store and treated
 * with Nextcloud's file-sync conventions; all other requests fall
 * through to ordinary DAV dispatch.
 */

#include "alldav/dav.h"
#include <stdbool.h>

#define DAV_NS_NEXTCLOUD "http://nextcloud.org/ns"
#define DAV_NS_OWNCLOUD "http://owncloud.org/ns"

/* Default chunk-upload session lifetime: a session with no chunk
 * activity for this long is swept (DESIGN Sec. 10). */
#define DAV_NC_UPLOAD_EXPIRY_SECONDS (24LL * 3600)

/* Protocol version reported by the client-discovery surface
 * (/status.php and the OCS capabilities version block). Clients
 * compare it with the oldest server they support and refuse
 * anything lower, so it tracks the Nextcloud protocol generation
 * this module speaks, not the alldav release. */
#define DAV_NC_PROTOCOL_VERSION "33.0.0"
#define DAV_NC_PROTOCOL_MAJOR 33
#define DAV_NC_PROTOCOL_MINOR 0
#define DAV_NC_PROTOCOL_MICRO 0

typedef struct {
    /* Public Nextcloud prefix. Requests must begin with this prefix.
     * Adapters use "/remote.php/dav". */
    const char *mount;
    /* Authenticated user expected by this test/adapter deployment.
     * When non-NULL, files/{user} and uploads/{user} must name it. */
    const char *user;
    /* Chunk-upload session lifetime in seconds (sliding: anchored
     * on the session mtime, touched by every chunk PUT). 0 selects
     * DAV_NC_UPLOAD_EXPIRY_SECONDS; a negative value disables the
     * expiry sweep. */
    int64_t upload_expiry_seconds;
    /* Public root the discovery surface is mounted at, for
     * subdir-style deployments: /.well-known/nextcloud, /status.php
     * and /ocs/v{1,2}.php/cloud/capabilities are matched below this
     * prefix (empty = server root). NULL/empty derives it from
     * mount ("/remote.php/dav" -> ""). */
    const char *root;
    /* Product name reported by /status.php ("productname") and the
     * capabilities version block ("edition"). NULL/empty selects
     * "alldav". */
    const char *productname;
    /* Public-link grant store directory (DESIGN Sec. 10;
     * [nextcloud] public_links_dir). NULL/empty disables public
     * links entirely: the /public.php mount and the OCS shares
     * endpoints answer as if unconfigured, and no
     * files_sharing.public capability is advertised. */
    const char *public_links_dir;
    /* Login-flow v2 pending-flow store directory (DESIGN Sec. 10;
     * [nextcloud] login_flow_dir). NULL/empty disables the
     * /index.php/login/v2 handshake (init/poll/flow answer 404 /
     * fall through to the adapter auth gate as if unconfigured).
     * Holds one 0600 file per pending flow with token hashes
     * only; the minted app password is held only between the
     * browser grant and the single consuming poll. */
    const char *login_flow_dir;
    /* App-password store the flow mints into (the adapter's
     * app_password_dir, e.g. [auth_app_password] store_dir).
     * NULL/empty: the grant endpoint answers 501 (the flow has
     * nowhere to mint). */
    const char *app_password_dir;
    /* Verify (user, password) for the browser grant form.
     * Adapters supply their existing credential composition
     * (LDAP, then app passwords, then the test stub); the
     * library never sees backend details. NULL = grant refused
     * (501). On success *principal_out (when given, >= 256
     * bytes) holds the canonical principal. */
    bool (*auth_verify)(void *ud, const char *user, const char *password, char *principal_out,
                        size_t principal_outsz);
    void *auth_verify_ud;
    /* Per-user files mode (strict identity binding). When set,
     * files/{user}, uploads/{user} and the trash/versions user
     * segments must equal the authenticated principal
     * (req->principal) exactly, not merely the optional pin in
     * options->user: a mismatch routes NC_ROUTE_NONE (404).
     * Alias routes keep the pin-only rule. Adapters dispatching
     * to a per-user fs delegate set this; shared-root adapters
     * leave it clear. */
    bool per_user_files;
    /* Resolve the owner principal of a public-link grant to the
     * store holding that owner's files (per-user mode). The
     * public mount is anonymous, so the adapter-selected
     * delegate cannot be used: grant paths are
     * delegate-relative, and the handler stats/joins them under
     * the resolved store. Returns a borrowed reference owned by
     * the adapter/registry (valid until it closes), or NULL
     * when the owner has no delegate (handler answers 404).
     * NULL callback = resolve against the dispatch store, as
     * before. */
    dav_store_t *(*store_for_owner)(void *ud, const char *owner);
    void *store_for_owner_ud;
    /* Preview generation (docs/thumbnails-design.md): when
     * enabled, NC_ROUTE_PREVIEW answers /index.php/core/preview
     * by spawning the preview_helper decode process per cache
     * miss; when disabled the route does not match (404).
     * previews_enabled defaults off in the struct; adapters set
     * it from configuration (default on when the helper was
     * built - the [nextcloud] previews key, Sec. 6). */
    bool previews_enabled;
    /* Path to the alldavd-preview helper executable. NULL/empty:
     * resolved next to the running daemon binary (via
     * /proc/self/exe or kern.proc.path where available);
     * unresolvable = previews answer 404. */
    const char *preview_helper;
    /* Parent-side spawn timeout in seconds; <= 0 selects 10. */
    int preview_timeout_seconds;
    /* Source size cap in bytes read before spawning; <= 0
     * selects 64 MiB. */
    int64_t preview_max_input_bytes;
    /* Helper-side decoded-pixel cap; <= 0 selects 100 MP. */
    int64_t preview_max_pixels;
    /* ffmpeg executable for video-poster extraction (spawned by
     * the helper, never by the daemon). NULL/empty selects
     * "/usr/local/bin/ffmpeg"; a missing binary makes video
     * previews answer 404 while images keep working. */
    const char *preview_ffmpeg;
    /* Video source size cap in bytes for the streamed poster
     * path; <= 0 selects 4 GiB. (Video bytes never enter daemon
     * memory: the opened source fd is handed to the helper,
     * which pumps it into ffmpeg's stdin.) */
    int64_t preview_max_video_input_bytes;
    /* Preview cache budget in bytes per store root; <= 0
     * selects the 1 GiB default. After each cache publish the
     * oldest entries (by mtime, across all file ids) are
     * evicted until the total fits; 0 disables eviction. */
    int64_t preview_cache_max_bytes;
    /* Optional diagnostic sink for nextcloud-layer failures
     * that would otherwise surface only as a bare 5xx with no
     * explanation in the server log (login-flow grant store
     * failures are the motivating case: an unreadable
     * app-password store turned every browser grant into a
     * silent 500). The library formats one bounded,
     * credential-free message per failure and calls this;
     * NULL = silent (the default for embedders without a log
     * sink). Adapters wire it to their leveled log at warn
     * severity. */
    void (*diag)(void *ud, const char *msg);
    void *diag_ud;
    /* Activity API v2 journaling + reads kill switch. When true,
     * no events are recorded (files/comments/shares writes stay
     * silent), the activity routes do not match (404), and the
     * activity capability block is not advertised. Zero (the
     * default, including zero-initialized and pre-existing
     * positional initializers) means enabled: adapters set it
     * from configuration ([nextcloud] activity key, default
     * yes). LAST field: appending here preserves every existing
     * positional initializer. */
    bool activity_disabled;
} dav_nextcloud_options_t;

bool dav_nextcloud_chunk_name(const char *name, long *out);

/* Returns true when req falls under options->mount (the DAV routes)
 * or under the client-discovery surface (/.well-known/nextcloud,
 * /status.php, /ocs/v{1,2}.php/cloud/capabilities below the public
 * root derived from the mount). A SEARCH addressed at the bare
 * mount (the arbiter form the iOS media search sends) also matches,
 * method-aware: other methods on the bare mount keep their historic
 * routing. Arbiter SEARCH is never anonymous discovery. */
bool dav_nextcloud_is_request(const dav_nextcloud_options_t *options, const dav_request_t *req);

/* True when req routes to a Nextcloud alias surface
 * (calendars/{user}, addressbooks/{user},
 * principals/users/{user}): adapters must dispatch those to
 * the shared/combined (vdir) store even in per-user files mode,
 * never to the caller's files delegate. */
bool dav_nextcloud_is_alias_request(const dav_nextcloud_options_t *options,
                                    const dav_request_t *req);

/* True when path names exactly one client-discovery endpoint
 * (root-relative, no trailing slash). Exported for the adapters'
 * anonymous-discovery handling: the discovery surface is answered
 * without credentials, like the real server answers /status.php.
 * The redirect target of /.well-known/nextcloud is
 * {root}/remote.php/dav (root derived from the DAV mount). */
bool dav_nextcloud_is_discovery_request(const char *path, const dav_nextcloud_options_t *options);

/*
 * Dispatch a Nextcloud request. Returns DAV_OK when it handled the
 * request (resp is filled) or DAV_ERR_NOSUPP when the request is not
 * under the Nextcloud mount and the caller should use dav_dispatch().
 */
dav_err_t dav_nextcloud_dispatch(dav_store_t *store, const dav_request_t *req,
                                 const dav_nextcloud_options_t *options, dav_response_t *resp);

/* Remove chunk-upload sessions idle longer than options'
 * upload_expiry_seconds (0 = default, negative = disabled), judging
 * idleness by the newest chunk mtime in the session. Returns the
 * number of sessions removed, or -1 when the upload store cannot
 * be opened. Adapters call this opportunistically (per request to
 * the uploads area, throttled); the sweep itself is idempotent. */
int dav_nextcloud_sweep_uploads(dav_store_t *store, const dav_nextcloud_options_t *options);

/* One bulk-upload result row (the per-file JSON object rendered for
 * POST {mount}/bulk). All strings are owned by the caller. */
typedef struct {
    char *path; /* part X-File-Path verbatim (reply key) */
    bool error;
    char *etag; /* successful writes only */
    char *fileid;
    char *message; /* failures only */
    bool mtime_ok; /* success rows only (X-OC-MTime: accepted) */
} dav_bulk_row_t;

/* Render bulk result rows as the {"<path>": {...}} JSON object into
 * resp->body. NULL row fields render as empty strings (error rows
 * without a message render "upload failed"). Returns 0 ok. */
int dav_nextcloud_bulk_render(const dav_bulk_row_t *rows, size_t nrows, dav_response_t *resp);

/* Bulk per-part headers notionally collected by the multipart
 * parser. Owned strings; NULL when absent. */
typedef struct {
    char *x_file_path;
    char *x_file_mtime;
    char *x_oc_mtime;
    char *x_file_md5;
    char *oc_checksum;
    char *content_length;
    bool has_content_length;
} dav_bulk_part_headers_t;

/* Process one parsed bulk part: validate the target, verify hashes,
 * check quota, ensure parents, write, apply mtime, persist the
 * checksum. Appends exactly one result row to *rows (grown as
 * needed). Returns 0 ok, -1 on allocation failure. */
int dav_nextcloud_bulk_process_part(dav_store_t *store, const dav_nextcloud_options_t *options,
                                    const dav_bulk_part_headers_t *ph, const char *data, size_t len,
                                    dav_bulk_row_t **rows, size_t *nrows, size_t *cap);

/* One Nextcloud file comment (Tier-2 comments endpoints,
 * {mount}/comments/files/{objectId}[/{id}]). All strings are owned
 * by the struct; id is 0 until the store assigns one. */
typedef struct {
    long id;
    char *actor_type; /* always "users" for accepted comments */
    char *actor_id;
    char *verb;
    char *message;
    int64_t creation; /* epoch seconds (creationDateTime) */
    bool deleted;     /* tombstone slot in a parsed store listing */
} dav_nc_comment_t;

void dav_nextcloud_comment_free(dav_nc_comment_t *c);
void dav_nextcloud_comment_list_free(dav_nc_comment_t *list, size_t n);

/* Minimal strict JSON object reader for comment POST bodies and
 * stored comment lines: reads the string fields actorType, actorId,
 * verb and message (last duplicate wins) plus a numeric creation
 * when present; unknown keys with any JSON value are skipped.
 * *out must be zeroed by the caller and owns the decoded strings on
 * success. Returns 0 ok, -1 malformed/OOM (out left clean). */
int dav_nextcloud_comment_json_parse(const char *data, size_t len, dav_nc_comment_t *out);

/* Read the per-(user, object) read marker (epoch seconds, 0 when
 * the user has none). */
int64_t dav_nextcloud_comment_read_marker(dav_store_t *store, const char *type, const char *object,
                                          const char *user);

/* Set the read marker (epoch seconds; 0 clears it). Returns 0 ok,
 * -1 on IO failure or an unusable user name. */
int dav_nextcloud_comment_write_marker(dav_store_t *store, const char *type, const char *object,
                                       const char *user, int64_t epoch);

/* Load all live comments for (type, object), ascending by id.
 * Returns 0 ok (*out may be NULL when empty) or -1 on IO/OOM. */
int dav_nextcloud_comment_list(dav_store_t *store, const char *type, const char *object,
                               dav_nc_comment_t **out, size_t *nout);

/* Resolve one comment by id within (type, object). Returns 0 found
 * (*out filled), 1 not found, -1 on IO/OOM. */
int dav_nextcloud_comment_resolve(dav_store_t *store, const char *type, const char *object, long id,
                                  dav_nc_comment_t *out);

/* Append cj (without id) to the store, assigning the next id into
 * cj->id. Returns 0 ok, -1 on IO/OOM. */
int dav_nextcloud_comment_store_add(dav_store_t *store, const char *type, const char *object,
                                    dav_nc_comment_t *cj);

/* Rewrite one stored comment (message edits; ids stay stable).
 * Returns 0 ok, 1 not found, -1 on IO/OOM. */
int dav_nextcloud_comment_store_update(dav_store_t *store, const char *type, const char *object,
                                       const dav_nc_comment_t *cj);

/* Remove one stored comment. Returns 0 ok, 1 not found, -1 on IO. */
int dav_nextcloud_comment_store_delete(dav_store_t *store, const char *type, const char *object,
                                       long id);

/* Build the oc: property set for one comment (the CommentNode
 * property names, server order) into all. read_marker is the
 * current user's marker epoch (0 = none); user NULL/empty omits
 * oc:isUnread. actorDisplayName falls back to actorId for user
 * actors. Returns 0 ok, -1 OOM/limit. */
int dav_nextcloud_comment_put_response(dav_prop_list_t *all, const dav_nc_comment_t *c,
                                       const char *object_id, const char *user,
                                       int64_t read_marker);

/* Build the collection property set (oc:readMarker when the user
 * has one) into all. Returns 0 ok, -1 OOM/limit. */
int dav_nextcloud_comment_collection_put_response(dav_prop_list_t *all, const char *user,
                                                  int64_t read_marker);

/* One trashed item (Tier-2 trashbin, {mount}/trashbin/{user}/trash).
 * name is the trash store item name ("<base>.d<epoch>[-<k>]"),
 * location the original store path (with the leading "/files/"
 * mount prefix upstream carries), deletion_time epoch seconds.
 * All strings are owned by the struct. */
typedef struct {
    char *name;
    char *location;
    char *deleted_by;
    char *file_id;
    int64_t deletion_time;
} dav_nc_trash_item_t;

void dav_nextcloud_trash_item_free(dav_nc_trash_item_t *t);
void dav_nextcloud_trash_list_free(dav_nc_trash_item_t *list, size_t n);

/* Parse a trash item name ("<base>.d<epoch>[-<k>]"). Returns 1
 * and fills base_out/epoch_out (either may be NULL) when the
 * name is well formed, else 0. */
int dav_nextcloud_trash_name_parse(const char *name, char *base_out, size_t basecap,
                                   int64_t *epoch_out);

/* Resolve one trash item by name. Returns 0 found (*out filled),
 * 1 absent (missing/damaged meta or missing item), -1 on IO. */
int dav_nextcloud_trash_resolve(dav_store_t *store, const char *name, dav_nc_trash_item_t *out);

/* All live trash items (meta parses + item exists), ascending by
 * name. Returns 0 ok (*out may be NULL when empty) or -1 on IO. */
int dav_nextcloud_trash_list(dav_store_t *store, dav_nc_trash_item_t **out, size_t *nout);

/* Build the three trashbin properties for one item (nc:trashbin-
 * filename/-original-location/-deletion-time, server order) into
 * all. Returns 0 ok, -1 on failure. */
int dav_nextcloud_trash_put_response(dav_prop_list_t *all, const dav_nc_trash_item_t *t);

/* One stored file version (Tier-2 versions,
 * {mount}/versions/{user}/versions/{fileId}[/{rev}]): the
 * snapshot taken before a write replaced the file's contents.
 * rev is the snapshot name ("{epoch}[-{k}]"), size its byte
 * length, mtime the snapshot epoch, etag its quoted etag. All
 * strings are owned by the struct. */
typedef struct {
    char *rev;
    char *etag;
    uint64_t size;
    int64_t mtime;
} dav_nc_version_t;

void dav_nextcloud_version_free(dav_nc_version_t *v);
void dav_nextcloud_version_list_free(dav_nc_version_t *list, size_t n);

/* Read the current store path recorded for one file id (the restore
 * target). Returns 0 ok, 1 absent (no record or damaged), -1 on
 * IO/OOM/argument failure. */
int dav_nextcloud_version_location(dav_store_t *store, const char *file_id, char *out,
                                   size_t outcap);

/* All snapshots of one file id, ascending by revision name.
 * Returns 0 ok (*out may be NULL when empty) or -1 on IO/OOM. */
int dav_nextcloud_version_list(dav_store_t *store, const char *file_id, dav_nc_version_t **out,
                               size_t *nout);

/* Build the version property set (oc:id = the revision, oc:size,
 * oc:etag, oc:permissions; server order) into all. Returns 0 ok,
 * -1 on failure. */
int dav_nextcloud_version_put_response(dav_prop_list_t *all, const dav_nc_version_t *v);

/* Render one D:response element for a comment (href + 200 propstat
 * honouring the wanted prop node / propname-only selection).
 * object_id is the collection object; mount is the collection
 * mount. Returns 0 ok, -1 on failure. */
int dav_nextcloud_comment_write_response(ad_xmlw_t *w, const char *mount, const char *object_id,
                                         const dav_nc_comment_t *c, const char *user,
                                         int64_t read_marker, const ad_xml_node_t *wanted,
                                         bool propname_only);

/* Render a filter-comments REPORT multistatus for an already
 * filtered (datetime), ordered (newest first) and sliced
 * (offset/limit applied) comment list. Returns 0 ok, -1 on failure. */
int dav_nextcloud_comment_report_render(ad_buf_t *body, const char *mount, const char *object_id,
                                        const dav_nc_comment_t *list, size_t n, const char *user,
                                        int64_t read_marker);

/* ---- public-link grant store (DESIGN Sec. 10) ---- */

/* Return codes for the public-link store surface (0 = ok;
 * DAV_NC_PUB_ERR_INVALID covers bad user/path/id/token shapes;
 * absent and expired links both read as DAV_NC_PUB_ERR_NOTFOUND,
 * and list excludes expired records). */
#define DAV_NC_PUB_OK 0
#define DAV_NC_PUB_ERR_INVALID (-2)
#define DAV_NC_PUB_ERR_NOTFOUND (-3)
#define DAV_NC_PUB_ERR_IO (-4)
#define DAV_NC_PUB_ERR_NOMEM (-5)

/* One public-link grant. All strings are owned by the struct.
 * permissions is the stored form ("r" or "rw"); expiry is epoch
 * seconds (0 = no expiry); password_hash is empty for an
 * unprotected link, else a "pbkdf2-sha256$<iters>$<salt-b64>$<dk-b64>"
 * record (see dav_nextcloud_public_password_hash). */
typedef struct {
    char *id;            /* 16 hex chars, stable per link */
    char *token;         /* 22-char base64url secret (the URL capability) */
    char *owner;         /* implied by the grant file; stamped on resolve */
    char *path;          /* normalised absolute store path */
    char *permissions;   /* "r" or "rw" */
    char *password_hash; /* PBKDF2 record, empty = unprotected */
    char *name;          /* display name, may be empty */
    int64_t created;
    int64_t expiry; /* 0 = none */
} dav_nc_public_link_t;

void dav_nextcloud_public_link_free(dav_nc_public_link_t *l);
void dav_nextcloud_public_links_free(dav_nc_public_link_t *list, size_t n);

/* Permission string for a live link: read-only reports "RG"
 * (file) / "RGDNV" (collection); read-write the full owner set. */
const char *dav_nextcloud_public_link_permissions(const dav_nc_public_link_t *l,
                                                  bool is_collection);

/* True when the link has a token and has not expired at `now`. */
bool dav_nextcloud_public_link_live(const dav_nc_public_link_t *l, int64_t now);

/* Mint a link for (user, path). perms "rw" grants read-write,
 * anything else read-only; expiry 0 = none; name may be NULL;
 * password may be NULL/empty for an unprotected link, else it
 * is hashed (PBKDF2-HMAC-SHA256) into the grant record - the
 * plaintext is never stored. On success *out (when given) owns
 * the new record (its password_hash is the stored record form).
 * dir is created (0700) when absent. */
int dav_nextcloud_public_add(const char *dir, const char *user, const char *path, const char *perms,
                             int64_t expiry, const char *name, const char *password,
                             dav_nc_public_link_t *out);

/* Revoke one link by id within the user's file. */
int dav_nextcloud_public_revoke(const char *dir, const char *user, const char *id);

/* Update name/permissions/expiry/password of one link:
 * NULL/empty name or perms keep the stored values; expiry -2
 * keeps the stored value, -1 clears to none, >= 0 sets a new
 * expiry; password NULL keeps the stored hash, "" clears it
 * (link becomes unprotected), any other value sets a new hash. */
int dav_nextcloud_public_update(const char *dir, const char *user, const char *id, const char *name,
                                const char *perms, int64_t expiry, const char *password);

/* True when the link is password-protected (non-empty hash). */
bool dav_nextcloud_public_link_protected(const dav_nc_public_link_t *l);

/* Hash a plaintext password into the stored record form
 * ("pbkdf2-sha256$<iters>$<salt>$<dk>", base64url fields).
 * Returns a malloc'd string or NULL on failure. */
char *dav_nextcloud_public_password_hash(const char *password);

/* Constant-time check of a plaintext candidate against a
 * stored record from dav_nextcloud_public_password_hash.
 * False for empty/malformed records. */
bool dav_nextcloud_public_password_verify(const char *record, const char *password);

/* All of one user's links (owner stamped), ascending file order.
 * *out may be NULL when empty. */
int dav_nextcloud_public_list(const char *dir, const char *user, dav_nc_public_link_t **out,
                              size_t *nout);

/* Resolve a token by scanning every user's grant file. Returns
 * DAV_NC_PUB_OK found (*out filled, owner stamped),
 * DAV_NC_PUB_ERR_NOTFOUND absent or expired,
 * DAV_NC_PUB_ERR_INVALID for a malformed token, other negative
 * codes for IO/OOM. */
int dav_nextcloud_public_resolve_token(const char *dir, const char *token, int64_t now,
                                       dav_nc_public_link_t *out);

/* Resolve one link by id within one user's file. Returns
 * DAV_NC_PUB_OK found, DAV_NC_PUB_ERR_NOTFOUND absent or
 * expired, DAV_NC_PUB_ERR_INVALID for malformed shapes. */
int dav_nextcloud_public_resolve_id(const char *dir, const char *user, const char *id, int64_t now,
                                    dav_nc_public_link_t *out);

/* True when path names a live public-mount grant
 * (/public.php/dav/files/{token}/... below the discovery root)
 * and the grant store is configured. Exported for the adapters'
 * anonymous handling: only a live token bypasses the auth gate;
 * an unknown token falls through to normal auth. */
bool dav_nextcloud_is_public_request(const char *path, const dav_nextcloud_options_t *options);

/* ---- login flow v2 pending-flow store (DESIGN Sec. 10) ---- */

/* Return codes for the login-flow store surface (0 = ok;
 * DAV_NC_FLOW_ERR_NOTFOUND covers unknown, expired and
 * already-consumed flows indistinguishably, mirroring the
 * upstream poll contract). */
#define DAV_NC_FLOW_OK 0
#define DAV_NC_FLOW_ERR_INVALID (-2)
#define DAV_NC_FLOW_ERR_NOTFOUND (-3)
#define DAV_NC_FLOW_ERR_IO (-4)
#define DAV_NC_FLOW_ERR_NOMEM (-5)

/* One pending (or approved, not yet polled) login flow. All
 * strings are owned by the caller. The hex digests are
 * SHA-256(token) in lowercase hex; plaintext tokens never
 * touch disk. user_agent is the init request's User-Agent
 * ("" when absent); the poll must present the same value.
 * server/login_name/app_password stay empty until the browser
 * grant; app_password is the plaintext minted credential,
 * held only until the single consuming poll. */
typedef struct {
    char *poll_hash;    /* 64 hex chars */
    char *login_hash;   /* 64 hex chars */
    char *user_agent;   /* raw init User-Agent, "" when absent */
    char *server;       /* scheme://host(+root) at grant time */
    char *login_name;   /* canonical principal at grant time */
    char *app_password; /* plaintext; "" until granted */
    int64_t created;    /* epoch seconds */
    int64_t expiry;     /* epoch seconds */
    int granted;        /* 1 once the browser grant minted */
} dav_nc_login_flow_t;

void dav_nextcloud_login_flow_free(dav_nc_login_flow_t *f);

/* Create a pending flow in dir (0700, created when absent).
 * A fresh 128-char poll token and login token are drawn; their
 * SHA-256 hex digests are stored. *out (when given) owns the
 * record with EMPTY credential fields; *poll_token_out and
 * *login_token_out (when given) receive malloc'd plaintext
 * tokens. user_agent may be NULL (stored empty). */
int dav_nextcloud_login_flow_create(const char *dir, const char *user_agent, int64_t now,
                                    int64_t ttl_seconds, dav_nc_login_flow_t *out,
                                    char **poll_token_out, char **login_token_out);

/* Resolve a flow by plaintext poll token. Returns
 * DAV_NC_FLOW_OK found (*out filled), NOTFOUND absent/expired,
 * INVALID for a malformed token, other negative codes IO/OOM. */
int dav_nextcloud_login_flow_poll_lookup(const char *dir, const char *poll_token, int64_t now,
                                         dav_nc_login_flow_t *out);

/* Resolve a flow by plaintext login token (browser landing and
 * grant). Same contract as the poll lookup. */
int dav_nextcloud_login_flow_login_lookup(const char *dir, const char *login_token, int64_t now,
                                          dav_nc_login_flow_t *out);

/* Mark the flow approved: store server/login_name/app_password
 * (the library keeps the plaintext only until consumption).
 * Returns OK on success, NOTFOUND when the flow vanished or
 * expired mid-flight, INVALID for bad shapes. */
int dav_nextcloud_login_flow_grant(const char *dir, const char *login_token, int64_t now,
                                   const char *server, const char *login_name,
                                   const char *app_password);

/* Consuming poll: when the flow at poll_token is granted and
 * live, fill *out with the credentials and delete the record
 * (exactly-once). Any other state - unknown, expired, pending,
 * wrong User-Agent - reads as NOTFOUND and leaves the record
 * in place (pending flows survive wrong-UA polls; the upstream
 * server binds UA at init and poll alike). */
int dav_nextcloud_login_flow_consume(const char *dir, const char *poll_token,
                                     const char *user_agent, int64_t now, dav_nc_login_flow_t *out);

/* True when path names a login-flow v2 endpoint (init/poll/flow
 * at /index.php/login/v2 below the discovery root, or its
 * mount-relative spelling) and the flow store is configured.
 * Exported for the adapters' anonymous handling: init and poll
 * run without credentials; the browser flow/grant endpoints
 * self-authenticate inside the handler. */
bool dav_nextcloud_is_login_flow_request(const char *path, const dav_nextcloud_options_t *options);

/* True when path names an endpoint whose handler reads the
 * request query string (login-flow poll token, unified-search
 * term/limit/cursor, shares-list path filter, preview
 * fileId/x/y): the adapters stamp it as the internal
 * X-Alldav-Query header for library handlers. Matches the
 * root-relative and mount-relative spellings. */
bool dav_nextcloud_wants_query(const char *path, const dav_nextcloud_options_t *options);

#endif /* ALLDAV_NEXTCLOUD_H */
