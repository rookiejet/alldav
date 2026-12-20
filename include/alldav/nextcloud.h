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
} dav_nextcloud_options_t;

/* Clone-mechanism test surface: run the version-snapshot clone
 * core with one forced mechanism (0 = copy_file_range,
 * 1 = FICLONE, -1 = automatic FICLONE-then-copy_file_range), or
 * the byte-copy fallback directly. Both report the helper
 * result (1 cloned/copied, 0 unsupported here, -1 failure).
 * Hosts where only one fast path succeeds must still exercise
 * the others, so the coverage replay drives each mechanism. */
int dav_nextcloud_clone_mech(int sfd, int dfd, int mech);
int dav_nextcloud_clone_bytes(int sfd, int dfd);

/* Chunking-v2 chunk name validation (numeric 1..10000); also the
 * fuzz surface for chunk metadata. */
bool dav_nextcloud_chunk_name(const char *name, long *out);

/* Returns true when req falls under options->mount (the DAV routes)
 * or under the client-discovery surface (/.well-known/nextcloud,
 * /status.php, /ocs/v{1,2}.php/cloud/capabilities below the public
 * root derived from the mount). */
bool dav_nextcloud_is_request(const dav_nextcloud_options_t *options, const dav_request_t *req);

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

/* Build the three trashbin properties for one item (oc:trashbin-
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

#endif /* ALLDAV_NEXTCLOUD_H */
