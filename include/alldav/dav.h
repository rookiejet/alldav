#ifndef ALLDAV_DAV_H
#define ALLDAV_DAV_H

#include "alldav/util.h"
#include "alldav/xml.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Transport-independent DAV engine (DESIGN Sec. 6).
 *
 * dav_dispatch() takes a parsed request and produces a response plan in
 * memory. The HTTP adapter (h2o, or the standalone test server) owns
 * sockets; this layer owns protocol semantics. Everything here is
 * single-threaded per request; the server serialises requests to one
 * store with a mutex (pools arrive with the h2o adapter).
 */

#define DAV_NS "DAV:"
#define DAV_NS_CALDAV "urn:ietf:params:xml:ns:caldav"
#define DAV_NS_CARDDAV "urn:ietf:params:xml:ns:carddav"
#define DAV_NS_CALSERVER "http://calendarserver.org/ns/"
#define DAV_MAX_PROPS 512
#define DAV_MAX_PROP_VALUE (64 * 1024)
#define DAV_MAX_PATH 4096

typedef enum {
    DAV_OK = 0,
    DAV_ERR_INVALID,    /* bad path/name/header value -> 400 */
    DAV_ERR_NOTFOUND,   /* -> 404 */
    DAV_ERR_EXISTS,     /* -> 403 (MKCOL/PUT semantics per method) */
    DAV_ERR_FORBIDDEN,  /* -> 403 */
    DAV_ERR_NOTALLOWED, /* -> 405 */
    DAV_ERR_CONFLICT,   /* missing parent -> 409 */
    DAV_ERR_RANGE,      /* -> 416 */
    DAV_ERR_TOO_LARGE,  /* -> 413 */
    DAV_ERR_IO,         /* -> 500 */
    DAV_ERR_NOMEM,      /* -> 500 */
    DAV_ERR_NOSUPP,     /* feature not offered by this store -> 501 */
    DAV_ERR_BADTOKEN,   /* sync token mismatch -> 403 + valid-sync-token */
    DAV_ERR_LOCKED      /* lock conflict -> 423 */
} dav_err_t;

typedef enum { DAV_RES_FILE = 0, DAV_RES_COLLECTION = 1 } dav_res_kind_t;

/* One property observation. Values are canonical XML fragments for
 * live properties (e.g. "<D:resourcetype><D:collection/></D:resourcetype>")
 * or plain dead-property XML text for stored props (see davfs). */
typedef struct {
    char *qname;  /* e.g. "D:getetag" or "x:author" */
    char *ns_uri; /* resolved namespace URI, "" if none */
    char *local;  /* local name */
    char *value;  /* inner XML/text, owned */
    bool found;   /* false -> reported 404 in propstat */
} dav_prop_t;

typedef struct {
    dav_prop_t *props;
    size_t nprops, cap;
} dav_prop_list_t;

void dav_props_init(dav_prop_list_t *l);
void dav_props_free(dav_prop_list_t *l);
/* Takes ownership of value (must be malloc'd). qname/ns/local are copied.
 * Returns 0 ok, -1 OOM/limit. */
int dav_props_add(dav_prop_list_t *l, const char *qname, const char *ns_uri, const char *local,
                  char *value);
int dav_props_set(dav_prop_list_t *l, const char *qname, const char *ns_uri, const char *local,
                  const char *value);

typedef struct dav_store dav_store_t;

typedef struct {
    char *path; /* normalised absolute path, e.g. "/a/b.txt" */
    dav_res_kind_t kind;
    uint64_t size;
    int64_t mtime_ns;
    /* Birth/creation time, epoch ns; 0 = platform does not
     * report it (unknown). Backs D:creationdate. */
    int64_t ctime_ns;
    char *etag;         /* quoted strong etag */
    char *content_type; /* may be NULL */
    /* Listing-time dead-property annotation: the store's list
     * already determined this resource has no dead-property
     * sidecar, so prop collection may skip props_get_all.
     * False (the default) means unknown - collect normally.
     * Set only by list implementations that can prove absence
     * (fs sibling-sidecar scan); never set by stat/fill paths. */
    bool no_dead_props;
    /* Listing-time dead-property contents (fs list only): when
     * the sibling scan found the sidecar, its parsed props ride
     * here so collection needs no per-child sidecar open. Owned
     * by the meta; freed by dav_meta_free. NULL = not loaded by
     * the listing (unknown, or proven absent above): collect
     * falls back to props_get_all exactly as before. */
    dav_prop_list_t dead_props;
    bool dead_props_loaded;
} dav_meta_t;

void dav_meta_init(dav_meta_t *m);
void dav_meta_free(dav_meta_t *m);

/* One sync change (RFC 6578): member href relative to the collection
 * (basename for flat vdir collections). etag NULL when deleted. */
typedef struct {
    char *href;
    char *etag;
    bool deleted;
} dav_sync_change_t;

typedef struct {
    dav_sync_change_t *items;
    size_t count;
    char *token; /* new sync token (owned) */
    bool truncated;
} dav_sync_changes_t;

void dav_sync_changes_free(dav_sync_changes_t *c);

/* Collection metadata from backend-specific sidecar files
 * (.Radicale.props for vdir). tag is "VCALENDAR"/"VADDRESSBOOK"/"" for
 * a generic collection; props are the flat live properties the core
 * should surface (displayname handled by core unless present here). */
typedef struct {
    char *tag;
    dav_prop_list_t props;
    /* supported-calendar-component-set as comma list ("VEVENT,VTODO"),
       NULL when the backend does not constrain components. */
    char *supported_components;
    /* RFC 6638 scheduling kind: 0 = ordinary, 1 = schedule-inbox,
       2 = schedule-outbox. Drives the resourcetype markers. */
    int schedule_kind;
} dav_collection_info_t;

void dav_collection_info_init(dav_collection_info_t *i);
void dav_collection_info_free(dav_collection_info_t *i);

/* Store operations. Paths are normalised absolute DAV paths rooted at the
 * mount ("/" is the store root collection). Implementations must reject
 * managed dotfiles and parent escapes (core already normalises/clamps). */
typedef struct {
    /* stat: 0 ok (*out filled), DAV_ERR_NOTFOUND, DAV_ERR_IO */
    dav_err_t (*stat)(dav_store_t *s, const char *path, dav_meta_t *out);
    /* list dir: 0 ok, fills metas (each dav_meta_t owned by caller) */
    dav_err_t (*list)(dav_store_t *s, const char *path, dav_meta_t **out, size_t *nout);
    /* read whole file (small-file path; large GETs stream in the adapter
     * via open_read). 0 ok. */
    dav_err_t (*read_all)(dav_store_t *s, const char *path, ad_buf_t *out, dav_meta_t *meta_out);
    /* open for ranged/streamed reads: returns fd >= 0 or -1 (err set).
     * Caller closes. meta_out filled like stat. */
    int (*open_read)(dav_store_t *s, const char *path, int *fd_out, dav_meta_t *meta_out,
                     dav_err_t *err_out);
    /* write whole file atomically (temp+rename). Parent must exist. */
    dav_err_t (*write_new)(dav_store_t *s, const char *path, const char *data, size_t len,
                           dav_meta_t *meta_out);
    /* streamed variant: copy exactly len bytes from fd (positioned
     * at the start; the fd is NOT consumed past len) into the same
     * temp+rename write. NULL when the backend cannot stream -
     * core then falls back to read-all + write_new. */
    dav_err_t (*write_new_fd)(dav_store_t *s, const char *path, int fd, uint64_t len,
                              dav_meta_t *meta_out);
    dav_err_t (*mkcol)(dav_store_t *s, const char *path);
    dav_err_t (*remove)(dav_store_t *s, const char *path); /* file or empty dir; core recurses */
    dav_err_t (*move)(dav_store_t *s, const char *src, const char *dst, bool overwrite);
    dav_err_t (*copy)(dav_store_t *s, const char *src, const char *dst, bool overwrite, int depth);
    /* Dead properties: get all, set one (value NULL = delete). */
    dav_err_t (*props_get_all)(dav_store_t *s, const char *path, dav_prop_list_t *out);
    dav_err_t (*props_set)(dav_store_t *s, const char *path, const char *qname, const char *ns_uri,
                           const char *local, const char *value /* NULL deletes */);
    /* Sync-token support (DAV_CAP_SYNC_TOKENS): token may be NULL/""
       for initial sync; bad token -> DAV_ERR_BADTOKEN. */
    dav_err_t (*sync_token_current)(dav_store_t *s, const char *path, char **token_out);
    dav_err_t (*sync_since)(dav_store_t *s, const char *path, const char *token, size_t limit,
                            dav_sync_changes_t *out);
    /* Collection classification + backend props ("" tag when unknown). */
    dav_err_t (*collection_info)(dav_store_t *s, const char *path, dav_collection_info_t *out);
    /* mkcol with backend tag/extra JSON (NULL = plain mkcol). */
    dav_err_t (*mkcol_ex)(dav_store_t *s, const char *path, const char *tag,
                          const char *extra_json_pairs);
    /* Principal owner id for address synthesis (NULL when none). */
    dav_err_t (*owner_id)(dav_store_t *s, char **out);
    /* True when the whole store is one principal's private tree
     * (per-user fs delegate, vdir delegate): quota accounting
     * then roots at "/" instead of the first path segment.
     * Unlike owner_id this carries no address/displayname
     * synthesis, so an fs delegate may set it without becoming
     * a single-principal CalDAV store. NULL op = multi-owner /
     * shared store (first-segment quota roots). */
    bool (*single_owner)(dav_store_t *s);
    /* True when the store is a plain files tree for one owner
     * (per-user fs delegate): the core must not synthesize
     * CalDAV principal/home-set props at its root, and CalDAV
     * discovery props are suppressed. The owner's calendars
     * live on the routing store's principal namespace instead.
     * NULL op = CalDAV-capable principal-capable store. */
    bool (*files_only)(dav_store_t *s);
    /* True when path is a principal root collection (the core
     * synthesizes current-user-principal/home-sets there). NULL
     * op = classic single-principal shape: only "/" qualifies.
     * Routing stores (combined) implement it per delegate. */
    bool (*is_principal_root)(dav_store_t *s, const char *path);
    /* Routing stores (combined): the public principal path for
     * uid on this store ("/{prefix}/{uid}" in the canonical
     * namespace, or the bare "/{uid}" shape), malloc'd, or NULL
     * when the store has no principal namespace or the uid has no
     * provisioned principal. Used to synthesize discovery props
     * (current-user-principal, home-sets) at the routing root
     * for the authenticated principal. NULL op = no namespace. */
    char *(*principal_path_for)(dav_store_t *s, const char *uid);
    /* Resolve a calendar-user address (mailto:{uid}@localhost) to
     * the sibling store serving that principal on the same
     * backend root, for local cross-principal scheduling delivery
     * (RFC 6638 Sec. 4/5). Returns a borrowed reference owned by
     * the store (valid until the store closes), or NULL when the
     * address is not a local principal of this backend (or is
     * this store itself). NULL op = single-principal store. */
    dav_store_t *(*sibling_for_address)(dav_store_t *s, const char *cu_address);
    /* Member write/delete hooks for journalled stores: called by core
       PUT/DELETE paths after the fs-level mutation succeeds where the
       store needs to journal (vdir). NULL = not journalled. */
    /* Sizes-only subtree walk for quota accounting: sums regular-file
       sizes under path (same visibility rules as list: dot-entries
       and symlinks skipped), decrementing *budget per entry seen.
       DAV_OK with *used_out set when the walk completes within
       budget; DAV_ERR_NOSUPP when unsupported (core falls back to
       composing list); other errors and budget exhaustion also
       report failure (core treats usage as unknown). NULL op =
       unsupported. */
    dav_err_t (*tree_bytes)(dav_store_t *s, const char *path, size_t *budget, uint64_t *used_out);
    void (*close)(dav_store_t *s);
} dav_store_ops_t;

typedef struct dav_lock_table dav_lock_table_t;

/* Full-text search index configuration (src/core/search_index.c):
 * borrowed-pointer config attached to the store like the quota
 * (set once at startup from daemon configuration; the strings
 * must outlive the store). All-zero/disabled = no indexing and
 * DASL <contains> matches nothing. Numeric caps <= 0 select the
 * built-in defaults at the point of use. */
typedef struct {
    bool enabled;
    const char *pdftotext;     /* extractor binary path, NULL = default */
    int64_t max_extract_bytes; /* source size cap for indexing */
    int64_t max_text_bytes;    /* extracted-text cap stored in FTS */
    int extract_timeout_seconds;
} dav_search_config_t;

struct dav_store {
    const dav_store_ops_t *ops;
    void *impl;
    uint32_t caps;
    dav_lock_table_t *locks; /* RFC 4918 lock table (liblockdav), may be NULL */
    /* Per-owner quota in bytes; 0 = unlimited. Set at open or via
     * dav_store_set_quota (atomic: job workers read it while the
     * loop thread may reload it via SIGHUP). The quota root is
     * the store root for single-owner (vdir) stores and the
     * owner's top-level segment for fs stores. */
    _Atomic uint64_t quota_bytes;
    /* Search-index configuration (borrowed; see dav_store_set_search_config). */
    dav_search_config_t search_cfg;
};

#define DAV_CAP_RANGES 0x01u
#define DAV_CAP_DEAD_PROPS 0x02u
#define DAV_CAP_LOCKS 0x04u
#define DAV_CAP_SYNC_TOKENS 0x08u
#define DAV_CAP_CALDAV 0x10u
#define DAV_CAP_CARDDAV 0x20u

typedef struct {
    char *name;  /* header name (original case) */
    char *value; /* trimmed value */
} dav_header_t;

typedef struct {
    const char *method; /* borrowed */
    char *path;         /* normalised absolute path (owned by request) */
    const dav_header_t *headers;
    size_t nheaders;
    const char *body; /* may be NULL when body_len==0 */
    size_t body_len;
    bool has_body;
    /* streamed body alternate: when body_fd >= 0 the body lives in
     * this already-spooled file (owned by the request; must be
     * closed+unlinked by the owner after dispatch) and body/body_len
     * are unset. PUT uses it via write_new_fd. */
    int body_fd;
    /* Authenticated principal (owned; NULL = unauthenticated or
     * unknown). Set by the transport adapter after auth; core
     * uses it only for quota accounting (rights enforcement
     * stays adapter-side). */
    char *principal;
} dav_request_t;

typedef struct {
    int status;
    char *reason; /* owned, may be NULL -> default for status */
    dav_header_t *headers;
    size_t nheaders;
    ad_buf_t body;
    /* streamed file response (set instead of body) */
    int file_fd; /* owned by plan; -1 none */
    uint64_t file_off;
    uint64_t file_len;
    bool file_close; /* plan frees fd */
} dav_response_t;

void dav_request_init(dav_request_t *r);
void dav_request_free(dav_request_t *r);
int dav_request_set_header(dav_request_t *r, const char *name, const char *value);
const char *dav_request_header(const dav_request_t *r, const char *name);
void dav_response_init(dav_response_t *r);
void dav_response_free(dav_response_t *r);
int dav_response_set_header(dav_response_t *r, const char *name, const char *value);
int dav_response_add_header(dav_response_t *r, const char *name, const char *value);
const char *dav_response_header(const dav_response_t *r, const char *name);

dav_store_t *dav_store_open_fs(const char *root, dav_err_t *err_out);
dav_store_t *dav_store_open_vdir(const char *root, const char *uid, dav_err_t *err_out);
/* Combined production store: the plain fs tree at fs_root plus
 * per-principal vdir stores under vdir_root (the Radicale
 * multifilesystem layout). principal_prefix (NULL means the
 * default "/principals"; "" means the bare legacy shape
 * "/{uid}") names the canonical vdir
 * namespace: paths under it such as "/principals/{uid}/..."
 * route to that principal's vdir store with the prefix and uid
 * stripped, so every delegate sees its own store-root-relative
 * paths and the core's principal synthesis applies per
 * principal. The bare "/{uid}" and Nextcloud-style
 * "/principals/users/{uid}" spellings stay readable aliases,
 * but only where the fs tree carries no entry at that path:
 * a real fs folder or file named like a principal keeps
 * serving from fs. Creating fs entries under the principal
 * prefix is refused (DAV_ERR_EXISTS) so nothing can be
 * planted there to be shadowed later. Everything else routes
 * to the fs store unchanged. Cross-backend MOVE/COPY is
 * refused. */
dav_store_t *dav_store_open_combined(const char *fs_root, const char *vdir_root,
                                     const char *principal_prefix, dav_err_t *err_out);
/* Per-user fs multi-root registry: lazily opens and caches one
 * plain fs delegate per principal at {parent}/{uid}, auto-
 * provisioning the directory on first use (post-authentication
 * only: adapters must never resolve unauthenticated names).
 * The dirname is the principal verbatim and is refused
 * (DAV_ERR_INVALID) unless it passes ad_segment_valid and the
 * 255-char segment bound; there is no uid->dirname mapping.
 * Delegates are single-owner stores (single_owner op; quota
 * roots at the delegate root) with virtual scheduling
 * collections, files-only for CalDAV discovery (files_only op),
 * and stay owner-less for scheduling synthesis.
 * This is a registry, not a dispatchable store: dav_dispatch
 * must be given a delegate from dav_fs_multi_for_user, never
 * the registry object itself. */
typedef struct dav_fs_multi dav_fs_multi_t;
dav_fs_multi_t *dav_fs_multi_open(const char *parent, dav_err_t *err_out);
dav_store_t *dav_fs_multi_for_user(dav_fs_multi_t *m, const char *uid, dav_err_t *err_out);
/* Set the quota applied to delegates opened from now on and to
 * those already cached (SIGHUP reload path; 0 = unlimited). */
void dav_fs_multi_set_quota(dav_fs_multi_t *m, uint64_t quota_bytes);
void dav_fs_multi_close(dav_fs_multi_t *m);
void dav_store_close(dav_store_t *s);

/* Set the per-owner quota in bytes (0 = unlimited). Thread-safe;
 * may be called while requests are in flight (SIGHUP reload). */
void dav_store_set_quota(dav_store_t *s, uint64_t quota_bytes);
/* Set vdir journal retention in entries per collection (0 = keep
 * all; no-op on fs stores). */
void dav_store_set_journal_keep(dav_store_t *s, uint64_t keep_entries);
/* Enable virtual RFC 6638 scheduling collections on a plain fs
 * store: /inbox and /outbox are presented at the store root but
 * backed under .alldav.d/scheduling/, so they never collide with
 * user folders of the same name. No-op on vdir/combined stores.
 * Must be set before serving (not thread-safe against in-flight
 * requests). */
void dav_store_set_sched_virtual(dav_store_t *s, bool on);
/* Current quota in bytes (0 = unlimited). */
uint64_t dav_store_quota(const dav_store_t *s);
/* Attach search-index configuration (copied by value; the
 * pdftotext string is borrowed and must outlive the store).
 * Must be set before serving (not thread-safe against
 * in-flight requests). */
void dav_store_set_search_config(dav_store_t *s, const dav_search_config_t *cfg);
/* Set the search configuration applied to delegates opened
 * from now on and to those already cached (multi-store twin
 * of dav_store_set_search_config). */
void dav_fs_multi_set_search_config(dav_fs_multi_t *m, const dav_search_config_t *cfg);
/* Filesystem root of an fs (or combined) store, or NULL for
 * vdir stores. The search index lives under
 * {root}/.alldav.d/search/. */
const char *dav_store_root(const dav_store_t *s);
/* Reconcile the store's full-text index against its tree
 * (admin rebuild): re-extract new/changed files, drop rows
 * for vanished paths. Returns 0 with counts filled, -1 when
 * the index is disabled/unavailable on this store. */
int dav_search_index_rebuild(dav_store_t *s, long *n_indexed, long *n_removed);
/* Number of indexed documents (0 when unavailable; *ok tells
 * whether the index exists at all). */
long dav_search_index_count(dav_store_t *s, bool *ok);
/* Freelist pages in the index database (0 when unavailable;
 * *ok tells whether the index exists at all). Diagnostic for
 * fragmentation; pages are reused in place, so a nonzero
 * value is headroom, not waste. */
long dav_search_index_freelist_pages(dav_store_t *s, bool *ok);
/* Query handle for the store's index (see search_index.c).
 * Opened per search; NULL when unavailable on this store. */
typedef struct dav_search_index dav_search_index_t;
dav_search_index_t *dav_search_index_open(dav_store_t *s);
void dav_search_index_close(dav_search_index_t *ix);
/* 1 when the indexed content of path contains the phrase, 0
 * when not (or not indexed), -1 on error/unavailable. */
int dav_search_index_contains(dav_search_index_t *ix, const char *path, const char *phrase);
/* One ranked content-search hit (dav_search_index_query). */
typedef struct {
    char *path;    /* store path */
    char *excerpt; /* whitespace-collapsed snippet around the match */
    double score;  /* FTS5 bm25 (lower is better) */
} dav_search_hit_t;
/* Free-text content query: whitespace-separated tokens are
 * ANDed quoted phrases (porter-stemmed like contains()).
 * Returns up to limit hits ordered by bm25 (best first) in a
 * malloc'd array (free with dav_search_hits_free). Returns 0
 * with *hits_out == NULL when nothing matches, -1 on
 * error/unavailable. */
int dav_search_index_query(dav_search_index_t *ix, const char *term, long limit,
                           dav_search_hit_t **hits_out, size_t *nhits_out);
void dav_search_hits_free(dav_search_hit_t *hits, size_t nhits);
bool dav_store_is_managed_name(const char *name);

/* Normalise a raw request-target path (percent-encoded, still encoded)
 * into an absolute store path. Returns 0 ok, -1 invalid (-> 400). */
int dav_normalize_path(const char *raw, char *out, size_t outcap);

/* href for a store path under a mount prefix (e.g. mount="/dav"). */
char *dav_href_for(const char *mount, const char *store_path, bool is_collection);

/* Run one request. Returns DAV_OK and fills *resp (init first), or a
 * dav_err_t with *resp still filled with the corresponding error response
 * when possible. Never returns without a status set. */
dav_err_t dav_dispatch(dav_store_t *store, const dav_request_t *req, const char *mount_prefix,
                       dav_response_t *resp);

/* Status -> default reason phrase (owned static string). */
const char *dav_reason_for_status(int status);
int dav_status_for_err(dav_err_t err);

#endif /* ALLDAV_DAV_H */
