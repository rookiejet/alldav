#ifndef ALLDAV_CORE_INTERNAL_H
#define ALLDAV_CORE_INTERNAL_H
/* Internal surface shared between dav.c and the REPORT engine
 * (report.c). Not installed. */
#include "alldav/dav.h"
#include "alldav/lock.h"
#include "alldav/util.h"
#include "alldav/xml.h"

const char *dav_request_header(const dav_request_t *r, const char *name);
char *dav_href_for(const char *mount, const char *store_path, bool is_collection);

/* <D:error> body with a precondition element (prefix C:/CR: get their
 * xmlns declarations automatically). */
dav_err_t dav_err_resp(dav_response_t *resp, int status, const char *precond_qname);

/* ad_xmlw_t micro-helpers (dav.c). */
int davw_open(ad_xmlw_t *w, const char *q);
int davw_close(ad_xmlw_t *w, const char *q);
int davw_empty(ad_xmlw_t *w, const char *q);
int davw_text_elem(ad_xmlw_t *w, const char *q, const char *text);

/* Prop collection + response serialisation (dav.c), reused by the
 * REPORT engine so REPORT prop selection matches PROPFIND exactly. */
/* Per-request memo for quota-used computation: collect_live_props
 * otherwise re-walks the quota-root subtree for every resource in
 * a listing (O(members x subtree)). Stack-allocate one (zeroed)
 * per request handler and pass it to dav_collect_props_memo for
 * every resource of that request; read-only requests only.
 * The same bag carries the lock snapshot for listings: one
 * guard + journal replay per request instead of an flock + stat
 * pair per child (dav_lock_snapshot via locking.c). The snapshot
 * array is owned by the memo; callers must not free it. */
typedef struct {
    char root[DAV_MAX_PATH];
    uint64_t used;
    bool known;
    bool have;
    /* Lock snapshot, loaded lazily on first use. locks_loaded
     * distinguishes "not yet taken" from a genuinely empty table. */
    dav_lock_info_t *locks;
    size_t nlocks;
    bool locks_loaded;
} dav_quota_memo_t;

int dav_collect_props(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                      dav_prop_list_t *out);
/* Routing-root discovery synthesis context (dav.c): set the
 * authenticated principal before collecting principal/discovery
 * props, clear (NULL) afterwards. */
void dav_set_req_principal(const char *principal);
int dav_collect_props_memo(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                           dav_prop_list_t *out, dav_quota_memo_t *memo);
int dav_write_prop_response(ad_xmlw_t *w, const char *mount, const dav_meta_t *meta,
                            const dav_prop_list_t *all, const ad_xml_node_t *wanted,
                            bool propname_only);

/* Inject a synthetic live prop (calendar-data etc.) into a collected
 * prop list (report.c). */
int dav_inject_data_prop(dav_prop_list_t *all, const char *qname, const char *ns, const char *local,
                         char *value);

/* Query/free-busy REPORTs (queries.c). */
dav_err_t dav_report_queries(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                             const char *mount, const ad_xml_node_t *root, ad_xml_tree_t *tree);

/* LOCK/UNLOCK + If gating (locking.c). */
dav_err_t dav_handle_lock(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                          const char *mount);
dav_err_t dav_handle_unlock(dav_store_t *store, const dav_request_t *req, dav_response_t *resp);
/* Write precondition gate: If-header satisfaction (412) then lock
 * coverage (423).  Returns true when the write may proceed; false
 * with resp filled otherwise.  meta_in may be NULL (stat is done
 * here for etag conditions).  mount maps tagged If URIs. */
bool dav_precondition_gate(dav_store_t *store, const dav_request_t *req, const char *mount,
                           const char *path, const dav_meta_t *meta_in, bool include_descendants,
                           dav_response_t *resp);
/* lockdiscovery fragment for `path` (activelock elements), NULL when
 * the resource carries no locks.  supportedlock fragment (static). */
char *dav_lockdiscovery_fragment(dav_store_t *store, const char *mount, const char *path);
/* Memo variant: matches against the per-request lock snapshot
 * (one dav_lock_snapshot per request, loaded lazily) and takes
 * the lockroot collection marker from the caller's meta instead
 * of re-statting. NULL memo falls back to the direct discover. */
char *dav_lockdiscovery_fragment_memo(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                                      dav_quota_memo_t *memo);
/* Release a memo's lock snapshot (NULL/no-op when never loaded). */
void dav_memo_locks_free(dav_quota_memo_t *memo);
char *dav_supportedlock_fragment(void);

/* If-header well-formedness (fuzz/test surface, locking.c). */
int dav_if_header_wellformed(const char *v);

/* REPORT entry point (report.c). Returns DAV_OK when handled (resp
 * filled, possibly with an error status); DAV_ERR_NOSUPP when the
 * report type is not implemented (caller answers 501). */
dav_err_t dav_report_handle(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                            const char *mount);

/* DASL basicsearch (search.c). The plain entry serves core callers;
 * the _ex form is the Nextcloud files entry point: nc_scope_mount
 * (the public NC mount) switches scope resolution to
 * {mount}/files/{user}[/...] with the scope user validated by
 * user_ok (nc_per_user: segment must equal req->principal; in
 * shared-root mode user_ok is consulted instead), and inject, when
 * non-NULL, runs after every core collect (nc_inject_props on the
 * Nextcloud layer). The store is always the caller-selected one;
 * the scope user never selects a store. resp is filled on every
 * path (207 on success, empty result included; 400 on bad grammar,
 * unknown property/operator, or unresolvable scope). */
typedef int (*dav_search_inject_fn)(void *ud, const dav_meta_t *meta, dav_prop_list_t *all);
dav_err_t dav_search_handle(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                            const char *mount);
dav_err_t dav_search_handle_ex(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                               const char *mount, dav_search_inject_fn inject, void *inject_ud,
                               const char *nc_scope_mount, bool nc_per_user,
                               bool (*user_ok)(void *ud, const char *usr), void *user_ok_ud);

/* Full-text search index (search_index.c): per-store FTS5 index
 * under {root}/.alldav.d/search/index.db, maintained by the fs
 * write hooks and consumed by DASL <contains>. Every entry
 * point is a no-op / miss when the feature is disabled in the
 * store config, the store has no filesystem root, or the build
 * lacks libsqlite3/FTS5 - the index is an advisory cache and
 * must never fail a DAV operation. */
/* Query handle API is public (dav.h). */
/* Maintenance (fs.c hooks + admin rebuild): extract and index
 * one file (or walk a collection subtree when path is a
 * directory), drop a path and its indexed children, or rename
 * a path prefix. All best-effort. */
void dav_search_index_path(dav_store_t *s, const char *path);
void dav_search_index_remove(dav_store_t *s, const char *path);
void dav_search_index_move(dav_store_t *s, const char *src, const char *dst);
/* Rebuild/count are public (dav.h) for alldav-admin. */

/* Filesystem clone fast path (fs.c): try to clone sfd's contents
 * into dfd (already created/truncated, positioned at 0) via a
 * filesystem reflink. Returns 1 cloned, 0 unsupported here
 * (caller byte-copies), -1 genuine failure. Zero-length sources
 * return 0 (an empty truncation is already correct). Also
 * exposed for tests: the byte-copy loop both call sites share
 * (sfd rewound, dfd truncated at 0; 0 ok, -1 on failure). */
int dav_clone_file_fd(int sfd, int dfd);
int dav_copy_bytes_fd(int sfd, int dfd);

#endif
