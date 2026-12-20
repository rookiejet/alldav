#ifndef ALLDAV_CORE_INTERNAL_H
#define ALLDAV_CORE_INTERNAL_H
/* Internal surface shared between dav.c and the REPORT engine
 * (report.c). Not installed. */
#include "alldav/dav.h"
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
 * every resource of that request; read-only requests only. */
typedef struct {
    char root[DAV_MAX_PATH];
    uint64_t used;
    bool known;
    bool have;
} dav_quota_memo_t;

int dav_collect_props(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                      dav_prop_list_t *out);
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
char *dav_supportedlock_fragment(void);

/* If-header well-formedness (fuzz/test surface, locking.c). */
int dav_if_header_wellformed(const char *v);

/* REPORT entry point (report.c). Returns DAV_OK when handled (resp
 * filled, possibly with an error status); DAV_ERR_NOSUPP when the
 * report type is not implemented (caller answers 501). */
dav_err_t dav_report_handle(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                            const char *mount);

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
