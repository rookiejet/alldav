#ifndef ALLDAV_CORE_INTERNAL_H
#define ALLDAV_CORE_INTERNAL_H
/* Internal surface shared between dav.c and the REPORT engine
 * (report.c). Not installed. */
#include "alldav/dav.h"
#include "alldav/util.h"
#include "alldav/xml.h"

/* <D:error> body with a precondition element (prefix C:/CR: get their
 * xmlns declarations automatically). */
dav_err_t dav_err_resp(dav_response_t *resp, int status, const char *precond_qname);

/* ad_xmlw_t micro-helpers (dav.c). */
int davw_open(ad_xmlw_t *w, const char *q);
int davw_close(ad_xmlw_t *w, const char *q);
int davw_empty(ad_xmlw_t *w, const char *q);
int davw_text_elem(ad_xmlw_t *w, const char *q, const char *text);

/* 207 multistatus framing for REPORT (report.c). */
int dav_report_begin(dav_response_t *resp);
int dav_report_end(dav_response_t *resp);

/* Prop collection + response serialisation (dav.c), reused by the
 * REPORT engine so REPORT prop selection matches PROPFIND exactly. */
int dav_collect_props(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                      dav_prop_list_t *out);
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

/* REPORT entry point (report.c). Returns DAV_OK when handled (resp
 * filled, possibly with an error status); DAV_ERR_NOSUPP when the
 * report type is not implemented (caller answers 501). */
dav_err_t dav_report_handle(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                            const char *mount);

#endif
