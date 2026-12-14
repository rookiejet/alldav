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

/* Serialise one member resource (calendar-data / addressbook-data)
 * into the current <D:response> prop element per the request's prop
 * selection. Implemented in report.c; declared here for dav.c reuse. */

#endif
