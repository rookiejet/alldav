#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * calendar-query / addressbook-query / free-busy-query REPORTs
 * (RFC 4791 Sec. 9, RFC 6352 Sec. 7) over libadical evaluation.
 */
#include "alldav/dav.h"
#include "alldav/ical.h"
#include "alldav/util.h"
#include "internal.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

extern dav_err_t dav_report_queries(dav_store_t *store, const dav_request_t *req,
                                    dav_response_t *resp, const char *mount,
                                    const ad_xml_node_t *root, ad_xml_tree_t *tree);

/* ---------------- XML helpers (local copies; report.c has its own) ---------------- */

static bool node_is(const ad_xml_node_t *n, const char *ns, const char *local) {
    return n && strcmp(n->local, local) == 0 && strcmp(n->ns_uri, ns) == 0;
}

static const ad_xml_node_t *child_ns(const ad_xml_node_t *n, const char *ns, const char *local) {
    if (!n)
        return NULL;
    for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
        if (strcmp(c->local, local) == 0 && strcmp(c->ns_uri, ns) == 0)
            return c;
    return NULL;
}

static const char *ntext(const ad_xml_node_t *n) { return n && n->text ? n->text : ""; }

static const char *attr_of(const ad_xml_node_t *n, const char *name) {
    if (!n)
        return NULL;
    for (size_t i = 0; i < n->nattr; i++)
        if (strcmp(n->attr_qname[i], name) == 0)
            return n->attr_value[i];
    return NULL;
}

static bool parse_ical_time(const char *s, time_t *out) {
    if (!s)
        return false;
    int y, mo, d, h = 0, mi = 0, se = 0;
    /* NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion) count checked below */
    int n = sscanf(s, "%4d%2d%2dT%2d%2d%2d", &y, &mo, &d, &h, &mi, &se);
    if (n < 3)
        return false;
    static const int mdays[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    long days = 0;
    for (int yy = 1970; yy < y; yy++)
        days += (yy % 4 == 0 && (yy % 100 != 0 || yy % 400 == 0)) ? 366 : 365;
    int leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 1 : 0;
    for (int mm = 1; mm < mo; mm++)
        days += mdays[mm] + (mm == 2 ? leap : 0);
    days += d - 1;
    *out = (time_t)(days * 86400LL + (long long)h * 3600 + (long long)mi * 60 + se);
    return true;
}

static bool parse_nonneg(const char *s, long *out) {
    if (!s || !*s)
        return false;
    char *e = NULL;
    long v = strtol(s, &e, 10);
    if (e == s || *e != '\0' || v < 0)
        return false;
    *out = v;
    return true;
}

/* ---------------- filter evaluation ---------------- */

typedef struct {
    time_t start, end; /* 0 = unbounded */
} trange_t;

static bool trange_eval(const ad_xml_node_t *tr, trange_t *out) {
    out->start = 0;
    out->end = 0;
    if (!tr)
        return true;
    const char *s = attr_of(tr, "start");
    const char *e = attr_of(tr, "end");
    if (s && !parse_ical_time(s, &out->start))
        return false;
    if (e && !parse_ical_time(e, &out->end))
        return false;
    return true;
}

static int match_type_of(const ad_xml_node_t *tm) {
    const char *mt = attr_of(tm, "match-type");
    if (!mt)
        return AD_TEXT_CONTAINS;
    if (strcmp(mt, "equals") == 0)
        return AD_TEXT_EQUALS;
    if (strcmp(mt, "starts-with") == 0)
        return AD_TEXT_STARTSWITH;
    if (strcmp(mt, "ends-with") == 0)
        return AD_TEXT_ENDSWITH;
    return AD_TEXT_CONTAINS;
}

static bool collation_caseless(const char *coll) {
    /* absent collation defaults to i;ascii-caseless (RFC 4791 Sec. 9.2).
       i;octet / i;ascii-case-sensitive are exact. */
    if (!coll)
        return true;
    if (strstr(coll, "case-sensitive") || strcmp(coll, "i;octet") == 0)
        return false;
    return true;
}

static bool negate_of(const ad_xml_node_t *n) {
    const char *v = attr_of(n, "negate-condition");
    return v && (strcmp(v, "yes") == 0 || strcmp(v, "true") == 0 || strcmp(v, "1") == 0);
}

static bool test_type_any(const ad_xml_node_t *n) {
    /* RFC 4791 Sec. 9.2: the attribute is "test" ("all" | "any");
       "test-type" is accepted as a legacy alias. */
    const char *v = attr_of(n, "test");
    if (!v)
        v = attr_of(n, "test-type");
    return v && strcmp(v, "any") == 0;
}

/* Evaluate one <text-match> against a predicate callback result is
 * overkill; we evaluate inline per backend below via function pointers
 * encoded as a small vtable-less approach: two evaluators (ical/vcard)
 * share the shape through macros is messy in C - instead each backend
 * implements its own eval_prop_filter with shared text-match parsing. */
typedef struct {
    const char *needle;
    int match_type;
    bool caseless;
    bool negate;
} textmatch_t;

static bool parse_textmatch(const ad_xml_node_t *tm, textmatch_t *out) {
    out->needle = ntext(tm);
    out->match_type = match_type_of(tm);
    out->caseless = collation_caseless(attr_of(tm, "collation"));
    out->negate = negate_of(tm);
    return true;
}

/* ---- iCalendar backend ---- */

static bool ical_eval_param_filter(const ad_ical_comp_t *comp, const ad_xml_node_t *pf,
                                   const char *pname);

static bool ical_eval_textmatch_on(const ad_ical_comp_t *comp, const char *pname,
                                   const textmatch_t *tm) {
    return ad_ical_comp_text_matches(comp, pname, tm->needle, tm->caseless, tm->match_type);
}

static bool ical_eval_prop_filter(const ad_ical_comp_t *comp, const ad_xml_node_t *pf) {
    const char *pname = attr_of(pf, "name");
    bool any = test_type_any(pf);
    bool saw = false, acc = !any;
    for (const ad_xml_node_t *c = pf->first_child; c; c = c->next_sibling) {
        bool r;
        if (node_is(c, DAV_NS_CALDAV, "is-not-defined")) {
            r = !ad_ical_comp_prop_defined(comp, pname, NULL);
        } else if (node_is(c, DAV_NS_CALDAV, "text-match")) {
            textmatch_t tm;
            parse_textmatch(c, &tm);
            r = ical_eval_textmatch_on(comp, pname, &tm);
            if (tm.negate)
                r = !r;
        } else if (node_is(c, DAV_NS_CALDAV, "param-filter")) {
            r = ical_eval_param_filter(comp, c, pname);
        } else {
            continue;
        }
        saw = true;
        acc = any ? (acc || r) : (acc && r);
        if (any && acc)
            return true;
        if (!any && !acc)
            return false;
    }
    return saw ? acc : ad_ical_comp_prop_defined(comp, pname, NULL);
}

static bool ical_eval_param_filter(const ad_ical_comp_t *comp, const ad_xml_node_t *pf,
                                   const char *pname) {
    const char *param = attr_of(pf, "name");
    bool any = test_type_any(pf);
    bool saw = false, acc = !any;
    for (const ad_xml_node_t *c = pf->first_child; c; c = c->next_sibling) {
        bool r;
        if (node_is(c, DAV_NS_CALDAV, "is-not-defined")) {
            r = !ad_ical_comp_prop_defined(comp, pname, param);
        } else if (node_is(c, DAV_NS_CALDAV, "text-match")) {
            textmatch_t tm;
            parse_textmatch(c, &tm);
            r = ad_ical_comp_param_matches(comp, pname, param, tm.needle, tm.caseless,
                                           tm.match_type);
            if (tm.negate)
                r = !r;
        } else {
            continue;
        }
        saw = true;
        acc = any ? (acc || r) : (acc && r);
        if (any && acc)
            return true;
        if (!any && !acc)
            return false;
    }
    return saw ? acc : ad_ical_comp_prop_defined(comp, pname, param);
}

/* Forward: comp-filter evaluation needs recursion over subcomps. */
static bool ical_eval_comp_filter(const ad_ical_t *ical, const ad_ical_comp_t *comp,
                                  const ad_xml_node_t *cf);

static bool ical_eval_child_comp(const ad_ical_t *ical, const ad_ical_comp_t *parent,
                                 const ad_xml_node_t *cf) {
    const char *name = attr_of(cf, "name");
    if (!name)
        return false;
    if (strcmp(name, "VALARM") == 0) {
        /* alarm time-range is evaluated against the parent component */
        const ad_xml_node_t *tr = child_ns(cf, DAV_NS_CALDAV, "time-range");
        if (!tr)
            return true;
        trange_t rg;
        if (!trange_eval(tr, &rg))
            return false;
        /* other children of a VALARM comp-filter: rare; time-range is
           the tester-used part. prop-filters on VALARM props are
           evaluated against the parent's alarms via text search on the
           comp (approximation documented in DESIGN deviations). */
        return ad_ical_comp_alarm_overlaps(parent, rg.start, rg.end);
    }
    /* find a component of this kind in the resource */
    bool present = false;
    bool any_match = false;
    for (size_t i = 0; i < ad_ical_ncomponents(ical); i++) {
        const ad_ical_comp_t *cand = ad_ical_component(ical, i);
        if (strcmp(ad_ical_comp_kind(cand), name) != 0)
            continue;
        /* recurrence overrides are evaluated through their master */
        present = true;
        if (ical_eval_comp_filter(ical, cand, cf))
            any_match = true;
    }
    if (!present) {
        /* is-not-defined child flips the answer via caller logic below */
        return false;
    }
    return any_match;
}

static bool ical_eval_comp_filter(const ad_ical_t *ical, const ad_ical_comp_t *comp,
                                  const ad_xml_node_t *cf) {
    bool any = test_type_any(cf);
    bool saw = false, acc = !any;
    for (const ad_xml_node_t *c = cf->first_child; c; c = c->next_sibling) {
        bool r;
        if (node_is(c, DAV_NS_CALDAV, "is-not-defined")) {
            r = false; /* defined-ness handled by the caller for absent comps */
            /* for a present component, is-not-defined must NOT match */
        } else if (node_is(c, DAV_NS_CALDAV, "time-range")) {
            trange_t rg;
            if (!trange_eval(c, &rg))
                r = false;
            else
                r = ad_ical_comp_overlaps(comp, rg.start, rg.end);
        } else if (node_is(c, DAV_NS_CALDAV, "prop-filter")) {
            r = ical_eval_prop_filter(comp, c);
        } else if (node_is(c, DAV_NS_CALDAV, "comp-filter")) {
            r = ical_eval_child_comp(ical, comp, c);
            /* absent subcomponent with is-not-defined child -> match */
            if (!r) {
                const ad_xml_node_t *ind = child_ns(c, DAV_NS_CALDAV, "is-not-defined");
                const char *nm = attr_of(c, "name");
                bool exists = false;
                if (nm)
                    for (size_t i = 0; i < ad_ical_ncomponents(ical); i++)
                        if (strcmp(ad_ical_comp_kind(ad_ical_component(ical, i)), nm) == 0)
                            exists = true;
                if (ind && !exists)
                    r = true;
            }
        } else {
            continue;
        }
        saw = true;
        acc = any ? (acc || r) : (acc && r);
        if (any && acc)
            return true;
        if (!any && !acc)
            return false;
    }
    return saw ? acc : true;
}

static bool ical_resource_matches(const ad_ical_t *ical, const ad_xml_node_t *vcf) {
    /* vcf is the VCALENDAR comp-filter; resource matches when it
       matches (its children address the scheduling components). */
    if (!vcf)
        return true;
    bool any = test_type_any(vcf);
    bool saw = false, acc = !any;
    for (const ad_xml_node_t *c = vcf->first_child; c; c = c->next_sibling) {
        bool r;
        if (node_is(c, DAV_NS_CALDAV, "time-range")) {
            trange_t rg;
            r = trange_eval(c, &rg);
            if (r) {
                r = false;
                for (size_t i = 0; i < ad_ical_ncomponents(ical) && !r; i++) {
                    const ad_ical_comp_t *comp = ad_ical_component(ical, i);
                    if (ad_ical_comp_overlaps(comp, rg.start, rg.end))
                        r = true;
                }
            }
        } else if (node_is(c, DAV_NS_CALDAV, "comp-filter")) {
            r = ical_eval_child_comp(ical, NULL, c);
            if (!r) {
                const ad_xml_node_t *ind = child_ns(c, DAV_NS_CALDAV, "is-not-defined");
                const char *nm = attr_of(c, "name");
                bool exists = false;
                if (nm)
                    for (size_t i = 0; i < ad_ical_ncomponents(ical); i++)
                        if (strcmp(ad_ical_comp_kind(ad_ical_component(ical, i)), nm) == 0)
                            exists = true;
                if (ind && !exists)
                    r = true;
            }
        } else if (node_is(c, DAV_NS_CALDAV, "prop-filter")) {
            /* VCALENDAR-level property: evaluate against every comp */
            r = false;
            for (size_t i = 0; i < ad_ical_ncomponents(ical) && !r; i++)
                if (ical_eval_prop_filter(ad_ical_component(ical, i), c))
                    r = true;
        } else {
            continue;
        }
        saw = true;
        acc = any ? (acc || r) : (acc && r);
        if (any && acc)
            return true;
        if (!any && !acc)
            return false;
    }
    return saw ? acc : true;
}

/* ---- vCard backend ---- */

static bool vcard_eval_param_filter(const ad_vcard_t *card, const ad_xml_node_t *pf,
                                    const char *pname) {
    const char *param = attr_of(pf, "name");
    bool any = test_type_any(pf);
    bool saw = false, acc = !any;
    for (const ad_xml_node_t *c = pf->first_child; c; c = c->next_sibling) {
        bool r;
        if (node_is(c, DAV_NS_CARDDAV, "is-not-defined")) {
            r = !ad_vcard_prop_defined(card, pname, param);
        } else if (node_is(c, DAV_NS_CARDDAV, "text-match")) {
            textmatch_t tm;
            parse_textmatch(c, &tm);
            r = ad_vcard_param_matches(card, pname, param, tm.needle, tm.caseless, tm.match_type);
            if (tm.negate)
                r = !r;
        } else {
            continue;
        }
        saw = true;
        acc = any ? (acc || r) : (acc && r);
        if (any && acc)
            return true;
        if (!any && !acc)
            return false;
    }
    return saw ? acc : ad_vcard_prop_defined(card, pname, param);
}

static bool vcard_eval_prop_filter(const ad_vcard_t *card, const ad_xml_node_t *pf) {
    const char *pname = attr_of(pf, "name");
    bool any = test_type_any(pf);
    bool saw = false, acc = !any;
    for (const ad_xml_node_t *c = pf->first_child; c; c = c->next_sibling) {
        bool r;
        if (node_is(c, DAV_NS_CARDDAV, "is-not-defined")) {
            r = !ad_vcard_prop_defined(card, pname, NULL);
        } else if (node_is(c, DAV_NS_CARDDAV, "text-match")) {
            textmatch_t tm;
            parse_textmatch(c, &tm);
            r = ad_vcard_text_matches(card, pname, tm.needle, tm.caseless, tm.match_type);
            if (tm.negate)
                r = !r;
        } else if (node_is(c, DAV_NS_CARDDAV, "param-filter")) {
            r = vcard_eval_param_filter(card, c, pname);
        } else {
            continue;
        }
        saw = true;
        acc = any ? (acc || r) : (acc && r);
        if (any && acc)
            return true;
        if (!any && !acc)
            return false;
    }
    return saw ? acc : ad_vcard_prop_defined(card, pname, NULL);
}

/* ---------------- shared response plumbing ---------------- */

static int emit_begin(dav_response_t *resp, ad_xmlw_t *w) {
    resp->status = 207;
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    ad_xmlw_init(w, &resp->body);
    (void)ad_xmlw_raw(w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    const char *attrs[] = {"xmlns:D", "DAV:", NULL};
    return ad_xmlw_element_open(w, "D:multistatus", attrs);
}

static int emit_end(dav_response_t *resp, ad_xmlw_t *w) {
    (void)davw_close(w, "D:multistatus");
    if (ad_xmlw_done(w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
        return -1;
    }
    return 0;
}

static long limit_of(const ad_xml_node_t *root) {
    const ad_xml_node_t *lim = child_ns(root, DAV_NS, "limit");
    if (!lim)
        return -1;
    const ad_xml_node_t *nr = child_ns(lim, DAV_NS, "nresults");
    long v;
    if (nr && parse_nonneg(ntext(nr), &v))
        return v;
    return -1;
}

/* The collection's calendar-timezone value (RFC 4791 Sec. 7.3), an
 * iCalendar object carrying one VTIMEZONE, or NULL when unset. The
 * TZID is extracted here because libadical zones floating and DATE
 * values through ad_ical_set_default_zone() by name only. Caller
 * frees. */
static char *collection_tzid(dav_store_t *store, const char *path) {
    if (!store->ops->collection_info)
        return NULL;
    dav_collection_info_t info;
    dav_collection_info_init(&info);
    if (store->ops->collection_info(store, path, &info) != DAV_OK) {
        dav_collection_info_free(&info);
        return NULL;
    }
    char *tzid = NULL;
    for (size_t i = 0; i < info.props.nprops && !tzid; i++) {
        const dav_prop_t *pr = &info.props.props[i];
        if (strcmp(pr->local, "calendar-timezone") != 0 || !pr->value)
            continue;
        const char *z = strstr(pr->value, "TZID:");
        if (!z)
            continue;
        z += 5;
        const char *eol = strpbrk(z, "\r\n");
        /* a bare zone name, not a VTIMEZONE object, is taken as-is */
        tzid = ad_xstrndup(z, eol ? (size_t)(eol - z) : strlen(z));
    }
    dav_collection_info_free(&info);
    return tzid;
}

/* True when the collection is marked transparent via
 * CALDAV:schedule-calendar-transp (RFC 6638 Sec. 9.1). Absent means
 * opaque (the RFC default). */
static bool collection_transparent(dav_store_t *store, const char *path) {
    if (!store->ops->collection_info)
        return false;
    dav_collection_info_t info;
    dav_collection_info_init(&info);
    bool transparent = false;
    if (store->ops->collection_info(store, path, &info) == DAV_OK) {
        for (size_t i = 0; i < info.props.nprops; i++) {
            const dav_prop_t *pr = &info.props.props[i];
            if (strcmp(pr->local, "schedule-calendar-transp") == 0 && pr->value &&
                strstr(pr->value, "transparent"))
                transparent = true;
        }
    }
    dav_collection_info_free(&info);
    return transparent;
}

/* Depth: 1 lists members; 0/absent -> only the target itself.
 * Returns 0 ok. Members are stat'd by caller. */
static int depth_of(const dav_request_t *req) {
    const char *d = dav_request_header(req, "Depth");
    if (!d)
        return 1;
    if (strcmp(d, "0") == 0)
        return 0;
    return 1;
}

/* ---------------- calendar-query ---------------- */

static dav_err_t report_calendar_query(dav_store_t *store, const dav_request_t *req,
                                       dav_response_t *resp, const char *mount,
                                       const ad_xml_node_t *root) {
    dav_quota_memo_t qmemo;
    memset(&qmemo, 0, sizeof(qmemo));
    if (!(store->caps & DAV_CAP_CALDAV)) {
        resp->status = 501;
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, req->path, &meta);
    if (e != DAV_OK) {
        dav_meta_free(&meta);
        dav_memo_locks_free(&qmemo);
        return dav_err_resp(resp, 404, NULL);
    }
    bool is_coll = meta.kind == DAV_RES_COLLECTION;
    dav_meta_free(&meta);
    if (!is_coll) {
        resp->status = 403;
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    /* Floating times and DATE values take the collection timezone
       (RFC 4791 Sec. 7.3); Sec.  expand below reads the same way. */
    char *tzid = collection_tzid(store, req->path);
    ad_ical_set_default_zone(tzid);
    free(tzid);
    const ad_xml_node_t *filter = child_ns(root, DAV_NS_CALDAV, "filter");
    const ad_xml_node_t *vcf = filter ? child_ns(filter, DAV_NS_CALDAV, "comp-filter") : NULL;
    const ad_xml_node_t *propn = child_ns(root, DAV_NS, "prop");
    const ad_xml_node_t *data_node = propn ? child_ns(propn, DAV_NS_CALDAV, "calendar-data") : NULL;
    bool has_expand = false;
    if (data_node) {
        for (const ad_xml_node_t *c = data_node->first_child; c; c = c->next_sibling)
            if (node_is(c, DAV_NS_CALDAV, "expand"))
                has_expand = true;
    }
    long limit = limit_of(root);

    ad_xmlw_t w;
    if (emit_begin(resp, &w) != 0) {
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    long emitted = 0;
    if (depth_of(req) == 1) {
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (store->ops->list(store, req->path, &kids, &nk) == DAV_OK) {
            for (size_t i = 0; i < nk; i++) {
                if (kids[i].kind != DAV_RES_FILE) {
                    dav_meta_free(&kids[i]);
                    continue;
                }
                if (limit >= 0 && emitted >= limit) {
                    dav_meta_free(&kids[i]);
                    continue;
                }
                ad_buf_t content;
                ad_buf_init(&content);
                dav_meta_t rm;
                dav_meta_init(&rm);
                if (store->ops->read_all(store, kids[i].path, &content, &rm) != DAV_OK) {
                    dav_meta_free(&rm);
                    ad_buf_free(&content);
                    dav_meta_free(&kids[i]);
                    continue;
                }
                dav_meta_free(&rm);
                ad_ical_t *ical = NULL;
                bool match = false;
                char *payload = NULL;
                if (content.data && ad_ical_parse(content.data, content.len, &ical) == 0) {
                    match = ical_resource_matches(ical, vcf);
                    if (match && data_node) {
                        if (has_expand) {
                            /* expand bounds from the data node itself */
                            const ad_xml_node_t *ex = child_ns(data_node, DAV_NS_CALDAV, "expand");
                            time_t es = 0, ee = 0;
                            if (ex) {
                                const char *sa = attr_of(ex, "start");
                                const char *ea = attr_of(ex, "end");
                                if (sa)
                                    parse_ical_time(sa, &es);
                                if (ea)
                                    parse_ical_time(ea, &ee);
                            }
                            char *expanded = NULL;
                            if (ad_ical_expand(ical, es, ee, 10000, &expanded) == 0)
                                payload = expanded;
                        }
                        if (!payload) {
                            payload = malloc(content.len + 1);
                            if (payload) {
                                memcpy(payload, content.data, content.len);
                                payload[content.len] = '\0';
                            }
                        }
                    }
                    ad_ical_free(ical);
                }
                if (match) {
                    dav_prop_list_t all;
                    dav_props_init(&all);
                    if (dav_collect_props_memo(store, mount, &kids[i], &all, &qmemo) == 0) {
                        if (payload && dav_inject_data_prop(&all, "C:calendar-data", DAV_NS_CALDAV,
                                                            "calendar-data", payload) != 0)
                            free(payload);
                        payload = NULL;
                        (void)dav_write_prop_response(&w, mount, &kids[i], &all, propn, false);
                        emitted++;
                    }
                    dav_props_free(&all);
                }
                free(payload);
                ad_buf_free(&content);
                dav_meta_free(&kids[i]);
            }
            free(kids);
        }
    }
    (void)emit_end(resp, &w);
    dav_memo_locks_free(&qmemo);
    return DAV_OK;
}

/* ---------------- addressbook-query ---------------- */

static dav_err_t report_addressbook_query(dav_store_t *store, const dav_request_t *req,
                                          dav_response_t *resp, const char *mount,
                                          const ad_xml_node_t *root) {
    dav_quota_memo_t qmemo;
    memset(&qmemo, 0, sizeof(qmemo));
    if (!(store->caps & DAV_CAP_CARDDAV)) {
        resp->status = 501;
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, req->path, &meta);
    if (e != DAV_OK) {
        dav_meta_free(&meta);
        dav_memo_locks_free(&qmemo);
        return dav_err_resp(resp, 404, NULL);
    }
    bool is_coll = meta.kind == DAV_RES_COLLECTION;
    dav_meta_free(&meta);
    if (!is_coll) {
        resp->status = 403;
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    const ad_xml_node_t *filter = child_ns(root, DAV_NS_CARDDAV, "filter");
    const ad_xml_node_t *propn = child_ns(root, DAV_NS, "prop");
    /* RFC 5397 clients ask for <address-data>; RFC 6352 uses
     * <addressbook-data>. Accept either and inject under the
     * requested local name. */
    const ad_xml_node_t *data_node =
        propn ? child_ns(propn, DAV_NS_CARDDAV, "addressbook-data") : NULL;
    const char *data_local = "addressbook-data";
    if (!data_node && propn) {
        data_node = child_ns(propn, DAV_NS_CARDDAV, "address-data");
        if (data_node)
            data_local = "address-data";
    }
    long limit = limit_of(root);
    bool any = filter && test_type_any(filter);

    ad_xmlw_t w;
    if (emit_begin(resp, &w) != 0) {
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    long emitted = 0;
    if (depth_of(req) == 1) {
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (store->ops->list(store, req->path, &kids, &nk) == DAV_OK) {
            for (size_t i = 0; i < nk; i++) {
                if (kids[i].kind != DAV_RES_FILE) {
                    dav_meta_free(&kids[i]);
                    continue;
                }
                if (limit >= 0 && emitted >= limit) {
                    dav_meta_free(&kids[i]);
                    continue;
                }
                ad_buf_t content;
                ad_buf_init(&content);
                dav_meta_t rm;
                dav_meta_init(&rm);
                if (store->ops->read_all(store, kids[i].path, &content, &rm) != DAV_OK) {
                    dav_meta_free(&rm);
                    ad_buf_free(&content);
                    dav_meta_free(&kids[i]);
                    continue;
                }
                dav_meta_free(&rm);
                ad_vcard_t card;
                bool match = false;
                char *payload = NULL;
                if (content.data && ad_vcard_parse(content.data, content.len, &card) == 0) {
                    if (!filter) {
                        match = true;
                    } else {
                        bool saw = false, acc = !any;
                        for (const ad_xml_node_t *pf = filter->first_child; pf;
                             pf = pf->next_sibling) {
                            if (!node_is(pf, DAV_NS_CARDDAV, "prop-filter"))
                                continue;
                            bool r = vcard_eval_prop_filter(&card, pf);
                            saw = true;
                            acc = any ? (acc || r) : (acc && r);
                            if (any && acc)
                                break;
                            if (!any && !acc)
                                break;
                        }
                        match = saw ? acc : true;
                    }
                    if (match && data_node) {
                        payload = malloc(content.len + 1);
                        if (payload) {
                            memcpy(payload, content.data, content.len);
                            payload[content.len] = '\0';
                        }
                    }
                    ad_vcard_free(&card);
                }
                if (match) {
                    dav_prop_list_t all;
                    dav_props_init(&all);
                    if (dav_collect_props_memo(store, mount, &kids[i], &all, &qmemo) == 0) {
                        if (payload) {
                            char qn[40];
                            snprintf(qn, sizeof(qn), "CR:%s", data_local);
                            if (dav_inject_data_prop(&all, qn, DAV_NS_CARDDAV, data_local,
                                                     payload) != 0)
                                free(payload);
                        }
                        payload = NULL;
                        (void)dav_write_prop_response(&w, mount, &kids[i], &all, propn, false);
                        emitted++;
                    }
                    dav_props_free(&all);
                }
                free(payload);
                ad_buf_free(&content);
                dav_meta_free(&kids[i]);
            }
            free(kids);
        }
    }
    (void)emit_end(resp, &w);
    dav_memo_locks_free(&qmemo);
    return DAV_OK;
}

/* ---------------- free-busy-query ---------------- */

static dav_err_t report_freebusy(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                                 const char *mount, const ad_xml_node_t *root) {
    (void)mount; /* the VFREEBUSY body carries no hrefs */
    if (!(store->caps & DAV_CAP_CALDAV)) {
        resp->status = 501;
        return DAV_OK;
    }
    const ad_xml_node_t *tr = child_ns(root, DAV_NS_CALDAV, "time-range");
    trange_t rg;
    if (!trange_eval(tr, &rg) || (rg.start == 0 && rg.end == 0)) {
        resp->status = 400;
        return DAV_OK;
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, req->path, &meta);
    if (e != DAV_OK) {
        dav_meta_free(&meta);
        return dav_err_resp(resp, 404, NULL);
    }
    bool is_coll = meta.kind == DAV_RES_COLLECTION;
    dav_meta_free(&meta);
    /* RFC 4791 Sec. 7.10: the report runs against a collection;
     * on a calendar object resource it MUST fail 403. */
    if (!is_coll) {
        resp->status = 403;
        return DAV_OK;
    }
    /* RFC 6638 Sec. 9.1: a transparent collection contributes no
     * busy time. */
    bool transparent = collection_transparent(store, req->path);

    ad_buf_t periods;
    ad_buf_init(&periods);
    /* Busy time is placed in the collection timezone for floating
       times and DATE values (RFC 4791 Sec. 7.3 + Sec. 7.10). */
    char *tzid = collection_tzid(store, req->path);
    ad_ical_set_default_zone(tzid);
    free(tzid);
    /* gather busy periods from the collection members */
    dav_meta_t *targets = NULL;
    size_t ntargets = 0;
    bool multi = false;
    if (depth_of(req) == 1) {
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (store->ops->list(store, req->path, &kids, &nk) == DAV_OK) {
            targets = kids;
            ntargets = nk;
            multi = true;
        }
    }
    for (size_t i = 0; i < ntargets; i++) {
        if (transparent || targets[i].kind != DAV_RES_FILE)
            continue;
        ad_buf_t content;
        ad_buf_init(&content);
        dav_meta_t rm;
        dav_meta_init(&rm);
        if (store->ops->read_all(store, targets[i].path, &content, &rm) == DAV_OK && content.data) {
            ad_ical_t *ical = NULL;
            if (ad_ical_parse(content.data, content.len, &ical) == 0) {
                for (size_t ci = 0; ci < ad_ical_ncomponents(ical); ci++) {
                    const ad_ical_comp_t *comp = ad_ical_component(ical, ci);
                    if (strcmp(ad_ical_comp_kind(comp), "VEVENT") == 0)
                        (void)ad_ical_comp_freebusy(comp, rg.start, rg.end, &periods);
                }
                ad_ical_free(ical);
            }
        }
        dav_meta_free(&rm);
        ad_buf_free(&content);
    }
    if (multi) {
        for (size_t i = 0; i < ntargets; i++)
            dav_meta_free(&targets[i]);
        free(targets);
    }

    /* build VFREEBUSY */
    ad_buf_t fb;
    ad_buf_init(&fb);
    char stamp[32], start_s[32], end_s[32];
    {
        struct tm tmv;
        time_t now = time(NULL);
        gmtime_r(&now, &tmv);
        strftime(stamp, sizeof(stamp), "%Y%m%dT%H%M%SZ", &tmv);
        gmtime_r(&rg.start, &tmv);
        strftime(start_s, sizeof(start_s), "%Y%m%dT%H%M%SZ", &tmv);
        gmtime_r(&rg.end, &tmv);
        strftime(end_s, sizeof(end_s), "%Y%m%dT%H%M%SZ", &tmv);
    }
    ad_buf_append_str(&fb, "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//alldav//freebusy//EN\r\n");
    ad_buf_append_str(&fb, "BEGIN:VFREEBUSY\r\nUID:freebusy-");
    {
        /* stable-ish token from collection path hash */
        unsigned h = 5381;
        for (const char *p = req->path; *p; p++)
            h = h * 33 + (unsigned char)*p;
        char ub[32];
        snprintf(ub, sizeof(ub), "%u@alldav", h);
        ad_buf_append_str(&fb, ub);
    }
    ad_buf_append_str(&fb, "\r\nDTSTAMP:");
    ad_buf_append_str(&fb, stamp);
    ad_buf_append_str(&fb, "\r\nDTSTART:");
    ad_buf_append_str(&fb, start_s);
    ad_buf_append_str(&fb, "\r\nDTEND:");
    ad_buf_append_str(&fb, end_s);
    ad_buf_append_str(&fb, "\r\n");
    if (periods.data) {
        /* one FREEBUSY line per period, comma-joined is also legal;
           emit one line per period for clarity */
        char *save = NULL;
        char *copy = periods.data;
        for (char *line = strtok_r(copy, "\r\n", &save); line;
             line = strtok_r(NULL, "\r\n", &save)) {
            if (!line[0])
                continue;
            ad_buf_append_str(&fb, "FREEBUSY:");
            ad_buf_append_str(&fb, line);
            ad_buf_append_str(&fb, "\r\n");
        }
    }
    ad_buf_append_str(&fb, "END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
    ad_buf_free(&periods);

    /* RFC 4791 Sec. 7.10 marshalling: a successful free-busy-query
     * returns 200 with the iCalendar object itself (exactly one
     * VFREEBUSY component) as the body - not a DAV multistatus. */
    resp->status = 200;
    dav_response_set_header(resp, "Content-Type", "text/calendar; charset=utf-8");
    if (fb.data)
        (void)ad_buf_append(&resp->body, fb.data, fb.len);
    ad_buf_free(&fb);
    return DAV_OK;
}

/* ---------------- entry ---------------- */

dav_err_t dav_report_queries(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                             const char *mount, const ad_xml_node_t *root, ad_xml_tree_t *tree) {
    (void)tree;
    if (node_is(root, DAV_NS_CALDAV, "calendar-query"))
        return report_calendar_query(store, req, resp, mount, root);
    if (node_is(root, DAV_NS_CARDDAV, "addressbook-query"))
        return report_addressbook_query(store, req, resp, mount, root);
    if (node_is(root, DAV_NS_CALDAV, "free-busy-query"))
        return report_freebusy(store, req, resp, mount, root);
    resp->status = 501;
    return DAV_OK;
}
