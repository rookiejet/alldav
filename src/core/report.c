#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * REPORT engine (RFC 6578 sync-collection, RFC 4791
 * calendar-multiget/calendar-query/free-busy, RFC 6352
 * addressbook-multiget/addressbook-query, RFC 5397
 * principal-property-search). REPORT methods share PROPFIND's prop
 * collection/serialisation (dav_collect_props /
 * dav_write_prop_response) so prop selection behaves identically;
 * calendar-data/addressbook-data are injected as synthetic live props
 * carrying the (possibly expanded/filtered) member payload.
 */
#include "alldav/dav.h"
#include "alldav/ical.h"
#include "alldav/nextcloud.h"
#include "alldav/util.h"
#include "internal.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define REPORT_MAX_LIMIT 100000

/* ---------------- multistatus framing ---------------- */

/* ---------------- small helpers ---------------- */

static const ad_xml_node_t *child_ns(const ad_xml_node_t *n, const char *ns, const char *local) {
    if (!n)
        return NULL;
    for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
        if (strcmp(c->local, local) == 0 && strcmp(c->ns_uri, ns) == 0)
            return c;
    return NULL;
}

static bool node_is(const ad_xml_node_t *n, const char *ns, const char *local) {
    return n && strcmp(n->local, local) == 0 && strcmp(n->ns_uri, ns) == 0;
}

/* Trimmed text of a node (parser already concatenates text runs). */
static const char *ntext(const ad_xml_node_t *n) { return n && n->text ? n->text : ""; }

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

/* iCalendar UTC timestamp "YYYYMMDDTHHMMSSZ" (also allows date-only). */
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

/* Map a client href (absolute path or absolute URL, mount-prefixed) to
 * a store path. Writes into out; 0 ok. */
static int href_to_store(const char *mount, const char *href, char *out, size_t outcap) {
    const char *path = href;
    const char *scheme = strstr(href, "://");
    if (scheme) {
        const char *slash = strchr(scheme + 3, '/');
        if (!slash)
            return -1;
        path = slash;
    }
    /* strip query/fragment defensively */
    char tmp[DAV_MAX_PATH];
    size_t len = 0;
    while (path[len] && path[len] != '?' && path[len] != '#') {
        if (len + 1 >= sizeof(tmp))
            return -1;
        tmp[len] = path[len];
        len++;
    }
    tmp[len] = '\0';
    const char *rel = tmp;
    size_t ml = mount ? strlen(mount) : 0;
    while (ml > 0 && mount[ml - 1] == '/')
        ml--;
    if (ml > 0 && strncmp(tmp, mount, ml) == 0 && (tmp[ml] == '/' || tmp[ml] == '\0'))
        rel = tmp[ml] ? tmp + ml : "/";
    return dav_normalize_path(rel, out, outcap);
}

static dav_err_t report_bad_request(dav_response_t *resp) {
    resp->status = 400;
    return DAV_OK;
}

/* ---------------- prop selection ---------------- */

/* Locate the <D:prop> selection node under a REPORT root. *allprop set
 * when absent (REPORT defaults vary; callers pass their own default). */
static const ad_xml_node_t *report_prop_node(const ad_xml_node_t *root) {
    return child_ns(root, DAV_NS, "prop");
}

/* Inject a synthetic live prop (calendar-data / addressbook-data).
 * value is an owned iCalendar/vCard stream (no XML declaration). */
int dav_inject_data_prop(dav_prop_list_t *all, const char *qname, const char *ns, const char *local,
                         char *value) {
    return dav_props_add(all, qname, ns, local, value);
}

/* Extract <C:expand start end> / <C:limit-recurrences> from a
 * calendar-data selection element. Returns 0 ok. */
static int parse_expand(const ad_xml_node_t *data_node, time_t *start, time_t *end,
                        long *limit_recs) {
    *start = 0;
    *end = 0;
    *limit_recs = -1;
    if (!data_node)
        return 0;
    for (const ad_xml_node_t *c = data_node->first_child; c; c = c->next_sibling) {
        if (strcmp(c->local, "expand") == 0 && strcmp(c->ns_uri, DAV_NS_CALDAV) == 0) {
            const char *sattr = NULL, *eattr = NULL;
            for (size_t i = 0; i < c->nattr; i++) {
                if (strcmp(c->attr_qname[i], "start") == 0)
                    sattr = c->attr_value[i];
                else if (strcmp(c->attr_qname[i], "end") == 0)
                    eattr = c->attr_value[i];
            }
            if (sattr && !parse_ical_time(sattr, start))
                return -1;
            if (eattr && !parse_ical_time(eattr, end))
                return -1;
        } else if (strcmp(c->local, "limit-recurrences") == 0 &&
                   strcmp(c->ns_uri, DAV_NS_CALDAV) == 0) {
            long v;
            if (parse_nonneg(ntext(c), &v))
                *limit_recs = v;
        }
    }
    return 0;
}

/* ---------------- sync-collection (RFC 6578) ---------------- */

static dav_err_t report_sync_collection(dav_store_t *store, const dav_request_t *req,
                                        dav_response_t *resp, const char *mount,
                                        const ad_xml_node_t *root) {
    dav_quota_memo_t qmemo;
    memset(&qmemo, 0, sizeof(qmemo));
    if (!(store->caps & DAV_CAP_SYNC_TOKENS) || !store->ops->sync_since) {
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
    if (meta.kind != DAV_RES_COLLECTION) {
        dav_meta_free(&meta);
        resp->status = 403;
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    dav_meta_free(&meta);

    const ad_xml_node_t *tokn = child_ns(root, DAV_NS, "sync-token");
    const char *token = (tokn && ntext(tokn)[0]) ? ntext(tokn) : NULL;
    /* sync-level: only 1 supported (0 is collection-only metadata) */
    const ad_xml_node_t *lvl = child_ns(root, DAV_NS, "sync-level");
    if (lvl && strcmp(ntext(lvl), "0") == 0) {
        /* level 0: just the collection itself with current token would
           do; clients (tester) use 1. Answer like level 1 with the
           collection only is complex; treat 0 as 1 for robustness. */
    }
    long limit = 0;
    const ad_xml_node_t *limn = child_ns(root, DAV_NS, "limit");
    if (limn) {
        const ad_xml_node_t *nr = child_ns(limn, DAV_NS, "nresults");
        if (nr && !parse_nonneg(ntext(nr), &limit)) {
            dav_memo_locks_free(&qmemo);
            return report_bad_request(resp);
        }
        if (limit > REPORT_MAX_LIMIT)
            limit = REPORT_MAX_LIMIT;
    }
    dav_sync_changes_t changes;
    memset(&changes, 0, sizeof(changes));
    e = store->ops->sync_since(store, req->path, token, limit > 0 ? (size_t)limit : 0, &changes);
    if (e == DAV_ERR_BADTOKEN) {
        dav_sync_changes_free(&changes);
        dav_memo_locks_free(&qmemo);
        return dav_err_resp(resp, 403, "D:valid-sync-token");
    }
    if (e != DAV_OK) {
        dav_sync_changes_free(&changes);
        dav_memo_locks_free(&qmemo);
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    }

    const ad_xml_node_t *propn = report_prop_node(root);
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    resp->status = 207;
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
    }
    /* collection's own path for member href construction */
    char collpath[DAV_MAX_PATH];
    snprintf(collpath, sizeof(collpath), "%s", req->path);
    {
        size_t cpl = strlen(collpath);
        while (cpl > 1 && collpath[cpl - 1] == '/')
            collpath[--cpl] = '\0';
    }

    for (size_t i = 0; i < changes.count; i++) {
        dav_sync_change_t *ch = &changes.items[i];
        char mpath[DAV_MAX_PATH];
        if (strcmp(collpath, "/") == 0) {
            snprintf(mpath, sizeof(mpath), "/%s", ch->href);
        } else {
            /* bounded join: GCC -Wformat-truncation cannot prove the
               href fits the remainder of the joined buffer - skip
               members whose joined path would not fit */
            size_t cplen = strlen(collpath);
            size_t hlen = strlen(ch->href);
            if (cplen + 1 + hlen >= sizeof(mpath))
                continue;
            /* NOLINTNEXTLINE(bugprone-not-null-terminated-result) joined below */
            memcpy(mpath, collpath, cplen);
            mpath[cplen] = '/';
            memcpy(mpath + cplen + 1, ch->href, hlen + 1);
        }
        if (ch->deleted) {
            char *href = dav_href_for(mount, mpath, false);
            if (davw_open(&w, "D:response") == 0 && href) {
                (void)davw_text_elem(&w, "D:href", href);
                (void)davw_text_elem(&w, "D:status", "HTTP/1.1 404 Not Found");
                (void)davw_close(&w, "D:response");
            }
            free(href);
            continue;
        }
        dav_meta_t mm;
        dav_meta_init(&mm);
        if (store->ops->stat(store, mpath, &mm) != DAV_OK) {
            dav_meta_free(&mm);
            continue;
        }
        /* reconcile etag with the journal's recorded etag when present */
        if (ch->etag) {
            free(mm.etag);
            mm.etag = ad_xstrdup(ch->etag);
        }
        dav_prop_list_t all;
        dav_props_init(&all);
        if (dav_collect_props_memo(store, mount, &mm, &all, &qmemo) == 0) {
            (void)dav_write_prop_response(&w, mount, &mm, &all, propn, false);
        }
        dav_props_free(&all);
        dav_meta_free(&mm);
    }
    if (changes.truncated) {
        char *href = dav_href_for(mount, req->path, true);
        if (davw_open(&w, "D:response") == 0 && href) {
            (void)davw_text_elem(&w, "D:href", href);
            (void)davw_text_elem(&w, "D:status", "HTTP/1.1 507 Insufficient Storage");
            (void)davw_close(&w, "D:response");
        }
        free(href);
    }
    if (changes.token)
        (void)davw_text_elem(&w, "D:sync-token", changes.token);
    (void)davw_close(&w, "D:multistatus");
    dav_sync_changes_free(&changes);
    if (ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    dav_memo_locks_free(&qmemo);
    return DAV_OK;
}

/* ---------------- multiget (calendar/addressbook) ---------------- */

static dav_err_t report_multiget(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                                 const char *mount, const ad_xml_node_t *root, bool is_calendar) {
    dav_quota_memo_t qmemo;
    memset(&qmemo, 0, sizeof(qmemo));
    (void)req;
    if (is_calendar && !(store->caps & DAV_CAP_CALDAV)) {
        resp->status = 501;
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    if (!is_calendar && !(store->caps & DAV_CAP_CARDDAV)) {
        resp->status = 501;
        dav_memo_locks_free(&qmemo);
        return DAV_OK;
    }
    const ad_xml_node_t *propn = report_prop_node(root);
    const ad_xml_node_t *data_node = NULL;
    /* RFC 5397 clients ask for <address-data>; RFC 6352 uses
     * <addressbook-data>. Accept either and inject under the
     * requested local name so the found prop matches. */
    const char *data_local = is_calendar ? "calendar-data" : "addressbook-data";
    time_t exp_start = 0, exp_end = 0;
    long limit_recs = -1;
    if (propn) {
        data_node = child_ns(propn, is_calendar ? DAV_NS_CALDAV : DAV_NS_CARDDAV, data_local);
        if (!data_node && !is_calendar) {
            data_node = child_ns(propn, DAV_NS_CARDDAV, "address-data");
            if (data_node)
                data_local = "address-data";
        }
        if (data_node && is_calendar &&
            parse_expand(data_node, &exp_start, &exp_end, &limit_recs) != 0) {
            dav_memo_locks_free(&qmemo);
            return report_bad_request(resp);
        }
    }
    resp->status = 207;
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
    }
    for (const ad_xml_node_t *hn = root->first_child; hn; hn = hn->next_sibling) {
        /* RFC 4791 says <D:gethref>; some clients (incl. the compliance
           tester) send <D:href>. Accept both. */
        if (!node_is(hn, DAV_NS, "gethref") && !node_is(hn, DAV_NS, "href"))
            continue;
        const char *href_text = ntext(hn);
        char spath[DAV_MAX_PATH];
        char *disp_href = NULL;
        dav_meta_t mm;
        dav_meta_init(&mm);
        dav_err_t e = DAV_ERR_NOTFOUND;
        if (href_to_store(mount, href_text, spath, sizeof(spath)) == 0)
            e = store->ops->stat(store, spath, &mm);
        if (e != DAV_OK || mm.kind != DAV_RES_FILE) {
            dav_meta_free(&mm);
            /* 404 entry echoing the client href verbatim */
            if (davw_open(&w, "D:response") == 0) {
                (void)davw_text_elem(&w, "D:href", href_text);
                (void)davw_text_elem(&w, "D:status", "HTTP/1.1 404 Not Found");
                (void)davw_close(&w, "D:response");
            }
            continue;
        }
        dav_prop_list_t all;
        dav_props_init(&all);
        if (dav_collect_props_memo(store, mount, &mm, &all, &qmemo) != 0) {
            dav_props_free(&all);
            dav_meta_free(&mm);
            continue;
        }
        if (propn && data_node) {
            ad_buf_t content;
            ad_buf_init(&content);
            dav_meta_t rm;
            dav_meta_init(&rm);
            if (store->ops->read_all(store, spath, &content, &rm) == DAV_OK) {
                char *payload = NULL;
                if (is_calendar && (exp_start != 0 || exp_end != 0)) {
                    ad_ical_t *ical = NULL;
                    if (ad_ical_parse(content.data, content.len, &ical) == 0) {
                        size_t cap = limit_recs > 0 ? (size_t)limit_recs : 10000;
                        char *expanded = NULL;
                        if (ad_ical_expand(ical, exp_start, exp_end, cap, &expanded) == 0)
                            payload = expanded;
                        ad_ical_free(ical);
                    }
                }
                if (!payload) {
                    payload = malloc(content.len + 1);
                    if (payload) {
                        memcpy(payload, content.data, content.len);
                        payload[content.len] = '\0';
                    }
                }
                if (payload) {
                    char qn[40];
                    snprintf(qn, sizeof(qn), "%s:%s", is_calendar ? "C" : "CR", data_local);
                    if (dav_inject_data_prop(&all, qn, is_calendar ? DAV_NS_CALDAV : DAV_NS_CARDDAV,
                                             data_local, payload) != 0)
                        free(payload);
                }
            }
            dav_meta_free(&rm);
            ad_buf_free(&content);
        }
        (void)dav_write_prop_response(&w, mount, &mm, &all, propn, false);
        dav_props_free(&all);
        dav_meta_free(&mm);
        free(disp_href);
    }
    (void)davw_close(&w, "D:multistatus");
    if (ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    dav_memo_locks_free(&qmemo);
    return DAV_OK;
}

/* ---------------- principal-property-search (RFC 5397) ---------------- */

static dav_err_t report_principal_search(dav_store_t *store, const dav_request_t *req,
                                         dav_response_t *resp, const char *mount,
                                         const ad_xml_node_t *root) {
    if (!((store->caps & DAV_CAP_CALDAV) || (store->caps & DAV_CAP_CARDDAV))) {
        resp->status = 501;
        return DAV_OK;
    }
    /* Single-principal deployment (test adapters): the only principal
       is the store root. honour an optional displayname match filter. */
    const char *want = NULL;
    for (const ad_xml_node_t *ps = root->first_child; ps; ps = ps->next_sibling) {
        if (strcmp(ps->local, "property-search") != 0)
            continue;
        const ad_xml_node_t *match = child_ns(ps, DAV_NS, "match");
        if (match && ntext(match)[0]) {
            /* check the searched prop is displayname; other props: we
               cannot evaluate them, answer with the principal anyway
               when it is displayname, else empty result */
            const ad_xml_node_t *pr = child_ns(ps, DAV_NS, "prop");
            bool is_dn = pr && child_ns(pr, DAV_NS, "displayname") != NULL;
            if (!is_dn)
                want = "";
            else
                want = ntext(match);
        }
    }
    char *uid = NULL;
    if (store->ops->owner_id && store->ops->owner_id(store, &uid) != DAV_OK)
        uid = NULL;
    const char *disp = uid ? uid : "principal";
    if (want && want[0]) {
        /* caseless contains on displayname */
        size_t wl = strlen(want);
        bool found = false;
        if (wl <= strlen(disp)) {
            for (size_t i = 0; disp[i] && !found; i++) {
                size_t k = 0;
                while (k < wl &&
                       tolower((unsigned char)disp[i + k]) == tolower((unsigned char)want[k]))
                    k++;
                if (k == wl)
                    found = true;
            }
        }
        if (!found) {
            free(uid);
            /* empty match set: bare multistatus */
            resp->status = 207;
            dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
            ad_xmlw_t w;
            ad_xmlw_init(&w, &resp->body);
            (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
            const char *attrs[] = {"xmlns:D", "DAV:", NULL};
            (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
            (void)davw_close(&w, "D:multistatus");
            if (ad_xmlw_done(&w) != 0)
                resp->status = 500;
            return DAV_OK;
        }
    }
    if (want && !want[0]) {
        free(uid);
        resp->status = 207;
        dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
        ad_xmlw_t w;
        ad_xmlw_init(&w, &resp->body);
        (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
        (void)davw_close(&w, "D:multistatus");
        if (ad_xmlw_done(&w) != 0)
            resp->status = 500;
        return DAV_OK;
    }
    /* Build the principal meta and reuse the prop writer with the
       requested prop node (calendar-home-set/displayname/...). */
    dav_meta_t pm;
    dav_meta_init(&pm);
    pm.path = strdup("/");
    pm.kind = DAV_RES_COLLECTION;
    pm.etag = ad_xstrdup("\"\"");
    pm.content_type = ad_xstrdup("");
    dav_prop_list_t all;
    dav_props_init(&all);
    const ad_xml_node_t *propn = child_ns(root, DAV_NS, "prop");
    /* python-caldav builds principal-property-search with an EMPTY
       <D:prop/> followed by the wanted props as siblings of it. An
       empty prop element therefore means "no usable selection" here:
       answer allprop (the client picks what it needs). */
    if (propn && !propn->first_child)
        propn = NULL;
    resp->status = 207;
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
    }
    dav_set_req_principal(req->principal);
    if (dav_collect_props(store, mount, &pm, &all) == 0)
        (void)dav_write_prop_response(&w, mount, &pm, &all, propn, false);
    dav_set_req_principal(NULL);
    (void)davw_close(&w, "D:multistatus");
    if (ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    dav_props_free(&all);
    dav_meta_free(&pm);
    free(uid);
    return DAV_OK;
}

/* ---------------- Nextcloud filter-files (Tier 2) ---------------- */

/* favorite as written by clients: either the nextcloud or the
 * owncloud namespace spelling, value true/1/yes. */
static bool prop_is_favorite_true(const dav_prop_list_t *all) {
    for (size_t pi = 0; pi < all->nprops; pi++) {
        if (strcmp(all->props[pi].local, "favorite") != 0 || !all->props[pi].value)
            continue;
        if (strcmp(all->props[pi].ns_uri, DAV_NS_NEXTCLOUD) != 0 &&
            strcmp(all->props[pi].ns_uri, DAV_NS_OWNCLOUD) != 0)
            continue;
        const char *v = all->props[pi].value;
        while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')
            v++;
        size_t vl = strlen(v);
        while (vl > 0 &&
               (v[vl - 1] == ' ' || v[vl - 1] == '\t' || v[vl - 1] == '\r' || v[vl - 1] == '\n'))
            vl--;
        if ((vl == 1 && v[0] == '1') || (vl == 3 && strncasecmp(v, "yes", 3) == 0) ||
            (vl == 4 && strncasecmp(v, "true", 4) == 0))
            return true;
    }
    return false;
}

/* Walk one collection level (recursing when depth < 0), emitting
   members whose oc:favorite dead prop is "true" when want_favorite.
   Returns entries emitted. */
static size_t filter_walk(dav_store_t *store, const char *mount, const char *path, long depth,
                          bool want_favorite, const ad_xml_node_t *propn, ad_xmlw_t *w,
                          size_t budget, dav_quota_memo_t *qmemo) {
    dav_meta_t *members = NULL;
    size_t n = 0;
    if (store->ops->list(store, path, &members, &n) != DAV_OK)
        return 0;
    size_t emitted = 0;
    for (size_t i = 0; i < n && emitted < budget; i++) {
        dav_meta_t *mm = &members[i];
        if (mm->kind == DAV_RES_COLLECTION) {
            if (depth != 0 && mm->path)
                emitted += filter_walk(store, mount, mm->path, depth - 1, want_favorite, propn, w,
                                       budget - emitted, qmemo);
            continue;
        }
        dav_prop_list_t all;
        dav_props_init(&all);
        if (dav_collect_props_memo(store, mount, mm, &all, qmemo) != 0) {
            dav_props_free(&all);
            continue;
        }
        bool fav = prop_is_favorite_true(&all);
        if (!want_favorite || fav) {
            (void)dav_write_prop_response(w, mount, mm, &all, propn, false);
            emitted++;
        }
        dav_props_free(&all);
    }
    for (size_t i = 0; i < n; i++)
        dav_meta_free(&members[i]);
    free(members);
    return emitted;
}

static dav_err_t report_filter_files(dav_store_t *store, const dav_request_t *req,
                                     dav_response_t *resp, const char *mount,
                                     const ad_xml_node_t *root) {
    dav_quota_memo_t qmemo;
    memset(&qmemo, 0, sizeof(qmemo));
    /* <oc:filter-rules><oc:favorite>true</oc:favorite></oc:filter-rules> */
    bool want_favorite = false;
    const ad_xml_node_t *rules = child_ns(root, DAV_NS_NEXTCLOUD, "filter-rules");
    if (!rules)
        rules = child_ns(root, DAV_NS_OWNCLOUD, "filter-rules");
    if (rules) {
        const ad_xml_node_t *fav = child_ns(rules, DAV_NS_NEXTCLOUD, "favorite");
        if (!fav)
            fav = child_ns(rules, DAV_NS_OWNCLOUD, "favorite");
        if (fav) {
            const char *v = ntext(fav);
            while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')
                v++;
            size_t vl = strlen(v);
            while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t' || v[vl - 1] == '\r' ||
                              v[vl - 1] == '\n'))
                vl--;
            if ((vl == 1 && v[0] == '1') || (vl == 3 && strncasecmp(v, "yes", 3) == 0) ||
                (vl == 4 && strncasecmp(v, "true", 4) == 0))
                want_favorite = true;
        }
    }
    const char *depth_h = dav_request_header(req, "Depth");
    long depth = -1;
    if (depth_h) {
        if (strcmp(depth_h, "0") == 0)
            depth = 0;
        else if (strcmp(depth_h, "1") == 0)
            depth = 1;
    }
    const ad_xml_node_t *propn = report_prop_node(root);
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    resp->status = 207;
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    bool target_is_file =
        store->ops->stat(store, req->path, &meta) == DAV_OK && meta.kind == DAV_RES_FILE;
    if (target_is_file) {
        dav_prop_list_t all;
        dav_props_init(&all);
        if (dav_collect_props_memo(store, mount, &meta, &all, &qmemo) == 0) {
            bool fav = prop_is_favorite_true(&all);
            if (!want_favorite || fav)
                (void)dav_write_prop_response(&w, mount, &meta, &all, propn, false);
        }
        dav_props_free(&all);
    } else if (depth != 0) {
        (void)filter_walk(store, mount, req->path, depth - 1, want_favorite, propn, &w,
                          REPORT_MAX_LIMIT, &qmemo);
    }
    dav_meta_free(&meta);
    (void)davw_close(&w, "D:multistatus");
    if (ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    dav_memo_locks_free(&qmemo);
    return DAV_OK;
}

/* Calendar/addressbook query + free-busy live in queries.c. */

/* ---------------- entry ---------------- */

dav_err_t dav_report_handle(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                            const char *mount) {
    if (!req->has_body || req->body_len == 0) {
        resp->status = 400;
        return DAV_OK;
    }
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    if (ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL) != 0) {
        resp->status = 400;
        return DAV_OK;
    }
    const ad_xml_node_t *root = tree.root;
    dav_err_t rc;
    if (node_is(root, DAV_NS, "sync-collection"))
        rc = report_sync_collection(store, req, resp, mount, root);
    else if (node_is(root, DAV_NS_CALDAV, "calendar-multiget"))
        rc = report_multiget(store, req, resp, mount, root, true);
    else if (node_is(root, DAV_NS_CARDDAV, "addressbook-multiget"))
        rc = report_multiget(store, req, resp, mount, root, false);
    else if (node_is(root, DAV_NS, "principal-property-search"))
        rc = report_principal_search(store, req, resp, mount, root);
    else if (node_is(root, DAV_NS_NEXTCLOUD, "filter-files"))
        rc = report_filter_files(store, req, resp, mount, root);
    else if (node_is(root, DAV_NS_CALDAV, "calendar-query") ||
             node_is(root, DAV_NS_CARDDAV, "addressbook-query") ||
             node_is(root, DAV_NS_CALDAV, "free-busy-query"))
        rc = dav_report_queries(store, req, resp, mount, root, &tree);
    else {
        resp->status = 501;
        rc = DAV_OK;
    }
    ad_xml_free(&tree);
    return rc;
}
