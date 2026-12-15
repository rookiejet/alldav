#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/dav.h"
#ifdef ALLDAV_HAVE_ICAL
#include "alldav/ical.h"
#endif
#include "internal.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* ---------------- utilities ---------------- */

static bool starts_with_ci(const char *s, const char *pfx) {
    size_t n = strlen(pfx);
    return strncasecmp(s, pfx, n) == 0;
}

/* ---------------- prop list ---------------- */

void dav_props_init(dav_prop_list_t *l) { memset(l, 0, sizeof(*l)); }

void dav_props_free(dav_prop_list_t *l) {
    if (!l)
        return;
    for (size_t i = 0; i < l->nprops; i++) {
        free(l->props[i].qname);
        free(l->props[i].ns_uri);
        free(l->props[i].local);
        free(l->props[i].value);
    }
    free(l->props);
    memset(l, 0, sizeof(*l));
}

static dav_prop_t *props_find(dav_prop_list_t *l, const char *qname, const char *ns_uri) {
    for (size_t i = 0; i < l->nprops; i++) {
        if (strcmp(l->props[i].qname, qname) == 0 && strcmp(l->props[i].ns_uri, ns_uri) == 0)
            return &l->props[i];
    }
    return NULL;
}

int dav_props_add(dav_prop_list_t *l, const char *qname, const char *ns_uri, const char *local,
                  char *value) {
    if (!l || !qname || !value)
        return -1;
    if (l->nprops >= DAV_MAX_PROPS)
        return -1;
    if (l->nprops == l->cap) {
        size_t nc = l->cap ? l->cap * 2 : 16;
        dav_prop_t *np = realloc(l->props, nc * sizeof(*np));
        if (!np)
            return -1;
        l->props = np;
        l->cap = nc;
    }
    dav_prop_t *p = &l->props[l->nprops];
    p->qname = strdup(qname);
    p->ns_uri = strdup(ns_uri ? ns_uri : "");
    p->local = strdup(local ? local : qname);
    p->value = value;
    p->found = true;
    if (!p->qname || !p->ns_uri || !p->local) {
        free(p->qname);
        free(p->ns_uri);
        free(p->local);
        free(p->value);
        return -1;
    }
    l->nprops++;
    return 0;
}

int dav_props_set(dav_prop_list_t *l, const char *qname, const char *ns_uri, const char *local,
                  const char *value) {
    char *v = ad_xstrdup(value ? value : "");
    if (!v)
        return -1;
    dav_prop_t *e = props_find(l, qname, ns_uri ? ns_uri : "");
    if (e) {
        free(e->value);
        e->value = v;
        e->found = true;
        return 0;
    }
    (void)local;
    return dav_props_add(l, qname, ns_uri, qname, v);
}

/* ---------------- meta ---------------- */

void dav_meta_init(dav_meta_t *m) { memset(m, 0, sizeof(*m)); }

void dav_sync_changes_free(dav_sync_changes_t *c) {
    if (!c)
        return;
    for (size_t i = 0; i < c->count; i++) {
        free(c->items[i].href);
        free(c->items[i].etag);
    }
    free(c->items);
    free(c->token);
    memset(c, 0, sizeof(*c));
}

void dav_collection_info_init(dav_collection_info_t *i) { memset(i, 0, sizeof(*i)); }

void dav_collection_info_free(dav_collection_info_t *i) {
    if (!i)
        return;
    free(i->tag);
    free(i->supported_components);
    dav_props_free(&i->props);
    memset(i, 0, sizeof(*i));
}

void dav_meta_free(dav_meta_t *m) {
    if (!m)
        return;
    free(m->path);
    free(m->etag);
    free(m->content_type);
    memset(m, 0, sizeof(*m));
}

/* ---------------- request/response ---------------- */

void dav_request_init(dav_request_t *r) {
    memset(r, 0, sizeof(*r));
    r->body_fd = -1;
}

void dav_request_free(dav_request_t *r) {
    if (!r)
        return;
    free(r->path);
    free(r->principal);
    /* headers array is borrowed-typed const in the struct but owned here;
       callers must not free until after this. */
    dav_header_t *h = (dav_header_t *)r->headers;
    for (size_t i = 0; i < r->nheaders; i++) {
        free(h[i].name);
        free(h[i].value);
    }
    free(h);
    memset(r, 0, sizeof(*r));
}

int dav_request_set_header(dav_request_t *r, const char *name, const char *value) {
    /* capacity tracked via a thread-through: count==cap convention stored
       in nheaders only; grow conservatively by realloc each time past 0.
       Simplest correct approach: keep a static-sized grow in headers by
       scanning allocation size is impossible, so track via a wrapper:
       we realloc to (n+1) each insert when replacing-check fails. */
    size_t cap = 0;
    /* We cannot recover cap from the struct; instead always realloc to
       n+1 (O(n^2) for header counts, negligible for HTTP). */
    for (size_t i = 0; i < r->nheaders; i++) {
        if (strcasecmp(((dav_header_t *)r->headers)[i].name, name) == 0) {
            char *nv = ad_xstrdup(value);
            if (!nv)
                return -1;
            free(((dav_header_t *)r->headers)[i].value);
            ((dav_header_t *)r->headers)[i].value = nv;
            return 0;
        }
    }
    dav_header_t *na = realloc((dav_header_t *)r->headers, (r->nheaders + 1) * sizeof(*na));
    if (!na)
        return -1;
    na[r->nheaders].name = ad_xstrdup(name);
    na[r->nheaders].value = ad_xstrdup(value);
    if (!na[r->nheaders].name || !na[r->nheaders].value) {
        free(na[r->nheaders].name);
        free(na[r->nheaders].value);
        return -1;
    }
    r->headers = na;
    r->nheaders++;
    (void)cap;
    return 0;
}

const char *dav_request_header(const dav_request_t *r, const char *name) {
    if (!r || !name)
        return NULL;
    for (size_t i = 0; i < r->nheaders; i++)
        if (strcasecmp(r->headers[i].name, name) == 0)
            return r->headers[i].value;
    return NULL;
}

void dav_response_init(dav_response_t *r) {
    memset(r, 0, sizeof(*r));
    ad_buf_init(&r->body);
    r->file_fd = -1;
}

void dav_response_free(dav_response_t *r) {
    if (!r)
        return;
    free(r->reason);
    for (size_t i = 0; i < r->nheaders; i++) {
        free(r->headers[i].name);
        free(r->headers[i].value);
    }
    free(r->headers);
    ad_buf_free(&r->body);
    if (r->file_close && r->file_fd >= 0) {
        extern int close(int);
        close(r->file_fd);
    }
    memset(r, 0, sizeof(*r));
    r->file_fd = -1;
}

int dav_response_set_header(dav_response_t *r, const char *name, const char *value) {
    /* same realloc-per-insert strategy as request headers */
    for (size_t i = 0; i < r->nheaders; i++) {
        if (strcasecmp(r->headers[i].name, name) == 0) {
            char *nv = ad_xstrdup(value);
            if (!nv)
                return -1;
            free(r->headers[i].value);
            r->headers[i].value = nv;
            return 0;
        }
    }
    dav_header_t *na = realloc(r->headers, (r->nheaders + 1) * sizeof(*na));
    if (!na)
        return -1;
    na[r->nheaders].name = ad_xstrdup(name);
    na[r->nheaders].value = ad_xstrdup(value);
    if (!na[r->nheaders].name || !na[r->nheaders].value) {
        free(na[r->nheaders].name);
        free(na[r->nheaders].value);
        return -1;
    }
    r->headers = na;
    r->nheaders++;
    return 0;
}

int dav_response_add_header(dav_response_t *r, const char *name, const char *value) {
    dav_header_t *na = realloc(r->headers, (r->nheaders + 1) * sizeof(*na));
    if (!na)
        return -1;
    na[r->nheaders].name = ad_xstrdup(name);
    na[r->nheaders].value = ad_xstrdup(value);
    if (!na[r->nheaders].name || !na[r->nheaders].value) {
        free(na[r->nheaders].name);
        free(na[r->nheaders].value);
        return -1;
    }
    r->headers = na;
    r->nheaders++;
    return 0;
}

const char *dav_response_header(const dav_response_t *r, const char *name) {
    if (!r || !name)
        return NULL;
    for (size_t i = 0; i < r->nheaders; i++)
        if (strcasecmp(r->headers[i].name, name) == 0)
            return r->headers[i].value;
    return NULL;
}

const char *dav_reason_for_status(int status) {
    switch (status) {
    case 100:
        return "Continue";
    case 200:
        return "OK";
    case 201:
        return "Created";
    case 204:
        return "No Content";
    case 206:
        return "Partial Content";
    case 207:
        return "Multi-Status";
    case 301:
        return "Moved Permanently";
    case 302:
        return "Found";
    case 304:
        return "Not Modified";
    case 400:
        return "Bad Request";
    case 401:
        return "Unauthorized";
    case 403:
        return "Forbidden";
    case 404:
        return "Not Found";
    case 405:
        return "Method Not Allowed";
    case 409:
        return "Conflict";
    case 412:
        return "Precondition Failed";
    case 413:
        return "Content Too Large";
    case 415:
        return "Unsupported Media Type";
    case 416:
        return "Range Not Satisfiable";
    case 423:
        return "Locked";
    case 429:
        return "Too Many Requests";
    case 500:
        return "Internal Server Error";
    case 501:
        return "Not Implemented";
    case 502:
        return "Bad Gateway";
    case 503:
        return "Service Unavailable";
    case 507:
        return "Insufficient Storage";
    default:
        return "Unknown";
    }
}

int dav_status_for_err(dav_err_t err) {
    switch (err) {
    case DAV_OK:
        return 200;
    case DAV_ERR_INVALID:
        return 400;
    case DAV_ERR_NOTFOUND:
        return 404;
    case DAV_ERR_EXISTS:
        return 403;
    case DAV_ERR_FORBIDDEN:
        return 403;
    case DAV_ERR_NOTALLOWED:
        return 405;
    case DAV_ERR_CONFLICT:
        return 409;
    case DAV_ERR_RANGE:
        return 416;
    case DAV_ERR_TOO_LARGE:
        return 413;
    case DAV_ERR_IO:
        return 500;
    case DAV_ERR_NOMEM:
        return 500;
    case DAV_ERR_NOSUPP:
        return 501;
    case DAV_ERR_BADTOKEN:
        return 403;
    case DAV_ERR_LOCKED:
        return 423;
    default:
        return 500;
    }
}

int dav_normalize_path(const char *raw, char *out, size_t outcap) {
    if (!raw || !out || outcap < 2)
        return -1;
    /* strip query/fragment defensively (adapter should not pass them) */
    size_t rlen = 0;
    while (raw[rlen] && raw[rlen] != '?' && raw[rlen] != '#')
        rlen++;
    char decoded[DAV_MAX_PATH];
    if (rlen >= sizeof(decoded))
        return -1;
    size_t olen = 0;
    if (ad_uri_decode(raw, rlen, decoded, sizeof(decoded), &olen) != 0)
        return -1;
    if (olen == 0) {
        decoded[0] = '/';
        decoded[1] = '\0';
        olen = 1;
    }
    if (decoded[0] != '/') {
        /* origin-form should start with '/'; treat bare as rooted */
        memmove(decoded + 1, decoded, olen + 1);
        decoded[0] = '/';
    }
    return ad_path_normalize(decoded, out, outcap, true) == 0 ? 0 : -1;
}

char *dav_href_for(const char *mount, const char *store_path, bool is_collection) {
    const char *m = (mount && mount[0]) ? mount : "";
    size_t ml = strlen(m);
    while (ml > 0 && m[ml - 1] == '/')
        ml--;
    size_t pl = strlen(store_path);
    bool trail = pl > 0 && store_path[pl - 1] == '/';
    /* join mount+path with exactly one slash: paths are already absolute,
       so an empty mount must not add a leading '/' (that yields
       "//litmus/", which clients parse as an authority) */
    size_t need_slash = (store_path[0] != '/') ? 1 : 0;
    size_t need_trail = (is_collection && !trail && !(pl == 1 && store_path[0] == '/')) ? 1 : 0;
    if (is_collection && pl == 1 && store_path[0] == '/' && ml == 0)
        need_trail = 0;
    char *r = malloc(ml + need_slash + pl + need_trail + 1);
    if (!r)
        return NULL;
    char *p = r;
    memcpy(p, m, ml);
    p += ml;
    if (need_slash)
        *p++ = '/';
    memcpy(p, store_path, pl);
    p += pl;
    if (need_trail)
        *p++ = '/';
    *p = '\0';
    /* percent-encode minimal set for hrefs (space, #, ?, %, @, controls;
       '@' so email-like member names survive client URL joins) */
    /* Fast path: if nothing to encode, done. Else rebuild. */
    bool needs = false;
    for (const char *q = r; *q; q++) {
        unsigned char c = (unsigned char)*q;
        if (c == ' ' || c == '#' || c == '?' || c == '%' || c == '@' || c < 0x20 || c == 0x7F) {
            needs = true;
            break;
        }
    }
    if (!needs)
        return r;
    static const char hexd[] = "0123456789ABCDEF";
    size_t cap = strlen(r) * 3 + 1;
    char *e = malloc(cap);
    if (!e)
        return r;
    size_t o = 0;
    for (const char *q = r; *q; q++) {
        unsigned char c = (unsigned char)*q;
        if (c == ' ' || c == '#' || c == '?' || c == '%' || c == '@' || c < 0x20 || c == 0x7F) {
            e[o++] = '%';
            e[o++] = hexd[(c >> 4) & 0xF];
            e[o++] = hexd[c & 0xF];
        } else {
            e[o++] = (char)c;
        }
    }
    e[o] = '\0';
    free(r);
    return e;
}

bool dav_store_is_managed_name(const char *name) { return name && name[0] == '.'; }

/* ---------------- live properties ---------------- */

static char *http_date_from_ns(int64_t mtime_ns) {
    time_t sec = (time_t)(mtime_ns / 1000000000LL);
    struct tm tmv;
    char buf[40];
    if (!gmtime_r(&sec, &tmv))
        return ad_xstrdup("");
    strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", &tmv);
    return ad_xstrdup(buf);
}

static int add_live_prop(dav_prop_list_t *l, const char *qname, const char *local, char *value) {
    return dav_props_add(l, qname, DAV_NS, local, value);
}

/* Maximum member size advertised for CalDAV/CardDAV collections
 * (org.freeassociation... no: RFC 4791 max-resource-size, octets). */
#define DAV_CAL_MAX_RESOURCE_SIZE 10485760ULL

static int add_live_prop_ns(dav_prop_list_t *l, const char *qname, const char *ns,
                            const char *local, char *value) {
    return dav_props_add(l, qname, ns, local, value);
}

/* supported-report-set fragment for a resource kind:
 * 0=principal, 1=calendar collection, 2=addressbook, 3=generic col, 4=file */
static char *report_set_fragment(int kind) {
    ad_buf_t b;
    ad_buf_init(&b);
    const char *reps_dav[] = {"principal-property-search", NULL};
    const char *reps_cal[] = {"sync-collection", "calendar-multiget", "calendar-query", "free-busy",
                              NULL};
    const char *reps_card[] = {"sync-collection", "addressbook-multiget", "addressbook-query",
                               NULL};
    const char *reps_gen[] = {"sync-collection", NULL};
    const char *const *reps = kind == 0   ? reps_dav
                              : kind == 1 ? reps_cal
                              : kind == 2 ? reps_card
                                          : reps_gen;
    for (size_t i = 0; reps[i]; i++) {
        ad_buf_append_str(&b, "<D:supported-report><D:report><D:");
        ad_buf_append_str(&b, reps[i]);
        ad_buf_append_str(&b, "/></D:report></D:supported-report>");
    }
    return b.data ? b.data : ad_xstrdup("");
}

static char *comp_set_fragment(const char *comma_list) {
    /* default set when backend does not constrain */
    static const char *const def[] = {"VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY", NULL};
    ad_buf_t b;
    ad_buf_init(&b);
    if (comma_list && comma_list[0]) {
        char *copy = ad_xstrdup(comma_list);
        if (!copy) {
            ad_buf_free(&b);
            return NULL;
        }
        char *save = NULL;
        for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
            while (*tok == ' ')
                tok++;
            ad_buf_append_str(&b, "<C:comp xmlns:C=\"");
            ad_buf_append_str(&b, DAV_NS_CALDAV);
            ad_buf_append_str(&b, "\" name=\"");
            ad_buf_append_str(&b, tok);
            ad_buf_append_str(&b, "\"/>");
        }
        free(copy);
    } else {
        for (size_t i = 0; def[i]; i++) {
            ad_buf_append_str(&b, "<C:comp xmlns:C=\"");
            ad_buf_append_str(&b, DAV_NS_CALDAV);
            ad_buf_append_str(&b, "\" name=\"");
            ad_buf_append_str(&b, def[i]);
            ad_buf_append_str(&b, "\"/>");
        }
    }
    return b.data ? b.data : ad_xstrdup("");
}

static char *href_wrap(const char *href) {
    ad_buf_t b;
    ad_buf_init(&b);
    ad_buf_append_str(&b, "<D:href>");
    ad_buf_append_str(&b, href);
    ad_buf_append_str(&b, "</D:href>");
    return b.data ? b.data : NULL;
}

/* Sum of file sizes under `path` (inclusive).  *budget is decremented
 * per entry visited; *over set when it runs out. */
static uint64_t subtree_bytes(dav_store_t *store, const char *path, size_t *budget, bool *over) {
    uint64_t total = 0;
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (store->ops->list(store, path, &kids, &nk) != DAV_OK)
        return 0;
    for (size_t i = 0; i < nk; i++) {
        if (*budget == 0) {
            *over = true;
            break;
        }
        (*budget)--;
        if (kids[i].kind == DAV_RES_FILE) {
            total += kids[i].size;
        } else if (!*over) {
            total += subtree_bytes(store, kids[i].path, budget, over);
        }
        if (*over)
            break;
    }
    for (size_t i = 0; i < nk; i++)
        dav_meta_free(&kids[i]);
    free(kids);
    return total;
}

/* ---------------- quota (per-owner byte limits) ---------------- */

/* Quota root for a store path: the whole store for single-owner
 * (vdir) stores, otherwise the owner's top-level segment. Writes
 * to the root collection itself (principal discovery paths) use
 * "/". */
static void quota_root_for(dav_store_t *store, const char *path, char *out, size_t outcap) {
    bool single_owner = false;
    if (store->ops->owner_id) {
        char *oid = NULL;
        if (store->ops->owner_id(store, &oid) == DAV_OK && oid) {
            single_owner = true;
            free(oid);
        }
    }
    if (single_owner || !path || path[0] != '/' || path[1] == '\0') {
        snprintf(out, outcap, "/");
        return;
    }
    const char *slash = strchr(path + 1, '/');
    size_t n = slash ? (size_t)(slash - path) : strlen(path);
    if (n >= outcap)
        n = outcap - 1;
    memcpy(out, path, n);
    out[n] = '\0';
}

/* Bytes currently used under the quota root for `path`. Returns
 * false when the walk budget ran out (usage unknown - enforcement
 * then fails open, reporting stays as before). */
static bool quota_used(dav_store_t *store, const char *path, uint64_t *used_out) {
    char root[DAV_MAX_PATH];
    quota_root_for(store, path, root, sizeof(root));
    size_t budget = 100000;
    bool over = false;
    uint64_t used;
    if (strcmp(root, "/") == 0) {
        /* subtree_bytes lists children; count files below root plus
           nothing at root itself (root is a collection). */
        used = subtree_bytes(store, "/", &budget, &over);
    } else {
        dav_meta_t m;
        dav_meta_init(&m);
        if (store->ops->stat(store, root, &m) != DAV_OK) {
            dav_meta_free(&m);
            *used_out = 0;
            return true;
        }
        if (m.kind == DAV_RES_FILE) {
            used = m.size;
        } else {
            used = subtree_bytes(store, root, &budget, &over);
        }
        dav_meta_free(&m);
    }
    if (over)
        return false;
    *used_out = used;
    return true;
}

/* 507 gate: would adding `add` bytes (net of `credit`, bytes being
 * replaced/removed by the same operation) under path's quota root
 * exceed the store quota? No quota configured, or usage unknown,
 * fails open. */
static bool quota_would_exceed(dav_store_t *store, const char *path, uint64_t add,
                               uint64_t credit) {
    uint64_t quota = dav_store_quota(store);
    if (quota == 0)
        return false;
    uint64_t used = 0;
    if (!quota_used(store, path, &used))
        return false;
    if (used > credit)
        used -= credit;
    else
        used = 0;
    return add > quota || used > quota - add;
}

static int collect_live_props(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                              dav_prop_list_t *out) {
    const bool caldav = (store->caps & DAV_CAP_CALDAV) != 0;
    const bool carddav = (store->caps & DAV_CAP_CARDDAV) != 0;
    const bool is_principal =
        caldav && meta->kind == DAV_RES_COLLECTION && strcmp(meta->path, "/") == 0;
    /* backend collection info (tag + flat props), when available */
    dav_collection_info_t info;
    dav_collection_info_init(&info);
    bool have_info = false;
    if ((caldav || carddav) && meta->kind == DAV_RES_COLLECTION && store->ops->collection_info) {
        if (store->ops->collection_info(store, meta->path, &info) == DAV_OK)
            have_info = true;
    }
    const char *tag = have_info && info.tag ? info.tag : "";
    const bool is_calendar = strcmp(tag, "VCALENDAR") == 0;
    const bool is_addressbook = strcmp(tag, "VADDRESSBOOK") == 0;

    {
        ad_buf_t b;
        ad_buf_init(&b);
        ad_buf_append_str(&b, meta->etag ? meta->etag : "\"\"");
        char *v = ad_xstrdup(ad_buf_cstr(&b));
        ad_buf_free(&b);
        if (!v || add_live_prop(out, "D:getetag", "getetag", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
    }
    {
        char buf[32];
        snprintf(buf, sizeof(buf), "%llu", (unsigned long long)meta->size);
        char *v = ad_xstrdup(meta->kind == DAV_RES_FILE ? buf : "0");
        if (!v || add_live_prop(out, "D:getcontentlength", "getcontentlength", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
    }
    {
        char *v = http_date_from_ns(meta->mtime_ns);
        if (!v || add_live_prop(out, "D:getlastmodified", "getlastmodified", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
    }
    {
        ad_buf_t b;
        ad_buf_init(&b);
        if (meta->kind == DAV_RES_COLLECTION)
            ad_buf_append_str(&b, "<D:collection/>");
        if (is_calendar) {
            ad_buf_append_str(&b, "<C:calendar xmlns:C=\"");
            ad_buf_append_str(&b, DAV_NS_CALDAV);
            ad_buf_append_str(&b, "\"/>");
            /* RFC 6638 scheduling markers (inbox/outbox collections). */
            if (have_info && info.schedule_kind == 1) {
                ad_buf_append_str(&b, "<C:schedule-inbox xmlns:C=\"");
                ad_buf_append_str(&b, DAV_NS_CALDAV);
                ad_buf_append_str(&b, "\"/>");
            } else if (have_info && info.schedule_kind == 2) {
                ad_buf_append_str(&b, "<C:schedule-outbox xmlns:C=\"");
                ad_buf_append_str(&b, DAV_NS_CALDAV);
                ad_buf_append_str(&b, "\"/>");
            }
        }
        if (is_addressbook) {
            ad_buf_append_str(&b, "<CR:addressbook xmlns:CR=\"");
            ad_buf_append_str(&b, DAV_NS_CARDDAV);
            ad_buf_append_str(&b, "\"/>");
        }
        char *vv = b.data ? b.data : ad_xstrdup("");
        if (!vv || add_live_prop(out, "D:resourcetype", "resourcetype", vv) != 0) {
            free(vv);
            dav_collection_info_free(&info);
            return -1;
        }
    }
    {
        /* displayname: backend value wins over the basename */
        const char *dn = NULL;
        if (have_info)
            for (size_t i = 0; i < info.props.nprops; i++)
                if (strcmp(info.props.props[i].local, "displayname") == 0 &&
                    strcmp(info.props.props[i].ns_uri, DAV_NS) == 0) {
                    dn = info.props.props[i].value;
                    break;
                }
        char *v = NULL;
        if (dn) {
            v = ad_xstrdup(dn);
        } else if (is_principal && store->ops->owner_id) {
            char *uid = NULL;
            if (store->ops->owner_id(store, &uid) == DAV_OK) {
                v = uid;
            }
        }
        if (!v) {
            size_t bl = 0;
            const char *bn = ad_path_basename(meta->path, &bl);
            v = ad_xstrndup(bn, bl);
        }
        if (!v || add_live_prop(out, "D:displayname", "displayname", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
    }
    {
        char *v = ad_xstrdup(meta->content_type ? meta->content_type : "");
        if (!v || add_live_prop(out, "D:getcontenttype", "getcontenttype", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
    }
    /* RFC 4918 locking live properties */
    if (store->locks && (store->caps & DAV_CAP_LOCKS)) {
        char *v = dav_supportedlock_fragment();
        if (!v || add_live_prop(out, "D:supportedlock", "supportedlock", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
        char *ld = dav_lockdiscovery_fragment(store, mount, meta->path);
        if (ld) {
            if (add_live_prop(out, "D:lockdiscovery", "lockdiscovery", ld) != 0) {
                free(ld);
                dav_collection_info_free(&info);
                return -1;
            }
        }
    }
    /* RFC 4918 quota reporting. Used bytes are measured at the
       quota root (the owner's top-level segment, or the store
       root for single-owner stores) with a hard entry cap; past
       the cap the properties are omitted rather than reporting a
       partial sum. Available is the remaining quota when one is
       configured, else -1 (no imposed quota). */
    {
        uint64_t qroot_used = 0;
        bool have_used = quota_used(store, meta->path, &qroot_used);
        if (have_used) {
            uint64_t quota = dav_store_quota(store);
            char buf[32];
            snprintf(buf, sizeof(buf), "%llu", (unsigned long long)qroot_used);
            char *v = ad_xstrdup(buf);
            if (!v || add_live_prop(out, "D:quota-used-bytes", "quota-used-bytes", v) != 0) {
                free(v);
                dav_collection_info_free(&info);
                return -1;
            }
            if (quota != 0) {
                uint64_t avail = qroot_used < quota ? quota - qroot_used : 0;
                snprintf(buf, sizeof(buf), "%llu", (unsigned long long)avail);
            } else {
                snprintf(buf, sizeof(buf), "-1");
            }
            v = ad_xstrdup(buf);
            if (!v ||
                add_live_prop(out, "D:quota-available-bytes", "quota-available-bytes", v) != 0) {
                free(v);
                dav_collection_info_free(&info);
                return -1;
            }
        }
    }
    /* remaining backend collection props (calendar-timezone etc.),
       skipping the displayname handled above */
    if (have_info) {
        for (size_t i = 0; i < info.props.nprops; i++) {
            dav_prop_t *pi = &info.props.props[i];
            if (strcmp(pi->local, "displayname") == 0 && strcmp(pi->ns_uri, DAV_NS) == 0)
                continue;
            char *v = ad_xstrdup(pi->value ? pi->value : "");
            if (!v) {
                dav_collection_info_free(&info);
                return -1;
            }
            /* qname here is display-only; write_response re-prefixes */
            if (dav_props_add(out, pi->qname, pi->ns_uri, pi->local, v) != 0) {
                free(v);
                dav_collection_info_free(&info);
                return -1;
            }
        }
    }
    if (caldav || carddav) {
        char buf[40];
        snprintf(buf, sizeof(buf), "%llu", (unsigned long long)DAV_CAL_MAX_RESOURCE_SIZE);
        char *v = ad_xstrdup(buf);
        if (!v || add_live_prop_ns(out, "C:max-resource-size", DAV_NS_CALDAV, "max-resource-size",
                                   v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
        int rkind = is_principal ? 0 : is_calendar ? 1 : is_addressbook ? 2 : 3;
        if (meta->kind == DAV_RES_COLLECTION) {
            v = report_set_fragment(rkind);
            if (!v || add_live_prop_ns(out, "D:supported-report-set", DAV_NS,
                                       "supported-report-set", v) != 0) {
                free(v);
                dav_collection_info_free(&info);
                return -1;
            }
        }
    }
    if (caldav && (is_principal || is_calendar)) {
        /* RFC 10051 task modes: we store STATUS verbatim, so all six
           values round-trip. */
        static const char *const modes[] = {"NEEDS-ACTION", "COMPLETED", "IN-PROCESS", "CANCELLED",
                                            "PENDING",      "FAILED",    NULL};
        ad_buf_t mb;
        ad_buf_init(&mb);
        for (size_t i = 0; modes[i]; i++) {
            ad_buf_append_str(&mb, "<C:supported-task-mode xmlns:C=\"");
            ad_buf_append_str(&mb, DAV_NS_CALDAV);
            ad_buf_append_str(&mb, "\">");
            ad_buf_append_str(&mb, modes[i]);
            ad_buf_append_str(&mb, "</C:supported-task-mode>");
        }
        char *mv = mb.data ? mb.data : ad_xstrdup("");
        if (!mv || add_live_prop_ns(out, "C:supported-task-mode-set", DAV_NS_CALDAV,
                                    "supported-task-mode-set", mv) != 0) {
            free(mv);
            dav_collection_info_free(&info);
            return -1;
        }
        char *v = comp_set_fragment(have_info ? info.supported_components : NULL);
        if (!v || add_live_prop_ns(out, "C:supported-calendar-component-set", DAV_NS_CALDAV,
                                   "supported-calendar-component-set", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
        ad_buf_t b;
        ad_buf_init(&b);
        ad_buf_append_str(&b, "<C:calendar-data xmlns:C=\"");
        ad_buf_append_str(&b, DAV_NS_CALDAV);
        ad_buf_append_str(&b, "\" content-type=\"text/calendar\" version=\"2.0\"/>");
        v = b.data ? b.data : NULL;
        if (!v || add_live_prop_ns(out, "C:supported-calendar-data", DAV_NS_CALDAV,
                                   "supported-calendar-data", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
    }
    if (carddav && (is_principal || is_addressbook)) {
        ad_buf_t b;
        ad_buf_init(&b);
        ad_buf_append_str(&b, "<CR:address-data xmlns:CR=\"");
        ad_buf_append_str(&b, DAV_NS_CARDDAV);
        ad_buf_append_str(&b, "\" content-type=\"text/vcard\" version=\"3.0\"/>"
                              "<CR:address-data xmlns:CR=\"");
        ad_buf_append_str(&b, DAV_NS_CARDDAV);
        ad_buf_append_str(&b, "\" content-type=\"text/vcard\" version=\"4.0\"/>");
        char *v = b.data ? b.data : NULL;
        if (!v || add_live_prop_ns(out, "CR:supported-address-data", DAV_NS_CARDDAV,
                                   "supported-address-data", v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
    }
    if ((store->caps & DAV_CAP_SYNC_TOKENS) && meta->kind == DAV_RES_COLLECTION && !is_principal &&
        store->ops->sync_token_current) {
        char *tok = NULL;
        if (store->ops->sync_token_current(store, meta->path, &tok) == DAV_OK && tok) {
            if (add_live_prop_ns(out, "D:getctag", DAV_NS, "getctag", tok) != 0)
                free(tok);
        }
    }
    if (is_principal) {
        char *home = dav_href_for(mount, "/", true);
        if (home) {
            char *v = href_wrap(home);
            if (v &&
                add_live_prop(out, "D:current-user-principal", "current-user-principal", v) != 0)
                free(v);
            v = href_wrap(home);
            if (v && add_live_prop(out, "D:principal-URL", "principal-URL", v) != 0)
                free(v);
            if (caldav) {
                v = href_wrap(home);
                if (v && add_live_prop_ns(out, "C:calendar-home-set", DAV_NS_CALDAV,
                                          "calendar-home-set", v) != 0)
                    free(v);
            }
            if (carddav) {
                v = href_wrap(home);
                if (v && add_live_prop_ns(out, "CR:addressbook-home-set", DAV_NS_CARDDAV,
                                          "addressbook-home-set", v) != 0)
                    free(v);
            }
            free(home);
        }
        /* RFC 6638: scheduling inbox/outbox under the calendar home
           (vdir stores only - collection_info has no fs shape).
           Lazily created on first principal discovery; clients
           then POST iTIP messages to the outbox. Creation failure
           just omits the scheduling props. */
        if (caldav && store->ops->owner_id && store->ops->mkcol_ex) {
            static const struct {
                const char *path;
                const char *dn;
                const char *kind;
            } sched_cols[] = {{"inbox", "Inbox", "inbox"}, {"outbox", "Outbox", "outbox"}};
            for (size_t ci = 0; ci < 2; ci++) {
                char pbuf[DAV_MAX_PATH];
                snprintf(pbuf, sizeof(pbuf), "/%s", sched_cols[ci].path);
                dav_meta_t sm;
                dav_meta_init(&sm);
                bool sexists = store->ops->stat(store, pbuf, &sm) == DAV_OK;
                dav_meta_free(&sm);
                if (!sexists) {
                    char extra[256];
                    snprintf(extra, sizeof(extra),
                             "\"displayname\":\"%s\",\"schedule-kind\":\"%s\"", sched_cols[ci].dn,
                             sched_cols[ci].kind);
                    (void)store->ops->mkcol_ex(store, pbuf, "VCALENDAR", extra);
                }
            }
        }
        if (caldav && store->ops->owner_id) {
            char *uid = NULL;
            if (store->ops->owner_id(store, &uid) == DAV_OK && uid) {
                ad_buf_t b;
                ad_buf_init(&b);
                ad_buf_append_str(&b, "<D:href>mailto:");
                ad_buf_append_str(&b, uid);
                ad_buf_append_str(&b, "@localhost</D:href>");
                free(uid);
                char *v = b.data ? b.data : ad_xstrdup("");
                if (!v || add_live_prop_ns(out, "C:calendar-user-address-set", DAV_NS_CALDAV,
                                           "calendar-user-address-set", v) != 0) {
                    free(v);
                    dav_collection_info_free(&info);
                    return -1;
                }
                /* RFC 6638 scheduling discovery (v1): inbox/outbox
                   URLs + free-busy-set when the collections exist;
                   calendar-user-type INDIVIDUAL. */
                {
                    char *v2 = ad_xstrdup("INDIVIDUAL");
                    if (v2)
                        (void)add_live_prop_ns(out, "CS:calendar-user-type", DAV_NS_CALDAV,
                                               "calendar-user-type", v2);
                    static const struct {
                        const char *path;
                        const char *prop;
                    } sprops[] = {
                        {"inbox", "schedule-inbox-URL"},
                        {"outbox", "schedule-outbox-URL"},
                        {"inbox", "free-busy-set"},
                    };
                    for (size_t pi = 0; pi < 3; pi++) {
                        char pbuf[DAV_MAX_PATH];
                        snprintf(pbuf, sizeof(pbuf), "/%s", sprops[pi].path);
                        dav_meta_t sm;
                        dav_meta_init(&sm);
                        bool sexists = store->ops->stat(store, pbuf, &sm) == DAV_OK;
                        dav_meta_free(&sm);
                        if (!sexists)
                            continue;
                        char *href = dav_href_for(mount, pbuf, true);
                        if (!href)
                            continue;
                        char *hv = href_wrap(href);
                        free(href);
                        if (!hv)
                            continue;
                        if (add_live_prop_ns(out, sprops[pi].prop, DAV_NS_CALDAV, sprops[pi].prop,
                                             hv) != 0)
                            free(hv);
                    }
                }
            }
        }
    }
    dav_collection_info_free(&info);
    return 0;
}

int dav_collect_props(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                      dav_prop_list_t *out) {
    if (collect_live_props(store, mount, meta, out) != 0)
        return -1;
    if ((store->caps & DAV_CAP_DEAD_PROPS) && store->ops->props_get_all) {
        dav_prop_list_t dead;
        dav_props_init(&dead);
        if (store->ops->props_get_all(store, meta->path, &dead) == 0) {
            for (size_t i = 0; i < dead.nprops; i++) {
                dav_prop_t *d = &dead.props[i];
                dav_prop_t *ex = NULL;
                /* Expanded-name identity: qname alone is not unique - the
                   same local name can exist in many namespaces (litmus
                   propmanyns: 10x {ns}somename). Live wins on (ns,local). */
                for (size_t k = 0; k < out->nprops; k++)
                    if (strcmp(out->props[k].ns_uri, d->ns_uri) == 0 &&
                        strcmp(out->props[k].local, d->local) == 0) {
                        ex = &out->props[k];
                        break;
                    }
                if (ex)
                    continue; /* live wins */
                char *v = ad_xstrdup(d->value);
                if (!v || dav_props_add(out, d->qname, d->ns_uri, d->local, v) != 0) {
                    free(v);
                    dav_props_free(&dead);
                    return -1;
                }
            }
        }
        dav_props_free(&dead);
    }
    return 0;
}

/* ---------------- XML response helpers ---------------- */

int davw_open(ad_xmlw_t *w, const char *q) { return ad_xmlw_element_open(w, q, NULL); }
int davw_close(ad_xmlw_t *w, const char *q) { return ad_xmlw_element_close(w, q); }
int davw_empty(ad_xmlw_t *w, const char *q) { return ad_xmlw_element_empty(w, q, NULL); }
int davw_text_elem(ad_xmlw_t *w, const char *q, const char *text) {
    if (davw_open(w, q) != 0)
        return -1;
    if (ad_xmlw_text(w, text) != 0)
        return -1;
    return davw_close(w, q);
}

/* Write one <D:response> for meta with the selected props.
 * mode: props==NULL -> allprop; else only listed (missing -> 404 propstat). */
/* Dead-property qname rewriting for PROPFIND output.
 * Stored dead props carry (ns_uri, qname-as-written). The qname prefix is
 * meaningless outside the request document, so we re-emit as Pn:local with
 * xmlns:Pn declared on <D:prop>. Live DAV props keep their D: names. */
typedef struct {
    char uri[1024];
} dav_ns_slot_t;

static int dav_ns_slot_for(dav_ns_slot_t *slots, size_t *nslots, size_t maxslots, const char *uri) {
    for (size_t i = 0; i < *nslots; i++)
        if (strcmp(slots[i].uri, uri) == 0)
            return (int)i;
    if (*nslots >= maxslots)
        return -1;
    snprintf(slots[*nslots].uri, sizeof(slots[*nslots].uri), "%s", uri);
    return (int)(*nslots)++;
}

/* Build the display qname for a prop: live DAV -> stored qname; dead with
 * ns -> "Pn:local"; dead without ns -> local. Writes into out, returns it. */
static const char *dav_display_qname(const dav_prop_t *p, dav_ns_slot_t *slots, size_t *nslots,
                                     char *buf, size_t bufsz) {
    if (strcmp(p->ns_uri, DAV_NS) == 0 || p->ns_uri[0] == '\0') {
        snprintf(buf, bufsz, "%s", p->qname);
        return buf;
    }
    int idx = dav_ns_slot_for(slots, nslots, 16, p->ns_uri);
    if (idx < 0) {
        snprintf(buf, bufsz, "%s", p->local);
        return buf;
    }
    snprintf(buf, bufsz, "P%d:%s", idx, p->local);
    return buf;
}

/* Display qname for a *requested* (possibly missing) prop node: DAV: ->
 * D:local, no-ns -> local, other ns -> Pn:local (slot must be pre-assigned). */
static const char *dav_wanted_display_qname(const ad_xml_node_t *c, dav_ns_slot_t *slots,
                                            size_t *nslots, char *buf, size_t bufsz) {
    if (strcmp(c->ns_uri, DAV_NS) == 0) {
        snprintf(buf, bufsz, "D:%s", c->local);
        return buf;
    }
    if (c->ns_uri[0] == '\0') {
        snprintf(buf, bufsz, "%s", c->local);
        return buf;
    }
    int idx = dav_ns_slot_for(slots, nslots, 16, c->ns_uri);
    if (idx < 0) {
        snprintf(buf, bufsz, "%s", c->local);
        return buf;
    }
    snprintf(buf, bufsz, "P%d:%s", idx, c->local);
    return buf;
}

/* Open <D:prop> with xmlns:Pn declarations for every slot used. */
static int w_open_prop(ad_xmlw_t *w, dav_ns_slot_t *slots, size_t nslots) {
    if (nslots == 0)
        return ad_xmlw_element_open(w, "D:prop", NULL);

    /* emit raw: declarations must be on the element itself */
    if (ad_xmlw_raw(w, "<D:prop") != 0)
        return -1;
    for (size_t i = 0; i < nslots; i++) {
        char tmp[1200];
        snprintf(tmp, sizeof(tmp), " xmlns:P%zu=\"", i);
        if (ad_xmlw_raw(w, tmp) != 0)
            return -1;
        if (ad_xmlw_attr(w, slots[i].uri) != 0)
            return -1;
        if (ad_xmlw_raw(w, "\"") != 0)
            return -1;
    }
    return ad_xmlw_raw(w, ">");
}

int dav_write_prop_response(ad_xmlw_t *w, const char *mount, const dav_meta_t *meta,
                            const dav_prop_list_t *all,
                            const ad_xml_node_t *wanted /*prop node or NULL*/, bool propname_only) {
    char *href = dav_href_for(mount, meta->path, meta->kind == DAV_RES_COLLECTION);
    if (!href)
        return -1;
    int rc = -1;
    /* Pre-assign namespace slots for dead props that will be emitted. */
    dav_ns_slot_t slots[16];
    size_t nslots = 0;
    char qbuf[1200];
    if (!wanted) {
        for (size_t i = 0; i < all->nprops; i++)
            (void)dav_display_qname(&all->props[i], slots, &nslots, qbuf, sizeof(qbuf));
    } else {
        /* Slots come from the *requested* names (found or not): the 404
           propstat must re-emit missing props in their namespaces too, or
           clients cannot match them ("omitted from results"). */
        for (ad_xml_node_t *c = wanted->first_child; c; c = c->next_sibling) {
            if (c->ns_uri[0] && strcmp(c->ns_uri, DAV_NS) != 0)
                (void)dav_ns_slot_for(slots, &nslots, 16, c->ns_uri);
        }
    }
    if (davw_open(w, "D:response") != 0)
        goto done;
    if (davw_text_elem(w, "D:href", href) != 0)
        goto done;
    if (!wanted) {
        /* allprop: single 200 propstat with everything */
        if (davw_open(w, "D:propstat") != 0)
            goto done;
        if (w_open_prop(w, slots, nslots) != 0)
            goto done;
        {
            for (size_t i = 0; i < all->nprops; i++) {
                const dav_prop_t *p = &all->props[i];
                char qb[1200];
                const char *dq = dav_display_qname(p, slots, &nslots, qb, sizeof(qb));
                if (propname_only) {
                    if (davw_empty(w, dq) != 0)
                        goto done;
                } else if (p->value && p->value[0]) {
                    if (p->value[0] == '<') {
                        if (davw_open(w, dq) != 0 || ad_xmlw_raw(w, p->value) != 0 ||
                            davw_close(w, dq) != 0)
                            goto done;
                    } else {
                        if (davw_text_elem(w, dq, p->value) != 0)
                            goto done;
                    }
                } else {
                    if (davw_empty(w, dq) != 0)
                        goto done;
                }
            }
        }
        if (davw_close(w, "D:prop") != 0 || davw_text_elem(w, "D:status", "HTTP/1.1 200 OK") != 0 ||
            davw_close(w, "D:propstat") != 0)
            goto done;
    } else {
        /* named props: split found (200) / notfound (404) */
        bool any200 = false, any404 = false;
        for (ad_xml_node_t *c = wanted->first_child; c; c = c->next_sibling) {
            const dav_prop_t *f = NULL;
            for (size_t i = 0; i < all->nprops; i++)
                if (strcmp(all->props[i].local, c->local) == 0 &&
                    strcmp(all->props[i].ns_uri, c->ns_uri) == 0) {
                    f = &all->props[i];
                    break;
                }
            if (f)
                any200 = true;
            else
                any404 = true;
            (void)f;
        }
        if (any200) {
            if (davw_open(w, "D:propstat") != 0 || w_open_prop(w, slots, nslots) != 0)
                goto done;
            {
                for (ad_xml_node_t *c = wanted->first_child; c; c = c->next_sibling) {
                    const dav_prop_t *f = NULL;
                    for (size_t i = 0; i < all->nprops; i++)
                        if (strcmp(all->props[i].local, c->local) == 0 &&
                            strcmp(all->props[i].ns_uri, c->ns_uri) == 0) {
                            f = &all->props[i];
                            break;
                        }
                    if (!f)
                        continue;
                    char qb[1200];
                    const char *dq = dav_display_qname(f, slots, &nslots, qb, sizeof(qb));
                    if (propname_only) {
                        if (davw_empty(w, dq) != 0)
                            goto done;
                    } else if (f->value && f->value[0] == '<') {
                        if (davw_open(w, dq) != 0 || ad_xmlw_raw(w, f->value) != 0 ||
                            davw_close(w, dq) != 0)
                            goto done;
                    } else if (f->value && f->value[0]) {
                        if (davw_text_elem(w, dq, f->value) != 0)
                            goto done;
                    } else {
                        if (davw_empty(w, dq) != 0)
                            goto done;
                    }
                }
            }
            if (davw_close(w, "D:prop") != 0 ||
                davw_text_elem(w, "D:status", "HTTP/1.1 200 OK") != 0 ||
                davw_close(w, "D:propstat") != 0)
                goto done;
        }
        if (any404) {
            if (davw_open(w, "D:propstat") != 0 || w_open_prop(w, slots, nslots) != 0)
                goto done;
            for (ad_xml_node_t *c = wanted->first_child; c; c = c->next_sibling) {
                bool found = false;
                for (size_t i = 0; i < all->nprops; i++)
                    if (strcmp(all->props[i].local, c->local) == 0 &&
                        strcmp(all->props[i].ns_uri, c->ns_uri) == 0) {
                        found = true;
                        break;
                    }
                if (!found) {
                    char qb[1200];
                    const char *dq = dav_wanted_display_qname(c, slots, &nslots, qb, sizeof(qb));
                    if (davw_empty(w, dq) != 0)
                        goto done;
                }
            }
            if (davw_close(w, "D:prop") != 0 ||
                davw_text_elem(w, "D:status", "HTTP/1.1 404 Not Found") != 0 ||
                davw_close(w, "D:propstat") != 0)
                goto done;
        }
        if (!any200 && !any404) {
            if (davw_open(w, "D:propstat") != 0 || davw_empty(w, "D:prop") != 0 ||
                davw_text_elem(w, "D:status", "HTTP/1.1 200 OK") != 0 ||
                davw_close(w, "D:propstat") != 0)
                goto done;
        }
    }
    if (davw_close(w, "D:response") != 0)
        goto done;
    rc = 0;
done:
    free(href);
    return rc;
}

/* ---------------- method handlers ---------------- */

dav_err_t dav_err_resp(dav_response_t *resp, int status, const char *precond_qname) {
    resp->status = status;
    free(resp->reason);
    resp->reason = ad_xstrdup(dav_reason_for_status(status));
    if (precond_qname) {
        const char *attrs[] = {"xmlns:D",  "DAV:",         "xmlns:C", DAV_NS_CALDAV,
                               "xmlns:CR", DAV_NS_CARDDAV, NULL};
        ad_xmlw_t w;
        ad_xmlw_init(&w, &resp->body);
        (void)w;
        ad_buf_clear(&resp->body);
        ad_xmlw_t wr;
        ad_xmlw_init(&wr, &resp->body);
        (void)ad_xmlw_raw(&wr, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        /* <D:error xmlns:D="DAV:"><D:xxx/></D:error> */
        (void)ad_xmlw_element_open(&wr, "D:error", attrs);
        (void)ad_xmlw_element_empty(&wr, precond_qname, NULL);
        (void)ad_xmlw_element_close(&wr, "D:error");
        (void)ad_xmlw_done(&wr);
    }
    return DAV_OK;
}

static dav_err_t handle_options(dav_store_t *store, const dav_request_t *req,
                                dav_response_t *resp) {
    (void)req;
    resp->status = 200;
    /* Advertise what this store actually supports (DESIGN Sec. 6). LOCK
       (class 2/3) arrives in phase 3; the base tokens stay for litmus
       continuity, feature tokens are capability-gated. */
    ad_buf_t dav;
    ad_buf_init(&dav);
    ad_buf_append_str(&dav, "1, 2, 3");
    if (store->caps & DAV_CAP_SYNC_TOKENS)
        ad_buf_append_str(&dav, ", sync-token");
    if (store->caps & DAV_CAP_CALDAV)
        ad_buf_append_str(&dav, ", calendar-access");
    if (store->caps & DAV_CAP_CARDDAV)
        ad_buf_append_str(&dav, ", addressbook");
    dav_response_set_header(resp, "DAV", dav.data ? dav.data : "1, 2, 3");
    ad_buf_free(&dav);
    ad_buf_t allow;
    ad_buf_init(&allow);
    ad_buf_append_str(&allow, "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, "
                              "PROPFIND, PROPPATCH");
    if (store->caps & DAV_CAP_CALDAV)
        ad_buf_append_str(&allow, ", MKCALENDAR");
    if (store->caps & (DAV_CAP_CALDAV | DAV_CAP_CARDDAV | DAV_CAP_SYNC_TOKENS))
        ad_buf_append_str(&allow, ", REPORT");
    dav_response_set_header(resp, "Allow", allow.data ? allow.data : "");
    ad_buf_free(&allow);
    dav_response_set_header(resp, "MS-Author-Via", "DAV");
    return DAV_OK;
}

static bool etag_matches(const char *if_match, const char *etag, bool invert) {
    /* very small subset: "*" or exact quoted etag (weak W/ stripped) */
    if (!if_match)
        return true;
    const char *e = etag ? etag : "\"\"";
    /* tokenise by comma */
    const char *p = if_match;
    bool any = false;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        if (!*p)
            break;
        const char *s = p;
        if (s[0] == 'W' && s[1] == '/')
            s += 2;
        const char *comma = strchr(s, ',');
        size_t n = comma ? (size_t)(comma - s) : strlen(s);
        while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t'))
            n--;
        if ((n == 1 && s[0] == '*') || (strlen(e) == n && memcmp(s, e, n) == 0)) {
            any = true;
            break;
        }
        p = comma ? comma + 1 : s + strlen(s);
    }
    return invert ? !any : any;
}

static dav_err_t handle_get_head(dav_store_t *store, const dav_request_t *req, bool is_head,
                                 dav_response_t *resp) {
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, req->path, &meta);
    if (e != DAV_OK) {
        dav_meta_free(&meta);
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    }
    if (meta.kind == DAV_RES_COLLECTION) {
        /* GET on a calendar collection is the webcal subscription
           feed: one merged iCalendar stream (DESIGN Phase 6).
           Other collections keep the 403. */
        dav_collection_info_t cinfo;
        dav_collection_info_init(&cinfo);
        bool is_cal = store->ops->collection_info &&
                      store->ops->collection_info(store, req->path, &cinfo) == DAV_OK &&
                      cinfo.tag && strcmp(cinfo.tag, "VCALENDAR") == 0;
        dav_collection_info_free(&cinfo);
        if (!is_cal) {
            dav_meta_free(&meta);
            resp->status = 403;
            return DAV_OK;
        }
        dav_meta_t *members = NULL;
        size_t nmembers = 0;
        if (store->ops->list(store, req->path, &members, &nmembers) != DAV_OK) {
            dav_meta_free(&meta);
            return dav_err_resp(resp, 500, NULL);
        }
        ad_buf_t feed;
        ad_buf_init(&feed);
        ad_buf_append_str(&feed,
                          "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//alldav//webcal//EN\r\n");
        uint64_t maxmt = 0;
        size_t used = 0;
        for (size_t i = 0; i < nmembers; i++) {
            if (members[i].kind != DAV_RES_FILE)
                continue;
            if (members[i].mtime_ns > 0 && (uint64_t)members[i].mtime_ns > maxmt)
                maxmt = (uint64_t)members[i].mtime_ns;
            const char *mp = members[i].path;
            if (!mp)
                continue;
            ad_buf_t content;
            ad_buf_init(&content);
            dav_meta_t rm;
            dav_meta_init(&rm);
            if (store->ops->read_all(store, mp, &content, &rm) == DAV_OK && content.data) {
                /* splice member components: copy payload lines minus
                   the outer BEGIN/END:VCALENDAR wrapper lines */
                const char *d = content.data;
                size_t left = content.len;
                while (left > 0) {
                    const char *nl = memchr(d, '\n', left);
                    size_t ll = nl ? (size_t)(nl - d + 1) : left;
                    char linebuf[64];
                    size_t cl = ll < sizeof(linebuf) - 1 ? ll : sizeof(linebuf) - 1;
                    memcpy(linebuf, d, cl);
                    linebuf[cl] = 0;
                    while (cl > 0 && (linebuf[cl - 1] == '\n' || linebuf[cl - 1] == '\r'))
                        linebuf[--cl] = 0;
                    if (strcmp(linebuf, "BEGIN:VCALENDAR") != 0 &&
                        strcmp(linebuf, "END:VCALENDAR") != 0) {
                        ad_buf_append(&feed, d, ll);
                    }
                    d += ll;
                    left -= ll;
                }
                used++;
            }
            dav_meta_free(&rm);
            ad_buf_free(&content);
        }
        ad_buf_append_str(&feed, "END:VCALENDAR\r\n");
        for (size_t i = 0; i < nmembers; i++)
            dav_meta_free(&members[i]);
        free(members);
        char etag[96];
        snprintf(etag, sizeof(etag), "\"webcal-%zu-%llu\"", used, (unsigned long long)maxmt);
        dav_meta_free(&meta);
        const char *inm2 = dav_request_header(req, "If-None-Match");
        if (inm2 && etag_matches(inm2, etag, false)) {
            resp->status = 304;
            dav_response_set_header(resp, "ETag", etag);
            ad_buf_free(&feed);
            return DAV_OK;
        }
        resp->status = 200;
        dav_response_set_header(resp, "ETag", etag);
        dav_response_set_header(resp, "Content-Type", "text/calendar; charset=utf-8");
        if (!is_head && feed.data)
            resp->body = feed;
        else
            ad_buf_free(&feed);
        return DAV_OK;
    }
    /* conditionals */
    const char *inm = dav_request_header(req, "If-None-Match");
    if (inm && etag_matches(inm, meta.etag, false)) {
        /* If-None-Match hit on GET -> 304 */
        resp->status = 304;
        if (meta.etag)
            dav_response_set_header(resp, "ETag", meta.etag);
        dav_meta_free(&meta);
        return DAV_OK;
    }
    const char *im = dav_request_header(req, "If-Match");
    if (im && !etag_matches(im, meta.etag, false)) {
        dav_meta_free(&meta);
        resp->status = 412;
        return DAV_OK;
    }
    /* Range (single range only in this slice) */
    const char *range = dav_request_header(req, "Range");
    uint64_t start = 0;
    uint64_t end = meta.size ? meta.size - 1 : 0; /* inclusive */
    bool sliced = false;
    if (range && starts_with_ci(range, "bytes=")) {
        const char *spec = range + 6;
        /* reject multi-range in this slice with 416 semantics handled by
           falling back to full body is wrong per spec; return 416. */
        if (strchr(spec, ',') != NULL) {
            dav_meta_free(&meta);
            return dav_err_resp(resp, 416, "D:invalid-range");
        }
        long long a = -1, b = -1;
        bool ok = false;
        if (sscanf(spec, "%lld-%lld", &a, &b) == 2) {
            ok = true;
        } else if (sscanf(spec, "%lld-", &a) == 1) {
            ok = true;
            b = (long long)(meta.size ? meta.size - 1 : 0);
        } else if (sscanf(spec, "-%lld", &b) == 1 && b > 0) {
            ok = true;
            a = (long long)meta.size - b;
            if (a < 0)
                a = 0;
        }
        if (!ok || a < 0 || (uint64_t)a >= meta.size || b < a) {
            dav_meta_free(&meta);
            return dav_err_resp(resp, 416, "D:invalid-range");
        }
        start = (uint64_t)a;
        end = (uint64_t)b;
        if (end >= meta.size)
            end = meta.size - 1;
        sliced = true;
    }
    uint64_t want_len = sliced ? (end - start + 1) : meta.size;

    /* headers */
    resp->status = sliced ? 206 : 200;
    if (meta.etag)
        dav_response_set_header(resp, "ETag", meta.etag);
    {
        char *hd = http_date_from_ns(meta.mtime_ns);
        if (hd) {
            dav_response_set_header(resp, "Last-Modified", hd);
            free(hd);
        }
    }
    if (meta.content_type)
        dav_response_set_header(resp, "Content-Type", meta.content_type);
    dav_response_set_header(resp, "Accept-Ranges", "bytes");
    if (sliced) {
        char buf[96];
        snprintf(buf, sizeof(buf), "bytes %llu-%llu/%llu", (unsigned long long)start,
                 (unsigned long long)end, (unsigned long long)meta.size);
        dav_response_set_header(resp, "Content-Range", buf);
    }
    if (is_head) {
        char buf[32];
        snprintf(buf, sizeof(buf), "%llu", (unsigned long long)want_len);
        dav_response_set_header(resp, "Content-Length", buf);
        dav_meta_free(&meta);
        return DAV_OK;
    }
    /* body: streamed via open_read when available, else read_all slice */
    if (store->ops->open_read) {
        int fd = -1;
        dav_meta_t m2;
        dav_meta_init(&m2);
        dav_err_t oe = DAV_OK;
        int orc = store->ops->open_read(store, req->path, &fd, &m2, &oe);
        dav_meta_free(&m2);
        if (orc != 0 || fd < 0) {
            dav_meta_free(&meta);
            return dav_err_resp(resp, dav_status_for_err(oe != DAV_OK ? oe : DAV_ERR_IO), NULL);
        }
        resp->file_fd = fd;
        resp->file_off = start;
        resp->file_len = want_len;
        resp->file_close = true;
        char buf[32];
        snprintf(buf, sizeof(buf), "%llu", (unsigned long long)want_len);
        dav_response_set_header(resp, "Content-Length", buf);
        dav_meta_free(&meta);
        return DAV_OK;
    }
    ad_buf_t whole;
    ad_buf_init(&whole);
    dav_meta_t m3;
    dav_meta_init(&m3);
    e = store->ops->read_all(store, req->path, &whole, &m3);
    dav_meta_free(&m3);
    if (e != DAV_OK) {
        ad_buf_free(&whole);
        dav_meta_free(&meta);
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    }
    if (want_len > 0 && start < whole.len) {
        size_t avail = whole.len - (size_t)start;
        size_t take = avail < (size_t)want_len ? avail : (size_t)want_len;
        (void)ad_buf_append(&resp->body, whole.data + start, take);
    }
    ad_buf_free(&whole);
    dav_meta_free(&meta);
    return DAV_OK;
}

#ifdef ALLDAV_HAVE_ICAL
/* PUT validation for CalDAV/CardDAV members (RFC 4791 Sec. 4.3, RFC 6352
 * Sec. 5.2). Runs only on capable stores; parent must be a collection at
 * depth 1 (principal files are not calendar objects). Returns true
 * when the write may proceed; on false *resp is filled. */
static bool split_commas(const char *list, char ***out, size_t *nout) {
    *out = NULL;
    *nout = 0;
    if (!list || !list[0]) {
        char **a = malloc(sizeof(char *));
        if (!a)
            return false;
        a[0] = NULL;
        *out = a;
        return true;
    }
    char *copy = ad_xstrdup(list);
    if (!copy)
        return false;
    size_t cap = 4, n = 0;
    char **arr = malloc(cap * sizeof(char *));
    if (!arr) {
        free(copy);
        return false;
    }
    char *save = NULL;
    for (char *tok = strtok_r(copy, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ')
            tok++;
        if (n + 1 >= cap) {
            cap *= 2;
            char **na = realloc(arr, cap * sizeof(char *));
            if (!na) {
                for (size_t i = 0; i < n; i++)
                    free(arr[i]);
                free(arr);
                free(copy);
                return false;
            }
            arr = na;
        }
        arr[n++] = ad_xstrdup(tok);
    }
    free(copy);
    arr[n] = NULL;
    *out = arr;
    *nout = n;
    return true;
}

static void free_str_array(char **a, size_t n) {
    if (!a)
        return;
    for (size_t i = 0; i < n; i++)
        free(a[i]);
    free(a);
}

static bool validate_caldav_put(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                                const char *parent, const char *mount) {
    if (!(store->caps & (DAV_CAP_CALDAV | DAV_CAP_CARDDAV)))
        return true;
    /* parent path depth must be 1 (a collection directly under root) */
    {
        size_t slashes = 0;
        for (const char *q = parent; *q; q++)
            if (*q == '/')
                slashes++;
        if (slashes != 1)
            return true;
    }
    dav_collection_info_t info;
    dav_collection_info_init(&info);
    bool have_info =
        store->ops->collection_info && store->ops->collection_info(store, parent, &info) == DAV_OK;
    const char *tag = have_info && info.tag ? info.tag : "";
    bool addrbook = strcmp(tag, "VADDRESSBOOK") == 0;
    /* Generic (untyped) collections: sniff the payload shape so a
       plain MKCOL address book still gets vCard validation. */
    if (!addrbook && !tag[0] && req->body && strstr(req->body, "BEGIN:VCARD") &&
        !strstr(req->body, "BEGIN:VCALENDAR"))
        addrbook = true;
    bool calendar = !addrbook;
    if (calendar && !(store->caps & DAV_CAP_CALDAV))
        calendar = false;
    if (addrbook && !(store->caps & DAV_CAP_CARDDAV))
        addrbook = false;
    if (!calendar && !addrbook) {
        dav_collection_info_free(&info);
        return true;
    }
    if (req->body_len > DAV_CAL_MAX_RESOURCE_SIZE) {
        dav_collection_info_free(&info);
        dav_err_resp(resp, 413, "C:max-resource-size-exceeded");
        return false;
    }
    const char *body = req->body ? req->body : "";
    if (addrbook) {
        ad_vcard_t card;
        bool ok = req->body_len > 0 && ad_vcard_parse(body, req->body_len, &card) == 0;
        const char *uid = ok ? ad_vcard_first(&card, "UID") : NULL;
        if (ok)
            ad_vcard_free(&card);
        if (!ok || !uid || !uid[0]) {
            dav_collection_info_free(&info);
            dav_err_resp(resp, 403, "CR:valid-address-object-resource");
            return false;
        }
        dav_collection_info_free(&info);
        return true;
    }
    /* calendar */
    ad_ical_t *ical = NULL;
    if (req->body_len == 0 || ad_ical_parse(body, req->body_len, &ical) != 0) {
        dav_collection_info_free(&info);
        dav_err_resp(resp, 403, "C:valid-calendar-object-resource");
        return false;
    }
    char **allowed = NULL;
    size_t nallowed = 0;
    const char *const *allowed_arg = NULL;
    if (have_info && info.supported_components && info.supported_components[0] &&
        split_commas(info.supported_components, &allowed, &nallowed))
        allowed_arg = (const char *const *)allowed;
    bool valid = ad_ical_validate(ical, allowed_arg) == 0;
    const char *uid = valid ? ad_ical_uid(ical) : NULL;
    char *uid_copy = uid ? ad_xstrdup(uid) : NULL;
    ad_ical_free(ical);
    free_str_array(allowed, nallowed);
    if (!valid) {
        free(uid_copy);
        dav_collection_info_free(&info);
        dav_err_resp(resp, 403, "C:valid-calendar-object-resource");
        return false;
    }
    /* unique UID within the collection (different resource path) */
    bool dup = false;
    char dup_path[DAV_MAX_PATH];
    dup_path[0] = '\0';
    if (uid_copy) {
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (store->ops->list(store, parent, &kids, &nk) == DAV_OK) {
            for (size_t i = 0; i < nk && !dup; i++) {
                if (kids[i].kind != DAV_RES_FILE)
                    continue;
                if (strcmp(kids[i].path, req->path) == 0)
                    continue;
                ad_buf_t content;
                ad_buf_init(&content);
                dav_meta_t rm;
                dav_meta_init(&rm);
                if (store->ops->read_all(store, kids[i].path, &content, &rm) == DAV_OK &&
                    content.data) {
                    ad_ical_t *other = NULL;
                    if (ad_ical_parse(content.data, content.len, &other) == 0) {
                        const char *ouid = ad_ical_uid(other);
                        if (ouid && strcmp(ouid, uid_copy) == 0) {
                            dup = true;
                            snprintf(dup_path, sizeof(dup_path), "%s", kids[i].path);
                        }
                        ad_ical_free(other);
                    }
                }
                dav_meta_free(&rm);
                ad_buf_free(&content);
            }
            for (size_t i = 0; i < nk; i++)
                dav_meta_free(&kids[i]);
            free(kids);
        }
    }
    free(uid_copy);
    dav_collection_info_free(&info);
    if (dup) {
        /* Name the resource holding the UID (RFC 4791 Sec. 5.2.3 clients
           read the href out of the precondition). */
        resp->status = 403;
        free(resp->reason);
        resp->reason = ad_xstrdup(dav_reason_for_status(403));
        ad_buf_clear(&resp->body);
        char *href = dav_href_for(mount, dup_path, false);
        if (href) {
            static const char *const attrs[] = {"xmlns:D", "DAV:", "xmlns:C", DAV_NS_CALDAV, NULL};
            ad_xmlw_t wr;
            ad_xmlw_init(&wr, &resp->body);
            (void)ad_xmlw_raw(&wr, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
            (void)ad_xmlw_element_open(&wr, "D:error", attrs);
            (void)ad_xmlw_element_open(&wr, "C:unique-scheduling-object-resource", NULL);
            (void)ad_xmlw_raw(&wr, "<D:href>");
            (void)ad_xmlw_text(&wr, href);
            (void)ad_xmlw_raw(&wr, "</D:href>");
            (void)ad_xmlw_element_close(&wr, "C:unique-scheduling-object-resource");
            (void)ad_xmlw_element_close(&wr, "D:error");
            (void)ad_xmlw_done(&wr);
            free(href);
        } else {
            dav_err_resp(resp, 403, "C:unique-scheduling-object-resource");
        }
        return false;
    }
    return true;
}
#endif /* ALLDAV_HAVE_ICAL */

static dav_err_t handle_put(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                            const char *mount) {
    if (!req->has_body && req->body_len > 0) {
        resp->status = 411;
        return DAV_OK;
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, req->path, &meta);
    bool existed = (e == DAV_OK);
    if (e == DAV_OK && meta.kind == DAV_RES_COLLECTION) {
        /* PUT onto a collection: 405 */
        dav_meta_free(&meta);
        resp->status = 405;
        return DAV_OK;
    }
    /* If-Match / If-None-Match preconditions */
    const char *im = dav_request_header(req, "If-Match");
    const char *inm = dav_request_header(req, "If-None-Match");
    if (im) {
        if (!existed || !etag_matches(im, meta.etag, false)) {
            dav_meta_free(&meta);
            resp->status = 412;
            return DAV_OK;
        }
    }
    if (inm) {
        if (existed && etag_matches(inm, meta.etag, false)) {
            dav_meta_free(&meta);
            resp->status = 412;
            return DAV_OK;
        }
    }
    if (!dav_precondition_gate(store, req, mount, req->path, existed ? &meta : NULL, false, resp)) {
        dav_meta_free(&meta);
        return DAV_OK;
    }
    /* Quota: net growth is the new body (body_len covers both the
     * buffered and spooled-streamed shapes) minus the size of the
     * file being replaced. */
    if (quota_would_exceed(store, req->path, (uint64_t)req->body_len, existed ? meta.size : 0)) {
        dav_meta_free(&meta);
        resp->status = 507;
        return DAV_OK;
    }
    dav_meta_free(&meta);
    /* parent must exist (409) */
    {
        char parent[DAV_MAX_PATH];
        size_t bl = 0;
        const char *bn = ad_path_basename(req->path, &bl);
        size_t plen = (size_t)(bn - req->path);
        if (plen <= 1) {
            parent[0] = '/';
            parent[1] = '\0';
        } else {
            size_t n = plen - 1; /* drop trailing slash */
            if (n >= sizeof(parent))
                n = sizeof(parent) - 1;
            memcpy(parent, req->path, n);
            parent[n] = '\0';
        }
        dav_meta_t pm;
        dav_meta_init(&pm);
        dav_err_t pe = store->ops->stat(store, parent, &pm);
        bool pok = (pe == DAV_OK && pm.kind == DAV_RES_COLLECTION);
        dav_meta_free(&pm);
        if (!pok) {
            return dav_err_resp(resp, 409, "D:parent-not-found");
        }
    }
#ifdef ALLDAV_HAVE_ICAL
    {
        /* recompute the parent path for the CalDAV validator */
        char parent[DAV_MAX_PATH];
        size_t bl = 0;
        const char *bn = ad_path_basename(req->path, &bl);
        size_t plen = (size_t)(bn - req->path);
        if (plen <= 1) {
            parent[0] = '/';
            parent[1] = '\0';
        } else {
            size_t nn = plen - 1;
            if (nn >= sizeof(parent))
                nn = sizeof(parent) - 1;
            memcpy(parent, req->path, nn);
            parent[nn] = '\0';
        }
        if (!validate_caldav_put(store, req, resp, parent, mount))
            return DAV_OK;
    }
#endif
    dav_meta_t out;
    dav_meta_init(&out);
    if (req->body_fd >= 0 && store->ops->write_new_fd) {
        e = store->ops->write_new_fd(store, req->path, req->body_fd, req->body_len, &out);
    } else {
        e = store->ops->write_new(store, req->path, req->body ? req->body : "", req->body_len,
                                  &out);
    }
    if (e != DAV_OK) {
        dav_meta_free(&out);
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    }
    resp->status = existed ? 204 : 201;
    if (out.etag)
        dav_response_set_header(resp, "ETag", out.etag);
    dav_meta_free(&out);
    return DAV_OK;
}

static dav_err_t delete_recursive(dav_store_t *store, const char *path) {
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, path, &meta);
    if (e != DAV_OK) {
        dav_meta_free(&meta);
        return e;
    }
    if (meta.kind != DAV_RES_COLLECTION) {
        dav_meta_free(&meta);
        return store->ops->remove(store, path);
    }
    dav_meta_free(&meta);
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    e = store->ops->list(store, path, &kids, &nk);
    if (e != DAV_OK)
        return e;
    for (size_t i = 0; i < nk; i++) {
        dav_err_t ce = delete_recursive(store, kids[i].path);
        dav_meta_free(&kids[i]);
        if (ce != DAV_OK) {
            for (size_t k = i + 1; k < nk; k++)
                dav_meta_free(&kids[k]);
            free(kids);
            return ce;
        }
    }
    free(kids);
    return store->ops->remove(store, path);
}

static bool precondition_failed(const dav_request_t *req, dav_meta_t *meta);

static dav_err_t handle_delete(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                               const char *mount) {
    /* If-Match/If-None-Match on the target (evaluated only when it
       exists; a missing target keeps its plain 404). */
    {
        dav_meta_t meta;
        dav_meta_init(&meta);
        if (store->ops->stat(store, req->path, &meta) == DAV_OK) {
            bool failed = precondition_failed(req, &meta);
            dav_meta_free(&meta);
            if (failed) {
                resp->status = 412;
                return DAV_OK;
            }
        } else {
            dav_meta_free(&meta);
        }
    }
    if (!dav_precondition_gate(store, req, mount, req->path, NULL, true, resp))
        return DAV_OK;
    dav_err_t e = delete_recursive(store, req->path);
    if (e == DAV_OK)
        resp->status = 204;
    else
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    return DAV_OK;
}

/* Append a JSON-escaped string (no surrounding quotes) to b. */
static void json_escape_into(ad_buf_t *b, const char *s) {
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        switch (c) {
        case '"':
            ad_buf_append_str(b, "\\\"");
            break;
        case '\\':
            ad_buf_append_str(b, "\\\\");
            break;
        case '\n':
            ad_buf_append_str(b, "\\n");
            break;
        case '\r':
            ad_buf_append_str(b, "\\r");
            break;
        case '\t':
            ad_buf_append_str(b, "\\t");
            break;
        default:
            if (c < 0x20) {
                char tmp[8];
                snprintf(tmp, sizeof(tmp), "\\u%04x", c);
                ad_buf_append_str(b, tmp);
            } else {
                ad_buf_append_char(b, (char)c);
            }
        }
    }
}

/* Node text (first text run) or NULL. */
static const char *node_text(const ad_xml_node_t *n) { return n && n->text ? n->text : NULL; }

/* Parse an MKCOL/MKCALENDAR property body:
 *   <mkcol|mkcalendar><set><prop>…props…</prop></set></mkcol|…>
 * Extracts scalars we persist (displayname/timezone/color/order/
 * description), the supported-component-set list, and resourcetype
 * markers. Returns 0 ok, -1 no usable body. */
typedef struct {
    bool has_body;
    bool want_calendar;
    bool want_addressbook;
    int schedule_kind; /* RFC 6638: 0 none, 1 inbox, 2 outbox */
    char *displayname;
    char *timezone;
    char *color;
    char *order;
    char *description;
    char *comp_set; /* comma list or NULL */
    bool comp_set_invalid;
} mkcol_body_t;

static void mkcol_body_free(mkcol_body_t *b) {
    free(b->displayname);
    free(b->timezone);
    free(b->color);
    free(b->order);
    free(b->description);
    free(b->comp_set);
    memset(b, 0, sizeof(*b));
}

static int parse_mkcol_body(const dav_request_t *req, mkcol_body_t *out) {
    memset(out, 0, sizeof(*out));
    if (!req->has_body || req->body_len == 0)
        return 0;
    out->has_body = true;
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    if (ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL) != 0)
        return -1;
    const ad_xml_node_t *root = tree.root;
    int rc = -1;
    const ad_xml_node_t *propn = NULL;
    /* <set><prop> under mkcol/mkcalendar root */
    for (const ad_xml_node_t *c = root ? root->first_child : NULL; c; c = c->next_sibling) {
        if (strcmp(c->local, "set") == 0) {
            propn = ad_xml_child(c, "prop");
            break;
        }
        if (strcmp(c->local, "prop") == 0) {
            propn = c;
            break;
        }
    }
    if (!propn) {
        /* bare <prop> root? */
        if (root && strcmp(root->local, "prop") == 0)
            propn = root;
        else
            goto done;
    }
    for (const ad_xml_node_t *pr = propn->first_child; pr; pr = pr->next_sibling) {
        const char *loc = pr->local;
        if (strcmp(loc, "resourcetype") == 0) {
            for (const ad_xml_node_t *rt = pr->first_child; rt; rt = rt->next_sibling) {
                if (strcmp(rt->ns_uri, DAV_NS_CALDAV) == 0 && strcmp(rt->local, "calendar") == 0)
                    out->want_calendar = true;
                if (strcmp(rt->ns_uri, DAV_NS_CARDDAV) == 0 &&
                    strcmp(rt->local, "addressbook") == 0)
                    out->want_addressbook = true;
                if (strcmp(rt->ns_uri, DAV_NS_CALDAV) == 0 &&
                    strcmp(rt->local, "schedule-inbox") == 0)
                    out->schedule_kind = 1;
                if (strcmp(rt->ns_uri, DAV_NS_CALDAV) == 0 &&
                    strcmp(rt->local, "schedule-outbox") == 0)
                    out->schedule_kind = 2;
            }
        } else if (strcmp(loc, "displayname") == 0) {
            free(out->displayname);
            out->displayname = node_text(pr) ? ad_xstrdup(node_text(pr)) : NULL;
        } else if (strcmp(loc, "calendar-timezone") == 0) {
            free(out->timezone);
            out->timezone = node_text(pr) ? ad_xstrdup(node_text(pr)) : NULL;
        } else if (strcmp(loc, "calendar-color") == 0) {
            free(out->color);
            out->color = node_text(pr) ? ad_xstrdup(node_text(pr)) : NULL;
        } else if (strcmp(loc, "calendar-order") == 0) {
            free(out->order);
            out->order = node_text(pr) ? ad_xstrdup(node_text(pr)) : NULL;
        } else if (strcmp(loc, "calendar-description") == 0) {
            free(out->description);
            out->description = node_text(pr) ? ad_xstrdup(node_text(pr)) : NULL;
        } else if (strcmp(loc, "supported-calendar-component-set") == 0) {
            ad_buf_t b;
            ad_buf_init(&b);
            static const char *const valid[] = {"VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY", NULL};
            for (const ad_xml_node_t *cp = pr->first_child; cp; cp = cp->next_sibling) {
                if (strcmp(cp->local, "comp") != 0)
                    continue;
                const char *name = NULL;
                for (size_t ai = 0; ai < cp->nattr; ai++)
                    if (strcmp(cp->attr_qname[ai], "name") == 0)
                        name = cp->attr_value[ai];
                if (!name || !name[0])
                    continue;
                bool ok = false;
                for (size_t vi = 0; valid[vi]; vi++)
                    if (strcmp(name, valid[vi]) == 0)
                        ok = true;
                if (!ok) {
                    out->comp_set_invalid = true;
                    continue;
                }
                if (b.len > 0)
                    ad_buf_append_char(&b, ',');
                ad_buf_append_str(&b, name);
            }
            free(out->comp_set);
            out->comp_set = b.data ? b.data : ad_xstrdup("");
        }
    }
    rc = 0;
done:
    ad_xml_free(&tree);
    return rc;
}

/* Build the .Radicale.props extra-JSON pairs for a typed collection. */
static char *mkcol_extra_json(const mkcol_body_t *b) {
    ad_buf_t out;
    ad_buf_init(&out);
    bool first = true;
    struct {
        const char *key;
        const char *val;
    } kv[] = {{"displayname", b->displayname},
              {"calendar-timezone", b->timezone},
              {"calendar-color", b->color},
              {"calendar-order", b->order},
              {"description", b->description},
              {"supported-calendar-component-set", b->comp_set},
              {"schedule-kind", b->schedule_kind == 1   ? "inbox"
                                : b->schedule_kind == 2 ? "outbox"
                                                        : NULL}};
    for (size_t i = 0; i < sizeof(kv) / sizeof(kv[0]); i++) {
        if (!kv[i].val || !kv[i].val[0])
            continue;
        if (!first)
            ad_buf_append_char(&out, ',');
        first = false;
        ad_buf_append_char(&out, '"');
        ad_buf_append_str(&out, kv[i].key);
        ad_buf_append_str(&out, "\":\"");
        json_escape_into(&out, kv[i].val);
        ad_buf_append_char(&out, '"');
    }
    return out.data ? out.data : ad_xstrdup(" ");
}

/* Shared MKCOL/MKCALENDAR tail: existence + parent checks, then the
 * backend mkcol_ex (or plain mkcol). */
static dav_err_t mkcol_finish(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                              const char *tag, const char *extra_json, const char *mount) {
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, req->path, &meta);
    if (e == DAV_OK) {
        dav_meta_free(&meta);
        resp->status = 405;
        return DAV_OK;
    }
    dav_meta_free(&meta);
    if (!dav_precondition_gate(store, req, mount, req->path, NULL, false, resp))
        return DAV_OK;
    {
        char parent[DAV_MAX_PATH];
        size_t bl = 0;
        const char *bn = ad_path_basename(req->path, &bl);
        size_t plen = (size_t)(bn - req->path);
        if (plen <= 1) {
            parent[0] = '/';
            parent[1] = '\0';
        } else {
            size_t nn = plen - 1;
            if (nn >= sizeof(parent))
                nn = sizeof(parent) - 1;
            memcpy(parent, req->path, nn);
            parent[nn] = '\0';
        }
        dav_meta_t pm;
        dav_meta_init(&pm);
        dav_err_t pe = store->ops->stat(store, parent, &pm);
        bool pok = (pe == DAV_OK && pm.kind == DAV_RES_COLLECTION);
        dav_meta_free(&pm);
        if (!pok)
            return dav_err_resp(resp, 409, "D:parent-not-found");
    }
    if (tag && store->ops->mkcol_ex)
        e = store->ops->mkcol_ex(store, req->path, tag, extra_json);
    else if (store->ops->mkcol_ex && extra_json)
        e = store->ops->mkcol_ex(store, req->path, tag, extra_json);
    else
        e = store->ops->mkcol(store, req->path);
    if (e != DAV_OK)
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    resp->status = 201;
    return DAV_OK;
}

static dav_err_t handle_mkcol(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                              const char *mount) {
    if (req->has_body && req->body_len > 0) {
        /* Extended MKCOL (typed collections) only on capable stores;
           otherwise RFC 4918 refusal as before (litmus mkcol_with_body). */
        mkcol_body_t b;
        bool capable = (store->caps & (DAV_CAP_CALDAV | DAV_CAP_CARDDAV)) != 0;
        if (!capable) {
            resp->status = 415;
            return DAV_OK;
        }
        if (parse_mkcol_body(req, &b) != 0) {
            mkcol_body_free(&b);
            resp->status = 415;
            return DAV_OK;
        }
        dav_err_t rc;
        if (b.want_calendar && (store->caps & DAV_CAP_CALDAV)) {
            if (b.comp_set_invalid) {
                mkcol_body_free(&b);
                return dav_err_resp(resp, 403, "C:valid-calendar-object-resource");
            }
            char *extra = mkcol_extra_json(&b);
            rc = mkcol_finish(store, req, resp, "VCALENDAR", extra, mount);
            free(extra);
        } else if (b.want_addressbook && (store->caps & DAV_CAP_CARDDAV)) {
            char *extra = mkcol_extra_json(&b);
            rc = mkcol_finish(store, req, resp, "VADDRESSBOOK", extra, mount);
            free(extra);
        } else if (b.has_body && (b.displayname || b.want_calendar || b.want_addressbook)) {
            /* a recognisable property body aimed at a feature this
               store does not offer */
            mkcol_body_free(&b);
            resp->status = 403;
            return DAV_OK;
        } else {
            mkcol_body_free(&b);
            resp->status = 415;
            return DAV_OK;
        }
        mkcol_body_free(&b);
        return rc;
    }
    return mkcol_finish(store, req, resp, NULL, NULL, mount);
}

static dav_err_t handle_mkcalendar(dav_store_t *store, const dav_request_t *req,
                                   dav_response_t *resp, const char *mount) {
    if (!(store->caps & DAV_CAP_CALDAV)) {
        resp->status = 501;
        dav_response_set_header(resp, "DAV", "1, 2, 3");
        return DAV_OK;
    }
    mkcol_body_t b;
    if (parse_mkcol_body(req, &b) != 0) {
        mkcol_body_free(&b);
        resp->status = 400;
        return DAV_OK;
    }
    if (b.comp_set_invalid) {
        mkcol_body_free(&b);
        return dav_err_resp(resp, 403, "C:valid-calendar-object-resource");
    }
    char *extra = mkcol_extra_json(&b);
    dav_err_t rc = mkcol_finish(store, req, resp, "VCALENDAR", extra, mount);
    free(extra);
    mkcol_body_free(&b);
    return rc;
}

static bool parse_destination(const dav_request_t *req, char *out, size_t outcap) {
    const char *dest = dav_request_header(req, "Destination");
    if (!dest)
        return false;
    /* Accept absolute URL or absolute path. Extract path component. */
    const char *path = dest;
    const char *scheme = strstr(dest, "://");
    if (scheme) {
        path = strchr(scheme + 3, '/');
        if (!path)
            return false;
    }
    return dav_normalize_path(path, out, outcap) == 0;
}
static bool parent_exists(dav_store_t *store, const char *path) {
    char parent[DAV_MAX_PATH];
    size_t bl = 0;
    const char *bn = ad_path_basename(path, &bl);
    size_t plen = (size_t)(bn - path);
    if (plen <= 1) {
        parent[0] = '/';
        parent[1] = '\0';
    } else {
        size_t n = plen - 1;
        if (n >= sizeof(parent))
            n = sizeof(parent) - 1;
        memcpy(parent, path, n);
        parent[n] = '\0';
    }
    dav_meta_t pm;
    dav_meta_init(&pm);
    dav_err_t pe = store->ops->stat(store, parent, &pm);
    bool pok = (pe == DAV_OK && pm.kind == DAV_RES_COLLECTION);
    dav_meta_free(&pm);
    return pok;
}

/* If-Match / If-None-Match against a known etag (RFC 9110 Sec. 13).
 * When etag is NULL the resource does not exist: conditions are not
 * evaluated against a missing resource (the method's own 404 applies). */
static bool precondition_failed(const dav_request_t *req, dav_meta_t *meta) {
    if (!meta)
        return false;
    const char *im = dav_request_header(req, "If-Match");
    const char *inm = dav_request_header(req, "If-None-Match");
    if (im && !etag_matches(im, meta->etag, false))
        return true;
    if (inm && etag_matches(inm, meta->etag, false))
        return true;
    return false;
}

static dav_err_t handle_copy_move(dav_store_t *store, const dav_request_t *req, bool is_move,
                                  dav_response_t *resp, const char *mount) {
    char dst[DAV_MAX_PATH];
    if (!parse_destination(req, dst, sizeof(dst))) {
        resp->status = 400;
        return DAV_OK;
    }
    /* strip the mount prefix so dst is a store path like req->path */
    {
        size_t ml = mount ? strlen(mount) : 0;
        while (ml > 0 && mount[ml - 1] == '/')
            ml--;
        if (ml > 0 && strncmp(dst, mount, ml) == 0 && (dst[ml] == '/' || dst[ml] == '\0')) {
            char tmp[DAV_MAX_PATH];
            snprintf(tmp, sizeof(tmp), "%s", dst[ml] ? dst + ml : "/");
            snprintf(dst, sizeof(dst), "%s", tmp);
        }
    }
    if (strcmp(dst, req->path) == 0) {
        resp->status = 403;
        return DAV_OK;
    }
    const char *ov = dav_request_header(req, "Overwrite");
    bool overwrite = !(ov && (ov[0] == 'F' || ov[0] == 'f'));
    dav_meta_t smeta;
    dav_meta_init(&smeta);
    dav_err_t e = store->ops->stat(store, req->path, &smeta);
    if (e != DAV_OK) {
        dav_meta_free(&smeta);
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    }
    bool src_coll = (smeta.kind == DAV_RES_COLLECTION);
    uint64_t src_size = smeta.size; /* smeta is freed below; quota needs it after */
    if (precondition_failed(req, &smeta)) {
        dav_meta_free(&smeta);
        resp->status = 412;
        return DAV_OK;
    }
    if (is_move && !dav_precondition_gate(store, req, mount, req->path, &smeta, true, resp)) {
        dav_meta_free(&smeta);
        return DAV_OK;
    }
    dav_meta_free(&smeta);

    dav_meta_t dmeta;
    dav_meta_init(&dmeta);
    dav_err_t de = store->ops->stat(store, dst, &dmeta);
    bool dst_exists = (de == DAV_OK);
    if (!dav_precondition_gate(store, req, mount, dst, dst_exists ? &dmeta : NULL, false, resp)) {
        dav_meta_free(&dmeta);
        return DAV_OK;
    }
    dav_meta_free(&dmeta);
    if (dst_exists && !overwrite) {
        resp->status = 412;
        return DAV_OK;
    }
    if (!parent_exists(store, dst)) {
        return dav_err_resp(resp, 409, "D:parent-not-found");
    }
    /* destination inside source collection -> 403 */
    if (src_coll) {
        size_t sl = strlen(req->path);
        if (strncmp(dst, req->path, sl) == 0 && (dst[sl] == '/' || dst[sl] == '\0')) {
            resp->status = 403;
            return DAV_OK;
        }
    }
    int depth = 1;
    const char *dh = dav_request_header(req, "Depth");
    if (dh) {
        if (strcasecmp(dh, "0") == 0)
            depth = 0;
        else if (strcasecmp(dh, "infinity") == 0)
            depth = -1;
        else if (strcasecmp(dh, "1") == 0)
            depth = 1;
    }
    if (!src_coll && depth == 0) {
        /* depth 0 copy of file is just a copy */
        depth = 1;
    }
    /* Quota: COPY charges the destination owner's root with the
     * copied subtree size (credit: the destination subtree being
     * overwritten). MOVE within one owner's root is free; MOVE
     * across owners charges like COPY. */
    if (dav_store_quota(store) != 0) {
        char sroot[DAV_MAX_PATH], droot[DAV_MAX_PATH];
        quota_root_for(store, req->path, sroot, sizeof(sroot));
        quota_root_for(store, dst, droot, sizeof(droot));
        bool cross_owner = strcmp(sroot, droot) != 0;
        if (!is_move || cross_owner) {
            uint64_t src_bytes = 0;
            bool measured = true;
            if (src_coll) {
                size_t budget = 100000;
                bool over = false;
                if (depth == 0) {
                    src_bytes = 0;
                } else {
                    src_bytes = subtree_bytes(store, req->path, &budget, &over);
                    measured = !over;
                }
            } else {
                src_bytes = src_size;
            }
            uint64_t credit = 0;
            if (dst_exists && overwrite && measured) {
                dav_meta_t dm;
                dav_meta_init(&dm);
                if (store->ops->stat(store, dst, &dm) == DAV_OK) {
                    if (dm.kind == DAV_RES_FILE) {
                        credit = dm.size;
                    } else {
                        size_t budget = 100000;
                        bool over = false;
                        /* size of the subtree about to be deleted */
                        credit = subtree_bytes(store, dst, &budget, &over);
                        measured = !over;
                    }
                }
                dav_meta_free(&dm);
            }
            if (measured && quota_would_exceed(store, dst, src_bytes, credit)) {
                resp->status = 507;
                return DAV_OK;
            }
        }
    }
    if (is_move) {
        if (dst_exists && overwrite) {
            delete_recursive(store, dst);
        }
        e = store->ops->move(store, req->path, dst, overwrite);
    } else {
        if (dst_exists && overwrite) {
            delete_recursive(store, dst);
        }
        e = store->ops->copy(store, req->path, dst, overwrite, depth);
    }
    if (e != DAV_OK)
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    resp->status = dst_exists ? 204 : 201;
    return DAV_OK;
}

static dav_err_t handle_propfind(dav_store_t *store, const dav_request_t *req, const char *mount,
                                 dav_response_t *resp) {
    /* Parse body (optional). Empty body == allprop (NetDrive compat shim
       is handled by treating empty as allprop). */
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    bool has_tree = false;
    const ad_xml_node_t *prop_node = NULL;
    bool propname_only = false;
    bool allprop = true;
    if (req->has_body && req->body_len > 0) {
        int pr = ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL);
        if (pr != 0) {
            resp->status = 400;
            return DAV_OK;
        }
        has_tree = true;
        const ad_xml_node_t *root = tree.root;
        if (strcmp(root->local, "propfind") != 0) {
            ad_xml_free(&tree);
            resp->status = 400;
            return DAV_OK;
        }
        const ad_xml_node_t *pn = ad_xml_child(root, "prop");
        const ad_xml_node_t *ap = ad_xml_child(root, "allprop");
        const ad_xml_node_t *pname = ad_xml_child(root, "propname");
        if (pn) {
            allprop = false;
            prop_node = pn;
        } else if (pname) {
            allprop = false;
            propname_only = true;
        } else if (ap) {
            allprop = true;
        } else {
            /* empty <propfind/> or unrecognised: treat as allprop */
            allprop = true;
        }
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, req->path, &meta);
    if (e != DAV_OK) {
        if (has_tree)
            ad_xml_free(&tree);
        dav_meta_free(&meta);
        return dav_err_resp(resp, 404, NULL);
    }
    /* Depth handling */
    const char *dh = dav_request_header(req, "Depth");
    int depth;
    if (dh) {
        if (strcmp(dh, "0") == 0)
            depth = 0;
        else if (strcmp(dh, "1") == 0)
            depth = 1;
        else if (strcasecmp(dh, "infinity") == 0) {
            dav_meta_free(&meta);
            if (has_tree)
                ad_xml_free(&tree);
            resp->status = 403;
            return DAV_OK;
        } else {
            dav_meta_free(&meta);
            if (has_tree)
                ad_xml_free(&tree);
            resp->status = 400;
            return DAV_OK;
        }
    } else {
        depth = 1; /* documented leniency: absent Depth on PROPFIND = 1 */
    }

    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    resp->status = 207;
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
    }
    /* self */
    {
        dav_prop_list_t all;
        dav_props_init(&all);
        if (dav_collect_props(store, mount, &meta, &all) != 0 ||
            dav_write_prop_response(&w, mount, &meta, &all, (allprop ? NULL : prop_node),
                                    propname_only && !allprop) != 0) {
            dav_props_free(&all);
            dav_meta_free(&meta);
            if (has_tree)
                ad_xml_free(&tree);
            resp->status = 500;
            ad_buf_clear(&resp->body);
            return DAV_OK;
        }
        dav_props_free(&all);
    }
    if (depth == 1 && meta.kind == DAV_RES_COLLECTION) {
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (store->ops->list(store, req->path, &kids, &nk) == 0) {
            for (size_t i = 0; i < nk; i++) {
                dav_prop_list_t all;
                dav_props_init(&all);
                if (dav_collect_props(store, mount, &kids[i], &all) != 0 ||
                    dav_write_prop_response(&w, mount, &kids[i], &all, (allprop ? NULL : prop_node),
                                            propname_only && !allprop) != 0) {
                    /* skip broken child rather than failing the listing */
                }
                dav_props_free(&all);
                dav_meta_free(&kids[i]);
            }
            free(kids);
        }
    }
    dav_meta_free(&meta);
    (void)davw_close(&w, "D:multistatus");
    if (has_tree)
        ad_xml_free(&tree);
    if (ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    return DAV_OK;
}

static dav_err_t handle_proppatch(dav_store_t *store, const dav_request_t *req,
                                  dav_response_t *resp, const char *mount) {
    if (!(store->caps & DAV_CAP_DEAD_PROPS) || !store->ops->props_set) {
        /* Still answer 207 with per-prop 403s if a body was given. */
        if (!(req->has_body && req->body_len > 0)) {
            resp->status = 400;
            return DAV_OK;
        }
        /* fall through to generic handling below with store==NULL semantics:
           we report every op as failed 403. */
    }
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    if (!req->has_body || req->body_len == 0 ||
        ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL) != 0) {
        resp->status = 400;
        return DAV_OK;
    }
    const ad_xml_node_t *root = tree.root;
    if (!root || strcmp(root->local, "propertyupdate") != 0) {
        ad_xml_free(&tree);
        resp->status = 400;
        return DAV_OK;
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, req->path, &meta);
    if (e != DAV_OK) {
        dav_meta_free(&meta);
        ad_xml_free(&tree);
        return dav_err_resp(resp, 404, NULL);
    }
    if (!dav_precondition_gate(store, req, mount, req->path, &meta, false, resp)) {
        dav_meta_free(&meta);
        ad_xml_free(&tree);
        return DAV_OK;
    }
    dav_meta_free(&meta);
    bool caps_ok = (store->caps & DAV_CAP_DEAD_PROPS) && store->ops->props_set;

    /* Build per-property results in request order. */
    typedef struct {
        char *qname;
        char *ns_uri;
        char *local;
        int status;
    } res_t;
    res_t *results = NULL;
    size_t nres = 0, rcap = 0;
    bool all_ok = true;

    for (ad_xml_node_t *op = root->first_child; op; op = op->next_sibling) {
        bool is_set = strcmp(op->local, "set") == 0;
        bool is_remove = strcmp(op->local, "remove") == 0;
        if (!is_set && !is_remove)
            continue;
        const ad_xml_node_t *pn = ad_xml_child(op, "prop");
        if (!pn)
            continue;
        for (ad_xml_node_t *pr = pn->first_child; pr; pr = pr->next_sibling) {
            int status = 200;
            /* live properties are read-only */
            static const char *const live[] = {"getetag",
                                               "getcontentlength",
                                               "getlastmodified",
                                               "resourcetype",
                                               "displayname",
                                               "getcontenttype",
                                               "creationdate",
                                               "lockdiscovery",
                                               "supportedlock",
                                               "current-user-principal",
                                               NULL};
            /* displayname is backend-persisted (folder properties) when
               the store can report collection info; only the plain
               filesystem view treats it as a read-only live property. */
            bool dn_settable = store->ops->collection_info &&
                               strcmp(pr->local, "displayname") == 0 &&
                               strcmp(pr->ns_uri, DAV_NS) == 0;
            bool is_live = false;
            for (int i = 0; live[i]; i++)
                if (strcmp(live[i], pr->local) == 0 && strcmp(pr->ns_uri, DAV_NS) == 0) {
                    is_live = true;
                    break;
                }
            if (dn_settable)
                is_live = false;
            if (is_live) {
                status = 403;
            } else if (!caps_ok) {
                status = 403;
            } else {
                /* serialise inner XML of the property element as the stored
                   value: concatenate child elements' source-ish form is
                   unavailable (we have a tree, not source). Rebuild a
                   canonical fragment: children as <qname>text</qname>. */
                ad_buf_t frag;
                ad_buf_init(&frag);
                if (is_set) {
                    for (ad_xml_node_t *ch = pr->first_child; ch; ch = ch->next_sibling) {
                        ad_xmlw_t fw;
                        ad_xmlw_init(&fw, &frag);
                        (void)ad_xmlw_element_open(&fw, ch->qname, NULL);
                        if (ch->text)
                            (void)ad_xmlw_text(&fw, ch->text);
                        /* nested children (one level) */
                        for (ad_xml_node_t *g = ch->first_child; g; g = g->next_sibling) {
                            (void)ad_xmlw_element_open(&fw, g->qname, NULL);
                            if (g->text)
                                (void)ad_xmlw_text(&fw, g->text);
                            (void)ad_xmlw_element_close(&fw, g->qname);
                        }
                        if (ch->first_child)
                            (void)ad_xmlw_element_close(&fw, ch->qname);
                        else
                            (void)ad_xmlw_element_close(&fw, ch->qname);
                        if (ad_xmlw_done(&fw) != 0)
                            break;
                    }
                    if (pr->text && pr->text[0]) {
                        /* text-only property: value is the text itself */
                        ad_buf_clear(&frag);
                        (void)ad_buf_append_str(&frag, pr->text);
                    }
                }
                const char *val = is_remove ? NULL : (frag.data ? frag.data : "");
                dav_err_t pe =
                    store->ops->props_set(store, req->path, pr->qname, pr->ns_uri, pr->local, val);
                ad_buf_free(&frag);
                if (pe != DAV_OK)
                    status = dav_status_for_err(pe);
            }
            if (status != 200)
                all_ok = false;
            if (nres == rcap) {
                size_t nc = rcap ? rcap * 2 : 16;
                res_t *nr = realloc(results, nc * sizeof(*nr));
                if (!nr) {
                    for (size_t i = 0; i < nres; i++) {
                        free(results[i].qname);
                        free(results[i].ns_uri);
                        free(results[i].local);
                    }
                    free(results);
                    ad_xml_free(&tree);
                    resp->status = 500;
                    return DAV_OK;
                }
                results = nr;
                rcap = nc;
            }
            results[nres].qname = ad_xstrdup(pr->qname);
            results[nres].ns_uri = ad_xstrdup(pr->ns_uri ? pr->ns_uri : "");
            results[nres].local = ad_xstrdup(pr->local);
            results[nres].status = status;
            nres++;
        }
    }
    ad_xml_free(&tree);

    (void)all_ok;
    resp->status = 207;
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
    }
    char *href = dav_href_for(mount, req->path, false);
    /* href needs trailing slash if collection: re-derive */
    free(href);
    {
        dav_meta_t m2;
        dav_meta_init(&m2);
        bool iscoll = false;
        if (store->ops->stat(store, req->path, &m2) == DAV_OK)
            iscoll = (m2.kind == DAV_RES_COLLECTION);
        dav_meta_free(&m2);
        href = dav_href_for(mount, req->path, iscoll);
    }
    if (davw_open(&w, "D:response") == 0 && href) {
        (void)davw_text_elem(&w, "D:href", href);
        for (size_t i = 0; i < nres; i++) {
            char stbuf[64];
            snprintf(stbuf, sizeof(stbuf), "HTTP/1.1 %d %s", results[i].status,
                     dav_reason_for_status(results[i].status));
            (void)davw_open(&w, "D:propstat");
            /* Emit the property in its own namespace (Pn:local with a
               declaration on this D:prop); bare qnames lose the ns and
               strict clients cannot match the result. */
            const char *ns = results[i].ns_uri ? results[i].ns_uri : "";
            if (ns[0] && strcmp(ns, DAV_NS) != 0) {
                ad_buf_t ob;
                ad_buf_init(&ob);
                ad_buf_append_str(&ob, "<D:prop xmlns:P0=\"");
                if (ad_xmlw_raw(&w, ob.data ? ob.data : "") == 0) {
                    (void)ad_xmlw_attr(&w, ns);
                    (void)ad_xmlw_raw(&w, "\">");
                    ad_buf_append_str(&ob, "");
                    char ename[1200];
                    snprintf(ename, sizeof(ename), "P0:%s", results[i].local);
                    (void)davw_empty(&w, ename);
                    (void)ad_xmlw_raw(&w, "</D:prop>");
                }
                ad_buf_free(&ob);
            } else {
                (void)davw_open(&w, "D:prop");
                (void)davw_empty(&w, results[i].qname);
                (void)davw_close(&w, "D:prop");
            }
            (void)davw_text_elem(&w, "D:status", stbuf);
            (void)davw_close(&w, "D:propstat");
        }
        (void)davw_close(&w, "D:response");
    }
    free(href);
    (void)davw_close(&w, "D:multistatus");
    for (size_t i = 0; i < nres; i++) {
        free(results[i].qname);
        free(results[i].ns_uri);
        free(results[i].local);
    }
    free(results);
    if (ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    return DAV_OK;
}

/* ---------------- dispatch ---------------- */

/* RFC 6638 scheduling (v1): POST to a schedule-outbox delivers an
 * iTIP object. Self-addressed recipients (the store owner's
 * mailto:{owner}@localhost address, when the backend provides one)
 * get the object filed into /inbox and a 2.0 SCHEDULE-STATUS;
 * remote recipients get 5.3 (no transport). REPLY partstat merging
 * into the organizer's calendar copy is deferred - replies are
 * filed in the organizer inbox like any scheduling object. */
#ifdef ALLDAV_HAVE_ICAL
static bool addr_is_local(const char *addr, const char *local_addr) {
    if (!addr || !local_addr)
        return false;
    return strcasecmp(addr, local_addr) == 0;
}
#endif

static dav_err_t handle_post(dav_store_t *store, const dav_request_t *req, dav_response_t *resp) {
#ifndef ALLDAV_HAVE_ICAL
    /* Scheduling delivery needs the iCalendar parser; without
     * libical the outbox POST has no implementation. */
    (void)store;
    (void)req;
    resp->status = 405;
    return DAV_OK;
#else
    dav_collection_info_t info;
    dav_collection_info_init(&info);
    dav_err_t e = DAV_ERR_NOSUPP;
    if (store->ops->collection_info)
        e = store->ops->collection_info(store, req->path, &info);
    if (e != DAV_OK || info.schedule_kind != 2 || !store->ops->write_new) {
        dav_collection_info_free(&info);
        resp->status = 405;
        return DAV_OK;
    }
    if (!req->body || req->body_len == 0 || req->body_fd >= 0) {
        dav_collection_info_free(&info);
        return dav_err_resp(resp, 400, NULL);
    }
    ad_ical_t *ical = NULL;
    if (ad_ical_parse(req->body, req->body_len, &ical) != 0 || !ical) {
        dav_collection_info_free(&info);
        return dav_err_resp(resp, 400, NULL);
    }
    const char *method = ad_ical_method(ical);
    if (!method)
        method = "";
    char *owner = NULL;
    char local_addr[320];
    local_addr[0] = 0;
    if (store->ops->owner_id && store->ops->owner_id(store, &owner) == DAV_OK && owner) {
        snprintf(local_addr, sizeof(local_addr), "mailto:%s@localhost", owner);
    }
    bool is_request = strcasecmp(method, "REQUEST") == 0;
    bool is_reply = strcasecmp(method, "REPLY") == 0;
    bool is_cancel = strcasecmp(method, "CANCEL") == 0;
    const char *uid = ad_ical_uid(ical);
    resp->status = 200;
    bool filed = false;
    for (size_t ci = 0; ci < ad_ical_ncomponents(ical); ci++) {
        const ad_ical_comp_t *comp = ad_ical_component(ical, ci);
        const char *kind = ad_ical_comp_kind(comp);
        if (!(strcmp(kind, "VEVENT") == 0 || strcmp(kind, "VTODO") == 0 ||
              strcmp(kind, "VJOURNAL") == 0))
            continue;
        const char *org = ad_ical_comp_organizer(comp);
        /* Recipients: for REQUEST/CANCEL the attendees (when I am
           one of them, the object is for my inbox); for REPLY the
           organizer. */
        ad_ical_attendee_t atts[32];
        size_t natts = ad_ical_comp_attendees(comp, atts, 32);
        if (is_reply) {
            if (org && local_addr[0] && addr_is_local(org, local_addr)) {
                dav_response_add_header(resp, "SCHEDULE-STATUS", "2.0;\"Success\"");
                filed = true;
            } else if (org) {
                char hv[600];
                snprintf(hv, sizeof(hv), "5.3;\"No scheduling transport for %s\"", org);
                dav_response_add_header(resp, "SCHEDULE-STATUS", hv);
            }
            continue;
        }
        if (!(is_request || is_cancel))
            continue;
        for (size_t ai = 0; ai < natts; ai++) {
            const char *a = atts[ai].address;
            if (!a)
                continue;
            if (local_addr[0] && addr_is_local(a, local_addr)) {
                dav_response_add_header(resp, "SCHEDULE-STATUS", "2.0;\"Success\"");
                filed = true;
            } else {
                char hv[600];
                snprintf(hv, sizeof(hv), "5.3;\"No scheduling transport for %s\"", a);
                dav_response_add_header(resp, "SCHEDULE-STATUS", hv);
            }
        }
        (void)org;
    }
    if (filed && uid) {
        /* File a copy into /inbox under a UID-derived name (chars
           outside [A-Za-z0-9._-] become '-'). Same-UID re-delivery
           overwrites, matching scheduling-object replacement. */
        char name[300];
        size_t ni = 0;
        const char *pre = "sched-";
        while (*pre)
            name[ni++] = *pre++;
        for (const char *p = uid; *p && ni < sizeof(name) - 5; p++) {
            char c = *p;
            name[ni++] = (isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-') ? c : '-';
        }
        const char *suf = ".ics";
        memcpy(name + ni, suf, 4);
        ni += 4;
        name[ni] = 0;
        char ipath[DAV_MAX_PATH];
        snprintf(ipath, sizeof(ipath), "/inbox/%s", name);
        dav_meta_t wm;
        dav_meta_init(&wm);
        (void)store->ops->write_new(store, ipath, req->body, req->body_len, &wm);
        dav_meta_free(&wm);
    }
    free(owner);
    ad_ical_free(ical);
    /* RFC 6638: REQUEST gets the scheduling object back in the body. */
    if (is_request) {
        ad_buf_append(&resp->body, req->body, req->body_len);
        dav_response_set_header(resp, "Content-Type", "text/calendar; charset=utf-8");
    }
    dav_collection_info_free(&info);
    return DAV_OK;
#endif /* ALLDAV_HAVE_ICAL */
}

dav_err_t dav_dispatch(dav_store_t *store, const dav_request_t *req, const char *mount_prefix,
                       dav_response_t *resp) {
    if (!store || !req || !req->method || !req->path || !resp)
        return DAV_ERR_INVALID;
    const char *m = req->method;
    /* managed dotfiles are invisible */
    {
        size_t bl = 0;
        const char *bn = ad_path_basename(req->path, &bl);
        if (bl > 0 && bn[0] == '.') {
            return dav_err_resp(resp, 404, NULL);
        }
        /* any dot segment in the middle is also managed/invisible */
        for (const char *p = req->path; *p; p++) {
            if (*p == '/' && p[1] == '.') {
                /* "/.x" segment start */
                return dav_err_resp(resp, 404, NULL);
            }
        }
    }
    if (strcmp(m, "OPTIONS") == 0)
        return handle_options(store, req, resp);
    if (strcmp(m, "GET") == 0)
        return handle_get_head(store, req, false, resp);
    if (strcmp(m, "HEAD") == 0)
        return handle_get_head(store, req, true, resp);
    if (strcmp(m, "POST") == 0)
        return handle_post(store, req, resp);
    if (strcmp(m, "PUT") == 0)
        return handle_put(store, req, resp, mount_prefix);
    if (strcmp(m, "DELETE") == 0)
        return handle_delete(store, req, resp, mount_prefix);
    if (strcmp(m, "MKCOL") == 0)
        return handle_mkcol(store, req, resp, mount_prefix);
    if (strcmp(m, "COPY") == 0)
        return handle_copy_move(store, req, false, resp, mount_prefix);
    if (strcmp(m, "MOVE") == 0)
        return handle_copy_move(store, req, true, resp, mount_prefix);
    if (strcmp(m, "PROPFIND") == 0)
        return handle_propfind(store, req, mount_prefix, resp);
    if (strcmp(m, "PROPPATCH") == 0)
        return handle_proppatch(store, req, resp, mount_prefix);
    if (strcmp(m, "MKCALENDAR") == 0)
        return handle_mkcalendar(store, req, resp, mount_prefix);
    if (strcmp(m, "REPORT") == 0) {
        dav_err_t re = dav_report_handle(store, req, resp, mount_prefix);
        if (re == DAV_ERR_NOSUPP) {
            resp->status = 501;
            dav_response_set_header(resp, "DAV", "1, 2, 3");
            return DAV_OK;
        }
        return re;
    }
    if (strcmp(m, "LOCK") == 0)
        return dav_handle_lock(store, req, resp, mount_prefix);
    if (strcmp(m, "UNLOCK") == 0)
        return dav_handle_unlock(store, req, resp);
    resp->status = 405;
    return DAV_OK;
}
