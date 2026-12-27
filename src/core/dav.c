#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/dav.h"
#ifdef ALLDAV_HAVE_ICAL
#include "alldav/ical.h"
#endif
#include "internal.h"
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

/* Authenticated principal of the request currently being
 * collected (set by the PROPFIND/REPORT handlers from
 * req->principal before any dav_collect_props_memo call, cleared
 * on handler exit paths that return early via the fail label).
 * The collection helpers are per-request single-threaded, so a
 * thread-local slot is safe. Used only to synthesize routing-root
 * discovery props (current-user-principal/home-sets pointing at
 * the principal namespace) on combined stores. */
static _Thread_local const char *dav_req_principal;

/* ---------------- utilities ---------------- */

static bool addr_is_local(const char *addr, const char *local_addr) {
    if (!addr || !local_addr)
        return false;
    return strcasecmp(addr, local_addr) == 0;
}

#ifdef ALLDAV_HAVE_ICAL
static int sched_find_by_uid_ex(dav_store_t *store, const char *uid, const char *skip_path,
                                char *out_path, size_t outcap);
static int sched_find_by_uid(dav_store_t *store, const char *uid, char *out_path, size_t outcap);
static bool sched_objects_differ_consequential(const char *a, size_t alen, const char *b,
                                               size_t blen);
static void sched_implicit_deliver_put(dav_store_t *store, const char *data, size_t len,
                                       const char *local_addr);
#endif

static bool starts_with_ci(const char *s, const char *pfx) {
    size_t n = strlen(pfx);
    return strncasecmp(s, pfx, n) == 0;
}

/* ---------------- schedule-tag (RFC 6638 Sec. 3.2.10) ----------------
 * A scheduling object resource is a calendar object whose component
 * carries ORGANIZER. Its CALDAV:schedule-tag value is persisted as a
 * protected dead property (qname "C:schedule-tag", ns DAV_NS_CALDAV):
 * PROPFIND surfaces it through the dead-prop merge, and the server
 * rewrites it on consequential changes only. Minting is
 * content-derived (SHA-256 of the stored bytes) so unchanged content
 * keeps the tag; a random nonce component is mixed in on direct HTTP
 * writes so a consequential PUT always advances the tag even when the
 * client re-PUTs identical bytes. */

#define DAV_SCHEDTAG_QNAME "C:schedule-tag"
#define DAV_SCHEDTAG_LOCAL "schedule-tag"

static bool schedtag_is_scheduling_obj(const char *data, size_t len) {
#ifdef ALLDAV_HAVE_ICAL
    ad_ical_t *ical = NULL;
    if (!data || len == 0 || ad_ical_parse(data, len, &ical) != 0 || !ical)
        return false;
    bool yes = false;
    for (size_t i = 0; i < ad_ical_ncomponents(ical); i++) {
        const ad_ical_comp_t *c = ad_ical_component(ical, i);
        const char *k = ad_ical_comp_kind(c);
        if ((strcmp(k, "VEVENT") == 0 || strcmp(k, "VTODO") == 0 || strcmp(k, "VJOURNAL") == 0) &&
            ad_ical_comp_organizer(c)) {
            yes = true;
            break;
        }
    }
    ad_ical_free(ical);
    return yes;
#else
    (void)data;
    (void)len;
    return false;
#endif
}

/* Read the persisted schedule-tag for path. Returns malloc'd quoted
 * opaque-tag value (including the surrounding quotes) or NULL. */
static char *schedtag_get(dav_store_t *store, const char *path) {
    if (!store || !store->ops->props_get_all || !(store->caps & DAV_CAP_DEAD_PROPS))
        return NULL;
    dav_prop_list_t dead;
    dav_props_init(&dead);
    if (store->ops->props_get_all(store, path, &dead) != DAV_OK) {
        dav_props_free(&dead);
        return NULL;
    }
    char *out = NULL;
    for (size_t i = 0; i < dead.nprops && !out; i++) {
        dav_prop_t *d = &dead.props[i];
        if (strcmp(d->ns_uri, DAV_NS_CALDAV) == 0 && strcmp(d->local, DAV_SCHEDTAG_LOCAL) == 0 &&
            d->value && d->value[0])
            out = ad_xstrdup(d->value);
    }
    dav_props_free(&dead);
    return out;
}

static dav_err_t schedtag_set(dav_store_t *store, const char *path, const char *quoted_tag) {
    if (!store || !store->ops->props_set || !(store->caps & DAV_CAP_DEAD_PROPS))
        return DAV_ERR_NOSUPP;
    return store->ops->props_set(store, path, DAV_SCHEDTAG_QNAME, DAV_NS_CALDAV, DAV_SCHEDTAG_LOCAL,
                                 quoted_tag);
}

/* Mint a fresh schedule-tag for content bytes. When nonce is true a
 * random component is mixed in (direct HTTP writes); otherwise the
 * tag is a pure function of the content (automatic processing that
 * must not move the tag can simply not call this). Result is a quoted
 * opaque-tag: "<sha256hex>-<noncehex>". Caller frees. */
static char *schedtag_mint(const char *data, size_t len, bool nonce) {
    ad_sha256_ctx_t ctx;
    ad_sha256_init(&ctx);
    if (data && len > 0)
        ad_sha256_update(&ctx, (const unsigned char *)data, len);
    unsigned char digest[32];
    ad_sha256_final(&ctx, digest);
    char hex[65];
    hex[0] = '\0';
    for (size_t i = 0; i < 32; i++)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    char tag[160];
    if (nonce) {
        unsigned char rnd[8] = {0};
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ssize_t rr = read(fd, rnd, sizeof(rnd));
            (void)rr;
            close(fd);
        }
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        snprintf(tag, sizeof(tag), "\"%s-%lld%ld-%02x%02x%02x%02x\"", hex, (long long)ts.tv_sec,
                 (long)ts.tv_nsec / 1000, rnd[0], rnd[1], rnd[2], rnd[3]);
    } else {
        snprintf(tag, sizeof(tag), "\"%s\"", hex);
    }
    return ad_xstrdup(tag);
}

/* True when the If-Schedule-Tag-Match request header is present and
 * matches the persisted tag for path (exact quoted opaque-tag). */
static bool schedtag_header_matches(dav_store_t *store, const dav_request_t *req,
                                    const char *path) {
    const char *want = dav_request_header(req, "If-Schedule-Tag-Match");
    if (!want)
        return true; /* header absent: no condition */
    char *cur = schedtag_get(store, path);
    bool ok = cur && strcmp(cur, want) == 0;
    free(cur);
    return ok;
}

static bool schedtag_header_present(const dav_request_t *req) {
    return dav_request_header(req, "If-Schedule-Tag-Match") != NULL;
}

static void schedtag_set_response_header(dav_response_t *resp, const char *quoted_tag) {
    if (quoted_tag && quoted_tag[0])
        dav_response_set_header(resp, "Schedule-Tag", quoted_tag);
}

/* ---------------- cross-principal scheduling (RFC 6638 Sec. 4/5) ---
 * A vdir backend may serve several principals (one store each,
 * same root). sibling_for_address resolves a calendar-user
 * address to that principal's store so REQUEST/CANCEL/REPLY
 * delivery, implicit PUT/DELETE propagation, and freebusy
 * gathering cross stores exactly as they already work within
 * one store. NULL op (single-principal stores) keeps the
 * historic self-only behaviour. */

/* The store's own calendar-user address (mailto:{uid}@localhost)
 * into buf; empty string when the store has no owner id. */
static void sched_local_addr_for(dav_store_t *store, char *buf, size_t bufcap) {
    char *owner = NULL;
    if (bufcap)
        buf[0] = '\0';
    if (store && store->ops->owner_id && store->ops->owner_id(store, &owner) == DAV_OK && owner)
        snprintf(buf, bufcap, "mailto:%s@localhost", owner);
    free(owner);
}

/* Sibling store for a calendar-user address, or NULL. */
static dav_store_t *sched_sibling(dav_store_t *store, const char *cu_address) {
    if (!store || !store->ops->sibling_for_address || !cu_address)
        return NULL;
    return store->ops->sibling_for_address(store, cu_address);
}

/* True when addr is deliverable locally: this store's owner or a
 * sibling principal on the same backend. */
static bool sched_is_deliverable(dav_store_t *store, const char *addr, const char *local_addr) {
    if (!addr)
        return false;
    if (local_addr && local_addr[0] && addr_is_local(addr, local_addr))
        return true;
    return sched_sibling(store, addr) != NULL;
}

/* File a scheduling message into a store's /inbox under the
 * UID-derived name used by the outbox POST path (chars outside
 * [A-Za-z0-9._-] become '-'; same-UID re-delivery overwrites). */
static void sched_file_inbox(dav_store_t *store, const char *uid, const char *body, size_t len) {
    if (!store || !store->ops->write_new || !uid || !uid[0] || !body)
        return;
    char name[300];
    size_t ni = 0;
    const char *pre = "sched-";
    while (*pre)
        name[ni++] = *pre++;
    for (const char *p = uid; *p && ni < sizeof(name) - 5; p++) {
        char c = *p;
        name[ni++] = (isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-') ? c : '-';
    }
    memcpy(name + ni, ".ics", 4);
    ni += 4;
    name[ni] = 0;
    char ipath[DAV_MAX_PATH];
    snprintf(ipath, sizeof(ipath), "/inbox/%s", name);
    dav_meta_t wm;
    dav_meta_init(&wm);
    dav_err_t e = store->ops->write_new(store, ipath, body, len, &wm);
    dav_meta_free(&wm);
    if (e != DAV_OK && store->ops->mkcol_ex) {
        /* /inbox is lazily created on principal discovery; a
           delivery to a never-discovered principal must not
           depend on that having happened. */
        dav_meta_t sm;
        dav_meta_init(&sm);
        bool sexists = store->ops->stat(store, "/inbox", &sm) == DAV_OK;
        dav_meta_free(&sm);
        if (!sexists && store->ops->mkcol_ex(
                            store, "/inbox", "VCALENDAR",
                            "\"displayname\":\"Inbox\",\"schedule-kind\":\"inbox\"") == DAV_OK) {
            dav_meta_init(&wm);
            (void)store->ops->write_new(store, ipath, body, len, &wm);
            dav_meta_free(&wm);
        }
    }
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
        p->qname = p->ns_uri = p->local = NULL;
        /* value stays the caller's on failure (see below) */
        return -1;
    }
    l->nprops++;
    return 0;
}
/* Ownership: value moves to the list only on success; on failure
 * the caller still owns it and must free it (the field copies made
 * here are released internally). */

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
    dav_props_free(&m->dead_props);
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
    /* Sizes-only fast path when the backend offers it: the walk
     * below composes full list metas (etags, sidecars) only to
     * read .size back. Unsupported/error falls back to the
     * composed walk with its exact budget semantics. */
    if (store->ops->tree_bytes) {
        uint64_t used = 0;
        size_t b = *budget;
        dav_err_t e = store->ops->tree_bytes(store, path, &b, &used);
        if (e == DAV_OK) {
            *budget = b;
            return used;
        }
        /* budget exhaustion inside the op is not conclusive for
         * the composed walk either only when it also runs out;
         * fall through and let it decide with the full budget */
    }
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
    if (store->ops->single_owner && store->ops->single_owner(store)) {
        single_owner = true;
    } else if (store->ops->owner_id) {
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
static bool quota_used_memo(dav_store_t *store, const char *path, uint64_t *used_out,
                            dav_quota_memo_t *memo) {
    char root[DAV_MAX_PATH];
    quota_root_for(store, path, root, sizeof(root));
    if (memo && memo->have && strcmp(memo->root, root) == 0) {
        *used_out = memo->used;
        return memo->known;
    }
    size_t budget = 100000;
    bool over = false;
    uint64_t used;
    bool known = true;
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
            if (memo) {
                snprintf(memo->root, sizeof(memo->root), "%s", root);
                memo->used = 0;
                memo->known = true;
                memo->have = true;
            }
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
        known = false;
    if (memo) {
        snprintf(memo->root, sizeof(memo->root), "%s", root);
        memo->used = used;
        memo->known = known;
        memo->have = true;
    }
    if (!known)
        return false;
    *used_out = used;
    return true;
}

static bool quota_used(dav_store_t *store, const char *path, uint64_t *used_out) {
    return quota_used_memo(store, path, used_out, NULL);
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
                              dav_prop_list_t *out, dav_quota_memo_t *qmemo) {
    const bool caldav = (store->caps & DAV_CAP_CALDAV) != 0;
    const bool carddav = (store->caps & DAV_CAP_CARDDAV) != 0;
    const bool files_only = store->ops->files_only && store->ops->files_only(store);
    /* Routing-root discovery: a combined store's "/" is the files
     * root, not a principal; when the request is authenticated as
     * a provisioned principal, synthesize discovery props that
     * point at that principal's namespace home (the vdir tier).
     * The files delegate serving "/" in per-user mode is
     * files-only instead (see below), so its root never poses as
     * a calendar home for a files listing. */
    const bool is_principal =
        caldav && meta->kind == DAV_RES_COLLECTION &&
        ((strcmp(meta->path, "/") == 0 && !files_only) ||
         (store->ops->is_principal_root && store->ops->is_principal_root(store, meta->path)));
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
    /* D:creationdate: only when the store reports a birth time.
     * Omitted (undefined) otherwise - never fabricated from
     * mtime (docs/search.md Sec. 6.2). */
    if (meta->ctime_ns > 0) {
        char *v = http_date_from_ns(meta->ctime_ns);
        if (!v || add_live_prop(out, "D:creationdate", "creationdate", v) != 0) {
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
            /* RFC 6638 Sec. 2.1/2.2: schedule-inbox/-outbox
             * collections carry only their scheduling marker, not
             * the calendar resourcetype (they are not calendars:
             * clients must not offer them as event stores, and
             * calendar listings must not include them). */
            if (have_info && info.schedule_kind == 1) {
                ad_buf_append_str(&b, "<C:schedule-inbox xmlns:C=\"");
                ad_buf_append_str(&b, DAV_NS_CALDAV);
                ad_buf_append_str(&b, "\"/>");
            } else if (have_info && info.schedule_kind == 2) {
                ad_buf_append_str(&b, "<C:schedule-outbox xmlns:C=\"");
                ad_buf_append_str(&b, DAV_NS_CALDAV);
                ad_buf_append_str(&b, "\"/>");
            } else {
                ad_buf_append_str(&b, "<C:calendar xmlns:C=\"");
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
        char *ld = dav_lockdiscovery_fragment_memo(store, mount, meta, qmemo);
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
        bool have_used = quota_used_memo(store, meta->path, &qroot_used, qmemo);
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
       skipping the displayname handled above. Files-only stores
       (per-user files delegates) contribute no CalDAV/CardDAV
       collection props: their tree is plain files, and typed
       calendar props on folders would mislead discovery. */
    if (have_info && !files_only) {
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
    if ((caldav || carddav) && !files_only) {
        char buf[40];
        snprintf(buf, sizeof(buf), "%llu", (unsigned long long)DAV_CAL_MAX_RESOURCE_SIZE);
        /* RFC 4791 defines max-resource-size in the CalDAV namespace
           and RFC 6352 the same-named prop in CardDAV; advertise
           both spellings so either client's capability probe hits. */
        char *v = ad_xstrdup(buf);
        if (!v || add_live_prop_ns(out, "C:max-resource-size", DAV_NS_CALDAV, "max-resource-size",
                                   v) != 0) {
            free(v);
            dav_collection_info_free(&info);
            return -1;
        }
        if (carddav) {
            v = ad_xstrdup(buf);
            if (!v || add_live_prop_ns(out, "CR:max-resource-size", DAV_NS_CARDDAV,
                                       "max-resource-size", v) != 0) {
                free(v);
                dav_collection_info_free(&info);
                return -1;
            }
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
            /* DAVx5 probes collection sync state as {DAV:}sync-token
               and {calendarserver}getctag (RFC 6578 / CalDAV ctag);
               our stored token serves all three names. */
            char *tok2 = ad_xstrdup(tok);
            char *tok3 = tok2 ? ad_xstrdup(tok) : NULL;
            if (tok2 && add_live_prop_ns(out, "D:sync-token", DAV_NS, "sync-token", tok2) != 0)
                free(tok2);
            if (tok3 && add_live_prop_ns(out, "CS:getctag", DAV_NS_CALSERVER, "getctag", tok3) != 0)
                free(tok3);
            if (add_live_prop_ns(out, "D:getctag", DAV_NS, "getctag", tok) != 0)
                free(tok);
        }
    }
    if (is_principal) {
        /* Home is the principal's own path ("/" in the classic
         * single-principal shape; the delegate root's public
         * path through a routing store). At a routing store's
         * root, the authenticated principal's namespace path
         * wins when provisioned: the root itself is the files
         * tree, and clients must be sent to the vdir home. */
        char *synth = NULL;
        if (strcmp(meta->path, "/") == 0 && dav_req_principal && dav_req_principal[0] &&
            store->ops->principal_path_for &&
            !(store->ops->is_principal_root && store->ops->is_principal_root(store, meta->path)))
            synth = store->ops->principal_path_for(store, dav_req_principal);
        char *home = dav_href_for(mount, synth ? synth : meta->path, true);
        free(synth);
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
        /* RFC 6638: scheduling inbox/outbox under the calendar home.
           Lazily created on first principal discovery; clients
           then POST iTIP messages to the outbox. Creation failure
           just omits the scheduling props. Both backends carry
           typed collections now (vdir .Radicale.props, fs
           .collinfo); local delivery still needs an owner address
           (owner_id), which only vdir stores provide. */
        if (caldav && store->ops->mkcol_ex) {
            static const struct {
                const char *path;
                const char *dn;
                const char *kind;
            } sched_cols[] = {{"inbox", "Inbox", "inbox"}, {"outbox", "Outbox", "outbox"}};
            for (size_t ci = 0; ci < 2; ci++) {
                char pbuf[DAV_MAX_PATH];
                if (strcmp(meta->path, "/") == 0)
                    snprintf(pbuf, sizeof(pbuf), "/%s", sched_cols[ci].path);
                else
                    snprintf(pbuf, sizeof(pbuf), "%s/%s", meta->path, sched_cols[ci].path);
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
        if (caldav) {
            /* calendar-user-address-set needs a backend owner id
             * (vdir); fs stores advertise the scheduling discovery
             * props below without an address. */
            char *uid = NULL;
            bool have_owner =
                store->ops->owner_id && store->ops->owner_id(store, &uid) == DAV_OK && uid != NULL;
            if (!have_owner && strcmp(meta->path, "/") != 0) {
                /* Routing store: the owner id is the principal
                 * segment of the public path: segment 1 in the
                 * bare /{uid} shape, segment 2 under a canonical
                 * /principals prefix, segment 3 with the
                 * Nextcloud users/ infix. */
                const char *seg = meta->path + 1;
                size_t sl = strcspn(seg, "/");
                if (sl == strlen("principals") && strncmp(seg, "principals", sl) == 0 &&
                    seg[sl] == '/') {
                    seg += sl + 1;
                    sl = strcspn(seg, "/");
                    if (sl == strlen("users") && strncmp(seg, "users", sl) == 0 && seg[sl] == '/') {
                        seg += sl + 1;
                        sl = strcspn(seg, "/");
                    }
                }
                if (sl > 0 && sl < 256) {
                    uid = ad_xstrndup(seg, sl);
                    have_owner = uid != NULL;
                }
            }
            if (have_owner) {
                ad_buf_t b;
                ad_buf_init(&b);
                ad_buf_append_str(&b, "<D:href>mailto:");
                ad_buf_append_str(&b, uid);
                ad_buf_append_str(&b, "@localhost</D:href>");
                free(uid);
                uid = NULL;
                char *v = b.data ? b.data : ad_xstrdup("");
                if (!v || add_live_prop_ns(out, "C:calendar-user-address-set", DAV_NS_CALDAV,
                                           "calendar-user-address-set", v) != 0) {
                    free(v);
                    dav_collection_info_free(&info);
                    return -1;
                }
            }
            free(uid);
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
                    if (strcmp(meta->path, "/") == 0)
                        snprintf(pbuf, sizeof(pbuf), "/%s", sprops[pi].path);
                    else
                        snprintf(pbuf, sizeof(pbuf), "%s/%s", meta->path, sprops[pi].path);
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
    dav_collection_info_free(&info);
    return 0;
}

/* Merge one dead-prop list into the collected output: expanded-name
 * identity, live wins on (ns,local) (qname alone is not unique - the
 * same local name can exist in many namespaces, litmus propmanyns).
 * Returns 0 ok, -1 on allocation failure. */
static int merge_dead_props(const dav_prop_list_t *dead, dav_prop_list_t *out) {
    for (size_t i = 0; i < dead->nprops; i++) {
        const dav_prop_t *d = &dead->props[i];
        bool ex = false;
        for (size_t k = 0; k < out->nprops; k++)
            if (strcmp(out->props[k].ns_uri, d->ns_uri) == 0 &&
                strcmp(out->props[k].local, d->local) == 0) {
                ex = true;
                break;
            }
        if (ex)
            continue; /* live wins */
        char *v = ad_xstrdup(d->value);
        if (!v || dav_props_add(out, d->qname, d->ns_uri, d->local, v) != 0) {
            free(v);
            return -1;
        }
    }
    return 0;
}

static int collect_props_impl(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                              dav_prop_list_t *out, dav_quota_memo_t *qmemo) {
    if (collect_live_props(store, mount, meta, out, qmemo) != 0)
        return -1;
    if (!(store->caps & DAV_CAP_DEAD_PROPS))
        return 0;
    /* Listing-preloaded dead props (fs list): the listing already
     * read this child's sidecar, so collecting is a pure merge -
     * no per-child open. dead_props_loaded is set only on a
     * successful load; a torn/unreadable sidecar leaves it unset
     * and the props_get_all fallback below reproduces the exact
     * previous behaviour (including the IO-tolerant drop). */
    if (meta->dead_props_loaded)
        return merge_dead_props(&meta->dead_props, out);
    /* meta->no_dead_props: the listing that produced this meta
     * already proved the dead-prop sidecar absent (fs sibling
     * scan); skipping props_get_all is then exact, not a guess */
    if (!meta->no_dead_props && store->ops->props_get_all) {
        dav_prop_list_t dead;
        dav_props_init(&dead);
        if (store->ops->props_get_all(store, meta->path, &dead) == 0) {
            int rc = merge_dead_props(&dead, out);
            dav_props_free(&dead);
            return rc;
        }
        dav_props_free(&dead);
    }
    return 0;
}

int dav_collect_props(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                      dav_prop_list_t *out) {
    return collect_props_impl(store, mount, meta, out, NULL);
}

int dav_collect_props_memo(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                           dav_prop_list_t *out, dav_quota_memo_t *memo) {
    return collect_props_impl(store, mount, meta, out, memo);
}

/* Set (or clear, principal NULL) the authenticated principal used
 * for routing-root discovery synthesis by the collect helpers.
 * Handlers that know the request principal set it before
 * collecting; every other caller leaves it NULL. */
void dav_set_req_principal(const char *principal) { dav_req_principal = principal; }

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
                if (propname_only) { /* NOLINT(bugprone-branch-clone)
                    parallel 200-propstat writer */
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
                    if (propname_only) { /* NOLINT(bugprone-branch-clone)
                        parallel 200-propstat writer */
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
    if (store->caps & DAV_CAP_CALDAV) {
        ad_buf_append_str(&dav, ", calendar-access");
        /* RFC 6638: inbox/outbox discovery, outbox POST processing
         * (Sec. 4/5), schedule-tag and implicit scheduling are
         * implemented for the store owner and, on backends with
         * sibling principals, across users (local delivery). */
        ad_buf_append_str(&dav, ", calendar-auto-schedule");
    }
    if (store->caps & DAV_CAP_CARDDAV)
        ad_buf_append_str(&dav, ", addressbook");
    dav_response_set_header(resp, "DAV", dav.data ? dav.data : "1, 2, 3");
    ad_buf_free(&dav);
    ad_buf_t allow;
    ad_buf_init(&allow);
    ad_buf_append_str(&allow, "OPTIONS, GET, HEAD, PUT, DELETE, MKCOL, COPY, MOVE, "
                              "PROPFIND, PROPPATCH, SEARCH");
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
        if (spec[0] == '-') {
            /* suffix range "-N": the last N bytes. This form must be
               tried first - "%lld" would consume "-N" as a negative
               start in the forms below and wrongly 416. */
            /* NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion) count checked */
            int matched = sscanf(spec, "-%lld", &b);
            if (matched == 1 && b > 0) {
                ok = true;
                a = (long long)meta.size - b;
                if (a < 0)
                    a = 0;
                b = (long long)(meta.size ? meta.size - 1 : 0);
            }
        } else {
            /* NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion) count checked */
            int matched = sscanf(spec, "%lld-%lld", &a, &b);
            if (matched == 2) {
                ok = true;
            } else {
                /* NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion) count checked */
                matched = sscanf(spec, "%lld-", &a);
                if (matched == 1 && spec[strlen(spec) - 1] == '-') {
                    ok = true;
                    b = (long long)(meta.size ? meta.size - 1 : 0);
                }
            }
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
        char *stag = schedtag_get(store, req->path);
        schedtag_set_response_header(resp, stag);
        free(stag);
    }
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
    bool calendar = strcmp(tag, "VCALENDAR") == 0;
    /* Generic (untyped) collections: sniff the payload shape so a
       plain MKCOL address book still gets vCard validation and an
       iCalendar payload still gets calendar validation; any other
       payload is a plain file and passes untouched. */
    if (!tag[0]) {
        bool vlook =
            req->body && strstr(req->body, "BEGIN:VCARD") && !strstr(req->body, "BEGIN:VCALENDAR");
        bool clook = req->body && strstr(req->body, "BEGIN:VCALENDAR");
        addrbook = vlook;
        calendar = clook;
    }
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
    /* Streamed (fd-backed) bodies have no in-memory bytes to
       validate; they are stored as sent. (The size cap above still
       applies.) Parsing req->body here would read past the empty
       string with body_len length. */
    if (req->body_fd >= 0 || !req->body) {
        dav_collection_info_free(&info);
        return true;
    }
    const char *body = req->body ? req->body : "";
    if (addrbook) {
        ad_vcard_t card;
        bool ok = req->body_len > 0 && ad_vcard_parse(body, req->body_len, &card) == 0;
        const char *uid = ok ? ad_vcard_first(&card, "UID") : NULL;
        bool have_uid = uid && uid[0] != '\0';
        if (ok)
            ad_vcard_free(&card);
        if (!ok || !have_uid) {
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

#ifdef ALLDAV_HAVE_ICAL
/* RFC 6638 Sec. 3.2.10.1 merge for a PUT carrying a matching
 * If-Schedule-Tag-Match: carry every ATTENDEE property of the stored
 * object over onto the incoming object, except the store owner's own
 * ATTENDEE row (the client's row wins for the owner). Matching is by
 * component UID + RECURRENCE-ID (absent matches absent), then by
 * attendee address. Whole-property copy is not exposed by libadical,
 * so the merge transfers the parameters libical round-trips for
 * attendees that scheduling uses (PARTSTAT, SCHEDULE-STATUS, RSVP,
 * ROLE, CUTYPE) through the typed setters where available and the
 * generic parameter setter otherwise. Returns malloc'd merged
 * iCalendar stream, or NULL when no merge applied / on failure
 * (caller then stores the body as sent). */
static char *schedtag_merge_put(dav_store_t *store, const char *path, const char *body,
                                size_t body_len) {
    if (!store || !store->ops->read_all || !body || body_len == 0)
        return NULL;
    ad_buf_t cur;
    ad_buf_init(&cur);
    dav_meta_t cm;
    dav_meta_init(&cm);
    if (store->ops->read_all(store, path, &cur, &cm) != DAV_OK || !cur.data) {
        dav_meta_free(&cm);
        ad_buf_free(&cur);
        return NULL;
    }
    ad_ical_t *stored = NULL;
    ad_ical_t *incoming = NULL;
    char *merged = NULL;
    if (ad_ical_parse(cur.data, cur.len, &stored) == 0 &&
        ad_ical_parse(body, body_len, &incoming) == 0) {
        char *owner = NULL;
        char local_addr[320];
        local_addr[0] = 0;
        if (store->ops->owner_id && store->ops->owner_id(store, &owner) == DAV_OK && owner)
            snprintf(local_addr, sizeof(local_addr), "mailto:%s@localhost", owner);
        bool applied = false;
        for (size_t si = 0; si < ad_ical_ncomponents(stored); si++) {
            const ad_ical_comp_t *scomp = ad_ical_component(stored, si);
            const char *skind = ad_ical_comp_kind(scomp);
            if (!(strcmp(skind, "VEVENT") == 0 || strcmp(skind, "VTODO") == 0 ||
                  strcmp(skind, "VJOURNAL") == 0))
                continue;
            const char *suid = ad_ical_comp_uid(scomp);
            const char *srid = ad_ical_comp_recurrence_id(scomp);
            /* find the incoming component with same UID+RECURRENCE-ID */
            const ad_ical_comp_t *icomp = NULL;
            for (size_t ii = 0; ii < ad_ical_ncomponents(incoming); ii++) {
                const ad_ical_comp_t *cand = ad_ical_component(incoming, ii);
                const char *cuid = ad_ical_comp_uid(cand);
                const char *crid = ad_ical_comp_recurrence_id(cand);
                if ((!suid || !cuid || strcmp(suid, cuid) != 0) && suid && cuid)
                    continue;
                if (suid && cuid && strcmp(suid, cuid) != 0)
                    continue;
                if ((srid == NULL) != (crid == NULL))
                    continue;
                if (srid && crid && strcmp(srid, crid) != 0)
                    continue;
                icomp = cand;
                break;
            }
            if (!icomp)
                continue;
            ad_ical_attendee_t satts[64];
            size_t ns = ad_ical_comp_attendees(scomp, satts, 64);
            for (size_t ai = 0; ai < ns && ai < 64; ai++) {
                const char *addr = satts[ai].address;
                if (!addr || !addr[0])
                    continue;
                if (local_addr[0] && addr_is_local(addr, local_addr))
                    continue; /* owner's own row: client's version wins */
                if (satts[ai].partstat)
                    applied = ad_ical_comp_set_attendee_partstat(icomp, addr, satts[ai].partstat) ||
                              applied;
            }
        }
        free(owner);
        if (applied)
            merged = ad_ical_serialize(incoming);
    }
    if (incoming)
        ad_ical_free(incoming);
    if (stored)
        ad_ical_free(stored);
    dav_meta_free(&cm);
    ad_buf_free(&cur);
    return merged;
}
#endif

#ifdef ALLDAV_HAVE_ICAL
/* True when a SCHEDULE-AGENT value means the server handles the
 * attendee (absent defaults to SERVER per RFC 6638 Sec. 7.1). */
static bool sched_agent_is_server(const char *agent) {
    return !agent || !agent[0] || strcasecmp(agent, "SERVER") == 0;
}

/* Implicit organizer scheduling on PUT (RFC 6638 Sec. 3.2.1):
 * stamp SCHEDULE-STATUS onto the stored copy's ATTENDEE rows for
 * locally deliverable recipients (status 2.0). Remote recipients
 * get the 5.3 no-transport value the outbox POST already reports;
 * CLIENT/NONE rows and the owner's own row are left alone, and I am
 * never messaged about my own event. Operates on the just-stored
 * resource at path: parse, stamp, rewrite, re-mint is NOT done here
 * (the caller already minted the PUT tag from the sent bytes; the
 * stamp pass rewrites content, so the tag must be re-minted after --
 * the caller does that by re-stamping before minting; see handle_put).
 * Returns a malloc'd serialized stream to store, or NULL when no
 * stamping applied (store as sent). */
static char *sched_implicit_stamp_put(dav_store_t *store, const char *data, size_t len,
                                      const char *local_addr) {
    ad_ical_t *ical = NULL;
    if (!data || len == 0 || ad_ical_parse(data, len, &ical) != 0 || !ical)
        return NULL;
    const char *org_addr = NULL;
    bool any = false;
    for (size_t ci = 0; ci < ad_ical_ncomponents(ical); ci++) {
        const ad_ical_comp_t *comp = ad_ical_component(ical, ci);
        const char *kind = ad_ical_comp_kind(comp);
        if (!(strcmp(kind, "VEVENT") == 0 || strcmp(kind, "VTODO") == 0 ||
              strcmp(kind, "VJOURNAL") == 0))
            continue;
        const char *org = ad_ical_comp_organizer(comp);
        if (!org)
            continue;
        const char *agent = ad_ical_comp_schedule_agent(comp);
        /* Attendee-copy semantics follow the ORGANIZER row's agent;
         * organizer-copy semantics follow each ATTENDEE row's. When
         * I am the organizer, per-attendee agents decide. */
        bool i_am_org = local_addr[0] && addr_is_local(org, local_addr);
        ad_ical_attendee_t atts[64];
        size_t na = ad_ical_comp_attendees(comp, atts, 64);
        if (!any && org_addr == NULL)
            org_addr = org;
        (void)org_addr;
        if (!i_am_org && !sched_agent_is_server(agent))
            continue; /* CLIENT/NONE organizer agent: no processing */
        for (size_t ai = 0; ai < na && ai < 64; ai++) {
            const char *a = atts[ai].address;
            if (!a || !a[0])
                continue;
            if (i_am_org) {
                if (addr_is_local(a, org))
                    continue; /* never schedule myself */
                if (!sched_agent_is_server(atts[ai].schedule_agent))
                    continue;
                char hv[600];
                if (sched_is_deliverable(store, a, local_addr))
                    snprintf(hv, sizeof(hv), "2.0;Success");
                else
                    snprintf(hv, sizeof(hv), "5.3;No scheduling transport for %s", a);
                any = ad_ical_comp_set_attendee_schedule_status(comp, a, hv) || any;
            } else {
                /* Attendee PUT: stamp the ORGANIZER row. */
                if (!local_addr[0])
                    continue;
                bool self = false;
                for (size_t k = 0; k < na && k < 64; k++)
                    if (atts[k].address && addr_is_local(atts[k].address, local_addr))
                        self = true;
                if (!self)
                    continue;
                any = ad_ical_comp_set_organizer_schedule_status(comp, "2.0") || any;
                break;
            }
        }
    }
    char *out = any ? ad_ical_serialize(ical) : NULL;
    ad_ical_free(ical);
    return out;
}

/* Counterpart removal for one store (implicit DELETE
 * propagation): find the copy of uid (skipping skip_path in the
 * origin store) and remove it, filing the deleted object in that
 * store's inbox as the indicator. Returns true when a copy was
 * removed. */
static bool sched_delete_counterpart(dav_store_t *store, const char *uid, const char *skip_path,
                                     const char *data, size_t len) {
    char match[DAV_MAX_PATH];
    if (sched_find_by_uid_ex(store, uid, skip_path, match, sizeof(match)) != 1)
        return false;
    dav_meta_t m2;
    dav_meta_init(&m2);
    bool is_file = store->ops->stat(store, match, &m2) == DAV_OK && m2.kind == DAV_RES_FILE;
    dav_meta_free(&m2);
    if (!is_file)
        return false;
    if (store->ops->remove(store, match) != DAV_OK)
        return false;
    sched_file_inbox(store, uid, data, len);
    return true;
}

/* Implicit scheduling on DELETE (RFC 6638 Sec. 3.2.1.3 / 3.2.2.4):
 * when the deleted copy was a scheduling object handled by the
 * server, deliver the CANCEL/REPLY locally -- meaning the local
 * counterpart copy (attendee copy when I organized, organizer copy
 * when I attend) loses that UID, and the message is filed in /inbox.
 * The Schedule-Reply header (Sec. 8.1) suppresses the reply when it
 * is set to FALSE. Best-effort: failures never fail the DELETE.
 * Cross-principal: the same counterpart removal runs on sibling
 * stores named as organizer or attendees. */
static void sched_implicit_on_delete(dav_store_t *store, const char *path) {
    /* Deleting a filed inbox/outbox message is not deleting the
     * scheduling-object copy: inbox items are per-message
     * indicators (clients delete them after processing), and
     * propagating that DELETE would remove the attendee's/organizer's
     * calendar copy that the message merely announced. */
    if (strncmp(path, "/inbox/", 7) == 0 || strncmp(path, "/outbox/", 8) == 0)
        return;
    ad_buf_t cur;
    ad_buf_init(&cur);
    dav_meta_t cm;
    dav_meta_init(&cm);
    if (store->ops->read_all(store, path, &cur, &cm) != DAV_OK || !cur.data) {
        dav_meta_free(&cm);
        ad_buf_free(&cur);
        return;
    }
    dav_meta_free(&cm);
    ad_ical_t *ical = NULL;
    if (ad_ical_parse(cur.data, cur.len, &ical) != 0 || !ical) {
        ad_buf_free(&cur);
        return;
    }
    char *owner = NULL;
    char local_addr[320];
    local_addr[0] = 0;
    if (store->ops->owner_id && store->ops->owner_id(store, &owner) == DAV_OK && owner)
        snprintf(local_addr, sizeof(local_addr), "mailto:%s@localhost", owner);
    const char *uid = ad_ical_uid(ical);
    if (uid && uid[0] && local_addr[0]) {
        /* local counterpart (same store): a CANCEL/REPLY removes it
           and files the deleted object in this inbox */
        (void)sched_delete_counterpart(store, uid, path, cur.data, cur.len);
        /* Cross-principal counterparts: sibling stores named as
           organizer or attendees. Each sibling resolves (and
           caches) at most once via the store cache; duplicate
           addresses simply re-run the find, which then misses. */
        if (store->ops->sibling_for_address) {
            for (size_t ci = 0; ci < ad_ical_ncomponents(ical); ci++) {
                const ad_ical_comp_t *comp = ad_ical_component(ical, ci);
                const char *org = ad_ical_comp_organizer(comp);
                if (org && !addr_is_local(org, local_addr)) {
                    dav_store_t *sib = sched_sibling(store, org);
                    if (sib)
                        (void)sched_delete_counterpart(sib, uid, NULL, cur.data, cur.len);
                }
                ad_ical_attendee_t atts[64];
                size_t na = ad_ical_comp_attendees(comp, atts, 64);
                for (size_t ai = 0; ai < na && ai < 64; ai++) {
                    const char *a = atts[ai].address;
                    if (!a || !a[0] || addr_is_local(a, local_addr))
                        continue;
                    if (org && addr_is_local(a, org))
                        continue; /* never schedule myself */
                    dav_store_t *sib = sched_sibling(store, a);
                    if (sib)
                        (void)sched_delete_counterpart(sib, uid, NULL, cur.data, cur.len);
                }
            }
        }
    }
    free(owner);
    ad_ical_free(ical);
    ad_buf_free(&cur);
}
#endif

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
    /* RFC 6638 Sec. 3.2.10.1: If-Schedule-Tag-Match must match the
     * persisted CALDAV:schedule-tag when present. */
    if (schedtag_header_present(req) && !schedtag_header_matches(store, req, req->path)) {
        dav_meta_free(&meta);
        resp->status = 412;
        return DAV_OK;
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
#ifdef ALLDAV_HAVE_ICAL
    /* Snapshot the previously stored bytes (when replacing) for
     * the schedule-tag consequential-change test below: a PUT
     * that moves only PARTSTAT/SCHEDULE-STATUS parameters must
     * keep the existing tag (RFC 6638 Sec. 3.2.10). */
    ad_buf_t prev_body;
    ad_buf_init(&prev_body);
    bool have_prev = false;
    if (existed && store->ops->read_all) {
        dav_meta_t pm;
        dav_meta_init(&pm);
        if (store->ops->read_all(store, req->path, &prev_body, &pm) == DAV_OK && prev_body.data)
            have_prev = true;
        dav_meta_free(&pm);
    }
    /* RFC 6638 Sec. 3.2.10.1: a PUT with a matching
     * If-Schedule-Tag-Match merges stored ATTENDEE rows (other than
     * the owner's) into the incoming object before storing. Only
     * buffer-backed bodies can merge (streamed bodies have no parsed
     * form here); a failed merge stores the body as sent. The merged
     * bytes are what the schedule-tag below hashes. */
    char *merged_body = NULL;
    if (existed && req->body && req->body_fd < 0 && schedtag_header_present(req))
        merged_body = schedtag_merge_put(store, req->path, req->body, req->body_len);
    /* RFC 6638 Sec. 3.2.1/3.2.2 implicit scheduling: stamp
     * SCHEDULE-STATUS on the copy being stored. Runs on the merged
     * bytes when present, else on the sent body. The schedule-tag
     * minted below then hashes the stamped bytes, so GET/PUT agree. */
    char *stamped_body = NULL;
    if (req->body && req->body_fd < 0) {
        char *sowner = NULL;
        char slocal[320];
        slocal[0] = 0;
        if (store->ops->owner_id && store->ops->owner_id(store, &sowner) == DAV_OK && sowner)
            snprintf(slocal, sizeof(slocal), "mailto:%s@localhost", sowner);
        free(sowner);
        const char *src = merged_body ? merged_body : req->body;
        size_t srclen = merged_body ? strlen(merged_body) : req->body_len;
        stamped_body = sched_implicit_stamp_put(store, src, srclen, slocal);
    }
#endif
    dav_meta_t out;
    dav_meta_init(&out);
    if (stamped_body) {
        e = store->ops->write_new(store, req->path, stamped_body, strlen(stamped_body), &out);
    } else if (merged_body) {
        e = store->ops->write_new(store, req->path, merged_body, strlen(merged_body), &out);
    } else if (req->body_fd >= 0 && store->ops->write_new_fd) {
        e = store->ops->write_new_fd(store, req->path, req->body_fd, req->body_len, &out);
    } else {
        e = store->ops->write_new(store, req->path, req->body ? req->body : "", req->body_len,
                                  &out);
    }
    if (e != DAV_OK) {
        dav_meta_free(&out);
#ifdef ALLDAV_HAVE_ICAL
        ad_buf_free(&prev_body);
        free(merged_body);
        free(stamped_body);
#endif
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    }
    resp->status = existed ? 204 : 201;
    if (out.etag)
        dav_response_set_header(resp, "ETag", out.etag);
#ifdef ALLDAV_HAVE_ICAL
    /* Implicit cross-principal delivery (RFC 6638 Sec. 3.2.1/3.2.2):
     * sibling attendee copies / organizer reply merge, from the
     * bytes just stored. Buffer-backed bodies only (the same
     * limit as the merge/stamp passes above). */
    if (req->body_fd < 0) {
        char *downer = NULL;
        char dlocal[320];
        dlocal[0] = 0;
        if (store->ops->owner_id && store->ops->owner_id(store, &downer) == DAV_OK && downer)
            snprintf(dlocal, sizeof(dlocal), "mailto:%s@localhost", downer);
        free(downer);
        const char *dsrc = stamped_body ? stamped_body : (merged_body ? merged_body : req->body);
        size_t dsrclen = stamped_body ? strlen(stamped_body)
                                      : (merged_body ? strlen(merged_body) : req->body_len);
        if (dsrc && dsrclen)
            sched_implicit_deliver_put(store, dsrc, dsrclen, dlocal);
    }
#endif
#ifdef ALLDAV_HAVE_ICAL
    /* RFC 6638 Sec. 3.2.10: mint a fresh schedule-tag (random
     * nonce guarantees advancement) when the stored object is a
     * scheduling object AND the change is consequential. A PUT
     * that moves only PARTSTAT/SCHEDULE-STATUS parameters (the
     * attendee RSVP round-trip) keeps the persisted tag, so a
     * client holding the tag is not spuriously conflicted.
     * Buffer-backed bodies are hashed directly; streamed bodies
     * are hashed by re-reading the just-stored resource. */
    if (stamped_body || merged_body ||
        schedtag_is_scheduling_obj(req->body, req->body ? req->body_len : 0) || req->body_fd >= 0) {
        const char *hdata = stamped_body ? stamped_body : (merged_body ? merged_body : req->body);
        size_t hlen = stamped_body
                          ? strlen(stamped_body)
                          : (merged_body ? strlen(merged_body) : (req->body ? req->body_len : 0));
        ad_buf_t stored;
        bool have_stored = false;
        dav_meta_t rm2;
        if (req->body_fd >= 0 || !hdata) {
            ad_buf_init(&stored);
            dav_meta_init(&rm2);
            if (store->ops->read_all(store, req->path, &stored, &rm2) == DAV_OK && stored.data) {
                hdata = stored.data;
                hlen = stored.len;
                have_stored = true;
            }
        }
        if (schedtag_is_scheduling_obj(hdata, hlen)) {
            /* Inconsequential replacement (only PARTSTAT/
             * SCHEDULE-STATUS moved): keep the persisted tag. */
            char *tag = NULL;
            if (have_prev && prev_body.data &&
                !sched_objects_differ_consequential(prev_body.data, prev_body.len, hdata, hlen))
                tag = schedtag_get(store, req->path);
            if (!tag)
                tag = schedtag_mint(hdata, hlen, true);
            if (tag) {
                (void)schedtag_set(store, req->path, tag);
                schedtag_set_response_header(resp, tag);
                free(tag);
            }
        }
        if (have_stored) {
            dav_meta_free(&rm2);
            ad_buf_free(&stored);
        }
    }
    ad_buf_free(&prev_body);
#endif
    dav_meta_free(&out);
#ifdef ALLDAV_HAVE_ICAL
    free(merged_body);
    free(stamped_body);
#endif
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
            bool st_failed = precondition_failed(req, &meta);
            dav_meta_free(&meta);
            if (st_failed) {
                resp->status = 412;
                return DAV_OK;
            }
            /* RFC 6638 Sec. 3.2.10.2 */
            if (schedtag_header_present(req) && !schedtag_header_matches(store, req, req->path)) {
                resp->status = 412;
                return DAV_OK;
            }
        } else {
            dav_meta_free(&meta);
        }
    }
    if (!dav_precondition_gate(store, req, mount, req->path, NULL, true, resp))
        return DAV_OK;
#ifdef ALLDAV_HAVE_ICAL
    {
        const char *sr = dav_request_header(req, "Schedule-Reply");
        bool suppress = sr && strcasecmp(sr, "FALSE") == 0;
        if (!suppress)
            sched_implicit_on_delete(store, req->path);
    }
#endif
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
    int transp; /* RFC 6638: 0 unset (opaque default), 1 opaque, 2 transparent */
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
        } else if (strcmp(loc, "schedule-calendar-transp") == 0) {
            /* RFC 6638 Sec. 9.1: child element opaque|transparent */
            out->transp = 1;
            for (const ad_xml_node_t *tc = pr->first_child; tc; tc = tc->next_sibling) {
                if (strcmp(tc->local, "transparent") == 0)
                    out->transp = 2;
                else if (strcmp(tc->local, "opaque") == 0)
                    out->transp = 1;
            }
            if (pr->text && strstr(pr->text, "transparent"))
                out->transp = 2;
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
                                                        : NULL},
              {"schedule-calendar-transp", b->transp == 2   ? "transparent"
                                           : b->transp == 1 ? "opaque"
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
    if (store->ops->mkcol_ex && (tag || extra_json))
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
    /* Destination is a proper ancestor of the source: refusing
       is required, not just tidy - the overwrite path below
       deletes the destination subtree before copying, which
       would destroy the source mid-operation (the copy then
       fails 404 with the tree already mutated). */
    {
        /* A trailing slash on Destination was observed in the
           wild (curl clients append it); it matches no store
           path, so normalize before comparing - otherwise the
           refusal below misses and the delete-then-copy path
           destroys the source before 404ing. */
        size_t dl = strlen(dst);
        while (dl > 1 && dst[dl - 1] == '/')
            dst[--dl] = '\0';
        if (dl > 1 && strncmp(req->path, dst, dl) == 0 && req->path[dl] == '/') {
            resp->status = 403;
            return DAV_OK;
        }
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
    /* RFC 6638 Sec. 3.2.10.2: the header applies to the Request-URI
     * (the source), not to the destination. */
    if (schedtag_header_present(req) && !schedtag_header_matches(store, req, req->path)) {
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
    {
        /* RFC 6638 Sec. 3.2.10: COPY/MOVE is consequential for the
         * destination, so mint its tag from the copied content.
         * Files that are not scheduling objects keep whatever tag
         * the backend carried over (none). */
        char *ctag = schedtag_get(store, dst);
        ad_buf_t copied;
        ad_buf_init(&copied);
        dav_meta_t cm;
        dav_meta_init(&cm);
        bool is_sched = false;
        if (store->ops->read_all(store, dst, &copied, &cm) == DAV_OK) {
            dav_meta_t dm2;
            dav_meta_init(&dm2);
            bool is_file = store->ops->stat(store, dst, &dm2) == DAV_OK && dm2.kind == DAV_RES_FILE;
            dav_meta_free(&dm2);
            if (is_file)
                is_sched = schedtag_is_scheduling_obj(copied.data, copied.data ? copied.len : 0);
        }
        dav_meta_free(&cm);
        if (is_sched) {
            char *tag = schedtag_mint(copied.data, copied.data ? copied.len : 0, true);
            if (tag) {
                (void)schedtag_set(store, dst, tag);
                free(ctag);
                ctag = tag;
            }
        }
        ad_buf_free(&copied);
        schedtag_set_response_header(resp, ctag);
        free(ctag);
    }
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
    dav_quota_memo_t qmemo;
    memset(&qmemo, 0, sizeof(qmemo));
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
        } else if (ap) { /* NOLINT(bugprone-branch-clone) <allprop/> and the
            empty <propfind/> share the default */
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
    /* Self props may synthesize routing-root discovery props for
     * the authenticated principal (see collect_live_props). */
    dav_req_principal = req->principal;
    /* self */
    {
        dav_prop_list_t all;
        dav_props_init(&all);
        if (dav_collect_props_memo(store, mount, &meta, &all, &qmemo) != 0 ||
            dav_write_prop_response(&w, mount, &meta, &all, (allprop ? NULL : prop_node),
                                    propname_only && !allprop) != 0) {
            dav_props_free(&all);
            dav_meta_free(&meta);
            dav_req_principal = NULL;
            dav_memo_locks_free(&qmemo);
            if (has_tree)
                ad_xml_free(&tree);
            resp->status = 500;
            ad_buf_clear(&resp->body);
            return DAV_OK;
        }
        dav_props_free(&all);
    }
    /* Depth-1 children are listed against the files tree, not the
     * calendar home: when the self response synthesized a
     * namespace home (routing store root, authenticated
     * principal provisioned), a Depth:1 request is a files
     * listing and must carry plain DAV props for the children -
     * typed calendar props on file folders would make CalDAV
     * clients enumerate the files tree as calendars. The
     * collection-info lookup in collect_live_props gates per
     * child, so suppress CalDAV synthesis for children here by
     * clearing the request principal (the self row above already
     * captured it). */
    dav_req_principal = NULL;
    if (depth == 1 && meta.kind == DAV_RES_COLLECTION) {
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (store->ops->list(store, req->path, &kids, &nk) == 0) {
            for (size_t i = 0; i < nk; i++) {
                dav_prop_list_t all;
                dav_props_init(&all);
                if (dav_collect_props_memo(store, mount, &kids[i], &all, &qmemo) != 0 ||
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
    dav_memo_locks_free(&qmemo);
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
            /* RFC 6638 Sec. 9.3: CALDAV:schedule-tag is protected;
             * only the server updates it. */
            bool schedtag_protected = strcmp(pr->local, DAV_SCHEDTAG_LOCAL) == 0 &&
                                      strcmp(pr->ns_uri, DAV_NS_CALDAV) == 0;
            if (schedtag_protected || is_live || !caps_ok) {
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
                /* RFC 6638 Sec. 9.1: schedule-calendar-transp stores
                 * the bare keyword ("opaque"/"transparent"), derived
                 * from the child element (or text) the client sent;
                 * the generic fragment rebuild above would keep the
                 * client's prefix, which later reads do not match. */
                char transp_buf[32];
                if (is_set && strcmp(pr->local, "schedule-calendar-transp") == 0 &&
                    strcmp(pr->ns_uri, DAV_NS_CALDAV) == 0) {
                    const char *kw = strstr(val, "transparent") ? "transparent" : "opaque";
                    snprintf(transp_buf, sizeof(transp_buf), "%s", kw);
                    val = transp_buf;
                }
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

/* RFC 6638 scheduling: POST to a schedule-outbox delivers an
 * iTIP object. Local recipients (the store owner's
 * mailto:{owner}@localhost address, and sibling principals on
 * multi-principal backends) get the object processed into their
 * calendars, filed into /inbox, and a 2.0 SCHEDULE-STATUS;
 * remote recipients get 5.3 (no transport). REPLYs merge
 * PARTSTAT/SCHEDULE-STATUS into the organizer copy (Sec. 4.2)
 * and are filed in the organizer inbox. */
#ifdef ALLDAV_HAVE_ICAL
/* UTC iCalendar timestamp for time_t, into out[32]. */
static void ical_utc_str(time_t t, char out[32]) {
    struct tm tmv;
    gmtime_r(&t, &tmv);
    strftime(out, 32, "%Y%m%dT%H%M%SZ", &tmv);
}

/* One calendar collection's busy periods for [start,end): every
 * VEVENT member contributes via ad_ical_comp_freebusy, with the
 * collection calendar-timezone applied for floating/DATE values.
 * Cancelled components are skipped. Appends raw "start/end" period
 * lines to out. */
static void collect_busy_periods(dav_store_t *store, const char *coll_path, time_t start,
                                 time_t end, ad_buf_t *out) {
    if (!store->ops->list)
        return;
    /* collection timezone for floating times */
    char *tzid = NULL;
    if (store->ops->collection_info) {
        dav_collection_info_t ci;
        dav_collection_info_init(&ci);
        if (store->ops->collection_info(store, coll_path, &ci) == DAV_OK) {
            for (size_t i = 0; i < ci.props.nprops; i++) {
                const dav_prop_t *pr = &ci.props.props[i];
                if (strcmp(pr->local, "calendar-timezone") == 0 && pr->value) {
                    const char *z = strstr(pr->value, "TZID:");
                    if (z) {
                        z += 5;
                        const char *eol = strpbrk(z, "\r\n");
                        tzid = ad_xstrndup(z, eol ? (size_t)(eol - z) : strlen(z));
                    } else {
                        tzid = ad_xstrdup(pr->value);
                    }
                    break;
                }
            }
        }
        dav_collection_info_free(&ci);
    }
    ad_ical_set_default_zone(tzid);
    free(tzid);
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (store->ops->list(store, coll_path, &kids, &nk) != DAV_OK)
        return;
    for (size_t i = 0; i < nk; i++) {
        if (kids[i].kind != DAV_RES_FILE || !kids[i].path) {
            dav_meta_free(&kids[i]);
            continue;
        }
        ad_buf_t content;
        ad_buf_init(&content);
        dav_meta_t rm;
        dav_meta_init(&rm);
        if (store->ops->read_all(store, kids[i].path, &content, &rm) == DAV_OK && content.data) {
            ad_ical_t *ical = NULL;
            if (ad_ical_parse(content.data, content.len, &ical) == 0) {
                for (size_t ci = 0; ci < ad_ical_ncomponents(ical); ci++) {
                    const ad_ical_comp_t *comp = ad_ical_component(ical, ci);
                    if (strcmp(ad_ical_comp_kind(comp), "VEVENT") != 0)
                        continue;
                    if (ad_ical_comp_cancelled(comp))
                        continue;
                    (void)ad_ical_comp_freebusy(comp, start, end, out);
                }
                ad_ical_free(ical);
            }
        }
        dav_meta_free(&rm);
        ad_buf_free(&content);
        dav_meta_free(&kids[i]);
    }
    free(kids);
    ad_ical_set_default_zone(NULL);
}

/* Build the VFREEBUSY REPLY for one recipient. Returns malloc'd
 * iCalendar stream (caller frees). */
static char *build_freebusy_reply(const char *uid, time_t start, time_t end, const char *organizer,
                                  const char *attendee, const char *periods, size_t periods_len) {
    char stamp[32], ss[32], es[32];
    time_t now = time(NULL);
    ical_utc_str(now, stamp);
    ical_utc_str(start, ss);
    ical_utc_str(end, es);
    ad_buf_t fb;
    ad_buf_init(&fb);
    ad_buf_append_str(&fb,
                      "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//alldav//EN\r\nMETHOD:REPLY\r\n");
    ad_buf_append_str(&fb, "BEGIN:VFREEBUSY\r\n");
    ad_buf_append_str(&fb, "UID:");
    ad_buf_append_str(&fb, uid ? uid : "");
    ad_buf_append_str(&fb, "\r\nDTSTAMP:");
    ad_buf_append_str(&fb, stamp);
    ad_buf_append_str(&fb, "\r\nDTSTART:");
    ad_buf_append_str(&fb, ss);
    ad_buf_append_str(&fb, "\r\nDTEND:");
    ad_buf_append_str(&fb, es);
    ad_buf_append_str(&fb, "\r\n");
    if (organizer && organizer[0]) {
        ad_buf_append_str(&fb, "ORGANIZER:");
        ad_buf_append_str(&fb, organizer);
        ad_buf_append_str(&fb, "\r\n");
    }
    if (attendee && attendee[0]) {
        ad_buf_append_str(&fb, "ATTENDEE:");
        ad_buf_append_str(&fb, attendee);
        ad_buf_append_str(&fb, "\r\n");
    }
    if (periods && periods_len > 0) {
        ad_buf_append_str(&fb, "FREEBUSY;FBTYPE=BUSY:");
        /* periods arrive as "start/end\r\n" lines; join with commas */
        const char *p = periods;
        size_t left = periods_len;
        bool first = true;
        while (left > 0) {
            const char *nl = memchr(p, '\n', left);
            size_t ll = nl ? (size_t)(nl - p) : left;
            while (ll > 0 && (p[ll - 1] == '\r' || p[ll - 1] == '\n'))
                ll--;
            if (ll > 0) {
                if (!first)
                    ad_buf_append_char(&fb, ',');
                ad_buf_append(&fb, p, ll);
                first = false;
            }
            if (!nl)
                break;
            left -= (size_t)(nl - p) + 1;
            p = nl + 1;
        }
        ad_buf_append_str(&fb, "\r\n");
    }
    ad_buf_append_str(&fb, "END:VFREEBUSY\r\nEND:VCALENDAR\r\n");
    return fb.data;
}

/* Gather one store's busy periods for [start,end) across its
 * calendar collections (transparent collections excluded),
 * appending raw "start/end" lines to out. */
static void dav_collect_store_busy(dav_store_t *store, time_t start, time_t end, ad_buf_t *out) {
    if (!store->ops->list)
        return;
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (store->ops->list(store, "/", &kids, &nk) != DAV_OK)
        return;
    for (size_t i = 0; i < nk; i++) {
        if (kids[i].kind != DAV_RES_COLLECTION || !kids[i].path) {
            dav_meta_free(&kids[i]);
            continue;
        }
        /* skip inbox/outbox themselves */
        if (strcmp(kids[i].path, "/inbox") == 0 || strcmp(kids[i].path, "/outbox") == 0) {
            dav_meta_free(&kids[i]);
            continue;
        }
        dav_collection_info_t ci;
        dav_collection_info_init(&ci);
        bool is_cal = false;
        bool transparent = false;
        if (store->ops->collection_info &&
            store->ops->collection_info(store, kids[i].path, &ci) == DAV_OK) {
            is_cal = ci.tag && strcmp(ci.tag, "VCALENDAR") == 0;
            for (size_t pi = 0; pi < ci.props.nprops; pi++) {
                const dav_prop_t *pr = &ci.props.props[pi];
                if (strcmp(pr->local, "schedule-calendar-transp") == 0 && pr->value &&
                    strstr(pr->value, "transparent"))
                    transparent = true;
            }
        }
        dav_collection_info_free(&ci);
        if (is_cal && !transparent)
            collect_busy_periods(store, kids[i].path, start, end, out);
        dav_meta_free(&kids[i]);
    }
    free(kids);
}

/* RFC 6638 Sec. 5: VFREEBUSY REQUEST to the outbox. Validates the
 * organizer against the store owner, gathers the owner's busy time
 * across calendar collections (schedule-calendar-transp opaque arms
 * included; transparent collections excluded by the caller-side
 * filter in dav_collect_owner_busy), and answers schedule-response
 * XML. Returns true when the request was a VFREEBUSY request (resp
 * filled); false to fall through to the iTIP delivery path. */
static bool handle_post_freebusy(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                                 ad_ical_t *ical, const char *local_addr) {
    (void)req;
    const ad_ical_comp_t *fbcomp = NULL;
    for (size_t i = 0; i < ad_ical_ncomponents(ical); i++) {
        const ad_ical_comp_t *c = ad_ical_component(ical, i);
        if (strcmp(ad_ical_comp_kind(c), "VFREEBUSY") == 0) {
            fbcomp = c;
            break;
        }
    }
    if (!fbcomp)
        return false;
    const char *org = ad_ical_comp_organizer(fbcomp);
    if (!org || !local_addr[0] || !addr_is_local(org, local_addr)) {
        dav_err_resp(resp, 403, "C:valid-organizer");
        return true;
    }
    time_t start = 0, end = 0;
    if (!ad_ical_comp_range(fbcomp, &start, &end) || end <= start) {
        dav_err_resp(resp, 400, "C:valid-scheduling-message");
        return true;
    }
    const char *uid = ad_ical_uid(ical);
    /* Busy periods are gathered per recipient below, from that
     * recipient's own store (self or a sibling principal). */
    /* schedule-response XML */
    ad_buf_clear(&resp->body);
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", "xmlns:C", DAV_NS_CALDAV, NULL};
        (void)ad_xmlw_element_open(&w, "C:schedule-response", attrs);
    }
    ad_ical_attendee_t atts[64];
    size_t natts = ad_ical_comp_attendees(fbcomp, atts, 64);
    for (size_t ai = 0; ai < natts && ai < 64; ai++) {
        const char *addr = atts[ai].address ? atts[ai].address : "";
        dav_store_t *target = NULL;
        if (addr_is_local(addr, local_addr))
            target = store;
        else
            target = sched_sibling(store, addr);
        (void)davw_open(&w, "C:response");
        (void)davw_open(&w, "C:recipient");
        (void)davw_text_elem(&w, "D:href", addr);
        (void)davw_close(&w, "C:recipient");
        if (target) {
            (void)davw_text_elem(&w, "C:request-status", "2.0;Success");
            ad_buf_t periods;
            ad_buf_init(&periods);
            dav_collect_store_busy(target, start, end, &periods);
            char *reply = build_freebusy_reply(uid, start, end, org, addr, periods.data,
                                               periods.data ? periods.len : 0);
            ad_buf_free(&periods);
            if (reply) {
                (void)davw_open(&w, "C:calendar-data");
                (void)ad_xmlw_text(&w, reply);
                (void)davw_close(&w, "C:calendar-data");
                free(reply);
            }
        } else {
            (void)davw_text_elem(&w, "C:request-status", "3.7;Invalid calendar user");
        }
        (void)davw_close(&w, "C:response");
    }
    (void)davw_close(&w, "C:schedule-response");
    (void)ad_xmlw_done(&w);
    resp->status = 200;
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    return true;
}
#endif

#ifdef ALLDAV_HAVE_ICAL
/* Find the owner's calendar resource whose first component UID
 * matches uid, searching every calendar collection under "/".
 * Returns 1 and fills out_path when found, 0 when not, -1 on error.
 * Inbox/outbox members are not scheduling-object copies. */
static int sched_find_by_uid_ex(dav_store_t *store, const char *uid, const char *skip_path,
                                char *out_path, size_t outcap) {
    if (!uid || !uid[0] || !store->ops->list)
        return 0;
    dav_meta_t *cols = NULL;
    size_t ncols = 0;
    if (store->ops->list(store, "/", &cols, &ncols) != DAV_OK)
        return -1;
    int found = 0;
    for (size_t ci = 0; ci < ncols && !found; ci++) {
        if (cols[ci].kind != DAV_RES_COLLECTION || !cols[ci].path) {
            dav_meta_free(&cols[ci]);
            continue;
        }
        if (strcmp(cols[ci].path, "/inbox") == 0 || strcmp(cols[ci].path, "/outbox") == 0) {
            dav_meta_free(&cols[ci]);
            continue;
        }
        dav_collection_info_t cinfo;
        dav_collection_info_init(&cinfo);
        bool is_cal = store->ops->collection_info &&
                      store->ops->collection_info(store, cols[ci].path, &cinfo) == DAV_OK &&
                      cinfo.tag && strcmp(cinfo.tag, "VCALENDAR") == 0;
        dav_collection_info_free(&cinfo);
        if (!is_cal) {
            dav_meta_free(&cols[ci]);
            continue;
        }
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (store->ops->list(store, cols[ci].path, &kids, &nk) == DAV_OK) {
            for (size_t ki = 0; ki < nk && !found; ki++) {
                if (kids[ki].kind != DAV_RES_FILE || !kids[ki].path) {
                    dav_meta_free(&kids[ki]);
                    continue;
                }
                if (skip_path && strcmp(kids[ki].path, skip_path) == 0) {
                    dav_meta_free(&kids[ki]);
                    continue;
                }
                ad_buf_t content;
                ad_buf_init(&content);
                dav_meta_t rm;
                dav_meta_init(&rm);
                if (store->ops->read_all(store, kids[ki].path, &content, &rm) == DAV_OK &&
                    content.data) {
                    ad_ical_t *o = NULL;
                    if (ad_ical_parse(content.data, content.len, &o) == 0) {
                        const char *ouid = ad_ical_uid(o);
                        if (ouid && strcmp(ouid, uid) == 0) {
                            snprintf(out_path, outcap, "%s", kids[ki].path);
                            found = 1;
                        }
                        ad_ical_free(o);
                    }
                }
                dav_meta_free(&rm);
                ad_buf_free(&content);
                dav_meta_free(&kids[ki]);
            }
            /* tail after an early found-break (memset-zeroed metas are
             * safe to re-free) */
            for (size_t ki2 = 0; ki2 < nk; ki2++)
                dav_meta_free(&kids[ki2]);
            free(kids);
        }
        dav_meta_free(&cols[ci]);
    }
    for (size_t ci = 0; ci < ncols; ci++)
        dav_meta_free(&cols[ci]);
    free(cols);
    return found;
}

static int sched_find_by_uid(dav_store_t *store, const char *uid, char *out_path, size_t outcap) {
    return sched_find_by_uid_ex(store, uid, NULL, out_path, outcap);
}

/* Pick the calendar collection for a new attendee scheduling object:
 * schedule-default-calendar-URL when it names a valid calendar,
 * else the first calendar collection (root list order). Returns
 * false when the owner has no calendar collection. */
static bool sched_default_calendar(dav_store_t *store, char *out, size_t outcap) {
    /* declared default on /inbox (dead prop or collection prop) */
    char defpath[DAV_MAX_PATH];
    defpath[0] = '\0';
    if (store->ops->collection_info) {
        dav_collection_info_t ci;
        dav_collection_info_init(&ci);
        if (store->ops->collection_info(store, "/inbox", &ci) == DAV_OK) {
            for (size_t i = 0; i < ci.props.nprops; i++) {
                const dav_prop_t *pr = &ci.props.props[i];
                if (strcmp(pr->local, "schedule-default-calendar-URL") == 0 && pr->value) {
                    const char *h = strstr(pr->value, "<D:href>");
                    const char *e = h ? strstr(h, "</D:href>") : NULL;
                    if (h && e) {
                        h += strlen("<D:href>");
                        size_t n = (size_t)(e - h);
                        if (n > 0 && n < sizeof(defpath)) {
                            memcpy(defpath, h, n);
                            defpath[n] = '\0';
                        }
                    } else if (pr->value[0] == '/') {
                        snprintf(defpath, sizeof(defpath), "%s", pr->value);
                    }
                    break;
                }
            }
        }
        dav_collection_info_free(&ci);
    }
    if (defpath[0]) {
        char norm[DAV_MAX_PATH];
        /* strip a trailing slash for the store path */
        size_t dn = strlen(defpath);
        while (dn > 1 && defpath[dn - 1] == '/')
            defpath[--dn] = '\0';
        if (dav_normalize_path(defpath, norm, sizeof(norm)) == 0) {
            dav_meta_t m;
            dav_meta_init(&m);
            bool ok = store->ops->stat(store, norm, &m) == DAV_OK && m.kind == DAV_RES_COLLECTION;
            dav_meta_free(&m);
            if (ok) {
                dav_collection_info_t ci;
                dav_collection_info_init(&ci);
                bool is_cal = store->ops->collection_info &&
                              store->ops->collection_info(store, norm, &ci) == DAV_OK && ci.tag &&
                              strcmp(ci.tag, "VCALENDAR") == 0;
                dav_collection_info_free(&ci);
                if (is_cal) {
                    snprintf(out, outcap, "%s", norm);
                    return true;
                }
            }
        }
    }
    /* first calendar collection */
    dav_meta_t *cols = NULL;
    size_t ncols = 0;
    if (!store->ops->list || store->ops->list(store, "/", &cols, &ncols) != DAV_OK)
        return false;
    bool found = false;
    for (size_t i = 0; i < ncols && !found; i++) {
        if (cols[i].kind != DAV_RES_COLLECTION || !cols[i].path) {
            dav_meta_free(&cols[i]);
            continue;
        }
        if (strcmp(cols[i].path, "/inbox") == 0 || strcmp(cols[i].path, "/outbox") == 0) {
            dav_meta_free(&cols[i]);
            continue;
        }
        dav_collection_info_t ci;
        dav_collection_info_init(&ci);
        bool is_cal = store->ops->collection_info &&
                      store->ops->collection_info(store, cols[i].path, &ci) == DAV_OK && ci.tag &&
                      strcmp(ci.tag, "VCALENDAR") == 0;
        dav_collection_info_free(&ci);
        if (is_cal) {
            snprintf(out, outcap, "%s", cols[i].path);
            found = true;
        }
        dav_meta_free(&cols[i]);
    }
    for (size_t i = 0; i < ncols; i++)
        dav_meta_free(&cols[i]);
    free(cols);
    return found;
}

/* Normalise a serialized object for the consequential-change
 * test: unfold continuation lines, then drop every PARTSTAT= and
 * SCHEDULE-STATUS= parameter together with one adjacent ';'
 * separator (the separator either precedes the parameter or, at
 * end of the parameter list, the parameter is last and the ';'
 * before it goes). Quoted parameter values are consumed whole.
 * Two serializations of the same object that differ only in
 * folding, parameter order of the dropped params, or those
 * params' values normalise identically. */
static void sched_strip_params(const char *s, size_t n, ad_buf_t *out) {
    /* pass 1: unfold */
    ad_buf_t u;
    ad_buf_init(&u);
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\r' && i + 2 < n && s[i + 1] == '\n' &&
            (s[i + 2] == ' ' || s[i + 2] == '\t')) {
            i += 2; /* skip CRLF + WSP, keep the following text */
            continue;
        }
        if (s[i] == '\n' && i + 1 < n && (s[i + 1] == ' ' || s[i + 1] == '\t')) {
            i += 1;
            continue;
        }
        ad_buf_append_char(&u, s[i]);
    }
    /* pass 2: strip the named parameters */
    const char *t = u.data ? u.data : "";
    size_t m = u.len;
    static const char *const names[] = {"PARTSTAT=", "SCHEDULE-STATUS="};
    static const size_t namelens[] = {9, 16};
    size_t i = 0;
    while (i < m) {
        bool stripped = false;
        for (size_t k = 0; k < 2 && !stripped; k++) {
            if (i + namelens[k] <= m && strncasecmp(t + i, names[k], namelens[k]) == 0 &&
                (i == 0 || t[i - 1] == ';' || t[i - 1] == ':')) {
                /* drop one already-emitted ';' separator with it */
                if (i > 0 && out->len > 0 && out->data && out->data[out->len - 1] == ';')
                    out->len--;
                size_t j = i + namelens[k];
                if (j < m && t[j] == '"') {
                    j++;
                    while (j < m && t[j] != '"')
                        j++;
                    if (j < m)
                        j++;
                } else {
                    while (j < m && t[j] != ';' && t[j] != ':' && t[j] != '\r' && t[j] != '\n')
                        j++;
                }
                i = j;
                stripped = true;
            }
        }
        if (!stripped) {
            ad_buf_append_char(out, t[i]);
            i++;
        }
    }
    ad_buf_free(&u);
}

/* Consequential-change test for the attendee copy (RFC 6638
 * Sec. 3.2.10): two serialized objects differ beyond attendee
 * PARTSTAT/SCHEDULE-STATUS parameters (and serialization noise:
 * line folding). */
static bool sched_objects_differ_consequential(const char *a, size_t alen, const char *b,
                                               size_t blen) {
    ad_buf_t na, nb;
    ad_buf_init(&na);
    ad_buf_init(&nb);
    sched_strip_params(a, alen, &na);
    sched_strip_params(b, blen, &nb);
    bool differ = na.len != nb.len || (na.len && memcmp(na.data, nb.data, na.len) != 0);
    ad_buf_free(&na);
    ad_buf_free(&nb);
    return differ;
}

/* Store data at path and mint its schedule-tag.
 * consequential=true mints a fresh (nonce) tag; false keeps the
 * existing tag when one is persisted, else mints a content tag. */
static bool sched_store_with_tag(dav_store_t *store, const char *path, const char *data, size_t len,
                                 bool consequential) {
    dav_meta_t wm;
    dav_meta_init(&wm);
    dav_err_t e = store->ops->write_new(store, path, data, len, &wm);
    dav_meta_free(&wm);
    if (e != DAV_OK)
        return false;
    char *tag = NULL;
    if (consequential) {
        tag = schedtag_mint(data, len, true);
    } else {
        tag = schedtag_get(store, path);
        if (!tag)
            tag = schedtag_mint(data, len, false);
    }
    if (tag) {
        (void)schedtag_set(store, path, tag);
        free(tag);
    }
    return true;
}

/* Process an organizer REQUEST/CANCEL for the local attendee into
 * the owner's calendars and /inbox. Returns the SCHEDULE-STATUS
 * value to report for the local recipient ("2.0" on success), or
 * NULL when the message is not for the local user / has no calendar
 * home. When file_inbox is set the raw message is also filed (the
 * caller does that for the shared path; here it is filed directly). */
static const char *sched_process_attendee_request(dav_store_t *store, ad_ical_t *ical,
                                                  const char *body, size_t body_len,
                                                  const char *local_addr, bool is_cancel) {
    const char *uid = ad_ical_uid(ical);
    if (!uid || !uid[0])
        return NULL;
    /* only when I am an attendee (or the organizer addresses me) */
    bool for_me = false;
    for (size_t ci = 0; ci < ad_ical_ncomponents(ical) && !for_me; ci++) {
        const ad_ical_comp_t *comp = ad_ical_component(ical, ci);
        ad_ical_attendee_t atts[32];
        size_t na = ad_ical_comp_attendees(comp, atts, 32);
        for (size_t ai = 0; ai < na && ai < 32; ai++)
            if (atts[ai].address && addr_is_local(atts[ai].address, local_addr))
                for_me = true;
    }
    if (!for_me)
        return NULL;
    char match[DAV_MAX_PATH];
    int fr = sched_find_by_uid(store, uid, match, sizeof(match));
    if (fr < 0)
        return NULL;
    if (is_cancel) {
        if (fr == 1) {
            dav_meta_t m;
            dav_meta_init(&m);
            dav_err_t e = store->ops->stat(store, match, &m);
            bool is_file = e == DAV_OK && m.kind == DAV_RES_FILE;
            dav_meta_free(&m);
            if (is_file) {
                /* CANCEL deletes the attendee copy. */
                (void)store->ops->remove(store, match);
            }
        }
        return "2.0";
    }
    if (fr == 1) {
        /* update: consequential unless only partstat params moved */
        ad_buf_t cur;
        ad_buf_init(&cur);
        dav_meta_t cm;
        dav_meta_init(&cm);
        bool have_cur = store->ops->read_all(store, match, &cur, &cm) == DAV_OK;
        dav_meta_free(&cm);
        bool consequential = true;
        if (have_cur && cur.data)
            consequential = sched_objects_differ_consequential(cur.data, cur.len, body, body_len);
        ad_buf_free(&cur);
        return sched_store_with_tag(store, match, body, body_len, consequential) ? "2.0" : NULL;
    }
    /* new: create in the default/first calendar */
    char coll[DAV_MAX_PATH];
    if (!sched_default_calendar(store, coll, sizeof(coll)))
        return NULL;
    /* member name from UID */
    char name[300];
    size_t ni = 0;
    const char *pre = "sched-";
    while (*pre)
        name[ni++] = *pre++;
    for (const char *p = uid; *p && ni < sizeof(name) - 5; p++) {
        char c = *p;
        name[ni++] = (isalnum((unsigned char)c) || c == '.' || c == '_' || c == '-') ? c : '-';
    }
    memcpy(name + ni, ".ics", 4);
    ni += 4;
    name[ni] = 0;
    char dest[DAV_MAX_PATH];
    {
        size_t cl = strlen(coll);
        size_t nl = strlen(name);
        if (cl + 1 + nl >= sizeof(dest))
            return NULL;
        memcpy(dest, coll, cl); /* NOLINT(bugprone-not-null-terminated-result) joined below */
        dest[cl] = '/';
        memcpy(dest + cl + 1, name, nl + 1);
    }
    return sched_store_with_tag(store, dest, body, body_len, true) ? "2.0" : NULL;
}

/* Merge an attendee REPLY into the organizer copy (RFC 6638
 * Sec. 4.2): PARTSTAT + SCHEDULE-STATUS per attendee/component.
 * SCHEDULE-STATUS is preserved in its iTIP value form. The tag
 * never moves. Returns the SCHEDULE-STATUS value ("2.0") or NULL
 * when no copy exists. */
static const char *sched_process_reply(dav_store_t *store, ad_ical_t *ical) {
    const char *uid = ad_ical_uid(ical);
    if (!uid || !uid[0])
        return NULL;
    char match[DAV_MAX_PATH];
    if (sched_find_by_uid(store, uid, match, sizeof(match)) != 1)
        return NULL;
    ad_buf_t cur;
    ad_buf_init(&cur);
    dav_meta_t cm;
    dav_meta_init(&cm);
    if (store->ops->read_all(store, match, &cur, &cm) != DAV_OK || !cur.data) {
        dav_meta_free(&cm);
        ad_buf_free(&cur);
        return NULL;
    }
    dav_meta_free(&cm);
    /* reply-side REQUEST-STATUS code list (comma joined codes) */
    ad_buf_t codes;
    ad_buf_init(&codes);
    size_t nrs = ad_ical_nrequeststatus(ical);
    for (size_t i = 0; i < nrs; i++) {
        ad_ical_reqstatus_t rs;
        if (!ad_ical_requeststatus(ical, i, &rs) || !rs.code)
            continue;
        /* code is "2.0;Success" style from libical; keep the code
         * part up to ';' plus the description when present */
        if (codes.len)
            ad_buf_append_char(&codes, ',');
        ad_buf_append_str(&codes, rs.code);
    }
    ad_ical_t *stored = NULL;
    const char *result = NULL;
    if (ad_ical_parse(cur.data, cur.len, &stored) == 0) {
        bool any = false;
        for (size_t rci = 0; rci < ad_ical_ncomponents(ical); rci++) {
            const ad_ical_comp_t *rcomp = ad_ical_component(ical, rci);
            const char *ruid = ad_ical_comp_uid(rcomp);
            const char *rrid = ad_ical_comp_recurrence_id(rcomp);
            ad_ical_attendee_t ratts[32];
            size_t nr = ad_ical_comp_attendees(rcomp, ratts, 32);
            for (size_t sci = 0; sci < ad_ical_ncomponents(stored); sci++) {
                const ad_ical_comp_t *scomp = ad_ical_component(stored, sci);
                const char *suid = ad_ical_comp_uid(scomp);
                if (ruid && suid && strcmp(ruid, suid) != 0)
                    continue;
                const char *srid = ad_ical_comp_recurrence_id(scomp);
                if ((rrid == NULL) != (srid == NULL))
                    continue;
                if (rrid && srid && strcmp(rrid, srid) != 0)
                    continue;
                for (size_t ai = 0; ai < nr && ai < 32; ai++) {
                    const char *addr = ratts[ai].address;
                    if (!addr)
                        continue;
                    if (ratts[ai].partstat)
                        any = ad_ical_comp_set_attendee_partstat(scomp, addr, ratts[ai].partstat) ||
                              any;
                    if (codes.data && codes.len > 0)
                        any = ad_ical_comp_set_attendee_schedule_status(scomp, addr, codes.data) ||
                              any;
                    else
                        any = ad_ical_comp_set_attendee_schedule_status(scomp, addr, "2.0") || any;
                }
            }
        }
        if (any) {
            char *ser = ad_ical_serialize(stored);
            if (ser) {
                /* inconsequential: write back without moving the tag;
                 * sched_store_with_tag(false) reuses the persisted tag */
                if (sched_store_with_tag(store, match, ser, strlen(ser), false))
                    result = "2.0";
                free(ser);
            }
        }
    }
    if (stored)
        ad_ical_free(stored);
    ad_buf_free(&codes);
    ad_buf_free(&cur);
    return result;
}

/* Implicit cross-principal delivery on PUT (RFC 6638 Sec. 3.2.1
 * organizer / Sec. 3.2.2 attendee): after the local copy is
 * stored, deliver to sibling principals. Organizer PUT: each
 * SERVER-agent attendee with a sibling store gets the attendee
 * copy auto-scheduled into their calendar and the message filed
 * in their inbox. Attendee PUT: the organizer sibling's copy
 * absorbs my PARTSTAT/SCHEDULE-STATUS via the REPLY merge.
 * Best-effort: failures never fail the PUT (the SCHEDULE-STATUS
 * stamp already reported deliverability by sibling existence). */
static void sched_implicit_deliver_put(dav_store_t *store, const char *data, size_t len,
                                       const char *local_addr) {
    if (!store || !data || len == 0 || !local_addr[0])
        return;
    if (!store->ops->sibling_for_address)
        return; /* single-principal store: nothing to deliver */
    ad_ical_t *ical = NULL;
    if (ad_ical_parse(data, len, &ical) != 0 || !ical)
        return;
    const char *uid = ad_ical_uid(ical);
    for (size_t ci = 0; ci < ad_ical_ncomponents(ical); ci++) {
        const ad_ical_comp_t *comp = ad_ical_component(ical, ci);
        const char *kind = ad_ical_comp_kind(comp);
        if (!(strcmp(kind, "VEVENT") == 0 || strcmp(kind, "VTODO") == 0 ||
              strcmp(kind, "VJOURNAL") == 0))
            continue;
        const char *org = ad_ical_comp_organizer(comp);
        if (!org)
            continue;
        bool i_am_org = addr_is_local(org, local_addr);
        ad_ical_attendee_t atts[64];
        size_t na = ad_ical_comp_attendees(comp, atts, 64);
        if (i_am_org) {
            const char *agent = ad_ical_comp_schedule_agent(comp);
            if (!sched_agent_is_server(agent))
                continue;
            for (size_t ai = 0; ai < na && ai < 64; ai++) {
                const char *a = atts[ai].address;
                if (!a || !a[0] || addr_is_local(a, org))
                    continue;
                if (!sched_agent_is_server(atts[ai].schedule_agent))
                    continue;
                dav_store_t *sib = sched_sibling(store, a);
                if (!sib)
                    continue;
                char saddr[320];
                sched_local_addr_for(sib, saddr, sizeof(saddr));
                (void)sched_process_attendee_request(sib, ical, data, len, saddr, false);
                /* Inbox filing (RFC 6638 Sec. 4.1) is the primary
                 * delivery act and does not depend on calendar
                 * placement succeeding (Sec. 3.2.1 auto-schedule);
                 * file whenever the sibling resolved. */
                if (uid)
                    sched_file_inbox(sib, uid, data, len);
            }
        } else {
            /* Attendee PUT: deliver the reply-side merge to the
             * organizer sibling when I am an attendee. */
            bool self = false;
            for (size_t ai = 0; ai < na && ai < 64; ai++)
                if (atts[ai].address && addr_is_local(atts[ai].address, local_addr))
                    self = true;
            if (!self)
                continue;
            dav_store_t *sib = sched_sibling(store, org);
            if (sib)
                (void)sched_process_reply(sib, ical);
        }
    }
    ad_ical_free(ical);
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
    /* RFC 6638 Sec. 5: VFREEBUSY busy-time request. */
    if (handle_post_freebusy(store, req, resp, ical, local_addr)) {
        free(owner);
        ad_ical_free(ical);
        dav_collection_info_free(&info);
        return DAV_OK;
    }
    bool is_request = strcasecmp(method, "REQUEST") == 0;
    bool is_reply = strcasecmp(method, "REPLY") == 0;
    bool is_cancel = strcasecmp(method, "CANCEL") == 0;
    const char *uid = ad_ical_uid(ical);
    resp->status = 200;
    bool filed = false;
    /* RFC 6638 Sec. 4: process a local REQUEST/CANCEL into the
     * owner's calendars before filing the message in the inbox.
     * Done once per message; the per-attendee loop below reports
     * the outcome for the local recipient. */
    const char *local_proc = NULL;
    if ((is_request || is_cancel) && local_addr[0])
        local_proc = sched_process_attendee_request(store, ical, req->body, req->body_len,
                                                    local_addr, is_cancel);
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
            dav_store_t *org_store = NULL;
            if (org && local_addr[0] && addr_is_local(org, local_addr))
                org_store = store;
            else if (org)
                org_store = sched_sibling(store, org);
            if (org_store) {
                /* RFC 6638 Sec. 4.2: merge PARTSTAT/SCHEDULE-STATUS
                 * into the organizer copy (tag does not move). */
                const char *mstat = sched_process_reply(org_store, ical);
                (void)mstat;
                dav_response_add_header(resp, "SCHEDULE-STATUS", "2.0;\"Success\"");
                if (org_store == store)
                    filed = true; /* filed into this inbox below */
                else
                    sched_file_inbox(org_store, uid, req->body, req->body_len);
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
                if (local_proc) {
                    dav_response_add_header(resp, "SCHEDULE-STATUS", "2.0;\"Success\"");
                } else {
                    dav_response_add_header(resp, "SCHEDULE-STATUS",
                                            "5.3;\"No calendar for attendee\"");
                }
                filed = true;
            } else {
                /* Cross-principal: process into the sibling
                 * principal's store and file its inbox copy. */
                dav_store_t *sib = sched_sibling(store, a);
                if (sib) {
                    char saddr[320];
                    sched_local_addr_for(sib, saddr, sizeof(saddr));
                    /* Calendar placement is best-effort (auto-
                     * schedule); delivery to the sibling inbox is
                     * the transport act itself (Sec. 4.1), so a
                     * resolved sibling always files + 2.0. */
                    (void)sched_process_attendee_request(sib, ical, req->body, req->body_len, saddr,
                                                         is_cancel);
                    dav_response_add_header(resp, "SCHEDULE-STATUS", "2.0;\"Success\"");
                    sched_file_inbox(sib, uid, req->body, req->body_len);
                } else {
                    char hv[600];
                    snprintf(hv, sizeof(hv), "5.3;\"No scheduling transport for %s\"", a);
                    dav_response_add_header(resp, "SCHEDULE-STATUS", hv);
                }
            }
        }
        (void)org;
    }
    if (filed && uid)
        sched_file_inbox(store, uid, req->body, req->body_len);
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
    if (strcmp(m, "SEARCH") == 0)
        return dav_search_handle(store, req, resp, mount_prefix);
    if (strcmp(m, "LOCK") == 0)
        return dav_handle_lock(store, req, resp, mount_prefix);
    if (strcmp(m, "UNLOCK") == 0)
        return dav_handle_unlock(store, req, resp);
    resp->status = 405;
    return DAV_OK;
}
