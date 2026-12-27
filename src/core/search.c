#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * DASL basicsearch (RFC 5323): scope + WHERE predicate + ORDER BY over a
 * subtree walk, reusing the REPORT prop machinery (collect once per
 * candidate, dav_write_prop_response for output). The <contains>
 * predicate matches against the per-store FTS5 content index
 * (search_index.c) when enabled; without a built index it simply
 * matches nothing. The Nextcloud files
 * entry point runs the same handler with nc_inject_props enabled so the
 * oc:/nc: property set is present for both matching and output; see
 * dav_search_handle_ex in internal.h. Result budget mirrors REPORT
 * (100000 collected rows); beyond that the walk stops collecting and
 * the buffered matches are sorted and truncated.
 *
 * Depth: the OUTPUT href set is always strict descendants of a scope.
 * Scope depth 0 therefore yields no rows, depth 1 the scope's direct
 * members, depth infinity (or absent) the whole subtree, matching the
 * RFC 5323 reading with the scope node itself never a row.
 */
#include "alldav/dav.h"
#include "alldav/nextcloud.h"
#include "alldav/util.h"
#include "internal.h"
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define SEARCH_MAX_OPS 100
#define SEARCH_MAX_ROWS 100000
#define SEARCH_MAX_SCOPES 64
#define SEARCH_MAX_ORDERS 16

/* ---------------- small helpers (peer copies of report.c) ---------------- */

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

static const char *trim_range(const char *s, size_t *len) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        n--;
    *len = n;
    return s;
}

/* Map a client href (absolute path or absolute URL, mount-prefixed) to a
 * store path. Mirrors href_to_store in report.c; when mount is
 * non-empty the href must carry it (scopes outside the mount are a
 * 400, never a walk of some other subtree). */
static int href_to_store(const char *mount, const char *href, char *out, size_t outcap) {
    const char *path = href;
    const char *scheme = strstr(href, "://");
    if (scheme) {
        const char *slash = strchr(scheme + 3, '/');
        if (!slash)
            return -1;
        path = slash;
    }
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
    if (ml > 0) {
        if (strncmp(tmp, mount, ml) != 0 || (tmp[ml] != '/' && tmp[ml] != '\0'))
            return -1;
        rel = tmp[ml] ? tmp + ml : "/";
    }
    return dav_normalize_path(rel, out, outcap);
}

/* ---------------- property definitions ----------------
 *
 * Type-aware comparison keyed by known property. A WHERE or ORDER BY
 * property outside this table is a 400 (upstream throws
 * InvalidArgumentException -> 400), as is a property element outside
 * the DAV/Nextcloud namespaces. The table also accepts the
 * select-only props the iOS media query names: they resolve against
 * the collected list like any other property, and until a backend
 * supplies them (EXIF metadata) they are simply undefined. */

typedef enum {
    SP_STRING = 0, /* byte-string compare, case-sensitive */
    SP_DATETIME,   /* epoch seconds; literal ATOM or bare epoch */
    SP_INT,        /* non-negative integer compare */
    SP_BOOL        /* literal 1/true/yes spellings */
} sp_type_t;

typedef struct {
    const char *ns;
    const char *local;
    sp_type_t type;
} sp_def_t;

static const sp_def_t sp_defs[] = {
    {DAV_NS, "displayname", SP_STRING},
    {DAV_NS, "getcontenttype", SP_STRING},
    {DAV_NS, "getcontentlength", SP_INT},
    {DAV_NS, "getetag", SP_STRING},
    {DAV_NS, "getlastmodified", SP_DATETIME},
    {DAV_NS, "creationdate", SP_DATETIME},
    {DAV_NS, "resourcetype", SP_STRING},
    {DAV_NS_NEXTCLOUD, "upload_time", SP_DATETIME},
    {DAV_NS_NEXTCLOUD, "favorite", SP_BOOL},
    {DAV_NS_NEXTCLOUD, "has-preview", SP_BOOL},
    {DAV_NS_NEXTCLOUD, "metadata-files-live-photo", SP_STRING},
    {DAV_NS_NEXTCLOUD, "metadata-photos-gps", SP_STRING},
    {DAV_NS_NEXTCLOUD, "metadata-photos-original_date_time", SP_DATETIME},
    {DAV_NS_OWNCLOUD, "id", SP_STRING},
    {DAV_NS_OWNCLOUD, "fileid", SP_INT},
    {DAV_NS_OWNCLOUD, "size", SP_INT},
    {DAV_NS_OWNCLOUD, "permissions", SP_STRING},
    {DAV_NS_OWNCLOUD, "etag", SP_STRING},
    {DAV_NS_OWNCLOUD, "favorite", SP_BOOL},
    {DAV_NS_OWNCLOUD, "internal-fileid", SP_INT},
    {DAV_NS_OWNCLOUD, "owner-id", SP_STRING},
    {DAV_NS_OWNCLOUD, "creationtime", SP_DATETIME},
};

static const sp_def_t *sp_def_for(const char *ns, const char *local) {
    for (size_t i = 0; i < sizeof(sp_defs) / sizeof(sp_defs[0]); i++)
        if (strcmp(sp_defs[i].ns, ns) == 0 && strcmp(sp_defs[i].local, local) == 0)
            return &sp_defs[i];
    return NULL;
}

/* Days-from-civil core shared by the two datetime parsers below. */
static int64_t sp_days_from_civil(int y, int mo, int d) {
    static const int mdays[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    long days = 0;
    for (int yy = 1970; yy < y; yy++)
        days += (yy % 4 == 0 && (yy % 100 != 0 || yy % 400 == 0)) ? 366 : 365;
    for (int yy = y; yy < 1970; yy++)
        days -= (yy % 4 == 0 && (yy % 100 != 0 || yy % 400 == 0)) ? 366 : 365;
    int leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 1 : 0;
    for (int mm = 1; mm < mo; mm++)
        days += mdays[mm] + (mm == 2 ? leap : 0);
    days += d - 1;
    return (int64_t)days;
}

/* Parse an ATOM ("yyyy-MM-ddTHH:mm:ss" plus zone) or bare epoch-seconds
 * literal into epoch seconds. Zones: "Z", "+HH:MM", "-HH:MM", and the
 * compact "+HHMM" form Nextcloud emits. */
static bool parse_datetime_literal(const char *s, int64_t *out) {
    if (!s || !*s)
        return false;
    size_t len;
    s = trim_range(s, &len);
    if (len == 0 || len >= 64)
        return false;
    char buf[64];
    memcpy(buf, s, len);
    buf[len] = '\0';
    {
        char *e = NULL;
        errno = 0;
        long long v = strtoll(buf, &e, 10);
        if (errno == 0 && e != buf && *e == '\0') {
            *out = (int64_t)v;
            return true;
        }
    }
    int y, mo, d, h, mi, se, n = 0;
    /* NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion) count checked below */
    if (sscanf(buf, "%4d-%2d-%2dT%2d:%2d:%2d%n", &y, &mo, &d, &h, &mi, &se, &n) != 6)
        return false;
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h < 0 || h > 23 || mi < 0 || mi > 59 || se < 0 ||
        se > 60)
        return false;
    const char *z = buf + n;
    long zoff = 0;
    if (z[0] == 'Z' || z[0] == 'z') {
        if (z[1] != '\0')
            return false;
    } else if (z[0] == '+' || z[0] == '-') {
        long sign = (z[0] == '-') ? -1 : 1;
        int zh = 0, zm = 0;
        bool zparsed = false;
        {
            char *e1 = NULL, *e2 = NULL;
            long v1, v2;
            v1 = strtol(z + 1, &e1, 10);
            if (e1 > z + 1 && v1 >= 0) {
                /* "+HH:MM" */
                if (*e1 == ':' && v1 <= 23) {
                    v2 = strtol(e1 + 1, &e2, 10);
                    if (e2 > e1 + 1 && *e2 == '\0' && v2 >= 0 && v2 <= 59) {
                        zh = (int)v1;
                        zm = (int)v2;
                        zparsed = true;
                    }
                } else if (strlen(z + 1) == 4 && *e1 == '\0') {
                    /* "+HHMM": strtol consumed all 4 digits
                     * (v1 is HHMM packed, e.g. 530 for +0530 - the
                     * HH <= 23 check happens after the split) */
                    v2 = v1 % 100;
                    if (v1 / 100 <= 23 && v2 >= 0 && v2 <= 59) {
                        zh = (int)(v1 / 100);
                        zm = (int)v2;
                        zparsed = true;
                    }
                }
            }
        }
        if (!zparsed)
            return false;
        if (zh < 0 || zh > 23 || zm < 0 || zm > 59)
            return false;
        zoff = sign * (zh * 3600L + zm * 60L);
    } else {
        return false;
    }
    *out = sp_days_from_civil(y, mo, d) * 86400LL + (long long)h * 3600 + (long long)mi * 60 + se -
           zoff;
    return true;
}

/* Parse a datetime property value from the collected list: ATOM or
 * bare epoch (injected upload_time / oc:creationtime), or the RFC 7231
 * HTTP date the core live prop carries. getlastmodified compares from
 * meta->mtime_ns directly (see sp_prop_epoch); this reparse serves
 * ordering and metadata props. */
static bool parse_datetime_value(const char *s, int64_t *out) {
    if (!s || !*s)
        return false;
    if (parse_datetime_literal(s, out))
        return true;
    static const char *const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    int d = 0, y = 0, h = 0, mi = 0, se = 0;
    char mon[4] = {0};
    /* NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion) count checked below */
    if (sscanf(s, "%*[^,], %2d %3s %4d %2d:%2d:%2d", &d, mon, &y, &h, &mi, &se) != 6)
        return false;
    int mo = 0;
    for (size_t i = 0; i < 12; i++)
        if (strcmp(mon, months[i]) == 0) {
            mo = (int)i + 1;
            break;
        }
    if (mo == 0 || d < 1 || d > 31)
        return false;
    *out = sp_days_from_civil(y, mo, d) * 86400LL + (long long)h * 3600 + (long long)mi * 60 + se;
    return true;
}

/* ---------------- candidates ---------------- */

typedef struct {
    dav_meta_t meta;
    dav_prop_list_t props;
} sp_row_t;

static void sp_row_clear(sp_row_t *r) {
    dav_props_free(&r->props);
    dav_meta_free(&r->meta);
    memset(r, 0, sizeof(*r));
}

static void sp_rows_free(sp_row_t *rows, size_t n) {
    if (!rows)
        return;
    for (size_t i = 0; i < n; i++)
        sp_row_clear(&rows[i]);
    free(rows);
}

/* Find a collected prop by expanded name. */
static const dav_prop_t *sp_find_prop(const dav_prop_list_t *all, const char *ns,
                                      const char *local) {
    for (size_t i = 0; i < all->nprops; i++)
        if (strcmp(all->props[i].ns_uri, ns) == 0 && strcmp(all->props[i].local, local) == 0)
            return &all->props[i];
    return NULL;
}

/* favorite written by clients in the nextcloud namespace but read
 * back in the owncloud namespace (and vice versa): fall back to the
 * sibling namespace so a WHERE / ORDER BY / is-defined in either
 * spelling resolves the one logical flag. Exact-namespace wins. */
static const dav_prop_t *sp_find_favorite(const dav_prop_list_t *all, const char *ns) {
    const dav_prop_t *p = sp_find_prop(all, ns, "favorite");
    if (p)
        return p;
    if (strcmp(ns, DAV_NS_NEXTCLOUD) == 0)
        return sp_find_prop(all, DAV_NS_OWNCLOUD, "favorite");
    if (strcmp(ns, DAV_NS_OWNCLOUD) == 0)
        return sp_find_prop(all, DAV_NS_NEXTCLOUD, "favorite");
    return NULL;
}

static const dav_prop_t *sp_find_def_prop(const dav_prop_list_t *all, const sp_def_t *def) {
    if (strcmp(def->local, "favorite") == 0)
        return sp_find_favorite(all, def->ns);
    return sp_find_prop(all, def->ns, def->local);
}

/* Epoch-seconds value of a datetime property for one candidate.
 * getlastmodified comes from meta->mtime_ns (exact; no string reparse);
 * anything else parses the collected value. Returns false when the
 * property is undefined for this candidate. */
static bool sp_prop_epoch(const sp_row_t *row, const sp_def_t *def, int64_t *out) {
    if (strcmp(def->ns, DAV_NS) == 0 && strcmp(def->local, "getlastmodified") == 0) {
        *out = row->meta.mtime_ns / 1000000000LL;
        return true;
    }
    if (strcmp(def->ns, DAV_NS) == 0 && strcmp(def->local, "creationdate") == 0) {
        if (row->meta.ctime_ns <= 0)
            return false; /* platform reports no birth time */
        *out = row->meta.ctime_ns / 1000000000LL;
        return true;
    }
    const dav_prop_t *p = sp_find_def_prop(&row->props, def);
    if (!p || !p->value || !p->value[0])
        return false;
    return parse_datetime_value(p->value, out);
}

/* Anchored SQL-LIKE match: '%' any run, '_' one char. Iterative with
 * backtracking on the last '%' (byte-wise; mimetypes are ASCII). */
static bool like_match(const char *pat, const char *str) {
    const char *p = pat, *s = str, *star_p = NULL, *star_s = NULL;
    while (*s) {
        if (*p == '%') {
            star_p = p++;
            star_s = s;
        } else if (*p == '_' || *p == *s) {
            p++;
            s++;
        } else if (star_p) {
            p = star_p + 1;
            s = ++star_s;
        } else {
            return false;
        }
    }
    while (*p == '%')
        p++;
    return *p == '\0';
}

static bool parse_bool_literal(const char *s, bool *out) {
    size_t len;
    s = trim_range(s, &len);
    if (len == 3 && strncasecmp(s, "yes", 3) == 0) {
        *out = true;
        return true;
    }
    if (len == 4 && strncasecmp(s, "true", 4) == 0) {
        *out = true;
        return true;
    }
    if (len == 1 && s[0] == '1') {
        *out = true;
        return true;
    }
    if (len == 2 && strncasecmp(s, "no", 2) == 0) {
        *out = false;
        return true;
    }
    if (len == 5 && strncasecmp(s, "false", 5) == 0) {
        *out = false;
        return true;
    }
    if (len == 1 && s[0] == '0') {
        *out = false;
        return true;
    }
    return false;
}

static bool prop_value_bool(const dav_prop_t *p) {
    bool v = false;
    if (p && p->value && parse_bool_literal(p->value, &v))
        return v;
    return false;
}

/* ---------------- WHERE tree ---------------- */

typedef enum {
    SW_AND,
    SW_OR,
    SW_NOT,
    SW_CMP, /* eq ne lt gt lte gte like */
    SW_ISDEFINED,
    SW_ISCOLLECTION,
    SW_CONTAINS /* DASL <contains>: FTS5 phrase match on indexed content */
} sw_kind_t;

typedef enum { SW_EQ, SW_NE, SW_LT, SW_GT, SW_LTE, SW_GTE, SW_LIKE } sw_op_t;

typedef struct sw_node {
    sw_kind_t kind;
    sw_op_t op;
    const sp_def_t *def; /* SW_CMP / SW_ISDEFINED */
    char *literal;       /* SW_CMP, owned */
    int64_t lit_i64;     /* parsed literal: epoch / int / bool */
    struct sw_node *kids;
    size_t nkids;
} sw_node_t;

static void sw_free(sw_node_t *n) {
    if (!n)
        return;
    free(n->literal);
    for (size_t i = 0; i < n->nkids; i++)
        sw_free(&n->kids[i]);
    free(n->kids);
    memset(n, 0, sizeof(*n));
}

static const char *sw_first_prop_local(const ad_xml_node_t *propn, const char **ns_out) {
    if (!propn)
        return NULL;
    for (const ad_xml_node_t *c = propn->first_child; c; c = c->next_sibling) {
        *ns_out = c->ns_uri;
        return c->local;
    }
    return NULL;
}

/* Build a predicate node. Returns 0 ok, -1 on bad grammar/unknown
 * operator/property (caller answers 400), -2 on OOM. *nops counts
 * every operator node; the cap is enforced by the caller. On error
 * *out is left in a sw_free-able state. */
static int sw_build(const ad_xml_node_t *n, sw_node_t *out, long *nops) {
    memset(out, 0, sizeof(*out));
    (*nops)++;
    if (node_is(n, DAV_NS, "and") || node_is(n, DAV_NS, "or") || node_is(n, DAV_NS, "not")) {
        out->kind = node_is(n, DAV_NS, "and") ? SW_AND : node_is(n, DAV_NS, "or") ? SW_OR : SW_NOT;
        size_t nk = 0;
        for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
            nk++;
        if (out->kind == SW_NOT && nk != 1)
            return -1;
        if (nk == 0)
            return -1;
        out->kids = calloc(nk, sizeof(sw_node_t));
        if (!out->kids)
            return -2;
        out->nkids = nk;
        size_t i = 0;
        for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling) {
            int r = sw_build(c, &out->kids[i], nops);
            if (r != 0) {
                /* keep nkids at the failed slot so sw_free walks
                 * exactly the built prefix (slots are zeroed) */
                out->nkids = i + 1;
                return r;
            }
            i++;
        }
        return 0;
    }
    if (node_is(n, DAV_NS, "is-collection")) {
        out->kind = SW_ISCOLLECTION;
        return 0;
    }
    if (node_is(n, DAV_NS, "contains")) {
        /* RFC 5323 contains: the element text is the phrase; no
         * prop/literal children (a nested element is bad grammar).
         * An empty phrase matches nothing downstream. */
        for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
            if (c->local)
                return -1;
        size_t llen;
        const char *lt = trim_range(ntext(n), &llen);
        out->literal = strndup(lt, llen);
        if (!out->literal)
            return -2;
        out->kind = SW_CONTAINS;
        return 0;
    }
    if (node_is(n, DAV_NS, "is-defined")) {
        const ad_xml_node_t *pr = child_ns(n, DAV_NS, "prop");
        const char *ns = NULL;
        const char *local = pr ? sw_first_prop_local(pr, &ns) : NULL;
        if (!local)
            return -1;
        out->def = sp_def_for(ns, local);
        if (!out->def)
            return -1;
        out->kind = SW_ISDEFINED;
        return 0;
    }
    static const struct {
        const char *name;
        sw_op_t op;
    } cmps[] = {{"eq", SW_EQ},   {"ne", SW_NE},   {"lt", SW_LT},    {"gt", SW_GT},
                {"lte", SW_LTE}, {"gte", SW_GTE}, {"like", SW_LIKE}};
    sw_op_t op = SW_EQ;
    bool known = false;
    for (size_t i = 0; i < sizeof(cmps) / sizeof(cmps[0]); i++)
        if (node_is(n, DAV_NS, cmps[i].name)) {
            op = cmps[i].op;
            known = true;
            break;
        }
    if (!known)
        return -1;
    const ad_xml_node_t *pr = child_ns(n, DAV_NS, "prop");
    const ad_xml_node_t *li = child_ns(n, DAV_NS, "literal");
    const char *ns = NULL;
    const char *local = pr ? sw_first_prop_local(pr, &ns) : NULL;
    if (!local || !li)
        return -1;
    out->def = sp_def_for(ns, local);
    if (!out->def)
        return -1;
    size_t llen;
    const char *lt = trim_range(ntext(li), &llen);
    out->literal = strndup(lt, llen);
    if (!out->literal)
        return -2;
    out->op = op;
    out->kind = SW_CMP;
    /* Pre-parse typed literals; an unparseable numeric/datetime/bool
     * literal never matches (comparison false), mirroring undefined
     * semantics rather than failing the whole search. */
    switch (out->def->type) {
    case SP_DATETIME: {
        int64_t v = 0;
        out->lit_i64 = parse_datetime_literal(out->literal, &v) ? v : 0;
        break;
    }
    case SP_INT: {
        long v = 0;
        out->lit_i64 = parse_nonneg(out->literal, &v) ? v : 0;
        break;
    }
    case SP_BOOL: {
        bool v = false;
        out->lit_i64 = parse_bool_literal(out->literal, &v) && v ? 1 : 0;
        break;
    }
    case SP_STRING:
        break;
    }
    return 0;
}

static bool sw_cmp_i64(int64_t a, int64_t b, sw_op_t op) {
    switch (op) {
    case SW_EQ:
        return a == b;
    case SW_NE:
        return a != b;
    case SW_LT:
        return a < b;
    case SW_GT:
        return a > b;
    case SW_LTE:
        return a <= b;
    case SW_GTE:
        return a >= b;
    default:
        return false;
    }
}

static bool sw_eval(const sw_node_t *n, const sp_row_t *row, dav_search_index_t *ix) {
    switch (n->kind) {
    case SW_AND:
        for (size_t i = 0; i < n->nkids; i++)
            if (!sw_eval(&n->kids[i], row, ix))
                return false;
        return true;
    case SW_OR:
        for (size_t i = 0; i < n->nkids; i++)
            if (sw_eval(&n->kids[i], row, ix))
                return true;
        return false;
    case SW_NOT:
        return !sw_eval(&n->kids[0], row, ix);
    case SW_CONTAINS:
        /* collections have no indexed content; an unavailable
         * index (disabled/no FTS5) matches nothing */
        if (row->meta.kind != DAV_RES_FILE)
            return false;
        return dav_search_index_contains(ix, row->meta.path, n->literal) == 1;
    case SW_ISCOLLECTION:
        return row->meta.kind == DAV_RES_COLLECTION;
    case SW_ISDEFINED: {
        if (strcmp(n->def->ns, DAV_NS) == 0 && strcmp(n->def->local, "getlastmodified") == 0)
            return true;
        return sp_find_def_prop(&row->props, n->def) != NULL;
    }
    case SW_CMP: {
        const sp_def_t *d = n->def;
        if (d->type == SP_DATETIME) {
            int64_t v = 0;
            if (!sp_prop_epoch(row, d, &v))
                return false;
            if (n->op == SW_LIKE) {
                /* LIKE on a datetime matches the epoch rendering /
                 * collected text form (upstream applies the text
                 * match to the column value). */
                const dav_prop_t *p = sp_find_def_prop(&row->props, d);
                char numbuf[32];
                const char *text = p && p->value ? p->value : "";
                if (strcmp(d->ns, DAV_NS) == 0 && strcmp(d->local, "getlastmodified") == 0) {
                    snprintf(numbuf, sizeof(numbuf), "%lld", (long long)v);
                    text = numbuf;
                }
                return like_match(n->literal, text);
            }
            return sw_cmp_i64(v, n->lit_i64, n->op);
        }
        const dav_prop_t *p = sp_find_def_prop(&row->props, d);
        if (!p || !p->value)
            return false;
        switch (d->type) {
        case SP_INT: {
            if (n->op == SW_LIKE)
                return like_match(n->literal, p->value);
            long v = 0;
            if (!parse_nonneg(p->value, &v))
                return false;
            return sw_cmp_i64((int64_t)v, n->lit_i64, n->op);
        }
        case SP_BOOL: {
            if (n->op == SW_LIKE)
                return like_match(n->literal, p->value);
            return sw_cmp_i64(prop_value_bool(p) ? 1 : 0, n->lit_i64, n->op);
        }
        case SP_STRING:
        default: {
            if (n->op == SW_LIKE)
                return like_match(n->literal, p->value);
            int c = strcmp(p->value, n->literal);
            switch (n->op) {
            case SW_EQ:
                return c == 0;
            case SW_NE:
                return c != 0;
            case SW_LT:
                return c < 0;
            case SW_GT:
                return c > 0;
            case SW_LTE:
                return c <= 0;
            case SW_GTE:
                return c >= 0;
            default:
                return false;
            }
        }
        }
    }
    }
    return false;
}

/* ---------------- ORDER BY ---------------- */

typedef struct {
    const sp_def_t *def;
    bool descending;
} sp_order_t;

/* Typed compare of one key. has_a/has_b report definedness so the
 * caller applies the upstream null rules (missing sorts last
 * ascending, first descending). */
static int sp_cmp_typed(const sp_row_t *a, const sp_row_t *b, const sp_def_t *d, bool *has_a,
                        bool *has_b) {
    *has_a = false;
    *has_b = false;
    if (!d)
        return 0;
    if (d->type == SP_DATETIME) {
        int64_t va = 0, vb = 0;
        *has_a = sp_prop_epoch(a, d, &va);
        *has_b = sp_prop_epoch(b, d, &vb);
        if (!*has_a || !*has_b)
            return 0;
        return va < vb ? -1 : va > vb ? 1 : 0;
    }
    const dav_prop_t *pa = sp_find_def_prop(&a->props, d);
    const dav_prop_t *pb = sp_find_def_prop(&b->props, d);
    *has_a = pa != NULL && pa->value != NULL;
    *has_b = pb != NULL && pb->value != NULL;
    if (!*has_a || !*has_b)
        return 0;
    if (d->type == SP_INT) {
        long va = 0, vb = 0;
        if (!parse_nonneg(pa->value, &va))
            *has_a = false;
        if (!parse_nonneg(pb->value, &vb))
            *has_b = false;
        if (!*has_a || !*has_b)
            return 0;
        return va < vb ? -1 : va > vb ? 1 : 0;
    }
    if (d->type == SP_BOOL) {
        int va = prop_value_bool(pa) ? 1 : 0;
        int vb = prop_value_bool(pb) ? 1 : 0;
        return va < vb ? -1 : va > vb ? 1 : 0;
    }
    int c = strcmp(pa->value, pb->value);
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

static int sp_row_cmp(const sp_row_t *a, const sp_row_t *b, const sp_order_t *orders,
                      size_t norders) {
    for (size_t i = 0; i < norders; i++) {
        bool has_a = false, has_b = false;
        int c = sp_cmp_typed(a, b, orders[i].def, &has_a, &has_b);
        if (has_a && has_b) {
            if (c != 0)
                return orders[i].descending ? -c : c;
        } else if (has_a != has_b) {
            if (orders[i].descending)
                return has_a ? 1 : -1;
            return has_a ? -1 : 1;
        }
    }
    /* href tiebreak keeps the order stable and client-independent */
    const char *apath = a->meta.path ? a->meta.path : "";
    const char *bpath = b->meta.path ? b->meta.path : "";
    int c = strcmp(apath, bpath);
    return c < 0 ? -1 : c > 0 ? 1 : 0;
}

/* Merge sort (qsort comparators cannot carry the ORDER BY context
 * portably across glibc/BSD, and a global would not be thread-safe
 * under the h2o worker pool). Returns 0 ok, -1 OOM (rows untouched
 * enough to free: the scratch is released here). */
typedef int (*sp_cmp_fn)(const sp_row_t *a, const sp_row_t *b, void *ud);

static void sp_ms_merge(sp_row_t *rows, sp_row_t *tmp, size_t lo, size_t mid, size_t hi,
                        sp_cmp_fn cmp, void *ud) {
    size_t i = lo, j = mid, k = lo;
    while (i < mid && j < hi)
        tmp[k++] = cmp(&rows[i], &rows[j], ud) <= 0 ? rows[i++] : rows[j++];
    while (i < mid)
        tmp[k++] = rows[i++];
    while (j < hi)
        tmp[k++] = rows[j++];
    for (i = lo; i < hi; i++)
        rows[i] = tmp[i];
}

static void sp_ms_sort(sp_row_t *rows, sp_row_t *tmp, size_t lo, size_t hi, sp_cmp_fn cmp,
                       void *ud) {
    if (hi - lo < 2)
        return;
    size_t mid = lo + (hi - lo) / 2;
    sp_ms_sort(rows, tmp, lo, mid, cmp, ud);
    sp_ms_sort(rows, tmp, mid, hi, cmp, ud);
    sp_ms_merge(rows, tmp, lo, mid, hi, cmp, ud);
}

typedef struct {
    const sp_order_t *orders;
    size_t norders;
} sp_sort_ctx_t;

static int sp_cmp_orders(const sp_row_t *a, const sp_row_t *b, void *ud) {
    const sp_sort_ctx_t *ctx = ud;
    return sp_row_cmp(a, b, ctx->orders, ctx->norders);
}

/* norders == 0 sorts by the href tiebreak alone (path order), which
 * the multi-scope dedupe pass uses. */
static int sp_sort_rows(sp_row_t *rows, size_t n, const sp_order_t *orders, size_t norders) {
    if (n < 2)
        return 0;
    sp_row_t *tmp = malloc(n * sizeof(*tmp));
    if (!tmp)
        return -1;
    sp_sort_ctx_t ctx = {orders, norders};
    sp_ms_sort(rows, tmp, 0, n, sp_cmp_orders, &ctx);
    free(tmp);
    return 0;
}

/* ---------------- walk ---------------- */

typedef struct {
    dav_store_t *store;
    const char *mount;
    const sw_node_t *where; /* NULL = match all */
    dav_search_inject_fn inject;
    void *inject_ud;
    bool prune_principals; /* hide the principals container at the store root */
    bool prune_virtual;    /* hide /inbox /outbox at the store root */
    dav_quota_memo_t *qmemo;
    dav_search_index_t *ix; /* FTS5 query handle (may be NULL) */
    sp_row_t *rows;
    size_t nrows;
    size_t cap;
    int oom;
} sp_ctx_t;

/* Push a taken-ownership meta+props pair. Returns 0 stored, 1 budget
 * exhausted (caller still owns the pair), -1 OOM (caller owns). */
static int sp_rows_push(sp_ctx_t *ctx, dav_meta_t *meta, dav_prop_list_t *props) {
    if (ctx->nrows >= SEARCH_MAX_ROWS)
        return 1;
    if (ctx->nrows == ctx->cap) {
        size_t nc = ctx->cap ? ctx->cap * 2 : 64;
        sp_row_t *na = realloc(ctx->rows, nc * sizeof(*na));
        if (!na)
            return -1;
        ctx->rows = na;
        ctx->cap = nc;
    }
    ctx->rows[ctx->nrows].meta = *meta;
    memset(meta, 0, sizeof(*meta));
    dav_meta_init(meta);
    ctx->rows[ctx->nrows].props = *props;
    dav_props_init(props);
    ctx->nrows++;
    return 0;
}

static bool sp_is_principals_segment(const char *seg, size_t len) {
    return len == 11 && memcmp(seg, "principals", 11) == 0;
}

static bool sp_is_virtual_segment(const char *seg, size_t len) {
    return (len == 5 && memcmp(seg, "inbox", 5) == 0) ||
           (len == 6 && memcmp(seg, "outbox", 6) == 0);
}

/* Collect members of `path` (depth levels of descendants below the
 * scope; -1 = infinity). Members are evaluated against the WHERE on
 * their core collect; on a match the inject hook runs (when set) and
 * the WHERE is re-evaluated, so an injected-only property (oc:size,
 * nc:upload_time) can both admit and reject correctly while the
 * expensive injection (collection subtree sizes) only runs for
 * matches. */
static void sp_walk(sp_ctx_t *ctx, const char *path, long depth) {
    if (ctx->oom || depth == 0)
        return;
    dav_meta_t *members = NULL;
    size_t n = 0;
    if (ctx->store->ops->list(ctx->store, path, &members, &n) != DAV_OK)
        return;
    const bool at_store_root = strcmp(path, "/") == 0;
    for (size_t i = 0; i < n; i++) {
        dav_meta_t *mm = &members[i];
        if (ctx->oom || ctx->nrows >= SEARCH_MAX_ROWS)
            goto done;
        if (!mm->path || mm->path[0] != '/')
            continue;
        {
            /* managed dot segments never surface */
            bool dotseg = false;
            for (const char *p = mm->path; *p; p++)
                if (*p == '/' && p[1] == '.') {
                    dotseg = true;
                    break;
                }
            if (dotseg)
                continue;
            if (at_store_root) {
                const char *seg = mm->path + 1;
                size_t slen = strcspn(seg, "/");
                if (ctx->prune_principals && sp_is_principals_segment(seg, slen))
                    continue;
                if (ctx->prune_virtual && sp_is_virtual_segment(seg, slen))
                    continue;
            }
        }
        if (mm->kind == DAV_RES_COLLECTION) {
            if (depth < 0)
                sp_walk(ctx, mm->path, -1);
            else if (depth > 1)
                sp_walk(ctx, mm->path, depth - 1);
            if (ctx->oom)
                goto done;
        }
        /* candidate: collect once, evaluate, keep on match */
        {
            dav_prop_list_t all;
            dav_props_init(&all);
            if (dav_collect_props_memo(ctx->store, ctx->mount, mm, &all, ctx->qmemo) != 0) {
                dav_props_free(&all);
                continue;
            }
            /* On the Nextcloud entry the injected set is needed for
             * both matching and output; run it before the first
             * evaluation so injected-only properties participate.
             * Collection sizes are recomputed per candidate here,
             * mirroring nc_handle_propfind's per-member injection. */
            if (ctx->inject && ctx->inject(ctx->inject_ud, mm, &all) != 0) {
                dav_props_free(&all);
                continue;
            }
            dav_meta_t copy;
            dav_meta_init(&copy);
            copy.path = ad_xstrdup(mm->path);
            copy.kind = mm->kind;
            copy.size = mm->size;
            copy.mtime_ns = mm->mtime_ns;
            copy.ctime_ns = mm->ctime_ns;
            copy.etag = ad_xstrdup(mm->etag ? mm->etag : "\"\"");
            copy.content_type = ad_xstrdup(mm->content_type ? mm->content_type : "");
            if (!copy.path || !copy.etag || !copy.content_type) {
                dav_meta_free(&copy);
                dav_props_free(&all);
                ctx->oom = 1;
                goto done;
            }
            sp_row_t probe;
            probe.meta = copy;
            probe.props = all;
            bool match = ctx->where ? sw_eval(ctx->where, &probe, ctx->ix) : true;
            if (match) {
                int pr = sp_rows_push(ctx, &copy, &all);
                if (pr < 0) {
                    dav_meta_free(&copy);
                    dav_props_free(&all);
                    ctx->oom = 1;
                    goto done;
                }
                if (pr == 1) {
                    dav_meta_free(&copy);
                    dav_props_free(&all);
                }
            } else {
                dav_meta_free(&copy);
                dav_props_free(&all);
            }
        }
    }
done:
    for (size_t i = 0; i < n; i++)
        dav_meta_free(&members[i]);
    free(members);
}

/* ---------------- scopes ---------------- */

typedef struct {
    char path[DAV_MAX_PATH];
    long depth; /* -1 infinity, 0 no descendants, >=1 levels below scope */
} sp_scope_t;

/* ---------------- entry ---------------- */

dav_err_t dav_search_handle_ex(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                               const char *mount, dav_search_inject_fn inject, void *inject_ud,
                               const char *nc_scope_mount, bool nc_per_user,
                               bool (*user_ok)(void *ud, const char *usr), void *user_ok_ud) {
    if (!store || !req || !resp)
        return DAV_ERR_INVALID;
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
    bool bad = false;
    bool oom = false;
    sp_scope_t scopes[SEARCH_MAX_SCOPES];
    size_t nscopes = 0;
    const ad_xml_node_t *propn = NULL;
    sw_node_t where;
    memset(&where, 0, sizeof(where));
    bool have_where = false;
    long nops = 0;
    sp_order_t orders[SEARCH_MAX_ORDERS];
    size_t norders = 0;
    long dasl_offset = 0;
    long dasl_limit = -1; /* -1 absent */
    dav_quota_memo_t qmemo;
    memset(&qmemo, 0, sizeof(qmemo));
    sp_row_t *rows = NULL;
    size_t nrows = 0;

    if (!node_is(root, DAV_NS, "searchrequest"))
        bad = true;
    const ad_xml_node_t *basic = bad ? NULL : child_ns(root, DAV_NS, "basicsearch");
    if (!basic)
        bad = true;
    if (!bad) {
        /* exactly one basicsearch (a second one is unknown grammar) */
        size_t cnt = 0;
        for (const ad_xml_node_t *c = root->first_child; c; c = c->next_sibling)
            if (node_is(c, DAV_NS, "basicsearch"))
                cnt++;
        if (cnt != 1)
            bad = true;
    }
    if (!bad) {
        const ad_xml_node_t *sel = child_ns(basic, DAV_NS, "select");
        if (sel)
            propn = child_ns(sel, DAV_NS, "prop");
        /* absent select/prop -> allprop (propn NULL), like PROPFIND */
    }
    /* from/scope */
    if (!bad) {
        const ad_xml_node_t *from = child_ns(basic, DAV_NS, "from");
        if (!from) {
            bad = true;
        } else {
            for (const ad_xml_node_t *sc = from->first_child; sc && !bad; sc = sc->next_sibling) {
                if (!node_is(sc, DAV_NS, "scope"))
                    continue;
                if (nscopes >= SEARCH_MAX_SCOPES) {
                    bad = true;
                    break;
                }
                const ad_xml_node_t *href = child_ns(sc, DAV_NS, "href");
                const ad_xml_node_t *dep = child_ns(sc, DAV_NS, "depth");
                if (!href || !ntext(href)[0]) {
                    bad = true;
                    break;
                }
                long sdepth = -1;
                if (dep) {
                    size_t dlen;
                    const char *dt = trim_range(ntext(dep), &dlen);
                    char dbuf[32];
                    if (dlen >= sizeof(dbuf)) {
                        bad = true;
                        break;
                    }
                    memcpy(dbuf, dt, dlen);
                    dbuf[dlen] = '\0';
                    if (dlen == 0 || strcasecmp(dbuf, "infinity") == 0) {
                        sdepth = -1;
                    } else {
                        char *e = NULL;
                        long dv = strtol(dbuf, &e, 10);
                        if (e == dbuf || *e != '\0' || dv < 0) {
                            bad = true;
                            break;
                        }
                        sdepth = dv;
                    }
                }
                char spath[DAV_MAX_PATH];
                spath[0] = '\0';
                if (nc_scope_mount) {
                    /* Nextcloud entry: href must be {mount}/files/{user}[/...];
                     * the scope user is validated, then ignored for store
                     * purposes (the dispatch store IS the caller's tree). */
                    char tmp[DAV_MAX_PATH];
                    const char *href_text = ntext(href);
                    const char *scheme = strstr(href_text, "://");
                    const char *pathp = href_text;
                    if (scheme) {
                        const char *slash = strchr(scheme + 3, '/');
                        if (!slash) {
                            bad = true;
                            break;
                        }
                        pathp = slash;
                    }
                    size_t hl = 0;
                    while (pathp[hl] && pathp[hl] != '?' && pathp[hl] != '#') {
                        if (hl + 1 >= sizeof(tmp)) {
                            bad = true;
                            break;
                        }
                        tmp[hl] = pathp[hl];
                        hl++;
                    }
                    if (bad)
                        break;
                    tmp[hl] = '\0';
                    size_t ml = strlen(nc_scope_mount);
                    while (ml > 0 && nc_scope_mount[ml - 1] == '/')
                        ml--;
                    /* Accept the mount-relative form too: iOS
                     * (NextcloudKit searchAsync) scopes with
                     * "/files/{user}" and no mount prefix - its
                     * request URL already carries the mount. The
                     * user binding below is identical either way. */
                    const char *restp = NULL;
                    if (ml > 0 && strncmp(tmp, nc_scope_mount, ml) == 0 && tmp[ml] == '/')
                        restp = tmp + ml;
                    else if ((ml == 0 && tmp[0] == '/') || strncmp(tmp, "/files/", 7) == 0)
                        restp = tmp;
                    if (!restp || strncmp(restp, "/files/", 7) != 0) {
                        bad = true;
                        break;
                    }
                    const char *usrp = restp + 7;
                    size_t ulen = strcspn(usrp, "/");
                    if (ulen == 0) {
                        bad = true;
                        break;
                    }
                    if (nc_per_user) {
                        const char *princ = req->principal ? req->principal : "";
                        if (!(princ[0] && ulen == strlen(princ) &&
                              strncmp(usrp, princ, ulen) == 0)) {
                            bad = true;
                            break;
                        }
                    } else if (user_ok) {
                        char usrbuf[128];
                        if (ulen >= sizeof(usrbuf)) {
                            bad = true;
                            break;
                        }
                        memcpy(usrbuf, usrp, ulen);
                        usrbuf[ulen] = '\0';
                        if (!user_ok(user_ok_ud, usrbuf)) {
                            bad = true;
                            break;
                        }
                    }
                    const char *after = usrp + ulen;
                    if (dav_normalize_path(after[0] ? after : "/", spath, sizeof(spath)) != 0) {
                        bad = true;
                        break;
                    }
                } else if (href_to_store(mount, ntext(href), spath, sizeof(spath)) != 0) {
                    bad = true;
                    break;
                }
                snprintf(scopes[nscopes].path, sizeof(scopes[nscopes].path), "%s", spath);
                scopes[nscopes].depth = sdepth;
                nscopes++;
            }
            if (nscopes == 0)
                bad = true;
        }
    }
    /* where */
    if (!bad) {
        const ad_xml_node_t *wh = child_ns(basic, DAV_NS, "where");
        if (wh && wh->first_child) {
            for (const ad_xml_node_t *c = wh->first_child; c; c = c->next_sibling) {
                int r = sw_build(c, &where, &nops);
                if (r != 0) {
                    sw_free(&where);
                    if (r == -2)
                        oom = true;
                    else
                        bad = true;
                    goto done;
                }
                have_where = true;
                break; /* first operator child is the tree root */
            }
            if (!have_where)
                bad = true;
            else if (nops > SEARCH_MAX_OPS) {
                sw_free(&where);
                have_where = false;
                bad = true;
            }
        }
    }
    /* orderby */
    if (!bad) {
        const ad_xml_node_t *ob = child_ns(basic, DAV_NS, "orderby");
        if (ob) {
            for (const ad_xml_node_t *o = ob->first_child; o && !bad; o = o->next_sibling) {
                if (!node_is(o, DAV_NS, "order"))
                    continue;
                if (norders >= SEARCH_MAX_ORDERS) {
                    bad = true;
                    break;
                }
                const ad_xml_node_t *pr = child_ns(o, DAV_NS, "prop");
                const char *ns = NULL;
                const char *local = pr ? sw_first_prop_local(pr, &ns) : NULL;
                if (!local) {
                    bad = true;
                    break;
                }
                const sp_def_t *def = sp_def_for(ns, local);
                if (!def) {
                    bad = true;
                    break;
                }
                orders[norders].def = def;
                orders[norders].descending = child_ns(o, DAV_NS, "descending") != NULL;
                norders++;
            }
        }
    }
    /* limit */
    if (!bad) {
        const ad_xml_node_t *lim = child_ns(basic, DAV_NS, "limit");
        if (lim) {
            const ad_xml_node_t *nr = child_ns(lim, DAV_NS, "nresults");
            const ad_xml_node_t *off = child_ns(lim, DAV_NS, "offset");
            if (nr && !parse_nonneg(ntext(nr), &dasl_limit))
                bad = true;
            if (!bad && off && !parse_nonneg(ntext(off), &dasl_offset))
                bad = true;
        }
    }
    /* validate scopes resolve to collections */
    if (!bad) {
        for (size_t i = 0; i < nscopes; i++) {
            dav_meta_t m;
            dav_meta_init(&m);
            bool ok = store->ops->stat(store, scopes[i].path, &m) == DAV_OK &&
                      m.kind == DAV_RES_COLLECTION;
            dav_meta_free(&m);
            if (!ok) {
                bad = true;
                break;
            }
        }
    }
    if (bad)
        goto done;
    /* walk + collect */
    {
        sp_ctx_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.store = store;
        ctx.mount = mount;
        ctx.where = have_where ? &where : NULL;
        ctx.inject = inject;
        ctx.inject_ud = inject_ud;
        ctx.qmemo = &qmemo;
        ctx.prune_principals = !nc_scope_mount;
        ctx.prune_virtual = true;
        ctx.ix = dav_search_index_open(store);
        for (size_t i = 0; i < nscopes; i++) {
            sp_walk(&ctx, scopes[i].path, scopes[i].depth);
            if (ctx.oom) {
                oom = true;
                break;
            }
        }
        rows = ctx.rows;
        nrows = ctx.nrows;
        dav_search_index_close(ctx.ix);
        if (oom) {
            sp_rows_free(rows, nrows);
            rows = NULL;
            nrows = 0;
            goto done;
        }
    }
    /* multi-scope union: dedupe by store path */
    if (nscopes > 1 && nrows > 1) {
        if (sp_sort_rows(rows, nrows, orders, 0) != 0) {
            oom = true;
            goto done;
        }
        size_t w = 0;
        for (size_t i = 0; i < nrows; i++) {
            if (w > 0 && strcmp(rows[w - 1].meta.path ? rows[w - 1].meta.path : "",
                                rows[i].meta.path ? rows[i].meta.path : "") == 0) {
                sp_row_clear(&rows[i]);
                continue;
            }
            if (w != i)
                rows[w] = rows[i];
            w++;
        }
        nrows = w;
    }
    /* sort by the ORDER BY keys (href tiebreak inside the comparator) */
    if (sp_sort_rows(rows, nrows, orders, norders) != 0) {
        oom = true;
        goto done;
    }
    /* slice: DASL offset+limit bound the result set; header pagination
     * pages within that window. Window = [dasl_offset, dasl_offset +
     * dasl_limit) intersected with the match count; the page starts at
     * dasl_offset + header offset and runs header-count (or limit)
     * rows. The body limit stays the total cap (open question 1
     * default, matching upstream): the client sends the media page
     * limit in the body and the transport page size in the headers. */
    {
        long hdr_count = -1;
        long hdr_offset = 0;
        bool hdr_paginate = false;
        const char *hp = dav_request_header(req, "X-NC-Paginate");
        const char *hc = dav_request_header(req, "X-NC-Paginate-Count");
        const char *ho = dav_request_header(req, "X-NC-Paginate-Offset");
        if (hp && strcasecmp(hp, "true") == 0)
            hdr_paginate = true;
        if (hc) {
            long v = 0;
            if (parse_nonneg(hc, &v))
                hdr_count = v;
        }
        if (ho) {
            long v = 0;
            if (parse_nonneg(ho, &v))
                hdr_offset = v;
        }
        long limit = dasl_limit >= 0 ? dasl_limit : 100;
        if (hdr_count >= 0)
            limit = hdr_count;
        long window_end = (long)nrows;
        if (dasl_limit >= 0) {
            long cap_end = dasl_offset + dasl_limit;
            if (cap_end < window_end)
                window_end = cap_end;
        }
        long start = dasl_offset + hdr_offset;
        if (start > window_end)
            start = window_end;
        long end = start + limit;
        if (end > window_end)
            end = window_end;
        if (end < start)
            end = start;
        bool more = end < window_end;
        resp->status = 207;
        dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
        ad_xmlw_t w;
        ad_xmlw_init(&w, &resp->body);
        (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        {
            const char *attrs[] = {"xmlns:D", "DAV:", NULL};
            (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
        }
        int fail = 0;
        for (long i = start; i < end; i++) {
            /* rows cleared by dedupe sit past nrows; the slice stays
             * inside [0, window_end) which is within the live rows */
            if (dav_write_prop_response(&w, mount, &rows[i].meta, &rows[i].props, propn, false) !=
                0)
                fail = 1;
        }
        (void)davw_close(&w, "D:multistatus");
        if (fail || ad_xmlw_done(&w) != 0) {
            resp->status = 500;
            ad_buf_clear(&resp->body);
            goto done;
        }
        if (hdr_paginate) {
            dav_response_set_header(resp, "X-NC-Paginate", more ? "true" : "false");
            if (more) {
                char tok[32];
                snprintf(tok, sizeof(tok), "%ld", end);
                dav_response_set_header(resp, "X-NC-Paginate-Token", tok);
            }
        }
    }
done:
    if (have_where)
        sw_free(&where);
    dav_memo_locks_free(&qmemo);
    sp_rows_free(rows, nrows);
    ad_xml_free(&tree);
    if (bad) {
        resp->status = 400;
        return DAV_OK;
    }
    if (oom) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
        return DAV_OK;
    }
    return DAV_OK;
}

dav_err_t dav_search_handle(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                            const char *mount) {
    return dav_search_handle_ex(store, req, resp, mount, NULL, NULL, NULL, false, NULL, NULL);
}
