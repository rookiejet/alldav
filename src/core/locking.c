/* LOCK/UNLOCK methods and If-header conditional processing
 * (RFC 4918 sections 9 and 10.4), plus the write gate shared by the
 * state-changing methods in dav.c.
 *
 * Gate semantics for a write to path P:
 *   - an If header, when present, must have at least one applicable
 *     list (untagged, or tagged for P) whose conditions all hold,
 *     else 412;
 *   - then a live lock covering P (or, for collection DELETE/MOVE,
 *     rooted below P) blocks the write unless its token was presented
 *     in a satisfied list, else 423.
 * A malformed If header is a 400.
 */
#include "alldav/lock.h"
#include "internal.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---------------- Timeout header ---------------- */

/* Parse a Timeout header value list ("Second-60, Infinite").
 * Returns grant seconds: -1 = Infinite requested, >0 = seconds,
 * 0 = header absent/unparseable. */
static long parse_timeout_header(const char *v) {
    if (!v)
        return 0;
    long best = 0;
    bool have = false;
    const char *p = v;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',')
            p++;
        if (!*p)
            break;
        if (strncasecmp(p, "Infinite", 8) == 0 && !have) {
            best = -1;
            have = true;
            p += 8;
            continue;
        }
        if (strncasecmp(p, "Second-", 7) == 0) {
            p += 7;
            long val = 0;
            bool any = false;
            while (isdigit((unsigned char)*p)) {
                val = val * 10 + (*p - '0');
                if (val > 86400L * 365)
                    val = 86400L * 365;
                p++;
                any = true;
            }
            if (any && !have) {
                best = val;
                have = true;
            }
            continue;
        }
        /* unknown token: skip to next separator */
        while (*p && *p != ',')
            p++;
    }
    return have ? best : 0;
}

/* Resolve a requested timeout (parse result) to a grant: Infinite is
 * clamped (DESIGN s6), absence gets the default. */
#define LOCK_DEFAULT_TIMEOUT 600L
#define LOCK_MAX_TIMEOUT 3600L
static long resolve_grant(long requested) {
    if (requested < 0)
        return LOCK_MAX_TIMEOUT;
    if (requested == 0)
        return LOCK_DEFAULT_TIMEOUT;
    if (requested > 86400L)
        return 86400L;
    return requested;
}

/* ---------------- owner fragment serialisation ---------------- */

static void serialise_node(ad_buf_t *b, const ad_xml_node_t *n) {
    ad_buf_append_str(b, "<");
    ad_buf_append_str(b, n->qname);
    for (size_t i = 0; i < n->nattr; i++) {
        ad_buf_append_str(b, " ");
        ad_buf_append_str(b, n->attr_qname[i]);
        ad_buf_append_str(b, "=\"");
        /* attribute-escape minimal set */
        for (const char *p = n->attr_value[i]; *p; p++) {
            if (*p == '&')
                ad_buf_append_str(b, "&amp;");
            else if (*p == '<')
                ad_buf_append_str(b, "&lt;");
            else if (*p == '"')
                ad_buf_append_str(b, "&quot;");
            else
                ad_buf_append_char(b, *p);
        }
        ad_buf_append_str(b, "\"");
    }
    ad_buf_append_str(b, ">");
    if (n->text) {
        for (const char *p = n->text; *p; p++) {
            if (*p == '&')
                ad_buf_append_str(b, "&amp;");
            else if (*p == '<')
                ad_buf_append_str(b, "&lt;");
            else if (*p == '>')
                ad_buf_append_str(b, "&gt;");
            else
                ad_buf_append_char(b, *p);
        }
    }
    for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
        serialise_node(b, c);
    ad_buf_append_str(b, "</");
    ad_buf_append_str(b, n->qname);
    ad_buf_append_str(b, ">");
}

/* Inner XML fragment of <D:owner> (children serialised, own text too),
 * or NULL when there is no owner element. */
static char *owner_fragment(const ad_xml_node_t *lockinfo) {
    const ad_xml_node_t *own = ad_xml_child_ns(lockinfo, DAV_NS, "owner");
    if (!own)
        own = ad_xml_child(lockinfo, "owner");
    if (!own)
        return NULL;
    ad_buf_t b;
    ad_buf_init(&b);
    if (own->text && own->text[0]) {
        for (const char *p = own->text; *p; p++) {
            if (*p == '&')
                ad_buf_append_str(&b, "&amp;");
            else if (*p == '<')
                ad_buf_append_str(&b, "&lt;");
            else if (*p == '>')
                ad_buf_append_str(&b, "&gt;");
            else
                ad_buf_append_char(&b, *p);
        }
    }
    for (const ad_xml_node_t *c = own->first_child; c; c = c->next_sibling)
        serialise_node(&b, c);
    if (!b.data)
        return ad_xstrdup("");
    return b.data;
}

/* ---------------- activelock fragments ---------------- */

static void append_activelock(ad_buf_t *b, const dav_lock_info_t *ln, const char *mount,
                              bool root_is_coll) {
    ad_buf_append_str(b, "<D:activelock>");
    ad_buf_append_str(b, "<D:locktype><D:write/></D:locktype>");
    ad_buf_append_str(b, ln->shared ? "<D:lockscope><D:shared/></D:lockscope>"
                                    : "<D:lockscope><D:exclusive/></D:lockscope>");
    ad_buf_append_str(b, "<D:depth>");
    ad_buf_append_str(b, ln->depth_inf ? "infinity" : "0");
    ad_buf_append_str(b, "</D:depth>");
    if (ln->owner && ln->owner[0]) {
        ad_buf_append_str(b, "<D:owner>");
        ad_buf_append_str(b, ln->owner);
        ad_buf_append_str(b, "</D:owner>");
    }
    char tbuf[64];
    if (ln->expires == 0) {
        snprintf(tbuf, sizeof(tbuf), "Infinite");
    } else {
        long rem = (long)(ln->expires - time(NULL));
        if (rem < 0)
            rem = 0;
        snprintf(tbuf, sizeof(tbuf), "Second-%ld", rem);
    }
    ad_buf_append_str(b, "<D:timeout>");
    ad_buf_append_str(b, tbuf);
    ad_buf_append_str(b, "</D:timeout>");
    ad_buf_append_str(b, "<D:locktoken><D:href>");
    ad_buf_append_str(b, ln->token);
    ad_buf_append_str(b, "</D:href></D:locktoken>");
    char *href = dav_href_for(mount, ln->root_path, root_is_coll);
    ad_buf_append_str(b, "<D:lockroot><D:href>");
    if (href) {
        /* escape & < > in href */
        for (const char *p = href; *p; p++) {
            if (*p == '&')
                ad_buf_append_str(b, "&amp;");
            else if (*p == '<')
                ad_buf_append_str(b, "&lt;");
            else if (*p == '>')
                ad_buf_append_str(b, "&gt;");
            else
                ad_buf_append_char(b, *p);
        }
        free(href);
    }
    ad_buf_append_str(b, "</D:href></D:lockroot>");
    ad_buf_append_str(b, "</D:activelock>");
}

char *dav_lockdiscovery_fragment(dav_store_t *store, const char *mount, const char *path) {
    if (!store->locks)
        return NULL;
    dav_lock_info_t *list = NULL;
    size_t n = dav_lock_discover(store->locks, path, &list);
    if (n == 0)
        return NULL;
    ad_buf_t b;
    ad_buf_init(&b);
    for (size_t i = 0; i < n; i++) {
        dav_meta_t m;
        dav_meta_init(&m);
        bool is_coll = store->ops->stat(store, list[i].root_path, &m) == DAV_OK &&
                       m.kind == DAV_RES_COLLECTION;
        dav_meta_free(&m);
        append_activelock(&b, &list[i], mount, is_coll);
    }
    dav_lock_info_list_free(list, n);
    return b.data ? b.data : ad_xstrdup("");
}

/* Snapshot-backed variant for listings: the memo loads the live
 * lock set once per request (dav_lock_snapshot); each child's
 * fragment is then a memory match, and the lockroot collection
 * marker comes from the caller's meta. The store roots in the
 * snapshot are already normalised by the lock table; meta->path
 * is the store path the lock was rooted at. */
char *dav_lockdiscovery_fragment_memo(dav_store_t *store, const char *mount, const dav_meta_t *meta,
                                      dav_quota_memo_t *memo) {
    if (!store->locks || !meta)
        return NULL;
    if (!memo)
        return dav_lockdiscovery_fragment(store, mount, meta->path);
    if (!memo->locks_loaded) {
        memo->nlocks = dav_lock_snapshot(store->locks, &memo->locks);
        memo->locks_loaded = true;
    }
    bool any = false;
    for (size_t i = 0; i < memo->nlocks; i++) {
        if (strcmp(memo->locks[i].root_path, meta->path) == 0) {
            any = true;
            break;
        }
    }
    if (!any)
        return NULL;
    ad_buf_t b;
    ad_buf_init(&b);
    bool is_coll = meta->kind == DAV_RES_COLLECTION;
    for (size_t i = 0; i < memo->nlocks; i++) {
        if (strcmp(memo->locks[i].root_path, meta->path) == 0)
            append_activelock(&b, &memo->locks[i], mount, is_coll);
    }
    return b.data ? b.data : ad_xstrdup("");
}

void dav_memo_locks_free(dav_quota_memo_t *memo) {
    if (!memo || !memo->locks_loaded)
        return;
    dav_lock_info_list_free(memo->locks, memo->nlocks);
    memo->locks = NULL;
    memo->nlocks = 0;
    memo->locks_loaded = false;
}

char *dav_supportedlock_fragment(void) {
    return ad_xstrdup("<D:lockentry><D:lockscope><D:exclusive/></D:lockscope>"
                      "<D:locktype><D:write/></D:locktype></D:lockentry>"
                      "<D:lockentry><D:lockscope><D:shared/></D:lockscope>"
                      "<D:locktype><D:write/></D:locktype></D:lockentry>");
}

/* ---------------- If header ---------------- */

typedef struct {
    bool negated;
    bool is_token; /* true: <token>; false: [etag] */
    char *value;   /* token text (no brackets) or etag (with quotes) */
} if_cond_t;

typedef struct {
    char *resource; /* NULL = untagged; else URI text from <...> */
    if_cond_t *conds;
    size_t nconds;
} if_list_t;

typedef struct {
    if_list_t *lists;
    size_t nlists;
} if_header_t;

static void if_header_free(if_header_t *h) {
    for (size_t i = 0; i < h->nlists; i++) {
        free(h->lists[i].resource);
        for (size_t k = 0; k < h->lists[i].nconds; k++)
            free(h->lists[i].conds[k].value);
        free(h->lists[i].conds);
    }
    free(h->lists);
    memset(h, 0, sizeof(*h));
}

static char *dup_range(const char *p, size_t n) {
    char *r = malloc(n + 1);
    if (!r)
        return NULL;
    memcpy(r, p, n);
    r[n] = '\0';
    return r;
}

/* Parse an If header value.  Grammar (RFC 4918 s10.4):
 *   If = *( Resource-Tag ) 1*( "(" *(cond) ")" )
 * with lists following a tag belonging to it until the next tag.
 * Returns true on success (possibly zero lists for empty input). */
static bool parse_if_header(const char *v, if_header_t *out) {
    memset(out, 0, sizeof(*out));
    const char *p = v;
    char *cur_tag = NULL; /* owned; applies to following lists */
    bool seen_any = false;
    for (;;) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        if (*p == '<') {
            /* could be a resource tag: <uri> followed by '(' after ws */
            const char *gt = strchr(p, '>');
            if (!gt) {
                free(cur_tag);
                if_header_free(out);
                return false;
            }
            const char *q = gt + 1;
            while (*q == ' ' || *q == '\t')
                q++;
            if (*q != '(') {
                free(cur_tag);
                if_header_free(out);
                return false;
            }
            free(cur_tag);
            cur_tag = dup_range(p + 1, (size_t)(gt - (p + 1)));
            if (!cur_tag) {
                if_header_free(out);
                return false;
            }
            p = gt + 1;
            continue;
        }
        if (*p == '(') {
            p++;
            if_list_t lst;
            memset(&lst, 0, sizeof(lst));
            lst.resource = cur_tag ? ad_xstrdup(cur_tag) : NULL;
            if (cur_tag && !lst.resource) {
                free(cur_tag);
                if_header_free(out);
                return false;
            }
            size_t ccap = 0;
            bool ok = true;
            for (;;) {
                while (*p == ' ' || *p == '\t')
                    p++;
                if (!*p) {
                    ok = false;
                    break;
                }
                if (*p == ')') {
                    p++;
                    break;
                }
                bool neg = false;
                if (strncasecmp(p, "Not", 3) == 0 &&
                    (p[3] == ' ' || p[3] == '\t' || p[3] == '<' || p[3] == '[')) {
                    neg = true;
                    p += 3;
                    while (*p == ' ' || *p == '\t')
                        p++;
                }
                bool is_tok;
                const char *close_ch;
                char open_ch = *p;
                if (open_ch == '<') {
                    is_tok = true;
                    close_ch = ">";
                } else if (open_ch == '[') {
                    is_tok = false;
                    close_ch = "]";
                } else {
                    ok = false;
                    break;
                }
                const char *end = strchr(p + 1, close_ch[0]);
                if (!end) {
                    ok = false;
                    break;
                }
                if (lst.nconds == ccap) {
                    size_t nc = ccap ? ccap * 2 : 4;
                    if_cond_t *na = realloc(lst.conds, nc * sizeof(*na));
                    if (!na) {
                        ok = false;
                        break;
                    }
                    lst.conds = na;
                    ccap = nc;
                }
                if_cond_t *cd = &lst.conds[lst.nconds];
                cd->negated = neg;
                cd->is_token = is_tok;
                cd->value = dup_range(p + 1, (size_t)(end - (p + 1)));
                if (!cd->value) {
                    ok = false;
                    break;
                }
                lst.nconds++;
                p = end + 1;
            }
            if (!ok) {
                free(lst.resource);
                for (size_t k = 0; k < lst.nconds; k++)
                    free(lst.conds[k].value);
                free(lst.conds);
                free(cur_tag);
                if_header_free(out);
                return false;
            }
            if_list_t *na = realloc(out->lists, (out->nlists + 1) * sizeof(*na));
            if (!na) {
                free(lst.resource);
                for (size_t k = 0; k < lst.nconds; k++)
                    free(lst.conds[k].value);
                free(lst.conds);
                free(cur_tag);
                if_header_free(out);
                return false;
            }
            out->lists = na;
            out->lists[out->nlists++] = lst;
            seen_any = true;
            continue;
        }
        free(cur_tag);
        if_header_free(out);
        return false;
    }
    free(cur_tag);
    (void)seen_any;
    return true;
}

/* Fuzz/test surface: parse fully and free; 1 = well-formed. */
int dav_if_header_wellformed(const char *v) {
    if_header_t h;
    bool ok = parse_if_header(v, &h);
    if_header_free(&h);
    return ok ? 1 : 0;
}

/* Weak etag comparison for If etag conditions: strips an optional W/
 * prefix from both sides and compares the quoted strings. */
static bool etag_cond_matches(const char *cond_etag, const char *current) {
    if (!cond_etag || !current)
        return false;
    const char *a = cond_etag, *b = current;
    if (a[0] == 'W' && a[1] == '/')
        a += 2;
    if (b[0] == 'W' && b[1] == '/')
        b += 2;
    /* cond may be a bare opaque value without quotes in theory; the
       comparison is on the full quoted form we emit/store. */
    return strcmp(a, b) == 0;
}

/* Normalise a tagged-list resource URI to a store path for comparison
 * with `path`: strip scheme/authority and the mount, drop a trailing
 * slash (except root).  Returns malloc'd path or NULL. */
static char *tagged_to_path(const char *uri, const char *mount) {
    const char *p = uri;
    const char *scheme = strstr(p, "://");
    if (scheme) {
        const char *slash = strchr(scheme + 3, '/');
        p = slash ? slash : "/";
    }
    /* strip mount prefix */
    if (mount && mount[0] && mount[0] != '/') {
        /* mount is "/dav" style normally; guard anyway */
    }
    if (mount && mount[0]) {
        size_t ml = strlen(mount);
        while (ml > 1 && mount[ml - 1] == '/')
            ml--;
        if (strncmp(p, mount, ml) == 0 && (p[ml] == '/' || p[ml] == '\0'))
            p += ml;
    }
    char *r = ad_xstrdup(p[0] ? p : "/");
    if (!r)
        return NULL;
    size_t len = strlen(r);
    while (len > 1 && r[len - 1] == '/')
        r[--len] = '\0';
    return r;
}

bool dav_precondition_gate(dav_store_t *store, const dav_request_t *req, const char *mount,
                           const char *path, const dav_meta_t *meta_in, bool include_descendants,
                           dav_response_t *resp) {
    const char *ifh = dav_request_header(req, "If");
    dav_lock_table_t *tbl = store->locks;

    /* presented-token set for the lock gate */
    char **tokens = NULL;
    size_t ntokens = 0, tokcap = 0;

    if_header_t h;
    memset(&h, 0, sizeof(h));
    bool have_h = false;
    if (ifh) {
        if (!parse_if_header(ifh, &h)) {
            resp->status = 400;
            return false;
        }
        have_h = true;
        /* meta for etag conditions: caller-supplied or stat here */
        dav_meta_t local_meta;
        const dav_meta_t *meta = meta_in;
        bool have_local = false;
        if (!meta) {
            dav_meta_init(&local_meta);
            have_local = true;
            if (store->ops->stat(store, path, &local_meta) == DAV_OK)
                meta = &local_meta;
        }
        bool any_applicable = false;
        bool any_applicable_satisfied = false;
        for (size_t i = 0; i < h.nlists; i++) {
            if_list_t *lst = &h.lists[i];
            /* Evaluate each list against its own resource: the tagged
             * URI when present, else the request path.  (Clients tag
             * lists with the lock root -- often an ancestor collection
             * -- while writing a member; the token must count.)
             * Satisfaction for the 412 decision only counts lists
             * applicable to `path` itself (untagged or tagged == path);
             * the lock gate below pools tokens from every satisfied
             * list, because a token covering `path` may legitimately
             * be presented under its lock root's tag. */
            char *tag_path = NULL;
            const char *res_path = path;
            const dav_meta_t *res_meta = meta;
            dav_meta_t tag_meta;
            dav_meta_init(&tag_meta);
            bool applicable = true;
            if (lst->resource) {
                tag_path = tagged_to_path(lst->resource, mount);
                if (!tag_path) {
                    dav_meta_free(&tag_meta);
                    continue;
                }
                res_path = tag_path;
                applicable = strcmp(tag_path, path) == 0;
                if (strcmp(tag_path, path) != 0) {
                    /* a failed stat may still have populated fields
                       (the store strdups the path first); the cleanup
                       below frees tag_meta unconditionally */
                    if (store->ops->stat(store, tag_path, &tag_meta) == DAV_OK)
                        res_meta = &tag_meta;
                    else
                        res_meta = NULL;
                }
            }
            bool sat = true;
            for (size_t k = 0; k < lst->nconds; k++) {
                const if_cond_t *cd = &lst->conds[k];
                bool hold;
                if (cd->is_token) {
                    hold = tbl && dav_lock_token_covers(tbl, res_path, cd->value);
                } else {
                    hold = res_meta && etag_cond_matches(cd->value, res_meta->etag);
                }
                if (cd->negated)
                    hold = !hold;
                if (!hold) {
                    sat = false;
                    break;
                }
            }
            if (applicable) {
                any_applicable = true;
                if (sat)
                    any_applicable_satisfied = true;
            }
            if (sat) {
                for (size_t k = 0; k < lst->nconds; k++) {
                    if (!lst->conds[k].is_token)
                        continue;
                    if (ntokens == tokcap) {
                        size_t nc = tokcap ? tokcap * 2 : 4;
                        char **na = realloc(tokens, nc * sizeof(*na));
                        if (!na)
                            break;
                        tokens = na;
                        tokcap = nc;
                    }
                    /* token strings are owned by the header; copy is
                       unnecessary: header outlives the gate below */
                    tokens[ntokens++] = lst->conds[k].value;
                }
            }
            free(tag_path);
            dav_meta_free(&tag_meta);
        }
        if (have_local)
            dav_meta_free(&local_meta);
        if (any_applicable && !any_applicable_satisfied) {
            free(tokens);
            if_header_free(&h);
            resp->status = 412;
            return false;
        }
    }

    /* tokens point into the parsed header; the header must outlive
       the gate comparison */
    bool blocked = tbl && dav_lock_write_blocked(tbl, path, (const char *const *)tokens, ntokens,
                                                 include_descendants);
    free(tokens);
    if (have_h)
        if_header_free(&h);
    if (blocked) {
        dav_err_resp(resp, 423, "D:locked");
        return false;
    }
    return true;
}

/* ---------------- LOCK / UNLOCK ---------------- */

/* <D:prop><D:lockdiscovery>…</D:lockdiscovery></D:prop> body. */
static void lock_success_body(dav_response_t *resp, const dav_lock_info_t *ln, const char *mount,
                              bool root_is_coll) {
    ad_buf_clear(&resp->body);
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:prop", attrs);
    }
    (void)ad_xmlw_element_open(&w, "D:lockdiscovery", NULL);
    ad_buf_t frag;
    ad_buf_init(&frag);
    append_activelock(&frag, ln, mount, root_is_coll);
    if (frag.data)
        (void)ad_xmlw_raw(&w, frag.data);
    ad_buf_free(&frag);
    (void)ad_xmlw_element_close(&w, "D:lockdiscovery");
    (void)ad_xmlw_element_close(&w, "D:prop");
    (void)ad_xmlw_done(&w);
}

static void lock_success_headers(dav_response_t *resp, const dav_lock_info_t *ln) {
    char hdr[512];
    snprintf(hdr, sizeof(hdr), "<%s>", ln->token);
    dav_response_set_header(resp, "Lock-Token", hdr);
    if (ln->expires == 0) {
        dav_response_set_header(resp, "Timeout", "Infinite");
    } else {
        long rem = (long)(ln->expires - time(NULL));
        if (rem < 0)
            rem = 0;
        snprintf(hdr, sizeof(hdr), "Second-%ld", rem);
        dav_response_set_header(resp, "Timeout", hdr);
    }
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
}

/* parent path of `path` ("/a/b" -> "/a", "/a" -> "/") */
static void parent_of(const char *path, char *out, size_t outsz) {
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) {
        snprintf(out, outsz, "/");
        return;
    }
    size_t n = (size_t)(slash - path);
    if (n >= outsz)
        n = outsz - 1;
    memcpy(out, path, n);
    out[n] = '\0';
}

dav_err_t dav_handle_lock(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                          const char *mount) {
    if (!store->locks || !(store->caps & DAV_CAP_LOCKS)) {
        resp->status = 501;
        dav_response_set_header(resp, "DAV", "1, 2, 3");
        return DAV_OK;
    }
    long grant = resolve_grant(parse_timeout_header(dav_request_header(req, "Timeout")));

    /* Depth: 0 | infinity (absent = infinity for LOCK) */
    bool depth_inf = true;
    const char *dh = dav_request_header(req, "Depth");
    if (dh) {
        if (strcasecmp(dh, "0") == 0)
            depth_inf = false;
        else if (strcasecmp(dh, "infinity") == 0)
            depth_inf = true;
        else {
            resp->status = 400;
            return DAV_OK;
        }
    }

    /* --- refresh: no body, token(s) in If --- */
    if (!req->has_body || req->body_len == 0) {
        const char *ifh = dav_request_header(req, "If");
        if (!ifh) {
            resp->status = 400;
            return DAV_OK;
        }
        if_header_t h;
        if (!parse_if_header(ifh, &h)) {
            resp->status = 400;
            return DAV_OK;
        }
        dav_err_t found = DAV_ERR_NOTFOUND;
        dav_lock_info_t info;
        memset(&info, 0, sizeof(info));
        for (size_t i = 0; i < h.nlists && found != DAV_OK; i++) {
            for (size_t k = 0; k < h.lists[i].nconds; k++) {
                const if_cond_t *cd = &h.lists[i].conds[k];
                if (!cd->is_token || cd->negated)
                    continue;
                if (dav_lock_token_covers(store->locks, req->path, cd->value)) {
                    found = dav_lock_refresh(store->locks, cd->value, grant, &info);
                    if (found == DAV_OK)
                        break;
                }
            }
        }
        if_header_free(&h);
        if (found != DAV_OK) {
            dav_lock_info_clear(&info);
            resp->status = 400;
            return DAV_OK;
        }
        resp->status = 200;
        lock_success_headers(resp, &info);
        bool root_is_coll = false;
        {
            dav_meta_t m;
            dav_meta_init(&m);
            root_is_coll = store->ops->stat(store, info.root_path, &m) == DAV_OK &&
                           m.kind == DAV_RES_COLLECTION;
            dav_meta_free(&m);
        }
        lock_success_body(resp, &info, mount, root_is_coll);
        dav_lock_info_clear(&info);
        return DAV_OK;
    }

    /* --- new lock from <D:lockinfo> --- */
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    if (ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL) != 0 || !tree.root ||
        strcmp(tree.root->local, "lockinfo") != 0) {
        ad_xml_free(&tree);
        resp->status = 400;
        return DAV_OK;
    }
    const ad_xml_node_t *root = tree.root;
    bool shared = false;
    const ad_xml_node_t *scope = ad_xml_child_ns(root, DAV_NS, "lockscope");
    if (!scope)
        scope = ad_xml_child(root, "lockscope");
    if (scope) {
        if (ad_xml_child_ns(scope, DAV_NS, "shared") || ad_xml_child(scope, "shared"))
            shared = true;
        else if (ad_xml_child_ns(scope, DAV_NS, "exclusive") || ad_xml_child(scope, "exclusive"))
            shared = false;
    }
    const ad_xml_node_t *ltype = ad_xml_child_ns(root, DAV_NS, "locktype");
    if (!ltype)
        ltype = ad_xml_child(root, "locktype");
    if (ltype && !ad_xml_child_ns(ltype, DAV_NS, "write") && !ad_xml_child(ltype, "write")) {
        ad_xml_free(&tree);
        return dav_err_resp(resp, 400, "D:invalid-lock-type");
    }
    char *owner = owner_fragment(root);
    ad_xml_free(&tree);

    /* existence / lock-null creation */
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t se = store->ops->stat(store, req->path, &meta);
    bool lock_null = false;
    bool root_is_coll = se == DAV_OK && meta.kind == DAV_RES_COLLECTION;
    int status = 200;
    if (se != DAV_OK) {
        char parent[DAV_MAX_PATH];
        dav_meta_t pm;
        dav_meta_init(&pm);
        parent_of(req->path, parent, sizeof(parent));
        dav_err_t pe = store->ops->stat(store, parent, &pm);
        dav_meta_free(&pm);
        if (pe != DAV_OK) {
            free(owner);
            dav_meta_free(&meta);
            return dav_err_resp(resp, 409, "D:parent-not-found");
        }
        dav_meta_t wm;
        dav_meta_init(&wm);
        dav_err_t we = store->ops->write_new(store, req->path, "", 0, &wm);
        dav_meta_free(&wm);
        if (we != DAV_OK) {
            free(owner);
            dav_meta_free(&meta);
            return dav_err_resp(resp, dav_status_for_err(we), NULL);
        }
        lock_null = true;
        status = 201;
    }
    dav_meta_free(&meta);

    dav_lock_info_t info;
    memset(&info, 0, sizeof(info));
    dav_err_t e = dav_lock_acquire(store->locks, req->path, shared, depth_inf, owner, grant,
                                   lock_null, &info);
    free(owner);
    if (e == DAV_ERR_LOCKED) {
        dav_lock_info_clear(&info);
        if (lock_null) {
            /* roll back the lock-null we just created */
            (void)store->ops->remove(store, req->path);
        }
        return dav_err_resp(resp, 423, "D:locked");
    }
    if (e != DAV_OK) {
        dav_lock_info_clear(&info);
        if (lock_null)
            (void)store->ops->remove(store, req->path);
        return dav_err_resp(resp, dav_status_for_err(e), NULL);
    }
    resp->status = status;
    lock_success_headers(resp, &info);
    lock_success_body(resp, &info, mount, root_is_coll);
    dav_lock_info_clear(&info);
    return DAV_OK;
}

dav_err_t dav_handle_unlock(dav_store_t *store, const dav_request_t *req, dav_response_t *resp) {
    if (!store->locks || !(store->caps & DAV_CAP_LOCKS)) {
        resp->status = 501;
        dav_response_set_header(resp, "DAV", "1, 2, 3");
        return DAV_OK;
    }
    const char *lt = dav_request_header(req, "Lock-Token");
    if (!lt) {
        resp->status = 400;
        return DAV_OK;
    }
    /* value is <opaquelocktoken:...> */
    while (*lt == ' ' || *lt == '\t')
        lt++;
    if (*lt != '<') {
        resp->status = 400;
        return DAV_OK;
    }
    const char *gt = strchr(lt, '>');
    if (!gt) {
        resp->status = 400;
        return DAV_OK;
    }
    char *token = dup_range(lt + 1, (size_t)(gt - (lt + 1)));
    if (!token) {
        resp->status = 500;
        return DAV_OK;
    }
    dav_lock_info_t info;
    memset(&info, 0, sizeof(info));
    dav_err_t e = dav_lock_unlock(store->locks, token, &info);
    free(token);
    if (e != DAV_OK) {
        dav_lock_info_clear(&info);
        resp->status = 400;
        return DAV_OK;
    }
    /* a lock-null that never gained content disappears with its lock */
    if (info.lock_null) {
        dav_meta_t m;
        dav_meta_init(&m);
        if (store->ops->stat(store, info.root_path, &m) == DAV_OK && m.kind == DAV_RES_FILE &&
            m.size == 0)
            (void)store->ops->remove(store, info.root_path);
        dav_meta_free(&m);
    }
    dav_lock_info_clear(&info);
    resp->status = 204;
    return DAV_OK;
}
