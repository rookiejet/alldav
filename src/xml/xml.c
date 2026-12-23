#define _POSIX_C_SOURCE 200809L
#include "alldav/xml.h"
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

const ad_xml_limits_t ad_xml_limits_default = {AD_XML_MAX_DEPTH, AD_XML_MAX_NODES, AD_XML_MAX_TEXT,
                                               AD_XML_MAX_INPUT};

/* ---------- allocation arena ---------- */
static void *arena_alloc(ad_xml_tree_t *t, size_t n) {
    void *p = calloc(1, n ? n : 1);
    if (!p)
        return NULL;
    if (t->nallocs == t->alloccap) {
        size_t nc = t->alloccap ? t->alloccap * 2 : 64;
        void **na = realloc(t->allocs, nc * sizeof(void *));
        if (!na) {
            free(p);
            return NULL;
        }
        t->allocs = na;
        t->alloccap = nc;
    }
    t->allocs[t->nallocs++] = p;
    return p;
}

static char *arena_strndup(ad_xml_tree_t *t, const char *s, size_t n) {
    char *p = arena_alloc(t, n + 1);
    if (!p)
        return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static char *arena_strdup(ad_xml_tree_t *t, const char *s) {
    return arena_strndup(t, s, strlen(s));
}

void ad_xml_free(ad_xml_tree_t *t) {
    if (!t)
        return;
    for (size_t i = 0; i < t->nallocs; i++)
        free(t->allocs[i]);
    /* attribute arrays are arena blocks too; their strings are arena blocks */
    free(t->allocs);
    memset(t, 0, sizeof(*t));
}

/* ---------- scanner ---------- */
typedef struct {
    const char *s;
    size_t len;
    size_t pos;
    const ad_xml_limits_t *lim;
} scan_t;

static void skip_ws(scan_t *sc) {
    while (sc->pos < sc->len && (sc->s[sc->pos] == ' ' || sc->s[sc->pos] == '\t' ||
                                 sc->s[sc->pos] == '\n' || sc->s[sc->pos] == '\r'))
        sc->pos++;
}

static bool is_name_start(unsigned char c) {
    return isalpha(c) || c == '_' || c == ':' || c >= 0x80;
}
static bool is_name_char(unsigned char c) {
    return isalnum(c) || c == '_' || c == ':' || c == '-' || c == '.' || c >= 0x80;
}

/* Read a qualified name; returns malloc'd (arena) string or NULL on error. */
static char *read_name(ad_xml_tree_t *t, scan_t *sc) {
    if (sc->pos >= sc->len || !is_name_start((unsigned char)sc->s[sc->pos]))
        return NULL;
    size_t start = sc->pos;
    while (sc->pos < sc->len && is_name_char((unsigned char)sc->s[sc->pos]))
        sc->pos++;
    return arena_strndup(t, sc->s + start, sc->pos - start);
}

/*
 * Decode entity/character references in a text or attribute run and
 * append to `out` (arena buffer via ad_buf on stack, then copied).
 * Returns 0 ok, -1 error (bad entity), -2 OOM.
 */
static int decode_refs(ad_xml_tree_t *t, scan_t *sc, ad_buf_t *out, char stop) {
    (void)t;
    while (sc->pos < sc->len) {
        char c = sc->s[sc->pos];
        if (c == stop)
            break;
        if (c == '&') {
            /* find ';' within reasonable span */
            size_t semi = sc->pos + 1;
            while (semi < sc->len && sc->s[semi] != ';' && sc->s[semi] != '<' &&
                   semi - sc->pos <= 12)
                semi++;
            if (semi >= sc->len || sc->s[semi] != ';')
                return -1;
            size_t elen = semi - (sc->pos + 1);
            const char *e = sc->s + sc->pos + 1;
            char tmp[8];
            size_t tlen = 0;
            if (elen == 3 && memcmp(e, "amp", 3) == 0) {
                tmp[tlen++] = '&';
            } else if (elen == 2 && memcmp(e, "lt", 2) == 0) {
                tmp[tlen++] = '<';
            } else if (elen == 2 && memcmp(e, "gt", 2) == 0) {
                tmp[tlen++] = '>';
            } else if (elen == 4 && memcmp(e, "quot", 4) == 0) {
                tmp[tlen++] = '"';
            } else if (elen == 4 && memcmp(e, "apos", 4) == 0) {
                tmp[tlen++] = '\'';
            } else if (elen >= 1 && e[0] == '#') {
                unsigned long cp = 0;
                bool hex = elen >= 2 && (e[1] == 'x' || e[1] == 'X');
                size_t k = hex ? 2 : 1;
                if (k >= elen)
                    return -1;
                for (; k < elen; k++) {
                    int d;
                    if (e[k] >= '0' && e[k] <= '9')
                        d = e[k] - '0';
                    else if (hex && e[k] >= 'a' && e[k] <= 'f')
                        d = e[k] - 'a' + 10;
                    else if (hex && e[k] >= 'A' && e[k] <= 'F')
                        d = e[k] - 'A' + 10;
                    else
                        return -1;
                    cp = cp * (hex ? 16 : 10) + (unsigned long)d;
                    if (cp > 0x10FFFF)
                        return -1;
                }
                /* encode cp as UTF-8 */
                if (cp == 0)
                    return -1;
                if (cp < 0x80) {
                    tmp[tlen++] = (char)cp;
                } else if (cp < 0x800) {
                    tmp[tlen++] = (char)(0xC0 | (cp >> 6));
                    tmp[tlen++] = (char)(0x80 | (cp & 0x3F));
                } else if (cp < 0x10000) {
                    if (cp >= 0xD800 && cp <= 0xDFFF)
                        return -1;
                    tmp[tlen++] = (char)(0xE0 | (cp >> 12));
                    tmp[tlen++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    tmp[tlen++] = (char)(0x80 | (cp & 0x3F));
                } else {
                    tmp[tlen++] = (char)(0xF0 | (cp >> 18));
                    tmp[tlen++] = (char)(0x80 | ((cp >> 12) & 0x3F));
                    tmp[tlen++] = (char)(0x80 | ((cp >> 6) & 0x3F));
                    tmp[tlen++] = (char)(0x80 | (cp & 0x3F));
                }
            } else {
                return -1; /* unknown entity: no DTD, no custom entities */
            }
            if (ad_buf_append(out, tmp, tlen) != 0)
                return -2;
            sc->pos = semi + 1;
            continue;
        }
        if (ad_buf_append_char(out, c) != 0)
            return -2;
        sc->pos++;
        if (out->len > sc->lim->max_text)
            return -1;
    }
    return 0;
}

static void append_child(ad_xml_node_t *parent, ad_xml_node_t *child) {
    child->parent = parent;
    child->next_sibling = NULL;
    if (!parent->first_child) {
        parent->first_child = parent->last_child = child;
    } else {
        parent->last_child->next_sibling = child;
        parent->last_child = child;
    }
}

/* Namespace resolution: walk ancestors looking for xmlns[:prefix]. */
static const char *resolve_ns(ad_xml_tree_t *t, ad_xml_node_t *node, const char *qname) {
    const char *colon = strchr(qname, ':');
    char prefixbuf[64];
    const char *prefix = "";
    size_t plen = 0;
    if (colon) {
        plen = (size_t)(colon - qname);
        if (plen >= sizeof(prefixbuf))
            plen = sizeof(prefixbuf) - 1;
        memcpy(prefixbuf, qname, plen);
        prefixbuf[plen] = '\0';
        prefix = prefixbuf;
    }
    for (ad_xml_node_t *n = node; n; n = n->parent) {
        for (size_t i = 0; i < n->nattr; i++) {
            const char *an = n->attr_qname[i];
            if (plen == 0) {
                if (strcmp(an, "xmlns") == 0)
                    return n->attr_value[i];
            } else if (strncmp(an, "xmlns:", 6) == 0 && strcmp(an + 6, prefix) == 0) {
                return n->attr_value[i];
            }
        }
    }
    (void)t;
    return "";
}

/* litmus propfind_invalid2: an empty prefixed namespace declaration
 * (xmlns:bar="") is invalid - a prefix cannot be undeclared. The caller
 * (any element open) rejects the whole document with a parse error.
 * Default-namespace undeclaration (xmlns="") stays legal. */
static int ns_decl_invalid(const ad_xml_node_t *node) {
    for (size_t i = 0; i < node->nattr; i++) {
        const char *an = node->attr_qname[i];
        if (strncmp(an, "xmlns:", 6) == 0 && an[6] != '\0' && node->attr_value[i][0] == '\0')
            return 1;
    }
    return 0;
}

int ad_xml_parse(const char *data, size_t len, const ad_xml_limits_t *lim, ad_xml_tree_t *out,
                 size_t *err_pos) {
    if (!out)
        return -1;
    memset(out, 0, sizeof(*out));
    if (!lim)
        lim = &ad_xml_limits_default;
    if (lim->max_depth > AD_XML_MAX_DEPTH) {
        if (err_pos)
            *err_pos = 0;
        return -1;
    }
    if (!data || len == 0 || len > lim->max_input) {
        if (err_pos)
            *err_pos = 0;
        return -1;
    }
    if (!ad_utf8_valid(data, len)) {
        if (err_pos)
            *err_pos = 0;
        return -1;
    }

    scan_t sc = {data, len, 0, lim};
    ad_xml_node_t *stack[AD_XML_MAX_DEPTH + 2];
    size_t depth = 0;
    bool saw_root = false;

    /* Optional XML declaration / leading whitespace. BOM tolerated. */
    if (len >= 3 && (unsigned char)data[0] == 0xEF && (unsigned char)data[1] == 0xBB &&
        (unsigned char)data[2] == 0xBF)
        sc.pos = 3;
    skip_ws(&sc);
    if (sc.pos + 5 <= len && memcmp(data + sc.pos, "<?xml", 5) == 0) {
        /* bounded search: input is not NUL-terminated */
        const char *end = NULL;
        for (size_t i = sc.pos; i + 1 < len; i++) {
            if (data[i] == '?' && data[i + 1] == '>') {
                end = data + i;
                break;
            }
        }
        if (!end) {
            if (err_pos)
                *err_pos = sc.pos;
            return -1;
        }
        sc.pos = (size_t)(end - data) + 2;
        skip_ws(&sc);
    }

    while (sc.pos < sc.len) {
        if (data[sc.pos] != '<') {
            /* character data */
            if (depth == 0) {
                /* whitespace outside root is fine; other text is not */
                size_t p = sc.pos;
                while (p < sc.len && data[p] != '<') {
                    if (!isspace((unsigned char)data[p])) {
                        if (err_pos)
                            *err_pos = p;
                        ad_xml_free(out);
                        return -1;
                    }
                    p++;
                }
                sc.pos = p;
                continue;
            }
            ad_buf_t tb;
            ad_buf_init(&tb);
            int r = decode_refs(out, &sc, &tb, '<');
            if (r != 0) {
                ad_buf_free(&tb);
                if (err_pos)
                    *err_pos = sc.pos;
                ad_xml_free(out);
                return r == -2 ? -2 : -1;
            }
            ad_xml_node_t *cur = stack[depth - 1];
            if (tb.len > 0) {
                if (cur->text) {
                    /* concatenate with a fresh arena copy */
                    size_t old = strlen(cur->text);
                    char *joined = arena_alloc(out, old + tb.len + 1);
                    if (!joined) {
                        ad_buf_free(&tb);
                        ad_xml_free(out);
                        return -2;
                    }
                    memcpy(joined, cur->text, old);
                    memcpy(joined + old, tb.data, tb.len);
                    joined[old + tb.len] = '\0';
                    cur->text = joined;
                } else {
                    cur->text = arena_strndup(out, tb.data ? tb.data : "", tb.len);
                    if (!cur->text) {
                        ad_buf_free(&tb);
                        ad_xml_free(out);
                        return -2;
                    }
                }
            }
            ad_buf_free(&tb);
            continue;
        }
        /* '<' markup */
        size_t tag_start = sc.pos;
        sc.pos++; /* consume '<' */
        if (sc.pos >= sc.len) {
            if (err_pos)
                *err_pos = tag_start;
            ad_xml_free(out);
            return -1;
        }
        char c = data[sc.pos];
        if (c == '?') {
            if (err_pos)
                *err_pos = tag_start;
            ad_xml_free(out);
            return -1;
        }
        if (c == '!') {
            /* Comments are accepted and discarded (well-formed
               "<!-- ... -->" with no "--" inside the body, per
               the XML spec): real clients emit them (the iOS
               media SEARCH body carries section banners), and a
               comment carries no data. DOCTYPE and CDATA stay
               rejected - no DTD machinery exists, so XXE and
               entity expansion remain impossible. */
            if (sc.pos + 2 < sc.len && data[sc.pos + 1] == '-' && data[sc.pos + 2] == '-') {
                size_t p = sc.pos + 3;
                bool closed = false;
                while (p + 1 < sc.len) {
                    if (data[p] == '-' && data[p + 1] == '-') {
                        /* the first "--" must be the terminator */
                        if (p + 2 < sc.len && data[p + 2] == '>')
                            closed = true;
                        break;
                    }
                    p++;
                }
                if (!closed) {
                    if (err_pos)
                        *err_pos = tag_start;
                    ad_xml_free(out);
                    return -1;
                }
                sc.pos = p + 3;
                continue;
            }
            if (err_pos)
                *err_pos = tag_start;
            ad_xml_free(out);
            return -1;
        }
        if (c == '/') {
            /* end tag */
            sc.pos++;
            char *name = read_name(out, &sc);
            if (!name) {
                if (err_pos)
                    *err_pos = tag_start;
                ad_xml_free(out);
                return -1;
            }
            skip_ws(&sc);
            if (sc.pos >= sc.len || data[sc.pos] != '>') {
                if (err_pos)
                    *err_pos = sc.pos;
                ad_xml_free(out);
                return -1;
            }
            sc.pos++;
            if (depth == 0) {
                if (err_pos)
                    *err_pos = tag_start;
                ad_xml_free(out);
                return -1;
            }
            ad_xml_node_t *cur = stack[depth - 1];
            if (strcmp(cur->qname, name) != 0) {
                if (err_pos)
                    *err_pos = tag_start;
                ad_xml_free(out);
                return -1;
            }
            depth--;
            continue;
        }
        /* start tag */
        if (depth >= lim->max_depth) {
            if (err_pos)
                *err_pos = tag_start;
            ad_xml_free(out);
            return -1;
        }
        if (out->nnodes >= lim->max_nodes) {
            if (err_pos)
                *err_pos = tag_start;
            ad_xml_free(out);
            return -1;
        }
        char *name = read_name(out, &sc);
        if (!name) {
            if (err_pos)
                *err_pos = tag_start;
            ad_xml_free(out);
            return -1;
        }

        ad_xml_node_t *node = arena_alloc(out, sizeof(*node));
        if (!node) {
            ad_xml_free(out);
            return -2;
        }
        node->qname = name;
        const char *colon = strchr(name, ':');
        node->local = colon ? (char *)(colon + 1) : name;
        out->nnodes++;

        /* attributes */
        size_t attr_cap = 0;
        bool empty_elem = false;
        for (;;) {
            skip_ws(&sc);
            if (sc.pos >= sc.len) {
                if (err_pos)
                    *err_pos = sc.pos;
                ad_xml_free(out);
                return -1;
            }
            char ch = data[sc.pos];
            if (ch == '>') {
                sc.pos++;
                break;
            }
            if (ch == '/') {
                sc.pos++;
                if (sc.pos < sc.len && data[sc.pos] == '>') {
                    sc.pos++;
                    empty_elem = true;
                    break;
                }
                if (err_pos)
                    *err_pos = sc.pos;
                ad_xml_free(out);
                return -1;
            }
            char *aname = read_name(out, &sc);
            if (!aname) {
                if (err_pos)
                    *err_pos = sc.pos;
                ad_xml_free(out);
                return -1;
            }
            skip_ws(&sc);
            if (sc.pos >= sc.len || data[sc.pos] != '=') {
                if (err_pos)
                    *err_pos = sc.pos;
                ad_xml_free(out);
                return -1;
            }
            sc.pos++;
            skip_ws(&sc);
            if (sc.pos >= sc.len || (data[sc.pos] != '"' && data[sc.pos] != '\'')) {
                if (err_pos)
                    *err_pos = sc.pos;
                ad_xml_free(out);
                return -1;
            }
            char quote = data[sc.pos++];
            ad_buf_t vb;
            ad_buf_init(&vb);
            int r = decode_refs(out, &sc, &vb, quote);
            if (r != 0 || sc.pos >= sc.len || data[sc.pos] != quote) {
                ad_buf_free(&vb);
                if (err_pos)
                    *err_pos = sc.pos;
                ad_xml_free(out);
                return r == -2 ? -2 : -1;
            }
            sc.pos++; /* closing quote */
            char *aval = arena_strndup(out, vb.data ? vb.data : "", vb.len);
            ad_buf_free(&vb);
            if (!aval) {
                ad_xml_free(out);
                return -2;
            }
            if (node->nattr == attr_cap) {
                size_t nc = attr_cap ? attr_cap * 2 : 4;
                char **nq = arena_alloc(out, nc * sizeof(char *));
                char **nv = arena_alloc(out, nc * sizeof(char *));
                if (!nq || !nv) {
                    ad_xml_free(out);
                    return -2;
                }
                if (node->attr_qname) {
                    memcpy(nq, node->attr_qname, node->nattr * sizeof(char *));
                    memcpy(nv, node->attr_value, node->nattr * sizeof(char *));
                }
                node->attr_qname = nq;
                node->attr_value = nv;
                attr_cap = nc;
            }
            node->attr_qname[node->nattr] = aname;
            node->attr_value[node->nattr] = aval;
            node->nattr++;
        }

        if (depth == 0) {
            if (saw_root) {
                if (err_pos)
                    *err_pos = tag_start;
                ad_xml_free(out);
                return -1;
            }
            saw_root = true;
            out->root = node;
        } else {
            append_child(stack[depth - 1], node);
        }
        if (ns_decl_invalid(node)) {
            if (err_pos)
                *err_pos = sc.pos;
            ad_xml_free(out);
            return -1;
        }
        node->ns_uri = arena_strdup(out, resolve_ns(out, node, name));
        if (!node->ns_uri) {
            ad_xml_free(out);
            return -2;
        }
        if (!empty_elem) {
            stack[depth++] = node;
        }
    }
    if (!saw_root || depth != 0) {
        if (err_pos)
            *err_pos = sc.pos;
        ad_xml_free(out);
        return -1;
    }
    return 0;
}

ad_xml_node_t *ad_xml_child(const ad_xml_node_t *n, const char *local) {
    if (!n)
        return NULL;
    for (ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
        if (strcmp(c->local, local) == 0)
            return c;
    return NULL;
}

ad_xml_node_t *ad_xml_child_ns(const ad_xml_node_t *n, const char *ns_uri, const char *local) {
    if (!n)
        return NULL;
    for (ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
        if (strcmp(c->local, local) == 0 && strcmp(c->ns_uri, ns_uri) == 0)
            return c;
    return NULL;
}

const char *ad_xml_text(const ad_xml_node_t *n) { return (n && n->text) ? n->text : ""; }

const char *ad_xml_attr(const ad_xml_node_t *n, const char *qname) {
    if (!n)
        return NULL;
    for (size_t i = 0; i < n->nattr; i++)
        if (strcmp(n->attr_qname[i], qname) == 0)
            return n->attr_value[i];
    return NULL;
}
