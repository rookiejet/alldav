#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1

/*
 * Nextcloud Tier-1 file-sync compatibility (DESIGN s9-s10).
 *
 * Mount-scoped request wrapper around libdavcore. Requests under the
 * configured Nextcloud mount (/remote.php/dav by default) are
 * translated to store operations with Nextcloud's file-sync flavour:
 *
 *   files/{user}/...        -> store root (identity mapping)
 *   uploads/{user}/{id}/... -> dedicated upload store rooted at
 *                              <store-root>/.alldav.d/uploads, so chunk
 *                              sessions never appear in file listings
 *   calendars/, addressbooks/, principals/ aliases
 *                             -> the same store (vdir deployments)
 *
 * oc: live properties are injected into PROPFIND responses through
 * dav_collect_props() + dav_write_prop_response(), so Depth 0/1 and
 * named-prop selection behave exactly like ordinary DAV. oc:id is
 * persisted as a dead property, which gives the required lifecycle
 * for free: MOVE carries the fs sidecar (stable id), COPY copies the
 * sidecar and the wrapper then regenerates the id (new id).
 */

#include "alldav/nextcloud.h"
#include "alldav/util.h"
#include "alldav/xml.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Internal core surface shared with libdavcore (not installed). */
#include "../core/internal.h"

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static int starts_with(const char *s, const char *pfx) {
    size_t n = strlen(pfx);
    return strncmp(s, pfx, n) == 0 ? (int)n : -1;
}

static int ci_equal(const char *a, const char *b) { return strcasecmp(a, b) == 0; }

static char *xstrdup(const char *s) { return ad_xstrdup(s ? s : ""); }

/* Root of a store opened by dav_store_open_fs/vdir (absolute, no
 * trailing slash). Provenance: fs_impl_t in src/store/fs.c keeps the
 * root as the first member; the same layout backs both ops tables. */
typedef struct {
    char *root;
    int root_fd;
    bool is_vdir;
    char *uid;
    void *vdir;
} nc_fs_impl_t;

static const char *nc_store_root(dav_store_t *store) {
    if (!store || !store->impl)
        return NULL;
    nc_fs_impl_t *im = (nc_fs_impl_t *)store->impl;
    return im->root;
}

static bool nc_exists(dav_store_t *store, const char *path) {
    dav_meta_t m;
    dav_meta_init(&m);
    dav_err_t e = store->ops->stat(store, path, &m);
    dav_meta_free(&m);
    return e == DAV_OK;
}

/* Destination header -> normalised absolute path (same rules as core). */
static bool nc_parse_destination(const dav_request_t *req, char *out, size_t outcap) {
    const char *dest = dav_request_header(req, "Destination");
    if (!dest)
        return false;
    const char *path = dest;
    const char *scheme = strstr(dest, "://");
    if (scheme) {
        path = strchr(scheme + 3, '/');
        if (!path)
            return false;
    }
    return dav_normalize_path(path, out, outcap) == 0;
}

/* First segment of a store path ("/a/b" -> "a"); writes into buf. */
static void nc_first_segment(const char *path, char *buf, size_t bufsz) {
    const char *p = path && path[0] == '/' ? path + 1 : path ? path : "";
    size_t i = 0;
    while (p[i] && p[i] != '/' && i + 1 < bufsz) {
        buf[i] = p[i];
        i++;
    }
    buf[i] = '\0';
}

/* ------------------------------------------------------------------ */
/* checksums (MD5/SHA1/SHA256 from OpenSSL; SHA3-256/Adler32 local)   */
/* ------------------------------------------------------------------ */

#include <openssl/evp.h>

typedef enum {
    NC_ALG_NONE = 0,
    NC_ALG_MD5,
    NC_ALG_SHA1,
    NC_ALG_SHA256,
    NC_ALG_SHA3,
    NC_ALG_ADLER32
} nc_alg_t;

static const char *nc_alg_name(nc_alg_t a, bool upper) {
    switch (a) {
    case NC_ALG_MD5:
        return upper ? "MD5" : "md5";
    case NC_ALG_SHA1:
        return upper ? "SHA1" : "sha1";
    case NC_ALG_SHA256:
        return upper ? "SHA256" : "sha256";
    case NC_ALG_SHA3:
        return upper ? "SHA3-256" : "sha3-256";
    case NC_ALG_ADLER32:
        return upper ? "ADLER32" : "adler32";
    default:
        return "";
    }
}

static nc_alg_t nc_alg_parse(const char *s, size_t len) {
    char b[16];
    if (len >= sizeof(b))
        return NC_ALG_NONE;
    memcpy(b, s, len);
    b[len] = '\0';
    if (ci_equal(b, "md5"))
        return NC_ALG_MD5;
    if (ci_equal(b, "sha1"))
        return NC_ALG_SHA1;
    if (ci_equal(b, "sha256"))
        return NC_ALG_SHA256;
    if (ci_equal(b, "sha3-256") || ci_equal(b, "sha3_256") || ci_equal(b, "sha3256"))
        return NC_ALG_SHA3;
    if (ci_equal(b, "adler32"))
        return NC_ALG_ADLER32;
    return NC_ALG_NONE;
}

static const EVP_MD *nc_evp_md(nc_alg_t a) {
    switch (a) {
    case NC_ALG_MD5:
        return EVP_md5();
    case NC_ALG_SHA1:
        return EVP_sha1();
    case NC_ALG_SHA256:
        return EVP_sha256();
    case NC_ALG_SHA3:
        return EVP_sha3_256();
    default:
        return NULL;
    }
}

/* Adler-32 (RFC 1950), computed with deferred modulo. */
static uint32_t nc_adler32(const unsigned char *data, size_t len) {
    uint32_t a = 1, b = 0;
    const uint32_t mod = 65521u;
    while (len > 0) {
        size_t block = len > 5550 ? 5550 : len; /* largest safe block */
        len -= block;
        while (block--) {
            a += *data++;
            b += a;
        }
        a %= mod;
        b %= mod;
    }
    return (b << 16) | a;
}

/* Hex digest of data with algorithm a. out must hold >= 65 bytes.
 * Returns 0 ok, -1 unsupported/OOM. */
static int nc_digest(nc_alg_t a, const void *data, size_t len, char *out, size_t outcap) {
    if (a == NC_ALG_ADLER32) {
        uint32_t v = nc_adler32((const unsigned char *)data, len);
        /* every caller passes outcap >= 65, so the 8-digit form
           always fits and snprintf cannot fail */
        snprintf(out, outcap, "%08x", v);
        return 0;
    }
    const EVP_MD *md = nc_evp_md(a);
    if (!md)
        return -1;
    unsigned char dig[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (EVP_Digest(data, len, dig, &dlen, md, NULL) != 1)
        return -1;
    /* outcap >= 65 at every call site (see the contract above) and
       dlen <= 32 for every algorithm nc_evp_md returns, so the hex
       form always fits */
    (void)outcap;
    static const char hexd[] = "0123456789abcdef";
    for (unsigned int i = 0; i < dlen; i++) {
        out[(size_t)2 * i] = hexd[(dig[i] >> 4) & 0xF];
        out[2 * i + 1] = hexd[dig[i] & 0xF];
    }
    out[(size_t)2 * dlen] = '\0';
    return 0;
}

/* Parse "{alg}:{hex}" (outer whitespace tolerated). alg_out set on
 * success; hex_out (lowercased copy into buf) when buf non-NULL.
 * Returns 0 ok, -1 malformed. */
static int nc_parse_checksum(const char *hdr, nc_alg_t *alg_out, char *buf, size_t bufsz) {
    if (!hdr)
        return -1;
    while (*hdr == ' ' || *hdr == '\t')
        hdr++;
    const char *colon = strchr(hdr, ':');
    if (!colon)
        return -1;
    size_t alen = (size_t)(colon - hdr);
    while (alen > 0 && (hdr[alen - 1] == ' ' || hdr[alen - 1] == '\t'))
        alen--;
    nc_alg_t a = nc_alg_parse(hdr, alen);
    if (a == NC_ALG_NONE)
        return -1;
    const char *hex = colon + 1;
    while (*hex == ' ' || *hex == '\t')
        hex++;
    size_t hlen = strlen(hex);
    while (hlen > 0 && (hex[hlen - 1] == ' ' || hex[hlen - 1] == '\t' || hex[hlen - 1] == '\r'))
        hlen--;
    if (buf) {
        if (hlen + 1 > bufsz)
            return -1;
        for (size_t i = 0; i < hlen; i++)
            buf[i] = (char)tolower((unsigned char)hex[i]);
        buf[hlen] = '\0';
    }
    if (alg_out)
        *alg_out = a;
    return 0;
}

/* Stored "algo:hex" vs computed digest of data (case-insensitive hex). */
static bool nc_checksum_matches(const char *stored_hdr, const void *data, size_t len) {
    nc_alg_t a = NC_ALG_NONE;
    char want[256];
    if (nc_parse_checksum(stored_hdr, &a, want, sizeof(want)) != 0)
        return false;
    char got[129];
    if (nc_digest(a, data, len, got, sizeof(got)) != 0)
        return false;
    return ci_equal(want, got);
}

/* ------------------------------------------------------------------ */
/* oc:id persistence (dead property in the ownCloud namespace)        */
/* ------------------------------------------------------------------ */

static const char *nc_id_qname = "oc:id";

/* Look up a dead property by (ns, local) in a props list. */
static dav_prop_t *nc_find_prop(dav_prop_list_t *l, const char *ns, const char *local) {
    for (size_t i = 0; i < l->nprops; i++)
        if (strcmp(l->props[i].ns_uri, ns) == 0 && strcmp(l->props[i].local, local) == 0)
            return &l->props[i];
    return NULL;
}

/* Stored oc:id for path, or NULL. The caller frees. */
static char *nc_get_id(dav_store_t *store, const char *path) {
    if (!(store->caps & DAV_CAP_DEAD_PROPS) || !store->ops->props_get_all)
        return NULL;
    dav_prop_list_t l;
    dav_props_init(&l);
    if (store->ops->props_get_all(store, path, &l) != DAV_OK) {
        dav_props_free(&l);
        return NULL;
    }
    dav_prop_t *p = nc_find_prop(&l, DAV_NS_OWNCLOUD, "id");
    char *v = p && p->value && p->value[0] ? xstrdup(p->value) : NULL;
    dav_props_free(&l);
    return v;
}

/* Persist oc:id. Returns 0 ok. */
static int nc_set_id(dav_store_t *store, const char *path, const char *id) {
    if (!(store->caps & DAV_CAP_DEAD_PROPS) || !store->ops->props_set)
        return -1;
    return store->ops->props_set(store, path, nc_id_qname, DAV_NS_OWNCLOUD, "id", id) == DAV_OK
               ? 0
               : -1;
}

/* Remove oc:id (DELETE of the resource this wrapper handled itself). */
static void nc_clear_id(dav_store_t *store, const char *path) {
    if ((store->caps & DAV_CAP_DEAD_PROPS) && store->ops->props_set)
        (void)store->ops->props_set(store, path, nc_id_qname, DAV_NS_OWNCLOUD, "id", NULL);
}

/* Fresh id: 8-digit zero-padded sequence from randomness + time +
 * pid. The counter is a process-local sequence seeded from the wall
 * clock at first use; uniqueness only needs to hold within the
 * store, and the persisted value is what clients compare. */
static void nc_new_id(char *out, size_t outcap) {
    static int seeded = 0;
    static unsigned long seq = 0;
    long t = (long)time(NULL);
    if (!seeded) {
        seeded = 1;
        FILE *f = fopen("/dev/urandom", "rb");
        if (f) {
            unsigned char b[4];
            if (fread(b, 1, sizeof(b), f) == sizeof(b))
                seq = ((unsigned long)b[0] << 24) | ((unsigned long)b[1] << 16) |
                      ((unsigned long)b[2] << 8) | (unsigned long)b[3];
            fclose(f);
        }
        if (seq == 0)
            seq = (unsigned long)t * 2654435761ul ^ (unsigned long)getpid();
    }
    seq++;
    unsigned long v = seq ^ ((unsigned long)t << 16) ^ ((unsigned long)getpid() << 8);
    snprintf(out, outcap, "%08lu", v & 0xfffffffful);
}

/* oc:id for path: stored value wins; otherwise mint + persist.
 * Minting during PROPFIND is the pragmatic equivalent of Nextcloud's
 * file-cache insert: ids must be stable once observed. */
static char *nc_ensure_id(dav_store_t *store, const char *path) {
    char *id = nc_get_id(store, path);
    if (id)
        return id;
    char buf[32];
    nc_new_id(buf, sizeof(buf));
    (void)nc_set_id(store, path, buf);
    return xstrdup(buf);
}

/* Stored OC-Checksum (client-supplied) for path, or NULL. */
static char *nc_get_checksum(dav_store_t *store, const char *path) {
    if (!(store->caps & DAV_CAP_DEAD_PROPS) || !store->ops->props_get_all)
        return NULL;
    dav_prop_list_t l;
    dav_props_init(&l);
    if (store->ops->props_get_all(store, path, &l) != DAV_OK) {
        dav_props_free(&l);
        return NULL;
    }
    dav_prop_t *p = nc_find_prop(&l, DAV_NS_OWNCLOUD, "checksum");
    char *v = p && p->value && p->value[0] ? xstrdup(p->value) : NULL;
    dav_props_free(&l);
    return v;
}

static int nc_set_checksum(dav_store_t *store, const char *path, const char *hdr) {
    if (!(store->caps & DAV_CAP_DEAD_PROPS) || !store->ops->props_set)
        return -1;
    return store->ops->props_set(store, path, "oc:checksum", DAV_NS_OWNCLOUD, "checksum", hdr) ==
                   DAV_OK
               ? 0
               : -1;
}

/* ------------------------------------------------------------------ */
/* quota (no enforcement configured yet: -3 = unlimited)              */
/* ------------------------------------------------------------------ */

static uint64_t nc_subtree_bytes(dav_store_t *store, const char *path) {
    dav_meta_t m;
    dav_meta_init(&m);
    if (store->ops->stat(store, path, &m) != DAV_OK) {
        dav_meta_free(&m);
        return 0;
    }
    uint64_t total = m.kind == DAV_RES_FILE ? m.size : 0;
    bool coll = m.kind == DAV_RES_COLLECTION;
    dav_meta_free(&m);
    if (!coll)
        return total;
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (store->ops->list(store, path, &kids, &nk) != DAV_OK)
        return total;
    for (size_t i = 0; i < nk; i++) {
        total += nc_subtree_bytes(store, kids[i].path);
        dav_meta_free(&kids[i]);
    }
    free(kids);
    return total;
}

/* ------------------------------------------------------------------ */
/* PROPFIND with oc: live properties                                  */
/* ------------------------------------------------------------------ */

/*
 * Inject Nextcloud live properties for one resource into `all`,
 * skipping any property already collected (live core props and dead
 * props win; oc: ids stored as dead props are still honoured because
 * dav_collect_props() already merged them - if an oc:id dead prop is
 * present we reuse it instead of minting).
 */
static int nc_inject_props(dav_store_t *store, dav_store_t *upload_store, const dav_meta_t *meta,
                           const char *store_path, bool is_upload_area, dav_prop_list_t *all) {
#define NC_ADD(qname, ns, local, val)                                                              \
    do {                                                                                           \
        if (!nc_find_prop(all, (ns), (local))) {                                                   \
            char *v_ = ad_xstrdup(val);                                                            \
            if (!v_ || dav_props_add(all, (qname), (ns), (local), v_) != 0) {                      \
                free(v_);                                                                          \
                return -1;                                                                         \
            }                                                                                      \
        }                                                                                          \
    } while (0)

    char numbuf[64];

    /* oc:id - persisted per node; mint on first sight. */
    {
        dav_prop_t *existing = nc_find_prop(all, DAV_NS_OWNCLOUD, "id");
        if (!existing && store_path) {
            char *id = nc_ensure_id(store, store_path);
            if (id) {
                NC_ADD("oc:id", DAV_NS_OWNCLOUD, "id", id);
                free(id);
            }
        }
    }
    /* oc:size - files: own size; collections: subtree total. */
    {
        uint64_t sz =
            meta->kind == DAV_RES_FILE
                ? meta->size
                : (upload_store && is_upload_area ? 0 : nc_subtree_bytes(store, meta->path));
        snprintf(numbuf, sizeof(numbuf), "%llu", (unsigned long long)sz);
        NC_ADD("oc:size", DAV_NS_OWNCLOUD, "size", numbuf);
    }
    /* oc:etag - unquoted form of D:getetag (clients compare strings). */
    {
        const char *e = meta->etag ? meta->etag : "";
        size_t el = strlen(e);
        if (el >= 2 && e[0] == '"' && e[el - 1] == '"') {
            char *u = ad_xstrndup(e + 1, el - 2);
            if (u) {
                NC_ADD("oc:etag", DAV_NS_OWNCLOUD, "etag", u);
                free(u);
            }
        } else if (el > 0) {
            NC_ADD("oc:etag", DAV_NS_OWNCLOUD, "etag", e);
        }
    }
    /* oc:permissions - owner with full rights over own tree. */
    {
        if (meta->kind == DAV_RES_COLLECTION)
            NC_ADD("oc:permissions", DAV_NS_OWNCLOUD, "permissions", "RGDNVWCK");
        else
            NC_ADD("oc:permissions", DAV_NS_OWNCLOUD, "permissions", "RGDNVW");
    }
    /* oc:checksums - stored client checksum, " ALGO:hex " mould:
     * space-prefixed, space-suffixed, algorithm upper-cased. */
    {
        char *cs = store_path ? nc_get_checksum(store, store_path) : NULL;
        if (cs) {
            nc_alg_t a = NC_ALG_NONE;
            char hex[256];
            if (nc_parse_checksum(cs, &a, hex, sizeof(hex)) == 0) {
                char joined[300];
                snprintf(joined, sizeof(joined), " %s:%s ", nc_alg_name(a, true), hex);
                NC_ADD("oc:checksums", DAV_NS_OWNCLOUD, "checksums", joined);
            }
            free(cs);
        }
    }
    /* quota: core already reports D:quota-*-bytes (-1 = unknown here,
     * unlimited is -3 server-wide). oc:quota for the user root;
     * with a store quota configured, free/total carry real remaining
     * and total bytes instead of the -3 sentinels. */
    if (meta->kind == DAV_RES_COLLECTION && store_path && strcmp(store_path, "/") == 0) {
        ad_buf_t b;
        ad_buf_init(&b);
        uint64_t used = nc_subtree_bytes(store, "/");
        uint64_t quota = dav_store_quota(store);
        char ub[32], fb[32], tb[32];
        snprintf(ub, sizeof(ub), "%llu", (unsigned long long)used);
        if (quota != 0) {
            uint64_t avail = used < quota ? quota - used : 0;
            snprintf(fb, sizeof(fb), "%llu", (unsigned long long)avail);
            snprintf(tb, sizeof(tb), "%llu", (unsigned long long)quota);
        } else {
            snprintf(fb, sizeof(fb), "-3");
            snprintf(tb, sizeof(tb), "-3");
        }
        ad_buf_append_str(&b, "<free>");
        ad_buf_append_str(&b, fb);
        ad_buf_append_str(&b, "</free><used>");
        ad_buf_append_str(&b, ub);
        ad_buf_append_str(&b, "</used><total>");
        ad_buf_append_str(&b, tb);
        ad_buf_append_str(&b, "</total><relative>0</relative>");
        if (b.data)
            NC_ADD("oc:quota", DAV_NS_OWNCLOUD, "quota", b.data);
        ad_buf_free(&b);
    }
#undef NC_ADD
    return 0;
}

/*
 * PROPFIND handler for the files mount. Mirrors handle_propfind()'s
 * framing (Depth 0/1, 403 infinity, 400 bad depth) but collects props
 * with oc: injection. store_path/mount are the translated values.
 */
static dav_err_t nc_handle_propfind(dav_store_t *store, dav_store_t *upload_store,
                                    const dav_request_t *req, const char *mount,
                                    const char *store_path, bool is_upload_area,
                                    dav_response_t *resp) {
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
        if (!root || strcmp(root->local, "propfind") != 0) {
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
        }
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = store->ops->stat(store, store_path, &meta);
    if (e != DAV_OK) {
        if (has_tree)
            ad_xml_free(&tree);
        dav_meta_free(&meta);
        return dav_err_resp(resp, 404, NULL);
    }
    const char *dh = dav_request_header(req, "Depth");
    int depth = 1;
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
    int failed = 0;
    {
        dav_prop_list_t all;
        dav_props_init(&all);
        if (dav_collect_props_memo(store, mount, &meta, &all, &qmemo) != 0 ||
            nc_inject_props(store, upload_store, &meta, store_path, is_upload_area, &all) != 0 ||
            dav_write_prop_response(&w, mount, &meta, &all, (allprop ? NULL : prop_node),
                                    propname_only && !allprop) != 0)
            failed = 1;
        dav_props_free(&all);
    }
    if (!failed && depth == 1 && meta.kind == DAV_RES_COLLECTION) {
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (store->ops->list(store, store_path, &kids, &nk) == 0) {
            for (size_t i = 0; i < nk; i++) {
                dav_prop_list_t all;
                dav_props_init(&all);
                if (dav_collect_props_memo(store, mount, &kids[i], &all, &qmemo) == 0) {
                    (void)nc_inject_props(store, upload_store, &kids[i], kids[i].path,
                                          is_upload_area, &all);
                    (void)dav_write_prop_response(&w, mount, &kids[i], &all,
                                                  (allprop ? NULL : prop_node),
                                                  propname_only && !allprop);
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
    if (failed || ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    return DAV_OK;
}

/* ------------------------------------------------------------------ */
/* PUT-side helpers: mtime, checksum, X-Hash, AutoMkcol, total-len    */
/* ------------------------------------------------------------------ */

static bool nc_parse_i64(const char *s, int64_t *out) {
    if (!s || !*s)
        return false;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(s, &end, 10);
    if (errno != 0 || end == s)
        return false;
    while (*end == ' ' || *end == '\t')
        end++;
    if (*end != '\0')
        return false;
    *out = (int64_t)v;
    return true;
}

static bool nc_parse_u64(const char *s, uint64_t *out) {
    if (!s)
        return false;
    while (*s == ' ' || *s == '\t')
        s++;
    if (!*s)
        return false;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s)
        return false;
    while (*end == ' ' || *end == '\t')
        end++;
    if (*end != '\0')
        return false;
    *out = (uint64_t)v;
    return true;
}

/* utimensat via the store root (fs layout assumption, same as
 * nc_store_root). Returns 0 ok. */
static int nc_set_mtime(dav_store_t *store, const char *path, int64_t unix_sec) {
    const char *root = nc_store_root(store);
    if (!root || !path)
        return -1;
    char full[DAV_MAX_PATH + 512];
    if (path[0] == '/' && path[1] == '\0')
        snprintf(full, sizeof(full), "%s", root);
    else
        snprintf(full, sizeof(full), "%s%s", root, path);
    struct timespec ts[2];
    ts[0].tv_sec = 0;
    ts[0].tv_nsec = UTIME_OMIT;
    ts[1].tv_sec = (time_t)unix_sec;
    ts[1].tv_nsec = 0;
    return utimensat(AT_FDCWD, full, ts, 0);
}

/* Ensure every parent collection of store path exists (AutoMkcol).
 * Root always exists. Returns 0 ok. */
static dav_err_t nc_ensure_parents(dav_store_t *store, const char *path) {
    char buf[DAV_MAX_PATH];
    snprintf(buf, sizeof(buf), "%s", path);
    /* strip last segment */
    char *slash = strrchr(buf, '/');
    if (!slash || slash == buf)
        return DAV_OK;
    *slash = '\0';
    /* walk prefixes */
    char cur[DAV_MAX_PATH];
    cur[0] = '\0';
    char *save = NULL;
    char *tok = strtok_r(buf + 1, "/", &save);
    while (tok) {
        strcat(cur, "/");
        strcat(cur, tok);
        if (!nc_exists(store, cur)) {
            dav_err_t e = store->ops->mkcol(store, cur);
            if (e != DAV_OK)
                return e;
        }
        tok = strtok_r(NULL, "/", &save);
    }
    return DAV_OK;
}

/* After a successful PUT: apply X-OC-MTime/CTime (stored too),
 * verify+store OC-Checksum, answer X-Hash-*. Resp/status untouched
 * except headers. Returns false when the request must fail (checksum
 * mismatch -> 400), having filled resp. */
static bool nc_put_post(dav_store_t *store, const dav_request_t *req, dav_response_t *resp,
                        const char *store_path, const void *data, size_t len, bool existed_before) {
    (void)existed_before;
    bool ok = true;

    /* X-OC-MTime */
    const char *mt = dav_request_header(req, "X-OC-MTime");
    if (mt) {
        int64_t v = 0;
        if (nc_parse_i64(mt, &v) && v >= 0) {
            (void)nc_set_mtime(store, store_path, v);
            char vb[32];
            snprintf(vb, sizeof(vb), "%lld", (long long)v);
            (void)vb;
            dav_response_set_header(resp, "X-OC-MTime", "accepted");
        }
    }
    /* X-OC-CTime: accepted + persisted as oc:creationtime dead prop */
    const char *ct = dav_request_header(req, "X-OC-CTime");
    if (ct) {
        int64_t v = 0;
        if (nc_parse_i64(ct, &v) && v >= 0) {
            char vb[32];
            snprintf(vb, sizeof(vb), "%lld", (long long)v);
            if ((store->caps & DAV_CAP_DEAD_PROPS) && store->ops->props_set)
                (void)store->ops->props_set(store, store_path, "oc:creationtime", DAV_NS_OWNCLOUD,
                                            "creationtime", vb);
            dav_response_set_header(resp, "X-OC-CTime", "accepted");
        }
    }
    /* OC-Checksum: verify when present, store for later PROPFIND. */
    const char *cs = dav_request_header(req, "OC-Checksum");
    if (cs) {
        if (nc_checksum_matches(cs, data, len)) {
            nc_alg_t a = NC_ALG_NONE;
            char hex[256];
            char norm[288];
            if (nc_parse_checksum(cs, &a, hex, sizeof(hex)) == 0) {
                snprintf(norm, sizeof(norm), "%s:%s", nc_alg_name(a, false), hex);
                (void)nc_set_checksum(store, store_path, norm);
            }
        } else {
            ok = false;
        }
    }
    /* X-Hash: answer with computed hashes of the uploaded content. */
    const char *xh = dav_request_header(req, "X-Hash");
    if (xh && xh[0]) {
        int want_md5 = ci_equal(xh, "all") || ci_equal(xh, "md5");
        int want_sha1 = ci_equal(xh, "all") || ci_equal(xh, "sha1");
        int want_sha256 = ci_equal(xh, "all") || ci_equal(xh, "sha256");
        char hex[129];
        if (want_md5 && nc_digest(NC_ALG_MD5, data, len, hex, sizeof(hex)) == 0)
            dav_response_set_header(resp, "X-Hash-MD5", hex);
        if (want_sha1 && nc_digest(NC_ALG_SHA1, data, len, hex, sizeof(hex)) == 0)
            dav_response_set_header(resp, "X-Hash-SHA1", hex);
        if (want_sha256 && nc_digest(NC_ALG_SHA256, data, len, hex, sizeof(hex)) == 0)
            dav_response_set_header(resp, "X-Hash-SHA256", hex);
    }
    if (!ok) {
        resp->status = 400;
    }
    return ok;
}

/* ------------------------------------------------------------------ */
/* chunking v2                                                        */
/* ------------------------------------------------------------------ */

/* Parent dir of an upload-session id within the upload store:
 * "/{user}/{id}". */
static int nc_upload_session_path(const char *user, const char *id, char *out, size_t outcap) {
    /* validate segments (no slashes/dots inside) */
    if (!user || !id || strchr(user, '/') || strchr(id, '/'))
        return -1;
    if (strstr(user, "..") || strstr(id, ".."))
        return -1;
    int n = snprintf(out, outcap, "/%s/%s", user, id);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

/* numeric chunk name 1..10000 (non-static: fuzz/test surface,
 * declared in nextcloud.h) */
bool dav_nextcloud_chunk_name(const char *name, long *out) {
    if (!name || !*name)
        return false;
    char *end = NULL;
    long v = strtol(name, &end, 10);
    if (!end || *end != '\0' || v < 1 || v > 10000)
        return false;
    *out = v;
    return true;
}

/* Remove a whole upload session tree via ops (recursive through the
 * core remove path would need a request; do it with ops here). */
static dav_err_t nc_remove_tree(dav_store_t *store, const char *path) {
    dav_meta_t m;
    dav_meta_init(&m);
    dav_err_t e = store->ops->stat(store, path, &m);
    if (e != DAV_OK) {
        dav_meta_free(&m);
        return e;
    }
    bool coll = m.kind == DAV_RES_COLLECTION;
    dav_meta_free(&m);
    if (!coll)
        return store->ops->remove(store, path);
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    e = store->ops->list(store, path, &kids, &nk);
    if (e != DAV_OK)
        return e;
    for (size_t i = 0; i < nk; i++) {
        dav_err_t ce = nc_remove_tree(store, kids[i].path);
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

/* Assemble chunks 1..N from the upload store and PUT to the file
 * store via ops (in-memory; chunks are bounded by the adapter body
 * limits of the test servers, and the production adapter will stream
 * this path). OVERWRITE semantics: replace any existing target.
 * Returns 0 ok; sets *status on failure. */
static int nc_assemble(dav_store_t *upload_store, dav_store_t *file_store, const char *session,
                       const char *dest_path, int *status) {
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (upload_store->ops->list(upload_store, session, &kids, &nk) != DAV_OK) {
        *status = 409;
        return -1;
    }
    /* collect numeric chunk names, sort ascending */
    typedef struct {
        long n;
        char *path;
    } chunk_t;
    chunk_t *chunks = NULL;
    size_t nch = 0, ccap = 0;
    for (size_t i = 0; i < nk; i++) {
        size_t bl = 0;
        const char *bn = ad_path_basename(kids[i].path, &bl);
        char base[32];
        if (bl >= sizeof(base))
            continue;
        memcpy(base, bn, bl);
        base[bl] = '\0';
        long n = 0;
        if (dav_nextcloud_chunk_name(base, &n) && kids[i].kind == DAV_RES_FILE) {
            if (nch == ccap) {
                size_t nc2 = ccap ? ccap * 2 : 16;
                chunk_t *na = realloc(chunks, nc2 * sizeof(*na));
                if (!na) {
                    *status = 500;
                    goto fail;
                }
                chunks = na;
                ccap = nc2;
            }
            chunks[nch].n = n;
            chunks[nch].path = xstrdup(kids[i].path);
            nch++;
        }
    }
    for (size_t i = 0; i < nk; i++)
        dav_meta_free(&kids[i]);
    free(kids);
    kids = NULL;
    if (nch == 0) {
        *status = 409;
        free(chunks);
        return -1;
    }
    /* insertion sort by n */
    for (size_t i = 1; i < nch; i++) {
        chunk_t tmp = chunks[i];
        size_t j = i;
        while (j > 0 && chunks[j - 1].n > tmp.n) {
            chunks[j] = chunks[j - 1];
            j--;
        }
        chunks[j] = tmp;
    }
    /* contiguity 1..N */
    for (size_t i = 0; i < nch; i++) {
        if (chunks[i].n != (long)(i + 1)) {
            *status = 409;
            goto fail;
        }
    }
    {
        ad_buf_t body;
        ad_buf_init(&body);
        for (size_t i = 0; i < nch; i++) {
            ad_buf_t part;
            ad_buf_init(&part);
            dav_meta_t pm;
            dav_meta_init(&pm);
            dav_err_t e = upload_store->ops->read_all(upload_store, chunks[i].path, &part, &pm);
            dav_meta_free(&pm);
            if (e != DAV_OK || ad_buf_append(&body, part.data, part.len) != 0) {
                ad_buf_free(&part);
                ad_buf_free(&body);
                if (e == DAV_OK)
                    e = DAV_ERR_NOMEM;
                *status = dav_status_for_err(e);
                goto fail;
            }
            ad_buf_free(&part);
        }
        dav_meta_t outm;
        dav_meta_init(&outm);
        dav_err_t we = file_store->ops->write_new(file_store, dest_path, body.data ? body.data : "",
                                                  body.len, &outm);
        dav_meta_free(&outm);
        ad_buf_free(&body);
        if (we != DAV_OK) {
            *status = dav_status_for_err(we);
            goto fail;
        }
    }
    for (size_t i = 0; i < nch; i++)
        free(chunks[i].path);
    free(chunks);
    return 0;
fail:
    for (size_t i = 0; i < nch; i++)
        free(chunks[i].path);
    free(chunks);
    for (size_t i = 0; kids && i < nk; i++)
        dav_meta_free(&kids[i]);
    free(kids);
    return -1;
}

/* ------------------------------------------------------------------ */
/* routing                                                            */
/* ------------------------------------------------------------------ */

typedef enum {
    NC_ROUTE_NONE = 0,
    NC_ROUTE_FILES,
    NC_ROUTE_UPLOADS,
    NC_ROUTE_ALIAS,
    NC_ROUTE_BULK
} nc_route_t;

typedef struct {
    nc_route_t route;
    char store_path[DAV_MAX_PATH]; /* translated path in the target store */
    char mount[DAV_MAX_PATH];      /* public mount for hrefs; wide so length-checked joins cannot
                                      truncate */
    char user[128];
    char upload_id[128];
} nc_route_info_t;

/* Translate req->path (already mount-stripped by adapters? No: the
 * wrapper receives the full normalised path starting with the NC
 * mount) into (store, store_path, public_mount).
 *
 * Public mounts:
 *   files:    {mount}/files/{user}
 *   uploads:  {mount}/uploads/{user}/{id}
 *   aliases:  {mount}/calendars/{user} etc. (maps to store root)
 */
static nc_route_t nc_route(const dav_nextcloud_options_t *opt, const char *path,
                           nc_route_info_t *ri) {
    /* opt is dereferenced null-safely below (mount and user are both
       guarded); callers always pass a live options struct. */
    if (!opt || !path || !ri) /* NOLINT(clang-analyzer-core.NullDereference) */
        return NC_ROUTE_NONE;
    memset(ri, 0, sizeof(*ri));
    const char *mount = opt && opt->mount && opt->mount[0] ? opt->mount : "/remote.php/dav";
    size_t ml = strlen(mount);
    while (ml > 0 && mount[ml - 1] == '/')
        ml--;
    if (ml == 0 || strncmp(path, mount, ml) != 0 || (path[ml] != '/' && path[ml] != '\0'))
        return NC_ROUTE_NONE;
    const char *rest = path + ml; /* "" or "/..." */
    if (rest[0] == '\0')
        rest = "/";

    /* bulk (POST /dav/bulk): per-part X-File-Path values carry the
     * files-area target; the mount itself holds no store path. */
    if (strcmp(rest, "/bulk") == 0) {
        snprintf(ri->mount, sizeof(ri->mount), "%.*s/bulk", (int)ml, mount);
        ri->route = NC_ROUTE_BULK;
        return NC_ROUTE_BULK;
    }

    /* files/{user}[/...] */
    if (starts_with(rest, "/files/") >= 0 || strcmp(rest, "/files") == 0) {
        const char *u = rest + 7; /* after /files/ or /files */
        if (strcmp(rest, "/files") == 0)
            u = "";
        char first[128];
        nc_first_segment(u[0] == '/' ? u + 1 : u, first, sizeof(first));
        /* rest is like /files/alice/a/b.txt */
        const char *userp = rest + strlen("/files");
        if (userp[0] == '/')
            userp++;
        char usr[128];
        nc_first_segment(userp, usr, sizeof(usr));
        const char *after = userp + strlen(usr);
        if (opt->user && strcmp(usr, opt->user) != 0)
            return NC_ROUTE_NONE;
        snprintf(ri->user, sizeof(ri->user), "%s", usr);
        snprintf(ri->store_path, sizeof(ri->store_path), "%s", after[0] ? after : "/");
        snprintf(ri->mount, sizeof(ri->mount), "%.*s/files/%s", (int)ml, mount, usr);
        ri->route = NC_ROUTE_FILES;
        return NC_ROUTE_FILES;
    }
    /* uploads/{user}/{id}[/...] */
    if (starts_with(rest, "/uploads/") >= 0) {
        const char *userp = rest + strlen("/uploads/");
        char usr[128];
        nc_first_segment(userp, usr, sizeof(usr));
        const char *p2 = userp + strlen(usr);
        if (p2[0] == '/')
            p2++;
        char id[128];
        nc_first_segment(p2, id, sizeof(id));
        const char *after = p2 + strlen(id);
        if (opt->user && strcmp(usr, opt->user) != 0)
            return NC_ROUTE_NONE;
        if (nc_upload_session_path(usr, id, ri->store_path, sizeof(ri->store_path)) != 0)
            return NC_ROUTE_NONE;
        if (after[0] == '/') {
            size_t cur = strlen(ri->store_path);
            snprintf(ri->store_path + cur, sizeof(ri->store_path) - cur, "%s", after);
        }
        snprintf(ri->user, sizeof(ri->user), "%s", usr);
        snprintf(ri->upload_id, sizeof(ri->upload_id), "%s", id);
        snprintf(ri->mount, sizeof(ri->mount), "%.*s/uploads/%s/%s", (int)ml, mount, usr, id);
        ri->route = NC_ROUTE_UPLOADS;
        return NC_ROUTE_UPLOADS;
    }
    /* calendars/{user}/..., addressbooks/{user}/..., principals/users/{user}/... */
    {
        static const char *const aliases[][2] = {
            {"/calendars/", "calendars"}, {"/addressbooks/", "addressbooks"}, {NULL, NULL}};
        for (int i = 0; aliases[i][0]; i++) {
            if (starts_with(rest, aliases[i][0]) >= 0) {
                const char *userp = rest + strlen(aliases[i][0]);
                char usr[128];
                nc_first_segment(userp, usr, sizeof(usr));
                const char *after = userp + strlen(usr);
                if (opt->user && strcmp(usr, opt->user) != 0)
                    return NC_ROUTE_NONE;
                snprintf(ri->user, sizeof(ri->user), "%s", usr);
                snprintf(ri->store_path, sizeof(ri->store_path), "%s", after[0] ? after : "/");
                snprintf(ri->mount, sizeof(ri->mount), "%.*s/%s/%s", (int)ml, mount, aliases[i][1],
                         usr);
                ri->route = NC_ROUTE_ALIAS;
                return NC_ROUTE_ALIAS;
            }
        }
        if (starts_with(rest, "/principals/users/") >= 0) {
            const char *userp = rest + strlen("/principals/users/");
            char usr[128];
            nc_first_segment(userp, usr, sizeof(usr));
            const char *after = userp + strlen(usr);
            if (opt->user && strcmp(usr, opt->user) != 0)
                return NC_ROUTE_NONE;
            snprintf(ri->user, sizeof(ri->user), "%s", usr);
            snprintf(ri->store_path, sizeof(ri->store_path), "%s", after[0] ? after : "/");
            if (ml + strlen("/principals/users/") + strlen(usr) >= sizeof(ri->mount))
                return NC_ROUTE_NONE;
            snprintf(ri->mount, sizeof(ri->mount), "%.*s/principals/users/%s", (int)ml, mount, usr);
            ri->route = NC_ROUTE_ALIAS;
            return NC_ROUTE_ALIAS;
        }
    }
    return NC_ROUTE_NONE;
}

/* Open (once per dispatch; cheap) the upload store for this file
 * store. The root is <file-root>/.alldav.d/uploads. Returns NULL when
 * the file store root is unknown (non-fs store) - chunking then
 * answers 501. */
static dav_store_t *nc_open_upload_store(dav_store_t *file_store) {
    const char *root = nc_store_root(file_store);
    if (!root)
        return NULL;
    char up[DAV_MAX_PATH + 64];
    if (snprintf(up, sizeof(up), "%s/.alldav.d/uploads", root) >= (int)sizeof(up))
        return NULL;
    dav_err_t err = DAV_OK;
    return dav_store_open_fs(up, &err);
}

/* Newest mtime (ns) anywhere in an upload session tree: the
 * session collection itself, its chunks, and anything nested.
 * Returns 0 when nothing could be statted (ages unknown). */
static int64_t nc_session_newest_mtime(dav_store_t *store, const char *path) {
    dav_meta_t m;
    dav_meta_init(&m);
    if (store->ops->stat(store, path, &m) != DAV_OK) {
        dav_meta_free(&m);
        return 0;
    }
    int64_t newest = m.mtime_ns;
    bool coll = m.kind == DAV_RES_COLLECTION;
    dav_meta_free(&m);
    if (!coll)
        return newest;
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (store->ops->list(store, path, &kids, &nk) != DAV_OK)
        return newest;
    for (size_t i = 0; i < nk; i++) {
        int64_t k = nc_session_newest_mtime(store, kids[i].path);
        if (k > newest)
            newest = k;
        dav_meta_free(&kids[i]);
    }
    free(kids);
    return newest;
}

static int64_t nc_upload_expiry_seconds(const dav_nextcloud_options_t *options) {
    if (!options || options->upload_expiry_seconds == 0)
        return DAV_NC_UPLOAD_EXPIRY_SECONDS;
    return options->upload_expiry_seconds;
}

static int nc_sweep_store(dav_store_t *up, int64_t expiry_seconds) {
    if (expiry_seconds < 0)
        return 0;
    int64_t now_ns = (int64_t)time(NULL) * 1000000000LL;
    int64_t limit_ns = expiry_seconds * 1000000000LL;
    dav_meta_t *users = NULL;
    size_t nusers = 0;
    if (up->ops->list(up, "/", &users, &nusers) != DAV_OK)
        return 0;
    int removed = 0;
    for (size_t i = 0; i < nusers; i++) {
        dav_meta_t *sessions = NULL;
        size_t nsess = 0;
        if (up->ops->list(up, users[i].path, &sessions, &nsess) == DAV_OK) {
            for (size_t j = 0; j < nsess; j++) {
                int64_t newest = nc_session_newest_mtime(up, sessions[j].path);
                if (newest > 0 && now_ns - newest > limit_ns) {
                    if (nc_remove_tree(up, sessions[j].path) == DAV_OK)
                        removed++;
                }
                dav_meta_free(&sessions[j]);
            }
            free(sessions);
        }
        dav_meta_free(&users[i]);
    }
    free(users);
    return removed;
}

/* ------------------------------------------------------------------ */
/* bulk upload (POST {mount}/bulk, multipart/related)                   */
/* ------------------------------------------------------------------ */

/* Hard cap on parts per bulk request: framing stays linear and the
 * per-part work (parent ensure, subtree quota scan) stays bounded.
 * Overridable at build time (-DNC_BULK_MAX_PARTS=n) so tests can
 * exercise the cap without a multi-thousand-part fixture. */
#ifndef NC_BULK_MAX_PARTS
#define NC_BULK_MAX_PARTS 2048
#endif

/* Append a JSON-escaped string (no surrounding quotes) to b. */
static int nc_json_escape(ad_buf_t *b, const char *s) {
    static const char hexd[] = "0123456789abcdef";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        char tmp[8];
        const char *rep = NULL;
        switch (*p) {
        case '"':
            rep = "\\\"";
            break;
        case '\\':
            rep = "\\\\";
            break;
        case '\b':
            rep = "\\b";
            break;
        case '\f':
            rep = "\\f";
            break;
        case '\n':
            rep = "\\n";
            break;
        case '\r':
            rep = "\\r";
            break;
        case '\t':
            rep = "\\t";
            break;
        default:
            if (*p < 0x20) {
                tmp[0] = '\\';
                tmp[1] = 'u';
                tmp[2] = '0';
                tmp[3] = '0';
                tmp[4] = hexd[(*p >> 4) & 0xF];
                tmp[5] = hexd[*p & 0xF];
                tmp[6] = '\0';
                rep = tmp;
            }
            break;
        }
        if (rep) {
            /* append failures intentionally ignored (best-effort
               reply buffer; see dav_nextcloud_bulk_render) */
            (void)ad_buf_append_str(b, rep);
        } else {
            (void)ad_buf_append(b, p, 1);
        }
    }
    return 0;
}

/* One collected bulk result row, rendered to JSON at the end.
 * dav_bulk_row_t is declared in nextcloud.h (the render function's
 * public row type); this alias keeps the internal spelling. */
typedef dav_bulk_row_t nc_bulk_row_t;

static void nc_bulk_rows_free(nc_bulk_row_t *rows, size_t n) {
    if (!rows)
        return;
    for (size_t i = 0; i < n; i++) {
        free(rows[i].path);
        free(rows[i].etag);
        free(rows[i].fileid);
        free(rows[i].message);
    }
    free(rows);
}

/* Render {"<path>": {...}, ...} into resp->body. Returns 0 ok.
 * Non-static: the unit suite drives it directly for the fallback
 * branches (NULL fields) the wire path cannot produce. Append
 * failures are deliberately not propagated: the buffer is
 * best-effort (an OOM here surfaces as a truncated reply, and the
 * next sync reconciles state). */
int dav_nextcloud_bulk_render(const dav_bulk_row_t *rows, size_t nrows, dav_response_t *resp) {
    ad_buf_t *b = &resp->body;
    if (nrows == 0) {
        (void)ad_buf_append_str(b, "{}");
        return 0;
    }
    (void)ad_buf_append_str(b, "{");
    for (size_t i = 0; i < nrows; i++) {
        const dav_bulk_row_t *r = &rows[i];
        if (i > 0)
            (void)ad_buf_append_str(b, ",");
        (void)ad_buf_append_str(b, "\"");
        (void)nc_json_escape(b, r->path ? r->path : "");
        if (r->error) {
            (void)ad_buf_append_str(b, "\":{\"error\":true,\"message\":\"");
            (void)nc_json_escape(b, r->message ? r->message : "upload failed");
            (void)ad_buf_append_str(b, "\"");
        } else {
            (void)ad_buf_append_str(b, "\":{\"error\":false,\"etag\":\"");
            (void)nc_json_escape(b, r->etag ? r->etag : "");
            (void)ad_buf_append_str(b, "\",\"fileid\":\"");
            (void)nc_json_escape(b, r->fileid ? r->fileid : "");
            (void)ad_buf_append_str(b, "\",\"permissions\":\"RGDNVW\"");
            if (r->mtime_ok)
                (void)ad_buf_append_str(b, ",\"X-OC-MTime\":\"accepted\"");
        }
        (void)ad_buf_append_str(b, "}");
    }
    (void)ad_buf_append_str(b, "}");
    return 0;
}

/* Parse the boundary parameter out of a multipart Content-Type.
 * Mirrors the server parser: the mime type must be exactly
 * multipart/related (trimmed, case-insensitive) and the boundary
 * parameter token must be named "boundary" (case-insensitive).
 * Returns 0 ok; boundary_out is NUL-terminated (caller buffer >= 256). */
static int nc_bulk_parse_boundary(const char *ct, char *out, size_t outcap) {
    /* first parameter segment is the mime type */
    if (!ct)
        return -1;
    const char *semi = strchr(ct, ';');
    if (!semi)
        return -1;
    size_t mlen = (size_t)(semi - ct);
    while (mlen > 0 && (ct[mlen - 1] == ' ' || ct[mlen - 1] == '\t'))
        mlen--;
    size_t mstart = 0;
    while (mstart < mlen && (ct[mstart] == ' ' || ct[mstart] == '\t'))
        mstart++;
    size_t mtrim = mlen - mstart;
    const char *mime = "multipart/related";
    if (mtrim != strlen(mime) || strncasecmp(ct + mstart, mime, mtrim) != 0)
        return -1;
    /* scan parameters for boundary=... (first match wins) */
    const char *p = semi + 1;
    while (*p) {
        while (*p == ' ' || *p == '\t')
            p++;
        const char *eq = strchr(p, '=');
        const char *next = strchr(p, ';');
        if (!eq || (next && next < eq))
            return -1;
        size_t klen = (size_t)(eq - p);
        while (klen > 0 && (p[klen - 1] == ' ' || p[klen - 1] == '\t'))
            klen--;
        const char *v = eq + 1;
        while (*v == ' ' || *v == '\t')
            v++;
        const char *vend = v;
        bool quoted = *v == '"';
        if (quoted) {
            v++;
            vend = v;
            while (*vend && *vend != '"')
                vend++;
            if (*vend != '"')
                return -1;
        } else {
            while (*vend && *vend != ';' && *vend != ' ' && *vend != '\t')
                vend++;
        }
        if (klen == 8 && strncasecmp(p, "boundary", 8) == 0) {
            size_t blen = (size_t)(vend - v);
            if (blen == 0 || blen + 1 > outcap)
                return -1;
            memcpy(out, v, blen);
            out[blen] = '\0';
            return 0;
        }
        if (quoted) {
            p = vend + 1;
            if (*p == ';')
                p++;
        } else {
            p = vend;
            if (*p == ';')
                p++;
        }
    }
    return -1;
}

/* Per-part header block collector. Values are trimmed of surrounding
 * SP/TAB and CR; only the headers the bulk handler consumes are kept.
 * dav_bulk_part_headers_t is declared in nextcloud.h; this alias
 * keeps the internal spelling. */
typedef dav_bulk_part_headers_t nc_bulk_part_headers_t;

static void nc_bulk_part_headers_free(nc_bulk_part_headers_t *h) {
    free(h->x_file_path);
    free(h->x_file_mtime);
    free(h->x_oc_mtime);
    free(h->x_file_md5);
    free(h->oc_checksum);
    free(h->content_length);
    memset(h, 0, sizeof(*h));
}

/* Store one "key: value" header line (owned copy). Returns 0 ok,
 * -1 on allocation failure. Unknown headers are ignored. */
static int nc_bulk_part_set_header(nc_bulk_part_headers_t *h, const char *key, size_t klen,
                                   const char *val) {
    struct {
        const char *name;
        char **slot;
    } map[] = {{"x-file-path", &h->x_file_path}, {"x-file-mtime", &h->x_file_mtime},
               {"x-oc-mtime", &h->x_oc_mtime},   {"x-file-md5", &h->x_file_md5},
               {"oc-checksum", &h->oc_checksum}, {"content-length", &h->content_length}};
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
        if (klen == strlen(map[i].name) && strncasecmp(key, map[i].name, klen) == 0) {
            char *copy = xstrdup(val ? val : "");
            if (!copy)
                return -1;
            free(*map[i].slot);
            *map[i].slot = copy;
            if (ci_equal(map[i].name, "content-length"))
                h->has_content_length = true;
            return 0;
        }
    }
    return 0;
}

/* Process one parsed part: validate target, verify hashes, check
 * quota, ensure parents, write, apply mtime, persist checksum.
 * Appends exactly one result row to *rows (grown as needed).
 * Returns 0 ok, -1 on allocation failure (rows stay consistent).
 * Non-static: the unit suite drives the write-failure branch with a
 * read-only store the wire path cannot reach. */
int dav_nextcloud_bulk_process_part(dav_store_t *store, const dav_nextcloud_options_t *options,
                                    const nc_bulk_part_headers_t *ph, const char *data, size_t len,
                                    nc_bulk_row_t **rows, size_t *nrows, size_t *cap) {
    const char *raw_path = ph->x_file_path ? ph->x_file_path : "";
    nc_bulk_row_t row;
    memset(&row, 0, sizeof(row));
    row.path = xstrdup(raw_path);
    if (!row.path)
        return -1;

    /* --- resolve target store path through the files mount --- */
    char norm[DAV_MAX_PATH];
    nc_route_info_t tri;
    const char *msg = NULL;
    char msgbuf[256];
    bool ok = false;
    if (dav_normalize_path(raw_path, norm, sizeof(norm)) != 0 ||
        nc_route(options, norm, &tri) != NC_ROUTE_FILES || tri.store_path[0] == '\0' ||
        strcmp(tri.store_path, "/") == 0) {
        msg = "invalid file path";
        goto emit;
    }
    {
        dav_meta_t pm;
        dav_meta_init(&pm);
        if (store->ops->stat(store, tri.store_path, &pm) == DAV_OK &&
            pm.kind == DAV_RES_COLLECTION) {
            msg = "cannot overwrite a collection";
            dav_meta_free(&pm);
            goto emit;
        }
        dav_meta_free(&pm);
    }
    /* --- hash verification mirrors the server parser (parse
     * error -> whole request 400): OC-Checksum wins over X-File-MD5 --- */
    if (ph->oc_checksum) {
        if (!nc_checksum_matches(ph->oc_checksum, data, len)) {
            msg = "checksum mismatch";
            goto emit;
        }
    } else if (ph->x_file_md5) {
        char got[129];
        if (nc_digest(NC_ALG_MD5, data, len, got, sizeof(got)) != 0 ||
            !ci_equal(got, ph->x_file_md5)) {
            msg = "md5 mismatch";
            goto emit;
        }
    } else {
        msg = "missing checksum";
        goto emit;
    }
    /* --- quota precheck + parent ensure --- */
    {
        uint64_t quota = dav_store_quota(store);
        if (quota != 0) {
            uint64_t used = nc_subtree_bytes(store, "/");
            uint64_t existing = 0;
            dav_meta_t em;
            dav_meta_init(&em);
            if (store->ops->stat(store, tri.store_path, &em) == DAV_OK && em.kind == DAV_RES_FILE)
                existing = em.size;
            dav_meta_free(&em);
            uint64_t delta = (uint64_t)len > existing ? (uint64_t)len - existing : 0;
            if (used > quota || delta > quota - used) {
                msg = "quota exceeded";
                goto emit;
            }
        }
    }
    if (nc_ensure_parents(store, tri.store_path) != DAV_OK) {
        msg = "cannot create parent collections";
        goto emit;
    }
    {
        dav_meta_t outm;
        dav_meta_init(&outm);
        dav_err_t we = store->ops->write_new(store, tri.store_path, data, len, &outm);
        if (we != DAV_OK) {
            snprintf(msgbuf, sizeof(msgbuf), "write failed (%d)", dav_status_for_err(we));
            msg = msgbuf;
            dav_meta_free(&outm);
            goto emit;
        }
        row.etag = outm.etag ? xstrdup(outm.etag) : xstrdup("");
        dav_meta_free(&outm);
    }
    if (ph->oc_checksum) {
        nc_alg_t a = NC_ALG_NONE;
        char hex[256];
        char normcs[288];
        if (nc_parse_checksum(ph->oc_checksum, &a, hex, sizeof(hex)) == 0) {
            snprintf(normcs, sizeof(normcs), "%s:%s", nc_alg_name(a, false), hex);
            (void)nc_set_checksum(store, tri.store_path, normcs);
        }
    } else if (ph->x_file_md5) {
        (void)nc_set_checksum(store, tri.store_path, ph->x_file_md5);
    }
    /* --- mtime (X-File-Mtime wins over X-OC-Mtime) --- */
    {
        const char *mts = ph->x_file_mtime ? ph->x_file_mtime : ph->x_oc_mtime;
        int64_t mv = 0;
        if (mts && nc_parse_i64(mts, &mv) && mv >= 0) {
            if (nc_set_mtime(store, tri.store_path, mv) == 0)
                row.mtime_ok = true;
        }
    }
    row.fileid = nc_ensure_id(store, tri.store_path);
    ok = true;

emit:
    row.error = !ok;
    if (row.error)
        row.message = xstrdup(msg ? msg : "upload failed");
    if (*nrows == *cap) {
        size_t ncap = *cap ? *cap * 2 : 16;
        nc_bulk_row_t *nr = realloc(*rows, ncap * sizeof(*nr));
        if (!nr) {
            free(row.path);
            free(row.etag);
            free(row.fileid);
            free(row.message);
            return -1;
        }
        *rows = nr;
        *cap = ncap;
    }
    (*rows)[*nrows] = row;
    (*nrows)++;
    return 0;
}

/* POST {mount}/bulk handler. Buffered bodies only: when the adapter
 * spooled the body to body_fd the multipart stream is not
 * addressable here, so the request is refused with 400 and an empty
 * JSON object (server parity for parse failures). Per-file failures
 * still answer 200 with per-file error rows. */
static dav_err_t nc_handle_bulk(dav_store_t *store, const dav_nextcloud_options_t *options,
                                const dav_request_t *req, dav_response_t *resp) {
    resp->status = 200;
    dav_response_set_header(resp, "Content-Type", "application/json; charset=utf-8");
    if (req->body_fd >= 0 || !req->body) {
        ad_buf_append_str(&resp->body, "{}");
        resp->status = 400;
        return DAV_OK;
    }
    char boundary[256];
    if (nc_bulk_parse_boundary(dav_request_header(req, "Content-Type"), boundary,
                               sizeof(boundary)) != 0) {
        ad_buf_append_str(&resp->body, "{}");
        resp->status = 400;
        return DAV_OK;
    }
    /* delimiter: "--B\r\n", closing: "--B--" (server is CRLF-strict;
     * LF-only bodies are tolerated in the delimiter skip below) */
    char delim[280];
    int dn = snprintf(delim, sizeof(delim), "--%s", boundary);
    if (dn < 0 || (size_t)dn >= sizeof(delim)) {
        ad_buf_append_str(&resp->body, "{}");
        resp->status = 400;
        return DAV_OK;
    }
    size_t dlen = (size_t)dn;

    const char *body = req->body;
    size_t blen = req->body_len;
    size_t pos = 0;
    /* skip any preamble up to the first delimiter */
    bool found = false;
    for (size_t i = 0; i + dlen <= blen; i++) {
        if (memcmp(body + i, delim, dlen) == 0) {
            pos = i;
            found = true;
            break;
        }
    }
    if (!found) {
        ad_buf_append_str(&resp->body, "{}");
        resp->status = 400;
        return DAV_OK;
    }

    nc_bulk_row_t *rows = NULL;
    size_t nrows = 0, cap = 0;
    size_t nparts = 0; /* parts parsed (cap accounting; rows may lag) */
    bool parse_error = false;

    while (true) {
        /* pos sits at "--B"; classify: part delimiter or closing */
        size_t after = pos + dlen;
        if (after + 1 < blen && body[after] == '-' && body[after + 1] == '-') {
            /* closing delimiter "--B--": done (trailing CRLF ignored) */
            break;
        }
        /* consume CRLF (or LF) after the delimiter */
        if (after + 1 < blen && body[after] == '\r' && body[after + 1] == '\n')
            after += 2;
        else if (after < blen && body[after] == '\n')
            after += 1;
        else {
            parse_error = true;
            break;
        }
        /* the part cap counts parts parsed in this request (not
           rows kept): the counter advances below even for parts
           that produced error rows */
        if (nparts >= NC_BULK_MAX_PARTS) {
            parse_error = true;
            break;
        }
        /* ---- part headers ---- */
        nc_bulk_part_headers_t ph;
        memset(&ph, 0, sizeof(ph));
        size_t p = after;
        bool headers_done = false;
        while (p < blen) {
            /* find end of line */
            size_t eol = p;
            while (eol < blen && body[eol] != '\n')
                eol++;
            if (eol >= blen) {
                p = eol;
                break;
            }
            size_t llen = eol - p;
            size_t content_end = p + llen;
            if (content_end > p && body[content_end - 1] == '\r')
                content_end--;
            if (content_end == p) {
                /* blank line: headers end, content starts after LF */
                headers_done = true;
                p = eol + 1;
                break;
            }
            /* "key: value" */
            size_t colon = p;
            while (colon < content_end && body[colon] != ':')
                colon++;
            if (colon >= content_end) {
                parse_error = true;
                break;
            }
            size_t kend = colon;
            while (kend > p && (body[kend - 1] == ' ' || body[kend - 1] == '\t'))
                kend--;
            size_t kstart = p;
            while (kstart < kend && (body[kstart] == ' ' || body[kstart] == '\t'))
                kstart++;
            size_t vstart = colon + 1;
            while (vstart < content_end && (body[vstart] == ' ' || body[vstart] == '\t'))
                vstart++;
            size_t vend = content_end;
            while (vend > vstart && (body[vend - 1] == ' ' || body[vend - 1] == '\t'))
                vend--;
            /* vstart <= vend always holds here: vstart stops at the
             * first non-blank (or content_end) and vend starts at
             * content_end and retreats only over blanks vstart has
             * already passed, so no empty-value guard is needed. */
            char *vbuf = ad_xstrndup(body + vstart, vend - vstart);
            if (!vbuf) {
                parse_error = true;
                break;
            }
            /* set_header fails only on allocation failure; vbuf is
             * still owned by this loop either way */
            (void)nc_bulk_part_set_header(&ph, body + kstart, kend - kstart, vbuf);
            free(vbuf);
            p = eol + 1;
        }
        if (parse_error || !headers_done) {
            parse_error = true;
            nc_bulk_part_headers_free(&ph);
            break;
        }
        /* ---- part content (framed by Content-Length) ---- */
        if (!ph.has_content_length) {
            parse_error = true;
            nc_bulk_part_headers_free(&ph);
            break;
        }
        uint64_t plen = 0;
        if (!nc_parse_u64(ph.content_length, &plen) || plen > (uint64_t)(blen - p)) {
            parse_error = true;
            nc_bulk_part_headers_free(&ph);
            break;
        }
        const char *data = body + p;
        size_t dlen_part = (size_t)plen;
        size_t next = p + dlen_part;
        /* after content: expect CRLF (or LF) then "--B" */
        size_t probe = next;
        if (probe + 1 < blen && body[probe] == '\r' && body[probe + 1] == '\n')
            probe += 2;
        else if (probe < blen && body[probe] == '\n')
            probe += 1;
        else {
            parse_error = true;
            nc_bulk_part_headers_free(&ph);
            break;
        }
        if (probe + dlen > blen || memcmp(body + probe, delim, dlen) != 0) {
            parse_error = true;
            nc_bulk_part_headers_free(&ph);
            break;
        }
        if (dav_nextcloud_bulk_process_part(store, options, &ph, data, dlen_part, &rows, &nrows,
                                            &cap) != 0) {
            nc_bulk_part_headers_free(&ph);
            nc_bulk_rows_free(rows, nrows);
            resp->status = 500;
            ad_buf_clear(&resp->body);
            return DAV_OK;
        }
        nc_bulk_part_headers_free(&ph);
        nparts++;
        pos = probe;
    }

    (void)dav_nextcloud_bulk_render(rows, nrows, resp);
    nc_bulk_rows_free(rows, nrows);
    if (parse_error)
        resp->status = 400;
    return DAV_OK;
}

/* Map a public Destination (under the NC mount) to (target kind,
 * store path). Returns 0 ok. */
static int nc_destination_route(const dav_nextcloud_options_t *opt, const dav_request_t *req,
                                nc_route_info_t *ri) {
    char dst[DAV_MAX_PATH];
    if (!nc_parse_destination(req, dst, sizeof(dst)))
        return -1;
    return nc_route(opt, dst, ri) == NC_ROUTE_NONE ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* dispatch                                                           */
/* ------------------------------------------------------------------ */

int dav_nextcloud_sweep_uploads(dav_store_t *store, const dav_nextcloud_options_t *options) {
    if (!store)
        return -1;
    dav_store_t *up = nc_open_upload_store(store);
    if (!up)
        return -1;
    int removed = nc_sweep_store(up, nc_upload_expiry_seconds(options));
    dav_store_close(up);
    return removed;
}

bool dav_nextcloud_is_request(const dav_nextcloud_options_t *options, const dav_request_t *req) {
    if (!req || !req->path)
        return false;
    nc_route_info_t ri;
    return nc_route(options, req->path, &ri) != NC_ROUTE_NONE;
}

dav_err_t dav_nextcloud_dispatch(dav_store_t *store, const dav_request_t *req,
                                 const dav_nextcloud_options_t *options, dav_response_t *resp) {
    if (!store || !req || !req->method || !req->path || !resp)
        return DAV_ERR_INVALID;
    nc_route_info_t ri;
    if (nc_route(options, req->path, &ri) == NC_ROUTE_NONE)
        return DAV_ERR_NOSUPP;

    const char *method = req->method;
    if (ri.route == NC_ROUTE_BULK) {
        if (strcmp(method, "POST") != 0) {
            resp->status = 405;
            dav_response_set_header(resp, "Allow", "POST");
            return DAV_OK;
        }
        return nc_handle_bulk(store, options, req, resp);
    }
    bool is_propfind = strcmp(method, "PROPFIND") == 0;
    bool is_put = strcmp(method, "PUT") == 0;
    bool is_mkcol = strcmp(method, "MKCOL") == 0;
    bool is_move = strcmp(method, "MOVE") == 0;
    bool is_get_head = strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0;

    /* A shallow copy of the request with the translated path; headers
     * and body are shared (never mutated by dispatch). */
    dav_request_t r = *req;
    char *orig_path = req->path;
    r.path = xstrdup(ri.store_path);
    if (!r.path)
        return DAV_ERR_NOMEM;

    /* ---------------- uploads area ---------------- */
    if (ri.route == NC_ROUTE_UPLOADS) {
        dav_store_t *up = nc_open_upload_store(store);
        if (!up) {
            free(r.path);
            r.path = orig_path;
            resp->status = 501;
            return DAV_OK;
        }
        /* Opportunistic expiry sweep of abandoned sessions,
           throttled to once a minute per process and never on the
           request's own session path. */
        {
            static _Thread_local time_t last_sweep;
            time_t now = time(NULL);
            if (now - last_sweep >= 60) {
                last_sweep = now;
                (void)nc_sweep_store(up, nc_upload_expiry_seconds(options));
            }
        }
        char session[DAV_MAX_PATH];
        int okpath = nc_upload_session_path(ri.user, ri.upload_id, session, sizeof(session));
        if (okpath != 0) {
            dav_store_close(up);
            free(r.path);
            r.path = orig_path;
            resp->status = 400;
            return DAV_OK;
        }
        dav_err_t rc = DAV_OK;
        if (is_mkcol) {
            /* MKCOL creates the session; Destination is required by
             * the protocol but the session itself is addressable, so
             * we only require it to be present. */
            if (!dav_request_header(req, "Destination")) {
                resp->status = 400;
                dav_store_close(up);
                free(r.path);
                r.path = orig_path;
                return DAV_OK;
            }
            /* OC-Total-Length precheck (quota is unlimited here, so
             * no 507; parse errors are ignored like the server does
             * for unknown quota). */
            uint64_t tl = 0;
            (void)nc_parse_u64(dav_request_header(req, "OC-Total-Length"), &tl);
            (void)tl;
            if (nc_exists(up, ri.store_path)) {
                /* MKCOL on an existing session collection. */
                dav_meta_t m;
                dav_meta_init(&m);
                bool coll =
                    up->ops->stat(up, ri.store_path, &m) == DAV_OK && m.kind == DAV_RES_COLLECTION;
                dav_meta_free(&m);
                (void)coll;
                resp->status = 405;
            } else {
                /* ensure /{user} then the session */
                char usrp[DAV_MAX_PATH];
                snprintf(usrp, sizeof(usrp), "/%s", ri.user);
                if (!nc_exists(up, usrp))
                    (void)up->ops->mkcol(up, usrp);
                dav_err_t e = up->ops->mkcol(up, ri.store_path);
                resp->status = (e == DAV_OK) ? 201 : dav_status_for_err(e);
            }
        } else if (is_put) {
            /* chunk PUT: basename must be numeric 1..10000 */
            size_t bl = 0;
            const char *bn = ad_path_basename(ri.store_path, &bl);
            char base[64];
            if (bl >= sizeof(base))
                bl = sizeof(base) - 1;
            memcpy(base, bn, bl);
            base[bl] = '\0';
            long cn = 0;
            if (!dav_nextcloud_chunk_name(base, &cn)) {
                resp->status = 400;
            } else if (!nc_exists(up, session)) {
                resp->status = 409;
            } else {
                dav_meta_t outm;
                dav_meta_init(&outm);
                dav_err_t e = up->ops->write_new(up, ri.store_path, req->body ? req->body : "",
                                                 req->body_len, &outm);
                dav_meta_free(&outm);
                if (e != DAV_OK) {
                    resp->status = dav_status_for_err(e);
                } else {
                    resp->status = 201;
                    /* touch session mtime (sliding expiry anchor) */
                    (void)nc_set_mtime(up, session, (int64_t)time(NULL));
                }
            }
        } else if (is_move) {
            /* MOVE {session}/.file -> Destination under files/… */
            size_t bl = 0;
            const char *bn = ad_path_basename(ri.store_path, &bl);
            bool is_file_final = bl == 5 && memcmp(bn, ".file", 5) == 0;
            if (!is_file_final) {
                resp->status = 400;
            } else if (!nc_exists(up, session)) {
                resp->status = 404;
            } else {
                nc_route_info_t dri;
                if (nc_destination_route(options, req, &dri) != 0 || dri.route != NC_ROUTE_FILES) {
                    resp->status = 400;
                } else {
                    /* parent of destination must exist */
                    char parent[DAV_MAX_PATH];
                    size_t pbl = 0;
                    const char *pbn = ad_path_basename(dri.store_path, &pbl);
                    size_t plen = (size_t)(pbn - dri.store_path);
                    if (plen <= 1) {
                        snprintf(parent, sizeof(parent), "/");
                    } else {
                        size_t n = plen - 1;
                        if (n >= sizeof(parent))
                            n = sizeof(parent) - 1;
                        memcpy(parent, dri.store_path, n);
                        parent[n] = '\0';
                    }
                    dav_meta_t pm;
                    dav_meta_init(&pm);
                    bool pok = store->ops->stat(store, parent, &pm) == DAV_OK &&
                               pm.kind == DAV_RES_COLLECTION;
                    dav_meta_free(&pm);
                    if (!pok) {
                        resp->status = 409;
                    } else {
                        /* checksum verification over the assembled
                         * content happens before the write: assemble
                         * into an ad_buf first is done inside
                         * nc_assemble; verify here by pre-reading the
                         * concatenation is duplicated work, so instead
                         * assemble, then verify against the written
                         * body and roll back on mismatch. */
                        bool existed = nc_exists(store, dri.store_path);
                        int st = 0;
                        if (nc_assemble(up, store, session, dri.store_path, &st) != 0) {
                            resp->status = st ? st : 500;
                        } else {
                            /* verify OC-Checksum if supplied */
                            bool bad = false;
                            const char *cs = dav_request_header(req, "OC-Checksum");
                            if (cs) {
                                ad_buf_t whole;
                                ad_buf_init(&whole);
                                dav_meta_t wm;
                                dav_meta_init(&wm);
                                dav_err_t re =
                                    store->ops->read_all(store, dri.store_path, &whole, &wm);
                                dav_meta_free(&wm);
                                if (re == DAV_OK) {
                                    if (!nc_checksum_matches(cs, whole.data, whole.len))
                                        bad = true;
                                    else {
                                        nc_alg_t a = NC_ALG_NONE;
                                        char hex[256];
                                        char norm[288];
                                        if (nc_parse_checksum(cs, &a, hex, sizeof(hex)) == 0) {
                                            snprintf(norm, sizeof(norm), "%s:%s",
                                                     nc_alg_name(a, false), hex);
                                            (void)nc_set_checksum(store, dri.store_path, norm);
                                        }
                                    }
                                }
                                ad_buf_free(&whole);
                            }
                            if (bad) {
                                /* roll back: remove the assembled file,
                                 * keep the session for a retry */
                                (void)store->ops->remove(store, dri.store_path);
                                resp->status = 400;
                            } else {
                                /* X-OC-MTime/CTime on the MOVE */
                                const char *mt = dav_request_header(req, "X-OC-MTime");
                                if (mt) {
                                    int64_t v = 0;
                                    if (nc_parse_i64(mt, &v) && v >= 0) {
                                        (void)nc_set_mtime(store, dri.store_path, v);
                                        dav_response_set_header(resp, "X-OC-MTime", "accepted");
                                    }
                                }
                                const char *ct = dav_request_header(req, "X-OC-CTime");
                                if (ct) {
                                    dav_response_set_header(resp, "X-OC-CTime", "accepted");
                                }
                                /* X-Hash answers over the assembled body */
                                const char *xh = dav_request_header(req, "X-Hash");
                                if (xh && xh[0]) {
                                    ad_buf_t whole;
                                    ad_buf_init(&whole);
                                    dav_meta_t wm;
                                    dav_meta_init(&wm);
                                    if (store->ops->read_all(store, dri.store_path, &whole, &wm) ==
                                        DAV_OK) {
                                        char hex[129];
                                        if ((ci_equal(xh, "all") || ci_equal(xh, "md5")) &&
                                            nc_digest(NC_ALG_MD5, whole.data, whole.len, hex,
                                                      sizeof(hex)) == 0)
                                            dav_response_set_header(resp, "X-Hash-MD5", hex);
                                        if ((ci_equal(xh, "all") || ci_equal(xh, "sha1")) &&
                                            nc_digest(NC_ALG_SHA1, whole.data, whole.len, hex,
                                                      sizeof(hex)) == 0)
                                            dav_response_set_header(resp, "X-Hash-SHA1", hex);
                                        if ((ci_equal(xh, "all") || ci_equal(xh, "sha256")) &&
                                            nc_digest(NC_ALG_SHA256, whole.data, whole.len, hex,
                                                      sizeof(hex)) == 0)
                                            dav_response_set_header(resp, "X-Hash-SHA256", hex);
                                    }
                                    dav_meta_free(&wm);
                                    ad_buf_free(&whole);
                                }
                                resp->status = existed ? 204 : 201;
                                {
                                    char *id = nc_ensure_id(store, dri.store_path);
                                    if (id) {
                                        dav_response_set_header(resp, "OC-FileId", id);
                                        free(id);
                                    }
                                    dav_meta_t m;
                                    dav_meta_init(&m);
                                    if (store->ops->stat(store, dri.store_path, &m) == DAV_OK &&
                                        m.etag)
                                        dav_response_set_header(resp, "OC-Etag", m.etag);
                                    dav_meta_free(&m);
                                }
                                /* drop the whole session */
                                (void)nc_remove_tree(up, session);
                            }
                        }
                    }
                }
            }
        } else if (strcmp(method, "DELETE") == 0) {
            /* deleting the session (or a chunk) cancels the upload */
            if (strcmp(ri.store_path, session) == 0) {
                dav_err_t e =
                    nc_exists(up, session) ? nc_remove_tree(up, session) : DAV_ERR_NOTFOUND;
                resp->status = (e == DAV_OK) ? 204 : dav_status_for_err(e);
            } else {
                dav_err_t e = up->ops->remove(up, ri.store_path);
                resp->status = (e == DAV_OK) ? 204 : dav_status_for_err(e);
            }
        } else if (is_get_head || strcmp(method, "COPY") == 0) {
            /* intermediate uploads are not readable; COPY into the
             * upload area is refused the same way */
            resp->status = 403;
        } else if (is_propfind) {
            /* PROPFIND on the upload area behaves like ordinary DAV
             * over the upload store. */
            rc = nc_handle_propfind(up, up, &r, ri.mount, ri.store_path, true, resp);
            (void)rc;
        } else {
            /* OPTIONS and anything else: ordinary dispatch on the
             * upload store. */
            rc = dav_dispatch(up, &r, ri.mount, resp);
            (void)rc;
        }
        dav_store_close(up);
        free(r.path);
        r.path = orig_path;
        return DAV_OK;
    }

    /* ---------------- files / aliases ---------------- */
    if (is_propfind) {
        dav_err_t rc = nc_handle_propfind(store, NULL, &r, ri.mount, ri.store_path, false, resp);
        free(r.path);
        r.path = orig_path;
        return rc;
    }

    if (is_put) {
        /* AutoMkcol + OC-Total-Length precheck */
        const char *am = dav_request_header(req, "X-NC-WebDAV-AutoMkcol");
        if (am && strcmp(am, "1") == 0) {
            dav_err_t e = nc_ensure_parents(store, ri.store_path);
            if (e != DAV_OK) {
                resp->status = dav_status_for_err(e);
                free(r.path);
                r.path = orig_path;
                return DAV_OK;
            }
        }
        const char *tlh = dav_request_header(req, "OC-Total-Length");
        if (tlh) {
            uint64_t tl = 0;
            uint64_t quota = dav_store_quota(store);
            if (quota != 0 && nc_parse_u64(tlh, &tl)) {
                /* Early 507 when the declared total alone cannot
                 * fit: usage under the user's root plus the total
                 * would exceed the quota. The chunk writes and the
                 * assembly MOVE still pass through core quota
                 * enforcement, so this is a fast reject, not the
                 * only check. */
                uint64_t used = nc_subtree_bytes(store, "/");
                if (tl > quota || used > quota - tl) {
                    resp->status = 507;
                    free(r.path);
                    r.path = orig_path;
                    return DAV_OK;
                }
            }
        }
        bool existed = nc_exists(store, ri.store_path);
        (void)dav_dispatch(store, &r, ri.mount, resp);
        free(r.path);
        r.path = orig_path;
        if ((resp->status == 201 || resp->status == 204)) {
            if (!nc_put_post(store, req, resp, ri.store_path, req->body ? req->body : "",
                             req->body_len, existed)) {
                /* checksum mismatch: remove the just-written file */
                (void)store->ops->remove(store, ri.store_path);
                nc_clear_id(store, ri.store_path);
                resp->status = 400;
                ad_buf_clear(&resp->body);
            } else {
                /* OC-FileId / X-NC-OwnerId / X-NC-Permissions on
                 * creation (and useful on overwrite too). */
                char *id = nc_ensure_id(store, ri.store_path);
                if (id) {
                    dav_response_set_header(resp, "OC-FileId", id);
                    free(id);
                }
                if (options && options->user)
                    dav_response_set_header(resp, "X-NC-OwnerId", options->user);
                dav_response_set_header(resp, "X-NC-Permissions", "RGDNVW");
                if (dav_response_header(resp, "ETag"))
                    dav_response_set_header(resp, "OC-Etag", dav_response_header(resp, "ETag"));
            }
        }
        return DAV_OK;
    }

    if (is_mkcol) {
        (void)dav_dispatch(store, &r, ri.mount, resp);
        free(r.path);
        r.path = orig_path;
        if (resp->status == 201) {
            char *id = nc_ensure_id(store, ri.store_path);
            if (id) {
                dav_response_set_header(resp, "OC-FileId", id);
                free(id);
            }
            if (options && options->user)
                dav_response_set_header(resp, "X-NC-OwnerId", options->user);
            dav_response_set_header(resp, "X-NC-Permissions", "RGDNVWCK");
        }
        return DAV_OK;
    }

    if (is_move || strcmp(method, "COPY") == 0) {
        /* Whole uploads sessions are handled above; here the source
         * is in the files area. The Destination header names a public
         * path under the NC mount: translate it to mount+store_path
         * in a shallow-copied header array (the caller's request is
         * never mutated) and dispatch. */
        nc_route_info_t dri;
        bool dst_ok = nc_destination_route(options, req, &dri) == 0;
        dav_header_t *hdrs_copy = NULL;
        const dav_header_t *saved_headers = r.headers;
        size_t saved_nheaders = r.nheaders;
        const char *saved_dst_value = NULL;
        size_t dst_idx = 0;
        if (dst_ok && r.nheaders > 0) {
            hdrs_copy = malloc(r.nheaders * sizeof(*hdrs_copy));
            if (!hdrs_copy) {
                free(r.path);
                r.path = orig_path;
                return DAV_ERR_NOMEM;
            }
            memcpy(hdrs_copy, r.headers, r.nheaders * sizeof(*hdrs_copy));
            for (size_t i = 0; i < r.nheaders; i++) {
                if (ci_equal(hdrs_copy[i].name, "Destination")) {
                    char nh[DAV_MAX_PATH + 256];
                    /* mount + store_path partition the Destination
                       path, whose length is DAV_MAX_PATH-capped by
                       routing (both fields are snprintf-bounded
                       slices of that one path), so the join always
                       fits nh */
                    size_t mlen = strlen(dri.mount);
                    size_t plen = strlen(dri.store_path);
                    memcpy(nh, dri.mount, mlen);
                    memcpy(nh + mlen, dri.store_path, plen + 1);
                    /* The caller's string stays owned by the caller:
                     * save it, swap in our translated copy, and put
                     * the original back after dispatch. */
                    saved_dst_value = hdrs_copy[i].value;
                    hdrs_copy[i].value = xstrdup(nh);
                    dst_idx = i;
                }
            }
            r.headers = hdrs_copy;
        }
        bool src_existed = nc_exists(store, ri.store_path);
        char *src_checksum = src_existed ? nc_get_checksum(store, ri.store_path) : NULL;
        (void)dav_dispatch(store, &r, ri.mount, resp);
        r.headers = saved_headers;
        (void)saved_nheaders;
        if (hdrs_copy) {
            if (saved_dst_value) {
                /* free our translated copy, restore the caller's
                 * original Destination string */
                free(hdrs_copy[dst_idx].value);
                hdrs_copy[dst_idx].value = (char *)saved_dst_value;
            }
            free(hdrs_copy);
        }
        free(r.path);
        r.path = orig_path;
        if ((resp->status == 201 || resp->status == 204) && dst_ok) {
            if (is_move) {
                /* fs sidecar moved with the resource: oc:id and
                 * oc:checksum already travel. */
                if (src_checksum) {
                    char *have = nc_get_checksum(store, dri.store_path);
                    if (!have)
                        (void)nc_set_checksum(store, dri.store_path, src_checksum);
                    free(have);
                }
            } else {
                /* COPY: fs copied the sidecar; regenerate id so the
                 * copy is a distinct node (content identical). */
                char nid[32];
                nc_new_id(nid, sizeof(nid));
                (void)nc_set_id(store, dri.store_path, nid);
            }
            char *id = nc_get_id(store, dri.store_path);
            if (id) {
                dav_response_set_header(resp, "OC-FileId", id);
                free(id);
            }
            dav_meta_t m;
            dav_meta_init(&m);
            if (store->ops->stat(store, dri.store_path, &m) == DAV_OK && m.etag)
                dav_response_set_header(resp, "OC-Etag", m.etag);
            dav_meta_free(&m);
        }
        free(src_checksum);
        return DAV_OK;
    }

    /* everything else (GET/HEAD/DELETE/OPTIONS/LOCK/UNLOCK/REPORT/
     * PROPPATCH/MKCALENDAR): ordinary dispatch with the public mount
     * so hrefs carry the Nextcloud prefix. */
    {
        bool was_delete = strcmp(method, "DELETE") == 0;
        (void)dav_dispatch(store, &r, ri.mount, resp);
        free(r.path);
        r.path = orig_path;
        if (was_delete && (resp->status == 204 || resp->status == 200)) {
            nc_clear_id(store, ri.store_path);
        }
        if (is_get_head && (resp->status == 200 || resp->status == 206)) {
            /* OC-Checksum response header when stored. */
            char *cs = nc_get_checksum(store, ri.store_path);
            if (cs) {
                nc_alg_t a = NC_ALG_NONE;
                char hex[256];
                char norm[288];
                if (nc_parse_checksum(cs, &a, hex, sizeof(hex)) == 0) {
                    snprintf(norm, sizeof(norm), "%s:%s", nc_alg_name(a, false), hex);
                    dav_response_set_header(resp, "OC-Checksum", norm);
                }
                free(cs);
            }
            char *id = nc_get_id(store, ri.store_path);
            if (id) {
                dav_response_set_header(resp, "OC-FileId", id);
                free(id);
            }
        }
        return DAV_OK;
    }
}
