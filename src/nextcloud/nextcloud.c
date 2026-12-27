#define _GNU_SOURCE 1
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
#include "alldav/auth.h" /* app-password mint for the login flow */
#include "alldav/util.h"
#include "alldav/xml.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/sysctl.h>
#endif

/* Internal core surface shared with libdavcore (not installed). */
#include "../core/internal.h"

extern char **environ;

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

/* One bounded diagnostic line through the options diag sink
 * (NULL sink = silent). Messages must never carry credentials,
 * tokens, or bodies -- callers pass store paths, principals,
 * and error codes only. */
static void nc_diag(const dav_nextcloud_options_t *options, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
static void nc_diag(const dav_nextcloud_options_t *options, const char *fmt, ...) {
    if (!options || !options->diag)
        return;
    char msg[640];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    options->diag(options->diag_ud, msg);
}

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

/* EXIF capture metadata (docs/search.md Sec. 6.3): on PUT of a
 * JPEG (or HEIF/AVIF file) the capture stamp is extracted once
 * and persisted as the
 * nc:metadata-photos-original_date_time dead prop (bare epoch
 * seconds, the shape the iOS media search compares against), so
 * PROPFIND/SEARCH collect never opens the file. Invalidation: a
 * sidecar stamp of "size:mtime_ns" next to the value lets collect
 * detect an out-of-band rewrite (same-filesystem edit bypassing
 * PUT) and re-extract lazily. GPS coordinates persist alongside
 * as the nc:metadata-photos-gps dead prop (raw XML fragment,
 * stock wire shape). HEIF extraction deliberately diverges from
 * stock, whose PHP exif reader cannot parse HEIF containers at
 * all (see src/util/exif.c). Live-photo pairing stays a
 * client-written dead prop (nc:metadata-files-live-photo),
 * echoed verbatim by core dead-prop handling; stock
 * synthesises no pairing. */
#define NC_EXIF_ORIG_QNAME "nc:metadata-photos-original_date_time"
#define NC_GPS_QNAME "nc:metadata-photos-gps"
#define NC_EXIF_STAMP_NS "urn:alldav:internal"
#define NC_EXIF_STAMP_LOCAL "exif-stamp"

/* Format a double the way PHP stringifies floats at precision
 * 14: %.14g, with exponent output normalised to PHP's shape
 * ("1.0E-5": uppercase E, no zero-padded exponent, mantissa
 * always carries a decimal point). Values stock emits in
 * metadata-photos-gps compare equal this way. */
static void nc_fmt_php_float(char *out, size_t cap, double v) {
    char tmp[40];
    snprintf(tmp, sizeof(tmp), "%.14g", v);
    char *e = strchr(tmp, 'e');
    if (!e) {
        snprintf(out, cap, "%s", tmp);
        return;
    }
    size_t mlen = (size_t)(e - tmp);
    long expv = strtol(e + 1, NULL, 10);
    if (memchr(tmp, '.', mlen))
        snprintf(out, cap, "%.*sE%ld", (int)mlen, tmp, expv);
    else
        snprintf(out, cap, "%.*s.0E%ld", (int)mlen, tmp, expv);
}

/* Build the metadata-photos-gps value: the raw XML fragment
 * stock's serializer emits from its EXIF metadata array,
 * <latitude>..<longitude>[<altitude>..], numbers formatted as
 * PHP float strings. */
static void nc_format_gps_value(char *out, size_t cap, const ad_exif_t *ex) {
    char lat[40], lon[40], alt[40];
    nc_fmt_php_float(lat, sizeof(lat), ex->latitude);
    nc_fmt_php_float(lon, sizeof(lon), ex->longitude);
    if (ex->has_altitude) {
        nc_fmt_php_float(alt, sizeof(alt), ex->altitude);
        snprintf(out, cap,
                 "<latitude>%s</latitude><longitude>%s</longitude><altitude>%s</altitude>", lat,
                 lon, alt);
    } else {
        snprintf(out, cap, "<latitude>%s</latitude><longitude>%s</longitude>", lat, lon);
    }
}

/* Read up to cap bytes of a file resource through the store. */
static int nc_read_head(dav_store_t *store, const char *path, unsigned char *buf, size_t cap,
                        size_t *out_len) {
    *out_len = 0;
    /* caller guarantees open_read is present */
    int fd = -1;
    dav_meta_t m;
    dav_meta_init(&m);
    dav_err_t err = DAV_ERR_IO;
    if (store->ops->open_read(store, path, &fd, &m, &err) != DAV_OK || fd < 0) {
        dav_meta_free(&m);
        return -1;
    }
    dav_meta_free(&m);
    size_t done = 0;
    while (done < cap) {
        ssize_t r = read(fd, buf + done, cap - done);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        done += (size_t)r;
    }
    close(fd);
    *out_len = done;
    return 0;
}

static bool nc_is_jpeg_head(const unsigned char *p, size_t n) {
    return n >= 4 && p[0] == 0xff && p[1] == 0xd8 && p[2] == 0xff && (p[3] & 0xf0) == 0xe0;
}

/* HEIF/AVIF-family content types carrying an ISOBMFF Exif item
 * (the brand family the preview helper routes to libheif).
 * Stock extracts nothing from these -- its PHP exif reader
 * returns false for HEIF containers -- so parsing them here is
 * a deliberate divergence (see src/util/exif.c). */
static bool nc_is_heif_content_type(const char *ct) {
    return ct && (strcmp(ct, "image/heic") == 0 || strcmp(ct, "image/heif") == 0 ||
                  strcmp(ct, "image/avif") == 0);
}

static bool nc_is_heif_head(const unsigned char *p, size_t n) {
    static const char *const brands[] = {"heic", "heix", "hevc", "hevx", "heim", "heis",
                                         "hevm", "hevs", "mif1", "mif2", "avif", "avis"};
    if (n < 12 || memcmp(p + 4, "ftyp", 4) != 0)
        return false;
    for (size_t i = 0; i < sizeof(brands) / sizeof(brands[0]); i++)
        if (memcmp(p + 8, brands[i], 4) == 0)
            return true;
    return false;
}

/* Dispatch by container magic; -1 when neither parses. */
static int nc_exif_parse_any(const unsigned char *p, size_t n, ad_exif_t *ex) {
    if (nc_is_jpeg_head(p, n))
        return ad_exif_parse_jpeg(p, n, ex);
    if (nc_is_heif_head(p, n))
        return ad_exif_parse_heif(p, n, ex);
    return -1;
}

/* Lazy-read window for HEIF heads: the meta box sits near the
 * front of phone files, but iloc extents can point deeper than
 * the JPEG 64 KiB window; 1 MiB covers the container index and
 * the Exif item on real-world files. Extents beyond the window
 * read as absent (fallback then applies). */
#define NC_EXIF_HEIF_HEAD_MAX (1u << 20)

/* (Re)extract capture metadata for path from its head bytes and
 * persist value + stamp dead props. Returns 1 when a capture
 * stamp is now persisted (*epoch_out set), 0 when the file has no
 * usable EXIF capture stamp (any previous value cleared), -1 when
 * nothing could be read (previous props left untouched). The
 * identity stamp is written last, so collect retries a failed
 * extract rather than caching absence. When GPS coordinates are
 * present they persist as the metadata-photos-gps dead prop
 * (gpsbuf/gpscap carry the same fresh value back to collect);
 * the GPS prop is cleared whenever the stamp is cleared. */
static int nc_exif_extract_and_store(dav_store_t *store, const char *path, const dav_meta_t *meta,
                                     int64_t *epoch_out, char *gpsbuf, size_t gpscap) {
    *epoch_out = 0;
    if (gpsbuf && gpscap)
        gpsbuf[0] = '\0';
    if (!(store->caps & DAV_CAP_DEAD_PROPS) || !store->ops->props_set || !store->ops->open_read)
        return -1;
    /* HEIF containers get the wider head window (see
     * NC_EXIF_HEIF_HEAD_MAX); everything else keeps the stack
     * 64 KiB. The content-type picks the window before any byte
     * is read; the magic check below still decides parseability. */
    bool heif_ct = nc_is_heif_content_type(meta->content_type);
    unsigned char stack_head[65536];
    unsigned char *head = stack_head;
    size_t head_cap = sizeof(stack_head);
    if (heif_ct) {
        head = malloc(NC_EXIF_HEIF_HEAD_MAX);
        if (!head)
            return -1;
        head_cap = NC_EXIF_HEIF_HEAD_MAX;
    }
    size_t n = 0;
    if (nc_read_head(store, path, head, head_cap, &n) != 0) {
        if (heif_ct)
            free(head);
        return -1;
    }
    bool is_jpeg = nc_is_jpeg_head(head, n);
    bool is_heif = nc_is_heif_head(head, n);
    if (!is_jpeg && !is_heif) {
        /* Readable, but definitively not JPEG/HEIF: the previous
         * contents are gone, so clear rather than serve stale. */
        char stamp[64];
        snprintf(stamp, sizeof(stamp), "%llu:%lld", (unsigned long long)meta->size,
                 (long long)meta->mtime_ns);
        (void)store->ops->props_set(store, path, NC_EXIF_ORIG_QNAME, DAV_NS_NEXTCLOUD,
                                    "metadata-photos-original_date_time", NULL);
        (void)store->ops->props_set(store, path, NC_GPS_QNAME, DAV_NS_NEXTCLOUD,
                                    "metadata-photos-gps", NULL);
        (void)store->ops->props_set(store, path, "ad:exif-stamp", NC_EXIF_STAMP_NS,
                                    NC_EXIF_STAMP_LOCAL, stamp);
        if (heif_ct)
            free(head);
        return 0;
    }
    ad_exif_t ex;
    memset(&ex, 0, sizeof(ex)); /* parsers zero it too; belt and braces
                                   for the HEIF-failure fall-through below */
    int prc = nc_exif_parse_any(head, n, &ex);
    if (heif_ct)
        free(head);
    if (prc != 0 && is_jpeg)
        return -1; /* JPEG parse failure: retry next collect, as before */
    /* HEIF parse failure inside the window is definitive for
     * this identity (no Exif item, or its extent lies beyond
     * the window): fall through with the zeroed record so the
     * cleared pair + stamp are stored and collect does not
     * re-walk the container per request. */
    char stamp[64];
    snprintf(stamp, sizeof(stamp), "%llu:%lld", (unsigned long long)meta->size,
             (long long)meta->mtime_ns);
    int rc = 0;
    if (ex.has_original) {
        char vb[32];
        snprintf(vb, sizeof(vb), "%lld", (long long)ex.original_epoch);
        (void)store->ops->props_set(store, path, NC_EXIF_ORIG_QNAME, DAV_NS_NEXTCLOUD,
                                    "metadata-photos-original_date_time", vb);
        *epoch_out = ex.original_epoch;
        rc = 1;
    } else {
        (void)store->ops->props_set(store, path, NC_EXIF_ORIG_QNAME, DAV_NS_NEXTCLOUD,
                                    "metadata-photos-original_date_time", NULL);
    }
    if (ex.has_gps) {
        char gv[256];
        nc_format_gps_value(gv, sizeof(gv), &ex);
        (void)store->ops->props_set(store, path, NC_GPS_QNAME, DAV_NS_NEXTCLOUD,
                                    "metadata-photos-gps", gv);
        if (gpsbuf && gpscap)
            snprintf(gpsbuf, gpscap, "%s", gv);
    } else {
        (void)store->ops->props_set(store, path, NC_GPS_QNAME, DAV_NS_NEXTCLOUD,
                                    "metadata-photos-gps", NULL);
    }
    (void)store->ops->props_set(store, path, "ad:exif-stamp", NC_EXIF_STAMP_NS, NC_EXIF_STAMP_LOCAL,
                                stamp);
    return rc;
}

/* PUT-time extraction: fresh bytes are already in hand, so parse
 * them directly. Always refresh the pair (PUT overwrite is an
 * invalidation point): a JPEG without EXIF clears a stale value
 * from the previous contents. */
static void nc_exif_on_put(dav_store_t *store, const char *path, const void *data, size_t len) {
    if (!(store->caps & DAV_CAP_DEAD_PROPS) || !store->ops->props_set)
        return;
    dav_meta_t m;
    dav_meta_init(&m);
    if (store->ops->stat(store, path, &m) != DAV_OK) {
        dav_meta_free(&m);
        return;
    }
    /* HEIF payloads get the wider parse window (the PUT body is
     * already in hand; the cap only bounds the box walk). */
    size_t head_cap =
        nc_is_heif_head((const unsigned char *)data, len) ? NC_EXIF_HEIF_HEAD_MAX : 65536;
    size_t head = len < head_cap ? len : head_cap;
    ad_exif_t ex;
    char vb[32];
    char gv[256];
    const char *val = NULL;
    const char *gpsval = NULL;
    /* Non-JPEG/HEIF payloads leave both NULL: the props_set below clears
     * any stamp from the previous contents (PUT is an invalidation
     * point, and the identity stamp is refreshed either way). */
    if (nc_exif_parse_any((const unsigned char *)data, head, &ex) == 0) {
        if (ex.has_original) {
            snprintf(vb, sizeof(vb), "%lld", (long long)ex.original_epoch);
            val = vb;
        }
        if (ex.has_gps) {
            nc_format_gps_value(gv, sizeof(gv), &ex);
            gpsval = gv;
        }
    }
    (void)store->ops->props_set(store, path, NC_EXIF_ORIG_QNAME, DAV_NS_NEXTCLOUD,
                                "metadata-photos-original_date_time", val);
    (void)store->ops->props_set(store, path, NC_GPS_QNAME, DAV_NS_NEXTCLOUD, "metadata-photos-gps",
                                gpsval);
    char stamp[64];
    snprintf(stamp, sizeof(stamp), "%llu:%lld", (unsigned long long)m.size, (long long)m.mtime_ns);
    (void)store->ops->props_set(store, path, "ad:exif-stamp", NC_EXIF_STAMP_NS, NC_EXIF_STAMP_LOCAL,
                                stamp);
    dav_meta_free(&m);
}

/* Days-from-civil (Howard Hinnant's algorithm), proleptic
 * Gregorian; mirrors the EXIF reader's conversion. */
static int64_t nc_days_from_civil(int y, unsigned m, unsigned d) {
    y -= m <= 2;
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = (unsigned)(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? 0u - 3u : 9u)) + 2u) / 5u + d - 1;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static bool nc_digits(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++)
        if (s[i] < '0' || s[i] > '9')
            return false;
    return true;
}

static unsigned nc_num(const char *s, size_t n) {
    unsigned v = 0;
    for (size_t i = 0; i < n; i++)
        v = v * 10u + (unsigned)(s[i] - '0');
    return v;
}

/* Filename capture-date patterns, mirroring the stock files app
 * fallback chain (after EXIF, before mtime): camera names like
 * IMG_20230715_135947.jpg (stock regex ^[A-Z]{3,4}_(\d{8}_\d{6}))
 * and dashed stamps like 2023-07-15-13-59-47.jpg (stock regex
 * ^(\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}).+). Parsed as UTC wall
 * clock, like the EXIF stamp. Returns false when neither pattern
 * matches (or the fields are out of range). */
static bool nc_filename_capture_epoch(const char *name, int64_t *out) {
    if (!name || !name[0])
        return false;
    int year = 0;
    unsigned mo = 0, d = 0, h = 0, mi = 0, se = 0;
    /* Dashed stamp: 19 chars "YYYY-MM-DD-HH-MM-SS" plus at least
     * one trailing character (stock's trailing .+). */
    if (strlen(name) >= 20 && nc_digits(name, 4) && name[4] == '-' && nc_digits(name + 5, 2) &&
        name[7] == '-' && nc_digits(name + 8, 2) && name[10] == '-' && nc_digits(name + 11, 2) &&
        name[13] == '-' && nc_digits(name + 14, 2) && name[16] == '-' && nc_digits(name + 17, 2)) {
        year = (int)nc_num(name, 4);
        mo = nc_num(name + 5, 2);
        d = nc_num(name + 8, 2);
        h = nc_num(name + 11, 2);
        mi = nc_num(name + 14, 2);
        se = nc_num(name + 17, 2);
    } else {
        /* Camera stamp: 3-4 uppercase letters, '_', YYYYMMDD,
         * '_', HHMMSS. */
        size_t i = 0;
        while (name[i] >= 'A' && name[i] <= 'Z')
            i++;
        if ((i != 3 && i != 4) || name[i] != '_' || !nc_digits(name + i + 1, 8) ||
            name[i + 9] != '_' || !nc_digits(name + i + 10, 6))
            return false;
        year = (int)nc_num(name + i + 1, 4);
        mo = nc_num(name + i + 5, 2);
        d = nc_num(name + i + 7, 2);
        h = nc_num(name + i + 10, 2);
        mi = nc_num(name + i + 12, 2);
        se = nc_num(name + i + 14, 2);
    }
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60)
        return false;
    *out = nc_days_from_civil(year, mo, d) * 86400 + (int64_t)h * 3600 + (int64_t)mi * 60 +
           (int64_t)se;
    return true;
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

    /* oc:id - persisted per node; mint on first sight. oc:fileid
     * carries the same minted value: stock keeps the numeric
     * fileid and the composite id distinct, but clients treat
     * both as opaque strings (the preview endpoint keys on
     * fileid), and one persisted mint keeps them consistent. */
    {
        dav_prop_t *existing = nc_find_prop(all, DAV_NS_OWNCLOUD, "id");
        const char *idval = existing && existing->value ? existing->value : NULL;
        char *minted = NULL;
        if (!idval && store_path) {
            minted = nc_ensure_id(store, store_path);
            idval = minted;
        }
        if (idval) {
            NC_ADD("oc:id", DAV_NS_OWNCLOUD, "id", idval);
            NC_ADD("oc:fileid", DAV_NS_OWNCLOUD, "fileid", idval);
        }
        free(minted);
    }
    /* oc:favorite - defined on every row: stock emits it in the
     * 200 propstat, and NextcloudKit reads it from there; an
     * empty 404 element would read as missing. Clients write the
     * nextcloud-namespace spelling (the filter-files REPORT reads
     * it there), while selects ask for the owncloud spelling, so
     * mirror a stored nextcloud value here normalized to 1/0
     * (exact-namespace stored value wins and needs no mirror). */
    {
        dav_prop_t *own_fav = nc_find_prop(all, DAV_NS_OWNCLOUD, "favorite");
        if (!own_fav) {
            dav_prop_t *stored = nc_find_prop(all, DAV_NS_NEXTCLOUD, "favorite");
            const char *favval = "0";
            if (stored && stored->value) {
                bool tv = false;
                const char *v = stored->value;
                while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')
                    v++;
                size_t vl = strlen(v);
                while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t' || v[vl - 1] == '\r' ||
                                  v[vl - 1] == '\n'))
                    vl--;
                if ((vl == 1 && v[0] == '1') || (vl == 3 && strncasecmp(v, "yes", 3) == 0) ||
                    (vl == 4 && strncasecmp(v, "true", 4) == 0))
                    tv = true;
                favval = tv ? "1" : "0";
            }
            NC_ADD("oc:favorite", DAV_NS_OWNCLOUD, "favorite", favval);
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
    /* nc:upload_time - epoch seconds (NextcloudKit reads it as a
     * double). The client-supplied X-OC-CTime persists as the
     * oc:creationtime dead prop and is merged by core collect; when
     * absent the resource mtime stands in (the server-side upload
     * stamp upstream keeps in filecache.upload_time). */
    {
        dav_prop_t *ct = nc_find_prop(all, DAV_NS_OWNCLOUD, "creationtime");
        int64_t v = -1;
        /* dead-prop values are plain stored text; accept a strict
         * non-negative leading-integer form (the PUT header path
         * only ever persists that shape) */
        bool have_ct = false;
        if (ct && ct->value && ct->value[0]) {
            char *e = NULL;
            errno = 0;
            long long parsed = strtoll(ct->value, &e, 10);
            if (errno == 0 && e != ct->value && parsed >= 0) {
                v = (int64_t)parsed;
                have_ct = true;
            }
        }
        if (have_ct) {
            snprintf(numbuf, sizeof(numbuf), "%lld", (long long)v);
        } else {
            snprintf(numbuf, sizeof(numbuf), "%lld", (long long)(meta->mtime_ns / 1000000000LL));
        }
        NC_ADD("nc:upload_time", DAV_NS_NEXTCLOUD, "upload_time", numbuf);
    }
    /* nc:metadata-photos-original_date_time - EXIF capture stamp,
     * persisted on PUT (nc_exif_on_put). The dead prop merges into
     * `all` through core collect, so a present value needs no work
     * here; only validate it against the file identity stamp. A
     * stale stamp means the file changed behind our back: refresh
     * from the head bytes once and merge the fresh value. Absent
     * prop + absent stamp on a JPEG means never extracted (tree
     * predates the feature, or the sidecar was created by another
     * path): extract lazily, mirroring oc:id minting. */
    if (store_path && meta->kind == DAV_RES_FILE && meta->content_type &&
        (strcmp(meta->content_type, "image/jpeg") == 0 ||
         nc_is_heif_content_type(meta->content_type))) {
        dav_prop_t *st = nc_find_prop(all, NC_EXIF_STAMP_NS, NC_EXIF_STAMP_LOCAL);
        char want[64];
        snprintf(want, sizeof(want), "%llu:%lld", (unsigned long long)meta->size,
                 (long long)meta->mtime_ns);
        bool fresh = st && st->value && strcmp(st->value, want) == 0;
        if (!fresh) {
            int64_t epoch = 0;
            char gpsval[256];
            int erc =
                nc_exif_extract_and_store(store, store_path, meta, &epoch, gpsval, sizeof(gpsval));
            if (erc == 1) {
                /* The refresh persisted a fresh value after collect
                   ran; mirror it into `all` for this response. */
                char vb[32];
                snprintf(vb, sizeof(vb), "%lld", (long long)epoch);
                dav_prop_t *orig =
                    nc_find_prop(all, DAV_NS_NEXTCLOUD, "metadata-photos-original_date_time");
                if (orig) {
                    char *nv = ad_xstrdup(vb);
                    if (nv) {
                        free(orig->value);
                        orig->value = nv;
                        orig->found = true;
                    }
                } else {
                    NC_ADD(NC_EXIF_ORIG_QNAME, DAV_NS_NEXTCLOUD,
                           "metadata-photos-original_date_time", vb);
                }
                /* GPS refreshed with the stamp when present; a
                   JPEG that lost its GPS must not serve the stale
                   collected fragment either. */
                dav_prop_t *gps = nc_find_prop(all, DAV_NS_NEXTCLOUD, "metadata-photos-gps");
                if (gpsval[0]) {
                    if (gps) {
                        char *nv = ad_xstrdup(gpsval);
                        if (nv) {
                            free(gps->value);
                            gps->value = nv;
                            gps->found = true;
                        }
                    } else {
                        NC_ADD(NC_GPS_QNAME, DAV_NS_NEXTCLOUD, "metadata-photos-gps", gpsval);
                    }
                } else if (gps) {
                    gps->found = false;
                    free(gps->value);
                    gps->value = NULL;
                }
            } else if (erc == 0) {
                /* No EXIF capture stamp on the current bytes: a
                   stale collected value must not be served. The
                   prop writer renders any entry in `all`, so the
                   entry has to leave the list, not just flag.
                   GPS is a separate axis: the fresh extract may
                   have persisted coordinates without a stamp
                   (gpsval carries them); mirror those, drop the
                   rest. */
                for (size_t i = 0; i < all->nprops; i++) {
                    dav_prop_t *p = &all->props[i];
                    if (strcmp(p->ns_uri, DAV_NS_NEXTCLOUD) == 0 &&
                        strcmp(p->local, "metadata-photos-original_date_time") == 0) {
                        free(p->qname);
                        free(p->ns_uri);
                        free(p->local);
                        free(p->value);
                        memmove(&all->props[i], &all->props[i + 1],
                                (all->nprops - i - 1) * sizeof(*p));
                        all->nprops--;
                        break;
                    }
                }
                dav_prop_t *gps = nc_find_prop(all, DAV_NS_NEXTCLOUD, "metadata-photos-gps");
                if (gpsval[0]) {
                    if (gps) {
                        char *nv = ad_xstrdup(gpsval);
                        if (nv) {
                            free(gps->value);
                            gps->value = nv;
                            gps->found = true;
                        }
                    } else {
                        NC_ADD(NC_GPS_QNAME, DAV_NS_NEXTCLOUD, "metadata-photos-gps", gpsval);
                    }
                } else if (gps) {
                    gps->found = false;
                    free(gps->value);
                    gps->value = NULL;
                }
            }
        }
    }
    /* Capture-date fallbacks (stock parity): stock defines
     * original_date_time for every image/video file, deriving it
     * from the filename pattern when EXIF has no stamp and from
     * the file mtime otherwise. The values are computed live at
     * collect time (nothing persisted): the basename and mtime
     * are already in hand, and a later lazy EXIF extraction
     * supersedes them through the dead prop. */
    if (meta->kind == DAV_RES_FILE && meta->content_type &&
        (strncmp(meta->content_type, "image/", 6) == 0 ||
         strncmp(meta->content_type, "video/", 6) == 0)) {
        dav_prop_t *orig =
            nc_find_prop(all, DAV_NS_NEXTCLOUD, "metadata-photos-original_date_time");
        if (!orig || !orig->found || !orig->value || !orig->value[0]) {
            int64_t epoch = 0;
            const char *base = store_path ? strrchr(store_path, '/') : NULL;
            bool have = base && nc_filename_capture_epoch(base + 1, &epoch);
            if (!have) {
                epoch = (int64_t)(meta->mtime_ns / 1000000000LL);
                have = epoch > 0;
            }
            if (have) {
                char vb[32];
                snprintf(vb, sizeof(vb), "%lld", (long long)epoch);
                if (orig) {
                    char *nv = ad_xstrdup(vb);
                    if (nv) {
                        free(orig->value);
                        orig->value = nv;
                        orig->found = true;
                    }
                } else {
                    NC_ADD(NC_EXIF_ORIG_QNAME, DAV_NS_NEXTCLOUD,
                           "metadata-photos-original_date_time", vb);
                }
            }
        }
    }
    /* nc:has-preview - "true" for files whose content type the
     * upstream preview manager handles (image, video, audio),
     * "false" otherwise (collections and other types). The iOS
     * media search treats a missing/false has-preview on every row
     * as "no matching media found yet" and keeps paging through the
     * whole library; the prop must be defined for the loop to stop.
     * Preview generation/serving itself is not implemented yet, so
     * clients requesting previews get 404s (placeholder tiles). */
    {
        const char *ct = meta->content_type ? meta->content_type : "";
        bool previewable = meta->kind == DAV_RES_FILE &&
                           (strncmp(ct, "image/", 6) == 0 || strncmp(ct, "video/", 6) == 0 ||
                            strncmp(ct, "audio/", 6) == 0);
        NC_ADD("nc:has-preview", DAV_NS_NEXTCLOUD, "has-preview", previewable ? "true" : "false");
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
    snprintf(full, sizeof(full), "%s%s", root, (path[0] == '/' && path[1] == '\0') ? "" : path);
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

    /* EXIF capture stamp: extract from the uploaded bytes now so
       listings never open the file (docs/search.md Sec. 6.3). */
    nc_exif_on_put(store, store_path, data, len);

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
                snprintf(norm, sizeof(norm), "%s:%s", nc_alg_name(a, true), hex);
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
    NC_ROUTE_BULK,
    NC_ROUTE_COMMENTS,
    NC_ROUTE_TRASH,
    NC_ROUTE_VERSIONS,
    /* client-discovery surface (DESIGN Sec. 10): the three
     * root-relative endpoints below. Answered from static
     * documents by nc_handle_discovery; no store access. */
    NC_ROUTE_DISC_WELLKNOWN,
    NC_ROUTE_DISC_STATUS,
    NC_ROUTE_DISC_CAPS,
    /* GET /ocs/v{1,2}.php/cloud/user: the identity document the
     * desktop client fetches right after login to learn the DAV
     * user id (Account::slotCredentialsFetched). */
    NC_ROUTE_DISC_USER,
    /* public-link mount (/public.php/dav/files/{token}/...) and
     * the OCS shares surface (shareType=3 only). */
    NC_ROUTE_PUBLIC,
    /* public chunking/bulk under the token mount */
    NC_ROUTE_PUB_UPLOADS,
    NC_ROUTE_PUB_BULK,
    NC_ROUTE_SHARES,
    /* login flow v2 (DESIGN Sec. 10): POST {root}/index.php/login/v2
     * (init), POST .../login/v2/poll, GET .../login/v2/flow/{token}
     * (browser landing) and POST .../flow/{token}/grant. The init
     * and poll endpoints are anonymous; the flow/grant endpoints
     * self-authenticate in the handler. */
    NC_ROUTE_LOGIN_INIT,
    NC_ROUTE_LOGIN_POLL,
    NC_ROUTE_LOGIN_FLOW,
    NC_ROUTE_LOGIN_GRANT,
    /* DASL basicsearch on the bare arbiter: the iOS media search
     * addresses SEARCH at {mount} exactly and carries the scope in
     * the body. Method-aware: only SEARCH routes here, so every
     * other method on the bare arbiter keeps its historic
     * behaviour. Never part of the anonymous discovery surface. */
    NC_ROUTE_SEARCH,
    /* Unified search (OCS): GET /ocs/v{1,2}.php/search/providers
     * (provider list) and .../providers/{id}/search (results).
     * Authenticated only - stock answers 401 to anonymous calls,
     * so these never join the anonymous discovery bypass even
     * though they match beside the discovery endpoints. */
    NC_ROUTE_USEARCH_LIST,
    NC_ROUTE_USEARCH_SEARCH,
    /* Preview generation: GET {root}/index.php/core/preview
     * (by fileId, the NK form) and .../preview.png (by file
     * path, the web-UI form). Authenticated only - previews are
     * per-user objects (stock 401s anonymous calls); the route
     * matches only when previews are enabled in the options. */
    NC_ROUTE_PREVIEW,
    /* Activity API v2 (OCS): GET
     * /ocs/v{1,2}.php/apps/activity/api/v2/activity/{filter},
     * .../activity/filters. Authenticated only: the stream is
     * per-user (stock 401s anonymous calls), so it never joins
     * the anonymous discovery bypass. Served from the per-user
     * on-disk activity store (nc_handle_activity), not the FS
     * tree. */
    NC_ROUTE_ACTIVITY,
    NC_ROUTE_ACTIVITY_FILTERS
} nc_route_t;

typedef struct {
    nc_route_t route;
    char store_path[DAV_MAX_PATH]; /* translated path in the target store */
    char mount[DAV_MAX_PATH];      /* public mount for hrefs; wide so length-checked joins cannot
                                      truncate */
    char user[128];
    char upload_id[128];
    char comment_type[64];           /* comments route: object type ("files") */
    char comment_object[128];        /* comments route: object id segment */
    char comment_rest[DAV_MAX_PATH]; /* comments route: tail after the object segment */
    char trash_area[16];             /* trash route: "trash" or "restore" */
    char trash_rest[DAV_MAX_PATH];   /* trash route: tail after the area segment */
    char ver_area[16];               /* versions route: "versions" or "restore" */
    char ver_fileid[128];            /* versions route: file id segment ("" at the bare root) */
    char ver_rev[128];               /* versions route: revision segment ("" when absent) */
    char pub_token[129];             /* public route: grant token segment */
    char pub_upload_id[128];         /* pub-uploads route: session id segment */
    char share_id[65];               /* shares route: link id segment ("" on the collection) */
    char usearch_provider[128];      /* unified-search route: provider id segment */
    char activity_filter[64];        /* activity route: {filter} segment ("all" default) */
    char login_token[129];           /* login-flow route: login-token segment ("" on init/poll) */
    bool ocs_v2;                     /* OCS routes: true for /ocs/v2.php spellings */
} nc_route_info_t;

/* OCS meta statuscode for a successful response, by API version:
 * v1 answers 100 ("In v1 all OK is 100"), v2 mirrors the HTTP
 * status. Clients gate on this (NextcloudKit's user-profile
 * parser requires meta.statuscode == 200 on the v2 endpoint it
 * calls), so the distinction is load-bearing, not cosmetic. */
static int nc_ocs_ok_code(const nc_route_info_t *ri) { return ri && ri->ocs_v2 ? 200 : 100; }

/* OCS meta statuscode for the CSRF-gate rejection (HTTP 412):
 * v2 mirrors the HTTP status, v1 keeps the legacy 998. */
static int nc_ocs_csrf_code(const nc_route_info_t *ri) { return ri && ri->ocs_v2 ? 412 : 998; }

/* Effective discovery root ("" = server root). Explicit
 * opt->root wins; otherwise it is derived from the DAV mount:
 * "/remote.php/dav" -> "", "/nextcloud/remote.php/dav" ->
 * "/nextcloud". A mount that does not end in "/remote.php/dav"
 * yields the mount itself with the "/dav" suffix removed when
 * present ("/dav" -> ""), else the mount. Trailing slashes are
 * stripped. Writes into buf and returns it. */
static const char *nc_discovery_root(const dav_nextcloud_options_t *opt, char *buf, size_t bufsz) {
    const char *root = opt && opt->root && opt->root[0] ? opt->root : NULL;
    if (!root) {
        const char *mount = opt && opt->mount && opt->mount[0] ? opt->mount : "/remote.php/dav";
        size_t ml = strlen(mount);
        while (ml > 0 && mount[ml - 1] == '/')
            ml--;
        static const char suffix[] = "/remote.php/dav";
        size_t sl = strlen(suffix);
        if (ml >= sl && strncmp(mount + ml - sl, suffix, sl) == 0) {
            ml -= sl;
        } else if (ml >= 4 && strncmp(mount + ml - 4, "/dav", 4) == 0) {
            ml -= 4;
        }
        if (ml >= bufsz)
            ml = bufsz - 1;
        memcpy(buf, mount, ml);
        buf[ml] = '\0';
        root = buf;
    } else {
        snprintf(buf, bufsz, "%s", root);
        root = buf;
    }
    size_t rl = strlen(root);
    /* root aliases buf in both branches above, so trim in place. */
    while (rl > 0 && root[rl - 1] == '/')
        buf[--rl] = '\0';
    return root;
}

/* Match one discovery endpoint below root. On a hit, fills ri
 * (route + public mount = the matched path) and returns the route.
 * root is "" or "/prefix" with no trailing slash. activity_ok
 * gates the activity routes (disabled activity never matches,
 * so the handler, filters, and query-stamping all drop out). */
static nc_route_t nc_discovery_match(const char *root, const char *path, nc_route_info_t *ri,
                                     bool activity_ok) {
    static const struct {
        const char *suffix;
        nc_route_t route;
        bool ocs_v2;
    } ep[] = {
        {"/.well-known/nextcloud", NC_ROUTE_DISC_WELLKNOWN, false},
        {"/status.php", NC_ROUTE_DISC_STATUS, false},
        {"/ocs/v1.php/cloud/capabilities", NC_ROUTE_DISC_CAPS, false},
        {"/ocs/v2.php/cloud/capabilities", NC_ROUTE_DISC_CAPS, true},
        {"/ocs/v1.php/cloud/user", NC_ROUTE_DISC_USER, false},
        {"/ocs/v2.php/cloud/user", NC_ROUTE_DISC_USER, true},
        {"/ocs/v2.php/apps/files_sharing/api/v1/shares", NC_ROUTE_SHARES, true},
        {"/ocs/v1.php/apps/files_sharing/api/v1/shares", NC_ROUTE_SHARES, false},
    };
    size_t rl = strlen(root);
    if (strncmp(path, root, rl) != 0 || path[rl] != '/')
        return NC_ROUTE_NONE;
    const char *rest = path + rl;
    for (size_t i = 0; i < sizeof(ep) / sizeof(ep[0]); i++) {
        if (strcmp(rest, ep[i].suffix) != 0)
            continue;
        snprintf(ri->mount, sizeof(ri->mount), "%s", path);
        ri->route = ep[i].route;
        ri->ocs_v2 = ep[i].ocs_v2;
        return ep[i].route;
    }
    /* Plural user form, /ocs/v{1,2}.php/cloud/users/{id}: the
     * form the iOS (NextcloudKit) client fetches when it opens
     * an account. It is the same identity document as the
     * singular cloud/user form, answered for the authenticated
     * caller: the handler treats any other id exactly like a
     * miss, so no cross-user information leaks through it. */
    {
        static const char u1[] = "/ocs/v1.php/cloud/users/";
        static const char u2[] = "/ocs/v2.php/cloud/users/";
        const char *upfx = NULL;
        bool v2 = false;
        if (strncmp(rest, u2, sizeof(u2) - 1) == 0) {
            upfx = u2;
            v2 = true;
        } else if (strncmp(rest, u1, sizeof(u1) - 1) == 0) {
            upfx = u1;
        }
        if (upfx) {
            char uid[128];
            nc_first_segment(rest + (sizeof(u2) - 1), uid, sizeof(uid));
            const char *after = rest + (sizeof(u2) - 1) + strlen(uid);
            if (uid[0] && after[0] == '\0') {
                snprintf(ri->mount, sizeof(ri->mount), "%s", path);
                snprintf(ri->user, sizeof(ri->user), "%s", uid);
                ri->route = NC_ROUTE_DISC_USER;
                ri->ocs_v2 = v2;
                return NC_ROUTE_DISC_USER;
            }
        }
    }
    /* Unified search (OCS): /ocs/v{1,2}.php/search/providers
     * (list) and .../providers/{id}/search (results). Matched
     * here because they live beside the discovery endpoints at
     * the root, but they are NOT anonymous discovery - the
     * caller check in dav_nextcloud_is_discovery_request keeps
     * them authenticated (stock answers 401 anonymously). The
     * exact-match table above cannot express the {id} segment,
     * hence the prefix parse. */
    {
        static const char s1[] = "/ocs/v1.php/search/providers";
        static const char s2[] = "/ocs/v2.php/search/providers";
        const char *spfx = NULL;
        bool v2 = false;
        if (strncmp(rest, s2, sizeof(s2) - 1) == 0) {
            spfx = s2;
            v2 = true;
        } else if (strncmp(rest, s1, sizeof(s1) - 1) == 0) {
            spfx = s1;
        }
        if (spfx) {
            const char *tail = rest + (sizeof(s2) - 1);
            if (tail[0] == '\0') {
                snprintf(ri->mount, sizeof(ri->mount), "%s", path);
                ri->route = NC_ROUTE_USEARCH_LIST;
                ri->ocs_v2 = v2;
                return NC_ROUTE_USEARCH_LIST;
            }
            if (tail[0] == '/') {
                char pid[128];
                nc_first_segment(tail + 1, pid, sizeof(pid));
                const char *after = tail + 1 + strlen(pid);
                if (pid[0] && strcmp(after, "/search") == 0) {
                    snprintf(ri->mount, sizeof(ri->mount), "%s", path);
                    snprintf(ri->usearch_provider, sizeof(ri->usearch_provider), "%s", pid);
                    ri->route = NC_ROUTE_USEARCH_SEARCH;
                    ri->ocs_v2 = v2;
                    return NC_ROUTE_USEARCH_SEARCH;
                }
            }
        }
    }
    /* Activity API v2 (OCS): /ocs/v{1,2}.php/apps/activity/api/v2/activity
     * with an optional /{filter} tail, plus .../activity/filters.
     * Matched here because it lives beside the discovery endpoints
     * at the root, but authenticated-only like unified search and
     * shares (see dav_nextcloud_is_discovery_request). The bare
     * collection form defaults the filter to "all" (stock's
     * getDefault route). Disabled activity (options off) never
     * matches here. */
    if (activity_ok) {
        static const char a1[] = "/ocs/v1.php/apps/activity/api/v2/activity";
        static const char a2[] = "/ocs/v2.php/apps/activity/api/v2/activity";
        const char *apfx = NULL;
        bool v2 = false;
        if (strncmp(rest, a2, sizeof(a2) - 1) == 0) {
            apfx = a2;
            v2 = true;
        } else if (strncmp(rest, a1, sizeof(a1) - 1) == 0) {
            apfx = a1;
        }
        if (apfx) {
            const char *tail = rest + (sizeof(a2) - 1);
            char filt[64];
            filt[0] = '\0';
            if (tail[0] == '/') {
                nc_first_segment(tail + 1, filt, sizeof(filt));
                const char *after = tail + 1 + strlen(filt);
                if (!filt[0] || after[0] != '\0')
                    filt[0] = '\0';
            }
            if (tail[0] == '\0' || filt[0]) {
                snprintf(ri->mount, sizeof(ri->mount), "%s", path);
                ri->ocs_v2 = v2;
                if (strcmp(filt, "filters") == 0) {
                    ri->route = NC_ROUTE_ACTIVITY_FILTERS;
                    return NC_ROUTE_ACTIVITY_FILTERS;
                }
                snprintf(ri->activity_filter, sizeof(ri->activity_filter), "%s",
                         filt[0] ? filt : "all");
                ri->route = NC_ROUTE_ACTIVITY;
                return NC_ROUTE_ACTIVITY;
            }
        }
    }
    return NC_ROUTE_NONE;
}

/* Translate req->path (already mount-stripped by adapters? No: the
 * wrapper receives the full normalised path starting with the NC
 * mount) into (store, store_path, public_mount).
 *
 * Public mounts:
 *   files:    {mount}/files/{user}
 *   uploads:  {mount}/uploads/{user}/{id}
 *   aliases:  {mount}/calendars/{user} etc. (maps to store root)
 */
/* Versions snapshot hook: identity of the snapshot helper defined
 * with the versions engine (after the trashbin surface); the
 * write paths call it unconditionally and it no-ops on stores
 * without a filesystem root. */
static int nc_version_snapshot(dav_store_t *store, const char *store_path);
/* Activity recorders (defined with the activity handler below);
 * the comment and share dispatchers record through them too. */
static void nc_activity_note(dav_store_t *store, const dav_nextcloud_options_t *options,
                             const dav_request_t *req, const char *type, const char *store_path,
                             bool changed);
static void nc_activity_note_comment(dav_store_t *store, const dav_nextcloud_options_t *options,
                                     const dav_request_t *req, const char *object_id);
static void nc_activity_note_share(dav_store_t *store, const dav_nextcloud_options_t *options,
                                   const dav_request_t *req, const char *verb,
                                   const char *store_path);
/* The preview id finder is defined with the preview engine
 * below; the comment activity recorder resolves through it. */
typedef struct {
    dav_store_t *store;
    const char *want_id;
    char *found; /* malloc'd store path or NULL */
} nc_preview_find_t;
static void nc_preview_find_walk(nc_preview_find_t *f, const char *dir, bool at_root);
static dav_err_t nc_handle_pub_uploads(dav_store_t *store, const dav_nextcloud_options_t *options,
                                       const dav_request_t *req, nc_route_info_t *ri,
                                       dav_response_t *resp);
static dav_err_t nc_handle_pub_bulk(dav_store_t *store, const dav_nextcloud_options_t *options,
                                    const dav_request_t *req, nc_route_info_t *ri,
                                    dav_response_t *resp);
static dav_store_t *nc_open_versions_store(dav_store_t *file_store);
static dav_err_t nc_handle_login_flow(const dav_nextcloud_options_t *options,
                                      const dav_request_t *req, nc_route_info_t *ri,
                                      dav_response_t *resp);

/* Match the public mount and the shares-with-id forms against
 * the discovery root (the part of the URL above the DAV mount).
 * Returns NC_ROUTE_PUBLIC / NC_ROUTE_SHARES, or NC_ROUTE_NONE. */
static nc_route_t nc_public_root_match(const char *root, const char *path, nc_route_info_t *ri) {
    size_t rl = strlen(root);
    if (strncmp(path, root, rl) != 0 || path[rl] != '/')
        return NC_ROUTE_NONE;
    const char *prest = path + rl;
    static const char pfx[] = "/public.php/dav/files/";
    if (strncmp(prest, pfx, sizeof(pfx) - 1) == 0) {
        const char *tp = prest + sizeof(pfx) - 1;
        char tok[129];
        nc_first_segment(tp, tok, sizeof(tok));
        const char *tail = tp + strlen(tok);
        snprintf(ri->pub_token, sizeof(ri->pub_token), "%s", tok);
        snprintf(ri->mount, sizeof(ri->mount), "%.*s/public.php/dav/files/%s", (int)rl, root, tok);
        snprintf(ri->store_path, sizeof(ri->store_path), "%s", tail[0] ? tail : "/");
        /* chunking v2 + bulk ride the same token mount:
         * {token}/uploads/{id}/... and {token}/bulk (POST only,
         * checked in the handler). The session id is token-scoped
         * at handle time, so the route only records it here. */
        if (strncmp(tail, "/uploads/", 9) == 0) {
            const char *ip = tail + 9;
            char id[128];
            nc_first_segment(ip, id, sizeof(id));
            const char *after = ip + strlen(id);
            snprintf(ri->pub_upload_id, sizeof(ri->pub_upload_id), "%s", id);
            snprintf(ri->store_path, sizeof(ri->store_path), "%s", after[0] ? after : "/");
            snprintf(ri->mount + strlen(ri->mount), sizeof(ri->mount) - strlen(ri->mount),
                     "/uploads/%s", id);
            ri->route = NC_ROUTE_PUB_UPLOADS;
            return NC_ROUTE_PUB_UPLOADS;
        }
        if (strcmp(tail, "/bulk") == 0) {
            ri->route = NC_ROUTE_PUB_BULK;
            return NC_ROUTE_PUB_BULK;
        }
        ri->route = NC_ROUTE_PUBLIC;
        return NC_ROUTE_PUBLIC;
    }
    static const char spfx[] = "/ocs/v2.php/apps/files_sharing/api/v1/shares/";
    static const char spfx1[] = "/ocs/v1.php/apps/files_sharing/api/v1/shares/";
    const char *sp = NULL;
    if (strncmp(prest, spfx, sizeof(spfx) - 1) == 0) {
        sp = prest + sizeof(spfx) - 1;
        ri->ocs_v2 = true;
    } else if (strncmp(prest, spfx1, sizeof(spfx1) - 1) == 0) {
        sp = prest + sizeof(spfx1) - 1;
    }
    if (sp) {
        char sid[65];
        nc_first_segment(sp, sid, sizeof(sid));
        snprintf(ri->share_id, sizeof(ri->share_id), "%s", sid);
        snprintf(ri->mount, sizeof(ri->mount), "%s", path);
        ri->route = NC_ROUTE_SHARES;
        return NC_ROUTE_SHARES;
    }
    return NC_ROUTE_NONE;
}

/* Configured login-flow store directory (NULL when the flow is
 * disabled); defined with the login-flow handlers below. */
static bool nc_login_flow_enabled(const dav_nextcloud_options_t *options) {
    const char *d = options && options->login_flow_dir ? options->login_flow_dir : NULL;
    return d && d[0];
}

/* Match the login-flow v2 endpoints against the discovery root
 * ("" or "/prefix"): {root}/index.php/login/v2[/poll|/flow/...].
 * Only matched when the flow store is configured, so an
 * unconfigured deployment falls through to the adapter auth
 * gate exactly as before. Returns none otherwise. */
static nc_route_t nc_login_flow_match(const char *root, const char *path,
                                      const dav_nextcloud_options_t *opt, nc_route_info_t *ri) {
    if (!nc_login_flow_enabled(opt))
        return NC_ROUTE_NONE;
    size_t rl = strlen(root);
    if (strncmp(path, root, rl) != 0 || path[rl] != '/')
        return NC_ROUTE_NONE;
    const char *prest = path + rl;
    static const char pfx[] = "/index.php/login/v2";
    if (strncmp(prest, pfx, sizeof(pfx) - 1) != 0)
        return NC_ROUTE_NONE;
    const char *tail = prest + sizeof(pfx) - 1;
    if (tail[0] == '\0') {
        snprintf(ri->mount, sizeof(ri->mount), "%s", path);
        ri->route = NC_ROUTE_LOGIN_INIT;
        return NC_ROUTE_LOGIN_INIT;
    }
    if (strcmp(tail, "/poll") == 0) {
        snprintf(ri->mount, sizeof(ri->mount), "%s", path);
        ri->route = NC_ROUTE_LOGIN_POLL;
        return NC_ROUTE_LOGIN_POLL;
    }
    if (strncmp(tail, "/flow/", 6) == 0) {
        const char *tp = tail + 6;
        char tok[129];
        nc_first_segment(tp, tok, sizeof(tok));
        const char *after = tp + strlen(tok);
        if (!tok[0])
            return NC_ROUTE_NONE;
        snprintf(ri->login_token, sizeof(ri->login_token), "%s", tok);
        if (strcmp(after, "/grant") == 0) {
            snprintf(ri->mount, sizeof(ri->mount), "%s", path);
            ri->route = NC_ROUTE_LOGIN_GRANT;
            return NC_ROUTE_LOGIN_GRANT;
        }
        if (after[0] == '\0') {
            snprintf(ri->mount, sizeof(ri->mount), "%s", path);
            ri->route = NC_ROUTE_LOGIN_FLOW;
            return NC_ROUTE_LOGIN_FLOW;
        }
    }
    return NC_ROUTE_NONE;
}

/* Preview route matcher: {root}/index.php/core/preview (fileId
 * form) and {root}/index.php/core/preview.png (file form) when
 * previews are enabled. The files themselves are addressed by
 * query parameter, so store_path stays "/". Authenticated only:
 * like unified search this must never join the discovery
 * bypass (see dav_nextcloud_is_discovery_request). */
static nc_route_t nc_preview_match(const char *root, const char *path,
                                   const dav_nextcloud_options_t *opt, nc_route_info_t *ri) {
    if (!opt || !opt->previews_enabled)
        return NC_ROUTE_NONE;
    size_t rl = strlen(root);
    if (strncmp(path, root, rl) != 0 || path[rl] != '/')
        return NC_ROUTE_NONE;
    const char *prest = path + rl;
    static const char pfx[] = "/index.php/core/preview";
    if (strncmp(prest, pfx, sizeof(pfx) - 1) != 0)
        return NC_ROUTE_NONE;
    const char *tail = prest + sizeof(pfx) - 1;
    if (tail[0] != '\0' && strcmp(tail, ".png") != 0)
        return NC_ROUTE_NONE;
    snprintf(ri->mount, sizeof(ri->mount), "%s", path);
    snprintf(ri->store_path, sizeof(ri->store_path), "%s", "/");
    ri->route = NC_ROUTE_PREVIEW;
    return NC_ROUTE_PREVIEW;
}

/* Per-user identity binding for the {user}-segment file areas.
 * In per-user mode the segment must name the authenticated
 * principal exactly (req->principal, stamped by the adapter
 * before dispatch); an absent stamp never matches, so
 * unauthenticated files routes fail closed. Outside per-user
 * mode the historic pin rule applies. Destination routing goes
 * through this same helper, so cross-user MOVE/COPY targets
 * decline here rather than dispatching into another tree. */
static bool nc_user_ok(const dav_nextcloud_options_t *opt, const dav_request_t *req,
                       const char *usr) {
    if (!usr)
        return false;
    if (opt && opt->per_user_files) {
        const char *p = req && req->principal ? req->principal : "";
        return usr[0] && p[0] && strcmp(usr, p) == 0;
    }
    /* Historic pin rule, including the bare /files form: an
     * empty segment matches only an unpinned deployment. */
    return opt == NULL || opt->user == NULL || strcmp(usr, opt->user) == 0;
}

static nc_route_t nc_route_r(const dav_nextcloud_options_t *opt, const dav_request_t *req,
                             const char *path, nc_route_info_t *ri);
static nc_route_t nc_route(const dav_nextcloud_options_t *opt, const char *path,
                           nc_route_info_t *ri) {
    nc_route_info_t tri;
    (void)tri;
    return nc_route_r(opt, NULL, path, ri);
}

static nc_route_t nc_route_r(const dav_nextcloud_options_t *opt, const dav_request_t *req,
                             const char *path, nc_route_info_t *ri) {
    /* opt is dereferenced null-safely below (mount and user are both
       guarded); callers always pass a live options struct. */
    if (!opt || !path || !ri) /* NOLINT(clang-analyzer-core.NullDereference) */
        return NC_ROUTE_NONE;
    memset(ri, 0, sizeof(*ri));
    const char *mount = opt && opt->mount && opt->mount[0] ? opt->mount : "/remote.php/dav";
    size_t ml = strlen(mount);
    while (ml > 0 && mount[ml - 1] == '/')
        ml--;
    if (ml == 0 || strncmp(path, mount, ml) != 0 || (path[ml] != '/' && path[ml] != '\0')) {
        /* outside the DAV mount: only the discovery surface,
         * matched at the root derived from the mount. */
        char rootbuf[DAV_MAX_PATH];
        const char *root = nc_discovery_root(opt, rootbuf, sizeof(rootbuf));
        nc_route_t dr = nc_discovery_match(root, path, ri, !(opt && opt->activity_disabled));
        if (dr != NC_ROUTE_NONE)
            return dr;
        /* login flow v2 handshake lives at the discovery root
         * beside the shares/public surfaces */
        dr = nc_login_flow_match(root, path, opt, ri);
        if (dr != NC_ROUTE_NONE)
            return dr;
        /* preview generation lives beside them too (files are
         * addressed by query parameter, not by path) */
        dr = nc_preview_match(root, path, opt, ri);
        if (dr != NC_ROUTE_NONE)
            return dr;
        /* shares with an id and the public mount live beside the
         * DAV mount at the discovery root: try those before
         * giving up (they must not need the mount-relative
         * spelling). */
        return nc_public_root_match(root, path, ri);
    }
    const char *rest = path + ml; /* "" or "/..." */
    if (rest[0] == '\0')
        rest = "/";

    /* DASL basicsearch addressed at the bare arbiter: the body
     * carries the scope, so nothing here depends on store_path.
     * Checked before every other mount-relative route (none of
     * them match "/" anyway) and keyed on the SEARCH method only. */
    if (strcmp(rest, "/") == 0 && req && req->method && strcmp(req->method, "SEARCH") == 0) {
        snprintf(ri->mount, sizeof(ri->mount), "%.*s", (int)ml, mount);
        snprintf(ri->store_path, sizeof(ri->store_path), "%s", "/");
        ri->route = NC_ROUTE_SEARCH;
        return NC_ROUTE_SEARCH;
    }

    /* Public mount and shares-with-id at the discovery root,
     * before the mount-relative discovery check below. */
    {
        char rootbuf[DAV_MAX_PATH];
        const char *root = nc_discovery_root(opt, rootbuf, sizeof(rootbuf));
        nc_route_t pr = nc_public_root_match(root, path, ri);
        if (pr != NC_ROUTE_NONE)
            return pr;
    }

    /* Client discovery (checked before the mount guard below would
     * reject: the endpoints live at the public root, not under the
     * DAV mount; try the mount-relative spelling first, then the
     * root-relative one). */
    if (starts_with(rest, "/.well-known/nextcloud") >= 0 || starts_with(rest, "/status.php") >= 0 ||
        starts_with(rest, "/ocs/v") >= 0) {
        char rootbuf[DAV_MAX_PATH];
        const char *root = nc_discovery_root(opt, rootbuf, sizeof(rootbuf));
        nc_route_t dr = nc_discovery_match(root, rest, ri, !(opt && opt->activity_disabled));
        if (dr != NC_ROUTE_NONE)
            return dr;
    }

    /* login flow v2, mount-relative spelling (the adapters strip
     * the DAV mount before dispatch, so this is the form the
     * standalone and h2o paths actually see) */
    if (starts_with(rest, "/index.php/login/v2") >= 0) {
        char rootbuf[DAV_MAX_PATH];
        const char *root = nc_discovery_root(opt, rootbuf, sizeof(rootbuf));
        nc_route_t lr = nc_login_flow_match(root, rest, opt, ri);
        if (lr != NC_ROUTE_NONE)
            return lr;
    }

    /* preview generation, mount-relative spelling (same adapter
     * stripping as login flow) */
    if (starts_with(rest, "/index.php/core/preview") >= 0) {
        char rootbuf[DAV_MAX_PATH];
        const char *root = nc_discovery_root(opt, rootbuf, sizeof(rootbuf));
        nc_route_t pr = nc_preview_match(root, rest, opt, ri);
        if (pr != NC_ROUTE_NONE)
            return pr;
    }

    /* bulk (POST /dav/bulk): per-part X-File-Path values carry the
     * files-area target; the mount itself holds no store path. */
    if (strcmp(rest, "/bulk") == 0) {
        snprintf(ri->mount, sizeof(ri->mount), "%.*s/bulk", (int)ml, mount);
        ri->route = NC_ROUTE_BULK;
        return NC_ROUTE_BULK;
    }

    /* comments/{type}/{objectId}[/{commentId}] (Tier 2): served by
     * nc_handle_comments from a dedicated on-disk store; the tail
     * after the object segment is kept verbatim for id parsing. */
    if (starts_with(rest, "/comments/") >= 0) {
        const char *tp = rest + strlen("/comments/");
        char type[64];
        nc_first_segment(tp, type, sizeof(type));
        const char *op = tp + strlen(type);
        if (op[0] == '/') {
            op++;
            char object[128];
            nc_first_segment(op, object, sizeof(object));
            const char *tail = op + strlen(object);
            if (object[0] && strlen(object) == strlen(op) - strlen(tail) &&
                (type[0] && strcmp(type, "files") == 0)) {
                snprintf(ri->comment_type, sizeof(ri->comment_type), "%s", type);
                snprintf(ri->comment_object, sizeof(ri->comment_object), "%s", object);
                snprintf(ri->comment_rest, sizeof(ri->comment_rest), "%s", tail);
                snprintf(ri->mount, sizeof(ri->mount), "%.*s/comments/%s/%s", (int)ml, mount, type,
                         object);
                ri->route = NC_ROUTE_COMMENTS;
                return NC_ROUTE_COMMENTS;
            }
        }
    }

    /* trashbin/{user}/{trash|restore}[/...] (Tier 2): served by
     * nc_handle_trash from a dedicated on-disk store; the tail
     * after the area segment is kept verbatim for item parsing. */
    if (starts_with(rest, "/trashbin/") >= 0) {
        /* Bare root forms: /trashbin, /trashbin/{user} and the
         * collection forms /trashbin/{user}/trash[/] (and restore)
         * all route to the trash handler, which answers per
         * method (root PROPFIND lists the bin; root DELETE empties
         * it). The desktop client PROPFINDs the bare root. */
        const char *userp = rest + strlen("/trashbin/");
        char usr[128];
        nc_first_segment(userp, usr, sizeof(usr));
        const char *p2 = userp + strlen(usr);
        bool user_ok = nc_user_ok(opt, req, usr);
        if (!user_ok)
            return NC_ROUTE_NONE;
        snprintf(ri->user, sizeof(ri->user), "%s", usr);
        if (p2[0] == '\0' || strcmp(p2, "/") == 0) {
            snprintf(ri->trash_area, sizeof(ri->trash_area), "%s", "trash");
            snprintf(ri->trash_rest, sizeof(ri->trash_rest), "%s", "");
            snprintf(ri->mount, sizeof(ri->mount), "%.*s/trashbin/%s", (int)ml, mount, usr);
            ri->route = NC_ROUTE_TRASH;
            return NC_ROUTE_TRASH;
        }
        if (p2[0] == '/') {
            p2++;
            char area[16];
            nc_first_segment(p2, area, sizeof(area));
            const char *tail = p2 + strlen(area);
            if (strcmp(area, "trash") == 0 || strcmp(area, "restore") == 0) {
                snprintf(ri->trash_area, sizeof(ri->trash_area), "%s", area);
                snprintf(ri->trash_rest, sizeof(ri->trash_rest), "%s", tail);
                snprintf(ri->mount, sizeof(ri->mount), "%.*s/trashbin/%s/%s", (int)ml, mount, usr,
                         area);
                ri->route = NC_ROUTE_TRASH;
                return NC_ROUTE_TRASH;
            }
        }
        return NC_ROUTE_NONE;
    }

    /* The versions snapshot hook is declared at file scope just
     * above (nc_version_snapshot): the write paths below call it
     * before their overwrites, and it no-ops without versions. */

    /* versions/{user}/{versions|restore}[/...] (Tier 2): served
     * by nc_handle_versions from a separate on-disk store; the
     * tail carries {fileId}[/{rev}] segment(s) verbatim. */
    if (starts_with(rest, "/versions/") >= 0) {
        const char *userp = rest + strlen("/versions/");
        char usr[128];
        nc_first_segment(userp, usr, sizeof(usr));
        const char *p2 = userp + strlen(usr);
        bool user_ok = nc_user_ok(opt, req, usr);
        if (!user_ok)
            return NC_ROUTE_NONE;
        snprintf(ri->user, sizeof(ri->user), "%s", usr);
        if (p2[0] == '\0' || strcmp(p2, "/") == 0) {
            snprintf(ri->ver_area, sizeof(ri->ver_area), "%s", "versions");
            snprintf(ri->mount, sizeof(ri->mount), "%.*s/versions/%s", (int)ml, mount, usr);
            ri->route = NC_ROUTE_VERSIONS;
            return NC_ROUTE_VERSIONS;
        }
        if (p2[0] == '/') {
            p2++;
            char area[16];
            nc_first_segment(p2, area, sizeof(area));
            const char *tail = p2 + strlen(area);
            if (strcmp(area, "versions") == 0 || strcmp(area, "restore") == 0) {
                char fid[128];
                char rev[128];
                fid[0] = '\0';
                rev[0] = '\0';
                if (tail[0] == '/') {
                    const char *fp = tail + 1;
                    nc_first_segment(fp, fid, sizeof(fid));
                    const char *rp = fp + strlen(fid);
                    if (rp[0] == '/') {
                        nc_first_segment(rp + 1, rev, sizeof(rev));
                        if (rp[1 + strlen(rev)] != '\0')
                            rev[0] = '\0';
                    }
                }
                snprintf(ri->ver_area, sizeof(ri->ver_area), "%s", area);
                snprintf(ri->ver_fileid, sizeof(ri->ver_fileid), "%s", fid);
                snprintf(ri->ver_rev, sizeof(ri->ver_rev), "%s", rev);
                snprintf(ri->mount, sizeof(ri->mount), "%.*s/versions/%s/%s", (int)ml, mount, usr,
                         area);
                ri->route = NC_ROUTE_VERSIONS;
                return NC_ROUTE_VERSIONS;
            }
        }
        return NC_ROUTE_NONE;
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
        if (!nc_user_ok(opt, req, usr))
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
        if (!nc_user_ok(opt, req, usr))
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

/* Bulk part processor with an explicit store-path resolver.
 * The authenticated endpoint resolves X-File-Path through the
 * files mount; the public endpoint resolves it under the token
 * mount against the main store. Store-relative resolution is
 * injected so one implementation serves both. */
typedef int (*nc_bulk_resolve_fn)(void *ctx, const char *raw, char *out, size_t outcap);

/* Process one parsed part: validate target, verify hashes, check
 * quota, ensure parents, write, apply mtime, persist checksum.
 * Appends exactly one result row to *rows (grown as needed).
 * Returns 0 ok, -1 on allocation failure (rows stay consistent).
 * Non-static: the unit suite drives the write-failure branch with a
 * read-only store the wire path cannot reach. */
static int nc_bulk_process_part_x(dav_store_t *store, const dav_nextcloud_options_t *options,
                                  nc_bulk_resolve_fn resolve, void *rctx,
                                  const nc_bulk_part_headers_t *ph, const char *data, size_t len,
                                  nc_bulk_row_t **rows, size_t *nrows, size_t *cap) {
    (void)options;
    const char *raw_path = ph->x_file_path ? ph->x_file_path : "";
    nc_bulk_row_t row;
    memset(&row, 0, sizeof(row));
    row.path = xstrdup(raw_path);
    if (!row.path)
        return -1;

    /* --- resolve target store path (injected) --- */
    char norm[DAV_MAX_PATH];
    const char *msg = NULL;
    char msgbuf[256];
    bool ok = false;
    if (resolve(rctx, raw_path, norm, sizeof(norm)) != 0) {
        msg = "invalid file path";
        goto emit;
    }
    {
        dav_meta_t pm;
        dav_meta_init(&pm);
        if (store->ops->stat(store, norm, &pm) == DAV_OK && pm.kind == DAV_RES_COLLECTION) {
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
            if (store->ops->stat(store, norm, &em) == DAV_OK && em.kind == DAV_RES_FILE)
                existing = em.size;
            dav_meta_free(&em);
            uint64_t delta = (uint64_t)len > existing ? (uint64_t)len - existing : 0;
            if (used > quota || delta > quota - used) {
                msg = "quota exceeded";
                goto emit;
            }
        }
    }
    if (nc_ensure_parents(store, norm) != DAV_OK) {
        msg = "cannot create parent collections";
        goto emit;
    }
    /* version snapshot of the superseded contents (best effort) */
    (void)nc_version_snapshot(store, norm);
    {
        dav_meta_t outm;
        dav_meta_init(&outm);
        dav_err_t we = store->ops->write_new(store, norm, data, len, &outm);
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
            (void)nc_set_checksum(store, norm, normcs);
        }
    } else if (ph->x_file_md5) {
        (void)nc_set_checksum(store, norm, ph->x_file_md5);
    }
    /* --- mtime (X-File-Mtime wins over X-OC-Mtime) --- */
    {
        const char *mts = ph->x_file_mtime ? ph->x_file_mtime : ph->x_oc_mtime;
        int64_t mv = 0;
        if (mts && nc_parse_i64(mts, &mv) && mv >= 0) {
            if (nc_set_mtime(store, norm, mv) == 0)
                row.mtime_ok = true;
        }
    }
    row.fileid = nc_ensure_id(store, norm);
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

/* Authenticated files-mount resolver for bulk parts. */
static int nc_bulk_resolve_files(void *ctx, const char *raw, char *out, size_t outcap) {
    const dav_nextcloud_options_t *options = ctx;
    char norm[DAV_MAX_PATH];
    nc_route_info_t tri;
    if (dav_normalize_path(raw, norm, sizeof(norm)) != 0 ||
        nc_route(options, norm, &tri) != NC_ROUTE_FILES || tri.store_path[0] == '\0' ||
        strcmp(tri.store_path, "/") == 0)
        return -1;
    snprintf(out, outcap, "%s", tri.store_path);
    return 0;
}

int dav_nextcloud_bulk_process_part(dav_store_t *store, const dav_nextcloud_options_t *options,
                                    const nc_bulk_part_headers_t *ph, const char *data, size_t len,
                                    nc_bulk_row_t **rows, size_t *nrows, size_t *cap) {
    return nc_bulk_process_part_x(store, options, nc_bulk_resolve_files, (void *)options, ph, data,
                                  len, rows, nrows, cap);
}

/* POST {mount}/bulk handler. Buffered bodies only: when the adapter
 * spooled the body to body_fd the multipart stream is not
 * addressable here, so the request is refused with 400 and an empty
 * JSON object (server parity for parse failures). Per-file failures
 * still answer 200 with per-file error rows. */
static dav_err_t nc_bulk_run(dav_store_t *store, const dav_nextcloud_options_t *options,
                             const dav_request_t *req, dav_response_t *resp,
                             nc_bulk_resolve_fn resolve, void *rctx) {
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
        resp->status = 400;
        ad_buf_append_str(&resp->body, "{}");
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
        if (nc_bulk_process_part_x(store, options, resolve, rctx, &ph, data, dlen_part, &rows,
                                   &nrows, &cap) != 0) {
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

static dav_err_t nc_handle_bulk(dav_store_t *store, const dav_nextcloud_options_t *options,
                                const dav_request_t *req, dav_response_t *resp) {
    return nc_bulk_run(store, options, req, resp, nc_bulk_resolve_files, (void *)options);
}

/* ------------------------------------------------------------------ */
/* comments (Tier 2: {mount}/comments/files/{fileId}[/{id}])           */
/* ------------------------------------------------------------------ */

/* Server parity (CommentsPlugin/CommentNode, verified against the
 * Nextcloud server source): POST JSON -> 201 + Content-Location,
 * oc:filter-comments REPORT -> 207 multistatus of standard
 * D:response/D:propstat elements in the ownCloud namespace,
 * PROPFIND collection + comment nodes, PROPPATCH oc:readMarker on
 * the collection and oc:message on a comment (author-only),
 * DELETE author-only. Datetimes serialise via the server's Sabre
 * classMap override (RFC 7231 "D, d M Y H:i:s GMT"). Storage is a
 * per-object NDJSON log at <root>/.alldav.d/comments/{type}/
 * {object}.ndjson (line index = comment id; edits/deletes rewrite
 * the file) plus a per-(user, object) read-marker file. The object
 * id is keyed by our oc:id namespace; existence of the file itself
 * is not checked (host leniency: the server 404s unknown ids). */

#define NC_COMMENT_MAX_MESSAGE 1000 /* IComment::MAX_MESSAGE_LENGTH */

typedef struct {
    const char *p;
    const char *end;
} nc_json_t;

static void nc_json_ws(nc_json_t *j) {
    while (j->p < j->end && (*j->p == ' ' || *j->p == '\t' || *j->p == '\n' || *j->p == '\r'))
        j->p++;
}

/* Append one code point as UTF-8. Failures are not reported (the
 * buffer is best-effort, as in the bulk renderer). */
static void nc_json_utf8_encode(ad_buf_t *b, unsigned cp) {
    if (cp < 0x80) {
        (void)ad_buf_append_char(b, (char)cp);
    } else if (cp < 0x800) {
        (void)ad_buf_append_char(b, (char)(0xC0 | (cp >> 6)));
        (void)ad_buf_append_char(b, (char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        (void)ad_buf_append_char(b, (char)(0xE0 | (cp >> 12)));
        (void)ad_buf_append_char(b, (char)(0x80 | ((cp >> 6) & 0x3F)));
        (void)ad_buf_append_char(b, (char)(0x80 | (cp & 0x3F)));
    } else {
        (void)ad_buf_append_char(b, (char)(0xF0 | (cp >> 18)));
        (void)ad_buf_append_char(b, (char)(0x80 | ((cp >> 12) & 0x3F)));
        (void)ad_buf_append_char(b, (char)(0x80 | ((cp >> 6) & 0x3F)));
        (void)ad_buf_append_char(b, (char)(0x80 | (cp & 0x3F)));
    }
}

static int nc_json_hex4(nc_json_t *j, unsigned *out) {
    if ((size_t)(j->end - j->p) < 4)
        return -1;
    unsigned v = 0;
    for (int i = 0; i < 4; i++) {
        char ch = j->p[i];
        v <<= 4;
        if (ch >= '0' && ch <= '9')
            v |= (unsigned)(ch - '0');
        else if (ch >= 'a' && ch <= 'f')
            v |= (unsigned)(ch - 'a' + 10);
        else if (ch >= 'A' && ch <= 'F')
            v |= (unsigned)(ch - 'A' + 10);
        else
            return -1;
    }
    j->p += 4;
    *out = v;
    return 0;
}

/* Parse one JSON string into b (decoded, NUL appended). -1
 * malformed. Append failures are best-effort OOM (as in the bulk
 * renderer) and are not propagated. */
static int nc_json_string(nc_json_t *j, ad_buf_t *b) {
    if (j->p >= j->end || *j->p != '"')
        return -1;
    j->p++;
    ad_buf_clear(b);
    while (j->p < j->end) {
        unsigned char c = (unsigned char)*j->p++;
        if (c == '"') {
            (void)ad_buf_append_char(b, '\0');
            return 0;
        }
        if (c < 0x20)
            return -1;
        if (c != '\\') {
            (void)ad_buf_append_char(b, (char)c);
            continue;
        }
        if (j->p >= j->end)
            return -1;
        char e = *j->p++;
        switch (e) {
        case '"':
            (void)ad_buf_append_char(b, '"');
            break;
        case '\\':
            (void)ad_buf_append_char(b, '\\');
            break;
        case '/':
            (void)ad_buf_append_char(b, '/');
            break;
        case 'b':
            (void)ad_buf_append_char(b, '\b');
            break;
        case 'f':
            (void)ad_buf_append_char(b, '\f');
            break;
        case 'n':
            (void)ad_buf_append_char(b, '\n');
            break;
        case 'r':
            (void)ad_buf_append_char(b, '\r');
            break;
        case 't':
            (void)ad_buf_append_char(b, '\t');
            break;
        case 'u': {
            unsigned cp;
            if (nc_json_hex4(j, &cp) != 0)
                return -1;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
                if ((size_t)(j->end - (j->p)) < 2 || j->p[0] != '\\' || j->p[1] != 'u')
                    return -1;
                j->p += 2;
                unsigned lo;
                if (nc_json_hex4(j, &lo) != 0 || lo < 0xDC00 || lo > 0xDFFF)
                    return -1;
                cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                cp = 0xFFFD;
            }
            nc_json_utf8_encode(b, cp);
            break;
        }
        default:
            return -1;
        }
    }
    return -1;
}

static int nc_json_skip_value(nc_json_t *j, int depth) {
    if (depth > 64)
        return -1;
    nc_json_ws(j);
    if (j->p >= j->end)
        return -1;
    char c = *j->p;
    if (c == '"') {
        ad_buf_t tmp;
        ad_buf_init(&tmp);
        int rc = nc_json_string(j, &tmp);
        ad_buf_free(&tmp);
        return rc;
    }
    if (c == '{') {
        j->p++;
        nc_json_ws(j);
        if (j->p < j->end && *j->p == '}') {
            j->p++;
            return 0;
        }
        for (;;) {
            ad_buf_t tmp;
            ad_buf_init(&tmp);
            if (nc_json_string(j, &tmp) != 0) {
                ad_buf_free(&tmp);
                return -1;
            }
            ad_buf_free(&tmp);
            nc_json_ws(j);
            if (j->p >= j->end || *j->p != ':')
                return -1;
            j->p++;
            if (nc_json_skip_value(j, depth + 1) != 0)
                return -1;
            nc_json_ws(j);
            if (j->p >= j->end)
                return -1;
            if (*j->p == ',') {
                j->p++;
                continue;
            }
            if (*j->p == '}') {
                j->p++;
                return 0;
            }
            return -1;
        }
    }
    if (c == '[') {
        j->p++;
        nc_json_ws(j);
        if (j->p < j->end && *j->p == ']') {
            j->p++;
            return 0;
        }
        for (;;) {
            if (nc_json_skip_value(j, depth + 1) != 0)
                return -1;
            nc_json_ws(j);
            if (j->p >= j->end)
                return -1;
            if (*j->p == ',') {
                j->p++;
                continue;
            }
            if (*j->p == ']') {
                j->p++;
                return 0;
            }
            return -1;
        }
    }
    /* literal / number: scan to the next structural delimiter */
    const char *start = j->p;
    while (j->p < j->end && *j->p != ',' && *j->p != '}' && *j->p != ']' && *j->p != ' ' &&
           *j->p != '\t' && *j->p != '\n' && *j->p != '\r')
        j->p++;
    if (j->p == start)
        return -1;
    size_t n = (size_t)(j->p - start);
    if (n == 4 && memcmp(start, "true", 4) == 0)
        return 0;
    if (n == 5 && memcmp(start, "false", 5) == 0)
        return 0;
    if (n == 4 && memcmp(start, "null", 4) == 0)
        return 0;
    /* number token: [-0-9.eE+] with at least one digit */
    bool digit = false;
    for (size_t i = 0; i < n; i++) {
        char ch = start[i];
        if (ch >= '0' && ch <= '9')
            digit = true;
        else if (ch != '-' && ch != '+' && ch != '.' && ch != 'e' && ch != 'E')
            return -1;
    }
    return digit ? 0 : -1;
}

static char *nc_comment_take(ad_buf_t *b) {
    /* b->data is non-NULL on every success path (the string parser
     * appends its NUL terminator); NULL here means OOM. */
    char *r = b->data;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    return r ? r : ad_xstrdup("");
}

int dav_nextcloud_comment_json_parse(const char *data, size_t len, dav_nc_comment_t *out) {
    if (!data || !out)
        return -1;
    memset(out, 0, sizeof(*out));
    nc_json_t j = {data, data + len};
    ad_buf_t key, val;
    ad_buf_init(&key);
    ad_buf_init(&val);
    int rc = -1;
    for (;;) {
        nc_json_ws(&j);
        if (j.p >= j.end || *j.p != '{')
            break;
        j.p++;
        for (;;) {
            nc_json_ws(&j);
            if (nc_json_string(&j, &key) != 0)
                goto done;
            nc_json_ws(&j);
            if (j.p >= j.end || *j.p != ':')
                goto done;
            j.p++;
            nc_json_ws(&j);
            bool known = strcmp(key.data ? key.data : "", "actorType") == 0 ||
                         strcmp(key.data ? key.data : "", "actorId") == 0 ||
                         strcmp(key.data ? key.data : "", "verb") == 0 ||
                         strcmp(key.data ? key.data : "", "message") == 0;
            bool is_creation = strcmp(key.data ? key.data : "", "creation") == 0;
            bool is_deleted = strcmp(key.data ? key.data : "", "deleted") == 0;
            if (is_deleted) {
                const char *start = j.p;
                while (j.p < j.end && *j.p != ',' && *j.p != '}')
                    j.p++;
                size_t n = (size_t)(j.p - start);
                /* whitespace-tolerant "true" check */
                while (n > 0 && (*start == ' ' || *start == '\t')) {
                    start++;
                    n--;
                }
                while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\t'))
                    n--;
                if (n == 4 && memcmp(start, "true", 4) == 0)
                    out->deleted = true;
            } else if (known) {
                if (nc_json_string(&j, &val) != 0)
                    goto done;
                const char *k = key.data ? key.data : "";
                char **slot = strcmp(k, "actorType") == 0 ? &out->actor_type
                              : strcmp(k, "actorId") == 0 ? &out->actor_id
                              : strcmp(k, "verb") == 0    ? &out->verb
                                                          : &out->message;
                free(*slot);
                *slot = nc_comment_take(&val);
                if (!*slot)
                    goto done;
            } else if (is_creation) {
                const char *start = j.p;
                while (j.p < j.end && *j.p != ',' && *j.p != '}')
                    j.p++;
                size_t n = (size_t)(j.p - start);
                char tmp[32];
                if (n >= sizeof(tmp))
                    goto done;
                memcpy(tmp, start, n);
                tmp[n] = '\0';
                char *endp = NULL;
                long long v = strtoll(tmp, &endp, 10);
                if (endp != tmp)
                    out->creation = (int64_t)v;
            } else {
                if (nc_json_skip_value(&j, 0) != 0)
                    goto done;
            }
            nc_json_ws(&j);
            if (j.p >= j.end)
                goto done;
            if (*j.p == ',') {
                j.p++;
                continue;
            }
            if (*j.p == '}') {
                j.p++;
                rc = 0;
            }
            break;
        }
        break;
    }
done:
    ad_buf_free(&key);
    ad_buf_free(&val);
    if (rc != 0)
        dav_nextcloud_comment_free(out);
    return rc;
}

void dav_nextcloud_comment_free(dav_nc_comment_t *c) {
    if (!c)
        return;
    free(c->actor_type);
    free(c->actor_id);
    free(c->verb);
    free(c->message);
    memset(c, 0, sizeof(*c));
}

void dav_nextcloud_comment_list_free(dav_nc_comment_t *list, size_t n) {
    if (!list)
        return;
    for (size_t i = 0; i < n; i++)
        dav_nextcloud_comment_free(&list[i]);
    free(list);
}

/* Object/type segments double as path components under
 * .alldav.d/comments, so both must be single safe segments. */
static bool nc_comment_segment_ok(const char *s) {
    if (!s || !s[0] || strlen(s) > 120)
        return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '-'))
            return false;
    }
    return true;
}

static bool nc_comment_user_ok(const char *s) {
    if (!s || !s[0] || strchr(s, '/') || strchr(s, '\\') || strstr(s, "..") || strlen(s) > 120)
        return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (*p < 0x20 || *p == 0x7F)
            return false;
    return true;
}

/* "<root>/.alldav.d/comments" */
static int nc_comment_dir(const dav_store_t *store, char *out, size_t outcap) {
    const char *root = nc_store_root((dav_store_t *)store);
    if (!root)
        return -1;
    int n = snprintf(out, outcap, "%s/.alldav.d/comments", root);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

static int nc_comment_obj_path(const dav_store_t *store, const char *type, const char *object,
                               char *out, size_t outcap) {
    if (!nc_comment_segment_ok(type) || !nc_comment_segment_ok(object))
        return -1;
    char dir[DAV_MAX_PATH];
    if (nc_comment_dir(store, dir, sizeof(dir)) != 0)
        return -1;
    int n = snprintf(out, outcap, "%s/%s/%s.ndjson", dir, type, object);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

static int nc_comment_marker_path(const dav_store_t *store, const char *type, const char *object,
                                  const char *user, char *out, size_t outcap) {
    if (!nc_comment_segment_ok(type) || !nc_comment_segment_ok(object) || !nc_comment_user_ok(user))
        return -1;
    char dir[DAV_MAX_PATH];
    if (nc_comment_dir(store, dir, sizeof(dir)) != 0)
        return -1;
    int n = snprintf(out, outcap, "%s/%s/%s.read/%s", dir, type, object, user);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

static int nc_comment_mkdir_p(const char *path) {
    char buf[DAV_MAX_PATH];
    if (strlen(path) >= sizeof(buf))
        return -1;
    strcpy(buf, path);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(buf, 0755) != 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    return mkdir(path, 0755) == 0 || errno == EEXIST ? 0 : -1;
}

static int nc_comment_store_load_raw(dav_store_t *store, const char *type, const char *object,
                                     dav_nc_comment_t **out, size_t *nout) {
    *out = NULL;
    *nout = 0;
    char path[DAV_MAX_PATH];
    if (nc_comment_obj_path(store, type, object, path, sizeof(path)) != 0)
        return -1;
    FILE *f = fopen(path, "r");
    if (!f)
        return errno == ENOENT ? 0 : -1;
    ad_buf_t data;
    ad_buf_init(&data);
    char chunk[8192];
    size_t r;
    bool ioerr = false;
    while ((r = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        if (ad_buf_append(&data, chunk, r) != 0) {
            ioerr = true;
            break;
        }
    }
    if (ferror(f))
        ioerr = true;
    fclose(f);
    if (ioerr) {
        ad_buf_free(&data);
        return -1;
    }
    /* Lines are the tombstone-inclusive slots: id = index + 1. Blank
     * lines are skipped (they can only come from external damage). */
    dav_nc_comment_t *arr = NULL;
    size_t n = 0, cap = 0;
    const char *p = data.data ? data.data : "";
    size_t left = data.len;
    while (left > 0) {
        const char *nl = memchr(p, '\n', left);
        size_t ll = nl ? (size_t)(nl - p) : left;
        while (ll > 0 && p[ll - 1] == '\r')
            ll--;
        if (ll > 0) {
            dav_nc_comment_t c;
            memset(&c, 0, sizeof(c));
            int bad = dav_nextcloud_comment_json_parse(p, ll, &c) != 0;
            c.id = (long)n + 1;
            if (!bad && (!c.actor_type || !c.actor_id || !c.verb || !c.message))
                bad = 1;
            if (!bad && n == cap) {
                size_t nc = cap ? cap * 2 : 16;
                dav_nc_comment_t *na = realloc(arr, nc * sizeof(*na));
                if (!na)
                    bad = 1;
                else {
                    arr = na;
                    cap = nc;
                }
            }
            if (bad) {
                dav_nextcloud_comment_free(&c);
                dav_nextcloud_comment_list_free(arr, n);
                ad_buf_free(&data);
                return -1;
            }
            arr[n++] = c;
        }
        if (!nl)
            break;
        p = nl + 1;
        left = data.len - (size_t)(p - (data.data ? data.data : ""));
    }
    ad_buf_free(&data);
    *out = arr;
    *nout = n;
    return 0;
}

static void nc_comment_serialise(ad_buf_t *b, const dav_nc_comment_t *c) {
    char num[32];
    (void)ad_buf_append_str(b, "{\"actorType\":\"");
    (void)nc_json_escape(b, c->actor_type ? c->actor_type : "");
    (void)ad_buf_append_str(b, "\",\"actorId\":\"");
    (void)nc_json_escape(b, c->actor_id ? c->actor_id : "");
    (void)ad_buf_append_str(b, "\",\"verb\":\"");
    (void)nc_json_escape(b, c->verb ? c->verb : "");
    (void)ad_buf_append_str(b, "\",\"message\":\"");
    (void)nc_json_escape(b, c->message ? c->message : "");
    snprintf(num, sizeof(num), "%lld", (long long)c->creation);
    (void)ad_buf_append_str(b, "\",\"creation\":");
    (void)ad_buf_append_str(b, num);
    if (c->deleted)
        (void)ad_buf_append_str(b, ",\"deleted\":true");
    (void)ad_buf_append_str(b, "}\n");
}

static int nc_comment_store_write(dav_store_t *store, const char *type, const char *object,
                                  const dav_nc_comment_t *list, size_t n) {
    char path[DAV_MAX_PATH];
    char dir[DAV_MAX_PATH];
    char sub[DAV_MAX_PATH];
    int sn = 0;
    int rc = nc_comment_obj_path(store, type, object, path, sizeof(path)) != 0 ||
                     nc_comment_dir(store, dir, sizeof(dir)) != 0
                 ? -1
                 : 0;
    if (rc == 0) {
        sn = snprintf(sub, sizeof(sub), "%s/%s", dir, type);
        rc = sn < 0 || (size_t)sn >= sizeof(sub) || nc_comment_mkdir_p(sub) != 0 ? -1 : 0;
    }
    ad_buf_t b;
    ad_buf_init(&b);
    if (rc == 0) {
        for (size_t i = 0; i < n; i++)
            nc_comment_serialise(&b, &list[i]);
        char tmp[DAV_MAX_PATH];
        int tn = snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid());
        FILE *f = tn >= 0 && (size_t)tn < sizeof(tmp) ? fopen(tmp, "w") : NULL;
        if (!f)
            rc = -1;
        else {
            if (b.len > 0 && fwrite(b.data, 1, b.len, f) != b.len)
                rc = -1;
            if (fclose(f) != 0)
                rc = -1;
            if (rc == 0 && rename(tmp, path) != 0) {
                (void)unlink(tmp);
                rc = -1;
            }
        }
    }
    ad_buf_free(&b);
    return rc;
}

int dav_nextcloud_comment_list(dav_store_t *store, const char *type, const char *object,
                               dav_nc_comment_t **out, size_t *nout) {
    if (!store || !out || !nout)
        return -1;
    dav_nc_comment_t *raw = NULL;
    size_t n = 0;
    if (nc_comment_store_load_raw(store, type, object, &raw, &n) != 0)
        return -1;
    /* Compact in place: live slots move to the front, tombstones
     * are freed, and the tail is zeroed so the caller can free the
     * array with dav_nextcloud_comment_list_free(out, *nout). */
    size_t m = 0;
    for (size_t i = 0; i < n; i++) {
        if (raw[i].deleted) {
            dav_nextcloud_comment_free(&raw[i]);
            continue;
        }
        if (m != i)
            raw[m] = raw[i];
        m++;
    }
    for (size_t i = m; i < n; i++)
        memset(&raw[i], 0, sizeof(raw[i])); /* moved or freed slots */
    *out = raw;
    *nout = m;
    return 0;
}

int dav_nextcloud_comment_resolve(dav_store_t *store, const char *type, const char *object, long id,
                                  dav_nc_comment_t *out) {
    if (!store || !out)
        return -1;
    dav_nc_comment_t *raw = NULL;
    size_t n = 0;
    if (nc_comment_store_load_raw(store, type, object, &raw, &n) != 0)
        return -1;
    int rc = 1;
    if (id >= 1 && (size_t)id <= n && !raw[id - 1].deleted) {
        *out = raw[id - 1];
        memset(&raw[id - 1], 0, sizeof(raw[id - 1]));
        rc = 0;
    }
    dav_nextcloud_comment_list_free(raw, n);
    return rc;
}

int dav_nextcloud_comment_store_add(dav_store_t *store, const char *type, const char *object,
                                    dav_nc_comment_t *cj) {
    if (!store || !cj)
        return -1;
    dav_nc_comment_t *raw = NULL;
    size_t n = 0;
    if (nc_comment_store_load_raw(store, type, object, &raw, &n) != 0)
        return -1;
    dav_nc_comment_t *na = realloc(raw, (n + 1) * sizeof(*na));
    if (!na) {
        dav_nextcloud_comment_list_free(raw, n);
        return -1;
    }
    raw = na;
    dav_nc_comment_t nw = *cj;
    nw.id = (long)n + 1;
    nw.deleted = false;
    raw[n] = nw;
    /* own the stored strings: detach from cj, blank its pointers */
    cj->actor_type = NULL;
    cj->actor_id = NULL;
    cj->verb = NULL;
    cj->message = NULL;
    int rc = nc_comment_store_write(store, type, object, raw, n + 1) != 0 ? -1 : 0;
    if (rc == 0)
        cj->id = (long)n + 1;
    dav_nextcloud_comment_list_free(raw, n + 1);
    return rc;
}

int dav_nextcloud_comment_store_update(dav_store_t *store, const char *type, const char *object,
                                       const dav_nc_comment_t *cj) {
    if (!store || !cj)
        return -1;
    dav_nc_comment_t *raw = NULL;
    size_t n = 0;
    if (nc_comment_store_load_raw(store, type, object, &raw, &n) != 0)
        return -1;
    if (cj->id < 1 || (size_t)cj->id > n || raw[cj->id - 1].deleted) {
        dav_nextcloud_comment_list_free(raw, n);
        return 1;
    }
    dav_nc_comment_t *t = &raw[cj->id - 1];
    free(t->message);
    t->message = ad_xstrdup(cj->message ? cj->message : "");
    int rc = !t->message || nc_comment_store_write(store, type, object, raw, n) != 0 ? -1 : 0;
    dav_nextcloud_comment_list_free(raw, n);
    return rc;
}

int dav_nextcloud_comment_store_delete(dav_store_t *store, const char *type, const char *object,
                                       long id) {
    if (!store)
        return -1;
    dav_nc_comment_t *raw = NULL;
    size_t n = 0;
    if (nc_comment_store_load_raw(store, type, object, &raw, &n) != 0)
        return -1;
    if (id < 1 || (size_t)id > n || raw[id - 1].deleted) {
        dav_nextcloud_comment_list_free(raw, n);
        return 1;
    }
    raw[id - 1].deleted = true;
    int rc = nc_comment_store_write(store, type, object, raw, n) != 0 ? -1 : 0;
    dav_nextcloud_comment_list_free(raw, n);
    return rc;
}

int64_t dav_nextcloud_comment_read_marker(dav_store_t *store, const char *type, const char *object,
                                          const char *user) {
    if (!store || !nc_comment_user_ok(user))
        return 0;
    char path[DAV_MAX_PATH];
    if (nc_comment_marker_path(store, type, object, user, path, sizeof(path)) != 0)
        return 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    char buf[64];
    size_t r = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (r == 0)
        return 0;
    buf[r] = '\0';
    char *endp = NULL;
    long long v = strtoll(buf, &endp, 10);
    return endp != buf ? (int64_t)v : 0;
}

int dav_nextcloud_comment_write_marker(dav_store_t *store, const char *type, const char *object,
                                       const char *user, int64_t epoch) {
    if (!store || !nc_comment_user_ok(user))
        return -1;
    char path[DAV_MAX_PATH];
    char dir[DAV_MAX_PATH];
    char sub[DAV_MAX_PATH];
    int rc = nc_comment_marker_path(store, type, object, user, path, sizeof(path)) != 0 ||
                     nc_comment_dir(store, dir, sizeof(dir)) != 0
                 ? -1
                 : 0;
    if (rc == 0) {
        int sn = snprintf(sub, sizeof(sub), "%s/%s/%s.read", dir, type, object);
        rc = sn < 0 || (size_t)sn >= sizeof(sub) || nc_comment_mkdir_p(sub) != 0 ? -1 : 0;
    }
    if (rc != 0)
        return rc;
    if (epoch <= 0)
        return unlink(path) == 0 || errno == ENOENT ? 0 : -1;
    char tmp[DAV_MAX_PATH];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid());
    FILE *f = tn >= 0 && (size_t)tn < sizeof(tmp) ? fopen(tmp, "w") : NULL;
    if (!f)
        return -1;
    char buf[32];
    int bn = snprintf(buf, sizeof(buf), "%lld\n", (long long)epoch);
    int ok = bn > 0 && fwrite(buf, 1, (size_t)bn, f) == (size_t)bn;
    if (fclose(f) != 0)
        ok = 0;
    if (!ok || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* activity API v2 (OCS): per-user event stream                        */
/* ------------------------------------------------------------------ */

/* One recorded activity row. The store is one NDJSON file per
 * affected user at <root>/.alldav.d/activity/<user>.ndjson (the
 * comments-store precedent) plus a two-line sidecar
 * (<user>.meta: line count, valid byte length). Lines are
 * append-only; activity_id is the 1-based line number, and reads
 * load the whole (retention-bounded) list into memory. Writes
 * append under an flock so concurrent dispatches cannot
 * interleave a partial line. The append path validates only the
 * tail (walking back from EOF) against the sidecar, so appending
 * is O(tail) instead of O(stream); a torn final line (crash
 * mid-append) is truncated before the next append so the id
 * space stays dense. When the stream exceeds the retention cap
 * the writer rewrites it keeping the newest half (under the same
 * lock); ids are line numbers, so a prune rebases them and
 * clients see an unknown-since restart, which the stock
 * pagination already handles. */
typedef struct {
    char *app;  /* always "files" here */
    char *type; /* file_created, file_changed, file_deleted, file_moved, file_restored, ... */
    char *user; /* actor user id ("" = public/unknown) */
    int64_t timestamp; /* epoch seconds */
    char *object_type; /* "files" */
    char *object_id;   /* minted oc:id string ("" when unknown) */
    char *object_name; /* store path ("" when unknown) */
    char *subject;     /* plain-text subject, pre-rendered */
    char *message;     /* "" */
    char *verb;        /* rich-subject verb ("created", ...); NULL on
                          rows recorded before the field existed */
} nc_activity_t;

static void nc_activity_free(nc_activity_t *a) {
    if (!a)
        return;
    free(a->app);
    free(a->type);
    free(a->user);
    free(a->object_type);
    free(a->object_id);
    free(a->object_name);
    free(a->subject);
    free(a->message);
    free(a->verb);
    memset(a, 0, sizeof(*a));
}

static void nc_activity_list_free(nc_activity_t *list, size_t n) {
    if (!list)
        return;
    for (size_t i = 0; i < n; i++)
        nc_activity_free(&list[i]);
    free(list);
}

/* "<root>/.alldav.d/activity" */
static int nc_activity_dir(const dav_store_t *store, char *out, size_t outcap) {
    const char *root = nc_store_root((dav_store_t *)store);
    if (!root)
        return -1;
    int n = snprintf(out, outcap, "%s/.alldav.d/activity", root);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

static int nc_activity_user_ok(const char *s) {
    if (!s || !s[0] || strchr(s, '/') || strchr(s, '\\') || strstr(s, "..") || strlen(s) > 120)
        return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if (*p < 0x20 || *p == 0x7F)
            return false;
    return true;
}

static int nc_activity_user_path(const dav_store_t *store, const char *user, char *out,
                                 size_t outcap) {
    if (!nc_activity_user_ok(user))
        return -1;
    char dir[DAV_MAX_PATH];
    if (nc_activity_dir(store, dir, sizeof(dir)) != 0)
        return -1;
    int n = snprintf(out, outcap, "%s/%s.ndjson", dir, user);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

static int nc_activity_meta_path(const dav_store_t *store, const char *user, char *out,
                                 size_t outcap) {
    if (!nc_activity_user_ok(user))
        return -1;
    char dir[DAV_MAX_PATH];
    if (nc_activity_dir(store, dir, sizeof(dir)) != 0)
        return -1;
    int n = snprintf(out, outcap, "%s/%s.meta", dir, user);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

/* Retention cap: when a stream grows past this many rows the
 * writer rewrites it keeping the newest half. Bounds both the
 * read-side full load and the file size. */
#define NC_ACTIVITY_MAX_ROWS 100000L
#define NC_ACTIVITY_KEEP_ROWS (NC_ACTIVITY_MAX_ROWS / 2)

/* Read the sidecar (two lines: count, valid bytes). Returns 0 ok
 * (both set, possibly 0/0 for a fresh stream), -1 absent/broken.
 * Caller must hold the stream flock when consistency matters. */
static int nc_activity_meta_read(const char *path, long long *count_out, long long *bytes_out) {
    *count_out = 0;
    *bytes_out = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    char buf[128];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0 || n >= sizeof(buf) - 1)
        return -1;
    buf[n] = '\0';
    char *e1 = NULL, *e2 = NULL;
    long long c = strtoll(buf, &e1, 10);
    if (e1 == buf)
        return -1;
    while (*e1 == ' ' || *e1 == '\t' || *e1 == '\r' || *e1 == '\n')
        e1++;
    long long b = strtoll(e1, &e2, 10);
    if (e2 == e1 || c < 0 || b < 0)
        return -1;
    *count_out = c;
    *bytes_out = b;
    return 0;
}

/* Write the sidecar atomically (tmp + rename in the same dir).
 * Caller holds the stream flock. Best-effort: -1 leaves the old
 * sidecar (or none), which the next append repairs by tail scan. */
static int nc_activity_meta_write(const char *path, long long count, long long bytes) {
    char tmp[DAV_MAX_PATH];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid());
    if (tn < 0 || (size_t)tn >= sizeof(tmp))
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return -1;
    char buf[64];
    int bn = snprintf(buf, sizeof(buf), "%lld\n%lld\n", count, bytes);
    int ok = bn > 0 && write(fd, buf, (size_t)bn) == bn;
    if (ok && close(fd) != 0)
        ok = 0;
    if (!ok || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    return 0;
}

/* Parse one stored activity line. Returns 0 ok, -1 malformed. */
static int nc_activity_parse_line(const char *data, size_t len, nc_activity_t *out) {
    memset(out, 0, sizeof(*out));
    nc_json_t j = {data, data + len};
    ad_buf_t key, val;
    ad_buf_init(&key);
    ad_buf_init(&val);
    int rc = -1;
    for (;;) {
        nc_json_ws(&j);
        if (j.p >= j.end || *j.p != '{')
            break;
        j.p++;
        for (;;) {
            nc_json_ws(&j);
            if (nc_json_string(&j, &key) != 0)
                goto done;
            nc_json_ws(&j);
            if (j.p >= j.end || *j.p != ':')
                goto done;
            j.p++;
            nc_json_ws(&j);
            const char *k = key.data ? key.data : "";
            bool is_ts = strcmp(k, "timestamp") == 0;
            bool known = strcmp(k, "app") == 0 || strcmp(k, "type") == 0 ||
                         strcmp(k, "user") == 0 || strcmp(k, "object_type") == 0 ||
                         strcmp(k, "object_id") == 0 || strcmp(k, "object_name") == 0 ||
                         strcmp(k, "subject") == 0 || strcmp(k, "message") == 0 ||
                         strcmp(k, "verb") == 0;
            if (is_ts) {
                const char *start = j.p;
                while (j.p < j.end && *j.p != ',' && *j.p != '}')
                    j.p++;
                size_t n = (size_t)(j.p - start);
                char tmp[32];
                if (n >= sizeof(tmp))
                    goto done;
                memcpy(tmp, start, n);
                tmp[n] = '\0';
                char *endp = NULL;
                long long v = strtoll(tmp, &endp, 10);
                if (endp != tmp)
                    out->timestamp = (int64_t)v;
            } else if (known) {
                if (nc_json_string(&j, &val) != 0)
                    goto done;
                char **slot = strcmp(k, "app") == 0           ? &out->app
                              : strcmp(k, "type") == 0        ? &out->type
                              : strcmp(k, "user") == 0        ? &out->user
                              : strcmp(k, "object_type") == 0 ? &out->object_type
                              : strcmp(k, "object_id") == 0   ? &out->object_id
                              : strcmp(k, "object_name") == 0 ? &out->object_name
                              : strcmp(k, "subject") == 0     ? &out->subject
                              : strcmp(k, "verb") == 0        ? &out->verb
                                                              : &out->message;
                free(*slot);
                *slot = nc_comment_take(&val);
                if (!*slot)
                    goto done;
            } else {
                if (nc_json_skip_value(&j, 0) != 0)
                    goto done;
            }
            nc_json_ws(&j);
            if (j.p >= j.end)
                goto done;
            if (*j.p == ',') {
                j.p++;
                continue;
            }
            if (*j.p == '}') {
                j.p++;
                rc = 0;
            }
            break;
        }
        break;
    }
done:
    ad_buf_free(&key);
    ad_buf_free(&val);
    if (rc != 0)
        nc_activity_free(out);
    return rc;
}

static void nc_activity_serialise(ad_buf_t *b, const nc_activity_t *a) {
    char num[32];
    (void)ad_buf_append_str(b, "{\"app\":\"");
    (void)nc_json_escape(b, a->app ? a->app : "");
    (void)ad_buf_append_str(b, "\",\"type\":\"");
    (void)nc_json_escape(b, a->type ? a->type : "");
    (void)ad_buf_append_str(b, "\",\"user\":\"");
    (void)nc_json_escape(b, a->user ? a->user : "");
    (void)ad_buf_append_str(b, "\",\"timestamp\":");
    snprintf(num, sizeof(num), "%lld", (long long)a->timestamp);
    (void)ad_buf_append_str(b, num);
    (void)ad_buf_append_str(b, ",\"object_type\":\"");
    (void)nc_json_escape(b, a->object_type ? a->object_type : "");
    (void)ad_buf_append_str(b, "\",\"object_id\":\"");
    (void)nc_json_escape(b, a->object_id ? a->object_id : "");
    (void)ad_buf_append_str(b, "\",\"object_name\":\"");
    (void)nc_json_escape(b, a->object_name ? a->object_name : "");
    (void)ad_buf_append_str(b, "\",\"subject\":\"");
    (void)nc_json_escape(b, a->subject ? a->subject : "");
    (void)ad_buf_append_str(b, "\",\"message\":\"");
    (void)nc_json_escape(b, a->message ? a->message : "");
    if (a->verb) {
        (void)ad_buf_append_str(b, "\",\"verb\":\"");
        (void)nc_json_escape(b, a->verb);
    }
    (void)ad_buf_append_str(b, "\"}\n");
}

/* Load the whole user stream. A missing file is an empty stream;
 * malformed lines stop the load at the valid prefix (torn tail). */
static int nc_activity_load(const dav_store_t *store, const char *user, nc_activity_t **out,
                            size_t *nout) {
    *out = NULL;
    *nout = 0;
    char path[DAV_MAX_PATH];
    if (nc_activity_user_path(store, user, path, sizeof(path)) != 0)
        return -1;
    FILE *f = fopen(path, "r");
    if (!f)
        return errno == ENOENT ? 0 : -1;
    ad_buf_t data;
    ad_buf_init(&data);
    char chunk[8192];
    size_t r;
    bool ioerr = false;
    while ((r = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        if (ad_buf_append(&data, chunk, r) != 0) {
            ioerr = true;
            break;
        }
    }
    if (ferror(f))
        ioerr = true;
    fclose(f);
    if (ioerr) {
        ad_buf_free(&data);
        return -1;
    }
    nc_activity_t *arr = NULL;
    size_t n = 0, cap = 0;
    const char *p = data.data ? data.data : "";
    size_t left = data.len;
    while (left > 0) {
        const char *nl = memchr(p, '\n', left);
        size_t ll = nl ? (size_t)(nl - p) : left;
        while (ll > 0 && p[ll - 1] == '\r')
            ll--;
        if (ll > 0) {
            nc_activity_t a;
            if (nc_activity_parse_line(p, ll, &a) != 0)
                break; /* torn tail: keep the valid prefix */
            if (n == cap) {
                size_t nc2 = cap ? cap * 2 : 16;
                nc_activity_t *na = realloc(arr, nc2 * sizeof(*na));
                if (!na) {
                    nc_activity_free(&a);
                    nc_activity_list_free(arr, n);
                    ad_buf_free(&data);
                    return -1;
                }
                arr = na;
                cap = nc2;
            }
            arr[n++] = a;
        }
        if (!nl)
            break;
        p = nl + 1;
        left = data.len - (size_t)(p - (data.data ? data.data : ""));
    }
    ad_buf_free(&data);
    *out = arr;
    *nout = n;
    return 0;
}

/* Validate the tail of the stream fd (size bytes) by walking
 * back from EOF: find the last line, parse it; if it is torn or
 * malformed, step back one line and retry. On return *keep is
 * the valid-prefix byte length. The line count is NOT recounted
 * here - the caller derives it from the sidecar (trusted for
 * everything before the sidecar's byte length) or from the
 * repair path. Bounded: at most the last few lines are parsed
 * (a single torn append can only damage the final line).
 * Empty lines (which the loader skips) count as valid and are
 * preserved. */
static int nc_activity_tail_valid(int fd, off_t size, off_t *keep_out) {
    *keep_out = 0;
    if (size <= 0)
        return 0;
    const off_t block = 8192;
    off_t pos = size;
    ad_buf_t tail;
    ad_buf_init(&tail);
    /* collect up to the last few complete lines */
    while (pos > 0 && tail.len < (size_t)block * 4) {
        off_t want = pos < block ? pos : block;
        pos -= want;
        char chunk[8192];
        ssize_t r = pread(fd, chunk, (size_t)want, pos);
        if (r != want) {
            ad_buf_free(&tail);
            return -1;
        }
        ad_buf_t nb;
        ad_buf_init(&nb);
        if (ad_buf_append(&nb, chunk, (size_t)r) != 0 ||
            ad_buf_append(&nb, tail.data, tail.len) != 0) {
            ad_buf_free(&nb);
            ad_buf_free(&tail);
            return -1;
        }
        ad_buf_free(&tail);
        tail = nb;
    }
    /* tail now holds the last bytes of the file */
    const char *data = tail.data ? tail.data : "";
    size_t tlen = tail.len;
    off_t base = size - (off_t)tlen;
    /* the final line may lack a trailing newline (torn write or
     * a hand-trimmed file): only a newline-terminated parseable
     * line counts as valid here, matching the loader, which
     * accepts an unterminated final line only when it parses -
     * we accept it too when it parses, since the next append
     * starts by truncating anything after the last valid line
     * boundary... except an unterminated valid line has no
     * boundary after it, so it is kept whole (keep=size) and the
     * append continues on a fresh line. */
    size_t end = tlen;
    while (end > 0) {
        /* line = (ls, le) excluding the newline at le */
        size_t le = end;
        if (le > 0 && data[le - 1] == '\n')
            le--;
        size_t ls = le;
        while (ls > 0 && data[ls - 1] != '\n')
            ls--;
        size_t ll = le - ls;
        while (ll > 0 && data[ls + ll - 1] == '\r')
            ll--;
        bool ok = true;
        if (ll > 0) {
            nc_activity_t a;
            ok = nc_activity_parse_line(data + ls, ll, &a) == 0;
            if (ok)
                nc_activity_free(&a);
        }
        if (ok) {
            *keep_out = base + (off_t)end;
            /* line count: every newline in the valid prefix plus
             * (1 when the kept tail line is unterminated) - the
             * prefix before base is measured by total newlines
             * below via the sidecar-independent recount */
            break;
        }
        /* torn/malformed: drop this line and look one step back */
        end = ls;
        if (end == 0)
            break;
    }
    (void)base;
    ad_buf_free(&tail);
    return 0;
}

/* Forward scan fallback (used when the tail walk cannot trust
 * the file: no sidecar AND a tail that does not validate even
 * at the start - i.e. damaged from byte 0). Returns the
 * valid-prefix byte length and line count exactly like the
 * loader. O(file) but only on repair paths. */
static int nc_activity_forward_valid(FILE *rf, off_t *keep_out, long long *lines_out) {
    *keep_out = 0;
    *lines_out = 0;
    ad_buf_t data;
    ad_buf_init(&data);
    char chunk[8192];
    size_t r;
    while ((r = fread(chunk, 1, sizeof(chunk), rf)) > 0) {
        if (ad_buf_append(&data, chunk, r) != 0) {
            ad_buf_free(&data);
            return -1;
        }
    }
    const char *p = data.data ? data.data : "";
    size_t left = data.len;
    off_t keep = 0;
    long long lines = 0;
    while (left > 0) {
        const char *nl = memchr(p, '\n', left);
        size_t ll = nl ? (size_t)(nl - p) : left;
        size_t tl = ll;
        while (tl > 0 && p[tl - 1] == '\r')
            tl--;
        if (tl > 0) {
            nc_activity_t a;
            if (nc_activity_parse_line(p, tl, &a) != 0)
                break;
            nc_activity_free(&a);
            lines++;
        }
        if (!nl) {
            keep = (off_t)data.len;
            break;
        }
        keep = (off_t)((nl - (data.data ? data.data : "")) + 1);
        p = nl + 1;
        left = data.len - (size_t)(p - (data.data ? data.data : ""));
    }
    ad_buf_free(&data);
    *keep_out = keep;
    *lines_out = lines;
    return 0;
}

/* Rewrite the stream keeping only its last `keep` rows (the
 * caller holds the stream flock and has already validated the
 * prefix). Raw bytes are copied line-wise; no parsing beyond
 * the caller's validation. Returns 0 ok. */
static int nc_activity_prune_locked(int fd, const char *path, long long total_lines,
                                    long long keep) {
    if (keep < 0)
        keep = 0;
    long long drop = total_lines - keep;
    if (drop <= 0)
        return 0;
    char tmp[DAV_MAX_PATH];
    int tn = snprintf(tmp, sizeof(tmp), "%s.prune%ld", path, (long)getpid());
    if (tn < 0 || (size_t)tn >= sizeof(tmp))
        return -1;
    int tfd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (tfd < 0)
        return -1;
    /* stream the source, skipping the first `drop` lines */
    if (lseek(fd, 0, SEEK_SET) < 0) {
        close(tfd);
        (void)unlink(tmp);
        return -1;
    }
    long long seen = 0;
    char chunk[8192];
    ssize_t r;
    int bad = 0;
    while (!bad && (r = read(fd, chunk, sizeof(chunk))) > 0) {
        ssize_t i = 0;
        while (i < r) {
            const char *nl = memchr(chunk + i, '\n', (size_t)(r - i));
            ssize_t seg_end = nl ? (ssize_t)(nl - chunk) + 1 : r;
            if (seen >= drop) {
                if (write(tfd, chunk + i, (size_t)(seg_end - i)) != seg_end - i) {
                    bad = 1;
                    break;
                }
            }
            if (nl)
                seen++;
            i = seg_end;
            if (!nl)
                break;
        }
    }
    if (r < 0)
        bad = 1;
    if (!bad && close(tfd) != 0)
        bad = 1;
    else if (bad)
        close(tfd);
    if (bad || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return -1;
    }
    /* reopen so the caller's fd sees the new inode */
    int nfd = open(path, O_RDWR);
    if (nfd < 0) {
        /* the renamed file is valid; the caller's fd is stale
         * but the append will be redone by the caller on the
         * path - report failure so the caller reopens */
        return -1;
    }
    /* swap fds: dup2 the new fd onto the old number */
    if (dup2(nfd, fd) < 0) {
        close(nfd);
        return -1;
    }
    close(nfd);
    return 0;
}

/* Append one event to the affected user's stream. object_id is the
 * minted oc:id when resolvable ("" otherwise). Returns 0 ok.
 *
 * Cost shape: open + flock + sidecar read + tail validation
 * (O(last lines)) + write + sidecar rewrite. No full-stream
 * parse and no fsync: the sidecar is rewritten under the same
 * lock after the line lands, and a crash mid-append leaves a
 * torn tail the next writer truncates (possibly one repeated
 * event if the crash hit between the line write and the
 * sidecar rename - the id space stays dense either way because
 * ids are line numbers of the valid prefix). */
static int nc_activity_record(dav_store_t *store, const char *affected, const nc_activity_t *ev) {
    if (!store || !nc_activity_user_ok(affected) || !ev || !ev->type || !ev->type[0])
        return -1;
    char dir[DAV_MAX_PATH];
    char path[DAV_MAX_PATH];
    char metapath[DAV_MAX_PATH];
    if (nc_activity_dir(store, dir, sizeof(dir)) != 0 ||
        nc_activity_user_path(store, affected, path, sizeof(path)) != 0 ||
        nc_activity_meta_path(store, affected, metapath, sizeof(metapath)) != 0 ||
        nc_comment_mkdir_p(dir) != 0)
        return -1;
    ad_buf_t b;
    ad_buf_init(&b);
    nc_activity_serialise(&b, ev);
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
        ad_buf_free(&b);
        return -1;
    }
    int rc = -1;
    if (flock(fd, LOCK_EX) == 0) {
        struct stat st;
        off_t size = fstat(fd, &st) == 0 ? st.st_size : 0;
        long long meta_count = 0, meta_bytes = 0;
        bool have_meta = nc_activity_meta_read(metapath, &meta_count, &meta_bytes) == 0;
        off_t keep = 0;
        long long lines = 0;
        bool fast_ok = false;
        if (have_meta && meta_bytes == (long long)size) {
            /* sidecar agrees with the file size byte-for-byte:
             * trust it (the count was written under this lock) */
            keep = size;
            lines = meta_count;
            fast_ok = true;
        } else {
            /* No sidecar (pre-existing stream or lost update) or
             * disagreement: validate the tail. The tail walk
             * yields the valid-prefix byte length; accept it
             * when it reaches EOF, or when the sidecar's byte
             * length lies inside it (the sidecar count then
             * covers everything before that length, and the
             * tail lines between the sidecar length and keep
             * are counted by a bounded recount of that span).
             * Malformed-tail steps walk back whole lines, so
             * keep always ends at a line boundary (or EOF for
             * an unterminated final line). */
            if (nc_activity_tail_valid(fd, size, &keep) == 0) {
                if (keep == size && have_meta && meta_bytes <= (long long)keep) {
                    fast_ok = true;
                    {
                        /* bounded recount of [meta_bytes, keep) */
                        long long extra = 0;
                        off_t at = (off_t)meta_bytes;
                        char chunk[8192];
                        while (at < keep) {
                            off_t want =
                                keep - at < (off_t)sizeof(chunk) ? keep - at : (off_t)sizeof(chunk);
                            ssize_t r2 = pread(fd, chunk, (size_t)want, at);
                            if (r2 <= 0)
                                break;
                            for (ssize_t k = 0; k < r2; k++)
                                if (chunk[k] == '\n')
                                    extra++;
                            at += r2;
                        }
                        if (keep > 0) {
                            char last = '\n';
                            ssize_t pr = pread(fd, &last, 1, keep - 1);
                            if (!(pr == 1 && last == '\n'))
                                extra++;
                        }
                        lines = meta_count + extra;
                    }
                } else if (have_meta && meta_bytes == (long long)keep) {
                    lines = meta_count;
                    fast_ok = true;
                } else if (!have_meta) {
                    /* first repair of a sidecar-less stream: the
                     * tail walk found the last valid line; the
                     * count before it is unknown, so take the
                     * repair path for an authoritative count */
                    fast_ok = false;
                }
            }
        }
        if (!fast_ok) {
            /* repair path (rare): authoritative forward scan */
            FILE *rf = fdopen(dup(fd), "r");
            if (rf) {
                if (nc_activity_forward_valid(rf, &keep, &lines) != 0) {
                    fclose(rf);
                    (void)flock(fd, LOCK_UN);
                    close(fd);
                    ad_buf_free(&b);
                    return -1;
                }
                fclose(rf);
            }
        }
        /* retention: rewrite keeping the newest half when over
         * the cap, before appending */
        if (lines > NC_ACTIVITY_MAX_ROWS) {
            if (nc_activity_prune_locked(fd, path, lines, NC_ACTIVITY_KEEP_ROWS) == 0) {
                lines = NC_ACTIVITY_KEEP_ROWS;
                struct stat nst;
                size = fstat(fd, &nst) == 0 ? nst.st_size : 0;
                keep = size;
            }
            /* prune failure keeps the stream as-is (still valid);
             * the append below proceeds */
            if (keep < 0)
                keep = 0;
        }
        if (keep < size && ftruncate(fd, keep) != 0) {
            /* truncation failed: the append below still lands at
             * keep; a stale tail beyond it is dropped by the
             * next validation */
        }
        /* an unterminated final valid line (kept whole by the
         * tail walk) needs a newline before the new row */
        bool need_pad = keep > 0;
        if (need_pad) {
            char last = '\n';
            ssize_t pr = pread(fd, &last, 1, keep - 1);
            need_pad = !(pr == 1 && last == '\n');
        }
        if (lseek(fd, keep, SEEK_SET) >= 0) {
            rc = 0;
            if (need_pad && write(fd, "\n", 1) != 1)
                rc = -1;
            size_t off = 0;
            while (rc == 0 && off < b.len) {
                ssize_t w = write(fd, b.data + off, b.len - off);
                if (w <= 0) {
                    rc = -1;
                    break;
                }
                off += (size_t)w;
            }
            if (rc == 0) {
                long long nlines = lines + 1;
                off_t nbytes = keep + (need_pad ? 1 : 0) + (off_t)b.len;
                (void)nc_activity_meta_write(metapath, nlines, (long long)nbytes);
            }
        }
        (void)flock(fd, LOCK_UN);
    }
    close(fd);
    ad_buf_free(&b);
    return rc;
}

static void nc_comment_fmt_datetime(int64_t epoch, char *out, size_t outcap) {
    time_t t = (time_t)epoch;
    struct tm tmv;
    /* gmtime_r fails only for out-of-range input; callers pass
     * sane store epochs, so a failure just leaves out empty. */
    if (!gmtime_r(&t, &tmv))
        tmv = (struct tm){0};
    (void)strftime(out, outcap, "%a, %d %b %Y %H:%M:%S GMT", &tmv);
}

/* "Y-m-d H:i:s" (PHP DateTime::__toString) */
static void nc_comment_fmt_php(int64_t epoch, char *out, size_t outcap) {
    time_t t = (time_t)epoch;
    struct tm tmv;
    if (!gmtime_r(&t, &tmv))
        tmv = (struct tm){0};
    (void)strftime(out, outcap, "%Y-%m-%d %H:%M:%S", &tmv);
}

/* Convert a broken-down UTC time without relying on timegm()
 * visibility (not declared under this file's macros on FreeBSD).
 * Howard Hinnant's days-from-civil algorithm; the caller supplies
 * validated field ranges. Returns epoch seconds. */
static int64_t nc_comment_timegm_utc(const struct tm *tmv) {
    int64_t y = (int64_t)tmv->tm_year + 1900;
    /* March-based month index: Jan/Feb belong to the prior year */
    unsigned mp = tmv->tm_mon >= 2 ? (unsigned)(tmv->tm_mon - 2) : (unsigned)(tmv->tm_mon + 10);
    if (tmv->tm_mon < 2)
        y--;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * mp + 2) / 5 + (unsigned)tmv->tm_mday - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + (int64_t)doe - 719468;
    return days * 86400 + (int64_t)tmv->tm_hour * 3600 + (int64_t)tmv->tm_min * 60 +
           (int64_t)tmv->tm_sec;
}

/* Read exactly n decimal digits. Returns 0 ok. */
static int nc_comment_read_ndigits(const char *p, int n, long *out, const char **next) {
    long v = 0;
    for (int i = 0; i < n; i++) {
        if (!isdigit((unsigned char)p[i]))
            return -1;
        v = v * 10 + (p[i] - '0');
    }
    *out = v;
    *next = p + n;
    return 0;
}

/* Parse "Tue, 14 Nov 2023 22:13:20 GMT" (IMF-fixdate, the server's
 * serialisation). Weekday name is checked but not cross-validated
 * against the date, matching strptime behaviour. Returns 0 ok. */
static int nc_comment_parse_http_date(const char *buf, struct tm *tmv) {
    static const char *const months[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};
    static const char *const days[] = {"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"};
    const char *p = buf;
    bool dow_ok = false;
    for (size_t i = 0; i < sizeof(days) / sizeof(days[0]); i++)
        if (strncmp(p, days[i], 3) == 0)
            dow_ok = true;
    if (!dow_ok || strncmp(p + 3, ", ", 2) != 0)
        return -1;
    p += 5;
    long day, year, hh, mm, ss;
    const char *next = NULL;
    if (nc_comment_read_ndigits(p, 2, &day, &next) != 0 || *next != ' ')
        return -1;
    p = next + 1;
    int mon = -1;
    for (int i = 0; i < 12; i++)
        if (strncmp(p, months[i], 3) == 0)
            mon = i;
    if (mon < 0 || p[3] != ' ')
        return -1;
    p += 4;
    if (nc_comment_read_ndigits(p, 4, &year, &next) != 0 || *next != ' ')
        return -1;
    p = next + 1;
    if (nc_comment_read_ndigits(p, 2, &hh, &next) != 0 || *next != ':')
        return -1;
    p = next + 1;
    if (nc_comment_read_ndigits(p, 2, &mm, &next) != 0 || *next != ':')
        return -1;
    p = next + 1;
    if (nc_comment_read_ndigits(p, 2, &ss, &next) != 0 || strcmp(next, " GMT") != 0)
        return -1;
    if (day < 1 || day > 31 || hh > 23 || mm > 59 || ss > 60)
        return -1;
    tmv->tm_year = (int)year - 1900;
    tmv->tm_mon = mon;
    tmv->tm_mday = (int)day;
    tmv->tm_hour = (int)hh;
    tmv->tm_min = (int)mm;
    tmv->tm_sec = (int)ss;
    return 0;
}

/* Parse "Y-m-d" or "Y-m-d H:M:S" (PHP DateTime::__toString form).
 * date_only accepts only the date part. Returns 0 ok. */
static int nc_comment_parse_ymd(const char *buf, bool date_only, struct tm *tmv) {
    long year, mon, day, hh = 0, mm = 0, ss = 0;
    const char *next = NULL;
    const char *p = buf;
    if (nc_comment_read_ndigits(p, 4, &year, &next) != 0 || *next != '-')
        return -1;
    p = next + 1;
    if (nc_comment_read_ndigits(p, 2, &mon, &next) != 0 || *next != '-')
        return -1;
    p = next + 1;
    if (nc_comment_read_ndigits(p, 2, &day, &next) != 0)
        return -1;
    p = next;
    if (*p != '\0') {
        if (date_only || *p != ' ')
            return -1;
        p++;
        if (nc_comment_read_ndigits(p, 2, &hh, &next) != 0 || *next != ':')
            return -1;
        p = next + 1;
        if (nc_comment_read_ndigits(p, 2, &mm, &next) != 0 || *next != ':')
            return -1;
        p = next + 1;
        if (nc_comment_read_ndigits(p, 2, &ss, &next) != 0 || *next != '\0')
            return -1;
    }
    if (year > 9999 || mon < 1 || mon > 12 || day < 1 || day > 31 || hh > 23 || mm > 59 || ss > 60)
        return -1;
    tmv->tm_year = (int)year - 1900;
    tmv->tm_mon = (int)mon - 1;
    tmv->tm_mday = (int)day;
    tmv->tm_hour = (int)hh;
    tmv->tm_min = (int)mm;
    tmv->tm_sec = (int)ss;
    return 0;
}

/* Accept the datetime text forms clients send: IMF-fixdate (what
 * the server emits), ISO 8601, and "Y-m-d H:i:s". Returns 0 ok. */
static int nc_comment_parse_datetime(const char *s, int64_t *out) {
    if (!s || !*s)
        return -1;
    while (*s == ' ' || *s == '\t')
        s++;
    size_t l = strlen(s);
    while (l > 0 && (s[l - 1] == ' ' || s[l - 1] == '\t' || s[l - 1] == '\r' || s[l - 1] == '\n'))
        l--;
    if (l == 0 || l >= 64)
        return -1;
    char buf[64];
    memcpy(buf, s, l);
    buf[l] = '\0';
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    if (strchr(buf, 'T')) {
        /* ISO 8601: 2026-12-19T17:00:00Z / with offset / fractional.
         * Fields are walked with strtol so malformed numbers fail
         * the parse instead of being silently skipped. */
        static const char *const seps[] = {"-", "-", "T", ":", ":"};
        long fields[6];
        const char *p = buf;
        bool ok = true;
        for (int i = 0; i < 6 && ok; i++) {
            char *end = NULL;
            errno = 0;
            fields[i] = strtol(p, &end, 10);
            ok = end != p && errno != ERANGE && fields[i] >= 0 &&
                 fields[i] <= (i == 0 ? 9999 : 59) && !(i == 1 && fields[i] < 1) &&
                 !(i == 2 && fields[i] < 1);
            p = end;
            if (ok && i < 5)
                ok = strncmp(p, seps[i], strlen(seps[i])) == 0;
            if (ok && i < 5)
                p += strlen(seps[i]);
        }
        if (ok) {
            tmv.tm_year = (int)fields[0] - 1900;
            tmv.tm_mon = (int)fields[1] - 1;
            tmv.tm_mday = (int)fields[2];
            tmv.tm_hour = (int)fields[3];
            tmv.tm_min = (int)fields[4];
            tmv.tm_sec = (int)fields[5];
            int64_t t = nc_comment_timegm_utc(&tmv);
            /* offset adjustment; fractional seconds ignored */
            if (*p == '+' || *p == '-') {
                int sign = *p == '-' ? -1 : 1;
                const char *z = p + 1;
                long zh = 0, zm = 0;
                char *end = NULL;
                errno = 0;
                zh = strtol(z, &end, 10);
                bool zone_ok = !(end == z || errno == ERANGE || zh < 0 || zh > 23);
                if (zone_ok && *end == ':') {
                    char *mend = NULL;
                    errno = 0;
                    zm = strtol(end + 1, &mend, 10);
                    zone_ok = mend != end + 1 && errno != ERANGE && zm >= 0 && zm <= 59;
                    if (!zone_ok)
                        zm = 0;
                } else if (zone_ok && strlen(z) == 4 && isdigit((unsigned char)z[2]) &&
                           isdigit((unsigned char)z[3])) {
                    zh = (z[0] - '0') * 10 + (z[1] - '0');
                    zm = (z[2] - '0') * 10 + (z[3] - '0');
                } else if (zone_ok && strlen(z) != 2) {
                    zone_ok = false;
                }
                if (!zone_ok) {
                    zh = 0;
                    zm = 0;
                }
                *out = t - sign * (zh * 3600L + zm * 60L);
            } else {
                *out = t;
            }
            return 0;
        }
        /* date-only or partial: fall through to the formats below */
    }
    if (nc_comment_parse_http_date(buf, &tmv) == 0) {
        *out = nc_comment_timegm_utc(&tmv);
        return 0;
    }
    memset(&tmv, 0, sizeof(tmv));
    if (nc_comment_parse_ymd(buf, false, &tmv) == 0) {
        *out = nc_comment_timegm_utc(&tmv);
        return 0;
    }
    memset(&tmv, 0, sizeof(tmv));
    if (nc_comment_parse_ymd(buf, true, &tmv) == 0) {
        *out = nc_comment_timegm_utc(&tmv);
        return 0;
    }
    return -1;
}

static long nc_parse_long_clamped(const char *s, long lo, long hi) {
    /* callers pass non-empty text (guarded at the REPORT site) */
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (end == s)
        return lo;
    while (*end == ' ' || *end == '\t')
        end++;
    if (*end != '\0')
        return lo;
    if (errno == ERANGE)
        return v < 0 ? lo : hi;
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

static int nc_add_prop_ns(dav_prop_list_t *all, const char *qname, const char *ns_uri,
                          const char *local, const char *value) {
    char *v = ad_xstrdup(value ? value : "");
    if (!v)
        return -1;
    if (dav_props_add(all, qname, ns_uri, local, v) != 0) {
        free(v);
        return -1;
    }
    return 0;
}

static int nc_comment_add_prop(dav_prop_list_t *all, const char *qname, const char *local,
                               const char *value) {
    return nc_add_prop_ns(all, qname, DAV_NS_OWNCLOUD, local, value);
}

int dav_nextcloud_comment_put_response(dav_prop_list_t *all, const dav_nc_comment_t *c,
                                       const char *object_id, const char *user,
                                       int64_t read_marker) {
    char num[64];
    char dt1[64], dt2[64];
    if (!all || !c)
        return -1;
    snprintf(num, sizeof(num), "%ld", c->id);
    nc_comment_fmt_datetime(c->creation, dt1, sizeof(dt1));
    nc_comment_fmt_datetime(c->creation, dt2, sizeof(dt2));
    const char *unread = read_marker == 0 ? "true" : (c->creation > read_marker ? "true" : "false");
    /* Server order (CommentNode property names). Adds accumulate:
     * on failure the caller discards the list, so there is no need
     * to stop at the first failed property. */
    int ok = 1;
    ok &= nc_comment_add_prop(all, "oc:id", "id", num) == 0;
    ok &= nc_comment_add_prop(all, "oc:parentId", "parentId", "0") == 0;
    ok &= nc_comment_add_prop(all, "oc:topmostParentId", "topmostParentId", "0") == 0;
    ok &= nc_comment_add_prop(all, "oc:childrenCount", "childrenCount", "0") == 0;
    ok &= nc_comment_add_prop(all, "oc:verb", "verb", c->verb ? c->verb : "") == 0;
    ok &= nc_comment_add_prop(all, "oc:actorType", "actorType",
                              c->actor_type ? c->actor_type : "") == 0;
    ok &= nc_comment_add_prop(all, "oc:actorId", "actorId", c->actor_id ? c->actor_id : "") == 0;
    ok &= nc_comment_add_prop(all, "oc:creationDateTime", "creationDateTime", dt1) == 0;
    ok &= nc_comment_add_prop(all, "oc:latestChildDateTime", "latestChildDateTime", dt2) == 0;
    ok &= nc_comment_add_prop(all, "oc:objectType", "objectType", "files") == 0;
    ok &= nc_comment_add_prop(all, "oc:objectId", "objectId", object_id ? object_id : "") == 0;
    ok &= nc_comment_add_prop(all, "oc:message", "message", c->message ? c->message : "") == 0;
    ok &= nc_comment_add_prop(all, "oc:actorDisplayName", "actorDisplayName",
                              c->actor_id ? c->actor_id : "") == 0;
    if (user && user[0])
        ok &= nc_comment_add_prop(all, "oc:isUnread", "isUnread", unread) == 0;
    ok &= nc_comment_add_prop(all, "oc:mentions", "mentions", "") == 0;
    return ok ? 0 : -1;
}

int dav_nextcloud_comment_collection_put_response(dav_prop_list_t *all, const char *user,
                                                  int64_t read_marker) {
    if (!all)
        return -1;
    if (user && user[0] && read_marker > 0) {
        char dt[64];
        nc_comment_fmt_php(read_marker, dt, sizeof(dt));
        return nc_comment_add_prop(all, "oc:readMarker", "readMarker", dt);
    }
    return nc_comment_add_prop(all, "oc:readMarker", "readMarker", "");
}

int dav_nextcloud_comment_write_response(ad_xmlw_t *w, const char *mount, const char *object_id,
                                         const dav_nc_comment_t *c, const char *user,
                                         int64_t read_marker, const ad_xml_node_t *wanted,
                                         bool propname_only) {
    if (!w || !c)
        return -1;
    dav_prop_list_t all;
    dav_props_init(&all);
    int ok = dav_nextcloud_comment_put_response(&all, c, object_id, user, read_marker) == 0;
    dav_meta_t meta;
    dav_meta_init(&meta);
    char idbuf[32];
    snprintf(idbuf, sizeof(idbuf), "/%ld", c->id);
    meta.path = ok ? ad_xstrdup(idbuf) : NULL;
    meta.kind = DAV_RES_FILE;
    int rc = meta.path ? dav_write_prop_response(w, mount, &meta, &all, wanted, propname_only) : -1;
    dav_meta_free(&meta);
    dav_props_free(&all);
    return rc;
}

static const ad_xml_node_t *nc_comment_prop_names_node(void);

int dav_nextcloud_comment_report_render(ad_buf_t *body, const char *mount, const char *object_id,
                                        const dav_nc_comment_t *list, size_t n, const char *user,
                                        int64_t read_marker) {
    if (!body || (n > 0 && !list))
        return -1;
    ad_xmlw_t w;
    ad_xmlw_init(&w, body);
    (void)ad_xmlw_raw(&w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    {
        const char *attrs[] = {"xmlns:D", "DAV:", NULL};
        (void)ad_xmlw_element_open(&w, "D:multistatus", attrs);
    }
    for (size_t i = 0; i < n; i++)
        (void)dav_nextcloud_comment_write_response(
            &w, mount, object_id, &list[i], user, read_marker, nc_comment_prop_names_node(), false);
    (void)davw_close(&w, "D:multistatus");
    return ad_xmlw_done(&w);
}

/* Build a static <D:prop> node restricted to the CommentNode
 * property names, parsed once. Used only for REPORT rendering. */
static const ad_xml_node_t *nc_comment_prop_names_node(void) {
    static ad_xml_tree_t tree;
    static bool built = false;
    static const ad_xml_node_t *propn = NULL;
    if (built)
        return propn;
    built = true;
    static const char xml[] = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\" "
                              "xmlns:oc=\"http://owncloud.org/ns\">"
                              "<D:prop>"
                              "<oc:id/><oc:parentId/><oc:topmostParentId/><oc:childrenCount/>"
                              "<oc:verb/><oc:actorType/><oc:actorId/><oc:creationDateTime/>"
                              "<oc:latestChildDateTime/><oc:objectType/><oc:objectId/>"
                              "<oc:message/><oc:actorDisplayName/><oc:isUnread/><oc:mentions/>"
                              "</D:prop></D:propfind>";
    ad_xml_tree_t t;
    memset(&t, 0, sizeof(t));
    if (ad_xml_parse(xml, sizeof(xml) - 1, NULL, &t, NULL) != 0) {
        ad_xml_free(&t);
        return NULL;
    }
    tree = t;
    propn = ad_xml_child(tree.root, "prop");
    return propn;
}

static void nc_comment_multistatus_open(ad_xmlw_t *w) {
    (void)ad_xmlw_raw(w, "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
    const char *attrs[] = {"xmlns:D", "DAV:", NULL};
    (void)ad_xmlw_element_open(w, "D:multistatus", attrs);
}

/* Close a comments multistatus; on writer failure (OOM) the reply
 * degrades to a bare 500 with an empty body. */
static void nc_comment_multistatus_close(ad_xmlw_t *w, dav_response_t *resp) {
    (void)davw_close(w, "D:multistatus");
    if (ad_xmlw_done(w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
}

/* Parse a PROPFIND-style request body. Returns 0 ok; sets *allprop,
 * *propname_only, *prop_node (tree-owned, valid until *tree freed). */
static int nc_comment_parse_propfind_body(const dav_request_t *req, const ad_xml_node_t **prop_node,
                                          bool *allprop, bool *propname_only, ad_xml_tree_t *tree) {
    memset(tree, 0, sizeof(*tree));
    *prop_node = NULL;
    *allprop = true;
    *propname_only = false;
    if (!req->has_body || req->body_len == 0)
        return 0;
    if (ad_xml_parse(req->body, req->body_len, NULL, tree, NULL) != 0)
        return 400;
    const ad_xml_node_t *root = tree->root;
    if (!root || strcmp(root->local, "propfind") != 0)
        return 400;
    const ad_xml_node_t *pn = ad_xml_child(root, "prop");
    const ad_xml_node_t *ap = ad_xml_child(root, "allprop");
    const ad_xml_node_t *pname = ad_xml_child(root, "propname");
    if (pn) {
        *allprop = false;
        *prop_node = pn;
    } else if (pname) {
        *allprop = false;
        *propname_only = true;
    } else if (ap) {
        *allprop = true;
    }
    return 0;
}

static dav_err_t nc_comment_handle_propfind_collection(dav_store_t *store,
                                                       const dav_nextcloud_options_t *options,
                                                       const dav_request_t *req,
                                                       nc_route_info_t *ri, dav_response_t *resp,
                                                       const char *user) {
    ad_xml_tree_t tree;
    const ad_xml_node_t *prop_node = NULL;
    bool allprop = true, propname_only = false;
    int pr = nc_comment_parse_propfind_body(req, &prop_node, &allprop, &propname_only, &tree);
    if (pr != 0) {
        ad_xml_free(&tree);
        resp->status = 400;
        return DAV_OK;
    }
    const char *dh = dav_request_header(req, "Depth");
    int depth = 1;
    if (dh) {
        if (strcmp(dh, "0") == 0)
            depth = 0;
        else if (strcmp(dh, "1") == 0)
            depth = 1;
        else if (strcasecmp(dh, "infinity") == 0) {
            ad_xml_free(&tree);
            resp->status = 403;
            return DAV_OK;
        } else {
            ad_xml_free(&tree);
            resp->status = 400;
            return DAV_OK;
        }
    }
    dav_nc_comment_t *list = NULL;
    size_t n = 0;
    if (depth == 1 &&
        dav_nextcloud_comment_list(store, ri->comment_type, ri->comment_object, &list, &n) != 0) {
        ad_xml_free(&tree);
        resp->status = 500;
        return DAV_OK;
    }
    int64_t marker =
        dav_nextcloud_comment_read_marker(store, ri->comment_type, ri->comment_object, user);
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    resp->status = 207;
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    nc_comment_multistatus_open(&w);
    {
        /* collection response: <mount>/ */
        dav_prop_list_t all;
        dav_props_init(&all);
        dav_meta_t meta;
        dav_meta_init(&meta);
        meta.path = ad_xstrdup("/");
        meta.kind = DAV_RES_COLLECTION;
        dav_nextcloud_comment_collection_put_response(&all, user, marker);
        (void)dav_write_prop_response(&w, ri->mount, &meta, &all, (allprop ? NULL : prop_node),
                                      propname_only && !allprop);
        dav_meta_free(&meta);
        dav_props_free(&all);
    }
    if (depth == 1) {
        for (size_t i = 0; i < n; i++)
            (void)dav_nextcloud_comment_write_response(&w, ri->mount, ri->comment_object, &list[i],
                                                       user, marker, (allprop ? NULL : prop_node),
                                                       propname_only && !allprop);
    }
    dav_nextcloud_comment_list_free(list, n);
    ad_xml_free(&tree);
    nc_comment_multistatus_close(&w, resp);
    (void)options;
    return DAV_OK;
}

static dav_err_t nc_comment_handle_propfind_comment(dav_store_t *store, const dav_request_t *req,
                                                    nc_route_info_t *ri, dav_response_t *resp,
                                                    const char *user, long cid) {
    ad_xml_tree_t tree;
    const ad_xml_node_t *prop_node = NULL;
    bool allprop = true, propname_only = false;
    int pr = nc_comment_parse_propfind_body(req, &prop_node, &allprop, &propname_only, &tree);
    if (pr != 0) {
        ad_xml_free(&tree);
        resp->status = 400;
        return DAV_OK;
    }
    dav_nc_comment_t c;
    int rr = dav_nextcloud_comment_resolve(store, ri->comment_type, ri->comment_object, cid, &c);
    if (rr < 0) {
        ad_xml_free(&tree);
        resp->status = 500;
        return DAV_OK;
    }
    if (rr > 0) {
        ad_xml_free(&tree);
        dav_err_resp(resp, 404, NULL);
        return DAV_OK;
    }
    int64_t marker =
        dav_nextcloud_comment_read_marker(store, ri->comment_type, ri->comment_object, user);
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    resp->status = 207;
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    nc_comment_multistatus_open(&w);
    (void)dav_nextcloud_comment_write_response(&w, ri->mount, ri->comment_object, &c, user, marker,
                                               (allprop ? NULL : prop_node),
                                               propname_only && !allprop);
    dav_nextcloud_comment_free(&c);
    ad_xml_free(&tree);
    nc_comment_multistatus_close(&w, resp);
    return DAV_OK;
}

/* Emit one <D:response>/<D:propstat> for a PROPPATCH result. Write
 * failures are not reported (best-effort, as in the bulk renderer);
 * the multistatus tail checks ad_xmlw_done() once. */
static void nc_comment_write_proppatch_response(ad_xmlw_t *w, const char *href, const char *qname,
                                                const char *ns_uri, const char *local, int status) {
    char stbuf[64];
    snprintf(stbuf, sizeof(stbuf), "HTTP/1.1 %d %s", status, dav_reason_for_status(status));
    (void)davw_open(w, "D:response");
    (void)davw_text_elem(w, "D:href", href);
    (void)davw_open(w, "D:propstat");
    if (ns_uri && ns_uri[0] && strcmp(ns_uri, DAV_NS) != 0) {
        char ename[1200];
        snprintf(ename, sizeof(ename), "P0:%s", local);
        const char *attrs[] = {"xmlns:P0", ns_uri, NULL};
        (void)ad_xmlw_element_open(w, "D:prop", attrs);
        (void)davw_empty(w, ename);
    } else {
        (void)davw_open(w, "D:prop");
        (void)davw_empty(w, qname);
    }
    (void)davw_close(w, "D:prop");
    (void)davw_text_elem(w, "D:status", stbuf);
    (void)davw_close(w, "D:propstat");
    (void)davw_close(w, "D:response");
}

/* Parse a PROPPATCH body into *root (tree-owned). Returns 0 ok,
 * 400 when the body is absent, malformed, or not a propertyupdate. */
static int nc_comment_parse_propertyupdate(const dav_request_t *req, ad_xml_tree_t *tree,
                                           const ad_xml_node_t **root) {
    memset(tree, 0, sizeof(*tree));
    *root = NULL;
    if (!req->has_body || req->body_len == 0 ||
        ad_xml_parse(req->body, req->body_len, NULL, tree, NULL) != 0)
        return 400;
    if (!tree->root || strcmp(tree->root->local, "propertyupdate") != 0)
        return 400;
    *root = tree->root;
    return 0;
}

static dav_err_t nc_comment_handle_proppatch_collection(dav_store_t *store,
                                                        const dav_request_t *req,
                                                        nc_route_info_t *ri, dav_response_t *resp,
                                                        const char *user) {
    ad_xml_tree_t tree;
    const ad_xml_node_t *root = NULL;
    if (nc_comment_parse_propertyupdate(req, &tree, &root) != 0) {
        ad_xml_free(&tree);
        resp->status = 400;
        return DAV_OK;
    }
    char *href = dav_href_for(ri->mount, "/", true);
    bool href_owned = href != NULL;
    if (!href)
        href = (char *)ri->mount; /* OOM fallback: bare mount href */
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    resp->status = 207;
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    nc_comment_multistatus_open(&w);
    for (const ad_xml_node_t *op = root->first_child; op; op = op->next_sibling) {
        bool is_set = strcmp(op->local, "set") == 0;
        if (!is_set && strcmp(op->local, "remove") != 0)
            continue;
        const ad_xml_node_t *pn = ad_xml_child(op, "prop");
        if (!pn)
            continue;
        for (const ad_xml_node_t *pr = pn->first_child; pr; pr = pr->next_sibling) {
            int status = 403;
            char *qname = pr->qname;
            if (is_set && strcmp(pr->local, "readMarker") == 0 &&
                strcmp(pr->ns_uri, DAV_NS_OWNCLOUD) == 0) {
                int64_t epoch = 0;
                if (nc_comment_parse_datetime(pr->text ? pr->text : "", &epoch) == 0) {
                    status = dav_nextcloud_comment_write_marker(
                                 store, ri->comment_type, ri->comment_object, user, epoch) == 0
                                 ? 200
                                 : 500;
                } else {
                    status = 400;
                }
                (void)nc_comment_write_proppatch_response(&w, href, qname, pr->ns_uri, pr->local,
                                                          status);
            } else if (!is_set && strcmp(pr->local, "readMarker") == 0 &&
                       strcmp(pr->ns_uri, DAV_NS_OWNCLOUD) == 0) {
                int rc = dav_nextcloud_comment_write_marker(store, ri->comment_type,
                                                            ri->comment_object, user, 0);
                (void)nc_comment_write_proppatch_response(&w, href, qname, pr->ns_uri, pr->local,
                                                          rc == 0 ? 200 : 500);
            } else {
                (void)nc_comment_write_proppatch_response(&w, href, qname, pr->ns_uri, pr->local,
                                                          403);
            }
        }
    }
    if (href_owned)
        free(href);
    ad_xml_free(&tree);
    nc_comment_multistatus_close(&w, resp);
    return DAV_OK;
}

static dav_err_t nc_comment_handle_proppatch_comment(dav_store_t *store, const dav_request_t *req,
                                                     nc_route_info_t *ri, dav_response_t *resp,
                                                     const char *user, long cid) {
    ad_xml_tree_t tree;
    const ad_xml_node_t *root = NULL;
    if (nc_comment_parse_propertyupdate(req, &tree, &root) != 0) {
        ad_xml_free(&tree);
        resp->status = 400;
        return DAV_OK;
    }
    dav_nc_comment_t c;
    int rr = dav_nextcloud_comment_resolve(store, ri->comment_type, ri->comment_object, cid, &c);
    if (rr < 0) {
        ad_xml_free(&tree);
        resp->status = 500;
        return DAV_OK;
    }
    if (rr > 0) {
        ad_xml_free(&tree);
        dav_err_resp(resp, 404, NULL);
        return DAV_OK;
    }
    char idbuf[32];
    snprintf(idbuf, sizeof(idbuf), "/%ld", cid);
    char *href = dav_href_for(ri->mount, idbuf, false);
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    resp->status = 207;
    ad_xmlw_t w;
    ad_xmlw_init(&w, &resp->body);
    nc_comment_multistatus_open(&w);
    bool author = c.actor_type && strcmp(c.actor_type, "users") == 0 && user && user[0] &&
                  c.actor_id && strcmp(c.actor_id, user) == 0;
    for (const ad_xml_node_t *op = root->first_child; op; op = op->next_sibling) {
        bool is_set = strcmp(op->local, "set") == 0;
        if (!is_set && strcmp(op->local, "remove") != 0)
            continue;
        const ad_xml_node_t *pn = ad_xml_child(op, "prop");
        if (!pn)
            continue;
        for (const ad_xml_node_t *pr = pn->first_child; pr; pr = pr->next_sibling) {
            int status;
            if (is_set && strcmp(pr->local, "message") == 0 &&
                strcmp(pr->ns_uri, DAV_NS_OWNCLOUD) == 0) {
                const char *msg = pr->text ? pr->text : "";
                if (!author) {
                    status = 403;
                } else if (strlen(msg) > NC_COMMENT_MAX_MESSAGE) {
                    status = 400;
                } else {
                    dav_nc_comment_t upd = c;
                    upd.message = (char *)msg;
                    int rc = dav_nextcloud_comment_store_update(store, ri->comment_type,
                                                                ri->comment_object, &upd);
                    status = rc == 0 ? 200 : 500;
                }
            } else {
                status = 403;
            }
            (void)nc_comment_write_proppatch_response(&w, href ? href : "", pr->qname, pr->ns_uri,
                                                      pr->local, status);
        }
    }
    free(href);
    dav_nextcloud_comment_free(&c);
    ad_xml_free(&tree);
    nc_comment_multistatus_close(&w, resp);
    return DAV_OK;
}

static const char *nc_comment_actor(const dav_nextcloud_options_t *options,
                                    const dav_request_t *req) {
    if (req && req->principal && req->principal[0])
        return req->principal;
    if (options && options->user && options->user[0])
        return options->user;
    return NULL;
}

static dav_err_t nc_comment_handle_post(dav_store_t *store, const dav_request_t *req,
                                        nc_route_info_t *ri, dav_response_t *resp,
                                        const char *user) {
    const char *ct = dav_request_header(req, "Content-Type");
    bool json_ct = false;
    if (ct) {
        while (*ct == ' ' || *ct == '\t')
            ct++;
        json_ct = strncasecmp(ct, "application/json", 16) == 0 &&
                  (ct[16] == '\0' || ct[16] == ';' || ct[16] == ' ' || ct[16] == '\t');
    }
    if (!json_ct) {
        resp->status = 415;
        return DAV_OK;
    }
    if (req->body_fd >= 0 || !req->has_body || !req->body) {
        resp->status = 400;
        return DAV_OK;
    }
    dav_nc_comment_t c;
    memset(&c, 0, sizeof(c));
    if (dav_nextcloud_comment_json_parse(req->body, req->body_len, &c) != 0) {
        resp->status = 400;
        return DAV_OK;
    }
    if (!c.actor_type || strcmp(c.actor_type, "users") != 0 || !user || !user[0] || !c.message ||
        c.message[0] == '\0') {
        dav_nextcloud_comment_free(&c);
        resp->status = 400;
        return DAV_OK;
    }
    if (!c.verb || c.verb[0] == '\0') {
        free(c.verb);
        c.verb = ad_xstrdup("comment");
        if (!c.verb) {
            dav_nextcloud_comment_free(&c);
            resp->status = 500;
            return DAV_OK;
        }
    }
    if (strlen(c.message) > NC_COMMENT_MAX_MESSAGE) {
        dav_nextcloud_comment_free(&c);
        resp->status = 400;
        return DAV_OK;
    }
    free(c.actor_id);
    c.actor_id = ad_xstrdup(user);
    c.creation = (int64_t)time(NULL);
    if (!c.actor_id) {
        dav_nextcloud_comment_free(&c);
        resp->status = 500;
        return DAV_OK;
    }
    if (dav_nextcloud_comment_store_add(store, ri->comment_type, ri->comment_object, &c) != 0) {
        dav_nextcloud_comment_free(&c);
        resp->status = 500;
        return DAV_OK;
    }
    /* ri->mount is DAV_MAX_PATH-bounded and c.id is a short decimal,
     * so the join always fits loc */
    char loc[DAV_MAX_PATH + 64];
    (void)snprintf(loc, sizeof(loc), "%s/%ld", ri->mount, c.id);
    dav_response_set_header(resp, "Content-Location", loc);
    (void)dav_nextcloud_comment_write_marker(store, ri->comment_type, ri->comment_object, user,
                                             (int64_t)time(NULL));
    resp->status = 201;
    return DAV_OK;
}

static dav_err_t nc_comment_handle_report(dav_store_t *store, const dav_request_t *req,
                                          nc_route_info_t *ri, dav_response_t *resp,
                                          const char *user) {
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    if (!req->has_body || req->body_len == 0 ||
        ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL) != 0) {
        resp->status = 400;
        return DAV_OK;
    }
    const ad_xml_node_t *root = tree.root;
    bool is_filter_comments = root && strcmp(root->local, "filter-comments") == 0 &&
                              strcmp(root->ns_uri, DAV_NS_OWNCLOUD) == 0;
    if (!is_filter_comments) {
        ad_xml_free(&tree);
        resp->status = 501;
        return DAV_OK;
    }
    long limit = 0;
    long offset = 0;
    int64_t datetime = 0;
    bool have_datetime = false;
    for (const ad_xml_node_t *ch = root->first_child; ch; ch = ch->next_sibling) {
        if (strcmp(ch->ns_uri, DAV_NS_OWNCLOUD) != 0)
            continue;
        const char *text = ch->text ? ch->text : "";
        if (strcmp(ch->local, "limit") == 0) {
            if (text[0])
                limit = nc_parse_long_clamped(text, 1, 100);
        } else if (strcmp(ch->local, "offset") == 0) {
            if (text[0])
                offset = nc_parse_long_clamped(text, 0, 1000000000L);
        } else if (strcmp(ch->local, "datetime") == 0) {
            if (text[0]) {
                int64_t v;
                if (nc_comment_parse_datetime(text, &v) == 0) {
                    datetime = v;
                    have_datetime = true;
                }
            }
        }
    }
    ad_xml_free(&tree);
    dav_nc_comment_t *list = NULL;
    size_t n = 0;
    if (dav_nextcloud_comment_list(store, ri->comment_type, ri->comment_object, &list, &n) != 0) {
        resp->status = 500;
        return DAV_OK;
    }
    /* Newest first (creation DESC; ties by id DESC to stay stable
     * within one second), datetime strictly-newer filter, then
     * offset/limit slicing. */
    size_t nwalk = 0;
    dav_nc_comment_t *ordered = malloc((n ? n : 1) * sizeof(*ordered));
    if (!ordered) {
        dav_nextcloud_comment_list_free(list, n);
        resp->status = 500;
        return DAV_OK;
    }
    for (size_t i = n; i-- > 0;) {
        if (have_datetime && !(list[i].creation > datetime))
            continue;
        ordered[nwalk++] = list[i];
        memset(&list[i], 0, sizeof(list[i]));
    }
    dav_nextcloud_comment_list_free(list, n);
    size_t start = offset >= 0 && (size_t)offset < nwalk ? (size_t)offset : nwalk;
    size_t end = start <= nwalk && (size_t)limit <= nwalk - start ? start + (size_t)limit : nwalk;
    int64_t marker =
        dav_nextcloud_comment_read_marker(store, ri->comment_type, ri->comment_object, user);
    dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
    resp->status = 207;
    /* best-effort render (bulk precedent): a writer OOM truncates
     * the reply rather than failing the whole REPORT */
    (void)dav_nextcloud_comment_report_render(&resp->body, ri->mount, ri->comment_object,
                                              end > start ? ordered + start : ordered, end - start,
                                              user, marker);
    dav_nextcloud_comment_list_free(ordered, nwalk);
    return DAV_OK;
}

static dav_err_t nc_comment_handle_delete(dav_store_t *store, nc_route_info_t *ri,
                                          dav_response_t *resp, const char *user, long cid) {
    dav_nc_comment_t c;
    int rr = dav_nextcloud_comment_resolve(store, ri->comment_type, ri->comment_object, cid, &c);
    if (rr < 0) {
        resp->status = 500;
        return DAV_OK;
    }
    if (rr > 0) {
        dav_err_resp(resp, 404, NULL);
        return DAV_OK;
    }
    bool author = c.actor_type && strcmp(c.actor_type, "users") == 0 && user && user[0] &&
                  c.actor_id && strcmp(c.actor_id, user) == 0;
    dav_nextcloud_comment_free(&c);
    if (!author) {
        resp->status = 403;
        return DAV_OK;
    }
    int rc = dav_nextcloud_comment_store_delete(store, ri->comment_type, ri->comment_object, cid);
    resp->status = rc == 0 ? 204 : 500;
    return DAV_OK;
}

static dav_err_t nc_handle_comments(dav_store_t *store, const dav_nextcloud_options_t *options,
                                    const dav_request_t *req, nc_route_info_t *ri,
                                    dav_response_t *resp) {
    const char *method = req->method ? req->method : "";
    const char *user = nc_comment_actor(options, req);
    long cid = 0;
    bool have_id = false;
    if (ri->comment_rest[0] == '/') {
        const char *seg = ri->comment_rest + 1;
        if (seg[0] && !strchr(seg, '/')) {
            char *endp = NULL;
            long v = strtol(seg, &endp, 10);
            if (endp && *endp == '\0' && v > 0) {
                cid = v;
                have_id = true;
            }
        }
    }
    if (have_id) {
        if (strcmp(method, "DELETE") == 0) {
            /* Stock records no activity for comment deletion
             * (the comments activity listener answers adds
             * only), so a delete stays silent here. */
            return nc_comment_handle_delete(store, ri, resp, user, cid);
        }
        if (strcmp(method, "PROPFIND") == 0)
            return nc_comment_handle_propfind_comment(store, req, ri, resp, user, cid);
        if (strcmp(method, "PROPPATCH") == 0)
            return nc_comment_handle_proppatch_comment(store, req, ri, resp, user, cid);
        resp->status = 405;
        dav_response_set_header(resp, "Allow", "PROPFIND, PROPPATCH, DELETE");
        return DAV_OK;
    }
    if (strcmp(method, "POST") == 0) {
        dav_err_t rc = nc_comment_handle_post(store, req, ri, resp, user);
        if (resp->status == 201 && strcmp(ri->comment_type, "files") == 0)
            nc_activity_note_comment(store, options, req, ri->comment_object);
        return rc;
    }
    if (strcmp(method, "REPORT") == 0)
        return nc_comment_handle_report(store, req, ri, resp, user);
    if (strcmp(method, "PROPFIND") == 0)
        return nc_comment_handle_propfind_collection(store, options, req, ri, resp, user);
    if (strcmp(method, "PROPPATCH") == 0)
        return nc_comment_handle_proppatch_collection(store, req, ri, resp, user);
    resp->status = 405;
    dav_response_set_header(resp, "Allow", "POST, REPORT, PROPFIND, PROPPATCH");
    return DAV_OK;
}

/* ------------------------------------------------------------------ */
/* client discovery (DESIGN Sec. 10)                                  */
/* ------------------------------------------------------------------ */

/* Product name for the discovery documents (options productname,
 * else "alldav"). */
static const char *nc_productname(const dav_nextcloud_options_t *opt) {
    return opt && opt->productname && opt->productname[0] ? opt->productname : "alldav";
}

/* Append one JSON string field ("key":value) with a comma when
 * first is false; value is a raw JSON token (already quoted or a
 * literal). Best-effort appends, like the bulk render. */
static void nc_json_field(ad_buf_t *b, const char *key, const char *raw_value, bool first) {
    if (!first)
        (void)ad_buf_append_str(b, ",");
    (void)ad_buf_append_str(b, "\"");
    (void)nc_json_escape(b, key);
    (void)ad_buf_append_str(b, "\":");
    (void)ad_buf_append_str(b, raw_value);
}

/* Append one JSON string field with a quoted, escaped value. */
static void nc_json_str_field(ad_buf_t *b, const char *key, const char *value, bool first) {
    if (!first)
        (void)ad_buf_append_str(b, ",");
    (void)ad_buf_append_str(b, "\"");
    (void)nc_json_escape(b, key);
    (void)ad_buf_append_str(b, "\":\"");
    (void)nc_json_escape(b, value);
    (void)ad_buf_append_str(b, "\"");
}

/* Append a raw JSON value under key as a nested object built by
 * the caller between the returned prefix and a closing call:
 * renders {"key":{ ... }}; the caller appends fields and then
 * "}". */
static void nc_json_obj_open(ad_buf_t *b, const char *key, bool first) {
    if (!first)
        (void)ad_buf_append_str(b, ",");
    (void)ad_buf_append_str(b, "\"");
    (void)nc_json_escape(b, key);
    (void)ad_buf_append_str(b, "\":{");
}

/* GET /status.php body (server status.php field order). */
static void nc_discovery_status_body(ad_buf_t *b, const dav_nextcloud_options_t *opt) {
    (void)ad_buf_append_str(b, "{\"installed\":true,\"maintenance\":false,"
                               "\"needsDbUpgrade\":false,\"version\":\"" DAV_NC_PROTOCOL_VERSION
                               "\",\"versionstring\":\"" DAV_NC_PROTOCOL_VERSION
                               "\",\"edition\":\"\",\"productname\":\"");
    (void)nc_json_escape(b, nc_productname(opt));
    (void)ad_buf_append_str(b, "\",\"extendedSupport\":false}");
}

/* GET /ocs/v{1,2}.php/cloud/capabilities body (JSON). Only the
 * blocks the clients need to connect and sync are answered:
 * version, core.status (the status.php document) and the dav
 * capability block. Everything else is absent, so clients pick
 * their documented fallbacks instead of probing endpoints that
 * do not answer here. */
/* Public-link grant dir (NULL when unconfigured); defined with
 * the public-links handlers below. */
static const char *nc_public_dir(const dav_nextcloud_options_t *options);

static void nc_discovery_caps_body(ad_buf_t *b, const dav_nextcloud_options_t *opt, int ok_code) {
    char num[32];
    (void)ad_buf_append_str(b, "{\"ocs\":{\"meta\":{\"status\":\"ok\",\"statuscode\":");
    snprintf(num, sizeof(num), "%d", ok_code);
    (void)ad_buf_append_str(b, num);
    (void)ad_buf_append_str(b, ",\"message\":\"OK\"},\"data\":{");
    nc_json_obj_open(b, "version", true);
    snprintf(num, sizeof(num), "%d", DAV_NC_PROTOCOL_MAJOR);
    nc_json_field(b, "major", num, true);
    snprintf(num, sizeof(num), "%d", DAV_NC_PROTOCOL_MINOR);
    nc_json_field(b, "minor", num, false);
    snprintf(num, sizeof(num), "%d", DAV_NC_PROTOCOL_MICRO);
    nc_json_field(b, "micro", num, false);
    nc_json_str_field(b, "string", DAV_NC_PROTOCOL_VERSION, false);
    nc_json_str_field(b, "edition", nc_productname(opt), false);
    nc_json_field(b, "extendedSupport", "false", false);
    (void)ad_buf_append_str(b, "}");
    nc_json_obj_open(b, "capabilities", false);
    nc_json_obj_open(b, "core", true);
    (void)ad_buf_append_str(b, "\"webdav-root\":\"remote.php/webdav\",\"status\":{");
    /* core.status carries the status.php fields (minus the CORS
     * chrome); rebuilt inline so the two documents cannot drift. */
    (void)ad_buf_append_str(b, "\"installed\":true,\"maintenance\":false,"
                               "\"needsDbUpgrade\":false,\"version\":\"" DAV_NC_PROTOCOL_VERSION
                               "\",\"versionstring\":\"" DAV_NC_PROTOCOL_VERSION
                               "\",\"edition\":\"\",\"productname\":\"");
    (void)nc_json_escape(b, nc_productname(opt));
    (void)ad_buf_append_str(b, "\",\"extendedSupport\":false}");
    (void)ad_buf_append_str(b, "}"); /* core */
    /* activity API v2 is implemented (per-user on-disk stream);
     * the iOS Details sheet composes its Activity tab only when
     * this block is present, and NextcloudKit decodes apiv2 as a
     * string array. Absent when activity journaling is off. */
    if (!(opt && opt->activity_disabled)) {
        nc_json_obj_open(b, "activity", false);
        (void)ad_buf_append_str(b, "\"apiv2\":[\"filters\",\"previews\",\"rich-strings\"]}");
    }
    nc_json_obj_open(b, "files", false);
    nc_json_field(b, "versioning", "true", true);
    /* comments API is implemented (Tier 2 comments store), and
     * the iOS Details sheet gates its presentation on it (and on
     * files_sharing.api_enabled below): with neither advertised
     * the Details tap silently falls through. Both claims are
     * backed by the handlers below. */
    nc_json_field(b, "comments", "true", false);
    (void)ad_buf_append_str(b, "}");
    if (nc_public_dir(opt)) {
        nc_json_obj_open(b, "files_sharing", false);
        nc_json_field(b, "api_enabled", "true", true);
        nc_json_obj_open(b, "public", false);
        nc_json_field(b, "enabled", "true", true);
        /* password is an object (enforced/askForOptionalPassword),
         * never a bare bool: strict clients (NextcloudKit)
         * decode it into a Password struct and reject the whole
         * capabilities document on a type mismatch. */
        nc_json_field(b, "password", "{\"enforced\":false,\"askForOptionalPassword\":false}",
                      false);
        nc_json_field(b, "supports_upload_only", "false", false);
        (void)ad_buf_append_str(b, "}}");
    }
    nc_json_obj_open(b, "dav", false);
    nc_json_field(b, "chunking", "\"1.0\"", true);
    nc_json_field(b, "bulkupload", "\"1.0\"", false);
    nc_json_field(b, "public_shares_chunking", "true", false);
    nc_json_field(b, "search_supports_creation_time", "true", false);
    nc_json_field(b, "search_supports_upload_time", "true", false);
    (void)ad_buf_append_str(b, "}");  /* dav */
    (void)ad_buf_append_str(b, "}}"); /* capabilities, data */
    (void)ad_buf_append_str(b, "}}"); /* ocs */
}

/* Escape a string for XML element text into b. */
static void nc_xml_text_append(ad_buf_t *b, const char *s) {
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        const char *rep = NULL;
        switch (*p) {
        case '&':
            rep = "&amp;";
            break;
        case '<':
            rep = "&lt;";
            break;
        case '>':
            rep = "&gt;";
            break;
        default:
            break;
        }
        if (rep)
            (void)ad_buf_append_str(b, rep);
        else
            (void)ad_buf_append(b, p, 1);
    }
}

/* Append one XML element <tag>text</tag> (no namespace prefix). */
static void nc_xml_elem(ad_buf_t *b, const char *tag, const char *text) {
    (void)ad_buf_append_str(b, "<");
    (void)ad_buf_append_str(b, tag);
    (void)ad_buf_append_str(b, ">");
    nc_xml_text_append(b, text);
    (void)ad_buf_append_str(b, "</");
    (void)ad_buf_append_str(b, tag);
    (void)ad_buf_append_str(b, ">");
}

/* Append one XML element <tag>number</tag>. */
static void nc_xml_num(ad_buf_t *b, const char *tag, long value) {
    char num[32];
    snprintf(num, sizeof(num), "%ld", value);
    nc_xml_elem(b, tag, num);
}

/* XML form of the capabilities document (the OCS default when the
 * client does not ask for JSON). Same key set as the JSON form;
 * booleans render "true"/"false". */
static void nc_discovery_caps_xml(ad_buf_t *b, const dav_nextcloud_options_t *opt, int ok_code) {
    (void)ad_buf_append_str(b, "<?xml version=\"1.0\"?><ocs><meta><status>ok</status>");
    nc_xml_num(b, "statuscode", ok_code);
    (void)ad_buf_append_str(b, "<message>OK</message>"
                               "<totalitems></totalitems><itemsperpage></itemsperpage></meta>"
                               "<data><version>");
    nc_xml_num(b, "major", DAV_NC_PROTOCOL_MAJOR);
    nc_xml_num(b, "minor", DAV_NC_PROTOCOL_MINOR);
    nc_xml_num(b, "micro", DAV_NC_PROTOCOL_MICRO);
    nc_xml_elem(b, "string", DAV_NC_PROTOCOL_VERSION);
    nc_xml_elem(b, "edition", nc_productname(opt));
    nc_xml_elem(b, "extendedSupport", "false");
    (void)ad_buf_append_str(b, "</version><capabilities><core>");
    nc_xml_elem(b, "webdav-root", "remote.php/webdav");
    (void)ad_buf_append_str(b, "<status>");
    nc_xml_elem(b, "installed", "true");
    nc_xml_elem(b, "maintenance", "false");
    nc_xml_elem(b, "needsDbUpgrade", "false");
    nc_xml_elem(b, "version", DAV_NC_PROTOCOL_VERSION);
    nc_xml_elem(b, "versionstring", DAV_NC_PROTOCOL_VERSION);
    nc_xml_elem(b, "edition", "");
    nc_xml_elem(b, "productname", nc_productname(opt));
    nc_xml_elem(b, "extendedSupport", "false");
    (void)ad_buf_append_str(b, "</status></core>");
    if (!(opt && opt->activity_disabled)) {
        (void)ad_buf_append_str(b, "<activity><apiv2>");
        nc_xml_elem(b, "element", "filters");
        nc_xml_elem(b, "element", "previews");
        nc_xml_elem(b, "element", "rich-strings");
        (void)ad_buf_append_str(b, "</apiv2></activity>");
    }
    (void)ad_buf_append_str(b, "<files>");
    nc_xml_elem(b, "versioning", "true");
    nc_xml_elem(b, "comments", "true");
    (void)ad_buf_append_str(b, "</files>");
    if (nc_public_dir(opt)) {
        (void)ad_buf_append_str(b, "<files_sharing>");
        nc_xml_elem(b, "api_enabled", "true");
        (void)ad_buf_append_str(b, "<public>");
        nc_xml_elem(b, "enabled", "true");
        (void)ad_buf_append_str(
            b, "<password><enforced>false</enforced>"
               "<askForOptionalPassword>false</askForOptionalPassword></password>");
        nc_xml_elem(b, "supports_upload_only", "false");
        (void)ad_buf_append_str(b, "</public></files_sharing>");
    }
    (void)ad_buf_append_str(b, "<dav>");
    nc_xml_elem(b, "chunking", "1.0");
    nc_xml_elem(b, "bulkupload", "1.0");
    nc_xml_elem(b, "public_shares_chunking", "true");
    nc_xml_elem(b, "search_supports_creation_time", "true");
    nc_xml_elem(b, "search_supports_upload_time", "true");
    (void)ad_buf_append_str(b, "</dav></capabilities></data></ocs>");
}

/* Scheme+host(+port) extraction from the request Host header for
 * the redirect Location. h2o stamps X-Forwarded-Proto when a TLS
 * terminator fronts the listener; the standalone adapter never
 * does. Returns false when no usable host is present. */
static bool nc_discovery_host(const dav_request_t *req, char *out, size_t outcap) {
    const char *host = dav_request_header(req, "Host");
    if (!host || !host[0] || strpbrk(host, "/?#@ \t\r\n") != NULL)
        return false;
    const char *proto = dav_request_header(req, "X-Forwarded-Proto");
    const char *scheme = proto && strcasecmp(proto, "https") == 0 ? "https" : "http";
    snprintf(out, outcap, "%s://%s", scheme, host);
    return true;
}

/* Format selection for the OCS capabilities document: JSON when
 * the client asks for it via Accept (the desktop client's
 * JsonApiJob shape: Accept + ?format=json, where the adapter has
 * already stripped the query from req->path), XML otherwise (the
 * OCS default). */
static bool nc_request_wants_json(const dav_request_t *req) {
    const char *accept = dav_request_header(req, "Accept");
    if (!accept)
        return false;
    /* case-insensitive substring scan: strcasestr is not declared
     * under the strict feature macros on every libc */
    static const char needle[] = "application/json";
    size_t nl = sizeof(needle) - 1;
    for (const char *p = accept; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] && tolower((unsigned char)p[i]) == (unsigned char)needle[i])
            i++;
        if (i == nl)
            return true;
    }
    return false;
}

/* Handle one discovery route. All three are GET/HEAD documents;
 * other methods answer 405 (the real server answers its own
 * errors for POSTs here, but no client POSTs to discovery). */
static dav_err_t nc_handle_discovery(const dav_request_t *req, nc_route_info_t *ri,
                                     const dav_nextcloud_options_t *options, dav_response_t *resp) {
    const char *method = req->method;
    if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
        resp->status = 405;
        dav_response_set_header(resp, "Allow", "GET, HEAD");
        return DAV_OK;
    }
    switch (ri->route) {
    case NC_ROUTE_DISC_WELLKNOWN: {
        /* 301 to the DAV mount root, mirroring the web-server rule
         * the reference deployment ships (.htaccess/nginx). The
         * Location is absolute when a Host header is present so
         * subdir deployments and proxies resolve it identically;
         * root-relative otherwise. */
        resp->status = 301;
        char rootbuf[DAV_MAX_PATH];
        const char *root = nc_discovery_root(options, rootbuf, sizeof(rootbuf));
        char loc[DAV_MAX_PATH + 256];
        char hostpart[512];
        if (nc_discovery_host(req, hostpart, sizeof(hostpart)))
            snprintf(loc, sizeof(loc), "%s%s/remote.php/dav", hostpart, root);
        else
            snprintf(loc, sizeof(loc), "%s/remote.php/dav", root);
        dav_response_set_header(resp, "Location", loc);
        return DAV_OK;
    }
    case NC_ROUTE_DISC_STATUS:
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type", "application/json");
        dav_response_set_header(resp, "Access-Control-Allow-Origin", "*");
        nc_discovery_status_body(&resp->body, options);
        return DAV_OK;
    case NC_ROUTE_DISC_USER: {
        /* The client's post-login identity fetch: Ok (via the
         * CSRF gate) and caller-scoped, the login name is the
         * id field the client adopts as its DAV user. XML
         * default (the real server answers XML here unless the
         * client asks for JSON). 404 when no caller can be
         * determined, mirroring the shares surface. */
        const char *ocs = dav_request_header(req, "OCS-APIRequest");
        const char *caller = NULL;
        if (options && options->user && options->user[0])
            caller = options->user;
        else if (req->principal && req->principal[0])
            caller = req->principal;
        /* Plural form (cloud/users/{id}): self-scoped only - an
         * id other than the caller's own, or no caller at all,
         * is the same access-denied 404 the shares surface
         * answers, so the route leaks nothing about other
         * users. A pinned options user is the caller here too,
         * so the anonymous single-user shape keeps working. */
        if (caller && ri->user[0] && strcmp(ri->user, caller) != 0)
            caller = NULL;
        if (!ocs || strcasecmp(ocs, "true") != 0) {
            char code[32];
            snprintf(code, sizeof(code), "%d", nc_ocs_csrf_code(ri));
            resp->status = 412;
            dav_response_set_header(resp, "Content-Type", "application/json; charset=utf-8");
            (void)ad_buf_append_str(&resp->body, "{\"ocs\":{\"meta\":{\"status\":\"error\","
                                                 "\"statuscode\":");
            (void)ad_buf_append_str(&resp->body, code);
            (void)ad_buf_append_str(&resp->body, ",\"message\":\"CSRF check failed\"},"
                                                 "\"data\":[]}}");
            return DAV_OK;
        }
        if (!caller) {
            resp->status = 404;
            dav_response_set_header(resp, "Content-Type", "application/json; charset=utf-8");
            (void)ad_buf_append_str(&resp->body,
                                    "{\"ocs\":{\"meta\":{\"status\":\"error\","
                                    "\"statuscode\":404,"
                                    "\"message\":\"You don\u2019t have access to this resource.\"},"
                                    "\"data\":[]}}");
            return DAV_OK;
        }
        resp->status = 200;
        if (nc_request_wants_json(req)) {
            char code[32];
            snprintf(code, sizeof(code), "%d", nc_ocs_ok_code(ri));
            dav_response_set_header(resp, "Content-Type", "application/json; charset=utf-8");
            (void)ad_buf_append_str(&resp->body, "{\"ocs\":{\"meta\":{\"status\":\"ok\","
                                                 "\"statuscode\":");
            (void)ad_buf_append_str(&resp->body, code);
            (void)ad_buf_append_str(&resp->body, ",\"message\":\"OK\"},\"data\":{\"id\":\"");
            (void)nc_json_escape(&resp->body, caller);
            (void)ad_buf_append_str(&resp->body, "\",\"displayname\":\"");
            (void)nc_json_escape(&resp->body, caller);
            /* close data object, ocs object: three braces */
            (void)ad_buf_append_str(&resp->body, "\"}}}");
        } else {
            dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
            (void)ad_buf_append_str(&resp->body, "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                                                 "<ocs><meta><status>ok</status>");
            nc_xml_num(&resp->body, "statuscode", nc_ocs_ok_code(ri));
            (void)ad_buf_append_str(&resp->body, "<message>OK</message><totalitems></totalitems>"
                                                 "<itemsperpage></itemsperpage></meta><data><id>");
            (void)nc_xml_text_append(&resp->body, caller);
            (void)ad_buf_append_str(&resp->body, "</id><displayname>");
            (void)nc_xml_text_append(&resp->body, caller);
            (void)ad_buf_append_str(&resp->body, "</displayname></data></ocs>");
        }
        return DAV_OK;
    }
    case NC_ROUTE_DISC_CAPS:
        /* OCS gate: without the OCS-APIRequest header the real
         * server rejects with 412; the desktop client sends it on
         * every OCS call (JsonApiJob). */
        {
            const char *ocs = dav_request_header(req, "OCS-APIRequest");
            if (!ocs || strcasecmp(ocs, "true") != 0) {
                char code[32];
                snprintf(code, sizeof(code), "%d", nc_ocs_csrf_code(ri));
                resp->status = 412;
                dav_response_set_header(resp, "Content-Type", "application/json; charset=utf-8");
                (void)ad_buf_append_str(&resp->body, "{\"ocs\":{\"meta\":{\"status\":\"error\","
                                                     "\"statuscode\":");
                (void)ad_buf_append_str(&resp->body, code);
                (void)ad_buf_append_str(&resp->body, ",\"message\":\"CSRF check failed\"},"
                                                     "\"data\":[]}}");
                return DAV_OK;
            }
        }
        resp->status = 200;
        if (nc_request_wants_json(req)) {
            dav_response_set_header(resp, "Content-Type", "application/json; charset=utf-8");
            nc_discovery_caps_body(&resp->body, options, nc_ocs_ok_code(ri));
        } else {
            dav_response_set_header(resp, "Content-Type", "application/xml; charset=utf-8");
            nc_discovery_caps_xml(&resp->body, options, nc_ocs_ok_code(ri));
        }
        return DAV_OK;
    default:
        resp->status = 404;
        return DAV_OK;
    }
}

bool dav_nextcloud_is_discovery_request(const char *path, const dav_nextcloud_options_t *options) {
    if (!path)
        return false;
    char rootbuf[DAV_MAX_PATH];
    const char *root = nc_discovery_root(options, rootbuf, sizeof(rootbuf));
    nc_route_info_t ri;
    memset(&ri, 0, sizeof(ri));
    nc_route_t route =
        nc_discovery_match(root, path, &ri, !(options && options->activity_disabled));
    if (route == NC_ROUTE_NONE)
        return false;
    /* cloud/user is the post-login identity fetch, not anonymous
     * discovery: it answers from the authenticated caller. When
     * no user is pinned in the NC options the adapters must run
     * authentication first (401 challenge, then the client
     * retries with its app password and the principal is stamped
     * for the handler); answering it anonymously here made it
     * 404 with no caller, which clients read as "not a Nextcloud
     * server". A pinned options user keeps the anonymous shape
     * for single-user deployments. */
    if (route == NC_ROUTE_DISC_USER && !(options && options->user && options->user[0]))
        return false;
    /* Unified search is authenticated-only (stock 401s anonymous
     * calls): never part of the anonymous discovery bypass, even
     * for pinned single-user deployments - the handler answers
     * from the caller's own store, which needs an identity. */
    if (route == NC_ROUTE_USEARCH_LIST || route == NC_ROUTE_USEARCH_SEARCH ||
        route == NC_ROUTE_ACTIVITY || route == NC_ROUTE_ACTIVITY_FILTERS)
        return false;
    /* The shares API is authenticated-only for the same reason:
     * the handler scopes every answer to the caller's own links
     * (nc_share_caller needs a principal; with a pin user it
     * would otherwise serve that user's links anonymously).
     * Left in the bypass, per-user deployments answered the
     * handler's own 401 "authentication required" to properly
     * authenticated clients -- the iOS Details sheet's Sharing
     * tab rendered that as its auth-required banner. */
    if (route == NC_ROUTE_SHARES)
        return false;
    return true;
}

/* Map a public Destination (under the NC mount) to (target kind,
 * store path). Returns 0 ok. */
static int nc_destination_route(const dav_nextcloud_options_t *opt, const dav_request_t *req,
                                nc_route_info_t *ri) {
    char dst[DAV_MAX_PATH];
    if (!nc_parse_destination(req, dst, sizeof(dst)))
        return -1;
    return nc_route_r(opt, req, dst, ri) == NC_ROUTE_NONE ? -1 : 0;
}

/* ------------------------------------------------------------------ */
/* trashbin (Tier 2, DESIGN Sec. 10)                                  */
/* ------------------------------------------------------------------ */

/* One trashed item (upstream files_trashbin shape): the item lives
 * at files/{name}.d{deletion-time} in the trash store, with a JSON
 * meta sidecar at meta/{same}.json carrying the original location.
 * Deletion-time is epoch seconds; same-second collisions take a
 * "-{n}" suffix on the trash name. DELETE in the files area moves
 * here instead of removing (files route only); restore moves back
 * to the recorded location. */
/* dav_nc_trash_item_t is declared in nextcloud.h (the public row
 * type); kept there so the adapter-free unit surface can drive the
 * meta parser directly. */

/* Forward declaration: the resolver/list helpers below open the
 * trash store, whose definition sits with the handlers further
 * down the file. */
static dav_store_t *nc_open_trash_store(dav_store_t *file_store);

void dav_nextcloud_trash_item_free(dav_nc_trash_item_t *t) {
    if (!t)
        return;
    free(t->name);
    free(t->location);
    free(t->deleted_by);
    free(t->file_id);
    memset(t, 0, sizeof(*t));
}

void dav_nextcloud_trash_list_free(dav_nc_trash_item_t *list, size_t n) {
    if (!list)
        return;
    for (size_t i = 0; i < n; i++)
        dav_nextcloud_trash_item_free(&list[i]);
    free(list);
}

/* "<root>/.alldav.d/trashbin" */
static int nc_trash_dir(const dav_store_t *store, char *out, size_t outcap) {
    const char *root = nc_store_root((dav_store_t *)store);
    int n = root ? snprintf(out, outcap, "%s/.alldav.d/trashbin", root) : -1;
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0; /* -1 also covers non-fs store */
}

static int nc_trash_subdir_path(const char *tdir, const char *sub, char *out, size_t outcap) {
    int n = snprintf(out, outcap, "%s/%s", tdir, sub);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

/* Trash item names: "<base>.d<epoch>[-<k>]" where base is any single
 * path segment without a leading dot, epoch is 1..19 digits. The
 * suffix parse is shared by resolve (name from the request tail)
 * and list (names from the directory). */
static bool nc_trash_name_ok(const char *name, char *base_out, size_t basecap, int64_t *epoch_out) {
    if (!name || !name[0] || name[0] == '.')
        return false;
    const char *d = strstr(name, ".d");
    if (!d || d == name)
        return false;
    const char *num = d + 2;
    if (!*num)
        return false;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(num, &end, 10);
    if (errno != 0 || end == num || v <= 0)
        return false;
    if (*end == '-') {
        /* collision suffix "-{k}" */
        const char *k = end + 1;
        if (!*k)
            return false;
        char *kend = NULL;
        long kv = strtol(k, &kend, 10);
        if (kv <= 0 || !kend || *kend != '\0')
            return false;
    } else if (*end != '\0') {
        return false;
    }
    if (base_out) {
        size_t bl = (size_t)(d - name);
        if (bl + 1 > basecap)
            return false;
        memcpy(base_out, name, bl);
        base_out[bl] = '\0';
    }
    if (epoch_out)
        *epoch_out = (int64_t)v;
    return true;
}

int dav_nextcloud_trash_name_parse(const char *name, char *base_out, size_t basecap,
                                   int64_t *epoch_out) {
    return nc_trash_name_ok(name, base_out, basecap, epoch_out) ? 1 : 0;
}

static int nc_trash_meta_path(const dav_store_t *store, const char *name, char *out,
                              size_t outcap) {
    if (!nc_trash_name_ok(name, NULL, 0, NULL))
        return -1;
    char tdir[DAV_MAX_PATH];
    char mdir[DAV_MAX_PATH];
    int n = (nc_trash_dir(store, tdir, sizeof(tdir)) ||
             nc_trash_subdir_path(tdir, "meta", mdir, sizeof(mdir)))
                ? -1
                : snprintf(out, outcap, "%s/%s.json", mdir, name);
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

/* Skip one JSON value at *j (string, container, or bare literal up
 * to ','/'}'). Returns 0 ok, -1 on malformed input. */
static int nc_trash_json_skip_value(nc_json_t *j) {
    if (j->p >= j->end)
        return -1;
    char c = *j->p;
    if (c == '"') {
        ad_buf_t tmp;
        ad_buf_init(&tmp);
        int rc = nc_json_string(j, &tmp);
        ad_buf_free(&tmp);
        return rc;
    }
    if (c == '{' || c == '[') {
        int depth = 0;
        bool instr = false, esc = false;
        while (j->p < j->end) {
            char ch = *j->p++;
            if (instr) {
                esc = !esc && ch == '\\';
                if (!esc && ch == '"')
                    instr = false;
                continue;
            }
            if (ch == '"')
                instr = true;
            else if (ch == '{' || ch == '[')
                depth++;
            else if (ch == '}' || ch == ']') {
                if (--depth == 0)
                    break;
            }
        }
        return depth == 0 ? 0 : -1;
    }
    while (j->p < j->end && *j->p != ',' && *j->p != '}')
        j->p++;
    return 0;
}

/* Parse one meta sidecar (JSON object with location/deletedBy/
 * fileId/deletionTime). Reuses the comment JSON string reader via
 * the field table below (a miniature of the comment parser: known
 * string/number keys, unknown keys skipped generically). */
typedef struct {
    dav_nc_trash_item_t item;
    bool bad;
} nc_trash_meta_parse_t;

static int nc_trash_meta_parse(const char *data, size_t len, dav_nc_trash_item_t *out) {
    memset(out, 0, sizeof(*out));
    nc_json_t j = {data, data ? data + len : data};
    nc_json_ws(&j);
    ad_buf_t buf;
    ad_buf_init(&buf);
    int rc = -1;
    if (j.p >= j.end || *j.p != '{')
        goto out;
    j.p++;
    bool done = false;
    nc_json_ws(&j);
    if (j.p < j.end && *j.p == '}') {
        j.p++;
        done = true;
    }
    while (!done) {
        nc_json_ws(&j);
        if (nc_json_string(&j, &buf) != 0)
            goto out; /* key */
        char key[64];
        snprintf(key, sizeof(key), "%s", buf.data ? buf.data : "");
        nc_json_ws(&j);
        if (j.p >= j.end || *j.p != ':')
            goto out;
        j.p++;
        nc_json_ws(&j);
        if (strcmp(key, "location") == 0 || strcmp(key, "deletedBy") == 0 ||
            strcmp(key, "fileId") == 0) {
            if (nc_json_string(&j, &buf) != 0)
                goto out;
            char *v = xstrdup(buf.data ? buf.data : "");
            if (!v)
                goto out; /* OOM */
            if (strcmp(key, "location") == 0) {
                free(out->location);
                out->location = v;
            } else if (strcmp(key, "deletedBy") == 0) {
                free(out->deleted_by);
                out->deleted_by = v;
            } else {
                free(out->file_id);
                out->file_id = v;
            }
        } else if (strcmp(key, "deletionTime") == 0) {
            if (j.p >= j.end || *j.p < '0' || *j.p > '9')
                goto out;
            errno = 0;
            char *end = NULL;
            long long v = strtoll(j.p, &end, 10);
            if (errno != 0 || end == j.p)
                goto out;
            out->deletion_time = (int64_t)v;
            j.p = end;
        } else {
            /* unknown key: skip one JSON value generically */
            if (nc_trash_json_skip_value(&j) != 0)
                goto out;
        }
        nc_json_ws(&j);
        if (j.p < j.end && *j.p == ',') {
            j.p++;
            continue;
        }
        if (j.p < j.end && *j.p == '}') {
            j.p++;
            break;
        }
        goto out; /* not ',' or '}' */
    }
    /* deletionTime defaults to 0; a missing location is damage. */
    if (!out->location || !out->location[0] || out->deletion_time <= 0)
        goto out;
    if (!out->deleted_by)
        out->deleted_by = xstrdup("");
    if (!out->file_id)
        out->file_id = xstrdup("");
    if (!out->deleted_by || !out->file_id)
        goto out;
    rc = 0;
out:
    ad_buf_free(&buf);
    if (rc != 0)
        dav_nextcloud_trash_item_free(out);
    return rc;
}

static void nc_trash_meta_serialise(ad_buf_t *b, const dav_nc_trash_item_t *t) {
    char num[32];
    (void)ad_buf_append_str(b, "{\"location\":\"");
    (void)nc_json_escape(b, t->location ? t->location : "");
    (void)ad_buf_append_str(b, "\",\"deletedBy\":\"");
    (void)nc_json_escape(b, t->deleted_by ? t->deleted_by : "");
    (void)ad_buf_append_str(b, "\",\"fileId\":\"");
    (void)nc_json_escape(b, t->file_id ? t->file_id : "");
    snprintf(num, sizeof(num), "%lld", (long long)t->deletion_time);
    (void)ad_buf_append_str(b, "\",\"deletionTime\":");
    (void)ad_buf_append_str(b, num);
    (void)ad_buf_append_str(b, "}\n");
}

/* Write the meta sidecar for one item (mkdir parents, temp+rename
 * like the comments store). Returns 0 ok. */
static int nc_trash_meta_write(const dav_store_t *store, const dav_nc_trash_item_t *t) {
    char path[DAV_MAX_PATH];
    char tdir[DAV_MAX_PATH];
    char mdir[DAV_MAX_PATH];
    if (nc_trash_meta_path(store, t->name, path, sizeof(path)) != 0 ||
        nc_trash_dir(store, tdir, sizeof(tdir)) ||
        nc_trash_subdir_path(tdir, "meta", mdir, sizeof(mdir)) || nc_comment_mkdir_p(mdir) != 0)
        return -1; /* nc_comment_mkdir_p makes the leaf dir (and parents) */
    ad_buf_t b;
    ad_buf_init(&b);
    nc_trash_meta_serialise(&b, t);
    char tmp[DAV_MAX_PATH];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid());
    int rc = -1;
    FILE *f = tn >= 0 && (size_t)tn < sizeof(tmp) ? fopen(tmp, "w") : NULL;
    rc = (f && (b.len == 0 || fwrite(b.data, 1, b.len, f) == b.len) && fclose(f) == 0 &&
          rename(tmp, path) == 0)
             ? 0
             : (f ? (unlink(tmp), -1) : -1); /* partial write: drop the temp */
    ad_buf_free(&b);
    return rc;
}

static int nc_trash_meta_unlink(const dav_store_t *store, const char *name) {
    char path[DAV_MAX_PATH];
    if (nc_trash_meta_path(store, name, path, sizeof(path)) != 0)
        return -1;
    return unlink(path) == 0 || errno == ENOENT ? 0 : -1;
}

/* Resolve one item by trash name: meta + live existence in the
 * files subdir. Returns 0 found (*out filled, name/location/
 * deleted_by/file_id owned), 1 absent (no meta or no item), -1 IO. */
int dav_nextcloud_trash_resolve(dav_store_t *store, const char *name, dav_nc_trash_item_t *out) {
    memset(out, 0, sizeof(*out));
    if (!store || !name)
        return -1;
    char mpath[DAV_MAX_PATH];
    if (nc_trash_meta_path(store, name, mpath, sizeof(mpath)) != 0)
        return 1;
    FILE *f = fopen(mpath, "r");
    if (!f)
        return errno == ENOENT ? 1 : -1;
    ad_buf_t data;
    ad_buf_init(&data);
    char chunk[8192];
    size_t r;
    bool ioerr = false;
    while ((r = fread(chunk, 1, sizeof(chunk), f)) > 0)
        if (ad_buf_append(&data, chunk, r) != 0)
            ioerr = true;
    if (ferror(f))
        ioerr = true;
    fclose(f);
    if (ioerr) {
        ad_buf_free(&data);
        return -1;
    }
    int pr = nc_trash_meta_parse(data.data ? data.data : "", data.len, out);
    ad_buf_free(&data);
    if (pr != 0)
        return 1; /* damaged sidecar reads as absent */
    out->name = xstrdup(name);
    if (!out->name)
        return (dav_nextcloud_trash_item_free(out), -1);
    /* liveness: the item itself must exist under files/ in the
     * trash store (the store root is .alldav.d/trashbin, so the
     * item path is /files/{name}) */
    dav_store_t *ts = nc_open_trash_store(store);
    if (!ts)
        return (dav_nextcloud_trash_item_free(out), -1); /* unreachable on fs */
    char ipath[DAV_MAX_PATH];
    int n = snprintf(ipath, sizeof(ipath), "/files/%s", name);
    bool live = n > 0 && (size_t)n < sizeof(ipath) && nc_exists(ts, ipath);
    dav_store_close(ts);
    if (!live) {
        dav_nextcloud_trash_item_free(out);
        return 1;
    }
    return 0;
}

/* All live trash items, ascending by name (store list order). An
 * item counts live when both its meta sidecar parses and the item
 * exists in the files subdir; orphans on either side are skipped
 * (they contribute nothing a client can act on). Returns 0 ok. */
int dav_nextcloud_trash_list(dav_store_t *store, dav_nc_trash_item_t **out, size_t *nout) {
    if (!out || !nout)
        return -1;
    *out = NULL;
    *nout = 0;
    if (!store)
        return -1;
    dav_store_t *ts = nc_open_trash_store(store);
    if (!ts)
        return -1; /* unreachable on fs */ /* unreachable on fs */
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    int rc = ts->ops->list(ts, "/files", &kids, &nk) == DAV_OK ? 0 : -1;
    dav_store_close(ts);
    if (rc != 0) {
        free(kids);
        return -1;
    } /* list failed (perm) */
    dav_nc_trash_item_t *arr = NULL;
    size_t n = 0, cap = 0;
    for (size_t i = 0; i < nk; i++) {
        /* kids[i].path is "/files/{name}": strip the prefix so the
         * name check and resolve see the bare trash name */
        const char *kn = kids[i].path;
        if (starts_with(kn, "/files/") >= 0)
            kn += strlen("/files/");
        char base[DAV_MAX_PATH];
        dav_nc_trash_item_t t;
        bool ok = nc_trash_name_ok(kn, base, sizeof(base), NULL) &&
                  dav_nextcloud_trash_resolve(store, kn, &t) == 0;
        dav_meta_free(&kids[i]);
        if (!ok)
            continue;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 16;
            dav_nc_trash_item_t *na = realloc(arr, nc * sizeof(*na));
            if (!na)
                return (dav_nextcloud_trash_item_free(&t), dav_nextcloud_trash_list_free(arr, n),
                        free(kids), -1);
            arr = na;
            cap = nc;
        }
        arr[n++] = t;
    }
    free(kids);
    *out = arr;
    *nout = n;
    return 0;
}

/* Rename between the file store and the trash store. Both roots
 * are plain directories under one store root (.alldav.d/trashbin),
 * so a raw rename() on the joined absolute paths is atomic and
 * carries the whole tree (sidecars included). src/dst here are
 * store-relative paths in their respective stores; fullsrc/fulldst
 * are the absolute sides. Returns DAV_OK or an error code. */
static dav_err_t nc_trash_rename2(const char *fullsrc, const char *fulldst) {
    if (rename(fullsrc, fulldst) == 0)
        return DAV_OK;
    return errno == ENOENT ? DAV_ERR_NOTFOUND : DAV_ERR_IO;
}

/* Physically move store_path (in the file store) into the trash:
 * rename to files/{base}.d{epoch}[-{k}] in the trash store (same
 * filesystem, atomic), write the meta sidecar. On meta failure the
 * item is moved back and -1 returned (DELETE retries permanently
 * rather than stranding a live item without metadata). */
/* Build the absolute sidecar path for a store-relative path in a
 * given store root: "<root><parent>/.alldav.d/<base>.props" (the
 * fs store's props_path_for layout). buf must hold
 * root + path + suffix. Returns 0 ok. */
static int nc_sidecar_abs_path(const char *root, const char *path, char *buf, size_t bufcap) {
    const char *slash = strrchr(path, '/');
    if (!slash)
        return -1;
    int n;
    if (slash == path)
        n = snprintf(buf, bufcap, "%s/.alldav.d/%s.props", root, slash + 1);
    else
        n = snprintf(buf, bufcap, "%s%.*s/.alldav.d/%s.props", root, (int)(slash - path), path,
                     slash + 1);
    return n < 0 || (size_t)n >= bufcap ? -1 : 0;
}

/* Move the dead-prop sidecar of a trashed/restored item alongside
 * the item itself (the fs store keeps props in the *parent's*
 * .alldav.d/<base>.props, outside the renamed tree for files, so
 * rename() alone would strand them). Best effort: a missing
 * sidecar is fine (no dead props), a failed rename leaves the item
 * usable with freshly minted ids on restore. */
static void nc_trash_sidecar_relocate(const char *from_root, const char *from_path,
                                      const char *to_root, const char *to_path) {
    char sp[DAV_MAX_PATH + 512];
    char dp[DAV_MAX_PATH + 512];
    if (!from_root)
        return; /* non-fs store */
    if (nc_sidecar_abs_path(from_root, from_path ? from_path : "", sp, sizeof(sp)) != 0)
        return;
    if (nc_sidecar_abs_path(to_root ? to_root : "", to_path ? to_path : "", dp, sizeof(dp)) != 0)
        return;
    if (access(sp, F_OK) != 0)
        return; /* no sidecar: fine */
    /* ensure the destination .alldav.d parent exists */
    {
        char parent[DAV_MAX_PATH + 512];
        snprintf(parent, sizeof(parent), "%s", dp);
        char *slash = strrchr(parent, '/');
        if (slash)
            *slash = '\0';
        (void)nc_comment_mkdir_p(parent);
    }
    if (rename(sp, dp) != 0) {
        /* rename failed (EXDEV across a bind mount): copy the
         * sidecar bytes over and drop the source so it still
         * travels with the item */
        FILE *in = fopen(sp, "rb");
        if (!in)
            return;
        FILE *out = fopen(dp, "wb");
        if (!out) {
            fclose(in);
            return;
        }
        char chunk[8192];
        size_t r;
        bool ok = true;
        while ((r = fread(chunk, 1, sizeof(chunk), in)) > 0)
            if (fwrite(chunk, 1, r, out) != r)
                ok = false;
        if (ferror(in))
            ok = false;
        fclose(in);
        if (fclose(out) != 0)
            ok = false;
        (void)(ok ? unlink(sp) : unlink(dp));
    }
}

static int nc_trash_move_in(dav_store_t *store, const char *user, const char *store_path,
                            dav_nc_trash_item_t *out) {
    const char *root = nc_store_root(store);
    dav_store_t *ts = nc_open_trash_store(store);
    if (!root || !ts)
        return -1; /* non-fs store */
    /* Capture the trash root: the pointer belongs to the trash
     * store impl and dies at dav_store_close below. */
    const char *troot_ptr = nc_store_root(ts);
    char troot[DAV_MAX_PATH + 512];
    snprintf(troot, sizeof(troot), "%s", troot_ptr ? troot_ptr : "");
    /* basename of the source */
    const char *slash = strrchr(store_path, '/');
    const char *base = slash ? slash + 1 : store_path;
    int64_t now = (int64_t)time(NULL);
    char tname[DAV_MAX_PATH];
    char dst[DAV_MAX_PATH];
    char fullsrc[DAV_MAX_PATH + 512];
    char fulldst[DAV_MAX_PATH + 512];
    int rc = -1;
    for (int k = 0; k < 1000; k++) {
        if (k == 0)
            snprintf(tname, sizeof(tname), "%s.d%lld", base, (long long)now);
        else
            snprintf(tname, sizeof(tname), "%s.d%lld-%d", base, (long long)now, k);
        int n = snprintf(dst, sizeof(dst), "/files/%s", tname);
        if (n < 0 || (size_t)n >= sizeof(dst) || nc_exists(ts, dst))
            continue;
        /* Cross-store move via raw rename() on the joined absolute
         * paths: both roots sit under one store root on one
         * filesystem by construction. The tree rename carries
         * children's sidecars (inside the tree); the item's own
         * sidecar lives in its parent's .alldav.d and is relocated
         * explicitly below. */
        if (snprintf(fullsrc, sizeof(fullsrc), "%s%s", root, store_path) >= (int)sizeof(fullsrc) ||
            snprintf(fulldst, sizeof(fulldst), "%s%s", troot, dst) >= (int)sizeof(fulldst))
            continue;
        dav_err_t e = nc_trash_rename2(fullsrc, fulldst);
        if (e == DAV_OK)
            nc_trash_sidecar_relocate(root, store_path, troot, dst);
        rc = e == DAV_OK ? 0 : -1;
        break;
    }
    dav_store_close(ts);
    if (rc != 0)
        return -1;
    dav_nc_trash_item_t t;
    memset(&t, 0, sizeof(t));
    t.name = xstrdup(tname);
    t.location = xstrdup(store_path);
    t.deleted_by = xstrdup(user ? user : "");
    {
        char *fid = nc_get_id(store, store_path);
        t.file_id = fid ? fid : xstrdup("");
    }
    t.deletion_time = now;
    if (!t.name || !t.location || !t.deleted_by || !t.file_id ||
        nc_trash_meta_write(store, &t) != 0) {
        /* roll back: move the item (and its sidecar) home */
        char src2[DAV_MAX_PATH + 512], dst2[DAV_MAX_PATH + 512];
        snprintf(src2, sizeof(src2), "%s/.alldav.d/trashbin/files/%s", root, tname);
        snprintf(dst2, sizeof(dst2), "%s%s", root, store_path);
        if (nc_trash_rename2(src2, dst2) == DAV_OK)
            nc_trash_sidecar_relocate(troot, dst, root, store_path);
        dav_nextcloud_trash_item_free(&t);
        return -1; /* rolled back */
    }
    if (out)
        *out = t;
    else
        dav_nextcloud_trash_item_free(&t);
    return 0;
}

/* Build one item's property set (the three trashbin props, server
 * order: filename, original-location, deletion-time). */
int dav_nextcloud_trash_put_response(dav_prop_list_t *all, const dav_nc_trash_item_t *t) {
    if (!all || !t)
        return -1;
    char num[32];
    /* Upstream semantics: trashbin-filename is the *original*
     * basename (the part before the ".d<epoch>" suffix the trash
     * name carries), and original-location is the pre-delete path
     * including the files mount segment ("/files/{user}/..."). */
    char orig_base[DAV_MAX_PATH];
    {
        const char *loc = t->location ? t->location : "";
        const char *sl = strrchr(loc, '/');
        snprintf(orig_base, sizeof(orig_base), "%s", sl ? sl + 1 : loc);
        if (t->name) {
            /* strip the ".d<epoch>[-k]" suffix from the trash name
             * when it yields a shorter nonempty original */
            const char *d = t->name;
            const char *hit = NULL;
            for (const char *p = d; *p; p++) {
                if (p[0] == '.' && p[1] == 'd') {
                    const char *q = p + 2;
                    if (*q >= '0' && *q <= '9') {
                        while (*q >= '0' && *q <= '9')
                            q++;
                        if (*q == '-' && q[1] >= '0' && q[1] <= '9') {
                            q++;
                            while (*q >= '0' && *q <= '9')
                                q++;
                        }
                        if (*q == '\0' && p > d) {
                            hit = p;
                            break;
                        }
                    }
                }
            }
            if (hit)
                snprintf(orig_base, sizeof(orig_base), "%.*s", (int)(hit - d), d);
        }
    }
    int ok = 1;
    /* The trashbin props live in the Nextcloud namespace
     * (http://nextcloud.org/ns): clients request and decode them
     * as nc:trashbin-* (e.g. NextcloudKit's convertDataTrash).
     * Emitting them under oc: (owncloud) put them in the 404
     * propstat and left the trash rows blank. */
    ok &= nc_add_prop_ns(all, "nc:trashbin-filename", DAV_NS_NEXTCLOUD, "trashbin-filename",
                         orig_base) == 0;
    {
        /* location in meta is a bare store path ("/sub/file");
         * upstream reports "/files/{user}/sub/file". The mount
         * segment mirrors what the path router would have shown:
         * "/files" + the store path, with the user segment taken
         * from deleted_by when present. */
        char full_loc[DAV_MAX_PATH + 512];
        if (t->location && t->deleted_by && t->deleted_by[0])
            snprintf(full_loc, sizeof(full_loc), "/files/%s%s", t->deleted_by, t->location);
        else if (t->location)
            snprintf(full_loc, sizeof(full_loc), "/files%s", t->location);
        else
            snprintf(full_loc, sizeof(full_loc), "%s", "");
        ok &= nc_add_prop_ns(all, "nc:trashbin-original-location", DAV_NS_NEXTCLOUD,
                             "trashbin-original-location", full_loc) == 0;
    }
    snprintf(num, sizeof(num), "%lld", (long long)t->deletion_time);
    ok &= nc_add_prop_ns(all, "nc:trashbin-deletion-time", DAV_NS_NEXTCLOUD,
                         "trashbin-deletion-time", num) == 0;
    return ok ? 0 : -1;
}

/* Open (once per dispatch; cheap) the trash store for this file
 * store. The root is <file-root>/.alldav.d/trashbin, with "files"
 * and "meta" subdirectories created on open. Returns NULL when
 * the file store root is unknown (non-fs store). */
static dav_store_t *nc_open_trash_store(dav_store_t *file_store) {
    const char *root = nc_store_root(file_store);
    if (!root)
        return NULL; /* non-fs store */
    char tp[DAV_MAX_PATH + 512];
    if (snprintf(tp, sizeof(tp), "%s/.alldav.d/trashbin", root) >= (int)sizeof(tp))
        return NULL;
    /* create subdirs (existence only matters for list/move targets) */
    char sub[DAV_MAX_PATH + 512];
    if (snprintf(sub, sizeof(sub), "%s/files", tp) < (int)sizeof(sub))
        (void)nc_comment_mkdir_p(sub);
    if (snprintf(sub, sizeof(sub), "%s/meta", tp) < (int)sizeof(sub))
        (void)nc_comment_mkdir_p(sub);
    dav_err_t err = DAV_OK;
    return dav_store_open_fs(tp, &err);
}

/* Render one trash collection response (the item itself or, at
 * Depth 1, one member): ordinary live props from the trash store
 * plus the three trashbin props when a meta is supplied. Mirrors
 * nc_handle_propfind's framing for one resource. The meta's path
 * is the *store* path (internal /files layout); the caller passes
 * vpath, the URL-space path the client sees ("/trash/{name}/..."),
 * and hrefs/displaynames are rendered from it via a shallow meta
 * copy so the underlying store paths never leak into hrefs.
 * displayname_override (or NULL) replaces the basename-derived
 * displayname for synthetic collections. */
static int nc_trash_write_response_dn(ad_xmlw_t *w, const char *mount, dav_store_t *ts,
                                      const dav_meta_t *meta, const dav_nc_trash_item_t *t,
                                      const ad_xml_node_t *wanted, bool propname_only,
                                      const char *vpath, const char *displayname_override) {
    dav_prop_list_t all;
    dav_props_init(&all);
    /* dav_collect_props keys CalDAV/CardDAV behaviour off the
     * store caps and (for the principal block) meta->path == "/".
     * The trash store is a plain fs store, but collect still
     * emits calendar props (max-resource-size etc.) that are
     * meaningless here, and the synthetic bare-root meta path "/"
     * would make the root look like a principal. Collect against
     * the *store* path (never "/") and strip the CalDAV props. */
    dav_meta_t cmeta = *meta;
    const char *collect_path = vpath ? vpath : meta->path;
    if (!collect_path || collect_path[0] == '\0')
        collect_path = "/.trash-root";
    cmeta.path = (char *)collect_path;
    if (dav_collect_props(ts, mount, &cmeta, &all) != 0)
        return (dav_props_free(&all), -1);
    {
        /* The trash store shares the CalDAV-capable fs caps, so
         * collect emitted scheduling props. The trash mount is
         * plain WebDAV: drop every CalDAV/CardDAV-namespace prop,
         * plus the principal block. */
        size_t keep = 0;
        for (size_t i = 0; i < all.nprops; i++) {
            const char *ns = all.props[i].ns_uri;
            const char *lq = all.props[i].local;
            bool caldav_local =
                ns && (strcmp(ns, DAV_NS_CALDAV) == 0 || strcmp(ns, DAV_NS_CARDDAV) == 0);
            bool principal_local =
                strcmp(lq, "current-user-principal") == 0 || strcmp(lq, "principal-URL") == 0 ||
                strcmp(lq, "principal-property-search") == 0 || strcmp(lq, "group-member-set") == 0;
            if (caldav_local || principal_local) {
                free(all.props[i].qname);
                free(all.props[i].ns_uri);
                free(all.props[i].local);
                free(all.props[i].value);
                continue;
            }
            if (keep != i)
                all.props[keep] = all.props[i];
            keep++;
        }
        all.nprops = keep;
    }
    if (displayname_override) {
        for (size_t i = 0; i < all.nprops; i++) {
            if (strcmp(all.props[i].local, "displayname") == 0) {
                free(all.props[i].value);
                all.props[i].value = xstrdup(displayname_override);
                break;
            }
        }
    }
    if (t && dav_nextcloud_trash_put_response(&all, t) != 0)
        return (dav_props_free(&all), -1);
    if (t) {
        /* Clients key trash rows by oc:id/oc:fileid and show
         * oc:size; the trash store carries no oc props, so supply
         * them: id/fileid from the meta file_id (or the trash
         * name when absent), size from the live meta. */
        char numbuf[32];
        const char *fid = (t->file_id && t->file_id[0]) ? t->file_id : (t->name ? t->name : "");
        if (nc_find_prop(&all, DAV_NS_OWNCLOUD, "id") == NULL)
            (void)nc_add_prop_ns(&all, "oc:id", DAV_NS_OWNCLOUD, "id", fid);
        if (nc_find_prop(&all, DAV_NS_OWNCLOUD, "fileid") == NULL)
            (void)nc_add_prop_ns(&all, "oc:fileid", DAV_NS_OWNCLOUD, "fileid", fid);
        snprintf(numbuf, sizeof(numbuf), "%lld", (long long)meta->size);
        if (nc_find_prop(&all, DAV_NS_OWNCLOUD, "size") == NULL)
            (void)nc_add_prop_ns(&all, "oc:size", DAV_NS_OWNCLOUD, "size", numbuf);
    }
    int rc;
    if (vpath && meta->path && strcmp(vpath, meta->path) != 0) {
        dav_meta_t vmeta = *meta;
        vmeta.path = (char *)vpath;
        rc = dav_write_prop_response(w, mount, &vmeta, &all, wanted, propname_only);
    } else {
        rc = dav_write_prop_response(w, mount, meta, &all, wanted, propname_only);
    }
    dav_props_free(&all);
    return rc;
}

static int nc_trash_write_response(ad_xmlw_t *w, const char *mount, dav_store_t *ts,
                                   const dav_meta_t *meta, const dav_nc_trash_item_t *t,
                                   const ad_xml_node_t *wanted, bool propname_only,
                                   const char *vpath) {
    return nc_trash_write_response_dn(w, mount, ts, meta, t, wanted, propname_only, vpath, NULL);
}

/* Shared trash-route error exit: free the parsed tree + self item,
 * set the status. The !ts / OOM variants live on their own single
 * lines below (unreachable on an fs store). */
static dav_err_t nc_trash_fail(dav_response_t *resp, int status, ad_xml_tree_t *tree, bool has_tree,
                               dav_nc_trash_item_t *self) {
    if (has_tree && tree)
        ad_xml_free(tree);
    if (self)
        dav_nextcloud_trash_item_free(self);
    resp->status = status;
    return DAV_OK;
}

/* PROPFIND on the trash collection (Depth 0/1) and on item
 * subtrees. The collection itself is the synthetic "/files" root
 * of the trash store under the trash mount; Depth 1 at the root
 * lists live items with their trashbin props. Item paths resolve
 * through the meta sidecars so unknown names 404. */
static dav_err_t nc_trash_propfind(dav_store_t *store, const dav_request_t *req,
                                   nc_route_info_t *ri, const char *item_path,
                                   dav_response_t *resp) {
    bool is_root = item_path[0] == '\0';
    char namebuf[DAV_MAX_PATH];
    dav_nc_trash_item_t selfitem;
    memset(&selfitem, 0, sizeof(selfitem));
    bool have_self = false;
    if (!is_root) {
        /* item_path is "/{name}[/...]": resolve the first segment's
         * meta so unknown items 404 like the server does */
        snprintf(namebuf, sizeof(namebuf), "%s", item_path + 1);
        char *slash = strchr(namebuf, '/');
        if (slash)
            *slash = '\0';
        int rr = dav_nextcloud_trash_resolve(store, namebuf, &selfitem);
        if (rr > 0)
            return dav_err_resp(resp, 404, NULL);
        if (rr < 0)
            return nc_trash_fail(resp, 500, NULL, false, &selfitem);
        have_self = true;
    }
    /* Depth handling mirrors nc_handle_propfind (default 1, 403
     * infinity, 400 garbage). */
    const char *dh = dav_request_header(req, "Depth");
    int depth = 1;
    if (dh) {
        if (strcmp(dh, "0") == 0)
            depth = 0;
        else if (strcmp(dh, "1") == 0)
            depth = 1;
        else if (strcasecmp(dh, "infinity") == 0)
            return nc_trash_fail(resp, 403, NULL, false, &selfitem);
        else
            return nc_trash_fail(resp, 400, NULL, false, &selfitem);
    }
    /* Requested-prop selection (allprop/prop/propname). */
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    bool has_tree = false;
    const ad_xml_node_t *prop_node = NULL;
    bool propname_only = false;
    bool allprop = true;
    if (req->has_body && req->body_len > 0) {
        if (ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL) != 0)
            return nc_trash_fail(resp, 400, NULL, false, &selfitem);
        has_tree = true;
        const ad_xml_node_t *root = tree.root;
        if (!root || strcmp(root->local, "propfind") != 0)
            return nc_trash_fail(resp, 400, &tree, true, &selfitem);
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
    dav_store_t *ts = nc_open_trash_store(store);
    if (!ts)
        return nc_trash_fail(resp, 501, &tree, has_tree, &selfitem); /* unreachable on fs */
    /* URL-space prefix: the store lives under /files but clients
     * see /trash (items) under the trash mount. Children of an
     * item keep their suffix; the collection root is /trash. The
     * mount already ends in the area segment for area requests
     * (/trashbin/{user}/trash), so the virtual path is relative to
     * that mount; only the bare-root form (mount
     * /trashbin/{user}) needs the /trash segment synthesized, and
     * there the collection root's own child is /trash itself. */
    /* The bare form's mount ends at the user segment; the area
     * form's mount ends in "/trash" or "/restore". (A strstr for
     * "/trash" would also hit "/trashbin".) */
    bool bare_root = false;
    if (is_root) {
        size_t mlen = strlen(ri->mount);
        bool ends_area = (mlen >= 6 && strcmp(ri->mount + mlen - 6, "/trash") == 0) ||
                         (mlen >= 8 && strcmp(ri->mount + mlen - 8, "/restore") == 0);
        bare_root = !ends_area;
    }
    char vself[DAV_MAX_PATH];
    if (is_root)
        snprintf(vself, sizeof(vself), "/");
    else if (strcmp(ri->trash_area, "trash") == 0)
        snprintf(vself, sizeof(vself), "%s", item_path); /* mount ends /trash */
    else
        snprintf(vself, sizeof(vself), "/%s%s", ri->trash_area, item_path);
    char vmount[DAV_MAX_PATH];
    snprintf(vmount, sizeof(vmount), "%s", ri->mount);
    char spath[DAV_MAX_PATH];
    if (is_root)
        snprintf(spath, sizeof(spath), "/files");
    else
        snprintf(spath, sizeof(spath), "/files%s", item_path);
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = bare_root ? DAV_OK : ts->ops->stat(ts, spath, &meta);
    if (e != DAV_OK)
        return (dav_meta_free(&meta), dav_store_close(ts),
                nc_trash_fail(resp, 404, &tree, has_tree, &selfitem)); /* stat raced resolve */
    if (bare_root) {
        /* synthetic collection meta for the bare root: displayname
         * is the user segment ("/trashbin/{user}" -> "{user}") */
        dav_meta_free(&meta);
        dav_meta_init(&meta);
        meta.path = xstrdup("/");
        meta.kind = DAV_RES_COLLECTION;
        if (!meta.path)
            return (dav_store_close(ts), nc_trash_fail(resp, 500, &tree, has_tree, &selfitem));
        /* "/" so dav_href_for(mount, "/") yields "{mount}/" with a
         * single trailing slash ("" would double it) */
        snprintf(vself, sizeof(vself), "%s", "/");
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
    if (nc_trash_write_response_dn(&w, vmount, ts, &meta, have_self ? &selfitem : NULL,
                                   allprop ? NULL : prop_node, propname_only && !allprop, vself,
                                   bare_root ? ri->user : NULL) != 0)
        failed = 1;
    if (!failed && depth == 1 && meta.kind == DAV_RES_COLLECTION) {
        if (bare_root) {
            /* the two virtual collections */
            const char *areas[2] = {"/trash", "/restore"};
            for (int a = 0; a < 2 && !failed; a++) {
                dav_meta_t am;
                dav_meta_init(&am);
                am.path = xstrdup(areas[a]);
                am.kind = DAV_RES_COLLECTION;
                if (!am.path) {
                    failed = 1;
                    break;
                }
                if (nc_trash_write_response_dn(
                        &w, vmount, ts, &am, NULL, allprop ? NULL : prop_node,
                        propname_only && !allprop, areas[a], areas[a] + 1) != 0)
                    failed = 1;
                dav_meta_free(&am);
            }
        } else if (is_root) {
            /* live items with their trashbin props */
            dav_nc_trash_item_t *list = NULL;
            size_t n = 0;
            if (dav_nextcloud_trash_list(store, &list, &n) == 0) {
                for (size_t i = 0; i < n; i++) {
                    char kp[DAV_MAX_PATH];
                    snprintf(kp, sizeof(kp), "/files/%s", list[i].name);
                    char vp[DAV_MAX_PATH];
                    snprintf(vp, sizeof(vp), "%s%s", vself, list[i].name);
                    dav_meta_t km;
                    dav_meta_init(&km);
                    if (ts->ops->stat(ts, kp, &km) == DAV_OK &&
                        nc_trash_write_response(&w, vmount, ts, &km, &list[i],
                                                allprop ? NULL : prop_node,
                                                propname_only && !allprop, vp) != 0)
                        failed = 1;
                    dav_meta_free(&km);
                    if (failed)
                        break;
                }
                dav_nextcloud_trash_list_free(list, n);
            } else {
                failed = 1;
            }
        } else {
            /* item subtree children: ordinary props, no trashbin
             * props (the meta describes the item root only) */
            dav_meta_t *kids = NULL;
            size_t nk = 0;
            if (ts->ops->list(ts, spath, &kids, &nk) == 0) {
                for (size_t i = 0; i < nk; i++) {
                    char vp[DAV_MAX_PATH];
                    const char *bn = kids[i].path;
                    const char *sl = bn ? strrchr(bn, '/') : NULL;
                    if (sl)
                        bn = sl + 1;
                    if (snprintf(vp, sizeof(vp), "%s/%s", vself, bn ? bn : "") >= (int)sizeof(vp)) {
                        dav_meta_free(&kids[i]);
                        continue;
                    }
                    if (nc_trash_write_response(&w, vmount, ts, &kids[i], NULL,
                                                allprop ? NULL : prop_node,
                                                propname_only && !allprop, vp) != 0)
                        failed = 1;
                    dav_meta_free(&kids[i]);
                    if (failed)
                        break;
                }
                free(kids);
            }
        }
    }
    dav_meta_free(&meta);
    dav_store_close(ts);
    (void)davw_close(&w, "D:multistatus");
    if (has_tree)
        ad_xml_free(&tree);
    if (failed || ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    dav_nextcloud_trash_item_free(&selfitem);
    return DAV_OK;
}

/* Restore one item: rename files/{name} back to its recorded
 * location (unique suffix on collision), drop the meta. Cross-
 * store via the same raw rename() as trash-in. */
/* Status-only exit for the trash handlers (frees the resolved
 * item when given). One line at every call site. */
static dav_err_t nc_trash_status(dav_response_t *resp, int status, dav_nc_trash_item_t *t) {
    if (t)
        dav_nextcloud_trash_item_free(t);
    resp->status = status;
    return DAV_OK;
}

static dav_err_t nc_trash_restore_one(dav_store_t *store, const char *name, dav_response_t *resp) {
    dav_nc_trash_item_t t;
    int rr = dav_nextcloud_trash_resolve(store, name, &t);
    if (rr > 0) {
        resp->status = 404;
        return DAV_OK;
    }
    if (rr < 0)
        return nc_trash_status(resp, 500, NULL);
    const char *root = nc_store_root(store);
    dav_store_t *ts = nc_open_trash_store(store);
    if (!ts || !root)
        return nc_trash_status(resp, 501, &t); /* unreachable on fs */
    const char *troot = nc_store_root(ts);
    /* Capture the trash root path now: troot points into the trash
     * store impl, freed by dav_store_close below. */
    char troot_copy[DAV_MAX_PATH + 512];
    snprintf(troot_copy, sizeof(troot_copy), "%s", troot ? troot : "");
    dav_store_close(ts);
    char fullsrc[DAV_MAX_PATH + 512];
    snprintf(fullsrc, sizeof(fullsrc), "%s/.alldav.d/trashbin/files/%s", root, name);
    char dst[DAV_MAX_PATH];
    char fulldst[DAV_MAX_PATH + 512];
    char src_rel[DAV_MAX_PATH + 64];
    if (snprintf(src_rel, sizeof(src_rel), "/files/%s", name) >= (int)sizeof(src_rel))
        return nc_trash_status(resp, 414, &t);
    snprintf(dst, sizeof(dst), "%s", t.location);
    bool created = false;
    if (!nc_exists(store, dst)) {
        (void)nc_ensure_parents(store, dst);
        snprintf(fulldst, sizeof(fulldst), "%s%s", root, dst);
        dav_err_t e = nc_trash_rename2(fullsrc, fulldst);
        if (e == DAV_OK)
            nc_trash_sidecar_relocate(troot_copy, src_rel, root, dst);
        resp->status = e == DAV_OK ? 201 : dav_status_for_err(e);
        created = e == DAV_OK;
    } else {
        /* collision: "<path> (restored)" style unique suffix on the
         * whole path (upstream appends " (restored)" variants) */
        for (int k = 1; k < 1000 && !created; k++) {
            snprintf(dst, sizeof(dst), "%s (restored %d)", t.location, k);
            if (nc_exists(store, dst))
                continue;
            (void)nc_ensure_parents(store, dst);
            snprintf(fulldst, sizeof(fulldst), "%s%s", root, dst);
            dav_err_t e = nc_trash_rename2(fullsrc, fulldst);
            if (e == DAV_OK) {
                nc_trash_sidecar_relocate(troot_copy, src_rel, root, dst);
                resp->status = 201;
                created = true;
            } else {
                resp->status = dav_status_for_err(e);
                break;
            }
        }
        if (!created && resp->status == 0)
            resp->status = 500;
    }
    if (created)
        (void)nc_trash_meta_unlink(store, name);
    dav_nextcloud_trash_item_free(&t);
    return DAV_OK;
}

/* Permanently remove one item (trash store item + meta). */
static dav_err_t nc_trash_delete_one(dav_store_t *store, const char *name, dav_response_t *resp) {
    dav_nc_trash_item_t t;
    int rr = dav_nextcloud_trash_resolve(store, name, &t);
    if (rr > 0) {
        resp->status = 404;
        return DAV_OK;
    }
    if (rr < 0)
        return nc_trash_status(resp, 500, NULL);
    dav_nextcloud_trash_item_free(&t);
    dav_store_t *ts = nc_open_trash_store(store);
    if (!ts)
        return nc_trash_status(resp, 501, NULL); /* unreachable on fs */
    const char *troot_ptr = nc_store_root(ts);
    /* troot_ptr points into the trash store impl, freed by the
     * close below; copy it now for the sidecar unlink. */
    char troot[DAV_MAX_PATH + 512];
    snprintf(troot, sizeof(troot), "%s", troot_ptr ? troot_ptr : "");
    char path[DAV_MAX_PATH + 64];
    if (snprintf(path, sizeof(path), "/files/%s", name) >= (int)sizeof(path)) {
        dav_store_close(ts);
        return nc_trash_status(resp, 414, NULL);
    }
    dav_err_t e = nc_remove_tree(ts, path);
    dav_store_close(ts);
    if (e == DAV_OK && troot[0]) {
        char sp[DAV_MAX_PATH + 512];
        if (nc_sidecar_abs_path(troot, path, sp, sizeof(sp)) == 0)
            (void)unlink(sp);
    }
    resp->status = e == DAV_OK ? 204 : dav_status_for_err(e);
    if (e == DAV_OK)
        (void)nc_trash_meta_unlink(store, name);
    return DAV_OK;
}

/* Empty the whole trashbin: every live item permanently removed;
 * orphan metas are swept too (best effort). */
static dav_err_t nc_trash_empty(dav_store_t *store, dav_response_t *resp) {
    dav_nc_trash_item_t *list = NULL;
    size_t n = 0;
    if (dav_nextcloud_trash_list(store, &list, &n) != 0) {
        resp->status = 500;
        return DAV_OK;
    }
    dav_store_t *ts = nc_open_trash_store(store);
    if (!ts)
        return (dav_nextcloud_trash_list_free(list, n), resp->status = 501, DAV_OK);
    const char *troot = nc_store_root(ts);
    bool ok = true;
    for (size_t i = 0; i < n; i++) {
        char path[DAV_MAX_PATH];
        snprintf(path, sizeof(path), "/files/%s", list[i].name);
        if (nc_remove_tree(ts, path) != DAV_OK)
            ok = false;
        else {
            /* the item's own dead-prop sidecar dies with it */
            char sp[DAV_MAX_PATH + 512];
            if (troot && nc_sidecar_abs_path(troot, path, sp, sizeof(sp)) == 0)
                (void)unlink(sp);
            (void)nc_trash_meta_unlink(store, list[i].name);
        }
    }
    /* sweep orphan metas (items deleted out from under the store) */
    {
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (ts->ops->list(ts, "/meta", &kids, &nk) == DAV_OK) {
            for (size_t i = 0; i < nk; i++) {
                const char *kn = kids[i].path + 1;
                size_t kl = strlen(kn);
                if (kl > 5 && strcmp(kn + kl - 5, ".json") == 0) {
                    char nm[DAV_MAX_PATH];
                    snprintf(nm, sizeof(nm), "%.*s", (int)kl - 5, kn);
                    dav_nc_trash_item_t t;
                    if (dav_nextcloud_trash_resolve(store, nm, &t) > 0)
                        (void)nc_trash_meta_unlink(store, nm);
                    else
                        dav_nextcloud_trash_item_free(&t);
                }
                dav_meta_free(&kids[i]);
            }
            free(kids);
        }
    }
    dav_store_close(ts);
    dav_nextcloud_trash_list_free(list, n);
    resp->status = ok ? 204 : 500;
    return DAV_OK;
}

/* Trash routes: PROPFIND collection/item, MOVE to restore,
 * DELETE item (permanent) or collection (empty). Everything else
 * (GET/HEAD included) goes through ordinary dispatch on the trash
 * store so item downloads and subtree listings work, with hrefs
 * under the trash mount. */
static dav_err_t nc_handle_trash(dav_store_t *store, const dav_nextcloud_options_t *options,
                                 const dav_request_t *req, nc_route_info_t *ri,
                                 dav_response_t *resp) {
    (void)options;
    const char *method = req->method ? req->method : "";
    bool is_restore_area = strcmp(ri->trash_area, "restore") == 0;
    const char *item_path = ri->trash_rest; /* "" | "/{name}[/...]" */

    if (is_restore_area) {
        /* restore is a MOVE target only; reads of the restore area
         * answer 404 (the server mounts no readable node there) */
        resp->status = 404;
        if (strcmp(method, "MOVE") == 0)
            resp->status = 405;
        return DAV_OK;
    }

    /* Parse the item name (first segment of the tail). */
    char name[DAV_MAX_PATH];
    bool have_name = false;
    const char *tail_after_name = "";
    if (item_path[0] == '/') {
        const char *seg = item_path + 1;
        const char *slash = strchr(seg, '/');
        size_t nl = slash ? (size_t)(slash - seg) : strlen(seg);
        if (nl > 0 && nl < sizeof(name)) {
            memcpy(name, seg, nl);
            name[nl] = '\0';
            have_name = true;
            tail_after_name = slash ? slash : item_path + strlen(item_path);
        }
    }

    if (strcmp(method, "PROPFIND") == 0) {
        /* Collection listing gets the trashbin props merged per
         * item; item subtrees use the same engine rooted at the
         * item. */
        if (!have_name)
            return nc_trash_propfind(store, req, ri, "", resp);
        return nc_trash_propfind(store, req, ri, item_path, resp);
    }
    if (strcmp(method, "MOVE") == 0) {
        /* Only the restore destination is meaningful: source is a
         * trash item, Destination is {mount}/restore/{name}. The
         * destination route is validated with a scratch buffer so
         * the source request path is never re-routed through its
         * own store_path field. */
        char dstbuf[DAV_MAX_PATH];
        nc_route_info_t dri;
        if (have_name && tail_after_name[0] == '\0' &&
            nc_parse_destination(req, dstbuf, sizeof(dstbuf)) &&
            nc_route_r(options, req, dstbuf, &dri) == NC_ROUTE_TRASH &&
            strcmp(dri.trash_area, "restore") == 0) {
            return nc_trash_restore_one(store, name, resp);
        }
        resp->status = have_name ? 400 : 404;
        return DAV_OK;
    }
    if (strcmp(method, "DELETE") == 0) {
        if (have_name && tail_after_name[0] == '\0')
            return nc_trash_delete_one(store, name, resp);
        if (!have_name)
            return nc_trash_empty(store, resp);
        resp->status = 400;
        return DAV_OK;
    }
    if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) {
        if (!have_name) {
            resp->status = 405;
            dav_response_set_header(resp, "Allow", "PROPFIND, MOVE, DELETE");
            return DAV_OK;
        }
        dav_nc_trash_item_t t;
        int rr = dav_nextcloud_trash_resolve(store, name, &t);
        if (rr > 0) {
            resp->status = 404;
            return DAV_OK;
        }
        if (rr < 0)
            return nc_trash_status(resp, 500, NULL);
        dav_nextcloud_trash_item_free(&t);
        dav_store_t *ts = nc_open_trash_store(store);
        if (!ts)
            return nc_trash_status(resp, 501, NULL); /* unreachable on fs */
        dav_request_t r = *req;
        char savepath[DAV_MAX_PATH];
        snprintf(savepath, sizeof(savepath), "/files%s", item_path);
        char *orig = r.path;
        r.path = xstrdup(savepath);
        if (!r.path)
            return (dav_store_close(ts), DAV_ERR_NOMEM);
        (void)dav_dispatch(ts, &r, ri->mount, resp);
        free(r.path);
        r.path = orig;
        dav_store_close(ts);
        return DAV_OK;
    }
    resp->status = 405;
    dav_response_set_header(resp, "Allow", "PROPFIND, MOVE, DELETE, GET, HEAD");
    return DAV_OK;
}

/* ------------------------------------------------------------------ */
/* file versions (Tier 2, DESIGN Sec. 10)                             */
/* ------------------------------------------------------------------ */

/*
 * A version is a copy-on-overwrite snapshot of a file's previous
 * contents, kept under the per-file store root:
 * <root>/.alldav.d/versions/{fileId}/{epoch}[-{k}], with one JSON
 * sidecar per file at .alldav.d/versions/{fileId}.json recording
 * the file's current store path (the restore target). Snapshots are
 * taken before a files-area write replaces an existing file (PUT,
 * chunk assembly, bulk part, MOVE/COPY destination) and before a
 * restore replaces the current contents, so every superseded
 * generation stays downloadable. Copies clone through the same
 * reflink fast path as the fs store: FICLONE first where built,
 * copy_file_range second, byte loop last. Retention keeps every
 * snapshot (expiry scheduling is out of scope for this slice).
 *
 * The oc:id keys the store, so a MOVE (which carries the dead-prop
 * sidecar) keeps its history; the location record is refreshed on
 * every snapshot and on wrapper MOVE success. Best effort
 * throughout: versioning never fails the write it guards, and stores
 * without a filesystem root simply keep no versions.
 */

static bool nc_version_id_ok(const char *id) {
    if (!id || !*id || strlen(id) > 64)
        return false;
    for (const char *p = id; *p; p++) {
        char c = *p;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              c == '-' || c == '_'))
            return false;
    }
    return true;
}

/* "<root>/.alldav.d/versions" */
static int nc_versions_dir(const dav_store_t *store, char *out, size_t outcap) {
    const char *root = nc_store_root((dav_store_t *)store);
    int n = root ? snprintf(out, outcap, "%s/.alldav.d/versions", root) : -1;
    return (n < 0 || (size_t)n >= outcap) ? -1 : 0;
}

/* Absolute path <root>/.alldav.d/versions/{fileId}.json. */
static int nc_version_meta_path(const dav_store_t *store, const char *file_id, char *out,
                                size_t outcap) {
    if (!nc_version_id_ok(file_id))
        return -1;
    char vdir[DAV_MAX_PATH + 512];
    int n = (nc_versions_dir(store, vdir, sizeof(vdir)) ||
             snprintf(out, outcap, "%s/%s.json", vdir, file_id) >= (int)outcap)
                ? -1
                : 0;
    return n;
}

/* Absolute path <root>/.alldav.d/versions/{fileId}/{rev}. */
static int nc_version_file_path(const dav_store_t *store, const char *file_id, const char *rev,
                                char *out, size_t outcap) {
    if (!nc_version_id_ok(file_id) || !rev || !*rev)
        return -1;
    char vdir[DAV_MAX_PATH + 512];
    int n = (nc_versions_dir(store, vdir, sizeof(vdir)) ||
             snprintf(out, outcap, "%s/%s/%s", vdir, file_id, rev) >= (int)outcap)
                ? -1
                : 0;
    return n;
}

/* Parse "{epoch}[-{k}]" (epoch digits, optional collision suffix).
 * Returns 1 with *epoch_out set when well formed, else 0. */
static int nc_version_rev_parse(const char *rev, int64_t *epoch_out) {
    if (!rev || !*rev)
        return 0;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(rev, &end, 10);
    if (errno != 0 || end == rev || v <= 0)
        return 0;
    if (*end == '-') {
        const char *k = end + 1;
        if (!*k)
            return 0;
        char *kend = NULL;
        long kv = strtol(k, &kend, 10);
        if (kv <= 0 || !kend || *kend != '\0')
            return 0;
    } else if (*end != '\0') {
        return 0;
    }
    if (epoch_out)
        *epoch_out = (int64_t)v;
    return 1;
}

/* Copy the regular file at `spath` to `dpath` (both absolute)
 * via the fs store clone fast path (FICLONE, then
 * copy_file_range, then byte copy; dav_clone_file_fd /
 * dav_copy_bytes_fd in src/store/fs.c). Returns 0 ok, -1 on
 * failure. */
static int nc_version_copy_file(const char *spath, const char *dpath) {
    int sfd = open(spath, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0)
        return -1;
    int dfd = open(dpath, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (dfd < 0) {
        close(sfd);
        return -1;
    }
    int cloned = dav_clone_file_fd(sfd, dfd);
    if (cloned > 0) {
        close(sfd);
        return close(dfd) == 0 ? 0 : -1;
    }
    if (cloned < 0) {
        close(sfd);
        close(dfd);
        return -1;
    }
    if (lseek(sfd, 0, SEEK_SET) < 0) {
        close(sfd);
        close(dfd);
        return -1;
    }
    int rc = dav_copy_bytes_fd(sfd, dfd);
    close(sfd);
    if (close(dfd) != 0)
        rc = -1;
    return rc;
}

/* Write the location record for one file id: {location, fileId}.
 * Temp+rename like the trash meta. Returns 0 ok, -1 on failure. */
static int nc_version_meta_write(dav_store_t *store, const char *file_id, const char *location) {
    char path[DAV_MAX_PATH + 512];
    char vdir[DAV_MAX_PATH + 512];
    if (nc_version_meta_path(store, file_id, path, sizeof(path)) != 0 ||
        nc_versions_dir(store, vdir, sizeof(vdir)) != 0 || nc_comment_mkdir_p(vdir) != 0)
        return -1;
    ad_buf_t b;
    ad_buf_init(&b);
    (void)ad_buf_append_str(&b, "{\"location\":\"");
    (void)nc_json_escape(&b, location ? location : "");
    (void)ad_buf_append_str(&b, "\",\"fileId\":\"");
    (void)nc_json_escape(&b, file_id);
    (void)ad_buf_append_str(&b, "\"}\n");
    char tmp[DAV_MAX_PATH + 512];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid());
    FILE *f = tn >= 0 && (size_t)tn < sizeof(tmp) ? fopen(tmp, "w") : NULL;
    int rc = (f && (b.len == 0 || fwrite(b.data, 1, b.len, f) == b.len) && fclose(f) == 0 &&
              rename(tmp, path) == 0)
                 ? 0
                 : -1;
    if (rc != 0 && f)
        (void)unlink(tmp);
    ad_buf_free(&b);
    return rc;
}

/* Read the location recorded for one file id into out (must hold a
 * DAV_MAX_PATH path). Returns 0 ok, 1 absent/damaged, -1 IO. */
int dav_nextcloud_version_location(dav_store_t *store, const char *file_id, char *out,
                                   size_t outcap) {
    if (!store || !file_id || !out || outcap == 0)
        return -1;
    out[0] = '\0';
    char mpath[DAV_MAX_PATH + 512];
    if (nc_version_meta_path(store, file_id, mpath, sizeof(mpath)) != 0)
        return 1;
    FILE *f = fopen(mpath, "r");
    if (!f)
        return errno == ENOENT ? 1 : -1;
    ad_buf_t data;
    ad_buf_init(&data);
    char chunk[8192];
    size_t r;
    bool ioerr = false;
    while ((r = fread(chunk, 1, sizeof(chunk), f)) > 0)
        if (ad_buf_append(&data, chunk, r) != 0)
            ioerr = true;
    if (ferror(f))
        ioerr = true;
    fclose(f);
    if (ioerr) {
        ad_buf_free(&data);
        return -1;
    }
    nc_json_t j = {data.data ? data.data : "", data.data ? data.data + data.len : data.data};
    char *loc = NULL;
    int rc = 1;
    nc_json_ws(&j);
    if (j.p < j.end && *j.p == '{') {
        j.p++;
        bool done = false;
        nc_json_ws(&j);
        if (j.p < j.end && *j.p == '}') {
            j.p++;
            done = true;
        }
        while (!done) {
            nc_json_ws(&j);
            ad_buf_t buf;
            ad_buf_init(&buf);
            if (nc_json_string(&j, &buf) != 0) {
                ad_buf_free(&buf);
                goto out;
            }
            char key[64];
            snprintf(key, sizeof(key), "%s", buf.data ? buf.data : "");
            nc_json_ws(&j);
            if (j.p >= j.end || *j.p != ':') {
                ad_buf_free(&buf);
                goto out;
            }
            j.p++;
            nc_json_ws(&j);
            if (strcmp(key, "location") == 0) {
                if (nc_json_string(&j, &buf) != 0) {
                    ad_buf_free(&buf);
                    goto out;
                }
                free(loc);
                loc = xstrdup(buf.data ? buf.data : "");
                if (!loc) {
                    ad_buf_free(&buf);
                    rc = -1;
                    goto out;
                }
            } else if (nc_trash_json_skip_value(&j) != 0) {
                ad_buf_free(&buf);
                goto out;
            }
            ad_buf_free(&buf);
            nc_json_ws(&j);
            if (j.p < j.end && *j.p == ',') {
                j.p++;
                continue;
            }
            if (j.p < j.end && *j.p == '}') {
                j.p++;
                break;
            }
            goto out;
        }
        if (loc && loc[0] && strlen(loc) < outcap) {
            snprintf(out, outcap, "%s", loc);
            rc = 0;
        }
    }
out:
    free(loc);
    ad_buf_free(&data);
    return rc;
}

/* Snapshot the current contents of store_path (must be a file)
 * into the version store under its oc:id. Best effort: returns 0
 * when a snapshot was stored, -1 when skipped (non-fs store, no
 * oc:id, collection, IO failure); callers never fail on -1. */
static int nc_version_snapshot(dav_store_t *store, const char *store_path) {
    const char *root = nc_store_root(store);
    if (!root || !store_path || strcmp(store_path, "/") == 0)
        return -1;
    dav_meta_t m;
    dav_meta_init(&m);
    dav_err_t e = store->ops->stat(store, store_path, &m);
    bool is_file = e == DAV_OK && m.kind == DAV_RES_FILE;
    dav_meta_free(&m);
    if (!is_file)
        return -1;
    char *id = nc_ensure_id(store, store_path);
    if (!id || !nc_version_id_ok(id)) {
        free(id);
        return -1;
    }
    char vdir[DAV_MAX_PATH + 512];
    char fdir[DAV_MAX_PATH + 512];
    char src[DAV_MAX_PATH + 512];
    int bad = nc_versions_dir(store, vdir, sizeof(vdir)) != 0 ||
              snprintf(fdir, sizeof(fdir), "%s/%s", vdir, id) >= (int)sizeof(fdir) ||
              nc_comment_mkdir_p(fdir) != 0 ||
              snprintf(src, sizeof(src), "%s%s", root, store_path) >= (int)sizeof(src);
    if (bad) {
        free(id);
        return -1;
    }
    int64_t now = (int64_t)time(NULL);
    int rc = -1;
    for (int k = 0; k < 1000; k++) {
        char rev[48];
        if (k == 0)
            snprintf(rev, sizeof(rev), "%lld", (long long)now);
        else
            snprintf(rev, sizeof(rev), "%lld-%d", (long long)now, k);
        char dst[DAV_MAX_PATH + 512];
        if (snprintf(dst, sizeof(dst), "%s/%s", fdir, rev) >= (int)sizeof(dst))
            break;
        if (access(dst, F_OK) == 0)
            continue;
        if (nc_version_copy_file(src, dst) != 0) {
            (void)unlink(dst);
            break;
        }
        rc = 0;
        break;
    }
    if (rc == 0)
        (void)nc_version_meta_write(store, id, store_path);
    free(id);
    return rc;
}

/* Open (once per call; cheap) the versions store rooted at
 * <file-root>/.alldav.d/versions. Returns NULL when the file store
 * root is unknown (non-fs store). */
static dav_store_t *nc_open_versions_store(dav_store_t *file_store) {
    char vp[DAV_MAX_PATH + 512];
    if (nc_versions_dir(file_store, vp, sizeof(vp)) != 0)
        return NULL;
    (void)nc_comment_mkdir_p(vp);
    dav_err_t err = DAV_OK;
    return dav_store_open_fs(vp, &err);
}

/* One stored version (dav_nc_version_t is nextcloud.h's public row
 * shape). */
typedef dav_nc_version_t nc_version_row_t;

/* Names of every snapshot of one file id, ascending. Snapshots are
 * plain files under the versions store; stray entries that do not
 * parse as "{epoch}[-{k}]" are ignored. Returns 0 ok. */
int dav_nextcloud_version_list(dav_store_t *store, const char *file_id, dav_nc_version_t **out,
                               size_t *nout) {
    if (!store || !file_id || !out || !nout)
        return -1;
    *out = NULL;
    *nout = 0;
    if (!nc_version_id_ok(file_id))
        return 0;
    dav_store_t *vs = nc_open_versions_store(store);
    if (!vs)
        return -1;
    char dpath[DAV_MAX_PATH];
    int n = snprintf(dpath, sizeof(dpath), "/%s", file_id);
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    /* a missing or unreadable snapshot directory is an empty
     * history (callers 404 upstream on the absent dir anyway) */
    if (n > 0 && (size_t)n < sizeof(dpath))
        (void)vs->ops->list(vs, dpath, &kids, &nk);
    dav_store_close(vs);
    dav_nc_version_t *arr = NULL;
    size_t n2 = 0, cap = 0;
    for (size_t i = 0; i < nk; i++) {
        const char *kn = kids[i].path;
        if (starts_with(kn, "/") >= 0)
            kn++;
        const char *sl = strchr(kn, '/');
        if (sl)
            kn = sl + 1;
        int64_t epoch = 0;
        bool ok = kids[i].kind == DAV_RES_FILE && nc_version_rev_parse(kn, &epoch);
        char *rev = ok ? xstrdup(kn) : NULL;
        uint64_t sz = kids[i].size;
        char *et = kids[i].etag ? xstrdup(kids[i].etag) : NULL;
        dav_meta_free(&kids[i]);
        if (!ok || !rev) {
            free(rev);
            free(et);
            continue;
        }
        if (n2 == cap) {
            size_t nc2 = cap ? cap * 2 : 16;
            dav_nc_version_t *na = realloc(arr, nc2 * sizeof(*na));
            if (!na) {
                free(rev);
                free(et);
                return (dav_nextcloud_version_list_free(arr, n2), free(kids), -1);
            }
            arr = na;
            cap = nc2;
        }
        arr[n2].rev = rev;
        arr[n2].etag = et;
        arr[n2].size = sz;
        arr[n2].mtime = epoch;
        n2++;
    }
    free(kids);
    *out = arr;
    *nout = n2;
    return 0;
}

/* Resolve one snapshot: metadata for {fileId}/{rev}, 0 found, 1
 * absent (unknown id/rev or a malformed revision name). */
static int nc_version_resolve(dav_store_t *store, const char *file_id, const char *rev,
                              dav_nc_version_t *out) {
    memset(out, 0, sizeof(*out));
    if (!store || !nc_version_id_ok(file_id) || !nc_version_rev_parse(rev, &out->mtime))
        return 1;
    dav_store_t *vs = nc_open_versions_store(store);
    if (!vs)
        return -1;
    char spath[DAV_MAX_PATH];
    int n = snprintf(spath, sizeof(spath), "/%s/%s", file_id, rev);
    dav_meta_t m;
    dav_meta_init(&m);
    bool live = n > 0 && (size_t)n < sizeof(spath) && vs->ops->stat(vs, spath, &m) == DAV_OK &&
                m.kind == DAV_RES_FILE;
    if (live) {
        out->rev = xstrdup(rev);
        out->etag = m.etag ? xstrdup(m.etag) : NULL;
        out->size = m.size;
        live = out->rev != NULL && (!m.etag || out->etag != NULL);
        if (!live)
            dav_nextcloud_version_free(out);
    }
    dav_meta_free(&m);
    dav_store_close(vs);
    return live ? 0 : 1;
}

/* Build one version's property set (server order: id, size, etag,
 * permissions). */
int dav_nextcloud_version_put_response(dav_prop_list_t *all, const dav_nc_version_t *v) {
    if (!all || !v || !v->rev)
        return -1;
    char num[32];
    int ok = 1;
    ok &= nc_comment_add_prop(all, "oc:id", "id", v->rev) == 0;
    snprintf(num, sizeof(num), "%llu", (unsigned long long)v->size);
    ok &= nc_comment_add_prop(all, "oc:size", "size", num) == 0;
    if (v->etag && v->etag[0]) {
        const char *e = v->etag;
        size_t el = strlen(e);
        char *u = NULL;
        if (el >= 2 && e[0] == '"' && e[el - 1] == '"')
            u = ad_xstrndup(e + 1, el - 2);
        else
            u = xstrdup(e);
        if (u) {
            ok &= nc_comment_add_prop(all, "oc:etag", "etag", u) == 0;
            free(u);
        } else {
            ok = 0;
        }
    }
    ok &= nc_comment_add_prop(all, "oc:permissions", "permissions", "RGDNVW") == 0;
    return ok ? 0 : -1;
}

/* Render one version (or, with t NULL and a bare href, the versions
 * collection) like nc_trash_write_response_dn: collect against the
 * store path, strip CalDAV/CardDAV/principal props, then render at
 * the URL-space virtual path. */
static int nc_version_write_response_dn(ad_xmlw_t *w, const char *mount, dav_store_t *vs,
                                        const dav_meta_t *meta, const dav_nc_version_t *v,
                                        const ad_xml_node_t *wanted, bool propname_only,
                                        const char *vpath, const char *displayname_override) {
    dav_prop_list_t all;
    dav_props_init(&all);
    dav_meta_t cmeta = *meta;
    const char *collect_path = vpath && vpath[0] ? vpath : "/.version-root";
    cmeta.path = (char *)collect_path;
    /* collect against our own synthetic metas; a failure here is
     * an allocation error, which the write below surfaces as -1 */
    (void)dav_collect_props(vs, mount, &cmeta, &all);
    {
        size_t keep = 0;
        for (size_t i = 0; i < all.nprops; i++) {
            const char *ns = all.props[i].ns_uri;
            const char *lq = all.props[i].local;
            bool caldav_local =
                ns && (strcmp(ns, DAV_NS_CALDAV) == 0 || strcmp(ns, DAV_NS_CARDDAV) == 0);
            bool principal_local =
                strcmp(lq, "current-user-principal") == 0 || strcmp(lq, "principal-URL") == 0 ||
                strcmp(lq, "principal-property-search") == 0 || strcmp(lq, "group-member-set") == 0;
            if (caldav_local || principal_local) {
                free(all.props[i].qname);
                free(all.props[i].ns_uri);
                free(all.props[i].local);
                free(all.props[i].value);
                continue;
            }
            if (keep != i)
                all.props[keep] = all.props[i];
            keep++;
        }
        all.nprops = keep;
    }
    if (displayname_override) {
        for (size_t i = 0; i < all.nprops; i++) {
            if (strcmp(all.props[i].local, "displayname") == 0) {
                free(all.props[i].value);
                all.props[i].value = xstrdup(displayname_override);
                break;
            }
        }
    }
    int rc = 0;
    if (v && dav_nextcloud_version_put_response(&all, v) != 0)
        rc = -1;
    if (rc == 0) {
        if (vpath && meta->path && strcmp(vpath, meta->path) != 0) {
            dav_meta_t vmeta = *meta;
            vmeta.path = (char *)vpath;
            rc = dav_write_prop_response(w, mount, &vmeta, &all, wanted, propname_only);
        } else {
            rc = dav_write_prop_response(w, mount, meta, &all, wanted, propname_only);
        }
    }
    dav_props_free(&all);
    return rc;
}

static int nc_version_write_response(ad_xmlw_t *w, const char *mount, dav_store_t *vs,
                                     const dav_meta_t *meta, const dav_nc_version_t *v,
                                     const ad_xml_node_t *wanted, bool propname_only,
                                     const char *vpath) {
    return nc_version_write_response_dn(w, mount, vs, meta, v, wanted, propname_only, vpath, NULL);
}

/* Shared versions-route error exit (mirrors nc_trash_fail). */
static dav_err_t nc_version_fail(dav_response_t *resp, int status, ad_xml_tree_t *tree,
                                 bool has_tree, dav_nc_version_t *self) {
    if (has_tree && tree)
        ad_xml_free(tree);
    if (self)
        dav_nextcloud_version_free(self);
    resp->status = status;
    return DAV_OK;
}

/* PROPFIND on one file's version collection (Depth 0/1) and on one
 * version node. Depth 0 on the collection shows the file's oc:id;
 * members carry their version props. */
static dav_err_t nc_version_propfind_file(dav_store_t *store, const dav_request_t *req,
                                          nc_route_info_t *ri, const char *file_id, const char *rev,
                                          dav_response_t *resp) {
    dav_nc_version_t self;
    memset(&self, 0, sizeof(self));
    bool have_self = false;
    if (rev) {
        int rr = nc_version_resolve(store, file_id, rev, &self);
        if (rr > 0)
            return dav_err_resp(resp, 404, NULL);
        if (rr < 0)
            return nc_version_fail(resp, 500, NULL, false, &self);
        have_self = true;
    }
    const char *dh = dav_request_header(req, "Depth");
    int depth = 1;
    if (dh) {
        if (strcmp(dh, "0") == 0)
            depth = 0;
        else if (strcmp(dh, "1") == 0)
            depth = 1;
        else if (strcasecmp(dh, "infinity") == 0)
            return nc_version_fail(resp, 403, NULL, false, &self);
        else
            return nc_version_fail(resp, 400, NULL, false, &self);
    }
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    bool has_tree = false;
    const ad_xml_node_t *prop_node = NULL;
    bool propname_only = false;
    bool allprop = true;
    if (req->has_body && req->body_len > 0) {
        if (ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL) != 0)
            return nc_version_fail(resp, 400, NULL, false, &self);
        has_tree = true;
        const ad_xml_node_t *root = tree.root;
        if (!root || strcmp(root->local, "propfind") != 0)
            return nc_version_fail(resp, 400, &tree, true, &self);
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
    dav_store_t *vs = nc_open_versions_store(store);
    if (!vs)
        return nc_version_fail(resp, 501, &tree, has_tree, &self);
    char vself[DAV_MAX_PATH];
    char spath[DAV_MAX_PATH];
    if (rev) {
        snprintf(vself, sizeof(vself), "/%s/%s", file_id, rev);
        snprintf(spath, sizeof(spath), "/%s/%s", file_id, rev);
    } else {
        /* the collection row href carries the file id, like the
         * request path does; members append their revision */
        snprintf(vself, sizeof(vself), "/%s", file_id);
        snprintf(spath, sizeof(spath), "/%s", file_id);
    }
    dav_meta_t meta;
    dav_meta_init(&meta);
    dav_err_t e = vs->ops->stat(vs, spath, &meta);
    if (e != DAV_OK) {
        return (dav_meta_free(&meta), dav_store_close(vs),
                nc_version_fail(resp, 404, &tree, has_tree, &self));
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
    dav_nc_version_t collv;
    memset(&collv, 0, sizeof(collv));
    if (have_self) {
        if (nc_version_write_response(&w, ri->mount, vs, &meta, &self, allprop ? NULL : prop_node,
                                      propname_only && !allprop, vself) != 0)
            failed = 1;
    } else {
        /* the collection row itself: oc:id is the file id */
        collv.rev = (char *)file_id;
        if (nc_version_write_response(&w, ri->mount, vs, &meta, &collv, allprop ? NULL : prop_node,
                                      propname_only && !allprop, vself) != 0)
            failed = 1;
    }
    if (!failed && depth == 1 && meta.kind == DAV_RES_COLLECTION && !have_self) {
        dav_nc_version_t *list = NULL;
        size_t n = 0;
        if (dav_nextcloud_version_list(store, file_id, &list, &n) == 0) {
            for (size_t i = 0; i < n; i++) {
                char kp[DAV_MAX_PATH];
                snprintf(kp, sizeof(kp), "/%s/%s", file_id, list[i].rev);
                char vp[DAV_MAX_PATH];
                snprintf(vp, sizeof(vp), "/%s/%s", file_id, list[i].rev);
                dav_meta_t km;
                dav_meta_init(&km);
                if (vs->ops->stat(vs, kp, &km) == DAV_OK &&
                    nc_version_write_response(&w, ri->mount, vs, &km, &list[i],
                                              allprop ? NULL : prop_node, propname_only && !allprop,
                                              vp) != 0)
                    failed = 1;
                dav_meta_free(&km);
                if (failed)
                    break;
            }
            dav_nextcloud_version_list_free(list, n);
        } else {
            failed = 1;
        }
    }
    dav_meta_free(&meta);
    dav_store_close(vs);
    (void)davw_close(&w, "D:multistatus");
    if (has_tree)
        ad_xml_free(&tree);
    if (failed || ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    dav_nextcloud_version_free(&self);
    return DAV_OK;
}

/* PROPFIND on the bare versions root and on the restore
 * collection: synthetic collections listing the two areas (bare)
 * or answering empty (restore). Mirrors the trash bare root. */
static dav_err_t nc_version_propfind_root(dav_store_t *store, const dav_request_t *req,
                                          nc_route_info_t *ri, bool bare, dav_response_t *resp) {
    (void)store;
    const char *dh = dav_request_header(req, "Depth");
    int depth = 1;
    if (dh) {
        if (strcmp(dh, "0") == 0)
            depth = 0;
        else if (strcmp(dh, "1") == 0)
            depth = 1;
        else if (strcasecmp(dh, "infinity") == 0) {
            resp->status = 403;
            return DAV_OK;
        } else {
            resp->status = 400;
            return DAV_OK;
        }
    }
    ad_xml_tree_t tree;
    memset(&tree, 0, sizeof(tree));
    bool has_tree = false;
    const ad_xml_node_t *prop_node = NULL;
    bool propname_only = false;
    bool allprop = true;
    if (req->has_body && req->body_len > 0) {
        if (ad_xml_parse(req->body, req->body_len, NULL, &tree, NULL) != 0) {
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
    }
    dav_store_t *vs = nc_open_versions_store(store);
    if (!vs) {
        if (has_tree)
            ad_xml_free(&tree);
        resp->status = 501;
        return DAV_OK;
    }
    /* selected props from the tree (replaces the dummy reads) */
    if (has_tree) {
        const ad_xml_node_t *root = tree.root;
        const ad_xml_node_t *pn = ad_xml_child(root, "prop");
        const ad_xml_node_t *pname = ad_xml_child(root, "propname");
        const ad_xml_node_t *ap = ad_xml_child(root, "allprop");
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
    dav_meta_t meta;
    dav_meta_init(&meta);
    meta.path = xstrdup("/");
    meta.kind = DAV_RES_COLLECTION;
    if (!meta.path)
        failed = 1;
    /* The self row: displayname is the user at the bare root, the
     * area name on an area collection. Collect against a non-root
     * sentinel path ("/" would read as a principal collection to
     * dav_collect_props) and render at the URL-space root. */
    if (!failed) {
        const char *dn = bare ? ri->user : ri->ver_area;
        dav_meta_t cmeta = meta;
        cmeta.path = xstrdup("/.version-root");
        if (!cmeta.path)
            failed = 1;
        else if (nc_version_write_response_dn(&w, ri->mount, vs, &cmeta, NULL,
                                              allprop ? NULL : prop_node, propname_only && !allprop,
                                              "/", dn) != 0)
            failed |= 2; /* self-row render failed (distinct from OOM) */
        dav_meta_free(&cmeta);
    }
    if (!failed && depth == 1) {
        if (bare) {
            const char *areas[2] = {"/versions", "/restore"};
            for (int a = 0; a < 2 && !failed; a++) {
                dav_meta_t am;
                dav_meta_init(&am);
                am.path = xstrdup(areas[a]);
                am.kind = DAV_RES_COLLECTION;
                if (!am.path) {
                    failed = 1;
                    break;
                }
                if (nc_version_write_response_dn(
                        &w, ri->mount, vs, &am, NULL, allprop ? NULL : prop_node,
                        propname_only && !allprop, areas[a], areas[a] + 1) != 0)
                    failed = 1;
                dav_meta_free(&am);
            }
        }
    }
    dav_meta_free(&meta);
    dav_store_close(vs);
    (void)davw_close(&w, "D:multistatus");
    if (has_tree)
        ad_xml_free(&tree);
    if (failed || ad_xmlw_done(&w) != 0) {
        resp->status = 500;
        ad_buf_clear(&resp->body);
    }
    return DAV_OK;
}

/* Restore one version: snapshot the current contents first (the
 * pre-restore generation stays reachable too), then copy the
 * snapshot over the recorded location. Returns DAV_OK always with
 * resp->status set. */
static dav_err_t nc_version_restore_one(dav_store_t *store, const char *file_id, const char *rev,
                                        dav_response_t *resp) {
    dav_nc_version_t v;
    int rr = nc_version_resolve(store, file_id, rev, &v);
    if (rr > 0) {
        resp->status = 404;
        return DAV_OK;
    }
    if (rr < 0) {
        resp->status = 500;
        return DAV_OK;
    }
    dav_nextcloud_version_free(&v);
    char loc[DAV_MAX_PATH];
    int lr = dav_nextcloud_version_location(store, file_id, loc, sizeof(loc));
    if (lr != 0) {
        resp->status = 404;
        return DAV_OK;
    }
    const char *root = nc_store_root(store);
    if (!root) {
        resp->status = 501;
        return DAV_OK;
    }
    /* the location must still be a file (a deleted or replaced-by-
     * collection target reads as a conflict) */
    dav_meta_t lm;
    dav_meta_init(&lm);
    dav_err_t le = store->ops->stat(store, loc, &lm);
    bool live_file = le == DAV_OK && lm.kind == DAV_RES_FILE;
    dav_meta_free(&lm);
    if (!live_file) {
        resp->status = 409;
        return DAV_OK;
    }
    (void)nc_version_snapshot(store, loc);
    char src[DAV_MAX_PATH + 512];
    char dst[DAV_MAX_PATH + 512];
    if (nc_version_file_path(store, file_id, rev, src, sizeof(src)) != 0 ||
        snprintf(dst, sizeof(dst), "%s%s", root, loc) >= (int)sizeof(dst)) {
        resp->status = 500;
        return DAV_OK;
    }
    if (nc_version_copy_file(src, dst) != 0) {
        resp->status = 500;
        return DAV_OK;
    }
    (void)nc_version_meta_write(store, file_id, loc);
    resp->status = 201;
    return DAV_OK;
}

/* Versions routes: PROPFIND collections/nodes, GET/HEAD downloads,
 * MOVE restore, DELETE one version. Everything else is 405. */
static dav_err_t nc_handle_versions(dav_store_t *store, const dav_nextcloud_options_t *options,
                                    const dav_request_t *req, nc_route_info_t *ri,
                                    dav_response_t *resp) {
    const char *method = req->method ? req->method : "";
    bool is_restore_area = strcmp(ri->ver_area, "restore") == 0;

    /* the bare user root and the area collections have no file id;
     * only a present-but-malformed id 404s up front */
    if (ri->ver_fileid[0] && !nc_version_id_ok(ri->ver_fileid)) {
        resp->status = 404;
        return DAV_OK;
    }
    if (is_restore_area) {
        if (strcmp(method, "MOVE") == 0) {
            char dstbuf[DAV_MAX_PATH];
            nc_route_info_t dri;
            if (nc_parse_destination(req, dstbuf, sizeof(dstbuf)) &&
                nc_route_r(options, req, dstbuf, &dri) == NC_ROUTE_VERSIONS &&
                strcmp(dri.ver_area, "restore") == 0 && ri->ver_rev[0] &&
                strcmp(dri.ver_fileid, ri->ver_fileid) == 0) {
                return nc_version_restore_one(store, ri->ver_fileid, ri->ver_rev, resp);
            }
            resp->status = 400;
            return DAV_OK;
        }
        if (strcmp(method, "PROPFIND") == 0 && !ri->ver_fileid[0])
            return nc_version_propfind_root(store, req, ri, false, resp);
        resp->status = 404;
        return DAV_OK;
    }
    /* versions area */
    if (strcmp(method, "PROPFIND") == 0) {
        if (ri->ver_fileid[0]) {
            return nc_version_propfind_file(store, req, ri, ri->ver_fileid,
                                            ri->ver_rev[0] ? ri->ver_rev : NULL, resp);
        }
        /* bare user root lists the two areas; the versions area
         * collection itself answers as an empty root */
        /* bare user root: the mount ends at the user segment
         * ({mount}/versions/{user}); the area form ends in
         * "/versions" or "/restore" and must not list the areas */
        size_t mlen = strlen(ri->mount);
        bool ends_area = (mlen >= 9 && strcmp(ri->mount + mlen - 9, "/versions") == 0) ||
                         (mlen >= 8 && strcmp(ri->mount + mlen - 8, "/restore") == 0);
        bool bare = !ends_area;
        return nc_version_propfind_root(store, req, ri, bare, resp);
    }
    if (strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) {
        if (!ri->ver_rev[0]) {
            resp->status = 405;
            dav_response_set_header(resp, "Allow", "PROPFIND");
            return DAV_OK;
        }
        dav_nc_version_t v;
        int rr = nc_version_resolve(store, ri->ver_fileid, ri->ver_rev, &v);
        if (rr > 0) {
            resp->status = 404;
            return DAV_OK;
        }
        if (rr < 0) {
            resp->status = 500;
            return DAV_OK;
        }
        dav_nextcloud_version_free(&v);
        dav_store_t *vs = nc_open_versions_store(store);
        if (!vs) {
            resp->status = 501;
            return DAV_OK;
        }
        dav_request_t r = *req;
        char spath[DAV_MAX_PATH];
        snprintf(spath, sizeof(spath), "/%s/%s", ri->ver_fileid, ri->ver_rev);
        char *orig = r.path;
        r.path = xstrdup(spath);
        if (!r.path)
            return (dav_store_close(vs), DAV_ERR_NOMEM);
        (void)dav_dispatch(vs, &r, ri->mount, resp);
        free(r.path);
        r.path = orig;
        dav_store_close(vs);
        return DAV_OK;
    }
    if (strcmp(method, "MOVE") == 0) {
        /* Only the restore destination is meaningful: source is a
         * version node, Destination is {mount}/restore/{fileId}. */
        char dstbuf[DAV_MAX_PATH];
        nc_route_info_t dri;
        if (ri->ver_rev[0] && nc_parse_destination(req, dstbuf, sizeof(dstbuf)) &&
            nc_route_r(options, req, dstbuf, &dri) == NC_ROUTE_VERSIONS &&
            strcmp(dri.ver_area, "restore") == 0 && strcmp(dri.ver_fileid, ri->ver_fileid) == 0) {
            return nc_version_restore_one(store, ri->ver_fileid, ri->ver_rev, resp);
        }
        resp->status = 400;
        return DAV_OK;
    }
    if (strcmp(method, "DELETE") == 0) {
        if (!ri->ver_rev[0]) {
            /* a whole file's history is not deletable at once */
            resp->status = 405;
            dav_response_set_header(resp, "Allow", "PROPFIND, GET, HEAD, MOVE, DELETE");
            return DAV_OK;
        }
        dav_nc_version_t v;
        int rr = nc_version_resolve(store, ri->ver_fileid, ri->ver_rev, &v);
        if (rr > 0) {
            resp->status = 404;
            return DAV_OK;
        }
        if (rr < 0) {
            resp->status = 500;
            return DAV_OK;
        }
        dav_nextcloud_version_free(&v);
        dav_store_t *vs = nc_open_versions_store(store);
        if (!vs) {
            resp->status = 501;
            return DAV_OK;
        }
        char spath[DAV_MAX_PATH];
        snprintf(spath, sizeof(spath), "/%s/%s", ri->ver_fileid, ri->ver_rev);
        dav_err_t e = vs->ops->remove(vs, spath);
        dav_store_close(vs);
        resp->status = e == DAV_OK ? 204 : dav_status_for_err(e);
        return DAV_OK;
    }
    resp->status = 405;
    dav_response_set_header(resp, "Allow", "PROPFIND, GET, HEAD, MOVE, DELETE");
    return DAV_OK;
}

void dav_nextcloud_version_free(dav_nc_version_t *v) {
    if (!v)
        return;
    free(v->rev);
    free(v->etag);
    v->rev = NULL;
    v->etag = NULL;
}

void dav_nextcloud_version_list_free(dav_nc_version_t *list, size_t n) {
    if (!list)
        return;
    for (size_t i = 0; i < n; i++)
        dav_nextcloud_version_free(&list[i]);
    free(list);
}

/* ------------------------------------------------------------------ */
/* dispatch                                                           */
/* ------------------------------------------------------------------ */

/* ------------------------------------------------------------------ */
/* public links (Tier 2, DESIGN Sec. 10)                              */
/* ------------------------------------------------------------------ */

/*
 * The grant store itself lives in publiclinks.c; this section is
 * the wire surface: the anonymous /public.php/dav/files/{token}
 * mount and the owner OCS Sharing API (shareType=3 only). The
 * public mount is confined to the grant root: the tail below the
 * token is joined under the granted store path, and every method
 * runs through ordinary DAV dispatch on that subtree with the
 * public mount as its prefix. Read-only grants reject writes
 * with 403 before dispatch; read-write grants report the full
 * owner permission set. Unknown or expired tokens answer 404
 * (adapters only bypass auth for a live token; a request that
 * reaches dispatch with a dead token still 404s here).
 *
 * The OCS surface is scoped to the caller's own grant file:
 * GET lists own links, POST mints (path/shareType=3/permissions/
 * expireDate/name; a malformed or past expireDate is a 400 OCS
 * error, never a silently permanent link), PUT updates
 * expireDate/permissions/name, DELETE revokes. The caller is
 * options->user when pinned, else req.principal, else the
 * "user" query field is not trusted - no caller, no surface.
 */

static const char *nc_public_dir(const dav_nextcloud_options_t *options) {
    const char *d = options && options->public_links_dir ? options->public_links_dir : NULL;
    return d && d[0] ? d : NULL;
}

static bool nc_public_token_charset(const char *tok) {
    if (!tok || !tok[0] || strlen(tok) > 128)
        return false;
    for (const char *p = tok; *p; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
            return false;
    }
    return true;
}

/* Decode the password half of an "Authorization: Basic ..." value.
 * Returns a malloc'd password (possibly empty) or NULL when the
 * header is absent/malformed. The user half is ignored: upstream
 * accepts any user name ("anonymous") with the link password. */
static char *nc_public_basic_password(const dav_request_t *req) {
    const char *auth = dav_request_header(req, "Authorization");
    if (!auth || strncasecmp(auth, "Basic ", 6) != 0)
        return NULL;
    const char *b64 = auth + 6;
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t cap = strlen(b64) * 3 / 4 + 4;
    char *decoded = malloc(cap);
    if (!decoded)
        return NULL;
    size_t dn = 0;
    uint32_t acc = 0;
    int nbits = 0;
    for (const char *q = b64; *q; q++) {
        if (*q == '=')
            break;
        const char *hit = strchr(tbl, *q);
        if (!hit) {
            free(decoded);
            return NULL;
        }
        acc = (acc << 6) | (uint32_t)(hit - tbl);
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            if (dn + 1 >= cap) {
                free(decoded);
                return NULL;
            }
            decoded[dn++] = (char)((acc >> nbits) & 0xFF);
        }
    }
    decoded[dn] = '\0';
    /* the candidate is the part after the first ':' (whole string
     * when the credentials carry no colon) */
    char *colon = strchr(decoded, ':');
    char *pw = colon ? xstrdup(colon + 1) : xstrdup(decoded);
    free(decoded);
    return pw;
}

/* True when the request carries the password for a protected
 * grant (Basic, user part ignored). */
static bool nc_public_password_ok(const dav_request_t *req, const dav_nc_public_link_t *link) {
    if (!dav_nextcloud_public_link_protected(link))
        return true;
    char *pw = nc_public_basic_password(req);
    if (!pw)
        return false;
    bool ok = dav_nextcloud_public_password_verify(link->password_hash, pw);
    memset(pw, 0, strlen(pw));
    free(pw);
    return ok;
}

/* Anonymous mount handler: ri carries the token (pub_token)
 * and the tail below it (store_path, "/" for the grant root
 * itself). The grant root is served from a sub-store rooted at
 * the granted directory, so ordinary dispatch sees the tail as
 * the store path and hrefs stay under the token mount. */
/* Owner store for a public grant: in per-user mode the grant
 * path is relative to the owner's delegate, resolved through
 * the adapter callback; otherwise the dispatch store itself.
 * Returns NULL when the callback declines (handler answers 404). */
static dav_store_t *nc_public_owner_store(dav_store_t *dispatch,
                                          const dav_nextcloud_options_t *options,
                                          const dav_nc_public_link_t *link) {
    if (options && options->store_for_owner)
        return options->store_for_owner(options->store_for_owner_ud,
                                        link && link->owner ? link->owner : "");
    return dispatch;
}

static dav_err_t nc_handle_public(dav_store_t *store, const dav_nextcloud_options_t *options,
                                  const dav_request_t *req, nc_route_info_t *ri,
                                  dav_response_t *resp) {
    const char *dir = nc_public_dir(options);
    if (!dir) {
        resp->status = 404;
        return DAV_OK;
    }
    dav_nc_public_link_t link;
    int rr = dav_nextcloud_public_resolve_token(dir, ri->pub_token, (int64_t)time(NULL), &link);
    if (rr == DAV_NC_PUB_ERR_NOTFOUND || rr == DAV_NC_PUB_ERR_INVALID) {
        resp->status = 404;
        return DAV_OK;
    }
    if (rr != DAV_NC_PUB_OK) {
        resp->status = 500;
        return DAV_OK;
    }
    /* Password-protected grant: the candidate rides the Basic
     * password slot; missing/wrong answers 401 + challenge so
     * clients prompt and retry (upstream behavior). */
    if (dav_nextcloud_public_link_protected(&link) && !nc_public_password_ok(req, &link)) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 401;
        dav_response_set_header(resp, "WWW-Authenticate", "Basic realm=\"public\"");
        return DAV_OK;
    }
    const char *method = req->method ? req->method : "";
    bool is_write = strcmp(method, "PUT") == 0 || strcmp(method, "DELETE") == 0 ||
                    strcmp(method, "MKCOL") == 0 || strcmp(method, "MOVE") == 0 ||
                    strcmp(method, "COPY") == 0 || strcmp(method, "PROPPATCH") == 0 ||
                    strcmp(method, "LOCK") == 0 || strcmp(method, "UNLOCK") == 0;
    bool readonly = !(link.permissions && strcmp(link.permissions, "rw") == 0);
    if (is_write && readonly) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 403;
        return DAV_OK;
    }
    dav_store_t *owner_store = nc_public_owner_store(store, options, &link);
    if (!owner_store) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 404;
        return DAV_OK;
    }
    const char *root = nc_store_root(owner_store);
    if (!root) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 501; /* public mount needs an fs-backed store */
        return DAV_OK;
    }
    /* locate the grant root in the owner's store (per-user mode:
     * grant paths are delegate-relative) */
    dav_meta_t gm;
    dav_meta_init(&gm);
    dav_err_t ge = owner_store->ops->stat(owner_store, link.path, &gm);
    bool grant_coll = ge == DAV_OK && gm.kind == DAV_RES_COLLECTION;
    dav_meta_free(&gm);
    if (ge != DAV_OK) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 404;
        return DAV_OK;
    }
    const char *tail = ri->store_path; /* "/" or "/sub/..." */
    char subroot[DAV_MAX_PATH + 512];
    char subpath[DAV_MAX_PATH];
    if (grant_coll) {
        if (snprintf(subroot, sizeof(subroot), "%s%s", root, link.path) >= (int)sizeof(subroot)) {
            dav_nextcloud_public_link_free(&link);
            resp->status = 500;
            return DAV_OK;
        }
        snprintf(subpath, sizeof(subpath), "%s", tail);
    } else {
        /* file grant: only the file itself is addressable */
        if (strcmp(tail, "/") != 0) {
            dav_nextcloud_public_link_free(&link);
            resp->status = 404;
            return DAV_OK;
        }
        const char *slash = strrchr(link.path, '/');
        if (!slash)
            slash = link.path;
        int n = slash == link.path ? snprintf(subroot, sizeof(subroot), "%s", root)
                                   : snprintf(subroot, sizeof(subroot), "%s%.*s", root,
                                              (int)(slash - link.path), link.path);
        if (n < 0 || (size_t)n >= sizeof(subroot)) {
            dav_nextcloud_public_link_free(&link);
            resp->status = 500;
            return DAV_OK;
        }
        snprintf(subpath, sizeof(subpath), "/%s", slash + 1);
    }
    dav_err_t oerr = DAV_OK;
    dav_store_t *sub = dav_store_open_fs(subroot, &oerr);
    if (!sub) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 501;
        return DAV_OK;
    }
    dav_request_t r = *req;
    char *orig = r.path;
    r.path = xstrdup(subpath);
    if (!r.path) {
        dav_store_close(sub);
        dav_nextcloud_public_link_free(&link);
        return DAV_ERR_NOMEM;
    }
    (void)dav_dispatch(sub, &r, ri->mount, resp);
    free(r.path);
    r.path = orig;
    if ((strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0) && resp->status == 200) {
        dav_meta_t m;
        dav_meta_init(&m);
        bool coll = sub->ops->stat(sub, subpath, &m) == DAV_OK && m.kind == DAV_RES_COLLECTION;
        dav_meta_free(&m);
        dav_response_set_header(resp, "X-NC-Permissions",
                                dav_nextcloud_public_link_permissions(&link, coll));
        if (link.owner && link.owner[0])
            dav_response_set_header(resp, "X-NC-OwnerId", link.owner);
    }
    dav_store_close(sub);
    dav_nextcloud_public_link_free(&link);
    return DAV_OK;
}

/* Resolve the grant for a public-chunk/bulk request, enforcing
 * the same gates as the plain mount: live token (404), link
 * password (401), collection grant (409), read-write (403).
 * On success *link owns the record and returns 0; otherwise
 * returns -1 with resp filled (link left clean). */
static int nc_public_resolve_grant(dav_store_t *store, const dav_nextcloud_options_t *options,
                                   const dav_request_t *req, nc_route_info_t *ri,
                                   dav_nc_public_link_t *link, dav_response_t *resp) {
    (void)store;
    const char *dir = nc_public_dir(options);
    if (!dir) {
        resp->status = 404;
        return -1;
    }
    int rr = dav_nextcloud_public_resolve_token(dir, ri->pub_token, (int64_t)time(NULL), link);
    if (rr == DAV_NC_PUB_ERR_NOTFOUND || rr == DAV_NC_PUB_ERR_INVALID) {
        resp->status = 404;
        return -1;
    }
    if (rr != DAV_NC_PUB_OK) {
        resp->status = 500;
        return -1;
    }
    if (dav_nextcloud_public_link_protected(link) && !nc_public_password_ok(req, link)) {
        dav_nextcloud_public_link_free(link);
        resp->status = 401;
        dav_response_set_header(resp, "WWW-Authenticate", "Basic realm=\"public\"");
        return -1;
    }
    if (!link->permissions || strcmp(link->permissions, "rw") != 0) {
        dav_nextcloud_public_link_free(link);
        resp->status = 403;
        return -1;
    }
    return 0;
}

/* Token-scoped upload-session path inside the main upload store:
 * "/public-links/{token}/{id}". The segment sits outside the
 * user namespace (authenticated sessions live under /{user}/),
 * and unlike a dot name it passes the fs store's segment
 * validation, which rejects leading dots. */
static int nc_public_session_path(const char *token, const char *id, char *out, size_t outcap) {
    if (!token || !id || strchr(token, '/') || strchr(id, '/') || !id[0])
        return -1;
    int n = snprintf(out, outcap, "/public-links/%s/%s", token, id);
    return n < 0 || (size_t)n >= outcap ? -1 : 0;
}

/* Chunking v2 on the public mount (token-scoped sessions in the
 * main upload store). Mirrors the authenticated uploads area:
 * MKCOL creates, PUT stores a numbered chunk, MOVE .file
 * assembles under the grant root. Destination must name a path
 * under this same token mount; the tail is joined under the
 * grant root with the usual confinement (collection grants
 * only - a file grant has nowhere to assemble into). */
static dav_err_t nc_handle_pub_uploads(dav_store_t *store, const dav_nextcloud_options_t *options,
                                       const dav_request_t *req, nc_route_info_t *ri,
                                       dav_response_t *resp) {
    dav_nc_public_link_t link;
    if (nc_public_resolve_grant(store, options, req, ri, &link, resp) != 0)
        return DAV_OK;
    dav_store_t *owner_store = nc_public_owner_store(store, options, &link);
    if (!owner_store) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 404;
        return DAV_OK;
    }
    const char *root = nc_store_root(owner_store);
    if (!root) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 501;
        return DAV_OK;
    }
    dav_meta_t gm;
    dav_meta_init(&gm);
    dav_err_t ge = owner_store->ops->stat(owner_store, link.path, &gm);
    bool grant_coll = ge == DAV_OK && gm.kind == DAV_RES_COLLECTION;
    dav_meta_free(&gm);
    if (ge != DAV_OK) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 404;
        return DAV_OK;
    }
    if (!grant_coll) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 409; /* chunked assembly needs a directory grant */
        return DAV_OK;
    }
    dav_store_t *up = nc_open_upload_store(owner_store);
    if (!up) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 501;
        return DAV_OK;
    }
    char session[DAV_MAX_PATH];
    if (nc_public_session_path(ri->pub_token, ri->pub_upload_id, session, sizeof(session)) != 0) {
        dav_store_close(up);
        dav_nextcloud_public_link_free(&link);
        resp->status = 400;
        return DAV_OK;
    }
    const char *method = req->method ? req->method : "";
    /* store path inside the session: ri->store_path is the tail
     * after /uploads/{id} ("/", "/3", "/.file") */
    char spath[DAV_MAX_PATH];
    if (strcmp(ri->store_path, "/") == 0) {
        snprintf(spath, sizeof(spath), "%s", session);
    } else {
        /* length-checked join: a session path plus an over-long
         * tail cannot be named, so it reads as a bad request
         * rather than a truncated store path */
        size_t sl = strlen(session);
        size_t tl = strlen(ri->store_path);
        if (sl + tl >= sizeof(spath)) {
            dav_store_close(up);
            dav_nextcloud_public_link_free(&link);
            resp->status = 400;
            return DAV_OK;
        }
        memcpy(spath, session, sl);
        memcpy(spath + sl, ri->store_path, tl + 1);
    }

    if (strcmp(method, "MKCOL") == 0) {
        if (!dav_request_header(req, "Destination")) {
            resp->status = 400;
        } else if (nc_exists(up, spath)) {
            resp->status = 405;
        } else {
            /* ensure /public-links/{token} then the session */
            char tdir[DAV_MAX_PATH];
            snprintf(tdir, sizeof(tdir), "/public-links/%s", ri->pub_token);
            dav_meta_t tm;
            dav_meta_init(&tm);
            if (up->ops->stat(up, tdir, &tm) != DAV_OK) {
                dav_meta_free(&tm);
                (void)up->ops->mkcol(up, "/public-links");
                (void)up->ops->mkcol(up, tdir);
            } else {
                dav_meta_free(&tm);
            }
            dav_err_t e = up->ops->mkcol(up, spath);
            resp->status = (e == DAV_OK) ? 201 : dav_status_for_err(e);
        }
    } else if (strcmp(method, "PUT") == 0) {
        /* chunk PUT: basename must be numeric 1..10000 */
        size_t bl = 0;
        const char *bn = ad_path_basename(spath, &bl);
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
            dav_err_t e =
                up->ops->write_new(up, spath, req->body ? req->body : "", req->body_len, &outm);
            dav_meta_free(&outm);
            if (e != DAV_OK) {
                resp->status = dav_status_for_err(e);
            } else {
                resp->status = 201;
                (void)nc_set_mtime(up, session, (int64_t)time(NULL));
            }
        }
    } else if (strcmp(method, "MOVE") == 0) {
        size_t bl = 0;
        const char *bn = ad_path_basename(spath, &bl);
        bool is_file_final = bl == 5 && memcmp(bn, ".file", 5) == 0;
        if (!is_file_final) {
            resp->status = 400;
        } else if (!nc_exists(up, session)) {
            resp->status = 404;
        } else {
            /* Destination must stay under this token mount: parse
             * it, re-route, and join the tail under the grant. */
            char dst[DAV_MAX_PATH];
            nc_route_info_t dri;
            if (!nc_parse_destination(req, dst, sizeof(dst)) ||
                nc_route(options, dst, &dri) != NC_ROUTE_PUBLIC ||
                strcmp(dri.pub_token, ri->pub_token) != 0) {
                resp->status = 400;
            } else {
                char dest[DAV_MAX_PATH];
                if (strcmp(link.path, "/") == 0)
                    snprintf(dest, sizeof(dest), "%s", dri.store_path);
                else
                    snprintf(dest, sizeof(dest), "%s%s", link.path, dri.store_path);
                /* parent must exist inside the grant */
                char parent[DAV_MAX_PATH];
                size_t pbl = 0;
                const char *pbn = ad_path_basename(dest, &pbl);
                size_t plen = (size_t)(pbn - dest);
                if (plen <= 1)
                    snprintf(parent, sizeof(parent), "/");
                else {
                    size_t n = plen - 1;
                    if (n >= sizeof(parent))
                        n = sizeof(parent) - 1;
                    memcpy(parent, dest, n);
                    parent[n] = '\0';
                }
                dav_meta_t pm;
                dav_meta_init(&pm);
                bool pok = owner_store->ops->stat(owner_store, parent, &pm) == DAV_OK &&
                           pm.kind == DAV_RES_COLLECTION;
                dav_meta_free(&pm);
                if (!pok) {
                    resp->status = 409;
                } else {
                    bool existed = nc_exists(owner_store, dest);
                    if (existed)
                        (void)nc_version_snapshot(owner_store, dest);
                    int st = 0;
                    if (nc_assemble(up, owner_store, session, dest, &st) != 0) {
                        resp->status = st ? st : 500;
                    } else {
                        bool bad = false;
                        const char *cs = dav_request_header(req, "OC-Checksum");
                        if (cs) {
                            ad_buf_t whole;
                            ad_buf_init(&whole);
                            dav_meta_t wm;
                            dav_meta_init(&wm);
                            if (owner_store->ops->read_all(owner_store, dest, &whole, &wm) ==
                                    DAV_OK &&
                                !nc_checksum_matches(cs, whole.data, whole.len))
                                bad = true;
                            dav_meta_free(&wm);
                            ad_buf_free(&whole);
                            if (!bad) {
                                nc_alg_t a = NC_ALG_NONE;
                                char hex[256];
                                char norm[288];
                                if (nc_parse_checksum(cs, &a, hex, sizeof(hex)) == 0) {
                                    snprintf(norm, sizeof(norm), "%s:%s", nc_alg_name(a, true),
                                             hex);
                                    (void)nc_set_checksum(owner_store, dest, norm);
                                }
                            }
                        }
                        if (bad) {
                            (void)owner_store->ops->remove(owner_store, dest);
                            resp->status = 400;
                        } else {
                            const char *mt = dav_request_header(req, "X-OC-MTime");
                            if (mt) {
                                int64_t v = 0;
                                if (nc_parse_i64(mt, &v) && v >= 0) {
                                    (void)nc_set_mtime(owner_store, dest, v);
                                    dav_response_set_header(resp, "X-OC-MTime", "accepted");
                                }
                            }
                            const char *xh = dav_request_header(req, "X-Hash");
                            if (xh && xh[0]) {
                                ad_buf_t whole;
                                ad_buf_init(&whole);
                                dav_meta_t wm;
                                dav_meta_init(&wm);
                                if (owner_store->ops->read_all(owner_store, dest, &whole, &wm) ==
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
                                char *id = nc_ensure_id(owner_store, dest);
                                if (id) {
                                    dav_response_set_header(resp, "OC-FileId", id);
                                    free(id);
                                }
                                dav_meta_t m;
                                dav_meta_init(&m);
                                if (owner_store->ops->stat(owner_store, dest, &m) == DAV_OK &&
                                    m.etag)
                                    dav_response_set_header(resp, "OC-Etag", m.etag);
                                dav_meta_free(&m);
                            }
                            (void)nc_remove_tree(up, session);
                        }
                    }
                }
            }
        }
    } else if (strcmp(method, "DELETE") == 0) {
        if (strcmp(spath, session) == 0) {
            dav_err_t e = nc_exists(up, session) ? nc_remove_tree(up, session) : DAV_ERR_NOTFOUND;
            resp->status = (e == DAV_OK) ? 204 : dav_status_for_err(e);
        } else {
            dav_err_t e = up->ops->remove(up, spath);
            resp->status = (e == DAV_OK) ? 204 : dav_status_for_err(e);
        }
    } else {
        /* GET/HEAD/PROPFIND and everything else: intermediate
         * uploads are not readable */
        resp->status = 403;
    }
    dav_store_close(up);
    dav_nextcloud_public_link_free(&link);
    return DAV_OK;
}

/* Public-mount resolver context for bulk parts. */
typedef struct {
    const dav_nextcloud_options_t *options;
    const char *token;      /* expected grant token */
    const char *grant_path; /* store path of the grant root */
} nc_pub_bulk_ctx_t;

/* Resolve one part's X-File-Path under the token mount: the raw
 * value names a path below this same token mount (the desktop
 * client sends the full remote path); anything else - other
 * mounts, other tokens, traversal - is an invalid path row. */
static int nc_bulk_resolve_public(void *ctx, const char *raw, char *out, size_t outcap) {
    nc_pub_bulk_ctx_t *c = ctx;
    char norm[DAV_MAX_PATH];
    nc_route_info_t tri;
    if (dav_normalize_path(raw, norm, sizeof(norm)) != 0)
        return -1;
    if (nc_route(c->options, norm, &tri) != NC_ROUTE_PUBLIC)
        return -1;
    if (strcmp(tri.pub_token, c->token) != 0)
        return -1;
    if (strcmp(c->grant_path, "/") == 0)
        snprintf(out, outcap, "%s", tri.store_path);
    else
        snprintf(out, outcap, "%s%s", c->grant_path, tri.store_path);
    if (out[0] != '/' || strcmp(out, "/") == 0)
        return -1;
    return 0;
}

/* Bulk upload on the public mount (POST {token}/bulk): same
 * multipart parser and per-part semantics as the authenticated
 * bulk endpoint, with part targets confined under this token's
 * grant root. Read-write collection grants only. */
static dav_err_t nc_handle_pub_bulk(dav_store_t *store, const dav_nextcloud_options_t *options,
                                    const dav_request_t *req, nc_route_info_t *ri,
                                    dav_response_t *resp) {
    const char *method = req->method ? req->method : "";
    if (strcmp(method, "POST") != 0) {
        resp->status = 405;
        dav_response_set_header(resp, "Allow", "POST");
        return DAV_OK;
    }
    dav_nc_public_link_t link;
    if (nc_public_resolve_grant(store, options, req, ri, &link, resp) != 0)
        return DAV_OK;
    dav_store_t *owner_store = nc_public_owner_store(store, options, &link);
    if (!owner_store) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 404;
        return DAV_OK;
    }
    dav_meta_t gm;
    dav_meta_init(&gm);
    dav_err_t ge = owner_store->ops->stat(owner_store, link.path, &gm);
    bool grant_coll = ge == DAV_OK && gm.kind == DAV_RES_COLLECTION;
    dav_meta_free(&gm);
    if (ge != DAV_OK) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 404;
        return DAV_OK;
    }
    if (!grant_coll) {
        dav_nextcloud_public_link_free(&link);
        resp->status = 409;
        return DAV_OK;
    }
    nc_pub_bulk_ctx_t ctx;
    ctx.options = options;
    ctx.token = ri->pub_token;
    ctx.grant_path = link.path;
    dav_err_t rc = nc_bulk_run(owner_store, options, req, resp, nc_bulk_resolve_public, &ctx);
    dav_nextcloud_public_link_free(&link);
    return rc;
}

/* ---- OCS sharing (public links only) ---- */

static bool nc_ocs_gate(const dav_request_t *req, dav_response_t *resp, bool json,
                        const nc_route_info_t *ri) {
    const char *ocs = dav_request_header(req, "OCS-APIRequest");
    if (ocs && strcasecmp(ocs, "true") == 0)
        return true;
    resp->status = 412;
    dav_response_set_header(resp, "Content-Type",
                            json ? "application/json; charset=utf-8"
                                 : "application/xml; charset=utf-8");
    if (json) {
        char code[32];
        snprintf(code, sizeof(code), "%d", nc_ocs_csrf_code(ri));
        (void)ad_buf_append_str(&resp->body,
                                "{\"ocs\":{\"meta\":{\"status\":\"error\",\"statuscode\":");
        (void)ad_buf_append_str(&resp->body, code);
        (void)ad_buf_append_str(&resp->body, ",\"message\":\"CSRF check failed\"},\"data\":[]}}");
    } else {
        (void)ad_buf_append_str(
            &resp->body,
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><ocs><meta><status>error</status>");
        nc_xml_num(&resp->body, "statuscode", nc_ocs_csrf_code(ri));
        (void)ad_buf_append_str(&resp->body,
                                "<message>CSRF check failed</message>"
                                "<totalitems></totalitems><itemsperpage></itemsperpage></meta>"
                                "<data/></ocs>");
    }
    return false;
}

/* The authenticated caller for the owner surface: the pinned
 * options user wins, then the adapter-stamped principal. */
static const char *nc_share_caller(const dav_nextcloud_options_t *options,
                                   const dav_request_t *req) {
    if (options && options->user && options->user[0])
        return options->user;
    if (req && req->principal && req->principal[0])
        return req->principal;
    return NULL;
}

/* Parse expireDate "YYYY-MM-DD" (UTC midnight) into epoch.
 * Returns 0 ok, -1 malformed. */
static int nc_parse_expire_date(const char *s, int64_t *out) {
    if (!s || strlen(s) != 10 || s[4] != '-' || s[7] != '-')
        return -1;
    for (int i = 0; i < 10; i++) {
        if (i == 4 || i == 7)
            continue;
        if (s[i] < '0' || s[i] > '9')
            return -1;
    }
    int y = (s[0] - '0') * 1000 + (s[1] - '0') * 100 + (s[2] - '0') * 10 + (s[3] - '0');
    int mo = (s[5] - '0') * 10 + (s[6] - '0');
    int d = (s[8] - '0') * 10 + (s[9] - '0');
    if (mo < 1 || mo > 12 || d < 1 || d > 31)
        return -1;
    struct tm tmv;
    memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = y - 1900;
    tmv.tm_mon = mo - 1;
    tmv.tm_mday = d;
    tmv.tm_hour = 0;
    tmv.tm_min = 0;
    tmv.tm_sec = 0;
    /* days-from-civil (Howard Hinnant), no TZ dependence */
    int64_t yy = y - (mo <= 2);
    int64_t era = (yy >= 0 ? yy : yy - 399) / 400;
    uint64_t yoe = (uint64_t)(yy - era * 400);
    uint64_t doy = (153 * (uint64_t)(mo + (mo > 2 ? -3 : 9)) + 2) / 5 + (uint64_t)d - 1;
    uint64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + (int64_t)doe - 719468;
    *out = days * 86400;
    return 0;
}

static void nc_format_expire_date(int64_t epoch, char *out, size_t outcap) {
    time_t t = (time_t)epoch;
    struct tm tmv;
    gmtime_r(&t, &tmv);
    int y = tmv.tm_year + 1900;
    int mo = tmv.tm_mon + 1;
    int d = tmv.tm_mday;
    /* Clamp the year into the four-digit field so the bounded
     * conversion cannot truncate (gcc -Wformat-truncation with
     * WERROR on this call shape). */
    if (y < 0)
        y = 0;
    if (y > 9999)
        y = 9999;
    if (mo < 1)
        mo = 1;
    if (mo > 12)
        mo = 12;
    if (d < 1)
        d = 1;
    if (d > 31)
        d = 31;
    snprintf(out, outcap, "%04d-%02d-%02d 00:00:00", y, mo, d);
}

/* Minimal form reader: "a=b&c=d" with percent-decoding and '+'. */
typedef struct {
    char *key;
    char *val;
} nc_form_field_t;

static int nc_form_hex(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static char *nc_form_decode(const char *s, size_t len) {
    char *out = malloc(len + 1);
    if (!out)
        return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        if (s[i] == '%' && i + 2 < len && nc_form_hex(s[i + 1]) >= 0 &&
            nc_form_hex(s[i + 2]) >= 0) {
            out[o++] = (char)(nc_form_hex(s[i + 1]) * 16 + nc_form_hex(s[i + 2]));
            i += 2;
        } else if (s[i] == '+') {
            out[o++] = ' ';
        } else {
            out[o++] = s[i];
        }
    }
    out[o] = '\0';
    return out;
}

/* Collect form fields from a urlencoded body. Returns count or
 * -1 OOM. Caller frees with nc_form_free. */
static int nc_form_parse(const char *body, size_t len, nc_form_field_t **out, size_t *nout) {
    *out = NULL;
    *nout = 0;
    size_t cap = 0;
    const char *p = body;
    const char *end = body + len;
    while (p < end) {
        const char *amp = memchr(p, '&', (size_t)(end - p));
        const char *seg_end = amp ? amp : end;
        if (seg_end > p) {
            const char *eq = memchr(p, '=', (size_t)(seg_end - p));
            const char *kend = eq ? eq : seg_end;
            const char *vstart = eq ? eq + 1 : seg_end;
            char *k = nc_form_decode(p, (size_t)(kend - p));
            char *v = nc_form_decode(vstart, (size_t)(seg_end - vstart));
            if (!k || !v) {
                free(k);
                free(v);
                return -1;
            }
            if (*nout == cap) {
                size_t nc2 = cap ? cap * 2 : 8;
                nc_form_field_t *na = realloc(*out, nc2 * sizeof(*na));
                if (!na) {
                    free(k);
                    free(v);
                    return -1;
                }
                *out = na;
                cap = nc2;
            }
            (*out)[*nout].key = k;
            (*out)[*nout].val = v;
            (*nout)++;
        }
        if (!amp)
            break;
        p = amp + 1;
    }
    return 0;
}

static void nc_form_free(nc_form_field_t *f, size_t n) {
    if (!f)
        return;
    for (size_t i = 0; i < n; i++) {
        free(f[i].key);
        free(f[i].val);
    }
    free(f);
}

static const char *nc_form_get(const nc_form_field_t *f, size_t n, const char *key) {
    const char *v = NULL;
    for (size_t i = 0; i < n; i++)
        if (strcmp(f[i].key, key) == 0)
            v = f[i].val; /* last duplicate wins */
    return v;
}

/* ------------------------------------------------------------------ */
/* login flow v2 (Tier 2, DESIGN Sec. 10)                              */
/* ------------------------------------------------------------------ */

/* Flow lifetime, matching upstream (20 minutes). */
#define NC_LOGIN_FLOW_TTL_SECONDS (20LL * 60)

/* Synthetic internal header carrying the request query string
 * ({name}={value}&...), stamped by the adapters: both adapters
 * strip "?..." from the path before dispatch, and the query is
 * the iOS client's only token channel on the poll endpoint. */
#define NC_QUERY_HEADER "X-Alldav-Query"

/* App-password label minted flows carry (visible in
 * alldav-admin app-password list). */
#define NC_LOGIN_FLOW_LABEL "nextcloud-login-flow"

/* Absolute server base URL for the flow documents: scheme+host
 * from the Host header (X-Forwarded-Proto wins for scheme, like
 * the discovery redirect), plus the discovery root ("" or
 * "/prefix"). Root-relative when no usable Host is present.
 * Returns the length written (without NUL). */
static size_t nc_login_base_url(const dav_request_t *req, const dav_nextcloud_options_t *options,
                                char *out, size_t outcap) {
    if (!out || outcap < 2)
        return 0;
    out[0] = '\0';
    char rootbuf[DAV_MAX_PATH];
    const char *root = nc_discovery_root(options, rootbuf, sizeof(rootbuf));
    char hostpart[512];
    int n;
    if (nc_discovery_host(req, hostpart, sizeof(hostpart)))
        n = snprintf(out, outcap, "%s%s", hostpart, root);
    else
        n = snprintf(out, outcap, "%s", root[0] ? root : "/");
    if (n < 0)
        return 0;
    return (size_t)n < outcap ? (size_t)n : outcap - 1;
}

/* The polling sub-resource token: form body first (desktop),
 * then the query header (iOS). Either may be absent. */
static const char *nc_login_poll_token(const dav_request_t *req, nc_form_field_t **f_out,
                                       size_t *nf_out) {
    *f_out = NULL;
    *nf_out = 0;
    const char *tok = NULL;
    if (req->body && req->body_len > 0 &&
        nc_form_parse(req->body, req->body_len, f_out, nf_out) == 0)
        tok = nc_form_get(*f_out, *nf_out, "token");
    if (!tok) {
        /* the query header carries the adapters' stripped
         * "?..." verbatim; parse it with the same form reader
         * (the field list is returned via f_out so the caller
         * frees it uniformly) */
        const char *q = dav_request_header(req, NC_QUERY_HEADER);
        if (q && q[0] && nc_form_parse(q, strlen(q), f_out, nf_out) == 0)
            tok = nc_form_get(*f_out, *nf_out, "token");
    }
    return tok;
}

static dav_err_t nc_handle_login_flow(const dav_nextcloud_options_t *options,
                                      const dav_request_t *req, nc_route_info_t *ri,
                                      dav_response_t *resp) {
    const char *dir = options->login_flow_dir;
    const char *method = req->method ? req->method : "";
    int64_t now = (int64_t)time(NULL);
    char base[DAV_MAX_PATH + 512];

    if (ri->route == NC_ROUTE_LOGIN_INIT) {
        if (strcmp(method, "POST") != 0) {
            resp->status = 405;
            dav_response_set_header(resp, "Allow", "POST");
            return DAV_OK;
        }
        const char *ua = dav_request_header(req, "User-Agent");
        char *poll_token = NULL, *login_token = NULL;
        dav_nc_login_flow_t rec;
        int rc = dav_nextcloud_login_flow_create(dir, ua ? ua : "", now, NC_LOGIN_FLOW_TTL_SECONDS,
                                                 &rec, &poll_token, &login_token);
        if (rc != DAV_NC_FLOW_OK || !poll_token || !login_token) {
            nc_diag(options,
                    "login-flow: init failed rc=%d store=%s (check the store directory "
                    "exists and is writable by the daemon user)",
                    rc, dir ? dir : "(unset)");
            dav_nextcloud_login_flow_free(&rec);
            free(poll_token);
            free(login_token);
            resp->status = 500;
            return DAV_OK;
        }
        dav_nextcloud_login_flow_free(&rec);
        (void)nc_login_base_url(req, options, base, sizeof(base));
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type", "application/json");
        (void)ad_buf_append_str(&resp->body, "{\"poll\":{\"token\":\"");
        (void)nc_json_escape(&resp->body, poll_token);
        (void)ad_buf_append_str(&resp->body, "\",\"endpoint\":\"");
        (void)ad_buf_append_str(&resp->body, base);
        (void)ad_buf_append_str(&resp->body, "/index.php/login/v2/poll\"},\"login\":\"");
        (void)ad_buf_append_str(&resp->body, base);
        (void)ad_buf_append_str(&resp->body, "/index.php/login/v2/flow/");
        (void)ad_buf_append_str(&resp->body, login_token);
        (void)ad_buf_append_str(&resp->body, "\"}");
        free(poll_token);
        free(login_token);
        return DAV_OK;
    }

    if (ri->route == NC_ROUTE_LOGIN_POLL) {
        if (strcmp(method, "POST") != 0) {
            resp->status = 405;
            dav_response_set_header(resp, "Allow", "POST");
            return DAV_OK;
        }
        nc_form_field_t *f = NULL;
        size_t nf = 0;
        const char *tok = nc_login_poll_token(req, &f, &nf);
        const char *ua = dav_request_header(req, "User-Agent");
        dav_nc_login_flow_t rec;
        int rc = tok ? dav_nextcloud_login_flow_consume(dir, tok, ua ? ua : "", now, &rec) : -1;
        if (f)
            nc_form_free(f, nf);
        if (rc != DAV_NC_FLOW_OK) {
            /* pending, unknown, expired, wrong UA: all read as
             * the upstream 404 with an empty JSON document */
            resp->status = 404;
            dav_response_set_header(resp, "Content-Type", "application/json");
            (void)ad_buf_append_str(&resp->body, "[]");
            return DAV_OK;
        }
        (void)nc_login_base_url(req, options, base, sizeof(base));
        const char *server = rec.server && rec.server[0] ? rec.server : base;
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type", "application/json");
        (void)ad_buf_append_str(&resp->body, "{\"server\":\"");
        (void)nc_json_escape(&resp->body, server);
        (void)ad_buf_append_str(&resp->body, "\",\"loginName\":\"");
        (void)nc_json_escape(&resp->body, rec.login_name ? rec.login_name : "");
        (void)ad_buf_append_str(&resp->body, "\",\"appPassword\":\"");
        (void)nc_json_escape(&resp->body, rec.app_password ? rec.app_password : "");
        (void)ad_buf_append_str(&resp->body, "\"}");
        dav_nextcloud_login_flow_free(&rec);
        return DAV_OK;
    }

    if (ri->route == NC_ROUTE_LOGIN_FLOW) {
        if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
            resp->status = 405;
            dav_response_set_header(resp, "Allow", "GET, HEAD");
            return DAV_OK;
        }
        dav_nc_login_flow_t rec;
        int rc = dav_nextcloud_login_flow_login_lookup(dir, ri->login_token, now, &rec);
        if (rc != DAV_NC_FLOW_OK) {
            resp->status = 404;
            dav_response_set_header(resp, "Content-Type", "application/json");
            (void)ad_buf_append_str(&resp->body, "[]");
            return DAV_OK;
        }
        dav_nextcloud_login_flow_free(&rec);
        /* minimal browser grant page: the user authenticates
         * with the same credentials the DAV clients use; the
         * form posts to the grant endpoint on this path */
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type", "text/html; charset=utf-8");
        dav_response_set_header(resp, "Cache-Control", "no-store");
        (void)ad_buf_append_str(&resp->body,
                                "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
                                "<meta name=\"viewport\" content=\"width=device-width, "
                                "initial-scale=1\"><title>Sign in to alldav</title></head><body>"
                                "<h1>Sign in to alldav</h1>"
                                "<p>A Nextcloud client is asking to connect. Enter your "
                                "alldav username and password to grant it access; an app "
                                "password will be issued to the client.</p>"
                                "<form method=\"post\" action=\"");
        (void)ad_buf_append_str(&resp->body, ri->mount);
        (void)ad_buf_append_str(&resp->body, "/grant\">"
                                             "<label>Username <input name=\"user\" "
                                             "autocomplete=\"username\" required></label><br>"
                                             "<label>Password <input name=\"password\" "
                                             "type=\"password\" autocomplete=\"current-password\" "
                                             "required></label><br>"
                                             "<button type=\"submit\">Grant access</button>"
                                             "</form></body></html>\n");
        return DAV_OK;
    }

    /* NC_ROUTE_LOGIN_GRANT */
    if (strcmp(method, "POST") != 0) {
        resp->status = 405;
        dav_response_set_header(resp, "Allow", "POST");
        return DAV_OK;
    }
    if (!options->app_password_dir || !options->app_password_dir[0] || !options->auth_verify) {
        nc_diag(options,
                "login-flow: grant refused 501: app-password store or auth verifier "
                "not configured (app_password_dir %s, auth_verify %s)",
                options->app_password_dir && options->app_password_dir[0] ? "set" : "unset",
                options->auth_verify ? "set" : "unset");
        resp->status = 501;
        return DAV_OK;
    }
    nc_form_field_t *f = NULL;
    size_t nf = 0;
    if (!req->body || nc_form_parse(req->body, req->body_len, &f, &nf) != 0) {
        resp->status = 400;
        return DAV_OK;
    }
    const char *user = nc_form_get(f, nf, "user");
    const char *pass = nc_form_get(f, nf, "password");
    const char *deny_page = "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
                            "<title>Sign in to alldav</title></head><body><h1>Sign in to "
                            "alldav</h1><p>Invalid username or password.</p></body></html>\n";
    if (!user || !user[0] || !pass || !pass[0]) {
        nc_form_free(f, nf);
        resp->status = 401;
        dav_response_set_header(resp, "Content-Type", "text/html; charset=utf-8");
        (void)ad_buf_append_str(&resp->body, deny_page);
        return DAV_OK;
    }
    /* the flow must still be live before paying a verify */
    dav_nc_login_flow_t rec;
    if (dav_nextcloud_login_flow_login_lookup(dir, ri->login_token, now, &rec) != DAV_NC_FLOW_OK) {
        memset((char *)pass, 0, strlen(pass));
        nc_form_free(f, nf);
        resp->status = 404;
        dav_response_set_header(resp, "Content-Type", "application/json");
        (void)ad_buf_append_str(&resp->body, "[]");
        return DAV_OK;
    }
    dav_nextcloud_login_flow_free(&rec);
    char principal[256];
    principal[0] = '\0';
    bool ok =
        options->auth_verify(options->auth_verify_ud, user, pass, principal, sizeof(principal));
    memset((char *)pass, 0, strlen(pass));
    nc_form_free(f, nf);
    if (!ok) {
        resp->status = 401;
        dav_response_set_header(resp, "Content-Type", "text/html; charset=utf-8");
        (void)ad_buf_append_str(&resp->body, deny_page);
        return DAV_OK;
    }
#ifdef ALLDAV_HAVE_ARGON2
    char app_pass[44];
    if (ad_app_password_generate(app_pass, sizeof(app_pass)) != AD_AUTH_OK) {
        nc_diag(options, "login-flow: grant failed: app-password generation failed");
        resp->status = 500;
        return DAV_OK;
    }
    char *id_out = NULL;
    ad_auth_err_t ae = ad_app_password_add(options->app_password_dir, principal,
                                           NC_LOGIN_FLOW_LABEL, app_pass, &id_out);
    free(id_out);
    if (ae != AD_AUTH_OK) {
        /* The classic silent-500: the credential store is not
         * writable/readable by the daemon user (e.g. the store
         * file flipped to root ownership by a root-run
         * alldav-admin rewrite). Name the step and the store so
         * the access log's bare 500 is explainable. */
        nc_diag(options,
                "login-flow: grant failed: cannot mint app password for principal=%s "
                "store=%s err=%d (check the store directory/file ownership and "
                "permissions for the daemon user)",
                principal, options->app_password_dir, (int)ae);
        memset(app_pass, 0, sizeof(app_pass));
        resp->status = 500;
        return DAV_OK;
    }
    (void)nc_login_base_url(req, options, base, sizeof(base));
    int grc = dav_nextcloud_login_flow_grant(dir, ri->login_token, now, base, principal, app_pass);
    memset(app_pass, 0, sizeof(app_pass));
    if (grc != DAV_NC_FLOW_OK) {
        if (grc != DAV_NC_FLOW_ERR_NOTFOUND)
            nc_diag(options,
                    "login-flow: grant failed: cannot record the grant rc=%d store=%s "
                    "principal=%s (check the login-flow store ownership and permissions)",
                    grc, dir ? dir : "(unset)", principal);
        resp->status = grc == DAV_NC_FLOW_ERR_NOTFOUND ? 404 : 500;
        return DAV_OK;
    }
    resp->status = 200;
    dav_response_set_header(resp, "Content-Type", "text/html; charset=utf-8");
    (void)ad_buf_append_str(&resp->body,
                            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
                            "<title>Sign in to alldav</title></head><body><h1>Sign in to "
                            "alldav</h1><p>Access granted. You can close this page and "
                            "return to your client.</p></body></html>\n");
    return DAV_OK;
#else
    resp->status = 501;
    return DAV_OK;
#endif
}

/* Login-flow probe for the adapters: true when path names a
 * login-flow endpoint and the flow store is configured. Every
 * such endpoint bypasses the adapter auth gate (init/poll are
 * anonymous; the browser flow/grant endpoints authenticate in
 * the handler). Matches both the root-relative and the
 * mount-relative spellings, like the discovery matcher. */
bool dav_nextcloud_is_login_flow_request(const char *path, const dav_nextcloud_options_t *options) {
    if (!path || !options || !nc_login_flow_enabled(options))
        return false;
    char rootbuf[DAV_MAX_PATH];
    const char *root = nc_discovery_root(options, rootbuf, sizeof(rootbuf));
    nc_route_info_t ri;
    memset(&ri, 0, sizeof(ri));
    if (nc_login_flow_match(root, path, options, &ri) != NC_ROUTE_NONE)
        return true;
    const char *mount = options->mount && options->mount[0] ? options->mount : "/remote.php/dav";
    size_t ml = strlen(mount);
    while (ml > 0 && mount[ml - 1] == '/')
        ml--;
    if (ml > 0 && strncmp(path, mount, ml) == 0 && (path[ml] == '/' || path[ml] == '\0')) {
        const char *rest = path + ml;
        if (rest[0] == '\0')
            rest = "/";
        memset(&ri, 0, sizeof(ri));
        return nc_login_flow_match(root, rest, options, &ri) != NC_ROUTE_NONE;
    }
    return false;
}

/* Query-stamping probe for the adapters (see the header
 * declaration): login-flow endpoints, unified search, the
 * shares list (?path= filter), and preview generation
 * (fileId/x/y ride the query string). */
bool dav_nextcloud_wants_query(const char *path, const dav_nextcloud_options_t *options) {
    if (!path || !options)
        return false;
    if (dav_nextcloud_is_login_flow_request(path, options))
        return true;
    char rootbuf[DAV_MAX_PATH];
    const char *root = nc_discovery_root(options, rootbuf, sizeof(rootbuf));
    nc_route_info_t ri;
    memset(&ri, 0, sizeof(ri));
    nc_route_t r = nc_discovery_match(root, path, &ri, !options->activity_disabled);
    if (r == NC_ROUTE_USEARCH_LIST || r == NC_ROUTE_USEARCH_SEARCH || r == NC_ROUTE_SHARES ||
        r == NC_ROUTE_ACTIVITY || r == NC_ROUTE_ACTIVITY_FILTERS)
        return true;
    memset(&ri, 0, sizeof(ri));
    if (nc_preview_match(root, path, options, &ri) != NC_ROUTE_NONE)
        return true;
    const char *mount = options->mount && options->mount[0] ? options->mount : "/remote.php/dav";
    size_t ml = strlen(mount);
    while (ml > 0 && mount[ml - 1] == '/')
        ml--;
    if (ml > 0 && strncmp(path, mount, ml) == 0 && (path[ml] == '/' || path[ml] == '\0')) {
        const char *rest = path + ml;
        if (rest[0] == '\0')
            rest = "/";
        memset(&ri, 0, sizeof(ri));
        r = nc_discovery_match(root, rest, &ri, !options->activity_disabled);
        if (r == NC_ROUTE_USEARCH_LIST || r == NC_ROUTE_USEARCH_SEARCH || r == NC_ROUTE_SHARES ||
            r == NC_ROUTE_ACTIVITY || r == NC_ROUTE_ACTIVITY_FILTERS)
            return true;
        memset(&ri, 0, sizeof(ri));
        return nc_preview_match(root, rest, options, &ri) != NC_ROUTE_NONE;
    }
    return false;
}

/* OCS meta + data envelope (success). json selects the shape;
 * the caller appends the data document and closes with
 * nc_ocs_close. */
static void nc_ocs_open(ad_buf_t *b, bool json, int statuscode) {
    char num[32];
    snprintf(num, sizeof(num), "%d", statuscode);
    if (json) {
        (void)ad_buf_append_str(b, "{\"ocs\":{\"meta\":{\"status\":\"ok\",\"statuscode\":");
        (void)ad_buf_append_str(b, num);
        (void)ad_buf_append_str(b, ",\"message\":\"OK\"},\"data\":");
    } else {
        (void)ad_buf_append_str(b, "<?xml version=\"1.0\" encoding=\"utf-8\"?><ocs><meta>"
                                   "<status>ok</status><statuscode>");
        (void)ad_buf_append_str(b, num);
        (void)ad_buf_append_str(
            b, "</statuscode><message>OK</message><totalitems></totalitems><itemsperpage>"
               "</itemsperpage></meta><data>");
    }
}

static void nc_ocs_close(ad_buf_t *b, bool json) {
    (void)ad_buf_append_str(b, json ? "}}" : "</data></ocs>");
}

/* Error envelope. The meta statuscode is the HTTP status on
 * both API versions (v1 getOCSStatus passes non-200 codes
 * through, v2 mirrors the HTTP status), so status is the only
 * code needed. */
static void nc_ocs_error(dav_response_t *resp, bool json, int status, const char *message) {
    int code = status;
    resp->status = status;
    dav_response_set_header(resp, "Content-Type",
                            json ? "application/json; charset=utf-8"
                                 : "application/xml; charset=utf-8");
    char num[32];
    snprintf(num, sizeof(num), "%d", code);
    if (json) {
        (void)ad_buf_append_str(&resp->body,
                                "{\"ocs\":{\"meta\":{\"status\":\"error\",\"statuscode\":");
        (void)ad_buf_append_str(&resp->body, num);
        (void)ad_buf_append_str(&resp->body, ",\"message\":\"");
        (void)nc_json_escape(&resp->body, message);
        (void)ad_buf_append_str(&resp->body, "\"},\"data\":[]}}");
    } else {
        (void)ad_buf_append_str(&resp->body, "<?xml version=\"1.0\" encoding=\"utf-8\"?><ocs><meta>"
                                             "<status>error</status><statuscode>");
        (void)ad_buf_append_str(&resp->body, num);
        (void)ad_buf_append_str(&resp->body, "</statuscode><message>");
        (void)nc_xml_text_append(&resp->body, message);
        (void)ad_buf_append_str(&resp->body, "</message><totalitems></totalitems><itemsperpage>"
                                             "</itemsperpage></meta><data/></ocs>");
    }
}

/* One share element (JSON object or XML element). */
static void nc_share_json(ad_buf_t *b, const dav_nc_public_link_t *l, bool first) {
    char num[64];
    if (!first)
        (void)ad_buf_append_str(b, ",");
    (void)ad_buf_append_str(b, "{\"id\":\"");
    (void)nc_json_escape(b, l->id ? l->id : "");
    (void)ad_buf_append_str(b, "\",\"share_type\":3,\"share_with\":\"\",\"path\":\"");
    (void)nc_json_escape(b, l->path ? l->path : "");
    (void)ad_buf_append_str(b, "\",\"permissions\":");
    snprintf(num, sizeof(num), "%lld",
             (long long)(l->permissions && strcmp(l->permissions, "rw") == 0 ? 31 : 1));
    (void)ad_buf_append_str(b, num);
    (void)ad_buf_append_str(b, ",\"url\":\"");
    (void)ad_buf_append_str(b, "/public.php/s/");
    (void)nc_json_escape(b, l->token ? l->token : "");
    (void)ad_buf_append_str(b, "\"");
    if (l->name && l->name[0]) {
        (void)ad_buf_append_str(b, ",\"name\":\"");
        (void)nc_json_escape(b, l->name);
        (void)ad_buf_append_str(b, "\"");
    }
    (void)ad_buf_append_str(b, ",\"item_type\":\"file\",\"has_password\":");
    (void)ad_buf_append_str(b, dav_nextcloud_public_link_protected(l) ? "true" : "false");
    (void)ad_buf_append_str(b, ",\"item_source\":\"");
    (void)nc_json_escape(b, l->id ? l->id : "");
    (void)ad_buf_append_str(b, "\"");
    if (l->expiry > 0) {
        char dt[32];
        nc_format_expire_date(l->expiry, dt, sizeof(dt));
        (void)ad_buf_append_str(b, ",\"expireDate\":\"");
        (void)ad_buf_append_str(b, dt);
        (void)ad_buf_append_str(b, "\"");
    }
    (void)ad_buf_append_str(b, "}");
}

static void nc_share_xml(ad_buf_t *b, const dav_nc_public_link_t *l) {
    char num[64];
    (void)ad_buf_append_str(b, "<element><id>");
    (void)nc_xml_text_append(b, l->id ? l->id : "");
    (void)ad_buf_append_str(b, "</id><share_type>3</share_type><share_with></share_with><path>");
    (void)nc_xml_text_append(b, l->path ? l->path : "");
    (void)ad_buf_append_str(b, "</path><permissions>");
    snprintf(num, sizeof(num), "%lld",
             (long long)(l->permissions && strcmp(l->permissions, "rw") == 0 ? 31 : 1));
    (void)ad_buf_append_str(b, num);
    (void)ad_buf_append_str(b, "</permissions><url>");
    (void)ad_buf_append_str(b, "/public.php/s/");
    (void)nc_xml_text_append(b, l->token ? l->token : "");
    (void)ad_buf_append_str(b, "</url>");
    if (l->name && l->name[0]) {
        (void)ad_buf_append_str(b, "<name>");
        (void)nc_xml_text_append(b, l->name);
        (void)ad_buf_append_str(b, "</name>");
    }
    (void)ad_buf_append_str(b, "<item_type>file</item_type><has_password>");
    (void)ad_buf_append_str(b, dav_nextcloud_public_link_protected(l) ? "true" : "false");
    (void)ad_buf_append_str(b, "</has_password><item_source>");
    (void)nc_xml_text_append(b, l->id ? l->id : "");
    (void)ad_buf_append_str(b, "</item_source>");
    if (l->expiry > 0) {
        char dt[32];
        nc_format_expire_date(l->expiry, dt, sizeof(dt));
        (void)ad_buf_append_str(b, "<expireDate>");
        (void)ad_buf_append_str(b, dt);
        (void)ad_buf_append_str(b, "</expireDate>");
    }
    (void)ad_buf_append_str(b, "</element>");
}

/* The affected user for a recorded event: the request principal
 * in per-user mode, the pinned user on a shared store. The actor
 * is the same id (alldav records owner-visible writes only). */
static const char *nc_activity_affected(const dav_nextcloud_options_t *options,
                                        const dav_request_t *req) {
    const char *principal = req && req->principal ? req->principal : NULL;
    const char *pin = options && options->user ? options->user : NULL;
    const char *affected = principal;
    if (!(options && options->per_user_files) && pin)
        affected = pin;
    return affected && affected[0] ? affected : NULL;
}

/* Record one files-area write in the owner's activity stream.
 * Best-effort: a store without a filesystem root records nothing.
 * The subject is pre-rendered in the stock shape ("You created
 * {file}" and friends); object_id is the minted oc:id when the
 * node has one. */
static void nc_activity_note(dav_store_t *store, const dav_nextcloud_options_t *options,
                             const dav_request_t *req, const char *type, const char *store_path,
                             bool changed) {
    if (!store || !store_path || !type)
        return;
    if (options && options->activity_disabled)
        return;
    const char *actor = nc_activity_affected(options, req);
    if (!actor)
        return;
    nc_activity_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.app = "files";
    ev.type = (char *)type;
    ev.user = (char *)actor;
    ev.timestamp = (int64_t)time(NULL);
    ev.object_type = "files";
    /* ensure (mint + persist) rather than look up: on a create
     * the id sidecar does not exist yet at record time, and
     * stock rows always carry the file id */
    char *id = nc_ensure_id(store, store_path);
    ev.object_id = id ? id : "";
    ev.object_name = (char *)store_path;
    const char *verb = changed ? "changed" : "created";
    if (strcmp(type, "file_moved") == 0)
        verb = "moved";
    else if (strcmp(type, "file_deleted") == 0)
        verb = "deleted";
    else if (strcmp(type, "file_restored") == 0)
        verb = "restored";
    char subj[DAV_MAX_PATH + 32];
    snprintf(subj, sizeof(subj), "You %s %s", verb, store_path);
    ev.subject = subj;
    ev.message = "";
    ev.verb = (char *)verb;
    (void)nc_activity_record(store, actor, &ev);
    free(id);
}

/* Record one comment add on a file in the actor's stream (stock
 * app "comments", type "comments", subject "You commented on
 * {file}" rendered here as the pre-rendered plain subject; the
 * stored verb drives the rich form). object_id is the commented
 * file's oc:id, resolved by a bounded tree walk: the comments
 * route carries the file id, not a path, and the walk mirrors
 * the preview route's id lookup. A comment on a file this store
 * cannot resolve still records, with the unresolved id kept as
 * the object id and no path. */
static void nc_activity_note_comment(dav_store_t *store, const dav_nextcloud_options_t *options,
                                     const dav_request_t *req, const char *object_id) {
    if (!store || !object_id || !object_id[0])
        return;
    if (options && options->activity_disabled)
        return;
    const char *actor = nc_activity_affected(options, req);
    if (!actor)
        return;
    nc_preview_find_t f;
    memset(&f, 0, sizeof(f));
    f.store = store;
    f.want_id = object_id;
    nc_preview_find_walk(&f, "/", true);
    const char *path = f.found ? f.found : "";
    nc_activity_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.app = "comments";
    ev.type = "comments";
    ev.user = (char *)actor;
    ev.timestamp = (int64_t)time(NULL);
    ev.object_type = "files";
    ev.object_id = (char *)object_id;
    ev.object_name = (char *)path;
    char subj[DAV_MAX_PATH + 32];
    snprintf(subj, sizeof(subj), "You commented on %s", path);
    ev.subject = subj;
    ev.message = "";
    ev.verb = "commented";
    (void)nc_activity_record(store, actor, &ev);
    free(f.found);
}

/* Record one public-link share/unshare in the owner's stream
 * (stock app "files_sharing", type "shared", subjects "You
 * shared {file} as public link" / "You removed public link for
 * {file}"). verb selects the outcome: "shared" creates the
 * event, "unshared" removes it; anything else records nothing. */
static void nc_activity_note_share(dav_store_t *store, const dav_nextcloud_options_t *options,
                                   const dav_request_t *req, const char *verb,
                                   const char *store_path) {
    if (!store || !store_path || !verb)
        return;
    if (options && options->activity_disabled)
        return;
    bool shared = strcmp(verb, "shared") == 0;
    if (!shared && strcmp(verb, "unshared") != 0)
        return;
    const char *actor = nc_activity_affected(options, req);
    if (!actor)
        return;
    nc_activity_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.app = "files_sharing";
    ev.type = "shared";
    ev.user = (char *)actor;
    ev.timestamp = (int64_t)time(NULL);
    ev.object_type = "files";
    char *id = nc_ensure_id(store, store_path);
    ev.object_id = id ? id : "";
    ev.object_name = (char *)store_path;
    char subj[DAV_MAX_PATH + 48];
    if (shared)
        snprintf(subj, sizeof(subj), "You shared %s as public link", store_path);
    else
        snprintf(subj, sizeof(subj), "You removed public link for %s", store_path);
    ev.subject = subj;
    ev.message = "";
    ev.verb = (char *)verb;
    (void)nc_activity_record(store, actor, &ev);
    free(id);
}

/* ATOM datetime ("2015-11-20T12:49:31+00:00") for one epoch. */
static void nc_activity_atom(int64_t epoch, char *out, size_t outcap) {
    time_t t = (time_t)epoch;
    struct tm tmv;
    if (!gmtime_r(&t, &tmv))
        tmv = (struct tm){0};
    int y = tmv.tm_year + 1900;
    if (y < 0)
        y = 0;
    if (y > 9999)
        y = 9999;
    snprintf(out, outcap, "%04d-%02d-%02dT%02d:%02d:%02d+00:00", y, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
}

/* Per-type files-app icon URL on this host (stock serves the
 * same SVGs from the files app; the client falls back to a
 * placeholder when one 404s, so a missing asset is cosmetic). */
static void nc_activity_icon(const char *base, const nc_activity_t *a, char *out, size_t outcap) {
    const char *icon = "add-color.svg";
    if (a->type && strcmp(a->type, "file_changed") == 0)
        icon = "edit-color.svg";
    else if (a->type && strcmp(a->type, "file_deleted") == 0)
        icon = "delete-color.svg";
    else if (a->type && strcmp(a->type, "file_moved") == 0)
        icon = "move-color.svg";
    else if (a->type && strcmp(a->type, "file_restored") == 0)
        icon = "undo-color.svg";
    snprintf(out, outcap, "%s/apps/files/img/%s", base ? base : "", icon);
}

static bool nc_activity_filter_valid(const char *f) {
    static const char *const ok[] = {
        "all", "by", "self", "filter", "files", "files_favorites", "files_sharing", NULL};
    for (size_t i = 0; ok[i]; i++)
        if (strcmp(f, ok[i]) == 0)
            return true;
    return false;
}

/* Case-insensitive substring test for the search criterion
 * (ASCII folding; file paths are UTF-8 and the fold only needs
 * to agree with the stored path bytes for ASCII terms, which is
 * what clients send). */
static bool nc_activity_contains_ci(const char *haystack, const char *needle) {
    size_t nl = strlen(needle);
    if (nl == 0)
        return true;
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl)
            return true;
    }
    return false;
}

/* Trim ASCII whitespace in place; returns the trimmed start. */
static char *nc_activity_trim(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
    return s;
}

/* Character (code point) count of a UTF-8 string for the
 * criteria length checks; invalid bytes count one per byte so a
 * malformed term still gets a deterministic length. */
static size_t nc_activity_cp_len(const char *s) {
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++)
        if ((*p & 0xC0) != 0x80)
            n++;
    return n;
}

/* Parse one integer query field. Absent or unparseable reads as
 * the API default 0 (stock's typed controller parameter does
 * the same for a non-numeric value). */
static long nc_activity_long_param(const char *s) {
    if (!s || !s[0])
        return 0;
    char *e = NULL;
    long v = strtol(s, &e, 10);
    return e != s ? v : 0;
}

/* The validated search criteria (search/from/to/actor), mirroring
 * the stock SearchCriteria rules: trim, empty means unset,
 * 2..255 characters for the term, timestamps clamp to the
 * signed 32-bit column range, actor at most 64 characters, and
 * an inverted date range is a 400. On failure *err carries the
 * stock message. */
typedef struct {
    char *term;   /* malloc'd, NULL when unset */
    int64_t from; /* 0 = unbounded */
    int64_t to;   /* 0 = unbounded */
    char *actor;  /* malloc'd, NULL when unset */
} nc_activity_criteria_t;

static void nc_activity_criteria_free(nc_activity_criteria_t *c) {
    free(c->term);
    free(c->actor);
    c->term = NULL;
    c->actor = NULL;
}

static int nc_activity_criteria_parse(const char *search, long from_v, long to_v, const char *actor,
                                      nc_activity_criteria_t *out, const char **err) {
    memset(out, 0, sizeof(*out));
    *err = NULL;
    if (search) {
        char *copy = xstrdup(search);
        if (!copy)
            return -1;
        char *t = nc_activity_trim(copy);
        if (t[0]) {
            size_t cl = nc_activity_cp_len(t);
            if (cl < 2) {
                free(copy);
                *err = "Search term must be at least 2 characters long";
                return 1;
            }
            if (cl > 255) {
                free(copy);
                *err = "Search term must be at most 255 characters long";
                return 1;
            }
            out->term = xstrdup(t);
            free(copy);
            if (!out->term)
                return -1;
        } else {
            free(copy);
        }
    }
    int64_t from = from_v > 0 ? (from_v > 2147483647L ? 2147483647 : from_v) : 0;
    int64_t to = to_v > 0 ? (to_v > 2147483647L ? 2147483647 : to_v) : 0;
    if (from > 0 && to > 0 && from > to) {
        nc_activity_criteria_free(out);
        *err = "Start of the date range must not be after its end";
        return 1;
    }
    out->from = from;
    out->to = to;
    if (actor) {
        char *copy = xstrdup(actor);
        if (!copy) {
            nc_activity_criteria_free(out);
            return -1;
        }
        char *t = nc_activity_trim(copy);
        if (t[0]) {
            if (nc_activity_cp_len(t) > 64) {
                free(copy);
                nc_activity_criteria_free(out);
                *err = "Account name must be at most 64 characters long";
                return 1;
            }
            out->actor = xstrdup(t);
            free(copy);
            if (!out->actor) {
                nc_activity_criteria_free(out);
                return -1;
            }
        } else {
            free(copy);
        }
    }
    return 0;
}

/* Percent-encode one query value for the Link header (the RFC
 * 3986 unreserved set passes through; everything else %XX). */
static void nc_activity_query_escape(ad_buf_t *b, const char *s) {
    static const char hexd[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            (void)ad_buf_append(b, (const char *)p, 1);
        } else {
            char esc[3];
            esc[0] = '%';
            esc[1] = hexd[c >> 4];
            esc[2] = hexd[c & 0xF];
            (void)ad_buf_append(b, esc, 3);
        }
    }
}

/* Escape a bounded span with the string escaper (for the
 * unquoted ETag value, whose span may end mid-string). */
static void nc_activity_json_escape_n(ad_buf_t *b, const char *s, size_t n) {
    char *tmp = ad_xstrndup(s, n);
    if (tmp) {
        (void)nc_json_escape(b, tmp);
        free(tmp);
    }
}

/* One preview element (JSON). Mirrors the stock getPreview
 * shape on the data this store can answer: an existing regular
 * node with a previewable content type (image/video/audio,
 * the nc:has-preview rule) gets the real preview route with
 * the stock 250x250 parameters and the node's ETag as the
 * cache key; a collection gets the dir icon placeholder; any
 * other existing node gets its real mime type with an empty
 * source; a missing node gets the mime type guessed from the
 * path extension (the stock path fallback). The link is the
 * files view route stock builds (/index.php/f/{id}). */
static void nc_activity_preview_mime_guess(const char *path, char *out, size_t outcap) {
    const char *dot = strrchr(path, '.');
    const char *slash = strrchr(path, '/');
    const char *ct = "application/octet-stream";
    if (dot && (!slash || dot > slash)) {
        const char *ext = dot + 1;
        if (!strcasecmp(ext, "txt"))
            ct = "text/plain";
        else if (!strcasecmp(ext, "html") || !strcasecmp(ext, "htm"))
            ct = "text/html";
        else if (!strcasecmp(ext, "xml"))
            ct = "application/xml";
        else if (!strcasecmp(ext, "json"))
            ct = "application/json";
        else if (!strcasecmp(ext, "ics"))
            ct = "text/calendar";
        else if (!strcasecmp(ext, "vcf"))
            ct = "text/vcard";
        else if (!strcasecmp(ext, "png"))
            ct = "image/png";
        else if (!strcasecmp(ext, "jpg") || !strcasecmp(ext, "jpeg"))
            ct = "image/jpeg";
        else if (!strcasecmp(ext, "gif"))
            ct = "image/gif";
        else if (!strcasecmp(ext, "pdf"))
            ct = "application/pdf";
        else if (!strcasecmp(ext, "zip"))
            ct = "application/zip";
        else if (!strcasecmp(ext, "md"))
            ct = "text/markdown";
        else if (!strcasecmp(ext, "css"))
            ct = "text/css";
        else if (!strcasecmp(ext, "js"))
            ct = "application/javascript";
        else if (!strcasecmp(ext, "webp"))
            ct = "image/webp";
        else if (!strcasecmp(ext, "bmp"))
            ct = "image/bmp";
        else if (!strcasecmp(ext, "tif") || !strcasecmp(ext, "tiff"))
            ct = "image/tiff";
        else if (!strcasecmp(ext, "heic"))
            ct = "image/heic";
        else if (!strcasecmp(ext, "heif"))
            ct = "image/heif";
        else if (!strcasecmp(ext, "svg"))
            ct = "image/svg+xml";
        else if (!strcasecmp(ext, "mp4") || !strcasecmp(ext, "m4v"))
            ct = "video/mp4";
        else if (!strcasecmp(ext, "mov"))
            ct = "video/quicktime";
        else if (!strcasecmp(ext, "webm"))
            ct = "video/webm";
        else if (!strcasecmp(ext, "mkv"))
            ct = "video/x-matroska";
        else if (!strcasecmp(ext, "mp3"))
            ct = "audio/mpeg";
        else if (!strcasecmp(ext, "wav"))
            ct = "audio/x-wav";
        else if (!strcasecmp(ext, "ogg"))
            ct = "audio/ogg";
    }
    snprintf(out, outcap, "%s", ct);
}

static void nc_activity_preview_json(ad_buf_t *b, const char *base, dav_store_t *store,
                                     const nc_activity_t *a) {
    const char *path = a->object_name ? a->object_name : "";
    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;
    const char *id = a->object_id && a->object_id[0] ? a->object_id : "0";
    dav_meta_t meta;
    dav_meta_init(&meta);
    bool have_meta = path[0] && store->ops->stat(store, path, &meta) == DAV_OK;
    char guessed[64];
    const char *ct = "application/octet-stream";
    if (have_meta && meta.content_type && meta.content_type[0]) {
        ct = meta.content_type;
    } else if (!have_meta) {
        nc_activity_preview_mime_guess(path, guessed, sizeof(guessed));
        ct = guessed;
    }
    bool is_dir = have_meta && meta.kind == DAV_RES_COLLECTION;
    bool previewable = have_meta && meta.kind == DAV_RES_FILE &&
                       (strncmp(ct, "image/", 6) == 0 || strncmp(ct, "video/", 6) == 0 ||
                        strncmp(ct, "audio/", 6) == 0);
    (void)ad_buf_append_str(b, "{\"link\":\"");
    (void)nc_json_escape(b, base);
    (void)ad_buf_append_str(b, "/index.php/f/");
    (void)nc_json_escape(b, id);
    (void)ad_buf_append_str(b, "\",\"source\":\"");
    if (previewable) {
        const char *etag = meta.etag ? meta.etag : "";
        size_t el = strlen(etag);
        const char *es = etag;
        size_t en = el;
        if (el >= 2 && etag[0] == '"' && etag[el - 1] == '"') {
            es = etag + 1;
            en = el - 2;
        }
        (void)nc_json_escape(b, base);
        (void)ad_buf_append_str(b, "/index.php/core/preview?forceIcon=0&a=0&x=250&y=250&fileId=");
        (void)nc_json_escape(b, id);
        (void)ad_buf_append_str(b, "&c=");
        nc_activity_json_escape_n(b, es, en);
        (void)ad_buf_append_str(b, "&mimeFallback=1");
    }
    (void)ad_buf_append_str(b, "\",\"mimeType\":\"");
    if (is_dir)
        (void)ad_buf_append_str(b, "dir");
    else
        (void)nc_json_escape(b, ct);
    (void)ad_buf_append_str(b, "\",\"isMimeTypeIcon\":");
    (void)ad_buf_append_str(b, previewable ? "false" : "true");
    (void)ad_buf_append_str(b, ",\"fileId\":");
    (void)nc_json_escape(b, id);
    (void)ad_buf_append_str(b, ",\"view\":\"files\",\"filename\":\"");
    (void)nc_json_escape(b, name);
    (void)ad_buf_append_str(b, "\"}");
    dav_meta_free(&meta);
}

static dav_err_t nc_handle_activity(dav_store_t *store, const dav_nextcloud_options_t *options,
                                    const dav_request_t *req, nc_route_info_t *ri,
                                    dav_response_t *resp) {
    (void)store;
    bool wants_json = true;
    {
        const char *fmt = NULL;
        nc_form_field_t *fields = NULL;
        size_t nfields = 0;
        const char *qs = dav_request_header(req, NC_QUERY_HEADER);
        if (qs && qs[0] && nc_form_parse(qs, strlen(qs), &fields, &nfields) == 0) {
            fmt = nc_form_get(fields, nfields, "format");
            if (fmt && strcmp(fmt, "xml") == 0)
                wants_json = false;
        }
        nc_form_free(fields, nfields);
        const char *accept = dav_request_header(req, "Accept");
        if (!wants_json ||
            (accept && strstr(accept, "application/xml") && !strstr(accept, "application/json")))
            wants_json = false;
        if (accept && strstr(accept, "application/json"))
            wants_json = true;
    }
    if (!nc_ocs_gate(req, resp, wants_json, ri))
        return DAV_OK;
    const char *caller = nc_share_caller(options, req);
    if (!caller) {
        nc_ocs_error(resp, wants_json, 401, "authentication required");
        return DAV_OK;
    }
    const char *method = req->method ? req->method : "";
    if (strcmp(method, "GET") != 0) {
        resp->status = 405;
        dav_response_set_header(resp, "Allow", "GET");
        return DAV_OK;
    }
    /* filters listing (stock listFilters) */
    if (ri->route == NC_ROUTE_ACTIVITY_FILTERS) {
        static const struct {
            const char *id;
            const char *name;
        } flt[] = {{"all", "All activities"},        {"by", "By others"},
                   {"self", "Your activities"},      {"filter", "Filtered activities"},
                   {"files", "File changes"},        {"files_favorites", "Favorites"},
                   {"files_sharing", "File shares"}, {NULL, NULL}};
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type",
                                wants_json ? "application/json; charset=utf-8"
                                           : "application/xml; charset=utf-8");
        nc_ocs_open(&resp->body, wants_json, 200);
        if (wants_json) {
            (void)ad_buf_append_str(&resp->body, "[");
            for (size_t i = 0; flt[i].id; i++) {
                if (i)
                    (void)ad_buf_append_str(&resp->body, ",");
                (void)ad_buf_append_str(&resp->body, "{\"id\":\"");
                (void)nc_json_escape(&resp->body, flt[i].id);
                (void)ad_buf_append_str(&resp->body, "\",\"name\":\"");
                (void)nc_json_escape(&resp->body, flt[i].name);
                (void)ad_buf_append_str(&resp->body, "\"}");
            }
            (void)ad_buf_append_str(&resp->body, "]");
        } else {
            for (size_t i = 0; flt[i].id; i++) {
                (void)ad_buf_append_str(&resp->body, "<element><id>");
                (void)nc_xml_text_append(&resp->body, flt[i].id);
                (void)ad_buf_append_str(&resp->body, "</id><name>");
                (void)nc_xml_text_append(&resp->body, flt[i].name);
                (void)ad_buf_append_str(&resp->body, "</name></element>");
            }
        }
        nc_ocs_close(&resp->body, wants_json);
        return DAV_OK;
    }
    const char *filter = ri->activity_filter[0] ? ri->activity_filter : "all";
    if (!nc_activity_filter_valid(filter)) {
        nc_ocs_error(resp, wants_json, 404, "Invalid filter");
        return DAV_OK;
    }
    /* query params */
    long since = 0;
    long limit = 50;
    bool asc = false;
    bool want_previews = false;
    char format_param[64];
    format_param[0] = '\0';
    char obj_type[64];
    obj_type[0] = '\0';
    char obj_id_s[64];
    obj_id_s[0] = '\0';
    nc_activity_criteria_t criteria;
    memset(&criteria, 0, sizeof(criteria));
    int crit_rc = 0;
    const char *crit_err = NULL;
    bool obj_filter_active = false;
    {
        nc_form_field_t *fields = NULL;
        size_t nfields = 0;
        const char *qs = dav_request_header(req, NC_QUERY_HEADER);
        if (qs && qs[0] && nc_form_parse(qs, strlen(qs), &fields, &nfields) == 0) {
            const char *s = nc_form_get(fields, nfields, "since");
            if (s) {
                char *e = NULL;
                long v = strtol(s, &e, 10);
                if (e != s)
                    since = v;
            }
            s = nc_form_get(fields, nfields, "limit");
            if (s) {
                char *e = NULL;
                long v = strtol(s, &e, 10);
                if (e != s && v > 0)
                    limit = v;
            }
            if (limit > 200)
                limit = 200;
            s = nc_form_get(fields, nfields, "sort");
            if (s && strcmp(s, "asc") == 0)
                asc = true;
            s = nc_form_get(fields, nfields, "previews");
            if (s && (strcmp(s, "true") == 0 || strcmp(s, "1") == 0))
                want_previews = true;
            s = nc_form_get(fields, nfields, "object_type");
            if (s)
                snprintf(obj_type, sizeof(obj_type), "%s", s);
            s = nc_form_get(fields, nfields, "object_id");
            if (s)
                snprintf(obj_id_s, sizeof(obj_id_s), "%s", s);
            /* the pair rule is numeric: object_id=0 (or a
             * non-numeric value, which the typed parameter reads
             * as 0) leaves the object restriction unset */
            obj_filter_active =
                obj_type[0] != '\0' && nc_activity_long_param(obj_id_s[0] ? obj_id_s : NULL) != 0;
            /* copy out: the field list is freed below, while the
             * Link build reads this later */
            {
                const char *fp = nc_form_get(fields, nfields, "format");
                if (fp)
                    snprintf(format_param, sizeof(format_param), "%s", fp);
            }
            crit_rc = nc_activity_criteria_parse(
                nc_form_get(fields, nfields, "search"),
                nc_activity_long_param(nc_form_get(fields, nfields, "from")),
                nc_activity_long_param(nc_form_get(fields, nfields, "to")),
                nc_form_get(fields, nfields, "actor"), &criteria, &crit_err);
        }
        nc_form_free(fields, nfields);
    }
    if (crit_rc == 1) {
        nc_activity_criteria_free(&criteria);
        nc_ocs_error(resp, wants_json, 400, crit_err ? crit_err : "invalid search criteria");
        return DAV_OK;
    }
    if (crit_rc != 0) {
        nc_activity_criteria_free(&criteria);
        nc_ocs_error(resp, wants_json, 500, "internal error");
        return DAV_OK;
    }
    /* stock pairs object_type/object_id: only one half present
     * drops the object restriction entirely */
    if (!obj_filter_active) {
        obj_type[0] = '\0';
        obj_id_s[0] = '\0';
    }
    nc_activity_t *list = NULL;
    size_t n = 0;
    if (nc_activity_load(store, caller, &list, &n) != 0) {
        nc_activity_criteria_free(&criteria);
        nc_ocs_error(resp, wants_json, 500, "internal error");
        return DAV_OK;
    }
    /* collect matching ids in stream order */
    size_t *idxs = NULL;
    size_t nidx = 0, capidx = 0;
    for (size_t i = 0; i < n; i++) {
        const nc_activity_t *a = &list[i];
        long id = (long)i + 1;
        const char *ausr = a->user ? a->user : "";
        const char *aapp = a->app ? a->app : "";
        const char *atype = a->type ? a->type : "";
        if (strcmp(filter, "self") == 0 && strcmp(ausr, caller) != 0)
            continue;
        if (strcmp(filter, "by") == 0 && strcmp(ausr, caller) == 0)
            continue;
        if (obj_filter_active && strcmp(filter, "filter") == 0) {
            if (strcmp(a->object_type ? a->object_type : "", obj_type) != 0)
                continue;
            if (strcmp(a->object_id ? a->object_id : "", obj_id_s) != 0)
                continue;
        }
        if (strcmp(filter, "files") == 0) {
            if (strcmp(aapp, "files") != 0)
                continue;
            /* stock FileChanges keeps created/changed/deleted/
             * restored only (moves surface under "all") */
            if (strcmp(atype, "file_created") != 0 && strcmp(atype, "file_changed") != 0 &&
                strcmp(atype, "file_deleted") != 0 && strcmp(atype, "file_restored") != 0)
                continue;
        }
        if (strcmp(filter, "files_sharing") == 0) {
            if (strcmp(aapp, "files_sharing") != 0 && strcmp(aapp, "files_downloadactivity") != 0)
                continue;
            if (strcmp(atype, "shared") != 0 && strcmp(atype, "remote_share") != 0 &&
                strcmp(atype, "file_downloaded") != 0)
                continue;
        }
        if (strcmp(filter, "files_favorites") == 0) {
            if (strcmp(aapp, "files") != 0)
                continue;
            if (strcmp(atype, "file_created") != 0 && strcmp(atype, "file_changed") != 0 &&
                strcmp(atype, "file_deleted") != 0 && strcmp(atype, "file_restored") != 0)
                continue;
        }
        if (criteria.actor && strcmp(ausr, criteria.actor) != 0)
            continue;
        if (criteria.from > 0 && a->timestamp < criteria.from)
            continue;
        if (criteria.to > 0 && a->timestamp > criteria.to)
            continue;
        if (criteria.term &&
            !nc_activity_contains_ci(a->object_name ? a->object_name : "", criteria.term))
            continue;
        if (nidx == capidx) {
            size_t nc2 = capidx ? capidx * 2 : 32;
            size_t *na = realloc(idxs, nc2 * sizeof(*na));
            if (!na)
                break;
            idxs = na;
            capidx = nc2;
        }
        idxs[nidx++] = (size_t)id;
    }
    /* since window: stock orders by (timestamp, activity_id) and
     * cuts at the since row; with monotonic timestamps the id order
     * is the stream order */
    long since_pos = -1;
    if (since > 0) {
        for (size_t i = 0; i < nidx; i++) {
            if ((long)idxs[i] == since) {
                since_pos = (long)i;
                break;
            }
        }
        if (since_pos < 0) {
            /* unknown since: first-known header + the whole stream
             * from the start of the window (stock 403s only when
             * the row belongs to another user; an unknown id in
             * this caller's stream restarts the feed) */
            since_pos = asc ? -1 : (long)nidx;
        }
    }
    size_t start = 0, end = nidx;
    if (asc) {
        start = since_pos >= 0 ? (size_t)since_pos + 1 : 0;
        if (start > nidx)
            start = nidx;
    } else {
        end = since_pos >= 0 ? (size_t)since_pos : nidx;
    }
    size_t available = end > start ? end - start : 0;
    size_t take = available < (size_t)limit ? available : (size_t)limit;
    bool has_more = available > take;
    /* page slice in display order */
    size_t *page = NULL;
    if (take > 0) {
        page = malloc(take * sizeof(*page));
        if (!page) {
            free(idxs);
            nc_activity_list_free(list, n);
            nc_activity_criteria_free(&criteria);
            nc_ocs_error(resp, wants_json, 500, "internal error");
            return DAV_OK;
        }
        for (size_t k = 0; k < take; k++) {
            size_t pos = asc ? start + k : end - 1 - k;
            page[k] = idxs[pos];
        }
    }
    long first_known = nidx > 0 ? (long)idxs[0] : 0;
    long last_given = take > 0 ? (long)page[take - 1] : 0;
    /* ETag over the returned ids (stock: md5 of the JSON id list) */
    char etag[40];
    {
        ad_buf_t ids;
        ad_buf_init(&ids);
        (void)ad_buf_append_str(&ids, "[");
        for (size_t k = 0; k < take; k++) {
            char num[32];
            if (k)
                (void)ad_buf_append_str(&ids, ",");
            snprintf(num, sizeof(num), "%zu", take ? page[k] : 0);
            (void)ad_buf_append_str(&ids, num);
        }
        (void)ad_buf_append_str(&ids, "]");
        /* md5 of the id list (stock ETag shape) */
        char hex[64];
        if (nc_digest(NC_ALG_MD5, ids.data ? ids.data : "", ids.len, hex, sizeof(hex)) != 0)
            hex[0] = '\0';
        snprintf(etag, sizeof(etag), "%s", hex);
        ad_buf_free(&ids);
    }
    const char *inm = dav_request_header(req, "If-None-Match");
    char basebuf[DAV_MAX_PATH + 512];
    size_t baselen = nc_login_base_url(req, options, basebuf, sizeof(basebuf));
    (void)baselen;
    if (take == 0 || (inm && strcmp(inm, etag) == 0)) {
        resp->status = 304;
        dav_response_set_header(resp, "ETag", etag);
        if (since > 0 && nidx > 0)
            dav_response_set_header(resp, "X-Activity-First-Known", "0");
        free(page);
        free(idxs);
        nc_activity_list_free(list, n);
        nc_activity_criteria_free(&criteria);
        return DAV_OK;
    }
    resp->status = 200;
    dav_response_set_header(resp, "Content-Type",
                            wants_json ? "application/json; charset=utf-8"
                                       : "application/xml; charset=utf-8");
    dav_response_set_header(resp, "ETag", etag);
    {
        char num[48];
        snprintf(num, sizeof(num), "%ld", last_given);
        dav_response_set_header(resp, "X-Activity-Last-Given", num);
        if (since > 0 && since_pos < 0 && first_known > 0) {
            snprintf(num, sizeof(num), "%ld", first_known);
            dav_response_set_header(resp, "X-Activity-First-Known", num);
        }
    }
    if (has_more) {
        /* the Link target is built segment by segment so no single
         * format call can truncate silently: basebuf is DAV_MAX_PATH
         * bounded and the remaining segments are short. The active
         * criteria ride along so the next page stays narrowed
         * (stock carries them into the Link parameters). */
        ad_buf_t linkb;
        ad_buf_init(&linkb);
        char num[48];
        (void)ad_buf_append_str(&linkb, "<");
        (void)ad_buf_append_str(&linkb, basebuf);
        (void)ad_buf_append_str(&linkb, ri->ocs_v2 ? "/ocs/v2.php" : "/ocs/v1.php");
        (void)ad_buf_append_str(&linkb, "/apps/activity/api/v2/activity/");
        (void)ad_buf_append_str(&linkb, filter);
        snprintf(num, sizeof(num), "?since=%ld&limit=%ld&sort=%s", last_given, limit,
                 asc ? "asc" : "desc");
        (void)ad_buf_append_str(&linkb, num);
        if (obj_filter_active) {
            (void)ad_buf_append_str(&linkb, "&object_type=");
            nc_activity_query_escape(&linkb, obj_type);
            (void)ad_buf_append_str(&linkb, "&object_id=");
            nc_activity_query_escape(&linkb, obj_id_s);
        }
        if (criteria.term) {
            (void)ad_buf_append_str(&linkb, "&search=");
            nc_activity_query_escape(&linkb, criteria.term);
        }
        if (criteria.from > 0) {
            snprintf(num, sizeof(num), "&from=%lld", (long long)criteria.from);
            (void)ad_buf_append_str(&linkb, num);
        }
        if (criteria.to > 0) {
            snprintf(num, sizeof(num), "&to=%lld", (long long)criteria.to);
            (void)ad_buf_append_str(&linkb, num);
        }
        if (criteria.actor) {
            (void)ad_buf_append_str(&linkb, "&actor=");
            nc_activity_query_escape(&linkb, criteria.actor);
        }
        if (format_param[0]) {
            (void)ad_buf_append_str(&linkb, "&format=");
            nc_activity_query_escape(&linkb, format_param);
        }
        if (want_previews)
            (void)ad_buf_append_str(&linkb, "&previews=true");
        (void)ad_buf_append_str(&linkb, ">; rel=\"next\"");
        dav_response_set_header(resp, "Link", linkb.data ? linkb.data : "");
        ad_buf_free(&linkb);
    }
    nc_ocs_open(&resp->body, wants_json, 200);
    if (wants_json) {
        (void)ad_buf_append_str(&resp->body, "[");
        for (size_t k = 0; k < take; k++) {
            const nc_activity_t *a = &list[page[k] - 1];
            char num[48];
            char dt[40];
            char icon[DAV_MAX_PATH + 128];
            nc_activity_atom(a->timestamp, dt, sizeof(dt));
            nc_activity_icon(basebuf, a, icon, sizeof(icon));
            const char *base_name = a->object_name ? strrchr(a->object_name, '/') : NULL;
            base_name = base_name ? base_name + 1 : (a->object_name ? a->object_name : "");
            /* rich subject in the stock shape: the template carries
             * the sentence with {file1} inline, and the parameter
             * map is keyed by the placeholder name. Clients render
             * the rich form when present, so a bare "{file1}"
             * template (or a mismatched key) shows the literal
             * placeholder. Rows recorded before the verb field
             * existed derive it from the files type here; comment
             * and share rows carry their verb (commented, shared,
             * unshared) and render the matching stock sentence. */
            char rich_tmpl[DAV_MAX_PATH + 96];
            {
                int wn;
                if (a->verb && strcmp(a->verb, "commented") == 0) {
                    wn = snprintf(rich_tmpl, sizeof(rich_tmpl), "You commented on {file1}");
                } else if (a->verb && strcmp(a->verb, "shared") == 0) {
                    wn =
                        snprintf(rich_tmpl, sizeof(rich_tmpl), "You shared {file1} as public link");
                } else if (a->verb && strcmp(a->verb, "unshared") == 0) {
                    wn = snprintf(rich_tmpl, sizeof(rich_tmpl),
                                  "You removed public link for {file1}");
                } else {
                    const char *v = a->verb;
                    if (!v) {
                        if (a->type && strcmp(a->type, "file_changed") == 0)
                            v = "changed";
                        else if (a->type && strcmp(a->type, "file_moved") == 0)
                            v = "moved";
                        else if (a->type && strcmp(a->type, "file_deleted") == 0)
                            v = "deleted";
                        else if (a->type && strcmp(a->type, "file_restored") == 0)
                            v = "restored";
                        else
                            v = "created";
                    }
                    wn = snprintf(rich_tmpl, sizeof(rich_tmpl), "You %s {file1}", v);
                }
                (void)wn;
            }
            if (k)
                (void)ad_buf_append_str(&resp->body, ",");
            (void)ad_buf_append_str(&resp->body, "{\"activity_id\":");
            snprintf(num, sizeof(num), "%zu", page[k]);
            (void)ad_buf_append_str(&resp->body, num);
            (void)ad_buf_append_str(&resp->body, ",\"datetime\":\"");
            (void)nc_json_escape(&resp->body, dt);
            (void)ad_buf_append_str(&resp->body, "\",\"app\":\"");
            (void)nc_json_escape(&resp->body, a->app ? a->app : "");
            (void)ad_buf_append_str(&resp->body, "\",\"type\":\"");
            (void)nc_json_escape(&resp->body, a->type ? a->type : "");
            (void)ad_buf_append_str(&resp->body, "\",\"user\":\"");
            (void)nc_json_escape(&resp->body, a->user ? a->user : "");
            (void)ad_buf_append_str(&resp->body, "\",\"subject\":\"");
            (void)nc_json_escape(&resp->body, a->subject ? a->subject : "");
            (void)ad_buf_append_str(&resp->body, "\",\"subject_rich\":[\"");
            (void)nc_json_escape(&resp->body, rich_tmpl);
            (void)ad_buf_append_str(&resp->body, "\",{\"file1\":{\"type\":\"file\",\"id\":");
            snprintf(num, sizeof(num), "%s", a->object_id && a->object_id[0] ? a->object_id : "0");
            (void)ad_buf_append_str(&resp->body, num);
            (void)ad_buf_append_str(&resp->body, ",\"name\":\"");
            (void)nc_json_escape(&resp->body, base_name);
            (void)ad_buf_append_str(&resp->body, "\",\"path\":\"");
            (void)nc_json_escape(&resp->body, a->object_name ? a->object_name : "");
            (void)ad_buf_append_str(&resp->body,
                                    "\"}}],\"message\":\"\",\"message_rich\":[\"\",[]],"
                                    "\"icon\":\"");
            (void)nc_json_escape(&resp->body, icon);
            (void)ad_buf_append_str(&resp->body, "\",\"link\":\"\",\"object_type\":\"");
            (void)nc_json_escape(&resp->body, a->object_type ? a->object_type : "");
            (void)ad_buf_append_str(&resp->body, "\",\"object_id\":");
            snprintf(num, sizeof(num), "%s", a->object_id && a->object_id[0] ? a->object_id : "0");
            (void)ad_buf_append_str(&resp->body, num);
            (void)ad_buf_append_str(&resp->body, ",\"object_name\":\"");
            (void)nc_json_escape(&resp->body, a->object_name ? a->object_name : "");
            (void)ad_buf_append_str(&resp->body, "\"");
            if (want_previews) {
                /* stock emits a preview element only for file
                 * objects with a resolvable id; other rows carry
                 * the empty list */
                (void)ad_buf_append_str(&resp->body, ",\"previews\":[");
                if (a->object_type && strcmp(a->object_type, "files") == 0 && a->object_id &&
                    a->object_id[0] && a->object_name && a->object_name[0]) {
                    nc_activity_preview_json(&resp->body, basebuf, store, a);
                }
                (void)ad_buf_append_str(&resp->body, "]");
            }
            (void)ad_buf_append_str(&resp->body, "}");
        }
        (void)ad_buf_append_str(&resp->body, "]");
    } else {
        for (size_t k = 0; k < take; k++) {
            const nc_activity_t *a = &list[page[k] - 1];
            char num[48];
            char dt[40];
            char icon[DAV_MAX_PATH + 128];
            nc_activity_atom(a->timestamp, dt, sizeof(dt));
            nc_activity_icon(basebuf, a, icon, sizeof(icon));
            (void)ad_buf_append_str(&resp->body, "<element><activity_id>");
            snprintf(num, sizeof(num), "%zu", page[k]);
            (void)ad_buf_append_str(&resp->body, num);
            (void)ad_buf_append_str(&resp->body, "</activity_id><datetime>");
            (void)nc_xml_text_append(&resp->body, dt);
            (void)ad_buf_append_str(&resp->body, "</datetime><app>");
            (void)nc_xml_text_append(&resp->body, a->app ? a->app : "");
            (void)ad_buf_append_str(&resp->body, "</app><type>");
            (void)nc_xml_text_append(&resp->body, a->type ? a->type : "");
            (void)ad_buf_append_str(&resp->body, "</type><user>");
            (void)nc_xml_text_append(&resp->body, a->user ? a->user : "");
            (void)ad_buf_append_str(&resp->body, "</user><subject>");
            (void)nc_xml_text_append(&resp->body, a->subject ? a->subject : "");
            (void)ad_buf_append_str(&resp->body, "</subject><icon>");
            (void)nc_xml_text_append(&resp->body, icon);
            (void)ad_buf_append_str(&resp->body, "</icon><link></link><object_type>");
            (void)nc_xml_text_append(&resp->body, a->object_type ? a->object_type : "");
            (void)ad_buf_append_str(&resp->body, "</object_type><object_id>");
            (void)nc_xml_text_append(&resp->body,
                                     a->object_id && a->object_id[0] ? a->object_id : "0");
            (void)ad_buf_append_str(&resp->body, "</object_id><object_name>");
            (void)nc_xml_text_append(&resp->body, a->object_name ? a->object_name : "");
            (void)ad_buf_append_str(&resp->body, "</object_name></element>");
            (void)num;
        }
    }
    nc_ocs_close(&resp->body, wants_json);
    free(page);
    free(idxs);
    nc_activity_list_free(list, n);
    nc_activity_criteria_free(&criteria);
    return DAV_OK;
}

static dav_err_t nc_handle_shares(dav_store_t *store, const dav_nextcloud_options_t *options,
                                  const dav_request_t *req, nc_route_info_t *ri,
                                  dav_response_t *resp) {
    const char *dir = nc_public_dir(options);
    bool wants_json = nc_request_wants_json(req);
    if (!dir) {
        nc_ocs_error(resp, wants_json, 404, "sharing disabled");
        return DAV_OK;
    }
    if (!nc_ocs_gate(req, resp, wants_json, ri))
        return DAV_OK;
    const char *caller = nc_share_caller(options, req);
    if (!caller) {
        nc_ocs_error(resp, wants_json, 401, "authentication required");
        return DAV_OK;
    }
    const char *method = req->method ? req->method : "";
    const char *id = ri->share_id[0] ? ri->share_id : NULL;
    int64_t now = (int64_t)time(NULL);

    if (strcmp(method, "GET") == 0 && !id) {
        dav_nc_public_link_t *list = NULL;
        size_t n = 0;
        if (dav_nextcloud_public_list(dir, caller, &list, &n) != DAV_NC_PUB_OK) {
            nc_ocs_error(resp, wants_json, 500, "internal error");
            return DAV_OK;
        }
        /* Optional ?path= filter (stock getSharesByPath): the
         * iOS Details Sharing tab lists shares for one file, so
         * an unfiltered answer shows every link the caller owns
         * under every file. The query rides the adapters'
         * X-Alldav-Query stamp; the value is normalized exactly
         * as grant paths are at creation, then matched verbatim.
         * Absent param = unfiltered; present-but-unusable (bad
         * normalization) = no such path, empty list -- the same
         * answer stock gives for a path its lookup cannot
         * resolve. */
        char path_filter[DAV_MAX_PATH];
        bool filter_active = false;
        bool filter_ok = false;
        {
            nc_form_field_t *fields = NULL;
            size_t nfields = 0;
            const char *qs = dav_request_header(req, NC_QUERY_HEADER);
            if (qs && qs[0] && nc_form_parse(qs, strlen(qs), &fields, &nfields) == 0) {
                const char *p = nc_form_get(fields, nfields, "path");
                if (p) {
                    filter_active = true;
                    filter_ok = dav_normalize_path(p, path_filter, sizeof(path_filter)) == 0;
                    if (filter_ok) {
                        /* stock resolves the path to a node, where
                         * a trailing slash names the same entry;
                         * strip it (root exempt) so /pubdir and
                         * /pubdir/ select the same links */
                        size_t fl = strlen(path_filter);
                        while (fl > 1 && path_filter[fl - 1] == '/')
                            path_filter[--fl] = '\0';
                    }
                }
            }
            nc_form_free(fields, nfields);
        }
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type",
                                wants_json ? "application/json; charset=utf-8"
                                           : "application/xml; charset=utf-8");
        nc_ocs_open(&resp->body, wants_json, nc_ocs_ok_code(ri));
        bool first = true;
        if (wants_json)
            (void)ad_buf_append_str(&resp->body, "[");
        for (size_t i = 0; i < n; i++) {
            if (filter_active) {
                /* same trailing-slash insensitivity on the stored
                 * side (a link created with path=/pubdir/ stores
                 * the slash) */
                const char *ep = list[i].path ? list[i].path : "";
                size_t el = strlen(ep);
                while (el > 1 && ep[el - 1] == '/')
                    el--;
                if (!filter_ok || strlen(path_filter) != el || strncmp(ep, path_filter, el) != 0)
                    continue;
            }
            if (wants_json) {
                nc_share_json(&resp->body, &list[i], first);
                first = false;
            } else {
                nc_share_xml(&resp->body, &list[i]);
            }
        }
        if (wants_json)
            (void)ad_buf_append_str(&resp->body, "]");
        nc_ocs_close(&resp->body, wants_json);
        dav_nextcloud_public_links_free(list, n);
        return DAV_OK;
    }
    if (strcmp(method, "GET") == 0 && id) {
        dav_nc_public_link_t l;
        int rr = dav_nextcloud_public_resolve_id(dir, caller, id, now, &l);
        if (rr == DAV_NC_PUB_ERR_NOTFOUND || rr == DAV_NC_PUB_ERR_INVALID) {
            nc_ocs_error(resp, wants_json, 404, "share not found");
            return DAV_OK;
        }
        if (rr != DAV_NC_PUB_OK) {
            nc_ocs_error(resp, wants_json, 500, "internal error");
            return DAV_OK;
        }
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type",
                                wants_json ? "application/json; charset=utf-8"
                                           : "application/xml; charset=utf-8");
        nc_ocs_open(&resp->body, wants_json, nc_ocs_ok_code(ri));
        if (wants_json)
            nc_share_json(&resp->body, &l, true);
        else
            nc_share_xml(&resp->body, &l);
        nc_ocs_close(&resp->body, wants_json);
        dav_nextcloud_public_link_free(&l);
        return DAV_OK;
    }
    if (strcmp(method, "POST") == 0 && !id) {
        nc_form_field_t *f = NULL;
        size_t nf = 0;
        if (nc_form_parse(req->body ? req->body : "", req->body_len, &f, &nf) != 0) {
            nc_ocs_error(resp, wants_json, 400, "invalid request");
            return DAV_OK;
        }
        const char *path = nc_form_get(f, nf, "path");
        const char *stype = nc_form_get(f, nf, "shareType");
        const char *perms_s = nc_form_get(f, nf, "permissions");
        const char *expire = nc_form_get(f, nf, "expireDate");
        const char *name = nc_form_get(f, nf, "name");
        const char *password = nc_form_get(f, nf, "password");
        int64_t expiry = 0;
        int bad = path == NULL || path[0] == '\0' || stype == NULL || strcmp(stype, "3") != 0;
        char norm[DAV_MAX_PATH];
        if (!bad && dav_normalize_path(path, norm, sizeof(norm)) != 0)
            bad = 1;
        if (!bad && expire && expire[0] &&
            (nc_parse_expire_date(expire, &expiry) != 0 || expiry <= now))
            bad = 1;
        if (bad) {
            nc_form_free(f, nf);
            nc_ocs_error(resp, wants_json, 400, "invalid share parameters");
            return DAV_OK;
        }
        const char *perms = "r";
        if (perms_s) {
            long pv = strtol(perms_s, NULL, 10);
            perms = pv == 31 ? "rw" : "r";
        }
        dav_nc_public_link_t nl;
        int rc = dav_nextcloud_public_add(dir, caller, norm, perms, expiry, name, password, &nl);
        nc_form_free(f, nf);
        if (rc != DAV_NC_PUB_OK) {
            nc_ocs_error(resp, wants_json, rc == DAV_NC_PUB_ERR_INVALID ? 400 : 500,
                         "could not create share");
            return DAV_OK;
        }
        nc_activity_note_share(store, options, req, "shared", norm);
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type",
                                wants_json ? "application/json; charset=utf-8"
                                           : "application/xml; charset=utf-8");
        nc_ocs_open(&resp->body, wants_json, nc_ocs_ok_code(ri));
        if (wants_json)
            nc_share_json(&resp->body, &nl, true);
        else
            nc_share_xml(&resp->body, &nl);
        nc_ocs_close(&resp->body, wants_json);
        dav_nextcloud_public_link_free(&nl);
        return DAV_OK;
    }
    if (strcmp(method, "PUT") == 0 && id) {
        nc_form_field_t *f = NULL;
        size_t nf = 0;
        if (nc_form_parse(req->body ? req->body : "", req->body_len, &f, &nf) != 0) {
            nc_ocs_error(resp, wants_json, 400, "invalid request");
            return DAV_OK;
        }
        const char *expire = nc_form_get(f, nf, "expireDate");
        const char *perms_s = nc_form_get(f, nf, "permissions");
        const char *name = nc_form_get(f, nf, "name");
        const char *password = nc_form_get(f, nf, "password");
        int64_t expiry = -2;
        int bad = 0;
        if (expire) {
            if (expire[0] == '\0') {
                expiry = -1; /* empty clears */
            } else if (nc_parse_expire_date(expire, &expiry) != 0 || expiry <= now) {
                bad = 1;
            }
        }
        const char *perms = NULL;
        if (perms_s && perms_s[0]) {
            long pv = strtol(perms_s, NULL, 10);
            perms = pv == 31 ? "rw" : "r";
        }
        if (bad) {
            nc_form_free(f, nf);
            nc_ocs_error(resp, wants_json, 400, "invalid share parameters");
            return DAV_OK;
        }
        dav_nc_public_link_t cur;
        int rr = dav_nextcloud_public_resolve_id(dir, caller, id, now, &cur);
        if (rr == DAV_NC_PUB_ERR_NOTFOUND || rr == DAV_NC_PUB_ERR_INVALID) {
            nc_form_free(f, nf);
            nc_ocs_error(resp, wants_json, 404, "share not found");
            return DAV_OK;
        }
        if (rr != DAV_NC_PUB_OK) {
            nc_form_free(f, nf);
            nc_ocs_error(resp, wants_json, 500, "internal error");
            return DAV_OK;
        }
        dav_nextcloud_public_link_free(&cur);
        int rc = dav_nextcloud_public_update(dir, caller, id, name, perms, expiry, password);
        nc_form_free(f, nf);
        if (rc == DAV_NC_PUB_ERR_NOTFOUND) {
            nc_ocs_error(resp, wants_json, 404, "share not found");
            return DAV_OK;
        }
        if (rc != DAV_NC_PUB_OK) {
            nc_ocs_error(resp, wants_json, 500, "internal error");
            return DAV_OK;
        }
        dav_nc_public_link_t l;
        rr = dav_nextcloud_public_resolve_id(dir, caller, id, now, &l);
        if (rr != DAV_NC_PUB_OK) {
            nc_ocs_error(resp, wants_json, 500, "internal error");
            return DAV_OK;
        }
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type",
                                wants_json ? "application/json; charset=utf-8"
                                           : "application/xml; charset=utf-8");
        nc_ocs_open(&resp->body, wants_json, nc_ocs_ok_code(ri));
        if (wants_json)
            nc_share_json(&resp->body, &l, true);
        else
            nc_share_xml(&resp->body, &l);
        nc_ocs_close(&resp->body, wants_json);
        dav_nextcloud_public_link_free(&l);
        return DAV_OK;
    }
    if (strcmp(method, "DELETE") == 0 && id) {
        /* resolve the grant path first: the revoke below drops
         * the record the activity row names */
        char del_path[DAV_MAX_PATH];
        del_path[0] = '\0';
        {
            dav_nc_public_link_t cur;
            if (dav_nextcloud_public_resolve_id(dir, caller, id, now, &cur) == DAV_NC_PUB_OK) {
                snprintf(del_path, sizeof(del_path), "%s", cur.path ? cur.path : "");
                dav_nextcloud_public_link_free(&cur);
            }
        }
        int rc = dav_nextcloud_public_revoke(dir, caller, id);
        if (rc == DAV_NC_PUB_ERR_NOTFOUND) {
            nc_ocs_error(resp, wants_json, 404, "share not found");
            return DAV_OK;
        }
        if (rc != DAV_NC_PUB_OK) {
            nc_ocs_error(resp, wants_json, 500, "internal error");
            return DAV_OK;
        }
        if (del_path[0])
            nc_activity_note_share(store, options, req, "unshared", del_path);
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type",
                                wants_json ? "application/json; charset=utf-8"
                                           : "application/xml; charset=utf-8");
        nc_ocs_open(&resp->body, wants_json, nc_ocs_ok_code(ri));
        (void)ad_buf_append_str(&resp->body, wants_json ? "[]" : "");
        nc_ocs_close(&resp->body, wants_json);
        return DAV_OK;
    }
    resp->status = 405;
    dav_response_set_header(resp, "Allow", "GET, POST, PUT, DELETE");
    return DAV_OK;
}

/* Public-mount probe for the adapters: true when path names a
 * live grant under the configured store (the token segment is
 * resolved against the grant files; no store access). A
 * password-protected grant still probes true: the adapters
 * bypass their gate so the mount handler can answer the 401
 * challenge itself (it verifies the Basic password). */
bool dav_nextcloud_is_public_request(const char *path, const dav_nextcloud_options_t *options) {
    if (!path || !options || !nc_public_dir(options))
        return false;
    char rootbuf[DAV_MAX_PATH];
    const char *root = nc_discovery_root(options, rootbuf, sizeof(rootbuf));
    size_t rl = strlen(root);
    if (strncmp(path, root, rl) != 0 || path[rl] != '/')
        return false;
    const char *rest = path + rl;
    static const char pfx[] = "/public.php/dav/files/";
    if (strncmp(rest, pfx, sizeof(pfx) - 1) != 0)
        return false;
    char tok[129];
    nc_first_segment(rest + sizeof(pfx) - 1, tok, sizeof(tok));
    if (!nc_public_token_charset(tok))
        return false;
    dav_nc_public_link_t l;
    int rr =
        dav_nextcloud_public_resolve_token(nc_public_dir(options), tok, (int64_t)time(NULL), &l);
    if (rr == DAV_NC_PUB_OK)
        dav_nextcloud_public_link_free(&l);
    return rr == DAV_NC_PUB_OK;
}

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
    return nc_route_r(options, req, req->path, &ri) != NC_ROUTE_NONE;
}

/* SEARCH injection context for the core engine: the dispatch store
 * plus its upload store (NULL on the files area, where the upload
 * area flag is false). dav_search_inject_fn signature adapter. */
typedef struct {
    dav_store_t *store;
    dav_store_t *upload_store;
} nc_search_ctx_t;

static int nc_search_inject(void *ud, const dav_meta_t *meta, dav_prop_list_t *all) {
    nc_search_ctx_t *ctx = ud;
    return nc_inject_props(ctx->store, ctx->upload_store, meta, meta->path, false, all);
}

/* Shared-root scope binding: the historic pin rule (same helper the
 * files route uses). */
struct nc_search_user_ctx {
    const dav_nextcloud_options_t *opt;
    const dav_request_t *req;
};

static bool nc_search_user_ok(void *ud, const char *usr) {
    struct nc_search_user_ctx *c = ud;
    return nc_user_ok(c->opt, c->req, usr);
}

bool dav_nextcloud_is_alias_request(const dav_nextcloud_options_t *options,
                                    const dav_request_t *req) {
    if (!req || !req->path)
        return false;
    nc_route_info_t ri;
    return nc_route_r(options, req, req->path, &ri) == NC_ROUTE_ALIAS;
}

/* ------------------------------------------------------------------ */
/* unified search (OCS): providers list + files search                 */
/* ------------------------------------------------------------------ */

/* Case-insensitive substring test (strcasestr is not declared
 * under the strict feature macros on every libc). */
static bool nc_name_contains_ci(const char *haystack, const char *needle) {
    size_t nl = strlen(needle);
    if (nl == 0)
        return true;
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i]))
            i++;
        if (i == nl)
            return true;
    }
    return false;
}

typedef struct {
    char *path; /* store path ("/media/pic.jpg") */
    char *content_type;
    bool is_collection;
    char *excerpt; /* content-match snippet (NULL for name matches) */
} nc_usearch_hit_t;

typedef struct {
    dav_store_t *store;
    const char *term;
    nc_usearch_hit_t *hits;
    size_t nhits;
    size_t cap;
    bool oom;
} nc_usearch_walk_t;

/* Recursive filename walk for unified search. Pruning mirrors the
 * SEARCH walk: managed dot segments never surface, and the
 * virtual inbox/outbox collections at the store root are hidden. */
static void nc_usearch_walk(nc_usearch_walk_t *w, const char *dir, bool at_root) {
    if (w->oom)
        return;
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (w->store->ops->list(w->store, dir, &kids, &nk) != DAV_OK)
        return;
    for (size_t i = 0; i < nk && !w->oom; i++) {
        dav_meta_t *m = &kids[i];
        if (!m->path || m->path[0] != '/')
            continue;
        bool dotseg = false;
        for (const char *p = m->path; *p; p++)
            if (*p == '/' && p[1] == '.') {
                dotseg = true;
                break;
            }
        if (dotseg)
            continue;
        if (at_root) {
            const char *seg = m->path + 1;
            size_t sl = strcspn(seg, "/");
            if ((sl == 5 && memcmp(seg, "inbox", 5) == 0) ||
                (sl == 6 && memcmp(seg, "outbox", 6) == 0))
                continue;
        }
        if (m->kind == DAV_RES_COLLECTION)
            nc_usearch_walk(w, m->path, false);
        if (w->oom)
            break;
        const char *base = strrchr(m->path, '/');
        base = base ? base + 1 : m->path;
        if (!nc_name_contains_ci(base, w->term))
            continue;
        if (w->nhits >= 100000)
            continue; /* REPORT_MAX_LIMIT parity bound */
        if (w->nhits == w->cap) {
            size_t nc2 = w->cap ? w->cap * 2 : 64;
            nc_usearch_hit_t *na = realloc(w->hits, nc2 * sizeof(*na));
            if (!na) {
                w->oom = true;
                break;
            }
            w->hits = na;
            w->cap = nc2;
        }
        nc_usearch_hit_t *h = &w->hits[w->nhits];
        h->path = ad_xstrdup(m->path);
        h->content_type = ad_xstrdup(m->content_type ? m->content_type : "");
        h->is_collection = m->kind == DAV_RES_COLLECTION;
        h->excerpt = NULL;
        if (!h->path || !h->content_type) {
            free(h->path);
            free(h->content_type);
            w->oom = true;
            break;
        }
        w->nhits++;
    }
    for (size_t i = 0; i < nk; i++)
        dav_meta_free(&kids[i]);
    free(kids);
}

static int nc_usearch_hit_cmp(const void *a, const void *b) {
    return strcmp(((const nc_usearch_hit_t *)a)->path, ((const nc_usearch_hit_t *)b)->path);
}

/* OCS meta open for unified search: statuscode 200 (v2) or 100
 * (v1, with the legacy totalitems/itemsperpage fields stock
 * emits). */
static void nc_usearch_meta_open(ad_buf_t *b, bool json, const nc_route_info_t *ri) {
    char code[32];
    snprintf(code, sizeof(code), "%d", nc_ocs_ok_code(ri));
    if (json) {
        (void)ad_buf_append_str(b, "{\"ocs\":{\"meta\":{\"status\":\"ok\",\"statuscode\":");
        (void)ad_buf_append_str(b, code);
        (void)ad_buf_append_str(b, ",\"message\":\"OK\"");
        if (!ri->ocs_v2)
            (void)ad_buf_append_str(b, ",\"totalitems\":\"\",\"itemsperpage\":\"\"");
        (void)ad_buf_append_str(b, "},\"data\":");
    } else {
        (void)ad_buf_append_str(b, "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                                   "<ocs><meta><status>ok</status><statuscode>");
        (void)ad_buf_append_str(b, code);
        (void)ad_buf_append_str(b, "</statuscode><message>OK</message>");
        if (!ri->ocs_v2)
            (void)ad_buf_append_str(b, "<totalitems></totalitems><itemsperpage></itemsperpage>");
        (void)ad_buf_append_str(b, "</meta><data>");
    }
}

/* Icon path for a unified-search entry, by content type (stock
 * serves theming filetype icons; the version hash stock appends
 * differs per install and is not reproduced). */
static const char *nc_usearch_icon(const char *ct) {
    if (strncmp(ct, "image/", 6) == 0)
        return "/index.php/apps/theming/img/core/filetypes/image.svg";
    if (strncmp(ct, "audio/", 6) == 0)
        return "/index.php/apps/theming/img/core/filetypes/audio.svg";
    if (strncmp(ct, "video/", 6) == 0)
        return "/index.php/apps/theming/img/core/filetypes/video.svg";
    if (strncmp(ct, "text/", 5) == 0)
        return "/index.php/apps/theming/img/core/filetypes/text.svg";
    return "/index.php/apps/theming/img/core/filetypes/application.svg";
}

static dav_err_t nc_handle_unified_search(dav_store_t *store,
                                          const dav_nextcloud_options_t *options,
                                          const dav_request_t *req, nc_route_info_t *ri,
                                          dav_response_t *resp) {
    const char *method = req->method ? req->method : "";
    if (strcmp(method, "GET") != 0 && strcmp(method, "HEAD") != 0) {
        resp->status = 405;
        dav_response_set_header(resp, "Allow", "GET, HEAD");
        return DAV_OK;
    }
    bool json = nc_request_wants_json(req);
    ad_buf_t *b = &resp->body;

    if (ri->route == NC_ROUTE_USEARCH_LIST) {
        resp->status = 200;
        dav_response_set_header(resp, "Content-Type",
                                json ? "application/json; charset=utf-8"
                                     : "application/xml; charset=utf-8");
        nc_usearch_meta_open(b, json, ri);
        if (json) {
            (void)ad_buf_append_str(b,
                                    "[{\"id\":\"files\",\"appId\":\"files\",\"name\":\"Files\","
                                    "\"icon\":\"/apps/files/img/app.svg\",\"order\":5,"
                                    "\"isExternalProvider\":false,\"triggers\":[\"files\"],"
                                    "\"filters\":{\"term\":\"string\"},\"inAppSearch\":false}]}}");
        } else {
            (void)ad_buf_append_str(b,
                                    "<element><id>files</id><appId>files</appId><name>Files</name>"
                                    "<icon>/apps/files/img/app.svg</icon><order>5</order>"
                                    "<isExternalProvider></isExternalProvider>"
                                    "<triggers><element>files</element></triggers>"
                                    "<filters><term>string</term></filters>"
                                    "<inAppSearch></inAppSearch></element></data></ocs>");
        }
        return DAV_OK;
    }

    /* NC_ROUTE_USEARCH_SEARCH */
    if (strcmp(ri->usearch_provider, "files") != 0) {
        /* Stock ships five more default providers. None of them
         * has data on an alldav store, so answer with the exact
         * empty-result shape stock returns for each (circles is
         * paginated with a numeric cursor; the rest are not).
         * A genuinely unknown id keeps the 500/996 envelope
         * below. */
        static const struct {
            const char *id;
            const char *name;
            bool paginated;
        } known[] = {{"systemtags", "Tags", false},
                     {"circles", "Teams", true},
                     {"comments", "Comments", false},
                     {"settings_apps", "Apps", false},
                     {"settings", "Settings", false}};
        const char *pname = NULL;
        bool pag = false;
        for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
            if (strcmp(ri->usearch_provider, known[i].id) == 0) {
                pname = known[i].name;
                pag = known[i].paginated;
                break;
            }
        }
        if (pname) {
            resp->status = 200;
            dav_response_set_header(resp, "Content-Type",
                                    json ? "application/json; charset=utf-8"
                                         : "application/xml; charset=utf-8");
            nc_usearch_meta_open(b, json, ri);
            if (json) {
                (void)ad_buf_append_str(b, "{\"name\":\"");
                (void)nc_json_escape(b, pname);
                if (pag)
                    (void)ad_buf_append_str(
                        b, "\",\"isPaginated\":true,\"entries\":[],\"cursor\":5}}}");
                else
                    (void)ad_buf_append_str(
                        b, "\",\"isPaginated\":false,\"entries\":[],\"cursor\":null}}}");
            } else {
                (void)ad_buf_append_str(b, "<name>");
                (void)nc_xml_text_append(b, pname);
                (void)ad_buf_append_str(
                    b,
                    pag ? "</name><isPaginated>1</isPaginated><entries></entries><cursor>5</cursor>"
                        : "</name><isPaginated></isPaginated><entries></entries><cursor></cursor>");
                (void)ad_buf_append_str(b, "</data></ocs>");
            }
            return DAV_OK;
        }
        /* unknown provider: stock 500/996 envelope */
        /* stock answers unknown providers with a 500/996 envelope */
        resp->status = 500;
        dav_response_set_header(resp, "Content-Type",
                                json ? "application/json; charset=utf-8"
                                     : "application/xml; charset=utf-8");
        if (json) {
            (void)ad_buf_append_str(b,
                                    "{\"ocs\":{\"meta\":{\"status\":\"failure\","
                                    "\"statuscode\":996,\"message\":\"Internal Server Error\\n\"},"
                                    "\"data\":[]}}");
        } else {
            (void)ad_buf_append_str(
                b, "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                   "<ocs><meta><status>failure</status><statuscode>996</statuscode>"
                   "<message>Internal Server Error\n</message></meta><data></data></ocs>");
        }
        return DAV_OK;
    }

    nc_form_field_t *fields = NULL;
    size_t nfields = 0;
    const char *qs = dav_request_header(req, NC_QUERY_HEADER);
    if (qs && qs[0])
        (void)nc_form_parse(qs, strlen(qs), &fields, &nfields);
    const char *term = nc_form_get(fields, nfields, "term");
    if (!term || !term[0]) {
        resp->status = 400;
        dav_response_set_header(resp, "Content-Type",
                                json ? "application/json; charset=utf-8"
                                     : "application/xml; charset=utf-8");
        if (json) {
            (void)ad_buf_append_str(b, "{\"ocs\":{\"meta\":{\"status\":\"failure\","
                                       "\"statuscode\":400,\"message\":\"\"},"
                                       "\"data\":\"No valid filters provided\"}}");
        } else {
            (void)ad_buf_append_str(
                b, "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                   "<ocs><meta><status>failure</status><statuscode>400</statuscode>"
                   "<message></message></meta><data>No valid filters provided</data></ocs>");
        }
        nc_form_free(fields, nfields);
        return DAV_OK;
    }
    long limit = 5, cursor = 0;
    const char *lim_s = nc_form_get(fields, nfields, "limit");
    const char *cur_s = nc_form_get(fields, nfields, "cursor");
    if (lim_s && lim_s[0]) {
        char *e = NULL;
        long v = strtol(lim_s, &e, 10);
        if (e && e != lim_s && v > 0) {
            limit = v;
            if (limit > 1000)
                limit = 1000;
        }
    }
    if (cur_s && cur_s[0]) {
        char *e = NULL;
        long v = strtol(cur_s, &e, 10);
        if (e && e != cur_s && v >= 0)
            cursor = v;
    }

    nc_usearch_walk_t w;
    memset(&w, 0, sizeof(w));
    w.store = store;
    w.term = term;
    nc_usearch_walk(&w, "/", true);
    if (w.oom) {
        for (size_t i = 0; i < w.nhits; i++) {
            free(w.hits[i].path);
            free(w.hits[i].content_type);
            free(w.hits[i].excerpt);
        }
        free(w.hits);
        nc_form_free(fields, nfields);
        resp->status = 500;
        ad_buf_clear(b);
        return DAV_OK;
    }
    if (w.nhits > 1)
        qsort(w.hits, w.nhits, sizeof(*w.hits), nc_usearch_hit_cmp);

    /* content matches (FTS5): appended after the filename hits
     * in bm25 order, deduped against them; each carries its
     * snippet excerpt for the subline. A stale row (file
     * vanished since indexing) is dropped via the stat. */
    {
        dav_search_index_t *ix = dav_search_index_open(store);
        if (ix) {
            dav_search_hit_t *chits = NULL;
            size_t nch = 0;
            if (dav_search_index_query(ix, term, 1000, &chits, &nch) == 0) {
                for (size_t ci = 0; ci < nch; ci++) {
                    const char *cpath = chits[ci].path;
                    bool dup = false;
                    for (size_t i = 0; i < w.nhits; i++) {
                        if (strcmp(w.hits[i].path, cpath) == 0) {
                            dup = true;
                            break;
                        }
                    }
                    if (dup)
                        continue;
                    dav_meta_t m;
                    dav_meta_init(&m);
                    bool live =
                        store->ops->stat(store, cpath, &m) == DAV_OK && m.kind == DAV_RES_FILE;
                    if (live) {
                        if (w.nhits == w.cap) {
                            size_t nc2 = w.cap ? w.cap * 2 : 64;
                            nc_usearch_hit_t *na = realloc(w.hits, nc2 * sizeof(*na));
                            if (!na) {
                                dav_meta_free(&m);
                                break;
                            }
                            w.hits = na;
                            w.cap = nc2;
                        }
                        nc_usearch_hit_t *h = &w.hits[w.nhits];
                        h->path = ad_xstrdup(cpath);
                        h->content_type = ad_xstrdup(m.content_type ? m.content_type : "");
                        h->is_collection = false;
                        h->excerpt = ad_xstrdup(chits[ci].excerpt ? chits[ci].excerpt : "");
                        if (h->path && h->content_type && h->excerpt)
                            w.nhits++;
                        else {
                            free(h->path);
                            free(h->content_type);
                            free(h->excerpt);
                        }
                    }
                    dav_meta_free(&m);
                }
            }
            dav_search_hits_free(chits, nch);
            dav_search_index_close(ix);
        }
    }

    long start = cursor;
    if (start > (long)w.nhits)
        start = (long)w.nhits;
    long end = start + limit;
    if (end > (long)w.nhits)
        end = (long)w.nhits;
    long next_cursor = cursor + limit;

    char base[DAV_MAX_PATH + 512];
    nc_login_base_url(req, options, base, sizeof(base));
    size_t bl = strlen(base);
    if (bl > 1 && base[bl - 1] == '/')
        base[bl - 1] = '\0';

    resp->status = 200;
    dav_response_set_header(resp, "Content-Type",
                            json ? "application/json; charset=utf-8"
                                 : "application/xml; charset=utf-8");
    nc_usearch_meta_open(b, json, ri);
    if (json) {
        (void)ad_buf_append_str(b, "{\"name\":\"Files\",\"isPaginated\":true,\"entries\":[");
    } else {
        (void)ad_buf_append_str(b, "<name>Files</name><isPaginated>1</isPaginated><entries>");
    }
    bool first = true;
    for (long i = start; i < end; i++) {
        nc_usearch_hit_t *h = &w.hits[i];
        const char *slash = strrchr(h->path, '/');
        const char *name = slash ? slash + 1 : h->path;
        char parent[DAV_MAX_PATH];
        if (h->excerpt && h->excerpt[0]) {
            /* content match: stock shows the match context */
            snprintf(parent, sizeof(parent), "%s", h->excerpt);
        } else if (slash && slash != h->path)
            snprintf(parent, sizeof(parent), "in %.*s", (int)(slash - h->path - 1), h->path + 1);
        else
            parent[0] = '\0';
        char *fid = nc_ensure_id(store, h->path);
        const char *icon = h->is_collection
                               ? "/index.php/apps/theming/img/core/filetypes/folder.svg"
                               : nc_usearch_icon(h->content_type);
        if (json) {
            if (!first)
                (void)ad_buf_append_str(b, ",");
            first = false;
            (void)ad_buf_append_str(b, "{\"thumbnailUrl\":\"");
            (void)nc_json_escape(b, base);
            (void)ad_buf_append_str(b, "/index.php/core/preview?x=32&y=32&fileId=");
            (void)nc_json_escape(b, fid ? fid : "");
            (void)ad_buf_append_str(b, "\",\"title\":\"");
            (void)nc_json_escape(b, name);
            (void)ad_buf_append_str(b, "\",\"subline\":\"");
            (void)nc_json_escape(b, parent);
            (void)ad_buf_append_str(b, "\",\"resourceUrl\":\"");
            (void)nc_json_escape(b, base);
            (void)ad_buf_append_str(b, "/index.php/f/");
            (void)nc_json_escape(b, fid ? fid : "");
            (void)ad_buf_append_str(b, "\",\"icon\":\"");
            (void)nc_json_escape(b, icon);
            (void)ad_buf_append_str(b, "\",\"rounded\":false,\"attributes\":{\"fileId\":\"");
            (void)nc_json_escape(b, fid ? fid : "");
            (void)ad_buf_append_str(b, "\",\"path\":\"");
            (void)nc_json_escape(b, h->path);
            (void)ad_buf_append_str(b, "\"}}");
        } else {
            (void)ad_buf_append_str(b, "<element><thumbnailUrl>");
            (void)nc_xml_text_append(b, base);
            (void)ad_buf_append_str(b, "/index.php/core/preview?x=32&amp;y=32&amp;fileId=");
            (void)nc_xml_text_append(b, fid ? fid : "");
            (void)ad_buf_append_str(b, "</thumbnailUrl><title>");
            (void)nc_xml_text_append(b, name);
            (void)ad_buf_append_str(b, "</title><subline>");
            (void)nc_xml_text_append(b, parent);
            (void)ad_buf_append_str(b, "</subline><resourceUrl>");
            (void)nc_xml_text_append(b, base);
            (void)ad_buf_append_str(b, "/index.php/f/");
            (void)nc_xml_text_append(b, fid ? fid : "");
            (void)ad_buf_append_str(b, "</resourceUrl><icon>");
            (void)nc_xml_text_append(b, icon);
            (void)ad_buf_append_str(b, "</icon><rounded></rounded><attributes><fileId>");
            (void)nc_xml_text_append(b, fid ? fid : "");
            (void)ad_buf_append_str(b, "</fileId><path>");
            (void)nc_xml_text_append(b, h->path);
            (void)ad_buf_append_str(b, "</path></attributes></element>");
        }
        free(fid);
    }
    {
        char num[32];
        snprintf(num, sizeof(num), "%ld", next_cursor);
        if (json) {
            (void)ad_buf_append_str(b, "],\"cursor\":");
            (void)ad_buf_append_str(b, num);
            (void)ad_buf_append_str(b, "}}}");
        } else {
            (void)ad_buf_append_str(b, "</entries><cursor>");
            (void)ad_buf_append_str(b, num);
            (void)ad_buf_append_str(b, "</cursor></data></ocs>");
        }
    }
    for (size_t i = 0; i < w.nhits; i++) {
        free(w.hits[i].path);
        free(w.hits[i].content_type);
        free(w.hits[i].excerpt);
    }
    free(w.hits);
    nc_form_free(fields, nfields);
    return DAV_OK;
}

/* ------------------------------------------------------------------ */
/* preview generation (docs/thumbnails-design.md)                      */
/* ------------------------------------------------------------------ */

/* Helper executable path: configured value wins; otherwise the
 * sibling of the running daemon binary (alldavd-preview next to
 * alldavd). Resolution is best-effort (Linux /proc/self/exe,
 * FreeBSD kern.proc.path); NULL when unavailable, which makes
 * cache misses answer 404. */
static const char *nc_preview_helper_path(const dav_nextcloud_options_t *options, char *buf,
                                          size_t bufsz) {
    if (options && options->preview_helper && options->preview_helper[0])
        return options->preview_helper;
    char exe[DAV_MAX_PATH];
    ssize_t n = -1;
#ifdef __linux__
    n = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
#elif defined(__FreeBSD__)
    size_t elen = sizeof(exe) - 1;
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1};
    n = sysctl(mib, 4, exe, &elen, NULL, 0) == 0 ? (ssize_t)elen - 1 : -1;
#else
    (void)exe;
    n = -1;
#endif
    if (n <= 0)
        return NULL;
    exe[n] = '\0';
    char *slash = strrchr(exe, '/');
    if (!slash)
        return NULL;
    *slash = '\0';
    if (snprintf(buf, bufsz, "%s/alldavd-preview", exe) >= (int)bufsz)
        return NULL;
    return buf;
}

static int nc_preview_class_of(long want) {
    static const int classes[] = {32, 64, 128, 256, 512, 1024, 2048};
    for (size_t i = 0; i < sizeof(classes) / sizeof(classes[0]); i++)
        if (want <= classes[i])
            return classes[i];
    return 2048;
}

/* One cache entry found by the eviction scan. */
typedef struct {
    char *path;    /* full path of the entry file */
    int64_t mtime; /* epoch seconds (st_mtime) */
    int64_t size;
} nc_cache_entry_t;

static int nc_cache_entry_cmp(const void *a, const void *b) {
    const nc_cache_entry_t *ea = a, *eb = b;
    if (ea->mtime != eb->mtime)
        return ea->mtime < eb->mtime ? -1 : 1;
    return strcmp(ea->path, eb->path);
}

/* Evict oldest preview-cache entries until the total fits the
 * budget. Scans {root}/.alldav.d/previews/{id}/CLASS-HASH.jpg (the
 * class-hash entry files; .lock and temp files are ignored and
 * never touched). The entry just published (keep_path) is
 * exempt even when it is the oldest, so a single oversized
 * entry cannot be evicted under its own request; with the
 * budget at 0 eviction is disabled. Returns the number of
 * entries evicted. Best-effort: scan failures just skip. */
static long nc_preview_cache_evict(const dav_nextcloud_options_t *options, const char *root,
                                   const char *keep_path) {
    int64_t budget = options ? options->preview_cache_max_bytes : 0;
    if (budget == 0)
        return 0; /* disabled */
    if (budget < 0)
        budget = 1LL << 30; /* <= 0 selects the 1 GiB default */
    char base[DAV_MAX_PATH + 64];
    if (snprintf(base, sizeof(base), "%s/.alldav.d/previews", root) >= (int)sizeof(base))
        return 0;
    DIR *ddd = opendir(base);
    if (!ddd)
        return 0;
    nc_cache_entry_t *ents = NULL;
    size_t nent = 0, capent = 0;
    int64_t total = 0;
    struct dirent *de;
    while ((de = readdir(ddd)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        char iddir[DAV_MAX_PATH + 96];
        if (snprintf(iddir, sizeof(iddir), "%s/%s", base, de->d_name) >= (int)sizeof(iddir))
            continue;
        DIR *idd = opendir(iddir);
        if (!idd)
            continue;
        struct dirent *ie;
        while ((ie = readdir(idd)) != NULL) {
            size_t nl = strlen(ie->d_name);
            if (nl < 4 || strcmp(ie->d_name + nl - 4, ".jpg") != 0)
                continue;
            char full[DAV_MAX_PATH + 160];
            if (snprintf(full, sizeof(full), "%s/%s", iddir, ie->d_name) >= (int)sizeof(full))
                continue;
            struct stat st;
            if (stat(full, &st) != 0 || !S_ISREG(st.st_mode))
                continue;
            if (nent == capent) {
                size_t ncap = capent ? capent * 2 : 256;
                nc_cache_entry_t *ne = realloc(ents, ncap * sizeof(*ne));
                if (!ne)
                    break;
                ents = ne;
                capent = ncap;
            }
            ents[nent].path = strdup(full);
            if (!ents[nent].path)
                break;
            ents[nent].mtime = (int64_t)st.st_mtime;
            ents[nent].size = (int64_t)st.st_size;
            total += ents[nent].size;
            nent++;
        }
        closedir(idd);
    }
    closedir(ddd);
    long evicted = 0;
    if (total > budget && nent > 1) {
        qsort(ents, nent, sizeof(*ents), nc_cache_entry_cmp);
        for (size_t i = 0; i < nent && total > budget; i++) {
            if (keep_path && strcmp(ents[i].path, keep_path) == 0)
                continue;
            if (unlink(ents[i].path) == 0) {
                total -= ents[i].size;
                evicted++;
            }
        }
    }
    for (size_t i = 0; i < nent; i++)
        free(ents[i].path);
    free(ents);
    return evicted;
}

/* Depth-first walk resolving a persisted oc:id to a store path.
 * Compares stored ids only (never mints): a preview for a file
 * nobody has listed yet 404s until a listing mints it, which is
 * the same lifecycle as the id's first observation elsewhere.
 * (nc_preview_find_t is declared with the activity recorders
 * near the top of the file.) */
static void nc_preview_find_walk(nc_preview_find_t *f, const char *dir, bool at_root) {
    if (f->found)
        return;
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (f->store->ops->list(f->store, dir, &kids, &nk) != DAV_OK)
        return;
    for (size_t i = 0; i < nk && !f->found; i++) {
        dav_meta_t *m = &kids[i];
        if (!m->path || m->path[0] != '/')
            continue;
        bool dotseg = false;
        for (const char *p = m->path; *p; p++)
            if (*p == '/' && p[1] == '.') {
                dotseg = true;
                break;
            }
        if (dotseg)
            continue;
        if (at_root) {
            const char *seg = m->path + 1;
            size_t sl = strcspn(seg, "/");
            if ((sl == 5 && memcmp(seg, "inbox", 5) == 0) ||
                (sl == 6 && memcmp(seg, "outbox", 6) == 0))
                continue;
        }
        if (m->kind == DAV_RES_COLLECTION) {
            nc_preview_find_walk(f, m->path, false);
            continue;
        }
        char *id = nc_get_id(f->store, m->path);
        if (id && strcmp(id, f->want_id) == 0)
            f->found = xstrdup(m->path);
        free(id);
    }
    for (size_t i = 0; i < nk; i++)
        dav_meta_free(&kids[i]);
    free(kids);
}

/* mkdir -p for the cache chain (best-effort; cache failures
 * degrade to serve-uncached, never to an error answer). */
static void nc_mkdir_p(const char *path) {
    char buf[DAV_MAX_PATH];
    size_t len = strlen(path);
    if (len >= sizeof(buf))
        return;
    memcpy(buf, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            mkdir(buf, 0700);
            buf[i] = '/';
        }
    }
    mkdir(buf, 0700);
}

/* Read a whole cache file (bounded). Returns malloc'd bytes. */
static unsigned char *nc_read_file_bounded(const char *path, size_t maxlen, size_t *outlen) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 || (uint64_t)st.st_size > maxlen) {
        close(fd);
        return NULL;
    }
    size_t len = (size_t)st.st_size;
    unsigned char *buf = malloc(len ? len : 1);
    if (!buf) {
        close(fd);
        return NULL;
    }
    size_t done = 0;
    while (done < len) {
        ssize_t r = read(fd, buf + done, len - done);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return NULL;
        }
        if (r == 0)
            break;
        done += (size_t)r;
    }
    close(fd);
    *outlen = done;
    return buf;
}

/* Spawn the decode helper over two pipes and run one decode:
 * header line + source bytes in (fd 3), status byte + JPEG bytes
 * out (fd 4). The helper reads its whole input before writing,
 * so the parent's blocking write loop cannot deadlock. EOF,
 * crash, spawn failure and timeout all collapse to "no
 * preview". Output is validated by the caller (JPEG magic +
 * size cap). */
static int nc_preview_spawn_ex(const char *helper, const unsigned char *in, size_t inlen, long tw,
                               long th, int mode, long long max_pixels, int timeout_seconds,
                               unsigned char **out, size_t *outlen, int kind, int src_fd,
                               const char *ffmpeg_path);
static int nc_preview_spawn(const char *helper, const unsigned char *in, size_t inlen, long tw,
                            long th, int mode, long long max_pixels, int timeout_seconds,
                            unsigned char **out, size_t *outlen) {
    return nc_preview_spawn_ex(helper, in, inlen, tw, th, mode, max_pixels, timeout_seconds, out,
                               outlen, 0, -1, NULL);
}

/* kind 0 (image): in/inlen are the buffered source bytes,
 * written to the helper pipe as before. kind 1 (video):
 * inlen is the source file size and src_fd its open descriptor;
 * nothing is written but the header - the fd is dup2'd to the
 * helper's fd 5 and the helper pumps it into ffmpeg itself.
 * ffmpeg_path rides in helper argv[1] (video only). */
static int nc_preview_spawn_ex(const char *helper, const unsigned char *in, size_t inlen, long tw,
                               long th, int mode, long long max_pixels, int timeout_seconds,
                               unsigned char **out, size_t *outlen, int kind, int src_fd,
                               const char *ffmpeg_path) {
    *out = NULL;
    *outlen = 0;
    /* dup the source fd above the protocol range first: the
     * caller's fd may itself be 3, 4 or 5, and the spawn file
     * actions dup2 other fds onto those numbers before the
     * source dup2 would run */
    int vsrc = -1;
    if (kind == 1) {
        if (src_fd < 0)
            return -1;
        vsrc = fcntl(src_fd, F_DUPFD_CLOEXEC, 6);
        if (vsrc < 0)
            return -1;
    }
    int pin[2] = {-1, -1}, pout[2] = {-1, -1};
    if (pipe2(pin, O_CLOEXEC) != 0 || pipe2(pout, O_CLOEXEC) != 0) {
        if (pin[0] >= 0)
            close(pin[0]);
        if (pin[1] >= 0)
            close(pin[1]);
        if (vsrc >= 0)
            close(vsrc);
        return -1;
    }
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (devnull < 0) {
        posix_spawn_file_actions_destroy(&fa);
        close(pin[0]);
        close(pin[1]);
        close(pout[0]);
        close(pout[1]);
        if (vsrc >= 0)
            close(vsrc);
        return -1;
    }
    (void)posix_spawn_file_actions_adddup2(&fa, pin[0], 3);
    (void)posix_spawn_file_actions_adddup2(&fa, pout[1], 4);
    (void)posix_spawn_file_actions_adddup2(&fa, devnull, STDIN_FILENO);
    (void)posix_spawn_file_actions_adddup2(&fa, devnull, STDOUT_FILENO);
    (void)posix_spawn_file_actions_adddup2(&fa, devnull, STDERR_FILENO);
    /* close the parent-side originals - but never fds 3/4: a
     * pipe end may already BE 3 or 4 in this process, in which
     * case the dup2 above was a no-op and closing it here would
     * kill the protocol channel in the child */
    if (pin[0] != 3 && pin[0] != 4)
        (void)posix_spawn_file_actions_addclose(&fa, pin[0]);
    if (pin[1] != 3 && pin[1] != 4)
        (void)posix_spawn_file_actions_addclose(&fa, pin[1]);
    if (pout[0] != 3 && pout[0] != 4)
        (void)posix_spawn_file_actions_addclose(&fa, pout[0]);
    if (pout[1] != 3 && pout[1] != 4)
        (void)posix_spawn_file_actions_addclose(&fa, pout[1]);
    if (devnull != 3 && devnull != 4)
        (void)posix_spawn_file_actions_addclose(&fa, devnull);
    if (vsrc >= 0) {
        /* video source -> helper fd 5 (after the 3/4 dup2s, so a
         * coincidental protocol-range number cannot clobber it);
         * vsrc >= 6 by construction, so closing it in the child
         * is always safe */
        (void)posix_spawn_file_actions_adddup2(&fa, vsrc, 5);
        (void)posix_spawn_file_actions_addclose(&fa, vsrc);
    }

    char hdr[160];
    int hlen = kind == 1 ? snprintf(hdr, sizeof(hdr), "ALLDAV-PV1 %ld %ld %d %lld %zu 1\n", tw, th,
                                    mode, max_pixels, inlen)
                         : snprintf(hdr, sizeof(hdr), "ALLDAV-PV1 %ld %ld %d %lld %zu\n", tw, th,
                                    mode, max_pixels, inlen);
    if (hlen <= 0 || hlen >= (int)sizeof(hdr)) {
        posix_spawn_file_actions_destroy(&fa);
        close(pin[0]);
        close(pin[1]);
        close(pout[0]);
        close(pout[1]);
        close(devnull);
        if (vsrc >= 0)
            close(vsrc);
        return -1;
    }
    char *argv3[3];
    argv3[0] = (char *)helper;
    argv3[1] = kind == 1 ? (char *)(ffmpeg_path ? ffmpeg_path : "") : NULL;
    argv3[2] = NULL;
    pid_t pid = -1;
    int rc = posix_spawn(&pid, helper, &fa, NULL, argv3, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(pin[0]);
    close(pout[1]);
    close(devnull);
    if (vsrc >= 0)
        close(vsrc);
    if (rc != 0 || pid < 0) {
        close(pin[1]);
        close(pout[0]);
        return -1;
    }
    /* write header + input; the helper drains continuously.
     * kind 1 sends the header only (the payload rides fd 5) */
    const unsigned char *parts[2] = {(const unsigned char *)hdr, in};
    size_t plens[2] = {(size_t)hlen, kind == 1 ? 0 : inlen};
    bool write_failed = false;
    for (int part = 0; part < 2 && !write_failed; part++) {
        size_t po = 0;
        while (po < plens[part]) {
            ssize_t w = write(pin[1], parts[part] + po, plens[part] - po);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                write_failed = true;
                break;
            }
            if (w == 0) {
                write_failed = true;
                break;
            }
            po += (size_t)w;
        }
    }
    close(pin[1]);

    /* read reply to EOF under the timeout */
    size_t cap = 1u << 16, len = 0;
    unsigned char *buf = malloc(cap);
    if (!buf) {
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, NULL, 0);
        close(pout[0]);
        return -1;
    }
    long long deadline_ms = timeout_seconds * 1000LL;
    long long waited_ms = 0;
    bool timed_out = false;
    int rfd = pout[0];
    for (;;) {
        struct pollfd pfd;
        pfd.fd = rfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int slice = 250;
        int pr = poll(&pfd, 1, slice);
        if (pr < 0 && errno == EINTR)
            continue;
        waited_ms += slice;
        if (pr == 0) {
            if (waited_ms >= deadline_ms) {
                timed_out = true;
                break;
            }
            continue;
        }
        if (pr < 0)
            break;
        if (len == cap) {
            if (cap >= (16u << 20)) { /* output hard cap */
                timed_out = true;
                break;
            }
            cap *= 2;
            unsigned char *nb = realloc(buf, cap);
            if (!nb)
                break;
            buf = nb;
        }
        ssize_t r = read(rfd, buf + len, cap - len);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            break; /* EOF */
        len += (size_t)r;
    }
    close(rfd);
    if (timed_out || write_failed)
        (void)kill(pid, SIGKILL);
    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR)
        ;
    if (timed_out || write_failed || len == 0) {
        free(buf);
        return -1;
    }
    int status = buf[0];
    if (status != 'O') {
        free(buf);
        return status == 'U' ? -2 : -1;
    }
    if (len < 3 || buf[1] != 0xff || buf[2] != 0xd8) {
        free(buf);
        return -1;
    }
    memmove(buf, buf + 1, len - 1);
    *out = buf;
    *outlen = len - 1;
    return 0;
}

/* Stock-shaped error envelope for the preview route: the stock
 * controller answers DataResponse([], ...) - a bare "[]" JSON
 * array with the matching status code. */
static void nc_preview_error(dav_response_t *resp, int status) {
    resp->status = status;
    dav_response_set_header(resp, "Content-Type", "application/json; charset=utf-8");
    (void)ad_buf_append_str(&resp->body, "[]");
}

/* Cache-miss decode: obtain the source (bounded by the stat
 * size so an oversized file never enters memory; video never
 * enters memory at all - its open fd rides to the helper) and
 * spawn the helper. Returns 0 with *out set, -1 on any failure
 * (caller answers the stock 404). Extracted from the miss path
 * so the single-flight lock can wrap it without leaking fds
 * across early returns. */
static int nc_preview_decode_miss(dav_store_t *store, const dav_nextcloud_options_t *options,
                                  const char *store_path, bool is_video, uint64_t src_size,
                                  int class_box, int mode, unsigned char **out, size_t *outlen) {
    *out = NULL;
    *outlen = 0;
    char helper_buf[DAV_MAX_PATH];
    const char *helper = nc_preview_helper_path(options, helper_buf, sizeof(helper_buf));
    if (!helper)
        return -1;
    long long max_pixels =
        options && options->preview_max_pixels > 0 ? options->preview_max_pixels : 100000000LL;
    int timeout_s =
        options && options->preview_timeout_seconds > 0 ? options->preview_timeout_seconds : 10;
    if (is_video) {
        long long max_video = options && options->preview_max_video_input_bytes > 0
                                  ? options->preview_max_video_input_bytes
                                  : (4LL << 30);
        if (src_size > (uint64_t)max_video || src_size == 0)
            return -1;
        int vfd = -1;
        dav_err_t oerr = DAV_OK;
        dav_meta_t ometa;
        dav_meta_init(&ometa);
        int orc = store->ops->open_read(store, store_path, &vfd, &ometa, &oerr);
        dav_meta_free(&ometa);
        if (orc < 0 || vfd < 0)
            return -1;
        const char *ffpath = options && options->preview_ffmpeg && options->preview_ffmpeg[0]
                                 ? options->preview_ffmpeg
                                 : "/usr/local/bin/ffmpeg";
        int src_rc = nc_preview_spawn_ex(helper, NULL, (size_t)src_size, class_box, class_box, mode,
                                         max_pixels, timeout_s, out, outlen, 1, vfd, ffpath);
        close(vfd);
        return src_rc == 0 && *out ? 0 : -1;
    }
    long long max_input = options && options->preview_max_input_bytes > 0
                              ? options->preview_max_input_bytes
                              : (64LL << 20);
    if (src_size > (uint64_t)max_input)
        return -1;
    ad_buf_t inbuf;
    ad_buf_init(&inbuf);
    dav_meta_t rmeta;
    dav_meta_init(&rmeta);
    dav_err_t rerr = store->ops->read_all(store, store_path, &inbuf, &rmeta);
    dav_meta_free(&rmeta);
    if (rerr != DAV_OK || inbuf.len == 0 || inbuf.len > (size_t)max_input) {
        ad_buf_free(&inbuf);
        return -1;
    }
    int src_rc = nc_preview_spawn(helper, (const unsigned char *)inbuf.data, inbuf.len, class_box,
                                  class_box, mode, max_pixels, timeout_s, out, outlen);
    ad_buf_free(&inbuf);
    return src_rc == 0 && *out ? 0 : -1;
}

static dav_err_t nc_handle_preview(dav_store_t *store, const dav_nextcloud_options_t *options,
                                   const dav_request_t *req, const nc_route_info_t *ri,
                                   dav_response_t *resp) {
    (void)ri;
    const char *method = req->method ? req->method : "";
    bool is_head = strcmp(method, "HEAD") == 0;
    if (!is_head && strcmp(method, "GET") != 0) {
        resp->status = 405;
        dav_response_set_header(resp, "Allow", "GET, HEAD");
        return DAV_OK;
    }

    nc_form_field_t *fields = NULL;
    size_t nfields = 0;
    const char *qs = dav_request_header(req, NC_QUERY_HEADER);
    if (qs && qs[0])
        (void)nc_form_parse(qs, strlen(qs), &fields, &nfields);

    /* dimensions: stock defaults 32x32; -1 means "use the
     * original" (we clamp to the top class). A zero dimension
     * arrives from clients sizing a thumbnail cell before
     * layout (the iOS viewer's Details placeholder does this);
     * stock answers 400 there, but the client then never
     * recovers its preview and the Details action hangs, so
     * treat 0 as the stock default instead. Values below -1
     * keep the stock 400. */
    long x = 32, y = 32;
    const char *xs = nc_form_get(fields, nfields, "x");
    const char *ys = nc_form_get(fields, nfields, "y");
    char *endp = NULL;
    if (xs && xs[0]) {
        long v = strtol(xs, &endp, 10);
        x = (endp && *endp == '\0') ? v : 32;
    }
    if (ys && ys[0]) {
        long v = strtol(ys, &endp, 10);
        y = (endp && *endp == '\0') ? v : 32;
    }
    if (x < -1 || y < -1) {
        nc_preview_error(resp, 400);
        nc_form_free(fields, nfields);
        return DAV_OK;
    }
    if (x == 0)
        x = 32;
    if (y == 0)
        y = 32;
    if (x < 0)
        x = 2048;
    if (y < 0)
        y = 2048;
    long want = x > y ? x : y;
    int class_box = nc_preview_class_of(want);

    /* aspect/crop: a=1 preserves aspect (fit); otherwise mode
     * cover crops center, anything else stretches to the box */
    bool keep_aspect = false;
    const char *as = nc_form_get(fields, nfields, "a");
    if (as && (strcmp(as, "1") == 0 || strcasecmp(as, "true") == 0))
        keep_aspect = true;
    const char *modes = nc_form_get(fields, nfields, "mode");
    int mode = keep_aspect ? 0 : (modes && strcmp(modes, "cover") == 0 ? 1 : 2);

    /* resolve the target path (copy the id out before freeing
     * the form fields: it names the cache directory below) */
    char fid_copy[128];
    fid_copy[0] = '\0';
    char *store_path = NULL;
    bool by_id = false;
    const char *fid_s = nc_form_get(fields, nfields, "fileId");
    if (fid_s && fid_s[0])
        snprintf(fid_copy, sizeof(fid_copy), "%s", fid_s);
    const char *file_s = nc_form_get(fields, nfields, "file");
    if (fid_s && fid_s[0]) {
        nc_preview_find_t f;
        f.store = store;
        f.want_id = fid_s;
        f.found = NULL;
        nc_preview_find_walk(&f, "/", true);
        store_path = f.found;
        by_id = store_path != NULL;
        if (!store_path) {
            nc_preview_error(resp, 404);
            nc_form_free(fields, nfields);
            return DAV_OK;
        }
    } else if (file_s && file_s[0]) {
        char norm[DAV_MAX_PATH];
        /* file= is user-root-relative on stock; our store paths
         * are absolute, so normalize the slash-prefixed form */
        char withslash[DAV_MAX_PATH];
        const char *cand = file_s;
        if (file_s[0] != '/') {
            if (strlen(file_s) + 1 >= sizeof(withslash)) {
                nc_preview_error(resp, 400);
                nc_form_free(fields, nfields);
                return DAV_OK;
            }
            withslash[0] = '/';
            strcpy(withslash + 1, file_s);
            cand = withslash;
        }
        if (dav_normalize_path(cand, norm, sizeof(norm)) != 0 || norm[0] == '\0') {
            nc_preview_error(resp, 400);
            nc_form_free(fields, nfields);
            return DAV_OK;
        }
        store_path = xstrdup(norm);
        if (!store_path) {
            nc_preview_error(resp, 404);
            nc_form_free(fields, nfields);
            return DAV_OK;
        }
        /* user-root-relative fallback for shared stores: the
         * stock form names the path inside the caller's files
         * area, i.e. {mount}/files/{user}{file} on a shared
         * store; in per-user mode the delegate root already is
         * the files area and the verbatim form above resolved */
        {
            dav_meta_t m;
            dav_meta_init(&m);
            bool exists = store->ops->stat(store, store_path, &m) == DAV_OK;
            dav_meta_free(&m);
            if (!exists) {
                const char *usr = (req->principal && req->principal[0])
                                      ? req->principal
                                      : (options && options->user ? options->user : NULL);
                const char *mount = options && options->mount && options->mount[0]
                                        ? options->mount
                                        : "/remote.php/dav";
                char ucand[DAV_MAX_PATH];
                if (usr && usr[0] &&
                    snprintf(ucand, sizeof(ucand), "%s/files/%s%s", mount, usr, store_path) <
                        (int)sizeof(ucand)) {
                    dav_meta_init(&m);
                    bool ex2 = store->ops->stat(store, ucand, &m) == DAV_OK;
                    dav_meta_free(&m);
                    if (ex2) {
                        free(store_path);
                        store_path = xstrdup(ucand);
                    }
                }
            }
        }
    } else {
        nc_preview_error(resp, 400);
        nc_form_free(fields, nfields);
        return DAV_OK;
    }
    nc_form_free(fields, nfields);

    /* stat: collections and missing nodes 404 (stock parity) */
    dav_meta_t meta;
    dav_meta_init(&meta);
    if (store->ops->stat(store, store_path, &meta) != DAV_OK || meta.kind != DAV_RES_FILE) {
        dav_meta_free(&meta);
        free(store_path);
        nc_preview_error(resp, 404);
        return DAV_OK;
    }
    char *etag_src = xstrdup(meta.etag ? meta.etag : "");
    int64_t src_mtime_ns = meta.mtime_ns;
    uint64_t src_size = meta.size;
    /* video posters ride the same route: the guessed content
     * type (stat-filled by extension on the fs store) selects
     * the streamed ffmpeg path over the buffered image path */
    bool is_video = meta.content_type && strncmp(meta.content_type, "video/", 6) == 0;
    dav_meta_free(&meta);

    /* cache key: content identity (mtime_ns, size) inside the
     * caller's store root; a NULL root (non-fs store) simply
     * disables caching. The leading generation number versions
     * the pixel transform itself: entries rendered before a
     * transform change (e.g. EXIF orientation handling added in
     * generation 2) must never be served again, and keying on
     * content alone would resurrect them indefinitely. Bump the
     * generation whenever decode/rotate/resample semantics
     * change. */
    const char *root = nc_store_root(store);
    char cache_file[DAV_MAX_PATH + 256];
    cache_file[0] = '\0';
    char src_hash[65];
    {
        char keybuf[96];
        snprintf(keybuf, sizeof(keybuf), "2:%lld:%llu", (long long)src_mtime_ns,
                 (unsigned long long)src_size);
        ad_sha256_hex(keybuf, strlen(keybuf), src_hash);
    }
    const char *cache_id = by_id ? fid_copy : NULL;
    char idbuf[128];
    if (!cache_id) {
        char *id = nc_get_id(store, store_path);
        snprintf(idbuf, sizeof(idbuf), "%s", id ? id : "noid");
        free(id);
        cache_id = idbuf;
    }
    /* fileid values are our 8-digit mints; a hostile file= path
     * could carry an id with separators - sanitize to one safe
     * segment (the id only names the cache dir) */
    char safe_id[128];
    {
        size_t si = 0;
        for (size_t i = 0; cache_id[i] && si + 1 < sizeof(safe_id); i++) {
            char c = cache_id[i];
            safe_id[si++] = (isalnum((unsigned char)c) || c == '-' || c == '_') ? c : '_';
        }
        safe_id[si] = '\0';
        if (si == 0)
            snprintf(safe_id, sizeof(safe_id), "noid");
    }
    bool have_cache_slot = false;
    if (root && root[0]) {
        if (snprintf(cache_file, sizeof(cache_file), "%s/.alldav.d/previews/%s/%d-%s.jpg", root,
                     safe_id, class_box, src_hash) < (int)sizeof(cache_file))
            have_cache_slot = true;
    }

    unsigned char *jpg = NULL;
    size_t jpglen = 0;
    bool from_cache = false;
    if (have_cache_slot) {
        jpg = nc_read_file_bounded(cache_file, 32u << 20, &jpglen);
        if (jpg)
            from_cache = true;
    }

    if (!jpg) {
        /* cache miss, single-flight: when a cache slot exists,
         * take the per-id flock first and re-check the cache
         * under it - concurrent misses for the same file then
         * decode once and serve the winner's entry (measured:
         * 8 concurrent misses spawned 8 helpers without this).
         * flock failure degrades to the unlocked path. */
        int lockfd = -1;
        char dirpath[DAV_MAX_PATH + 128];
        if (have_cache_slot) {
            snprintf(dirpath, sizeof(dirpath), "%s/.alldav.d/previews/%s", root, safe_id);
            nc_mkdir_p(dirpath);
            char lockpath[DAV_MAX_PATH + 160];
            if (snprintf(lockpath, sizeof(lockpath), "%s/.lock", dirpath) < (int)sizeof(lockpath)) {
                lockfd = open(lockpath, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
                if (lockfd >= 0 && flock(lockfd, LOCK_EX) != 0) {
                    close(lockfd);
                    lockfd = -1;
                }
            }
            if (lockfd >= 0) {
                jpg = nc_read_file_bounded(cache_file, 32u << 20, &jpglen);
                if (jpg)
                    from_cache = true;
            }
        }
        if (!jpg) {
            int src_rc = nc_preview_decode_miss(store, options, store_path, is_video, src_size,
                                                class_box, mode, &jpg, &jpglen);
            if (src_rc != 0 || !jpg) {
                if (lockfd >= 0)
                    close(lockfd);
                free(etag_src);
                free(store_path);
                nc_preview_error(resp, 404);
                return DAV_OK;
            }
        }
        if (!from_cache) {
            /* parent-side output validation: JPEG magic + size cap */
            if (jpglen < 4 || jpg[0] != 0xff || jpg[1] != 0xd8 || jpg[jpglen - 2] != 0xff ||
                jpg[jpglen - 1] != 0xd9 || jpglen > (16u << 20)) {
                free(jpg);
                if (lockfd >= 0)
                    close(lockfd);
                free(etag_src);
                free(store_path);
                nc_preview_error(resp, 404);
                return DAV_OK;
            }
            if (have_cache_slot) {
                /* atomic publish: temp file beside the cache file +
                 * rename (under the single-flight lock above, so
                 * this is belt-and-braces against a lockless writer) */
                char tmpl[DAV_MAX_PATH + 256];
                nc_mkdir_p(dirpath);
                /* temp beside the cache file (same directory, so
                 * the rename is atomic); pid suffices - concurrent
                 * writers use distinct pids and converge on rename */
                snprintf(tmpl, sizeof(tmpl), "%s/.tmp-%ld.jpg", dirpath, (long)getpid());
                int cfd = open(tmpl, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                if (cfd >= 0) {
                    size_t done = 0;
                    bool ok = true;
                    while (done < jpglen) {
                        ssize_t w = write(cfd, jpg + done, jpglen - done);
                        if (w < 0) {
                            if (errno == EINTR)
                                continue;
                            ok = false;
                            break;
                        }
                        done += (size_t)w;
                    }
                    if (close(cfd) != 0)
                        ok = false;
                    /* publish on full write; every other outcome
                     * removes the temp file (a lost rename race
                     * just re-decodes next time) */
                    if (!ok || rename(tmpl, cache_file) != 0)
                        unlink(tmpl);
                    else
                        /* bound the cache: evict oldest entries
                         * (never the one just published) until
                         * the budget fits again */
                        (void)nc_preview_cache_evict(options, root, cache_file);
                }
            }
        }
        if (lockfd >= 0)
            close(lockfd);
    }

    /* ETag over the served bytes; If-None-Match short-circuits */
    char etag_hex[65];
    ad_sha256_hex(jpg, jpglen, etag_hex);
    char etag_val[80];
    snprintf(etag_val, sizeof(etag_val), "\"%s\"", etag_hex);
    const char *inm = dav_request_header(req, "If-None-Match");
    resp->status = 200;
    dav_response_set_header(resp, "Content-Type", "image/jpeg");
    dav_response_set_header(resp, "ETag", etag_val);
    dav_response_set_header(resp, "Cache-Control", "private, max-age=86400, immutable");
    {
        time_t exp = time(NULL) + 86400;
        struct tm tmv;
        char expbuf[40];
        if (gmtime_r(&exp, &tmv) &&
            strftime(expbuf, sizeof(expbuf), "%a, %d %b %Y %H:%M:%S GMT", &tmv) > 0)
            dav_response_set_header(resp, "Expires", expbuf);
    }
    (void)from_cache;
    if (inm && strcmp(inm, etag_val) == 0) {
        resp->status = 304;
        free(jpg);
        free(etag_src);
        free(store_path);
        return DAV_OK;
    }
    if (!is_head)
        (void)ad_buf_append(&resp->body, jpg, jpglen);
    free(jpg);
    free(etag_src);
    free(store_path);
    return DAV_OK;
}

dav_err_t dav_nextcloud_dispatch(dav_store_t *store, const dav_request_t *req,
                                 const dav_nextcloud_options_t *options, dav_response_t *resp) {
    if (!store || !req || !req->method || !req->path || !resp)
        return DAV_ERR_INVALID;
    nc_route_info_t ri;
    if (nc_route_r(options, req, req->path, &ri) == NC_ROUTE_NONE)
        return DAV_ERR_NOSUPP;

    const char *method = req->method;
    if (ri.route == NC_ROUTE_USEARCH_LIST || ri.route == NC_ROUTE_USEARCH_SEARCH) {
        return nc_handle_unified_search(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_DISC_WELLKNOWN || ri.route == NC_ROUTE_DISC_STATUS ||
        ri.route == NC_ROUTE_DISC_CAPS || ri.route == NC_ROUTE_DISC_USER) {
        return nc_handle_discovery(req, &ri, options, resp);
    }
    if (ri.route == NC_ROUTE_BULK) {
        if (strcmp(method, "POST") != 0) {
            resp->status = 405;
            dav_response_set_header(resp, "Allow", "POST");
            return DAV_OK;
        }
        return nc_handle_bulk(store, options, req, resp);
    }
    if (ri.route == NC_ROUTE_COMMENTS) {
        return nc_handle_comments(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_TRASH) {
        return nc_handle_trash(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_VERSIONS) {
        return nc_handle_versions(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_PUBLIC) {
        return nc_handle_public(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_PUB_UPLOADS) {
        return nc_handle_pub_uploads(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_PUB_BULK) {
        return nc_handle_pub_bulk(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_SHARES) {
        return nc_handle_shares(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_ACTIVITY || ri.route == NC_ROUTE_ACTIVITY_FILTERS) {
        return nc_handle_activity(store, options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_LOGIN_INIT || ri.route == NC_ROUTE_LOGIN_POLL ||
        ri.route == NC_ROUTE_LOGIN_FLOW || ri.route == NC_ROUTE_LOGIN_GRANT) {
        return nc_handle_login_flow(options, req, &ri, resp);
    }
    if (ri.route == NC_ROUTE_PREVIEW) {
        return nc_handle_preview(store, options, req, &ri, resp);
    }
    /* DASL basicsearch: the arbiter form (NC_ROUTE_SEARCH) and the
     * files-addressed form (any SEARCH routed NC_ROUTE_FILES).
     * The body scope selects the subtree; the store is the
     * caller's already-selected dispatch store (per-user delegate
     * in per-user mode) and is never re-derived from the scope
     * user. Public hrefs use the full NC mount, and every
     * candidate carries nc_inject_props output so oc:/nc: props
     * answer in the 200 propstat. A SEARCH here is
     * authenticated-only: the adapters never route it through the
     * anonymous discovery bypass, and scope-user validation fails
     * closed without a principal. */
    if (strcmp(method, "SEARCH") == 0 &&
        (ri.route == NC_ROUTE_SEARCH || ri.route == NC_ROUTE_FILES)) {
        nc_search_ctx_t sctx = {store, NULL};
        struct nc_search_user_ctx uctx = {options, req};
        const char *scope_mount =
            options && options->mount && options->mount[0] ? options->mount : "/remote.php/dav";
        /* Emit mount: the arbiter route carries only the bare NC
         * mount, but rows are files-area resources and must render
         * under {mount}/files/{scope-user}. The validated scope
         * user is re-derived here for rendering only (the handler
         * binds the authority check itself): the files route's
         * user when files-addressed, else the principal in
         * per-user mode, else the pin user. */
        char emit_mount[DAV_MAX_PATH];
        emit_mount[0] = '\0';
        const char *base_mount = ri.mount;
        if (ri.route == NC_ROUTE_SEARCH) {
            const char *emit_user = NULL;
            if (options && options->per_user_files && req->principal)
                emit_user = req->principal;
            else if (options && options->user)
                emit_user = options->user;
            if (emit_user) {
                size_t ml = strlen(scope_mount);
                while (ml > 0 && scope_mount[ml - 1] == '/')
                    ml--;
                if (snprintf(emit_mount, sizeof(emit_mount), "%.*s/files/%s", (int)ml, scope_mount,
                             emit_user) < (int)sizeof(emit_mount))
                    base_mount = emit_mount;
            }
        }
        return dav_search_handle_ex(store, req, resp, base_mount, nc_search_inject, &sctx,
                                    scope_mount, options && options->per_user_files,
                                    nc_search_user_ok, &uctx);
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
        if (okpath != 0)
            return (dav_store_close(up), free(r.path), r.path = orig_path, resp->status = 400,
                    DAV_OK);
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
                        /* version snapshot of the superseded
                         * contents (best effort; the checksum
                         * rollback below leaves it restorable) */
                        if (existed)
                            (void)nc_version_snapshot(store, dri.store_path);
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
                                    int64_t v = 0;
                                    if (nc_parse_i64(ct, &v) && v >= 0) {
                                        char vb[32];
                                        snprintf(vb, sizeof(vb), "%lld", (long long)v);
                                        if ((store->caps & DAV_CAP_DEAD_PROPS) &&
                                            store->ops->props_set)
                                            (void)store->ops->props_set(
                                                store, dri.store_path, "oc:creationtime",
                                                DAV_NS_OWNCLOUD, "creationtime", vb);
                                    }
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
        /* version snapshot of the superseded contents (best
         * effort; a checksum-failure rollback below leaves the
         * snapshot restorable) */
        if (existed)
            (void)nc_version_snapshot(store, ri.store_path);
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
                nc_activity_note(store, options, req, existed ? "file_changed" : "file_created",
                                 ri.store_path, existed);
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
            nc_activity_note(store, options, req, "file_created", ri.store_path, false);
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
        /* version snapshot of a destination file the core is about
         * to delete for the overwrite (best effort). MOVE/COPY
         * without Overwrite: F fail instead, so nothing is taken. */
        if (dst_ok) {
            const char *ov = dav_request_header(req, "Overwrite");
            if (!ov || strcmp(ov, "F") != 0) {
                dav_meta_t dm;
                dav_meta_init(&dm);
                bool dst_file = store->ops->stat(store, dri.store_path, &dm) == DAV_OK &&
                                dm.kind == DAV_RES_FILE;
                dav_meta_free(&dm);
                if (dst_file)
                    (void)nc_version_snapshot(store, dri.store_path);
            }
        }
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
            nc_activity_note(store, options, req, is_move ? "file_moved" : "file_created",
                             dri.store_path, false);
            if (is_move) {
                /* keep the version location record pointing at the
                 * new path (the oc:id travelled with the sidecar) */
                {
                    char *mid = nc_get_id(store, dri.store_path);
                    if (mid) {
                        (void)nc_version_meta_write(store, mid, dri.store_path);
                        free(mid);
                    }
                }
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

    /* DELETE in the files area moves to the trash (Tier 2) instead
     * of removing; the user root itself is refused (trashing the
     * whole tree is never what a client means). Aliases fall
     * through to permanent delete below. When no trash store is
     * available (non-fs store), DELETE stays permanent. */
    if (strcmp(method, "DELETE") == 0 && ri.route == NC_ROUTE_FILES) {
        if (strcmp(ri.store_path, "/") == 0) {
            resp->status = 403;
            free(r.path);
            r.path = orig_path;
            return DAV_OK;
        }
        if (!nc_exists(store, ri.store_path)) {
            resp->status = 404;
            free(r.path);
            r.path = orig_path;
            return DAV_OK;
        }
        dav_nc_trash_item_t trashed;
        if (nc_trash_move_in(store, ri.user, ri.store_path, &trashed) == 0) {
            nc_activity_note(store, options, req, "file_deleted", ri.store_path, false);
            dav_nextcloud_trash_item_free(&trashed);
            resp->status = 204;
            free(r.path);
            r.path = orig_path;
            return DAV_OK;
        }
        /* trash unavailable: permanent delete below */
    }

    /* everything else (GET/HEAD/DELETE/OPTIONS/LOCK/UNLOCK/REPORT/
     * PROPPATCH/MKCALENDAR/SEARCH on non-files areas): ordinary
     * dispatch with the public mount so hrefs carry the Nextcloud
     * prefix. (Files-area SEARCH never reaches here; it is handled
     * above with injection.) */
    {
        bool was_delete = strcmp(method, "DELETE") == 0;
        (void)dav_dispatch(store, &r, ri.mount, resp);
        free(r.path);
        r.path = orig_path;
        if (was_delete && (resp->status == 204 || resp->status == 200)) {
            nc_activity_note(store, options, req, "file_deleted", ri.store_path, false);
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
                    /* The wire form carries the algorithm in
                     * upper case ("SHA1:...", "MD5:..."): the
                     * stock client matches the type against
                     * upper-case constants and rejects a
                     * lower-case type as unknown. */
                    snprintf(norm, sizeof(norm), "%s:%s", nc_alg_name(a, true), hex);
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
