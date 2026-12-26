/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides flock(). Leave feature macros unset there; other
 * platforms get the strict view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif

/*
 * Public-link grant store (DESIGN Sec. 10): per-user grant files
 * under a store directory, mode 0700 for the directory and 0600
 * for the files, one record per line:
 *
 *   id <TAB> token <TAB> store-path <TAB> permissions <TAB>
 *   created <TAB> expiry <TAB> password-hash <TAB> name
 *
 * The owner is implied by the file (<dir>/{user}.links); expiry
 * is epoch seconds (0 = no expiry). Tokens are 128-bit secrets
 * stored in plaintext because the token *is* the URL capability
 * (contrast app passwords in src/auth/app_password.c, Argon2id-hashed
 * and never recoverable). Link passwords, by contrast, are
 * PBKDF2-HMAC-SHA256 records ("pbkdf2-sha256$<iters>$<salt>$<dk>"):
 * the plaintext is never stored, and a leaked grant file still
 * forces an offline dictionary attack per link.
 *
 * Every read-modify-write holds an flock() on the grant file
 * itself (plus the atomic temp+rename save), so the daemon and
 * alldav-admin cannot tear each other's updates. Reads resolve
 * by loading the one user's file; token resolution scans every
 * user's file (the store is small; an index is a later
 * optimisation only if listings prove it needed).
 */

#include "alldav/nextcloud.h"
#include "alldav/util.h"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static bool ncpl_valid_user(const char *user) {
    if (!user || !user[0])
        return false;
    size_t n = strlen(user);
    if (n > 128)
        return false;
    return ad_segment_valid(user, n);
}

static bool ncpl_valid_token(const char *token) {
    if (!token || !token[0] || strlen(token) > 128)
        return false;
    for (const char *p = token; *p; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
            return false;
    }
    return true;
}

static bool ncpl_valid_id(const char *id) {
    if (!id || !id[0] || strlen(id) > 64)
        return false;
    for (const char *p = id; *p; p++) {
        char c = *p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
            return false;
    }
    return true;
}

/* Path and name fields may not carry TAB/CR/LF (the record
 * separator) and must be valid UTF-8. The store path additionally
 * must be a normalised absolute store path. */
static bool ncpl_valid_field(const char *s, size_t maxlen) {
    if (!s || strlen(s) > maxlen)
        return false;
    for (const char *p = s; *p; p++)
        if (*p == '\t' || *p == '\n' || *p == '\r')
            return false;
    return ad_utf8_valid(s, strlen(s));
}

static bool ncpl_valid_store_path(const char *path) {
    if (!ncpl_valid_field(path, DAV_MAX_PATH - 1) || path[0] != '/')
        return false;
    char norm[DAV_MAX_PATH];
    return dav_normalize_path(path, norm, sizeof(norm)) == 0 && strcmp(norm, path) == 0;
}

/* ------------------------------------------------------------------ */
/* Link passwords: PBKDF2-HMAC-SHA256 records                          */
/* ------------------------------------------------------------------ */

/* Record form: pbkdf2-sha256$<iterations>$<salt-b64url>$<dk-b64url>
 * with a 128-bit salt and a 256-bit derived key. The iteration
 * count is stored in the record so the cost can be raised later
 * without invalidating existing links. */

#define NCPL_PBKDF2_ITERS 210000
#define NCPL_PBKDF2_SALT_LEN 16
#define NCPL_PBKDF2_DK_LEN 32

static const char ncpl_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static void ncpl_b64_encode(const unsigned char *in, size_t len, char *out) {
    size_t o = 0;
    for (size_t i = 0; i + 3 <= len; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | in[i + 2];
        out[o++] = ncpl_b64[(v >> 18) & 63];
        out[o++] = ncpl_b64[(v >> 12) & 63];
        out[o++] = ncpl_b64[(v >> 6) & 63];
        out[o++] = ncpl_b64[v & 63];
    }
    size_t rem = len % 3;
    if (rem == 1) {
        uint32_t v = (uint32_t)in[len - 1] << 16;
        out[o++] = ncpl_b64[(v >> 18) & 63];
        out[o++] = ncpl_b64[(v >> 12) & 63];
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)in[len - 2] << 16) | ((uint32_t)in[len - 1] << 8);
        out[o++] = ncpl_b64[(v >> 18) & 63];
        out[o++] = ncpl_b64[(v >> 12) & 63];
        out[o++] = ncpl_b64[(v >> 6) & 63];
    }
    out[o] = '\0';
}

/* Decode a base64url field (no padding). Returns the byte count
 * or -1 on malformed input / insufficient capacity. */
static int ncpl_b64_decode(const char *in, unsigned char *out, size_t outcap) {
    uint32_t acc = 0;
    int nbits = 0;
    size_t o = 0;
    for (const char *p = in; *p; p++) {
        const char *hit = strchr(ncpl_b64, *p);
        if (!hit)
            return -1;
        acc = (acc << 6) | (uint32_t)(hit - ncpl_b64);
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            if (o >= outcap)
                return -1;
            out[o++] = (unsigned char)((acc >> nbits) & 0xFF);
        }
    }
    return (int)o;
}

char *dav_nextcloud_public_password_hash(const char *password) {
    if (!password || !password[0])
        return NULL;
    unsigned char salt[NCPL_PBKDF2_SALT_LEN];
    if (RAND_bytes(salt, sizeof(salt)) != 1)
        return NULL;
    unsigned char dk[NCPL_PBKDF2_DK_LEN];
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, sizeof(salt), NCPL_PBKDF2_ITERS,
                          EVP_sha256(), NCPL_PBKDF2_DK_LEN, dk) != 1)
        return NULL;
    char salt_b64[32], dk_b64[48];
    ncpl_b64_encode(salt, sizeof(salt), salt_b64);
    ncpl_b64_encode(dk, sizeof(dk), dk_b64);
    char head[64];
    snprintf(head, sizeof(head), "pbkdf2-sha256$%d$", NCPL_PBKDF2_ITERS);
    size_t need = strlen(head) + strlen(salt_b64) + 1 + strlen(dk_b64) + 1;
    char *rec = malloc(need);
    if (!rec)
        return NULL;
    snprintf(rec, need, "%s%s$%s", head, salt_b64, dk_b64);
    return rec;
}

bool dav_nextcloud_public_password_verify(const char *record, const char *password) {
    if (!record || !record[0] || !password)
        return false;
    /* split into exactly 4 $-fields */
    char buf[256];
    size_t rl = strlen(record);
    if (rl >= sizeof(buf))
        return false;
    memcpy(buf, record, rl + 1);
    char *f[4];
    int nf = 0;
    char *p = buf;
    f[nf++] = p;
    while (nf < 4) {
        char *t = strchr(p, '$');
        if (!t)
            break;
        *t = '\0';
        f[nf++] = t + 1;
        p = t + 1;
    }
    if (nf != 4 || strcmp(f[0], "pbkdf2-sha256") != 0)
        return false;
    if (!f[1][0])
        return false;
    for (const char *q = f[1]; *q; q++)
        if (*q < '0' || *q > '9')
            return false;
    long iters = strtol(f[1], NULL, 10);
    if (iters < 1 || iters > 10000000L)
        return false;
    unsigned char salt[NCPL_PBKDF2_SALT_LEN];
    unsigned char want[NCPL_PBKDF2_DK_LEN];
    if (ncpl_b64_decode(f[2], salt, sizeof(salt)) != (int)sizeof(salt) ||
        ncpl_b64_decode(f[3], want, sizeof(want)) != (int)sizeof(want))
        return false;
    unsigned char got[NCPL_PBKDF2_DK_LEN];
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password), salt, sizeof(salt), (int)iters,
                          EVP_sha256(), NCPL_PBKDF2_DK_LEN, got) != 1)
        return false;
    /* constant-time compare */
    unsigned char diff = 0;
    for (size_t i = 0; i < sizeof(got); i++)
        diff |= (unsigned char)(got[i] ^ want[i]);
    return diff == 0;
}

static int ncpl_ensure_dir(const char *dir) {
    struct stat st;
    if (stat(dir, &st) == 0)
        return S_ISDIR(st.st_mode) ? 0 : -1;
    if (mkdir(dir, 0700) == 0 || errno == EEXIST)
        return 0;
    /* one level up, then retry: the daemon creates the
     * configured directory chain itself, like the app-password
     * store does for its nested paths */
    char *dup = ad_xstrdup(dir);
    if (!dup)
        return -1;
    size_t dl = strlen(dup);
    while (dl > 1 && dup[dl - 1] == '/') {
        dup[--dl] = '\0';
    }
    char *slash = strrchr(dup, '/');
    int rc = -1;
    if (slash && slash != dup) {
        *slash = '\0';
        rc = ncpl_ensure_dir(dup);
        *slash = '/';
    }
    free(dup);
    if (rc != 0)
        return -1;
    return mkdir(dir, 0700) == 0 || errno == EEXIST ? 0 : -1;
}

static char *ncpl_user_path(const char *dir, const char *user) {
    size_t need = strlen(dir) + 1 + strlen(user) + 7;
    char *p = malloc(need);
    if (!p)
        return NULL;
    snprintf(p, need, "%s/%s.links", dir, user);
    return p;
}

static void ncpl_rand_bytes(unsigned char *out, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        uint64_t x = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
        for (size_t i = 0; i < n; i++) {
            x = x * 6364136223846793005ULL + 1442695040888963407ULL;
            out[i] = (unsigned char)(x >> 56);
        }
        return;
    }
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, out + off, n - off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        off += (size_t)r;
    }
    close(fd);
    if (off < n)
        memset(out + off, 0, n - off);
}

/* 128-bit token, base64url without padding (22 chars): same
 * generator shape as app passwords (32 bytes there; links carry
 * half the entropy because the URL is the capability). */
static void ncpl_new_token(char *out, size_t outcap) {
    unsigned char raw[16];
    ncpl_rand_bytes(raw, sizeof(raw));
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t o = 0;
    for (size_t i = 0; i + 3 <= sizeof(raw); i += 3) {
        uint32_t v = ((uint32_t)raw[i] << 16) | ((uint32_t)raw[i + 1] << 8) | raw[i + 2];
        out[o++] = b64[(v >> 18) & 63];
        out[o++] = b64[(v >> 12) & 63];
        out[o++] = b64[(v >> 6) & 63];
        out[o++] = b64[v & 63];
    }
    /* 16 = 15 + 1: last byte -> 2 chars */
    out[o++] = b64[(raw[15] >> 2) & 63];
    out[o++] = b64[(raw[15] & 3) << 4];
    out[o] = '\0';
    (void)outcap;
}

static void ncpl_new_id(char *out, size_t outcap) {
    unsigned char raw[8];
    ncpl_rand_bytes(raw, sizeof(raw));
    static const char hexd[] = "0123456789abcdef";
    for (size_t i = 0; i < sizeof(raw); i++) {
        out[i * 2] = hexd[(raw[i] >> 4) & 15];
        out[i * 2 + 1] = hexd[raw[i] & 15];
    }
    out[16] = '\0';
    (void)outcap;
}

typedef struct {
    dav_nc_public_link_t pub;
} ncpl_entry_t;

static void ncpl_entries_free(ncpl_entry_t *e, size_t n) {
    if (!e)
        return;
    for (size_t i = 0; i < n; i++) {
        free(e[i].pub.id);
        free(e[i].pub.token);
        free(e[i].pub.path);
        free(e[i].pub.permissions);
        free(e[i].pub.password_hash);
        free(e[i].pub.name);
        free(e[i].pub.owner);
    }
    free(e);
}

void dav_nextcloud_public_link_free(dav_nc_public_link_t *l) {
    if (!l)
        return;
    free(l->id);
    free(l->token);
    free(l->path);
    free(l->permissions);
    free(l->password_hash);
    free(l->name);
    free(l->owner);
    memset(l, 0, sizeof(*l));
}

void dav_nextcloud_public_links_free(dav_nc_public_link_t *list, size_t n) {
    if (!list)
        return;
    for (size_t i = 0; i < n; i++)
        dav_nextcloud_public_link_free(&list[i]);
    free(list);
}

/* Parse one record line into *out (owner left NULL; the caller
 * stamps it). Fields are TAB-split; missing trailing fields
 * default empty/0 (the password-hash column is reserved).
 * Returns 0 ok, -1 malformed/OOM (out left clean). */
static int ncpl_parse_line(char *line, dav_nc_public_link_t *out) {
    memset(out, 0, sizeof(*out));
    char *f[8];
    int nf = 0;
    char *p = line;
    f[nf++] = p;
    while (nf < 8) {
        char *t = strchr(p, '\t');
        if (!t)
            break;
        *t = '\0';
        f[nf++] = t + 1;
        p = t + 1;
    }
    if (nf < 5 || !ncpl_valid_id(f[0]) || !ncpl_valid_token(f[1]) || !ncpl_valid_store_path(f[2]))
        return -1;
    out->id = ad_xstrdup(f[0]);
    out->token = ad_xstrdup(f[1]);
    out->path = ad_xstrdup(f[2]);
    out->permissions = ad_xstrdup(f[3]);
    out->created = (int64_t)strtoll(f[4], NULL, 10);
    out->expiry = nf >= 6 ? (int64_t)strtoll(f[5], NULL, 10) : 0;
    out->password_hash = ad_xstrdup(nf >= 7 ? f[6] : "");
    out->name = ad_xstrdup(nf >= 8 ? f[7] : "");
    if (!out->id || !out->token || !out->path || !out->permissions || !out->password_hash ||
        !out->name) {
        dav_nextcloud_public_link_free(out);
        return -1;
    }
    return 0;
}

/* Load every record of one user file. Returns 0 ok (n may be 0),
 * 1 absent file, -1 IO/OOM. Malformed lines are skipped (a torn
 * tail must not brick the user's other links). */
static int ncpl_load(const char *path, ncpl_entry_t **out, size_t *nout) {
    *out = NULL;
    *nout = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return errno == ENOENT ? 1 : -1;
    ncpl_entry_t *arr = NULL;
    size_t n = 0, cap = 0;
    char *line = NULL;
    size_t lcap = 0;
    ssize_t llen;
    int rc = 0;
    while ((llen = getline(&line, &lcap, f)) >= 0) {
        while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r'))
            line[--llen] = '\0';
        if (line[0] == '\0')
            continue;
        dav_nc_public_link_t pub;
        if (ncpl_parse_line(line, &pub) != 0)
            continue;
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 8;
            ncpl_entry_t *na = realloc(arr, nc * sizeof(*na));
            if (!na) {
                dav_nextcloud_public_link_free(&pub);
                rc = -1;
                break;
            }
            arr = na;
            cap = nc;
        }
        arr[n++].pub = pub;
    }
    free(line);
    fclose(f);
    if (rc != 0) {
        ncpl_entries_free(arr, n);
        return -1;
    }
    *out = arr;
    *nout = n;
    return 0;
}

static int ncpl_save(const char *path, const ncpl_entry_t *e, size_t n) {
    /* atomic rewrite via temp file in the same directory, 0600;
     * preserve the previous owner's uid/gid across the rename
     * (see save_entries in app_password.c) */
    ad_file_owner_t keep;
    ad_file_owner_capture(path, &keep);
    char tmp[1024];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid()) >= (int)sizeof(tmp))
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        if (fprintf(f, "%s\t%s\t%s\t%s\t%lld\t%lld\t%s\t%s\n", e[i].pub.id, e[i].pub.token,
                    e[i].pub.path, e[i].pub.permissions, (long long)e[i].pub.created,
                    (long long)e[i].pub.expiry,
                    e[i].pub.password_hash ? e[i].pub.password_hash : "",
                    e[i].pub.name ? e[i].pub.name : "") < 0) {
            fclose(f);
            unlink(tmp);
            return -1;
        }
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    if (fclose(f) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    (void)chmod(path, 0600);
    ad_file_owner_restore(path, &keep);
    return 0;
}

/* Hold an exclusive flock on the user's grant file (created if
 * absent) for a read-modify-write. Returns the fd (close to
 * release) or -1. */
static int ncpl_lock_user_file(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    while (flock(fd, LOCK_EX) != 0) {
        if (errno != EINTR) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

static void ncpl_stamp_owner(ncpl_entry_t *e, size_t n, const char *user) {
    for (size_t i = 0; i < n; i++) {
        free(e[i].pub.owner);
        e[i].pub.owner = ad_xstrdup(user);
    }
}

/* Public permission strings for a grant record: a read-only
 * grant reports "RG" (file) / "RGDNV" (collection), a read-write
 * grant the full owner set. Stored permissions are "r"/"rw";
 * anything else reads as read-only. */
static const char *ncpl_perm_string(const dav_nc_public_link_t *l, bool is_collection) {
    bool rw = l->permissions && strcmp(l->permissions, "rw") == 0;
    if (rw)
        return is_collection ? "RGDNVWK" : "RGDNVW";
    return is_collection ? "RGDNV" : "RG";
}

const char *dav_nextcloud_public_link_permissions(const dav_nc_public_link_t *l,
                                                  bool is_collection) {
    if (!l)
        return "";
    return ncpl_perm_string(l, is_collection);
}

bool dav_nextcloud_public_link_protected(const dav_nc_public_link_t *l) {
    return l && l->password_hash && l->password_hash[0];
}

bool dav_nextcloud_public_link_live(const dav_nc_public_link_t *l, int64_t now) {
    if (!l || !l->token || !l->token[0])
        return false;
    return l->expiry <= 0 || l->expiry > now;
}

int dav_nextcloud_public_add(const char *dir, const char *user, const char *path, const char *perms,
                             int64_t expiry, const char *name, const char *password,
                             dav_nc_public_link_t *out) {
    if (out)
        memset(out, 0, sizeof(*out));
    if (!dir || !ncpl_valid_user(user) || !ncpl_valid_store_path(path) ||
        !ncpl_valid_field(name ? name : "", 128) || expiry < 0 ||
        (password && !ncpl_valid_field(password, 256)))
        return DAV_NC_PUB_ERR_INVALID;
    /* hash outside the file lock: PBKDF2 is deliberately slow */
    char *pw_hash = NULL;
    if (password && password[0]) {
        pw_hash = dav_nextcloud_public_password_hash(password);
        if (!pw_hash)
            return DAV_NC_PUB_ERR_IO;
    }
    const char *want = (perms && strcmp(perms, "rw") == 0) ? "rw" : "r";
    if (ncpl_ensure_dir(dir) != 0) {
        free(pw_hash);
        return DAV_NC_PUB_ERR_IO;
    }
    char *pathf = ncpl_user_path(dir, user);
    if (!pathf) {
        free(pw_hash);
        return DAV_NC_PUB_ERR_NOMEM;
    }
    int lockfd = ncpl_lock_user_file(pathf);
    if (lockfd < 0) {
        free(pathf);
        free(pw_hash);
        return DAV_NC_PUB_ERR_IO;
    }
    ncpl_entry_t *arr = NULL;
    size_t n = 0;
    int lr = ncpl_load(pathf, &arr, &n);
    /* a fresh empty file (just created by the lock) loads as 0 */
    if (lr < 0) {
        close(lockfd);
        free(pathf);
        free(pw_hash);
        return DAV_NC_PUB_ERR_IO;
    }
    ncpl_entry_t neu;
    memset(&neu, 0, sizeof(neu));
    int rc = DAV_NC_PUB_ERR_NOMEM;
    for (int attempt = 0; attempt < 8; attempt++) {
        char id[17];
        char tok[32];
        ncpl_new_id(id, sizeof(id));
        ncpl_new_token(tok, sizeof(tok));
        bool clash = false;
        for (size_t i = 0; i < n; i++)
            if (strcmp(arr[i].pub.id, id) == 0 || strcmp(arr[i].pub.token, tok) == 0)
                clash = true;
        if (clash)
            continue;
        neu.pub.id = ad_xstrdup(id);
        neu.pub.token = ad_xstrdup(tok);
        neu.pub.path = ad_xstrdup(path);
        neu.pub.permissions = ad_xstrdup(want);
        neu.pub.password_hash = ad_xstrdup(pw_hash ? pw_hash : "");
        neu.pub.name = ad_xstrdup(name ? name : "");
        neu.pub.created = (int64_t)time(NULL);
        neu.pub.expiry = expiry;
        if (!neu.pub.id || !neu.pub.token || !neu.pub.path || !neu.pub.permissions ||
            !neu.pub.password_hash || !neu.pub.name)
            break;
        ncpl_entry_t *na = realloc(arr, (n + 1) * sizeof(*na));
        if (!na)
            break;
        arr = na;
        arr[n] = neu;
        if (ncpl_save(pathf, arr, n + 1) != 0) {
            rc = DAV_NC_PUB_ERR_IO;
            break;
        }
        if (out) {
            *out = arr[n].pub;
            out->owner = ad_xstrdup(user);
            arr[n].pub.id = NULL;
            arr[n].pub.token = NULL;
            arr[n].pub.path = NULL;
            arr[n].pub.permissions = NULL;
            arr[n].pub.password_hash = NULL;
            arr[n].pub.name = NULL;
        }
        rc = DAV_NC_PUB_OK;
        n++;
        break;
    }
    if (rc != DAV_NC_PUB_OK && neu.pub.id) {
        /* the appended slot was not committed (or OOM before it):
         * free the new record's strings without double-freeing
         * the moved-out copies on success */
        if (!out || !out->id) {
            free(neu.pub.id);
            free(neu.pub.token);
            free(neu.pub.path);
            free(neu.pub.permissions);
            free(neu.pub.password_hash);
            free(neu.pub.name);
        }
    }
    free(pw_hash);
    ncpl_entries_free(arr, n);
    close(lockfd);
    free(pathf);
    return rc;
}

int dav_nextcloud_public_revoke(const char *dir, const char *user, const char *id) {
    if (!dir || !ncpl_valid_user(user) || !ncpl_valid_id(id))
        return DAV_NC_PUB_ERR_INVALID;
    char *pathf = ncpl_user_path(dir, user);
    if (!pathf)
        return DAV_NC_PUB_ERR_NOMEM;
    int lockfd = ncpl_lock_user_file(pathf);
    if (lockfd < 0) {
        free(pathf);
        return DAV_NC_PUB_ERR_IO;
    }
    ncpl_entry_t *arr = NULL;
    size_t n = 0;
    int lr = ncpl_load(pathf, &arr, &n);
    if (lr == 1) {
        close(lockfd);
        free(pathf);
        return DAV_NC_PUB_ERR_NOTFOUND;
    }
    if (lr < 0) {
        close(lockfd);
        free(pathf);
        return DAV_NC_PUB_ERR_IO;
    }
    size_t found = n;
    for (size_t i = 0; i < n; i++)
        if (strcmp(arr[i].pub.id, id) == 0)
            found = i;
    int rc = DAV_NC_PUB_ERR_NOTFOUND;
    if (found < n) {
        dav_nextcloud_public_link_free(&arr[found].pub);
        memmove(&arr[found], &arr[found + 1], (n - found - 1) * sizeof(*arr));
        n--;
        /* an emptied file is removed so a scan never sees it */
        rc = n == 0 ? (unlink(pathf) == 0 ? DAV_NC_PUB_OK : DAV_NC_PUB_ERR_IO)
                    : (ncpl_save(pathf, arr, n) == 0 ? DAV_NC_PUB_OK : DAV_NC_PUB_ERR_IO);
    }
    ncpl_entries_free(arr, n);
    close(lockfd);
    free(pathf);
    return rc;
}

/* Update name/permissions/expiry/password of one of the
 * user's links (empty name / NULL expiry keep the stored
 * values; expiry -1 clears to no-expiry, >= 0 sets; password
 * NULL keeps, "" clears, otherwise a new hash is stored).
 * Returns DAV_NC_PUB_OK, NOTFOUND, INVALID or IO. */
int dav_nextcloud_public_update(const char *dir, const char *user, const char *id, const char *name,
                                const char *perms, int64_t expiry, const char *password) {
    if (!dir || !ncpl_valid_user(user) || !ncpl_valid_id(id) ||
        (name && !ncpl_valid_field(name, 128)) || expiry < -2 ||
        (password && !ncpl_valid_field(password, 256)))
        return DAV_NC_PUB_ERR_INVALID;
    /* hash outside the file lock: PBKDF2 is deliberately slow */
    char *pw_hash = NULL;
    if (password && password[0]) {
        pw_hash = dav_nextcloud_public_password_hash(password);
        if (!pw_hash)
            return DAV_NC_PUB_ERR_IO;
    }
    char *pathf = ncpl_user_path(dir, user);
    if (!pathf) {
        free(pw_hash);
        return DAV_NC_PUB_ERR_NOMEM;
    }
    int lockfd = ncpl_lock_user_file(pathf);
    if (lockfd < 0) {
        free(pathf);
        free(pw_hash);
        return DAV_NC_PUB_ERR_IO;
    }
    ncpl_entry_t *arr = NULL;
    size_t n = 0;
    int lr = ncpl_load(pathf, &arr, &n);
    if (lr == 1) {
        close(lockfd);
        free(pathf);
        free(pw_hash);
        return DAV_NC_PUB_ERR_NOTFOUND;
    }
    if (lr < 0) {
        close(lockfd);
        free(pathf);
        free(pw_hash);
        return DAV_NC_PUB_ERR_IO;
    }
    int rc = DAV_NC_PUB_ERR_NOTFOUND;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(arr[i].pub.id, id) != 0)
            continue;
        if (name && name[0]) {
            char *v = ad_xstrdup(name);
            if (!v) {
                rc = DAV_NC_PUB_ERR_NOMEM;
                break;
            }
            free(arr[i].pub.name);
            arr[i].pub.name = v;
        }
        if (perms && perms[0]) {
            char *v = ad_xstrdup(strcmp(perms, "rw") == 0 ? "rw" : "r");
            if (!v) {
                rc = DAV_NC_PUB_ERR_NOMEM;
                break;
            }
            free(arr[i].pub.permissions);
            arr[i].pub.permissions = v;
        }
        if (password) {
            /* validated above: "" clears, a hash was computed */
            char *v = pw_hash ? pw_hash : ad_xstrdup("");
            if (!v) {
                rc = DAV_NC_PUB_ERR_NOMEM;
                break;
            }
            pw_hash = NULL; /* ownership moved into the record */
            free(arr[i].pub.password_hash);
            arr[i].pub.password_hash = v;
        }
        if (expiry >= 0)
            arr[i].pub.expiry = expiry;
        else if (expiry == -1)
            arr[i].pub.expiry = 0;
        /* expiry == -2 leaves the stored value untouched */
        rc = ncpl_save(pathf, arr, n) == 0 ? DAV_NC_PUB_OK : DAV_NC_PUB_ERR_IO;
        break;
    }
    free(pw_hash); /* still-owned when no arm consumed it */
    ncpl_entries_free(arr, n);
    close(lockfd);
    free(pathf);
    return rc;
}

int dav_nextcloud_public_list(const char *dir, const char *user, dav_nc_public_link_t **out,
                              size_t *nout) {
    if (!dir || !out || !nout || !ncpl_valid_user(user))
        return DAV_NC_PUB_ERR_INVALID;
    *out = NULL;
    *nout = 0;
    char *pathf = ncpl_user_path(dir, user);
    if (!pathf)
        return DAV_NC_PUB_ERR_NOMEM;
    ncpl_entry_t *arr = NULL;
    size_t n = 0;
    int lr = ncpl_load(pathf, &arr, &n);
    free(pathf);
    if (lr == 1)
        return DAV_NC_PUB_OK; /* no links yet */
    if (lr < 0)
        return DAV_NC_PUB_ERR_IO;
    ncpl_stamp_owner(arr, n, user);
    dav_nc_public_link_t *pub = calloc(n ? n : 1, sizeof(*pub));
    if (!pub) {
        ncpl_entries_free(arr, n);
        return DAV_NC_PUB_ERR_NOMEM;
    }
    size_t wn = 0;
    int64_t now = (int64_t)time(NULL);
    for (size_t i = 0; i < n; i++) {
        if (!dav_nextcloud_public_link_live(&arr[i].pub, now)) {
            /* expired links read as absent everywhere */
            dav_nextcloud_public_link_free(&arr[i].pub);
            continue;
        }
        pub[wn] = arr[i].pub;
        arr[i].pub.id = NULL;
        arr[i].pub.token = NULL;
        arr[i].pub.path = NULL;
        arr[i].pub.permissions = NULL;
        arr[i].pub.password_hash = NULL;
        arr[i].pub.name = NULL;
        arr[i].pub.owner = NULL;
        wn++;
    }
    ncpl_entries_free(arr, n);
    *out = pub;
    *nout = wn;
    return DAV_NC_PUB_OK;
}

/* Resolve a token by scanning every user's grant file. Returns
 * DAV_NC_PUB_OK with *out filled (owner stamped), 1 absent or
 * expired-at-now, -1 IO/OOM. */
int dav_nextcloud_public_resolve_token(const char *dir, const char *token, int64_t now,
                                       dav_nc_public_link_t *out) {
    if (out)
        memset(out, 0, sizeof(*out));
    if (!dir || !ncpl_valid_token(token) || !out)
        return DAV_NC_PUB_ERR_INVALID;
    DIR *d = opendir(dir);
    if (!d)
        return errno == ENOENT ? 1 : -1;
    int rc = DAV_NC_PUB_ERR_NOTFOUND;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        size_t nl = strlen(nm);
        if (nl < 7 || strcmp(nm + nl - 6, ".links") != 0)
            continue;
        char user[129];
        if (nl - 6 >= sizeof(user))
            continue;
        memcpy(user, nm, nl - 6);
        user[nl - 6] = '\0';
        if (!ncpl_valid_user(user))
            continue;
        char *pathf = ncpl_user_path(dir, user);
        if (!pathf) {
            closedir(d);
            return -1;
        }
        ncpl_entry_t *arr = NULL;
        size_t n = 0;
        int lr = ncpl_load(pathf, &arr, &n);
        free(pathf);
        if (lr < 0) {
            ncpl_entries_free(arr, n);
            closedir(d);
            return -1;
        }
        if (lr == 1)
            continue;
        for (size_t i = 0; i < n; i++) {
            if (strcmp(arr[i].pub.token, token) != 0)
                continue;
            if (!dav_nextcloud_public_link_live(&arr[i].pub, now)) {
                ncpl_entries_free(arr, n);
                closedir(d);
                return DAV_NC_PUB_ERR_NOTFOUND; /* expired reads as absent */
            }
            *out = arr[i].pub;
            arr[i].pub.id = NULL;
            arr[i].pub.token = NULL;
            arr[i].pub.path = NULL;
            arr[i].pub.permissions = NULL;
            arr[i].pub.password_hash = NULL;
            arr[i].pub.name = NULL;
            free(out->owner);
            out->owner = ad_xstrdup(user);
            ncpl_entries_free(arr, n);
            closedir(d);
            return DAV_NC_PUB_OK;
        }
        ncpl_entries_free(arr, n);
    }
    closedir(d);
    return rc;
}

/* Resolve one link by id within one user's file. Returns
 * DAV_NC_PUB_OK, 1 absent/expired-at-now, -1 IO/OOM. */
int dav_nextcloud_public_resolve_id(const char *dir, const char *user, const char *id, int64_t now,
                                    dav_nc_public_link_t *out) {
    if (out)
        memset(out, 0, sizeof(*out));
    if (!dir || !ncpl_valid_user(user) || !ncpl_valid_id(id) || !out)
        return DAV_NC_PUB_ERR_INVALID;
    char *pathf = ncpl_user_path(dir, user);
    if (!pathf)
        return DAV_NC_PUB_ERR_NOMEM;
    ncpl_entry_t *arr = NULL;
    size_t n = 0;
    int lr = ncpl_load(pathf, &arr, &n);
    free(pathf);
    if (lr == 1)
        return DAV_NC_PUB_ERR_NOTFOUND;
    if (lr < 0)
        return -1;
    int rc = DAV_NC_PUB_ERR_NOTFOUND;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(arr[i].pub.id, id) != 0)
            continue;
        if (!dav_nextcloud_public_link_live(&arr[i].pub, now))
            break;
        *out = arr[i].pub;
        arr[i].pub.id = NULL;
        arr[i].pub.token = NULL;
        arr[i].pub.path = NULL;
        arr[i].pub.permissions = NULL;
        arr[i].pub.password_hash = NULL;
        arr[i].pub.name = NULL;
        free(out->owner);
        out->owner = ad_xstrdup(user);
        rc = DAV_NC_PUB_OK;
        break;
    }
    ncpl_entries_free(arr, n);
    return rc;
}
