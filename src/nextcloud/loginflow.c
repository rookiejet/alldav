/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides flock(). Leave feature macros unset there; other
 * platforms get the strict view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif

/*
 * Login-flow v2 pending-flow store (DESIGN Sec. 10): one file
 * per pending flow under the store directory (0700 dir, 0600
 * files), one record per line, TAB separated:
 *
 *   pollhash <TAB> loginhash <TAB> created <TAB> expiry <TAB>
 *   granted <TAB> server <TAB> login-name <TAB> app-password
 *   <TAB> user-agent
 *
 * File name: "{loginhash}.flow" (the digests are filenames the
 * client never sees; lookup by either token scans the dir and
 * compares digests in constant time). Plaintext tokens never
 * touch disk: only their SHA-256 hex digests are stored, so a
 * leaked store file cannot be replayed as a poll or login
 * token. The minted app password is the one exception: it is
 * held in the record between the browser grant and the single
 * consuming poll, because the poll must return it in plaintext
 * exactly once (upstream has the same shape: the token row
 * carries the encrypted app password until consumption).
 *
 * Every read-modify-write holds an flock() on the flow file
 * itself (plus the atomic temp+rename save), like the
 * public-link store, so concurrent polls and the grant cannot
 * tear each other. Consume unlinks under the lock.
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

static bool nclf_is_hex64(const char *s) {
    if (!s || strlen(s) != 64)
        return false;
    for (size_t i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return false;
    }
    return true;
}

static bool nclf_valid_field(const char *s, size_t maxlen) {
    if (!s || strlen(s) > maxlen)
        return false;
    for (const char *p = s; *p; p++)
        if (*p == '\t' || *p == '\n' || *p == '\r')
            return false;
    return ad_utf8_valid(s, strlen(s));
}

static bool nclf_valid_token(const char *tok) {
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

/* Constant-time string equality for equal-length inputs
 * (token digests are fixed-length hex). */
static bool nclf_ct_equal(const char *a, const char *b) {
    size_t na = strlen(a), nb = strlen(b);
    if (na != nb)
        return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < na; i++)
        diff |= (unsigned char)((unsigned char)a[i] ^ (unsigned char)b[i]);
    return diff == 0;
}

static void nclf_sha256_hex(const char *tok, char out[65]) {
    unsigned char dg[EVP_MAX_MD_SIZE];
    unsigned int dl = 0;
    static const char hexd[] = "0123456789abcdef";
    if (EVP_Digest(tok, strlen(tok), dg, &dl, EVP_sha256(), NULL) != 1 || dl != 32) {
        memset(out, 0, 65);
        return;
    }
    for (unsigned int i = 0; i < dl; i++) {
        out[(size_t)i * 2] = hexd[(dg[i] >> 4) & 15];
        out[(size_t)i * 2 + 1] = hexd[dg[i] & 15];
    }
    out[64] = '\0';
}

static const char nclf_b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/* 128-char token from 96 random bytes, base64url without
 * padding (the upstream generator shape: 128 alphanumerics). */
static void nclf_new_token(char out[129]) {
    unsigned char raw[96];
    if (RAND_bytes(raw, sizeof(raw)) != 1) {
        /* RAND_bytes failure is catastrophic; fall back to the
         * /dev/urandom + LCG shape the public-link store uses so
         * token issuance never blocks on a sick entropy pool. */
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        uint64_t x = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
        if (fd >= 0) {
            size_t got = 0;
            while (got < sizeof(raw)) {
                ssize_t r = read(fd, raw + got, sizeof(raw) - got);
                if (r < 0) {
                    if (errno == EINTR)
                        continue;
                    break;
                }
                if (r == 0)
                    break;
                got += (size_t)r;
            }
            close(fd);
        }
        for (size_t i = 0; i < sizeof(raw); i++) {
            x = x * 6364136223846793005ULL + 1442695040888963407ULL;
            raw[i] ^= (unsigned char)(x >> 56);
        }
    }
    size_t o = 0;
    for (size_t i = 0; i + 3 <= sizeof(raw); i += 3) {
        uint32_t v = ((uint32_t)raw[i] << 16) | ((uint32_t)raw[i + 1] << 8) | raw[i + 2];
        out[o++] = nclf_b64[(v >> 18) & 63];
        out[o++] = nclf_b64[(v >> 12) & 63];
        out[o++] = nclf_b64[(v >> 6) & 63];
        out[o++] = nclf_b64[v & 63];
    }
    out[o] = '\0';
}

static int nclf_ensure_dir(const char *dir) {
    struct stat st;
    if (stat(dir, &st) == 0)
        return S_ISDIR(st.st_mode) ? 0 : -1;
    if (mkdir(dir, 0700) == 0 || errno == EEXIST)
        return 0;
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
        rc = nclf_ensure_dir(dup);
        *slash = '/';
    }
    free(dup);
    if (rc != 0)
        return -1;
    return mkdir(dir, 0700) == 0 || errno == EEXIST ? 0 : -1;
}

static char *nclf_flow_path(const char *dir, const char *login_hash) {
    size_t need = strlen(dir) + 1 + strlen(login_hash) + 6;
    char *p = malloc(need);
    if (!p)
        return NULL;
    snprintf(p, need, "%s/%s.flow", dir, login_hash);
    return p;
}

void dav_nextcloud_login_flow_free(dav_nc_login_flow_t *f) {
    if (!f)
        return;
    free(f->poll_hash);
    free(f->login_hash);
    free(f->user_agent);
    free(f->server);
    free(f->login_name);
    free(f->app_password);
    memset(f, 0, sizeof(*f));
}

/* Parse the single record line of one flow file into *out.
 * Returns 0 ok, -1 malformed/OOM (out left clean). */
static int nclf_parse(char *line, dav_nc_login_flow_t *out) {
    memset(out, 0, sizeof(*out));
    char *f[9];
    int nf = 0;
    char *p = line;
    f[nf++] = p;
    while (nf < 9) {
        char *t = strchr(p, '\t');
        if (!t)
            break;
        *t = '\0';
        f[nf++] = t + 1;
        p = t + 1;
    }
    if (nf < 9 || !nclf_is_hex64(f[0]) || !nclf_is_hex64(f[1]))
        return -1;
    out->poll_hash = ad_xstrdup(f[0]);
    out->login_hash = ad_xstrdup(f[1]);
    out->created = (int64_t)strtoll(f[2], NULL, 10);
    out->expiry = (int64_t)strtoll(f[3], NULL, 10);
    out->granted = strcmp(f[4], "1") == 0 ? 1 : 0;
    out->server = ad_xstrdup(f[5]);
    out->login_name = ad_xstrdup(f[6]);
    out->app_password = ad_xstrdup(f[7]);
    out->user_agent = ad_xstrdup(f[8]);
    if (!out->poll_hash || !out->login_hash || !out->user_agent || !out->server ||
        !out->login_name || !out->app_password) {
        dav_nextcloud_login_flow_free(out);
        return -1;
    }
    return 0;
}

static int nclf_save(const char *path, const dav_nc_login_flow_t *rec) {
    /* preserve the previous owner's uid/gid across the rename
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
    if (fprintf(f, "%s\t%s\t%lld\t%lld\t%d\t%s\t%s\t%s\t%s\n", rec->poll_hash, rec->login_hash,
                (long long)rec->created, (long long)rec->expiry, rec->granted ? 1 : 0,
                rec->server ? rec->server : "", rec->login_name ? rec->login_name : "",
                rec->app_password ? rec->app_password : "",
                rec->user_agent ? rec->user_agent : "") < 0 ||
        fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    if (fclose(f) != 0 || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    (void)chmod(path, 0600);
    ad_file_owner_restore(path, &keep);
    return 0;
}

/* Hold an exclusive flock on one flow file (created if absent)
 * for a read-modify-write. Returns the fd (close to release)
 * or -1. */
static int nclf_lock_file(const char *path) {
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

/* Load the record of one flow file. Returns 0 ok (rec filled),
 * 1 absent/empty/malformed, -1 IO error other than ENOENT. */
static int nclf_load(const char *path, dav_nc_login_flow_t *rec) {
    FILE *f = fopen(path, "r");
    if (!f)
        return errno == ENOENT ? 1 : -1;
    char *line = NULL;
    size_t lcap = 0;
    ssize_t llen = getline(&line, &lcap, f);
    fclose(f);
    if (llen < 0) {
        free(line);
        return 1;
    }
    while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r'))
        line[--llen] = '\0';
    int rc = line[0] == '\0' ? 1 : (nclf_parse(line, rec) == 0 ? 0 : 1);
    free(line);
    return rc;
}

/* Scan the store for the flow whose poll_hash (use_poll) or
 * login_hash matches target_hash. On a hit the matched record
 * and its file name are returned (path_out when given). Expired
 * records read as absent but are left in place (init sweeps).
 * Returns DAV_NC_FLOW_* codes. */
static int nclf_scan(const char *dir, const char *target_hash, bool use_poll, int64_t now,
                     dav_nc_login_flow_t *out, char **path_out) {
    memset(out, 0, sizeof(*out));
    if (path_out)
        *path_out = NULL;
    DIR *d = opendir(dir);
    if (!d)
        return errno == ENOENT ? DAV_NC_FLOW_ERR_NOTFOUND : DAV_NC_FLOW_ERR_IO;
    int rc = DAV_NC_FLOW_ERR_NOTFOUND;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        size_t nl = strlen(nm);
        if (nl != 64 + 5 || strcmp(nm + nl - 5, ".flow") != 0)
            continue;
        char expect[65];
        memcpy(expect, nm, 64);
        expect[64] = '\0';
        if (!nclf_is_hex64(expect))
            continue;
        char *pathf = nclf_flow_path(dir, expect);
        if (!pathf) {
            closedir(d);
            return DAV_NC_FLOW_ERR_NOMEM;
        }
        dav_nc_login_flow_t rec;
        int lr = nclf_load(pathf, &rec);
        if (lr != 0) {
            /* Absent, malformed, or unreadable (e.g. a stale file
             * owned by another uid from before a privilege-drop
             * change): skip it. One bad entry must never poison
             * the scan for every other record - that turned
             * every login lookup into a 404 while any foreign-
             * owned .flow file sat in the store. */
            free(pathf);
            continue;
        }
        const char *have = use_poll ? rec.poll_hash : rec.login_hash;
        if (!nclf_ct_equal(have, target_hash)) {
            dav_nextcloud_login_flow_free(&rec);
            free(pathf);
            continue;
        }
        if (rec.expiry <= now) {
            dav_nextcloud_login_flow_free(&rec);
            free(pathf);
            closedir(d);
            return DAV_NC_FLOW_ERR_NOTFOUND;
        }
        *out = rec;
        if (path_out)
            *path_out = pathf;
        else
            free(pathf);
        rc = DAV_NC_FLOW_OK;
        break;
    }
    closedir(d);
    return rc;
}

int dav_nextcloud_login_flow_create(const char *dir, const char *user_agent, int64_t now,
                                    int64_t ttl_seconds, dav_nc_login_flow_t *out,
                                    char **poll_token_out, char **login_token_out) {
    if (out)
        memset(out, 0, sizeof(*out));
    if (poll_token_out)
        *poll_token_out = NULL;
    if (login_token_out)
        *login_token_out = NULL;
    if (!dir || !dir[0] || ttl_seconds <= 0 || (user_agent && !nclf_valid_field(user_agent, 512)))
        return DAV_NC_FLOW_ERR_INVALID;
    if (nclf_ensure_dir(dir) != 0)
        return DAV_NC_FLOW_ERR_IO;
    /* expiry sweep (cheap: the store is small; expired files
     * read as absent everywhere else anyway) */
    {
        DIR *d = opendir(dir);
        if (d) {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                const char *nm = de->d_name;
                size_t nl = strlen(nm);
                if (nl != 69 || strcmp(nm + nl - 5, ".flow") != 0)
                    continue;
                char lh[65];
                memcpy(lh, nm, 64);
                lh[64] = '\0';
                if (!nclf_is_hex64(lh))
                    continue;
                char *pathf = nclf_flow_path(dir, lh);
                if (!pathf)
                    continue;
                dav_nc_login_flow_t rec;
                if (nclf_load(pathf, &rec) == 0) {
                    if (rec.expiry <= now)
                        unlink(pathf);
                    dav_nextcloud_login_flow_free(&rec);
                }
                free(pathf);
            }
            closedir(d);
        }
    }
    char poll_token[129], login_token[129];
    nclf_new_token(poll_token);
    nclf_new_token(login_token);
    dav_nc_login_flow_t rec;
    memset(&rec, 0, sizeof(rec));
    char ph[65], lh[65];
    nclf_sha256_hex(poll_token, ph);
    nclf_sha256_hex(login_token, lh);
    int rc = DAV_NC_FLOW_ERR_NOMEM;
    for (int attempt = 0; attempt < 8; attempt++) {
        if (attempt > 0) {
            nclf_new_token(poll_token);
            nclf_new_token(login_token);
            nclf_sha256_hex(poll_token, ph);
            nclf_sha256_hex(login_token, lh);
        }
        char *pathf = nclf_flow_path(dir, lh);
        if (!pathf)
            break;
        struct stat st;
        if (stat(pathf, &st) == 0) {
            free(pathf);
            continue; /* hash collision (2^-256) or stale file: redraw */
        }
        int lockfd = nclf_lock_file(pathf);
        if (lockfd < 0) {
            free(pathf);
            rc = DAV_NC_FLOW_ERR_IO;
            break;
        }
        rec.poll_hash = ad_xstrdup(ph);
        rec.login_hash = ad_xstrdup(lh);
        rec.user_agent = ad_xstrdup(user_agent ? user_agent : "");
        rec.server = ad_xstrdup("");
        rec.login_name = ad_xstrdup("");
        rec.app_password = ad_xstrdup("");
        rec.created = now;
        rec.expiry = now + ttl_seconds;
        rec.granted = 0;
        if (!rec.poll_hash || !rec.login_hash || !rec.user_agent || !rec.server ||
            !rec.login_name || !rec.app_password) {
            close(lockfd);
            free(pathf);
            break;
        }
        if (nclf_save(pathf, &rec) != 0) {
            close(lockfd);
            free(pathf);
            rc = DAV_NC_FLOW_ERR_IO;
            break;
        }
        close(lockfd);
        free(pathf);
        char *pt = ad_xstrdup(poll_token);
        char *lt = ad_xstrdup(login_token);
        if (!pt || !lt) {
            free(pt);
            free(lt);
            break;
        }
        if (out) {
            *out = rec;
            rec.poll_hash = NULL;
            rec.login_hash = NULL;
            rec.user_agent = NULL;
            rec.server = NULL;
            rec.login_name = NULL;
            rec.app_password = NULL;
        } else {
            dav_nextcloud_login_flow_free(&rec);
        }
        if (poll_token_out)
            *poll_token_out = pt;
        else
            free(pt);
        if (login_token_out)
            *login_token_out = lt;
        else
            free(lt);
        rc = DAV_NC_FLOW_OK;
        break;
    }
    if (rc != DAV_NC_FLOW_OK)
        dav_nextcloud_login_flow_free(&rec);
    return rc;
}

int dav_nextcloud_login_flow_poll_lookup(const char *dir, const char *poll_token, int64_t now,
                                         dav_nc_login_flow_t *out) {
    if (!dir || !nclf_valid_token(poll_token) || !out)
        return DAV_NC_FLOW_ERR_INVALID;
    char th[65];
    nclf_sha256_hex(poll_token, th);
    if (!th[0])
        return DAV_NC_FLOW_ERR_INVALID;
    return nclf_scan(dir, th, true, now, out, NULL);
}

int dav_nextcloud_login_flow_login_lookup(const char *dir, const char *login_token, int64_t now,
                                          dav_nc_login_flow_t *out) {
    if (!dir || !nclf_valid_token(login_token) || !out)
        return DAV_NC_FLOW_ERR_INVALID;
    char th[65];
    nclf_sha256_hex(login_token, th);
    if (!th[0])
        return DAV_NC_FLOW_ERR_INVALID;
    return nclf_scan(dir, th, false, now, out, NULL);
}

int dav_nextcloud_login_flow_grant(const char *dir, const char *login_token, int64_t now,
                                   const char *server, const char *login_name,
                                   const char *app_password) {
    if (!dir || !nclf_valid_token(login_token) || !nclf_valid_field(server, 512) ||
        !nclf_valid_field(login_name, 256) || !nclf_valid_field(app_password, 128) ||
        !app_password[0])
        return DAV_NC_FLOW_ERR_INVALID;
    char th[65];
    nclf_sha256_hex(login_token, th);
    if (!th[0])
        return DAV_NC_FLOW_ERR_INVALID;
    dav_nc_login_flow_t rec;
    char *pathf = NULL;
    int rc = nclf_scan(dir, th, false, now, &rec, &pathf);
    if (rc != DAV_NC_FLOW_OK)
        return rc;
    int lockfd = nclf_lock_file(pathf);
    if (lockfd < 0) {
        dav_nextcloud_login_flow_free(&rec);
        free(pathf);
        return DAV_NC_FLOW_ERR_IO;
    }
    /* reload under the lock (a concurrent grant may have landed) */
    dav_nextcloud_login_flow_free(&rec);
    int lr = nclf_load(pathf, &rec);
    if (lr != 0 || rec.expiry <= now || !nclf_ct_equal(rec.login_hash, th)) {
        if (lr == 0)
            dav_nextcloud_login_flow_free(&rec);
        close(lockfd);
        free(pathf);
        return DAV_NC_FLOW_ERR_NOTFOUND;
    }
    char *sv = ad_xstrdup(server);
    char *ln = ad_xstrdup(login_name);
    char *ap = ad_xstrdup(app_password);
    if (!sv || !ln || !ap) {
        free(sv);
        free(ln);
        free(ap);
        dav_nextcloud_login_flow_free(&rec);
        close(lockfd);
        free(pathf);
        return DAV_NC_FLOW_ERR_NOMEM;
    }
    free(rec.server);
    free(rec.login_name);
    free(rec.app_password);
    rec.server = sv;
    rec.login_name = ln;
    rec.app_password = ap;
    rec.granted = 1;
    rc = nclf_save(pathf, &rec) == 0 ? DAV_NC_FLOW_OK : DAV_NC_FLOW_ERR_IO;
    dav_nextcloud_login_flow_free(&rec);
    close(lockfd);
    free(pathf);
    return rc;
}

int dav_nextcloud_login_flow_consume(const char *dir, const char *poll_token,
                                     const char *user_agent, int64_t now,
                                     dav_nc_login_flow_t *out) {
    if (!dir || !nclf_valid_token(poll_token) || !out ||
        (user_agent && !nclf_valid_field(user_agent, 512)))
        return DAV_NC_FLOW_ERR_INVALID;
    char th[65];
    nclf_sha256_hex(poll_token, th);
    if (!th[0])
        return DAV_NC_FLOW_ERR_INVALID;
    dav_nc_login_flow_t rec;
    char *pathf = NULL;
    int rc = nclf_scan(dir, th, true, now, &rec, &pathf);
    if (rc != DAV_NC_FLOW_OK)
        return rc;
    int lockfd = nclf_lock_file(pathf);
    if (lockfd < 0) {
        dav_nextcloud_login_flow_free(&rec);
        free(pathf);
        return DAV_NC_FLOW_ERR_IO;
    }
    dav_nextcloud_login_flow_free(&rec);
    int lr = nclf_load(pathf, &rec);
    bool ok = lr == 0 && rec.expiry > now && nclf_ct_equal(rec.poll_hash, th) && rec.granted &&
              nclf_ct_equal(rec.user_agent, user_agent ? user_agent : "");
    if (!ok) {
        if (lr == 0)
            dav_nextcloud_login_flow_free(&rec);
        close(lockfd);
        free(pathf);
        return DAV_NC_FLOW_ERR_NOTFOUND;
    }
    /* consume exactly once: unlink under the lock, then hand
     * the credentials to the caller */
    unlink(pathf);
    *out = rec;
    close(lockfd);
    free(pathf);
    return DAV_NC_FLOW_OK;
}
