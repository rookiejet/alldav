/* RFC 4918 lock table -- see include/alldav/lock.h for the contract.
 *
 * State lives in <dir>/locks.db (pct-encoded TSV, one lock per line),
 * guarded by an flock() on <dir>/locks.db.lock.  Every operation takes
 * the flock, revalidates the in-memory cache by stat(), and writes
 * back atomically (tempfile + rename) when it mutates.  This keeps
 * locks consistent across the fork-per-connection standalone adapter
 * and h2o's worker threads alike.
 */
#define _POSIX_C_SOURCE 200809L
#include "alldav/lock.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

struct dav_lock_table {
    char *dir;
    char *db_path;
    char *lock_path;
    dav_lock_info_t *cache;
    size_t ncache;
    /* stat stamp of the db file the cache was loaded from */
    dev_t stamp_dev;
    ino_t stamp_ino;
    time_t stamp_sec;
    long stamp_nsec;
    off_t stamp_size;
    bool stamp_valid;
    unsigned tmp_counter;
};

/* ---------------- small helpers ---------------- */

static int mkdir_p(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len >= sizeof(tmp) || len == 0)
        return -1;
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
                return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static char *path_join(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    char *r = malloc(la + 1 + lb + 1);
    if (!r)
        return NULL;
    memcpy(r, a, la);
    r[la] = '/';
    memcpy(r + la + 1, b, lb + 1);
    return r;
}

static bool is_unreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '.' || c == '_' || c == '~' || c == ':' || c == '/';
}

static char *pct_encode(const char *s) {
    static const char hexd[] = "0123456789ABCDEF";
    size_t len = strlen(s);
    char *out = malloc(len * 3 + 1);
    if (!out)
        return NULL;
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (is_unreserved(c)) {
            out[o++] = (char)c;
        } else {
            out[o++] = '%';
            out[o++] = hexd[(c >> 4) & 0xF];
            out[o++] = hexd[c & 0xF];
        }
    }
    out[o] = '\0';
    return out;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Decode in place; returns length or -1 on bad escape. */
static long pct_decode(char *s) {
    size_t r = 0, w = 0;
    while (s[r]) {
        if (s[r] == '%') {
            if (!s[r + 1] || !s[r + 2])
                return -1;
            int hi = hexval(s[r + 1]), lo = hexval(s[r + 2]);
            if (hi < 0 || lo < 0)
                return -1;
            s[w++] = (char)((hi << 4) | lo);
            r += 3;
        } else {
            s[w++] = s[r++];
        }
    }
    s[w] = '\0';
    return (long)w;
}

static char *xstrdup_or_empty(const char *s) {
    if (!s)
        s = "";
    size_t len = strlen(s);
    char *r = malloc(len + 1);
    if (!r)
        return NULL;
    memcpy(r, s, len + 1);
    return r;
}

/* ---------------- info helpers ---------------- */

void dav_lock_info_clear(dav_lock_info_t *info) {
    if (!info)
        return;
    free(info->token);
    free(info->root_path);
    free(info->owner);
    memset(info, 0, sizeof(*info));
}

void dav_lock_info_list_free(dav_lock_info_t *list, size_t n) {
    if (!list)
        return;
    for (size_t i = 0; i < n; i++)
        dav_lock_info_clear(&list[i]);
    free(list);
}

static int info_copy(dav_lock_info_t *dst, const dav_lock_info_t *src) {
    memset(dst, 0, sizeof(*dst));
    dst->token = xstrdup_or_empty(src->token);
    dst->root_path = xstrdup_or_empty(src->root_path);
    dst->owner = src->owner ? xstrdup_or_empty(src->owner) : NULL;
    dst->shared = src->shared;
    dst->depth_inf = src->depth_inf;
    dst->lock_null = src->lock_null;
    dst->expires = src->expires;
    if (!dst->token || !dst->root_path) {
        dav_lock_info_clear(dst);
        return -1;
    }
    return 0;
}

static bool info_live(const dav_lock_info_t *info, time_t now) {
    return info->expires == 0 || info->expires > now;
}

/* ancestor (proper) of p in store-path space; "/" is ancestor of all */
static bool path_is_ancestor(const char *anc, const char *p) {
    if (strcmp(anc, "/") == 0)
        return strcmp(p, "/") != 0;
    size_t la = strlen(anc);
    return strncmp(p, anc, la) == 0 && p[la] == '/';
}

static bool path_covers(const dav_lock_info_t *lock, const char *path) {
    if (strcmp(lock->root_path, path) == 0)
        return true;
    return lock->depth_inf && path_is_ancestor(lock->root_path, path);
}

static bool tokens_contain(const char *const *tokens, size_t n, const char *token) {
    for (size_t i = 0; i < n; i++)
        if (tokens[i] && strcmp(tokens[i], token) == 0)
            return true;
    return false;
}

/* ---------------- persistence ---------------- */

static void cache_clear(dav_lock_table_t *tbl) {
    for (size_t i = 0; i < tbl->ncache; i++)
        dav_lock_info_clear(&tbl->cache[i]);
    free(tbl->cache);
    tbl->cache = NULL;
    tbl->ncache = 0;
    tbl->stamp_valid = false;
}

static bool cache_push(dav_lock_table_t *tbl, dav_lock_info_t *info) {
    dav_lock_info_t *na = realloc(tbl->cache, (tbl->ncache + 1) * sizeof(*na));
    if (!na)
        return false;
    tbl->cache = na;
    tbl->cache[tbl->ncache++] = *info;
    return true;
}

/* Parse one db line (modified in place).  Fields:
 * token \t root \t E|S \t depth_inf(0|1) \t expires \t locknull(0|1) \t owner
 * String fields are pct-encoded. */
static bool parse_line(char *line, dav_lock_info_t *out) {
    memset(out, 0, sizeof(*out));
    char *fields[7];
    size_t nf = 0;
    char *p = line;
    for (;;) {
        if (nf >= 7)
            return false;
        fields[nf++] = p;
        char *tab = strchr(p, '\t');
        if (!tab)
            break;
        *tab = '\0';
        p = tab + 1;
    }
    if (nf != 7)
        return false;
    out->shared = strcmp(fields[2], "S") == 0;
    if (strcmp(fields[2], "E") != 0 && !out->shared)
        return false;
    out->depth_inf = strcmp(fields[3], "1") == 0;
    out->lock_null = strcmp(fields[5], "1") == 0;
    char *endp = NULL;
    long long expv = strtoll(fields[4], &endp, 10);
    if (!endp || *endp != '\0')
        return false;
    out->expires = (time_t)expv;
    for (int i = 0; i < 7; i++) {
        if (i == 2 || i == 3 || i == 4 || i == 5)
            continue;
        if (pct_decode(fields[i]) < 0)
            return false;
    }
    out->token = fields[0];
    out->root_path = fields[1];
    out->owner = fields[6][0] ? fields[6] : NULL;
    return true;
}

static dav_err_t load_locked(dav_lock_table_t *tbl, bool *pruned_out) {
    *pruned_out = false;
    struct stat st;
    if (stat(tbl->db_path, &st) != 0) {
        if (errno == ENOENT) {
            cache_clear(tbl);
            return DAV_OK;
        }
        return DAV_ERR_IO;
    }
    if (tbl->stamp_valid && tbl->stamp_dev == st.st_dev && tbl->stamp_ino == st.st_ino &&
        tbl->stamp_sec == st.st_mtim.tv_sec && tbl->stamp_nsec == (long)st.st_mtim.tv_nsec &&
        tbl->stamp_size == st.st_size)
        return DAV_OK; /* cache current */

    FILE *f = fopen(tbl->db_path, "r");
    if (!f)
        return errno == ENOENT ? DAV_OK : DAV_ERR_IO;
    cache_clear(tbl);
    char *line = NULL;
    size_t cap = 0;
    ssize_t nr;
    time_t now = time(NULL);
    while ((nr = getline(&line, &cap, f)) >= 0) {
        while (nr > 0 && (line[nr - 1] == '\n' || line[nr - 1] == '\r'))
            line[--nr] = '\0';
        if (nr == 0)
            continue;
        dav_lock_info_t info;
        if (!parse_line(line, &info))
            continue; /* tolerate corrupt lines */
        if (!info_live(&info, now)) {
            *pruned_out = true;
            continue;
        }
        dav_lock_info_t copy;
        if (info_copy(&copy, &info) != 0) {
            free(line);
            fclose(f);
            return DAV_ERR_NOMEM;
        }
        if (!cache_push(tbl, &copy)) {
            dav_lock_info_clear(&copy);
            free(line);
            fclose(f);
            return DAV_ERR_NOMEM;
        }
    }
    free(line);
    fclose(f);
    tbl->stamp_dev = st.st_dev;
    tbl->stamp_ino = st.st_ino;
    tbl->stamp_sec = st.st_mtim.tv_sec;
    tbl->stamp_nsec = (long)st.st_mtim.tv_nsec;
    tbl->stamp_size = st.st_size;
    tbl->stamp_valid = true;
    return DAV_OK;
}

static dav_err_t write_locked(dav_lock_table_t *tbl) {
    char tmp_path[4096];
    int wn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%u", tbl->db_path, (long)getpid(),
                      tbl->tmp_counter++);
    if (wn < 0 || (size_t)wn >= sizeof(tmp_path))
        return DAV_ERR_IO;
    FILE *f = fopen(tmp_path, "w");
    if (!f)
        return DAV_ERR_IO;
    for (size_t i = 0; i < tbl->ncache; i++) {
        const dav_lock_info_t *in = &tbl->cache[i];
        char *t = pct_encode(in->token ? in->token : "");
        char *rp = pct_encode(in->root_path ? in->root_path : "");
        char *ow = pct_encode(in->owner ? in->owner : "");
        if (!t || !rp || !ow) {
            free(t);
            free(rp);
            free(ow);
            fclose(f);
            unlink(tmp_path);
            return DAV_ERR_NOMEM;
        }
        int rc = fprintf(f, "%s\t%s\t%s\t%s\t%lld\t%s\t%s\n", t, rp, in->shared ? "S" : "E",
                         in->depth_inf ? "1" : "0", (long long)in->expires,
                         in->lock_null ? "1" : "0", ow);
        free(t);
        free(rp);
        free(ow);
        if (rc < 0) {
            fclose(f);
            unlink(tmp_path);
            return DAV_ERR_IO;
        }
    }
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        unlink(tmp_path);
        return DAV_ERR_IO;
    }
    if (fclose(f) != 0) {
        unlink(tmp_path);
        return DAV_ERR_IO;
    }
    if (rename(tmp_path, tbl->db_path) != 0) {
        unlink(tmp_path);
        return DAV_ERR_IO;
    }
    struct stat st;
    if (stat(tbl->db_path, &st) == 0) {
        tbl->stamp_dev = st.st_dev;
        tbl->stamp_ino = st.st_ino;
        tbl->stamp_sec = st.st_mtim.tv_sec;
        tbl->stamp_nsec = (long)st.st_mtim.tv_nsec;
        tbl->stamp_size = st.st_size;
        tbl->stamp_valid = true;
    } else {
        tbl->stamp_valid = false;
    }
    return DAV_OK;
}

/* flock guard: open the lock file and take LOCK_EX; -1 on failure. */
static int guard_lock(dav_lock_table_t *tbl) {
    int fd = open(tbl->lock_path, O_CREAT | O_RDWR, 0600);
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

static void guard_unlock(int fd) {
    if (fd >= 0) {
        flock(fd, LOCK_UN);
        close(fd);
    }
}

/* Load under guard; also prunes expired (persisting when pruned).
 * Caller holds the guard fd. */
static dav_err_t load_fresh(dav_lock_table_t *tbl) {
    bool pruned = false;
    dav_err_t e = load_locked(tbl, &pruned);
    if (e == DAV_OK && pruned)
        e = write_locked(tbl);
    return e;
}

static void prune_expired(dav_lock_table_t *tbl, time_t now, bool *changed) {
    size_t w = 0;
    for (size_t i = 0; i < tbl->ncache; i++) {
        if (info_live(&tbl->cache[i], now)) {
            if (w != i)
                tbl->cache[w] = tbl->cache[i];
            w++;
        } else {
            dav_lock_info_clear(&tbl->cache[i]);
            *changed = true;
        }
    }
    tbl->ncache = w;
}

/* ---------------- public API ---------------- */

dav_lock_table_t *dav_lock_table_open(const char *dir) {
    if (!dir || !dir[0])
        return NULL;
    if (mkdir_p(dir) != 0)
        return NULL;
    dav_lock_table_t *tbl = calloc(1, sizeof(*tbl));
    if (!tbl)
        return NULL;
    tbl->dir = xstrdup_or_empty(dir);
    tbl->db_path = path_join(dir, "locks.db");
    tbl->lock_path = path_join(dir, "locks.db.lock");
    if (!tbl->dir || !tbl->db_path || !tbl->lock_path) {
        dav_lock_table_close(tbl);
        return NULL;
    }
    return tbl;
}

void dav_lock_table_close(dav_lock_table_t *tbl) {
    if (!tbl)
        return;
    cache_clear(tbl);
    free(tbl->dir);
    free(tbl->db_path);
    free(tbl->lock_path);
    free(tbl);
}

static bool gen_token(char *buf, size_t bufsz) {
    unsigned char rnd[16];
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        return false;
    size_t got = 0;
    while (got < sizeof(rnd)) {
        ssize_t r = read(fd, rnd + got, sizeof(rnd) - got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return false;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    if (got < sizeof(rnd))
        return false;
    rnd[6] = (unsigned char)((rnd[6] & 0x0F) | 0x40); /* version 4 */
    rnd[8] = (unsigned char)((rnd[8] & 0x3F) | 0x80); /* variant */
    int wn = snprintf(
        buf, bufsz,
        "opaquelocktoken:%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7], rnd[8], rnd[9], rnd[10],
        rnd[11], rnd[12], rnd[13], rnd[14], rnd[15]);
    return wn > 0 && (size_t)wn < bufsz;
}

dav_err_t dav_lock_acquire(dav_lock_table_t *tbl, const char *path, bool shared, bool depth_inf,
                           const char *owner_xml, long grant_secs, bool lock_null,
                           dav_lock_info_t *out) {
    if (!tbl || !path || !path[0])
        return DAV_ERR_INVALID;
    int fd = guard_lock(tbl);
    if (fd < 0)
        return DAV_ERR_IO;
    dav_err_t e = load_fresh(tbl);
    if (e != DAV_OK) {
        guard_unlock(fd);
        return e;
    }
    time_t now = time(NULL);
    bool changed = false;
    prune_expired(tbl, now, &changed);

    /* conflict scan (RFC 4918 section 9.2) */
    bool conflict = false;
    for (size_t i = 0; i < tbl->ncache && !conflict; i++) {
        const dav_lock_info_t *l = &tbl->cache[i];
        if (path_covers(l, path)) {
            /* existing lock covers our target */
            if (!shared || !l->shared)
                conflict =
                    true; /* exclusive new conflicts with any; shared new only with exclusive */
        }
        if (depth_inf && path_is_ancestor(path, l->root_path)) {
            /* our infinity lock would cover an existing descendant lock */
            if (!shared || !l->shared)
                conflict = true;
        }
    }
    if (conflict) {
        if (changed)
            (void)write_locked(tbl);
        guard_unlock(fd);
        return DAV_ERR_LOCKED;
    }

    dav_lock_info_t nl;
    memset(&nl, 0, sizeof(nl));
    char tokbuf[64];
    if (!gen_token(tokbuf, sizeof(tokbuf)) || (nl.token = xstrdup_or_empty(tokbuf)) == NULL ||
        (nl.root_path = xstrdup_or_empty(path)) == NULL) {
        dav_lock_info_clear(&nl);
        guard_unlock(fd);
        return DAV_ERR_NOMEM;
    }
    nl.shared = shared;
    nl.depth_inf = depth_inf;
    nl.lock_null = lock_null;
    nl.owner = owner_xml ? xstrdup_or_empty(owner_xml) : NULL;
    if (owner_xml && !nl.owner) {
        dav_lock_info_clear(&nl);
        guard_unlock(fd);
        return DAV_ERR_NOMEM;
    }
    nl.expires = grant_secs < 0 ? 0 : now + (time_t)grant_secs;

    if (!cache_push(tbl, &nl)) {
        dav_lock_info_clear(&nl);
        guard_unlock(fd);
        return DAV_ERR_NOMEM;
    }
    e = write_locked(tbl);
    if (e == DAV_OK && out) {
        if (info_copy(out, &tbl->cache[tbl->ncache - 1]) != 0)
            e = DAV_ERR_NOMEM;
    }
    guard_unlock(fd);
    return e;
}

dav_err_t dav_lock_unlock(dav_lock_table_t *tbl, const char *token, dav_lock_info_t *info_out) {
    if (!tbl || !token)
        return DAV_ERR_INVALID;
    int fd = guard_lock(tbl);
    if (fd < 0)
        return DAV_ERR_IO;
    dav_err_t e = load_fresh(tbl);
    if (e != DAV_OK) {
        guard_unlock(fd);
        return e;
    }
    time_t now = time(NULL);
    bool changed = false;
    prune_expired(tbl, now, &changed);
    for (size_t i = 0; i < tbl->ncache; i++) {
        if (strcmp(tbl->cache[i].token, token) == 0) {
            if (info_out && info_copy(info_out, &tbl->cache[i]) != 0) {
                guard_unlock(fd);
                return DAV_ERR_NOMEM;
            }
            dav_lock_info_clear(&tbl->cache[i]);
            if (i + 1 < tbl->ncache)
                memmove(&tbl->cache[i], &tbl->cache[i + 1],
                        (tbl->ncache - i - 1) * sizeof(tbl->cache[0]));
            tbl->ncache--;
            e = write_locked(tbl);
            guard_unlock(fd);
            return e;
        }
    }
    if (changed)
        (void)write_locked(tbl);
    guard_unlock(fd);
    return DAV_ERR_NOTFOUND;
}

dav_err_t dav_lock_refresh(dav_lock_table_t *tbl, const char *token, long grant_secs,
                           dav_lock_info_t *info_out) {
    if (!tbl || !token)
        return DAV_ERR_INVALID;
    int fd = guard_lock(tbl);
    if (fd < 0)
        return DAV_ERR_IO;
    dav_err_t e = load_fresh(tbl);
    if (e != DAV_OK) {
        guard_unlock(fd);
        return e;
    }
    time_t now = time(NULL);
    bool changed = false;
    prune_expired(tbl, now, &changed);
    for (size_t i = 0; i < tbl->ncache; i++) {
        if (strcmp(tbl->cache[i].token, token) == 0) {
            tbl->cache[i].expires = grant_secs < 0 ? 0 : now + (time_t)grant_secs;
            e = write_locked(tbl);
            if (e == DAV_OK && info_out) {
                if (info_copy(info_out, &tbl->cache[i]) != 0)
                    e = DAV_ERR_NOMEM;
            }
            guard_unlock(fd);
            return e;
        }
    }
    if (changed)
        (void)write_locked(tbl);
    guard_unlock(fd);
    return DAV_ERR_NOTFOUND;
}

dav_err_t dav_lock_by_token(dav_lock_table_t *tbl, const char *token, dav_lock_info_t *out) {
    if (!tbl || !token || !out)
        return DAV_ERR_INVALID;
    int fd = guard_lock(tbl);
    if (fd < 0)
        return DAV_ERR_IO;
    dav_err_t e = load_fresh(tbl);
    if (e != DAV_OK) {
        guard_unlock(fd);
        return e;
    }
    time_t now = time(NULL);
    bool changed = false;
    prune_expired(tbl, now, &changed);
    dav_err_t rc = DAV_ERR_NOTFOUND;
    for (size_t i = 0; i < tbl->ncache; i++) {
        if (strcmp(tbl->cache[i].token, token) == 0) {
            rc = info_copy(out, &tbl->cache[i]) == 0 ? DAV_OK : DAV_ERR_NOMEM;
            break;
        }
    }
    if (changed)
        (void)write_locked(tbl);
    guard_unlock(fd);
    return rc;
}

bool dav_lock_token_covers(dav_lock_table_t *tbl, const char *path, const char *token) {
    if (!tbl || !path || !token)
        return false;
    int fd = guard_lock(tbl);
    if (fd < 0)
        return false;
    if (load_fresh(tbl) != DAV_OK) {
        guard_unlock(fd);
        return false;
    }
    time_t now = time(NULL);
    bool found = false;
    for (size_t i = 0; i < tbl->ncache && !found; i++) {
        const dav_lock_info_t *l = &tbl->cache[i];
        if (info_live(l, now) && strcmp(l->token, token) == 0 && path_covers(l, path))
            found = true;
    }
    guard_unlock(fd);
    return found;
}

bool dav_lock_write_blocked(dav_lock_table_t *tbl, const char *path, const char *const *tokens,
                            size_t ntokens, bool include_descendants) {
    if (!tbl || !path)
        return false;
    int fd = guard_lock(tbl);
    if (fd < 0)
        return false;
    if (load_fresh(tbl) != DAV_OK) {
        guard_unlock(fd);
        return false;
    }
    time_t now = time(NULL);
    bool blocked = false;
    for (size_t i = 0; i < tbl->ncache && !blocked; i++) {
        const dav_lock_info_t *l = &tbl->cache[i];
        if (!info_live(l, now))
            continue;
        bool hit = path_covers(l, path);
        if (!hit && include_descendants)
            hit = path_is_ancestor(path, l->root_path);
        if (hit && !tokens_contain(tokens, ntokens, l->token))
            blocked = true;
    }
    guard_unlock(fd);
    return blocked;
}

size_t dav_lock_discover(dav_lock_table_t *tbl, const char *path, dav_lock_info_t **out) {
    if (out)
        *out = NULL;
    if (!tbl || !path || !out)
        return 0;
    int fd = guard_lock(tbl);
    if (fd < 0)
        return 0;
    if (load_fresh(tbl) != DAV_OK) {
        guard_unlock(fd);
        return 0;
    }
    time_t now = time(NULL);
    size_t count = 0;
    for (size_t i = 0; i < tbl->ncache; i++) {
        const dav_lock_info_t *l = &tbl->cache[i];
        if (info_live(l, now) && strcmp(l->root_path, path) == 0)
            count++;
    }
    if (count == 0) {
        guard_unlock(fd);
        return 0;
    }
    dav_lock_info_t *arr = calloc(count, sizeof(*arr));
    if (!arr) {
        guard_unlock(fd);
        return 0;
    }
    size_t w = 0;
    for (size_t i = 0; i < tbl->ncache; i++) {
        const dav_lock_info_t *l = &tbl->cache[i];
        if (info_live(l, now) && strcmp(l->root_path, path) == 0) {
            if (info_copy(&arr[w], l) != 0) {
                dav_lock_info_list_free(arr, count);
                guard_unlock(fd);
                return 0;
            }
            w++;
        }
    }
    guard_unlock(fd);
    *out = arr;
    return w;
}
