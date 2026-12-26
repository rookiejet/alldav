/* RFC 4918 lock table -- see include/alldav/lock.h for the contract.
 *
 * State is an append-only journal in <dir>/locks.db guarded by an
 * flock() on <dir>/locks.db.lock (plus a pthread mutex for threads
 * sharing one handle):
 *
 *   A <lock fields>   acquire
 *   U <token>         unlock
 *   R <token> <exp>   refresh (new expiry)
 *
 * Lock fields are pct-encoded TSV, as before.  Every operation takes
 * the flock, catches the in-process cache up by replaying only the
 * journal tail appended since the last visit, then appends its own
 * record.  That keeps mutation cost O(1) regardless of table size or
 * contention (a whole-file rewrite per operation serialises at
 * rewrite speed; litmus lockbomb -- 20 threads x 40000 ops -- made
 * that painfully clear).  When the journal grows past a threshold it
 * is compacted to a snapshot of live locks (tempfile + rename) whose
 * records are plain A lines; replay semantics are identical.
 *
 * No fsync anywhere: locks are ephemeral by design, a crash may lose
 * the newest records, and page cache keeps appends coherent across
 * processes on one host.  A torn final line (crash mid-append) is
 * ignored by treating only newline-terminated records as replayed.
 */
/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides flock(). Leave feature macros unset on FreeBSD; other
 * platforms get the strict POSIX.1-2008 view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
#include "alldav/lock.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define JOURNAL_COMPACT_BYTES (512 * 1024)
#define JOURNAL_COMPACT_LINES 8192

struct dav_lock_table {
    char *dir;
    char *db_path;
    char *lock_path;
    int lock_fd; /* persistent flock fd (per-process exclusion via mu) */
    int db_fd;   /* persistent journal fd (O_RDWR|O_CREAT|O_APPEND) */
    pthread_mutex_t mu;
    dav_lock_info_t *cache;
    size_t ncache;
    /* journal position the cache reflects */
    dev_t pos_dev;
    ino_t pos_ino;
    off_t pos_off; /* byte offset of first unparsed byte */
    size_t pos_lines;
    bool pos_valid;
    unsigned tmp_counter;
    /* load_fresh prunes expired entries at most once per second;
     * every cache scan filters by info_live itself, so a stale
     * (expired but unpruned) entry is never observable - the
     * throttle only avoids an O(ncache) sweep per call, which
     * Depth:1 listings otherwise pay per child */
    time_t last_prune;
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
    memcpy(r, a, la); /* NOLINT(bugprone-not-null-terminated-result) joined below */
    r[la] = '/';
    memcpy(r + la + 1, b, lb + 1);
    return r;
}

static bool is_unreserved(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
           c == '.' || c == '_' || c == '~' || c == ':' || c == '/';
}

static char *pct_encode_n(const char *s, size_t len) {
    static const char hexd[] = "0123456789ABCDEF";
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

static char *pct_encode(const char *s) { return pct_encode_n(s, strlen(s)); }

static int hexval(char c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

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

static bool parse_ll(const char *s, long long *out) {
    if (!s || !*s)
        return false;
    char *endp = NULL;
    long long v = strtoll(s, &endp, 10);
    if (!endp || *endp != '\0')
        return false;
    *out = v;
    return true;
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
    if (!dst || !src)
        return -1;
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

static bool path_is_ancestor(const char *anc, const char *p) {
    if (strcmp(anc, "/") == 0)
        return strcmp(p, "/") != 0;
    size_t la = strlen(anc);
    return strncmp(p, anc, la) == 0 && p[la] == '/';
}

static void path_strip_slash(char *path) {
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/')
        path[--len] = '\0';
}

static const char *path_normalised(const char *path_in, char *buf, size_t bufsz) {
    if (!path_in || strlen(path_in) >= bufsz)
        return path_in;
    snprintf(buf, bufsz, "%s", path_in);
    path_strip_slash(buf);
    return buf;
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

static void cache_clear(dav_lock_table_t *tbl) {
    for (size_t i = 0; i < tbl->ncache; i++)
        dav_lock_info_clear(&tbl->cache[i]);
    free(tbl->cache);
    tbl->cache = NULL;
    tbl->ncache = 0;
    tbl->pos_valid = false;
    tbl->pos_off = 0;
    tbl->pos_lines = 0;
    tbl->last_prune = 0;
}

static bool cache_push(dav_lock_table_t *tbl, dav_lock_info_t *info) {
    dav_lock_info_t *na = realloc(tbl->cache, (tbl->ncache + 1) * sizeof(*na));
    if (!na)
        return false;
    tbl->cache = na;
    tbl->cache[tbl->ncache++] = *info;
    return true;
}

static void cache_remove_at(dav_lock_table_t *tbl, size_t i) {
    dav_lock_info_clear(&tbl->cache[i]);
    if (i + 1 < tbl->ncache)
        memmove(&tbl->cache[i], &tbl->cache[i + 1], (tbl->ncache - i - 1) * sizeof(tbl->cache[0]));
    tbl->ncache--;
}

static void prune_expired(dav_lock_table_t *tbl, time_t now) {
    size_t i = 0;
    while (i < tbl->ncache) {
        if (!info_live(&tbl->cache[i], now))
            cache_remove_at(tbl, i);
        else
            i++;
    }
}

/* ---------------- journal ---------------- */

/* serialise one A-record body (fields after the opcode) */
static char *format_fields(const dav_lock_info_t *in) {
    char *t = pct_encode(in->token ? in->token : "");
    char *rp = pct_encode(in->root_path ? in->root_path : "");
    char *ow = pct_encode(in->owner ? in->owner : "");
    if (!t || !rp || !ow) {
        free(t);
        free(rp);
        free(ow);
        return NULL;
    }
    size_t need = strlen(t) + strlen(rp) + strlen(ow) + 96;
    char *line = malloc(need);
    if (line)
        snprintf(line, need, "%s\t%s\t%s\t%s\t%lld\t%s\t%s", t, rp, in->shared ? "S" : "E",
                 in->depth_inf ? "1" : "0", (long long)in->expires, in->lock_null ? "1" : "0", ow);
    free(t);
    free(rp);
    free(ow);
    return line;
}

/* split fields in place (tabs -> NUL); returns count */
static size_t split_fields(char *line, char **fields, size_t maxf) {
    size_t nf = 0;
    char *p = line;
    for (;;) {
        if (nf < maxf)
            fields[nf] = p;
        nf++;
        char *tab = strchr(p, '\t');
        if (!tab)
            break;
        *tab = '\0';
        p = tab + 1;
    }
    return nf;
}

/* parse the 7 lock fields starting at fields[0]; token/root/owner
 * (indices 0,1,6) are pct-decoded in place and aliased into out. */
static bool parse_lock_fields(char **f, dav_lock_info_t *out) {
    memset(out, 0, sizeof(*out));
    if (strcmp(f[2], "S") == 0)
        out->shared = true;
    else if (strcmp(f[2], "E") != 0)
        return false;
    out->depth_inf = strcmp(f[3], "1") == 0;
    out->lock_null = strcmp(f[5], "1") == 0;
    long long expv;
    if (!parse_ll(f[4], &expv))
        return false;
    out->expires = (time_t)expv;
    if (pct_decode(f[0]) < 0 || pct_decode(f[1]) < 0 || pct_decode(f[6]) < 0)
        return false;
    out->token = f[0];
    out->root_path = f[1];
    out->owner = f[6][0] ? f[6] : NULL;
    return true;
}

/* Apply one journal line to the cache.  Unknown/corrupt lines are
 * skipped (tolerant replay). */
static void apply_line(dav_lock_table_t *tbl, char *line, time_t now) {
    if (line[0] == 'A' && line[1] == '\t') {
        char *f[7];
        if (split_fields(line + 2, f, 7) != 7)
            return;
        dav_lock_info_t info;
        if (!parse_lock_fields(f, &info))
            return;
        if (!info_live(&info, now))
            return;
        /* a re-acquire after compaction must not duplicate a token */
        for (size_t i = 0; i < tbl->ncache; i++) {
            if (strcmp(tbl->cache[i].token, info.token) == 0) {
                cache_remove_at(tbl, i);
                break;
            }
        }
        dav_lock_info_t copy;
        if (info_copy(&copy, &info) == 0 && !cache_push(tbl, &copy))
            dav_lock_info_clear(&copy);
        return;
    }
    if (line[0] == 'U' && line[1] == '\t') {
        char *tok = line + 2;
        if (pct_decode(tok) < 0)
            return;
        for (size_t i = 0; i < tbl->ncache; i++) {
            if (strcmp(tbl->cache[i].token, tok) == 0) {
                cache_remove_at(tbl, i);
                break;
            }
        }
        return;
    }
    if (line[0] == 'R' && line[1] == '\t') {
        char *f[2];
        size_t nf = split_fields(line + 2, f, 2);
        if (nf != 2)
            return;
        long long expv;
        if (!parse_ll(f[1], &expv) || pct_decode(f[0]) < 0)
            return;
        for (size_t i = 0; i < tbl->ncache; i++) {
            if (strcmp(tbl->cache[i].token, f[0]) == 0) {
                tbl->cache[i].expires = (time_t)expv;
                break;
            }
        }
        return;
    }
    /* unknown record: skip (forward compatibility) */
}

/* Replay the journal from byte offset `from` on an already-open fd
 * (pread; only complete newline-terminated lines are applied).
 * Returns bytes consumed. */
static dav_err_t replay_from(dav_lock_table_t *tbl, int fd, off_t from, off_t *consumed) {
    *consumed = 0;
    struct stat st;
    if (fstat(fd, &st) != 0)
        return DAV_ERR_IO;
    if (st.st_size <= from)
        return DAV_OK;
    size_t want = (size_t)(st.st_size - from);
    char *buf = malloc(want + 1);
    if (!buf)
        return DAV_ERR_NOMEM;
    size_t got = 0;
    while (got < want) {
        ssize_t r = pread(fd, buf + got, want - got, from + (off_t)got);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            return DAV_ERR_IO;
        }
        if (r == 0)
            break;
        got += (size_t)r;
    }
    time_t now = time(NULL);
    size_t start = 0;
    for (size_t i = 0; i < got; i++) {
        if (buf[i] == '\n') {
            buf[i] = '\0';
            if (i > start) {
                apply_line(tbl, buf + start, now);
                tbl->pos_lines++;
            }
            start = i + 1;
        }
    }
    *consumed = (off_t)start;
    free(buf);
    return DAV_OK;
}

/* Open (or reopen) the persistent journal fd.  Returns DAV_OK with
 * tbl->db_fd valid, or an error. */
static dav_err_t db_open(dav_lock_table_t *tbl) {
    if (tbl->db_fd >= 0)
        return DAV_OK;
    int fd = open(tbl->db_path, O_RDWR | O_CREAT | O_APPEND, 0600);
    if (fd < 0)
        return DAV_ERR_IO;
    tbl->db_fd = fd;
    return DAV_OK;
}

/* Catch the cache up with the journal.  Caller holds mu + flock.
 * Uses the persistent db fd (pread); an inode change (compaction by
 * another process) forces a full reload. */
static dav_err_t load_fresh(dav_lock_table_t *tbl) {
    dav_err_t e = db_open(tbl);
    if (e != DAV_OK)
        return e;
    struct stat fst, pst;
    bool have_path = stat(tbl->db_path, &pst) == 0;
    if (fstat(tbl->db_fd, &fst) != 0)
        return DAV_ERR_IO;
    if (have_path && (pst.st_dev != fst.st_dev || pst.st_ino != fst.st_ino)) {
        /* Another process compacted (rename) since we opened db_fd:
           ours names the old, now-unlinked inode.  Reopen the current
           file and force a full reload (pos_ino mismatch below would
           also catch it, but we must not replay from the stale fd). */
        close(tbl->db_fd);
        tbl->db_fd = -1;
        tbl->pos_valid = false;
        e = db_open(tbl);
        if (e != DAV_OK)
            return e;
        if (fstat(tbl->db_fd, &fst) != 0)
            return DAV_ERR_IO;
    }
    if (!have_path) {
        /* unlinked under us: start empty, reopen lazily on append */
        cache_clear(tbl);
        close(tbl->db_fd);
        tbl->db_fd = -1;
        tbl->pos_valid = true;
        tbl->pos_dev = 0;
        tbl->pos_ino = 0;
        tbl->pos_off = 0;
        return DAV_OK;
    }
    if (!tbl->pos_valid || tbl->pos_dev != fst.st_dev || tbl->pos_ino != fst.st_ino ||
        fst.st_size < tbl->pos_off) {
        cache_clear(tbl);
        off_t consumed = 0;
        e = replay_from(tbl, tbl->db_fd, 0, &consumed);
        tbl->pos_dev = fst.st_dev;
        tbl->pos_ino = fst.st_ino;
        tbl->pos_off = consumed;
        tbl->pos_valid = true;
    } else if (fst.st_size > tbl->pos_off) {
        off_t consumed = 0;
        e = replay_from(tbl, tbl->db_fd, tbl->pos_off, &consumed);
        tbl->pos_off += consumed;
    }
    if (e == DAV_OK) {
        time_t now = time(NULL);
        if (now != tbl->last_prune) {
            prune_expired(tbl, now);
            tbl->last_prune = now;
        }
    }
    return e;
}

/* Append one record line.  Caller holds mu + flock and has just
 * loaded fresh, so pos_off is the journal tail; a torn partial line
 * from a crashed writer is truncated first. */
static dav_err_t append_record(dav_lock_table_t *tbl, const char *line) {
    dav_err_t e = db_open(tbl);
    if (e != DAV_OK)
        return e;
    struct stat st;
    if (fstat(tbl->db_fd, &st) != 0)
        return DAV_ERR_IO;
    if (tbl->pos_valid && st.st_size > tbl->pos_off) {
        if (ftruncate(tbl->db_fd, tbl->pos_off) != 0)
            return DAV_ERR_IO;
        st.st_size = tbl->pos_off;
    }
    size_t len = strlen(line);
    char *buf = malloc(len + 2);
    if (!buf)
        return DAV_ERR_NOMEM;
    memcpy(buf, line, len);
    buf[len] = '\n';
    buf[len + 1] = '\0';
    ssize_t w = write(tbl->db_fd, buf, len + 1);
    free(buf);
    if (w != (ssize_t)(len + 1))
        return DAV_ERR_IO;
    tbl->pos_dev = st.st_dev;
    tbl->pos_ino = st.st_ino;
    tbl->pos_off = st.st_size + (off_t)(len + 1);
    tbl->pos_valid = true;
    tbl->pos_lines++;
    return DAV_OK;
}

/* Rewrite the journal as a snapshot of live locks when it grows too
 * large.  Caller holds mu + flock. */
static dav_err_t maybe_compact(dav_lock_table_t *tbl) {
    struct stat st;
    if (stat(tbl->db_path, &st) != 0)
        return DAV_OK;
    if (st.st_size < (off_t)JOURNAL_COMPACT_BYTES && tbl->pos_lines < JOURNAL_COMPACT_LINES)
        return DAV_OK;
    time_t cnow = time(NULL);
    prune_expired(tbl, cnow);
    tbl->last_prune = cnow;
    char tmp_path[4096];
    int wn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%u", tbl->db_path, (long)getpid(),
                      tbl->tmp_counter++);
    if (wn < 0 || (size_t)wn >= sizeof(tmp_path))
        return DAV_ERR_IO;
    FILE *f = fopen(tmp_path, "w");
    if (!f)
        return DAV_ERR_IO;
    dav_err_t err = DAV_OK;
    for (size_t i = 0; i < tbl->ncache && err == DAV_OK; i++) {
        char *fields = format_fields(&tbl->cache[i]);
        if (!fields || fprintf(f, "A\t%s\n", fields) < 0)
            err = fields ? DAV_ERR_IO : DAV_ERR_NOMEM;
        free(fields);
    }
    if (err == DAV_OK && fflush(f) != 0)
        err = DAV_ERR_IO;
    if (fclose(f) != 0)
        err = DAV_ERR_IO;
    if (err != DAV_OK) {
        unlink(tmp_path);
        return err;
    }
    if (rename(tmp_path, tbl->db_path) != 0) {
        unlink(tmp_path);
        return DAV_ERR_IO;
    }
    /* our db_fd now names the unlinked pre-rename inode */
    if (tbl->db_fd >= 0) {
        close(tbl->db_fd);
        tbl->db_fd = -1;
    }
    struct stat nst;
    tbl->pos_lines = tbl->ncache;
    if (stat(tbl->db_path, &nst) == 0) {
        tbl->pos_dev = nst.st_dev;
        tbl->pos_ino = nst.st_ino;
        tbl->pos_off = nst.st_size;
        tbl->pos_valid = true;
    } else {
        tbl->pos_valid = false;
    }
    return DAV_OK;
}

/* ---------------- flock/mutex guard ---------------- */

static dav_err_t guard_lock(dav_lock_table_t *tbl) {
    pthread_mutex_lock(&tbl->mu);
    int fd = tbl->lock_fd;
    if (fd < 0) {
        fd = open(tbl->lock_path, O_CREAT | O_RDWR, 0600);
        if (fd < 0) {
            pthread_mutex_unlock(&tbl->mu);
            return DAV_ERR_IO;
        }
        tbl->lock_fd = fd;
    }
    while (flock(fd, LOCK_EX) != 0) {
        if (errno != EINTR) {
            pthread_mutex_unlock(&tbl->mu);
            return DAV_ERR_IO;
        }
    }
    return DAV_OK;
}

static void guard_unlock(dav_lock_table_t *tbl) {
    if (tbl->lock_fd >= 0)
        (void)flock(tbl->lock_fd, LOCK_UN);
    pthread_mutex_unlock(&tbl->mu);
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
    tbl->lock_fd = -1;
    tbl->db_fd = -1;
    tbl->dir = xstrdup_or_empty(dir);
    tbl->db_path = path_join(dir, "locks.db");
    tbl->lock_path = path_join(dir, "locks.db.lock");
    if (!tbl->dir || !tbl->db_path || !tbl->lock_path) {
        dav_lock_table_close(tbl);
        return NULL;
    }
    if (pthread_mutex_init(&tbl->mu, NULL) != 0) {
        dav_lock_table_close(tbl);
        return NULL;
    }
    return tbl;
}

void dav_lock_table_close(dav_lock_table_t *tbl) {
    if (!tbl)
        return;
    cache_clear(tbl);
    if (tbl->lock_fd >= 0)
        close(tbl->lock_fd);
    if (tbl->db_fd >= 0)
        close(tbl->db_fd);
    pthread_mutex_destroy(&tbl->mu);
    free(tbl->dir);
    free(tbl->db_path);
    free(tbl->lock_path);
    free(tbl);
}

static bool gen_token(char *buf, size_t bufsz) {
    unsigned char rnd[6];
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
    /* Short tokens (48 bits, still collision-safe far beyond any
     * realistic table size) keep If headers compact: some clients
     * budget a fixed buffer for them. */
    int wn = snprintf(buf, bufsz, "opaquelocktoken:%02x%02x%02x%02x%02x%02x", rnd[0], rnd[1],
                      rnd[2], rnd[3], rnd[4], rnd[5]);
    return wn > 0 && (size_t)wn < bufsz;
}

dav_err_t dav_lock_acquire(dav_lock_table_t *tbl, const char *path_in, bool shared, bool depth_inf,
                           const char *owner_xml, long grant_secs, bool lock_null,
                           dav_lock_info_t *out) {
    if (!tbl || !path_in || !path_in[0])
        return DAV_ERR_INVALID;
    char pathbuf[4096];
    const char *path = path_normalised(path_in, pathbuf, sizeof(pathbuf));
    dav_err_t e = guard_lock(tbl);
    if (e != DAV_OK)
        return e;
    e = load_fresh(tbl);
    if (e != DAV_OK) {
        guard_unlock(tbl);
        return e;
    }
    /* conflict scan (RFC 4918 section 9.2) */
    bool conflict = false;
    time_t now = time(NULL);
    for (size_t i = 0; i < tbl->ncache && !conflict; i++) {
        const dav_lock_info_t *l = &tbl->cache[i];
        if (!info_live(l, now))
            continue;
        if ((path_covers(l, path) || (depth_inf && path_is_ancestor(path, l->root_path))) &&
            (!shared || !l->shared))
            conflict = true;
    }
    if (conflict) {
        guard_unlock(tbl);
        return DAV_ERR_LOCKED;
    }
    dav_lock_info_t nl;
    memset(&nl, 0, sizeof(nl));
    char tokbuf[64];
    nl.token = gen_token(tokbuf, sizeof(tokbuf)) ? xstrdup_or_empty(tokbuf) : NULL;
    nl.root_path = nl.token ? xstrdup_or_empty(path) : NULL;
    if (!nl.token || !nl.root_path) {
        dav_lock_info_clear(&nl);
        guard_unlock(tbl);
        return DAV_ERR_NOMEM;
    }
    nl.shared = shared;
    nl.depth_inf = depth_inf;
    nl.lock_null = lock_null;
    nl.owner = owner_xml ? xstrdup_or_empty(owner_xml) : NULL;
    if (owner_xml && !nl.owner) {
        dav_lock_info_clear(&nl);
        guard_unlock(tbl);
        return DAV_ERR_NOMEM;
    }
    nl.expires = grant_secs < 0 ? 0 : time(NULL) + (time_t)grant_secs;

    char *fields = format_fields(&nl);
    if (!fields) {
        dav_lock_info_clear(&nl);
        guard_unlock(tbl);
        return DAV_ERR_NOMEM;
    }
    /* record text: "A\t<fields>" */
    size_t need = strlen(fields) + 3;
    char *rec = malloc(need);
    if (!rec) {
        free(fields);
        dav_lock_info_clear(&nl);
        guard_unlock(tbl);
        return DAV_ERR_NOMEM;
    }
    snprintf(rec, need, "A\t%s", fields);
    free(fields);
    e = append_record(tbl, rec);
    free(rec);
    if (e != DAV_OK) {
        dav_lock_info_clear(&nl);
        guard_unlock(tbl);
        return e;
    }
    if (!cache_push(tbl, &nl)) {
        dav_lock_info_clear(&nl);
        guard_unlock(tbl);
        return DAV_ERR_NOMEM;
    }
    if (out && info_copy(out, &tbl->cache[tbl->ncache - 1]) != 0)
        e = DAV_ERR_NOMEM;
    (void)maybe_compact(tbl);
    guard_unlock(tbl);
    return e;
}

dav_err_t dav_lock_unlock(dav_lock_table_t *tbl, const char *token, dav_lock_info_t *info_out) {
    if (!tbl || !token)
        return DAV_ERR_INVALID;
    dav_err_t e = guard_lock(tbl);
    if (e != DAV_OK)
        return e;
    e = load_fresh(tbl);
    if (e != DAV_OK) {
        guard_unlock(tbl);
        return e;
    }
    time_t now = time(NULL);
    for (size_t i = 0; i < tbl->ncache; i++) {
        if (info_live(&tbl->cache[i], now) && strcmp(tbl->cache[i].token, token) == 0) {
            if (info_out && info_copy(info_out, &tbl->cache[i]) != 0) {
                guard_unlock(tbl);
                return DAV_ERR_NOMEM;
            }
            char *et = pct_encode(token);
            if (!et) {
                guard_unlock(tbl);
                return DAV_ERR_NOMEM;
            }
            size_t need = strlen(et) + 3;
            char *rec = malloc(need);
            if (!rec) {
                free(et);
                guard_unlock(tbl);
                return DAV_ERR_NOMEM;
            }
            snprintf(rec, need, "U\t%s", et);
            free(et);
            e = append_record(tbl, rec);
            free(rec);
            if (e == DAV_OK)
                cache_remove_at(tbl, i);
            (void)maybe_compact(tbl);
            guard_unlock(tbl);
            return e;
        }
    }
    guard_unlock(tbl);
    return DAV_ERR_NOTFOUND;
}

dav_err_t dav_lock_refresh(dav_lock_table_t *tbl, const char *token, long grant_secs,
                           dav_lock_info_t *info_out) {
    if (!tbl || !token)
        return DAV_ERR_INVALID;
    dav_err_t e = guard_lock(tbl);
    if (e != DAV_OK)
        return e;
    e = load_fresh(tbl);
    if (e != DAV_OK) {
        guard_unlock(tbl);
        return e;
    }
    time_t rnow = time(NULL);
    for (size_t i = 0; i < tbl->ncache; i++) {
        if (info_live(&tbl->cache[i], rnow) && strcmp(tbl->cache[i].token, token) == 0) {
            time_t ne = grant_secs < 0 ? 0 : rnow + (time_t)grant_secs;
            char *et = pct_encode(token);
            if (!et) {
                guard_unlock(tbl);
                return DAV_ERR_NOMEM;
            }
            size_t need = strlen(et) + 40;
            char *rec = malloc(need);
            if (!rec) {
                free(et);
                guard_unlock(tbl);
                return DAV_ERR_NOMEM;
            }
            snprintf(rec, need, "R\t%s\t%lld", et, (long long)ne);
            free(et);
            e = append_record(tbl, rec);
            free(rec);
            if (e == DAV_OK) {
                tbl->cache[i].expires = ne;
                if (info_out && info_copy(info_out, &tbl->cache[i]) != 0)
                    e = DAV_ERR_NOMEM;
            }
            guard_unlock(tbl);
            return e;
        }
    }
    guard_unlock(tbl);
    return DAV_ERR_NOTFOUND;
}

dav_err_t dav_lock_by_token(dav_lock_table_t *tbl, const char *token, dav_lock_info_t *out) {
    if (!tbl || !token || !out)
        return DAV_ERR_INVALID;
    dav_err_t e = guard_lock(tbl);
    if (e != DAV_OK)
        return e;
    e = load_fresh(tbl);
    dav_err_t rc = DAV_ERR_NOTFOUND;
    if (e == DAV_OK) {
        time_t bnow = time(NULL);
        for (size_t i = 0; i < tbl->ncache; i++) {
            if (info_live(&tbl->cache[i], bnow) && strcmp(tbl->cache[i].token, token) == 0) {
                rc = info_copy(out, &tbl->cache[i]) == 0 ? DAV_OK : DAV_ERR_NOMEM;
                break;
            }
        }
    }
    guard_unlock(tbl);
    return e != DAV_OK ? e : rc;
}

bool dav_lock_token_covers(dav_lock_table_t *tbl, const char *path_in, const char *token) {
    if (!tbl || !path_in || !token)
        return false;
    char buf[4096];
    const char *path = path_normalised(path_in, buf, sizeof(buf));
    if (guard_lock(tbl) != DAV_OK)
        return false;
    bool found = false;
    if (load_fresh(tbl) == DAV_OK) {
        time_t now = time(NULL);
        for (size_t i = 0; i < tbl->ncache && !found; i++) {
            const dav_lock_info_t *l = &tbl->cache[i];
            if (info_live(l, now) && strcmp(l->token, token) == 0 && path_covers(l, path))
                found = true;
        }
    }
    guard_unlock(tbl);
    return found;
}

bool dav_lock_write_blocked(dav_lock_table_t *tbl, const char *path_in, const char *const *tokens,
                            size_t ntokens, bool include_descendants) {
    if (!tbl || !path_in)
        return false;
    char buf[4096];
    const char *path = path_normalised(path_in, buf, sizeof(buf));
    if (guard_lock(tbl) != DAV_OK)
        return false;
    bool blocked = false;
    if (load_fresh(tbl) == DAV_OK) {
        time_t now = time(NULL);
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
    }
    guard_unlock(tbl);
    return blocked;
}

size_t dav_lock_discover(dav_lock_table_t *tbl, const char *path_in, dav_lock_info_t **out) {
    if (out)
        *out = NULL;
    if (!tbl || !path_in || !out)
        return 0;
    char buf[4096];
    const char *path = path_normalised(path_in, buf, sizeof(buf));
    if (guard_lock(tbl) != DAV_OK)
        return 0;
    size_t w = 0;
    if (load_fresh(tbl) == DAV_OK) {
        time_t now = time(NULL);
        size_t count = 0;
        for (size_t i = 0; i < tbl->ncache; i++)
            if (info_live(&tbl->cache[i], now) && strcmp(tbl->cache[i].root_path, path) == 0)
                count++;
        dav_lock_info_t *arr = count ? calloc(count, sizeof(*arr)) : NULL;
        if (count && !arr) {
            guard_unlock(tbl);
            return 0;
        }
        for (size_t i = 0; i < tbl->ncache; i++) {
            if (info_live(&tbl->cache[i], now) && strcmp(tbl->cache[i].root_path, path) == 0) {
                if (info_copy(&arr[w], &tbl->cache[i]) != 0) {
                    dav_lock_info_list_free(arr, count);
                    guard_unlock(tbl);
                    return 0;
                }
                w++;
            }
        }
        if (w)
            *out = arr;
        else
            free(arr);
    }
    guard_unlock(tbl);
    return w;
}

size_t dav_lock_snapshot(dav_lock_table_t *tbl, dav_lock_info_t **out) {
    if (out)
        *out = NULL;
    if (!tbl || !out)
        return 0;
    if (guard_lock(tbl) != DAV_OK)
        return 0;
    size_t w = 0;
    if (load_fresh(tbl) == DAV_OK) {
        time_t now = time(NULL);
        size_t count = 0;
        for (size_t i = 0; i < tbl->ncache; i++)
            if (info_live(&tbl->cache[i], now))
                count++;
        dav_lock_info_t *arr = count ? calloc(count, sizeof(*arr)) : NULL;
        if (count && !arr) {
            guard_unlock(tbl);
            return 0;
        }
        for (size_t i = 0; i < tbl->ncache; i++) {
            if (info_live(&tbl->cache[i], now)) {
                if (info_copy(&arr[w], &tbl->cache[i]) != 0) {
                    dav_lock_info_list_free(arr, count);
                    guard_unlock(tbl);
                    return 0;
                }
                w++;
            }
        }
        if (w)
            *out = arr;
        else
            free(arr);
    }
    guard_unlock(tbl);
    return w;
}
