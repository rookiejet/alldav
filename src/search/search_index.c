#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * Full-text search index (FTS5): per-store index under
 * {root}/.alldav.d/search/index.db, built by extraction at
 * write time (fs.c hooks) or by admin rebuild, consumed by
 * DASL <contains> evaluation in search.c.
 *
 * The index is an advisory cache keyed by (path, size,
 * mtime_ns): every entry point fails soft (no row / miss /
 * no-op) when indexing is disabled, the store has no fs root,
 * the build lacks libsqlite3, or extraction fails. It must
 * never fail or stall a DAV operation beyond a bounded
 * extraction; all maintenance is best-effort and the admin
 * rebuild reconciles drift.
 *
 * Extraction discipline mirrors the preview helper
 * (docs/thumbnails-design.md Sec. 5.1): plain text is read
 * in-process (bounded, sanitized - no parser), PDFs go to a
 * pdftotext subprocess with rlimits, output caps and a kill
 * timeout. Tokenization is FTS5 porter/unicode61; a quoted
 * phrase MATCH therefore stems, which the DASL contains
 * surface documents rather than hides.
 */
#include "../core/internal.h"
#include "alldav/dav.h"
#include "alldav/util.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#ifdef ALLDAV_HAVE_SQLITE3
#include <sqlite3.h>
#endif

#define IX_DEFAULT_EXTRACT_BYTES (16LL << 20)
#define IX_DEFAULT_TEXT_BYTES (1LL << 20)
#define IX_DEFAULT_TIMEOUT 10
#define IX_DEFAULT_PDFTOTEXT "/usr/local/bin/pdftotext"

struct dav_search_index {
#ifdef ALLDAV_HAVE_SQLITE3
    sqlite3 *db;
    sqlite3_stmt *stmt_contains;
#else
    int unused;
#endif
};

/* Everything below the config helpers is sqlite-backed; the
 * no-sqlite build compiles only the disabled stubs. */
#ifdef ALLDAV_HAVE_SQLITE3

/* ---------------- config helpers ---------------- */

static int64_t ix_cap(int64_t v, int64_t dflt) { return v > 0 ? v : dflt; }

static int ix_timeout(const dav_search_config_t *cfg) {
    int t = cfg ? cfg->extract_timeout_seconds : 0;
    return t > 0 ? t : IX_DEFAULT_TIMEOUT;
}

static bool ix_enabled(dav_store_t *s) {
    return s && s->search_cfg.enabled && dav_store_root(s) != NULL;
}

static int ix_mkdir_p(const char *path) {
    char buf[DAV_MAX_PATH];
    if (snprintf(buf, sizeof(buf), "%s", path) >= (int)sizeof(buf))
        return -1;
    for (size_t i = 1; buf[i]; i++) {
        if (buf[i] == '/') {
            buf[i] = '\0';
            (void)mkdir(buf, 0700);
            buf[i] = '/';
        }
    }
    return mkdir(buf, 0700) == 0 || errno == EEXIST ? 0 : -1;
}

static int ix_db_path(dav_store_t *s, char *out, size_t cap) {
    const char *root = dav_store_root(s);
    if (!root)
        return -1;
    return snprintf(out, cap, "%s/.alldav.d/search/index.db", root) >= (int)cap ? -1 : 0;
}

static int ix_schema(sqlite3 *db) {
    const char *sql = "CREATE TABLE IF NOT EXISTS ix_meta(k TEXT PRIMARY KEY, v TEXT);"
                      "CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5("
                      "path UNINDEXED, size UNINDEXED, mtime_ns UNINDEXED, content,"
                      "tokenize='porter unicode61');";
    char *em = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &em);
    if (em)
        sqlite3_free(em);
    return rc == SQLITE_OK ? 0 : -1;
}

static sqlite3 *ix_connect(dav_store_t *s, bool create) {
    if (!ix_enabled(s))
        return NULL;
    if (!sqlite3_compileoption_used("ENABLE_FTS5"))
        return NULL;
    char dbpath[DAV_MAX_PATH];
    if (ix_db_path(s, dbpath, sizeof(dbpath)) != 0)
        return NULL;
    if (create) {
        char dir[DAV_MAX_PATH];
        const char *slash = strrchr(dbpath, '/');
        if (!slash || (size_t)(slash - dbpath) >= sizeof(dir))
            return NULL;
        memcpy(dir, dbpath, (size_t)(slash - dbpath));
        dir[slash - dbpath] = '\0';
        if (ix_mkdir_p(dir) != 0)
            return NULL;
    }
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(dbpath, &db, SQLITE_OPEN_READWRITE | (create ? SQLITE_OPEN_CREATE : 0),
                        NULL) != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return NULL;
    }
    (void)sqlite3_busy_timeout(db, 5000);
    char *em = NULL;
    (void)sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;", NULL, NULL, &em);
    if (em)
        sqlite3_free(em);
    if (create && ix_schema(db) != 0) {
        sqlite3_close(db);
        return NULL;
    }
    return db;
}

static int ix_exec(sqlite3 *db, const char *sql) {
    char *em = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &em);
    if (em)
        sqlite3_free(em);
    return rc == SQLITE_OK ? 0 : -1;
}

/* ---------------- extraction ---------------- */

static bool ix_ext_is(const char *path, const char *ext) {
    size_t pl = strlen(path), el = strlen(ext);
    return pl > el && path[pl - el - 1] == '.' && strcasecmp(path + pl - el, ext) == 0;
}

static bool ix_is_text_path(const char *path) {
    static const char *const exts[] = {
        "txt",   "text", "md",    "markdown", "rst", "org",  "tex",  "log",  "csv", "tsv", "json",
        "json5", "xml",  "html",  "htm",      "css", "scss", "js",   "mjs",  "ts",  "tsx", "jsx",
        "py",    "c",    "h",     "cc",       "cpp", "cxx",  "hpp",  "java", "go",  "rs",  "rb",
        "php",   "pl",   "sh",    "bash",     "zsh", "yaml", "yml",  "toml", "ini", "cfg", "conf",
        "sql",   "lua",  "swift", "kt",       "vim", "el",   "lisp", "clj",  "ex",  "exs", "erl",
        "hs",    "ml",   "cs",    "vb",       "d",   "nim",  "zig",  "sol",  NULL};
    for (size_t i = 0; exts[i]; i++)
        if (ix_ext_is(path, exts[i]))
            return true;
    return false;
}

/* Sanitize raw text bytes for FTS: drop NULs and C0 controls
 * other than tab/newline/CR. Bytes >= 0x80 pass through
 * (FTS5 unicode61 handles UTF-8; invalid sequences tokenize
 * harmlessly). Returns a malloc'd NUL-terminated copy. */
static char *ix_sanitize(const unsigned char *in, size_t len, size_t *outlen) {
    char *out = malloc(len + 1);
    if (!out)
        return NULL;
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = in[i];
        if (c == 0)
            continue;
        if (c < 0x20 && c != '\t' && c != '\n' && c != '\r')
            continue;
        out[n++] = (char)c;
    }
    out[n] = '\0';
    if (outlen)
        *outlen = n;
    return out;
}

/* Binary sniff for text-classified files: a NUL byte in the
 * head means this is not text whatever the extension says. */
static bool ix_looks_binary(const unsigned char *p, size_t len) {
    size_t n = len < 8192 ? len : 8192;
    for (size_t i = 0; i < n; i++)
        if (p[i] == 0)
            return true;
    return false;
}

/* Read up to cap bytes of a stored file through the store ops
 * (bounded by the caller's stat-size check beforehand).
 * Returns a malloc'd buffer (not NUL-terminated promise) or
 * NULL on failure/oversize. */
static unsigned char *ix_read_bounded(dav_store_t *s, const char *path, int64_t cap,
                                      size_t *outlen) {
    ad_buf_t buf;
    ad_buf_init(&buf);
    dav_meta_t m;
    dav_meta_init(&m);
    dav_err_t e = s->ops->read_all(s, path, &buf, &m);
    dav_meta_free(&m);
    if (e != DAV_OK || buf.len > (size_t)cap) {
        ad_buf_free(&buf);
        return NULL;
    }
    *outlen = buf.len;
    unsigned char *data = (unsigned char *)buf.data;
    if (!data) {
        data = (unsigned char *)strdup("");
        *outlen = 0;
    }
    return data;
}

/* Run pdftotext over an in-memory PDF: feed stdin, drain
 * stdout bounded by cap, kill past the timeout. Child limits
 * are set between fork and exec (async-signal-safe calls
 * only). Returns malloc'd text or NULL. */
static unsigned char *ix_extract_pdf(const dav_search_config_t *cfg, const unsigned char *pdf,
                                     size_t pdflen, int64_t cap, size_t *outlen) {
    const char *tool =
        (cfg && cfg->pdftotext && cfg->pdftotext[0]) ? cfg->pdftotext : IX_DEFAULT_PDFTOTEXT;
    int timeout_s = ix_timeout(cfg);
    int pin[2] = {-1, -1}, pout[2] = {-1, -1};
    if (pipe(pin) != 0 || pipe(pout) != 0)
        goto fail;
    pid_t pid = fork();
    if (pid < 0)
        goto fail;
    if (pid == 0) {
        /* child: async-signal-safe prep only */
        struct rlimit rl;
        rl.rlim_cur = rl.rlim_max = (rlim_t)timeout_s + 5;
        (void)setrlimit(RLIMIT_CPU, &rl);
        rl.rlim_cur = rl.rlim_max = (rlim_t)512 * 1024 * 1024;
        (void)setrlimit(RLIMIT_AS, &rl);
        rl.rlim_cur = rl.rlim_max = 1024 * 1024;
        (void)setrlimit(RLIMIT_FSIZE, &rl);
        rl.rlim_cur = rl.rlim_max = 32;
        (void)setrlimit(RLIMIT_NOFILE, &rl);
        rl.rlim_cur = rl.rlim_max = 0;
        (void)setrlimit(RLIMIT_CORE, &rl);
        (void)dup2(pin[0], STDIN_FILENO);
        (void)dup2(pout[1], STDOUT_FILENO);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0)
            (void)dup2(devnull, STDERR_FILENO);
        (void)close(pin[0]);
        (void)close(pin[1]);
        (void)close(pout[0]);
        (void)close(pout[1]);
        if (devnull > 2)
            (void)close(devnull);
        char *const argv[] = {(char *)tool, (char *)"-", (char *)"-", NULL};
        (void)execv(tool, argv);
        _exit(127);
    }
    (void)close(pin[0]);
    (void)close(pout[1]);
    int wfd = pin[1], rfd = pout[0];
    int fl = fcntl(wfd, F_GETFL, 0);
    if (fl >= 0)
        (void)fcntl(wfd, F_SETFL, fl | O_NONBLOCK);
    fl = fcntl(rfd, F_GETFL, 0);
    if (fl >= 0)
        (void)fcntl(rfd, F_SETFL, fl | O_NONBLOCK);
    unsigned char *out = NULL;
    size_t olen = 0, ocap = 0;
    size_t woff = 0;
    long waited_ms = 0;
    bool done = false, bad = false;
    while (!done && !bad) {
        struct pollfd pfds[2];
        int nf = 0, wi = -1;
        if (woff < pdflen) {
            wi = nf;
            pfds[nf].fd = wfd;
            pfds[nf].events = POLLOUT;
            pfds[nf].revents = 0;
            nf++;
        }
        int ri = nf;
        pfds[nf].fd = rfd;
        pfds[nf].events = POLLIN;
        pfds[nf].revents = 0;
        nf++;
        int pr = poll(pfds, (nfds_t)nf, 100);
        waited_ms += 100;
        if (waited_ms > (long)timeout_s * 1000)
            bad = true;
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            bad = true;
            break;
        }
        if (pr == 0)
            continue;
        if (wi >= 0 && (pfds[wi].revents & (POLLOUT | POLLHUP | POLLERR))) {
            size_t chunk = pdflen - woff;
            if (chunk > 65536)
                chunk = 65536;
            ssize_t w = write(wfd, pdf + woff, chunk);
            if (w > 0)
                woff += (size_t)w;
            else if (w < 0 && errno != EINTR && errno != EAGAIN)
                woff = pdflen; /* EPIPE: stop feeding */
            if (woff >= pdflen) {
                close(wfd);
                wfd = -1;
            }
        }
        if (pfds[ri].revents & (POLLIN | POLLHUP | POLLERR)) {
            unsigned char tmp[65536];
            ssize_t r = read(rfd, tmp, sizeof(tmp));
            if (r == 0) {
                done = true;
            } else if (r > 0) {
                if (olen + (size_t)r > (size_t)cap)
                    r = (ssize_t)((size_t)cap > olen ? (size_t)cap - olen : 0);
                if (r > 0) {
                    if (olen + (size_t)r > ocap) {
                        size_t ncap = ocap ? ocap * 2 : 65536;
                        while (ncap < olen + (size_t)r)
                            ncap *= 2;
                        unsigned char *nb = realloc(out, ncap);
                        if (!nb)
                            bad = true;
                        else {
                            out = nb;
                            ocap = ncap;
                        }
                    }
                    if (!bad) {
                        memcpy(out + olen, tmp, (size_t)r);
                        olen += (size_t)r;
                    }
                }
                if ((int64_t)olen >= cap)
                    done = true; /* have the bounded prefix we keep */
            } else if (errno != EINTR && errno != EAGAIN) {
                done = true;
            }
        }
    }
    if (wfd >= 0)
        close(wfd);
    close(rfd);
    (void)kill(pid, SIGKILL);
    int wst = 0;
    while (waitpid(pid, &wst, 0) < 0 && errno == EINTR)
        ;
    if (bad) {
        free(out);
        return NULL;
    }
    if (!out) {
        out = (unsigned char *)strdup("");
        olen = 0;
    }
    *outlen = olen;
    return out;
fail:
    if (pin[0] >= 0)
        close(pin[0]);
    if (pin[1] >= 0)
        close(pin[1]);
    if (pout[0] >= 0)
        close(pout[0]);
    if (pout[1] >= 0)
        close(pout[1]);
    return NULL;
}

#endif /* ALLDAV_HAVE_SQLITE3 (config/db/extraction helpers) */

/* ---------------- index maintenance ---------------- */

#ifdef ALLDAV_HAVE_SQLITE3
/* Extract (text or PDF) and (re)index one file. stat is taken
 * fresh; extraction is skipped when the stored row already
 * matches (size, mtime_ns). Returns 0 indexed/skipped-clean,
 * -1 on failure (caller treats all as best-effort). */
static int ix_index_one(dav_store_t *s, sqlite3 *db, const char *path) {
    const dav_search_config_t *cfg = &s->search_cfg;
    int64_t max_extract = ix_cap(cfg->max_extract_bytes, IX_DEFAULT_EXTRACT_BYTES);
    int64_t max_text = ix_cap(cfg->max_text_bytes, IX_DEFAULT_TEXT_BYTES);
    dav_meta_t m;
    dav_meta_init(&m);
    int rc = -1;
    char *text = NULL;
    size_t textlen = 0;
    if (s->ops->stat(s, path, &m) != DAV_OK || m.kind != DAV_RES_FILE)
        goto out;
    if ((int64_t)m.size > max_extract && !ix_ext_is(path, "pdf"))
        goto out;
    bool is_pdf = ix_ext_is(path, "pdf");
    if (!is_pdf && !ix_is_text_path(path))
        goto out;
    /* already current? */
    {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT size, mtime_ns FROM fts WHERE path = ?1 LIMIT 1", -1,
                               &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, path, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW &&
                sqlite3_column_int64(st, 0) == (sqlite3_int64)m.size &&
                sqlite3_column_int64(st, 1) == (sqlite3_int64)m.mtime_ns)
                rc = 0; /* current */
            sqlite3_finalize(st);
            if (rc == 0)
                goto out;
        }
    }
    {
        size_t rawlen = 0;
        unsigned char *raw = ix_read_bounded(s, path, max_extract, &rawlen);
        if (!raw)
            goto out;
        unsigned char *ex = NULL;
        size_t exlen = 0;
        if (is_pdf) {
            ex = ix_extract_pdf(cfg, raw, rawlen, max_text, &exlen);
            free(raw);
        } else if (!ix_looks_binary(raw, rawlen)) {
            ex = raw;
            exlen = rawlen;
        } else {
            free(raw);
        }
        if (!ex)
            goto out;
        if ((int64_t)exlen > max_text)
            exlen = (size_t)max_text;
        text = ix_sanitize(ex, exlen, &textlen);
        free(ex);
        if (!text)
            goto out;
    }
    {
        sqlite3_stmt *st = NULL;
        (void)ix_exec(db, "BEGIN IMMEDIATE");
        if (sqlite3_prepare_v2(db, "DELETE FROM fts WHERE path = ?1", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, path, -1, SQLITE_TRANSIENT);
            (void)sqlite3_step(st);
            sqlite3_finalize(st);
            st = NULL;
        }
        if (textlen > 0 &&
            sqlite3_prepare_v2(db,
                               "INSERT INTO fts(path, size, mtime_ns, content) VALUES(?1,?2,?3,?4)",
                               -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, path, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)m.size);
            sqlite3_bind_int64(st, 3, (sqlite3_int64)m.mtime_ns);
            sqlite3_bind_text(st, 4, text, (int)textlen, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_DONE)
                rc = 0;
            sqlite3_finalize(st);
        }
        (void)ix_exec(db, "COMMIT");
    }
out:
    free(text);
    dav_meta_free(&m);
    return rc;
}
#endif /* ALLDAV_HAVE_SQLITE3 */

void dav_search_index_path(dav_store_t *s, const char *path) {
#ifdef ALLDAV_HAVE_SQLITE3
    if (!ix_enabled(s) || !path)
        return;
    sqlite3 *db = ix_connect(s, true);
    if (!db)
        return;
    dav_meta_t m;
    dav_meta_init(&m);
    bool is_dir = s->ops->stat(s, path, &m) == DAV_OK && m.kind == DAV_RES_COLLECTION;
    dav_meta_free(&m);
    if (!is_dir) {
        (void)ix_index_one(s, db, path);
    } else {
        /* collection: walk the subtree (bounded by the store's
         * own listing; extraction caps bound per-file work) */
        dav_meta_t *kids = NULL;
        size_t nk = 0;
        if (s->ops->list(s, path, &kids, &nk) == DAV_OK) {
            for (size_t i = 0; i < nk; i++) {
                if (kids[i].kind == DAV_RES_FILE)
                    (void)ix_index_one(s, db, kids[i].path);
                else if (kids[i].kind == DAV_RES_COLLECTION)
                    dav_search_index_path(s, kids[i].path);
                dav_meta_free(&kids[i]);
            }
            free(kids);
        }
    }
    sqlite3_close(db);
#else
    (void)s;
    (void)path;
#endif
}

void dav_search_index_remove(dav_store_t *s, const char *path) {
#ifdef ALLDAV_HAVE_SQLITE3
    if (!ix_enabled(s) || !path)
        return;
    sqlite3 *db = ix_connect(s, true);
    if (!db)
        return;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(
            db, "DELETE FROM fts WHERE path = ?1 OR substr(path, 1, length(?1)+1) = ?1 || '/'", -1,
            &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, path, -1, SQLITE_TRANSIENT);
        (void)sqlite3_step(st);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
#else
    (void)s;
    (void)path;
#endif
}

void dav_search_index_move(dav_store_t *s, const char *src, const char *dst) {
#ifdef ALLDAV_HAVE_SQLITE3
    if (!ix_enabled(s) || !src || !dst)
        return;
    sqlite3 *db = ix_connect(s, true);
    if (!db)
        return;
    sqlite3_stmt *st = NULL;
    const char *sql = "UPDATE fts SET path = ?2 || substr(path, length(?1)+1) "
                      "WHERE path = ?1 OR substr(path, 1, length(?1)+1) = ?1 || '/'";
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, src, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, dst, -1, SQLITE_TRANSIENT);
        (void)sqlite3_step(st);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
#else
    (void)s;
    (void)src;
    (void)dst;
#endif
}

/* ---------------- query side ---------------- */

dav_search_index_t *dav_search_index_open(dav_store_t *s) {
#ifdef ALLDAV_HAVE_SQLITE3
    sqlite3 *db = ix_connect(s, false);
    if (!db) {
        /* a missing DB is an empty index, not an error: create
         * on open so contains() is a clean miss */
        db = ix_connect(s, true);
        if (!db)
            return NULL;
    }
    dav_search_index_t *ix = calloc(1, sizeof(*ix));
    if (!ix) {
        sqlite3_close(db);
        return NULL;
    }
    ix->db = db;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM fts WHERE fts MATCH ?1 AND path = ?2 LIMIT 1", -1,
                           &ix->stmt_contains, NULL) != SQLITE_OK) {
        dav_search_index_close(ix);
        return NULL;
    }
    return ix;
#else
    (void)s;
    return NULL;
#endif
}

void dav_search_index_close(dav_search_index_t *ix) {
    if (!ix)
        return;
#ifdef ALLDAV_HAVE_SQLITE3
    if (ix->stmt_contains)
        sqlite3_finalize(ix->stmt_contains);
    if (ix->db)
        sqlite3_close(ix->db);
#endif
    free(ix);
}

int dav_search_index_contains(dav_search_index_t *ix, const char *path, const char *phrase) {
#ifdef ALLDAV_HAVE_SQLITE3
    if (!ix || !ix->db || !ix->stmt_contains || !path || !phrase || !phrase[0])
        return ix ? 0 : -1;
    /* quoted FTS5 phrase: double embedded quotes */
    size_t plen = strlen(phrase);
    char *q = malloc(plen * 2 + 3);
    if (!q)
        return -1;
    size_t n = 0;
    q[n++] = '"';
    for (size_t i = 0; i < plen; i++) {
        if (phrase[i] == '"')
            q[n++] = '"';
        q[n++] = phrase[i];
    }
    q[n++] = '"';
    q[n] = '\0';
    sqlite3_reset(ix->stmt_contains);
    sqlite3_clear_bindings(ix->stmt_contains);
    sqlite3_bind_text(ix->stmt_contains, 1, q, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(ix->stmt_contains, 2, path, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(ix->stmt_contains);
    free(q);
    return rc == SQLITE_ROW ? 1 : 0;
#else
    (void)ix;
    (void)path;
    (void)phrase;
    return -1;
#endif
}

/* ---------------- rebuild (admin) ---------------- */

#ifdef ALLDAV_HAVE_SQLITE3
static int ix_rebuild_walk(dav_store_t *s, void *dbv, const char *path, long *n_indexed) {
#ifdef ALLDAV_HAVE_SQLITE3
    sqlite3 *db = (sqlite3 *)dbv;
    dav_meta_t *kids = NULL;
    size_t nk = 0;
    if (s->ops->list(s, path, &kids, &nk) != DAV_OK)
        return -1;
    for (size_t i = 0; i < nk; i++) {
        if (kids[i].kind == DAV_RES_FILE) {
            /* size/mtime compare happens inside ix_index_one */
            sqlite3_stmt *st = NULL;
            bool current = false;
            if (sqlite3_prepare_v2(db,
                                   "SELECT 1 FROM fts WHERE path = ?1 AND size = ?2 AND "
                                   "mtime_ns = ?3 LIMIT 1",
                                   -1, &st, NULL) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, kids[i].path, -1, SQLITE_TRANSIENT);
                sqlite3_bind_int64(st, 2, (sqlite3_int64)kids[i].size);
                sqlite3_bind_int64(st, 3, (sqlite3_int64)kids[i].mtime_ns);
                current = sqlite3_step(st) == SQLITE_ROW;
                sqlite3_finalize(st);
            }
            if (!current && ix_index_one(s, db, kids[i].path) == 0)
                (*n_indexed)++;
        } else if (kids[i].kind == DAV_RES_COLLECTION) {
            (void)ix_rebuild_walk(s, db, kids[i].path, n_indexed);
        }
        dav_meta_free(&kids[i]);
    }
    free(kids);
    return 0;
#endif /* ALLDAV_HAVE_SQLITE3 */
}
#endif /* ALLDAV_HAVE_SQLITE3 */

long dav_search_index_count(dav_store_t *s, bool *ok) {
    if (ok)
        *ok = false;
#ifdef ALLDAV_HAVE_SQLITE3
    if (!ix_enabled(s))
        return 0;
    sqlite3 *db = ix_connect(s, false);
    if (!db)
        return 0;
    long n = -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM fts", -1, &st, NULL) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW)
            n = (long)sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    if (n >= 0 && ok)
        *ok = true;
    return n < 0 ? 0 : n;
#else
    (void)s;
    return 0;
#endif
}

int dav_search_index_rebuild(dav_store_t *s, long *n_indexed, long *n_removed) {
#ifdef ALLDAV_HAVE_SQLITE3
    if (!ix_enabled(s) || !s)
        return -1;
    sqlite3 *db = ix_connect(s, true);
    if (!db)
        return -1;
    long idx = 0, rem = 0;
    /* snapshot indexed paths to prune vanished ones afterwards */
    char **dbpaths = NULL;
    size_t ndb = 0, capdb = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT path FROM fts", -1, &st, NULL) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const unsigned char *t = sqlite3_column_text(st, 0);
            if (!t)
                continue;
            if (ndb == capdb) {
                capdb = capdb ? capdb * 2 : 1024;
                char **nb = realloc(dbpaths, capdb * sizeof(*nb));
                if (!nb)
                    break;
                dbpaths = nb;
            }
            dbpaths[ndb] = strdup((const char *)t);
            if (dbpaths[ndb])
                ndb++;
        }
        sqlite3_finalize(st);
    }
    (void)ix_rebuild_walk(s, db, "/", &idx);
    for (size_t i = 0; i < ndb; i++) {
        dav_meta_t m;
        dav_meta_init(&m);
        bool gone = s->ops->stat(s, dbpaths[i], &m) != DAV_OK;
        dav_meta_free(&m);
        if (gone) {
            sqlite3_stmt *del = NULL;
            if (sqlite3_prepare_v2(db, "DELETE FROM fts WHERE path = ?1", -1, &del, NULL) ==
                SQLITE_OK) {
                sqlite3_bind_text(del, 1, dbpaths[i], -1, SQLITE_TRANSIENT);
                if (sqlite3_step(del) == SQLITE_DONE)
                    rem++;
                sqlite3_finalize(del);
            }
        }
        free(dbpaths[i]);
    }
    free(dbpaths);
    sqlite3_close(db);
    if (n_indexed)
        *n_indexed = idx;
    if (n_removed)
        *n_removed = rem;
    return 0;
#else
    (void)s;
    (void)n_indexed;
    (void)n_removed;
    return -1;
#endif
}
