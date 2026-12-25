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
 * timeout, .doc files contribute printable-string runs, and
 * MP3s contribute their ID3v2/ID3v1 tag text. Tokenization
 * is FTS5 porter/unicode61; a quoted phrase MATCH therefore
 * stems, which the DASL contains surface documents rather
 * than hides.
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

/* Printable-ASCII test for the strings extractors. */
static bool ix_is_print(unsigned char c) { return c >= 0x20 && c <= 0x7e; }

/* Strings extraction for binary documents (.doc OLE): collect
 * runs of >=4 printable ASCII bytes and >=4 printable
 * UTF-16LE pairs, space-joined. Crude by design - the goal is
 * "find the document that mentions X", not faithful text.
 * Output is bounded by cap; the input is read under the
 * caller's max_extract bound. Returns malloc'd text or NULL. */
static unsigned char *ix_extract_strings(const unsigned char *in, size_t len, int64_t cap,
                                         size_t *outlen) {
    size_t ocap = cap > 0 ? (size_t)cap : 0;
    unsigned char *out = malloc(ocap + 1);
    if (!out)
        return NULL;
    size_t n = 0;
    size_t i = 0;
    while (i < len && n < ocap) {
        /* ASCII run */
        size_t j = i;
        while (j < len && ix_is_print(in[j]))
            j++;
        if (j - i >= 4) {
            if (n && out[n - 1] != ' ')
                out[n++] = ' ';
            for (size_t k = i; k < j && n < ocap; k++)
                out[n++] = in[k];
            i = j;
            continue;
        }
        /* UTF-16LE run: printable low byte, zero high byte */
        size_t units = 0;
        j = i;
        while (j + 1 < len && in[j + 1] == 0 && ix_is_print(in[j])) {
            units++;
            j += 2;
        }
        if (units >= 4) {
            if (n && out[n - 1] != ' ')
                out[n++] = ' ';
            for (size_t k = i; k < j && n < ocap; k += 2)
                out[n++] = in[k];
            i = j;
            continue;
        }
        i++;
    }
    out[n] = '\0';
    if (outlen)
        *outlen = n;
    return out;
}

/* Append s (bounded) to an extraction buffer with a joining
 * space. Returns the new length. */
static size_t ix_append_text(unsigned char *out, size_t ocap, size_t n, const char *s) {
    if (!s || !s[0])
        return n;
    if (n && out[n - 1] != ' ' && n < ocap)
        out[n++] = ' ';
    while (*s && n < ocap)
        out[n++] = (unsigned char)*s++;
    return n;
}

/* ID3v1 genre names (the standard 0-147 subset is enough for
 * search text; unknown codes add nothing). */
static const char *ix_genre_name(unsigned int g) {
    static const char *const genres[] = {"Blues",
                                         "Classic Rock",
                                         "Country",
                                         "Dance",
                                         "Disco",
                                         "Funk",
                                         "Grunge",
                                         "Hip-Hop",
                                         "Jazz",
                                         "Metal",
                                         "New Age",
                                         "Oldies",
                                         "Other",
                                         "Pop",
                                         "R&B",
                                         "Rap",
                                         "Reggae",
                                         "Rock",
                                         "Techno",
                                         "Industrial",
                                         "Alternative",
                                         "Ska",
                                         "Death Metal",
                                         "Pranks",
                                         "Soundtrack",
                                         "Euro-Techno",
                                         "Ambient",
                                         "Trip-Hop",
                                         "Vocal",
                                         "Jazz+Funk",
                                         "Fusion",
                                         "Trance",
                                         "Classical",
                                         "Instrumental",
                                         "Acid",
                                         "House",
                                         "Game",
                                         "Sound Clip",
                                         "Gospel",
                                         "Noise",
                                         "AlternRock",
                                         "Bass",
                                         "Soul",
                                         "Punk",
                                         "Space",
                                         "Meditative",
                                         "Instrumental Pop",
                                         "Instrumental Rock",
                                         "Ethnic",
                                         "Gothic",
                                         "Darkwave",
                                         "Techno-Industrial",
                                         "Electronic",
                                         "Pop-Folk",
                                         "Eurodance",
                                         "Dream",
                                         "Southern Rock",
                                         "Comedy",
                                         "Cult",
                                         "Gangsta",
                                         "Top 40",
                                         "Christian Rap",
                                         "Pop/Funk",
                                         "Jungle",
                                         "Native American",
                                         "Cabaret",
                                         "New Wave",
                                         "Psychic",
                                         "Rave",
                                         "Showtunes",
                                         "Trailer",
                                         "Lo-Fi",
                                         "Tribal",
                                         "Acid Punk",
                                         "Acid Jazz",
                                         "Polka",
                                         "Retro",
                                         "Musical",
                                         "Rock & Roll",
                                         "Hard Rock"};
    return g < sizeof(genres) / sizeof(genres[0]) ? genres[g] : "";
}

/* Copy a fixed-width ID3v1 field (space/NUL trimmed) into s. */
static void ix_id3v1_field(const unsigned char *p, size_t len, char *dst, size_t cap) {
    size_t n = 0;
    while (n < len && p[n] && n + 1 < cap)
        dst[n] = (char)p[n], n++;
    dst[n] = '\0';
    while (n > 0 && dst[n - 1] == ' ')
        dst[--n] = '\0';
}

/* Decode one ID3v2 text frame body to UTF-8-ish bytes in dst
 * (bounded). Encodings: 0=latin1 (bytes pass through; >=0x80
 * kept as-is for the tokenizer), 1=UTF-16 with BOM,
 * 2=UTF-16BE, 3=UTF-8. Returns bytes written. */
static size_t ix_id3_text(const unsigned char *p, size_t len, char *dst, size_t cap) {
    if (len == 0 || cap == 0)
        return 0;
    unsigned enc = p[0];
    p++;
    len--;
    size_t n = 0;
    if (enc == 1 || enc == 2) {
        bool be = enc == 2;
        size_t i = 0;
        if (enc == 1) {
            if (len >= 2 && p[0] == 0xFF && p[1] == 0xFE)
                i = 2;
            else if (len >= 2 && p[0] == 0xFE && p[1] == 0xFF) {
                be = true;
                i = 2;
            }
        }
        while (i + 1 < len) {
            unsigned int u =
                be ? ((unsigned)p[i] << 8) | p[i + 1] : ((unsigned)p[i + 1] << 8) | p[i];
            i += 2;
            if (u == 0)
                break;
            if (u < 0x80) {
                if (n + 1 < cap)
                    dst[n++] = (char)u;
            } else if (u < 0x800) {
                if (n + 1 < cap) {
                    dst[n++] = (char)(0xC0 | (u >> 6));
                    if (n < cap)
                        dst[n++] = (char)(0x80 | (u & 0x3F));
                }
            } else if (n + 2 < cap) {
                dst[n++] = (char)(0xE0 | (u >> 12));
                dst[n++] = (char)(0x80 | ((u >> 6) & 0x3F));
                dst[n++] = (char)(0x80 | (u & 0x3F));
            }
        }
    } else {
        /* 0 latin1 / 3 utf-8: copy printable bytes, stop at NUL */
        for (size_t i = 0; i < len && p[i]; i++) {
            unsigned char c = p[i];
            if (c < 0x20)
                continue;
            if (n + 1 < cap)
                dst[n++] = (char)c;
        }
    }
    dst[n] = '\0';
    while (n > 0 && (dst[n - 1] == ' ' || dst[n - 1] == '\t'))
        dst[--n] = '\0';
    return n;
}

/* Audio metadata text (MP3): ID3v2 frames TIT2/TPE1/TALB/TYER
 * plus the ID3v1 trailer (title/artist/album/year/comment/
 * genre). Bounded by cap. Returns malloc'd text or NULL when
 * the file carries no tags. */
static unsigned char *ix_extract_id3(const unsigned char *in, size_t len, int64_t cap,
                                     size_t *outlen) {
    size_t ocap = cap > 0 ? (size_t)cap : 0;
    unsigned char *out = malloc(ocap + 1);
    if (!out)
        return NULL;
    size_t n = 0;
    out[ocap] = '\0';
    /* ID3v2 header */
    if (len >= 10 && memcmp(in, "ID3", 3) == 0) {
        unsigned vmaj = in[3];
        size_t tag_size = ((size_t)(in[6] & 0x7F) << 21) | ((size_t)(in[7] & 0x7F) << 14) |
                          ((size_t)(in[8] & 0x7F) << 7) | (size_t)(in[9] & 0x7F);
        size_t pos = 10;
        size_t end = pos + tag_size;
        if (end > len)
            end = len;
        if ((in[5] & 0x40) != 0 && vmaj >= 3 && pos + 4 <= end) {
            /* extended header: 4-byte size (v2.3: excluding the
             * size field itself; v2.4: including it) */
            size_t eh = ((size_t)in[pos] << 24) | ((size_t)in[pos + 1] << 16) |
                        ((size_t)in[pos + 2] << 8) | in[pos + 3];
            pos += vmaj >= 4 ? eh : eh + 4;
            if (pos > end)
                pos = end;
        }
        while (pos + 10 <= end) {
            char id[5];
            memcpy(id, in + pos, 4);
            id[4] = '\0';
            size_t fsz;
            if (vmaj >= 4) {
                fsz = ((size_t)(in[pos + 4] & 0x7F) << 21) | ((size_t)(in[pos + 5] & 0x7F) << 14) |
                      ((size_t)(in[pos + 6] & 0x7F) << 7) | (size_t)(in[pos + 7] & 0x7F);
            } else {
                fsz = ((size_t)in[pos + 4] << 24) | ((size_t)in[pos + 5] << 16) |
                      ((size_t)in[pos + 6] << 8) | in[pos + 7];
            }
            pos += 10;
            if (fsz > end - pos)
                fsz = end - pos;
            if (fsz > 0 &&
                (strcmp(id, "TIT2") == 0 || strcmp(id, "TPE1") == 0 || strcmp(id, "TALB") == 0 ||
                 strcmp(id, "TYER") == 0 || strcmp(id, "TPE2") == 0 || strcmp(id, "TCOM") == 0 ||
                 strcmp(id, "TCON") == 0)) {
                char tmp[1024];
                ix_id3_text(in + pos, fsz, tmp, sizeof(tmp));
                n = ix_append_text(out, ocap, n, tmp);
            }
            pos += fsz;
        }
    }
    /* ID3v1 trailer */
    if (len >= 128 && memcmp(in + len - 128, "TAG", 3) == 0) {
        const unsigned char *t = in + len - 128;
        char field[64];
        ix_id3v1_field(t + 3, 30, field, sizeof(field));
        n = ix_append_text(out, ocap, n, field);
        ix_id3v1_field(t + 33, 30, field, sizeof(field));
        n = ix_append_text(out, ocap, n, field);
        ix_id3v1_field(t + 63, 30, field, sizeof(field));
        n = ix_append_text(out, ocap, n, field);
        ix_id3v1_field(t + 93, 4, field, sizeof(field));
        n = ix_append_text(out, ocap, n, field);
        ix_id3v1_field(t + 97, 28, field, sizeof(field));
        n = ix_append_text(out, ocap, n, field);
        n = ix_append_text(out, ocap, n, ix_genre_name(t[127]));
    }
    if (n == 0) {
        free(out);
        return NULL;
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
    /* a pdftotext that exits before draining stdin must not
     * SIGPIPE the host process: the poll loop treats EPIPE as
     * "stop feeding" and still collects whatever output came
     * back. Restore the disposition in the child. */
    void (*old_pipe)(int) = signal(SIGPIPE, SIG_IGN);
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
        rl.rlim_cur = rl.rlim_max = (rlim_t)1024 * 1024;
        (void)setrlimit(RLIMIT_FSIZE, &rl);
        rl.rlim_cur = rl.rlim_max = 32;
        (void)setrlimit(RLIMIT_NOFILE, &rl);
        rl.rlim_cur = rl.rlim_max = 0;
        (void)setrlimit(RLIMIT_CORE, &rl);
        (void)signal(SIGPIPE, SIG_DFL);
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
            if (r > 0) {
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
            } else if (r == 0 || (errno != EINTR && errno != EAGAIN)) {
                done = true; /* EOF or fatal read error */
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
    (void)signal(SIGPIPE, old_pipe);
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
    (void)signal(SIGPIPE, old_pipe);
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
    /* extractor classes: pdf (subprocess), doc (strings),
     * mp3 (ID3 tags), text (in-process). PDFs are exempt from
     * the raw-size cap (only their extracted text is bounded);
     * the others read under max_extract like text. */
    enum { IXK_TEXT, IXK_PDF, IXK_DOC, IXK_MP3 } kind = IXK_TEXT;
    if (ix_ext_is(path, "pdf"))
        kind = IXK_PDF;
    else if (ix_ext_is(path, "doc"))
        kind = IXK_DOC;
    else if (ix_ext_is(path, "mp3"))
        kind = IXK_MP3;
    else if (!ix_is_text_path(path))
        goto out;
    if ((int64_t)m.size > max_extract && kind != IXK_PDF)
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
        if (kind == IXK_PDF) {
            ex = ix_extract_pdf(cfg, raw, rawlen, max_text, &exlen);
            free(raw);
        } else if (kind == IXK_DOC) {
            ex = ix_extract_strings(raw, rawlen, max_text, &exlen);
            free(raw);
        } else if (kind == IXK_MP3) {
            ex = ix_extract_id3(raw, rawlen, max_text, &exlen);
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
    /* close the read cursor now: a statement left holding a
     * row pins a WAL read snapshot, and a later query() on this
     * connection would read that stale snapshot */
    int rc2 = sqlite3_step(ix->stmt_contains);
    (void)rc2;
    sqlite3_reset(ix->stmt_contains);
    free(q);
    return rc == SQLITE_ROW ? 1 : 0;
#else
    (void)ix;
    (void)path;
    (void)phrase;
    return -1;
#endif
}

#ifdef ALLDAV_HAVE_SQLITE3
/* Build the FTS5 MATCH expression for a free-text term:
 * whitespace-separated tokens become quoted phrases joined by
 * AND (embedded quotes doubled, like contains()). Returns a
 * malloc'd string or NULL when the term has no tokens. */
static char *ix_build_match(const char *term) {
    size_t cap = 64, n = 0;
    char *q = malloc(cap);
    if (!q)
        return NULL;
    bool any = false;
    const char *p = term;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (!*p)
            break;
        const char *tok = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
            p++;
        size_t tl = (size_t)(p - tok);
        size_t need = tl * 2 + 8;
        if (n + need > cap) {
            size_t ncap = cap;
            while (ncap < n + need)
                ncap *= 2;
            char *nq = realloc(q, ncap);
            if (!nq) {
                free(q);
                return NULL;
            }
            q = nq;
            cap = ncap;
        }
        if (any) {
            memcpy(q + n, " AND ", 5);
            n += 5;
        }
        q[n++] = '"';
        for (size_t i = 0; i < tl; i++) {
            if (tok[i] == '"')
                q[n++] = '"';
            q[n++] = tok[i];
        }
        q[n++] = '"';
        any = true;
    }
    if (!any) {
        free(q);
        return NULL;
    }
    q[n] = '\0';
    return q;
}

/* Collapse a raw snippet to a single-line excerpt: runs of
 * whitespace become one space, ends trimmed, capped at 240
 * bytes with a UTF-8-safe backoff and a trailing ellipsis
 * when cut (snippet() already marks fragment joins). */
static char *ix_excerpt_clean(const char *in) {
    size_t len = strlen(in);
    char *out = malloc(len + 1);
    if (!out)
        return NULL;
    size_t n = 0;
    bool pending_space = false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            pending_space = n > 0;
            continue;
        }
        if (pending_space && n > 0)
            out[n++] = ' ';
        pending_space = false;
        out[n++] = (char)c;
    }
    out[n] = '\0';
    if (n > 240) {
        size_t cut = 237;
        /* back off to a UTF-8 leading byte boundary */
        while (cut > 0 && (out[cut] & 0xC0) == 0x80)
            cut--;
        /* prefer a word boundary when one is near */
        size_t sp = cut;
        while (sp > 120 && out[sp] != ' ')
            sp--;
        if (sp > 120)
            cut = sp;
        out[cut] = '\0';
        strcat(out, "...");
    }
    return out;
}

#endif /* ALLDAV_HAVE_SQLITE3 (query builders) */

int dav_search_index_query(dav_search_index_t *ix, const char *term, long limit,
                           dav_search_hit_t **hits_out, size_t *nhits_out) {
    if (hits_out)
        *hits_out = NULL;
    if (nhits_out)
        *nhits_out = 0;
#ifdef ALLDAV_HAVE_SQLITE3
    if (!ix || !ix->db || !term || !term[0] || limit <= 0)
        return ix ? 0 : -1;
    char *q = ix_build_match(term);
    if (!q)
        return 0; /* no tokens: no hits */
    /* any sibling stmt_contains cursor still holding a row
     * would pin this connection's read snapshot; contains()
     * resets its statement, but be defensive here too */
    if (ix->stmt_contains)
        sqlite3_reset(ix->stmt_contains);
    sqlite3_stmt *st = NULL;
    int rc = -1;
    dav_search_hit_t *hits = NULL;
    size_t nh = 0, cap = 0;
    if (sqlite3_prepare_v2(ix->db,
                           "SELECT path, snippet(fts, 3, '', '', ' ... ', 20), bm25(fts) FROM fts "
                           "WHERE fts MATCH ?1 ORDER BY bm25(fts) LIMIT ?2",
                           -1, &st, NULL) != SQLITE_OK)
        goto out;
    sqlite3_bind_text(st, 1, q, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)limit);
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *path = sqlite3_column_text(st, 0);
        const unsigned char *snip = sqlite3_column_text(st, 1);
        if (!path)
            continue;
        if (nh == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            dav_search_hit_t *nhits = realloc(hits, ncap * sizeof(*nhits));
            if (!nhits)
                goto out;
            hits = nhits;
            cap = ncap;
        }
        /* plain malloc copy: dav_search_hits_free uses free()
         * (sqlite3_mprintf memory would need sqlite3_free) */
        {
            size_t pl = strlen((const char *)path);
            hits[nh].path = malloc(pl + 1);
            if (hits[nh].path)
                memcpy(hits[nh].path, path, pl + 1);
        }
        hits[nh].excerpt = ix_excerpt_clean(snip ? (const char *)snip : "");
        hits[nh].score = sqlite3_column_double(st, 2);
        if (!hits[nh].path || !hits[nh].excerpt) {
            free(hits[nh].path);
            free(hits[nh].excerpt);
            goto out;
        }
        nh++;
    }
    if (hits_out)
        *hits_out = hits;
    else
        dav_search_hits_free(hits, nh);
    if (nhits_out)
        *nhits_out = nh;
    rc = 0;
out:
    if (rc != 0)
        dav_search_hits_free(hits, nh);
    if (st)
        sqlite3_finalize(st);
    free(q);
    return rc;
#else
    (void)ix;
    (void)term;
    (void)limit;
    return -1;
#endif
}

void dav_search_hits_free(dav_search_hit_t *hits, size_t nhits) {
    if (!hits)
        return;
    for (size_t i = 0; i < nhits; i++) {
        free(hits[i].path);
        free(hits[i].excerpt);
    }
    free(hits);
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

long dav_search_index_freelist_pages(dav_store_t *s, bool *ok) {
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
    if (sqlite3_prepare_v2(db, "PRAGMA freelist_count", -1, &st, NULL) == SQLITE_OK) {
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
    /* merge FTS5 segments and drop deleted-row tombstones left
     * by the prune above; online and cheap at this scale */
    (void)ix_exec(db, "INSERT INTO fts(fts) VALUES('optimize')");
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
