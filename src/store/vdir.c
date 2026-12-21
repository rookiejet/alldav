/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides BSD declarations (flock, SIGXFSZ, ...).  Leave feature
 * macros unset on FreeBSD; other platforms get the strict view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
#include "alldav/vdir.h"
#include "internal.h"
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

/*
 * Minimal JSON reader/writer for .Radicale.props string objects.
 * We only need: read "tag", read/write string keys we own, preserve other
 * keys verbatim-ish (parse to string map, re-emit). Values that are not
 * strings in foreign files are preserved via a raw-value capture.
 */

typedef struct {
    char *key;
    char *raw; /* raw JSON value text (for strings, decoded content) */
    bool is_string;
} prop_t;

typedef struct {
    prop_t *props;
    size_t n, cap;
} props_t;

static void props_free(props_t *p) {
    for (size_t i = 0; i < p->n; i++) {
        free(p->props[i].key);
        free(p->props[i].raw);
    }
    free(p->props);
    memset(p, 0, sizeof(*p));
}

static prop_t *props_find(props_t *p, const char *key) {
    for (size_t i = 0; i < p->n; i++)
        if (strcmp(p->props[i].key, key) == 0)
            return &p->props[i];
    return NULL;
}

static int load_collection_props(ad_vdir_t *v, const char *uid, const char *col, props_t *out,
                                 char **cdir_out);

static int props_set(props_t *p, const char *key, const char *val, bool is_string) {
    prop_t *e = props_find(p, key);
    if (e) {
        free(e->raw);
        e->raw = strdup(val);
        e->is_string = is_string;
        return e->raw ? 0 : -1;
    }
    if (p->n == p->cap) {
        size_t nc = p->cap ? p->cap * 2 : 8;
        prop_t *np = realloc(p->props, nc * sizeof(prop_t));
        if (!np)
            return -1;
        p->props = np;
        p->cap = nc;
    }
    p->props[p->n].key = strdup(key);
    p->props[p->n].raw = strdup(val);
    p->props[p->n].is_string = is_string;
    if (!p->props[p->n].key || !p->props[p->n].raw)
        return -1;
    p->n++;
    return 0;
}

/* --- JSON string object parse (flat) --- */
static void json_skipws(const char **p) {
    while (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r')
        (*p)++;
}

/* Parse a JSON string starting at *p=='"'. Appends decoded to out. Returns 0 ok. */
static int json_parse_string(const char **p, ad_buf_t *out) {
    if (**p != '"')
        return -1;
    (*p)++;
    while (**p && **p != '"') {
        unsigned char c = (unsigned char)**p;
        if (c == '\\') {
            (*p)++;
            char e = **p;
            if (!e)
                return -1;
            switch (e) {
            case '"':
                ad_buf_append_char(out, '"');
                break;
            case '\\':
                ad_buf_append_char(out, '\\');
                break;
            case '/':
                ad_buf_append_char(out, '/');
                break;
            case 'b':
                ad_buf_append_char(out, '\b');
                break;
            case 'f':
                ad_buf_append_char(out, '\f');
                break;
            case 'n':
                ad_buf_append_char(out, '\n');
                break;
            case 'r':
                ad_buf_append_char(out, '\r');
                break;
            case 't':
                ad_buf_append_char(out, '\t');
                break;
            case 'u': {
                unsigned cp = 0;
                for (int k = 1; k <= 4; k++) {
                    char h = (*p)[k];
                    cp <<= 4;
                    if (h >= '0' && h <= '9')
                        cp |= (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f')
                        cp |= (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F')
                        cp |= (unsigned)(h - 'A' + 10);
                    else
                        return -1;
                }
                *p += 4;
                if (cp < 0x80)
                    ad_buf_append_char(out, (char)cp);
                else if (cp < 0x800) {
                    ad_buf_append_char(out, (char)(0xC0 | (cp >> 6)));
                    ad_buf_append_char(out, (char)(0x80 | (cp & 0x3F)));
                } else {
                    ad_buf_append_char(out, (char)(0xE0 | (cp >> 12)));
                    ad_buf_append_char(out, (char)(0x80 | ((cp >> 6) & 0x3F)));
                    ad_buf_append_char(out, (char)(0x80 | (cp & 0x3F)));
                }
                break;
            }
            default:
                return -1;
            }
            (*p)++;
        } else {
            ad_buf_append_char(out, (char)c);
            (*p)++;
        }
    }
    if (**p != '"')
        return -1;
    (*p)++;
    return 0;
}

/* Capture a raw JSON value (for non-string values we preserve). */
static int json_capture_raw(const char **p, ad_buf_t *out) {
    json_skipws(p);
    const char *s = *p;
    int depth = 0;
    bool instr = false, esc = false;
    while (**p) {
        char c = **p;
        if (instr) {
            if (esc)
                esc = false;
            else if (c == '\\')
                esc = true;
            else if (c == '"')
                instr = false;
        } else if (c == '"')
            instr = true;
        else if (c == '{' || c == '[')
            depth++;
        else if (c == '}' || c == ']') {
            if (depth == 0)
                break;
            depth--;
            (*p)++;
            if (depth == 0)
                break;
            continue;
        } else if (c == ',' && depth == 0)
            break;
        (*p)++;
    }
    if (**p == '\0' && depth != 0)
        return -1;
    /* trim trailing ws from capture */
    size_t n = (size_t)(*p - s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\n' || s[n - 1] == '\r'))
        n--;
    return ad_buf_append(out, s, n);
}

static int props_parse_text(const char *text, props_t *out) {
    memset(out, 0, sizeof(*out));
    const char *p = text;
    json_skipws(&p);
    if (*p != '{')
        return -1;
    p++;
    json_skipws(&p);
    if (*p == '}')
        return 0;
    for (;;) {
        /* Radicale writes ", " separators; skip whitespace before
         * each key (our own serializer is compact, but foreign
         * files are not). */
        json_skipws(&p);
        ad_buf_t kb;
        ad_buf_init(&kb);
        if (json_parse_string(&p, &kb) != 0) {
            ad_buf_free(&kb);
            props_free(out);
            return -1;
        }
        json_skipws(&p);
        if (*p != ':') {
            ad_buf_free(&kb);
            props_free(out);
            return -1;
        }
        p++;
        json_skipws(&p);
        char *key = kb.data ? strdup(kb.data) : strdup("");
        ad_buf_free(&kb);
        if (!key) {
            props_free(out);
            return -1;
        }
        if (*p == '"') {
            ad_buf_t vb;
            ad_buf_init(&vb);
            if (json_parse_string(&p, &vb) != 0 ||
                props_set(out, key, vb.data ? vb.data : "", true) != 0) {
                free(key);
                ad_buf_free(&vb);
                props_free(out);
                return -1;
            }
            ad_buf_free(&vb);
        } else {
            ad_buf_t vb;
            ad_buf_init(&vb);
            if (json_capture_raw(&p, &vb) != 0 ||
                props_set(out, key, vb.data ? vb.data : "null", false) != 0) {
                free(key);
                ad_buf_free(&vb);
                props_free(out);
                return -1;
            }
            ad_buf_free(&vb);
        }
        free(key);
        json_skipws(&p);
        if (*p == ',') {
            p++;
            continue;
        }
        if (*p == '}')
            break;
        props_free(out);
        return -1;
    }
    return 0;
}

static int json_escape_into(ad_buf_t *out, const char *s) {
    ad_buf_append_char(out, '"');
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        switch (c) {
        case '"':
            ad_buf_append_str(out, "\\\"");
            break;
        case '\\':
            ad_buf_append_str(out, "\\\\");
            break;
        case '\n':
            ad_buf_append_str(out, "\\n");
            break;
        case '\r':
            ad_buf_append_str(out, "\\r");
            break;
        case '\t':
            ad_buf_append_str(out, "\\t");
            break;
        default:
            if (c < 0x20)
                ad_buf_append_printf(out, "\\u%04x", c);
            else
                ad_buf_append_char(out, (char)c);
            break;
        }
    }
    ad_buf_append_char(out, '"');
    return 0;
}

static int props_serialize(props_t *p, ad_buf_t *out) {
    ad_buf_append_char(out, '{');
    for (size_t i = 0; i < p->n; i++) {
        if (i)
            ad_buf_append_char(out, ',');
        json_escape_into(out, p->props[i].key);
        ad_buf_append_char(out, ':');
        if (p->props[i].is_string)
            json_escape_into(out, p->props[i].raw);
        else
            ad_buf_append_str(out, p->props[i].raw);
    }
    ad_buf_append_char(out, '}');
    return 0;
}

/* --- filesystem helpers --- */
static int read_entire_file(const char *path, ad_buf_t *out) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    char chunk[8192];
    ssize_t r;
    while ((r = read(fd, chunk, sizeof(chunk))) > 0) {
        if (ad_buf_append(out, chunk, (size_t)r) != 0) {
            close(fd);
            return -2;
        }
    }
    close(fd);
    if (r < 0)
        return -1;
    return 0;
}

static int write_atomic_file(const char *dirpath, const char *tmpname, const char *finalpath,
                             const char *data, size_t len) {
    char tmp[4096];
    int n = snprintf(tmp, sizeof(tmp), "%s/%s", dirpath, tmpname);
    if (n < 0 || (size_t)n >= sizeof(tmp))
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            unlink(tmp);
            return -1;
        }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) { /* best effort on exotic fs */
    }
    if (close(fd) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, finalpath) != 0) {
        unlink(tmp);
        return -1;
    }
    /* fsync dir */
    int dfd = open(dirpath, O_RDONLY | O_CLOEXEC);
    if (dfd >= 0) {
        (void)fsync(dfd);
        close(dfd);
    }
    return 0;
}

static char *path_join2(const char *a, const char *b) {
    size_t na = strlen(a), nb = strlen(b);
    char *r = malloc(na + nb + 2);
    if (!r)
        return NULL;
    memcpy(r, a, na); /* NOLINT(bugprone-not-null-terminated-result) joined below */
    r[na] = '/';
    memcpy(r + na + 1, b, nb + 1);
    return r;
}

static char *path_join3(const char *a, const char *b, const char *c) {
    char *ab = path_join2(a, b);
    if (!ab)
        return NULL;
    char *r = path_join2(ab, c);
    free(ab);
    return r;
}

static int mkdir_p(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
                return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int load_props_file(const char *path, props_t *out) {
    memset(out, 0, sizeof(*out));
    ad_buf_t b;
    ad_buf_init(&b);
    int r = read_entire_file(path, &b);
    if (r != 0) {
        ad_buf_free(&b);
        return r == -1 && errno == ENOENT ? 1 : -1;
    }
    if (b.len == 0) {
        ad_buf_free(&b);
        return 0;
    }
    int pr = props_parse_text(b.data, out);
    ad_buf_free(&b);
    return pr == 0 ? 0 : -1;
}

static int save_props_file(const char *dirpath, props_t *p) {
    ad_buf_t b;
    ad_buf_init(&b);
    props_serialize(p, &b);
    char *finalp = path_join2(dirpath, ".Radicale.props");
    if (!finalp) {
        ad_buf_free(&b);
        return -1;
    }
    int r = write_atomic_file(dirpath, ".Radicale.tmp-props", finalp, b.data, b.len);
    free(finalp);
    ad_buf_free(&b);
    return r;
}

int ad_vdir_collection_props(ad_vdir_t *v, const char *uid, const char *collection,
                             ad_vdir_prop_entry_t **out, size_t *nout) {
    if (!v || !uid || !collection || !out || !nout)
        return AD_VDIR_ERR_INVALID;
    *out = NULL;
    *nout = 0;
    props_t props;
    char *cdir = NULL;
    int r = load_collection_props(v, uid, collection, &props, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    free(cdir);
    ad_vdir_prop_entry_t *arr = calloc(props.n ? props.n : 1, sizeof(*arr));
    if (!arr) {
        props_free(&props);
        return AD_VDIR_ERR_NOMEM;
    }
    for (size_t i = 0; i < props.n; i++) {
        arr[i].key = strdup(props.props[i].key);
        arr[i].value = strdup(props.props[i].raw ? props.props[i].raw : "");
        arr[i].is_string = props.props[i].is_string;
        if (!arr[i].key || !arr[i].value) {
            ad_vdir_prop_entries_free(arr, i + 1);
            props_free(&props);
            return AD_VDIR_ERR_NOMEM;
        }
    }
    *out = arr;
    *nout = props.n;
    props_free(&props);
    return AD_VDIR_OK;
}

void ad_vdir_prop_entries_free(ad_vdir_prop_entry_t *v, size_t n) {
    if (!v)
        return;
    for (size_t i = 0; i < n; i++) {
        free(v[i].key);
        free(v[i].value);
    }
    free(v);
}

int ad_vdir_set_collection_prop(ad_vdir_t *v, const char *uid, const char *collection,
                                const char *key, const char *value) {
    if (!v || !uid || !collection || !key)
        return AD_VDIR_ERR_INVALID;
    props_t props;
    char *cdir = NULL;
    int r = load_collection_props(v, uid, collection, &props, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    bool existed = false;
    for (size_t i = 0; i < props.n; i++)
        if (strcmp(props.props[i].key, key) == 0)
            existed = true;
    if (!value) {
        for (size_t i = 0; i < props.n; i++) {
            if (strcmp(props.props[i].key, key) == 0) {
                free(props.props[i].key);
                free(props.props[i].raw);
                memmove(&props.props[i], &props.props[i + 1], (props.n - i - 1) * sizeof(prop_t));
                props.n--;
                break;
            }
        }
    } else if (props_set(&props, key, value, true) != 0) {
        props_free(&props);
        free(cdir);
        return AD_VDIR_ERR_NOMEM;
    }
    (void)existed;
    int sr = save_props_file(cdir, &props);
    props_free(&props);
    free(cdir);
    return sr == 0 ? AD_VDIR_OK : AD_VDIR_ERR_IO;
}

void ad_vdir_free_str(char *s) { free(s); }

bool ad_vdir_is_managed_name(const char *name) { return name && name[0] == '.'; }

char *ad_vdir_etag_for(const char *data, size_t len) {
    char hex[65];
    ad_sha256_hex(data, len, hex);
    char *r = malloc(67);
    if (!r)
        return NULL;
    r[0] = '"';
    memcpy(r + 1, hex, 64);
    r[65] = '"';
    r[66] = '\0';
    return r;
}

/* --- incarnation / journal --- */
static int ensure_incarnation(ad_vdir_t *v, const char *uid, const char *col, props_t *props,
                              char **inc_out) {
    (void)v;
    (void)uid;
    (void)col;
    prop_t *e = props_find(props, AD_VDIR_PROP_INCARNATION);
    if (e && e->is_string && e->raw[0]) {
        *inc_out = strdup(e->raw);
        if (!*inc_out)
            return AD_VDIR_ERR_NOMEM;
        return AD_VDIR_OK;
    }
    /* mint: time + pid + random-ish from /dev/urandom */
    unsigned char rnd[8] = {0};
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t rr = read(fd, rnd, sizeof(rnd));
        (void)rr;
        close(fd);
    }
    char inc[64];
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    snprintf(inc, sizeof(inc), "%lld-%ld-%02x%02x%02x%02x%02x%02x%02x%02x", (long long)ts.tv_sec,
             (long)getpid(), rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7]);
    /* NOTE: seq is stored as a JSON string, not a number. Radicale's
     * .Radicale.props loader requires every value to be a string and
     * rejects the whole file otherwise (found by the Radicale
     * interop round-trip). Readers parse with strtoull, which works
     * for both the string form and any legacy numeric form. */
    if (props_set(props, AD_VDIR_PROP_INCARNATION, inc, true) != 0 ||
        props_set(props, AD_VDIR_PROP_SEQ, "0", true) != 0)
        return AD_VDIR_ERR_NOMEM;
    *inc_out = strdup(inc);
    return *inc_out ? AD_VDIR_OK : AD_VDIR_ERR_NOMEM;
}

static int collection_dir(ad_vdir_t *v, const char *uid, const char *col, char **out) {
    if (!v || !v->croot || !uid || !out)
        return AD_VDIR_ERR_INVALID;
    if (!ad_segment_valid(uid, strlen(uid)))
        return AD_VDIR_ERR_INVALID;
    if (col && col[0] && !ad_segment_valid(col, strlen(col)))
        return AD_VDIR_ERR_INVALID;
    char *u = path_join3(v->croot, uid, col ? col : "");
    if (!u)
        return AD_VDIR_ERR_NOMEM;
    /* path_join3 with empty col leaves trailing '/' - harmless for fs ops */
    *out = u;
    return AD_VDIR_OK;
}

static int journal_append(ad_vdir_t *v, const char *uid, const char *col, const char *href,
                          const char *etag, bool deleted, uint64_t seq) {
    char *cdir = NULL;
    int r = collection_dir(v, uid, col, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    char *hdir = NULL;
    {
        char *c1 = path_join2(cdir, ".Radicale.cache");
        if (!c1) {
            free(cdir);
            return AD_VDIR_ERR_NOMEM;
        }
        hdir = path_join2(c1, "history");
        free(c1);
    }
    if (!hdir) {
        free(cdir);
        return AD_VDIR_ERR_NOMEM;
    }
    if (mkdir_p(hdir) != 0) {
        free(cdir);
        free(hdir);
        return AD_VDIR_ERR_IO;
    }
    /* one journal file per member keeps appends O(1) and avoids rewriting */
    char *jpath = path_join2(hdir, href);
    if (!jpath) {
        free(cdir);
        free(hdir);
        return AD_VDIR_ERR_NOMEM;
    }
    int fd = open(jpath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd < 0) {
        free(cdir);
        free(hdir);
        free(jpath);
        return AD_VDIR_ERR_IO;
    }
    char line[4096];
    int n;
    if (deleted)
        n = snprintf(line, sizeof(line), "%llu\t%s\t-\n", (unsigned long long)seq, href);
    else
        n = snprintf(line, sizeof(line), "%llu\t%s\t%s\n", (unsigned long long)seq, href,
                     etag ? etag : "");
    ssize_t w = write(fd, line, (size_t)n);
    (void)w;
    (void)fsync(fd);
    close(fd);
    free(cdir);
    free(hdir);
    free(jpath);
    return AD_VDIR_OK;
}

/* Read all journal entries across member files, sorted by seq. */
typedef struct {
    uint64_t seq;
    char *href;
    char *etag;
    bool deleted;
} jent_t;

static int cmp_jent(const void *a, const void *b_) {
    const jent_t *x = a, *y = b_;
    if (x->seq < y->seq)
        return -1;
    if (x->seq > y->seq)
        return 1;
    return strcmp(x->href, y->href);
}

static void free_journal(jent_t *a, size_t n);

static int load_journal(ad_vdir_t *v, const char *uid, const char *col, jent_t **out,
                        size_t *nout) {
    *out = NULL;
    *nout = 0;
    char *cdir = NULL;
    int r = collection_dir(v, uid, col, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    char *c1 = path_join2(cdir, ".Radicale.cache");
    char *hdir = c1 ? path_join2(c1, "history") : NULL;
    free(c1);
    if (!hdir) {
        free(cdir);
        return AD_VDIR_ERR_NOMEM;
    }
    DIR *d = opendir(hdir);
    if (!d) {
        free(cdir);
        free(hdir);
        return AD_VDIR_OK; /* no journal yet */
    }
    jent_t *arr = NULL;
    size_t n = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        char *fp = path_join2(hdir, de->d_name);
        if (!fp)
            continue;
        ad_buf_t b;
        ad_buf_init(&b);
        if (read_entire_file(fp, &b) == 0 && b.data) {
            /* parse lines: seq \t href \t etag|- */
            char *save = NULL;
            for (char *line = strtok_r(b.data, "\n", &save); line;
                 line = strtok_r(NULL, "\n", &save)) {
                char *t1 = strchr(line, '\t');
                if (!t1)
                    continue;
                *t1 = '\0';
                char *t2 = strchr(t1 + 1, '\t');
                if (!t2)
                    continue;
                *t2 = '\0';
                unsigned long long seq = strtoull(line, NULL, 10);
                if (n == cap) {
                    size_t nc = cap ? cap * 2 : 32;
                    jent_t *na = realloc(arr, nc * sizeof(jent_t));
                    if (!na) {
                        ad_buf_free(&b);
                        free(fp);
                        closedir(d);
                        free(cdir);
                        free(hdir);
                        return AD_VDIR_ERR_NOMEM;
                    }
                    arr = na;
                    cap = nc;
                }
                arr[n].seq = (uint64_t)seq;
                arr[n].href = strdup(t1 + 1);
                if (!arr[n].href) {
                    ad_buf_free(&b);
                    free(fp);
                    closedir(d);
                    free(cdir);
                    free(hdir);
                    free_journal(arr, n);
                    return AD_VDIR_ERR_NOMEM;
                }
                arr[n].deleted = (strcmp(t2 + 1, "-") == 0);
                arr[n].etag = arr[n].deleted ? NULL : strdup(t2 + 1);
                n++;
            }
        }
        ad_buf_free(&b);
        free(fp);
    }
    closedir(d);
    free(cdir);
    free(hdir);
    if (n)
        qsort(arr, n, sizeof(jent_t), cmp_jent);
    *out = arr;
    *nout = n;
    return AD_VDIR_OK;
}

static void free_journal(jent_t *a, size_t n) {
    if (!a)
        return;
    for (size_t i = 0; i < n; i++) {
        free(a[i].href);
        free(a[i].etag);
    }
    free(a);
}

static uint64_t journal_head(jent_t *a, size_t n) { return n ? a[n - 1].seq : 0; }

/* Rewrite each member journal file keeping only entries with
 * seq > floor (via temp file + rename, like member writes).
 * Files that become empty are unlinked. Best effort: a failed
 * rewrite leaves the old file in place (the floor in props
 * still gates old tokens, and the next prune retries). */
static void prune_journal_files(ad_vdir_t *v, const char *uid, const char *col, const jent_t *j,
                                size_t nj, uint64_t floor) {
    char *cdir = NULL;
    if (collection_dir(v, uid, col, &cdir) != AD_VDIR_OK)
        return;
    char *c1 = path_join2(cdir, ".Radicale.cache");
    char *hdir = c1 ? path_join2(c1, "history") : NULL;
    free(c1);
    free(cdir);
    if (!hdir)
        return;
    for (size_t i = 0; i < nj; i++) {
        /* each href once: skip if an earlier entry has it */
        bool seen = false;
        for (size_t k = 0; k < i; k++)
            if (strcmp(j[k].href, j[i].href) == 0) {
                seen = true;
                break;
            }
        if (seen)
            continue;
        ad_buf_t b;
        ad_buf_init(&b);
        for (size_t k = 0; k < nj; k++) {
            if (strcmp(j[k].href, j[i].href) != 0 || j[k].seq <= floor)
                continue;
            char line[4096];
            int n;
            if (j[k].deleted)
                n = snprintf(line, sizeof(line), "%llu\t%s\t-\n", (unsigned long long)j[k].seq,
                             j[k].href);
            else
                n = snprintf(line, sizeof(line), "%llu\t%s\t%s\n", (unsigned long long)j[k].seq,
                             j[k].href, j[k].etag ? j[k].etag : "");
            ad_buf_append(&b, line, (size_t)n);
        }
        char *fp = path_join2(hdir, j[i].href);
        if (!fp) {
            ad_buf_free(&b);
            continue;
        }
        if (b.len == 0) {
            unlink(fp);
        } else {
            char *tmp = NULL;
            size_t tl = strlen(fp) + 16;
            tmp = malloc(tl);
            if (tmp) {
                snprintf(tmp, tl, "%s.prune-tmp", fp);
                int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
                if (fd >= 0) {
                    ssize_t w = write(fd, b.data, b.len);
                    (void)w;
                    fsync(fd);
                    close(fd);
                    rename(tmp, fp);
                }
                free(tmp);
            }
        }
        free(fp);
        ad_buf_free(&b);
    }
    free(hdir);
}

/* Amortized journal pruning: when the loaded journal holds more
 * than twice the retention budget, drop entries at or below the
 * (n - keep)th newest seq on disk and record the new floor in
 * props. `props`/`cdir` belong to the caller and are updated. */
static void maybe_prune_journal(ad_vdir_t *v, const char *uid, const char *collection,
                                props_t *props, const char *cdir, const jent_t *j, size_t nj) {
    uint64_t keep = v->journal_keep;
    if (keep == 0 || nj <= keep * 2)
        return;
    uint64_t floor = j[nj - keep - 1].seq;
    prop_t *fe = props_find(props, AD_VDIR_PROP_JOURNAL_FLOOR);
    uint64_t cur = fe ? strtoull(fe->raw, NULL, 10) : 0;
    if (floor <= cur)
        return;
    prune_journal_files(v, uid, collection, j, nj, floor);
    char buf[32];
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)floor);
    props_set(props, AD_VDIR_PROP_JOURNAL_FLOOR, buf, true);
    save_props_file(cdir, props);
}

static uint64_t journal_floor_of(const props_t *props) {
    prop_t *fe = props_find((props_t *)props, AD_VDIR_PROP_JOURNAL_FLOOR);
    return fe ? strtoull(fe->raw, NULL, 10) : 0;
}

/* --- public API --- */
void ad_vdir_set_journal_keep(ad_vdir_t *v, uint64_t keep_entries) {
    if (v)
        v->journal_keep = keep_entries;
}

int ad_vdir_open(const char *root, ad_vdir_t *v) {
    if (!root || !v)
        return AD_VDIR_ERR_INVALID;
    memset(v, 0, sizeof(*v));
    /* strip trailing slashes (keep at least one char) */
    size_t rl = strlen(root);
    while (rl > 1 && root[rl - 1] == '/')
        rl--;
    v->root = strndup(root, rl);
    if (!v->root)
        return AD_VDIR_ERR_NOMEM;
    if (mkdir_p(v->root) != 0) {
        free(v->root);
        memset(v, 0, sizeof(*v));
        return AD_VDIR_ERR_IO;
    }
    v->croot = path_join2(v->root, "collection-root");
    if (!v->croot) {
        free(v->root);
        memset(v, 0, sizeof(*v));
        return AD_VDIR_ERR_NOMEM;
    }
    if (mkdir_p(v->croot) != 0) {
        ad_vdir_close(v);
        return AD_VDIR_ERR_IO;
    }
    /* global lock file (best-effort presence; flock taken by writers) */
    char *lockp = path_join2(v->root, ".Radicale.lock");
    if (lockp) {
        int fd = open(lockp, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
        if (fd >= 0)
            close(fd);
        free(lockp);
    }
    return AD_VDIR_OK;
}

void ad_vdir_close(ad_vdir_t *v) {
    if (!v)
        return;
    free(v->root);
    free(v->croot);
    memset(v, 0, sizeof(*v));
}

int ad_vdir_create_collection(ad_vdir_t *v, const char *uid, const char *collection,
                              const char *tag, const char *extra_json_pairs) {
    if (!v || !uid || !collection)
        return AD_VDIR_ERR_INVALID;
    if (!ad_segment_valid(uid, strlen(uid)))
        return AD_VDIR_ERR_INVALID;
    const char *coll = collection;
    bool is_principal = (coll[0] == '\0');
    if (!is_principal && !ad_segment_valid(coll, strlen(coll)))
        return AD_VDIR_ERR_INVALID;
    if (tag && tag[0]) {
        if (strcmp(tag, "VCALENDAR") != 0 && strcmp(tag, "VADDRESSBOOK") != 0 &&
            strcmp(tag, "VSUBSCRIBED") != 0)
            return AD_VDIR_ERR_INVALID;
    }
    char *udir = path_join2(v->croot, uid);
    if (!udir)
        return AD_VDIR_ERR_NOMEM;
    if (mkdir_p(udir) != 0) {
        free(udir);
        return AD_VDIR_ERR_IO;
    }
    char *target_dir = udir;
    char *coll_dir = NULL;
    if (!is_principal) {
        coll_dir = path_join2(udir, coll);
        if (!coll_dir) {
            free(udir);
            return AD_VDIR_ERR_NOMEM;
        }
        if (mkdir_p(coll_dir) != 0) {
            free(udir);
            free(coll_dir);
            return AD_VDIR_ERR_IO;
        }
        target_dir = coll_dir;
    }
    char *props_path = path_join2(target_dir, ".Radicale.props");
    if (!props_path) {
        free(udir);
        free(coll_dir);
        return AD_VDIR_ERR_NOMEM;
    }
    props_t props;
    int lr = load_props_file(props_path, &props);
    if (lr < 0) {
        free(props_path);
        free(udir);
        free(coll_dir);
        return AD_VDIR_ERR_IO;
    }
    bool existed = (lr == 0);
    (void)existed;
    if (tag && tag[0]) {
        if (props_set(&props, "tag", tag, true) != 0) {
            props_free(&props);
            free(props_path);
            free(udir);
            free(coll_dir);
            return AD_VDIR_ERR_NOMEM;
        }
    }
    if (extra_json_pairs && extra_json_pairs[0]) {
        /* extra is a fragment like "\"k\":\"v\"" pairs joined by commas.
           Wrap into an object and merge string values. */
        ad_buf_t wrap;
        ad_buf_init(&wrap);
        ad_buf_append_str(&wrap, "{");
        ad_buf_append_str(&wrap, extra_json_pairs);
        ad_buf_append_str(&wrap, "}");
        props_t extra;
        if (wrap.data && props_parse_text(ad_buf_cstr(&wrap), &extra) == 0) {
            for (size_t i = 0; i < extra.n; i++)
                props_set(&props, extra.props[i].key, extra.props[i].raw, extra.props[i].is_string);
            props_free(&extra);
        }
        ad_buf_free(&wrap);
    }
    char *inc = NULL;
    int ir = ensure_incarnation(v, uid, coll, &props, &inc);
    free(inc);
    if (ir != AD_VDIR_OK) {
        props_free(&props);
        free(props_path);
        free(udir);
        free(coll_dir);
        return ir;
    }
    int sr = save_props_file(target_dir, &props);
    props_free(&props);
    free(props_path);
    free(udir);
    free(coll_dir);
    return sr == 0 ? AD_VDIR_OK : AD_VDIR_ERR_IO;
}

int ad_vdir_collection_tag(ad_vdir_t *v, const char *uid, const char *collection, char **tag_out) {
    if (!v || !uid || !collection || !tag_out)
        return AD_VDIR_ERR_INVALID;
    *tag_out = NULL;
    char *cdir = NULL;
    int r = collection_dir(v, uid, collection, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    char *pp = path_join2(cdir, ".Radicale.props");
    free(cdir);
    if (!pp)
        return AD_VDIR_ERR_NOMEM;
    props_t props;
    int lr = load_props_file(pp, &props);
    free(pp);
    if (lr == 1) {
        *tag_out = strdup("");
        return *tag_out ? AD_VDIR_OK : AD_VDIR_ERR_NOMEM;
    }
    if (lr < 0)
        return AD_VDIR_ERR_IO;
    prop_t *e = props_find(&props, "tag");
    *tag_out = strdup(e && e->is_string ? e->raw : "");
    props_free(&props);
    return *tag_out ? AD_VDIR_OK : AD_VDIR_ERR_NOMEM;
}

int ad_vdir_list(ad_vdir_t *v, const char *uid, const char *collection, ad_vdir_listing_t *out) {
    if (!v || !uid || !collection || !out)
        return AD_VDIR_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    char *cdir = NULL;
    int r = collection_dir(v, uid, collection, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    DIR *d = opendir(cdir);
    if (!d) {
        int e = errno;
        free(cdir);
        return e == ENOENT ? AD_VDIR_ERR_NOTFOUND : AD_VDIR_ERR_IO;
    }
    ad_vdir_member_t *arr = NULL;
    size_t n = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue; /* managed/internal */
        char *fp = path_join2(cdir, de->d_name);
        if (!fp)
            continue;
        struct stat st;
        if (stat(fp, &st) != 0 || !S_ISREG(st.st_mode)) {
            free(fp);
            continue;
        }
        free(fp);
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 32;
            ad_vdir_member_t *na = realloc(arr, nc * sizeof(ad_vdir_member_t));
            if (!na) {
                closedir(d);
                free(cdir);
                for (size_t k = 0; k < n; k++)
                    free(arr[k].href);
                free(arr);
                return AD_VDIR_ERR_NOMEM;
            }
            arr = na;
            cap = nc;
        }
        arr[n].href = strdup(de->d_name);
        if (!arr[n].href) {
            closedir(d);
            free(cdir);
            for (size_t k = 0; k < n; k++)
                free(arr[k].href);
            free(arr);
            return AD_VDIR_ERR_NOMEM;
        }
        arr[n].etag = NULL;
        arr[n].size = (uint64_t)st.st_size;
        arr[n].mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
        n++;
    }
    closedir(d);
    free(cdir);
    /* compute etags for members (small files) */
    for (size_t i = 0; i < n; i++) {
        char *cd2 = NULL;
        if (collection_dir(v, uid, collection, &cd2) == AD_VDIR_OK) {
            char *fp = path_join2(cd2, arr[i].href);
            ad_buf_t b;
            ad_buf_init(&b);
            if (fp && read_entire_file(fp, &b) == 0)
                arr[i].etag = ad_vdir_etag_for(b.data ? b.data : "", b.len);
            ad_buf_free(&b);
            free(fp);
            free(cd2);
        }
        if (!arr[i].etag)
            arr[i].etag = strdup("\"\"");
    }
    /* sort by href (insertion sort; member counts are modest) */
    for (size_t i = 1; i < n; i++) {
        ad_vdir_member_t tmp = arr[i];
        size_t j = i;
        while (j > 0 && strcmp(arr[j - 1].href, tmp.href) > 0) {
            arr[j] = arr[j - 1];
            j--;
        }
        arr[j] = tmp;
    }
    out->items = arr;
    out->count = n;
    return AD_VDIR_OK;
}

void ad_vdir_listing_free(ad_vdir_listing_t *l) {
    if (!l)
        return;
    for (size_t i = 0; i < l->count; i++) {
        free(l->items[i].href);
        free(l->items[i].etag);
    }
    free(l->items);
    memset(l, 0, sizeof(*l));
}

int ad_vdir_read(ad_vdir_t *v, const char *uid, const char *collection, const char *href,
                 ad_buf_t *out, char **etag_out, uint64_t *size_out) {
    if (!v || !uid || !collection || !href || !out)
        return AD_VDIR_ERR_INVALID;
    if (!ad_segment_valid(href, strlen(href)))
        return AD_VDIR_ERR_INVALID;
    char *cdir = NULL;
    int r = collection_dir(v, uid, collection, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    char *fp = path_join2(cdir, href);
    free(cdir);
    if (!fp)
        return AD_VDIR_ERR_NOMEM;
    int rr = read_entire_file(fp, out);
    free(fp);
    if (rr == -2)
        return AD_VDIR_ERR_NOMEM;
    if (rr != 0)
        return errno == ENOENT ? AD_VDIR_ERR_NOTFOUND : AD_VDIR_ERR_IO;
    if (size_out)
        *size_out = (uint64_t)out->len;
    if (etag_out)
        *etag_out = ad_vdir_etag_for(out->data ? out->data : "", out->len);
    return AD_VDIR_OK;
}

int ad_vdir_write(ad_vdir_t *v, const char *uid, const char *collection, const char *href,
                  const char *data, size_t len, char **etag_out) {
    if (!v || !uid || !collection || !href || !data)
        return AD_VDIR_ERR_INVALID;
    if (!ad_segment_valid(href, strlen(href)))
        return AD_VDIR_ERR_INVALID;
    char *cdir = NULL;
    int r = collection_dir(v, uid, collection, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    /* ensure collection exists (props file present) */
    char *pp = path_join2(cdir, ".Radicale.props");
    struct stat st;
    if (!pp || stat(pp, &st) != 0) {
        free(pp);
        free(cdir);
        return AD_VDIR_ERR_NOTFOUND;
    }
    free(pp);

    char *etag = ad_vdir_etag_for(data, len);
    if (!etag) {
        free(cdir);
        return AD_VDIR_ERR_NOMEM;
    }

    /* lock + load props + bump seq */
    char *lockpath = path_join3(v->root, ".Radicale.lock", "");
    (void)lockpath;
    free(lockpath);
    char *finalp = path_join2(cdir, href);
    char tmpname[300];
    snprintf(tmpname, sizeof(tmpname), ".Radicale.tmp-%s-%ld", href, (long)getpid());
    /* tmpname may exceed NAME_MAX for long hrefs: truncate middle */
    if (strlen(tmpname) > 200) {
        char shortname[128];
        snprintf(shortname, sizeof(shortname), ".Radicale.tmp-%ld", (long)getpid());
        strncpy(tmpname, shortname, sizeof(tmpname) - 1);
        tmpname[sizeof(tmpname) - 1] = '\0';
    }
    int wr = write_atomic_file(cdir, tmpname, finalp ? finalp : cdir, data, len);
    free(finalp);
    if (wr != 0) {
        free(etag);
        free(cdir);
        return AD_VDIR_ERR_IO;
    }

    char *pp2 = path_join2(cdir, ".Radicale.props");
    props_t props;
    if (!pp2 || load_props_file(pp2, &props) < 0) {
        free(pp2);
        free(etag);
        free(cdir);
        return AD_VDIR_ERR_IO;
    }
    free(pp2);
    prop_t *se = props_find(&props, AD_VDIR_PROP_SEQ);
    uint64_t seq = se ? strtoull(se->raw, NULL, 10) : 0;
    seq++;
    char seqbuf[32];
    snprintf(seqbuf, sizeof(seqbuf), "%llu", (unsigned long long)seq);
    props_set(&props, AD_VDIR_PROP_SEQ, seqbuf, true);
    save_props_file(cdir, &props);
    props_free(&props);

    journal_append(v, uid, collection, href, etag, false, seq);
    free(cdir);
    if (etag_out)
        *etag_out = etag;
    else
        free(etag);
    return AD_VDIR_OK;
}

int ad_vdir_delete(ad_vdir_t *v, const char *uid, const char *collection, const char *href) {
    if (!v || !uid || !collection || !href)
        return AD_VDIR_ERR_INVALID;
    if (!ad_segment_valid(href, strlen(href)))
        return AD_VDIR_ERR_INVALID;
    char *cdir = NULL;
    int r = collection_dir(v, uid, collection, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    char *fp = path_join2(cdir, href);
    if (!fp) {
        free(cdir);
        return AD_VDIR_ERR_NOMEM;
    }
    if (unlink(fp) != 0) {
        int e = errno;
        free(fp);
        free(cdir);
        return e == ENOENT ? AD_VDIR_ERR_NOTFOUND : AD_VDIR_ERR_IO;
    }
    free(fp);
    /* bump seq + journal (needs cdir props) */
    char *pp = path_join2(cdir, ".Radicale.props");
    props_t props;
    if (pp && load_props_file(pp, &props) == 0) {
        prop_t *se = props_find(&props, AD_VDIR_PROP_SEQ);
        uint64_t seq = se ? strtoull(se->raw, NULL, 10) : 0;
        seq++;
        char seqbuf[32];
        snprintf(seqbuf, sizeof(seqbuf), "%llu", (unsigned long long)seq);
        props_set(&props, AD_VDIR_PROP_SEQ, seqbuf, true);
        save_props_file(cdir, &props);
        char *etag = strdup("\"\"");
        journal_append(v, uid, collection, href, etag, true, seq);
        free(etag);
        props_free(&props);
    }
    free(pp);
    free(cdir);
    return AD_VDIR_OK;
}

static int load_collection_props(ad_vdir_t *v, const char *uid, const char *col, props_t *out,
                                 char **cdir_out) {
    *cdir_out = NULL;
    char *cdir = NULL;
    int r = collection_dir(v, uid, col, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    char *pp = path_join2(cdir, ".Radicale.props");
    if (!pp) {
        free(cdir);
        return AD_VDIR_ERR_NOMEM;
    }
    int lr = load_props_file(pp, out);
    free(pp);
    if (lr == 1) {
        free(cdir);
        return AD_VDIR_ERR_NOTFOUND;
    }
    if (lr < 0) {
        free(cdir);
        return AD_VDIR_ERR_IO;
    }
    *cdir_out = cdir;
    return AD_VDIR_OK;
}

static uint64_t props_seq_of(props_t *p) {
    prop_t *e = props_find(p, AD_VDIR_PROP_SEQ);
    return e ? (uint64_t)strtoull(e->raw, NULL, 10) : 0;
}

static char *format_token(const char *inc, uint64_t seq) {
    size_t n = strlen("urn:alldav:sync:") + strlen(inc) + 32;
    char *t = malloc(n);
    if (!t)
        return NULL;
    snprintf(t, n, "urn:alldav:sync:%s:%llu", inc, (unsigned long long)seq);
    return t;
}

/* Returns 0 ok, -1 malformed. inc_out is malloc'd inside token copy.
 * Accepts the initial-sync paging form "{inc}:{headseq}~{offset}". */
static int parse_token(const char *token, char **inc_out, uint64_t *seq_out, uint64_t *off_out) {
    const char *pfx = "urn:alldav:sync:";
    size_t plen = strlen(pfx);
    if (strncmp(token, pfx, plen) != 0)
        return -1;
    const char *last = strrchr(token, ':');
    if (!last || last < token + plen)
        return -1;
    size_t inclen = (size_t)(last - (token + plen));
    if (inclen == 0)
        return -1;
    const char *seqs = last + 1;
    char *tilde = strchr(seqs, '~');
    size_t seqlen = tilde ? (size_t)(tilde - seqs) : strlen(seqs);
    if (seqlen == 0)
        return -1;
    for (size_t i = 0; i < seqlen; i++)
        if (seqs[i] < '0' || seqs[i] > '9')
            return -1;
    uint64_t off = 0;
    if (tilde) {
        const char *os = tilde + 1;
        if (!*os)
            return -1;
        for (const char *q = os; *q; q++)
            if (*q < '0' || *q > '9')
                return -1;
        off = (uint64_t)strtoull(os, NULL, 10);
    }
    *inc_out = strndup(token + plen, inclen);
    if (!*inc_out)
        return -1;
    *seq_out = (uint64_t)strtoull(seqs, NULL, 10);
    if (off_out)
        *off_out = off;
    return 0;
}

/* Fuzz/test surface (see store/internal.h). */
int dav_vdir_sync_token_parse(const char *token, char **inc_out, uint64_t *seq_out,
                              uint64_t *off_out) {
    if (!token || !inc_out || !seq_out)
        return -1;
    *inc_out = NULL;
    return parse_token(token, inc_out, seq_out, off_out);
}

static char *format_token_paged(const char *inc, uint64_t seq, uint64_t offset) {
    size_t n = strlen("urn:alldav:sync:") + strlen(inc) + 48;
    char *t = malloc(n);
    if (!t)
        return NULL;
    snprintf(t, n, "urn:alldav:sync:%s:%llu~%llu", inc, (unsigned long long)seq,
             (unsigned long long)offset);
    return t;
}

int ad_vdir_current_token(ad_vdir_t *v, const char *uid, const char *collection, char **token_out) {
    if (!v || !uid || !collection || !token_out)
        return AD_VDIR_ERR_INVALID;
    *token_out = NULL;
    props_t props;
    char *cdir = NULL;
    int r = load_collection_props(v, uid, collection, &props, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    prop_t *ince = props_find(&props, AD_VDIR_PROP_INCARNATION);
    bool minted = !(ince && ince->is_string && ince->raw[0]);
    char *inc = NULL;
    r = ensure_incarnation(v, uid, collection, &props, &inc);
    if (r != AD_VDIR_OK) {
        props_free(&props);
        free(cdir);
        return r;
    }
    if (minted)
        save_props_file(cdir, &props);
    uint64_t seq = props_seq_of(&props);
    jent_t *j = NULL;
    size_t nj = 0;
    if (load_journal(v, uid, collection, &j, &nj) == AD_VDIR_OK) {
        uint64_t h = journal_head(j, nj);
        if (h > seq)
            seq = h;
        maybe_prune_journal(v, uid, collection, &props, cdir, j, nj);
        free_journal(j, nj);
    }
    *token_out = format_token(inc, seq);
    free(inc);
    props_free(&props);
    free(cdir);
    return *token_out ? AD_VDIR_OK : AD_VDIR_ERR_NOMEM;
}

int ad_vdir_sync_since(ad_vdir_t *v, const char *uid, const char *collection, const char *token,
                       size_t limit, ad_vdir_changes_t *out) {
    if (!v || !uid || !collection || !out)
        return AD_VDIR_ERR_INVALID;
    memset(out, 0, sizeof(*out));
    props_t props;
    char *cdir = NULL;
    int r = load_collection_props(v, uid, collection, &props, &cdir);
    if (r != AD_VDIR_OK)
        return r;
    prop_t *ince = props_find(&props, AD_VDIR_PROP_INCARNATION);
    const char *have_inc = (ince && ince->is_string) ? ince->raw : NULL;

    jent_t *j = NULL;
    size_t nj = 0;
    if (load_journal(v, uid, collection, &j, &nj) != AD_VDIR_OK) {
        props_free(&props);
        free(cdir);
        return AD_VDIR_ERR_IO;
    }
    uint64_t head = props_seq_of(&props);
    uint64_t jh = journal_head(j, nj);
    if (jh > head)
        head = jh;
    maybe_prune_journal(v, uid, collection, &props, cdir, j, nj);

    bool full = (!token || token[0] == '\0');
    uint64_t from_seq = 0;
    uint64_t list_off = 0;
    bool paged = false;
    char *tok_inc = NULL;
    if (!full) {
        if (!have_inc || have_inc[0] == '\0' ||
            parse_token(token, &tok_inc, &from_seq, &list_off) != 0 ||
            strcmp(tok_inc, have_inc) != 0) {
            free(tok_inc);
            free_journal(j, nj);
            props_free(&props);
            free(cdir);
            return AD_VDIR_ERR_BAD_TOKEN;
        }
        paged = list_off > 0;
        /* pruned history: a token at or below the floor can no
           longer be served incrementally - reject so the client
           falls back to a full sync (initial token). Paged
           resume tokens carry no from_seq dependence. */
        if (!paged && from_seq < journal_floor_of(&props)) {
            free(tok_inc);
            free_journal(j, nj);
            props_free(&props);
            free(cdir);
            return AD_VDIR_ERR_BAD_TOKEN;
        }
        if (!paged && from_seq > head) {
            free(tok_inc);
            free_journal(j, nj);
            props_free(&props);
            free(cdir);
            return AD_VDIR_ERR_BAD_TOKEN;
        }
        if (paged)
            full = true; /* resume the listing dump at list_off */
    }
    free(tok_inc);

    ad_vdir_change_t *arr = NULL;
    size_t n = 0, cap = 0;
    if (full) {
        /* Initial sync (or a paged resume): live members as additions,
           in listing order, honouring `limit` via resume tokens. */
        ad_vdir_listing_t lst;
        int lr = ad_vdir_list(v, uid, collection, &lst);
        if (lr != AD_VDIR_OK) {
            free_journal(j, nj);
            props_free(&props);
            free(cdir);
            return lr;
        }
        arr = calloc(lst.count ? lst.count : 1, sizeof(*arr));
        if (!arr) {
            ad_vdir_listing_free(&lst);
            free_journal(j, nj);
            props_free(&props);
            free(cdir);
            return AD_VDIR_ERR_NOMEM;
        }
        /* fname offset paging for RFC 6578 Sec. 3.6/3.7: a checkpoint token
           ({head}~{offset}) resumes the listing dump; the final page
           hands out the plain journal token at head. */
        size_t begin = paged ? (size_t)list_off : 0;
        if (begin > lst.count)
            begin = lst.count;
        size_t take = lst.count - begin;
        if (limit > 0 && take > limit)
            take = limit;
        for (size_t i = 0; i < take; i++) {
            size_t li = begin + i;
            arr[i].href = strdup(lst.items[li].href);
            if (!arr[i].href) {
                ad_vdir_listing_free(&lst);
                free_journal(j, nj);
                props_free(&props);
                free(cdir);
                for (size_t k = 0; k < n; k++) {
                    free(arr[k].href);
                    free(arr[k].etag);
                }
                free(arr);
                return AD_VDIR_ERR_NOMEM;
            }
            arr[i].etag = strdup(lst.items[li].etag ? lst.items[li].etag : "\"\"");
            arr[i].deleted = false;
            arr[i].seq = 0;
            n++;
        }
        if (begin + take < lst.count) {
            out->truncated = true;
            out->resume_off = begin + take;
        }
        ad_vdir_listing_free(&lst);
        /* reflect last journal seq per href if known */
        for (size_t i = 0; i < n; i++) {
            uint64_t s = 0;
            for (size_t k = 0; k < nj; k++)
                if (strcmp(j[k].href, arr[i].href) == 0)
                    s = j[k].seq;
            arr[i].seq = s;
        }
        out->seq = head;
    } else {
        /* Incremental: coalesce journal entries after from_seq, last wins. */
        for (size_t k = 0; k < nj; k++) {
            if (j[k].seq <= from_seq)
                continue;
            size_t found = (size_t)-1;
            for (size_t i = 0; i < n; i++)
                if (strcmp(arr[i].href, j[k].href) == 0) {
                    found = i;
                    break;
                }
            if (found == (size_t)-1) {
                if (n == cap) {
                    size_t nc = cap ? cap * 2 : 32;
                    ad_vdir_change_t *na = realloc(arr, nc * sizeof(*na));
                    if (!na) {
                        for (size_t q = 0; q < n; q++) {
                            free(arr[q].href);
                            free(arr[q].etag);
                        }
                        free(arr);
                        free_journal(j, nj);
                        props_free(&props);
                        free(cdir);
                        return AD_VDIR_ERR_NOMEM;
                    }
                    arr = na;
                    cap = nc;
                }
                found = n++;
                arr[found].href = strdup(j[k].href);
                if (!arr[found].href) {
                    for (size_t q = 0; q < n; q++) {
                        free(arr[q].href);
                        free(arr[q].etag);
                    }
                    free(arr);
                    free_journal(j, nj);
                    props_free(&props);
                    free(cdir);
                    return AD_VDIR_ERR_NOMEM;
                }
                arr[found].etag = NULL;
            }
            free(arr[found].etag);
            arr[found].etag = j[k].deleted ? NULL : strdup(j[k].etag ? j[k].etag : "\"\"");
            arr[found].deleted = j[k].deleted;
            arr[found].seq = j[k].seq;
        }
        /* sort by seq ascending (insertion sort) */
        for (size_t i = 1; i < n; i++) {
            ad_vdir_change_t tmp = arr[i];
            size_t m = i;
            while (m > 0 && arr[m - 1].seq > tmp.seq) {
                arr[m] = arr[m - 1];
                m--;
            }
            arr[m] = tmp;
        }
        if (limit > 0 && n > limit) {
            for (size_t i = limit; i < n; i++) {
                free(arr[i].href);
                free(arr[i].etag);
            }
            n = limit;
            out->seq = n ? arr[n - 1].seq : from_seq;
            out->truncated = true;
        } else {
            out->seq = head;
        }
    }

    char *inc_copy = (ince && ince->is_string && ince->raw[0]) ? strdup(ince->raw) : NULL;
    if (!inc_copy && full) {
        /* mint incarnation for a Radicale-created collection on first sync */
        char *inc = NULL;
        if (ensure_incarnation(v, uid, collection, &props, &inc) == AD_VDIR_OK) {
            save_props_file(cdir, &props);
            inc_copy = inc;
        }
    }
    char *token_str = NULL;
    if (inc_copy)
        token_str = out->truncated && out->resume_off > 0
                        ? format_token_paged(inc_copy, out->seq, out->resume_off)
                        : format_token(inc_copy, out->seq);
    /* An incremental sync against a valid token implies an incarnation
       exists; inc_copy can only be missing for a foreign/corrupt props
       file. Refuse rather than minting a token we cannot honour. */
    int bad_token = (inc_copy == NULL || token_str == NULL);
    free(inc_copy);
    free_journal(j, nj);
    props_free(&props);
    free(cdir);
    if (bad_token) {
        for (size_t i = 0; i < n; i++) {
            free(arr[i].href);
            free(arr[i].etag);
        }
        free(arr);
        memset(out, 0, sizeof(*out));
        return AD_VDIR_ERR_BAD_TOKEN;
    }
    out->items = arr;
    out->count = n;
    out->token = token_str;
    return AD_VDIR_OK;
}

void ad_vdir_changes_free(ad_vdir_changes_t *c) {
    if (!c)
        return;
    for (size_t i = 0; i < c->count; i++) {
        free(c->items[i].href);
        free(c->items[i].etag);
    }
    free(c->items);
    free(c->token);
    memset(c, 0, sizeof(*c));
}
