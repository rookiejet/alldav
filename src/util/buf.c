#define _POSIX_C_SOURCE 200809L
#include "alldav/util.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

char *ad_xstrdup(const char *s) { return s ? strdup(s) : NULL; }

char *ad_xstrndup(const char *s, size_t n) {
    if (!s)
        return NULL;
    char *r = malloc(n + 1);
    if (!r)
        return NULL;
    memcpy(r, s, n);
    r[n] = '\0';
    return r;
}

void ad_buf_init(ad_buf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void ad_buf_free(ad_buf_t *b) {
    free(b->data);
    ad_buf_init(b);
}

void ad_buf_clear(ad_buf_t *b) {
    b->len = 0;
    if (b->data)
        b->data[0] = '\0';
}

void ad_buf_detach(ad_buf_t *b, char **out, size_t *len) {
    *out = b->data;
    *len = b->len;
    ad_buf_init(b);
}

int ad_buf_reserve(ad_buf_t *b, size_t extra) {
    if (extra > SIZE_MAX - b->len - 1)
        return -1;
    size_t need = b->len + extra + 1; /* +1 for NUL */
    if (need <= b->cap)
        return 0;
    size_t ncap = b->cap ? b->cap : 64;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    char *np = realloc(b->data, ncap);
    if (!np)
        return -1;
    b->data = np;
    b->cap = ncap;
    return 0;
}

int ad_buf_append(ad_buf_t *b, const void *p, size_t n) {
    if (ad_buf_reserve(b, n) != 0)
        return -1;
    memcpy(b->data + b->len, p, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

int ad_buf_append_str(ad_buf_t *b, const char *s) { return ad_buf_append(b, s, strlen(s)); }

int ad_buf_append_char(ad_buf_t *b, char c) { return ad_buf_append(b, &c, 1); }

int ad_buf_append_printf(ad_buf_t *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) {
        va_end(ap2);
        return -1;
    }
    if (ad_buf_reserve(b, (size_t)need) != 0) {
        va_end(ap2);
        return -1;
    }
    vsnprintf(b->data + b->len, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)need;
    return 0;
}

const char *ad_buf_cstr(ad_buf_t *b) {
    if (ad_buf_reserve(b, 0) != 0)
        return NULL;
    b->data[b->len] = '\0';
    return b->data;
}

void ad_file_owner_capture(const char *path, ad_file_owner_t *out) {
    struct stat st;
    memset(out, 0, sizeof(*out));
    if (!path || !path[0])
        return;
    if (stat(path, &st) == 0) {
        out->uid = (unsigned int)st.st_uid;
        out->gid = (unsigned int)st.st_gid;
        out->have = true;
        return;
    }
    /* New file: adopt the parent directory's owner, so a
     * privileged first writer still leaves a daemon-readable
     * file in a daemon-owned store directory. */
    const char *slash = strrchr(path, '/');
    char *parent = NULL;
    if (!slash)
        parent = ad_xstrdup(".");
    else if (slash == path)
        parent = ad_xstrdup("/");
    else
        parent = ad_xstrndup(path, (size_t)(slash - path));
    if (parent && stat(parent, &st) == 0) {
        out->uid = (unsigned int)st.st_uid;
        out->gid = (unsigned int)st.st_gid;
        out->have = true;
    }
    free(parent);
}

void ad_file_owner_restore(const char *path, const ad_file_owner_t *keep) {
    if (!path || !keep || !keep->have)
        return;
    /* best-effort: glibc marks chown warn_unused_result, and a
     * failed restore (unprivileged writer, foreign gid) must
     * never fail the save that precedes it */
    if (chown(path, (uid_t)keep->uid, (gid_t)keep->gid) != 0) {
        /* writer already owns the file or may not chown: fine */
    }
}
