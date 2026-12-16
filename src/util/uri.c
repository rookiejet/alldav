#define _POSIX_C_SOURCE 200809L
#include "alldav/util.h"
#include <string.h>

bool ad_utf8_valid(const char *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        uint32_t cp;
        size_t extra;
        if (c < 0x80) {
            i++;
            continue;
        } else if ((c & 0xE0) == 0xC0) {
            cp = c & 0x1F;
            extra = 1;
            if (cp < 2)
                return false;
        } else if ((c & 0xF0) == 0xE0) {
            cp = c & 0x0F;
            extra = 2;
        } else if ((c & 0xF8) == 0xF0) {
            cp = c & 0x07;
            extra = 3;
        } else
            return false;
        if (i + extra >= len)
            return false;
        for (size_t k = 1; k <= extra; k++) {
            unsigned char cc = (unsigned char)s[i + k];
            if ((cc & 0xC0) != 0x80)
                return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if (extra == 2 && cp < 0x800)
            return false;
        if (extra == 3 && cp < 0x10000)
            return false;
        if (cp >= 0xD800 && cp <= 0xDFFF)
            return false;
        if (cp > 0x10FFFF)
            return false;
        i += extra + 1;
    }
    return true;
}

static int hexval2(int c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

int ad_uri_decode(const char *src, size_t len, char *dst, size_t dstcap, size_t *outlen) {
    if (dstcap == 0)
        return -2;
    size_t o = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c;
        if (src[i] == '%') {
            if (i + 2 >= len)
                return -1;
            int hi = hexval2((unsigned char)src[i + 1]);
            int lo = hexval2((unsigned char)src[i + 2]);
            if (hi < 0 || lo < 0)
                return -1;
            c = (unsigned char)((hi << 4) | lo);
            i += 2;
        } else {
            c = (unsigned char)src[i];
        }
        if (c == '\0' || c < 0x20 || c == 0x7F)
            return -1;
        if (o + 1 >= dstcap)
            return -2;
        dst[o++] = (char)c;
    }
    dst[o] = '\0';
    if (!ad_utf8_valid(dst, o))
        return -1;
    if (outlen)
        *outlen = o;
    return 0;
}

static bool seg_is(const char *p, size_t n, const char *lit) {
    size_t ln = strlen(lit);
    return n == ln && memcmp(p, lit, ln) == 0;
}

int ad_path_normalize(const char *in, char *out, size_t outcap, bool absolute) {
    if (!in || !out || outcap < 2)
        return -1;
    size_t len = strlen(in);
    if (len == 0)
        return -1;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c < 0x20 || c == 0x7F || c == '\\')
            return -1;
    }
    if (!ad_utf8_valid(in, len))
        return -1;
    if (absolute && in[0] != '/')
        return -1;
    if (!absolute && in[0] == '/')
        return -1;

    /* Component stack over a scratch copy of `in` is wasteful; do it with
     * indices into `in` first, then emit. Track (offset,len) pairs. */
    size_t offs[256];
    size_t lens[256];
    size_t nseg = 0;
    size_t i = 0;
    bool trailing_slash = len > 1 && in[len - 1] == '/';
    while (i < len) {
        while (i < len && in[i] == '/')
            i++;
        if (i >= len)
            break;
        size_t start = i;
        while (i < len && in[i] != '/')
            i++;
        size_t slen = i - start;
        if (seg_is(in + start, slen, ".")) {
            continue;
        } else if (seg_is(in + start, slen, "..")) {
            if (nseg > 0)
                nseg--;
            continue; /* clamp at root: never escapes */
        }
        if (nseg >= 256)
            return -2;
        offs[nseg] = start;
        lens[nseg] = slen;
        nseg++;
    }
    size_t o = 0;
    if (absolute) {
        /* outcap >= 2 (entry guard) so the leading slash always fits */
        out[o++] = '/';
    }
    for (size_t s = 0; s < nseg; s++) {
        if (s > 0) {
            if (o + 1 >= outcap)
                return -2;
            out[o++] = '/';
        }
        if (o + lens[s] >= outcap)
            return -2;
        memcpy(out + o, in + offs[s], lens[s]);
        o += lens[s];
    }
    if (!absolute && nseg == 0) {
        /* relative empty result: represent as "." (outcap >= 2) */
        out[o++] = '.';
    }
    if (trailing_slash && nseg > 0) {
        if (o + 1 >= outcap)
            return -2;
        out[o++] = '/';
    }
    /* every write above is guarded to keep o < outcap */
    out[o] = '\0';
    return 0;
}

bool ad_path_is_root(const char *path) {
    return path == NULL || path[0] == '\0' || (path[0] == '/' && path[1] == '\0');
}

bool ad_segment_valid(const char *seg, size_t len) {
    if (len == 0)
        return false;
    if (seg[0] == '.')
        return false; /* hides ".", "..", dotfiles, managed names */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)seg[i];
        if (c == '/' || c == '\\' || c < 0x20 || c == 0x7F)
            return false;
    }
    return ad_utf8_valid(seg, len);
}

const char *ad_path_basename(const char *path, size_t *len) {
    size_t n = strlen(path);
    while (n > 1 && path[n - 1] == '/')
        n--;
    size_t start = n;
    while (start > 0 && path[start - 1] != '/')
        start--;
    if (len)
        *len = n - start;
    return path + start;
}
