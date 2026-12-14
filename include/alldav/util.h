#ifndef ALLDAV_UTIL_H
#define ALLDAV_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Growable byte buffer. Not NUL-terminated unless ad_buf_cstr() is used. */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} ad_buf_t;

/* NULL-safe strdup/strndup (dav.c historically kept local copies). */
char *ad_xstrdup(const char *s);
char *ad_xstrndup(const char *s, size_t n);

void ad_buf_init(ad_buf_t *b);
void ad_buf_free(ad_buf_t *b);
int ad_buf_reserve(ad_buf_t *b, size_t extra);
int ad_buf_append(ad_buf_t *b, const void *p, size_t n);
int ad_buf_append_str(ad_buf_t *b, const char *s);
int ad_buf_append_char(ad_buf_t *b, char c);
int ad_buf_append_printf(ad_buf_t *b, const char *fmt, ...);
/* Ensure NUL termination; returns data (may be NULL if OOM). */
const char *ad_buf_cstr(ad_buf_t *b);

void ad_buf_clear(ad_buf_t *b);
void ad_buf_detach(ad_buf_t *b, char **out, size_t *len);

/* --- SHA-256 (public-domain style implementation, FIPS 180-4) --- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    unsigned char data[64];
    uint32_t datalen;
} ad_sha256_ctx_t;

void ad_sha256_init(ad_sha256_ctx_t *ctx);
void ad_sha256_update(ad_sha256_ctx_t *ctx, const unsigned char *data, size_t len);
void ad_sha256_final(ad_sha256_ctx_t *ctx, unsigned char hash[32]);
/* hex digest into out[65] */
void ad_sha256_hex(const void *data, size_t len, char out[65]);

/* --- URI / path handling --- */

/* Validate UTF-8 (rejects overlong encodings, surrogates, > U+10FFFF). */
bool ad_utf8_valid(const char *s, size_t len);

/*
 * Percent-decode src[0..len) into dst (NUL-terminated output).
 * Returns 0 on success, -1 on malformed escape or decoded NUL/control,
 * -2 if the decoded result does not fit (dstcap includes the NUL).
 * '+' is NOT special (path components, not query strings).
 */
int ad_uri_decode(const char *src, size_t len, char *dst, size_t dstcap, size_t *outlen);

/*
 * Normalise a decoded absolute or relative path in place:
 * collapses duplicate '/', resolves "." and ".." lexically (a ".." at
 * the root is dropped, never escapes), strips a trailing '/' unless
 * the path is exactly "/". Input must be NUL-terminated UTF-8.
 * Returns 0 ok, -1 invalid (empty, not starting with '/' when abs,
 * contains NUL/control or '\\'), -2 result too long.
 */
int ad_path_normalize(const char *in, char *out, size_t outcap, bool absolute);

/* True if path is exactly the root "/" or empty (both mean store root). */
bool ad_path_is_root(const char *path);

/*
 * Validate a single path segment (one collection/member name):
 * rejects "", ".", "..", '/', '\\', control chars, leading '.' (managed
 * dotfiles stay hidden), and UTF-8 errors.
 */
bool ad_segment_valid(const char *seg, size_t len);

/*
 * Extract the last segment of a normalised path. Returns pointer into path;
 * *len is the segment length. For "/" returns "" with len 0.
 */
const char *ad_path_basename(const char *path, size_t *len);

/* Hex helpers for etags/tokens. */
int ad_hex_encode(const unsigned char *in, size_t len, char *out, size_t outcap);
int ad_hex_decode(const char *in, size_t len, unsigned char *out, size_t outcap, size_t *outlen);

#endif /* ALLDAV_UTIL_H */
