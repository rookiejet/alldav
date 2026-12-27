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

/* Ownership preservation for atomic store rewrites (temp +
 * rename): capture the destination file's uid/gid before the
 * rename replaces it -- or, for a not-yet-created file, the
 * parent directory's -- then restore it on the new file. A
 * privileged writer (alldav-admin running as root) rewriting a
 * daemon-owned store would otherwise flip the file to root
 * ownership and lock the daemon out (this broke login-flow v2
 * grants and app-password auth in production); an unprivileged
 * writer already owns its files, so restore is a no-op there.
 * Both calls are best-effort and never fail the save. */
typedef struct {
    unsigned int uid;
    unsigned int gid;
    bool have;
} ad_file_owner_t;

void ad_file_owner_capture(const char *path, ad_file_owner_t *out);
void ad_file_owner_restore(const char *path, const ad_file_owner_t *keep);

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

/* --- JPEG/HEIF EXIF (capture date, GPS, orientation) --- */

/* Fields extracted from a JPEG APP1 or HEIF Exif item segment.
 * `original_epoch`
 * is DateTimeOriginal (EXIF 0x9003, falling back to IFD0 DateTime
 * 0x0132). A valid OffsetTimeOriginal (0x9011) is applied to a
 * well-formed DateTimeOriginal (UTC = wall clock - offset);
 * the IFD0 fallback carries no paired offset and is read as
 * wall clock. This deliberately diverges from stock, which
 * ignores the offset (see src/util/exif.c).
 * GPS coordinates are signed decimal degrees (S/W negative);
 * altitude is signed metres (ref 1 = below sea level).
 * has_altitude requires a nonzero rational ("0/1" reads as
 * absent). All fields are absent (zero / has_* false) on any
 * malformed input: the parser is total and never fabricates a
 * value. */
typedef struct {
    bool has_original;
    int64_t original_epoch;
    bool has_gps;
    double latitude;
    double longitude;
    bool has_altitude;
    double altitude;
    uint16_t orientation;
} ad_exif_t;

/*
 * Extract EXIF photo metadata from the head of a JPEG file (the
 * first APP1 segment suffices; callers typically pass the first
 * 64 KiB). Returns 0 when a structurally valid EXIF segment was
 * found (*out zeroed first; individual fields may still be absent),
 * -1 when there is no usable EXIF segment. No allocation.
 */
int ad_exif_parse_jpeg(const unsigned char *in, size_t len, ad_exif_t *out);

/*
 * Extract the same fields from the Exif metadata item of a
 * HEIF/AVIF (ISOBMFF) file: ftyp brand gate (HEIF/AVIF family),
 * then meta/iinf (item_type "Exif") + iloc (first same-file
 * extent) resolution to a TIFF stream parsed exactly as the
 * JPEG path parses it. Unlike stock -- whose PHP exif reader
 * returns false for HEIF containers, leaving HEIC files to the
 * filename/mtime fallback -- this deliberately extracts real
 * capture data from HEIF (docs/client-compat.md Sec. 11e).
 * Same total/bounds discipline as the JPEG reader: every read
 * is checked against the caller's buffer, malformed structure
 * yields -1 (fields absent), never a fabricated value. Extents
 * outside the caller's buffer read as absent. No allocation.
 */
int ad_exif_parse_heif(const unsigned char *in, size_t len, ad_exif_t *out);

/* Hex helpers for etags/tokens. */
int ad_hex_encode(const unsigned char *in, size_t len, char *out, size_t outcap);
int ad_hex_decode(const char *in, size_t len, unsigned char *out, size_t outcap, size_t *outlen);

#endif /* ALLDAV_UTIL_H */
