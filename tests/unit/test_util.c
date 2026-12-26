#define _POSIX_C_SOURCE 200809L
#include "alldav/util.h"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Always-on check: assert() vanishes under NDEBUG (RelWithDebInfo), and
   these tests call the API inside the predicate, so CHECK must evaluate. */
#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

/* Sanitizer detection for the allocator fault-injection guards
 * below: some toolchains (FreeBSD clang) never defined the
 * __SANITIZE_* macros under -fsanitize, and newer clang dropped
 * them in favour of __has_feature.  SFX_SANITIZED is set when
 * either sanitizer is active, by whichever spelling works. */
#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define SFX_SANITIZED 1
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SFX_SANITIZED 1
#endif
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
#include <fcntl.h>
#include <malloc.h>
#include <sys/resource.h>
#include <unistd.h>
/* Cap RLIMIT_AS at current VmSize + slack (arena trimmed first;
 * VmSize read with raw syscalls so the helper allocates nothing
 * after the trim). */
static void sfx_cap_as(size_t slack, struct rlimit *save) {
    malloc_trim(0);
    int sfd = open("/proc/self/status", O_RDONLY);
    CHECK(sfd >= 0);
    char sbuf[4096];
    ssize_t sn = read(sfd, sbuf, sizeof(sbuf) - 1);
    close(sfd);
    CHECK(sn > 0);
    sbuf[sn] = '\0';
    unsigned long vm = 0;
    const char *hit = strstr(sbuf, "VmSize:");
    CHECK(hit != NULL);
    CHECK(sscanf(hit, "VmSize: %lu kB", &vm) == 1);
    CHECK(vm > 0);
    CHECK(getrlimit(RLIMIT_AS, save) == 0);
    struct rlimit rl = *save;
    rl.rlim_cur = (rlim_t)(vm * 1024UL + slack);
    CHECK(setrlimit(RLIMIT_AS, &rl) == 0);
}

static void sfx_restore_as(struct rlimit *save) { CHECK(setrlimit(RLIMIT_AS, save) == 0); }
#endif

static void test_sha256(void) {
    char hex[65];
    ad_sha256_hex("", 0, hex);
    CHECK(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
    ad_sha256_hex("abc", 3, hex);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);
    /* pause() vector incl. padding-overflow path (56..63 bytes) */
    const char *m = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    ad_sha256_hex(m, strlen(m), hex);
    CHECK(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);
    printf("sha256 ok\n");
}

static void test_buf(void) {
    ad_buf_t b;
    ad_buf_init(&b);
    CHECK(ad_buf_append_str(&b, "hello") == 0);
    CHECK(ad_buf_append_printf(&b, " %d", 42) == 0);
    CHECK(b.len == 8 && memcmp(b.data, "hello 42", 8) == 0);
    CHECK(strcmp(ad_buf_cstr(&b), "hello 42") == 0);
    ad_buf_clear(&b);
    CHECK(b.len == 0);
    char *p = NULL;
    size_t n = 0;
    ad_buf_append_str(&b, "xy");
    ad_buf_detach(&b, &p, &n);
    CHECK(n == 2 && memcmp(p, "xy", 2) == 0);
    free(p);
    CHECK(b.data == NULL);
    printf("buf ok\n");
}

static void test_uri(void) {
    char out[256];
    size_t olen = 0;
    (void)olen;
    CHECK(ad_uri_decode("/a%20b/%C3%A9", 13, out, sizeof(out), &olen) == 0);
    CHECK(strcmp(out, "/a b/\xc3\xa9") == 0);
    CHECK(ad_uri_decode("/a%2fb", 6, out, sizeof(out), &olen) == 0); /* %2f decodes to '/' */
    CHECK(strcmp(out, "/a/b") == 0);
    CHECK(ad_uri_decode("/a%zz", 5, out, sizeof(out), &olen) != 0);
    CHECK(ad_uri_decode("/a%", 3, out, sizeof(out), &olen) != 0);
    CHECK(ad_uri_decode("/a%00b", 6, out, sizeof(out), &olen) != 0);
    CHECK(ad_uri_decode("/+%2B", 5, out, sizeof(out), &olen) == 0);
    CHECK(strcmp(out, "/++") == 0); /* '+' literal in paths */
    /* overlong UTF-8 via %c0%af must be rejected */
    CHECK(ad_uri_decode("/%c0%af", 7, out, sizeof(out), &olen) != 0);
    /* tiny buffer */
    CHECK(ad_uri_decode("/abcdef", 7, out, 4, &olen) == -2);
    printf("uri ok\n");
}

static void check_norm(const char *in, bool abs, int expect_rc, const char *expect) {
    char out[512];
    (void)expect_rc;
    int rc = ad_path_normalize(in, out, sizeof(out), abs);
    CHECK(rc == expect_rc);
    if (rc == 0 && expect)
        CHECK(strcmp(out, expect) == 0);
}

static void test_path(void) {
    check_norm("/", true, 0, "/");
    check_norm("/a//b///c", true, 0, "/a/b/c");
    check_norm("/a/./b", true, 0, "/a/b");
    check_norm("/a/b/../c", true, 0, "/a/c");
    check_norm("/../etc/passwd", true, 0, "/etc/passwd"); /* clamped at root */
    check_norm("/a/../../b", true, 0, "/b");
    check_norm("/a/b/", true, 0, "/a/b/");
    check_norm("/a\\b", true, -1, NULL);
    check_norm("relative", true, -1, NULL);
    check_norm("a/b", false, 0, "a/b");
    check_norm("a/./b/../c", false, 0, "a/c");
    check_norm("", true, -1, NULL);
    /* 256-segment stack cap */
    char big[4096];
    big[0] = '\0';
    for (int i = 0; i < 300; i++)
        strcat(big, "/x");
    char out2[512];
    CHECK(ad_path_normalize(big, out2, sizeof(out2), true) == -2);
    printf("path ok\n");
}

static void test_utf8_edges(void) {
    /* 2-byte sequence: valid U+00E9, overlong lead, truncated, bad continuation */
    CHECK(ad_utf8_valid("\xc3\xa9", 2));
    CHECK(!ad_utf8_valid("\xc0\xaf", 2));
    CHECK(!ad_utf8_valid("\xc1\xbf", 2));
    CHECK(!ad_utf8_valid("\xc3", 1));
    CHECK(!ad_utf8_valid("\xc3\x28", 2));
    /* 3-byte: valid U+20AC, overlong (U+07FF in 3 bytes), surrogate, truncated */
    CHECK(ad_utf8_valid("\xe2\x82\xac", 3));
    CHECK(!ad_utf8_valid("\xe0\x9f\xbf", 3));
    CHECK(!ad_utf8_valid("\xed\xa0\x80", 3));
    CHECK(!ad_utf8_valid("\xe2\x82", 2));
    /* 4-byte: valid U+1F600, overlong, beyond U+10FFFF, bad lead bytes */
    CHECK(ad_utf8_valid("\xf0\x9f\x98\x80", 4));
    CHECK(!ad_utf8_valid("\xf0\x8f\xbf\xbf", 4));
    CHECK(!ad_utf8_valid("\xf4\x90\x80\x80", 4));
    CHECK(!ad_utf8_valid("\xf5\x80\x80\x80", 4));
    CHECK(!ad_utf8_valid("\x80", 1));
    CHECK(!ad_utf8_valid("\xfe", 1));
    CHECK(ad_utf8_valid("", 0));
    CHECK(ad_utf8_valid("plain ascii", 11));
    /* embedded NUL and control bytes are still valid UTF-8 codepoints here */
    CHECK(ad_utf8_valid("a\0b", 3));
    printf("utf8 edges ok\n");
}

static void test_uri_edges(void) {
    char out[64];
    size_t olen = 0;
    /* dstcap 0 -> -2; empty src -> empty out */
    CHECK(ad_uri_decode("", 0, out, 0, &olen) == -2);
    CHECK(ad_uri_decode("", 0, out, sizeof(out), &olen) == 0 && olen == 0 && out[0] == '\0');
    /* outlen may be NULL */
    CHECK(ad_uri_decode("/plain", 6, out, sizeof(out), NULL) == 0);
    /* control characters via escape and literal are rejected */
    CHECK(ad_uri_decode("/%1f", 4, out, sizeof(out), &olen) == -1);
    CHECK(ad_uri_decode("/a\x7f b", 6, out, sizeof(out), &olen) == -1);
    /* incomplete escape at end and bad hex in second digit */
    CHECK(ad_uri_decode("/a%2", 4, out, sizeof(out), &olen) == -1);
    CHECK(ad_uri_decode("/a%2g", 5, out, sizeof(out), &olen) == -1);
    /* exact-fit buffer succeeds, one byte short fails with -2 */
    CHECK(ad_uri_decode("/abcd", 5, out, 6, &olen) == 0 && olen == 5);
    CHECK(ad_uri_decode("/abcd", 5, out, 5, &olen) == -2);
    /* decoded bytes must be valid UTF-8 (lone continuation byte) */
    CHECK(ad_uri_decode("/%80", 4, out, sizeof(out), &olen) == -1);
    printf("uri edges ok\n");
}

static void test_path_edges(void) {
    char out[64];
    /* NULL / undersized destination */
    CHECK(ad_path_normalize(NULL, out, sizeof(out), true) == -1);
    CHECK(ad_path_normalize("/a", NULL, sizeof(out), true) == -1);
    CHECK(ad_path_normalize("/a", out, 1, true) == -1);
    /* control byte and invalid UTF-8 rejected */
    CHECK(ad_path_normalize("/a\x01"
                            "b",
                            out, sizeof(out), true) == -1);
    CHECK(ad_path_normalize("/\xc0\xaf", out, sizeof(out), true) == -1);
    /* relative path must not start with '/' */
    check_norm("/a/b", false, -1, NULL);
    /* tiny output buffers hit each -2 site: leading '/', separator+'/segment, trailing '/' */
    char tiny[4];
    CHECK(ad_path_normalize("/abcdef", tiny, sizeof(tiny), true) == -2);
    CHECK(ad_path_normalize("/ab/cdef", tiny, sizeof(tiny), true) == -2);
    char tiny2[8];
    /* "/abcde/" is 7 chars + NUL = 8: fits exactly, so use a shorter buffer */
    CHECK(ad_path_normalize("/abcde/", tiny2, 7, true) == -2);
    /* relative empty result is "."; relative ".." clamps to "." */
    check_norm(".", false, 0, ".");
    check_norm("..", false, 0, ".");
    check_norm("a/..", false, 0, ".");
    check_norm("./a", false, 0, "a");
    /* mixed separators and trailing slash handling */
    check_norm("//a///b//", true, 0, "/a/b/");
    check_norm("/a/b/.", true, 0, "/a/b");
    /* segment validation: separator, backslash, control, DEL, bad UTF-8 */
    CHECK(!ad_segment_valid("a/b", 3));
    CHECK(!ad_segment_valid("a\\b", 3));
    CHECK(!ad_segment_valid("a\x01"
                            "b",
                            3));
    CHECK(!ad_segment_valid("a\x7f"
                            "b",
                            3));
    CHECK(!ad_segment_valid("\xc3", 1));
    CHECK(ad_segment_valid("\xc3\xa9", 2));
    /* basename of root and of a path ending in slashes */
    size_t ln = 99;
    const char *bn = ad_path_basename("/", &ln);
    CHECK(ln == 0);
    bn = ad_path_basename("/a/b/c///", &ln);
    CHECK(ln == 1 && bn[0] == 'c');
    /* basename with NULL len out-param */
    (void)ad_path_basename("/a/b", NULL);
    CHECK(ad_path_is_root(NULL));
    printf("path edges ok\n");
}

/* Seeded path-normalization property (docs/property-testing.md
 * C-level candidates): for every generated path, normalize is
 * idempotent (normalize(normalize(p)) == normalize(p)) and never
 * escapes the root (no ".." segment survives, no "//"). The
 * generator draws segments from {".", "..", names, ""} (empty
 * segments produce "//" runs) at depths 1..6, absolute and
 * relative, with a trailing-slash coin flip. Fixed-seed LCG:
 * deterministic across runs and platforms. Rejected inputs must
 * fail with a defined code (-1 invalid, -2 space/stack), never
 * crash or emit partial garbage. */
static uint32_t prop_rng_state;
static unsigned prop_rng(unsigned mod) {
    prop_rng_state = prop_rng_state * 1664525u + 1013904223u;
    return (prop_rng_state >> 16) % mod;
}

static void test_path_property(void) {
    static const char *const segs[] = {".", "..", "a", "bb", "ccc", "x-y_z", ""};
    const unsigned nseg_choices = sizeof(segs) / sizeof(segs[0]);
    prop_rng_state = 0x20261225u;
    char in[256], once[512], twice[512];
    for (int iter = 0; iter < 200000; iter++) {
        bool absolute = prop_rng(2) != 0;
        unsigned depth = 1 + prop_rng(6);
        size_t o = 0;
        if (absolute)
            in[o++] = '/';
        for (unsigned d = 0; d < depth; d++) {
            if (d > 0)
                in[o++] = '/';
            const char *s = segs[prop_rng(nseg_choices)];
            size_t sl = strlen(s);
            memcpy(in + o, s, sl);
            o += sl;
        }
        if (prop_rng(3) == 0 && o + 1 < sizeof(in))
            in[o++] = '/';
        in[o] = '\0';
        int rc = ad_path_normalize(in, once, sizeof(once), absolute);
        if (rc != 0) {
            CHECK(rc == -1 || rc == -2);
            continue;
        }
        /* Idempotence. */
        int rc2 = ad_path_normalize(once, twice, sizeof(twice), absolute);
        CHECK(rc2 == 0);
        if (strcmp(once, twice) != 0) {
            fprintf(stderr, "not idempotent: in=%s once=%s twice=%s\n", in, once, twice);
            CHECK(0);
        }
        /* Never escapes: no ".." segment, no "//" run survives. */
        CHECK(strstr(once, "//") == NULL);
        const char *p = once;
        while (*p) {
            const char *slash = strchr(p, '/');
            size_t n = slash ? (size_t)(slash - p) : strlen(p);
            CHECK(!(n == 2 && p[0] == '.' && p[1] == '.'));
            if (!slash)
                break;
            p = slash + 1;
        }
        /* Absoluteness is preserved. */
        CHECK(absolute ? (once[0] == '/') : (once[0] != '/'));
    }
    printf("path property ok\n");
}

static void test_hex(void) {
    const unsigned char bytes[4] = {0x00, 0x1a, 0xFF, 0x7f};
    char enc[16];
    CHECK(ad_hex_encode(bytes, 4, enc, sizeof(enc)) == 0);
    CHECK(strcmp(enc, "001aff7f") == 0);
    CHECK(ad_hex_encode(bytes, 4, enc, 8) == -1); /* needs 9 incl NUL */
    CHECK(ad_hex_encode(bytes, 0, enc, 1) == 0 && enc[0] == '\0');
    unsigned char dec[8];
    size_t dlen = 0;
    CHECK(ad_hex_decode("001AFF7f", 8, dec, sizeof(dec), &dlen) == 0);
    CHECK(dlen == 4 && memcmp(dec, bytes, 4) == 0);
    CHECK(ad_hex_decode("00", 2, dec, sizeof(dec), NULL) == 0);
    CHECK(ad_hex_decode("", 0, dec, sizeof(dec), &dlen) == 0 && dlen == 0);
    CHECK(ad_hex_decode("0", 1, dec, sizeof(dec), &dlen) == -1);  /* odd length */
    CHECK(ad_hex_decode("0g", 2, dec, sizeof(dec), &dlen) == -1); /* bad digit */
    CHECK(ad_hex_decode("00ff", 4, dec, 1, &dlen) == -2);         /* short out */
    /* streaming SHA-256 matches one-shot over awkward chunk splits */
    ad_sha256_ctx_t ctx;
    ad_sha256_init(&ctx);
    ad_sha256_update(&ctx, (const unsigned char *)"a", 1);
    ad_sha256_update(&ctx, (const unsigned char *)"bc", 2);
    unsigned char hash[32];
    ad_sha256_final(&ctx, hash);
    char hex[65];
    ad_sha256_hex("abc", 3, hex);
    char hex2[65];
    for (int i = 0; i < 32; i++)
        sprintf(hex2 + i * 2, "%02x", hash[i]);
    CHECK(strcmp(hex, hex2) == 0);
    printf("hex ok\n");
}

static void test_buf_edges(void) {
    ad_buf_t b;
    ad_buf_init(&b);
    /* reserve overflow is rejected without touching the buffer */
    CHECK(ad_buf_reserve(&b, SIZE_MAX) == -1);
    CHECK(b.data == NULL && b.len == 0);
    /* cstr on a fresh buffer gives an empty string */
    CHECK(strcmp(ad_buf_cstr(&b), "") == 0);
    /* append with explicit length keeps embedded NUL bytes */
    CHECK(ad_buf_append(&b, "a\0b", 3) == 0);
    CHECK(b.len == 3 && memcmp(b.data, "a\0b", 3) == 0);
    CHECK(ad_buf_append_char(&b, 'c') == 0);
    CHECK(b.len == 4 && b.data[3] == 'c');
    /* printf with no conversion and negative values */
    ad_buf_clear(&b);
    CHECK(ad_buf_append_printf(&b, "plain") == 0);
    CHECK(strcmp(ad_buf_cstr(&b), "plain") == 0);
    CHECK(ad_buf_append_printf(&b, "/%d", -7) == 0);
    CHECK(strcmp(ad_buf_cstr(&b), "plain/-7") == 0);
    /* large append forces several doublings past the initial 64 */
    ad_buf_clear(&b);
    char big[5000];
    memset(big, 'x', sizeof(big));
    CHECK(ad_buf_append(&b, big, sizeof(big)) == 0);
    CHECK(b.len == sizeof(big));
    /* xstrdup / xstrndup NULL handling */
    CHECK(ad_xstrdup(NULL) == NULL);
    CHECK(ad_xstrndup(NULL, 3) == NULL);
    char *nd = ad_xstrndup("abcdef", 3);
    CHECK(nd && strcmp(nd, "abc") == 0);
    free(nd);
    ad_buf_free(&b);
    printf("buf edges ok\n");
}

static void test_segments(void) {
    CHECK(ad_segment_valid("file.txt", 8));
    CHECK(ad_segment_valid("my cal", 6));
    CHECK(!ad_segment_valid("", 0));
    CHECK(!ad_segment_valid(".", 1));
    CHECK(!ad_segment_valid("..", 2));
    CHECK(!ad_segment_valid(".hidden", 7));
    CHECK(ad_path_is_root("/"));
    CHECK(ad_path_is_root(""));
    CHECK(!ad_path_is_root("/a"));
    size_t ln = 0;
    const char *bn = ad_path_basename("/a/b/c.ics", &ln);
    CHECK(ln == 5 && memcmp(bn, "c.ics", 5) == 0);
    const char *b = ad_path_basename("/a/b/", &ln);
    CHECK(ln == 1 && b[0] == 'b');
    printf("segments ok\n");
}

static void test_buf_faults(void) {
    ad_buf_t b;
    ad_buf_init(&b);
    /* reserve growth overflow: doubling crosses SIZE_MAX/2 and the
       clamp-to-need break fires; the huge realloc then fails.
       (Sanitizer allocators abort on the absurd allocation size
       instead of returning NULL, so this one check is non-sanitizer
       only; see the SFX_SANITIZED detection block at the top
       of this file.) */
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    CHECK(ad_buf_reserve(&b, SIZE_MAX / 2 + 100) == -1);
    CHECK(b.data == NULL && b.len == 0);
#endif
    /* vsnprintf size-probe failure on a bare conversion.  glibc
       returns -1 for a lone "%"; FreeBSD's vsnprintf returns 0
       (no output, no error), so this only holds on glibc. */
#if defined(__GLIBC__)
    CHECK(ad_buf_append_printf(&b, "%") == -1);
    CHECK(b.data == NULL && b.len == 0);
#endif
    /* buffer still usable afterwards */
    CHECK(ad_buf_append_str(&b, "ok") == 0);
    CHECK(strcmp(ad_buf_cstr(&b), "ok") == 0);
    ad_buf_free(&b);

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    {
        struct rlimit save_as;
        /* append_printf reserve failure: the formatted size needs a
           128 MiB reservation the capped allocator cannot give */
        ad_buf_init(&b);
        sfx_cap_as(0, &save_as);
        mallopt(M_MMAP_THRESHOLD, 4096);
        CHECK(ad_buf_append_printf(&b, "%100000000s", "") == -1);
        sfx_restore_as(&save_as);
        CHECK(b.data == NULL && b.len == 0);
        /* xstrndup allocation failure */
        sfx_cap_as(0, &save_as);
        mallopt(M_MMAP_THRESHOLD, 4096);
        CHECK(ad_xstrndup("abcdef", 64 * 1024 * 1024) == NULL);
        sfx_restore_as(&save_as);
        /* ad_buf_cstr reserve failure: poke len so the reserve must
           grow to 128 MiB; the allocation fails under cap and the
           original block is left intact */
        b.data = malloc(64);
        CHECK(b.data != NULL);
        b.len = 64 * 1024 * 1024;
        b.cap = 64;
        sfx_cap_as(0, &save_as);
        mallopt(M_MMAP_THRESHOLD, 4096);
        CHECK(ad_buf_cstr(&b) == NULL);
        sfx_restore_as(&save_as);
        ad_buf_free(&b);
    }
#endif
    printf("buf faults ok\n");
}

static void test_path_limits(void) {
    char out[64];
    /* 257+ segments overflow the component stack */
    {
        static char many[1024];
        static char bigout[8192];
        many[0] = '\0';
        for (int i = 0; i < 300; i++)
            strcat(many, "/a");
        CHECK(ad_path_normalize(many, bigout, sizeof(bigout), true) == -2);
    }
    /* separator write overflow: "/aa/bb" into a 4-byte output */
    CHECK(ad_path_normalize("/aa/bb", out, 4, true) == -2);
    /* segment copy overflow: "/abcd" into a 3-byte output */
    CHECK(ad_path_normalize("/abcd", out, 3, true) == -2);
    printf("path limits ok\n");
}

/* ---------------- EXIF parser fixtures ----------------
 * Hand-built minimal JPEGs: SOI + APP1("Exif\0\0" + TIFF) + EOI.
 * Layout (TIFF stream offsets):
 *   0   header (8): byte order, magic 42, IFD0 offset (=8)
 *   8   IFD0: count, entries, next-IFD 0
 *   ..  sub-IFDs (Exif, GPS) and out-of-line value data
 * Entries are emitted in a fixed order; value data is appended
 * after each IFD block. The builder is endianness-parameterised
 * so the same logical fixture serves both byte orders. */

typedef struct {
    unsigned char buf[1024];
    size_t len;
    bool le;
} exif_fix_t;

static void fx_u16(exif_fix_t *f, uint16_t v) {
    if (f->le) {
        f->buf[f->len++] = (unsigned char)(v & 0xffu);
        f->buf[f->len++] = (unsigned char)(v >> 8);
    } else {
        f->buf[f->len++] = (unsigned char)(v >> 8);
        f->buf[f->len++] = (unsigned char)(v & 0xffu);
    }
}

static void fx_u32(exif_fix_t *f, uint32_t v) {
    if (f->le) {
        for (int i = 0; i < 4; i++)
            f->buf[f->len++] = (unsigned char)(v >> (8 * i));
    } else {
        for (int i = 3; i >= 0; i--)
            f->buf[f->len++] = (unsigned char)(v >> (8 * i));
    }
}

static void fx_bytes(exif_fix_t *f, const void *p, size_t n) {
    memcpy(f->buf + f->len, p, n);
    f->len += n;
}

static void fx_put16(exif_fix_t *f, size_t off, uint16_t v) {
    unsigned char save_hi = 0, save_lo;
    (void)save_hi;
    if (f->le) {
        f->buf[off] = (unsigned char)(v & 0xffu);
        f->buf[off + 1] = (unsigned char)(v >> 8);
    } else {
        f->buf[off] = (unsigned char)(v >> 8);
        f->buf[off + 1] = (unsigned char)(v & 0xffu);
    }
    (void)save_lo;
}

static void fx_put32(exif_fix_t *f, size_t off, uint32_t v) {
    if (f->le) {
        for (int i = 0; i < 4; i++)
            f->buf[off + (size_t)i] = (unsigned char)(v >> (8 * i));
    } else {
        for (int i = 0; i < 4; i++)
            f->buf[off + (size_t)i] = (unsigned char)(v >> (24 - 8 * i));
    }
}

/* ASCII value (with NUL) placed at absolute TIFF offset. */
static void fx_ascii(exif_fix_t *f, size_t off, const char *s) {
    size_t n = strlen(s) + 1;
    memcpy(f->buf + off, s, n);
}

/* Write a 12-byte IFD entry at absolute offset. */
static void fx_entry(exif_fix_t *f, size_t off, uint16_t tag, uint16_t type, uint32_t count,
                     uint32_t value_or_offset) {
    fx_put16(f, off, tag);
    fx_put16(f, off + 2, type);
    fx_put32(f, off + 4, count);
    fx_put32(f, off + 8, value_or_offset);
}

/* JPEG wrapper: SOI + APP1 + EOI around the TIFF stream in f. */
static size_t fx_wrap_jpeg(const exif_fix_t *f, unsigned char *out, size_t cap) {
    size_t seglen = 2 + 6 + f->len; /* length field incl. itself + "Exif\0\0" */
    out[0] = 0xff;
    out[1] = 0xd8;
    out[2] = 0xff;
    out[3] = 0xe1;
    out[4] = (unsigned char)(seglen >> 8);
    out[5] = (unsigned char)(seglen & 0xffu);
    memcpy(out + 6, "Exif\0\0", 6);
    memcpy(out + 12, f->buf, f->len);
    size_t o = 12 + f->len;
    out[o++] = 0xff;
    out[o++] = 0xd9;
    (void)cap;
    return o;
}

/* TIFF header at offset 0; IFD0 at 8. Returns data-area offset
 * reserving ifd_entries entries at IFD0 (2 + 12*n + 4 bytes). */
static size_t fx_begin(exif_fix_t *f, bool le, uint16_t ifd0_entries) {
    memset(f, 0, sizeof(*f));
    f->le = le;
    if (le) {
        fx_bytes(f, "II*\0", 4);
    } else {
        fx_bytes(f, "MM\0*", 4);
    }
    fx_u32(f, 8); /* IFD0 offset */
    fx_u16(f, ifd0_entries);
    size_t data = 8 + 2 + (size_t)ifd0_entries * 12 + 4;
    f->len = data;
    /* next-IFD offset field stays zeroed */
    return data;
}

/* Append an ASCII value to the data area; returns its offset. */
static size_t fx_add_ascii(exif_fix_t *f, const char *s) {
    size_t off = f->len;
    fx_ascii(f, off, s);
    f->len = off + strlen(s) + 1;
    return off;
}

/* Standard fixture: IFD0 {Orientation=6, DateTime=fallback,
 * ExifIFD->, GPSIFD->}, ExifIFD {DateTimeOriginal, Offset},
 * GPSIFD {lat ref/rationals, lon ref/rationals, alt ref/
 * altitude}. The altitude rational is 425/10 (42.5 m) at
 * vdata+112 with ref 0 (above sea level) unless a mutation
 * changes it; alt=height lets a test flip the distance bytes. */
static size_t build_exif_fixture(bool le, const char *dto, const char *offset, const char *ifd0dt,
                                 unsigned char orientation, bool gps_south_west, unsigned char *out,
                                 size_t cap) {
    exif_fix_t f;
    /* IFD0: 4 entries; ExifIFD: 2; GPSIFD: 6 */
    size_t data = fx_begin(&f, le, 4);
    size_t exif_ifd = data;
    (void)exif_ifd;
    /* reserve space so value offsets can be fixed in one pass:
       ExifIFD block (2 + 2*12 + 4 = 30), then GPSIFD block
       (2 + 6*12 + 4 = 78), then data. */
    size_t gps_ifd = data + 30;
    size_t vdata = gps_ifd + 78;
    f.len = vdata;
    /* IFD0 entries at 10, 22, 34, 46 */
    fx_entry(&f, 10, 0x0112, 3, 1, orientation); /* SHORT inline (low bytes) */
    if (le) {
        f.buf[18] = orientation;
        f.buf[19] = 0;
    } else {
        f.buf[18] = 0;
        f.buf[19] = orientation;
    }
    fx_entry(&f, 22, 0x0132, 2, 20, (uint32_t)(vdata + 32));
    fx_add_ascii(&f, ifd0dt); /* lands exactly at vdata+32 after DTO/OFF below? No:
                                 appended after the reserved vdata point, which is
                                 dto(20)+offset(8)=28 bytes in; see below */
    /* We appended at f.len (== vdata), which clobbers the plan; instead
     * place strings explicitly and re-fix lengths. */
    fx_ascii(&f, vdata, dto);         /* 20 bytes incl NUL */
    fx_ascii(&f, vdata + 20, offset); /* 8 bytes incl NUL */
    fx_ascii(&f, vdata + 32, ifd0dt); /* 20 bytes incl NUL (pad) */
    fx_entry(&f, 22, 0x0132, 2, 20, (uint32_t)(vdata + 32));
    fx_entry(&f, 34, 0x8769, 4, 1, (uint32_t)(data));  /* ExifIFD ptr */
    fx_entry(&f, 46, 0x8825, 4, 1, (uint32_t)gps_ifd); /* GPSIFD ptr */
    /* ExifIFD at `data`: 2 entries */
    fx_put16(&f, data, 2);
    fx_entry(&f, data + 2, 0x9003, 2, 20, (uint32_t)vdata);
    fx_entry(&f, data + 14, 0x9011, 2, 8, (uint32_t)(vdata + 20));
    /* GPSIFD at gps_ifd: 6 entries; rationals at vdata+64 */
    fx_put16(&f, gps_ifd, 6);
    size_t lat_rat = vdata + 64;
    size_t lon_rat = vdata + 64 + 24;
    size_t alt_rat = vdata + 64 + 48;
    fx_entry(&f, gps_ifd + 2, 0x0001, 2, 2, gps_south_west ? 'S' : 'N');
    fx_entry(&f, gps_ifd + 14, 0x0002, 5, 3, (uint32_t)lat_rat);
    fx_entry(&f, gps_ifd + 26, 0x0003, 2, 2, gps_south_west ? 'W' : 'E');
    fx_entry(&f, gps_ifd + 38, 0x0004, 5, 3, (uint32_t)lon_rat);
    fx_entry(&f, gps_ifd + 50, 0x0005, 1, 1, 0); /* alt ref: above sea level */
    fx_entry(&f, gps_ifd + 62, 0x0006, 5, 1, (uint32_t)alt_rat);
    fx_put32(&f, alt_rat, 425);
    fx_put32(&f, alt_rat + 4, 10);
    /* lat 48 deg 12 min 30.00 s ; lon 2 deg 21 min 7.50 s */
    uint32_t latn[3] = {48, 12, 3000}, latd[3] = {1, 1, 100};
    uint32_t lonn[3] = {2, 21, 750}, lond[3] = {1, 1, 100};
    for (int i = 0; i < 3; i++) {
        fx_put32(&f, lat_rat + (size_t)i * 8, latn[i]);
        fx_put32(&f, lat_rat + (size_t)i * 8 + 4, latd[i]);
        fx_put32(&f, lon_rat + (size_t)i * 8, lonn[i]);
        fx_put32(&f, lon_rat + (size_t)i * 8 + 4, lond[i]);
    }
    /* Inline ASCII refs occupy the first byte(s) of the value field
     * in both byte orders (only multi-byte scalars are endian-swapped);
     * the rest of the field is NUL padding. */
    f.buf[gps_ifd + 2 + 8] = gps_south_west ? 'S' : 'N';
    f.buf[gps_ifd + 2 + 9] = 0;
    f.buf[gps_ifd + 2 + 10] = 0;
    f.buf[gps_ifd + 2 + 11] = 0;
    f.buf[gps_ifd + 26 + 8] = gps_south_west ? 'W' : 'E';
    f.buf[gps_ifd + 26 + 9] = 0;
    f.buf[gps_ifd + 26 + 10] = 0;
    f.buf[gps_ifd + 26 + 11] = 0;
    f.len = alt_rat + 8;
    if (f.len > cap)
        return 0;
    return fx_wrap_jpeg(&f, out, cap);
}

static bool near(double a, double b) {
    double d = a - b;
    return d < 1e-9 && d > -1e-9;
}

static void test_exif(void) {
    unsigned char jpg[1024];
    ad_exif_t ex;

    /* LE, +02:00: offset not applied (stock parity); wall clock
       2023:07:15 13:59:47 read as UTC = epoch 1689429587 */
    size_t n = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                  false, jpg, sizeof(jpg));
    CHECK(n > 0);
    CHECK(ad_exif_parse_jpeg(jpg, n, &ex) == 0);
    CHECK(ex.has_original && ex.original_epoch == 1689429587LL);
    CHECK(ex.has_altitude && near(ex.altitude, 42.5));
    CHECK(ex.has_gps);
    CHECK(near(ex.latitude, 48.0 + 12.0 / 60.0 + 30.0 / 3600.0));
    CHECK(near(ex.longitude, 2.0 + 21.0 / 60.0 + 7.5 / 3600.0));
    CHECK(ex.orientation == 6);

    /* BE, -05:30, S/W: offset ignored, same UTC wall clock */
    n = build_exif_fixture(false, "2023:07:15 13:59:47", "-05:30", "2001:02:03 04:05:06", 1, true,
                           jpg, sizeof(jpg));
    CHECK(n > 0);
    CHECK(ad_exif_parse_jpeg(jpg, n, &ex) == 0);
    CHECK(ex.has_original && ex.original_epoch == 1689429587LL);
    CHECK(ex.has_altitude && near(ex.altitude, 42.5));
    CHECK(ex.has_gps && ex.latitude < 0 && ex.longitude < 0);
    CHECK(near(ex.latitude, -(48.0 + 12.0 / 60.0 + 30.0 / 3600.0)));
    CHECK(ex.orientation == 1);

    /* Truncated mid-APP1: still structurally handled, fields shrink
       to whatever fits (here: no crash, defined rc). */
    CHECK(ad_exif_parse_jpeg(jpg, 40, &ex) == -1 || ex.orientation <= 8);
    /* Non-JPEG and NULLs */
    CHECK(ad_exif_parse_jpeg(jpg, 0, &ex) == -1);
    CHECK(ad_exif_parse_jpeg(NULL, 10, &ex) == -1);
    CHECK(ad_exif_parse_jpeg(jpg, n, NULL) == -1);
    {
        unsigned char junk[] = {0x00, 0x01, 0x02, 0x03, 0xff, 0xe1};
        CHECK(ad_exif_parse_jpeg(junk, sizeof(junk), &ex) == -1);
    }
    /* TIFF magic corrupted: APP1 present but unusable */
    n = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6, false,
                           jpg, sizeof(jpg));
    CHECK(n > 0);
    jpg[14] = 0x7f; /* TIFF magic byte */
    CHECK(ad_exif_parse_jpeg(jpg, n, &ex) == -1);

    /* IFD0 DateTime fallback: ExifIFD DTO made invalid (month 13),
       parser keeps the IFD0 stamp (2001:02:03 04:05:06 UTC). */
    n = build_exif_fixture(true, "2023:13:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 3, false,
                           jpg, sizeof(jpg));
    CHECK(n > 0);
    CHECK(ad_exif_parse_jpeg(jpg, n, &ex) == 0);
    CHECK(ex.has_original && ex.original_epoch == 981173106LL);

    /* Malformed-input branches. TIFF byte N sits at JPEG byte
       N+12 ("Exif\0\0" prefix + APP1 header). Mutations target the
       parser's defensive paths: each must yield absent fields,
       never a crash or a fabricated value. */
    {
        unsigned char mjpg[1024];
        ad_exif_t mex;
        size_t mn;

        /* Unknown field type (99) on the DTO entry: entry unusable,
           IFD0 fallback wins. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        CHECK(mn > 0);
        mjpg[12 + 62 + 2 + 2] = 99; /* ExifIFD entry 0 type */
        mjpg[12 + 62 + 2 + 3] = 0;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* Zero count on the DTO entry: unusable. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        memset(mjpg + 12 + 62 + 2 + 4, 0, 4);
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* Count overflow: DTO count 0xFFFFFFFF with unit 1. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        memset(mjpg + 12 + 62 + 2 + 4, 0xff, 4);
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* Value offset beyond the segment on the DTO entry. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 62 + 2 + 8] = 0xff;
        mjpg[12 + 62 + 2 + 9] = 0xff;
        mjpg[12 + 62 + 2 + 10] = 0xff;
        mjpg[12 + 62 + 2 + 11] = 0x7f;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* ExifIFD pointer out of range: sub-IFD walk is a no-op,
           IFD0 fallback still applies. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 34 + 8] = 0xe8;
        mjpg[12 + 34 + 9] = 0x03; /* offset 1000 > tiff len */
        mjpg[12 + 34 + 10] = 0;
        mjpg[12 + 34 + 11] = 0;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* IFD0 entry count inflated past the buffer: clamped, the
           walk simply ends. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 8] = 0xff;
        mjpg[12 + 9] = 0xff;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);

        /* ExifIFD pointer with wrong type (SHORT): not followed. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 34 + 2] = 3;
        mjpg[12 + 34 + 3] = 0;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* Long ASCII string (count 40, stamp plus padding): copy is
           clamped to the buffer, validation then rejects it. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        memcpy(mjpg + 12 + 170, "2023:07:15 13:59:4XEXTRA-PADDING-XXXXXXX", 40);
        mjpg[12 + 62 + 2 + 4] = 40; /* DTO count */
        /* restore the strings the 40-byte write overlapped */
        memcpy(mjpg + 12 + 190, "+02:00", 7);
        memcpy(mjpg + 12 + 202, "2001:02:03 04:05:06", 20);
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* Zero GPS denominator: coordinate rejected, date intact. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        memset(mjpg + 12 + 234 + 4, 0, 4); /* lat den[0] */
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(!mex.has_gps && mex.has_original);

        /* Out-of-range latitude (91 deg): rejected. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 234] = 91;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(!mex.has_gps);

        /* Datetime shape rejects: non-digit, bad separator, bad
           space, hour 24, day 32, month 00, bad time colon. Each
           falls back to the IFD0 stamp. */
        static const char *const bad_dtos[] = {"2023:07:15 13:59:4X", "2023-07:15 13:59:47",
                                               "2023:07:15X13:59:47", "2023:07:15 24:59:47",
                                               "2023:07:32 13:59:47", "2023:00:15 13:59:47",
                                               "2023:07:15 13:59;47"};
        for (size_t i = 0; i < sizeof(bad_dtos) / sizeof(bad_dtos[0]); i++) {
            mn = build_exif_fixture(true, bad_dtos[i], "+02:00", "2001:02:03 04:05:06", 6, false,
                                    mjpg, sizeof(mjpg));
            CHECK(mn > 0);
            CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
            CHECK(mex.has_original && mex.original_epoch == 981173106LL);
        }

        /* Offset strings never shift the stamp (stock parity):
           valid, malformed, and extreme offsets all read the
           DTO as UTC. */
        static const char *const any_offsets[] = {"X02:00", "+02X00", "+24:00",
                                                  "+02:00", "-11:30", "+14:00"};
        for (size_t i = 0; i < sizeof(any_offsets) / sizeof(any_offsets[0]); i++) {
            mn = build_exif_fixture(true, "2023:07:15 13:59:47", any_offsets[i],
                                    "2001:02:03 04:05:06", 6, false, mjpg, sizeof(mjpg));
            CHECK(mn > 0);
            CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
            CHECK(mex.has_original && mex.original_epoch == 1689429587LL);
        }

        /* Standalone markers (RST0) before APP1 are skipped. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        CHECK(mn > 0);
        memmove(mjpg + 4, mjpg + 2, mn - 2);
        mjpg[2] = 0xff;
        mjpg[3] = 0xd0;
        CHECK(ad_exif_parse_jpeg(mjpg, mn + 2, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 1689429587LL);

        /* Segment length below minimum, and length past the buffer. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[4] = 0;
        mjpg[5] = 1;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == -1);
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[4] = 0xff;
        mjpg[5] = 0xff;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == -1);

        /* APP1 without the Exif prefix is skipped, not parsed. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[6] = 'X';
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == -1);

        /* BYTE type (1) on the ExifIFD pointer entry: the generic
           validation sizes it (1 byte) but the LONG requirement
           rejects it, IFD0 fallback still applies. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 34 + 2] = 1;
        mjpg[12 + 34 + 3] = 0;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* Unknown type (99) on the ExifIFD pointer entry: the
           generic entry validation rejects it, pointer reads as 0,
           IFD0 fallback still applies. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 34 + 2] = 99;
        mjpg[12 + 34 + 3] = 0;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* Both datetimes invalid: no capture stamp at all. */
        mn = build_exif_fixture(true, "2023:13:15 13:59:47", "+02:00", "2001:13:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        CHECK(mn > 0);
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(!mex.has_original);

        /* Short DTO string (count 6, "2023:"): length validation
           rejects it, IFD0 fallback applies. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 62 + 2 + 4] = 6;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 981173106LL);

        /* GPS rational count 2 (needs 3): coordinate rejected. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 92 + 14 + 4] = 2;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(!mex.has_gps && mex.has_original);

        /* Altitude ref 1 (below sea level): signed negative. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        /* alt-ref entry value field low byte (gps_ifd+50+8) */
        mjpg[12 + 92 + 50 + 8] = 1;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.has_altitude && near(mex.altitude, -42.5));

        /* Zero altitude numerator: reads as absent (stock skips
           altitude 0 in its metadata builder). */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        memset(mjpg + 12 + 282, 0, 4); /* alt num */
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(!mex.has_altitude && mex.has_gps);

        /* Zero altitude denominator: entry rejected, GPS intact. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        memset(mjpg + 12 + 286, 0, 4); /* alt den */
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(!mex.has_altitude && mex.has_gps);

        /* Altitude entry wrong type (SHORT): rejected. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 92 + 62 + 2] = 3; /* type SHORT */
        mjpg[12 + 92 + 62 + 3] = 0;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(!mex.has_altitude && mex.has_gps);

        /* Unknown GPSIFD tag (lat-ref entry renamed): ignored by
           the collector, coordinate left undefined. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 92 + 2] = 0x99;
        mjpg[12 + 92 + 3] = 0x99;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(!mex.has_gps && mex.has_original);

        /* Unknown IFD0 tag: ignored by the collector. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[12 + 10] = 0x99;
        mjpg[12 + 11] = 0x99; /* orientation tag -> unknown */
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
        CHECK(mex.orientation == 0 && mex.has_original);

        /* Garbage byte where a segment marker must start. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        mjpg[2] = 0x12;
        CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == -1);

        /* Truncated segment header (length bytes cut off). */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        CHECK(ad_exif_parse_jpeg(mjpg, 3, &mex) == -1);
        printf("exif malformed ok\n");
    }

    /* Bad offset string: DTO read as UTC (no offset applied). */
    n = build_exif_fixture(true, "2020:12:31 23:59:59", "XX:XX", "2001:02:03 04:05:06", 1, false,
                           jpg, sizeof(jpg));
    CHECK(n > 0);
    CHECK(ad_exif_parse_jpeg(jpg, n, &ex) == 0);
    CHECK(ex.has_original && ex.original_epoch == 1609459199LL);
    printf("exif ok\n");
}

/* ad_file_owner_capture/restore: existing file keeps its owner;
 * a new path adopts the parent directory's owner; degenerate
 * inputs capture nothing and restore is a no-op. (The cross-user
 * case -- root writer, daemon-owned file -- cannot be staged
 * unprivileged; what is pinned here is the capture/restore
 * mechanics the production incident traced to: a root-run
 * alldav-admin rewrite flipped the app-password store to
 * root-owned 0600 and the daemon's login-flow grant then 500ed
 * on the unreadable store.) */
static void test_file_owner(void) {
    char dir[] = "/tmp/alldav-owner-testXXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[512];
    struct stat st;

    /* existing file: capture reads the file's own owner */
    snprintf(path, sizeof(path), "%s/store", dir);
    int fd = open(path, O_WRONLY | O_CREAT, 0600);
    CHECK(fd >= 0);
    CHECK(close(fd) == 0);
    CHECK(stat(path, &st) == 0);
    ad_file_owner_t keep;
    ad_file_owner_capture(path, &keep);
    CHECK(keep.have && keep.uid == (unsigned int)st.st_uid && keep.gid == (unsigned int)st.st_gid);
    /* restore after an atomic-rewrite-shaped replacement keeps it */
    char tmp[512];
    snprintf(tmp, sizeof(tmp), "%s/store.tmp", dir);
    fd = open(tmp, O_WRONLY | O_CREAT, 0600);
    CHECK(fd >= 0);
    CHECK(close(fd) == 0);
    CHECK(rename(tmp, path) == 0);
    ad_file_owner_restore(path, &keep);
    CHECK(stat(path, &st) == 0);
    CHECK(st.st_uid == (uid_t)keep.uid && st.st_gid == (gid_t)keep.gid);

    /* new file: capture falls back to the parent directory */
    snprintf(path, sizeof(path), "%s/newfile", dir);
    CHECK(stat(dir, &st) == 0);
    ad_file_owner_capture(path, &keep);
    CHECK(keep.have && keep.uid == (unsigned int)st.st_uid && keep.gid == (unsigned int)st.st_gid);

    /* bare filename: parent is "." */
    ad_file_owner_capture("no-such-file-alldav-owner-test", &keep);
    CHECK(keep.have);
    CHECK(stat(".", &st) == 0);
    CHECK(keep.uid == (unsigned int)st.st_uid);

    /* root-level path: parent is "/" */
    ad_file_owner_capture("/no-such-file-alldav-owner-test", &keep);
    CHECK(keep.have);
    CHECK(stat("/", &st) == 0);
    CHECK(keep.uid == (unsigned int)st.st_uid);

    /* degenerate inputs */
    ad_file_owner_capture(NULL, &keep);
    CHECK(!keep.have);
    ad_file_owner_capture("", &keep);
    CHECK(!keep.have);
    ad_file_owner_restore(NULL, &keep);
    ad_file_owner_restore(path, NULL);
    ad_file_owner_restore(path, &keep); /* have=false: no-op, no crash */

    snprintf(path, sizeof(path), "%s/store", dir);
    unlink(path);
    rmdir(dir);
    printf("file-owner ok\n");
}

int main(void) {
    test_exif();
    test_sha256();
    test_buf();
    test_uri();
    test_path();
    test_segments();
    test_utf8_edges();
    test_uri_edges();
    test_path_edges();
    test_path_property();
    test_hex();
    test_buf_edges();
    test_buf_faults();
    test_path_limits();
    test_file_owner();
    printf("test_util: all ok\n");
    return 0;
}
