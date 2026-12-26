#define _POSIX_C_SOURCE 200809L
#include "alldav/util.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

int main(void) {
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
    printf("test_util: all ok\n");
    return 0;
}
