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

/* Seeded PRNG shared by the property tests below (docs/
 * property-testing.md: the zero-dependency route for the C-level
 * candidates). Fixed-seed LCG: deterministic across runs and
 * platforms; a failing draw prints the seed state so the case
 * reproduces exactly. Each property reseeds before its loop. */
static uint32_t prop_rng_state;
static unsigned prop_rng(unsigned mod) {
    prop_rng_state = prop_rng_state * 1664525u + 1013904223u;
    return (prop_rng_state >> 16) % mod;
}

/* Reference model for ad_path_normalize, written independently
 * of the implementation (split on '/', stack of kept segments,
 * "." dropped, ".." pops clamped at the root, output joined with
 * single slashes). Returns 0 and writes the expected normalised
 * form, or -1 when the input is outside the model domain (the
 * generator only feeds model-domain inputs here; the invalid
 * shapes are covered by the edge tests and the arbitrary-bytes
 * property below). The trailing-slash and relative-empty rules
 * mirror the documented contract in include/alldav/util.h. */
static bool prop_ref_is_dot(const char *s, size_t n) { return n == 1 && s[0] == '.'; }
static bool prop_ref_is_dotdot(const char *s, size_t n) {
    return n == 2 && s[0] == '.' && s[1] == '.';
}

static int prop_ref_normalize(const char *in, char *out, size_t outcap, bool absolute) {
    size_t len = strlen(in);
    if (len == 0)
        return -1;
    if (absolute != (in[0] == '/'))
        return -1;
    /* segment stack as (offset,len) into in via a scratch tokeniser:
     * walk segments once recording kept ones in a fixed stack */
    size_t offs[64], lens[64];
    size_t nseg = 0;
    bool trailing_slash = len > 1 && in[len - 1] == '/';
    size_t i = 0;
    while (i < len) {
        while (i < len && in[i] == '/')
            i++;
        if (i >= len)
            break;
        size_t start = i;
        while (i < len && in[i] != '/')
            i++;
        size_t slen = i - start;
        if (prop_ref_is_dot(in + start, slen))
            continue;
        if (prop_ref_is_dotdot(in + start, slen)) {
            if (nseg > 0)
                nseg--;
            continue;
        }
        if (nseg >= 64)
            return -2;
        offs[nseg] = start;
        lens[nseg] = slen;
        nseg++;
    }
    size_t o = 0;
    if (absolute) {
        if (o + 1 >= outcap)
            return -2;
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
        if (o + 1 >= outcap)
            return -2;
        out[o++] = '.';
    }
    if (trailing_slash && nseg > 0) {
        if (o + 1 >= outcap)
            return -2;
        out[o++] = '/';
    }
    out[o] = '\0';
    return 0;
}

/* True when a normalised output is segment-clean: no empty
 * segment, no "." or ".." segment (a relative "." empty result
 * is the one allowed exception, tested by the caller), no
 * backslash, no control byte or DEL, valid UTF-8. The trailing
 * slash of a collection path is allowed. */
static bool prop_output_clean(const char *out, bool absolute) {
    size_t len = strlen(out);
    if (len == 0)
        return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)out[i];
        if (c < 0x20 || c == 0x7F || c == '\\')
            return false;
    }
    if (!ad_utf8_valid(out, len))
        return false;
    if (absolute && out[0] != '/')
        return false;
    if (!absolute && out[0] == '/')
        return false;
    const char *p = absolute ? out + 1 : out;
    if (*p == '\0')
        return true; /* the absolute root "/" */
    while (1) {
        const char *slash = strchr(p, '/');
        size_t n = slash ? (size_t)(slash - p) : strlen(p);
        if (n == 0) {
            /* only legal as the final empty tail after a trailing '/' */
            return slash != NULL && slash[1] == '\0';
        }
        if (prop_ref_is_dot(p, n))
            return false;
        if (prop_ref_is_dotdot(p, n))
            return false;
        if (!slash)
            return true;
        p = slash + 1;
        if (*p == '\0')
            return true; /* trailing slash consumed above */
    }
}

static void test_path_property(void) {
    static const char *const segs[] = {".",   "..",      "a",   "bb", "ccc", "x-y_z",
                                       "...", ".hidden", "a.b", ".a", "a.",  ""};
    const unsigned nseg_choices = sizeof(segs) / sizeof(segs[0]);
    prop_rng_state = 0x20261225u;
    char in[256], once[512], twice[512], expect[512];
    for (int iter = 0; iter < 200000; iter++) {
        bool absolute = prop_rng(2) != 0;
        unsigned depth = 1 + prop_rng(6);
        /* A relative path must not begin with '/': when the
         * first drawn segment is the empty one, the join would
         * produce a leading '/' (e.g. "/.a/..."), which is
         * outside the relative domain -- redraw it as a name. */
        const char *first = segs[prop_rng(nseg_choices)];
        if (!absolute && first[0] == '\0')
            first = "a";
        size_t o = 0;
        if (absolute)
            in[o++] = '/';
        for (unsigned d = 0; d < depth; d++) {
            if (d > 0)
                in[o++] = '/';
            const char *s = d == 0 ? first : segs[prop_rng(nseg_choices)];
            size_t sl = strlen(s);
            memcpy(in + o, s, sl);
            o += sl;
        }
        if (prop_rng(3) == 0 && o + 1 < sizeof(in))
            in[o++] = '/';
        in[o] = '\0';
        /* Generated depth stays far below the 256-segment stack
         * cap and the output buffer, so a nonzero rc here is a
         * defect, not a limit hit. */
        int rc = ad_path_normalize(in, once, sizeof(once), absolute);
        int rrc = prop_ref_normalize(in, expect, sizeof(expect), absolute);
        if (rc != 0 || rrc != 0 || strcmp(once, expect) != 0) {
            fprintf(stderr,
                    "normalize/model disagree: in=<%s> abs=%d rc=%d rrc=%d once=<%s> "
                    "expect=<%s> rng=%08x\n",
                    in, (int)absolute, rc, rrc, rc == 0 ? once : "", rrc == 0 ? expect : "",
                    prop_rng_state);
            CHECK(0);
        }
        /* Idempotence: a normalised path is a fixed point. */
        int rc2 = ad_path_normalize(once, twice, sizeof(twice), absolute);
        if (rc2 != 0 || strcmp(once, twice) != 0) {
            fprintf(stderr, "not idempotent: in=<%s> once=<%s> twice=<%s> rng=%08x\n", in, once,
                    rc2 == 0 ? twice : "", prop_rng_state);
            CHECK(0);
        }
        /* Segment-clean output (the relative "." empty result is
         * the documented exception to the no-dot-segment rule). */
        if (!(strcmp(once, ".") == 0 && !absolute) && !prop_output_clean(once, absolute)) {
            fprintf(stderr, "output not clean: in=<%s> once=<%s> abs=%d rng=%08x\n", in, once,
                    (int)absolute, prop_rng_state);
            CHECK(0);
        }
        /* Absoluteness is preserved. */
        CHECK(absolute ? (once[0] == '/') : (once[0] != '/'));
        /* The normalised form's kept segments are a subsequence
         * of the input's kept (non-dot) segments: ".." pops and
         * "." drops can only remove, never invent or reorder. */
        {
            char kept_in[64][32];
            size_t nk = 0, i = 0;
            size_t len = strlen(in);
            while (i < len) {
                while (i < len && in[i] == '/')
                    i++;
                if (i >= len)
                    break;
                size_t st = i;
                while (i < len && in[i] != '/')
                    i++;
                size_t n = i - st;
                if (prop_ref_is_dot(in + st, n))
                    continue;
                if (prop_ref_is_dotdot(in + st, n)) {
                    if (nk > 0)
                        nk--;
                    continue;
                }
                CHECK(nk < 64 && n < sizeof(kept_in[0]));
                memcpy(kept_in[nk], in + st, n);
                kept_in[nk][n] = '\0';
                nk++;
            }
            size_t no = 0, j = 0;
            size_t olen = strlen(once);
            while (j < olen) {
                while (j < olen && once[j] == '/')
                    j++;
                if (j >= olen)
                    break;
                size_t st = j;
                while (j < olen && once[j] != '/')
                    j++;
                size_t n = j - st;
                if (n == 1 && once[st] == '.') {
                    CHECK(!absolute); /* relative empty result */
                    continue;
                }
                CHECK(no < nk);
                CHECK(strlen(kept_in[no]) == n && memcmp(kept_in[no], once + st, n) == 0);
                no++;
            }
            CHECK(no == nk);
        }
    }
    printf("path property ok\n");
}

/* Arbitrary-bytes robustness for the three byte-oriented util
 * entry points: drawn bytes (biased toward the interesting
 * alphabet: '/', '%', '.', '\\', controls, UTF-8 lead/continuation
 * bytes, DEL) must terminate with a defined result, never crash,
 * and any accepted output must satisfy its decoder's invariants.
 * ad_utf8_valid agrees with a small independent reference
 * decoder; ad_uri_decode success implies valid UTF-8 output with
 * the right length and no control or DEL byte, and every source
 * '+' survives as '+'; ad_segment_valid is checked against its
 * documented predicate. */
static bool prop_ref_utf8_valid(const unsigned char *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned char c = s[i];
        uint32_t cp;
        size_t need;
        if (c < 0x80) {
            i++;
            continue;
        }
        if (c >= 0xC2 && c <= 0xDF) {
            cp = c & 0x1F;
            need = 1;
        } else if (c >= 0xE0 && c <= 0xEF) {
            cp = c & 0x0F;
            need = 2;
        } else if (c >= 0xF0 && c <= 0xF4) {
            cp = c & 0x07;
            need = 3;
        } else {
            return false;
        }
        if (i + need >= len)
            return false;
        for (size_t k = 1; k <= need; k++) {
            unsigned char cc = s[i + k];
            if ((cc & 0xC0) != 0x80)
                return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if (need == 1 && cp < 0x80)
            return false;
        if (need == 2 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)))
            return false;
        if (need == 3 && (cp < 0x10000 || cp > 0x10FFFF))
            return false;
        i += need + 1;
    }
    return true;
}

static unsigned char prop_draw_byte(void) {
    static const unsigned char interesting[] = {'/',  '%',  '.',  '\\', '+',  'a',  'Z',  '0',
                                                0x01, 0x1F, 0x7F, 0xC3, 0xA9, 0x80, 0xC0, 0xE2,
                                                0x82, 0xAC, 0xF0, 0x9F, 0x98, 0xED, 0xA0, 0xF4,
                                                0x90, 0xFF, 0x00, ' ',  '-',  '_',  '~',  0xB0};
    unsigned r = prop_rng(100);
    if (r < 70)
        return interesting[prop_rng(sizeof(interesting))];
    return (unsigned char)prop_rng(256);
}

static void test_bytes_property(void) {
    prop_rng_state = 0x5eed1234u;
    unsigned char buf[64];
    char dec[128];
    for (int iter = 0; iter < 200000; iter++) {
        size_t len = prop_rng(33);
        for (size_t i = 0; i < len; i++)
            buf[i] = prop_draw_byte();
        /* UTF-8 validator agrees with the reference decoder. */
        bool got = ad_utf8_valid((const char *)buf, len);
        bool want = prop_ref_utf8_valid(buf, len);
        if (got != want) {
            fprintf(stderr, "utf8 mismatch len=%zu got=%d want=%d rng=%08x\n", len, (int)got,
                    (int)want, prop_rng_state);
            CHECK(0);
        }
        /* Segment predicate agrees with its documented rule. */
        {
            bool w = len > 0 && buf[0] != '.' && prop_ref_utf8_valid(buf, len);
            for (size_t i = 0; i < len && w; i++) {
                unsigned char c = buf[i];
                if (c == '/' || c == '\\' || c < 0x20 || c == 0x7F)
                    w = false;
            }
            if (ad_segment_valid((const char *)buf, len) != w) {
                fprintf(stderr, "segment mismatch len=%zu rng=%08x\n", len, prop_rng_state);
                CHECK(0);
            }
        }
        /* Percent-decoder: defined result; success invariants. */
        size_t olen = 0xdeadbeefu;
        int rc = ad_uri_decode((const char *)buf, len, dec, sizeof(dec), &olen);
        CHECK(rc == 0 || rc == -1 || rc == -2);
        if (rc == 0) {
            CHECK(olen == strlen(dec));
            CHECK(ad_utf8_valid(dec, olen));
            CHECK(prop_ref_utf8_valid((const unsigned char *)dec, olen));
            for (size_t i = 0; i < olen; i++) {
                unsigned char c = (unsigned char)dec[i];
                CHECK(c != 0 && c >= 0x20 && c != 0x7F);
            }
            /* '+' is literal: the count of '+' bytes can only
             * grow through %2B escapes, never shrink. */
            size_t plus_in = 0;
            for (size_t i = 0; i < len; i++)
                if (buf[i] == '+')
                    plus_in++;
            size_t plus_out = 0;
            for (size_t i = 0; i < olen; i++)
                if (dec[i] == '+')
                    plus_out++;
            CHECK(plus_out >= plus_in);
            /* Escaped bytes are consumed in triples: olen can
             * never exceed the source length. */
            CHECK(olen <= len);
            /* Re-acceptance: decoding the decoded bytes again
             * (no escapes left that alter meaning... '%' may now
             * appear literally) must stay defined. */
            size_t o2 = 0;
            int rc2 = ad_uri_decode(dec, olen, dec, sizeof(dec), &o2);
            CHECK(rc2 == 0 || rc2 == -1 || rc2 == -2);
        } else if (rc == -2) {
            /* Capacity refusal is only honest when the input
             * could have decoded to more than the buffer: a
             * decoded result is at most len bytes, so with
             * dstcap > len+1 a -2 must not occur. */
            CHECK(sizeof(dec) <= len + 1);
        }
    }
    printf("bytes property ok\n");
}

/* URI round-trip property: draw a decoded string from codepoints
 * the decoder accepts (printable ASCII plus multi-byte UTF-8,
 * no '/', no '%', no control), percent-encode every byte, and
 * assert ad_uri_decode returns the original exactly. The mixed
 * form (half the bytes escaped, half literal) must decode the
 * same way. */
static void test_uri_roundtrip_property(void) {
    static const char *const pieces[] = {"a",
                                         "bc",
                                         "Z",
                                         "0",
                                         " ",
                                         "+",
                                         "-",
                                         "_",
                                         "~",
                                         "!",
                                         "@",
                                         "#",
                                         "$",
                                         "^",
                                         "&",
                                         "*",
                                         "(",
                                         ")",
                                         ",",
                                         ";",
                                         "=",
                                         ":",
                                         "\xc3\xa9",
                                         "\xe2\x82\xac",
                                         "\xf0\x9f\x98\x80",
                                         "\xc2\x80"};
    const unsigned npieces = sizeof(pieces) / sizeof(pieces[0]);
    static const char hexd[] = "0123456789ABCDEF";
    prop_rng_state = 0x71a19u;
    char plain[128], enc[384], mixed[384], dec[128];
    for (int iter = 0; iter < 100000; iter++) {
        size_t o = 0;
        unsigned n = 1 + prop_rng(12);
        for (unsigned k = 0; k < n; k++) {
            const char *p = pieces[prop_rng(npieces)];
            size_t pl = strlen(p);
            CHECK(o + pl < sizeof(plain));
            memcpy(plain + o, p, pl);
            o += pl;
        }
        plain[o] = '\0';
        size_t olen = o;
        /* full escape form */
        size_t e = 0;
        for (size_t i = 0; i < olen; i++) {
            unsigned char c = (unsigned char)plain[i];
            enc[e++] = '%';
            enc[e++] = hexd[c >> 4];
            enc[e++] = hexd[c & 0xF];
        }
        enc[e] = '\0';
        size_t dlen = 0;
        int rc = ad_uri_decode(enc, e, dec, sizeof(dec), &dlen);
        if (rc != 0 || dlen != olen || memcmp(dec, plain, olen) != 0) {
            fprintf(stderr, "uri round-trip (escaped) failed: plain=<%s> rc=%d rng=%08x\n", plain,
                    rc, prop_rng_state);
            CHECK(0);
        }
        /* mixed form: escape each byte with a coin flip */
        e = 0;
        for (size_t i = 0; i < olen; i++) {
            unsigned char c = (unsigned char)plain[i];
            if (prop_rng(2)) {
                mixed[e++] = '%';
                mixed[e++] = hexd[c >> 4];
                mixed[e++] = hexd[c & 0xF];
            } else {
                mixed[e++] = (char)c;
            }
        }
        mixed[e] = '\0';
        rc = ad_uri_decode(mixed, e, dec, sizeof(dec), &dlen);
        if (rc != 0 || dlen != olen || memcmp(dec, plain, olen) != 0) {
            fprintf(stderr, "uri round-trip (mixed) failed: plain=<%s> rc=%d rng=%08x\n", plain, rc,
                    prop_rng_state);
            CHECK(0);
        }
    }
    printf("uri round-trip property ok\n");
}

/* Basename property: over every generated normalised path (and
 * the root forms), ad_path_basename returns the final segment:
 * its bytes match the path tail, and for a non-root path the
 * basename itself is a valid segment unless it is "." or ".."
 * (which never survive normalisation) -- for a normalised path
 * with a kept final segment, ad_segment_valid must hold unless
 * the segment starts with '.' (dotfiles are valid basenames
 * even though segments refuse them). */
static void test_basename_property(void) {
    static const char *const segs[] = {"a", "bb", "ccc", ".hidden", "x.txt", "a.b"};
    const unsigned nseg_choices = sizeof(segs) / sizeof(segs[0]);
    prop_rng_state = 0xb45e1u;
    char in[256];
    for (int iter = 0; iter < 50000; iter++) {
        unsigned depth = prop_rng(5); /* 0 draws the root alone */
        size_t o = 0;
        in[o++] = '/';
        for (unsigned d = 0; d < depth; d++) {
            if (d > 0)
                in[o++] = '/';
            const char *s = segs[prop_rng(nseg_choices)];
            size_t sl = strlen(s);
            memcpy(in + o, s, sl);
            o += sl;
        }
        if (prop_rng(3) == 0 && depth > 0 && o + 1 < sizeof(in))
            in[o++] = '/';
        in[o] = '\0';
        size_t blen = 0xdeadbeefu;
        const char *b = ad_path_basename(in, &blen);
        CHECK(b >= in && b + blen <= in + strlen(in));
        if (depth == 0) {
            CHECK(blen == 0 && b[0] == '\0');
            continue;
        }
        /* the basename is the tail segment of the input */
        const char *etail = in + (o > 0 && in[o - 1] == '/' ? o - 1 : o);
        const char *seg_start = etail;
        while (seg_start > in + 1 && seg_start[-1] != '/')
            seg_start--;
        CHECK(b == seg_start);
        CHECK(blen == (size_t)(etail - seg_start));
        CHECK(b[blen] == '/' || b[blen] == '\0');
        /* a kept tail segment is a plausible member name: no
         * separator or control byte inside it */
        for (size_t i = 0; i < blen; i++) {
            unsigned char c = (unsigned char)b[i];
            CHECK(c != '/' && c != '\\' && c >= 0x20 && c != 0x7F);
        }
    }
    printf("basename property ok\n");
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

    /* LE, +02:00: OffsetTimeOriginal applied; wall clock
       2023:07:15 13:59:47 at UTC+2 = epoch 1689422387 */
    size_t n = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                  false, jpg, sizeof(jpg));
    CHECK(n > 0);
    CHECK(ad_exif_parse_jpeg(jpg, n, &ex) == 0);
    CHECK(ex.has_original && ex.original_epoch == 1689422387LL);
    CHECK(ex.has_altitude && near(ex.altitude, 42.5));
    CHECK(ex.has_gps);
    CHECK(near(ex.latitude, 48.0 + 12.0 / 60.0 + 30.0 / 3600.0));
    CHECK(near(ex.longitude, 2.0 + 21.0 / 60.0 + 7.5 / 3600.0));
    CHECK(ex.orientation == 6);

    /* BE, -05:30, S/W: negative offset applied (+5:30 to
       reach UTC): epoch 1689449387 */
    n = build_exif_fixture(false, "2023:07:15 13:59:47", "-05:30", "2001:02:03 04:05:06", 1, true,
                           jpg, sizeof(jpg));
    CHECK(n > 0);
    CHECK(ad_exif_parse_jpeg(jpg, n, &ex) == 0);
    CHECK(ex.has_original && ex.original_epoch == 1689449387LL);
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

        /* Offset handling: valid offsets shift the stamp to
           the true instant (wall - offset); malformed or
           out-of-range offsets are ignored and the naive UTC
           reading stands. */
        static const struct {
            const char *off;
            int64_t epoch;
        } any_offsets[] = {
            {"X02:00", 1689429587LL}, /* bad sign: ignored */
            {"+02X00", 1689429587LL}, /* bad colon position: ignored */
            {"+0X:00", 1689429587LL}, /* bad hour digit: ignored */
            {"+02:0X", 1689429587LL}, /* bad minute digit: ignored */
            {"+24:00", 1689429587LL}, /* hour out of range: ignored */
            {"+02:60", 1689429587LL}, /* minute out of range: ignored */
            {"+02:00", 1689422387LL}, /* -2h */
            {"-05:30", 1689449387LL}, /* +5:30 */
            {"-11:30", 1689470987LL}, /* +11:30 */
            {"+14:00", 1689379187LL}, /* -14h */
            {"+00:00", 1689429587LL}, /* zero: naive reading */
        };
        for (size_t i = 0; i < sizeof(any_offsets) / sizeof(any_offsets[0]); i++) {
            mn = build_exif_fixture(true, "2023:07:15 13:59:47", any_offsets[i].off,
                                    "2001:02:03 04:05:06", 6, false, mjpg, sizeof(mjpg));
            CHECK(mn > 0);
            CHECK(ad_exif_parse_jpeg(mjpg, mn, &mex) == 0);
            CHECK(mex.has_original && mex.original_epoch == any_offsets[i].epoch);
        }

        /* Standalone markers (RST0) before APP1 are skipped. */
        mn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                false, mjpg, sizeof(mjpg));
        CHECK(mn > 0);
        memmove(mjpg + 4, mjpg + 2, mn - 2);
        mjpg[2] = 0xff;
        mjpg[3] = 0xd0;
        CHECK(ad_exif_parse_jpeg(mjpg, mn + 2, &mex) == 0);
        CHECK(mex.has_original && mex.original_epoch == 1689422387LL);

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

    /* Bad offset string: ignored, DTO read as UTC wall clock. */
    n = build_exif_fixture(true, "2020:12:31 23:59:59", "XX:XX", "2001:02:03 04:05:06", 1, false,
                           jpg, sizeof(jpg));
    CHECK(n > 0);
    CHECK(ad_exif_parse_jpeg(jpg, n, &ex) == 0);
    CHECK(ex.has_original && ex.original_epoch == 1609459199LL);
    printf("exif ok\n");
}

/* HEIF fixture: the preview smoke test's minimal HEIC sample with
 * an Exif metadata item (item 2) spliced in by box surgery --
 * iloc extended, infe added, 4-byte offset prefix + the LE seed
 * TIFF (same payload as seed-le-exif: DTO 2023:07:15 13:59:47,
 * GPS 48/12/30 N, 2/21/7.5 E, orientation 6). Validated against
 * libheif 1.23.7 (primary image decodes; Exif block reads back).
 * Tracked copy: tests/fuzz/corpus/exif/seed-heic-exif. */
static const unsigned char heif_fixture[] = {
    0x00, 0x00, 0x00, 0x1c, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63, 0x00, 0x00, 0x00, 0x00,
    0x6d, 0x69, 0x66, 0x31, 0x68, 0x65, 0x69, 0x63, 0x6d, 0x69, 0x61, 0x66, 0x00, 0x00, 0x01, 0xa4,
    0x6d, 0x65, 0x74, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x68, 0x64, 0x6c, 0x72,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x69, 0x63, 0x74, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x34, 0x69, 0x6c, 0x6f,
    0x63, 0x00, 0x00, 0x00, 0x00, 0x44, 0x40, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0xc8, 0x00, 0x00, 0x01, 0xa8, 0x00, 0x02, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03, 0x70, 0x00, 0x00, 0x01, 0x06, 0x00, 0x00, 0x00,
    0x38, 0x69, 0x69, 0x6e, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x15, 0x69,
    0x6e, 0x66, 0x65, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x68, 0x76, 0x63, 0x31, 0x00,
    0x00, 0x00, 0x00, 0x15, 0x69, 0x6e, 0x66, 0x65, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
    0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x70, 0x69, 0x74, 0x6d, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xfd, 0x69, 0x70, 0x72, 0x70, 0x00, 0x00, 0x00, 0xdd, 0x69,
    0x70, 0x63, 0x6f, 0x00, 0x00, 0x00, 0x76, 0x68, 0x76, 0x63, 0x43, 0x01, 0x03, 0x70, 0x00, 0x00,
    0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1e, 0xf0, 0x00, 0xfc, 0xfd, 0xf8, 0xf8, 0x00, 0x00,
    0x0f, 0x03, 0x60, 0x00, 0x01, 0x00, 0x18, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x03, 0x70, 0x00,
    0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0xba, 0x02, 0x40, 0x61,
    0x00, 0x01, 0x00, 0x2a, 0x42, 0x01, 0x01, 0x03, 0x70, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00,
    0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0xa0, 0x20, 0x81, 0x05, 0x96, 0xea, 0xe4, 0xa6, 0xb9, 0xb8,
    0x08, 0x68, 0x30, 0x20, 0x00, 0x00, 0x03, 0x03, 0x20, 0x00, 0x00, 0x03, 0x00, 0x21, 0x62, 0x00,
    0x01, 0x00, 0x06, 0x44, 0x01, 0xc1, 0x73, 0xc0, 0x89, 0x00, 0x00, 0x00, 0x13, 0x63, 0x6f, 0x6c,
    0x72, 0x6e, 0x63, 0x6c, 0x78, 0x00, 0x01, 0x00, 0x0d, 0x00, 0x06, 0x80, 0x00, 0x00, 0x00, 0x14,
    0x69, 0x73, 0x70, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40,
    0x00, 0x00, 0x00, 0x28, 0x63, 0x6c, 0x61, 0x70, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
    0xff, 0xff, 0xff, 0xf0, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x10, 0x70, 0x69, 0x78, 0x69,
    0x00, 0x00, 0x00, 0x00, 0x03, 0x08, 0x08, 0x08, 0x00, 0x00, 0x00, 0x18, 0x69, 0x70, 0x6d, 0x61,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x05, 0x81, 0x02, 0x03, 0x05, 0x84,
    0x00, 0x00, 0x01, 0xb0, 0x6d, 0x64, 0x61, 0x74, 0x00, 0x00, 0x01, 0xa4, 0x28, 0x01, 0xaf, 0x05,
    0xb8, 0xe3, 0x35, 0x32, 0x89, 0xdf, 0x15, 0xbc, 0x10, 0xd9, 0x8a, 0xb8, 0x52, 0xfe, 0x4e, 0xda,
    0x14, 0x71, 0xfe, 0xb0, 0xa8, 0x96, 0xda, 0xe1, 0x00, 0x2d, 0xf0, 0x5f, 0x0f, 0x13, 0x98, 0xae,
    0x43, 0x77, 0xc9, 0x7d, 0x42, 0x13, 0x1b, 0xfc, 0xc6, 0x8c, 0xbe, 0xf9, 0x74, 0x2e, 0xf3, 0xe3,
    0xfd, 0x5c, 0xff, 0xa6, 0x10, 0x2c, 0xdd, 0x39, 0xff, 0xf4, 0xb8, 0xe7, 0x95, 0x64, 0x4e, 0x4f,
    0x88, 0xef, 0x31, 0x7a, 0x76, 0x0f, 0x43, 0xfc, 0x39, 0xd0, 0xd1, 0x5f, 0xe4, 0xa9, 0xfa, 0xf2,
    0xd3, 0x41, 0xa1, 0x10, 0x86, 0x15, 0x90, 0x24, 0xcc, 0xbc, 0x69, 0x3e, 0x35, 0x36, 0x32, 0xc6,
    0xb8, 0xc4, 0xfe, 0x8c, 0x34, 0x75, 0x19, 0xc6, 0x08, 0xa4, 0x84, 0xba, 0x67, 0xd6, 0x43, 0xce,
    0xea, 0xb1, 0xfb, 0x6a, 0x36, 0x69, 0x7c, 0xb5, 0x10, 0xe5, 0xa6, 0x04, 0xfd, 0x5e, 0x15, 0xbf,
    0xd7, 0x8e, 0x7f, 0xf7, 0xff, 0x51, 0x57, 0x55, 0x6c, 0x28, 0x31, 0x02, 0x78, 0x13, 0x7d, 0x08,
    0x34, 0xda, 0xac, 0x95, 0x0b, 0x73, 0x0d, 0x92, 0xc4, 0xd0, 0x93, 0x8d, 0xca, 0x17, 0x31, 0xb4,
    0xf1, 0xea, 0xa4, 0x71, 0x2d, 0x15, 0x77, 0x04, 0x0c, 0x06, 0x5f, 0x50, 0x67, 0x10, 0x7f, 0x07,
    0x61, 0xbf, 0x1c, 0xff, 0xec, 0xbc, 0x3e, 0xd5, 0xc4, 0x93, 0xa2, 0x5e, 0x3b, 0x1d, 0xe3, 0xd9,
    0xc2, 0xed, 0xd7, 0xec, 0xfd, 0xf2, 0x2d, 0x54, 0xd9, 0x41, 0x21, 0x8d, 0x38, 0xf1, 0xb7, 0x0c,
    0x17, 0xaa, 0xe8, 0x15, 0x72, 0xca, 0xd4, 0xbc, 0xe3, 0x5d, 0xef, 0x38, 0x1a, 0xa0, 0x53, 0x2e,
    0x2b, 0x77, 0x28, 0x3b, 0xd3, 0x29, 0xfa, 0x22, 0x73, 0x5b, 0x7a, 0xa4, 0x9a, 0xee, 0xec, 0x06,
    0x38, 0xe5, 0x54, 0x66, 0x8a, 0x41, 0xd1, 0xfc, 0x7e, 0xf0, 0x7e, 0xf5, 0x1f, 0x73, 0x4d, 0x85,
    0x6c, 0x24, 0xfb, 0x61, 0x28, 0x4c, 0xda, 0x9a, 0x68, 0xc6, 0x00, 0xdb, 0xaa, 0xb8, 0xae, 0xc3,
    0x02, 0x65, 0x89, 0x47, 0xaf, 0xf9, 0x6c, 0x4e, 0x8c, 0xba, 0x6a, 0xa1, 0x54, 0x8d, 0x7e, 0x86,
    0xf1, 0xe5, 0x78, 0x58, 0x8e, 0x7a, 0xb8, 0x2a, 0x45, 0x16, 0x21, 0x31, 0x5a, 0xff, 0x43, 0x41,
    0x48, 0x83, 0x40, 0xed, 0x97, 0xa3, 0xb3, 0xe0, 0xa2, 0x39, 0x23, 0xf3, 0x82, 0x5a, 0x1a, 0xc5,
    0x20, 0x40, 0xe8, 0x47, 0xb1, 0x2e, 0xe2, 0x57, 0xac, 0x5e, 0xdf, 0x87, 0x64, 0x78, 0xcc, 0xcc,
    0x9c, 0xfb, 0xa0, 0xa1, 0x90, 0xd7, 0x8b, 0x8b, 0x49, 0x61, 0x9e, 0x00, 0x0e, 0xab, 0x5b, 0x49,
    0x55, 0xf5, 0xf7, 0xfb, 0x75, 0x4c, 0xfe, 0xdf, 0xf6, 0xc1, 0x5a, 0x49, 0xa0, 0xf1, 0x3d, 0x39,
    0x51, 0xbd, 0xca, 0x16, 0x22, 0x1a, 0x00, 0x05, 0xdf, 0xb2, 0xfa, 0xbf, 0x8d, 0x6c, 0x25, 0x70,
    0x8d, 0x69, 0xf2, 0xe4, 0xf5, 0xd7, 0x2e, 0xd4, 0x65, 0x46, 0xe3, 0xe8, 0x36, 0x3e, 0x63, 0x8f,
    0xed, 0xd4, 0xb7, 0xde, 0x73, 0xf3, 0x5b, 0xb4, 0x32, 0x7c, 0xcd, 0xc9, 0x42, 0xa3, 0xd9, 0x5f,
    0x00, 0x00, 0x00, 0x00, 0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00, 0x04, 0x00, 0x12, 0x01,
    0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x32, 0x01, 0x02, 0x00, 0x14, 0x00,
    0x00, 0x00, 0xb2, 0x00, 0x00, 0x00, 0x69, 0x87, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3e, 0x00,
    0x00, 0x00, 0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x02, 0x00, 0x03, 0x90, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00, 0x92, 0x00, 0x00, 0x00,
    0x11, 0x90, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0xa6, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x4e, 0x00, 0x00, 0x00, 0x02, 0x00,
    0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0xd2, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x45, 0x00, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0xea, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x30, 0x32, 0x33, 0x3a, 0x30, 0x37, 0x3a, 0x31, 0x35,
    0x20, 0x31, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x34, 0x37, 0x00, 0x2b, 0x30, 0x32, 0x3a, 0x30, 0x30,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x30, 0x30, 0x31, 0x3a, 0x30, 0x32, 0x3a, 0x30, 0x33,
    0x20, 0x30, 0x34, 0x3a, 0x30, 0x35, 0x3a, 0x30, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x0b, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x02, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xee, 0x02,
    0x00, 0x00, 0x64, 0x00, 0x00, 0x00,
};

static void test_exif_heif(void) {
    ad_exif_t ex;
    CHECK(ad_exif_parse_heif(heif_fixture, sizeof(heif_fixture), &ex) == 0);
    /* fixture TIFF carries +02:00: offset applied like JPEG */
    CHECK(ex.has_original && ex.original_epoch == 1689422387LL);
    CHECK(ex.has_gps);
    CHECK(near(ex.latitude, 48.0 + 12.0 / 60.0 + 30.0 / 3600.0));
    CHECK(near(ex.longitude, 2.0 + 21.0 / 60.0 + 7.5 / 3600.0));
    CHECK(ex.orientation == 6);
    /* JPEG parser refuses the container, HEIF parser refuses JPEG */
    CHECK(ad_exif_parse_jpeg(heif_fixture, sizeof(heif_fixture), &ex) == -1);
    {
        unsigned char jpg[1024];
        size_t n = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06",
                                      6, false, jpg, sizeof(jpg));
        CHECK(n > 0);
        CHECK(ad_exif_parse_heif(jpg, n, &ex) == -1);
        CHECK(ad_exif_parse_heif(NULL, n, &ex) == -1);
        CHECK(ad_exif_parse_heif(jpg, n, NULL) == -1);
    }
    /* truncations at every structural boundary read absent */
    static const size_t cuts[] = {0, 8, 28, 40, 73, 107, 142, 200, 409, 600, 880, 1000};
    for (size_t i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
        if (cuts[i] < sizeof(heif_fixture))
            CHECK(ad_exif_parse_heif(heif_fixture, cuts[i], &ex) == -1);
    }
    {
        unsigned char mut[sizeof(heif_fixture)];
        /* brand gate: mp4 major brand */
        memcpy(mut, heif_fixture, sizeof(mut));
        memcpy(mut + 8, "mp42", 4);
        memcpy(mut + 16, "mp42", 4);
        memcpy(mut + 20, "isom", 4);
        CHECK(ad_exif_parse_heif(mut, sizeof(mut), &ex) == -1);
        /* Exif item renamed to XMP: no Exif item resolves */
        memcpy(mut, heif_fixture, sizeof(mut));
        unsigned char *xp = NULL;
        for (size_t k = 0; k + 4 <= sizeof(mut); k++) {
            if (memcmp(mut + k, "Exif", 4) == 0) {
                xp = mut + k;
                break;
            }
        }
        CHECK(xp != NULL);
        memcpy(xp, "XMP ", 4);
        CHECK(ad_exif_parse_heif(mut, sizeof(mut), &ex) == -1);
        /* iloc extent pushed beyond the buffer: absent, not clamped.
         * The fixture's Exif extent offset (880 = 0x00000370) sits
         * in item 2's iloc entry; flip its top byte. */
        memcpy(mut, heif_fixture, sizeof(mut));
        {
            bool flipped = false;
            for (size_t k = 0; k + 4 <= 200 && k + 4 <= sizeof(mut); k++) {
                if (mut[k] == 0x00 && mut[k + 1] == 0x00 && mut[k + 2] == 0x03 &&
                    mut[k + 3] == 0x70) {
                    mut[k] ^= 0xff;
                    flipped = true;
                    break;
                }
            }
            CHECK(flipped);
        }
        CHECK(ad_exif_parse_heif(mut, sizeof(mut), &ex) == -1);
        /* meta box type corrupted: no meta found, absent */
        memcpy(mut, heif_fixture, sizeof(mut));
        memcpy(mut + 32, "xxxx", 4);
        CHECK(ad_exif_parse_heif(mut, sizeof(mut), &ex) == -1);
    }
    printf("exif heif ok\n");
}

/* Minimal ISOBMFF builder for HEIF parser branch coverage: every
 * version/knob the walker distinguishes (infe v2/v3, iinf v0/v1,
 * iloc v0/v1/v2 incl. construction_method + extent_index,
 * largesize meta, size-0 and truncated boxes). TIFF payload is
 * sliced from the JPEG builder's output so both parsers share
 * one TIFF source of truth. */
typedef struct {
    unsigned char b[16384];
    size_t n;
} hx_t;

static void hx_bytes(hx_t *h, const void *p, size_t n) {
    memcpy(h->b + h->n, p, n);
    h->n += n;
}
static void hx_u32(hx_t *h, uint32_t v) {
    unsigned char t[4] = {(unsigned char)(v >> 24), (unsigned char)(v >> 16),
                          (unsigned char)(v >> 8), (unsigned char)v};
    hx_bytes(h, t, 4);
}
static void hx_u16(hx_t *h, uint16_t v) {
    unsigned char t[2] = {(unsigned char)(v >> 8), (unsigned char)v};
    hx_bytes(h, t, 2);
}
static void hx_tag(hx_t *h, const char *t) { hx_bytes(h, t, 4); }
/* box with size32 patched by the caller at `at` (current length) */
static size_t hx_box_begin(hx_t *h, const char *type, bool largesize) {
    size_t at = h->n;
    if (largesize) {
        hx_u32(h, 1);
        hx_tag(h, type);
        hx_u32(h, 0);
        hx_u32(h, 0); /* largesize placeholder */
    } else {
        hx_u32(h, 0);
        hx_tag(h, type);
    }
    return at;
}
static void hx_box_end(hx_t *h, size_t at, bool largesize) {
    uint64_t sz = h->n - at;
    if (largesize) {
        for (int i = 0; i < 8; i++)
            h->b[at + 8 + (size_t)i] = (unsigned char)(sz >> (56 - 8 * i));
    } else {
        h->b[at] = (unsigned char)(sz >> 24);
        h->b[at + 1] = (unsigned char)(sz >> 16);
        h->b[at + 2] = (unsigned char)(sz >> 8);
        h->b[at + 3] = (unsigned char)sz;
    }
}

/* TIFF payload from the JPEG builder (APP1 slice). */
static size_t hx_tiff(unsigned char *out, size_t cap) {
    unsigned char jpg[1024];
    size_t n = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06", 6,
                                  false, jpg, sizeof(jpg));
    CHECK(n > 12);
    uint32_t seglen = ((uint32_t)jpg[4] << 8) | jpg[5];
    CHECK(seglen >= 8 && 12 + (seglen - 8) <= n && seglen - 8 <= cap);
    memcpy(out, jpg + 12, seglen - 8);
    return seglen - 8;
}

typedef struct {
    unsigned iloc_ver;     /* 0,1,2 */
    unsigned infe_ver;     /* 2,3 */
    unsigned iinf_ver;     /* 0,1 */
    unsigned isz;          /* iloc extent_index size (v1 only matters) */
    bool meta_large;       /* largesize meta box */
    bool exif_prefix8;     /* 8-byte TIFF prefix (libheif shape) vs none */
    bool include_exif;     /* iloc carries the Exif item */
    bool mdat_first;       /* mdat before meta: walker must refuse */
    uint16_t exif_dri;     /* data_reference_index for the Exif item */
    bool no_tiff_magic;    /* payload is zeroes (no TIFF header) */
    bool short_first_infe; /* first infe ends before its type field */
    size_t iloc_cap;       /* emit only this many iloc body bytes (0 = full) */
} hx_cfg_t;

/* Assemble a minimal HEIF: ftyp, [free], meta{iloc,iinf}, mdat,
 * exif payload. Returns total length. */
static size_t hx_build(hx_t *h, const hx_cfg_t *cfg) {
    static const unsigned char img[16] = {0};
    unsigned char tiff[512];
    size_t tiff_len = hx_tiff(tiff, sizeof(tiff));
    unsigned char payload[600];
    size_t pay_len = 0;
    if (!cfg->no_tiff_magic) {
        if (cfg->exif_prefix8) {
            memset(payload, 0, 8);
            pay_len = 8;
        }
        memcpy(payload + pay_len, tiff, tiff_len);
        pay_len += tiff_len;
    } else {
        memset(payload, 0, sizeof(payload));
        pay_len = 64;
    }
    memset(h, 0, sizeof(*h));
    /* ftyp: major heic, minor 0, compat mif1+heic */
    size_t ftyp_at = hx_box_begin(h, "ftyp", false);
    hx_tag(h, "heic");
    hx_u32(h, 0);
    hx_tag(h, "mif1");
    hx_tag(h, "heic");
    hx_box_end(h, ftyp_at, false);
    if (cfg->mdat_first) {
        size_t mdat_at = hx_box_begin(h, "mdat", false);
        hx_bytes(h, img, sizeof(img));
        hx_box_end(h, mdat_at, false);
    }
    /* meta children sizes are field-width-fixed, so iloc can be
     * emitted with placeholder offsets and patched afterwards */
    size_t meta_at = hx_box_begin(h, "meta", cfg->meta_large);
    hx_u32(h, 0); /* fullbox */
    /* iloc payload is assembled in a scratch buffer first so
     * iloc_cap can truncate it mid-structure (the box size then
     * honestly ends where the bytes end, and the following iinf
     * box still parses -- the shape a bounds check must survive) */
    hx_t ih;
    memset(&ih, 0, sizeof(ih));
    {
        unsigned char vf[4] = {(unsigned char)cfg->iloc_ver, 0, 0, 0};
        hx_bytes(&ih, vf, 4);
    }
    {
        unsigned char szb[2] = {(unsigned char)((4 << 4) | 4),
                                (unsigned char)((4 << 4) | (cfg->isz & 15))};
        hx_bytes(&ih, szb, 2);
    }
    uint32_t nitems = cfg->include_exif ? 2 : 1;
    if (cfg->iloc_ver < 2)
        hx_u16(&ih, (uint16_t)nitems);
    else
        hx_u32(&ih, nitems);
    size_t ent1_off_at = 0, ent2_off_at = 0;
    for (uint32_t it = 0; it < nitems; it++) {
        uint32_t iid = it + 1;
        if (cfg->iloc_ver < 2)
            hx_u16(&ih, (uint16_t)iid);
        else
            hx_u32(&ih, iid);
        if (cfg->iloc_ver == 1)
            hx_u16(&ih, 0); /* construction_method */
        hx_u16(&ih, (it == 1) ? cfg->exif_dri : 0);
        hx_u32(&ih, 0); /* base_offset */
        hx_u16(&ih, 1); /* extent_count */
        if (cfg->iloc_ver == 1 && cfg->isz)
            hx_bytes(&ih, img, cfg->isz); /* extent_index */
        size_t *slot = (it == 0) ? &ent1_off_at : &ent2_off_at;
        *slot = ih.n;
        hx_u32(&ih, 0); /* extent_offset placeholder */
        hx_u32(&ih, (it == 1) ? (uint32_t)pay_len : (uint32_t)sizeof(img));
    }
    {
        size_t emit = ih.n;
        if (cfg->iloc_cap && cfg->iloc_cap < emit)
            emit = cfg->iloc_cap;
        size_t iloc_at = hx_box_begin(h, "iloc", false);
        hx_bytes(h, ih.b, emit);
        hx_box_end(h, iloc_at, false);
        /* translate patch slots into h coordinates (only slots
         * that survive truncation get patched below) */
        size_t iloc_body_at = iloc_at + 8;
        ent1_off_at = ent1_off_at < emit ? iloc_body_at + ent1_off_at : (size_t)-1;
        ent2_off_at = ent2_off_at < emit ? iloc_body_at + ent2_off_at : (size_t)-1;
    }
    /* iinf */
    size_t iinf_at = hx_box_begin(h, "iinf", false);
    {
        unsigned char vf[4] = {(unsigned char)cfg->iinf_ver, 0, 0, 0};
        hx_bytes(h, vf, 4);
    }
    if (cfg->iinf_ver == 0)
        hx_u16(h, (uint16_t)nitems);
    else
        hx_u32(h, nitems);
    for (uint32_t it = 0; it < nitems; it++) {
        size_t infe_at = hx_box_begin(h, "infe", false);
        unsigned char vf[4] = {(unsigned char)cfg->infe_ver, 0, 0, 0};
        hx_bytes(h, vf, 4);
        uint32_t iid = it + 1;
        if (cfg->infe_ver == 2)
            hx_u16(h, (uint16_t)iid);
        else
            hx_u32(h, iid);
        if (it == 0 && cfg->short_first_infe) {
            hx_box_end(h, infe_at, false);
            continue;
        }
        hx_u16(h, 0); /* protection */
        hx_tag(h, it == 1 ? "Exif" : "hvc1");
        hx_bytes(h, "", 1); /* item_name NUL */
        hx_box_end(h, infe_at, false);
    }
    hx_box_end(h, iinf_at, false);
    hx_box_end(h, meta_at, cfg->meta_large);
    if (!cfg->mdat_first) {
        size_t mdat_at = hx_box_begin(h, "mdat", false);
        hx_bytes(h, img, sizeof(img));
        hx_box_end(h, mdat_at, false);
    }
    size_t img_off = ent1_off_at ? 0 : 0;
    (void)img_off;
    /* patch extent offsets: image payload follows its mdat header;
     * find mdat payload start by scanning for our zero run is
     * fragile -- instead record it during assembly */
    /* (offsets patched by caller-visible slots below) */
    size_t exif_off = h->n;
    /* image extent = the 16 zero bytes after the (single) mdat header:
     * locate via stored slot math: re-scan boxes cheaply */
    {
        size_t pos = 0;
        size_t mdat_body = 0;
        while (pos + 8 <= h->n) {
            uint32_t sz = ((uint32_t)h->b[pos] << 24) | ((uint32_t)h->b[pos + 1] << 16) |
                          ((uint32_t)h->b[pos + 2] << 8) | h->b[pos + 3];
            size_t hdr = 8;
            if (sz == 1) {
                uint64_t s64 = 0;
                for (int i = 0; i < 8; i++)
                    s64 = (s64 << 8) | h->b[pos + 8 + (size_t)i];
                sz = (uint32_t)s64;
                hdr = 16;
            }
            if (memcmp(h->b + pos + 4, "mdat", 4) == 0) {
                mdat_body = pos + hdr;
                break;
            }
            if (sz == 0)
                break;
            pos += sz;
        }
        CHECK(mdat_body != 0);
        if (ent1_off_at != (size_t)-1) {
            h->b[ent1_off_at] = (unsigned char)(mdat_body >> 24);
            h->b[ent1_off_at + 1] = (unsigned char)(mdat_body >> 16);
            h->b[ent1_off_at + 2] = (unsigned char)(mdat_body >> 8);
            h->b[ent1_off_at + 3] = (unsigned char)mdat_body;
        }
    }
    if (cfg->include_exif && ent2_off_at != (size_t)-1) {
        h->b[ent2_off_at] = (unsigned char)(exif_off >> 24);
        h->b[ent2_off_at + 1] = (unsigned char)(exif_off >> 16);
        h->b[ent2_off_at + 2] = (unsigned char)(exif_off >> 8);
        h->b[ent2_off_at + 3] = (unsigned char)exif_off;
    }
    hx_bytes(h, payload, pay_len);
    return h->n;
}

static void test_exif_heif_variants(void) {
    static hx_t h;
    ad_exif_t ex;
    hx_cfg_t base = {0, 2, 0, 0, false, false, true, false, 0, false, false, 0};
    size_t n;

    /* baseline v0/v2/v0, no prefix */
    n = hx_build(&h, &base);
    CHECK(ad_exif_parse_heif(h.b, n, &ex) == 0);
    CHECK(ex.has_original && ex.original_epoch == 1689422387LL && ex.has_gps);

    /* iloc v1 + construction_method + extent_index(2) */
    {
        hx_cfg_t c = base;
        c.iloc_ver = 1;
        c.isz = 2;
        n = hx_build(&h, &c);
        CHECK(ad_exif_parse_heif(h.b, n, &ex) == 0 && ex.has_gps);
    }
    /* iloc v2 + infe v3 + iinf v1 (32-bit counts/IDs) */
    {
        hx_cfg_t c = base;
        c.iloc_ver = 2;
        c.infe_ver = 3;
        c.iinf_ver = 1;
        n = hx_build(&h, &c);
        CHECK(ad_exif_parse_heif(h.b, n, &ex) == 0 && ex.has_gps);
    }
    /* largesize meta box */
    {
        hx_cfg_t c = base;
        c.meta_large = true;
        c.exif_prefix8 = true;
        n = hx_build(&h, &c);
        CHECK(ad_exif_parse_heif(h.b, n, &ex) == 0 && ex.has_gps);
    }
    /* no Exif item in iloc */
    {
        hx_cfg_t c = base;
        c.include_exif = false;
        n = hx_build(&h, &c);
        CHECK(ad_exif_parse_heif(h.b, n, &ex) == -1);
    }
    /* data_reference_index != 0: absent, never followed */
    {
        hx_cfg_t c = base;
        c.exif_dri = 1;
        n = hx_build(&h, &c);
        CHECK(ad_exif_parse_heif(h.b, n, &ex) == -1);
    }
    /* payload without TIFF magic */
    {
        hx_cfg_t c = base;
        c.no_tiff_magic = true;
        n = hx_build(&h, &c);
        CHECK(ad_exif_parse_heif(h.b, n, &ex) == -1);
    }
    /* mdat before meta: refused */
    {
        hx_cfg_t c = base;
        c.mdat_first = true;
        n = hx_build(&h, &c);
        CHECK(ad_exif_parse_heif(h.b, n, &ex) == -1);
    }
    /* truncations inside iloc/iinf structures */
    n = hx_build(&h, &base);
    {
        static const size_t cuts[] = {30, 60, 90, 120, 150, 180, 210, 240};
        for (size_t i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++)
            if (cuts[i] < n)
                CHECK(ad_exif_parse_heif(h.b, cuts[i], &ex) == -1);
    }
    /* iloc version 3 byte: rejected */
    {
        unsigned char mut[16384];
        size_t m = hx_build(&h, &base);
        memcpy(mut, h.b, m);
        /* iloc version byte follows "iloc" tag */
        unsigned char *ip = NULL;
        for (size_t k = 0; k + 4 <= m; k++)
            if (memcmp(mut + k, "iloc", 4) == 0) {
                ip = mut + k;
                break;
            }
        CHECK(ip != NULL);
        ip[4] = 3;
        CHECK(ad_exif_parse_heif(mut, m, &ex) == -1);
    }
    /* ftyp size==0 (to EOF): meta never reached */
    {
        unsigned char mut[16384];
        size_t m = hx_build(&h, &base);
        memcpy(mut, h.b, m);
        memset(mut, 0, 4);
        CHECK(ad_exif_parse_heif(mut, m, &ex) == -1);
    }
    /* jpeg entry NULL-out guard */
    {
        unsigned char jpg[1024];
        size_t jn = build_exif_fixture(true, "2023:07:15 13:59:47", "+02:00", "2001:02:03 04:05:06",
                                       6, false, jpg, sizeof(jpg));
        CHECK(ad_exif_parse_jpeg(jpg, jn, NULL) == -1);
    }
    printf("exif heif variants ok\n");
}

/* Bounds-branch coverage for the ISOBMFF walker: shrink boxes by
 * their size fields (the walk clamps to parent extents, so a
 * lying size, not file truncation, reaches the inner bounds
 * checks) and corrupt version/identity fields. */
static unsigned char *hx_find(unsigned char *buf, size_t n, const char *tag, size_t from) {
    for (size_t k = from; k + 4 <= n; k++)
        if (memcmp(buf + k, tag, 4) == 0)
            return buf + k;
    return NULL;
}

static void hx_set_box_size(unsigned char *tagp, uint32_t size) {
    unsigned char *sz = tagp - 4;
    sz[0] = (unsigned char)(size >> 24);
    sz[1] = (unsigned char)(size >> 16);
    sz[2] = (unsigned char)(size >> 8);
    sz[3] = (unsigned char)size;
}

static void test_exif_heif_bounds(void) {
    static hx_t h;
    static unsigned char mut[16384];
    ad_exif_t ex;
    hx_cfg_t base = {0, 2, 0, 0, false, false, true, false, 0, false, false, 0};
    size_t n = hx_build(&h, &base);
    CHECK(ad_exif_parse_heif(h.b, n, &ex) == 0);

    /* iloc body walked at every truncation width (v0): the box
     * honestly ends mid-structure and iinf still follows, so
     * each bounds check inside the iloc walk is what fires */
    {
        static const size_t caps[] = {2, 4, 6, 9, 11, 13, 15, 17, 20, 25};
        for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
            hx_cfg_t c = base;
            c.iloc_cap = caps[i];
            size_t m = hx_build(&h, &c);
            CHECK(ad_exif_parse_heif(h.b, m, &ex) == -1);
        }
    }
    /* iloc v2 truncated count/iid reads */
    {
        static const size_t caps[] = {8, 12};
        for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
            hx_cfg_t c = base;
            c.iloc_ver = 2;
            c.iloc_cap = caps[i];
            size_t m = hx_build(&h, &c);
            CHECK(ad_exif_parse_heif(h.b, m, &ex) == -1);
        }
    }
    /* iloc v1 truncated construction_method + extent_index */
    {
        static const size_t caps[] = {11, 21};
        for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
            hx_cfg_t c = base;
            c.iloc_ver = 1;
            c.isz = 2;
            c.iloc_cap = caps[i];
            size_t m = hx_build(&h, &c);
            CHECK(ad_exif_parse_heif(h.b, m, &ex) == -1);
        }
    }
    /* iinf body/count bounds (v0 and v1 counts) */
    {
        unsigned char *tagp = hx_find(h.b, n, "iinf", 0);
        CHECK(tagp != NULL);
        static const uint32_t sizes[] = {10, 13};
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
            memcpy(mut, h.b, n);
            hx_set_box_size(tagp + (mut - h.b), sizes[i]);
            CHECK(ad_exif_parse_heif(mut, n, &ex) == -1);
        }
        hx_cfg_t c = base;
        c.iinf_ver = 1;
        size_t m = hx_build(&h, &c);
        tagp = hx_find(h.b, m, "iinf", 0);
        CHECK(tagp != NULL);
        memcpy(mut, h.b, m);
        hx_set_box_size(tagp + (mut - h.b), 14); /* body=6: flags + 2 of 4 count bytes */
        CHECK(ad_exif_parse_heif(mut, m, &ex) == -1);
    }
    /* iinf entry_count lied (3 > present 2) with the Exif infe
     * renamed away: the walk exhausts boxes and ends quietly */
    {
        n = hx_build(&h, &base);
        unsigned char *tagp = hx_find(h.b, n, "iinf", 0);
        CHECK(tagp != NULL);
        memcpy(mut, h.b, n);
        /* count16 sits after fullbox flags at tag+4+4 */
        mut[(tagp - h.b) + 9] = 3;
        unsigned char *xp = hx_find(mut, n, "Exif", 0);
        CHECK(xp != NULL);
        memcpy(xp, "XMP ", 4);
        CHECK(ad_exif_parse_heif(mut, n, &ex) == -1);
    }
    /* first infe renamed (skipped, second found) and version-9 infe */
    {
        n = hx_build(&h, &base);
        unsigned char *tagp = hx_find(h.b, n, "infe", 0);
        CHECK(tagp != NULL);
        memcpy(mut, h.b, n);
        memcpy(tagp + (mut - h.b), "xxxx", 4);
        CHECK(ad_exif_parse_heif(mut, n, &ex) == 0 && ex.has_gps);
        memcpy(mut, h.b, n);
        /* infe version byte is the first body byte */
        mut[(tagp - h.b) + 4] = 9;
        CHECK(ad_exif_parse_heif(mut, n, &ex) == 0 && ex.has_gps);
    }
    /* first infe well-formed but too short to carry its type
     * field: skipped by the bounds check, second found */
    {
        hx_cfg_t c = base;
        c.short_first_infe = true;
        size_t m = hx_build(&h, &c);
        CHECK(ad_exif_parse_heif(h.b, m, &ex) == 0 && ex.has_gps);
    }
    /* iloc item id no longer matches the infe Exif id */
    {
        n = hx_build(&h, &base);
        unsigned char *tagp = hx_find(h.b, n, "iloc", 0);
        CHECK(tagp != NULL);
        memcpy(mut, h.b, n);
        /* v0 item2 iid at body+8+18: tag is body-4; iid2 at tag+4+8+18+1 */
        mut[(tagp - h.b) + 4 + 8 + 18 + 1] = 9;
        CHECK(ad_exif_parse_heif(mut, n, &ex) == -1);
    }
    /* meta box shrunk below its fullbox header */
    {
        unsigned char *tagp = hx_find(h.b, n, "meta", 0);
        CHECK(tagp != NULL);
        memcpy(mut, h.b, n);
        hx_set_box_size(tagp + (mut - h.b), 10);
        CHECK(ad_exif_parse_heif(mut, n, &ex) == -1);
    }
    /* largesize meta truncated inside its 16-byte header */
    {
        hx_cfg_t c = base;
        c.meta_large = true;
        size_t m = hx_build(&h, &c);
        size_t ftyp_end = 24;
        CHECK(m > ftyp_end + 12);
        CHECK(ad_exif_parse_heif(h.b, ftyp_end + 12, &ex) == -1);
    }
    /* Exif extent length shrunk to 6: TIFF magic inside, stream
     * too short for the TIFF guard */
    {
        n = hx_build(&h, &base);
        unsigned char *tagp = hx_find(h.b, n, "iloc", 0);
        CHECK(tagp != NULL);
        memcpy(mut, h.b, n);
        /* item2 extent_length (v0, 4-byte) ends the iloc box:
         * last 4 bytes before box end */
        uint32_t boxsize = ((uint32_t)mut[(tagp - h.b) - 4] << 24) |
                           ((uint32_t)mut[(tagp - h.b) - 3] << 16) |
                           ((uint32_t)mut[(tagp - h.b) - 2] << 8) | mut[(tagp - h.b) - 1];
        unsigned char *lenp = mut + (tagp - h.b) + 4 + (boxsize - 8) - 4;
        lenp[0] = 0;
        lenp[1] = 0;
        lenp[2] = 0;
        lenp[3] = 6;
        CHECK(ad_exif_parse_heif(mut, n, &ex) == -1);
    }
    printf("exif heif bounds ok\n");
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
    test_bytes_property();
    test_uri_roundtrip_property();
    test_basename_property();
    test_hex();
    test_buf_edges();
    test_buf_faults();
    test_path_limits();
    test_file_owner();
    test_exif_heif();
    test_exif_heif_variants();
    test_exif_heif_bounds();
    printf("test_util: all ok\n");
    return 0;
}
