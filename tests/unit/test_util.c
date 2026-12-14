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

int main(void) {
    test_sha256();
    test_buf();
    test_uri();
    test_path();
    test_segments();
    printf("test_util: all ok\n");
    return 0;
}
