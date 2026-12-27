#define _POSIX_C_SOURCE 200809L
#include "alldav/xml.h"
#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
#include <malloc.h>
#include <sys/resource.h>
/* Cap RLIMIT_AS at current VmSize + slack (arena trimmed first;
 * VmSize read with raw syscalls so the helper allocates nothing
 * after the trim). */
static void sx_cap_as(size_t slack, struct rlimit *save) {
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

static void sx_restore_as(struct rlimit *save) { CHECK(setrlimit(RLIMIT_AS, save) == 0); }

/* Leave `count` free chunks of request size `req` in the bins so
 * capped allocations of that class still succeed. Called uncapped. */
static void sx_stock(size_t req, int count) {
    void *ptrs[16];
    CHECK(count >= 0 && count <= 16);
    for (int i = 0; i < count; i++) {
        ptrs[i] = malloc(req);
        CHECK(ptrs[i] != NULL);
    }
    for (int i = 0; i < count; i++)
        free(ptrs[i]);
}

static void **sx_blks;
static size_t sx_nblk;

/* Allocate request-size blocks until failure under the cap, emptying
 * that chunk class for the capped call that follows. */
static void sx_drain(size_t req) {
    void *q;
    while ((q = malloc(req)) != NULL) {
        CHECK(sx_nblk < 100000);
        sx_blks[sx_nblk++] = q;
    }
    /* Eat the heap-top remainder below one 64-byte growth step so a
       later realloc cannot extend a live chunk in place into the
       top instead of failing. Chunk 64 is never a stocked class. */
    while ((q = malloc(56)) != NULL) {
        CHECK(sx_nblk < 100000);
        sx_blks[sx_nblk++] = q;
    }
    /* When the drained class is itself chunk 32, also eat the top
       below 32 bytes: the chunk-32 bins are empty at this point in
       every fixture that drains 16 (stocked chunk-32 blocks are
       either holds not yet released or not stocked at all), so a
       later chunk-32 calloc cannot be served from the top. */
    if (req == 16) {
        while ((q = malloc(24)) != NULL) {
            CHECK(sx_nblk < 100000);
            sx_blks[sx_nblk++] = q;
        }
    }
}

static void sx_undrain(void) {
    for (size_t i = 0; i < sx_nblk; i++)
        free(sx_blks[i]);
    sx_nblk = 0;
}

/* Sweep-drain every request class from 16 to 300000 (step 16) except
 * keep[] under a small cap, then restore the cap. The second pass
 * (sx_sweep_more, called under the final cap) consumes whatever the
 * intervening trim/cap calls left in the heap top. This is the
 * pattern that reliably starves one allocation class while the
 * kept classes keep succeeding, including realloc growth. */
static bool sx_skip(size_t sz, size_t keep_below, const size_t *keep, size_t nkeep) {
    if (sz < keep_below)
        return true;
    for (size_t k = 0; k < nkeep; k++)
        if (keep[k] == sz)
            return true;
    /* Sizes above 64 KiB are only drained when explicitly listed;
       otherwise stocked large chunks would be split-consumed. */
    if (sz > 65536)
        return true;
    return false;
}

static void sx_sweep(size_t keep_below, const size_t *keep, size_t nkeep, struct rlimit *save_as) {
    mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
    sx_cap_as(64 * 1024, save_as);
    for (size_t sz = 16; sz <= 300000; sz += 16) {
        if (sx_skip(sz, keep_below, keep, nkeep))
            continue;
        void *q;
        while ((q = malloc(sz)) != NULL) {
            CHECK(sx_nblk < 100000);
            sx_blks[sx_nblk++] = q;
        }
    }
    sx_restore_as(save_as);
}

/* Precise-count bin stocking: hold blocks uncapped, drain the
 * class under cap (empties bins; held blocks are live), then free
 * the holds so the bins contain exactly the held count. Used when
 * the target allocation must fail after N smaller allocations of
 * the same class succeed (decode buffers stay within their first
 * reserve, so no realloc growth is involved). */
static void *sx_holds[64];
static size_t sx_nholds;
/* Guards interleaved between held blocks stay allocated until
   sx_undrain (they live in sx_blks).  Since glibc 2.43 removed
   fastbin, adjacent freed blocks consolidate immediately and
   would merge into one larger free chunk that a realloc can
   expand into or a malloc can split twice-counted; pinning a
   live guard after every held block keeps each released block
   isolated so the modeled bin counts survive. */
static void sx_hold(size_t req, int count) {
    for (int i = 0; i < count; i++) {
        CHECK(sx_nholds < 64);
        sx_holds[sx_nholds] = malloc(req);
        CHECK(sx_holds[sx_nholds] != NULL);
        sx_nholds++;
        void *guard = malloc(16);
        CHECK(guard != NULL);
        CHECK(sx_nblk < 100000);
        sx_blks[sx_nblk++] = guard;
    }
}

static void sx_release_holds(void) {
    for (size_t i = 0; i < sx_nholds; i++)
        free(sx_holds[i]);
    sx_nholds = 0;
}

static void sx_sweep_more(size_t keep_below, const size_t *keep, size_t nkeep) {
    for (size_t sz = 16; sz <= 300000; sz += 16) {
        if (sx_skip(sz, keep_below, keep, nkeep))
            continue;
        void *q;
        while ((q = malloc(sz)) != NULL) {
            CHECK(sx_nblk < 100000);
            sx_blks[sx_nblk++] = q;
        }
    }
}
#endif

static void expect_ok(const char *doc, const char *root_local) {
    ad_xml_tree_t t;
    size_t pos = 0;
    CHECK(ad_xml_parse(doc, strlen(doc), NULL, &t, &pos) == 0);
    CHECK(t.root != NULL);
    if (root_local)
        CHECK(strcmp(t.root->local, root_local) == 0);
    ad_xml_free(&t);
}

static void expect_bad(const char *doc) {
    ad_xml_tree_t t;
    size_t pos = 0;
    CHECK(ad_xml_parse(doc, strlen(doc), NULL, &t, &pos) != 0);
}

static void test_basic(void) {
    const char *doc = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>"
                      "<D:propfind xmlns:D=\"DAV:\">"
                      "<D:prop><D:getetag/><D:displayname/></D:prop>"
                      "</D:propfind>";
    ad_xml_tree_t t;
    size_t pos = 0;
    CHECK(ad_xml_parse(doc, strlen(doc), NULL, &t, &pos) == 0);
    CHECK(strcmp(t.root->qname, "D:propfind") == 0);
    CHECK(strcmp(t.root->ns_uri, "DAV:") == 0);
    ad_xml_node_t *prop = ad_xml_child(&t.root[0], "prop");
    CHECK(prop && strcmp(prop->ns_uri, "DAV:") == 0);
    ad_xml_node_t *etag = ad_xml_child(prop, "getetag");
    CHECK(etag);
    ad_xml_free(&t);
    printf("xml basic ok\n");
}

static void test_text_and_refs(void) {
    const char *doc = "<x:a xmlns:x=\"urn:t\">Tom &amp; Jerry &lt;3 &#65;&#x42;</x:a>";
    ad_xml_tree_t t;
    CHECK(ad_xml_parse(doc, strlen(doc), NULL, &t, NULL) == 0);
    CHECK(strcmp(ad_xml_text(t.root), "Tom & Jerry <3 AB") == 0);
    ad_xml_free(&t);

    /* attribute entity decoding */
    const char *doc2 = "<x:a xmlns:x=\"urn:t\" href=\"a&amp;b\"/>";
    CHECK(ad_xml_parse(doc2, strlen(doc2), NULL, &t, NULL) == 0);
    CHECK(strcmp(ad_xml_attr(t.root, "href"), "a&b") == 0);
    ad_xml_free(&t);
    printf("xml text/refs ok\n");
}

static void test_rejects(void) {
    expect_bad("<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><a>&xxe;</a>");
    expect_bad("<a>&undefined;</a>");
    expect_bad("<a><b></a></b>");
    expect_bad("<a><b>");
    expect_bad("<a/><b/>");
    expect_bad("<a><?pi data?></a>");
    /* comments are accepted and discarded (real clients emit
     * them - the iOS SEARCH body carries section banners), but
     * malformed ones still reject: "--" inside the body, an
     * unterminated comment, and a terminator that is not "-->" */
    {
        ad_xml_tree_t t;
        const char *doc = "<a><!-- banner --><b>x</b><!-- tail --></a>";
        CHECK(ad_xml_parse(doc, strlen(doc), NULL, &t, NULL) == 0);
        CHECK(strcmp(ad_xml_text(t.root->first_child), "x") == 0);
        ad_xml_free(&t);
        /* comment as the only content */
        const char *doc2 = "<a><!-- only --></a>";
        CHECK(ad_xml_parse(doc2, strlen(doc2), NULL, &t, NULL) == 0);
        CHECK(t.root->first_child == NULL);
        ad_xml_free(&t);
        /* comment before the root element */
        const char *doc3 = "<!-- pre --><a/>";
        CHECK(ad_xml_parse(doc3, strlen(doc3), NULL, &t, NULL) == 0);
        ad_xml_free(&t);
    }
    expect_bad("<a><!-- bad -- body --></a>");
    expect_bad("<a><!-- unterminated</a>");
    expect_bad("<a><!-- x -- ></a>");
    expect_bad("<a><![CDATA[raw]]></a>");
    expect_bad("<a>&#xD800;</a>");
    expect_bad("<a>&#0;</a>");
    expect_bad("");
    expect_bad("not xml");
    expect_bad("<>");
    expect_bad("<a href=noquotes/>");
    printf("xml rejects ok\n");
}

static void test_limits(void) {
    /* depth */
    char deep[4096];
    int n = 0;
    for (int i = 0; i < 40; i++)
        n += sprintf(deep + n, "<a>");
    for (int i = 0; i < 40; i++)
        n += sprintf(deep + n, "</a>");
    expect_bad(deep);

    /* nodes */
    ad_xml_limits_t lim = ad_xml_limits_default;
    lim.max_nodes = 5;
    const char *doc = "<r><a/><a/><a/><a/><a/></r>";
    ad_xml_tree_t t;
    CHECK(ad_xml_parse(doc, strlen(doc), &lim, &t, NULL) != 0);

    /* text cap */
    lim = ad_xml_limits_default;
    lim.max_text = 4;
    CHECK(ad_xml_parse("<r>12345</r>", 12, &lim, &t, NULL) != 0);
    printf("xml limits ok\n");
}

static void test_writer(void) {
    ad_buf_t b;
    ad_buf_init(&b);
    ad_xmlw_t w;
    ad_xmlw_init(&w, &b);
    const char *attrs[] = {"href", "a\"b&c", NULL};
    CHECK(ad_xmlw_element_open(&w, "D:multistatus", NULL) == 0);
    CHECK(ad_xmlw_element_empty(&w, "D:response", attrs) == 0);
    CHECK(ad_xmlw_element_open(&w, "D:prop", NULL) == 0);
    CHECK(ad_xmlw_text(&w, "x<y>&z") == 0);
    CHECK(ad_xmlw_element_close(&w, "D:prop") == 0);
    CHECK(ad_xmlw_element_close(&w, "D:multistatus") == 0);
    CHECK(ad_xmlw_done(&w) == 0);
    const char *expect = "<D:multistatus><D:response href=\"a&quot;b&amp;c\"/>"
                         "<D:prop>x&lt;y&gt;&amp;z</D:prop></D:multistatus>";
    CHECK(strcmp(b.data, expect) == 0);
    /* round-trip through parser */
    ad_xml_tree_t t;
    CHECK(ad_xml_parse(b.data, b.len, NULL, &t, NULL) == 0);
    CHECK(strcmp(t.root->local, "multistatus") == 0);
    ad_xml_node_t *resp = ad_xml_child(t.root, "response");
    CHECK(resp && strcmp(ad_xml_attr(resp, "href"), "a\"b&c") == 0);
    ad_xml_free(&t);
    ad_buf_free(&b);
    printf("xml writer ok\n");
}

static void test_typical_dav_bodies(void) {
    expect_ok("<D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>", "propfind");
    expect_ok("<D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop>"
              "<D:displayname>My Cal</D:displayname></D:prop></D:set></D:propertyupdate>",
              "propertyupdate");
    expect_ok("<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">"
              "<D:prop><D:getetag/><C:calendar-data/></D:prop>"
              "<C:filter><C:comp-filter name=\"VCALENDAR\">"
              "<C:comp-filter name=\"VEVENT\"><C:time-range start=\"20260101T000000Z\" "
              "end=\"20260201T000000Z\"/></C:comp-filter></C:comp-filter></C:filter>"
              "</C:calendar-query>",
              "calendar-query");
    printf("xml dav bodies ok\n");
}

static void test_charrefs(void) {
    ad_xml_tree_t t;
    /* 2-byte (U+00E9), 3-byte (U+20AC), 4-byte (U+1F600) numeric refs */
    CHECK(ad_xml_parse("<x:a xmlns:x=\"urn:t\">&#233;&#8364;&#128512;</x:a>", 49, NULL, &t, NULL) ==
          0);
    CHECK(strcmp(ad_xml_text(t.root), "\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80") == 0);
    ad_xml_free(&t);
    /* hex refs, lowercase and uppercase X and digits */
    CHECK(ad_xml_parse("<a>&#xe9;&#X41;&#x4A;</a>", 25, NULL, &t, NULL) == 0);
    CHECK(strcmp(ad_xml_text(t.root), "\xc3\xa9"
                                      "AJ") == 0);
    ad_xml_free(&t);
    /* every predefined entity in text and in an attribute */
    CHECK(ad_xml_parse("<a>&lt;&gt;&amp;&quot;&apos;</a>", 32, NULL, &t, NULL) == 0);
    CHECK(strcmp(ad_xml_text(t.root), "<>&\"\'") == 0);
    ad_xml_free(&t);
    CHECK(ad_xml_parse("<a h=\"&lt;&gt;&amp;&quot;&apos;\"/>", 34, NULL, &t, NULL) == 0);
    CHECK(strcmp(ad_xml_attr(t.root, "h"), "<>&\"\'") == 0);
    ad_xml_free(&t);
    /* rejected references: empty, non-digit, bare digits missing, out of range */
    expect_bad("<a>&#;</a>");
    expect_bad("<a>&#x;</a>");
    expect_bad("<a>&#12a;</a>");
    expect_bad("<a>&#x110000;</a>");
    expect_bad("<a>&#99999999999999999999;</a>");
    expect_bad("<a>&amp</a>");
    expect_bad("<a>&;</a>");
    printf("xml charrefs ok\n");
}

static void test_markup_edges(void) {
    ad_xml_tree_t t;
    size_t pos = 0;
    /* single-quoted attribute values */
    CHECK(ad_xml_parse("<a h='v1' h2=\"v2\"/>", 19, NULL, &t, NULL) == 0);
    CHECK(strcmp(ad_xml_attr(t.root, "h"), "v1") == 0);
    CHECK(strcmp(ad_xml_attr(t.root, "h2"), "v2") == 0);
    ad_xml_free(&t);
    /* many attributes force arena array growth past the initial capacity */
    char many[1024];
    int n = sprintf(many, "<r");
    for (int i = 0; i < 12; i++)
        n += sprintf(many + n, " a%d=\"v%d\"", i, i);
    n += sprintf(many + n, "/>");
    CHECK(ad_xml_parse(many, (size_t)n, NULL, &t, NULL) == 0);
    CHECK(t.root->nattr == 12);
    CHECK(strcmp(ad_xml_attr(t.root, "a11"), "v11") == 0);
    ad_xml_free(&t);
    /* text split by a child element concatenates in document order */
    CHECK(ad_xml_parse("<p>one<b/>two</p>", 17, NULL, &t, NULL) == 0);
    CHECK(strcmp(ad_xml_text(t.root), "onetwo") == 0);
    ad_xml_free(&t);
    /* whitespace around '=' and before '>' */
    CHECK(ad_xml_parse("<a  h = \"v\"  />", 15, NULL, &t, NULL) == 0);
    CHECK(strcmp(ad_xml_attr(t.root, "h"), "v") == 0);
    ad_xml_free(&t);
    /* trailing whitespace after the root is fine; leading text is not */
    CHECK(ad_xml_parse("<a/>  \n ", 8, NULL, &t, NULL) == 0);
    ad_xml_free(&t);
    expect_bad("junk<a/>");
    /* mismatched end tag reports the position of the end tag */
    CHECK(ad_xml_parse("<a><b></a>", 10, NULL, &t, &pos) != 0);
    CHECK(pos == 6);
    /* error position is reported for a bad attribute too */
    CHECK(ad_xml_parse("<a h=no/>", 9, NULL, &t, &pos) != 0);
    CHECK(pos > 3);
    printf("xml markup edges ok\n");
}

static void test_prolog_and_ns(void) {
    ad_xml_tree_t t;
    /* UTF-8 BOM before the declaration and before a bare root */
    const char *bom_decl = "\xef\xbb\xbf<?xml version=\"1.0\"?><r/>";
    CHECK(ad_xml_parse(bom_decl, strlen(bom_decl), NULL, &t, NULL) == 0);
    ad_xml_free(&t);
    const char *bom_root = "\xef\xbb\xbf<r/>";
    CHECK(ad_xml_parse(bom_root, strlen(bom_root), NULL, &t, NULL) == 0);
    ad_xml_free(&t);
    /* unterminated declaration is an error */
    expect_bad("<?xml version=\"1.0\"<r/>");
    /* default namespace applies to unprefixed elements */
    CHECK(ad_xml_parse("<r xmlns=\"urn:d\"><c/></r>", 25, NULL, &t, NULL) == 0);
    CHECK(strcmp(t.root->ns_uri, "urn:d") == 0);
    ad_xml_node_t *c = ad_xml_child(t.root, "c");
    CHECK(c && strcmp(c->ns_uri, "urn:d") == 0);
    ad_xml_free(&t);
    /* prefixed redeclaration shadows the outer binding for its subtree */
    const char *doc = "<x:r xmlns:x=\"urn:1\"><x:c xmlns:x=\"urn:2\"/><x:d/></x:r>";
    CHECK(ad_xml_parse(doc, strlen(doc), NULL, &t, NULL) == 0);
    ad_xml_node_t *cc = ad_xml_child(t.root, "c");
    CHECK(cc && strcmp(cc->ns_uri, "urn:2") == 0);
    ad_xml_node_t *dd = ad_xml_child(t.root, "d");
    CHECK(dd && strcmp(dd->ns_uri, "urn:1") == 0);
    ad_xml_free(&t);
    /* empty prefixed undeclaration is invalid; empty default is legal */
    expect_bad("<x:r xmlns:x=\"\"/>");
    CHECK(ad_xml_parse("<r xmlns=\"\"/>", 13, NULL, &t, NULL) == 0);
    ad_xml_free(&t);
    /* undeclared prefix resolves to the empty namespace, not an error */
    CHECK(ad_xml_parse("<u:r/>", 6, NULL, &t, NULL) == 0);
    CHECK(strcmp(t.root->ns_uri, "") == 0);
    ad_xml_free(&t);
    /* NULL lookups are safe */
    CHECK(ad_xml_child(NULL, "x") == NULL);
    CHECK(ad_xml_child_ns(NULL, "urn:x", "y") == NULL);
    CHECK(strcmp(ad_xml_text(NULL), "") == 0);
    CHECK(ad_xml_attr(NULL, "h") == NULL);
    /* limits above the hard caps are rejected before scanning */
    ad_xml_limits_t lim = ad_xml_limits_default;
    lim.max_depth = AD_XML_MAX_DEPTH + 1;
    size_t pos = 0;
    CHECK(ad_xml_parse("<r/>", 4, &lim, &t, &pos) != 0);
    CHECK(pos == 0);
    /* input shorter than the declaration probe */
    expect_bad("<?x");
    printf("xml prolog/ns ok\n");
}

static void test_writer_edges(void) {
    ad_buf_t b;
    ad_buf_init(&b);
    ad_xmlw_t w;
    ad_xmlw_init(&w, &b);
    /* raw passthrough and full text/attr escaping incl. tab/newline/CR */
    CHECK(ad_xmlw_raw(&w, "<!--x-->") == 0);
    CHECK(ad_xmlw_text(&w, "a<b>c&d") == 0);
    CHECK(ad_xmlw_attr(&w, "\t\n\r<>&\"\'") == 0);
    const char *expect = "<!--x-->a&lt;b&gt;c&amp;d"
                         "&#9;&#10;&#13;&lt;&gt;&amp;&quot;&apos;";
    CHECK(b.data && strcmp(ad_buf_cstr(&b), expect) == 0);
    CHECK(ad_xmlw_done(&w) == 0);
    /* odd trailing attribute key with no value writes an empty value */
    const char *attrs[] = {"k", NULL};
    CHECK(ad_xmlw_element_open(&w, "e", attrs) == 0);
    CHECK(strstr(b.data, "<e k=\"\">") != NULL);
    (void)ad_xmlw_element_close(&w, "e");
    /* NULL attrs array is accepted everywhere */
    CHECK(ad_xmlw_element_empty(&w, "n", NULL) == 0);
    ad_buf_free(&b);
    /* sticky error: a failed writer stays failed and done() reports it */
    ad_buf_init(&b);
    w.err = 1;
    CHECK(ad_xmlw_raw(&w, "x") == -1);
    CHECK(ad_xmlw_text(&w, "<") == -1);
    CHECK(ad_xmlw_done(&w) == -1);
    ad_buf_free(&b);
    printf("xml writer edges ok\n");
}

static void test_errpos_table(void) {
    /* every parse-error site reports *err_pos when non-NULL */
    ad_xml_tree_t t;
    size_t pos = 9999;
    struct {
        const char *doc;
        long want_pos; /* exact offset, or -1 for >0 */
    } bad[] = {
        {"<a><b></a></b>", -1},            /* mismatched end tag */
        {"<a><b>", -1},                    /* EOF with open elements */
        {"<a/><b/>", -1},                  /* second root */
        {"junk<a/>", 0},                   /* text before root */
        {"<?xml version=\"1.0\"<r/>", -1}, /* unterminated declaration */
        {"<a h=no/>", -1},                 /* unquoted attr value */
        {"<a h\"v\"/>", -1},               /* missing = */
        {"<a 9h=\"v\"/>", -1},             /* attr name starts with digit */
        {"<a h=\"v/>", -1},                /* unterminated quote */
        {"</a>", -1},                      /* end tag at depth 0 */
        {"<a></b>", -1},                   /* wrong end tag */
        {"<a / >", -1},                    /* '/' not followed by '>' */
        {"<a", -1},                        /* EOF inside tag */
        {"<", -1},                         /* lone '<' */
        {"<a>&bad;</a>", -1},              /* unknown entity */
        {"</>", -1},                       /* empty end-tag name */
        {"<a>x</a> mess", -1},             /* junk text after root */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        pos = 9999;
        int rc = ad_xml_parse(bad[i].doc, strlen(bad[i].doc), NULL, &t, &pos);
        if (rc == 0 || pos == 9999 || (bad[i].want_pos >= 0 && pos != (size_t)bad[i].want_pos))
            fprintf(stderr, "case %zu doc=%s rc=%d pos=%zu\n", i, bad[i].doc, rc, pos);
        CHECK(rc != 0);
        CHECK(pos != 9999);
        if (bad[i].want_pos >= 0)
            CHECK(pos == (size_t)bad[i].want_pos);
        ad_xml_free(&t);
    }
    /* exact offsets for two canonical sites */
    CHECK(ad_xml_parse("<a><b></a>", 10, NULL, &t, &pos) != 0 && pos == 6);
    CHECK(ad_xml_parse("junk<a/>", 8, NULL, &t, &pos) != 0 && pos == 0);
    /* NULL out-tree */
    CHECK(ad_xml_parse("<a/>", 4, NULL, NULL, NULL) == -1);
    /* NULL data / empty / oversized input */
    pos = 9999;
    CHECK(ad_xml_parse(NULL, 0, NULL, &t, &pos) != 0 && pos == 0);
    CHECK(ad_xml_parse("", 0, NULL, &t, &pos) != 0 && pos == 0);
    {
        ad_xml_limits_t lim = ad_xml_limits_default;
        lim.max_input = 4;
        CHECK(ad_xml_parse("<abcde/>", 8, &lim, &t, &pos) != 0 && pos == 0);
    }
    /* invalid UTF-8 input reports offset 0 */
    {
        const char *bad8 = "<a>\xc0\xaf</a>";
        CHECK(ad_xml_parse(bad8, strlen(bad8), NULL, &t, &pos) != 0 && pos == 0);
    }
    /* limits: depth and nodes report the failure-site offset (>0) */
    {
        char deep[256];
        int n = 0;
        for (int i = 0; i < 40; i++)
            n += sprintf(deep + n, "<a>");
        pos = 9999;
        CHECK(ad_xml_parse(deep, (size_t)n, NULL, &t, &pos) != 0 && pos > 0 && pos != 9999);
    }
    ad_xml_free(NULL); /* NULL-safe */
    printf("xml errpos table ok\n");
}

static void test_long_prefix(void) {
    /* namespace prefix longer than the 64-byte resolve buffer:
     * truncated lookup must not crash; the element parses, its
     * declared (full) prefix binding is found by the xmlns: scan
     * only if the truncated form still matches -- here it cannot,
     * so ns_uri resolves empty, which is the documented fallback */
    char doc[512];
    char pfx[80];
    memset(pfx, 'a', 70);
    pfx[70] = '\0';
    int n = snprintf(doc, sizeof(doc), "<%s:r xmlns:%s=\"urn:long\">x</%s:r>", pfx, pfx, pfx);
    CHECK(n > 0 && (size_t)n < sizeof(doc));
    ad_xml_tree_t t;
    CHECK(ad_xml_parse(doc, strlen(doc), NULL, &t, NULL) == 0);
    CHECK(t.root && strcmp(t.root->local, "r") == 0);
    ad_xml_free(&t);
    printf("xml long prefix ok\n");
}

static void test_writer_sticky(void) {
    /* preset sticky error: every writer entry point fails at its
     * first write and reports -1; done() stays -1 */
    ad_buf_t b;
    ad_buf_init(&b);
    ad_xmlw_t w;
    ad_xmlw_init(&w, &b);
    w.err = 1;
    CHECK(ad_xmlw_raw(&w, "x") == -1);
    CHECK(ad_xmlw_text(&w, "&") == -1);
    CHECK(ad_xmlw_text(&w, "<") == -1);
    CHECK(ad_xmlw_text(&w, ">") == -1);
    CHECK(ad_xmlw_attr(&w, "&") == -1);
    CHECK(ad_xmlw_attr(&w, "<") == -1);
    CHECK(ad_xmlw_attr(&w, ">") == -1);
    CHECK(ad_xmlw_attr(&w, "\"") == -1);
    CHECK(ad_xmlw_attr(&w, "'") == -1);
    CHECK(ad_xmlw_attr(&w, "\t") == -1);
    CHECK(ad_xmlw_attr(&w, "\n") == -1);
    CHECK(ad_xmlw_attr(&w, "\r") == -1);
    CHECK(ad_xmlw_element_open(&w, "e", NULL) == -1);
    CHECK(ad_xmlw_element_close(&w, "e") == -1);
    CHECK(ad_xmlw_element_empty(&w, "e", NULL) == -1);
    CHECK(ad_xmlw_done(&w) == -1);
    ad_buf_free(&b);

    /* reserve-overflow buffer: every append fails, exercising the
       default-case append_char failure paths too */
    ad_buf_init(&b);
    b.len = (size_t)-2; /* reserve() overflow guard fires for any append */
    b.cap = (size_t)-1;
    ad_xmlw_init(&w, &b);
    CHECK(ad_xmlw_text(&w, "z") == -1); /* default-case append_char fails */
    CHECK(w.err == 1);
    CHECK(ad_xmlw_attr(&w, "z") == -1);
    CHECK(ad_xmlw_element_open(&w, "e", NULL) == -1);
    /* do not ad_buf_free: data is NULL but cap/len are forged */
    b.data = NULL;
    b.len = 0;
    b.cap = 0;
    ad_buf_free(&b);
    printf("xml writer sticky ok\n");
}

static void test_xml_close_edges(void) {
    /* truncated closing tag (EOF after the name) and bad char where
       '>' was expected both fail the post-name check, err_pos set */
    expect_bad("<a></a");
    expect_bad("<a></a!>");
    expect_bad("<a></a x>");
    /* max_nodes exceeded with err_pos reported */
    ad_xml_limits_t lim = ad_xml_limits_default;
    lim.max_nodes = 1;
    ad_xml_tree_t t;
    size_t pos = 0;
    CHECK(ad_xml_parse("<a><b/></a>", 11, &lim, &t, &pos) != 0);
    /* missing attribute lookup returns NULL */
    CHECK(ad_xml_parse("<a h=\"v\"/>", 10, NULL, &t, NULL) == 0);
    CHECK(t.root != NULL);
    CHECK(ad_xml_attr(t.root, "missing") == NULL);
    {
        const char *hv = ad_xml_attr(t.root, "h");
        CHECK(hv != NULL && strcmp(hv, "v") == 0);
    }
    ad_xml_free(&t);
    printf("xml close edges ok\n");
}

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
/* Fault fixtures: parse/writer calls under an RLIMIT_AS cap with one
 * chunk class drained, so the targeted allocation is the one that
 * fails. Chunk math: chunk = align16(req + 8), minimum 32. */
static void test_xml_faults(void) {
    struct rlimit save_as;
    ad_xml_tree_t t;
    sx_blks = malloc(100000 * sizeof(void *));
    CHECK(sx_blks != NULL);
    /* arena node-struct calloc failure: node req 88 (chunk 96)
       drained; name (chunk 32) and allocs growth (chunk 528) stocked */
    sx_stock(16, 7);
    sx_stock(512, 2);
    sx_cap_as(64 * 1024, &save_as);
    sx_drain(80);
    CHECK(ad_xml_parse("<a/>", 4, NULL, &t, NULL) == -2);
    sx_restore_as(&save_as);
    sx_undrain();
    /* arena allocs-array realloc failure: growth to 512 (chunk 528)
       drained; the name calloc (chunk 32) stays stocked */
    sx_stock(16, 7);
    sx_cap_as(64 * 1024, &save_as);
    sx_drain(512);
    /* the failed growth surfaces as a name-read parse error */
    CHECK(ad_xml_parse("<a/>", 4, NULL, &t, NULL) == -1);
    sx_restore_as(&save_as);
    sx_undrain();
    /* arena_strndup failure in read_name: a 5000-char element name
       (req 5001, chunk 5008) drained; it is the first allocation */
    {
        char *doc = malloc(5010);
        CHECK(doc != NULL);
        doc[0] = '<';
        memset(doc + 1, 'a', 5000);
        doc[5001] = '/';
        doc[5002] = '>';
        doc[5003] = '\0';
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(4992);
        CHECK(ad_xml_parse(doc, 5003, NULL, &t, NULL) == -1);
        sx_restore_as(&save_as);
        sx_undrain();
        free(doc);
    }
    /* decode_refs entity-append failure: sweep-drain every class
       except the parse essentials and tb's first reserve (64);
       the entity append that grows tb to 128 is the failure */
    {
        const size_t keep[] = {16, 32, 64, 80, 512};
        char doc[640];
        int n = snprintf(doc, sizeof(doc), "<a>");
        for (int i = 0; i < 100; i++)
            n += snprintf(doc + n, sizeof(doc) - (size_t)n, "&amp;");
        n += snprintf(doc + n, sizeof(doc) - (size_t)n, "</a>");
        CHECK(n > 0 && (size_t)n < sizeof(doc));
        sx_sweep(0, keep, 5, &save_as);
        sx_cap_as(0, &save_as);
        mallopt(M_MMAP_THRESHOLD, 4096);
        sx_sweep_more(0, keep, 5);
        CHECK(ad_xml_parse(doc, (size_t)n, NULL, &t, NULL) == -2);
        sx_restore_as(&save_as);
        sx_undrain();
    }
    /* decode_refs plain-char append failure: 200 plain chars cross
       the same reserve boundary via append_char */
    {
        char doc[256];
        int n = snprintf(doc, sizeof(doc), "<a>");
        memset(doc + n, 'x', 200);
        n += 200;
        n += snprintf(doc + n, sizeof(doc) - (size_t)n, "</a>");
        CHECK(n > 0 && (size_t)n < sizeof(doc));
        sx_stock(16, 7);
        sx_stock(80, 4);
        sx_stock(512, 2);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xml_parse(doc, (size_t)n, NULL, &t, NULL) == -2);
        sx_restore_as(&save_as);
        sx_undrain();
    }
    /* text concatenation arena_alloc failure: short chunks keep both
       decode buffers inside their first reserve (no realloc). The
       joined copy (7 bytes, chunk 32) is the 6th chunk-32 allocation
       (name, ns_uri, first text, child name, child ns_uri precede
       it), so exactly 5 chunk-32 blocks are left in the bins */
    {
        const char *doc = "<p>one<b/>two</p>";
        sx_hold(512, 1); /* allocs-array growth */
        sx_hold(80, 2);  /* nodes p, b */
        sx_hold(64, 1);  /* decode buffer (reused per chunk) */
        sx_hold(16, 5);  /* chunk-32 consumers before the concat */
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(512);
        sx_drain(80);
        sx_drain(64);
        sx_drain(16);
        sx_release_holds();
        CHECK(ad_xml_parse(doc, strlen(doc), NULL, &t, NULL) == -2);
        sx_restore_as(&save_as);
        sx_undrain();
    }
    /* first text chunk arena_strndup failure: a 60-char text fits
       the decode buffer's first reserve, and its copy (61 bytes,
       chunk 80) is the 2nd chunk-80 allocation, so exactly 1
       chunk-80 block (the decode buffer) is left in the bins */
    {
        char doc[128];
        int n = snprintf(doc, sizeof(doc), "<p>");
        memset(doc + n, 't', 60);
        n += 60;
        n += snprintf(doc + n, sizeof(doc) - (size_t)n, "</p>");
        CHECK(n > 0 && (size_t)n < sizeof(doc));
        sx_hold(512, 1);
        sx_hold(80, 1); /* node p */
        sx_hold(64, 1); /* decode buffer */
        sx_hold(16, 4); /* name, ns_uri (+ spare) */
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(512);
        sx_drain(80);
        sx_drain(64);
        sx_drain(16);
        sx_release_holds();
        CHECK(ad_xml_parse(doc, (size_t)n, NULL, &t, NULL) == -2);
        sx_restore_as(&save_as);
        sx_undrain();
    }
    /* attribute value arena_strndup failure: a 60-char value fits
       the decode buffer's first reserve, and its copy (61 bytes,
       chunk 80) is the 2nd chunk-80 allocation, so exactly 1
       chunk-80 block (the decode buffer) is left in the bins */
    {
        char doc[128];
        int n = snprintf(doc, sizeof(doc), "<a h=\"");
        memset(doc + n, 'v', 60);
        n += 60;
        n += snprintf(doc + n, sizeof(doc) - (size_t)n, "\"/>");
        CHECK(n > 0 && (size_t)n < sizeof(doc));
        sx_hold(512, 1);
        sx_hold(80, 1); /* node a */
        sx_hold(64, 1); /* decode buffer */
        sx_hold(16, 4); /* element name, attr name (+ spare) */
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(512);
        sx_drain(80);
        sx_drain(64);
        sx_drain(16);
        sx_release_holds();
        CHECK(ad_xml_parse(doc, (size_t)n, NULL, &t, NULL) == -2);
        sx_restore_as(&save_as);
        sx_undrain();
    }
    /* attribute-array growth failure at the 5th attribute (4->8
       slots, 64-byte arrays = chunk 80). The 5th value is 61 chars
       so its copy takes the second chunk-80 block (the decode
       buffer is still live during the copy); the growth allocation
       then finds no chunk-80 block left.
       Chunk-32 consumers before it: element name, 5 attr names,
       4 short values = 10. */
    {
        char doc[256];
        int n = snprintf(doc, sizeof(doc), "<a h1=\"v\" h2=\"v\" h3=\"v\" h4=\"v\" h5=\"");
        memset(doc + n, 'v', 61);
        n += 61;
        n += snprintf(doc + n, sizeof(doc) - (size_t)n, "\"/>");
        CHECK(n > 0 && (size_t)n < sizeof(doc));
        sx_hold(512, 1); /* allocs-array growth */
        sx_hold(80, 1);  /* node a */
        sx_hold(64, 2);  /* decode buffer + 5th value copy (taken
                            while the buffer is still live) */
        sx_hold(32, 2);  /* first attr-array growth (4 slots x2) */
        sx_hold(16, 10); /* names and short values */
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(512);
        sx_drain(80);
        sx_drain(64);
        sx_drain(32);
        sx_drain(16);
        sx_release_holds();
        CHECK(ad_xml_parse(doc, (size_t)n, NULL, &t, NULL) == -2);
        sx_restore_as(&save_as);
        sx_undrain();
    }

    /* ns_uri strdup failure: no-namespace element resolves to ""
       (req 1, chunk 32) drained; long name (chunk 112), node
       (chunk 96) and allocs growth (chunk 528) stocked */
    {
        char doc[128];
        int n = snprintf(doc, sizeof(doc), "<");
        memset(doc + n, 'a', 100);
        n += 100;
        n += snprintf(doc + n, sizeof(doc) - (size_t)n, "/>");
        CHECK(n > 0 && (size_t)n < sizeof(doc));
        sx_hold(512, 1); /* allocs-array growth */
        sx_hold(80, 1);  /* node */
        sx_hold(96, 1);  /* element name */
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(512);
        sx_drain(80);
        sx_drain(64);
        sx_drain(16);
        sx_release_holds();
        CHECK(ad_xml_parse(doc, (size_t)n, NULL, &t, NULL) == -2);
        sx_restore_as(&save_as);
        sx_undrain();
    }

    /* writer element_open: qname append fails (reserve 64 stocked,
       growth to 128 drained) */
    {
        char qname[64];
        memset(qname, 'e', 63);
        qname[63] = '\0';
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_open(&w, qname, NULL) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    /* writer write_attrs: the " " separator append fails inside
       write_attrs, surfaced by element_open */
    {
        char qname[64];
        memset(qname, 'e', 62);
        qname[62] = '\0';
        const char *const attrs[] = {"k", "v", NULL};
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_open(&w, qname, attrs) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    /* writer write_attrs: the attribute-name append fails */
    {
        char qname[64];
        memset(qname, 'e', 61);
        qname[61] = '\0';
        const char *const attrs[] = {"ab", "v", NULL};
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_open(&w, qname, attrs) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    /* writer write_attrs: the =" append fails */
    {
        char qname[48];
        memset(qname, 'e', 40);
        qname[40] = '\0';
        const char *const attrs[] = {"aaaaaaaaaaaaaaaaaaaaa", "v", NULL};
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_open(&w, qname, attrs) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    /* writer write_attrs: the escaped-value append fails */
    {
        char qname[64];
        memset(qname, 'e', 58);
        qname[58] = '\0';
        const char *const attrs[] = {"a", "v", NULL};
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_open(&w, qname, attrs) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    /* writer write_attrs: the closing-quote append fails */
    {
        char qname[64];
        memset(qname, 'e', 56);
        qname[56] = '\0';
        const char *const attrs[] = {"a", "vv", NULL};
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_open(&w, qname, attrs) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    /* writer element_close: qname append fails */
    {
        char qname[64];
        memset(qname, 'e', 62);
        qname[62] = '\0';
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_close(&w, qname) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    /* writer element_empty: qname append fails */
    {
        char qname[64];
        memset(qname, 'e', 63);
        qname[63] = '\0';
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_empty(&w, qname, NULL) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    /* writer element_empty: write_attrs failure surfaces */
    {
        char qname[64];
        memset(qname, 'e', 62);
        qname[62] = '\0';
        const char *const attrs[] = {"k", "v", NULL};
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        sx_stock(64, 4);
        sx_cap_as(64 * 1024, &save_as);
        sx_drain(128);
        CHECK(ad_xmlw_element_empty(&w, qname, attrs) == -1 && w.err == 1);
        sx_restore_as(&save_as);
        sx_undrain();
        ad_buf_free(&b);
    }

    free(sx_blks);
    sx_blks = NULL;
    printf("xml faults ok\n");
}
#endif

/* ---------------- seeded property tests (item 5) ----------------
 * Zero-dependency route per docs/property-testing.md: fixed-seed
 * LCG generators in the C harness asserting round-trip and
 * agreement invariants over drawn inputs. A failing draw prints
 * the seed state so the case reproduces exactly. */

static uint32_t xp_rng_state;
static unsigned xp_rng(unsigned mod) {
    xp_rng_state = xp_rng_state * 1664525u + 1013904223u;
    return (xp_rng_state >> 16) % mod;
}

/* Generated document model: a tree of elements, each with a
 * qname drawn from a small legal set, up to two attributes with
 * drawn values, and a random sequence of text runs and child
 * elements interleaved (text runs concatenate into the parent's
 * text per the parser's accumulation rule). The test serialises
 * the model with the writer, parses it back, and walks both
 * sides in lockstep comparing qname, local, namespace (per a
 * hand-rolled resolver over the declared xmlns map), attributes
 * in order, and the concatenated text. Drawn text/attribute
 * values are built from UTF-8 codepoints the writer+parser
 * round-trip exactly: printable ASCII (including every byte the
 * writer escapes) plus multi-byte sequences, tabs and newlines
 * (raw in text; the writer emits character references in
 * attributes). CR is excluded: XML line-ending normalisation is
 * outside both the writer's and this parser's contract. */

typedef struct xp_elem xp_elem_t;
struct xp_elem {
    char qname[24];
    char text[96];
    struct {
        char name[24];
        char value[96];
    } attrs[2];
    size_t nattr;
    xp_elem_t *kids[4];
    size_t nkids;
    xp_elem_t *parent;
};

static xp_elem_t xp_pool[64];
static size_t xp_npool;
static const char *const xp_qnames[] = {"a",         "b",    "D:propfind", "prop", "x-item",
                                        "D:getetag", "ns:e", "e2",         "e-3",  "e_4"};
static const char *const xp_attr_names[] = {"href", "id", "x:a", "D:kind", "data-v"};
static const char *const xp_text_pieces[] = {
    "plain",
    "a b",
    "&",
    "<",
    ">",
    "\"",
    "'",
    "a&b<c>d",
    "\t",
    "\n",
    "x\ty\n",
    "]]",
    "--",
    "\xc3\xa9",
    "\xe2\x82\xac",
    "\xf0\x9f\x98\x80",
    "trailing ",
    " leading",
    "100%",
    "semi;colon",
    "eq=ual",
    "#hash",
    "&#9;" /* literal: must survive as text, not a ref */
};
static const char *const xp_attr_pieces[] = {
    "plain",    "a b",          "&",       "<",    ">",    "\"", "'", "\t", "\n", "x\"y'z",
    "\xc3\xa9", "\xe2\x82\xac", "a\tb\nc", "100%", "&#10;"};

static void xp_gen_text(char *dst, size_t cap, const char *const *pieces, size_t npieces) {
    size_t o = 0;
    unsigned n = 1 + xp_rng(4);
    for (unsigned i = 0; i < n; i++) {
        const char *p = pieces[xp_rng((unsigned)npieces)];
        size_t pl = strlen(p);
        CHECK(o + pl < cap);
        memcpy(dst + o, p, pl);
        o += pl;
    }
    dst[o] = '\0';
}

static xp_elem_t *xp_gen_elem(unsigned depth, xp_elem_t *parent, unsigned budget) {
    CHECK(xp_npool < sizeof(xp_pool) / sizeof(xp_pool[0]));
    xp_elem_t *e = &xp_pool[xp_npool++];
    memset(e, 0, sizeof(*e));
    e->parent = parent;
    const char *q = xp_qnames[xp_rng(sizeof(xp_qnames) / sizeof(xp_qnames[0]))];
    CHECK(strlen(q) < sizeof(e->qname));
    strcpy(e->qname, q);
    e->nattr = xp_rng(3);
    for (size_t a = 0; a < e->nattr; a++) {
        const char *an = xp_attr_names[xp_rng(sizeof(xp_attr_names) / sizeof(xp_attr_names[0]))];
        /* attribute qnames must be distinct (first match wins in
         * the lookup API, and duplicates are malformed XML) */
        bool dup = false;
        for (size_t b = 0; b < a; b++)
            if (strcmp(e->attrs[b].name, an) == 0)
                dup = true;
        if (dup) {
            e->nattr = a;
            break;
        }
        strcpy(e->attrs[a].name, an);
        xp_gen_text(e->attrs[a].value, sizeof(e->attrs[a].value), xp_attr_pieces,
                    sizeof(xp_attr_pieces) / sizeof(xp_attr_pieces[0]));
    }
    xp_gen_text(e->text, sizeof(e->text), xp_text_pieces,
                sizeof(xp_text_pieces) / sizeof(xp_text_pieces[0]));
    if (depth < 4 && budget > 1) {
        unsigned nk = xp_rng(3);
        for (unsigned k = 0; k < nk && e->nkids < 4; k++) {
            budget--;
            xp_elem_t *kid = xp_gen_elem(depth + 1, e, budget);
            if (kid)
                e->nkids++, e->kids[e->nkids - 1] = kid;
            if (budget == 0)
                break;
        }
    }
    return e;
}

/* Reference namespace resolution over the generated tree: the
 * document declares xmlns:D and xmlns:ns on the root only;
 * anything else resolves to "". */
static const char *xp_model_ns(const xp_elem_t *e) {
    const char *colon = strchr(e->qname, ':');
    if (!colon)
        return "";
    size_t pl = (size_t)(colon - e->qname);
    if (pl == 1 && e->qname[0] == 'D')
        return "DAV:";
    if (pl == 2 && memcmp(e->qname, "ns", 2) == 0)
        return "urn:t";
    return "";
}

static bool xp_emit(ad_xmlw_t *w, const xp_elem_t *e, bool is_root) {
    const char *decls[] = {"xmlns:D", "DAV:", "xmlns:ns", "urn:t", NULL};
    const char *const *attrs = NULL;
    const char *abuf[12]; /* 2 attrs * 2 + 2 decls * 2 + terminator */
    size_t na = 0;
    if (is_root) {
        for (size_t i = 0; i < e->nattr; i++) {
            abuf[na++] = e->attrs[i].name;
            abuf[na++] = e->attrs[i].value;
        }
        abuf[na++] = decls[0];
        abuf[na++] = decls[1];
        abuf[na++] = decls[2];
        abuf[na++] = decls[3];
        abuf[na] = NULL;
        attrs = abuf;
    } else if (e->nattr) {
        for (size_t i = 0; i < e->nattr; i++) {
            abuf[na++] = e->attrs[i].name;
            abuf[na++] = e->attrs[i].value;
        }
        abuf[na] = NULL;
        attrs = abuf;
    }
    if (ad_xmlw_element_open(w, e->qname, attrs) != 0)
        return false;
    if (ad_xmlw_text(w, e->text) != 0)
        return false;
    for (size_t k = 0; k < e->nkids; k++)
        if (!xp_emit(w, e->kids[k], false))
            return false;
    return ad_xmlw_element_close(w, e->qname) == 0;
}

static void xp_compare(const xp_elem_t *e, const ad_xml_node_t *n) {
    CHECK(n != NULL);
    if (strcmp(n->qname, e->qname) != 0) {
        fprintf(stderr, "qname mismatch: model=<%s> parsed=<%s> rng=%08x\n", e->qname, n->qname,
                xp_rng_state);
        CHECK(0);
    }
    const char *colon = strchr(e->qname, ':');
    const char *want_local = colon ? colon + 1 : e->qname;
    CHECK(strcmp(n->local, want_local) == 0);
    if (strcmp(n->ns_uri, xp_model_ns(e)) != 0) {
        fprintf(stderr, "ns mismatch on <%s>: model=<%s> parsed=<%s> rng=%08x\n", e->qname,
                xp_model_ns(e), n->ns_uri, xp_rng_state);
        CHECK(0);
    }
    if (strcmp(ad_xml_text(n), e->text) != 0) {
        fprintf(stderr, "text mismatch on <%s>: model=<%s> parsed=<%s> rng=%08x\n", e->qname,
                e->text, ad_xml_text(n), xp_rng_state);
        CHECK(0);
    }
    size_t want_nattr = e->nattr + (e->parent == NULL ? 2 : 0);
    if (n->nattr != want_nattr) {
        fprintf(stderr, "nattr mismatch on <%s>: model=%zu parsed=%zu rng=%08x\n", e->qname,
                want_nattr, n->nattr, xp_rng_state);
        CHECK(0);
    }
    for (size_t a = 0; a < e->nattr; a++) {
        const char *v = ad_xml_attr(n, e->attrs[a].name);
        if (!v || strcmp(v, e->attrs[a].value) != 0) {
            fprintf(stderr, "attr mismatch on <%s> %s: model=<%s> parsed=<%s> rng=%08x\n", e->qname,
                    e->attrs[a].name, e->attrs[a].value, v ? v : "(null)", xp_rng_state);
            CHECK(0);
        }
    }
    size_t nk = 0;
    for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling) {
        CHECK(nk < e->nkids);
        xp_compare(e->kids[nk], c);
        nk++;
    }
    CHECK(nk == e->nkids);
}

static void test_xml_roundtrip_property(void) {
    xp_rng_state = 0x401d1234u;
    for (int iter = 0; iter < 4000; iter++) {
        xp_npool = 0;
        xp_elem_t *root = xp_gen_elem(0, NULL, 24);
        ad_buf_t b;
        ad_buf_init(&b);
        ad_xmlw_t w;
        ad_xmlw_init(&w, &b);
        bool ok = xp_emit(&w, root, true) && ad_xmlw_done(&w) == 0;
        if (!ok) {
            fprintf(stderr, "writer failed iter=%d rng=%08x\n", iter, xp_rng_state);
            CHECK(0);
        }
        ad_xml_tree_t t;
        size_t epos = 0;
        int rc = ad_xml_parse(b.data, b.len, NULL, &t, &epos);
        if (rc != 0) {
            fprintf(stderr, "round-trip parse failed rc=%d at %zu: %.*s rng=%08x\n", rc, epos,
                    (int)(b.len < 400 ? b.len : 400), b.data ? b.data : "", xp_rng_state);
            CHECK(0);
        }
        if (t.nnodes != xp_npool) {
            fprintf(stderr, "node count mismatch: model=%zu parsed=%zu rng=%08x\n", xp_npool,
                    t.nnodes, xp_rng_state);
            CHECK(0);
        }
        xp_compare(root, t.root);
        /* Text of the root round-trips through the lookup helpers too. */
        CHECK(strcmp(ad_xml_text(t.root), root->text) == 0);
        ad_xml_free(&t);
        ad_buf_free(&b);
    }
    printf("xml round-trip property ok\n");
}

/* Arbitrary-bytes robustness: drawn documents must yield a
 * defined result (0/-1/-2) with no crash, and on success every
 * node's qname must be a legal drawn-style name, text and
 * attribute values valid UTF-8, and the tree must re-serialise
 * through the writer and re-parse to an identical shape (the
 * tree walk compares structure, qnames, attribute order and
 * text). Mutated-valid documents (one byte replaced by a drawn
 * byte) explore the near-valid boundary the same way. */
static unsigned char xp_draw_byte(void) {
    static const unsigned char interesting[] = {'<', '>',  '/',  '=',  '"',  '\'', '&',  ';',  '#',
                                                '!', '?',  '-',  '[',  ']',  'a',  'D',  ':',  'x',
                                                ' ', '\t', '\n', '\r', 0xC3, 0xA9, 0x80, 0x00, '%',
                                                '.', '_',  '1',  '}',  '{',  0xF0, 0x9F};
    unsigned r = xp_rng(100);
    if (r < 75)
        return interesting[xp_rng(sizeof(interesting))];
    return (unsigned char)xp_rng(256);
}

static void xp_check_tree(const ad_xml_node_t *n, size_t *count) {
    CHECK(n != NULL);
    (*count)++;
    CHECK(n->qname && n->qname[0] != '\0');
    CHECK(n->local && n->local <= n->qname + strlen(n->qname));
    CHECK(ad_utf8_valid(n->qname, strlen(n->qname)));
    CHECK(ad_utf8_valid(n->ns_uri, strlen(n->ns_uri)));
    CHECK(ad_utf8_valid(ad_xml_text(n), strlen(ad_xml_text(n))));
    for (size_t a = 0; a < n->nattr; a++) {
        CHECK(ad_utf8_valid(n->attr_qname[a], strlen(n->attr_qname[a])));
        CHECK(ad_utf8_valid(n->attr_value[a], strlen(n->attr_value[a])));
    }
    for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
        xp_check_tree(c, count);
}

static char *xp_reserialise(const ad_xml_node_t *n, ad_buf_t *out) {
    const char **attrs = NULL;
    const char *abuf[16];
    size_t na = 0;
    if (n->nattr) {
        CHECK(n->nattr < sizeof(abuf) / sizeof(abuf[0]) / 2);
        for (size_t a = 0; a < n->nattr; a++) {
            abuf[na++] = n->attr_qname[a];
            abuf[na++] = n->attr_value[a];
        }
        abuf[na] = NULL;
        attrs = abuf;
    }
    ad_xmlw_t w;
    ad_xmlw_init(&w, out);
    if (ad_xmlw_element_open(&w, n->qname, attrs) != 0)
        return "open";
    if (ad_xmlw_text(&w, ad_xml_text(n)) != 0)
        return "text";
    for (const ad_xml_node_t *c = n->first_child; c; c = c->next_sibling)
        if (xp_reserialise(c, out) != NULL)
            return "kid";
    if (ad_xmlw_element_close(&w, n->qname) != 0)
        return "close";
    return ad_xmlw_done(&w) == 0 ? NULL : "done";
}

static void xp_compare_trees(const ad_xml_node_t *a, const ad_xml_node_t *b) {
    CHECK(strcmp(a->qname, b->qname) == 0);
    CHECK(strcmp(a->local, b->local) == 0);
    CHECK(strcmp(ad_xml_text(a), ad_xml_text(b)) == 0);
    CHECK(a->nattr == b->nattr);
    for (size_t i = 0; i < a->nattr; i++) {
        CHECK(strcmp(a->attr_qname[i], b->attr_qname[i]) == 0);
        CHECK(strcmp(a->attr_value[i], b->attr_value[i]) == 0);
    }
    const ad_xml_node_t *ca = a->first_child, *cb = b->first_child;
    while (ca && cb) {
        xp_compare_trees(ca, cb);
        ca = ca->next_sibling;
        cb = cb->next_sibling;
    }
    CHECK(ca == NULL && cb == NULL);
}

static void test_xml_bytes_property(void) {
    xp_rng_state = 0xb17e5u;
    char buf[512];
    for (int iter = 0; iter < 60000; iter++) {
        size_t len;
        if (iter % 2 == 0) {
            /* fully drawn bytes */
            len = 1 + xp_rng(120);
            for (size_t i = 0; i < len; i++)
                buf[i] = (char)xp_draw_byte();
        } else {
            /* mutated valid document: take a generated round-trip
             * document and replace 1-3 bytes with drawn bytes */
            xp_npool = 0;
            xp_elem_t *root = xp_gen_elem(0, NULL, 12);
            ad_buf_t b;
            ad_buf_init(&b);
            ad_xmlw_t w;
            ad_xmlw_init(&w, &b);
            CHECK(xp_emit(&w, root, true) && ad_xmlw_done(&w) == 0);
            if (b.len >= sizeof(buf)) {
                ad_buf_free(&b);
                continue; /* redraw smaller next iteration */
            }
            memcpy(buf, b.data, b.len);
            len = b.len;
            ad_buf_free(&b);
            unsigned nmut = 1 + xp_rng(3);
            for (unsigned m = 0; m < nmut; m++)
                buf[xp_rng((unsigned)len)] = (char)xp_draw_byte();
        }
        ad_xml_tree_t t;
        size_t epos = 0;
        int rc = ad_xml_parse(buf, len, NULL, &t, &epos);
        CHECK(rc == 0 || rc == -1 || rc == -2);
        if (rc != 0)
            continue;
        size_t count = 0;
        xp_check_tree(t.root, &count);
        CHECK(count == t.nnodes);
        /* re-serialise and re-parse: shape must survive */
        ad_buf_t out;
        ad_buf_init(&out);
        const char *why = xp_reserialise(t.root, &out);
        if (why) {
            fprintf(stderr, "re-serialise failed (%s) iter=%d rng=%08x\n", why, iter, xp_rng_state);
            CHECK(0);
        }
        ad_xml_tree_t t2;
        int rc2 = ad_xml_parse(out.data, out.len, NULL, &t2, NULL);
        if (rc2 != 0) {
            fprintf(stderr, "re-parse failed rc=%d iter=%d rng=%08x doc=%.*s\n", rc2, iter,
                    xp_rng_state, (int)(out.len < 300 ? out.len : 300), out.data ? out.data : "");
            CHECK(0);
        }
        xp_compare_trees(t.root, t2.root);
        ad_xml_free(&t2);
        ad_buf_free(&out);
        ad_xml_free(&t);
    }
    printf("xml bytes property ok\n");
}

int main(void) {
    test_basic();
    test_text_and_refs();
    test_rejects();
    test_limits();
    test_writer();
    test_typical_dav_bodies();
    test_charrefs();
    test_markup_edges();
    test_prolog_and_ns();
    test_writer_edges();
    test_errpos_table();
    test_long_prefix();
    test_writer_sticky();
    test_xml_close_edges();
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    /* The fault ladder caps RLIMIT_AS and depends on allocator
       chunk classes from earlier tests still being stocked;
       run it before the property loops (whose allocations churn
       the bins) so its preconditions hold. */
    test_xml_faults();
#endif
    test_xml_roundtrip_property();
    test_xml_bytes_property();
    printf("test_xml: all ok\n");
    return 0;
}
