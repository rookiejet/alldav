#define _POSIX_C_SOURCE 200809L
#include "alldav/xml.h"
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
    expect_bad("<a><!-- comment --></a>");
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
    printf("test_xml: all ok\n");
    return 0;
}
