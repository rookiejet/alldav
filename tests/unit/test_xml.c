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

int main(void) {
    test_basic();
    test_text_and_refs();
    test_rejects();
    test_limits();
    test_writer();
    test_typical_dav_bodies();
    printf("test_xml: all ok\n");
    return 0;
}
