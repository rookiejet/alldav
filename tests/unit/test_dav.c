#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/dav.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static dav_store_t *g_store;
static char g_dir[256];

static dav_err_t do_req(const char *method, const char *path, const char *body,
                        dav_response_t *resp) {
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    char norm[DAV_MAX_PATH];
    CHECK(dav_normalize_path(path, norm, sizeof(norm)) == 0);
    req.path = strdup(norm);
    CHECK(req.path != NULL);
    if (body) {
        req.body = body;
        req.body_len = strlen(body);
        req.has_body = true;
    }
    dav_response_init(resp);
    dav_err_t e = dav_dispatch(g_store, &req, NULL, resp);
    /* materialise streamed file body for assertions */
    if (resp->file_fd >= 0 && resp->file_len > 0) {
        CHECK(lseek(resp->file_fd, (off_t)resp->file_off, SEEK_SET) >= 0);
        uint64_t left = resp->file_len;
        char buf[8192];
        while (left > 0) {
            size_t want = left < sizeof(buf) ? (size_t)left : sizeof(buf);
            ssize_t r = read(resp->file_fd, buf, want);
            CHECK(r > 0);
            CHECK(ad_buf_append(&resp->body, buf, (size_t)r) == 0);
            left -= (uint64_t)r;
        }
    }
    dav_request_free(&req);
    return e;
}

static bool body_contains(const dav_response_t *r, const char *needle) {
    if (!r->body.data || r->body.len == 0)
        return needle[0] == '\0';
    return strstr(r->body.data, needle) != NULL;
}

static void mkcol(const char *path) {
    dav_response_t r;
    CHECK(do_req("MKCOL", path, NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
}

static void put(const char *path, const char *data, int expect_status) {
    dav_response_t r;
    CHECK(do_req("PUT", path, data, &r) == DAV_OK);
    if (r.status != expect_status) {
        fprintf(stderr, "PUT %s -> %d (want %d)\n", path, r.status, expect_status);
    }
    CHECK(r.status == expect_status);
    dav_response_free(&r);
}

static void test_options(void) {
    dav_response_t r;
    CHECK(do_req("OPTIONS", "/", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    const char *dav = dav_response_header(&r, "DAV");
    CHECK(dav != NULL && strstr(dav, "1") != NULL);
    dav_response_free(&r);
    printf("options ok\n");
}

static void test_basic_cycle(void) {
    mkcol("/litmus");
    put("/litmus/hello.txt", "hello world", 201);
    put("/litmus/hello.txt", "hello world v2", 204);

    /* GET + etag + HEAD */
    dav_response_t r;
    CHECK(do_req("GET", "/litmus/hello.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "hello world v2"));
    const char *etag = dav_response_header(&r, "ETag");
    CHECK(etag != NULL && etag[0] == '"');
    char etag_copy[128];
    snprintf(etag_copy, sizeof(etag_copy), "%s", etag);
    dav_response_free(&r);

    CHECK(do_req("HEAD", "/litmus/hello.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(r.body.len == 0);
    CHECK(dav_response_header(&r, "Content-Length") != NULL);
    CHECK(strcmp(dav_response_header(&r, "Content-Length"), "14") == 0);
    dav_response_free(&r);

    /* Range */
    dav_request_t req;
    dav_request_init(&req);
    req.method = "GET";
    req.path = strdup("/litmus/hello.txt");
    dav_request_set_header(&req, "Range", "bytes=6-10");
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 206);
    /* materialise */
    if (r.file_fd >= 0) {
        CHECK(r.file_len == 5);
        CHECK(lseek(r.file_fd, (off_t)r.file_off, SEEK_SET) >= 0);
        char buf[64];
        ssize_t n = read(r.file_fd, buf, (size_t)r.file_len);
        CHECK(n == 5);
        buf[n] = '\0';
        CHECK(memcmp(buf, "world", 5) == 0);
    }
    dav_request_free(&req);
    dav_response_free(&r);

    /* If-None-Match -> 304 */
    dav_request_init(&req);
    req.method = "GET";
    req.path = strdup("/litmus/hello.txt");
    dav_request_set_header(&req, "If-None-Match", etag_copy);
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 304);
    dav_request_free(&req);
    dav_response_free(&r);

    /* DELETE + GET 404 */
    CHECK(do_req("DELETE", "/litmus/hello.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    CHECK(do_req("GET", "/litmus/hello.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    printf("basic cycle ok\n");
}

static void test_put_errors(void) {
    dav_response_t r;
    /* no parent -> 409 */
    CHECK(do_req("PUT", "/no-such-dir/file.txt", "x", &r) == DAV_OK);
    CHECK(r.status == 409);
    dav_response_free(&r);
    /* PUT onto collection -> 405 */
    CHECK(do_req("PUT", "/litmus", "x", &r) == DAV_OK);
    CHECK(r.status == 405);
    dav_response_free(&r);
    /* MKCOL existing -> 405 */
    CHECK(do_req("MKCOL", "/litmus", NULL, &r) == DAV_OK);
    CHECK(r.status == 405);
    dav_response_free(&r);
    /* MKCOL with body -> 415 */
    CHECK(do_req("MKCOL", "/litmus/withbody", "<x/>", &r) == DAV_OK);
    CHECK(r.status == 415);
    dav_response_free(&r);
    printf("put errors ok\n");
}

static void test_propfind(void) {
    put("/litmus/a.txt", "AAA", 201);
    put("/litmus/b.txt", "BBBB", 201);
    dav_response_t r;
    const char *body =
        "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\">"
        "<D:prop><D:getetag/><D:resourcetype/><D:displayname/></D:prop></D:propfind>";
    CHECK(do_req("PROPFIND", "/litmus", body, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "a.txt") && body_contains(&r, "b.txt"));
    CHECK(body_contains(&r, "getetag"));
    CHECK(body_contains(&r, "<D:collection/>"));
    dav_response_free(&r);
    /* allprop (empty body) */
    CHECK(do_req("PROPFIND", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "getcontentlength"));
    dav_response_free(&r);
    /* missing -> 404 */
    CHECK(do_req("PROPFIND", "/litmus/nope", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    printf("propfind ok\n");
}

static void test_proppatch(void) {
    dav_response_t r;
    const char *body =
        "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\">"
        "<D:set><D:prop><x:author xmlns:x=\"urn:test\">alice</x:author></D:prop></D:set>"
        "</D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/litmus/a.txt", body, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "200"));
    dav_response_free(&r);
    /* visible in PROPFIND allprop */
    CHECK(do_req("PROPFIND", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "alice"));
    dav_response_free(&r);
    /* delete it */
    const char *del = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\">"
                      "<D:remove><D:prop><x:author xmlns:x=\"urn:test\"/></D:prop></D:remove>"
                      "</D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/litmus/a.txt", del, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);
    CHECK(do_req("PROPFIND", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(!body_contains(&r, "alice"));
    dav_response_free(&r);
    /* live prop patch -> per-prop 403 inside 207 */
    const char *live = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\">"
                       "<D:set><D:prop><D:getetag>\"x\"</D:getetag></D:prop></D:set>"
                       "</D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/litmus/a.txt", live, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "403"));
    dav_response_free(&r);
    printf("proppatch ok\n");
}

static void test_copy_move(void) {
    dav_response_t r;
    put("/litmus/src.txt", "copy-me", 201);
    dav_request_t req;
    dav_request_init(&req);
    req.method = "COPY";
    req.path = strdup("/litmus/src.txt");
    dav_request_set_header(&req, "Destination", "/litmus/dst.txt");
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_request_free(&req);
    dav_response_free(&r);
    CHECK(do_req("GET", "/litmus/dst.txt", NULL, &r) == DAV_OK);
    CHECK(body_contains(&r, "copy-me"));
    dav_response_free(&r);
    /* MOVE */
    dav_request_init(&req);
    req.method = "MOVE";
    req.path = strdup("/litmus/dst.txt");
    dav_request_set_header(&req, "Destination", "/litmus/moved.txt");
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_request_free(&req);
    dav_response_free(&r);
    CHECK(do_req("GET", "/litmus/dst.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    /* COPY collection */
    mkcol("/litmus/coll");
    put("/litmus/coll/inner.txt", "inner", 201);
    dav_request_init(&req);
    req.method = "COPY";
    req.path = strdup("/litmus/coll");
    dav_request_set_header(&req, "Destination", "/litmus/coll2");
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_request_free(&req);
    dav_response_free(&r);
    CHECK(do_req("GET", "/litmus/coll2/inner.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200 && body_contains(&r, "inner"));
    dav_response_free(&r);
    printf("copy/move ok\n");
}

static void test_security(void) {
    dav_response_t r;
    /* managed dotfile invisible */
    CHECK(do_req("GET", "/litmus/.hidden", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    /* traversal clamps to root: /litmus/../secret -> /secret (404 here) */
    CHECK(do_req("PUT", "/litmus/../escape.txt", "x", &r) == DAV_OK);
    CHECK(r.status == 201); /* created at /escape.txt, NOT outside root */
    dav_response_free(&r);
    CHECK(do_req("GET", "/escape.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    dav_response_free(&r);
    /* LOCK/REPORT not yet implemented -> 501 with DAV header */
    CHECK(do_req("LOCK", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 501);
    dav_response_free(&r);
    printf("security ok\n");
}

int main(void) {
    char tmpl[] = "/tmp/alldav-davtest-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    snprintf(g_dir, sizeof(g_dir), "%s", dir);
    dav_err_t err = DAV_OK;
    g_store = dav_store_open_fs(dir, &err);
    CHECK(g_store != NULL && err == DAV_OK);

    test_options();
    test_basic_cycle();
    test_put_errors();
    test_propfind();
    test_proppatch();
    test_copy_move();
    test_security();

    dav_store_close(g_store);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
    int rc = system(cmd);
    (void)rc;
    printf("test_dav: all ok\n");
    return 0;
}
