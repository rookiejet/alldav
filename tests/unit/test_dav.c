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

/* do_req with explicit headers ("Name: value" lines). */
static dav_err_t do_req_h(const char *method, const char *path, const char *body,
                          const char *const *hdrs, size_t nhdrs, dav_response_t *resp) {
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    char norm[DAV_MAX_PATH];
    CHECK(dav_normalize_path(path, norm, sizeof(norm)) == 0);
    req.path = strdup(norm);
    CHECK(req.path != NULL);
    for (size_t i = 0; i < nhdrs; i++) {
        const char *colon = strchr(hdrs[i], ':');
        CHECK(colon != NULL);
        char *name = strndup(hdrs[i], (size_t)(colon - hdrs[i]));
        const char *v = colon + 1;
        while (*v == ' ')
            v++;
        CHECK(name && dav_request_set_header(&req, name, v) == 0);
        free(name);
    }
    if (body) {
        req.body = body;
        req.body_len = strlen(body);
        req.has_body = true;
    }
    dav_response_init(resp);
    dav_err_t e = dav_dispatch(g_store, &req, "/dav", resp);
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

static void test_scheduling(void) {
    /* RFC 6638 on a vdir store owned by "alice". */
    char tmpl[] = "/tmp/alldav-schedtest-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    dav_err_t err = DAV_OK;
    dav_store_t *vs = dav_store_open_vdir(dir, "alice", &err);
    CHECK(vs != NULL && err == DAV_OK);
    dav_store_t *save = g_store;
    g_store = vs;
    dav_response_t r;
    /* principal props: after first discovery, inbox/outbox exist */
    CHECK(do_req("PROPFIND", "/", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "schedule-inbox-URL"));
    CHECK(body_contains(&r, "schedule-outbox-URL"));
    CHECK(body_contains(&r, "free-busy-set"));
    CHECK(body_contains(&r, "calendar-user-type"));
    CHECK(body_contains(&r, "INDIVIDUAL"));
    CHECK(body_contains(&r, "calendar-user-address-set"));
    CHECK(body_contains(&r, "mailto:alice@localhost"));
    dav_response_free(&r);
    /* resourcetype markers on the scheduling collections */
    CHECK(do_req("PROPFIND", "/inbox", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "schedule-inbox"));
    dav_response_free(&r);
    CHECK(do_req("PROPFIND", "/outbox", NULL, &r) == DAV_OK);
    CHECK(body_contains(&r, "schedule-outbox"));
    dav_response_free(&r);
    /* POST REQUEST with a self attendee -> filed into /inbox */
    const char *req_body =
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n"
        "BEGIN:VEVENT\r\nUID:sched-uid-1\r\nDTSTAMP:20261215T120000Z\r\n"
        "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Sync\r\n"
        "ORGANIZER:mailto:bob@example.com\r\n"
        "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
        "ATTENDEE:mailto:carol@example.com\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(do_req("POST", "/outbox", req_body, &r) == DAV_OK);
    CHECK(r.status == 200);
    bool saw20 = false, saw53 = false;
    for (size_t i = 0; i < r.nheaders; i++) {
        if (strcmp(r.headers[i].name, "SCHEDULE-STATUS") == 0) {
            if (strncmp(r.headers[i].value, "2.0", 3) == 0)
                saw20 = true;
            if (strncmp(r.headers[i].value, "5.3", 3) == 0)
                saw53 = true;
        }
    }
    CHECK(saw20 && saw53);
    CHECK(body_contains(&r, "METHOD:REQUEST"));
    dav_response_free(&r);
    CHECK(do_req("GET", "/inbox/sched-sched-uid-1.ics", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "UID:sched-uid-1"));
    dav_response_free(&r);
    /* webcal feed: GET on a calendar collection merges members */
    CHECK(do_req("MKCALENDAR", "/feed", NULL, &r) == DAV_OK);
    dav_response_free(&r);
    const char *ev1 = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                      "BEGIN:VEVENT\r\nUID:feed-1\r\nDTSTAMP:20261215T120000Z\r\n"
                      "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:One\r\n"
                      "END:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(do_req("PUT", "/feed/a.ics", ev1, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    CHECK(do_req("GET", "/feed", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "UID:feed-1"));
    CHECK(body_contains(&r, "BEGIN:VCALENDAR"));
    dav_response_free(&r);
    /* POST somewhere else -> 405 */
    CHECK(do_req("POST", "/inbox", req_body, &r) == DAV_OK);
    CHECK(r.status == 405);
    dav_response_free(&r);
    CHECK(do_req("POST", "/", req_body, &r) == DAV_OK);
    CHECK(r.status == 405);
    dav_response_free(&r);
    g_store = save;
    dav_store_close(vs);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    int rc = system(cmd);
    (void)rc;
    printf("scheduling ok\n");
}

static void test_filter_files(void) {
    /* Nextcloud Tier 2: oc:favorite + filter-files REPORT. */
    dav_response_t r;
    CHECK(do_req("MKCOL", "/ff", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    put("/ff/a.txt", "A", 201);
    put("/ff/b.txt", "B", 201);
    const char *pp = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
                     "xmlns:oc=\"http://nextcloud.org/ns\"><D:set><D:prop>"
                     "<oc:favorite>true</oc:favorite></D:prop></D:set></D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/ff/a.txt", pp, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);
    const char *rep = "<?xml version=\"1.0\"?><oc:filter-files xmlns:D=\"DAV:\" "
                      "xmlns:oc=\"http://nextcloud.org/ns\"><D:prop><D:getetag/></D:prop>"
                      "<oc:filter-rules><oc:favorite>true</oc:favorite></oc:filter-rules>"
                      "</oc:filter-files>";
    CHECK(do_req("REPORT", "/ff", rep, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "a.txt"));
    CHECK(!body_contains(&r, "b.txt"));
    dav_response_free(&r);
    printf("filter-files ok\n");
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

static void test_quota(void) {
    /* fs store: owner root = first segment. Quota 16 bytes under
     * /alice; /bob is a separate owner root with its own budget. */
    dav_response_t r;
    CHECK(do_req("MKCOL", "/alice", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    CHECK(do_req("MKCOL", "/bob", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    /* occupy 1 byte under /bob so a 16-byte cross-owner MOVE
     * cannot fit /bob's 16-byte budget */
    CHECK(do_req("PUT", "/bob/tiny", "x", &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    dav_store_set_quota(g_store, 16);
    /* 10-byte file fits */
    CHECK(do_req("PUT", "/alice/f1", "0123456789", &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    /* another 10 would exceed 16 */
    CHECK(do_req("PUT", "/alice/f2", "0123456789", &r) == DAV_OK);
    CHECK(r.status == 507);
    dav_response_free(&r);
    /* overwrite credit: replacing the 10-byte file with 16 bytes fits */
    CHECK(do_req("PUT", "/alice/f1", "0123456789abcdef", &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    /* and 17 does not */
    CHECK(do_req("PUT", "/alice/f1", "0123456789abcdefg", &r) == DAV_OK);
    CHECK(r.status == 507);
    dav_response_free(&r);
    /* COPY charges the destination root */
    {
        const char *hdrs[] = {"Destination: /dav/alice/f3"};
        CHECK(do_req_h("COPY", "/alice/f1", NULL, hdrs, 1, &r) == DAV_OK);
        CHECK(r.status == 507);
        dav_response_free(&r);
    }
    /* MOVE within the same owner root is free (201: fresh destination) */
    {
        const char *hdrs[] = {"Destination: /dav/alice/f1moved"};
        CHECK(do_req_h("MOVE", "/alice/f1", NULL, hdrs, 1, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
    }
    /* cross-owner MOVE charges the destination root */
    {
        const char *hdrs[] = {"Destination: /dav/bob/big"};
        CHECK(do_req_h("MOVE", "/alice/f1moved", NULL, hdrs, 1, &r) == DAV_OK);
        CHECK(r.status == 507);
        dav_response_free(&r);
    }
    /* PROPFIND reports remaining bytes under a quota */
    CHECK(do_req("PROPFIND", "/alice", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "quota-used-bytes"));
    CHECK(body_contains(&r, "quota-available-bytes"));
    dav_response_free(&r);
    /* unlimited again: writes flow */
    dav_store_set_quota(g_store, 0);
    CHECK(do_req("PUT", "/alice/f2", "0123456789", &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    printf("quota ok\n");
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
    /* empty LOCK without If/token is a bad refresh request */
    CHECK(do_req("LOCK", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    printf("lock-badrefresh ok\n");
    printf("security ok\n");
}

static void test_locks(void) {
    dav_response_t r;
    put("/litmus/lockme.txt", "data", 201);
    const char *lockinfo =
        "<?xml version=\"1.0\"?>"
        "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype><D:owner><D:href>tester</D:href></D:owner>"
        "</D:lockinfo>";
    const char *dh0[] = {"Depth: 0"};
    CHECK(do_req_h("LOCK", "/litmus/lockme.txt", lockinfo, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    const char *lt = dav_response_header(&r, "Lock-Token");
    CHECK(lt != NULL);
    char token[128];
    snprintf(token, sizeof(token), "%s", lt);
    CHECK(strstr(token, "opaquelocktoken:") != NULL);
    CHECK(body_contains(&r, "tester"));
    dav_response_free(&r);

    /* second LOCK conflicts */
    CHECK(do_req_h("LOCK", "/litmus/lockme.txt", lockinfo, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 423);
    dav_response_free(&r);

    /* PUT without If is refused; with the token it succeeds */
    put("/litmus/lockme.txt", "nope", 423);
    char ifhdr[256];
    snprintf(ifhdr, sizeof(ifhdr), "If: (%s)", token);
    const char *hdrs[] = {ifhdr};
    CHECK(do_req_h("PUT", "/litmus/lockme.txt", "yes", hdrs, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    /* bogus-token If fails the precondition (412) */
    const char *bad[] = {"If: (<opaquelocktoken:bogus>)"};
    CHECK(do_req_h("PUT", "/litmus/lockme.txt", "no", bad, 1, &r) == DAV_OK);
    CHECK(r.status == 412);
    dav_response_free(&r);

    /* refresh via empty LOCK + If */
    CHECK(do_req_h("LOCK", "/litmus/lockme.txt", NULL, hdrs, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    dav_response_free(&r);

    /* lockdiscovery visible via PROPFIND */
    const char *pf = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\">"
                     "<D:prop><D:lockdiscovery/><D:supportedlock/></D:prop></D:propfind>";
    CHECK(do_req_h("PROPFIND", "/litmus/lockme.txt", pf, NULL, 0, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "activelock"));
    CHECK(body_contains(&r, "supportedlock"));
    dav_response_free(&r);

    /* UNLOCK with bogus token fails; with ours succeeds */
    const char *badlt[] = {"Lock-Token: <opaquelocktoken:bogus>"};
    CHECK(do_req_h("UNLOCK", "/litmus/lockme.txt", NULL, badlt, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    CHECK(do_req_h("UNLOCK", "/litmus/lockme.txt", NULL, hdrs, 1, &r) == DAV_OK);
    /* note: hdrs carries If:, not Lock-Token: -- swap in a proper one */
    dav_response_free(&r);
    char lthdr[256];
    snprintf(lthdr, sizeof(lthdr), "Lock-Token: %s", token);
    const char *lth[] = {lthdr};
    CHECK(do_req_h("UNLOCK", "/litmus/lockme.txt", NULL, lth, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    /* unlocked again: plain PUT works */
    put("/litmus/lockme.txt", "free", 204);
    printf("locks ok\n");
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
    test_scheduling();
    test_filter_files();
    test_quota();
    test_basic_cycle();
    test_put_errors();
    test_propfind();
    test_proppatch();
    test_copy_move();
    test_security();
    test_locks();

    dav_store_close(g_store);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
    int rc = system(cmd);
    (void)rc;
    printf("test_dav: all ok\n");
    return 0;
}
