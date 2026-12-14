#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/dav.h"
#include "alldav/nextcloud.h"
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

static const dav_nextcloud_options_t g_nc = {"/remote.php/dav", "alice"};

static dav_err_t nc_req(const char *method, const char *path, const char *body,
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
    dav_err_t e = dav_nextcloud_dispatch(g_store, &req, &g_nc, resp);
    /* materialise streamed body for assertions */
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

static bool contains(const dav_response_t *r, const char *needle) {
    if (!r->body.data)
        return needle[0] == '\0';
    return strstr(r->body.data, needle) != NULL;
}

static const char *hdr(const dav_response_t *r, const char *name) {
    return dav_response_header(r, name);
}

/* extract text of <tag>...</tag> (first occurrence) into out */
static bool extract(const dav_response_t *r, const char *tag, char *out, size_t outcap) {
    if (!r->body.data)
        return false;
    char open[128];
    snprintf(open, sizeof(open), "<%s>", tag);
    const char *p = strstr(r->body.data, open);
    if (!p)
        return false;
    p += strlen(open);
    char close[128];
    snprintf(close, sizeof(close), "</%s>", tag);
    const char *q = strstr(p, close);
    if (!q)
        return false;
    size_t n = (size_t)(q - p);
    if (n + 1 > outcap)
        return false;
    memcpy(out, p, n);
    out[n] = '\0';
    return true;
}

int main(void) {
    strcpy(g_dir, "/tmp/alldav-nc-test-XXXXXX");
    CHECK(mkdtemp(g_dir) != NULL);
    dav_err_t err = DAV_OK;
    g_store = dav_store_open_fs(g_dir, &err);
    CHECK(g_store != NULL);

    dav_response_t resp;

    /* --- fallthrough: non-NC path is not ours --- */
    {
        dav_request_t req;
        dav_request_init(&req);
        req.method = "PROPFIND";
        req.path = strdup("/dav/alice/");
        dav_response_init(&resp);
        CHECK(dav_nextcloud_dispatch(g_store, &req, &g_nc, &resp) == DAV_ERR_NOSUPP);
        dav_response_free(&resp);
        dav_request_free(&req);
    }

    /* --- wrong user is not ours --- */
    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/bob/", NULL, NULL, 0, &resp) == DAV_ERR_NOSUPP);
    dav_response_free(&resp);

    /* --- PROPFIND user root: oc:quota, oc:permissions, oc:id --- */
    {
        const char *h[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", NULL, h, 1, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "<P0:id>") || contains(&resp, "id>"));
        char id[128];
        CHECK(extract(&resp, "P0:id", id, sizeof(id)) || extract(&resp, "oc:id", id, sizeof(id)) ||
              extract(&resp, "P1:id", id, sizeof(id)) || extract(&resp, "P2:id", id, sizeof(id)));
        CHECK(id[0] != '\0');
        CHECK(contains(&resp, "permissions"));
        CHECK(contains(&resp, "RGDNVWCK"));
        CHECK(contains(&resp, "quota"));
        CHECK(contains(&resp, "<free>-3</free>"));
        dav_response_free(&resp);
    }

    /* --- PUT with X-OC-MTime + OC-Checksum (md5 of "hello") + X-Hash --- */
    {
        const char *h[] = {"X-OC-MTime: 1700000000",
                           "OC-Checksum: md5:5d41402abc4b2a76b9719d911017c592", "X-Hash: all"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/hello.txt", "hello", h, 3, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        CHECK(hdr(&resp, "X-OC-MTime") && strcmp(hdr(&resp, "X-OC-MTime"), "accepted") == 0);
        CHECK(hdr(&resp, "OC-FileId") && hdr(&resp, "OC-FileId")[0]);
        CHECK(hdr(&resp, "X-Hash-MD5") &&
              strcmp(hdr(&resp, "X-Hash-MD5"), "5d41402abc4b2a76b9719d911017c592") == 0);
        CHECK(hdr(&resp, "X-Hash-SHA1") && hdr(&resp, "X-Hash-SHA1")[0]);
        CHECK(hdr(&resp, "X-Hash-SHA256") && hdr(&resp, "X-Hash-SHA256")[0]);
        dav_response_free(&resp);
    }

    /* --- PROPFIND file: oc:id stable, oc:checksums present --- */
    char file_id[128] = {0};
    {
        const char *h[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/hello.txt", NULL, h, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "MD5:5d41402abc4b2a76b9719d911017c592"));
        CHECK(extract(&resp, "P0:id", file_id, sizeof(file_id)) ||
              extract(&resp, "P1:id", file_id, sizeof(file_id)) ||
              extract(&resp, "P2:id", file_id, sizeof(file_id)) ||
              extract(&resp, "oc:id", file_id, sizeof(file_id)));
        CHECK(file_id[0] != '\0');
        /* size prop */
        CHECK(contains(&resp, ":size>5<") || contains(&resp, ":size>"));
        dav_response_free(&resp);
    }

    /* --- checksum mismatch on PUT fails 400 and removes file --- */
    {
        const char *h[] = {"OC-Checksum: md5:00000000000000000000000000000000"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/bad.txt", "hello", h, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/bad.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
    }

    /* --- AutoMkcol creates parents --- */
    {
        const char *h[] = {"X-NC-WebDAV-AutoMkcol: 1"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/a/b/c/deep.txt", "deep", h, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        const char *h0[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/a/b/c", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        dav_response_free(&resp);
    }

    /* --- MOVE preserves oc:id --- */
    char moved_id[128] = {0};
    {
        const char *h[] = {"Destination: http://example.com/remote.php/dav/files/alice/moved.txt"};
        CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/hello.txt", NULL, h, 1, &resp) == DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        const char *h0[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/moved.txt", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(extract(&resp, "P0:id", moved_id, sizeof(moved_id)) ||
              extract(&resp, "P1:id", moved_id, sizeof(moved_id)) ||
              extract(&resp, "P2:id", moved_id, sizeof(moved_id)) ||
              extract(&resp, "oc:id", moved_id, sizeof(moved_id)));
        CHECK(moved_id[0] && strcmp(moved_id, file_id) == 0);
        dav_response_free(&resp);
    }

    /* --- COPY regenerates oc:id --- */
    {
        const char *h[] = {"Destination: http://example.com/remote.php/dav/files/alice/copied.txt"};
        CHECK(nc_req("COPY", "/remote.php/dav/files/alice/moved.txt", NULL, h, 1, &resp) == DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        const char *h0[] = {"Depth: 0"};
        char copy_id[128] = {0};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/copied.txt", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(extract(&resp, "P0:id", copy_id, sizeof(copy_id)) ||
              extract(&resp, "P1:id", copy_id, sizeof(copy_id)) ||
              extract(&resp, "P2:id", copy_id, sizeof(copy_id)) ||
              extract(&resp, "oc:id", copy_id, sizeof(copy_id)));
        CHECK(copy_id[0] && strcmp(copy_id, file_id) != 0);
        dav_response_free(&resp);
    }

    /* --- GET returns OC-Checksum header --- */
    {
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/moved.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 200);
        CHECK(hdr(&resp, "OC-Checksum") &&
              strcmp(hdr(&resp, "OC-Checksum"), "md5:5d41402abc4b2a76b9719d911017c592") == 0);
        dav_response_free(&resp);
    }

    /* --- chunking v2: MKCOL + PUTs + MOVE .file --- */
    {
        const char *hm[] = {"Destination: http://example.com/remote.php/dav/files/alice/big.bin",
                            "OC-Total-Length: 10"};
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/12345", NULL, hm, 2, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);

        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/12345/2", "world", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/12345/1", "hello", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);

        const char *hmb[] = {"Destination: http://example.com/remote.php/dav/files/alice/big.bin",
                             "X-Hash: md5"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/12345/.file", NULL, hmb, 2, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        CHECK(hdr(&resp, "X-Hash-MD5") && hdr(&resp, "X-Hash-MD5")[0]);
        dav_response_free(&resp);

        /* assembled content */
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/big.bin", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(resp.body.data && resp.body.len == 10 &&
              memcmp(resp.body.data, "helloworld", 10) == 0);
        dav_response_free(&resp);

        /* session is gone */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/uploads/alice/12345", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
    }

    dav_store_close(g_store);
    fprintf(stderr, "test_nextcloud: ok\n");
    return 0;
}
