#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/dav.h"
#include "alldav/nextcloud.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <utime.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static dav_store_t *g_store;
static char g_dir[256];

static const dav_nextcloud_options_t g_nc = {"/remote.php/dav", "alice", 0};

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

    /* --- contract extensions (item 165): PROPFIND Depth-1 oc:size
       on collections, named-prop selection, oc:etag parity, DELETE
       clears oc:id, SHA1/SHA3/Adler32 checksums, X-OC-CTime,
       X-NC-Permissions header --- */
    {
        const char *h[] = {"Depth: 1"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", NULL, h, 1, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        /* collections report subtree size (oc:size) */
        CHECK(contains(&resp, ":size>"));
        /* children present with oc:id */
        CHECK(contains(&resp, "big.bin"));
        dav_response_free(&resp);
    }
    {
        /* named-prop PROPFIND asking only for oc:size still works */
        const char *body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                           "<D:propfind xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                           "<D:prop><oc:size/><oc:id/></D:prop></D:propfind>";
        const char *h[] = {"Depth: 0", "Content-Type: application/xml"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/big.bin", body, h, 2, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, ":size>10<"));
        dav_response_free(&resp);
        /* oc:etag parity with D:getetag */
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/big.bin", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        char etagbuf[256];
        const char *etag = hdr(&resp, "ETag");
        CHECK(etag != NULL);
        snprintf(etagbuf, sizeof(etagbuf), "%s", etag);
        dav_response_free(&resp);
        const char *h0[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/big.bin", NULL, h0, 1, &resp) ==
              DAV_OK);
        char ocetag[256] = {0};
        CHECK(extract(&resp, "P0:etag", ocetag, sizeof(ocetag)) ||
              extract(&resp, "P1:etag", ocetag, sizeof(ocetag)) ||
              extract(&resp, "P2:etag", ocetag, sizeof(ocetag)) ||
              extract(&resp, "oc:etag", ocetag, sizeof(ocetag)));
        /* oc:etag is etag minus surrounding quotes (or equal) */
        CHECK(strcmp(ocetag, etagbuf) == 0 || (ocetag[0] && strstr(etagbuf, ocetag) != NULL));
        dav_response_free(&resp);
    }
    {
        /* SHA1 checksum round-trip (sha1("hello")) */
        const char *h[] = {"OC-Checksum: sha1:aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/sha1.txt", "hello", h, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        CHECK(hdr(&resp, "X-NC-Permissions") != NULL);
        dav_response_free(&resp);
        const char *h0[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/sha1.txt", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(contains(&resp, "SHA1:aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"));
        dav_response_free(&resp);
        /* SHA3-256 mismatch fails 400 and removes the file */
        const char *hb[] = {
            "OC-Checksum: "
            "sha3-256:0000000000000000000000000000000000000000000000000000000000000000"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/sha3bad.txt", "hello", hb, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/sha3bad.txt", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        /* Adler32 of "hello" is 0x062c0215 */
        const char *ha[] = {"OC-Checksum: adler32:062c0215"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/adler.txt", "hello", ha, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
    }
    {
        /* X-OC-CTime accepted; bad X-OC-MTime ignored silently */
        const char *h[] = {"X-OC-CTime: 1700000001", "X-OC-MTime: notanumber"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/ctime.txt", "x", h, 2, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        CHECK(hdr(&resp, "X-OC-CTime") && strcmp(hdr(&resp, "X-OC-CTime"), "accepted") == 0);
        CHECK(hdr(&resp, "X-OC-MTime") == NULL);
        dav_response_free(&resp);
    }
    {
        /* DELETE clears the node; re-PUT mints a fresh oc:id */
        const char *h0[] = {"Depth: 0"};
        char before[128] = {0};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/adler.txt", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(extract(&resp, "P0:id", before, sizeof(before)) ||
              extract(&resp, "P1:id", before, sizeof(before)) ||
              extract(&resp, "P2:id", before, sizeof(before)) ||
              extract(&resp, "oc:id", before, sizeof(before)));
        CHECK(before[0] != '\0');
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/adler.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204 || resp.status == 200);
        dav_response_free(&resp);
        const char *ha[] = {"OC-Checksum: adler32:062c0215"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/adler.txt", "hello", ha, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        const char *fid = hdr(&resp, "OC-FileId");
        CHECK(fid && strcmp(fid, before) != 0);
        dav_response_free(&resp);
    }

    /* --- chunking v2 negative paths --- */
    {
        /* MKCOL session without Destination -> 400 */
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/777", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* chunk PUT to nonexistent session -> 409 */
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/nope/1", "x", NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 409);
        dav_response_free(&resp);
        /* gap in chunk numbering -> assembly 409, session kept */
        const char *hm[] = {"Destination: http://example.com/remote.php/dav/files/alice/gap.bin"};
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/888", NULL, hm, 1, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/888/1", "a", NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/888/3", "c", NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        const char *hmb[] = {"Destination: http://example.com/remote.php/dav/files/alice/gap.bin"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/888/.file", NULL, hmb, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 409);
        dav_response_free(&resp);
        const char *h0[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/uploads/alice/888", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207); /* session kept for retry */
        dav_response_free(&resp);
        /* non-numeric chunk name -> 400 */
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/888/notnum", "x", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* fill the gap, assemble ok, session dropped */
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/888/2", "b", NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/888/.file", NULL, hmb, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/gap.bin", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 200 && resp.body.len == 3 && memcmp(resp.body.data, "abc", 3) == 0);
        dav_response_free(&resp);
    }

    /* --- OC-Total-Length quota precheck (507) --- */
    {
        dav_store_set_quota(g_store, 128);
        const char *h[] = {"OC-Total-Length: 1000000"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/huge.txt", "x", h, 1, &resp) == DAV_OK);
        CHECK(resp.status == 507);
        dav_response_free(&resp);
        /* user-root oc:quota now reports real numbers, not -3 */
        const char *h0[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", NULL, h0, 1, &resp) == DAV_OK);
        CHECK(contains(&resp, "<total>128</total>"));
        dav_response_free(&resp);
        dav_store_set_quota(g_store, 0);
    }

    /* --- chunk-upload expiry sweep --- */
    {
        const char *hm[] = {"Destination: http://example.com/remote.php/dav/files/alice/old.bin"};
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/old1", NULL, hm, 1, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/old1/1", "x", NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/fresh1", NULL, hm, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);

        /* age the whole old1 tree (session dir + chunk) past 24 h */
        char pathbuf[1024];
        snprintf(pathbuf, sizeof(pathbuf), "%s/.alldav.d/uploads/alice/old1/1", g_dir);
        struct utimbuf oldt = {0};
        oldt.actime = oldt.modtime = time(NULL) - 25 * 3600;
        CHECK(utime(pathbuf, &oldt) == 0);
        snprintf(pathbuf, sizeof(pathbuf), "%s/.alldav.d/uploads/alice/old1", g_dir);
        CHECK(utime(pathbuf, &oldt) == 0);

        dav_nextcloud_options_t ncdefault = {"/remote.php/dav", "alice", 0};
        CHECK(dav_nextcloud_sweep_uploads(g_store, &ncdefault) == 1);
        /* aged session gone (PROPFIND on the uploads area), fresh kept */
        const char *h0[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/uploads/alice/old1", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/uploads/alice/fresh1", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        dav_response_free(&resp);
        /* nothing left to sweep; negative expiry disables the sweep */
        CHECK(dav_nextcloud_sweep_uploads(g_store, &ncdefault) == 0);
        dav_nextcloud_options_t ncdisabled = {"/remote.php/dav", "alice", -1};
        snprintf(pathbuf, sizeof(pathbuf), "%s/.alldav.d/uploads/alice/fresh1", g_dir);
        CHECK(utime(pathbuf, &oldt) == 0);
        CHECK(dav_nextcloud_sweep_uploads(g_store, &ncdisabled) == 0);
        /* re-enable: the aged fresh1 goes too */
        CHECK(dav_nextcloud_sweep_uploads(g_store, &ncdefault) == 1);
    }

    /* --- checksum header shape edges --- */
    {
        /* malformed shapes rejected 400, correct ones accepted */
        static const struct {
            const char *hdr;
            bool ok;
        } cases[] = {
            {"md5", false},                                       /* no colon */
            {"md999:5d41402abc4b2a76b9719d911017c592", false},    /* unknown alg */
            {"md5:", false},                                      /* empty hex: mismatch */
            {":5d41402abc4b2a76b9719d911017c592", false},         /* empty alg */
            {"md5:5d41", false},                                  /* short hex: mismatch */
            {"MD5:5D41402ABC4B2A76B9719D911017C592", true},       /* case-insensitive */
            {"  md5 : 5d41402abc4b2a76b9719d911017c592  ", true}, /* whitespace */
            {"sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824", true},
            {"sha3_256:3338be694f50c5f338814986cdf0686453a888b84f424d792af4b9202398f392", true},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char hbuf[256], fname[64];
            snprintf(hbuf, sizeof(hbuf), "OC-Checksum: %s", cases[i].hdr);
            snprintf(fname, sizeof(fname), "/remote.php/dav/files/alice/cs%zu.txt", i);
            const char *h[] = {hbuf};
            CHECK(nc_req("PUT", fname, "hello", h, 1, &resp) == DAV_OK);
            if (cases[i].ok) {
                CHECK(resp.status == 201);
            } else {
                CHECK(resp.status == 400);
                dav_response_free(&resp);
                /* rejected PUT leaves no file behind */
                CHECK(nc_req("PROPFIND", fname, NULL, h, 1, &resp) == DAV_OK);
                CHECK(resp.status == 404);
            }
            dav_response_free(&resp);
        }
    }

    /* --- route + is_request edges --- */
    {
        struct {
            const char *path;
            bool is_nc;
        } routes[] = {
            {"/remote.php/dav", false}, /* bare mount: no sub-route */
            {"/remote.php/dav/", false},
            {"/remote.php/davx/files/alice/f.txt", false}, /* prefix w/o boundary */
            {"/remote.php/dav/files", false}, /* no user seg: mismatch vs configured user */
            {"/remote.php/dav/files/alice/f.txt", true},
            {"/remote.php/dav/files/bob/f.txt", false},     /* wrong user */
            {"/remote.php/dav/calendars/alice/cal/", true}, /* alias */
            {"/remote.php/dav/addressbooks/alice/", true},  /* alias */
            {"/remote.php/dav/principals/users/alice/", true},
            {"/remote.php/dav/principals/users/bob/", false},
            {"/remote.php/dav/uploads/alice/sess1/1", true},
            {"/remote.php/dav/uploads/bob/sess1/1", false},
            {"/remote.php/dav/unknown/alice/x", false},
            {"/dav/files/alice/f.txt", false},
        };
        for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
            dav_request_t req;
            dav_request_init(&req);
            req.method = "GET";
            req.path = strdup(routes[i].path);
            bool got = dav_nextcloud_is_request(&g_nc, &req);
            if (got != routes[i].is_nc)
                fprintf(stderr, "route %s is_nc=%d want %d\n", routes[i].path, got,
                        routes[i].is_nc);
            CHECK(got == routes[i].is_nc);
            dav_request_free(&req);
        }
        /* any-user options: bare /files and other users route */
        {
            dav_nextcloud_options_t anyu = {"/remote.php/dav", NULL, 0};
            dav_request_t req;
            dav_request_init(&req);
            req.method = "GET";
            req.path = strdup("/remote.php/dav/files");
            CHECK(dav_nextcloud_is_request(&anyu, &req) == true);
            free(req.path);
            req.path = strdup("/remote.php/dav/files/bob/f.txt");
            CHECK(dav_nextcloud_is_request(&anyu, &req) == true);
            dav_request_free(&req);
        }
        /* NULL guards */
        dav_request_t req;
        dav_request_init(&req);
        req.method = "GET";
        req.path = strdup("/remote.php/dav/files/alice/f.txt");
        CHECK(dav_nextcloud_is_request(NULL, &req) == false);
        CHECK(dav_nextcloud_is_request(&g_nc, NULL) == false);
        dav_request_free(&req);
        /* alias dispatch actually serves (calendars -> store root) */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/alias.txt", "zz", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/calendars/alice/alias.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
    }

    /* --- assembly MOVE: X-OC-MTime/X-Hash headers, bad checksum rollback --- */
    {
        const char *hm[] = {"Destination: http://example.com/remote.php/dav/files/alice/asm.bin"};
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/asm1", NULL, hm, 1, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/asm1/1", "hello", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        const char *hmb[] = {"Destination: http://example.com/remote.php/dav/files/alice/asm.bin",
                             "OC-Checksum: md5:00000000000000000000000000000000"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/asm1/.file", NULL, hmb, 2, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400); /* checksum mismatch: file rolled back */
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/asm.bin", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        /* session kept for retry; assemble with good checksum + hash asks */
        const char *hfull[] = {
            "Destination: http://example.com/remote.php/dav/files/alice/asm.bin",
            "OC-Checksum: sha256:2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            "X-OC-MTime: 1700000002", "X-OC-CTime: 1700000003", "X-Hash: sha256"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/asm1/.file", NULL, hfull, 5, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        CHECK(hdr(&resp, "X-OC-MTime") != NULL);
        CHECK(hdr(&resp, "X-OC-CTime") != NULL);
        const char *xh = hdr(&resp, "X-Hash-SHA256");
        CHECK(xh &&
              strcmp(xh, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824") == 0);
        dav_response_free(&resp);
        /* empty-session assembly -> 409 */
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/empty9", NULL, hm, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/empty9/.file", NULL, hm, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 409);
        dav_response_free(&resp);
    }

    /* --- COPY regenerates oc:id; MOVE preserves it --- */
    {
        const char *h0[] = {"Depth: 0"};
        char id1[128] = {0}, id2[128] = {0}, id3[128] = {0};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/asm.bin", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(extract(&resp, "P0:id", id1, sizeof(id1)) ||
              extract(&resp, "P1:id", id1, sizeof(id1)) ||
              extract(&resp, "oc:id", id1, sizeof(id1)) ||
              extract(&resp, "P2:id", id1, sizeof(id1)));
        CHECK(id1[0] != '\0');
        dav_response_free(&resp);
        const char *hc[] = {"Destination: http://example.com/remote.php/dav/files/alice/copy.bin"};
        CHECK(nc_req("COPY", "/remote.php/dav/files/alice/asm.bin", NULL, hc, 1, &resp) == DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/copy.bin", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(extract(&resp, "P0:id", id2, sizeof(id2)) ||
              extract(&resp, "P1:id", id2, sizeof(id2)) ||
              extract(&resp, "oc:id", id2, sizeof(id2)) ||
              extract(&resp, "P2:id", id2, sizeof(id2)));
        CHECK(id2[0] != '\0' && strcmp(id2, id1) != 0);
        dav_response_free(&resp);
        const char *hmv[] = {"Destination: http://example.com/remote.php/dav/files/alice/moved.bin",
                             "Overwrite: T"};
        CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/copy.bin", NULL, hmv, 2, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/moved.bin", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(extract(&resp, "P0:id", id3, sizeof(id3)) ||
              extract(&resp, "P1:id", id3, sizeof(id3)) ||
              extract(&resp, "oc:id", id3, sizeof(id3)) ||
              extract(&resp, "P2:id", id3, sizeof(id3)));
        CHECK(strcmp(id3, id2) == 0);
        dav_response_free(&resp);
    }

    /* --- edge tranche: PROPFIND body/depth shapes --- */
    {
        const char *h0[] = {"Depth: 0"};
        /* malformed XML body -> 400 */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", "<not-xml", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* wrong root element -> 400 */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/",
                     "<?xml version=\"1.0\"?><D:other xmlns:D=\"DAV:\"/>", NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* propname-only -> names without values */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/",
                     "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:propname/>"
                     "</D:propfind>",
                     h0, 1, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "getetag"));
        dav_response_free(&resp);
        /* explicit allprop */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/",
                     "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:allprop/>"
                     "</D:propfind>",
                     h0, 1, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        dav_response_free(&resp);
        /* Depth: infinity -> 403; garbage depth -> 400 */
        const char *hinf[] = {"Depth: infinity"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", NULL, hinf, 1, &resp) == DAV_OK);
        CHECK(resp.status == 403);
        dav_response_free(&resp);
        const char *hbad[] = {"Depth: sideways"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", NULL, hbad, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* unreadable collection: oc:size falls back to the
           collection's own (zero) size when the listing fails */
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/noperm", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        char nppath[512];
        snprintf(nppath, sizeof(nppath), "%s/noperm", g_dir);
        CHECK(chmod(nppath, 0) == 0);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/noperm", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, ":size>0<") || contains(&resp, ":size>0<") ||
              contains(&resp, ">0</oc:size>") || contains(&resp, "<oc:size>0</oc:size>"));
        dav_response_free(&resp);
        CHECK(chmod(nppath, 0700) == 0);
    }

    /* --- header parse edges: X-OC-MTime / OC-Total-Length --- */
    {
        const char *cases[][2] = {
            {"X-OC-MTime: ", "empty"},
            {"X-OC-MTime: abc", "garbage"},
            {"X-OC-MTime: 12x", "trailing junk"},
            {"X-OC-MTime: 99999999999999999999999999", "overflow"},
            {"X-OC-MTime: -5", "negative"},
            {"OC-Total-Length: ", "empty total"},
            {"OC-Total-Length: abc", "garbage total"},
            {"OC-Total-Length: 99999999999999999999999999", "overflow total"},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            const char *hh[] = {cases[i][0]};
            char path[256];
            snprintf(path, sizeof(path), "/remote.php/dav/files/alice/parse%zu.txt", i);
            CHECK(nc_req("PUT", path, "x", hh, 1, &resp) == DAV_OK);
            /* bad mtime/total headers are ignored, PUT succeeds */
            CHECK(resp.status == 201 || resp.status == 204);
            if (strncmp(cases[i][0], "X-OC-MTime", 10) == 0)
                CHECK(hdr(&resp, "X-OC-MTime") == NULL);
            dav_response_free(&resp);
        }
        /* surrounding whitespace parses fine */
        const char *hsp[] = {"X-OC-MTime:  1700000000 "};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/parsespace.txt", "x", hsp, 1, &resp) ==
              DAV_OK);
        CHECK(hdr(&resp, "X-OC-MTime") && strcmp(hdr(&resp, "X-OC-MTime"), "accepted") == 0);
        dav_response_free(&resp);
    }

    /* --- AutoMkcol through a file fails; root-level AutoMkcol ok --- */
    {
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/blocker", "x", NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        const char *ham[] = {"X-NC-WebDAV-AutoMkcol: 1"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/blocker/sub/f.txt", "x", ham, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status != 201 && resp.status != 204);
        dav_response_free(&resp);
        /* header value other than "1" does not create parents */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/noauto/deep/f.txt", "x",
                     (const char *[]){"X-NC-WebDAV-AutoMkcol: 0"}, 1, &resp) == DAV_OK);
        CHECK(resp.status == 409);
        dav_response_free(&resp);
    }

    /* --- chunk_name + dispatch arg validation (direct units) --- */
    {
        long v = 0;
        CHECK(!dav_nextcloud_chunk_name(NULL, &v));
        CHECK(!dav_nextcloud_chunk_name("", &v));
        CHECK(!dav_nextcloud_chunk_name("abc", &v));
        CHECK(!dav_nextcloud_chunk_name("1a", &v));
        CHECK(!dav_nextcloud_chunk_name("0", &v));
        CHECK(!dav_nextcloud_chunk_name("-3", &v));
        CHECK(!dav_nextcloud_chunk_name("10001", &v));
        CHECK(dav_nextcloud_chunk_name("1", &v) && v == 1);
        CHECK(dav_nextcloud_chunk_name("10000", &v) && v == 10000);
        CHECK(dav_nextcloud_chunk_name("007", &v) && v == 7);

        dav_response_t dummy;
        dav_request_t rq;
        dav_request_init(&rq);
        CHECK(dav_nextcloud_dispatch(NULL, &rq, &g_nc, &dummy) == DAV_ERR_INVALID);
        CHECK(dav_nextcloud_dispatch(g_store, NULL, &g_nc, &dummy) == DAV_ERR_INVALID);
        CHECK(dav_nextcloud_dispatch(g_store, &rq, &g_nc, &dummy) ==
              DAV_ERR_INVALID); /* no method/path */
        rq.method = "GET";
        rq.path = strdup("/remote.php/dav/files/alice/nope.txt");
        CHECK(dav_nextcloud_dispatch(g_store, &rq, &g_nc, NULL) == DAV_ERR_INVALID);
        /* non-NC path through dispatch -> NOSUPP */
        free(rq.path);
        rq.path = strdup("/other/files/alice/nope.txt");
        dav_response_init(&dummy);
        CHECK(dav_nextcloud_dispatch(g_store, &rq, &g_nc, &dummy) == DAV_ERR_NOSUPP);
        dav_response_free(&dummy);
        dav_request_free(&rq); /* frees rq.path */
        CHECK(dav_nextcloud_sweep_uploads(NULL, &g_nc) == -1);
    }

    /* --- routing edges via is_request --- */
    {
        struct {
            const char *path;
            bool want;
        } rcases[] = {
            {"/remote.php/dav", false},                    /* bare mount */
            {"/remote.php/davextra/files/alice", false},   /* boundary */
            {"/remote.php/dav/files", false},              /* bare files: mismatch vs user */
            {"/remote.php/dav/uploads/alice/../x", false}, /* dotdot */
            {"/remote.php/dav/uploads/bob/1", false},      /* wrong user */
            {"/remote.php/dav/calendars/bob/x", false},
            {"/remote.php/dav/addressbooks/bob/x", false},
            {"/remote.php/dav/principals/users/bob/x", false},
            {"/remote.php/dav/principals/users/alice/x", true},
            {"/remote.php/dav/calendars/alice/x", true},
        };
        for (size_t i = 0; i < sizeof(rcases) / sizeof(rcases[0]); i++) {
            dav_request_t rq;
            dav_request_init(&rq);
            rq.method = "GET";
            rq.path = strdup(rcases[i].path);
            bool got = dav_nextcloud_is_request(&g_nc, &rq);
            if (got != rcases[i].want)
                fprintf(stderr, "route2 %s got=%d want=%d\n", rcases[i].path, got, rcases[i].want);
            CHECK(got == rcases[i].want);
            dav_request_free(&rq); /* owns rq.path */
        }
        /* options with NULL mount falls back to the default mount;
           a trailing-slash mount is trimmed */
        {
            const dav_nextcloud_options_t defopt = {NULL, NULL, 0};
            dav_request_t rq;
            dav_request_init(&rq);
            rq.method = "GET";
            rq.path = strdup("/remote.php/dav/files/anyone/x.txt");
            CHECK(dav_nextcloud_is_request(&defopt, &rq));
            dav_request_free(&rq); /* owns rq.path */
        }
        {
            const dav_nextcloud_options_t slopt = {"/remote.php/dav/", "alice", 0};
            dav_request_t rq;
            dav_request_init(&rq);
            rq.method = "GET";
            rq.path = strdup("/remote.php/dav/files/alice/x.txt");
            CHECK(dav_nextcloud_is_request(&slopt, &rq));
            dav_request_free(&rq); /* owns rq.path */
        }
        /* principals mount join overflow -> not ours */
        {
            static char bigmount[4200];
            static char bigpath[4400];
            memset(bigmount, 'm', sizeof(bigmount) - 1);
            bigmount[0] = '/';
            bigmount[sizeof(bigmount) - 1] = '\0';
            const dav_nextcloud_options_t bigopt = {bigmount, NULL, 0};
            snprintf(bigpath, sizeof(bigpath), "%s/principals/users/alice/x", bigmount);
            dav_request_t rq;
            dav_request_init(&rq);
            rq.method = "GET";
            rq.path = strdup(bigpath);
            CHECK(!dav_nextcloud_is_request(&bigopt, &rq));
            dav_request_free(&rq); /* owns rq.path */
        }
    }

    /* --- uploads-area method edges --- */
    {
        const char *hmk[] = {"Destination: http://example.com/remote.php/dav/files/alice/x.bin"};
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sess1", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        /* MKCOL on the existing session -> 405 */
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sess1", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 405);
        dav_response_free(&resp);
        /* MKCOL without Destination -> 400 */
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sess2", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* PUT one chunk, then the method edges */
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/sess1/1", "data", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        /* GET and COPY into the upload area are refused */
        CHECK(nc_req("GET", "/remote.php/dav/uploads/alice/sess1/1", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 403);
        dav_response_free(&resp);
        const char *hcp[] = {"Destination: http://example.com/remote.php/dav/files/alice/y.bin"};
        CHECK(nc_req("COPY", "/remote.php/dav/uploads/alice/sess1/1", NULL, hcp, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 403);
        dav_response_free(&resp);
        /* PROPFIND on the upload area lists the session */
        const char *h0[] = {"Depth: 1"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/uploads/alice/sess1", NULL, h0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        dav_response_free(&resp);
        /* OPTIONS falls through to ordinary dispatch on the
           upload store */
        CHECK(nc_req("OPTIONS", "/remote.php/dav/uploads/alice/sess1", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        /* DELETE a single chunk, then the whole session */
        CHECK(nc_req("DELETE", "/remote.php/dav/uploads/alice/sess1/1", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/uploads/alice/sess1", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        /* DELETE a session that does not exist -> 404 */
        CHECK(nc_req("DELETE", "/remote.php/dav/uploads/alice/sess1", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
    }

    /* --- chunk MOVE edges: checksum verify/rollback, headers,
       missing parent, overwrite, empty session, unreadable chunk,
       unwritable destination, stray subcollection --- */
    {
        /* session with a bad OC-Checksum on MOVE: 400, file rolled
           back, session kept; retry with the right checksum works
           and answers X-Hash-SHA1 + X-OC-MTime */
        const char *hmk[] = {"Destination: http://example.com/remote.php/dav/files/alice/z.bin"};
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sess3", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/sess3/1", "hello", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        const char *hbad[] = {"Destination: http://example.com/remote.php/dav/files/alice/z.bin",
                              "OC-Checksum: md5:00000000000000000000000000000000"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sess3/.file", NULL, hbad, 2, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/z.bin", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        const char *hok[] = {"Destination: http://example.com/remote.php/dav/files/alice/z.bin",
                             "OC-Checksum: md5:5d41402abc4b2a76b9719d911017c592", "X-Hash: sha1",
                             "X-OC-MTime: 1700000000", "X-OC-CTime: 1700000001"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sess3/.file", NULL, hok, 5, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        CHECK(hdr(&resp, "X-Hash-SHA1") &&
              strcmp(hdr(&resp, "X-Hash-SHA1"), "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d") == 0);
        CHECK(hdr(&resp, "X-Hash-MD5") == NULL);
        CHECK(hdr(&resp, "X-OC-MTime") && strcmp(hdr(&resp, "X-OC-MTime"), "accepted") == 0);
        CHECK(hdr(&resp, "X-OC-CTime") && strcmp(hdr(&resp, "X-OC-CTime"), "accepted") == 0);
        dav_response_free(&resp);
        /* retry onto the now-existing destination -> 204 */
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sess3", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/sess3/1", "hello", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sess3/.file", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);

        /* empty session MOVE -> 409 */
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sess4", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sess4/.file", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 409);
        dav_response_free(&resp);

        /* MOVE to a destination whose parent does not exist -> 409 */
        const char *hmk5[] = {
            "Destination: http://example.com/remote.php/dav/files/alice/no-dir/z.bin"};
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/sess4/1", "x", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sess4/.file", NULL, hmk5, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 409);
        dav_response_free(&resp);
        /* stray subcollection inside the session is ignored by
           assembly; cleanup of the session still works */
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sess4/subdir", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sess4/.file", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204); /* z.bin exists from sess3 */
        dav_response_free(&resp);

        /* unreadable chunk: assembly read fails, session kept */
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sess5", NULL, hmk, 1, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/sess5/1", "hello", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        char chunkpath[512];
        snprintf(chunkpath, sizeof(chunkpath), "%s/.alldav.d/uploads/alice/sess5/1", g_dir);
        CHECK(access(chunkpath, F_OK) == 0);
        CHECK(chmod(chunkpath, 0) == 0);
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sess5/.file", NULL, hmk, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status != 201 && resp.status != 204);
        dav_response_free(&resp);
        CHECK(chmod(chunkpath, 0644) == 0);
        /* session tree removal fails partway on a read-only
           session dir, then succeeds once writable again */
        {
            char sessdir[512];
            snprintf(sessdir, sizeof(sessdir), "%s/.alldav.d/uploads/alice/sess5", g_dir);
            CHECK(chmod(sessdir, 0500) == 0);
            CHECK(nc_req("DELETE", "/remote.php/dav/uploads/alice/sess5", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status != 204);
            dav_response_free(&resp);
            CHECK(chmod(sessdir, 0700) == 0);
            CHECK(nc_req("DELETE", "/remote.php/dav/uploads/alice/sess5", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
        }
    }

    /* --- sweep with a custom short expiry + nested newer member --- */
    {
        char spath[1024];
        int wn = snprintf(spath, sizeof(spath), "%s/.alldav.d/uploads/alice", g_dir);
        CHECK(wn >= 0 && wn < (int)sizeof(spath));
        CHECK(mkdir(spath, 0700) == 0 || errno == EEXIST);
        char sess[1024];
        wn = snprintf(sess, sizeof(sess), "%s/sess6", spath);
        CHECK(wn >= 0 && wn < (int)sizeof(sess));
        CHECK(mkdir(sess, 0700) == 0);
        char subd[1024];
        wn = snprintf(subd, sizeof(subd), "%s/sub", sess);
        CHECK(wn >= 0 && wn < (int)sizeof(subd));
        CHECK(mkdir(subd, 0700) == 0);
        char c1[1024];
        wn = snprintf(c1, sizeof(c1), "%s/1", sess);
        CHECK(wn >= 0 && wn < (int)sizeof(c1));
        FILE *cf = fopen(c1, "w");
        CHECK(cf != NULL);
        fputs("x", cf);
        fclose(cf);
        char c2[1024];
        wn = snprintf(c2, sizeof(c2), "%s/2", subd);
        CHECK(wn >= 0 && wn < (int)sizeof(c2));
        cf = fopen(c2, "w");
        CHECK(cf != NULL);
        fputs("y", cf);
        fclose(cf);
        /* age everything by 2h; the nested chunk stays fresh, so a
           1h-expiry sweep must spare the session */
        struct utimbuf ub;
        ub.actime = ub.modtime = time(NULL) - 7200;
        CHECK(utime(sess, &ub) == 0);
        CHECK(utime(c1, &ub) == 0);
        const dav_nextcloud_options_t shopt = {"/remote.php/dav", "alice", 3600};
        CHECK(dav_nextcloud_sweep_uploads(g_store, &shopt) == 0);
        CHECK(access(sess, F_OK) == 0);
        /* age the nested chunk too: now the session is swept */
        CHECK(utime(c2, &ub) == 0);
        CHECK(utime(subd, &ub) == 0);
        CHECK(dav_nextcloud_sweep_uploads(g_store, &shopt) == 1);
        CHECK(access(sess, F_OK) != 0);
    }

    /* --- MOVE without/with a broken Destination header --- */
    {
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/mvsrc.txt", "x", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/mvsrc.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        const char *hnd[] = {"Destination: http://example.com"};
        CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/mvsrc.txt", NULL, hnd, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
    }

    /* --- MOVE checksum travel + fallback when the sidecar cannot
       travel (read-only source sidecar dir) --- */
    {
        const char *h1[] = {"OC-Checksum: md5:5d41402abc4b2a76b9719d911017c592"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/cksrc.txt", "hello", h1, 1, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        /* a wrong checksum cannot be PUT; write the destination via
           the store so it carries its own stored checksum */
        dav_meta_t wm;
        dav_meta_init(&wm);
        CHECK(g_store->ops->write_new(g_store, "/ckdst.txt", "hello", 5, &wm) == DAV_OK);
        dav_meta_free(&wm);
        CHECK(g_store->ops->props_set(g_store, "/ckdst.txt", "oc:checksum", DAV_NS_OWNCLOUD,
                                      "checksum",
                                      "md5:11111111111111111111111111111111") == DAV_OK);
        const char *hmv[] = {"Destination: http://example.com/remote.php/dav/files/alice/ckdst.txt",
                             "Overwrite: T"};
        CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/cksrc.txt", NULL, hmv, 2, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        /* the sidecar travels with the rename: the destination now
           carries the SOURCE checksum, replacing its own */
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/ckdst.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 200);
        const char *cs = hdr(&resp, "OC-Checksum");
        CHECK(cs && strcmp(cs, "md5:5d41402abc4b2a76b9719d911017c592") == 0);
        dav_response_free(&resp);

        /* sidecar rename blocked (read-only .alldav.d): the wrapper
           re-applies the source checksum itself after the move */
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/d1", NULL, NULL, 0, &resp) == DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/d1/f.txt", "hello", h1, 1, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        char scdir[512];
        int wn = snprintf(scdir, sizeof(scdir), "%s/d1/.alldav.d", g_dir);
        CHECK(wn >= 0 && wn < (int)sizeof(scdir));
        CHECK(chmod(scdir, 0500) == 0);
        const char *hmv2[] = {
            "Destination: http://example.com/remote.php/dav/files/alice/ckdst2.txt"};
        CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/d1/f.txt", NULL, hmv2, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        CHECK(chmod(scdir, 0700) == 0);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/ckdst2.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 200);
        cs = hdr(&resp, "OC-Checksum");
        CHECK(cs && strcmp(cs, "md5:5d41402abc4b2a76b9719d911017c592") == 0);
        dav_response_free(&resp);
    }

    dav_store_close(g_store);
    fprintf(stderr, "test_nextcloud: ok\n");
    return 0;
}
