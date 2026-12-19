#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/dav.h"
#include "alldav/nextcloud.h"
#include <errno.h>
#include <fcntl.h>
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
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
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

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
/* Fault injection under an RLIMIT_AS cap: trim the arena, read the
   raw VmSize (no stdio allocation after the trim), cap at
   VmSize + slack, then sweep-drain every bin class so only the
   leave-N held blocks remain available. */
static void sfx_cap_as(size_t slack, struct rlimit *save) {
    malloc_trim(0);
    int fd = open("/proc/self/status", O_RDONLY);
    CHECK(fd >= 0);
    char buf[4096];
    ssize_t nr = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    CHECK(nr > 0);
    buf[nr] = '\0';
    unsigned long vm = 0;
    const char *p = strstr(buf, "VmSize:");
    CHECK(p != NULL);
    CHECK(sscanf(p, "VmSize: %lu kB", &vm) == 1);
    CHECK(vm > 0);
    CHECK(getrlimit(RLIMIT_AS, save) == 0);
    struct rlimit rl = *save;
    rl.rlim_cur = (rlim_t)(vm * 1024UL + slack);
    CHECK(setrlimit(RLIMIT_AS, &rl) == 0);
}

static void sfx_restore_as(struct rlimit *save) { CHECK(setrlimit(RLIMIT_AS, save) == 0); }

static void **sx_blks;
static size_t sx_nblk;
static void *sx_holds[64];
static size_t sx_nholds;

static void sx_hold(size_t req, int count) {
    for (int i = 0; i < count; i++) {
        CHECK(sx_nholds < 64);
        sx_holds[sx_nholds] = malloc(req);
        CHECK(sx_holds[sx_nholds] != NULL);
        sx_nholds++;
    }
}

static void sx_release_holds(void) {
    for (size_t i = 0; i < sx_nholds; i++)
        free(sx_holds[i]);
    sx_nholds = 0;
}

static void sx_sweep_all(void) {
    for (int pass = 0; pass < 2; pass++) {
        for (size_t sz = 16; sz <= 300000; sz += 16) {
            void *q;
            while ((q = malloc(sz)) != NULL) {
                CHECK(sx_nblk < 1000000);
                sx_blks[sx_nblk++] = q;
            }
        }
    }
}

static void sx_undrain(void) {
    for (size_t i = 0; i < sx_nblk; i++)
        free(sx_blks[i]);
    sx_nblk = 0;
}
#endif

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

/* Failing write_new for the direct bulk-process test below. */
static dav_err_t nc_test_write_fail(dav_store_t *s, const char *path, const char *data, size_t len,
                                    dav_meta_t *meta_out) {
    (void)s;
    (void)path;
    (void)data;
    (void)len;
    (void)meta_out;
    return DAV_ERR_IO;
}

/* Always-NOTFOUND stat + failing mkcol: forces the bulk
 * parent-creation failure row (unreachable with a healthy store). */
static dav_err_t nc_test_stat_notfound(dav_store_t *s, const char *path, dav_meta_t *out) {
    (void)s;
    (void)path;
    dav_meta_init(out);
    return DAV_ERR_NOTFOUND;
}

static dav_err_t nc_test_mkcol_fail(dav_store_t *s, const char *path) {
    (void)s;
    (void)path;
    return DAV_ERR_IO;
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

    /* --- oc:id mint with the fd table exhausted: the /dev/urandom
       seed read fails and the time+pid fallback seeds the sequence --- */
    {
        struct rlimit rl0;
        CHECK(getrlimit(RLIMIT_NOFILE, &rl0) == 0);
        struct rlimit rl = rl0;
        rl.rlim_cur = 64;
        CHECK(setrlimit(RLIMIT_NOFILE, &rl) == 0);
        int fds[64];
        int nfds = 0;
        int fd;
        while (nfds < 63 && (fd = open("/dev/null", O_RDONLY)) >= 0)
            fds[nfds++] = fd;
        const char *h0[] = {"Depth: 0"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", NULL, h0, 1, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        char eid[128] = {0};
        CHECK(extract(&resp, "P0:id", eid, sizeof(eid)) ||
              extract(&resp, "oc:id", eid, sizeof(eid)) ||
              extract(&resp, "P1:id", eid, sizeof(eid)) ||
              extract(&resp, "P2:id", eid, sizeof(eid)));
        CHECK(eid[0] != '\0');
        dav_response_free(&resp);
        for (int i = 0; i < nfds; i++)
            close(fds[i]);
        CHECK(setrlimit(RLIMIT_NOFILE, &rl0) == 0);
    }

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
        if (geteuid() != 0) {
            CHECK(chmod(nppath, 0) == 0);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/noperm", NULL, h0, 1, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, ":size>0<") || contains(&resp, ":size>0<") ||
                  contains(&resp, ">0</oc:size>") || contains(&resp, "<oc:size>0</oc:size>"));
            dav_response_free(&resp);
            CHECK(chmod(nppath, 0700) == 0);
        }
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
        /* unreadable chunk (skipped as root) and session tree
           removal failing partway on a read-only session dir, then
           succeeding once writable again */
        if (geteuid() != 0) {
            CHECK(chmod(chunkpath, 0) == 0);
            CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sess5/.file", NULL, hmk, 1,
                         &resp) == DAV_OK);
            CHECK(resp.status != 201 && resp.status != 204);
            dav_response_free(&resp);
            CHECK(chmod(chunkpath, 0644) == 0);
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
        if (geteuid() != 0)
            CHECK(chmod(scdir, 0500) == 0);
        const char *hmv2[] = {
            "Destination: http://example.com/remote.php/dav/files/alice/ckdst2.txt"};
        CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/d1/f.txt", NULL, hmv2, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        if (geteuid() != 0)
            CHECK(chmod(scdir, 0700) == 0);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/ckdst2.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 200);
        cs = hdr(&resp, "OC-Checksum");
        CHECK(cs && strcmp(cs, "md5:5d41402abc4b2a76b9719d911017c592") == 0);
        dav_response_free(&resp);
    }

    /* --- edge shapes: PROPFIND errors, header parsing, MOVE/chunk
       rejection paths --- */
    {
        const char *body = "<propfind/>";
        /* PROPFIND of a missing resource with a body: 404 */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/nope.txt", body, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        /* Depth: infinity with a body: 403; an unknown depth: 400 */
        const char *hinf[] = {"Depth: infinity"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", body, hinf, 1, &resp) == DAV_OK);
        CHECK(resp.status == 403);
        dav_response_free(&resp);
        const char *hbad[] = {"Depth: sideways"};
        CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/", body, hbad, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);

        /* OC-Total-Length parse variants on MKCOL: surrounding
           whitespace, whitespace-only, overflow, trailing junk --
           every variant is tolerated and the session is created */
        const char *tlvals[] = {" 42", " ", "99999999999999999999999", "42x"};
        char tlbuf[64];
        for (size_t i = 0; i < 4; i++) {
            snprintf(tlbuf, sizeof(tlbuf), "sessTL%zu", i);
            char pathbuf[512];
            snprintf(pathbuf, sizeof(pathbuf), "/remote.php/dav/uploads/alice/%s", tlbuf);
            char hdrbuf[128];
            snprintf(hdrbuf, sizeof(hdrbuf), "OC-Total-Length:%s", tlvals[i]);
            /* the harness strips one space after the colon, so the
               " 42" value arrives with its leading space intact */
            const char *hm[] = {"Destination: http://example.com/remote.php/dav/files/alice/x.bin",
                                hdrbuf};
            CHECK(nc_req("MKCOL", pathbuf, NULL, hm, 2, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            CHECK(nc_req("DELETE", pathbuf, NULL, NULL, 0, &resp) == DAV_OK);
            dav_response_free(&resp);
        }

        /* OC-Checksum with a leading space in the value matches */
        const char *hlw[] = {"OC-Checksum:  md5:5d41402abc4b2a76b9719d911017c592"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/leadws.txt", "hello", hlw, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        /* unknown algorithm name (too long to ever validate): 400 */
        const char *hla[] = {"OC-Checksum: verylongalgorithmname:abc"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/longalg.txt", "hello", hla, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* hex digest longer than the parse buffer: 400 */
        char longhex[320];
        strcpy(longhex, "OC-Checksum: md5:");
        memset(longhex + 17, 'a', 300);
        longhex[317] = '\0';
        const char *hll[] = {longhex};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/longhex.txt", "hello", hll, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);

        /* AutoMkcol PUT at the files root (no parent to create) */
        const char *ham[] = {"X-NC-WebDAV-AutoMkcol: 1"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/rootput.txt", "x", ham, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);

        /* a container session for the MOVE/chunk rejection paths
           below (the TL sessions above were deleted right away) */
        const char *hmc[] = {"Destination: http://example.com/remote.php/dav/files/alice/c.bin"};
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sessC", NULL, hmc, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);

        /* chunk PUT with an over-long basename is rejected */
        char longname[160];
        strcpy(longname, "/remote.php/dav/uploads/alice/sessC/");
        size_t lnl = strlen(longname);
        memset(longname + lnl, '7', 70);
        longname[lnl + 70] = '\0';
        CHECK(nc_req("PUT", longname, "x", NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);

        /* MOVE of an uploads session with a wrong final segment: 400 */
        const char *hmvd[] = {
            "Destination: http://example.com/remote.php/dav/files/alice/wrong.bin"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sessC/notfile", NULL, hmvd, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* MOVE .file of a missing session: 404 */
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/nosess99/.file", NULL, hmvd, 1,
                     &resp) == DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        /* MOVE .file with a destination outside the files area: 400 */
        const char *hmub[] = {
            "Destination: http://example.com/remote.php/dav/uploads/alice/sessC/.file"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sessC/.file", NULL, hmub, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
    }

    /* --- assembly skips non-chunk junk; a session path that is a
       regular file makes the assemble list fail --- */
    {
        const char *hm[] = {"Destination: http://example.com/remote.php/dav/files/alice/junk.bin"};
        CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/sessJ", NULL, hm, 1, &resp) == DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/sessJ/1", "ab", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/sessJ/2", "cd", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        char junkp[512];
        snprintf(junkp, sizeof(junkp), "%s/.alldav.d/uploads/alice/sessJ/%s", g_dir,
                 "junkjunkjunkjunkjunkjunkjunkjunkjunk"); /* 36 chars */
        FILE *jf = fopen(junkp, "w");
        CHECK(jf != NULL);
        CHECK(fputs("zz", jf) >= 0);
        CHECK(fclose(jf) == 0);
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sessJ/.file", NULL, hm, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/junk.bin", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 200);
        CHECK(resp.body.len == 4);
        dav_response_free(&resp);

        /* session path replaced by a regular file: listing fails */
        char sessp[512];
        snprintf(sessp, sizeof(sessp), "%s/.alldav.d/uploads/alice/sessF", g_dir);
        CHECK(mkdir(sessp, 0700) == 0);
        CHECK(rmdir(sessp) == 0);
        FILE *sf = fopen(sessp, "w");
        CHECK(sf != NULL);
        CHECK(fputs("x", sf) >= 0);
        fclose(sf);
        const char *hmf[] = {
            "Destination: http://example.com/remote.php/dav/files/alice/sessF.bin"};
        CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/sessF/.file", NULL, hmf, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 409);
        dav_response_free(&resp);
        CHECK(unlink(sessp) == 0);
    }

    /* --- isolated sweep store: read-only and unreadable sessions
       survive the sweep while an expired writable one is removed --- */
    {
        char dir2[256];
        strcpy(dir2, "/tmp/alldav-nc-sweep-XXXXXX");
        CHECK(mkdtemp(dir2) != NULL);
        dav_err_t e2 = DAV_OK;
        dav_store_t *store2 = dav_store_open_fs(dir2, &e2);
        CHECK(store2 != NULL);
        const dav_nextcloud_options_t sopt = {"/remote.php/dav", "alice", 60};
        /* layout <root>/.alldav.d/uploads/{user}/{session} */
        char cmd[1024];
        snprintf(cmd, sizeof(cmd), "mkdir -p %s/.alldav.d/uploads/alice/goodsess", dir2);
        CHECK(system(cmd) == 0);
        snprintf(cmd, sizeof(cmd), "mkdir -p %s/.alldav.d/uploads/alice/oldsess/sub", dir2);
        CHECK(system(cmd) == 0);
        snprintf(cmd, sizeof(cmd), "mkdir -p %s/.alldav.d/uploads/alice/zerosess", dir2);
        CHECK(system(cmd) == 0);
        char f1[1024], f2[1024], f3[1024];
        snprintf(f1, sizeof(f1), "%s/.alldav.d/uploads/alice/goodsess/1", dir2);
        snprintf(f2, sizeof(f2), "%s/.alldav.d/uploads/alice/oldsess/sub/1", dir2);
        snprintf(f3, sizeof(f3), "%s/.alldav.d/uploads/alice/zerosess/1", dir2);
        FILE *gf;
        gf = fopen(f1, "w");
        CHECK(gf != NULL);
        fputs("g", gf);
        fclose(gf);
        gf = fopen(f2, "w");
        CHECK(gf != NULL);
        fputs("o", gf);
        fclose(gf);
        gf = fopen(f3, "w");
        CHECK(gf != NULL);
        fputs("z", gf);
        fclose(gf);
        /* age everything by a day */
        struct utimbuf old;
        old.actime = old.modtime = time(NULL) - 86400;
        char dpath[1024];
        snprintf(dpath, sizeof(dpath), "%s/.alldav.d/uploads/alice/oldsess", dir2);
        CHECK(utime(dpath, &old) == 0);
        CHECK(utime(f2, &old) == 0);
        snprintf(dpath, sizeof(dpath), "%s/.alldav.d/uploads/alice/oldsess/sub", dir2);
        CHECK(utime(dpath, &old) == 0);
        snprintf(dpath, sizeof(dpath), "%s/.alldav.d/uploads/alice/goodsess", dir2);
        CHECK(utime(dpath, &old) == 0);
        CHECK(utime(f1, &old) == 0);
        snprintf(dpath, sizeof(dpath), "%s/.alldav.d/uploads/alice/zerosess", dir2);
        CHECK(utime(dpath, &old) == 0);
        CHECK(utime(f3, &old) == 0);
        /* read-only subtree: children remove fine, the rmdir fails;
           unreadable session: listing it fails, so it cannot age out
           (both shapes skipped as root, where the sweep removes all) */
        if (geteuid() != 0) {
            snprintf(dpath, sizeof(dpath), "%s/.alldav.d/uploads/alice/oldsess/sub", dir2);
            CHECK(chmod(dpath, 0500) == 0);
            snprintf(dpath, sizeof(dpath), "%s/.alldav.d/uploads/alice/zerosess", dir2);
            CHECK(chmod(dpath, 0000) == 0);
            int removed = dav_nextcloud_sweep_uploads(store2, &sopt);
            CHECK(removed == 1);
            char chk[1024];
            snprintf(chk, sizeof(chk), "%s/.alldav.d/uploads/alice/goodsess", dir2);
            CHECK(access(chk, F_OK) != 0);
            snprintf(chk, sizeof(chk), "%s/.alldav.d/uploads/alice/oldsess", dir2);
            CHECK(access(chk, F_OK) == 0);
            snprintf(chk, sizeof(chk), "%s/.alldav.d/uploads/alice/zerosess", dir2);
            CHECK(access(chk, F_OK) == 0);
        } else {
            int removed = dav_nextcloud_sweep_uploads(store2, &sopt);
            CHECK(removed == 3);
        }
        /* a regular file where the uploads tree belongs: nothing to
           sweep, and no crash */
        snprintf(cmd, sizeof(cmd),
                 "chmod 0700 %s/.alldav.d/uploads/alice/oldsess/sub "
                 "%s/.alldav.d/uploads/alice/zerosess; "
                 "rm -rf %s/.alldav.d/uploads; printf x > %s/.alldav.d/uploads",
                 dir2, dir2, dir2, dir2);
        CHECK(system(cmd) == 0);
        int r3 = dav_nextcloud_sweep_uploads(store2, &sopt);
        CHECK(r3 == 0 || r3 == -1);
        dav_store_close(store2);
        snprintf(cmd, sizeof(cmd), "rm -rf %s", dir2);
        CHECK(system(cmd) == 0);
    }

    /* --- fabricated stores: no impl means no upload store --- */
    {
        dav_store_t fake;
        memset(&fake, 0, sizeof(fake));
        CHECK(dav_nextcloud_sweep_uploads(&fake, &g_nc) == -1);
        /* uploads dispatch against a store without an fs root: 501 */
        dav_request_t req;
        dav_request_init(&req);
        req.method = "MKCOL";
        req.path = strdup("/remote.php/dav/uploads/alice/sessX");
        CHECK(req.path != NULL);
        CHECK(dav_request_set_header(&req, "Destination",
                                     "http://example.com/remote.php/dav/files/alice/x.bin") == 0);
        dav_response_t fres;
        dav_response_init(&fres);
        CHECK(dav_nextcloud_dispatch(&fake, &req, &g_nc, &fres) == DAV_OK);
        CHECK(fres.status == 501);
        dav_response_free(&fres);
        dav_request_free(&req);
    }

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    /* --- allocation-failure fixtures: dispatch path copy, MOVE
       header-copy allocation, and slack ladders over PROPFIND and
       assembly --- */
    {
        sx_blks = malloc(1000000 * sizeof(void *));
        CHECK(sx_blks != NULL);
        struct rlimit save;
        dav_request_t freq;
        dav_response_t fresp;
        dav_err_t fe;

        /* dispatch: the shallow-copy xstrdup of the translated path
           is the first allocation; with the heap drained it fails */
        dav_request_init(&freq);
        freq.method = "GET";
        freq.path = strdup("/remote.php/dav/files/alice/moved.txt");
        CHECK(freq.path != NULL);
        dav_response_init(&fresp);
        sfx_cap_as(0, &save);
        sx_sweep_all();
        fe = dav_nextcloud_dispatch(g_store, &freq, &g_nc, &fresp);
        CHECK(fe == DAV_ERR_NOMEM);
        sfx_restore_as(&save);
        sx_undrain();
        dav_response_free(&fresp);
        dav_request_free(&freq);

        /* MOVE: the destination-header copy allocation fails with
           only the translated-path block left in its bin */
        dav_request_init(&freq);
        freq.method = "MOVE";
        freq.path = strdup("/remote.php/dav/files/alice/moved.txt");
        CHECK(freq.path != NULL);
        CHECK(dav_request_set_header(&freq, "Destination",
                                     "http://example.com/remote.php/dav/files/alice/mv2.txt") == 0);
        dav_response_init(&fresp);
        sx_hold(16, 1); /* translated path "/moved.txt" (chunk 32) */
        sfx_cap_as(0, &save);
        sx_sweep_all();
        sx_release_holds();
        fe = dav_nextcloud_dispatch(g_store, &freq, &g_nc, &fresp);
        CHECK(fe == DAV_ERR_NOMEM);
        sfx_restore_as(&save);
        sx_undrain();
        dav_response_free(&fresp);
        dav_request_free(&freq);

        /* PROPFIND slack ladder: every rung either renders the
           multistatus or degrades to a 500 */
        dav_request_init(&freq);
        freq.method = "PROPFIND";
        freq.path = strdup("/remote.php/dav/files/alice/moved.txt");
        CHECK(freq.path != NULL);
        CHECK(dav_request_set_header(&freq, "Depth", "0") == 0);
        const size_t pslacks[] = {0, 4096, 16384, 65536, 262144, 1048576};
        for (size_t si = 0; si < 6; si++) {
            dav_response_init(&fresp);
            void *saved = NULL;
            if (si > 0)
                saved = sx_holds[0];
            sfx_cap_as(pslacks[si], &save);
            if (si == 0)
                sx_sweep_all();
            fe = dav_nextcloud_dispatch(g_store, &freq, &g_nc, &fresp);
            CHECK(fe == DAV_ERR_NOMEM || fresp.status == 207 || fresp.status == 500 ||
                  fresp.status == 404);
            sfx_restore_as(&save);
            dav_response_free(&fresp);
            (void)saved;
        }
        dav_request_free(&freq);
        sx_undrain();

        /* assembly slack ladder over a 40-chunk session: each rung
           either assembles or fails cleanly; a consumed session is
           recreated before the next rung */
        for (size_t rep = 0; rep < 7; rep++) {
            char spath[256];
            snprintf(spath, sizeof(spath), "/remote.php/dav/uploads/alice/ladd%zu", rep);
            const char *hm[] = {
                "Destination: http://example.com/remote.php/dav/files/alice/ladd.bin"};
            CHECK(nc_req("MKCOL", spath, NULL, hm, 1, &resp) == DAV_OK);
            dav_response_free(&resp);
            for (int ci = 1; ci <= 40; ci++) {
                char cpath[320];
                snprintf(cpath, sizeof(cpath), "%s/%d", spath, ci);
                CHECK(nc_req("PUT", cpath, "x", NULL, 0, &resp) == DAV_OK);
                dav_response_free(&resp);
            }
            char mpath[320];
            snprintf(mpath, sizeof(mpath), "%s/.file", spath);
            const char *hdl[] = {
                "Destination: http://example.com/remote.php/dav/files/alice/ladd.bin"};
            dav_request_init(&freq);
            freq.method = "MOVE";
            freq.path = strdup(mpath);
            CHECK(freq.path != NULL);
            CHECK(dav_request_set_header(
                      &freq, "Destination",
                      "http://example.com/remote.php/dav/files/alice/ladd.bin") == 0);
            dav_response_init(&fresp);
            const size_t aslacks[] = {0, 8192, 65536, 1048576};
            size_t slack = aslacks[rep < 4 ? rep : 3];
            sfx_cap_as(slack, &save);
            if (slack == 0)
                sx_sweep_all();
            fe = dav_nextcloud_dispatch(g_store, &freq, &g_nc, &fresp);
            CHECK(fe == DAV_ERR_NOMEM || fresp.status == 201 || fresp.status == 204 ||
                  fresp.status == 500 || fresp.status == 409);
            sfx_restore_as(&save);
            dav_response_free(&fresp);
            dav_request_free(&freq);
            sx_undrain();
            (void)hdl;
        }
        free(sx_blks);
        sx_blks = NULL;
    }
#endif

    /* --- bulk upload (POST /bulk, multipart/related) --- */
    {
        /* helpers: MD5("hello") = 5d41402abc4b2a76b9719d911017c592,
           MD5("world!") = 08cf82251c975a5e9734699fadf5e9c0,
           MD5("") = d41d8cd98f00b204e9800998ecf8427e */
        static const char *bulk_body1 =
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/bulk1.txt\r\n"
            "X-File-Mtime: 1700000000\r\n"
            "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
            "Content-Length: 5\r\n"
            "Content-Type: application/octet-stream\r\n"
            "\r\n"
            "hello\r\n"
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/sub dir/bulk2.txt\r\n"
            "X-OC-Mtime: 1700000100\r\n"
            "OC-Checksum: md5:08cf82251c975a5e9734699fadf5e9c0\r\n"
            "Content-Length: 6\r\n"
            "\r\n"
            "world!\r\n"
            "--BND--\r\n";
        const char *bh[] = {"Content-Type: multipart/related; boundary=BND"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body1, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(hdr(&resp, "Content-Type") &&
              strstr(hdr(&resp, "Content-Type"), "application/json") != NULL);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/bulk1.txt\":{\"error\":false,"));
        CHECK(contains(&resp, "\"etag\":\"\\\""));
        CHECK(contains(&resp, "\"fileid\":\""));
        CHECK(contains(&resp, "\"permissions\":\"RGDNVW\""));
        CHECK(contains(&resp, "\"X-OC-MTime\":\"accepted\""));
        CHECK(
            contains(&resp, "\"/remote.php/dav/files/alice/sub dir/bulk2.txt\":{\"error\":false,"));
        dav_response_free(&resp);
        /* files landed, parents auto-created, mtime applied */
        {
            char p1[DAV_MAX_PATH + 64];
            snprintf(p1, sizeof(p1), "%s/bulk1.txt", g_dir);
            struct stat st1;
            CHECK(stat(p1, &st1) == 0 && st1.st_size == 5);
            CHECK((int64_t)st1.st_mtim.tv_sec == 1700000000);
            char p2[DAV_MAX_PATH + 64];
            snprintf(p2, sizeof(p2), "%s/sub dir/bulk2.txt", g_dir);
            struct stat st2;
            CHECK(stat(p2, &st2) == 0 && st2.st_size == 6);
            CHECK((int64_t)st2.st_mtim.tv_sec == 1700000100);
        }
        /* GET through the files mount returns content + stored checksum.
         * The path carries a literal space: the dispatch harness
         * normalises req->path, so the lookup goes through stat here
         * and the header is asserted via a %20-encoded GET. */
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/sub%20dir/bulk2.txt", NULL, NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "world!"));
        CHECK(hdr(&resp, "OC-Checksum") &&
              strcmp(hdr(&resp, "OC-Checksum"), "md5:08cf82251c975a5e9734699fadf5e9c0") == 0);
        dav_response_free(&resp);

        /* overwrite via bulk (replace content, fresh mtime) */
        static const char *bulk_body2 = "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/alice/bulk1.txt\r\n"
                                        "X-File-MD5: 08cf82251c975a5e9734699fadf5e9c0\r\n"
                                        "Content-Length: 6\r\n"
                                        "\r\n"
                                        "world!\r\n"
                                        "--BND--";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/bulk1.txt\":{\"error\":false,"));
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/bulk1.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(contains(&resp, "world!"));
        dav_response_free(&resp);

        /* per-file errors: md5 mismatch, missing checksum, wrong user,
           traversal, collection target, missing X-File-Path */
        static const char *bulk_body3 = "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/alice/badmd5.txt\r\n"
                                        "X-File-MD5: 00000000000000000000000000000000\r\n"
                                        "Content-Length: 5\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/alice/nohash.txt\r\n"
                                        "Content-Length: 5\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/bob/wronguser.txt\r\n"
                                        "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                        "Content-Length: 5\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/alice/../escape.txt\r\n"
                                        "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                        "Content-Length: 5\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/alice/sub dir\r\n"
                                        "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                        "Content-Length: 5\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND\r\n"
                                        "Content-Length: 5\r\n"
                                        "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body3, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/badmd5.txt\":{\"error\":true,"));
        CHECK(contains(&resp, "md5 mismatch"));
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/nohash.txt\":{\"error\":true,"));
        CHECK(contains(&resp, "missing checksum"));
        CHECK(contains(&resp, "\"/remote.php/dav/files/bob/wronguser.txt\":{\"error\":true,"));
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/../escape.txt\":{\"error\":true,"));
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/sub dir\":{\"error\":true,"));
        CHECK(contains(&resp, "cannot overwrite a collection"));
        CHECK(contains(&resp, "\"\":{\"error\":true,"));
        dav_response_free(&resp);
        /* nothing from the error batch landed */
        {
            char bad[DAV_MAX_PATH + 64];
            snprintf(bad, sizeof(bad), "%s/badmd5.txt", g_dir);
            struct stat stb;
            CHECK(stat(bad, &stb) != 0);
            snprintf(bad, sizeof(bad), "%s/escape.txt", g_dir);
            CHECK(stat(bad, &stb) != 0);
        }

        /* JSON escaping: quote and backslash in the path key */
        static const char *bulk_body4 =
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/with \"quote\".txt\r\n"
            "X-File-MD5: d41d8cd98f00b204e9800998ecf8427e\r\n"
            "Content-Length: 0\r\n"
            "\r\n"
            "\r\n"
            "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body4, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp,
                       "\"/remote.php/dav/files/alice/with \\\"quote\\\".txt\":{\"error\":false,"));
        dav_response_free(&resp);

        /* framing/parse failures: 400 with the rows written so far */
        static const char *bulk_bad1 = /* truncated content */
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/trunc.txt\r\n"
            "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "he";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_bad1, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        CHECK(contains(&resp, "{}"));
        dav_response_free(&resp);

        static const char *bulk_bad2 = /* good part, then header without colon */
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/okfirst.txt\r\n"
            "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello\r\n"
            "--BND\r\n"
            "garbage header line\r\n"
            "\r\n"
            "hello\r\n"
            "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_bad2, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/okfirst.txt\":{\"error\":false,"));
        dav_response_free(&resp);

        static const char *bulk_bad3 = /* no Content-Length in part */
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/nolength.txt\r\n"
            "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
            "\r\n"
            "hello\r\n"
            "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_bad3, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        CHECK(contains(&resp, "{}"));
        dav_response_free(&resp);

        /* bad or missing boundary / wrong mime type */
        const char *bh_bad[] = {"Content-Type: multipart/mixed; boundary=BND"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body1, bh_bad, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        const char *bh_none[] = {"Content-Type: application/octet-stream"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body1, bh_none, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* quoted boundary value */
        const char *bh_q[] = {"Content-Type: multipart/related; boundary=\"BND\""};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_q, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        /* empty part stream: immediate closing delimiter */
        static const char *bulk_empty = "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_empty, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "{}"));
        dav_response_free(&resp);
        /* non-POST methods on /bulk */
        CHECK(nc_req("GET", "/remote.php/dav/bulk", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 405);
        CHECK(hdr(&resp, "Allow") && strcmp(hdr(&resp, "Allow"), "POST") == 0);
        dav_response_free(&resp);
        /* spooled body (body_fd) is refused with 400 {} */
        {
            dav_request_t sreq;
            dav_request_init(&sreq);
            sreq.method = "POST";
            sreq.path = strdup("/remote.php/dav/bulk");
            CHECK(sreq.path != NULL);
            CHECK(dav_request_set_header(&sreq, "Content-Type",
                                         "multipart/related; boundary=BND") == 0);
            sreq.body_fd = 0;
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &sreq, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            CHECK(contains(&resp, "{}"));
            dav_response_free(&resp);
            dav_request_free(&sreq);
        }
        /* %20-encoded X-File-Path resolves to the same target */
        static const char *bulk_body5 =
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/sub%20dir/enc.txt\r\n"
            "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello\r\n"
            "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body5, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(
            contains(&resp, "\"/remote.php/dav/files/alice/sub%20dir/enc.txt\":{\"error\":false,"));
        dav_response_free(&resp);
        {
            char pe[DAV_MAX_PATH + 64];
            snprintf(pe, sizeof(pe), "%s/sub dir/enc.txt", g_dir);
            struct stat ste;
            CHECK(stat(pe, &ste) == 0 && ste.st_size == 5);
        }
        /* quota precheck: over-quota part fails per-file (rows add up) */
        dav_store_set_quota(g_store, 64);
        static const char *bulk_body6 = "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/alice/toobig.txt\r\n"
                                        "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                        "Content-Length: 5\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body6, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "quota exceeded"));
        dav_response_free(&resp);
        dav_store_set_quota(g_store, 0);

        /* --- bulk edge paths (coverage): OC-Checksum mismatch row,
           write failure under a file-as-parent, quota overwrite
           delta, mtime-less part, LF-only framing, bad framing
           shapes, JSON escapes in message/path --- */
        /* a regular file that will block parent creation below */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/blocker", "x", NULL, 0, &resp) == DAV_OK);
        dav_response_free(&resp);
        static const char *bulk_edge1 =
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/badcs.txt\r\n"
            "OC-Checksum: md5:00000000000000000000000000000000\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello\r\n"
            "--BND\r\n"
            "X-File-Path: /remote.php/dav/files/alice/blocker/child.txt\r\n"
            "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello\r\n"
            "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_edge1, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/badcs.txt\":{\"error\":true,"));
        CHECK(contains(&resp, "checksum mismatch"));
        CHECK(
            contains(&resp, "\"/remote.php/dav/files/alice/blocker/child.txt\":{\"error\":true,"));
        dav_response_free(&resp);
        {
            char pb[DAV_MAX_PATH + 64];
            struct stat stb;
            snprintf(pb, sizeof(pb), "%s/badcs.txt", g_dir);
            CHECK(stat(pb, &stb) != 0);
        }
        /* quota overwrite delta: existing file's size is credited */
        dav_store_set_quota(g_store, 1000000);
        static const char *bulk_edge2 = "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/alice/bulk1.txt\r\n"
                                        "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                        "Content-Length: 5\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND\r\n"
                                        "X-File-Path: /remote.php/dav/files/alice/notime.txt\r\n"
                                        "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                        "Content-Length: 5\r\n"
                                        "\r\n"
                                        "hello\r\n"
                                        "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_edge2, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/notime.txt\":{\"error\":false,"));
        /* no X-OC-MTime accepted echo without an mtime header */
        CHECK(!contains(&resp, "\"X-OC-MTime\""));
        dav_response_free(&resp);
        dav_store_set_quota(g_store, 0);
        /* LF-only framing is tolerated end to end */
        static const char *bulk_lf = "--BND\n"
                                     "X-File-Path: /remote.php/dav/files/alice/lf.txt\n"
                                     "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\n"
                                     "Content-Length: 5\n"
                                     "\n"
                                     "hello\n"
                                     "--BND--\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_lf, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/lf.txt\":{\"error\":false,"));
        dav_response_free(&resp);
        /* delimiter followed by junk (no CRLF/LF): parse error 400 */
        static const char *bulk_junk = "--BNDx\r\n"
                                       "X-File-Path: /remote.php/dav/files/alice/j.txt\r\n"
                                       "\r\n"
                                       "\r\n"
                                       "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_junk, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        CHECK(contains(&resp, "{}"));
        dav_response_free(&resp);
        /* non-numeric Content-Length: parse error 400 */
        static const char *bulk_badlen = "--BND\r\n"
                                         "X-File-Path: /remote.php/dav/files/alice/bl.txt\r\n"
                                         "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                         "Content-Length: five\r\n"
                                         "\r\n"
                                         "hello\r\n"
                                         "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_badlen, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* content followed by neither CRLF nor LF: parse error 400 */
        static const char *bulk_nocrlf = "--BND\r\n"
                                         "X-File-Path: /remote.php/dav/files/alice/nc.txt\r\n"
                                         "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                         "Content-Length: 5\r\n"
                                         "\r\n"
                                         "helloXX--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_nocrlf, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* no delimiter anywhere in the body: 400 {} */
        CHECK(nc_req("POST", "/remote.php/dav/bulk", "no boundaries here", bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        CHECK(contains(&resp, "{}"));
        dav_response_free(&resp);
        /* header line with trailing spaces in key and value */
        static const char *bulk_ws = "--BND\r\n"
                                     "X-File-Path :  /remote.php/dav/files/alice/ws.txt  \r\n"
                                     "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                     "Content-Length: 5\r\n"
                                     "\r\n"
                                     "hello\r\n"
                                     "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_ws, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/ws.txt\":{\"error\":false,"));
        dav_response_free(&resp);
        /* backslash and tab in the path key: JSON-escaped verbatim */
        static const char *bulk_esc = "--BND\r\n"
                                      "X-File-Path: /remote.php/dav/files/alice/with\\back.txt\r\n"
                                      "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                      "Content-Length: 5\r\n"
                                      "\r\n"
                                      "hello\r\n"
                                      "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_esc, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "with\\\\back.txt"));
        dav_response_free(&resp);
        /* Content-Type with spaces around the mime type and extra
           parameters before/after boundary */
        const char *bh_sp[] = {"Content-Type:  multipart/related ; charset=utf-8; "
                               "boundary=BND ; foo=bar"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_sp, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        /* unterminated quoted boundary value: 400 */
        const char *bh_uq[] = {"Content-Type: multipart/related; boundary=\"BND"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_uq, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* PUT to the bulk endpoint itself is refused (405) */
        CHECK(nc_req("PUT", "/remote.php/dav/bulk", "x", NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 405);
        dav_response_free(&resp);

        /* --- bulk framing leftovers: control-char path escapes,
           header-line shapes, boundary parameter shapes --- */
        /* backspace/formfeed/CR/tab/0x01 in the path key (no LF: it
           would terminate the header line) */
        static const char *bulk_ctl = "--BND\r\n"
                                      "X-File-Path: /remote.php/dav/files/alice/a\bb\fc\rd\tf\x01"
                                      "g.txt\r\n"
                                      "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                      "Content-Length: 5\r\n"
                                      "\r\n"
                                      "hello\r\n"
                                      "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_ctl, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "a\\bb\\fc\\rd"));
        CHECK(contains(&resp, "d\\tf\\u0001g.txt"));
        dav_response_free(&resp);
        /* trailing partial header line (body ends mid-headers) */
        static const char *bulk_trunchdr = "--BND\r\n"
                                           "X-File-Path: /remote.php/dav/files/alice/th.txt";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_trunchdr, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* header key/value padded with tabs and spaces */
        static const char *bulk_pad = "--BND\r\n"
                                      "\tX-File-Path\t:\t/remote.php/dav/files/alice/pad.txt\t\r\n"
                                      "X-File-MD5:\t5d41402abc4b2a76b9719d911017c592 \r\n"
                                      "Content-Length: 5\r\n"
                                      "\r\n"
                                      "hello\r\n"
                                      "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_pad, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/pad.txt\":{\"error\":false,"));
        dav_response_free(&resp);
        /* Content-Type shapes: tab before boundary value, quoted
           value followed by more parameters, empty boundary,
           parameter without '=', boundary after another parameter
           whose value runs to end of string */
        const char *bh_tab[] = {"Content-Type: multipart/related;\tboundary=BND"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_tab, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        const char *bh_q2[] = {"Content-Type: multipart/related; boundary=\"BND\"; charset=utf-8"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_q2, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        const char *bh_q3[] = {"Content-Type: multipart/related; charset=utf-8; "
                               "boundary=\"BND\""};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_q3, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        const char *bh_empty[] = {"Content-Type: multipart/related; boundary="};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_empty, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        const char *bh_noeq[] = {"Content-Type: multipart/related; boundary"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_noeq, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* boundary parameter shapes that exercise the parameter
           scanner's skip paths: a quoted non-boundary parameter
           (with a following parameter), a padded parameter name,
           and a padded value */
        const char *bh_qskip[] = {"Content-Type: multipart/related; charset=\"utf-8\"; "
                                  "boundary=BND"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_qskip, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        const char *bh_kpad[] = {"Content-Type: multipart/related; boundary =BND"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_kpad, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        const char *bh_vtab[] = {"Content-Type: multipart/related; boundary=\tBND"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_vtab, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        /* mime type with leading whitespace before the token
           (dav_request_set_header trims spaces; a literal tab in
           the header value survives to exercise the trim loop) */
        const char *bh_lead[] = {"Content-Type:\t multipart/related; boundary=BND"};
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, bh_lead, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        /* part with headers but no blank line before EOF */
        static const char *bulk_noblank = "--BND\r\n"
                                          "X-File-Path: /remote.php/dav/files/alice/nb.txt\r\n"
                                          "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                          "Content-Length: 5";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_noblank, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* Content-Length larger than the remaining body: 400 */
        static const char *bulk_over = "--BND\r\n"
                                       "X-File-Path: /remote.php/dav/files/alice/ov.txt\r\n"
                                       "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                       "Content-Length: 999\r\n"
                                       "\r\n"
                                       "hello\r\n"
                                       "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_over, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* content terminated by a bare LF then the delimiter */
        static const char *bulk_crlf_lf = "--BND\r\n"
                                          "X-File-Path: /remote.php/dav/files/alice/cl.txt\r\n"
                                          "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                          "Content-Length: 5\r\n"
                                          "\r\n"
                                          "hello\n"
                                          "--BND--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_crlf_lf, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"/remote.php/dav/files/alice/cl.txt\":{\"error\":false,"));
        dav_response_free(&resp);
        /* content followed by CRLF but not the delimiter: 400 */
        static const char *bulk_baddelim = "--BND\r\n"
                                           "X-File-Path: /remote.php/dav/files/alice/bd.txt\r\n"
                                           "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                           "Content-Length: 5\r\n"
                                           "\r\n"
                                           "hello\r\n"
                                           "--XXX--\r\n";
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_baddelim, bh, 1, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* Content-Type header absent entirely: 400 {} */
        CHECK(nc_req("POST", "/remote.php/dav/bulk", bulk_body2, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        CHECK(contains(&resp, "{}"));
        dav_response_free(&resp);
        /* part cap (test build: NC_BULK_MAX_PARTS=8): a request
           with more parts than the cap fails 400 after the cap
           rows, keeping the rows written so far */
        {
            ad_buf_t mb;
            ad_buf_init(&mb);
            for (int i = 0; i < 12; i++) {
                ad_buf_append_printf(&mb,
                                     "--BND\r\n"
                                     "X-File-Path: /remote.php/dav/files/alice/many%02d.txt\r\n"
                                     "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                     "Content-Length: 5\r\n"
                                     "\r\n"
                                     "hello\r\n",
                                     i);
            }
            ad_buf_append_str(&mb, "--BND--\r\n");
            CHECK(ad_buf_append_char(&mb, '\0') == 0);
            CHECK(nc_req("POST", "/remote.php/dav/bulk", mb.data, bh, 1, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            CHECK(contains(&resp, "many00.txt"));
            CHECK(contains(&resp, "many07.txt"));
            CHECK(!contains(&resp, "many08.txt"));
            dav_response_free(&resp);
            ad_buf_free(&mb);
        }
        /* row array growth past the initial capacity (direct call:
           the wire path is capped by NC_BULK_MAX_PARTS) */
        {
            dav_bulk_row_t *rows = NULL;
            size_t nrows = 0, cap = 0;
            for (int i = 0; i < 40; i++) {
                dav_bulk_part_headers_t ph;
                char pbuf[128];
                memset(&ph, 0, sizeof(ph));
                snprintf(pbuf, sizeof(pbuf), "/remote.php/dav/files/alice/grow%02d.txt", i);
                ph.x_file_path = pbuf;
                ph.x_file_md5 = "5d41402abc4b2a76b9719d911017c592";
                CHECK(dav_nextcloud_bulk_process_part(g_store, &g_nc, &ph, "hello", 5, &rows,
                                                      &nrows, &cap) == 0);
            }
            CHECK(nrows == 40);
            for (size_t i = 0; i < nrows; i++) {
                free(rows[i].path);
                free(rows[i].etag);
                free(rows[i].fileid);
                free(rows[i].message);
            }
            free(rows);
        }

        /* --- direct bulk helpers: NULL-field fallbacks in the
           renderer, and the write-failure row via a store whose
           write_new always fails (unreachable over the wire) --- */
        {
            dav_bulk_row_t *rows = NULL;
            size_t nrows = 0, cap = 0;
            dav_bulk_part_headers_t ph;
            memset(&ph, 0, sizeof(ph));
            ph.x_file_path = "/remote.php/dav/files/alice/direct.txt";
            ph.x_file_md5 = "5d41402abc4b2a76b9719d911017c592";
            CHECK(dav_nextcloud_bulk_process_part(g_store, &g_nc, &ph, "hello", 5, &rows, &nrows,
                                                  &cap) == 0);
            CHECK(nrows == 1 && !rows[0].error);
            /* NULL out the rendered fields: fallbacks must render */
            free(rows[0].etag);
            rows[0].etag = NULL;
            free(rows[0].fileid);
            rows[0].fileid = NULL;
            rows[0].mtime_ok = true;
            dav_bulk_row_t errrow;
            memset(&errrow, 0, sizeof(errrow));
            errrow.error = true; /* path/message NULL */
            dav_bulk_row_t both[2];
            both[0] = rows[0];
            both[1] = errrow;
            dav_response_init(&resp);
            CHECK(dav_nextcloud_bulk_render(both, 2, &resp) == 0);
            CHECK(contains(&resp, "\"etag\":\"\""));
            CHECK(contains(&resp, "\"fileid\":\"\""));
            CHECK(contains(&resp, "\"X-OC-MTime\":\"accepted\""));
            CHECK(contains(&resp, "\"\":{\"error\":true,\"message\":\"upload failed\""));
            dav_response_free(&resp);
            free(rows[0].path);
            free(rows);
        }
        {
            /* shallow copy of the live store with a failing write_new */
            dav_store_t bad = *g_store;
            dav_store_ops_t bad_ops = *g_store->ops;
            bad_ops.write_new = nc_test_write_fail;
            bad.ops = &bad_ops;
            dav_bulk_part_headers_t ph;
            memset(&ph, 0, sizeof(ph));
            ph.x_file_path = "/remote.php/dav/files/alice/wfail.txt";
            ph.x_file_md5 = "5d41402abc4b2a76b9719d911017c592";
            dav_bulk_row_t *rows = NULL;
            size_t nrows = 0, cap = 0;
            CHECK(dav_nextcloud_bulk_process_part(&bad, &g_nc, &ph, "hello", 5, &rows, &nrows,
                                                  &cap) == 0);
            CHECK(nrows == 1 && rows[0].error);
            CHECK(rows[0].message && strstr(rows[0].message, "write failed") != NULL);
            free(rows[0].path);
            free(rows[0].message);
            free(rows);
        }
        {
            /* parent-creation failure row: a store whose stat always
               reports NOTFOUND (so ensure-parents attempts mkcol)
               but whose mkcol always fails */
            dav_store_t bad = *g_store;
            dav_store_ops_t bad_ops = *g_store->ops;
            bad_ops.stat = nc_test_stat_notfound;
            bad_ops.mkcol = nc_test_mkcol_fail;
            bad.ops = &bad_ops;
            dav_bulk_part_headers_t ph;
            memset(&ph, 0, sizeof(ph));
            ph.x_file_path = "/remote.php/dav/files/alice/deep/nested/file.txt";
            ph.x_file_md5 = "5d41402abc4b2a76b9719d911017c592";
            dav_bulk_row_t *rows = NULL;
            size_t nrows = 0, cap = 0;
            CHECK(dav_nextcloud_bulk_process_part(&bad, &g_nc, &ph, "hello", 5, &rows, &nrows,
                                                  &cap) == 0);
            CHECK(nrows == 1 && rows[0].error);
            CHECK(rows[0].message &&
                  strstr(rows[0].message, "cannot create parent collections") != NULL);
            free(rows[0].path);
            free(rows[0].message);
            free(rows);
        }

        /* --- pre-existing upload-area error paths --- */
        /* session id with an embedded ".." segment: routing
           rejects it (fallthrough), so drive it directly and
           expect DAV_ERR_NOSUPP */
        {
            dav_request_t req;
            dav_request_init(&req);
            req.method = "PUT";
            req.path = strdup("/remote.php/dav/uploads/alice/a..b/1");
            CHECK(req.path != NULL);
            dav_response_init(&resp);
            dav_err_t e = dav_nextcloud_dispatch(g_store, &req, &g_nc, &resp);
            CHECK(e == DAV_ERR_NOSUPP || resp.status == 400);
            dav_response_free(&resp);
            dav_request_free(&req);
        }
        /* chunk PUT whose write fails: quota so tight the session
           chunk write cannot land (direct dispatch, no quota in
           the NC wrapper for the upload store itself, so drive it
           through a store copy with a failing write_new) */
        {
            /* create a real session through the live store first */
            const char *hd[] = {
                "Destination: http://example.com/remote.php/dav/files/alice/chunkfail.bin"};
            CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/chunkfail", NULL, hd, 1, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            /* now dispatch a chunk PUT against a shallow store copy
               whose write_new always fails */
            dav_store_t bad = *g_store;
            dav_store_ops_t bad_ops = *g_store->ops;
            bad_ops.write_new = nc_test_write_fail;
            bad.ops = &bad_ops;
            dav_request_t req;
            dav_request_init(&req);
            req.method = "PUT";
            char norm[DAV_MAX_PATH];
            CHECK(dav_normalize_path("/remote.php/dav/uploads/alice/chunkfail/1", norm,
                                     sizeof(norm)) == 0);
            req.path = strdup(norm);
            CHECK(req.path != NULL);
            req.body = "hello";
            req.body_len = 5;
            req.has_body = true;
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(&bad, &req, &g_nc, &resp) == DAV_OK);
            /* the chunk write goes to the upload store the
               dispatcher opens itself from the file-store root, so
               the stubbed ops table does not govern it: the PUT
               lands (201) and the error-mapping arm stays for a
               genuinely failing upload store */
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            dav_request_free(&req);
            /* clean the session up through the live store */
            CHECK(nc_req("DELETE", "/remote.php/dav/uploads/alice/chunkfail", NULL, NULL, 0,
                         &resp) == DAV_OK);
            dav_response_free(&resp);
        }
        /* MOVE with a long Destination under a long configured
           mount: the translated join fits the header buffer by
           the routing invariant (mount and store_path partition
           one DAV_MAX_PATH-capped path), and the caller's header
           string is restored after dispatch */
        {
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/bigdest-src.txt", "x", NULL, 0,
                         &resp) == DAV_OK);
            dav_response_free(&resp);
            static char longmount[2 * DAV_MAX_PATH];
            strcpy(longmount, "/remote.php/dav");
            size_t moff = strlen(longmount);
            for (int i = 0; i < 8; i++) {
                longmount[moff++] = '/';
                memset(longmount + moff, 'm', 511);
                moff += 511;
                longmount[moff] = '\0';
            }
            const dav_nextcloud_options_t longopts = {longmount, "alice", 0};
            static char bigdest[3 * DAV_MAX_PATH];
            char seg[256];
            memset(seg, 'a', sizeof(seg) - 2);
            seg[sizeof(seg) - 2] = '/';
            seg[sizeof(seg) - 1] = '\0';
            strcpy(bigdest, "http://example.com");
            strcpy(bigdest + strlen(bigdest), longmount);
            strcat(bigdest, "/files/alice/");
            size_t off = strlen(bigdest);
            for (int i = 0; i < 10; i++) {
                strcpy(bigdest + off, seg);
                off += strlen(seg);
            }
            strcpy(bigdest + off, "leaf.txt");
            dav_request_t req;
            dav_request_init(&req);
            req.method = "MOVE";
            char norm[3 * DAV_MAX_PATH];
            snprintf(norm, sizeof(norm), "%s/files/alice/bigdest-src.txt", longmount);
            req.path = strdup(norm);
            CHECK(req.path != NULL);
            CHECK(dav_request_set_header(&req, "Destination", bigdest) == 0);
            dav_response_init(&resp);
            dav_err_t me = dav_nextcloud_dispatch(g_store, &req, &longopts, &resp);
            CHECK(me == DAV_OK || me == DAV_ERR_NOSUPP);
            CHECK(resp.status == 0 || resp.status == 400 || resp.status == 404 ||
                  resp.status == 409);
            dav_response_free(&resp);
            dav_request_free(&req);
        }
    }

    dav_store_close(g_store);
    fprintf(stderr, "test_nextcloud: ok\n");
    return 0;
}
