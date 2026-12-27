#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/auth.h"
#include "alldav/dav.h"
#include "alldav/nextcloud.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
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
#include <sys/wait.h>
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

/* Clone helpers (src/core/internal.h test surface). */
int dav_clone_file_fd(int sfd, int dfd);
int dav_copy_bytes_fd(int sfd, int dfd);

static const dav_nextcloud_options_t g_nc = {"/remote.php/dav",
                                             "alice",
                                             0,
                                             NULL,
                                             NULL,
                                             NULL,
                                             NULL,
                                             NULL,
                                             NULL,
                                             NULL,
                                             false,
                                             NULL,
                                             NULL,
                                             false,
                                             NULL,
                                             0,
                                             0,
                                             0,
                                             NULL,
                                             0,
                                             0,
                                             NULL,
                                             NULL,
                                             false};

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

/* open_read stubs for the EXIF lazy-extract failure arms: hard
 * failure, and a directory fd whose read() errors. */
static int nc_test_open_read_fail(dav_store_t *s, const char *path, int *fd_out,
                                  dav_meta_t *meta_out, dav_err_t *err_out) {
    (void)s;
    (void)path;
    dav_meta_init(meta_out);
    *fd_out = -1;
    *err_out = DAV_ERR_IO;
    return -1;
}

static int nc_test_open_read_dir(dav_store_t *s, const char *path, int *fd_out,
                                 dav_meta_t *meta_out, dav_err_t *err_out) {
    (void)s;
    (void)path;
    (void)err_out;
    dav_meta_init(meta_out);
    *fd_out = open("/", O_RDONLY);
    return *fd_out >= 0 ? 0 : -1;
}

/* stat stub that fails NOTFOUND for one store path only (routing
 * stats for everything else still resolve) */
static dav_err_t (*nc_test_real_stat)(dav_store_t *, const char *, dav_meta_t *);
static const char *nc_test_stat_fail_path;
static dav_err_t nc_test_stat_fail_one(dav_store_t *s, const char *path, dav_meta_t *out) {
    if (nc_test_stat_fail_path && strcmp(path, nc_test_stat_fail_path) == 0) {
        dav_meta_init(out);
        return DAV_ERR_NOTFOUND;
    }
    return nc_test_real_stat(s, path, out);
}

/* Test auth_verify for the login-flow fixture: alice/hunter2 only,
 * canonical principal "alice". */
/* Diagnostic-sink capture for the login-flow failure logging
 * tests: records every message the library emits via
 * options.diag so a test can assert the failure was explained
 * (and that no credential ever rides along). */
static char nc_test_diag_buf[1024];
static int nc_test_diag_count;
static void nc_test_diag_sink(void *ud, const char *msg) {
    (void)ud;
    nc_test_diag_count++;
    snprintf(nc_test_diag_buf, sizeof(nc_test_diag_buf), "%s", msg ? msg : "");
}

static bool nc_test_auth_verify(void *ud, const char *user, const char *password,
                                char *principal_out, size_t principal_outsz) {
    (void)ud;
    if (!user || !password || strcmp(user, "alice") != 0 || strcmp(password, "hunter2") != 0)
        return false;
    if (principal_out && principal_outsz > 0)
        snprintf(principal_out, principal_outsz, "%s", "alice");
    return true;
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

/* Per-user test resolver: owner "puowner" maps to g_pu_store. */
static dav_store_t *g_pu_store;
static dav_store_t *pu_store_for_owner(void *ud, const char *owner) {
    (void)ud;
    return (owner && strcmp(owner, "puowner") == 0) ? g_pu_store : NULL;
}

static dav_err_t nc_req_pu(const char *method, const char *path, const char *body,
                           const char *principal, const char *const *hdrs, size_t nhdrs,
                           dav_response_t *resp) {
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    char norm[DAV_MAX_PATH];
    norm[0] = '\0';
    CHECK(dav_normalize_path(path, norm, sizeof(norm)) == 0);
    req.path = strdup(norm);
    CHECK(req.path != NULL);
    if (principal)
        req.principal = strdup(principal);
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
    dav_nextcloud_options_t pu = {"/remote.php/dav",
                                  NULL,
                                  0,
                                  NULL,
                                  NULL,
                                  NULL,
                                  NULL,
                                  NULL,
                                  NULL,
                                  NULL,
                                  true,
                                  pu_store_for_owner,
                                  NULL,
                                  false,
                                  NULL,
                                  0,
                                  0,
                                  0,
                                  NULL,
                                  0,
                                  0,
                                  NULL,
                                  NULL,
                                  false};
    dav_response_init(resp);
    dav_err_t e = dav_nextcloud_dispatch(g_store, &req, &pu, resp);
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

    /* --- per-user identity binding (strict {user} == principal) --- */
    {
        char ptmpl[] = "/tmp/alldav-nc-pu-XXXXXX";
        char *pdir2 = mkdtemp(ptmpl);
        CHECK(pdir2 != NULL);
        dav_err_t perr = DAV_OK;
        g_pu_store = dav_store_open_fs(pdir2, &perr);
        CHECK(g_pu_store != NULL && perr == DAV_OK);
        /* matching principal serves (files route on dispatch store) */
        CHECK(nc_req_pu("PUT", "/remote.php/dav/files/puowner/own.txt", "mine", "puowner", NULL, 0,
                        &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        /* mismatched principal: route declines entirely */
        CHECK(nc_req_pu("PROPFIND", "/remote.php/dav/files/puowner/own.txt", NULL, "mallory", NULL,
                        0, &resp) == DAV_ERR_NOSUPP);
        dav_response_free(&resp);
        /* no principal stamp: fails closed */
        CHECK(nc_req_pu("PROPFIND", "/remote.php/dav/files/puowner/own.txt", NULL, NULL, NULL, 0,
                        &resp) == DAV_ERR_NOSUPP);
        dav_response_free(&resp);
        /* per-user SEARCH: the arbiter form binds the body scope
         * user to the principal; cross-user and principal-less
         * scopes are refused, and rows come from the caller's
         * dispatch store with NC-mount hrefs */
        {
            const char *pu_q =
                "<?xml version=\"1.0\"?>"
                "<D:searchrequest xmlns:D=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">"
                "<D:basicsearch>"
                "<D:select><D:prop><D:displayname/><nc:upload_time/></D:prop></D:select>"
                "<D:from><D:scope><D:href>/remote.php/dav/files/puowner</D:href>"
                "<D:depth>infinity</D:depth></D:scope></D:from>"
                "</D:basicsearch></D:searchrequest>";
            /* Seed the delegate tree directly: the PUT above ran
             * on the shared g_store through nc_req_pu, so this
             * block drives dispatch on g_pu_store itself. */
            {
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_pu_store->ops->write_new(g_pu_store, "/own.txt", "mine", 4, &wm) == DAV_OK);
                dav_meta_free(&wm);
            }
            dav_request_t rq;
            dav_request_init(&rq);
            rq.method = "SEARCH";
            rq.path = strdup("/remote.php/dav");
            rq.body = pu_q;
            rq.body_len = strlen(pu_q);
            rq.has_body = true;
            rq.principal = strdup("puowner");
            dav_nextcloud_options_t puopts = {"/remote.php/dav",
                                              NULL,
                                              0,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              true,
                                              pu_store_for_owner,
                                              NULL,
                                              false,
                                              NULL,
                                              0,
                                              0,
                                              0,
                                              NULL,
                                              0,
                                              0,
                                              NULL,
                                              NULL,
                                              false};
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_pu_store, &rq, &puopts, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            if (!contains(&resp, "/remote.php/dav/files/puowner/own.txt"))
                fprintf(stderr, "per-user SEARCH body: %s\n",
                        resp.body.data ? resp.body.data : "(null)");
            CHECK(contains(&resp, "/remote.php/dav/files/puowner/own.txt"));
            CHECK(contains(&resp, "upload_time"));
            dav_response_free(&resp);
            /* cross-user scope: declined (400, no rows leak) */
            free(rq.principal);
            rq.principal = strdup("mallory");
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_pu_store, &rq, &puopts, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            CHECK(!contains(&resp, "own.txt"));
            dav_response_free(&resp);
            /* absent principal: fails closed */
            free(rq.principal);
            rq.principal = NULL;
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_pu_store, &rq, &puopts, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            dav_request_free(&rq);
        }
        /* NC-entry SEARCH scope grammar (pin mode, g_nc user alice):
         * the body scope must be {mount}/files/{user}[/...] with
         * the pin user; anything else is a 400 with no rows. The
         * absolute-URL form and the files-addressed route work. */
        {
            const char *ncq_tmpl =
                "<?xml version=\"1.0\"?>"
                "<D:searchrequest xmlns:D=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">"
                "<D:basicsearch>"
                "<D:select><D:prop><D:displayname/></D:prop></D:select>"
                "<D:from><D:scope><D:href>%s</D:href></D:scope></D:from>"
                "</D:basicsearch></D:searchrequest>";
            char ncq[2048];
            /* wrong-user scope under the pin */
            snprintf(ncq, sizeof(ncq), ncq_tmpl, "/remote.php/dav/files/bob");
            CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* scope without the /files/ segment */
            snprintf(ncq, sizeof(ncq), ncq_tmpl, "/remote.php/dav/alice");
            CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* scheme URL with no path component */
            snprintf(ncq, sizeof(ncq), ncq_tmpl, "https://dav.example.com");
            CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* over-long href (query strip overflow) */
            {
                static char longhref_nc[DAV_MAX_PATH + 128];
                strcpy(longhref_nc, "/remote.php/dav/files/alice/");
                memset(longhref_nc + strlen(longhref_nc), 'x', DAV_MAX_PATH);
                longhref_nc[strlen(longhref_nc)] = '\0';
                snprintf(ncq, sizeof(ncq), ncq_tmpl, longhref_nc);
                CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
                CHECK(resp.status == 400);
                dav_response_free(&resp);
            }
            /* mount-relative scope form (the iOS shape:
             * NextcloudKit scopes with /files/{user} and no mount
             * prefix because the request URL carries it), with
             * XML comments in the body as iOS emits them */
            snprintf(ncq, sizeof(ncq),
                     "<?xml version=\"1.0\"?>\n"
                     "<d:searchrequest xmlns:d=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">\n"
                     "<d:basicsearch>\n"
                     "<!-- ============ SELECT ============ -->\n"
                     "<d:select><d:prop><d:displayname/><nc:upload_time/></d:prop></d:select>\n"
                     "<d:from><d:scope><d:href>/files/alice</d:href>"
                     "<d:depth>infinity</d:depth></d:scope></d:from>\n"
                     "<!-- ============ WHERE ============ -->\n"
                     "<d:where><d:like><d:prop><d:getcontenttype/></d:prop>"
                     "<d:literal>image/%%</d:literal></d:like></d:where>\n"
                     "</d:basicsearch></d:searchrequest>");
            /* seed a probe image for the assertions below (the
             * later media block seeds its own under /alice/media) */
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/probe.jpg", "img", NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, "probe.jpg"));
            dav_response_free(&resp);
            /* mount-relative cross-user scope still refused */
            snprintf(ncq, sizeof(ncq), ncq_tmpl, "/files/bob");
            CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            CHECK(!contains(&resp, "probe.jpg"));
            dav_response_free(&resp);
            CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/probe.jpg", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
            /* scope outside the NC mount entirely */
            snprintf(ncq, sizeof(ncq), ncq_tmpl, "/other/files/alice");
            CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* empty user segment */
            snprintf(ncq, sizeof(ncq), ncq_tmpl, "/remote.php/dav/files/");
            CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* over-long user segment (>=128 chars) */
            {
                char longhref[256];
                char longuser[160];
                memset(longuser, 'u', sizeof(longuser) - 1);
                longuser[sizeof(longuser) - 1] = '\0';
                snprintf(longhref, sizeof(longhref), "%s%s", "/remote.php/dav/files/", longuser);
                snprintf(ncq, sizeof(ncq), ncq_tmpl, longhref);
                CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
                CHECK(resp.status == 400);
                dav_response_free(&resp);
            }
            /* absolute-URL scope form (pin user) */
            snprintf(ncq, sizeof(ncq), ncq_tmpl,
                     "https://dav.example.com/remote.php/dav/files/alice");
            CHECK(nc_req("SEARCH", "/remote.php/dav", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            /* files-addressed form: SEARCH on the files route */
            snprintf(ncq, sizeof(ncq), ncq_tmpl, "/remote.php/dav/files/alice");
            CHECK(nc_req("SEARCH", "/remote.php/dav/files/alice", ncq, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
        }
        /* cross-user MOVE destination declines at routing */
        {
            const char *hdrs[] = {"Destination: /remote.php/dav/files/puowner/stolen.txt"};
            CHECK(nc_req_pu("MOVE", "/remote.php/dav/files/puowner/own.txt", NULL, "mallory", hdrs,
                            1, &resp) == DAV_ERR_NOSUPP);
            dav_response_free(&resp);
        }
        /* alias route keeps pin-only rule under per-user mode:
         * is_alias probe recognises it for adapter dispatch */
        {
            dav_request_t req;
            dav_request_init(&req);
            req.method = "PROPFIND";
            req.path = strdup("/remote.php/dav/calendars/puowner/cal/");
            req.principal = strdup("puowner");
            dav_nextcloud_options_t puopts = {"/remote.php/dav",
                                              NULL,
                                              0,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              true,
                                              pu_store_for_owner,
                                              NULL,
                                              false,
                                              NULL,
                                              0,
                                              0,
                                              0,
                                              NULL,
                                              0,
                                              0,
                                              NULL,
                                              NULL,
                                              false};
            CHECK(dav_nextcloud_is_alias_request(&puopts, &req) == true);
            CHECK(dav_nextcloud_is_request(&puopts, &req) == true);
            dav_request_free(&req);
        }
        /* anonymous public link resolves via store_for_owner:
         * grant path is delegate-relative (puowner's tree) */
        {
            char lt[64] = "/tmp/alldav-pu-links-XXXXXX";
            char *ldir = mkdtemp(lt);
            CHECK(ldir != NULL);
            /* seedpuowner's delegate store (dispatch store here is
             * g_pu_store for this sub-test via a fresh dispatch) */
            dav_meta_t wm;
            dav_meta_init(&wm);
            CHECK(g_pu_store->ops->write_new(g_pu_store, "/shared.txt", "the-body", 8, &wm) ==
                  DAV_OK);
            dav_meta_free(&wm);
            dav_nc_public_link_t pl;
            CHECK(dav_nextcloud_public_add(ldir, "puowner", "/shared.txt", "r", 0, NULL, NULL,
                                           &pl) == DAV_NC_PUB_OK);
            char tokbuf[128];
            snprintf(tokbuf, sizeof(tokbuf), "%s", pl.token);
            dav_nextcloud_public_link_free(&pl);
            dav_request_t req;
            dav_request_init(&req);
            req.method = "GET";
            char pbuf[256];
            snprintf(pbuf, sizeof(pbuf), "/public.php/dav/files/%s", tokbuf);
            req.path = strdup(pbuf);
            dav_response_init(&resp);
            dav_nextcloud_options_t puopts = {"/remote.php/dav",
                                              NULL,
                                              0,
                                              NULL,
                                              NULL,
                                              ldir,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              true,
                                              pu_store_for_owner,
                                              NULL,
                                              false,
                                              NULL,
                                              0,
                                              0,
                                              0,
                                              NULL,
                                              0,
                                              0,
                                              NULL,
                                              NULL,
                                              false};
            CHECK(dav_nextcloud_dispatch(g_store, &req, &puopts, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            dav_response_free(&resp);
            dav_request_free(&req);
            /* unknown owner: resolver declines, handler answers 404 */
            dav_nc_public_link_t pl2;
            CHECK(dav_nextcloud_public_add(ldir, "ghost", "/shared.txt", "r", 0, NULL, NULL,
                                           &pl2) == DAV_NC_PUB_OK);
            char tok2[128];
            snprintf(tok2, sizeof(tok2), "%s", pl2.token);
            dav_nextcloud_public_link_free(&pl2);
            dav_request_init(&req);
            req.method = "GET";
            snprintf(pbuf, sizeof(pbuf), "/public.php/dav/files/%s", tok2);
            req.path = strdup(pbuf);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &req, &puopts, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            dav_request_free(&req);
        }
        dav_store_close(g_pu_store);
        g_pu_store = NULL;
    }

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

    /* --- DASL SEARCH (arbiter + files forms, shared-tree pin mode):
       media-shaped query over the NC mount with oc:/nc: props in
       the 200 propstat, nc:upload_time from oc:creationtime, and
       cross-user / non-files scopes refused --- */
    {
        /* seed a media tree under alice (pin mode store is g_store) */
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/media", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/media/sub", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        const char *ct[] = {"X-OC-CTime: 1700000001"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/pic.jpg", "img", ct, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/sub/pic2.png", "img2", NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/note.txt", "words", NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);

        const char *media_q =
            "<?xml version=\"1.0\"?>"
            "<D:searchrequest xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\" "
            "xmlns:nc=\"http://nextcloud.org/ns\">"
            "<D:basicsearch>"
            "<D:select><D:prop><oc:id/><oc:fileid/><oc:permissions/><oc:favorite/>"
            "<D:getetag/><D:getlastmodified/><nc:upload_time/><oc:size/>"
            "<nc:has-preview/><nc:metadata-files-live-photo/>"
            "<nc:metadata-photos-gps/></D:prop></D:select>"
            "<D:from><D:scope><D:href>/remote.php/dav/files/alice</D:href>"
            "<D:depth>infinity</D:depth></D:scope></D:from>"
            "<D:where><D:and>"
            "<D:or>"
            "<D:like><D:prop><D:getcontenttype/></D:prop><D:literal>image/%</D:literal></D:like>"
            "<D:like><D:prop><D:getcontenttype/></D:prop><D:literal>video/%</D:literal></D:like>"
            "</D:or>"
            "<D:gte><D:prop><D:getlastmodified/></D:prop><D:literal>0</D:literal></D:gte>"
            "</D:and></D:where>"
            "<D:orderby>"
            "<D:order><D:prop><D:getlastmodified/></D:prop><D:descending/></D:order>"
            "<D:order><D:prop><D:displayname/></D:prop><D:descending/></D:order>"
            "</D:orderby>"
            "<D:limit><D:nresults>100</D:nresults></D:limit>"
            "</D:basicsearch></D:searchrequest>";
        /* arbiter form: SEARCH at the bare mount */
        CHECK(nc_req("SEARCH", "/remote.php/dav", media_q, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "/remote.php/dav/files/alice/media/pic.jpg"));
        CHECK(contains(&resp, "/remote.php/dav/files/alice/media/sub/pic2.png"));
        CHECK(!contains(&resp, "note.txt"));
        /* injected props land in the 200 propstat (first propstat) */
        CHECK(contains(&resp, "upload_time"));
        CHECK(contains(&resp, "1700000001")); /* from X-OC-CTime */
        CHECK(contains(&resp, ":size>"));
        CHECK(contains(&resp, "RGDNVW"));
        /* nc:has-preview is defined (true) for image rows: the iOS
         * media loop's early-exit keys on it, and an empty 404
         * element reads as false on every row */
        CHECK(contains(&resp, "has-preview>true<"));
        CHECK(!contains(&resp, "has-preview/>"));
        /* oc:fileid (same minted value as oc:id) and oc:favorite
         * ("0" until favorited) are defined in the 200 propstat,
         * matching stock: preview requests key on fileid, and the
         * favorites filter reads favorite from the first propstat */
        CHECK(contains(&resp, ":fileid>"));
        CHECK(!contains(&resp, ":fileid/>"));
        CHECK(contains(&resp, ":favorite>0<"));
        CHECK(!contains(&resp, ":favorite/>"));
        /* the scope node itself is never a row */
        CHECK(!contains(&resp, "/remote.php/dav/files/alice</D:href>"));
        dav_response_free(&resp);
        /* files-addressed form */
        CHECK(nc_req("SEARCH", "/remote.php/dav/files/alice", media_q, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "/remote.php/dav/files/alice/media/pic.jpg"));
        dav_response_free(&resp);
        /* upload_time WHERE actually filters on the injected value
         * (pic.jpg carries X-OC-CTime 1700000001; pic2.png falls back
         * to its mtime, which is >= that instant on a test clock,
         * so assert membership loosely and the exact value via the
         * selected prop instead) */
        const char *up_q =
            "<?xml version=\"1.0\"?>"
            "<D:searchrequest xmlns:D=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">"
            "<D:basicsearch>"
            "<D:select><D:prop><nc:upload_time/></D:prop></D:select>"
            "<D:from><D:scope><D:href>/remote.php/dav/files/alice/media</D:href></D:scope></D:from>"
            "<D:where><D:gte><D:prop><nc:upload_time/></D:prop>"
            "<D:literal>1700000001</D:literal></D:gte></D:where>"
            "</D:basicsearch></D:searchrequest>";
        CHECK(nc_req("SEARCH", "/remote.php/dav", up_q, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "pic.jpg"));
        CHECK(contains(&resp, "1700000001")); /* pic.jpg's injected value */
        dav_response_free(&resp);
        /* favorite written in the nextcloud namespace reads back in
         * the owncloud spelling: PROPFIND select, the iOS media
         * SEARCH select, and an owncloud eq-favorite WHERE all see
         * the flag (mirrored to 1), while an unfavorited row stays 0. */
        {
            const char *ppfav =
                "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
                "xmlns:oc=\"http://nextcloud.org/ns\"><D:set><D:prop>"
                "<oc:favorite>true</oc:favorite></D:prop></D:set></D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", "/remote.php/dav/files/alice/media/pic.jpg", ppfav, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            const char *pf_fav =
                "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\" "
                "xmlns:oc=\"http://owncloud.org/ns\"><D:prop><oc:favorite/></D:prop></D:propfind>";
            const char *h0[] = {"Depth: 0"};
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/pic.jpg", pf_fav, h0, 1,
                         &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, ":favorite>1<"));
            CHECK(!contains(&resp, ":favorite>0<"));
            dav_response_free(&resp);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/note.txt", pf_fav, h0, 1,
                         &resp) == DAV_OK);
            CHECK(contains(&resp, ":favorite>0<"));
            dav_response_free(&resp);
            /* iOS media SEARCH selects the owncloud spelling */
            CHECK(nc_req("SEARCH", "/remote.php/dav", media_q, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, ":favorite>1<"));
            dav_response_free(&resp);
            /* owncloud-namespace WHERE resolves the nextcloud-stored flag */
            const char *fav_q =
                "<?xml version=\"1.0\"?>"
                "<D:searchrequest xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:basicsearch>"
                "<D:select><D:prop><D:displayname/></D:prop></D:select>"
                "<D:from><D:scope><D:href>/remote.php/dav/files/alice/media</D:href></D:scope></"
                "D:from>"
                "<D:where><D:eq><D:prop><oc:favorite/></D:prop><D:literal>1</D:literal></D:eq></"
                "D:where>"
                "</D:basicsearch></D:searchrequest>";
            CHECK(nc_req("SEARCH", "/remote.php/dav", fav_q, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, "pic.jpg"));
            CHECK(!contains(&resp, "pic2.png"));
            CHECK(!contains(&resp, "note.txt"));
            dav_response_free(&resp);
        }
        /* EXIF capture date (Sec. 6.3): PUT of a JPEG carrying
         * DateTimeOriginal 2023:07:15 13:59:47 +02:00 extracts the
         * bare-epoch dead prop at PUT time; PROPFIND and a
         * capture-date SEARCH clause see it. Overwriting with
         * non-JPEG bytes clears it. The bytes are the tracked
         * fuzz-corpus LE seed (SOI + APP1 Exif + EOI, GPS
         * 48.208333/2.352083, orientation 6). */
        {
            static const unsigned char exif_jpg[] = {
                0xff, 0xd8, 0xff, 0xe1, 0x01, 0x0a, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00, 0x49, 0x49,
                0x2a, 0x00, 0x08, 0x00, 0x00, 0x00, 0x04, 0x00, 0x12, 0x01, 0x03, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x32, 0x01, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00,
                0xb2, 0x00, 0x00, 0x00, 0x69, 0x87, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3e, 0x00,
                0x00, 0x00, 0x25, 0x88, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x03, 0x90, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00,
                0x92, 0x00, 0x00, 0x00, 0x11, 0x90, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0xa6, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00,
                0x00, 0x00, 0x4e, 0x00, 0x00, 0x00, 0x02, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00,
                0xd2, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x45, 0x00,
                0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0xea, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x32, 0x30, 0x32, 0x33, 0x3a, 0x30, 0x37, 0x3a, 0x31, 0x35,
                0x20, 0x31, 0x33, 0x3a, 0x35, 0x39, 0x3a, 0x34, 0x37, 0x00, 0x2b, 0x30, 0x32, 0x3a,
                0x30, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x30, 0x30, 0x31, 0x3a, 0x30,
                0x32, 0x3a, 0x30, 0x33, 0x20, 0x30, 0x34, 0x3a, 0x30, 0x35, 0x3a, 0x30, 0x36, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00,
                0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                0xb8, 0x0b, 0x00, 0x00, 0x64, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x00, 0x00, 0x15, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xee, 0x02, 0x00, 0x00,
                0x64, 0x00, 0x00, 0x00, 0xff, 0xd9,
            };
            dav_request_t rq;
            dav_request_init(&rq);
            rq.method = "PUT";
            char normx[DAV_MAX_PATH];
            CHECK(dav_normalize_path("/remote.php/dav/files/alice/media/capture.jpg", normx,
                                     sizeof(normx)) == 0);
            rq.path = strdup(normx);
            CHECK(rq.path != NULL);
            rq.body = (const char *)exif_jpg;
            rq.body_len = sizeof(exif_jpg);
            rq.has_body = true;
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &rq, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            dav_request_free(&rq);
            /* PROPFIND Depth 0: dead prop merged through collect */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/capture.jpg", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, "metadata-photos-original_date_time>1689422387<"));
            /* GPS dead prop: raw XML fragment, PHP float strings
             * (48deg12'30" / 2deg21'7.5" fixture coordinates) */
            CHECK(contains(&resp, "<latitude>48.208333333333</latitude><longitude>2.3520833333333</"
                                  "longitude>"));
            dav_response_free(&resp);
            /* capture-date window matches exactly, misses outside */
            const char *cap_q =
                "<?xml version=\"1.0\"?>"
                "<D:searchrequest xmlns:D=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">"
                "<D:basicsearch>"
                "<D:select><D:prop><D:displayname/>"
                "<nc:metadata-photos-original_date_time/></D:prop></D:select>"
                "<D:from><D:scope><D:href>/remote.php/dav/files/alice/media</D:href></D:scope></"
                "D:from>"
                "<D:where><D:and>"
                "<D:gte><D:prop><nc:metadata-photos-original_date_time/></D:prop>"
                "<D:literal>1689422387</D:literal></D:gte>"
                "<D:lte><D:prop><nc:metadata-photos-original_date_time/></D:prop>"
                "<D:literal>1689422387</D:literal></D:lte>"
                "</D:and></D:where>"
                "</D:basicsearch></D:searchrequest>";
            CHECK(nc_req("SEARCH", "/remote.php/dav", cap_q, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, "capture.jpg"));
            CHECK(contains(&resp, ">1689422387<"));
            dav_response_free(&resp);
            /* overwrite with non-JPEG bytes clears the EXIF stamp
             * and GPS; the capture-date fallback (stock parity)
             * then serves the file mtime instead */
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/capture.jpg", "notajpeg", NULL,
                         0, &resp) == DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/capture.jpg", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(!contains(&resp, "1689422387"));
            CHECK(contains(&resp, "metadata-photos-original_date_time>"));
            CHECK(!contains(&resp, "<latitude>"));
            dav_response_free(&resp);
            /* Lazy path: bytes seeded straight through the store
             * (no PUT, no stamp) extract on first collect. */
            {
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/media/lazy.jpg", (const char *)exif_jpg,
                                              sizeof(exif_jpg), &wm) == DAV_OK);
                dav_meta_free(&wm);
            }
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/lazy.jpg", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(contains(&resp, "metadata-photos-original_date_time>1689422387<"));
            dav_response_free(&resp);
            /* Out-of-band rewrite (same size, fresh mtime): the
             * identity stamp goes stale and collect re-extracts.
             * Mutate one APP1 data byte so the rewrite lands even
             * on coarse-mtime filesystems, then flip the DTO hour
             * 13 -> 14 (TIFF 146+12) for a different epoch. The
             * embedded +02:00 offset is applied, so 13:59:47
             * reads as 1689422387 and 14:59:47 as 1689425987. */
            {
                unsigned char mut[sizeof(exif_jpg)];
                memcpy(mut, exif_jpg, sizeof(mut));
                mut[12 + 146 + 19] = '+'; /* was NUL after the stamp */
                mut[12 + 146 + 12] = '4'; /* hour "13" -> "14" */
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/media/lazy.jpg", (const char *)mut,
                                              sizeof(mut), &wm) == DAV_OK);
                dav_meta_free(&wm);
            }
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/lazy.jpg", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(contains(&resp, "metadata-photos-original_date_time>1689425987<"));
            CHECK(!contains(&resp, "1689422387"));
            dav_response_free(&resp);
            /* Out-of-band rewrite to non-JPEG: collect drops the
             * stale value instead of serving it. */
            {
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/media/lazy.jpg", "notajpeg", 8, &wm) ==
                      DAV_OK);
                dav_meta_free(&wm);
            }
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/lazy.jpg", NULL, NULL, 0,
                         &resp) == DAV_OK);
            /* EXIF stamp and GPS gone; mtime fallback serves */
            CHECK(!contains(&resp, "1689425987"));
            CHECK(contains(&resp, "metadata-photos-original_date_time>"));
            CHECK(!contains(&resp, "<latitude>"));
            dav_response_free(&resp);
            /* Lazy-extract failure arms via stub ops tables: no
             * open_read, failing open_read, failing read. Each
             * leaves the extracted EXIF prop absent; the
             * filename/mtime fallback still defines
             * original_date_time (stock parity), and PROPFIND
             * stays intact. Plus: JPEG magic with no EXIF
             * segment (parse failure path), and a PUT whose
             * post-write stat fails. */
            {
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/media/stub.jpg", (const char *)exif_jpg,
                                              sizeof(exif_jpg), &wm) == DAV_OK);
                dav_meta_free(&wm);
                static const unsigned char fake_jpg[] = {0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10,
                                                         'J',  'F',  'I',  'F',  0x00, 0x01};
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/media/fake.jpg", (const char *)fake_jpg,
                                              sizeof(fake_jpg), &wm) == DAV_OK);
                dav_meta_free(&wm);

                const char *depth[] = {"Depth: 0"};
                /* no open_read at all */
                {
                    dav_store_t sstub = *g_store;
                    dav_store_ops_t sops = *g_store->ops;
                    sops.open_read = NULL;
                    sstub.ops = &sops;
                    dav_request_t srq;
                    dav_request_init(&srq);
                    srq.method = "PROPFIND";
                    srq.path = strdup("/remote.php/dav/files/alice/media/stub.jpg");
                    CHECK(dav_request_set_header(&srq, "Depth", "0") == 0);
                    (void)depth;
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(&sstub, &srq, &g_nc, &resp) == DAV_OK);
                    CHECK(resp.status == 207);
                    /* fallback (mtime) defines the prop even
                     * though extraction could not run */
                    CHECK(contains(&resp, "metadata-photos-original_date_time>"));
                    CHECK(!contains(&resp, "<latitude>"));
                    dav_response_free(&resp);
                    dav_request_free(&srq);
                }
                /* open_read hard-fails; then read()-fails (dir fd) */
                for (int use_dir = 0; use_dir < 2; use_dir++) {
                    dav_store_t sstub = *g_store;
                    dav_store_ops_t sops = *g_store->ops;
                    sops.open_read = use_dir ? nc_test_open_read_dir : nc_test_open_read_fail;
                    sstub.ops = &sops;
                    dav_request_t srq;
                    dav_request_init(&srq);
                    srq.method = "PROPFIND";
                    srq.path = strdup("/remote.php/dav/files/alice/media/stub.jpg");
                    CHECK(dav_request_set_header(&srq, "Depth", "0") == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(&sstub, &srq, &g_nc, &resp) == DAV_OK);
                    CHECK(resp.status == 207);
                    CHECK(contains(&resp, "metadata-photos-original_date_time>"));
                    CHECK(!contains(&resp, "<latitude>"));
                    dav_response_free(&resp);
                    dav_request_free(&srq);
                }
                /* JPEG magic, no EXIF segment: parse fails, the
                 * mtime fallback still defines the prop */
                CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/fake.jpg", NULL, NULL,
                             0, &resp) == DAV_OK);
                CHECK(resp.status == 207);
                CHECK(contains(&resp, "metadata-photos-original_date_time>"));
                dav_response_free(&resp);
                /* EXIF segment present but both capture stamps
                 * invalid (zeroed): parse succeeds, no epoch */
                {
                    unsigned char nod[sizeof(exif_jpg)];
                    memcpy(nod, exif_jpg, sizeof(nod));
                    /* DTO string (TIFF 146) and IFD0 DateTime (TIFF
                     * 178) zeroed to invalid month/day/hour fields */
                    memcpy(nod + 12 + 146, "0000:00:00 00:00:00", 19);
                    memcpy(nod + 12 + 178, "0000:00:00 00:00:00", 19);
                    dav_meta_t wm2;
                    dav_meta_init(&wm2);
                    CHECK(g_store->ops->write_new(g_store, "/media/nodate.jpg", (const char *)nod,
                                                  sizeof(nod), &wm2) == DAV_OK);
                    dav_meta_free(&wm2);
                }
                CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/nodate.jpg", NULL, NULL,
                             0, &resp) == DAV_OK);
                CHECK(resp.status == 207);
                /* no valid EXIF stamp: mtime fallback serves.
                 * GPS coordinates are still extracted. */
                CHECK(contains(&resp, "metadata-photos-original_date_time>"));
                CHECK(contains(&resp, "<latitude>48.208333333333</latitude>"));
                dav_response_free(&resp);
                /* Filename-pattern fallbacks (stock chain):
                 * junk bytes under camera-style names still get
                 * the name-derived capture date, ahead of mtime.
                 * 2023-07-15 13:59:47 UTC = 1689429587. */
                {
                    static const char *const named[] = {
                        "/remote.php/dav/files/alice/media/IMG_20230715_135947.jpg",
                        "/remote.php/dav/files/alice/media/PXL_20230715_135947.jpg",
                        "/remote.php/dav/files/alice/media/2023-07-15-13-59-47.jpg",
                    };
                    for (size_t ni = 0; ni < sizeof(named) / sizeof(named[0]); ni++) {
                        CHECK(nc_req("PUT", named[ni], "junkbytes", NULL, 0, &resp) == DAV_OK);
                        CHECK(resp.status == 201);
                        dav_response_free(&resp);
                        CHECK(nc_req("PROPFIND", named[ni], NULL, NULL, 0, &resp) == DAV_OK);
                        CHECK(contains(&resp, "metadata-photos-original_date_time>1689429587<"));
                        dav_response_free(&resp);
                    }
                    /* Out-of-range month in a camera name: pattern
                     * rejected, mtime fallback serves instead */
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/IMG_20231315_135947.jpg",
                                 "junkbytes", NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND",
                                 "/remote.php/dav/files/alice/media/IMG_20231315_135947.jpg", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(!contains(&resp, "1689429587"));
                    CHECK(contains(&resp, "metadata-photos-original_date_time>"));
                    dav_response_free(&resp);
                    /* Non-media files get no fallback at all */
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/IMG_20230715_135947.txt",
                                 "junkbytes", NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND",
                                 "/remote.php/dav/files/alice/media/IMG_20230715_135947.txt", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(!contains(&resp, "metadata-photos-original_date_time>"));
                    dav_response_free(&resp);
                    /* Two-letter camera prefix: pattern needs
                     * 3-4 letters, so mtime fallback serves */
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/IM_20230715_135947.jpg",
                                 "junkbytes", NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND",
                                 "/remote.php/dav/files/alice/media/IM_20230715_135947.jpg", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(!contains(&resp, "1689429587"));
                    CHECK(contains(&resp, "metadata-photos-original_date_time>"));
                    dav_response_free(&resp);
                    /* Dashed stamp with nothing after it: stock's
                     * trailing .+ fails (and the extensionless
                     * name has no media type anyway): no fallback */
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/2023-07-15-13-59-47",
                                 "junkbytes", NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND",
                                 "/remote.php/dav/files/alice/media/2023-07-15-13-59-47", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(!contains(&resp, "metadata-photos-original_date_time>"));
                    dav_response_free(&resp);
                    /* Video files take the mtime fallback */
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/clip.mp4", "junkbytes",
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/clip.mp4", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(contains(&resp, "metadata-photos-original_date_time>"));
                    dav_response_free(&resp);
                }
                /* Live-photo pairing is a client-written dead
                 * prop (stock synthesises no pairing; the iOS
                 * app PROPPATCHes the peer fileid): round-trips
                 * verbatim through core dead props. */
                {
                    const char *pp =
                        "<?xml version=\"1.0\"?>"
                        "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">"
                        "<D:set><D:prop><nc:metadata-files-live-photo>4242"
                        "</nc:metadata-files-live-photo></D:prop></D:set></D:propertyupdate>";
                    CHECK(nc_req("PROPPATCH", "/remote.php/dav/files/alice/media/capture.jpg", pp,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 207);
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/capture.jpg", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(contains(&resp, "metadata-files-live-photo>4242<"));
                    dav_response_free(&resp);
                }
                /* Altitude + PHP exponent formatting: second
                 * fixture carries GPSAltitude 425/10 (42.5 m).
                 * Layout: IFD0(4)@8, ExifIFD(2)@62, GPSIFD(6)@92,
                 * data@170; lat rationals at JPEG 230 (num/den
                 * pairs). Mutating lat to 36/1000 s of arc
                 * (1e-5 deg) exercises the undotted-exponent
                 * PHP form "1.0E-5"; 54/1000 (1.5e-5) the dotted
                 * form "1.5E-5". */
                {
                    static const unsigned char alt_jpg[] = {
                        0xff, 0xd8, 0xff, 0xe1, 0x01, 0x1a, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
                        0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00, 0x04, 0x00, 0x12, 0x01,
                        0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x32, 0x01,
                        0x02, 0x00, 0x14, 0x00, 0x00, 0x00, 0xaa, 0x00, 0x00, 0x00, 0x69, 0x87,
                        0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3e, 0x00, 0x00, 0x00, 0x25, 0x88,
                        0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x02, 0x00, 0x03, 0x90, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00,
                        0xbe, 0x00, 0x00, 0x00, 0x11, 0x90, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00,
                        0xd2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
                        0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x4e, 0x00, 0x00, 0x00, 0x02, 0x00,
                        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0xda, 0x00, 0x00, 0x00, 0x03, 0x00,
                        0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x00, 0x04, 0x00,
                        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0xf2, 0x00, 0x00, 0x00, 0x05, 0x00,
                        0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00,
                        0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x01, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x32, 0x30, 0x30, 0x31, 0x3a, 0x30, 0x32, 0x3a, 0x30, 0x33,
                        0x20, 0x30, 0x34, 0x3a, 0x30, 0x35, 0x3a, 0x30, 0x36, 0x00, 0x32, 0x30,
                        0x32, 0x33, 0x3a, 0x30, 0x37, 0x3a, 0x31, 0x35, 0x20, 0x31, 0x33, 0x3a,
                        0x35, 0x39, 0x3a, 0x34, 0x37, 0x00, 0x2b, 0x30, 0x32, 0x3a, 0x30, 0x30,
                        0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00,
                        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x0b, 0x00, 0x00, 0x64, 0x00,
                        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00,
                        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xee, 0x02, 0x00, 0x00, 0x64, 0x00,
                        0x00, 0x00, 0xa9, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x00, 0xff, 0xd9,
                    };
                    dav_meta_t awm;
                    dav_meta_init(&awm);
                    CHECK(g_store->ops->write_new(g_store, "/media/alt.jpg", (const char *)alt_jpg,
                                                  sizeof(alt_jpg), &awm) == DAV_OK);
                    dav_meta_free(&awm);
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/alt.jpg", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(contains(&resp, "<altitude>42.5</altitude>"));
                    dav_response_free(&resp);
                    /* tiny latitude: PHP exponent forms */
                    {
                        unsigned char mut[sizeof(alt_jpg)];
                        memcpy(mut, alt_jpg, sizeof(mut));
                        memset(mut + 230, 0, 4); /* lat deg num 48 -> 0 (den stays 1) */
                        memset(mut + 238, 0, 4); /* lat min num 12 -> 0 (den stays 1) */
                        memset(mut + 246, 0, 4); /* lat sec num 3000 -> 0 ... */
                        mut[246] = 36;           /* ... -> 36 (36/1000 s = 1e-5 deg) */
                        mut[250] = 0xe8;         /* lat sec den 1000 */
                        mut[251] = 0x03;
                        /* PUT (not write_new): always re-extracts,
                         * immune to coarse mtime granularity. Manual
                         * request: nc_req strlen()s the body. */
                        {
                            dav_request_t arq;
                            dav_request_init(&arq);
                            arq.method = "PUT";
                            char anorm[DAV_MAX_PATH];
                            CHECK(dav_normalize_path("/remote.php/dav/files/alice/media/alt.jpg",
                                                     anorm, sizeof(anorm)) == 0);
                            arq.path = strdup(anorm);
                            CHECK(arq.path != NULL);
                            arq.body = (const char *)mut;
                            arq.body_len = sizeof(mut);
                            arq.has_body = true;
                            dav_response_init(&resp);
                            CHECK(dav_nextcloud_dispatch(g_store, &arq, &g_nc, &resp) == DAV_OK);
                            CHECK(resp.status == 204);
                            dav_response_free(&resp);
                            dav_request_free(&arq);
                        }
                    }
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/alt.jpg", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(contains(&resp, "<latitude>1.0E-5</latitude>"));
                    dav_response_free(&resp);
                    {
                        unsigned char mut[sizeof(alt_jpg)];
                        memcpy(mut, alt_jpg, sizeof(mut));
                        memset(mut + 230, 0, 4);
                        memset(mut + 238, 0, 4);
                        memset(mut + 246, 0, 4);
                        mut[246] = 54; /* lat sec num: 54/1000 s = 1.5e-5 deg */
                        mut[250] = 0xe8;
                        mut[251] = 0x03;
                        {
                            dav_request_t arq;
                            dav_request_init(&arq);
                            arq.method = "PUT";
                            char anorm[DAV_MAX_PATH];
                            CHECK(dav_normalize_path("/remote.php/dav/files/alice/media/alt.jpg",
                                                     anorm, sizeof(anorm)) == 0);
                            arq.path = strdup(anorm);
                            CHECK(arq.path != NULL);
                            arq.body = (const char *)mut;
                            arq.body_len = sizeof(mut);
                            arq.has_body = true;
                            dav_response_init(&resp);
                            CHECK(dav_nextcloud_dispatch(g_store, &arq, &g_nc, &resp) == DAV_OK);
                            CHECK(resp.status == 204);
                            dav_response_free(&resp);
                            dav_request_free(&arq);
                        }
                    }
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/alt.jpg", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(contains(&resp, "<latitude>1.5E-5</latitude>"));
                    dav_response_free(&resp);
                }
                /* HEIF extraction (deliberate divergence from
                 * stock, whose PHP exif reader cannot parse HEIF
                 * containers): PUT persists stamp+GPS, lazy
                 * collect extracts a store-seeded file, and a
                 * non-HEIF overwrite clears both. Fixture: the
                 * preview smoke HEIC sample + spliced Exif item
                 * (same TIFF payload as exif_jpg above).
                 * Tracked copy: tests/fuzz/corpus/exif/seed-heic-exif. */
                {
                    static const unsigned char heif_fixture[] = {
                        0x00, 0x00, 0x00, 0x1c, 0x66, 0x74, 0x79, 0x70, 0x68, 0x65, 0x69, 0x63,
                        0x00, 0x00, 0x00, 0x00, 0x6d, 0x69, 0x66, 0x31, 0x68, 0x65, 0x69, 0x63,
                        0x6d, 0x69, 0x61, 0x66, 0x00, 0x00, 0x01, 0xa4, 0x6d, 0x65, 0x74, 0x61,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x68, 0x64, 0x6c, 0x72,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x70, 0x69, 0x63, 0x74,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x34, 0x69, 0x6c, 0x6f, 0x63, 0x00, 0x00, 0x00,
                        0x00, 0x44, 0x40, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0xc8, 0x00, 0x00, 0x01, 0xa8, 0x00,
                        0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x03,
                        0x70, 0x00, 0x00, 0x01, 0x06, 0x00, 0x00, 0x00, 0x38, 0x69, 0x69, 0x6e,
                        0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x15, 0x69,
                        0x6e, 0x66, 0x65, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x68,
                        0x76, 0x63, 0x31, 0x00, 0x00, 0x00, 0x00, 0x15, 0x69, 0x6e, 0x66, 0x65,
                        0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x45, 0x78, 0x69, 0x66,
                        0x00, 0x00, 0x00, 0x00, 0x0e, 0x70, 0x69, 0x74, 0x6d, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xfd, 0x69, 0x70, 0x72, 0x70, 0x00,
                        0x00, 0x00, 0xdd, 0x69, 0x70, 0x63, 0x6f, 0x00, 0x00, 0x00, 0x76, 0x68,
                        0x76, 0x63, 0x43, 0x01, 0x03, 0x70, 0x00, 0x00, 0x00, 0x90, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x1e, 0xf0, 0x00, 0xfc, 0xfd, 0xf8, 0xf8, 0x00, 0x00,
                        0x0f, 0x03, 0x60, 0x00, 0x01, 0x00, 0x18, 0x40, 0x01, 0x0c, 0x01, 0xff,
                        0xff, 0x03, 0x70, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00,
                        0x00, 0x03, 0x00, 0x1e, 0xba, 0x02, 0x40, 0x61, 0x00, 0x01, 0x00, 0x2a,
                        0x42, 0x01, 0x01, 0x03, 0x70, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00,
                        0x03, 0x00, 0x00, 0x03, 0x00, 0x1e, 0xa0, 0x20, 0x81, 0x05, 0x96, 0xea,
                        0xe4, 0xa6, 0xb9, 0xb8, 0x08, 0x68, 0x30, 0x20, 0x00, 0x00, 0x03, 0x03,
                        0x20, 0x00, 0x00, 0x03, 0x00, 0x21, 0x62, 0x00, 0x01, 0x00, 0x06, 0x44,
                        0x01, 0xc1, 0x73, 0xc0, 0x89, 0x00, 0x00, 0x00, 0x13, 0x63, 0x6f, 0x6c,
                        0x72, 0x6e, 0x63, 0x6c, 0x78, 0x00, 0x01, 0x00, 0x0d, 0x00, 0x06, 0x80,
                        0x00, 0x00, 0x00, 0x14, 0x69, 0x73, 0x70, 0x65, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x28,
                        0x63, 0x6c, 0x61, 0x70, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x01,
                        0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x02, 0xff, 0xff, 0xff, 0xf0, 0x00, 0x00, 0x00, 0x02,
                        0x00, 0x00, 0x00, 0x10, 0x70, 0x69, 0x78, 0x69, 0x00, 0x00, 0x00, 0x00,
                        0x03, 0x08, 0x08, 0x08, 0x00, 0x00, 0x00, 0x18, 0x69, 0x70, 0x6d, 0x61,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x05, 0x81,
                        0x02, 0x03, 0x05, 0x84, 0x00, 0x00, 0x01, 0xb0, 0x6d, 0x64, 0x61, 0x74,
                        0x00, 0x00, 0x01, 0xa4, 0x28, 0x01, 0xaf, 0x05, 0xb8, 0xe3, 0x35, 0x32,
                        0x89, 0xdf, 0x15, 0xbc, 0x10, 0xd9, 0x8a, 0xb8, 0x52, 0xfe, 0x4e, 0xda,
                        0x14, 0x71, 0xfe, 0xb0, 0xa8, 0x96, 0xda, 0xe1, 0x00, 0x2d, 0xf0, 0x5f,
                        0x0f, 0x13, 0x98, 0xae, 0x43, 0x77, 0xc9, 0x7d, 0x42, 0x13, 0x1b, 0xfc,
                        0xc6, 0x8c, 0xbe, 0xf9, 0x74, 0x2e, 0xf3, 0xe3, 0xfd, 0x5c, 0xff, 0xa6,
                        0x10, 0x2c, 0xdd, 0x39, 0xff, 0xf4, 0xb8, 0xe7, 0x95, 0x64, 0x4e, 0x4f,
                        0x88, 0xef, 0x31, 0x7a, 0x76, 0x0f, 0x43, 0xfc, 0x39, 0xd0, 0xd1, 0x5f,
                        0xe4, 0xa9, 0xfa, 0xf2, 0xd3, 0x41, 0xa1, 0x10, 0x86, 0x15, 0x90, 0x24,
                        0xcc, 0xbc, 0x69, 0x3e, 0x35, 0x36, 0x32, 0xc6, 0xb8, 0xc4, 0xfe, 0x8c,
                        0x34, 0x75, 0x19, 0xc6, 0x08, 0xa4, 0x84, 0xba, 0x67, 0xd6, 0x43, 0xce,
                        0xea, 0xb1, 0xfb, 0x6a, 0x36, 0x69, 0x7c, 0xb5, 0x10, 0xe5, 0xa6, 0x04,
                        0xfd, 0x5e, 0x15, 0xbf, 0xd7, 0x8e, 0x7f, 0xf7, 0xff, 0x51, 0x57, 0x55,
                        0x6c, 0x28, 0x31, 0x02, 0x78, 0x13, 0x7d, 0x08, 0x34, 0xda, 0xac, 0x95,
                        0x0b, 0x73, 0x0d, 0x92, 0xc4, 0xd0, 0x93, 0x8d, 0xca, 0x17, 0x31, 0xb4,
                        0xf1, 0xea, 0xa4, 0x71, 0x2d, 0x15, 0x77, 0x04, 0x0c, 0x06, 0x5f, 0x50,
                        0x67, 0x10, 0x7f, 0x07, 0x61, 0xbf, 0x1c, 0xff, 0xec, 0xbc, 0x3e, 0xd5,
                        0xc4, 0x93, 0xa2, 0x5e, 0x3b, 0x1d, 0xe3, 0xd9, 0xc2, 0xed, 0xd7, 0xec,
                        0xfd, 0xf2, 0x2d, 0x54, 0xd9, 0x41, 0x21, 0x8d, 0x38, 0xf1, 0xb7, 0x0c,
                        0x17, 0xaa, 0xe8, 0x15, 0x72, 0xca, 0xd4, 0xbc, 0xe3, 0x5d, 0xef, 0x38,
                        0x1a, 0xa0, 0x53, 0x2e, 0x2b, 0x77, 0x28, 0x3b, 0xd3, 0x29, 0xfa, 0x22,
                        0x73, 0x5b, 0x7a, 0xa4, 0x9a, 0xee, 0xec, 0x06, 0x38, 0xe5, 0x54, 0x66,
                        0x8a, 0x41, 0xd1, 0xfc, 0x7e, 0xf0, 0x7e, 0xf5, 0x1f, 0x73, 0x4d, 0x85,
                        0x6c, 0x24, 0xfb, 0x61, 0x28, 0x4c, 0xda, 0x9a, 0x68, 0xc6, 0x00, 0xdb,
                        0xaa, 0xb8, 0xae, 0xc3, 0x02, 0x65, 0x89, 0x47, 0xaf, 0xf9, 0x6c, 0x4e,
                        0x8c, 0xba, 0x6a, 0xa1, 0x54, 0x8d, 0x7e, 0x86, 0xf1, 0xe5, 0x78, 0x58,
                        0x8e, 0x7a, 0xb8, 0x2a, 0x45, 0x16, 0x21, 0x31, 0x5a, 0xff, 0x43, 0x41,
                        0x48, 0x83, 0x40, 0xed, 0x97, 0xa3, 0xb3, 0xe0, 0xa2, 0x39, 0x23, 0xf3,
                        0x82, 0x5a, 0x1a, 0xc5, 0x20, 0x40, 0xe8, 0x47, 0xb1, 0x2e, 0xe2, 0x57,
                        0xac, 0x5e, 0xdf, 0x87, 0x64, 0x78, 0xcc, 0xcc, 0x9c, 0xfb, 0xa0, 0xa1,
                        0x90, 0xd7, 0x8b, 0x8b, 0x49, 0x61, 0x9e, 0x00, 0x0e, 0xab, 0x5b, 0x49,
                        0x55, 0xf5, 0xf7, 0xfb, 0x75, 0x4c, 0xfe, 0xdf, 0xf6, 0xc1, 0x5a, 0x49,
                        0xa0, 0xf1, 0x3d, 0x39, 0x51, 0xbd, 0xca, 0x16, 0x22, 0x1a, 0x00, 0x05,
                        0xdf, 0xb2, 0xfa, 0xbf, 0x8d, 0x6c, 0x25, 0x70, 0x8d, 0x69, 0xf2, 0xe4,
                        0xf5, 0xd7, 0x2e, 0xd4, 0x65, 0x46, 0xe3, 0xe8, 0x36, 0x3e, 0x63, 0x8f,
                        0xed, 0xd4, 0xb7, 0xde, 0x73, 0xf3, 0x5b, 0xb4, 0x32, 0x7c, 0xcd, 0xc9,
                        0x42, 0xa3, 0xd9, 0x5f, 0x00, 0x00, 0x00, 0x00, 0x49, 0x49, 0x2a, 0x00,
                        0x08, 0x00, 0x00, 0x00, 0x04, 0x00, 0x12, 0x01, 0x03, 0x00, 0x01, 0x00,
                        0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x32, 0x01, 0x02, 0x00, 0x14, 0x00,
                        0x00, 0x00, 0xb2, 0x00, 0x00, 0x00, 0x69, 0x87, 0x04, 0x00, 0x01, 0x00,
                        0x00, 0x00, 0x3e, 0x00, 0x00, 0x00, 0x25, 0x88, 0x04, 0x00, 0x01, 0x00,
                        0x00, 0x00, 0x5c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
                        0x03, 0x90, 0x02, 0x00, 0x14, 0x00, 0x00, 0x00, 0x92, 0x00, 0x00, 0x00,
                        0x11, 0x90, 0x02, 0x00, 0x08, 0x00, 0x00, 0x00, 0xa6, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x00,
                        0x00, 0x00, 0x4e, 0x00, 0x00, 0x00, 0x02, 0x00, 0x05, 0x00, 0x03, 0x00,
                        0x00, 0x00, 0xd2, 0x00, 0x00, 0x00, 0x03, 0x00, 0x02, 0x00, 0x02, 0x00,
                        0x00, 0x00, 0x45, 0x00, 0x00, 0x00, 0x04, 0x00, 0x05, 0x00, 0x03, 0x00,
                        0x00, 0x00, 0xea, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x30,
                        0x32, 0x33, 0x3a, 0x30, 0x37, 0x3a, 0x31, 0x35, 0x20, 0x31, 0x33, 0x3a,
                        0x35, 0x39, 0x3a, 0x34, 0x37, 0x00, 0x2b, 0x30, 0x32, 0x3a, 0x30, 0x30,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x30, 0x30, 0x31, 0x3a, 0x30,
                        0x32, 0x3a, 0x30, 0x33, 0x20, 0x30, 0x34, 0x3a, 0x30, 0x35, 0x3a, 0x30,
                        0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x0c, 0x00,
                        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x0b, 0x00, 0x00, 0x64, 0x00,
                        0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x15, 0x00,
                        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xee, 0x02, 0x00, 0x00, 0x64, 0x00,
                        0x00, 0x00,
                    };
                    /* PUT path */
                    {
                        dav_request_t arq;
                        dav_request_init(&arq);
                        arq.method = "PUT";
                        char anorm[DAV_MAX_PATH];
                        CHECK(dav_normalize_path("/remote.php/dav/files/alice/media/photo.heic",
                                                 anorm, sizeof(anorm)) == 0);
                        arq.path = strdup(anorm);
                        CHECK(arq.path != NULL);
                        arq.body = (const char *)heif_fixture;
                        arq.body_len = sizeof(heif_fixture);
                        arq.has_body = true;
                        dav_response_init(&resp);
                        CHECK(dav_nextcloud_dispatch(g_store, &arq, &g_nc, &resp) == DAV_OK);
                        CHECK(resp.status == 201);
                        dav_response_free(&resp);
                        dav_request_free(&arq);
                    }
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/photo.heic", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 207);
                    CHECK(contains(&resp, "metadata-photos-original_date_time>1689422387<"));
                    CHECK(contains(
                        &resp, "<latitude>48.208333333333</latitude><longitude>2.3520833333333</"
                               "longitude>"));
                    dav_response_free(&resp);
                    /* lazy path: bytes seeded straight through the store */
                    {
                        dav_meta_t hwm;
                        dav_meta_init(&hwm);
                        CHECK(g_store->ops->write_new(g_store, "/media/lazy.heic",
                                                      (const char *)heif_fixture,
                                                      sizeof(heif_fixture), &hwm) == DAV_OK);
                        dav_meta_free(&hwm);
                    }
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/lazy.heic", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(contains(&resp, "metadata-photos-original_date_time>1689422387<"));
                    CHECK(contains(&resp, "<latitude>48.208333333333</latitude>"));
                    dav_response_free(&resp);
                    /* overwrite with non-HEIF bytes clears both */
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/photo.heic",
                                 "notheifbytes", NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 204);
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/photo.heic", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(!contains(&resp, "1689422387"));
                    CHECK(!contains(&resp, "<latitude>"));
                    dav_response_free(&resp);
                }
                /* PUT through a store whose stat fails for the
                 * target path only: the write lands, extraction's
                 * stat fails quietly */
                {
                    dav_store_t sstub = *g_store;
                    dav_store_ops_t sops = *g_store->ops;
                    nc_test_real_stat = sops.stat;
                    nc_test_stat_fail_path = "/media/statfail.jpg";
                    sops.stat = nc_test_stat_fail_one;
                    sstub.ops = &sops;
                    dav_request_t srq;
                    dav_request_init(&srq);
                    srq.method = "PUT";
                    char snormx[DAV_MAX_PATH];
                    CHECK(dav_normalize_path("/remote.php/dav/files/alice/media/statfail.jpg",
                                             snormx, sizeof(snormx)) == 0);
                    srq.path = strdup(snormx);
                    CHECK(srq.path != NULL);
                    srq.body = (const char *)exif_jpg;
                    srq.body_len = sizeof(exif_jpg);
                    srq.has_body = true;
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(&sstub, &srq, &g_nc, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                    dav_request_free(&srq);
                    nc_test_stat_fail_path = NULL;
                    /* PUT-time extraction was skipped (stat failed),
                     * so the stamp comes from lazy extract now */
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/statfail.jpg", NULL,
                                 NULL, 0, &resp) == DAV_OK);
                    CHECK(contains(&resp, "metadata-photos-original_date_time>1689422387<"));
                    dav_response_free(&resp);
                }
                /* PUT through a store without props_set: extraction
                 * and checksum persistence are inert, PUT succeeds */
                {
                    dav_store_t sstub = *g_store;
                    dav_store_ops_t sops = *g_store->ops;
                    sops.props_set = NULL;
                    sstub.ops = &sops;
                    dav_request_t srq;
                    dav_request_init(&srq);
                    srq.method = "PUT";
                    /* OC-Checksum present so nc_set_checksum runs
                     * (and reports the missing props_set) */
                    CHECK(dav_request_set_header(&srq, "OC-Checksum",
                                                 "md5:2ccf96afaeb5cb739816270cb921d71c") == 0);
                    char snormx[DAV_MAX_PATH];
                    CHECK(dav_normalize_path("/remote.php/dav/files/alice/media/noprops.jpg",
                                             snormx, sizeof(snormx)) == 0);
                    srq.path = strdup(snormx);
                    CHECK(srq.path != NULL);
                    srq.body = (const char *)exif_jpg;
                    srq.body_len = sizeof(exif_jpg);
                    srq.has_body = true;
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(&sstub, &srq, &g_nc, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                    dav_request_free(&srq);
                }
            }
            /* version-snapshot dest-open failure: the versions
             * file dir is read-only, so the snapshot copy fails
             * while the overwriting PUT still succeeds */
            {
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/vsnap.txt", "v1", NULL, 0,
                             &resp) == DAV_OK);
                CHECK(resp.status == 201);
                const char *vid = dav_response_header(&resp, "OC-FileId");
                CHECK(vid != NULL);
                char vidbuf[64];
                snprintf(vidbuf, sizeof(vidbuf), "%s", vid);
                dav_response_free(&resp);
                char vroot[512], vfdir[640];
                snprintf(vroot, sizeof(vroot), "%s/.alldav.d/versions", g_dir);
                snprintf(vfdir, sizeof(vfdir), "%s/%s", vroot, vidbuf);
                (void)mkdir(vroot, 0700);
                CHECK(mkdir(vfdir, 0700) == 0 || errno == EEXIST);
                CHECK(chmod(vfdir, 0500) == 0);
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/vsnap.txt", "v2", NULL, 0,
                             &resp) == DAV_OK);
                CHECK(resp.status == 204);
                dav_response_free(&resp);
                CHECK(chmod(vfdir, 0700) == 0);
            }
        }
        /* ORDER BY the injected upload_time: pic.jpg (CTime set)
         * orders ahead of note.txt (mtime fallback, newer) under
         * descending upload_time */
        const char *upo_q =
            "<?xml version=\"1.0\"?>"
            "<D:searchrequest xmlns:D=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">"
            "<D:basicsearch>"
            "<D:select><D:prop><nc:upload_time/><D:displayname/></D:prop></D:select>"
            "<D:from><D:scope><D:href>/remote.php/dav/files/alice/media</D:href></D:scope></D:from>"
            "<D:orderby><D:order><D:prop><nc:upload_time/></D:prop>"
            "<D:descending/></D:order></D:orderby>"
            "</D:basicsearch></D:searchrequest>";
        CHECK(nc_req("SEARCH", "/remote.php/dav", upo_q, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "pic.jpg"));
        dav_response_free(&resp);
        /* typed compares on injected props: oc:size lt/gt and
         * oc:fileid eq (rows carry the injected values) */
        const char *size_lt =
            "<?xml version=\"1.0\"?>"
            "<D:searchrequest xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
            "<D:basicsearch>"
            "<D:select><D:prop><oc:size/><D:displayname/></D:prop></D:select>"
            "<D:from><D:scope><D:href>/remote.php/dav/files/alice/media</D:href></D:scope></D:from>"
            "<D:where><D:lt><D:prop><oc:size/></D:prop><D:literal>5</D:literal></D:lt></D:where>"
            "</D:basicsearch></D:searchrequest>";
        CHECK(nc_req("SEARCH", "/remote.php/dav", size_lt, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "pic.jpg"));   /* 3 bytes */
        CHECK(!contains(&resp, "note.txt")); /* 5 bytes */
        dav_response_free(&resp);
        /* has-preview WHERE compares the injected bool: images
         * match "true"; the text file and the sub collection match
         * "false" */
        const char *hp_true =
            "<?xml version=\"1.0\"?>"
            "<D:searchrequest xmlns:D=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">"
            "<D:basicsearch>"
            "<D:select><D:prop><nc:has-preview/><D:displayname/></D:prop></D:select>"
            "<D:from><D:scope><D:href>/remote.php/dav/files/alice/media</D:href></D:scope></D:from>"
            "<D:where><D:eq><D:prop><nc:has-preview/></D:prop>"
            "<D:literal>true</D:literal></D:eq></D:where>"
            "</D:basicsearch></D:searchrequest>";
        CHECK(nc_req("SEARCH", "/remote.php/dav", hp_true, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "pic.jpg"));
        CHECK(contains(&resp, "pic2.png"));
        CHECK(!contains(&resp, "note.txt"));
        dav_response_free(&resp);
        const char *hp_false =
            "<?xml version=\"1.0\"?>"
            "<D:searchrequest xmlns:D=\"DAV:\" xmlns:nc=\"http://nextcloud.org/ns\">"
            "<D:basicsearch>"
            "<D:select><D:prop><nc:has-preview/><D:displayname/></D:prop></D:select>"
            "<D:from><D:scope><D:href>/remote.php/dav/files/alice/media</D:href></D:scope></D:from>"
            "<D:where><D:eq><D:prop><nc:has-preview/></D:prop>"
            "<D:literal>false</D:literal></D:eq></D:where>"
            "</D:basicsearch></D:searchrequest>";
        CHECK(nc_req("SEARCH", "/remote.php/dav", hp_false, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "note.txt"));
        CHECK(contains(&resp, ">sub<"));
        CHECK(!contains(&resp, "pic.jpg</D:href>"));
        dav_response_free(&resp);
        /* cross-user scope (pin mode: bob) refused */
        const char *bob_q =
            "<?xml version=\"1.0\"?>"
            "<D:searchrequest xmlns:D=\"DAV:\">"
            "<D:basicsearch>"
            "<D:from><D:scope><D:href>/remote.php/dav/files/bob</D:href></D:scope></D:from>"
            "</D:basicsearch></D:searchrequest>";
        CHECK(nc_req("SEARCH", "/remote.php/dav", bob_q, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* non-files scope refused */
        const char *cal_q =
            "<?xml version=\"1.0\"?>"
            "<D:searchrequest xmlns:D=\"DAV:\">"
            "<D:basicsearch>"
            "<D:from><D:scope><D:href>/remote.php/dav/calendars/alice</D:href></D:scope></D:from>"
            "</D:basicsearch></D:searchrequest>";
        CHECK(nc_req("SEARCH", "/remote.php/dav", cal_q, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 400);
        dav_response_free(&resp);
        /* pagination headers slice within the body limit */
        const char *ph[] = {"X-NC-Paginate: true", "X-NC-Paginate-Count: 1",
                            "X-NC-Paginate-Offset: 0"};
        CHECK(nc_req("SEARCH", "/remote.php/dav", media_q, ph, 3, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(hdr(&resp, "X-NC-Paginate") && strcmp(hdr(&resp, "X-NC-Paginate"), "true") == 0);
        dav_response_free(&resp);
        const char *ph2[] = {"X-NC-Paginate: true", "X-NC-Paginate-Count: 1",
                             "X-NC-Paginate-Offset: 100"};
        CHECK(nc_req("SEARCH", "/remote.php/dav", media_q, ph2, 3, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(hdr(&resp, "X-NC-Paginate") && strcmp(hdr(&resp, "X-NC-Paginate"), "false") == 0);
        dav_response_free(&resp);
        /* arbiter recognition is method-aware and never anonymous */
        {
            dav_request_t rq;
            dav_request_init(&rq);
            rq.method = "SEARCH";
            rq.path = strdup("/remote.php/dav");
            CHECK(dav_nextcloud_is_request(&g_nc, &rq) == true);
            CHECK(dav_nextcloud_is_discovery_request("/remote.php/dav", &g_nc) == false);
            CHECK(dav_nextcloud_is_discovery_request("/status.php", &g_nc) == true);
            dav_request_free(&rq);
            dav_request_init(&rq);
            rq.method = "PROPFIND";
            rq.path = strdup("/remote.php/dav");
            CHECK(dav_nextcloud_is_request(&g_nc, &rq) == false);
            dav_request_free(&rq);
        }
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
              strcmp(hdr(&resp, "OC-Checksum"), "MD5:5d41402abc4b2a76b9719d911017c592") == 0);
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
        /* chunk PUT into a read-only session dir: write_new fails,
         * the dispatch answers the mapped error status */
        if (geteuid() != 0) {
            const char *hm2[] = {
                "Destination: http://example.com/remote.php/dav/files/alice/ro.bin"};
            CHECK(nc_req("MKCOL", "/remote.php/dav/uploads/alice/rochunk", NULL, hm2, 1, &resp) ==
                  DAV_OK);
            dav_response_free(&resp);
            char rod[DAV_MAX_PATH + 512];
            snprintf(rod, sizeof(rod), "%s/.alldav.d/uploads/alice/rochunk", g_dir);
            CHECK(chmod(rod, 0500) == 0);
            CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/rochunk/1", "x", NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status != 201 && resp.status != 204);
            dav_response_free(&resp);
            CHECK(chmod(rod, 0700) == 0);
        }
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
        /* whitespace-padded mtime parses (leading/trailing trim) */
        {
            const char *hsp2[] = {"X-OC-MTime:\t1700000000\t"};
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/mtimespace.txt", "x", hsp2, 1,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
        }
        /* X-OC-CTime accepted; bad X-OC-MTime ignored silently */
        const char *h[] = {"X-OC-CTime: 1700000001", "X-OC-MTime: notanumber"};
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/ctime.txt", "x", h, 2, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        CHECK(hdr(&resp, "X-OC-CTime") && strcmp(hdr(&resp, "X-OC-CTime"), "accepted") == 0);
        CHECK(hdr(&resp, "X-OC-MTime") == NULL);
        dav_response_free(&resp);
    }
    {
        /* DELETE to trash keeps the node id (the sidecar travels);
         * re-PUT at the same path overwrites the restored file in
         * place and keeps the id. A permanent trash-delete plus
         * re-PUT mints a fresh oc:id (the old contract). */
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
        /* the item is in the trash now; empty the bin permanently,
         * then a re-PUT is a genuinely new node with a fresh id */
        CHECK(nc_req("DELETE", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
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

        dav_nextcloud_options_t ncdefault = {"/remote.php/dav",
                                             "alice",
                                             0,
                                             NULL,
                                             NULL,
                                             NULL,
                                             NULL,
                                             NULL,
                                             NULL,
                                             NULL,
                                             false,
                                             NULL,
                                             NULL,
                                             false,
                                             NULL,
                                             0,
                                             0,
                                             0,
                                             NULL,
                                             0,
                                             0,
                                             NULL,
                                             NULL,
                                             false};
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
        dav_nextcloud_options_t ncdisabled = {"/remote.php/dav",
                                              "alice",
                                              -1,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              false,
                                              NULL,
                                              NULL,
                                              false,
                                              NULL,
                                              0,
                                              0,
                                              0,
                                              NULL,
                                              0,
                                              0,
                                              NULL,
                                              NULL,
                                              false};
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
            dav_nextcloud_options_t anyu = {"/remote.php/dav",
                                            NULL,
                                            0,
                                            NULL,
                                            NULL,
                                            NULL,
                                            NULL,
                                            NULL,
                                            NULL,
                                            NULL,
                                            false,
                                            NULL,
                                            NULL,
                                            false,
                                            NULL,
                                            0,
                                            0,
                                            0,
                                            NULL,
                                            0,
                                            0,
                                            NULL,
                                            NULL,
                                            false};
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
            const dav_nextcloud_options_t defopt = {
                NULL, NULL,  0,    NULL, NULL, NULL, NULL, NULL, NULL, NULL, false, NULL,
                NULL, false, NULL, 0,    0,    0,    NULL, 0,    0,    NULL, NULL,  false};
            dav_request_t rq;
            dav_request_init(&rq);
            rq.method = "GET";
            rq.path = strdup("/remote.php/dav/files/anyone/x.txt");
            CHECK(dav_nextcloud_is_request(&defopt, &rq));
            dav_request_free(&rq); /* owns rq.path */
        }
        {
            const dav_nextcloud_options_t slopt = {"/remote.php/dav/",
                                                   "alice",
                                                   0,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   false,
                                                   NULL,
                                                   NULL,
                                                   false,
                                                   NULL,
                                                   0,
                                                   0,
                                                   0,
                                                   NULL,
                                                   0,
                                                   0,
                                                   NULL,
                                                   NULL,
                                                   false};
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
            const dav_nextcloud_options_t bigopt = {
                bigmount, NULL,  0,    NULL, NULL, NULL, NULL, NULL, NULL, NULL, false, NULL,
                NULL,     false, NULL, 0,    0,    0,    NULL, 0,    0,    NULL, NULL,  false};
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
        const dav_nextcloud_options_t shopt = {"/remote.php/dav",
                                               "alice",
                                               3600,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               false,
                                               NULL,
                                               NULL,
                                               false,
                                               NULL,
                                               0,
                                               0,
                                               0,
                                               NULL,
                                               0,
                                               0,
                                               NULL,
                                               NULL,
                                               false};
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
        CHECK(cs && strcmp(cs, "MD5:5d41402abc4b2a76b9719d911017c592") == 0);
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
        CHECK(cs && strcmp(cs, "MD5:5d41402abc4b2a76b9719d911017c592") == 0);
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
        const char *tlvals[] = {"  42 ", "42 ", " ", "99999999999999999999999", "42x"};
        char tlbuf[64];
        for (size_t i = 0; i < sizeof(tlvals) / sizeof(tlvals[0]); i++) {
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
        const dav_nextcloud_options_t sopt = {"/remote.php/dav",
                                              "alice",
                                              60,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              false,
                                              NULL,
                                              NULL,
                                              false,
                                              NULL,
                                              0,
                                              0,
                                              0,
                                              NULL,
                                              0,
                                              0,
                                              NULL,
                                              NULL,
                                              false};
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
            /* 501 is the upload-store-open failure (nc_open_upload_store
             * NULL under the cap): allocation-driven and clean - the
             * session survives for the next rung. It joined the
             * allowed set when the fs etag memo added insert
             * allocations ahead of the store open. */
            CHECK(fe == DAV_ERR_NOMEM || fresp.status == 201 || fresp.status == 204 ||
                  fresp.status == 500 || fresp.status == 409 || fresp.status == 501);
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
              strcmp(hdr(&resp, "OC-Checksum"), "MD5:08cf82251c975a5e9734699fadf5e9c0") == 0);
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
            /* render-side JSON escapes and value skipping: a
               newline in the path key and in the error message,
               plus a deeply nested unknown value the comment
               reader must skip (depth guard included) */
            {
                dav_bulk_row_t escrow;
                memset(&escrow, 0, sizeof(escrow));
                escrow.path = (char *)"line\nbreak";
                escrow.message = (char *)"bad\nnews";
                escrow.error = true;
                dav_response_t eresp;
                dav_response_init(&eresp);
                CHECK(dav_nextcloud_bulk_render(&escrow, 1, &eresp) == 0);
                CHECK(contains(&eresp, "line\\nbreak"));
                CHECK(contains(&eresp, "bad\\nnews"));
                dav_response_free(&eresp);
                char deep[256];
                int dn = snprintf(deep, sizeof(deep), "{\"message\":\"m\",\"deep\":");
                for (int i = 0; i < 70; i++)
                    dn += snprintf(deep + dn, sizeof(deep) - (size_t)dn, "[");
                dn += snprintf(deep + dn, sizeof(deep) - (size_t)dn, "0");
                for (int i = 0; i < 70; i++)
                    dn += snprintf(deep + dn, sizeof(deep) - (size_t)dn, "]");
                dn += snprintf(deep + dn, sizeof(deep) - (size_t)dn, "}");
                dav_nc_comment_t dc;
                memset(&dc, 0, sizeof(dc));
                CHECK(dav_nextcloud_comment_json_parse(deep, strlen(deep), &dc) != 0);
                dav_nextcloud_comment_free(&dc);
            }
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
            const dav_nextcloud_options_t longopts = {
                longmount, "alice", 0,    NULL, NULL, NULL, NULL, NULL, NULL, NULL, false, NULL,
                NULL,      false,   NULL, 0,    0,    0,    NULL, 0,    0,    NULL, NULL,  false};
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

    /* ------------------------------------------------------------------ */
    /* comments (Tier 2: {mount}/comments/files/{fileId}[/{id}])           */
    /* ------------------------------------------------------------------ */
    {
        static const dav_nextcloud_options_t bob_nc = {"/remote.php/dav",
                                                       "bob",
                                                       0,
                                                       NULL,
                                                       NULL,
                                                       NULL,
                                                       NULL,
                                                       NULL,
                                                       NULL,
                                                       NULL,
                                                       false,
                                                       NULL,
                                                       NULL,
                                                       false,
                                                       NULL,
                                                       0,
                                                       0,
                                                       0,
                                                       NULL,
                                                       0,
                                                       0,
                                                       NULL,
                                                       NULL,
                                                       false};
        const char *cmnt = "/remote.php/dav/comments/files/42";
        const char *json_ct[] = {"Content-Type: application/json"};
        const char *post1 = "{\"actorType\":\"users\",\"verb\":\"comment\","
                            "\"message\":\"first note\"}";
        dav_response_t r;

        /* POST creates -> 201 + Content-Location {mount}/{id} */
        CHECK(nc_req("POST", cmnt, post1, json_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 201);
        CHECK(hdr(&r, "Content-Location") &&
              strcmp(hdr(&r, "Content-Location"), "/remote.php/dav/comments/files/42/1") == 0);
        dav_response_free(&r);
        /* the add records a comments-app activity row (stock
         * publishes on adds only); the file id 42 matches no
         * tree node, so the row carries the unresolved id with
         * an empty path */
        {
            static const char *const uj[] = {"OCS-APIRequest: true", "Accept: application/json"};
            CHECK(nc_req("GET", "/ocs/v2.php/apps/activity/api/v2/activity/all", NULL, uj, 2, &r) ==
                  DAV_OK);
            CHECK(r.status == 200);
            CHECK(contains(&r, "\"app\":\"comments\""));
            CHECK(contains(&r, "\"type\":\"comments\""));
            CHECK(contains(&r, "\"object_id\":42"));
            CHECK(contains(&r, "\"subject_rich\":[\"You commented on {file1}\""));
            dav_response_free(&r);
        }

        /* second comment (id 2); unknown JSON fields are skipped */
        const char *post2 = "{\"actorType\":\"users\",\"verb\":\"comment\","
                            "\"message\":\"second <note> & co\",\"extra\":{\"n\":[1,true,null]}}";
        CHECK(nc_req("POST", cmnt, post2, json_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 201);
        CHECK(hdr(&r, "Content-Location") &&
              strcmp(hdr(&r, "Content-Location"), "/remote.php/dav/comments/files/42/2") == 0);
        dav_response_free(&r);

        /* REPORT filter-comments: newest first, standard propstats */
        const char *rep = "<?xml version=\"1.0\"?>"
                          "<oc:filter-comments xmlns:D=\"DAV:\" "
                          "xmlns:oc=\"http://owncloud.org/ns\">"
                          "<oc:limit>5</oc:limit><oc:offset>0</oc:offset>"
                          "</oc:filter-comments>";
        const char *xml_ct[] = {"Content-Type: text/xml"};
        CHECK(nc_req("REPORT", cmnt, rep, xml_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(contains(&r, "second &lt;note&gt; &amp; co"));
        CHECK(contains(&r, ":objectId>42</"));
        {
            const char *p1 = r.body.data ? strstr(r.body.data, "first note") : NULL;
            const char *p2 = r.body.data ? strstr(r.body.data, "second") : NULL;
            CHECK(p1 != NULL && p2 != NULL && p2 < p1); /* newest first */
        }
        /* author read marker was set by POST: own comments are read */
        CHECK(contains(&r, "isUnread") && contains(&r, ">false<"));
        dav_response_free(&r);

        /* PROPFIND collection Depth 1: collection + children */
        const char *d1[] = {"Depth: 1"};
        CHECK(nc_req("PROPFIND", cmnt, NULL, d1, 1, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(contains(&r, "first note") && contains(&r, "second"));
        dav_response_free(&r);

        /* PROPFIND one comment node */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/42/2", NULL, NULL, 0, &r) ==
              DAV_OK);
        CHECK(r.status == 207);
        CHECK(contains(&r, "second"));
        dav_response_free(&r);

        /* PROPPATCH oc:message by the author */
        const char *pp_msg =
            "<?xml version=\"1.0\"?>"
            "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
            "<D:set><D:prop><oc:message>edited note</oc:message></D:prop></D:set>"
            "</D:propertyupdate>";
        CHECK(nc_req("PROPPATCH", "/remote.php/dav/comments/files/42/1", pp_msg, xml_ct, 1, &r) ==
              DAV_OK);
        CHECK(r.status == 207);
        CHECK(contains(&r, "HTTP/1.1 200"));
        dav_response_free(&r);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/42/1", NULL, NULL, 0, &r) ==
              DAV_OK);
        CHECK(contains(&r, "edited note"));
        dav_response_free(&r);

        /* PROPPATCH as bob (not the author): 403 per-prop */
        {
            dav_request_t breq;
            dav_request_init(&breq);
            breq.method = "PROPPATCH";
            breq.path = strdup("/remote.php/dav/comments/files/42/1");
            breq.body = pp_msg;
            breq.body_len = strlen(pp_msg);
            breq.has_body = true;
            dav_response_init(&r);
            CHECK(dav_nextcloud_dispatch(g_store, &breq, &bob_nc, &r) == DAV_OK);
            CHECK(r.status == 207);
            CHECK(contains(&r, "HTTP/1.1 403"));
            dav_response_free(&r);
            dav_request_free(&breq);
        }

        /* DELETE: bob forbidden, author ok */
        {
            dav_request_t breq;
            dav_request_init(&breq);
            breq.method = "DELETE";
            breq.path = strdup("/remote.php/dav/comments/files/42/2");
            dav_response_init(&r);
            CHECK(dav_nextcloud_dispatch(g_store, &breq, &bob_nc, &r) == DAV_OK);
            CHECK(r.status == 403);
            dav_response_free(&r);
            dav_request_free(&breq);
        }
        CHECK(nc_req("DELETE", "/remote.php/dav/comments/files/42/2", NULL, NULL, 0, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
        /* deleted comment no longer resolves; sibling keeps its id */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/42/2", NULL, NULL, 0, &r) ==
              DAV_OK);
        CHECK(r.status == 404);
        dav_response_free(&r);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/42/1", NULL, NULL, 0, &r) ==
              DAV_OK);
        CHECK(r.status == 207);
        dav_response_free(&r);

        /* PROPPATCH oc:readMarker on the collection */
        const char *pp_marker =
            "<?xml version=\"1.0\"?>"
            "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
            "<D:set><D:prop><oc:readMarker>2026-12-19 00:00:00</oc:readMarker></D:prop></D:set>"
            "</D:propertyupdate>";
        CHECK(nc_req("PROPPATCH", cmnt, pp_marker, xml_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(contains(&r, "HTTP/1.1 200"));
        dav_response_free(&r);
        CHECK(nc_req("PROPFIND", cmnt, NULL, d1, 1, &r) == DAV_OK);
        CHECK(contains(&r, "readMarker") && contains(&r, "2026-12-19 00:00:00"));
        dav_response_free(&r);

        /* REPORT datetime filter (strictly newer) excludes everything */
        const char *rep_dt =
            "<?xml version=\"1.0\"?>"
            "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
            "<oc:limit>1</oc:limit><oc:offset>0</oc:offset>"
            "<oc:datetime>2999-01-01 00:00:00</oc:datetime>"
            "</oc:filter-comments>";
        CHECK(nc_req("REPORT", cmnt, rep_dt, xml_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(!contains(&r, "edited note"));
        dav_response_free(&r);

        /* negatives: wrong content type, robots actor, oversized,
         * empty message, malformed JSON, POST to a comment node,
         * unsupported methods */
        const char *txt_ct[] = {"Content-Type: text/plain"};
        CHECK(nc_req("POST", cmnt, post1, txt_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 415);
        dav_response_free(&r);
        const char *post_robot = "{\"actorType\":\"robots\",\"verb\":\"comment\","
                                 "\"message\":\"x\"}";
        CHECK(nc_req("POST", cmnt, post_robot, json_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 400);
        dav_response_free(&r);
        {
            static char big[1200];
            strcpy(big, "{\"actorType\":\"users\",\"verb\":\"comment\",\"message\":\"");
            for (int i = 0; i < 1001; i++)
                strcat(big, "x");
            strcat(big, "\"}");
            CHECK(nc_req("POST", cmnt, big, json_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
        }
        const char *post_empty = "{\"actorType\":\"users\",\"verb\":\"comment\",\"message\":\"\"}";
        CHECK(nc_req("POST", cmnt, post_empty, json_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 400);
        dav_response_free(&r);
        CHECK(nc_req("POST", cmnt, "{not json", json_ct, 1, &r) == DAV_OK);
        CHECK(r.status == 400);
        dav_response_free(&r);
        CHECK(nc_req("POST", "/remote.php/dav/comments/files/42/1", post1, json_ct, 1, &r) ==
              DAV_OK);
        CHECK(r.status == 405);
        dav_response_free(&r);
        CHECK(nc_req("PUT", cmnt, "x", NULL, 0, &r) == DAV_OK);
        CHECK(r.status == 405);
        dav_response_free(&r);
        CHECK(nc_req("REPORT", "/remote.php/dav/comments/files/42/1", rep, xml_ct, 1, &r) ==
              DAV_OK);
        CHECK(r.status == 405);
        dav_response_free(&r);

        /* direct store hooks: parse (escapes, surrogates, nesting),
         * list, resolve, markers */
        {
            dav_nc_comment_t c;
            memset(&c, 0, sizeof(c));
            const char *doc = "{\"verb\":\"comment\",\"message\":\"caf\\u00e9 "
                              "\\ud83d\\ude00\",\"actorId\":\"carol\",\"actorType\":\"users\","
                              "\"creation\":1700000000,\"nested\":{\"a\":[true,null,\"s\"]}}";
            CHECK(dav_nextcloud_comment_json_parse(doc, strlen(doc), &c) == 0);
            CHECK(c.verb && strcmp(c.verb, "comment") == 0);
            CHECK(c.actor_id && strcmp(c.actor_id, "carol") == 0);
            CHECK(c.creation == 1700000000);
            CHECK(c.message && strstr(c.message, "\xC3\xA9") != NULL);         /* e-acute */
            CHECK(c.message && strstr(c.message, "\xF0\x9F\x98\x80") != NULL); /* emoji */
            dav_nextcloud_comment_free(&c);
            CHECK(dav_nextcloud_comment_json_parse("{bad", 4, &c) != 0);
            CHECK(dav_nextcloud_comment_json_parse("[]", 2, &c) != 0);
            const char *badesc = "{\"message\":\"a\\x\"}";
            CHECK(dav_nextcloud_comment_json_parse(badesc, strlen(badesc), &c) != 0);
            const char *badctrl = "{\"message\":\"a\x01\"}";
            CHECK(dav_nextcloud_comment_json_parse(badctrl, strlen(badctrl), &c) != 0);
            const char *lone = "{\"message\":\"\\ud800x\"}";
            CHECK(dav_nextcloud_comment_json_parse(lone, strlen(lone), &c) != 0);
        }
        {
            dav_nc_comment_t *lst = NULL;
            size_t nl = 0;
            CHECK(dav_nextcloud_comment_list(g_store, "files", "42", &lst, &nl) == 0);
            CHECK(nl == 1 && lst[0].id == 1);
            dav_nextcloud_comment_list_free(lst, nl);
            dav_nc_comment_t one;
            CHECK(dav_nextcloud_comment_resolve(g_store, "files", "42", 1, &one) == 0);
            CHECK(one.message && strcmp(one.message, "edited note") == 0);
            dav_nextcloud_comment_free(&one);
            CHECK(dav_nextcloud_comment_resolve(g_store, "files", "42", 99, &one) == 1);
            CHECK(dav_nextcloud_comment_read_marker(g_store, "files", "42", "alice") > 0);
            CHECK(dav_nextcloud_comment_write_marker(g_store, "files", "42", "alice", 0) == 0);
            CHECK(dav_nextcloud_comment_read_marker(g_store, "files", "42", "alice") == 0);
            CHECK(dav_nextcloud_comment_write_marker(g_store, "files", "42", "a/b", 5) != 0);
            CHECK(dav_nextcloud_comment_list(g_store, "files", "../x", &lst, &nl) != 0);
        }
        /* parser coverage: every escape branch, bare 3-byte \u,
         * numeric/keyword skips and malformed tokens */
        {
            dav_nc_comment_t c;
            memset(&c, 0, sizeof(c));
            const char *esc = "{\"actorType\":\"users\",\"verb\":\"comment\","
                              "\"message\":\"q\\\"w\\\\e\\/r\\bt\\fy\\nu\\ri\\to\"}";
            CHECK(dav_nextcloud_comment_json_parse(esc, strlen(esc), &c) == 0);
            CHECK(c.message && strstr(c.message, "\\") != NULL);
            CHECK(c.message && strstr(c.message, "\b") != NULL);
            CHECK(c.message && strstr(c.message, "\t") != NULL);
            dav_nextcloud_comment_free(&c);
            const char *three = "{\"message\":\"\\u20AC\"}";
            CHECK(dav_nextcloud_comment_json_parse(three, strlen(three), &c) == 0);
            CHECK(c.message && strstr(c.message, "\xE2\x82\xAC") != NULL); /* euro sign */
            dav_nextcloud_comment_free(&c);
            const char *upper = "{\"message\":\"\\u00E9\"}";
            CHECK(dav_nextcloud_comment_json_parse(upper, strlen(upper), &c) == 0);
            CHECK(c.message && strstr(c.message, "\xC3\xA9") != NULL);
            dav_nextcloud_comment_free(&c);
            const char *numskip = "{\"message\":\"m\",\"n\":-12.5e+3,\"ok\":true}";
            CHECK(dav_nextcloud_comment_json_parse(numskip, strlen(numskip), &c) == 0);
            dav_nextcloud_comment_free(&c);
            const char *badkw = "{\"message\":\"m\",\"n\":nul}";
            CHECK(dav_nextcloud_comment_json_parse(badkw, strlen(badkw), &c) != 0);
            const char *lone_low = "{\"message\":\"\\udc00x\"}";
            CHECK(dav_nextcloud_comment_json_parse(lone_low, strlen(lone_low), &c) == 0);
            dav_nextcloud_comment_free(&c);
        }
        /* verb defaulting + malformed propfind/report bodies */
        {
            const char *post_noverb = "{\"actorType\":\"users\",\"message\":\"no verb\"}";
            CHECK(nc_req("POST", cmnt, post_noverb, json_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 201);
            dav_response_free(&r);
            const char *badpf = "<D:propfind xmlns:D=\"DAV:\"><D:prop>";
            CHECK(nc_req("PROPFIND", cmnt, badpf, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
            const char *wrongroot = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\"/>";
            CHECK(nc_req("PROPFIND", cmnt, wrongroot, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
            /* named props, propname-only and allprop bodies */
            const char *named = "<?xml version=\"1.0\"?>"
                                "<D:propfind xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                                "<D:prop><oc:message/><oc:actorId/></D:prop></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/42/1", named, xml_ct, 1, &r) ==
                  DAV_OK);
            CHECK(r.status == 207);
            CHECK(contains(&r, "edited note"));
            dav_response_free(&r);
            const char *pname = "<?xml version=\"1.0\"?>"
                                "<D:propfind xmlns:D=\"DAV:\"><D:propname/></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/42/1", pname, xml_ct, 1, &r) ==
                  DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            const char *allp = "<?xml version=\"1.0\"?>"
                               "<D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>";
            CHECK(nc_req("PROPFIND", cmnt, allp, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            /* Depth extremes */
            const char *dinf[] = {"Depth: infinity"};
            CHECK(nc_req("PROPFIND", cmnt, NULL, dinf, 1, &r) == DAV_OK);
            CHECK(r.status == 403);
            dav_response_free(&r);
            const char *dbad[] = {"Depth: 7"};
            CHECK(nc_req("PROPFIND", cmnt, NULL, dbad, 1, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
            /* unknown report name -> 501; empty body -> 400 */
            CHECK(nc_req("REPORT", cmnt, wrongroot, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 501);
            dav_response_free(&r);
            CHECK(nc_req("REPORT", cmnt, NULL, NULL, 0, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
            /* DELETE of a missing comment -> 404 */
            CHECK(nc_req("DELETE", "/remote.php/dav/comments/files/42/99", NULL, NULL, 0, &r) ==
                  DAV_OK);
            CHECK(r.status == 404);
            dav_response_free(&r);
            /* PROPPATCH comment with a remove op + a foreign prop */
            const char *pp_remove =
                "<?xml version=\"1.0\"?>"
                "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:remove><D:prop><oc:message/></D:prop></D:remove>"
                "<D:set><D:prop><oc:verb>x</oc:verb></D:prop></D:set>"
                "</D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", "/remote.php/dav/comments/files/42/1", pp_remove, xml_ct, 1,
                         &r) == DAV_OK);
            CHECK(r.status == 207);
            CHECK(contains(&r, "HTTP/1.1 403"));
            dav_response_free(&r);
            /* PROPPATCH collection: remove + foreign prop */
            const char *pp_coll_remove =
                "<?xml version=\"1.0\"?>"
                "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:remove><D:prop><oc:readMarker/></D:prop></D:remove>"
                "<D:set><D:prop><oc:other>x</oc:other></D:prop></D:set>"
                "</D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", cmnt, pp_coll_remove, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            CHECK(contains(&r, "HTTP/1.1 403"));
            dav_response_free(&r);
        }
        /* readMarker datetime spellings: ISO with Z, with offset,
         * fractional seconds, date-only, garbage (400) */
        {
            static const char *const markers[] = {
                "<oc:readMarker>2026-12-19T00:00:00Z</oc:readMarker>",
                "<oc:readMarker>2026-12-19T05:30:00+05:30</oc:readMarker>",
                "<oc:readMarker>2026-12-19T00:00:00.250+0000</oc:readMarker>",
                "<oc:readMarker>2026-12-19T00:00:00+00</oc:readMarker>",
                "<oc:readMarker>2026-12-19</oc:readMarker>",
                "<oc:readMarker>Tue, 14 Nov 2023 22:13:20 GMT</oc:readMarker>",
            };
            for (size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
                char bodybuf[512];
                snprintf(bodybuf, sizeof(bodybuf),
                         "<?xml version=\"1.0\"?>"
                         "<D:propertyupdate xmlns:D=\"DAV:\" "
                         "xmlns:oc=\"http://owncloud.org/ns\">"
                         "<D:set><D:prop>%s</D:prop></D:set></D:propertyupdate>",
                         markers[i]);
                CHECK(nc_req("PROPPATCH", cmnt, bodybuf, xml_ct, 1, &r) == DAV_OK);
                CHECK(r.status == 207);
                CHECK(contains(&r, "HTTP/1.1 200"));
                dav_response_free(&r);
            }
            const char *bad_marker =
                "<?xml version=\"1.0\"?>"
                "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:set><D:prop><oc:readMarker>not a date</oc:readMarker></D:prop></D:set>"
                "</D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", cmnt, bad_marker, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            CHECK(contains(&r, "HTTP/1.1 400"));
            dav_response_free(&r);
            /* REPORT with an ISO datetime */
            const char *rep_iso =
                "<?xml version=\"1.0\"?>"
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:limit>5</oc:limit><oc:offset>0</oc:offset>"
                "<oc:datetime>2020-01-01T00:00:00Z</oc:datetime>"
                "</oc:filter-comments>";
            CHECK(nc_req("REPORT", cmnt, rep_iso, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            /* PROPPATCH on a missing comment -> 404; bad body -> 400 */
            CHECK(nc_req("PROPPATCH", "/remote.php/dav/comments/files/42/99", pp_msg, xml_ct, 1,
                         &r) == DAV_OK);
            CHECK(r.status == 404);
            dav_response_free(&r);
            CHECK(nc_req("PROPPATCH", cmnt, "{broken", xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
        }
        /* Depth 0, limit clamps, offset slicing, ISO negative
         * offset, no-body POST, content-type parameters, oversized
         * edit, unknown elements inside propertyupdate. */
        {
            const char *d0[] = {"Depth: 0"};
            CHECK(nc_req("PROPFIND", cmnt, NULL, d0, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            const char *rep_big =
                "<?xml version=\"1.0\"?>"
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:limit>999</oc:limit><oc:offset>0</oc:offset>"
                "</oc:filter-comments>";
            CHECK(nc_req("REPORT", cmnt, rep_big, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            const char *rep_off =
                "<?xml version=\"1.0\"?>"
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:limit>0</oc:limit><oc:offset>1</oc:offset>"
                "</oc:filter-comments>";
            CHECK(nc_req("REPORT", cmnt, rep_off, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            const char *marker_neg =
                "<?xml version=\"1.0\"?>"
                "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:set><D:prop>"
                "<oc:readMarker>2026-12-18T19:00:00-05:00</oc:readMarker>"
                "</D:prop></D:set></D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", cmnt, marker_neg, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            CHECK(contains(&r, "HTTP/1.1 200"));
            dav_response_free(&r);
            const char *pp_skip =
                "<?xml version=\"1.0\"?>"
                "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:foo><D:prop/></D:foo>"
                "</D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", cmnt, pp_skip, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            CHECK(nc_req("POST", cmnt, NULL, json_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
            const char *ct_param[] = {"Content-Type: application/json; charset=utf-8"};
            CHECK(nc_req("POST", cmnt, post1, ct_param, 1, &r) == DAV_OK);
            CHECK(r.status == 201);
            dav_response_free(&r);
            {
                static char bigmsg[1300];
                strcpy(bigmsg, "<?xml version=\"1.0\"?>"
                               "<D:propertyupdate xmlns:D=\"DAV:\" "
                               "xmlns:oc=\"http://owncloud.org/ns\">"
                               "<D:set><D:prop><oc:message>");
                for (int i = 0; i < 1001; i++)
                    strcat(bigmsg, "x");
                strcat(bigmsg, "</oc:message></D:prop></D:set></D:propertyupdate>");
                CHECK(nc_req("PROPPATCH", "/remote.php/dav/comments/files/42/1", bigmsg, xml_ct, 1,
                             &r) == DAV_OK);
                CHECK(r.status == 207);
                CHECK(contains(&r, "HTTP/1.1 400"));
                dav_response_free(&r);
            }
            /* actor via req.principal (transport-stamped) */
            {
                dav_request_t preq;
                dav_request_init(&preq);
                preq.method = "DELETE";
                preq.path = strdup("/remote.php/dav/comments/files/42/1");
                preq.principal = strdup("alice");
                dav_response_init(&r);
                CHECK(dav_nextcloud_dispatch(g_store, &preq, &bob_nc, &r) == DAV_OK);
                CHECK(r.status == 204 || r.status == 404);
                dav_response_free(&r);
                dav_request_free(&preq);
            }
        }
        /* parser error arms + lexical forms via the direct hook */
        {
            static const char *const bad[] = {
                "",                            /* empty */
                "x",                           /* not an object */
                "{",                           /* EOF in object */
                "{\"message\"",                /* EOF after key */
                "{\"message\" \"v\"}",         /* missing colon */
                "{\"message\":}",              /* missing value */
                "{\"message\":\"v\"",          /* EOF after value */
                "{\"message\":\"v\" \"x\":1}", /* missing comma */
                "{\"message\":\"unterminated}",
                "{\"message\":\"bad\\qesc\"}",
                "{\"message\":\"\\u12\"}",
                "{\"message\":\"\\uZZZZ\"}",
                "{\"message\":\"\\ud800\\u0041\"}", /* bad low surrogate */
                "{\"message\":\"\\ud800x\"}",       /* lone high surrogate */
                "{\"message\":\"a\x01\"}",          /* raw control char */
                "{\"n\":tru}",                      /* bad literal */
                "{\"n\":fals}",                     /* bad literal */
                "{\"n\":-}",                        /* sign-only number */
                "{\"n\":nul}",                      /* bad null */
                "{\"n\":[1,]}",                     /* trailing comma */
                "{\"n\":[1 2]}",                    /* missing comma in array */
                "{\"n\":{\"a\":}}",                 /* bad nested value */
                "{\"n\":{\"a\"}}",                  /* missing colon nested */
                "{\"n\":{\"a\":1 \"b\":2}}",        /* missing comma nested */
                "{\"n\":[}",                        /* mismatched bracket */
                "{\"message\":5}",                  /* known key, non-string */
            };
            for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
                dav_nc_comment_t c;
                memset(&c, 0, sizeof(c));
                CHECK(dav_nextcloud_comment_json_parse(bad[i], strlen(bad[i]), &c) != 0);
            }
            /* good lexical corner forms */
            dav_nc_comment_t c;
            memset(&c, 0, sizeof(c));
            const char *empty_obj =
                "{\"n\":{},\"m\":[1,2],\"o\":{\"a\":1,\"b\":2},\"f\":false,\"message\":\"ok\"}";
            CHECK(dav_nextcloud_comment_json_parse(empty_obj, strlen(empty_obj), &c) == 0);
            dav_nextcloud_comment_free(&c);
            const char *low_surr = "{\"message\":\"\\udc00 lone\"}";
            CHECK(dav_nextcloud_comment_json_parse(low_surr, strlen(low_surr), &c) == 0);
            CHECK(c.message && strstr(c.message, "\xEF\xBF\xBD") != NULL); /* U+FFFD */
            dav_nextcloud_comment_free(&c);
            const char *ascii_u = "{\"message\":\"\\u0041\\u00e9\"}";
            CHECK(dav_nextcloud_comment_json_parse(ascii_u, strlen(ascii_u), &c) == 0);
            CHECK(c.message && strcmp(c.message, "A\xC3\xA9") == 0);
            dav_nextcloud_comment_free(&c);
            const char *ws_del = "{\"deleted\": true ,\"message\":\"x\",\"creation\": 42 }";
            CHECK(dav_nextcloud_comment_json_parse(ws_del, strlen(ws_del), &c) == 0);
            CHECK(c.deleted && c.creation == 42);
            dav_nextcloud_comment_free(&c);
            /* NULL/empty guards */
            CHECK(dav_nextcloud_comment_json_parse(NULL, 0, &c) != 0);
            CHECK(dav_nextcloud_comment_json_parse("{}", 2, NULL) != 0);
            dav_nextcloud_comment_free(NULL);
        }
        /* direct store-layer fault paths */
        {
            dav_nc_comment_t *lst = NULL;
            size_t nl = 0;
            dav_nc_comment_t one;
            /* bad ids/segments/users */
            CHECK(dav_nextcloud_comment_resolve(g_store, "files", "42", 0, &one) == 1);
            CHECK(dav_nextcloud_comment_resolve(g_store, "files", "42", -3, &one) == 1);
            CHECK(dav_nextcloud_comment_resolve(NULL, "files", "42", 1, &one) != 0);
            CHECK(dav_nextcloud_comment_list(NULL, "files", "42", &lst, &nl) != 0);
            CHECK(dav_nextcloud_comment_list(g_store, "files", "42", NULL, &nl) != 0);
            CHECK(dav_nextcloud_comment_list(g_store, "bad type", "42", &lst, &nl) != 0);
            char longseg[200];
            memset(longseg, 'a', sizeof(longseg) - 1);
            longseg[sizeof(longseg) - 1] = '\0';
            CHECK(dav_nextcloud_comment_list(g_store, "files", longseg, &lst, &nl) != 0);
            CHECK(dav_nextcloud_comment_read_marker(g_store, "files", "42", "bad/user") == 0);
            CHECK(dav_nextcloud_comment_read_marker(NULL, "files", "42", "alice") == 0);
            CHECK(dav_nextcloud_comment_write_marker(NULL, "files", "42", "alice", 9) != 0);
            /* store update/delete on missing ids */
            dav_nc_comment_t ghost;
            memset(&ghost, 0, sizeof(ghost));
            ghost.id = 99;
            ghost.message = strdup("x");
            CHECK(dav_nextcloud_comment_store_update(g_store, "files", "42", &ghost) == 1);
            dav_nextcloud_comment_free(&ghost);
            ghost.id = 0;
            CHECK(dav_nextcloud_comment_store_update(g_store, "files", "42", &ghost) == 1);
            CHECK(dav_nextcloud_comment_store_delete(g_store, "files", "42", 99) == 1);
            CHECK(dav_nextcloud_comment_store_delete(g_store, "files", "42", 0) == 1);
            CHECK(dav_nextcloud_comment_store_delete(NULL, "files", "42", 1) != 0);
            CHECK(dav_nextcloud_comment_store_add(NULL, "files", "42", &ghost) != 0);
            CHECK(dav_nextcloud_comment_store_add(g_store, "files", "42", NULL) != 0);
            /* prop-response builders: NULL comment / full list */
            dav_prop_list_t all;
            dav_props_init(&all);
            CHECK(dav_nextcloud_comment_put_response(&all, NULL, "42", "alice", 0) != 0);
            CHECK(dav_nextcloud_comment_put_response(NULL, &ghost, "42", "alice", 0) != 0);
            CHECK(dav_nextcloud_comment_write_response(NULL, "/m", "42", &ghost, "alice", 0, NULL,
                                                       false) != 0);
            CHECK(dav_nextcloud_comment_write_response(&(ad_xmlw_t){0}, "/m", "42", NULL, "alice",
                                                       0, NULL, false) != 0);
            dav_props_free(&all);
            /* NULL-field comment renders with empty strings */
            dav_props_init(&all);
            ghost.id = 3;
            CHECK(dav_nextcloud_comment_put_response(&all, &ghost, NULL, NULL, 0) == 0);
            dav_props_free(&all);
            /* out-of-range creation epoch: gmtime_r failure arm */
            dav_props_init(&all);
            ghost.creation = (int64_t)4000000000000000000LL;
            CHECK(dav_nextcloud_comment_put_response(&all, &ghost, "42", "alice", 0) == 0);
            dav_props_free(&all);
            /* collection response variants */
            dav_props_init(&all);
            CHECK(dav_nextcloud_comment_collection_put_response(&all, NULL, 0) == 0);
            CHECK(dav_nextcloud_comment_collection_put_response(&all, "alice", 5) == 0);
            CHECK(dav_nextcloud_comment_collection_put_response(NULL, "alice", 5) != 0);
            dav_props_free(&all);
            /* report render entry guards */
            ad_buf_t rb;
            ad_buf_init(&rb);
            CHECK(dav_nextcloud_comment_report_render(NULL, "/m", "42", NULL, 0, "alice", 0) != 0);
            CHECK(dav_nextcloud_comment_report_render(&rb, "/m", "42", NULL, 1, "alice", 0) != 0);
            CHECK(dav_nextcloud_comment_report_render(&rb, "/m", "42", NULL, 0, "alice", 0) == 0);
            ad_buf_free(&rb);
        }
        /* fault files under the store comments directory */
        {
            char pbuf[1024];
            char pbuf2[1024];
            snprintf(pbuf, sizeof(pbuf), "%s/.alldav.d/comments/files", g_dir);
            CHECK(mkdir(pbuf, 0755) == 0 || errno == EEXIST);
            /* malformed line */
            snprintf(pbuf, sizeof(pbuf), "%s/.alldav.d/comments/files/fault1.ndjson", g_dir);
            FILE *f = fopen(pbuf, "w");
            CHECK(f != NULL);
            fputs("not json\n", f);
            fclose(f);
            dav_nc_comment_t *lst = NULL;
            size_t nl = 0;
            CHECK(dav_nextcloud_comment_list(g_store, "files", "fault1", &lst, &nl) != 0);
            /* missing-fields line */
            f = fopen(pbuf, "w");
            CHECK(f != NULL);
            fputs("{\"message\":\"only\"}\n", f);
            fclose(f);
            CHECK(dav_nextcloud_comment_list(g_store, "files", "fault1", &lst, &nl) != 0);
            /* no trailing newline on the last line */
            f = fopen(pbuf, "w");
            CHECK(f != NULL);
            fputs("{\"actorType\":\"users\",\"actorId\":\"a\",\"verb\":\"comment\","
                  "\"message\":\"tail\",\"creation\":7}",
                  f);
            fclose(f);
            CHECK(dav_nextcloud_comment_list(g_store, "files", "fault1", &lst, &nl) == 0);
            CHECK(nl == 1 && lst[0].id == 1 && lst[0].creation == 7);
            dav_nextcloud_comment_list_free(lst, nl);
            /* directory in place of the store file: read error */
            snprintf(pbuf2, sizeof(pbuf2), "%s/.alldav.d/comments/files/fault2.ndjson", g_dir);
            CHECK(mkdir(pbuf2, 0755) == 0);
            CHECK(dav_nextcloud_comment_list(g_store, "files", "fault2", &lst, &nl) != 0);
            CHECK(rmdir(pbuf2) == 0);
            /* garbage marker file */
            snprintf(pbuf, sizeof(pbuf), "%s/.alldav.d/comments/files/42.read", g_dir);
            CHECK(mkdir(pbuf, 0755) == 0 || errno == EEXIST);
            int wn2 = snprintf(pbuf2, sizeof(pbuf2), "%s/alice", pbuf);
            CHECK(wn2 > 0 && (size_t)wn2 < sizeof(pbuf2));
            f = fopen(pbuf2, "w");
            CHECK(f != NULL);
            fputs("garbage\n", f);
            fclose(f);
            CHECK(dav_nextcloud_comment_read_marker(g_store, "files", "42", "alice") == 0);
            /* empty marker file */
            f = fopen(pbuf2, "w");
            CHECK(f != NULL);
            fclose(f);
            CHECK(dav_nextcloud_comment_read_marker(g_store, "files", "42", "alice") == 0);
            /* wire: corrupt store -> 500 arms */
            snprintf(pbuf, sizeof(pbuf), "%s/.alldav.d/comments/files/fault1.ndjson", g_dir);
            f = fopen(pbuf, "w");
            CHECK(f != NULL);
            fputs("broken\n", f);
            fclose(f);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/fault1", NULL, d1, 1, &r) ==
                  DAV_OK);
            CHECK(r.status == 500);
            dav_response_free(&r);
            const char *rep_fault = "<?xml version=\"1.0\"?>"
                                    "<oc:filter-comments xmlns:D=\"DAV:\" "
                                    "xmlns:oc=\"http://owncloud.org/ns\">"
                                    "<oc:limit>5</oc:limit></oc:filter-comments>";
            CHECK(nc_req("REPORT", "/remote.php/dav/comments/files/fault1", rep_fault, xml_ct, 1,
                         &r) == DAV_OK);
            CHECK(r.status == 500);
            dav_response_free(&r);
            CHECK(nc_req("DELETE", "/remote.php/dav/comments/files/fault1/1", NULL, NULL, 0, &r) ==
                  DAV_OK);
            CHECK(r.status == 500);
            dav_response_free(&r);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/fault1/1", NULL, NULL, 0,
                         &r) == DAV_OK);
            CHECK(r.status == 500);
            dav_response_free(&r);
            CHECK(nc_req("POST", "/remote.php/dav/comments/files/fault1", post1, json_ct, 1, &r) ==
                  DAV_OK);
            CHECK(r.status == 500);
            dav_response_free(&r);
        }
        /* REPORT limit/offset text matrix + datetime spellings */
        {
            static const char *const reports[] = {
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:limit>abc</oc:limit></oc:filter-comments>",
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:limit>-5</oc:limit><oc:offset>-1</oc:offset></oc:filter-comments>",
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:limit>99999999999999999999999</oc:limit>"
                "<oc:offset>99999999999999999999999</oc:offset></oc:filter-comments>",
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:limit>5x</oc:limit><oc:offset> 2 </oc:offset></oc:filter-comments>",
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:limit> 3</oc:limit><D:foo>1</D:foo></oc:filter-comments>",
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:datetime>garbage</oc:datetime></oc:filter-comments>",
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:datetime>2020-01-01T00:00:00+0530</oc:datetime></oc:filter-comments>",
                "<oc:filter-comments xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<oc:datetime> 2020-01-01T00:00:00Z </oc:datetime></oc:filter-comments>",
            };
            for (size_t i = 0; i < sizeof(reports) / sizeof(reports[0]); i++) {
                char bodybuf[768];
                snprintf(bodybuf, sizeof(bodybuf), "<?xml version=\"1.0\"?>%s", reports[i]);
                CHECK(nc_req("REPORT", cmnt, bodybuf, xml_ct, 1, &r) == DAV_OK);
                CHECK(r.status == 207);
                dav_response_free(&r);
            }
            /* spaced readMarker value + HHMM zone via PROPPATCH */
            const char *pp_spaced =
                "<?xml version=\"1.0\"?>"
                "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:set><D:prop>"
                "<oc:readMarker> 2020-01-01T05:30:00+0530 </oc:readMarker>"
                "</D:prop></D:set></D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", cmnt, pp_spaced, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            CHECK(contains(&r, "HTTP/1.1 200"));
            dav_response_free(&r);
            /* fallback datetime spellings and malformed variants */
            {
                static const char *const fallback_markers[] = {
                    "<oc:readMarker>Tue, 14 Nov 2023 22:13:20 GMT</oc:readMarker>",
                    "<oc:readMarker>Xxx, 14 Nov 2023 22:13:20 GMT</oc:readMarker>",
                    "<oc:readMarker>Tue 14 Nov 2023 22:13:20 GMT</oc:readMarker>",
                    "<oc:readMarker>Tue, 1 Nov 2023 22:13:20 GMT</oc:readMarker>",
                    "<oc:readMarker>Tue, 14 Foo 2023 22:13:20 GMT</oc:readMarker>",
                    "<oc:readMarker>Tue, 14 Nov 23 22:13:20 GMT</oc:readMarker>",
                    "<oc:readMarker>Tue, 14 Nov 2023 2:13:20 GMT</oc:readMarker>",
                    "<oc:readMarker>Tue, 14 Nov 2023 22:1:20 GMT</oc:readMarker>",
                    "<oc:readMarker>Tue, 14 Nov 2023 22:13:2 GMT</oc:readMarker>",
                    "<oc:readMarker>Tue, 14 Nov 2023 22:13:20 UTC</oc:readMarker>",
                    "<oc:readMarker>Tue, 32 Nov 2023 22:13:20 GMT</oc:readMarker>",
                    "<oc:readMarker>2023-1-14 22:13:20</oc:readMarker>",
                    "<oc:readMarker>2023-11-1 22:13:20</oc:readMarker>",
                    "<oc:readMarker>2023-11-14T22:13:20</oc:readMarker>",
                    "<oc:readMarker>2023-13-14 22:13:20</oc:readMarker>",
                    "<oc:readMarker>2023-11-32 22:13:20</oc:readMarker>",
                    "<oc:readMarker>2023-11-14 22:13</oc:readMarker>",
                    "<oc:readMarker>2023-11-14 24:13:20</oc:readMarker>",
                    "<oc:readMarker>2020-01-01T05:30:00+05:30</oc:readMarker>",
                };
                const char *want[] = {
                    "HTTP/1.1 200", "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 400",
                    "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 400",
                    "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 200", "HTTP/1.1 400",
                    "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 400", "HTTP/1.1 200"};
                for (size_t i = 0; i < sizeof(fallback_markers) / sizeof(fallback_markers[0]);
                     i++) {
                    char bodybuf[512];
                    snprintf(bodybuf, sizeof(bodybuf),
                             "<?xml version=\"1.0\"?>"
                             "<D:propertyupdate xmlns:D=\"DAV:\" "
                             "xmlns:oc=\"http://owncloud.org/ns\">"
                             "<D:set><D:prop>%s</D:prop></D:set></D:propertyupdate>",
                             fallback_markers[i]);
                    CHECK(nc_req("PROPPATCH", cmnt, bodybuf, xml_ct, 1, &r) == DAV_OK);
                    CHECK(r.status == 207);
                    CHECK(contains(&r, want[i]));
                    dav_response_free(&r);
                }
            }
            /* ISO zone spellings: invalid minutes reset the offset;
             * the compact HHMM form contributes both components. */
            {
                static const char *const zone_markers[] = {
                    "<oc:readMarker>2020-01-01T05:30:00+05:99</oc:readMarker>",
                    "<oc:readMarker>2020-01-01T05:30:00+0530</oc:readMarker>",
                    "<oc:readMarker>2020-01-01T05:30:00+5</oc:readMarker>",
                };
                for (size_t i = 0; i < sizeof(zone_markers) / sizeof(zone_markers[0]); i++) {
                    char bodybuf[512];
                    snprintf(bodybuf, sizeof(bodybuf),
                             "<?xml version=\"1.0\"?>"
                             "<D:propertyupdate xmlns:D=\"DAV:\" "
                             "xmlns:oc=\"http://owncloud.org/ns\">"
                             "<D:set><D:prop>%s</D:prop></D:set></D:propertyupdate>",
                             zone_markers[i]);
                    CHECK(nc_req("PROPPATCH", cmnt, bodybuf, xml_ct, 1, &r) == DAV_OK);
                    CHECK(r.status == 207);
                    CHECK(contains(&r, "HTTP/1.1 200"));
                    dav_response_free(&r);
                }
            }
            /* PROPPATCH skip branches on the comment node too */
            const char *pp_skip =
                "<?xml version=\"1.0\"?>"
                "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:foo><D:prop/></D:foo>"
                "<D:set><D:bar/></D:set>"
                "</D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", cmnt, pp_skip, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            /* wrong-root / malformed bodies on both PROPPATCH targets */
            const char *wrong = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"/>";
            CHECK(nc_req("PROPPATCH", cmnt, wrong, xml_ct, 1, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
            CHECK(nc_req("PROPPATCH", "/remote.php/dav/comments/files/42/3", "{bad", xml_ct, 1,
                         &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
            /* DAV: namespace prop in PROPPATCH comment update */
            const char *pp_dav = "<?xml version=\"1.0\"?>"
                                 "<D:propertyupdate xmlns:D=\"DAV:\">"
                                 "<D:set><D:prop><D:displayname>x</D:displayname></D:prop></D:set>"
                                 "</D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", "/remote.php/dav/comments/files/42/3", pp_dav, xml_ct, 1,
                         &r) == DAV_OK);
            CHECK(r.status == 207);
            CHECK(contains(&r, "HTTP/1.1 403"));
            dav_response_free(&r);
            /* PROPFIND on a missing comment node */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/42/77", NULL, NULL, 0, &r) ==
                  DAV_OK);
            CHECK(r.status == 404);
            dav_response_free(&r);
            /* spooled body (body_fd) POST -> 400 like bulk */
            {
                dav_request_t sreq;
                dav_request_init(&sreq);
                sreq.method = "POST";
                sreq.path = strdup(cmnt);
                sreq.body_fd = 0;
                CHECK(dav_request_set_header(&sreq, "Content-Type", "application/json") == 0);
                dav_response_init(&r);
                CHECK(dav_nextcloud_dispatch(g_store, &sreq, &g_nc, &r) == DAV_OK);
                CHECK(r.status == 400);
                dav_response_free(&r);
                dav_request_free(&sreq);
            }
            /* no actor configured (user NULL, no principal) -> 400 */
            {
                static const dav_nextcloud_options_t any_nc = {"/remote.php/dav",
                                                               NULL,
                                                               0,
                                                               NULL,
                                                               NULL,
                                                               NULL,
                                                               NULL,
                                                               NULL,
                                                               NULL,
                                                               NULL,
                                                               false,
                                                               NULL,
                                                               NULL,
                                                               false,
                                                               NULL,
                                                               0,
                                                               0,
                                                               0,
                                                               NULL,
                                                               0,
                                                               0,
                                                               NULL,
                                                               NULL,
                                                               false};
                dav_request_t areq;
                dav_request_init(&areq);
                areq.method = "POST";
                areq.path = strdup(cmnt);
                areq.body = post1;
                areq.body_len = strlen(post1);
                areq.has_body = true;
                CHECK(dav_request_set_header(&areq, "Content-Type", "application/json") == 0);
                dav_response_init(&r);
                CHECK(dav_nextcloud_dispatch(g_store, &areq, &any_nc, &r) == DAV_OK);
                CHECK(r.status == 400);
                dav_response_free(&r);
                dav_request_free(&areq);
            }
        }
        /* remaining parser/store arms: EOF shapes, tiny known
         * strings, long creation tokens, CRLF store lines, many
         * comments (growth), control-char usernames */
        {
            static const char *const bad2[] = {
                "{\"message\":\"abc",   /* EOF inside string */
                "{\"message\":\"abc\\", /* EOF after backslash */
                "{\"n\":",              /* EOF at value start */
                "{\"n\":[1,",           /* EOF inside array */
                "{\"n\":{\"a\":1",      /* EOF inside object */
                "{\"message\":\"\\u12", /* short hex4 at EOF */
                "{\"message\":true}",   /* known key, literal */
            };
            for (size_t i = 0; i < sizeof(bad2) / sizeof(bad2[0]); i++) {
                dav_nc_comment_t c;
                memset(&c, 0, sizeof(c));
                CHECK(dav_nextcloud_comment_json_parse(bad2[i], strlen(bad2[i]), &c) != 0);
            }
            dav_nc_comment_t c;
            memset(&c, 0, sizeof(c));
            /* empty known string takes the take() path */
            const char *empty_str = "{\"message\":\"\",\"actorType\":\"users\"}";
            CHECK(dav_nextcloud_comment_json_parse(empty_str, strlen(empty_str), &c) == 0);
            CHECK(c.message && c.message[0] == '\0');
            dav_nextcloud_comment_free(&c);
            /* over-long creation token */
            const char *long_created =
                "{\"creation\":12345678901234567890123456789012345,\"message\":\"x\"}";
            CHECK(dav_nextcloud_comment_json_parse(long_created, strlen(long_created), &c) != 0);
            dav_nextcloud_comment_free(&c);
            /* control-char username rejected */
            CHECK(dav_nextcloud_comment_read_marker(g_store, "files", "42", "a\x01b") == 0);
            CHECK(dav_nextcloud_comment_write_marker(g_store, "files", "42",
                                                     "a\x7f"
                                                     "b",
                                                     5) != 0);
            /* CRLF store line + blank line tolerance */
            char pbuf[1024];
            int wn =
                snprintf(pbuf, sizeof(pbuf), "%s/.alldav.d/comments/files/crlf1.ndjson", g_dir);
            CHECK(wn > 0 && (size_t)wn < sizeof(pbuf));
            FILE *f = fopen(pbuf, "wb");
            CHECK(f != NULL);
            fputs("{\"actorType\":\"users\",\"actorId\":\"a\",\"verb\":\"comment\","
                  "\"message\":\"crlf\",\"creation\":9}\r\n\r\n",
                  f);
            fclose(f);
            dav_nc_comment_t *lst = NULL;
            size_t nl = 0;
            CHECK(dav_nextcloud_comment_list(g_store, "files", "crlf1", &lst, &nl) == 0);
            CHECK(nl == 1);
            dav_nextcloud_comment_list_free(lst, nl);
            /* growth: 40 comments force realloc past the first cap */
            for (int i = 0; i < 40; i++) {
                char bodybuf[128];
                snprintf(bodybuf, sizeof(bodybuf),
                         "{\"actorType\":\"users\",\"verb\":\"comment\","
                         "\"message\":\"bulk%d\"}",
                         i);
                CHECK(nc_req("POST", "/remote.php/dav/comments/files/grow1", bodybuf, json_ct, 1,
                             &r) == DAV_OK);
                CHECK(r.status == 201);
                dav_response_free(&r);
            }
            CHECK(dav_nextcloud_comment_list(g_store, "files", "grow1", &lst, &nl) == 0);
            CHECK(nl == 40);
            dav_nextcloud_comment_list_free(lst, nl);
        }
        /* last handler arms: comment-node skips, garbage propfind
         * body on a node, leading-space Content-Type, props-fill
         * failure, INT64_MAX gmtime failure */
        {
            const char *pp_skip_node =
                "<?xml version=\"1.0\"?>"
                "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                "<D:foo><D:prop/></D:foo>"
                "<D:set><D:bar/></D:set>"
                "</D:propertyupdate>";
            CHECK(nc_req("PROPPATCH", "/remote.php/dav/comments/files/42/3", pp_skip_node, xml_ct,
                         1, &r) == DAV_OK);
            CHECK(r.status == 207);
            dav_response_free(&r);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/comments/files/42/3", "<D:propfind", xml_ct,
                         1, &r) == DAV_OK);
            CHECK(r.status == 400);
            dav_response_free(&r);
            /* corrupt store: PROPPATCH comment resolve failure */
            {
                char pbuf[1024];
                int wn = snprintf(pbuf, sizeof(pbuf), "%s/.alldav.d/comments/files/fault9.ndjson",
                                  g_dir);
                CHECK(wn > 0 && (size_t)wn < sizeof(pbuf));
                FILE *f = fopen(pbuf, "w");
                CHECK(f != NULL);
                fputs("junk\n", f);
                fclose(f);
                const char *pp_msg9 =
                    "<?xml version=\"1.0\"?>"
                    "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                    "<D:set><D:prop><oc:message>x</oc:message></D:prop></D:set>"
                    "</D:propertyupdate>";
                CHECK(nc_req("PROPPATCH", "/remote.php/dav/comments/files/fault9/1", pp_msg9,
                             xml_ct, 1, &r) == DAV_OK);
                CHECK(r.status == 500);
                dav_response_free(&r);
                const char *rep9 = "<?xml version=\"1.0\"?>"
                                   "<oc:filter-comments xmlns:D=\"DAV:\" "
                                   "xmlns:oc=\"http://owncloud.org/ns\">"
                                   "<oc:limit>5</oc:limit></oc:filter-comments>";
                CHECK(nc_req("REPORT", "/remote.php/dav/comments/files/fault9", rep9, xml_ct, 1,
                             &r) == DAV_OK);
                CHECK(r.status == 500);
                dav_response_free(&r);
            }
            /* over-long datetime text */
            {
                const char *pp_long =
                    "<?xml version=\"1.0\"?>"
                    "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
                    "<D:set><D:prop><oc:readMarker>"
                    "2026-12-19T00:00:00Z"
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    "</oc:readMarker></D:prop></D:set></D:propertyupdate>";
                CHECK(nc_req("PROPPATCH", cmnt, pp_long, xml_ct, 1, &r) == DAV_OK);
                CHECK(r.status == 207);
                CHECK(contains(&r, "HTTP/1.1 400"));
                dav_response_free(&r);
            }
            /* leading-space Content-Type value (raw header array) */
            {
                dav_header_t *spaced = malloc(sizeof(*spaced));
                CHECK(spaced != NULL);
                spaced[0].name = strdup("Content-Type");
                spaced[0].value = strdup(" application/json");
                CHECK(spaced[0].name && spaced[0].value);
                dav_request_t sreq;
                dav_request_init(&sreq);
                sreq.method = "POST";
                sreq.path = strdup("/remote.php/dav/comments/files/space1");
                sreq.headers = spaced;
                sreq.nheaders = 1;
                sreq.body = post1;
                sreq.body_len = strlen(post1);
                sreq.has_body = true;
                dav_response_init(&r);
                CHECK(dav_nextcloud_dispatch(g_store, &sreq, &g_nc, &r) == DAV_OK);
                CHECK(r.status == 201);
                dav_response_free(&r);
                dav_request_free(&sreq);
            }
            /* props list at the cap: add_prop failure arm */
            dav_prop_list_t all;
            dav_props_init(&all);
            for (int i = 0; i < DAV_MAX_PROPS - 1; i++) {
                char *v = strdup("x");
                CHECK(v && dav_props_add(&all, "oc:pad", DAV_NS_OWNCLOUD, "pad", v) == 0);
            }
            dav_nc_comment_t c;
            memset(&c, 0, sizeof(c));
            c.id = 1;
            CHECK(dav_nextcloud_comment_put_response(&all, &c, "42", "alice", 0) != 0);
            dav_props_free(&all);
            /* gmtime_r failure at INT64_MAX */
            dav_props_init(&all);
            c.creation = INT64_MAX;
            c.actor_type = strdup("users");
            c.actor_id = strdup("alice");
            c.verb = strdup("comment");
            c.message = strdup("hi");
            CHECK(dav_nextcloud_comment_put_response(&all, &c, "42", "alice", 0) == 0);
            dav_props_free(&all);
            dav_nextcloud_comment_free(&c);
        }
        {
            dav_prop_list_t all;
            dav_props_init(&all);
            dav_nc_comment_t c;
            memset(&c, 0, sizeof(c));
            c.id = 7;
            c.actor_type = strdup("users");
            c.actor_id = strdup("alice");
            c.verb = strdup("comment");
            c.message = strdup("hi");
            c.creation = 1700000000; /* 2023-11-14 22:13:20 GMT */
            CHECK(dav_nextcloud_comment_put_response(&all, &c, "42", "alice", 0) == 0);
            bool saw_dt = false, saw_unread = false;
            for (size_t i = 0; i < all.nprops; i++) {
                if (strcmp(all.props[i].local, "creationDateTime") == 0 &&
                    strcmp(all.props[i].value, "Tue, 14 Nov 2023 22:13:20 GMT") == 0)
                    saw_dt = true;
                if (strcmp(all.props[i].local, "isUnread") == 0 &&
                    strcmp(all.props[i].value, "true") == 0)
                    saw_unread = true;
            }
            CHECK(saw_dt);
            CHECK(saw_unread);
            dav_props_free(&all);
            dav_nextcloud_comment_free(&c);
        }
    }

    /* --- client discovery (DESIGN Sec. 10) --- */
    {
        /* is_discovery_request matcher: exact endpoint names at the
         * derived root, both OCS versions, trailing slash rejected,
         * NULL handled. */
        CHECK(dav_nextcloud_is_discovery_request("/.well-known/nextcloud", &g_nc));
        CHECK(dav_nextcloud_is_discovery_request("/status.php", &g_nc));
        CHECK(dav_nextcloud_is_discovery_request("/ocs/v1.php/cloud/capabilities", &g_nc));
        CHECK(dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/capabilities", &g_nc));
        CHECK(dav_nextcloud_is_discovery_request("/ocs/v1.php/cloud/user", &g_nc));
        CHECK(dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/user", &g_nc));
        /* plural form (iOS per-session fetch): matched, pinned
         * user keeps the anonymous shape; malformed tails are not */
        CHECK(dav_nextcloud_is_discovery_request("/ocs/v1.php/cloud/users/alice", &g_nc));
        CHECK(dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/users/alice", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/users/", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/users/alice/", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/users", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/users/alice/x", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/.well-known/nextcloud/", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/status.php/x", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/remote.php/dav/files/alice/", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request(NULL, &g_nc));
        /* unified search sits beside discovery but is
         * authenticated-only (stock 401s anonymous calls):
         * never in the discovery bypass, pinned or not */
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/search/providers", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v1.php/search/providers", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/search/providers/files/search",
                                                  &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/search/providers/files", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/search/providers/files/search/x",
                                                  &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/search/", &g_nc));
        /* the shares API is authenticated-only too (its handler
         * scopes answers to the caller's links): never in the
         * anonymous bypass, pinned user or not -- left in, the
         * handler's own 401 reached authenticated iOS clients
         * verbatim as the Details sheet's auth-required banner */
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/apps/files_sharing/api/v1/shares",
                                                  &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v1.php/apps/files_sharing/api/v1/shares",
                                                  &g_nc));
        /* the activity stream is per-user: authenticated-only too,
         * never in the anonymous bypass */
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/apps/activity/api/v2/activity/all",
                                                  &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request(
            "/ocs/v2.php/apps/activity/api/v2/activity/filter", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request(
            "/ocs/v2.php/apps/activity/api/v2/activity/filters", &g_nc));
        CHECK(!dav_nextcloud_is_discovery_request("/ocs/v1.php/apps/activity/api/v2/activity",
                                                  &g_nc));
        {
            dav_nextcloud_options_t unpinned = g_nc;
            unpinned.user = NULL;
            CHECK(!dav_nextcloud_is_discovery_request(
                "/ocs/v2.php/apps/files_sharing/api/v1/shares", &unpinned));
            CHECK(!dav_nextcloud_is_discovery_request("/ocs/v1.php/cloud/user", &unpinned));
        }
        /* the query-stamping probe covers usearch + login flow +
         * the activity stream (since/limit ride the query) */
        CHECK(dav_nextcloud_wants_query("/ocs/v2.php/apps/activity/api/v2/activity/all", &g_nc));
        CHECK(dav_nextcloud_wants_query("/ocs/v2.php/apps/activity/api/v2/activity/filter", &g_nc));
        CHECK(dav_nextcloud_wants_query("/ocs/v1.php/apps/activity/api/v2/activity", &g_nc));
        CHECK(dav_nextcloud_wants_query("/ocs/v2.php/search/providers", &g_nc));
        CHECK(dav_nextcloud_wants_query("/ocs/v1.php/search/providers/files/search", &g_nc));
        CHECK(!dav_nextcloud_wants_query("/ocs/v2.php/search/providers/files", &g_nc));
        CHECK(!dav_nextcloud_wants_query("/ocs/v2.php/search/providers/", &g_nc));
        CHECK(!dav_nextcloud_wants_query("/ocs/v2.php/cloud/capabilities", &g_nc));
        CHECK(!dav_nextcloud_wants_query("/status.php", &g_nc));
        CHECK(!dav_nextcloud_wants_query(NULL, &g_nc));
        CHECK(!dav_nextcloud_wants_query("/ocs/v2.php/search/providers", NULL));
        /* mount-relative spelling (mount + endpoint) */
        CHECK(dav_nextcloud_wants_query("/remote.php/dav/ocs/v2.php/search/providers", &g_nc));
        CHECK(dav_nextcloud_wants_query("/remote.php/dav/ocs/v1.php/search/providers/files/search",
                                        &g_nc));
        CHECK(!dav_nextcloud_wants_query("/remote.php/dav/ocs/v2.php/cloud/capabilities", &g_nc));
        CHECK(!dav_nextcloud_wants_query("/remote.php/dav/files/alice/pic.jpg", &g_nc));
        /* cloud/user is post-login identity, not anonymous
         * discovery: with no user pinned in the options it must
         * NOT take the anonymous bypass (the adapters then run
         * auth first and stamp the principal the handler answers
         * from); the genuinely anonymous endpoints stay bypassed.
         * With a pinned user the anonymous shape is kept. */
        {
            dav_nextcloud_options_t unpinned = g_nc;
            unpinned.user = NULL;
            CHECK(!dav_nextcloud_is_discovery_request("/ocs/v1.php/cloud/user", &unpinned));
            CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/user", &unpinned));
            CHECK(!dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/users/alice", &unpinned));
            CHECK(dav_nextcloud_is_discovery_request("/status.php", &unpinned));
            CHECK(dav_nextcloud_is_discovery_request("/.well-known/nextcloud", &unpinned));
            CHECK(dav_nextcloud_is_discovery_request("/ocs/v2.php/cloud/capabilities", &unpinned));
        }
        /* dis[ensedir] options: explicit root honored, trailing
         * slash trimmed */
        {
            const dav_nextcloud_options_t sub = {"/nextcloud/remote.php/dav",
                                                 "alice",
                                                 0,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 false,
                                                 NULL,
                                                 NULL,
                                                 false,
                                                 NULL,
                                                 0,
                                                 0,
                                                 0,
                                                 NULL,
                                                 0,
                                                 0,
                                                 NULL,
                                                 NULL,
                                                 false};
            CHECK(dav_nextcloud_is_discovery_request("/nextcloud/status.php", &sub));
            CHECK(!dav_nextcloud_is_discovery_request("/status.php", &sub));
            const dav_nextcloud_options_t exp = {"/remote.php/dav",
                                                 "alice",
                                                 0,
                                                 "/nc/",
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 false,
                                                 NULL,
                                                 NULL,
                                                 false,
                                                 NULL,
                                                 0,
                                                 0,
                                                 0,
                                                 NULL,
                                                 0,
                                                 0,
                                                 NULL,
                                                 NULL,
                                                 false};
            CHECK(dav_nextcloud_is_discovery_request("/nc/status.php", &exp));
            CHECK(!dav_nextcloud_is_discovery_request("/status.php", &exp));
        }
        /* full dispatch through nc_req (path normalization keeps
         * the root-relative forms) */
        CHECK(nc_req("GET", "/status.php", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "\"installed\":true"));
        CHECK(contains(&resp, "\"maintenance\":false"));
        CHECK(contains(&resp, "\"needsDbUpgrade\":false"));
        CHECK(contains(&resp, "\"version\":\"33.0.0\""));
        CHECK(contains(&resp, "\"versionstring\":\"33.0.0\""));
        CHECK(contains(&resp, "\"productname\":\"alldav\""));
        CHECK(contains(&resp, "\"extendedSupport\":false"));
        CHECK(hdr(&resp, "Access-Control-Allow-Origin") != NULL &&
              strcmp(hdr(&resp, "Access-Control-Allow-Origin"), "*") == 0);
        CHECK(hdr(&resp, "Content-Type") != NULL &&
              strstr(hdr(&resp, "Content-Type"), "application/json") != NULL);
        dav_response_free(&resp);
        /* HEAD is answered like GET at this layer */
        CHECK(nc_req("HEAD", "/status.php", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 200);
        dav_response_free(&resp);
        /* other methods -> 405 + Allow */
        CHECK(nc_req("POST", "/status.php", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 405);
        CHECK(hdr(&resp, "Allow") != NULL && strstr(hdr(&resp, "Allow"), "GET") != NULL);
        dav_response_free(&resp);
        /* well-known redirect: root-relative without a Host header,
         * absolute with one; X-Forwarded-Proto wins for scheme */
        CHECK(nc_req("GET", "/.well-known/nextcloud", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 301);
        CHECK(hdr(&resp, "Location") != NULL &&
              strcmp(hdr(&resp, "Location"), "/remote.php/dav") == 0);
        dav_response_free(&resp);
        {
            static const char *const hh[] = {"Host: cloud.example.com:8080"};
            CHECK(nc_req("GET", "/.well-known/nextcloud", NULL, hh, 1, &resp) == DAV_OK);
            CHECK(resp.status == 301);
            CHECK(hdr(&resp, "Location") != NULL &&
                  strcmp(hdr(&resp, "Location"), "http://cloud.example.com:8080/remote.php/dav") ==
                      0);
            dav_response_free(&resp);
            static const char *const hh2[] = {"Host: cloud.example.com",
                                              "X-Forwarded-Proto: https"};
            CHECK(nc_req("GET", "/.well-known/nextcloud", NULL, hh2, 2, &resp) == DAV_OK);
            CHECK(hdr(&resp, "Location") != NULL &&
                  strcmp(hdr(&resp, "Location"), "https://cloud.example.com/remote.php/dav") == 0);
            dav_response_free(&resp);
            /* unusable Host (contains a path separator) -> relative */
            static const char *const badh[] = {"Host: evil/path"};
            CHECK(nc_req("GET", "/.well-known/nextcloud", NULL, badh, 1, &resp) == DAV_OK);
            CHECK(resp.status == 301);
            CHECK(hdr(&resp, "Location") != NULL &&
                  strcmp(hdr(&resp, "Location"), "/remote.php/dav") == 0);
            dav_response_free(&resp);
        }
        /* capabilities JSON (Accept: application/json) */
        {
            static const char *const caph[] = {"OCS-APIRequest: true", "Accept: application/json"};
            CHECK(nc_req("GET", "/ocs/v2.php/cloud/capabilities", NULL, caph, 2, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            /* v2 mirrors the HTTP status in meta (100 is v1-only):
             * strict clients (iOS) reject 100 here */
            CHECK(contains(&resp, "\"statuscode\":200"));
            CHECK(contains(&resp, "\"major\":33"));
            CHECK(contains(&resp, "\"string\":\"33.0.0\""));
            CHECK(contains(&resp, "\"edition\":\"alldav\""));
            CHECK(contains(&resp, "\"webdav-root\":\"remote.php/webdav\""));
            CHECK(contains(&resp, "\"chunking\":\"1.0\""));
            CHECK(contains(&resp, "\"bulkupload\":\"1.0\""));
            CHECK(contains(&resp, "\"public_shares_chunking\":true"));
            /* files.comments backs the iOS Details sheet gates
             * (with files_sharing.api_enabled when configured) */
            CHECK(contains(&resp, "\"comments\":true"));
            /* activity.apiv2 gates the Details Activity tab;
             * NextcloudKit decodes it as a string array */
            CHECK(contains(&resp, "\"activity\":{\"apiv2\":[\"filters\",\"previews\","
                                  "\"rich-strings\"]}"));
            CHECK(contains(&resp, "\"search_supports_creation_time\":true"));
            CHECK(contains(&resp, "\"search_supports_upload_time\":true"));
            CHECK(contains(&resp, "\"installed\":true"));
            CHECK(hdr(&resp, "Content-Type") != NULL &&
                  strstr(hdr(&resp, "Content-Type"), "application/json") != NULL);
            dav_response_free(&resp);
            /* v1 answers identically, except the meta code: 100 */
            CHECK(nc_req("GET", "/ocs/v1.php/cloud/capabilities", NULL, caph, 2, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"statuscode\":100"));
            CHECK(contains(&resp, "\"bulkupload\":\"1.0\""));
            dav_response_free(&resp);
        }
        /* capabilities XML default (no Accept, no format query) */
        {
            static const char *const caph[] = {"OCS-APIRequest: true"};
            CHECK(nc_req("GET", "/ocs/v1.php/cloud/capabilities", NULL, caph, 1, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(hdr(&resp, "Content-Type") != NULL &&
                  strstr(hdr(&resp, "Content-Type"), "application/xml") != NULL);
            CHECK(contains(&resp, "<?xml version=\"1.0\"?>"));
            CHECK(contains(&resp, "<statuscode>100</statuscode>"));
            CHECK(contains(&resp, "<major>33</major>"));
            CHECK(contains(&resp, "<string>33.0.0</string>"));
            CHECK(contains(&resp, "<webdav-root>remote.php/webdav</webdav-root>"));
            CHECK(contains(&resp, "<chunking>1.0</chunking>"));
            CHECK(contains(&resp, "<bulkupload>1.0</bulkupload>"));
            CHECK(contains(&resp, "<public_shares_chunking>true</public_shares_chunking>"));
            CHECK(contains(&resp, "<comments>true</comments>"));
            CHECK(contains(&resp, "<activity><apiv2><element>filters</element>"));
            CHECK(contains(&resp, "<installed>true</installed>"));
            CHECK(contains(&resp, "<productname>alldav</productname>"));
            dav_response_free(&resp);
        }
        /* files_sharing.api_enabled rides the public-links gate:
         * advertised only when the shares backend is configured
         * (the iOS Details sheet gates on it). JSON + XML forms. */
        {
            dav_nextcloud_options_t popt = g_nc;
            popt.public_links_dir = "/nonexistent-links";
            dav_request_t srq;
            dav_request_init(&srq);
            srq.method = "GET";
            srq.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&srq, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&srq, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &srq, &popt, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"api_enabled\":true"));
            CHECK(contains(&resp, "\"files_sharing\""));
            dav_response_free(&resp);
            dav_request_free(&srq);
            dav_request_init(&srq);
            srq.method = "GET";
            srq.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&srq, "OCS-APIRequest", "true") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &srq, &popt, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "<api_enabled>true</api_enabled>"));
            dav_response_free(&resp);
            dav_request_free(&srq);
        }
        /* OCS gate: no OCS-APIRequest header -> 412 + error envelope;
         * the meta code mirrors the HTTP status on v2, 998 on v1 */
        CHECK(nc_req("GET", "/ocs/v2.php/cloud/capabilities", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 412);
        CHECK(contains(&resp, "\"statuscode\":412"));
        CHECK(contains(&resp, "CSRF check failed"));
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/ocs/v1.php/cloud/capabilities", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 412);
        CHECK(contains(&resp, "\"statuscode\":998"));
        dav_response_free(&resp);
        {
            static const char *const badh[] = {"OCS-APIRequest: false"};
            CHECK(nc_req("GET", "/ocs/v2.php/cloud/capabilities", NULL, badh, 1, &resp) == DAV_OK);
            CHECK(resp.status == 412);
            dav_response_free(&resp);
        }

        /* cloud/user: the post-login identity fetch (real desktop
         * client). JSON with Accept, XML by default, 412 without
         * the gate, 404 with no caller. */
        {
            static const char *const uj[] = {"OCS-APIRequest: true", "Accept: application/json"};
            static const char *const ux[] = {"OCS-APIRequest: true"};
            CHECK(nc_req("GET", "/ocs/v1.php/cloud/user", NULL, uj, 2, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"statuscode\":100"));
            CHECK(contains(&resp, "\"id\":\"alice\""));
            CHECK(contains(&resp, "\"displayname\":\"alice\""));
            dav_response_free(&resp);
            /* v2 JSON: the shape the iOS client parses; its
             * user-profile parser requires meta.statuscode 200 */
            CHECK(nc_req("GET", "/ocs/v2.php/cloud/user", NULL, uj, 2, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"statuscode\":200"));
            CHECK(contains(&resp, "\"id\":\"alice\""));
            dav_response_free(&resp);
            CHECK(nc_req("GET", "/ocs/v2.php/cloud/user", NULL, ux, 1, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "<statuscode>200</statuscode>"));
            CHECK(contains(&resp, "<id>alice</id>"));
            CHECK(contains(&resp, "<displayname>alice</displayname>"));
            dav_response_free(&resp);
            /* POST is not a discovery verb */
            CHECK(nc_req("POST", "/ocs/v1.php/cloud/user", NULL, uj, 2, &resp) == DAV_OK);
            CHECK(resp.status == 405);
            dav_response_free(&resp);
            /* gate */
            CHECK(nc_req("GET", "/ocs/v1.php/cloud/user", NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 412);
            CHECK(contains(&resp, "\"statuscode\":998"));
            dav_response_free(&resp);
            /* no caller (user unset, no principal) -> 404 */
            {
                const dav_nextcloud_options_t nouser = {"/remote.php/dav",
                                                        NULL,
                                                        0,
                                                        NULL,
                                                        NULL,
                                                        NULL,
                                                        NULL,
                                                        NULL,
                                                        NULL,
                                                        NULL,
                                                        false,
                                                        NULL,
                                                        NULL,
                                                        false,
                                                        NULL,
                                                        0,
                                                        0,
                                                        0,
                                                        NULL,
                                                        0,
                                                        0,
                                                        NULL,
                                                        NULL,
                                                        false};
                dav_request_t q;
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v1.php/cloud/user");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &nouser, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                CHECK(contains(&resp, "\"statuscode\":404"));
                dav_response_free(&resp);
                dav_request_free(&q);
                /* principal-scoped caller */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v1.php/cloud/user");
                q.principal = strdup("carol");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &nouser, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"id\":\"carol\""));
                dav_response_free(&resp);
                dav_request_free(&q);
                /* plural form: self answers, another id 404s */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/cloud/users/carol");
                q.principal = strdup("carol");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &nouser, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"id\":\"carol\""));
                dav_response_free(&resp);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/cloud/users/mallory");
                q.principal = strdup("carol");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &nouser, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
                /* plural via the harness (pinned user alice):
                 * own id 200, other id 404, bare users 404 */
                static const char *const up[] = {"OCS-APIRequest: true",
                                                 "Accept: application/json"};
                CHECK(nc_req("GET", "/ocs/v2.php/cloud/users/alice", NULL, up, 2, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"id\":\"alice\""));
                dav_response_free(&resp);
                CHECK(nc_req("GET", "/ocs/v2.php/cloud/users/bob", NULL, up, 2, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                /* bare plural: no route, dispatch declines (the
                 * adapters map NOSUPP to a plain 404 on the wire) */
                CHECK(nc_req("GET", "/ocs/v2.php/cloud/users", NULL, up, 2, &resp) ==
                      DAV_ERR_NOSUPP);
                dav_response_free(&resp);
                /* v1 plural keeps the v1 meta code */
                CHECK(nc_req("GET", "/ocs/v1.php/cloud/users/alice", NULL, up, 2, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"statuscode\":100"));
                dav_response_free(&resp);
            }
        }
        /* unified search (OCS): providers list + files search.
         * Query params arrive via the internal X-Alldav-Query
         * header the adapters stamp (see NC_QUERY_HEADER);
         * nc_req does not stamp it, so dispatch-level requests
         * below set it directly. */
        {
            static const char *const uj[] = {"OCS-APIRequest: true", "Accept: application/json"};
            static const char *const ux[] = {"OCS-APIRequest: true"};
            /* providers list, JSON: exactly the files provider */
            CHECK(nc_req("GET", "/ocs/v2.php/search/providers", NULL, uj, 2, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"statuscode\":200"));
            CHECK(contains(&resp, "\"id\":\"files\""));
            CHECK(contains(&resp, "\"appId\":\"files\""));
            CHECK(contains(&resp, "\"name\":\"Files\""));
            CHECK(contains(&resp, "\"icon\":\"/apps/files/img/app.svg\""));
            CHECK(contains(&resp, "\"order\":5"));
            CHECK(contains(&resp, "\"isExternalProvider\":false"));
            CHECK(contains(&resp, "\"triggers\":[\"files\"]"));
            CHECK(contains(&resp, "\"filters\":{\"term\":\"string\"}"));
            CHECK(contains(&resp, "\"inAppSearch\":false"));
            CHECK(!contains(&resp, "systemtags"));
            dav_response_free(&resp);
            /* v1 keeps the 100 meta code + legacy fields */
            CHECK(nc_req("GET", "/ocs/v1.php/search/providers", NULL, uj, 2, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"statuscode\":100"));
            CHECK(contains(&resp, "\"totalitems\":\"\""));
            CHECK(contains(&resp, "\"itemsperpage\":\"\""));
            dav_response_free(&resp);
            /* XML list */
            CHECK(nc_req("GET", "/ocs/v2.php/search/providers", NULL, ux, 1, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(hdr(&resp, "Content-Type") != NULL &&
                  strstr(hdr(&resp, "Content-Type"), "application/xml") != NULL);
            CHECK(contains(&resp, "<id>files</id>"));
            CHECK(contains(&resp, "<order>5</order>"));
            CHECK(contains(&resp, "<filters><term>string</term></filters>"));
            dav_response_free(&resp);
            /* no OCS gate header: stock does not gate this
             * endpoint either - anonymous still 401s at the
             * adapter, the handler answers regardless */
            CHECK(nc_req("GET", "/ocs/v2.php/search/providers", NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            dav_response_free(&resp);
            /* POST is not a search verb */
            CHECK(nc_req("POST", "/ocs/v2.php/search/providers", NULL, uj, 2, &resp) == DAV_OK);
            CHECK(resp.status == 405);
            CHECK(hdr(&resp, "Allow") != NULL && strstr(hdr(&resp, "Allow"), "GET") != NULL);
            dav_response_free(&resp);
            /* HEAD answered like GET */
            CHECK(nc_req("HEAD", "/ocs/v2.php/search/providers", NULL, uj, 2, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            dav_response_free(&resp);
            /* trailing junk past the provider segment: no route */
            CHECK(nc_req("GET", "/ocs/v2.php/search/providers/files", NULL, uj, 2, &resp) ==
                  DAV_ERR_NOSUPP);
            dav_response_free(&resp);
            CHECK(nc_req("GET", "/ocs/v2.php/search/providers/files/search/x", NULL, uj, 2,
                         &resp) == DAV_ERR_NOSUPP);
            dav_response_free(&resp);

            /* files search via direct dispatch with the stamped
             * query header. Seed a root-level image and a video
             * (the shared seed has neither); tolerant of re-runs. */
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/rootpic.jpg", "img", NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/clip.mp4", "vid", NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            dav_request_t q;
            /* no term -> 400 "No valid filters provided" (stock) */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            CHECK(contains(&resp, "\"statuscode\":400"));
            CHECK(contains(&resp, "\"data\":\"No valid filters provided\""));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* term=pic: seeded media names hit, path-sorted */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=pic") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"name\":\"Files\""));
            CHECK(contains(&resp, "\"isPaginated\":true"));
            CHECK(contains(&resp, "\"title\":\"pic.jpg\""));
            CHECK(contains(&resp, "\"subline\":\"in media\""));
            CHECK(contains(&resp, "\"path\":\"/media/pic.jpg\""));
            CHECK(contains(&resp, "\"title\":\"pic2.png\""));
            CHECK(contains(&resp, "\"subline\":\"in media/sub\""));
            CHECK(contains(&resp, "\"path\":\"/media/sub/pic2.png\""));
            CHECK(contains(&resp, "\"title\":\"rootpic.jpg\""));
            CHECK(contains(&resp, "\"subline\":\"\""));
            CHECK(contains(&resp, "\"path\":\"/rootpic.jpg\""));
            CHECK(contains(&resp,
                           "\"icon\":\"/index.php/apps/theming/img/core/filetypes/image.svg\""));
            CHECK(contains(&resp, "\"rounded\":false"));
            CHECK(contains(&resp, "/index.php/core/preview?x=32&y=32&fileId="));
            CHECK(contains(&resp, "/index.php/f/"));
            CHECK(contains(&resp, "\"cursor\":5"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* limit=1 pages by cursor (offset+limit) */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=pic&limit=1") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"path\":\"/media/pic.jpg\""));
            CHECK(!contains(&resp, "pic2.png"));
            CHECK(contains(&resp, "\"cursor\":1"));
            dav_response_free(&resp);
            dav_request_free(&q);
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=pic&limit=1&cursor=1") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(contains(&resp, "\"path\":\"/media/sub/pic2.png\""));
            CHECK(!contains(&resp, "pic.jpg\""));
            CHECK(contains(&resp, "\"cursor\":2"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* limit=0 falls back to the default page size */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=pic&limit=0") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(contains(&resp, "\"path\":\"/rootpic.jpg\""));
            CHECK(contains(&resp, "\"cursor\":5"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* no matches: empty entries, cursor still advances */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=zzzqq") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"entries\":[]"));
            CHECK(contains(&resp, "\"cursor\":5"));
            dav_response_free(&resp);
            dav_request_free(&q);
#ifdef ALLDAV_HAVE_SQLITE3
            /* content matches (FTS5): a term only in file
             * content surfaces the file with a snippet subline;
             * a name+content double match dedupes to one entry */
            {
                dav_search_config_t scfg2 = {true, NULL, 16LL << 20, 1LL << 20, 10};
                dav_store_set_search_config(g_store, &scfg2);
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/notes.txt",
                             "the zebrafinch sings at dawn", NULL, 0, &resp) == DAV_OK);
                CHECK(resp.status == 201 || resp.status == 204);
                dav_response_free(&resp);
                /* content-only term */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/search/providers/files/search");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=zebrafinch") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"title\":\"notes.txt\""));
                CHECK(contains(&resp, "\"path\":\"/media/notes.txt\""));
                CHECK(contains(&resp, "\"subline\":\"the zebrafinch sings at dawn\""));
                dav_response_free(&resp);
                dav_request_free(&q);
                /* name AND content match: pic.jpg x3 entries would
                 * duplicate pic files if content also matched;
                 * term=pic content: no seeded text has "pic", but
                 * notes.txt now has zebra only - assert the three
                 * name hits did not grow */
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/picstory.txt",
                             "a pic story about zebrafinch", NULL, 0, &resp) == DAV_OK);
                CHECK(resp.status == 201 || resp.status == 204);
                dav_response_free(&resp);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/search/providers/files/search");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=pic") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(contains(&resp, "\"path\":\"/picstory.txt\""));
                CHECK(contains(&resp, "\"title\":\"picstory.txt\""));
                /* name hits keep the "in <folder>" subline even
                 * though picstory also content-matches now */
                CHECK(!contains(&resp, "\"subline\":\"a pic story"));
                dav_response_free(&resp);
                dav_request_free(&q);
                /* XML form of a content hit carries the excerpt */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/search/providers/files/search");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=zebrafinch") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "<path>/media/notes.txt</path>"));
                CHECK(contains(&resp, "<subline>the zebrafinch sings at dawn</subline>"));
                dav_response_free(&resp);
                dav_request_free(&q);
                /* stale content row: file unlinked behind the
                 * store's back - the hit must drop, not render */
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/ghost.txt",
                             "ghostword content here", NULL, 0, &resp) == DAV_OK);
                CHECK(resp.status == 201 || resp.status == 204);
                dav_response_free(&resp);
                {
                    char gp[DAV_MAX_PATH + 64];
                    snprintf(gp, sizeof(gp), "%s/media/ghost.txt", g_dir);
                    CHECK(unlink(gp) == 0);
                }
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/search/providers/files/search");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=ghostword") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(!contains(&resp, "ghost.txt"));
                dav_response_free(&resp);
                dav_request_free(&q);
                dav_store_set_search_config(g_store, &(dav_search_config_t){0});
            }
#endif
            /* XML form of a files search */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=mp4") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "<isPaginated>1</isPaginated>"));
            CHECK(contains(&resp, "<title>clip.mp4</title>"));
            CHECK(contains(&resp, "<path>/media/clip.mp4</path>"));
            CHECK(contains(&resp, "filetypes/video.svg"));
            CHECK(contains(&resp, "<rounded></rounded>"));
            CHECK(contains(&resp, "<cursor>5</cursor>"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* known stock providers: stock-shaped empty results */
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/comments/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"name\":\"Comments\""));
            CHECK(contains(&resp, "\"isPaginated\":false"));
            CHECK(contains(&resp, "\"entries\":[]"));
            CHECK(contains(&resp, "\"cursor\":null"));
            dav_response_free(&resp);
            dav_request_free(&q);
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/circles/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"name\":\"Teams\""));
            CHECK(contains(&resp, "\"isPaginated\":true"));
            CHECK(contains(&resp, "\"cursor\":5"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* XML empty-result shapes for known providers */
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/comments/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "<name>Comments</name>"));
            CHECK(contains(&resp, "<isPaginated></isPaginated>"));
            CHECK(contains(&resp, "<entries></entries>"));
            CHECK(contains(&resp, "<cursor></cursor>"));
            dav_response_free(&resp);
            dav_request_free(&q);
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/circles/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(contains(&resp, "<name>Teams</name>"));
            CHECK(contains(&resp, "<isPaginated>1</isPaginated>"));
            CHECK(contains(&resp, "<cursor>5</cursor>"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* XML empty-term envelope */
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            CHECK(contains(&resp, "<statuscode>400</statuscode>"));
            CHECK(contains(&resp, "<data>No valid filters provided</data>"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* XML unknown-provider envelope */
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/bogus/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 500);
            CHECK(contains(&resp, "<statuscode>996</statuscode>"));
            CHECK(contains(&resp, "Internal Server Error"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* icon selection by content type + cursor past the end */
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/song.mp3", "snd", NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/media/blob.xyzq", "bin", NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=song") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(contains(&resp, "filetypes/audio.svg"));
            dav_response_free(&resp);
            dav_request_free(&q);
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=note") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(contains(&resp, "\"path\":\"/media/note.txt\""));
            CHECK(contains(&resp, "filetypes/text.svg"));
            dav_response_free(&resp);
            dav_request_free(&q);
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=blob") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(contains(&resp, "filetypes/application.svg"));
            dav_response_free(&resp);
            dav_request_free(&q);
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/files/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "term=pic&cursor=99&limit=5000") ==
                  0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"entries\":[]"));
            CHECK(contains(&resp, "\"cursor\":1099"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* unknown provider: stock 500/996 envelope */
            dav_request_init(&q);
            q.path = strdup("/ocs/v2.php/search/providers/bogus/search");
            q.method = "GET";
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 500);
            CHECK(contains(&resp, "\"statuscode\":996"));
            CHECK(contains(&resp, "Internal Server Error"));
            dav_response_free(&resp);
            dav_request_free(&q);
        }
        /* activity API v2 (OCS): the per-user stream the iOS
         * Details Activity tab reads. Writes through the files
         * area record events; the handler serves them with
         * stock pagination headers. Query params ride the
         * X-Alldav-Query stamp. */
        {
            static const char *const uj[] = {"OCS-APIRequest: true", "Accept: application/json"};
            dav_request_t q;
            /* seed writes: create, overwrite (changed), move */
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-seed.txt", "v1", NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-seed.txt", "v2-longer", NULL,
                         0, &resp) == DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
            {
                static const char *const mv[] = {
                    "Destination: "
                    "http://example.test/remote.php/dav/files/alice/activity-moved.txt"};
                CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/activity-seed.txt", NULL, mv, 1,
                             &resp) == DAV_OK);
                CHECK(resp.status == 201 || resp.status == 204);
                dav_response_free(&resp);
            }
            /* the minted oc:id for the moved node (for the
             * object-filter query below) */
            char fid_buf[64];
            fid_buf[0] = '\0';
            {
                dav_request_t pq;
                dav_request_init(&pq);
                pq.method = "GET";
                pq.path = strdup("/remote.php/dav/files/alice/activity-moved.txt");
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &pq, &g_nc, &resp) == DAV_OK);
                const char *ocf = hdr(&resp, "OC-FileId");
                if (ocf)
                    snprintf(fid_buf, sizeof(fid_buf), "%s", ocf);
                dav_response_free(&resp);
                dav_request_free(&pq);
            }
            CHECK(fid_buf[0] != '\0');
            /* filters listing */
            CHECK(nc_req("GET", "/ocs/v2.php/apps/activity/api/v2/activity/filters", NULL, uj, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"id\":\"all\""));
            CHECK(contains(&resp, "\"id\":\"self\""));
            CHECK(contains(&resp, "\"id\":\"files_favorites\""));
            CHECK(contains(&resp, "\"id\":\"files_sharing\""));
            dav_response_free(&resp);
            /* filters listing in the XML form */
            {
                dav_request_t xq;
                dav_request_init(&xq);
                xq.method = "GET";
                xq.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/filters");
                CHECK(dav_request_set_header(&xq, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&xq, "X-Alldav-Query", "format=xml") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &xq, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "<element><id>files_sharing</id>"));
                CHECK(contains(&resp, "<name>File shares</name>"));
                dav_response_free(&resp);
                dav_request_free(&xq);
            }
            /* unknown filter -> 404 */
            CHECK(nc_req("GET", "/ocs/v2.php/apps/activity/api/v2/activity/bogus", NULL, uj, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            /* no OCS gate header -> 412 */
            CHECK(nc_req("GET", "/ocs/v2.php/apps/activity/api/v2/activity/all", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 412);
            dav_response_free(&resp);
            /* POST is not an activity verb */
            CHECK(nc_req("POST", "/ocs/v2.php/apps/activity/api/v2/activity/all", NULL, uj, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 405);
            dav_response_free(&resp);
            /* all feed: descending, newest first, with headers */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"statuscode\":200"));
            CHECK(hdr(&resp, "X-Activity-Last-Given") != NULL);
            CHECK(hdr(&resp, "ETag") != NULL);
            /* newest first: the move leads, creation trails */
            {
                const char *pm = resp.body.data ? strstr(resp.body.data, "activity-moved") : NULL;
                const char *pc = resp.body.data ? strstr(resp.body.data, "activity-seed") : NULL;
                CHECK(pm != NULL && pc != NULL && pm < pc);
            }
            CHECK(contains(&resp, "\"type\":\"file_moved\""));
            CHECK(contains(&resp, "\"type\":\"file_changed\""));
            CHECK(contains(&resp, "\"type\":\"file_created\""));
            CHECK(contains(&resp, "\"app\":\"files\""));
            CHECK(contains(&resp, "\"user\":\"alice\""));
            CHECK(contains(&resp, "\"object_type\":\"files\""));
            /* rich subject in the stock shape: full sentence with
             * {file1} inline, parameter keyed file1 (a bare
             * "{file1}" template renders literally in iOS) */
            CHECK(contains(&resp, "\"subject_rich\":[\"You moved {file1}\",{\"file1\":{"));
            CHECK(contains(&resp, "\"subject_rich\":[\"You created {file1}\""));
            CHECK(!contains(&resp, "\"subject_rich\":[\"{file1}\""));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* since pagination: page of 1, then continue with the
             * last-given id; the second page has no Link header */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "limit=1&since=0") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            const char *lg1 = hdr(&resp, "X-Activity-Last-Given");
            CHECK(lg1 != NULL);
            char since_q[64];
            snprintf(since_q, sizeof(since_q), "since=%s", lg1 ? lg1 : "0");
            CHECK(hdr(&resp, "Link") != NULL);
            dav_response_free(&resp);
            dav_request_free(&q);
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", since_q) == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(!contains(&resp, "activity-moved"));
            /* the follow-up page continues down the stream */
            CHECK(contains(&resp, "activity-seed"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* object filter (the Details tab query shape) */
            {
                char oq[160];
                snprintf(oq, sizeof(oq), "object_type=files&object_id=%s&previews=true&format=json",
                         fid_buf);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/filter");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", oq) == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "activity-moved"));
                CHECK(contains(&resp, "\"previews\":["));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* self filter: everything is the caller's own */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/self");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"user\":\"alice\""));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* by filter: nobody else acted, empty -> 304 */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/by");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 304);
            dav_response_free(&resp);
            dav_request_free(&q);
            /* ascending order */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "sort=asc&limit=3") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            {
                /* ascending starts at the oldest event in the
                 * stream (earlier suite sections seeded plenty):
                 * the page leads with a creation and the last-given
                 * id trails the first in display order */
                const char *pcreated =
                    resp.body.data ? strstr(resp.body.data, "\"type\":\"file_created\"") : NULL;
                const char *plast =
                    resp.body.data ? strstr(resp.body.data, "\"activity_id\":") : NULL;
                CHECK(pcreated != NULL && plast != NULL && pcreated > plast);
                const char *lg = hdr(&resp, "X-Activity-Last-Given");
                CHECK(lg != NULL);
            }
            dav_response_free(&resp);
            dav_request_free(&q);
            /* XML form */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "format=xml&limit=2") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(hdr(&resp, "Content-Type") != NULL &&
                  strstr(hdr(&resp, "Content-Type"), "application/xml") != NULL);
            CHECK(contains(&resp, "<activity_id>"));
            CHECK(contains(&resp, "<object_name>/activity-moved.txt</object_name>"));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* unauthenticated: no pin user, no principal -> 401 */
            {
                dav_nextcloud_options_t nouser = g_nc;
                nouser.user = NULL;
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &nouser, &resp) == DAV_OK);
                CHECK(resp.status == 401);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* search criteria: term (case-insensitive substring
             * on the file path), date range, actor; invalid
             * criteria answer the stock 400 messages */
            {
                const struct {
                    const char *query;
                    int status;
                    const char *needle; /* must appear, NULL = none */
                    const char *absent; /* must not appear, NULL = none */
                } cases[] = {
                    /* a one-character term is rejected */
                    {"search=a", 400, "at least 2 characters", NULL},
                    {"search=ACTIVITY-MOVED", 200, "activity-moved", NULL},
                    {"search=activity-moved", 200, "activity-moved", "activity-seed"},
                    {"search=zz-no-such-file", 304, NULL, NULL},
                    /* actor narrows to the exact author */
                    {"actor=alice", 200, "activity-moved", NULL},
                    {"actor=bob", 304, NULL, NULL},
                    /* actor over the user column length */
                    {"actor=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 400,
                     "at most 64 characters", NULL},
                    /* inverted range and term over the cap */
                    {"from=2000000000&to=1000000000", 400, "must not be after its end", NULL},
                };
                for (size_t ci = 0; ci < sizeof(cases) / sizeof(cases[0]); ci++) {
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                    CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                    CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", cases[ci].query) == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                    CHECK(resp.status == cases[ci].status);
                    if (cases[ci].needle)
                        CHECK(contains(&resp, cases[ci].needle));
                    if (cases[ci].absent)
                        CHECK(!contains(&resp, cases[ci].absent));
                    dav_response_free(&resp);
                    dav_request_free(&q);
                }
                /* a 256-character term is rejected */
                char longq[280];
                memcpy(longq, "search=", 7);
                memset(longq + 7, 'a', 256);
                longq[263] = '\0';
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", longq) == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 400);
                CHECK(contains(&resp, "at most 255 characters"));
                dav_response_free(&resp);
                dav_request_free(&q);
                /* date range around "now": an inclusive window
                 * holding today matches; a past window does not.
                 * Timestamps over the 32-bit cap clamp instead of
                 * erroring (from=9999999999 alone matches
                 * nothing, no 400). */
                {
                    long now = (long)time(NULL);
                    char dq[96];
                    snprintf(dq, sizeof(dq), "from=%ld&to=%ld", now - 3600, now + 3600);
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                    CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                    CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", dq) == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                    CHECK(resp.status == 200);
                    CHECK(contains(&resp, "activity-moved"));
                    dav_response_free(&resp);
                    dav_request_free(&q);
                    snprintf(dq, sizeof(dq), "from=1000000000&to=1000000100");
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                    CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                    CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", dq) == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                    CHECK(resp.status == 304);
                    dav_response_free(&resp);
                    dav_request_free(&q);
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                    CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                    CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", "from=9999999999") == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                    CHECK(resp.status == 304);
                    dav_response_free(&resp);
                    dav_request_free(&q);
                }
                /* criteria compose with the filter: self+actor=bob
                 * is empty; by+actor=alice is empty */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/self");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "actor=bob") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 304);
                dav_response_free(&resp);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/by");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "actor=alice") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 304);
                dav_response_free(&resp);
                dav_request_free(&q);
                /* Link pagination carries the criteria over */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "search=activity&actor=alice&limit=1") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                {
                    const char *lnk = hdr(&resp, "Link");
                    CHECK(lnk != NULL);
                    CHECK(strstr(lnk, "search=activity") != NULL);
                    CHECK(strstr(lnk, "actor=alice") != NULL);
                    CHECK(strstr(lnk, "previews=true") == NULL);
                }
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* previews=true emits real elements: existing text
             * file -> real mime, icon form, empty source, files
             * view link; the moved-away path guesses its mime.
             * An unpaired object_id=0 drops the object
             * restriction (stock pair rule), so this reads the
             * whole stream with previews on. */
            {
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/filter");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(
                          &q, "X-Alldav-Query",
                          "object_type=files&object_id=0&previews=true&limit=200") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"mimeType\":\"text/plain\""));
                CHECK(contains(&resp, "\"isMimeTypeIcon\":true"));
                CHECK(contains(&resp, "/index.php/f/"));
                CHECK(!contains(&resp, "\"previews\":[{\"link\":\"\",\"source\":\"\","
                                       "\"mimeType\":\"application/octet-stream\""));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* previews on an image node: real preview route with
             * the stock 250x250 parameters, the node ETag as the
             * cache key, and the mime type; a directory row
             * previews as the "dir" icon form */
            {
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-pic.jpg", "notajpeg",
                             NULL, 0, &resp) == DAV_OK);
                dav_response_free(&resp);
                CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/activity-dir", NULL, NULL, 0,
                             &resp) == DAV_OK);
                dav_response_free(&resp);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "search=activity-pic.jpg&previews=true") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(
                    contains(&resp, "/index.php/core/preview?forceIcon=0&a=0&x=250&y=250&fileId="));
                CHECK(contains(&resp, "&mimeFallback=1"));
                CHECK(contains(&resp, "\"mimeType\":\"image/jpeg\""));
                CHECK(contains(&resp, "\"isMimeTypeIcon\":false"));
                CHECK(contains(&resp, "\"filename\":\"activity-pic.jpg\""));
                dav_response_free(&resp);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "search=activity-dir&previews=true") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"mimeType\":\"dir\""));
                CHECK(contains(&resp, "\"isMimeTypeIcon\":true"));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* an unknown since id in the caller's stream restarts
             * the feed from the newest row (descending) or the
             * oldest row (ascending) */
            {
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "since=999999&limit=1") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                /* descending restart reads from the newest row
                 * (the First-Known header is the ascending
                 * restart's signal) */
                CHECK(contains(&resp, "\"activity_id\":"));
                CHECK(hdr(&resp, "X-Activity-First-Known") == NULL);
                dav_response_free(&resp);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "since=999999&sort=asc&limit=1") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"type\":\"file_created\""));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* rows recorded before the verb field existed derive
             * the rich verb from the type (appended directly to
             * the store file in the old shape) */
            {
                char apath[1024];
                snprintf(apath, sizeof(apath), "%s/.alldav.d/activity/alice.ndjson", g_dir);
                FILE *af = fopen(apath, "a");
                CHECK(af != NULL);
                fputs("{\"app\":\"files\",\"type\":\"file_changed\",\"user\":\"alice\","
                      "\"timestamp\":1700000000,\"object_type\":\"files\",\"object_id\":\"0\","
                      "\"object_name\":\"/legacy-changed.txt\",\"subject\":\"You changed "
                      "/legacy-changed.txt\",\"message\":\"\"}\n",
                      af);
                fputs("{\"app\":\"files\",\"type\":\"file_moved\",\"user\":\"alice\","
                      "\"timestamp\":1700000001,\"object_type\":\"files\",\"object_id\":\"0\","
                      "\"object_name\":\"/legacy-moved.txt\",\"subject\":\"You moved "
                      "/legacy-moved.txt\",\"message\":\"\"}\n",
                      af);
                fputs("{\"app\":\"files\",\"type\":\"file_deleted\",\"user\":\"alice\","
                      "\"timestamp\":1700000002,\"object_type\":\"files\",\"object_id\":\"0\","
                      "\"object_name\":\"/legacy-deleted.txt\",\"subject\":\"You deleted "
                      "/legacy-deleted.txt\",\"message\":\"\"}\n",
                      af);
                fputs("{\"app\":\"files\",\"type\":\"file_restored\",\"user\":\"alice\","
                      "\"timestamp\":1700000003,\"object_type\":\"files\",\"object_id\":\"0\","
                      "\"object_name\":\"/legacy-restored.txt\",\"subject\":\"You restored "
                      "/legacy-restored.txt\",\"message\":\"\"}\n",
                      af);
                fputs("{\"app\":\"files\",\"type\":\"file_created\",\"user\":\"alice\","
                      "\"timestamp\":1700000004,\"object_type\":\"files\",\"object_id\":\"0\","
                      "\"object_name\":\"/legacy-created.txt\",\"subject\":\"You created "
                      "/legacy-created.txt\",\"message\":\"\"}\n",
                      af);
                CHECK(fclose(af) == 0);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "search=legacy&limit=200") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"subject_rich\":[\"You changed {file1}\""));
                CHECK(contains(&resp, "\"subject_rich\":[\"You moved {file1}\""));
                CHECK(contains(&resp, "\"subject_rich\":[\"You deleted {file1}\""));
                CHECK(contains(&resp, "\"subject_rich\":[\"You restored {file1}\""));
                CHECK(contains(&resp, "\"subject_rich\":[\"You created {file1}\""));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* recorder rework: torn tail truncation, sidecar
             * repair, and retention pruning. The stream above
             * was extended by direct appends (no sidecar yet);
             * the next recorded event must repair it, then a
             * torn partial line must be truncated on the
             * following append so ids stay dense. */
            {
                char apath[1024], mpath[1024];
                snprintf(apath, sizeof(apath), "%s/.alldav.d/activity/alice.ndjson", g_dir);
                snprintf(mpath, sizeof(mpath), "%s/.alldav.d/activity/alice.meta", g_dir);
                /* one recorded write repairs the sidecar-less
                 * stream (forward-scan repair path) */
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-repair.txt", "r1", NULL,
                             0, &resp) == DAV_OK);
                dav_response_free(&resp);
                {
                    FILE *mf = fopen(mpath, "r");
                    CHECK(mf != NULL);
                    char mbuf[64];
                    size_t mn = fread(mbuf, 1, sizeof(mbuf) - 1, mf);
                    fclose(mf);
                    mbuf[mn] = '\0';
                    long mc = strtol(mbuf, NULL, 10);
                    CHECK(mc > 20); /* seeded suite rows + legacy rows + repair row */
                }
                /* a CRLF-terminated row appended directly: the
                 * loader, tail walk, and forward scan all trim
                 * the trailing CR */
                {
                    FILE *af = fopen(apath, "a");
                    CHECK(af != NULL);
                    fputs("{\"app\":\"files\",\"type\":\"file_created\",\"user\":\"alice\","
                          "\"timestamp\":1700000998,\"object_type\":\"files\","
                          "\"object_id\":\"991099\",\"object_name\":\"/crlf-row.txt\","
                          "\"subject\":\"You created /crlf-row.txt\","
                          "\"message\":\"\",\"verb\":\"created\"}\r\n",
                          af);
                    CHECK(fclose(af) == 0);
                }
                /* torn tail: a partial line with no newline is
                 * truncated by the next append; the row after it
                 * keeps a dense id space */
                {
                    FILE *af = fopen(apath, "a");
                    CHECK(af != NULL);
                    fputs("{\"app\":\"files\",\"type\":\"file_created\",\"user\":\"alice\","
                          "\"timestamp\":1700000999,\"object_type\":\"files\",\"object_id\":\"0\","
                          "\"object_name\":\"/torn-partial.txt\",\"subject\":\"You created /torn-",
                          af);
                    CHECK(fclose(af) == 0);
                }
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-after-torn.txt", "r2",
                             NULL, 0, &resp) == DAV_OK);
                dav_response_free(&resp);
                /* the torn bytes are gone and both rows read back */
                {
                    FILE *af = fopen(apath, "r");
                    CHECK(af != NULL);
                    char *content = NULL;
                    size_t cap2 = 0, len2 = 0;
                    char chunk2[8192];
                    size_t rr;
                    while ((rr = fread(chunk2, 1, sizeof(chunk2), af)) > 0) {
                        if (len2 + rr > cap2) {
                            cap2 = (len2 + rr) * 2 + 8192;
                            content = realloc(content, cap2);
                            CHECK(content != NULL);
                        }
                        memcpy(content + len2, chunk2, rr);
                        len2 += rr;
                    }
                    fclose(af);
                    CHECK(content != NULL);
                    if (len2 + 1 > cap2) {
                        content = realloc(content, len2 + 1);
                        CHECK(content != NULL);
                    }
                    content[len2] = '\0';
                    CHECK(strstr(content, "torn-partial") == NULL);
                    CHECK(strstr(content, "/crlf-row.txt") != NULL);
                    CHECK(strstr(content, "/activity-repair.txt") != NULL);
                    CHECK(strstr(content, "/activity-after-torn.txt") != NULL);
                    /* every line parses: count lines, no partial tail */
                    long lcount = 0;
                    for (size_t ci = 0; ci < len2; ci++)
                        if (content[ci] == '\n')
                            lcount++;
                    CHECK(len2 == 0 || content[len2 - 1] == '\n');
                    free(content);
                    (void)lcount;
                }
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "search=activity-after-torn&limit=5") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "activity-after-torn"));
                CHECK(!contains(&resp, "torn-partial"));
                dav_response_free(&resp);
                dav_request_free(&q);
                /* unterminated final valid line: strip the
                 * trailing newline from the last row and anchor
                 * the sidecar at the prefix before it; the next
                 * append must pad a newline, keep the row, and
                 * recount it (bounded recount arm) */
                {
                    struct stat ast;
                    CHECK(stat(apath, &ast) == 0 && ast.st_size > 2);
                    CHECK(truncate(apath, ast.st_size - 1) == 0);
                    /* sidecar anchored at size-1-<this line>... we
                     * instead point it at the size without the
                     * final newline by shrinking bytes by the
                     * last line length: simpler to drop the
                     * sidecar count to the previous value minus
                     * one row via a fresh repair-free anchor:
                     * read current meta, decrement bytes to the
                     * start of the last line */
                    FILE *mf = fopen(mpath, "r");
                    CHECK(mf != NULL);
                    char mbuf[128];
                    size_t mn = fread(mbuf, 1, sizeof(mbuf) - 1, mf);
                    fclose(mf);
                    mbuf[mn] = '\0';
                    long mc2 = strtol(mbuf, NULL, 10);
                    long mb2 = strtol(strchr(mbuf, '\n') + 1, NULL, 10);
                    /* find the last line start in the file */
                    long last_start = 0;
                    {
                        FILE *af = fopen(apath, "r");
                        CHECK(af != NULL);
                        int ch2, prev = '\n';
                        long pos2 = 0;
                        while ((ch2 = fgetc(af)) != EOF) {
                            if (prev == '\n')
                                last_start = pos2;
                            prev = ch2;
                            pos2++;
                        }
                        fclose(af);
                    }
                    CHECK(last_start > 0 && last_start < mb2);
                    mf = fopen(mpath, "w");
                    CHECK(mf != NULL);
                    fprintf(mf, "%ld\n%ld\n", mc2 - 1, last_start);
                    CHECK(fclose(mf) == 0);
                }
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-padded.txt", "r2b", NULL,
                             0, &resp) == DAV_OK);
                dav_response_free(&resp);
                {
                    FILE *af = fopen(apath, "r");
                    CHECK(af != NULL);
                    char *content = NULL;
                    size_t cap2 = 0, len2 = 0;
                    char chunk2[8192];
                    size_t rr;
                    while ((rr = fread(chunk2, 1, sizeof(chunk2), af)) > 0) {
                        if (len2 + rr > cap2) {
                            cap2 = (len2 + rr) * 2 + 8192;
                            content = realloc(content, cap2);
                            CHECK(content != NULL);
                        }
                        memcpy(content + len2, chunk2, rr);
                        len2 += rr;
                    }
                    fclose(af);
                    CHECK(content != NULL);
                    if (len2 + 1 > cap2) {
                        content = realloc(content, len2 + 1);
                        CHECK(content != NULL);
                    }
                    content[len2] = '\0';
                    /* the previously unterminated row is intact
                     * and newline-terminated now */
                    CHECK(strstr(content, "/activity-after-torn.txt") != NULL);
                    CHECK(strstr(content, "/activity-padded.txt") != NULL);
                    CHECK(len2 == 0 || content[len2 - 1] == '\n');
                    free(content);
                }
                /* sidecar-less unterminated tail: delete the
                 * sidecar and strip the final newline; the next
                 * append takes the forward-scan repair (the
                 * unterminated-final-line arm) */
                {
                    struct stat ast;
                    CHECK(stat(apath, &ast) == 0 && ast.st_size > 2);
                    CHECK(truncate(apath, ast.st_size - 1) == 0);
                    CHECK(unlink(mpath) == 0);
                }
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-forward.txt", "r2c", NULL,
                             0, &resp) == DAV_OK);
                dav_response_free(&resp);
                /* corrupt sidecar: the next append repairs from
                 * the tail walk / forward scan and rewrites it */
                {
                    FILE *mf = fopen(mpath, "w");
                    CHECK(mf != NULL);
                    fputs("garbage\nnot-a-number\n", mf);
                    CHECK(fclose(mf) == 0);
                }
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-meta-repair.txt", "r3",
                             NULL, 0, &resp) == DAV_OK);
                dav_response_free(&resp);
                {
                    FILE *mf = fopen(mpath, "r");
                    CHECK(mf != NULL);
                    char mbuf[64];
                    size_t mn = fread(mbuf, 1, sizeof(mbuf) - 1, mf);
                    fclose(mf);
                    mbuf[mn] = '\0';
                    long mc = strtol(mbuf, NULL, 10);
                    char *e1 = NULL;
                    long mb2 = (long)strtol(mbuf, &e1, 10);
                    (void)mb2;
                    CHECK(mc > 20);
                    struct stat mst;
                    CHECK(stat(apath, &mst) == 0);
                    /* second sidecar line (bytes) agrees roughly:
                     * parse it and require exact equality */
                    char bext[64];
                    snprintf(bext, sizeof(bext), "%s", e1 ? e1 : "");
                    long mb = strtol(bext, NULL, 10);
                    CHECK(mb == (long)mst.st_size);
                }
                /* lost sidecar: delete it; the next append
                 * rebuilds it via the repair path */
                CHECK(unlink(mpath) == 0);
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-meta-lost.txt", "r4",
                             NULL, 0, &resp) == DAV_OK);
                dav_response_free(&resp);
                {
                    FILE *mf = fopen(mpath, "r");
                    CHECK(mf != NULL);
                    fclose(mf);
                }
                /* malformed unknown-key row: the loader's
                 * skip-value arm rejects the line (valid prefix
                 * ends before it); the next append's repair
                 * truncates it */
                {
                    FILE *af = fopen(apath, "a");
                    CHECK(af != NULL);
                    fputs("{\"app\":\"files\",\"zzz\":}\n", af);
                    CHECK(fclose(af) == 0);
                }
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-skipval.txt", "r5b", NULL,
                             0, &resp) == DAV_OK);
                dav_response_free(&resp);
                {
                    FILE *af = fopen(apath, "r");
                    CHECK(af != NULL);
                    char *content = NULL;
                    size_t cap2 = 0, len2 = 0;
                    char chunk2[8192];
                    size_t rr;
                    while ((rr = fread(chunk2, 1, sizeof(chunk2), af)) > 0) {
                        if (len2 + rr > cap2) {
                            cap2 = (len2 + rr) * 2 + 8192;
                            content = realloc(content, cap2);
                            CHECK(content != NULL);
                        }
                        memcpy(content + len2, chunk2, rr);
                        len2 += rr;
                    }
                    fclose(af);
                    CHECK(content != NULL);
                    if (len2 + 1 > cap2) {
                        content = realloc(content, len2 + 1);
                        CHECK(content != NULL);
                    }
                    content[len2] = '\0';
                    CHECK(strstr(content, "\"zzz\"") == NULL);
                    CHECK(strstr(content, "/activity-skipval.txt") != NULL);
                    free(content);
                }
                /* torn tail beyond a fresh sidecar anchor: the
                 * sidecar bytes land exactly on the last valid
                 * line boundary, so the tail walk's keep equals
                 * the sidecar length (no recount needed) */
                {
                    FILE *af = fopen(apath, "a");
                    CHECK(af != NULL);
                    fputs("{\"app\":\"files\",\"type\":\"file_crea", af);
                    CHECK(fclose(af) == 0);
                }
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-anchor.txt", "r6", NULL,
                             0, &resp) == DAV_OK);
                dav_response_free(&resp);
                {
                    FILE *af = fopen(apath, "r");
                    CHECK(af != NULL);
                    char *content = NULL;
                    size_t cap2 = 0, len2 = 0;
                    char chunk2[8192];
                    size_t rr;
                    while ((rr = fread(chunk2, 1, sizeof(chunk2), af)) > 0) {
                        if (len2 + rr > cap2) {
                            cap2 = (len2 + rr) * 2 + 8192;
                            content = realloc(content, cap2);
                            CHECK(content != NULL);
                        }
                        memcpy(content + len2, chunk2, rr);
                        len2 += rr;
                    }
                    fclose(af);
                    CHECK(content != NULL);
                    if (len2 + 1 > cap2) {
                        content = realloc(content, len2 + 1);
                        CHECK(content != NULL);
                    }
                    content[len2] = '\0';
                    CHECK(strstr(content, "\"type\":\"file_crea\"") == NULL);
                    CHECK(strstr(content, "/activity-anchor.txt") != NULL);
                    CHECK(len2 == 0 || content[len2 - 1] == '\n');
                    free(content);
                }
            }
            /* previews for rows whose object no longer exists
             * guess the mime type from the path extension (the
             * stock path fallback) */
            {
                static const struct {
                    const char *path;
                    const char *mime;
                } guesses[] = {{"/gone.txt", "text/plain"},
                               {"/gone.html", "text/html"},
                               {"/gone.htm", "text/html"},
                               {"/gone.xml", "application/xml"},
                               {"/gone.json", "application/json"},
                               {"/gone.ics", "text/calendar"},
                               {"/gone.vcf", "text/vcard"},
                               {"/gone.png", "image/png"},
                               {"/gone.gif", "image/gif"},
                               {"/gone.pdf", "application/pdf"},
                               {"/gone.zip", "application/zip"},
                               {"/gone.md", "text/markdown"},
                               {"/gone.css", "text/css"},
                               {"/gone.js", "application/javascript"},
                               {"/gone.webp", "image/webp"},
                               {"/gone.bmp", "image/bmp"},
                               {"/gone.tif", "image/tiff"},
                               {"/gone.tiff", "image/tiff"},
                               {"/gone.heic", "image/heic"},
                               {"/gone.heif", "image/heif"},
                               {"/gone.svg", "image/svg+xml"},
                               {"/gone.mp4", "video/mp4"},
                               {"/gone.m4v", "video/mp4"},
                               {"/gone.mov", "video/quicktime"},
                               {"/gone.webm", "video/webm"},
                               {"/gone.mkv", "video/x-matroska"},
                               {"/gone.mp3", "audio/mpeg"},
                               {"/gone.wav", "audio/x-wav"},
                               {"/gone.ogg", "audio/ogg"},
                               {"/gone.unknown", "application/octet-stream"},
                               {"/gone-noext", "application/octet-stream"}};
                char apath[1024];
                snprintf(apath, sizeof(apath), "%s/.alldav.d/activity/alice.ndjson", g_dir);
                FILE *af = fopen(apath, "a");
                CHECK(af != NULL);
                for (size_t gi = 0; gi < sizeof(guesses) / sizeof(guesses[0]); gi++) {
                    char line[512];
                    snprintf(line, sizeof(line),
                             "{\"app\":\"files\",\"type\":\"file_created\",\"user\":\"alice\","
                             "\"timestamp\":1700000100,\"object_type\":\"files\","
                             "\"object_id\":\"991100\",\"object_name\":\"%s\","
                             "\"subject\":\"x\",\"message\":\"\",\"verb\":\"created\"}\n",
                             guesses[gi].path);
                    fputs(line, af);
                }
                CHECK(fclose(af) == 0);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "search=gone&previews=true&limit=200") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                for (size_t gi = 0; gi < sizeof(guesses) / sizeof(guesses[0]); gi++) {
                    char needle[128];
                    /* the element carries the guessed mime and
                     * the icon form with an empty source */
                    snprintf(needle, sizeof(needle), "\"mimeType\":\"%s\"", guesses[gi].mime);
                    CHECK(contains(&resp, needle));
                }
                CHECK(contains(&resp, "\"isMimeTypeIcon\":true"));
                CHECK(contains(&resp, "\"source\":\"\""));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* Link carry-over: the object pair, the previews
             * flag, and percent-escaped criteria values ride the
             * next-page link; padded criteria trim before use */
            {
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/filter");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                {
                    char oq2[256];
                    snprintf(oq2, sizeof(oq2),
                             "object_type=files&object_id=%s&previews=true&limit=1", fid_buf);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", oq2) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                {
                    const char *lnk = hdr(&resp, "Link");
                    CHECK(lnk != NULL);
                    CHECK(strstr(lnk, "object_type=files") != NULL);
                    CHECK(strstr(lnk, "previews=true") != NULL);
                }
                dav_response_free(&resp);
                dav_request_free(&q);
                /* a term needing percent escapes in the Link
                 * (the leading slash of every path), with padded
                 * criteria trimming first; limit=1 forces a next
                 * page so the Link is built */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "search=+%2Factivity+&actor=+alice+&limit=1") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                {
                    const char *lnk = hdr(&resp, "Link");
                    CHECK(lnk != NULL);
                    CHECK(strstr(lnk, "search=%2Factivity") != NULL);
                    CHECK(strstr(lnk, "actor=alice") != NULL);
                }
                dav_response_free(&resp);
                dav_request_free(&q);
                /* limit above the cap clamps to 200 */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "limit=9999") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* files filter narrows to files-app change types;
             * files_favorites with no favorites set adds no
             * narrowing beyond the type set (stock parity) */
            {
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/files");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                /* stock's files filter keeps the change type
                 * set (created/changed/deleted/restored): the
                 * created+changed rows for the seed path survive,
                 * the file_moved row does not */
                CHECK(contains(&resp, "\"type\":\"file_created\""));
                CHECK(contains(&resp, "\"type\":\"file_changed\""));
                CHECK(!contains(&resp, "\"type\":\"file_moved\""));
                CHECK(!contains(&resp, "\"app\":\"comments\""));
                dav_response_free(&resp);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/files_favorites");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "\"type\":\"file_created\""));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* retention: a stream over the cap is rewritten
             * keeping the newest half on the next append; ids
             * rebase (line numbers) and clients restart via
             * unknown-since. Seeds a synthetic over-cap file
             * directly, then records one event. */
            {
                char apath[1024], mpath[1024];
                snprintf(apath, sizeof(apath), "%s/.alldav.d/activity/alice.ndjson", g_dir);
                snprintf(mpath, sizeof(mpath), "%s/.alldav.d/activity/alice.meta", g_dir);
                /* count current rows, then pad past the cap with
                 * filler rows (kept newest-half check below uses
                 * a distinctive tail marker) */
                long before = 0;
                {
                    FILE *af = fopen(apath, "r");
                    CHECK(af != NULL);
                    int ch;
                    while ((ch = fgetc(af)) != EOF)
                        if (ch == '\n')
                            before++;
                    fclose(af);
                }
                {
                    FILE *af = fopen(apath, "a");
                    CHECK(af != NULL);
                    /* cap is 100000; pad to cap + 5000 */
                    long want = 100000 + 5000 - before;
                    if (want < 0)
                        want = 0;
                    char row[512];
                    for (long i = 0; i < want; i++) {
                        int rn = snprintf(row, sizeof(row),
                                          "{\"app\":\"files\",\"type\":\"file_created\","
                                          "\"user\":\"alice\",\"timestamp\":1700001000,"
                                          "\"object_type\":\"files\",\"object_id\":\"991100\","
                                          "\"object_name\":\"/filler-%ld.txt\","
                                          "\"subject\":\"You created /filler-%ld.txt\","
                                          "\"message\":\"\",\"verb\":\"created\"}\n",
                                          i, i);
                        CHECK(rn > 0 && (size_t)rn < sizeof(row));
                        CHECK(fwrite(row, 1, (size_t)rn, af) == (size_t)rn);
                    }
                    /* distinctive newest marker just before the
                     * triggering append */
                    fputs("{\"app\":\"files\",\"type\":\"file_created\",\"user\":\"alice\","
                          "\"timestamp\":1700001001,\"object_type\":\"files\","
                          "\"object_id\":\"991101\",\"object_name\":\"/prune-marker.txt\","
                          "\"subject\":\"You created /prune-marker.txt\","
                          "\"message\":\"\",\"verb\":\"created\"}\n",
                          af);
                    CHECK(fclose(af) == 0);
                    /* sidecar torn (crash mid-rewrite): writer
                     * repairs via the forward scan, prunes to
                     * the newest half, then appends */
                    FILE *mf = fopen(mpath, "w");
                    CHECK(mf != NULL);
                    fputs("garbage", mf);
                    CHECK(fclose(mf) == 0);
                }
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/activity-pruned.txt", "r5", NULL,
                             0, &resp) == DAV_OK);
                dav_response_free(&resp);
                {
                    FILE *af = fopen(apath, "r");
                    CHECK(af != NULL);
                    long lcount = 0;
                    int ch;
                    char tailbuf[4096];
                    size_t tlen = 0;
                    while ((ch = fgetc(af)) != EOF) {
                        if (ch == '\n')
                            lcount++;
                        if (tlen + 1 < sizeof(tailbuf))
                            tailbuf[tlen++] = (char)ch;
                        if (tlen + 1 >= sizeof(tailbuf)) {
                            memmove(tailbuf, tailbuf + 2048, tlen - 2048);
                            tlen -= 2048;
                        }
                    }
                    fclose(af);
                    tailbuf[tlen] = '\0';
                    /* pruned to ~half the cap (50000) + marker +
                     * the new event: well under the cap, and the
                     * newest rows survive */
                    CHECK(lcount > 40000 && lcount <= 60000);
                    CHECK(strstr(tailbuf, "prune-marker") != NULL);
                    CHECK(strstr(tailbuf, "activity-pruned") != NULL);
                    /* sidecar agrees with the new file */
                    struct stat ast;
                    CHECK(stat(apath, &ast) == 0);
                    FILE *mf = fopen(mpath, "r");
                    CHECK(mf != NULL);
                    char mbuf[128];
                    size_t mn = fread(mbuf, 1, sizeof(mbuf) - 1, mf);
                    fclose(mf);
                    mbuf[mn] = '\0';
                    long mc = strtol(mbuf, NULL, 10);
                    CHECK(mc == lcount);
                }
                /* the feed still answers (unknown-since restart
                 * semantics cover the rebase) */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "search=activity-pruned&limit=5") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "activity-pruned"));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* activity kill switch: with activity_disabled set,
             * writes record nothing (stream file untouched),
             * the routes do not match (404), query stamping
             * drops, and both capability forms omit the block.
             * Existing stream content is left in place. */
            {
                dav_nextcloud_options_t noact = g_nc;
                noact.activity_disabled = true;
                char apath[1024], mpath[1024];
                snprintf(apath, sizeof(apath), "%s/.alldav.d/activity/alice.ndjson", g_dir);
                snprintf(mpath, sizeof(mpath), "%s/.alldav.d/activity/alice.meta", g_dir);
                struct stat before_st, after_st;
                CHECK(stat(apath, &before_st) == 0);
                long before_bytes = (long)before_st.st_size;
                /* writes still succeed, but record nothing */
                dav_request_init(&q);
                q.method = "PUT";
                q.path = strdup("/remote.php/dav/files/alice/activity-disabled.txt");
                q.body = "x";
                q.body_len = 1;
                q.has_body = true;
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &noact, &resp) == DAV_OK);
                CHECK(resp.status == 201);
                dav_response_free(&resp);
                dav_request_free(&q);
                CHECK(stat(apath, &after_st) == 0);
                CHECK((long)after_st.st_size == before_bytes);
                /* routes do not match: dispatch declines (NOSUPP);
                 * wants_query drops */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &noact, &resp) == DAV_ERR_NOSUPP);
                dav_response_free(&resp);
                dav_request_free(&q);
                CHECK(!dav_nextcloud_wants_query("/ocs/v2.php/apps/activity/api/v2/activity/all",
                                                 &noact));
                CHECK(!dav_nextcloud_wants_query(
                    "/ocs/v2.php/apps/activity/api/v2/activity/filters", &noact));
                CHECK(dav_nextcloud_wants_query("/ocs/v2.php/apps/activity/api/v2/activity/all",
                                                &g_nc));
                /* capability blocks omit activity (JSON + XML) */
                {
                    static const char *const caph[] = {"OCS-APIRequest: true",
                                                       "Accept: application/json"};
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/ocs/v2.php/cloud/capabilities");
                    CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                    CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &noact, &resp) == DAV_OK);
                    CHECK(resp.status == 200);
                    CHECK(!contains(&resp, "\"activity\":{\"apiv2\""));
                    CHECK(contains(&resp, "\"comments\":true"));
                    dav_response_free(&resp);
                    dav_request_free(&q);
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/ocs/v1.php/cloud/capabilities");
                    CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &noact, &resp) == DAV_OK);
                    CHECK(resp.status == 200);
                    CHECK(!contains(&resp, "<activity><apiv2>"));
                    CHECK(contains(&resp, "<comments>true</comments>"));
                    dav_response_free(&resp);
                    dav_request_free(&q);
                    (void)caph;
                }
                /* activity reads exist only when enabled: the
                 * enabled feed still serves the pruned stream */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                dav_response_free(&resp);
                dav_request_free(&q);
                /* sidecar untouched by the disabled write */
                {
                    FILE *mf = fopen(mpath, "r");
                    CHECK(mf != NULL);
                    fclose(mf);
                }
            }
        }
        /* preview generation (docs/thumbnails-design.md): route
         * matching, query probe, error shapes, and - when the
         * build probed a codec and the helper binary sits beside
         * the test binary - the real spawn/cache path */
        {
            dav_nextcloud_options_t pv = g_nc;
            pv.previews_enabled = true;
            /* wants_query covers preview only when enabled */
            CHECK(dav_nextcloud_wants_query("/index.php/core/preview", &pv));
            CHECK(dav_nextcloud_wants_query("/index.php/core/preview.png", &pv));
            CHECK(dav_nextcloud_wants_query("/remote.php/dav/index.php/core/preview", &pv));
            CHECK(!dav_nextcloud_wants_query("/index.php/core/preview", &g_nc));
            CHECK(!dav_nextcloud_wants_query("/index.php/core/previewx", &pv));
            /* never anonymous discovery */
            CHECK(!dav_nextcloud_is_discovery_request("/index.php/core/preview", &pv));
            CHECK(!dav_nextcloud_is_discovery_request("/index.php/core/preview.png", &pv));

            /* seed tiny real images through the store ops:
             * nc_req bodies are C strings and cannot carry NULs.
             * Both fixtures are generated bytes (16x12 RGB
             * gradient), re-verified decodable by the helper. */
            static const unsigned char tiny_jpg[] = {
                0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00,
                0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xdb, 0x00, 0x43, 0x00, 0x03, 0x02, 0x02,
                0x03, 0x02, 0x02, 0x03, 0x03, 0x03, 0x03, 0x04, 0x03, 0x03, 0x04, 0x05, 0x08, 0x05,
                0x05, 0x04, 0x04, 0x05, 0x0a, 0x07, 0x07, 0x06, 0x08, 0x0c, 0x0a, 0x0c, 0x0c, 0x0b,
                0x0a, 0x0b, 0x0b, 0x0d, 0x0e, 0x12, 0x10, 0x0d, 0x0e, 0x11, 0x0e, 0x0b, 0x0b, 0x10,
                0x16, 0x10, 0x11, 0x13, 0x14, 0x15, 0x15, 0x15, 0x0c, 0x0f, 0x17, 0x18, 0x16, 0x14,
                0x18, 0x12, 0x14, 0x15, 0x14, 0xff, 0xdb, 0x00, 0x43, 0x01, 0x03, 0x04, 0x04, 0x05,
                0x04, 0x05, 0x09, 0x05, 0x05, 0x09, 0x14, 0x0d, 0x0b, 0x0d, 0x14, 0x14, 0x14, 0x14,
                0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
                0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
                0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
                0x14, 0x14, 0x14, 0x14, 0xff, 0xc0, 0x00, 0x11, 0x08, 0x00, 0x0c, 0x00, 0x10, 0x03,
                0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01, 0xff, 0xc4, 0x00, 0x1f, 0x00,
                0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
                0xff, 0xc4, 0x00, 0xb5, 0x10, 0x00, 0x02, 0x01, 0x03, 0x03, 0x02, 0x04, 0x03, 0x05,
                0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7d, 0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05,
                0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81,
                0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0, 0x24, 0x33, 0x62,
                0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28, 0x29,
                0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66,
                0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84,
                0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99,
                0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5,
                0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca,
                0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5,
                0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9,
                0xfa, 0xff, 0xc4, 0x00, 0x1f, 0x01, 0x00, 0x03, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
                0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0xff, 0xc4, 0x00, 0xb5, 0x11, 0x00, 0x02, 0x01,
                0x02, 0x04, 0x04, 0x03, 0x04, 0x07, 0x05, 0x04, 0x04, 0x00, 0x01, 0x02, 0x77, 0x00,
                0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61,
                0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23,
                0x33, 0x52, 0xf0, 0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1,
                0x17, 0x18, 0x19, 0x1a, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39,
                0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57,
                0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x73, 0x74, 0x75,
                0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a,
                0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6,
                0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2,
                0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7,
                0xd8, 0xd9, 0xda, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3,
                0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xff, 0xda, 0x00, 0x0c, 0x03, 0x01, 0x00,
                0x02, 0x11, 0x03, 0x11, 0x00, 0x3f, 0x00, 0xf9, 0xc3, 0xc2, 0x7f, 0x03, 0xfe, 0xe7,
                0xfa, 0x3f, 0xe9, 0x5e, 0xcd, 0xe1, 0x3f, 0x81, 0xff, 0x00, 0x73, 0xfd, 0x1f, 0xf4,
                0xaf, 0x78, 0xf0, 0x9f, 0x84, 0xb4, 0xdf, 0x93, 0xf7, 0x15, 0xec, 0xde, 0x13, 0xf0,
                0x96, 0x9b, 0xf2, 0x7e, 0xe2, 0xb9, 0xb3, 0x8e, 0x32, 0xc4, 0xeb, 0xb9, 0xe2, 0xf8,
                0x6d, 0xc7, 0xf8, 0xbf, 0x73, 0x7e, 0x87, 0xff, 0xd9,
            };
            static const unsigned char tiny_png[] = {
                0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48,
                0x44, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x0c, 0x08, 0x02, 0x00, 0x00,
                0x00, 0xe4, 0x85, 0xaa, 0xd6, 0x00, 0x00, 0x00, 0x1b, 0x49, 0x44, 0x41, 0x54, 0x78,
                0x9c, 0x63, 0x64, 0x60, 0x68, 0x10, 0x60, 0x60, 0x20, 0x1e, 0xb1, 0x30, 0x88, 0x32,
                0x90, 0x04, 0x46, 0x35, 0x8c, 0x14, 0x0d, 0x00, 0x73, 0x28, 0x02, 0x85, 0x19, 0xd6,
                0xb3, 0xe6, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
            };
            {
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/tiny.jpg", (const char *)tiny_jpg,
                                              sizeof(tiny_jpg), &wm) == DAV_OK);
                dav_meta_free(&wm);
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/tiny.png", (const char *)tiny_png,
                                              sizeof(tiny_png), &wm) == DAV_OK);
                dav_meta_free(&wm);
            }
            /* mint the ids via PROPFIND (the listings that observe
             * them) */
            char tiny_jpg_id[32] = {0};
            char tiny_png_id[32] = {0};
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/tiny.jpg", NULL, NULL, 0,
                         &resp) == DAV_OK);
            {
                const char *idpos = strstr(resp.body.data ? resp.body.data : "", "fileid>");
                CHECK(idpos != NULL);
                if (idpos) {
                    const char *gt = strchr(idpos, '>');
                    CHECK(gt && sscanf(gt + 1, "%31[^<]", tiny_jpg_id) == 1);
                }
            }
            dav_response_free(&resp);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/tiny.png", NULL, NULL, 0,
                         &resp) == DAV_OK);
            {
                const char *idpos = strstr(resp.body.data ? resp.body.data : "", "fileid>");
                CHECK(idpos != NULL);
                if (idpos) {
                    const char *gt = strchr(idpos, '>');
                    CHECK(gt && sscanf(gt + 1, "%31[^<]", tiny_png_id) == 1);
                }
            }
            dav_response_free(&resp);
            CHECK(tiny_jpg_id[0] != '\0');
            CHECK(tiny_png_id[0] != '\0');

            /* helper path: sibling of the test binary (cwd is the
             * build dir); explicit nonexistent path for the
             * spawn-failure case */
            char helper_path[DAV_MAX_PATH];
            snprintf(helper_path, sizeof(helper_path), "%s/alldavd-preview", ".");
            bool helper_present = access(helper_path, X_OK) == 0;
            pv.preview_helper = helper_present ? helper_path : "/nonexistent/alldavd-preview";

            dav_request_t q;
            /* error shapes (no spawn involved) */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/index.php/core/preview");
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "x=32&y=32") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            CHECK(contains(&resp, "[]"));
            dav_response_free(&resp);
            dav_request_free(&q);

            /* zero dimensions: clients sizing a cell before
             * layout send x=0/y=0 (the iOS Details placeholder);
             * stock 400s and the client then never recovers, so
             * we serve the 32x32 default instead. With the
             * helper present this is a real decode; without it
             * the miss path 404s - either way never 400. */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/index.php/core/preview");
            {
                char qq[128];
                snprintf(qq, sizeof(qq), "fileId=%s&x=0&y=0", tiny_jpg_id);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
            }
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
            CHECK(resp.status != 400);
            if (helper_present)
                CHECK(resp.status == 200);
            dav_response_free(&resp);
            dav_request_free(&q);

            /* below -1 keeps the stock 400 */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/index.php/core/preview");
            {
                char qq[128];
                snprintf(qq, sizeof(qq), "fileId=%s&x=-2&y=32", tiny_jpg_id);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
            }
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            dav_request_free(&q);

            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/index.php/core/preview");
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", "fileId=42424242&x=32&y=32") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            CHECK(contains(&resp, "[]"));
            dav_response_free(&resp);
            dav_request_free(&q);

            /* POST is not a preview verb */
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup("/index.php/core/preview");
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
            CHECK(resp.status == 405);
            CHECK(hdr(&resp, "Allow") != NULL && strstr(hdr(&resp, "Allow"), "GET") != NULL);
            dav_response_free(&resp);
            dav_request_free(&q);

            /* disabled previews: route does not match at all */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/index.php/core/preview");
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_ERR_NOSUPP);
            dav_response_free(&resp);
            dav_request_free(&q);

            /* text file: helper refuses (unsupported) or is absent
             * -> 404 either way */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/index.php/core/preview");
            {
                /* note.txt was seeded by the SEARCH block above */
                char qq[256];
                snprintf(qq, sizeof(qq), "file=/media/note.txt&x=32&y=32");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
            }
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            dav_request_free(&q);

            /* success path: real decode through the helper in
             * every probed format (JPEG and/or PNG). The served
             * bytes are JPEG in both cases (the helper always
             * transcodes). */
            if (helper_present) {
                const char *seed_ids[2];
#if defined(ALLDAV_TEST_PREVIEW_JPEG)
                seed_ids[0] = tiny_jpg_id;
#else
                seed_ids[0] = NULL;
#endif
#if defined(ALLDAV_TEST_PREVIEW_PNG)
                seed_ids[1] = tiny_png_id;
#else
                seed_ids[1] = NULL;
#endif
                for (int si = 0; si < 2; si++) {
                    if (!seed_ids[si])
                        continue;
                    char qq[192];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32&a=1&mode=cover", seed_ids[si]);
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/index.php/core/preview");
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                    CHECK(resp.status == 200);
                    CHECK(hdr(&resp, "Content-Type") != NULL &&
                          strcmp(hdr(&resp, "Content-Type"), "image/jpeg") == 0);
                    CHECK(hdr(&resp, "ETag") != NULL);
                    CHECK(hdr(&resp, "Cache-Control") != NULL &&
                          strstr(hdr(&resp, "Cache-Control"), "max-age=86400") != NULL);
                    CHECK(resp.body.len > 4);
                    CHECK((unsigned char)resp.body.data[0] == 0xff &&
                          (unsigned char)resp.body.data[1] == 0xd8);
                    CHECK((unsigned char)resp.body.data[resp.body.len - 2] == 0xff &&
                          (unsigned char)resp.body.data[resp.body.len - 1] == 0xd9);
                    char etag_buf[96];
                    snprintf(etag_buf, sizeof(etag_buf), "%s",
                             hdr(&resp, "ETag") ? hdr(&resp, "ETag") : "");
                    dav_response_free(&resp);
                    dav_request_free(&q);
                    /* cache file landed under the store root */
                    {
                        char probe[DAV_MAX_PATH + 256];
                        snprintf(probe, sizeof(probe), "%s/.alldav.d/previews/%s", g_dir,
                                 seed_ids[si]);
                        CHECK(access(probe, F_OK) == 0);
                    }
                    /* conditional revalidation -> 304 */
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/index.php/core/preview");
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                    CHECK(dav_request_set_header(&q, "If-None-Match", etag_buf) == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                    CHECK(resp.status == 304);
                    dav_response_free(&resp);
                    dav_request_free(&q);
                    /* HEAD answers headers without a body */
                    dav_request_init(&q);
                    q.method = "HEAD";
                    q.path = strdup("/index.php/core/preview");
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                    CHECK(resp.status == 200);
                    CHECK(resp.body.len == 0);
                    dav_response_free(&resp);
                    dav_request_free(&q);
                }
            } else {
                /* helper absent in this build dir: miss -> 404 */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32", tiny_jpg_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* sibling resolution: no configured helper - the
             * daemon-side resolver finds ./alldavd-preview via
             * /proc/self/exe (the test binary's directory). A fresh
             * class box keeps this a cache miss so the resolver and
             * the spawn actually run. */
            {
                dav_nextcloud_options_t pv2 = pv;
                pv2.preview_helper = NULL;
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=64&y=64&a=1", tiny_jpg_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv2, &resp) == DAV_OK);
                if (helper_present)
                    CHECK(resp.status == 200);
                else
                    CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* file= forms: no-slash spelling, user-root fallback,
             * and the unnormalizable spelling */
            {
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "file=tiny.jpg&x=32&y=32") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);

                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "file=/tiny.jpg&x=32&y=32") ==
                      0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);

                /* dot-segments clamp at the root during
                 * normalization (confined), so the traversal
                 * spelling stats to a missing store path: 404 */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query",
                                             "file=/../etc/passwd&x=32&y=32") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);

                /* overlong file= value: normalization rejects
                 * (path cap) -> 400 */
                {
                    char big[4400];
                    int off = snprintf(big, sizeof(big), "file=/");
                    for (int i = 0; i < 4300 && off + 1 < (int)sizeof(big) - 24; i++)
                        big[off++] = 'a';
                    big[off] = '\0';
                    strcat(big, "&x=32&y=32");
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/index.php/core/preview.png");
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", big) == 0);
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                    CHECK(resp.status == 400);
                    dav_response_free(&resp);
                    dav_request_free(&q);
                }
            }
            /* dimension edges: -1 (original size class), garbage
             * numbers fall back to the 32 default, below -1 is 400 */
            {
                char qq[160];
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                snprintf(qq, sizeof(qq), "fileId=%s&x=-1&y=-1&a=1", tiny_jpg_id);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);

                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                snprintf(qq, sizeof(qq), "fileId=%s&x=big&y=32&a=1", tiny_jpg_id);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);

                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                snprintf(qq, sizeof(qq), "fileId=%s&x=-2&y=32", tiny_jpg_id);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 400);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* collection by fileId and by file= both 404 */
            {
                char fidbuf[64] = {0};
                CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media", NULL, NULL, 0,
                             &resp) == DAV_OK);
                {
                    const char *idpos = strstr(resp.body.data ? resp.body.data : "", "fileid>");
                    if (idpos) {
                        const char *gt = strchr(idpos, '>');
                        if (gt)
                            (void)!sscanf(gt + 1, "%63[^<]", fidbuf);
                    }
                }
                dav_response_free(&resp);
                CHECK(fidbuf[0] != '\0');
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32", fidbuf);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);

                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "file=/media&x=32&y=32") == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* input cap: an explicit tiny max_input_bytes refuses
             * before any spawn (fresh class box 256) */
            {
                dav_nextcloud_options_t pv3 = pv;
                pv3.preview_max_input_bytes = 10;
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=256&y=256&a=1", tiny_jpg_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv3, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* empty source file: the read yields zero bytes and
             * the miss path answers the stock 404 */
            {
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/empty.jpg", "", 0, &wm) == DAV_OK);
                dav_meta_free(&wm);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "file=/empty.jpg&x=32&y=32") ==
                      0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* video branch: an .mp4 (content type guessed from
             * the extension) takes the streamed poster path;
             * with an unconfigured ffmpeg the helper answers
             * unsupported and the miss 404s like any undecodable
             * source (hermetic: no ffmpeg binary needed) */
            {
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/tiny.mp4", "not really video bytes", 22,
                                              &wm) == DAV_OK);
                dav_meta_free(&wm);
                dav_nextcloud_options_t pv5 = pv;
                pv5.preview_ffmpeg = "/nonexistent/ffmpeg";
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "file=/tiny.mp4&x=32&y=32") ==
                      0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv5, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
                /* video size cap refuses before any spawn */
                dav_nextcloud_options_t pv6 = pv;
                pv6.preview_max_video_input_bytes = 4;
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "file=/tiny.mp4&x=32&y=32") ==
                      0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv6, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* long no-slash file= value tripping the copy guard */
            {
                char big[DAV_MAX_PATH + 64];
                int off = snprintf(big, sizeof(big), "file=");
                for (int i = 0; i < DAV_MAX_PATH; i++)
                    big[off++] = 'b';
                big[off] = '\0';
                strcat(big, "&x=32&y=32");
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", big) == 0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 400);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* helper configured but not executable: spawn fails,
             * miss answers the stock 404 (fresh class box 128) */
            {
                dav_nextcloud_options_t pv4 = pv;
                pv4.preview_helper = "/nonexistent/alldavd-preview";
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=128&y=128&a=1", tiny_jpg_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv4, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* class fallthrough: an over-2048 request still maps
             * to the top class (fresh box keyed by the clamp) */
            {
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=4096&y=4096&a=1", tiny_jpg_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* fake-helper fault arms: each mode exercises one
             * spawn-failure path of the parent protocol loop. A
             * fresh source file per mode keeps every case a cache
             * miss (the cache key includes the source identity).
             * The parent write loop needs SIGPIPE ignored here
             * exactly as the production adapters arrange (EPIPE
             * then surfaces as a write error, not a signal). */
            CHECK(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
            for (int fmode = 0; fmode < 10; fmode++) {
                char srcpath[64];
                snprintf(srcpath, sizeof(srcpath), "/fake%d.jpg", fmode);
                {
                    dav_meta_t wm;
                    dav_meta_init(&wm);
                    if (fmode == 9) {
                        /* large source: the parent fills the pipe
                         * buffer, then faults writing to a helper
                         * that has already exited */
                        char *big = malloc(300000);
                        CHECK(big != NULL);
                        memset(big, 0x5a, 300000);
                        CHECK(g_store->ops->write_new(g_store, srcpath, big, 300000, &wm) ==
                              DAV_OK);
                        free(big);
                    } else {
                        CHECK(g_store->ops->write_new(g_store, srcpath, (const char *)tiny_jpg,
                                                      sizeof(tiny_jpg), &wm) == DAV_OK);
                    }
                    dav_meta_free(&wm);
                }
                char script[DAV_MAX_PATH + 128];
                snprintf(script, sizeof(script), "%s/fakehelper%d.sh", g_dir, fmode);
                {
                    FILE *sf = fopen(script, "w");
                    CHECK(sf != NULL);
                    const char *body = NULL;
                    switch (fmode) {
                    case 0: /* exits at once: EOF before any byte */
                        body = "#!/bin/sh\nexit 0\n";
                        break;
                    case 1: /* drains nothing, then sleeps: timeout */
                        body = "#!/bin/sh\nsleep 5\n";
                        break;
                    case 2: /* garbage status byte */
                        body = "#!/bin/sh\ncat >/dev/null 0<&3\nexec 3<&-\nprintf Xgarbage >&4\n";
                        break;
                    case 3: /* unsupported status byte */
                        body = "#!/bin/sh\ncat >/dev/null 0<&3\nexec 3<&-\nprintf U >&4\n";
                        break;
                    case 4: /* good status, bad JPEG tail */
                        body = "#!/bin/sh\ncat >/dev/null 0<&3\nexec 3<&-\n"
                               "printf 'O\\377\\330\\000\\021\\042' >&4\n";
                        break;
                    case 5: /* good status, short body */
                        body = "#!/bin/sh\ncat >/dev/null 0<&3\nexec 3<&-\n"
                               "printf 'O\\377\\330' >&4\n";
                        break;
                    case 6: /* floods past the output cap */
                        body = "#!/bin/sh\ncat >/dev/null 0<&3\nexec 3<&-\n"
                               "head -c 17000000 /dev/zero >&4\n";
                        break;
                    case 7: /* status only: length malformed */
                        body = "#!/bin/sh\ncat >/dev/null 0<&3\nexec 3<&-\nprintf O >&4\n";
                        break;
                    case 8: /* valid JPEG head, wrong second byte */
                        body = "#!/bin/sh\ncat >/dev/null 0<&3\nexec 3<&-\n"
                               "printf 'O\\377\\000\\377\\331' >&4\n";
                        break;
                    default: /* exits at once under a large input:
                              * the parent write loop faults */
                        body = "#!/bin/sh\nexit 0\n";
                        break;
                    }
                    CHECK(fputs(body, sf) >= 0);
                    CHECK(fclose(sf) == 0);
                    CHECK(chmod(script, 0755) == 0);
                }
                dav_nextcloud_options_t pv5 = pv;
                pv5.preview_helper = script;
                pv5.preview_timeout_seconds = 1;
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[224];
                    snprintf(qq, sizeof(qq), "file=%s&x=32&y=32", srcpath);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv5, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
                CHECK(unlink(script) == 0);
            }
            /* deep fileId walk: seed a top-level inbox collection
             * and a nested file below the (already created) cache
             * tree so the walk's dot-segment and root-skip arms and
             * its recursion all fire before finding the nested id */
            {
                dav_meta_t wm;
                dav_meta_init(&wm);
                /* inbox may already exist from earlier seeding;
                 * the walk's root-skip arm fires either way once
                 * a listing of / walks past it */
                {
                    dav_meta_t sm;
                    dav_meta_init(&sm);
                    if (g_store->ops->stat(g_store, "/inbox", &sm) != DAV_OK)
                        CHECK(g_store->ops->mkcol(g_store, "/inbox") == DAV_OK);
                    dav_meta_free(&sm);
                }
                {
                    dav_meta_t sm;
                    dav_meta_init(&sm);
                    if (g_store->ops->stat(g_store, "/media", &sm) != DAV_OK)
                        CHECK(g_store->ops->mkcol(g_store, "/media") == DAV_OK);
                    dav_meta_free(&sm);
                }
                CHECK(g_store->ops->write_new(g_store, "/media/deep.jpg", (const char *)tiny_jpg,
                                              sizeof(tiny_jpg), &wm) == DAV_OK);
                dav_meta_free(&wm);
                char deep_id[32] = {0};
                CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/media/deep.jpg", NULL, NULL,
                             0, &resp) == DAV_OK);
                {
                    const char *idpos = strstr(resp.body.data ? resp.body.data : "", "fileid>");
                    CHECK(idpos != NULL);
                    if (idpos) {
                        const char *gt = strchr(idpos, '>');
                        CHECK(gt && sscanf(gt + 1, "%31[^<]", deep_id) == 1);
                    }
                }
                dav_response_free(&resp);
                CHECK(deep_id[0] != '\0');
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32&a=1", deep_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* hostile cache slot: a directory where the cache file
             * belongs, and an oversize cache file - both must miss
             * and degrade to a live decode (or 404 when the helper
             * is absent) instead of erroring out */
            {
                /* the 32-box for tiny.jpg is warmed by the success
                 * path above; locate its hash slot by listing the
                 * id directory */
                char iddir[DAV_MAX_PATH + 256];
                snprintf(iddir, sizeof(iddir), "%s/.alldav.d/previews/%s", g_dir, tiny_jpg_id);
                char slot[DAV_MAX_PATH + 256] = {0};
                DIR *dd = opendir(iddir);
                CHECK(dd != NULL);
                struct dirent *de;
                while ((de = readdir(dd)) != NULL) {
                    if (de->d_name[0] == '3' && de->d_name[1] == '2' && de->d_name[2] == '-') {
                        size_t dl = strlen(iddir), nl = strlen(de->d_name);
                        CHECK(dl + 1 + nl < sizeof(slot));
                        memcpy(slot, iddir, dl);
                        slot[dl] = '/';
                        memcpy(slot + dl + 1, de->d_name, nl + 1);
                        break;
                    }
                }
                closedir(dd);
                CHECK(slot[0] != '\0');
                CHECK(unlink(slot) == 0);
                CHECK(mkdir(slot, 0700) == 0);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32&a=1", tiny_jpg_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);
                /* replace with an oversize file: bounded read
                 * refuses it and the miss path re-decodes */
                {
                    char sub[DAV_MAX_PATH + 300];
                    snprintf(sub, sizeof(sub), "%s/inner", slot);
                    CHECK(rmdir(slot) == 0);
                    int tfd = open(slot, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                    CHECK(tfd >= 0);
                    CHECK(ftruncate(tfd, (off_t)33u << 20) == 0);
                    close(tfd);
                    (void)sub;
                }
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32&a=1", tiny_jpg_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);
                CHECK(unlink(slot) == 0);
            }
            /* stale-generation cache entry: a file planted
             * under the pre-orientation key (generation 1:
             * sha256("mtime:size") without the generation
             * prefix) must be ignored - the current key
             * (generation 2) misses and decodes fresh. Plant
             * a tiny valid JPEG under the old name; if the
             * handler read it, the ETag would match those
             * exact bytes. */
            if (helper_present) {
                dav_meta_t tm;
                dav_meta_init(&tm);
                CHECK(g_store->ops->stat(g_store, "/tiny.jpg", &tm) == DAV_OK);
                char oldkey[96], oldhash[65];
                snprintf(oldkey, sizeof(oldkey), "%lld:%llu", (long long)tm.mtime_ns,
                         (unsigned long long)tm.size);
                ad_sha256_hex(oldkey, strlen(oldkey), oldhash);
                dav_meta_free(&tm);
                char iddir2[DAV_MAX_PATH + 256];
                snprintf(iddir2, sizeof(iddir2), "%s/.alldav.d/previews/%s", g_dir, tiny_jpg_id);
                char oldslot[DAV_MAX_PATH + 320];
                CHECK(snprintf(oldslot, sizeof(oldslot), "%s/32-%s.jpg", iddir2, oldhash) <
                      (int)sizeof(oldslot));
                static const unsigned char planted[] = {0xff, 0xd8, 0xff, 0xd9};
                int pfd = open(oldslot, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                CHECK(pfd >= 0);
                if (pfd >= 0) {
                    CHECK(write(pfd, planted, sizeof(planted)) == (ssize_t)sizeof(planted));
                    close(pfd);
                }
                /* warm the current-generation slot first is not
                 * needed: a hit on the planted file would return
                 * its 4 bytes and the planted ETag; a correct
                 * miss decodes a real preview instead */
                char phex[65];
                ad_sha256_hex(planted, sizeof(planted), phex);
                char petag[80];
                snprintf(petag, sizeof(petag), "\"%s\"", phex);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32&a=1", tiny_jpg_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                const char *et = hdr(&resp, "ETag");
                CHECK(et != NULL && strcmp(et, petag) != 0);
                dav_response_free(&resp);
                dav_request_free(&q);
                CHECK(unlink(oldslot) == 0);
            }
            /* cache eviction: with a tiny budget, publishing a
             * fresh entry evicts the oldest entries (by mtime)
             * across file ids, never the just-published entry
             * and never .lock files. Plant two old junk entries
             * under a fake id dir, then decode tiny.jpg fresh
             * under a 1-byte budget: the junk must go, the new
             * entry and its .lock must stay. */
            if (helper_present) {
                char iddir3[DAV_MAX_PATH + 256];
                snprintf(iddir3, sizeof(iddir3), "%s/.alldav.d/previews/evictme", g_dir);
                CHECK(mkdir(g_dir, 0700) == 0 || errno == EEXIST);
                {
                    char p1[DAV_MAX_PATH + 128];
                    char p2[DAV_MAX_PATH + 200];
                    snprintf(p1, sizeof(p1), "%s/.alldav.d", g_dir);
                    snprintf(p2, sizeof(p2), "%s/.alldav.d/previews", g_dir);
                    CHECK(mkdir(p1, 0700) == 0 || errno == EEXIST);
                    CHECK(mkdir(p2, 0700) == 0 || errno == EEXIST);
                }
                CHECK(mkdir(iddir3, 0700) == 0);
                char junk1[DAV_MAX_PATH + 320], junk2[DAV_MAX_PATH + 320],
                    junklock[DAV_MAX_PATH + 320];
                CHECK(snprintf(junk1, sizeof(junk1), "%s/32-aaaa.jpg", iddir3) <
                      (int)sizeof(junk1));
                CHECK(snprintf(junk2, sizeof(junk2), "%s/32-bbbb.jpg", iddir3) <
                      (int)sizeof(junk2));
                CHECK(snprintf(junklock, sizeof(junklock), "%s/.lock", iddir3) <
                      (int)sizeof(junklock));
                {
                    static const unsigned char planted[] = {0xff, 0xd8, 0xff, 0xd9};
                    int jfd = open(junk1, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                    CHECK(jfd >= 0);
                    CHECK(write(jfd, planted, sizeof(planted)) == (ssize_t)sizeof(planted));
                    close(jfd);
                    jfd = open(junk2, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                    CHECK(jfd >= 0);
                    CHECK(write(jfd, planted, sizeof(planted)) == (ssize_t)sizeof(planted));
                    close(jfd);
                    jfd = open(junklock, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                    CHECK(jfd >= 0);
                    close(jfd);
                    struct utimbuf old_t = {1000000000, 1000000000};
                    CHECK(utime(junk1, &old_t) == 0);
                    CHECK(utime(junk2, &old_t) == 0);
                }
                /* a fresh source file so the publish path runs
                 * (tiny.jpg's slot is already warm and a hit
                 * never evicts) */
                dav_meta_t wm2;
                dav_meta_init(&wm2);
                CHECK(g_store->ops->write_new(g_store, "/evict.jpg", (const char *)tiny_jpg,
                                              sizeof(tiny_jpg), &wm2) == DAV_OK);
                dav_meta_free(&wm2);
                char evict_id[32] = {0};
                CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/evict.jpg", NULL, NULL, 0,
                             &resp) == DAV_OK);
                {
                    const char *idpos = strstr(resp.body.data ? resp.body.data : "", "fileid>");
                    CHECK(idpos != NULL);
                    if (idpos) {
                        const char *gt = strchr(idpos, '>');
                        CHECK(gt && sscanf(gt + 1, "%31[^<]", evict_id) == 1);
                    }
                }
                dav_response_free(&resp);
                CHECK(evict_id[0] != '\0');
                dav_nextcloud_options_t pv_small = pv;
                pv_small.preview_cache_max_bytes = 1; /* forces eviction */
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                {
                    char qq[160];
                    snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32&a=1", evict_id);
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                }
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv_small, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                dav_response_free(&resp);
                dav_request_free(&q);
                /* junk entries evicted, lock untouched, and the
                 * just-published entry survives despite the
                 * 1-byte budget */
                CHECK(access(junk1, F_OK) != 0);
                CHECK(access(junk2, F_OK) != 0);
                CHECK(access(junklock, F_OK) == 0);
                {
                    char eiddir[DAV_MAX_PATH + 256];
                    snprintf(eiddir, sizeof(eiddir), "%s/.alldav.d/previews/%s", g_dir, evict_id);
                    DIR *ed = opendir(eiddir);
                    CHECK(ed != NULL);
                    int found_jpg = 0;
                    struct dirent *ee;
                    while ((ee = readdir(ed)) != NULL) {
                        size_t el = strlen(ee->d_name);
                        if (el > 4 && strcmp(ee->d_name + el - 4, ".jpg") == 0)
                            found_jpg++;
                    }
                    closedir(ed);
                    CHECK(found_jpg == 1);
                    CHECK(unlink(junklock) == 0);
                    CHECK(rmdir(iddir3) == 0);
                }
            }
            /* unknown id after the tree is populated: the walk
             * runs to completion (dot-segments and root skips
             * included) before answering 404 */
            {
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "fileId=99999999&x=32&y=32") ==
                      0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == 404);
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* user-root fallback: the verbatim path misses, the
             * {mount}/files/{user} spelling hits */
            {
                const char *chain[] = {"/remote.php", "/remote.php/dav", "/remote.php/dav/files",
                                       "/remote.php/dav/files/alice"};
                for (size_t ci = 0; ci < sizeof(chain) / sizeof(chain[0]); ci++) {
                    dav_meta_t sm;
                    dav_meta_init(&sm);
                    if (g_store->ops->stat(g_store, chain[ci], &sm) != DAV_OK)
                        CHECK(g_store->ops->mkcol(g_store, chain[ci]) == DAV_OK);
                    dav_meta_free(&sm);
                }
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/remote.php/dav/files/alice/ull9.jpg",
                                              (const char *)tiny_jpg, sizeof(tiny_jpg),
                                              &wm) == DAV_OK);
                dav_meta_free(&wm);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/index.php/core/preview.png");
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "file=/ull9.jpg&x=32&y=32") ==
                      0);
                dav_response_init(&resp);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                CHECK(resp.status == (helper_present ? 200 : 404));
                dav_response_free(&resp);
                dav_request_free(&q);
            }
            /* cache-write failure: the temp slot is a symlink to
             * /dev/full, so the publish write fails ENOSPC and the
             * answer still serves the decoded bytes */
            if (helper_present) {
                dav_meta_t wm;
                dav_meta_init(&wm);
                CHECK(g_store->ops->write_new(g_store, "/fullsp.jpg", (const char *)tiny_jpg,
                                              sizeof(tiny_jpg), &wm) == DAV_OK);
                dav_meta_free(&wm);
                char full_id[32] = {0};
                CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/fullsp.jpg", NULL, NULL, 0,
                             &resp) == DAV_OK);
                {
                    const char *idpos = strstr(resp.body.data ? resp.body.data : "", "fileid>");
                    CHECK(idpos != NULL);
                    if (idpos) {
                        const char *gt = strchr(idpos, '>');
                        CHECK(gt && sscanf(gt + 1, "%31[^<]", full_id) == 1);
                    }
                }
                dav_response_free(&resp);
                CHECK(full_id[0] != '\0');
                {
                    char iddir[DAV_MAX_PATH + 256];
                    char tmplink[DAV_MAX_PATH + 300];
                    snprintf(iddir, sizeof(iddir), "%s/.alldav.d/previews/%s", g_dir, full_id);
                    /* the id dir may not exist yet (first decode):
                     * the handler mkdirs it during publish */
                    CHECK(mkdir(g_dir, 0700) == 0 || errno == EEXIST);
                    {
                        char p1[DAV_MAX_PATH + 128];
                        char p2[DAV_MAX_PATH + 200];
                        snprintf(p1, sizeof(p1), "%s/.alldav.d", g_dir);
                        snprintf(p2, sizeof(p2), "%s/.alldav.d/previews", g_dir);
                        (void)mkdir(p1, 0700);
                        (void)mkdir(p2, 0700);
                        (void)mkdir(iddir, 0700);
                    }
                    snprintf(tmplink, sizeof(tmplink), "%s/.tmp-%ld.jpg", iddir, (long)getpid());
                    CHECK(symlink("/dev/full", tmplink) == 0);
                    dav_request_init(&q);
                    q.method = "GET";
                    q.path = strdup("/index.php/core/preview");
                    {
                        char qq[160];
                        snprintf(qq, sizeof(qq), "fileId=%s&x=32&y=32&a=1", full_id);
                        CHECK(dav_request_set_header(&q, "X-Alldav-Query", qq) == 0);
                    }
                    dav_response_init(&resp);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &pv, &resp) == DAV_OK);
                    CHECK(resp.status == 200);
                    dav_response_free(&resp);
                    dav_request_free(&q);
                    /* the failed publish unlinks the temp link */
                    CHECK(access(tmplink, F_OK) != 0);
                }
            }
            /* spawn-setup EMFILE arms: in a forked child, an
             * RLIMIT_NOFILE sized a few fds above the inherited
             * open count runs out mid-setup (first pipe pair,
             * then the /dev/null open) and must collapse to the
             * stock 404. Handler file opens are sequential, so
             * one spare fd covers them before the spawn. */
            if (helper_present) {
                for (int spike = 0; spike < 2; spike++) {
                    dav_meta_t wm;
                    dav_meta_init(&wm);
                    char fresh[48];
                    snprintf(fresh, sizeof(fresh), "/emf%d.jpg", spike);
                    CHECK(g_store->ops->write_new(g_store, fresh, (const char *)tiny_jpg,
                                                  sizeof(tiny_jpg), &wm) == DAV_OK);
                    dav_meta_free(&wm);
                    int status_pipe[2];
                    CHECK(pipe(status_pipe) == 0);
                    pid_t kid = fork();
                    CHECK(kid >= 0);
                    if (kid == 0) {
                        close(status_pipe[0]);
                        int hi = fcntl(status_pipe[1], F_DUPFD_CLOEXEC, 900);
                        if (hi < 0)
                            exit(92);
                        /* Skip when procfs is unavailable
                         * (FreeBSD): the calibration below
                         * probes /proc/self/fd only for this
                         * gate, then fills deterministically. */
                        {
                            DIR *pd = opendir("/proc/self/fd");
                            if (!pd)
                                exit(43);
                            closedir(pd);
                        }
                        /* Density-independent calibration:
                         * cap RLIMIT_NOFILE at 64, count the
                         * inherited fds below the cap, then
                         * fill every remaining gap with
                         * /dev/null until exactly `budget`
                         * slots stay free. (Counting open fds
                         * and adding a budget overstates the
                         * headroom whenever the inherited
                         * table is sparse, as in CI-created
                         * processes with gaps from earlier
                         * tests: free slots below nopen+budget
                         * then exceed the budget and the
                         * spike spuriously succeeds.) */
                        {
                            struct rlimit rl;
                            if (getrlimit(RLIMIT_NOFILE, &rl) != 0)
                                exit(90);
                            rl.rlim_cur = 64;
                            if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
                                exit(91);
                            int budget = spike == 0 ? 1 : 3;
                            int below = 0;
                            for (int fd = 0; fd < 64; fd++)
                                if (fcntl(fd, F_GETFD) >= 0)
                                    below++;
                            while (below < 64 - budget) {
                                int f = open("/dev/null", O_RDONLY);
                                if (f < 0)
                                    break;
                                below++;
                            }
                        }
                        dav_request_t cq;
                        dav_request_init(&cq);
                        cq.method = "GET";
                        cq.path = strdup("/index.php/core/preview.png");
                        char qq[128];
                        snprintf(qq, sizeof(qq), "file=%s&x=32&y=32", fresh);
                        int st = -1;
                        if (cq.path && dav_request_set_header(&cq, "X-Alldav-Query", qq) == 0) {
                            dav_response_t cresp;
                            dav_response_init(&cresp);
                            if (dav_nextcloud_dispatch(g_store, &cq, &pv, &cresp) == DAV_OK)
                                st = cresp.status;
                            dav_response_free(&cresp);
                        }
                        dav_request_free(&cq);
                        dprintf(hi, "%d\n", st);
                        /* exit() (not _exit) so the coverage
                         * runtime flushes this child's counts
                         * (the gate replay uses a %m-%p profile
                         * pattern, so the flush lands in this
                         * child's own file and merges with the
                         * parent's) */
                        exit(st == 404 ? 0 : 42);
                    }
                    close(status_pipe[1]);
                    char buf[32] = {0};
                    ssize_t nr = read(status_pipe[0], buf, sizeof(buf) - 1);
                    close(status_pipe[0]);
                    int wstatus = 0;
                    CHECK(waitpid(kid, &wstatus, 0) == kid);
                    /* nr > 0 unless the child took the no-procfs
                     * skip (exit 43, no reply written) */
                    CHECK(nr > 0 || (WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 43));
                    if (!(WIFEXITED(wstatus) &&
                          (WEXITSTATUS(wstatus) == 0 || WEXITSTATUS(wstatus) == 43)))
                        fprintf(stderr, "EMFILE spike %d: child reply=%s status=%d\n", spike, buf,
                                wstatus);
                    CHECK(WIFEXITED(wstatus) &&
                          (WEXITSTATUS(wstatus) == 0 || WEXITSTATUS(wstatus) == 43));
                }
            }
        }
        /* format selection arms: query string fallback (the unit
         * harness passes the full target), non-json Accept falls
         * through to the query scan, format=jsonx is not a match. */
        {
            static const char *const ocsh[] = {"OCS-APIRequest: true"};
            /* dav_normalize_path strips the query, so the wire
             * form through nc_req answers XML (the Accept-less
             * default); the raw-target form is exercised below. */
            CHECK(nc_req("GET", "/ocs/v2.php/cloud/capabilities?format=json", NULL, ocsh, 1,
                         &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "<bulkupload>1.0</bulkupload>"));
            dav_response_free(&resp);
            dav_request_t q;
            dav_request_init(&q);
            q.method = "GET";
            /* raw target with the query attached: nc_request_wants_json
             * scans it, but nc_route matches the exact path, so the
             * queryful form is NOSUPP at this layer; adapters strip
             * the query before dispatch and clients then send
             * Accept: application/json (the path exercised above). */
            q.path = strdup("/ocs/v2.php/cloud/capabilities?format=json");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_ERR_NOSUPP);
            dav_response_free(&resp);
            dav_request_free(&q);
            /* the query-scan helper itself, via a handler-level
             * request whose path the route matched exactly: use the
             * mount-relative spelling with the query in a second
             * header-free slot is impossible, so cover the scan by
             * Accept-less dispatch on the stripped path (XML above)
             * and by the Accept path below. */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"bulkupload\":\"1.0\""));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* non-json Accept falls through to the XML default */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "text/html") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "<bulkupload>1.0</bulkupload>"));
            dav_response_free(&resp);
            dav_request_free(&q);
        }
        /* mount-relative discovery spelling (mount + endpoint) */
        {
            static const char *const ocsh[] = {"OCS-APIRequest: true", "Accept: application/json"};
            CHECK(nc_req("GET", "/remote.php/dav/ocs/v2.php/cloud/capabilities", NULL, ocsh, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"bulkupload\":\"1.0\""));
            dav_response_free(&resp);
            CHECK(nc_req("GET", "/remote.php/dav/status.php", NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"installed\":true"));
            dav_response_free(&resp);
        }
        /* XML escaping of the product name (angle brackets, amp) */
        {
            const dav_nextcloud_options_t named = {"/remote.php/dav",
                                                   "alice",
                                                   0,
                                                   NULL,
                                                   "A<B>&C>D",
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   false,
                                                   NULL,
                                                   NULL,
                                                   false,
                                                   NULL,
                                                   0,
                                                   0,
                                                   0,
                                                   NULL,
                                                   0,
                                                   0,
                                                   NULL,
                                                   NULL,
                                                   false};
            dav_request_t q;
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &named, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "<productname>A&lt;B&gt;&amp;C&gt;D</productname>"));
            dav_response_free(&resp);
            dav_request_free(&q);
        }
        /* "/dav"-suffixed mount root derivation + trailing-slash
         * mount trimming */
        {
            const dav_nextcloud_options_t davm = {
                "/dav", "alice", 0,    NULL, NULL, NULL, NULL, NULL, NULL, NULL, false, NULL,
                NULL,   false,   NULL, 0,    0,    0,    NULL, 0,    0,    NULL, NULL,  false};
            CHECK(dav_nextcloud_is_discovery_request("/status.php", &davm));
            const dav_nextcloud_options_t slashm = {"/remote.php/dav/",
                                                    "alice",
                                                    0,
                                                    NULL,
                                                    NULL,
                                                    NULL,
                                                    NULL,
                                                    NULL,
                                                    NULL,
                                                    NULL,
                                                    false,
                                                    NULL,
                                                    NULL,
                                                    false,
                                                    NULL,
                                                    0,
                                                    0,
                                                    0,
                                                    NULL,
                                                    0,
                                                    0,
                                                    NULL,
                                                    NULL,
                                                    false};
            CHECK(dav_nextcloud_is_discovery_request("/status.php", &slashm));
        }
        /* productname from options (escaping) */
        {
            const dav_nextcloud_options_t named = {"/remote.php/dav",
                                                   "alice",
                                                   0,
                                                   NULL,
                                                   "My\"Cloud",
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   NULL,
                                                   false,
                                                   NULL,
                                                   NULL,
                                                   false,
                                                   NULL,
                                                   0,
                                                   0,
                                                   0,
                                                   NULL,
                                                   0,
                                                   0,
                                                   NULL,
                                                   NULL,
                                                   false};
            dav_request_t q;
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/status.php");
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &named, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "\"productname\":\"My\\\"Cloud\""));
            dav_response_free(&resp);
            dav_request_free(&q);
            /* XML escaping of the same name */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &named, &resp) == DAV_OK);
            CHECK(contains(&resp, "<productname>My\"Cloud</productname>"));
            dav_response_free(&resp);
            dav_request_free(&q);
        }
        /* subdir mount: discovery under /nextcloud, DAV mount below
         * it; redirect target carries the prefix */
        {
            const dav_nextcloud_options_t sub = {"/nextcloud/remote.php/dav",
                                                 "alice",
                                                 0,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 NULL,
                                                 false,
                                                 NULL,
                                                 NULL,
                                                 false,
                                                 NULL,
                                                 0,
                                                 0,
                                                 0,
                                                 NULL,
                                                 0,
                                                 0,
                                                 NULL,
                                                 NULL,
                                                 false};
            dav_request_t q;
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/nextcloud/.well-known/nextcloud");
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &sub, &resp) == DAV_OK);
            CHECK(resp.status == 301);
            CHECK(hdr(&resp, "Location") != NULL &&
                  strcmp(hdr(&resp, "Location"), "/nextcloud/remote.php/dav") == 0);
            dav_response_free(&resp);
            dav_request_free(&q);
            /* the root-relative spelling does NOT route under a
             * subdir mount */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/status.php");
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &sub, &resp) == DAV_ERR_NOSUPP);
            dav_response_free(&resp);
            dav_request_free(&q);
        }
    }

    /* --- trashbin (Tier 2) --- */
    {
        static const char *const dep1[] = {"Depth: 1"};
        static const char *const dep0[] = {"Depth: 0"};
        /* seed a file and remember its oc:id */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/trashme.txt", "trash-body", NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        const char *fid_h = hdr(&resp, "OC-FileId");
        CHECK(fid_h != NULL && fid_h[0]);
        char orig_id[64];
        snprintf(orig_id, sizeof(orig_id), "%s", fid_h);
        dav_response_free(&resp);
        /* DELETE moves to trash: 204, file gone from files area */
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/trashme.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/trashme.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        /* direct store surface: one live item, meta round-trips */
        dav_nc_trash_item_t *tl = NULL;
        size_t tn = 0;
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 1);
        CHECK(tl[0].location && strcmp(tl[0].location, "/trashme.txt") == 0);
        CHECK(tl[0].deleted_by && strcmp(tl[0].deleted_by, "alice") == 0);
        CHECK(tl[0].deletion_time > 0);
        char tname[DAV_MAX_PATH];
        snprintf(tname, sizeof(tname), "%s", tl[0].name);
        char tloc[DAV_MAX_PATH];
        snprintf(tloc, sizeof(tloc), "%s", tl[0].location);
        /* props builder */
        {
            dav_prop_list_t all;
            dav_props_init(&all);
            CHECK(dav_nextcloud_trash_put_response(&all, &tl[0]) == 0);
            bool saw_fn = false, saw_loc = false, saw_dt = false;
            for (size_t i = 0; i < all.nprops; i++) {
                /* namespace matters: clients decode nc:trashbin-*
                 * (nextcloud.org/ns), not oc: (owncloud.org/ns) */
                if (strcmp(all.props[i].local, "trashbin-filename") == 0 && all.props[i].value &&
                    strcmp(all.props[i].value, "trashme.txt") == 0 &&
                    strcmp(all.props[i].ns_uri, "http://nextcloud.org/ns") == 0)
                    saw_fn = true;
                if (strcmp(all.props[i].local, "trashbin-original-location") == 0 &&
                    all.props[i].value &&
                    strcmp(all.props[i].value, "/files/alice/trashme.txt") == 0 &&
                    strcmp(all.props[i].ns_uri, "http://nextcloud.org/ns") == 0)
                    saw_loc = true;
                if (strcmp(all.props[i].local, "trashbin-deletion-time") == 0 &&
                    strcmp(all.props[i].ns_uri, "http://nextcloud.org/ns") == 0)
                    saw_dt = true;
            }
            CHECK(saw_fn && saw_loc && saw_dt);
            dav_props_free(&all);
        }
        dav_nextcloud_trash_list_free(tl, tn);
        /* resolve by name */
        {
            dav_nc_trash_item_t one;
            CHECK(dav_nextcloud_trash_resolve(g_store, tname, &one) == 0);
            CHECK(one.location && strcmp(one.location, tloc) == 0);
            dav_nextcloud_trash_item_free(&one);
            CHECK(dav_nextcloud_trash_resolve(g_store, "nope.d123", &one) == 1);
            CHECK(dav_nextcloud_trash_resolve(g_store, "badname", &one) == 1);
        }
        /* PROPFIND collection Depth 1 carries the three props */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", NULL, dep1, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "trashbin-filename"));
        CHECK(contains(&resp, "trashbin-original-location"));
        CHECK(contains(&resp, "trashbin-deletion-time"));
        /* served in the nextcloud namespace, never oc: */
        CHECK(!contains(&resp, ":trashbin-filename xmlns:P") ||
              contains(&resp, "http://nextcloud.org/ns"));
        CHECK(contains(&resp, "trashme.txt"));
        CHECK(contains(&resp, "/files/alice/trashme.txt"));
        /* clients key rows by oc:id/oc:fileid and show oc:size;
         * prefix letters vary with slot order, so match loosely */
        CHECK(contains(&resp, ":id>") && contains(&resp, ":size>"));
        /* hrefs are URL-space ({mount}/trash/{name}), never the
         * internal store layout */
        CHECK(!contains(&resp, "/files//"));
        {
            char want[DAV_MAX_PATH + 128];
            snprintf(want, sizeof(want), "/remote.php/dav/trashbin/alice/trash/%s", tname);
            CHECK(contains(&resp, want));
        }
        dav_response_free(&resp);
        /* Depth 0 on the collection: no member rows */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", NULL, dep0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        CHECK(!contains(&resp, "trashbin-filename"));
        dav_response_free(&resp);
        /* GET the trashed item through the mount */
        {
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/trashbin/alice/trash/%s", tname);
            CHECK(nc_req("GET", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "trash-body"));
            dav_response_free(&resp);
            /* PROPFIND the item itself */
            CHECK(nc_req("PROPFIND", p, NULL, dep0, 1, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, "trashbin-original-location"));
            dav_response_free(&resp);
            /* unknown item 404s on PROPFIND and GET */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash/nope.d999", NULL, dep0,
                         1, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            CHECK(nc_req("GET", "/remote.php/dav/trashbin/alice/trash/nope.d999", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
        }
        /* restore: MOVE to restore/{name} */
        {
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/trashbin/alice/trash/%s", tname);
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/trashbin/alice/restore/%s",
                     tname);
            static const char *const dh[1] = {0};
            const char *hdrs[1] = {dh[0] ? dh[0] : dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            /* content back, same oc:id (sidecar travelled) */
            CHECK(nc_req("GET", "/remote.php/dav/files/alice/trashme.txt", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "trash-body"));
            dav_response_free(&resp);
            /* oc:id survived the round trip (the GET path only
             * echoes a stored id; assert via PROPFIND instead) */
            {
                static const char *const d0[] = {"Depth: 0"};
                CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/trashme.txt", NULL, d0, 1,
                             &resp) == DAV_OK);
                char now_id[128] = {0};
                CHECK(extract(&resp, "P0:id", now_id, sizeof(now_id)) ||
                      extract(&resp, "P1:id", now_id, sizeof(now_id)) ||
                      extract(&resp, "P2:id", now_id, sizeof(now_id)) ||
                      extract(&resp, "oc:id", now_id, sizeof(now_id)));
                CHECK(strcmp(now_id, orig_id) == 0);
                dav_response_free(&resp);
            }
            /* bin empty again */
            CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
            CHECK(tn == 0);
            dav_nextcloud_trash_list_free(tl, tn);
        }
        /* folder trash: whole tree moves, restore brings it back
         * (MKCOL the parents first: PUT without AutoMkcol 409s) */
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/tdir", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 201);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/tdir/inner.txt", "deep", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/tdir", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 1);
        char dname[DAV_MAX_PATH];
        snprintf(dname, sizeof(dname), "%s", tl[0].name);
        dav_nextcloud_trash_list_free(tl, tn);
        {
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/trashbin/alice/trash/%s", dname);
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/trashbin/alice/restore/%s",
                     dname);
            const char *hdrs[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
        }
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/tdir/inner.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "deep"));
        dav_response_free(&resp);
        /* permanent delete of one item */
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/trashme.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 1);
        snprintf(tname, sizeof(tname), "%s", tl[0].name);
        dav_nextcloud_trash_list_free(tl, tn);
        {
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/trashbin/alice/trash/%s", tname);
            CHECK(nc_req("DELETE", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
            CHECK(nc_req("GET", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
        }
        /* empty the bin: trash a file, DELETE the collection */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/emptyme.txt", "x", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/emptyme.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 0);
        dav_nextcloud_trash_list_free(tl, tn);
        /* restore collision: recreate at the original path, then
         * restore lands at a suffixed path */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/collide.txt", "v1", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/collide.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/collide.txt", "v2-new", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 1);
        snprintf(tname, sizeof(tname), "%s", tl[0].name);
        dav_nextcloud_trash_list_free(tl, tn);
        {
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/trashbin/alice/trash/%s", tname);
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/trashbin/alice/restore/%s",
                     tname);
            const char *hdrs[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
        }
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/collide.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(contains(&resp, "v2-new"));
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/files/alice/collide.txt (restored 1)", NULL, NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 200);
        CHECK(contains(&resp, "v1"));
        dav_response_free(&resp);
        /* negatives: root DELETE refused, restore MOVE to wrong
         * destination, reads on the restore area, wrong user */
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/", NULL, NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 403);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/no-such.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/trashbin/alice/restore/anything", NULL, NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/bob/trash", NULL, dep1, 1, &resp) ==
              DAV_ERR_NOSUPP);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/nope", NULL, dep1, 1, &resp) ==
              DAV_ERR_NOSUPP);
        dav_response_free(&resp);
        /* PUT into the trash area is not a thing */
        CHECK(nc_req("PUT", "/remote.php/dav/trashbin/alice/trash/x.d1", "y", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 405);
        dav_response_free(&resp);
        /* same-second collision naming: two deletes of same-named
         * files in different dirs within one second window */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/same1.txt", "1", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/same2.txt", "2", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/same1.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/same2.txt", NULL, NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 2);
        dav_nextcloud_trash_list_free(tl, tn);
        /* cleanup: leave the bin empty for later sections */
        CHECK(nc_req("DELETE", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        /* bare-root and subtree surface (coverage replay only runs
         * ctest, so the HTTP shapes live here too): the bare root
         * lists the two virtual collections, a trashed folder's
         * subtree PROPFINDs its children, named-prop and garbage
         * PROPFIND bodies answer, and the move-in suffix loop
         * resolves a same-second duplicate */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice", NULL, dep1, 1, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "/remote.php/dav/trashbin/alice/trash/"));
        CHECK(contains(&resp, "/remote.php/dav/trashbin/alice/restore/"));
        CHECK(!contains(&resp, "calendar-home-set"));
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice", NULL, dep0, 1, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "alice"));
        dav_response_free(&resp);
        /* named-prop body selection on the trash collection */
        {
            static const char *const prop_h[] = {"Depth: 1", "Content-Type: text/xml"};
            const char *body = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\" "
                               "xmlns:oc=\"http://nextcloud.org/ns\"><D:prop>"
                               "<nc:trashbin-filename xmlns:nc=\"http://nextcloud.org/ns\"/>"
                               "<D:displayname/></D:prop></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", body, prop_h, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            const char *pname = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                                "<D:propname/></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", pname, prop_h, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(!contains(&resp, "trashbin-filename>"));
            dav_response_free(&resp);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", "garbage", prop_h, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
        }
        /* Depth: infinity / garbage on the trash collection */
        {
            static const char *const dinf[] = {"Depth: infinity"};
            CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", NULL, dinf, 1,
                         &resp) == DAV_OK);
            CHECK(resp.status == 403);
            dav_response_free(&resp);
            static const char *const dbad[] = {"Depth: sideway"};
            CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", NULL, dbad, 1,
                         &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
        }
        /* trashed folder subtree + same-name same-second delete */
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/tdir2", NULL, NULL, 0, &resp) == DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/tdir2/a.txt", "a", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/tdir2/b.txt", "b", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/tdir2", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 1);
        snprintf(dname, sizeof(dname), "%s", tl[0].name);
        dav_nextcloud_trash_list_free(tl, tn);
        {
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/trashbin/alice/trash/%s", dname);
            CHECK(nc_req("PROPFIND", p, NULL, dep1, 1, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, "a.txt"));
            CHECK(contains(&resp, "b.txt"));
            /* the item row carries the trashbin props; the
             * children rows (a.txt/b.txt) do not: count prop
             * elements carrying the namespace prefix */
            {
                const char *txt = (const char *)resp.body.data;
                CHECK(txt != NULL);
                CHECK(contains(&resp, "trashbin-filename"));
                /* parse the two child rows and confirm neither
                 * carries the trashbin props */
                const char *cur = txt;
                int rows = 0, child_rows = 0;
                while (cur && (cur = strstr(cur, "<D:response>")) != NULL) {
                    const char *end = strstr(cur, "</D:response>");
                    CHECK(end != NULL);
                    const char *ah2 = strstr(cur, "/a.txt<");
                    const char *bh2 = strstr(cur, "/b.txt<");
                    bool is_child = (ah2 != NULL && ah2 < end) || (bh2 != NULL && bh2 < end);
                    const char *tp = strstr(cur, "trashbin-filename");
                    bool has_props = tp != NULL && tp < end;
                    if (is_child) {
                        child_rows++;
                        CHECK(!has_props);
                    } else {
                        /* the item row itself carries the props */
                        CHECK(has_props);
                    }
                    rows++;
                    cur = end + 13;
                }
                CHECK(rows == 3 && child_rows == 2);
            }
            dav_response_free(&resp);
            /* GET on a trashed collection is not a file read (the
             * store dispatch answers 403 for a collection GET) */
            CHECK(nc_req("GET", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 403);
            dav_response_free(&resp);
        }
        /* second trashed tdir2 in the same second takes the -1
         * suffix name; across a second tick the name differs by
         * its epoch instead, so accept either distinct shape */
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/tdir2", NULL, NULL, 0, &resp) == DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/tdir2/a.txt", "a2", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/tdir2", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 2);
        {
            bool saw_unsuffixed = false, saw_suffixed = false;
            for (size_t i = 0; i < tn; i++) {
                const char *nm = tl[i].name;
                size_t nl2 = strlen(nm);
                if (nl2 > 2 && nm[nl2 - 2] == '-' && nm[nl2 - 1] >= '0' && nm[nl2 - 1] <= '9')
                    saw_suffixed = true;
                else
                    saw_unsuffixed = true;
            }
            /* same-second collision suffixes one item; a tick
             * between the deletes leaves both unsuffixed */
            CHECK(saw_unsuffixed && (saw_suffixed || tn == 2));
        }
        dav_nextcloud_trash_list_free(tl, tn);
        /* MOVE from the trash collection to a non-restore target */
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        snprintf(dname, sizeof(dname), "%s", tl[0].name);
        dav_nextcloud_trash_list_free(tl, tn);
        {
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/trashbin/alice/trash/%s", dname);
            snprintf(dsth, sizeof(dsth),
                     "Destination: "
                     "http://example.com/remote.php/dav/files/alice/%s",
                     dname);
            const char *hdrs[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* DELETE with a sub-path under an item is refused */
            char sub[DAV_MAX_PATH + 256];
            snprintf(sub, sizeof(sub), "%s/inner", src);
            CHECK(nc_req("DELETE", sub, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* MKCOL/PROPPATCH on the trash collection */
            CHECK(nc_req("MKCOL", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 405);
            dav_response_free(&resp);
            CHECK(nc_req("PROPPATCH", "/remote.php/dav/trashbin/alice/trash", "<x/>", NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 405);
            dav_response_free(&resp);
            /* restore area: MOVE/PUT shapes */
            CHECK(nc_req("MOVE", "/remote.php/dav/trashbin/alice/restore/x", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 405);
            dav_response_free(&resp);
        }
        /* empty the bin again */
        {
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/trashbin/alice/trash/%s", dname);
            CHECK(nc_req("DELETE", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
        }
        CHECK(nc_req("DELETE", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 204);
        dav_response_free(&resp);
        CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
        CHECK(tn == 0);
        dav_nextcloud_trash_list_free(tl, tn);
        /* malformed meta sidecars and orphan items read as absent
         * (list skips them; resolve answers 1): hand-craft a meta
         * with an unknown key of each JSON shape plus defaults,
         * a damaged meta, and an item with no meta at all */
        {
            const char *root = g_dir;
            char mdir[DAV_MAX_PATH], fdir[DAV_MAX_PATH], path[DAV_MAX_PATH + 512];
            snprintf(mdir, sizeof(mdir), "%s/.alldav.d/trashbin/meta", root);
            snprintf(fdir, sizeof(fdir), "%s/.alldav.d/trashbin/files", root);
            /* unknown-key variants + missing optional fields */
            snprintf(path, sizeof(path), "%s/orphan.d1700000000.json", mdir);
            FILE *mf = fopen(path, "w");
            CHECK(mf != NULL);
            fputs("{\"location\":\"/gone.txt\",\"future\":{\"a\":[1,2,"
                  "{\"b\":\"x,y}z\"}]},\"note\":\"a\\\"b\",\"n\":42,"
                  "\"deletionTime\":1700000000}\n",
                  mf);
            fclose(mf);
            snprintf(path, sizeof(path), "%s/orphan.d1700000000", fdir);
            mf = fopen(path, "w");
            CHECK(mf != NULL);
            fputs("orphan-body", mf);
            fclose(mf);
            /* damaged meta */
            snprintf(path, sizeof(path), "%s/damaged.d1700000000.json", mdir);
            mf = fopen(path, "w");
            CHECK(mf != NULL);
            fputs("{\"location\":", mf);
            fclose(mf);
            snprintf(path, sizeof(path), "%s/damaged.d1700000000", fdir);
            mf = fopen(path, "w");
            CHECK(mf != NULL);
            fputs("damaged-body", mf);
            fclose(mf);
            /* meta-less item file */
            snprintf(path, sizeof(path), "%s/meta-less.d1700000000", fdir);
            mf = fopen(path, "w");
            CHECK(mf != NULL);
            fputs("no-meta", mf);
            fclose(mf);
            /* invalid name in the files dir (skipped by list) */
            snprintf(path, sizeof(path), "%s/stray.txt", fdir);
            mf = fopen(path, "w");
            CHECK(mf != NULL);
            fputs("stray", mf);
            fclose(mf);
            /* list: only the well-formed unknown-key item is live */
            CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
            CHECK(tn == 1);
            CHECK(tl[0].location && strcmp(tl[0].location, "/gone.txt") == 0);
            CHECK(tl[0].deleted_by && tl[0].deleted_by[0] == '\0');
            CHECK(tl[0].file_id && tl[0].file_id[0] == '\0');
            dav_nextcloud_trash_list_free(tl, tn);
            /* resolve agrees for each shape */
            {
                dav_nc_trash_item_t one;
                CHECK(dav_nextcloud_trash_resolve(g_store, "orphan.d1700000000", &one) == 0);
                CHECK(one.location && strcmp(one.location, "/gone.txt") == 0);
                dav_nextcloud_trash_item_free(&one);
                CHECK(dav_nextcloud_trash_resolve(g_store, "damaged.d1700000000", &one) == 1);
                CHECK(dav_nextcloud_trash_resolve(g_store, "meta-less.d1700000000", &one) == 1);
                CHECK(dav_nextcloud_trash_resolve(g_store, ".hidden.d1", &one) == 1);
                CHECK(dav_nextcloud_trash_resolve(g_store, "noepoch", &one) == 1);
                CHECK(dav_nextcloud_trash_resolve(g_store, "x.d0", &one) == 1);
                CHECK(dav_nextcloud_trash_resolve(g_store, "x.d12junk", &one) == 1);
                CHECK(dav_nextcloud_trash_resolve(g_store, "x.d12-", &one) == 1);
            }
            /* the unknown-key item still serves through the mount */
            CHECK(nc_req("GET", "/remote.php/dav/trashbin/alice/trash/orphan.d1700000000", NULL,
                         NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "orphan-body"));
            dav_response_free(&resp);
            /* props builder with empty deleted_by falls back to a
             * bare /files prefix (unit-level branch) */
            {
                dav_nc_trash_item_t synth;
                memset(&synth, 0, sizeof(synth));
                synth.name = (char *)"plain.d1700000000";
                synth.location = (char *)"/plain.txt";
                synth.deleted_by = (char *)"";
                synth.deletion_time = 1700000000;
                dav_prop_list_t all;
                dav_props_init(&all);
                CHECK(dav_nextcloud_trash_put_response(&all, &synth) == 0);
                bool saw_plain = false;
                for (size_t i = 0; i < all.nprops; i++) {
                    if (strcmp(all.props[i].local, "trashbin-original-location") == 0 &&
                        all.props[i].value && strcmp(all.props[i].value, "/files/plain.txt") == 0)
                        saw_plain = true;
                }
                CHECK(saw_plain);
                dav_props_free(&all);
                synth.location = NULL;
                dav_props_init(&all);
                CHECK(dav_nextcloud_trash_put_response(&all, &synth) == 0);
                dav_props_free(&all);
            }
            /* Bread-and-butter cleanup through the API surface */
            CHECK(nc_req("DELETE", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
            /* hand-crafted metas exercising the parser's generic
             * skip/value branches (damaged = absent everywhere) */
            {
                static const char *const metas[][2] = {
                    /* truncated key string */
                    {"t1.d1700000000", "{\"locat"},
                    /* empty object: missing location is damage */
                    {"t2.d1700000000", "{}"},
                    /* missing colon after a known key */
                    {"t3.d1700000000", "{\"location\" \"/x.txt\"}"},
                    /* non-string location value */
                    {"t4.d1700000000", "{\"location\":5}"},
                    /* non-numeric deletionTime */
                    {"t5.d1700000000", "{\"location\":\"/x.txt\",\"deletionTime\":\"soon\"}"},
                    /* deletionTime overflow */
                    {"t6.d1700000000",
                     "{\"location\":\"/x.txt\",\"deletionTime\":999999999999999999999}"},
                    /* unknown key with unterminated string */
                    {"t7.d1700000000", "{\"location\":\"/x.txt\",\"u\":\"abc}"},
                    /* unknown container kinds in one meta (string
                     * with escapes, nested arrays/objects, bare
                     * literal) followed by valid fields: live */
                    {"t16.d1700000000",
                     "{\"location\":\"/x.txt\",\"s\":\"a\\\"b\\\\c\","
                     "\"arr\":[{\"k\":\"v\"},[1,2],\"x,y\"],\"obj\":{\"n\":true},"
                     "\"num\":-3.5,\"deletionTime\":1700000000}"},
                    /* unknown string at EOF without closing quote */
                    {"t17.d1700000000", "{\"u\":\"abc"},
                    /* unknown container at EOF unbalanced */
                    {"t18.d1700000000", "{\"u\":[1,2"},
                    /* unknown bare value running to '}' then junk */
                    {"t19.d1700000000", "{\"u\":tru,"},
                    /* unknown key with value at EOF (skip hits end) */
                    {"t20.d1700000000", "{\"u\":"},
                    /* non-object document and empty file */
                    {"t24.d1700000000", "[1,2]"},
                    {"t25.d1700000000", ""},
                    {"t26.d1700000000", "  \n  "},
                    /* known key with non-string value, numeric
                     * deletionTime with trailing junk, missing
                     * colon on a later key */
                    {"t27.d1700000000", "{\"deletedBy\":true}"},
                    {"t28.d1700000000", "{\"location\":\"/x.txt\",\"deletionTime\":12x}"},
                    /* valid location then EOF where ','/'}' expected */
                    {"t21.d1700000000", "{\"location\":\"/x.txt\""},
                    /* escape inside a skipped string: backslash then
                     * quote keeps the string open to a later close,
                     * with a second backslash pair: still live when
                     * known fields follow */
                    {"t22.d1700000000", "{\"s\":\"a\\\\\\\"b\",\"location\":\"/x.txt\","
                                        "\"deletionTime\":1700000000}"},
                    /* empty string and empty containers as unknowns */
                    {"t23.d1700000000", "{\"location\":\"/x.txt\",\"e\":\"\",\"o\":{},\"a\":[],"
                                        "\"deletionTime\":1700000001}"},
                    /* unknown key with unbalanced container */
                    {"t8.d1700000000", "{\"location\":\"/x.txt\",\"u\":[1,2}"},
                    /* unknown key then EOF */
                    {"t9.d1700000000", "{\"location\":\"/x.txt\",\"u\":1"},
                    /* lone invalid name shapes */
                    {"t10.d", ""},
                    {"t11.d99999999999999999999999999", ""},
                    {"t12.d5-0", ""},
                    {"t13.d5-x", ""},
                    {".t14.d5", ""},
                    {"t15.d5junk", ""},
                };
                for (size_t mi = 0; mi < sizeof(metas) / sizeof(metas[0]); mi++) {
                    snprintf(path, sizeof(path), "%s/%s.json", mdir, metas[mi][0]);
                    mf = fopen(path, "w");
                    CHECK(mf != NULL);
                    fputs(metas[mi][1], mf);
                    fclose(mf);
                    snprintf(path, sizeof(path), "%s/%s", fdir, metas[mi][0]);
                    mf = fopen(path, "w");
                    CHECK(mf != NULL);
                    fputs("x", mf);
                    fclose(mf);
                    dav_nc_trash_item_t one;
                    int rr = dav_nextcloud_trash_resolve(g_store, metas[mi][0], &one);
                    if (strcmp(metas[mi][0], "t16.d1700000000") == 0 ||
                        strcmp(metas[mi][0], "t22.d1700000000") == 0 ||
                        strcmp(metas[mi][0], "t23.d1700000000") == 0) {
                        /* every unknown-kind value skips cleanly and
                         * the known fields land */
                        CHECK(rr == 0);
                        CHECK(one.location && strcmp(one.location, "/x.txt") == 0);
                        CHECK(one.deletion_time == 1700000000 || one.deletion_time == 1700000001);
                        dav_nextcloud_trash_item_free(&one);
                    } else {
                        CHECK(rr == 1);
                    }
                }
                /* meta with all-string values but no deletionTime:
                 * location present, deletion_time defaults 0 ->
                 * damage by the parser's rule */
                snprintf(path, sizeof(path), "%s/notime.d1700000000.json", mdir);
                mf = fopen(path, "w");
                CHECK(mf != NULL);
                fputs("{\"location\":\"/x.txt\"}", mf);
                fclose(mf);
                snprintf(path, sizeof(path), "%s/notime.d1700000000", fdir);
                mf = fopen(path, "w");
                CHECK(mf != NULL);
                fputs("x", mf);
                fclose(mf);
                {
                    dav_nc_trash_item_t one;
                    CHECK(dav_nextcloud_trash_resolve(g_store, "notime.d1700000000", &one) == 1);
                }
                /* a meta that is a directory: fopen succeeds on
                 * POSIX but the first fread fails with EISDIR, so
                 * resolve reports the IO error (-1), never a live
                 * item */
                {
                    char dpath[DAV_MAX_PATH + 512];
                    snprintf(dpath, sizeof(dpath), "%s/dmeta.d1700000000.json", mdir);
                    CHECK(mkdir(dpath, 0755) == 0);
                    snprintf(path, sizeof(path), "%s/dmeta.d1700000000", fdir);
                    mf = fopen(path, "w");
                    CHECK(mf != NULL);
                    fputs("x", mf);
                    fclose(mf);
                    dav_nc_trash_item_t one;
                    CHECK(dav_nextcloud_trash_resolve(g_store, "dmeta.d1700000000", &one) == -1);
                }
                /* NULL-argument guards on the public surface */
                {
                    dav_nc_trash_item_t one;
                    CHECK(dav_nextcloud_trash_resolve(NULL, "x.d1", &one) == -1);
                    CHECK(dav_nextcloud_trash_resolve(g_store, NULL, &one) == -1);
                    dav_nc_trash_item_t *arr = NULL;
                    size_t nn = 0;
                    CHECK(dav_nextcloud_trash_list(NULL, &arr, &nn) == -1);
                    CHECK(dav_nextcloud_trash_list(g_store, NULL, &nn) == -1);
                    CHECK(dav_nextcloud_trash_list(g_store, &arr, NULL) == -1);
                    dav_nextcloud_trash_item_free(NULL);
                    dav_nextcloud_trash_list_free(NULL, 0);
                    CHECK(dav_nextcloud_trash_put_response(NULL, NULL) == -1);
                    dav_prop_list_t all;
                    dav_props_init(&all);
                    CHECK(dav_nextcloud_trash_put_response(&all, NULL) == -1);
                    dav_props_free(&all);
                }
                /* suffix parse in the props builder: a name whose
                 * ".d" segment is not a valid epoch keeps the
                 * location basename; a "-k" suffix strips */
                {
                    dav_nc_trash_item_t synth;
                    memset(&synth, 0, sizeof(synth));
                    synth.location = (char *)"/sub/dir/file.txt";
                    synth.deleted_by = (char *)"alice";
                    synth.deletion_time = 1700000000;
                    dav_prop_list_t all;
                    /* name with no .d epoch: filename from location */
                    synth.name = (char *)"plainname";
                    dav_props_init(&all);
                    CHECK(dav_nextcloud_trash_put_response(&all, &synth) == 0);
                    bool saw_fn = false;
                    for (size_t i = 0; i < all.nprops; i++)
                        if (strcmp(all.props[i].local, "trashbin-filename") == 0 &&
                            all.props[i].value && strcmp(all.props[i].value, "file.txt") == 0)
                            saw_fn = true;
                    CHECK(saw_fn);
                    dav_props_free(&all);
                    /* ".data" prefix: .d followed by non-digit */
                    synth.name = (char *)"file.data";
                    dav_props_init(&all);
                    CHECK(dav_nextcloud_trash_put_response(&all, &synth) == 0);
                    saw_fn = false;
                    for (size_t i = 0; i < all.nprops; i++)
                        if (strcmp(all.props[i].local, "trashbin-filename") == 0 &&
                            all.props[i].value && strcmp(all.props[i].value, "file.data") == 0)
                            saw_fn = true;
                    /* ".data": 'a' is not a digit, so the strip loop
                     * must not fire; filename stays the location
                     * basename unless a valid .d<epoch> tail exists */
                    CHECK(!saw_fn);
                    dav_props_free(&all);
                    /* collision suffix "-2" strips cleanly */
                    synth.name = (char *)"file.txt.d1700000000-2";
                    dav_props_init(&all);
                    CHECK(dav_nextcloud_trash_put_response(&all, &synth) == 0);
                    saw_fn = false;
                    for (size_t i = 0; i < all.nprops; i++)
                        if (strcmp(all.props[i].local, "trashbin-filename") == 0 &&
                            all.props[i].value && strcmp(all.props[i].value, "file.txt") == 0)
                            saw_fn = true;
                    CHECK(saw_fn);
                    dav_props_free(&all);
                    synth.name = NULL;
                    dav_props_init(&all);
                    CHECK(dav_nextcloud_trash_put_response(&all, &synth) == 0);
                    dav_props_free(&all);
                }
                /* restore collision x2: both the recorded path and
                 * "(restored 1)" are taken, so restore lands at
                 * "(restored 2)" (covers the collision loop's
                 * continue-with-next-k path) */
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/coll2.txt", "old", NULL, 0,
                             &resp) == DAV_OK);
                dav_response_free(&resp);
                CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/coll2.txt", NULL, NULL, 0,
                             &resp) == DAV_OK);
                CHECK(resp.status == 204);
                dav_response_free(&resp);
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/coll2.txt", "newer", NULL, 0,
                             &resp) == DAV_OK);
                dav_response_free(&resp);
                CHECK(nc_req("PUT", "/remote.php/dav/files/alice/coll2.txt (restored 1)", "r1",
                             NULL, 0, &resp) == DAV_OK);
                dav_response_free(&resp);
                CHECK(dav_nextcloud_trash_list(g_store, &tl, &tn) == 0);
                CHECK(tn >= 1);
                {
                    char cname[DAV_MAX_PATH];
                    cname[0] = '\0';
                    for (size_t i = 0; i < tn; i++)
                        if (tl[i].location && strcmp(tl[i].location, "/coll2.txt") == 0)
                            snprintf(cname, sizeof(cname), "%s", tl[i].name);
                    CHECK(cname[0] != '\0');
                    char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
                    snprintf(src, sizeof(src), "/remote.php/dav/trashbin/alice/trash/%s", cname);
                    snprintf(dsth, sizeof(dsth),
                             "Destination: "
                             "http://example.com/remote.php/dav/trashbin/alice/restore/%s",
                             cname);
                    const char *hdrs[1] = {dsth};
                    CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                }
                dav_nextcloud_trash_list_free(tl, tn);
                CHECK(nc_req("GET", "/remote.php/dav/files/alice/coll2.txt (restored 2)", NULL,
                             NULL, 0, &resp) == DAV_OK);
                CHECK(resp.status == 200);
                CHECK(contains(&resp, "old"));
                dav_response_free(&resp);
                /* name parser surface (epoch/base extraction and
                 * the rejection shapes the meta parser relies on) */
                {
                    char base[128];
                    int64_t ep = 0;
                    CHECK(dav_nextcloud_trash_name_parse("file.txt.d1700000000", base, sizeof(base),
                                                         &ep) == 1);
                    CHECK(strcmp(base, "file.txt") == 0);
                    CHECK(ep == 1700000000);
                    CHECK(dav_nextcloud_trash_name_parse("file.txt.d1700000000-3", base,
                                                         sizeof(base), &ep) == 1);
                    CHECK(strcmp(base, "file.txt") == 0);
                    CHECK(ep == 1700000000);
                    CHECK(dav_nextcloud_trash_name_parse("x.d42", NULL, 0, &ep) == 1);
                    CHECK(ep == 42);
                    CHECK(dav_nextcloud_trash_name_parse("x.d42", base, sizeof(base), NULL) == 1);
                    CHECK(dav_nextcloud_trash_name_parse("x.d42", base, 1, NULL) == 0);
                    CHECK(dav_nextcloud_trash_name_parse(NULL, base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("", base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse(".x.d42", base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("nodot", base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("x.d", base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("x.d0", base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("x.d-5", base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("x.d99999999999999999999999", base,
                                                         sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("x.d5-", base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("x.d5-0", base, sizeof(base), &ep) == 0);
                    CHECK(dav_nextcloud_trash_name_parse("x.d5-junk", base, sizeof(base), &ep) ==
                          0);
                    CHECK(dav_nextcloud_trash_name_parse("x.d5junk", base, sizeof(base), &ep) == 0);
                    /* first ".d" wins: a base containing ".d" splits
                     * at the first one whose tail parses */
                    CHECK(dav_nextcloud_trash_name_parse("a.d5.d42", base, sizeof(base), &ep) == 0);
                }
                /* PROPFIND on an item whose store entry vanished
                 * after resolve (stat fails -> 404 row) and on a
                 * non-propfind XML root (400) */
                {
                    /* orphan item still on disk from the earlier
                     * hand-crafted set? recreate one cleanly */
                    snprintf(path, sizeof(path), "%s/ghost.d1700000000.json", mdir);
                    mf = fopen(path, "w");
                    CHECK(mf != NULL);
                    fputs("{\"location\":\"/ghost.txt\","
                          "\"deletionTime\":1700000000}\n",
                          mf);
                    fclose(mf);
                    snprintf(path, sizeof(path), "%s/ghost.d1700000000", fdir);
                    mf = fopen(path, "w");
                    CHECK(mf != NULL);
                    fputs("ghost", mf);
                    fclose(mf);
                    /* remove the item file only: resolve now says
                     * absent, PROPFIND answers 404 */
                    CHECK(unlink(path) == 0);
                    CHECK(nc_req("PROPFIND",
                                 "/remote.php/dav/trashbin/alice/trash/ghost.d1700000000", NULL,
                                 dep0, 1, &resp) == DAV_OK);
                    CHECK(resp.status == 404);
                    dav_response_free(&resp);
                    /* GET on the same ghost item: resolve absent 404 */
                    CHECK(nc_req("GET", "/remote.php/dav/trashbin/alice/trash/ghost.d1700000000",
                                 NULL, NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 404);
                    dav_response_free(&resp);
                    /* allprop selection on the trash collection */
                    {
                        static const char *const prop_h[] = {"Depth: 0", "Content-Type: text/xml"};
                        const char *allprop =
                            "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                            "<D:allprop/></D:propfind>";
                        CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", allprop,
                                     prop_h, 2, &resp) == DAV_OK);
                        CHECK(resp.status == 207);
                        dav_response_free(&resp);
                        const char *badroot =
                            "<?xml version=\"1.0\"?>\n<D:banana xmlns:D=\"DAV:\"/>";
                        CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", badroot,
                                     prop_h, 2, &resp) == DAV_OK);
                        CHECK(resp.status == 400);
                        dav_response_free(&resp);
                        /* GET on the trash collection itself (no
                         * item) is a refused read with Allow */
                        CHECK(nc_req("GET", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0,
                                     &resp) == DAV_OK);
                        CHECK(resp.status == 405);
                        dav_response_free(&resp);
                        /* restore of a missing item: MOVE without a
                         * Destination is refused (400 shape) */
                        CHECK(nc_req("MOVE",
                                     "/remote.php/dav/trashbin/alice/trash/ghost.d1700000000", NULL,
                                     NULL, 0, &resp) == DAV_OK);
                        CHECK(resp.status == 400);
                        dav_response_free(&resp);
                        /* restore via a proper Destination header
                         * shape is covered by the main flow above;
                         * here the ghost item is absent, so the
                         * resolve inside restore answers 404 */
                        {
                            char src2[DAV_MAX_PATH], dsth2[DAV_MAX_PATH];
                            snprintf(src2, sizeof(src2),
                                     "/remote.php/dav/trashbin/alice/trash/ghost.d1700000000");
                            snprintf(dsth2, sizeof(dsth2),
                                     "Destination: "
                                     "http://example.com/remote.php/dav/trashbin/alice/restore/"
                                     "ghost.d1700000000");
                            const char *hdrs2[1] = {dsth2};
                            CHECK(nc_req("MOVE", src2, NULL, hdrs2, 1, &resp) == DAV_OK);
                            CHECK(resp.status == 404);
                            dav_response_free(&resp);
                        }
                        /* PROPPATCH on a trash item */
                        CHECK(nc_req("PROPPATCH",
                                     "/remote.php/dav/trashbin/alice/trash/ghost.d1700000000",
                                     "<x/>", NULL, 0, &resp) == DAV_OK);
                        CHECK(resp.status == 405);
                        dav_response_free(&resp);
                    }
                }
                /* sidecar relocate EXDEV fallback: point the trash
                 * sidecar parent (.alldav.d under files/) at
                 * /dev/shm (a different mount) so rename() across
                 * mounts fails EXDEV and the copy fallback runs;
                 * the item must still trash and restore with its
                 * content (and sidecar bytes) intact */
                {
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/exdev.txt", "exdev-body", NULL,
                                 0, &resp) == DAV_OK);
                    dav_response_free(&resp);
                    /* dead prop so the sidecar relocate exercises
                     * its cross-device copy fallback */
                    {
                        const char *ppx =
                            "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\">"
                            "<D:set><D:prop><X:a xmlns:X=\"urn:x\">xv</X:a></D:prop></D:set>"
                            "</D:propertyupdate>";
                        CHECK(nc_req("PROPPATCH", "/remote.php/dav/files/alice/exdev.txt", ppx,
                                     NULL, 0, &resp) == DAV_OK);
                        dav_response_free(&resp);
                    }
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/exdev.txt", NULL, dep0, 1,
                                 &resp) == DAV_OK);
                    dav_response_free(&resp);
                    char edst[DAV_MAX_PATH + 512];
                    snprintf(edst, sizeof(edst), "%s/.alldav.d/trashbin/files/.alldav.d", g_dir);
                    char ecmd[DAV_MAX_PATH * 3];
                    char xdir[512];
                    snprintf(xdir, sizeof(xdir), "/dev/shm/alldav-nc-xdev-%ld", (long)getpid());
                    snprintf(ecmd, sizeof(ecmd), "rm -rf %s %s && mkdir %s && ln -s %s %s", edst,
                             xdir, xdir, xdir, edst);
                    if (geteuid() != 0 && system(ecmd) == 0) {
                        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/exdev.txt", NULL, NULL,
                                     0, &resp) == DAV_OK);
                        CHECK(resp.status == 204);
                        dav_response_free(&resp);
                        dav_nc_trash_item_t *el = NULL;
                        size_t en = 0;
                        CHECK(dav_nextcloud_trash_list(g_store, &el, &en) == 0);
                        char ename[DAV_MAX_PATH];
                        ename[0] = '\0';
                        for (size_t i = 0; i < en; i++)
                            if (el[i].location && strcmp(el[i].location, "/exdev.txt") == 0)
                                snprintf(ename, sizeof(ename), "%s", el[i].name);
                        dav_nextcloud_trash_list_free(el, en);
                        CHECK(ename[0] != '\0');
                        char esrc[DAV_MAX_PATH], edsth[DAV_MAX_PATH];
                        snprintf(esrc, sizeof(esrc), "/remote.php/dav/trashbin/alice/trash/%s",
                                 ename);
                        snprintf(edsth, sizeof(edsth),
                                 "Destination: "
                                 "http://example.com/remote.php/dav/trashbin/alice/restore/%s",
                                 ename);
                        const char *ehdrs[1] = {edsth};
                        CHECK(nc_req("MOVE", esrc, NULL, ehdrs, 1, &resp) == DAV_OK);
                        CHECK(resp.status == 201);
                        dav_response_free(&resp);
                        CHECK(nc_req("GET", "/remote.php/dav/files/alice/exdev.txt", NULL, NULL, 0,
                                     &resp) == DAV_OK);
                        CHECK(resp.status == 200);
                        CHECK(contains(&resp, "exdev-body"));
                        dav_response_free(&resp);
                        snprintf(ecmd, sizeof(ecmd), "rm %s; rm -rf %s", edst, xdir);
                        CHECK(system(ecmd) == 0);
                    }
                }
                /* meta-write failure rollback: make the meta dir
                 * read-only so nc_trash_meta_write fails (fopen of
                 * the temp sidecar fails) after the item rename;
                 * the item must roll back home and DELETE falls
                 * through to permanent delete, leaving no trash */
                if (geteuid() != 0) {
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/rollback.txt", "rb-body", NULL,
                                 0, &resp) == DAV_OK);
                    dav_response_free(&resp);
                    char mro[DAV_MAX_PATH + 512];
                    snprintf(mro, sizeof(mro), "%s/.alldav.d/trashbin/meta", g_dir);
                    CHECK(chmod(mro, 0500) == 0);
                    CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/rollback.txt", NULL, NULL,
                                 0, &resp) == DAV_OK);
                    CHECK(chmod(mro, 0700) == 0);
                    /* permanent-delete fallback removed it either way */
                    CHECK(resp.status == 204);
                    dav_response_free(&resp);
                    CHECK(nc_req("GET", "/remote.php/dav/files/alice/rollback.txt", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 404);
                    dav_response_free(&resp);
                    dav_nc_trash_item_t *rl = NULL;
                    size_t rn = 0;
                    CHECK(dav_nextcloud_trash_list(g_store, &rl, &rn) == 0);
                    for (size_t i = 0; i < rn; i++)
                        CHECK(!(rl[i].location && strcmp(rl[i].location, "/rollback.txt") == 0));
                    dav_nextcloud_trash_list_free(rl, rn);
                    /* restore-rename failure: trash a file, then
                     * make its recorded parent a regular file so
                     * ensure_parents+rename fail on restore */
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/rfail.txt", "rf", NULL, 0,
                                 &resp) == DAV_OK);
                    dav_response_free(&resp);
                    CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/rfail.txt", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 204);
                    dav_response_free(&resp);
                    dav_nc_trash_item_t *rfl = NULL;
                    size_t rfn = 0;
                    CHECK(dav_nextcloud_trash_list(g_store, &rfl, &rfn) == 0);
                    char rfname[DAV_MAX_PATH];
                    rfname[0] = '\0';
                    for (size_t i = 0; i < rfn; i++)
                        if (rfl[i].location && strcmp(rfl[i].location, "/rfail.txt") == 0)
                            snprintf(rfname, sizeof(rfname), "%s", rfl[i].name);
                    dav_nextcloud_trash_list_free(rfl, rfn);
                    CHECK(rfname[0] != '\0');
                    {
                        char rsrc[DAV_MAX_PATH + 128], rdsth[DAV_MAX_PATH + 128];
                        snprintf(rsrc, sizeof(rsrc), "/remote.php/dav/trashbin/alice/trash/%s",
                                 rfname);
                        snprintf(rdsth, sizeof(rdsth),
                                 "Destination: "
                                 "http://example.com/remote.php/dav/trashbin/alice/restore/%s",
                                 rfname);
                        const char *rhdrs[1] = {rdsth};
                        /* destination parent (store root) stays
                         * writable, so restore normally succeeds;
                         * then trash again and block by replacing
                         * the destination path with a directory */
                        CHECK(nc_req("MOVE", rsrc, NULL, rhdrs, 1, &resp) == DAV_OK);
                        CHECK(resp.status == 201);
                        dav_response_free(&resp);
                        CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/rfail.txt", NULL, NULL,
                                     0, &resp) == DAV_OK);
                        dav_response_free(&resp);
                        dav_nc_trash_item_t *rfl2 = NULL;
                        size_t rfn2 = 0;
                        CHECK(dav_nextcloud_trash_list(g_store, &rfl2, &rfn2) == 0);
                        char rfname2[DAV_MAX_PATH];
                        rfname2[0] = '\0';
                        for (size_t i = 0; i < rfn2; i++)
                            if (rfl2[i].location && strcmp(rfl2[i].location, "/rfail.txt") == 0)
                                snprintf(rfname2, sizeof(rfname2), "%s", rfl2[i].name);
                        dav_nextcloud_trash_list_free(rfl2, rfn2);
                        CHECK(rfname2[0] != '\0');
                        char rblock[DAV_MAX_PATH + 512];
                        snprintf(rblock, sizeof(rblock), "%s/rfail.txt", g_dir);
                        CHECK(mkdir(rblock, 0755) == 0);
                        char rsrc2[DAV_MAX_PATH + 128], rdsth2[DAV_MAX_PATH + 128];
                        snprintf(rsrc2, sizeof(rsrc2), "/remote.php/dav/trashbin/alice/trash/%s",
                                 rfname2);
                        snprintf(rdsth2, sizeof(rdsth2),
                                 "Destination: "
                                 "http://example.com/remote.php/dav/trashbin/alice/restore/%s",
                                 rfname2);
                        const char *rhdrs2[1] = {rdsth2};
                        CHECK(nc_req("MOVE", rsrc2, NULL, rhdrs2, 1, &resp) == DAV_OK);
                        /* collision branch: "(restored 1)" is free */
                        CHECK(resp.status == 201);
                        dav_response_free(&resp);
                        CHECK(rmdir(rblock) == 0);
                    }
                }
                /* empty-bin list failure: unreadable files/ makes
                 * nc_trash_empty answer 500 through its list gate;
                 * propfind depth-1 on the collection takes the
                 * failed branch too (207 with no members, or 500) */
                if (geteuid() != 0) {
                    char fro[DAV_MAX_PATH + 512];
                    snprintf(fro, sizeof(fro), "%s/.alldav.d/trashbin/files", g_dir);
                    CHECK(chmod(fro, 0000) == 0);
                    CHECK(nc_req("DELETE", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 500);
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND", "/remote.php/dav/trashbin/alice/trash", NULL, dep1, 1,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 207 || resp.status == 500);
                    dav_response_free(&resp);
                    CHECK(chmod(fro, 0700) == 0);
                }
                /* meta as a directory: fopen succeeds, read fails
                 * with EISDIR; resolve reports the IO error */
                {
                    char dpath[DAV_MAX_PATH + 512];
                    snprintf(dpath, sizeof(dpath), "%s/dmeta.d1700000001.json", mdir);
                    CHECK(mkdir(dpath, 0755) == 0);
                    snprintf(path, sizeof(path), "%s/dmeta.d1700000001", fdir);
                    mf = fopen(path, "w");
                    CHECK(mf != NULL);
                    fputs("x", mf);
                    fclose(mf);
                    dav_nc_trash_item_t one;
                    CHECK(dav_nextcloud_trash_resolve(g_store, "dmeta.d1700000001", &one) == -1);
                }
                /* propfind on an item subtree entry below the item
                 * row itself (covers the child-row rendering and
                 * its slash truncation): thrash a folder, then
                 * Depth:1 the item and Depth:0 a child path */
                {
                    CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/tdirX", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    dav_response_free(&resp);
                    CHECK(nc_req("PUT", "/remote.php/dav/files/alice/tdirX/inner.txt", "in", NULL,
                                 0, &resp) == DAV_OK);
                    dav_response_free(&resp);
                    CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/tdirX", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 204);
                    dav_response_free(&resp);
                    dav_nc_trash_item_t *xl = NULL;
                    size_t xn = 0;
                    CHECK(dav_nextcloud_trash_list(g_store, &xl, &xn) == 0);
                    char xname[DAV_MAX_PATH];
                    xname[0] = '\0';
                    for (size_t i = 0; i < xn; i++)
                        if (xl[i].location && strcmp(xl[i].location, "/tdirX") == 0)
                            snprintf(xname, sizeof(xname), "%s", xl[i].name);
                    dav_nextcloud_trash_list_free(xl, xn);
                    CHECK(xname[0] != '\0');
                    char xp[DAV_MAX_PATH];
                    snprintf(xp, sizeof(xp), "/remote.php/dav/trashbin/alice/trash/%s", xname);
                    CHECK(nc_req("PROPFIND", xp, NULL, dep1, 1, &resp) == DAV_OK);
                    CHECK(resp.status == 207);
                    CHECK(contains(&resp, "inner.txt"));
                    dav_response_free(&resp);
                    snprintf(xp, sizeof(xp), "/remote.php/dav/trashbin/alice/trash/%s/inner.txt",
                             xname);
                    CHECK(nc_req("PROPFIND", xp, NULL, dep0, 1, &resp) == DAV_OK);
                    CHECK(resp.status == 207);
                    dav_response_free(&resp);
                    /* restore the folder so the final sweep below
                     * sees a clean bin */
                    char xsrc[DAV_MAX_PATH + 128], xdst[DAV_MAX_PATH + 128];
                    snprintf(xsrc, sizeof(xsrc), "/remote.php/dav/trashbin/alice/trash/%s", xname);
                    snprintf(xdst, sizeof(xdst),
                             "Destination: "
                             "http://example.com/remote.php/dav/trashbin/alice/restore/%s",
                             xname);
                    const char *xhdrs[1] = {xdst};
                    CHECK(nc_req("MOVE", xsrc, NULL, xhdrs, 1, &resp) == DAV_OK);
                    CHECK(resp.status == 201);
                    dav_response_free(&resp);
                    CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/tdirX", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 204);
                    dav_response_free(&resp);
                }
                /* final sweep: every hand-crafted orphan empties */
                CHECK(nc_req("DELETE", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0,
                             &resp) == DAV_OK);
                CHECK(resp.status == 204);
                dav_response_free(&resp);
                /* nested child PROPFIND below a trashed folder item
                 * (the slash-truncation + child-row rendering), and
                 * a directory meta driving resolve to -1 through
                 * the dispatch layer (500 shape) */
                {
                    /* hand-crafted folder item with a child */
                    snprintf(path, sizeof(path), "%s/nest.d1700000002", fdir);
                    char ncmd[DAV_MAX_PATH * 2];
                    snprintf(ncmd, sizeof(ncmd), "mkdir -p %s", path);
                    CHECK(system(ncmd) == 0);
                    snprintf(path, sizeof(path), "%s/nest.d1700000002/inner.txt", fdir);
                    mf = fopen(path, "w");
                    CHECK(mf != NULL);
                    fputs("inner-body", mf);
                    fclose(mf);
                    snprintf(path, sizeof(path), "%s/nest.d1700000002.json", mdir);
                    mf = fopen(path, "w");
                    CHECK(mf != NULL);
                    fputs("{\"location\":\"/nest\",\"deletionTime\":1700000002}\n", mf);
                    fclose(mf);
                    CHECK(nc_req("PROPFIND",
                                 "/remote.php/dav/trashbin/alice/trash/nest.d1700000002", NULL,
                                 dep1, 1, &resp) == DAV_OK);
                    CHECK(resp.status == 207);
                    CHECK(contains(&resp, "inner.txt"));
                    dav_response_free(&resp);
                    CHECK(nc_req("PROPFIND",
                                 "/remote.php/dav/trashbin/alice/trash/nest.d1700000002/inner.txt",
                                 NULL, dep0, 1, &resp) == DAV_OK);
                    CHECK(resp.status == 207);
                    dav_response_free(&resp);
                    CHECK(nc_req("GET",
                                 "/remote.php/dav/trashbin/alice/trash/nest.d1700000002/inner.txt",
                                 NULL, NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 200);
                    CHECK(contains(&resp, "inner-body"));
                    dav_response_free(&resp);
                    /* directory meta read through dispatch: 500 */
                    CHECK(nc_req("PROPFIND",
                                 "/remote.php/dav/trashbin/alice/trash/dmeta.d1700000001", NULL,
                                 dep0, 1, &resp) == DAV_OK);
                    CHECK(resp.status == 500);
                    dav_response_free(&resp);
                    CHECK(nc_req("GET", "/remote.php/dav/trashbin/alice/trash/dmeta.d1700000001",
                                 NULL, NULL, 0, &resp) == DAV_OK);
                    CHECK(resp.status == 500);
                    dav_response_free(&resp);
                    /* restore a missing item and delete a missing
                     * item: both resolve-absent shapes */
                    {
                        char gsrc[DAV_MAX_PATH], gdst[DAV_MAX_PATH];
                        snprintf(gsrc, sizeof(gsrc),
                                 "/remote.php/dav/trashbin/alice/trash/gone.d1700000000");
                        snprintf(gdst, sizeof(gdst),
                                 "Destination: "
                                 "http://example.com/remote.php/dav/trashbin/alice/restore/"
                                 "gone.d1700000000");
                        const char *ghdrs[1] = {gdst};
                        CHECK(nc_req("MOVE", gsrc, NULL, ghdrs, 1, &resp) == DAV_OK);
                        CHECK(resp.status == 404);
                        dav_response_free(&resp);
                        CHECK(nc_req("DELETE", gsrc, NULL, NULL, 0, &resp) == DAV_OK);
                        CHECK(resp.status == 404);
                        dav_response_free(&resp);
                    }
                    /* sweep this hand-crafted item away */
                    CHECK(nc_req("DELETE", "/remote.php/dav/trashbin/alice/trash", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 204);
                    dav_response_free(&resp);
                }
                /* isolated store: an unreadable trashbin root makes
                 * list/propfind/empty fail cleanly (500/501 shapes)
                 * without crashing; restore and sweep agree */
                if (geteuid() != 0) {
                    char dir3[256];
                    strcpy(dir3, "/tmp/alldav-nc-trashperm-XXXXXX");
                    CHECK(mkdtemp(dir3) != NULL);
                    dav_err_t e3 = DAV_OK;
                    dav_store_t *ts3 = dav_store_open_fs(dir3, &e3);
                    CHECK(ts3 != NULL);
                    char p3[1024];
                    snprintf(p3, sizeof(p3), "%s/.alldav.d/trashbin", dir3);
                    char cmd3[3072];
                    snprintf(cmd3, sizeof(cmd3), "mkdir -p %s/files %s/meta", p3, p3);
                    CHECK(system(cmd3) == 0);
                    snprintf(p3, sizeof(p3), "%s/.alldav.d/trashbin/files", dir3);
                    CHECK(chmod(p3, 0000) == 0);
                    dav_nc_trash_item_t *arr3 = NULL;
                    size_t n3 = 0;
                    CHECK(dav_nextcloud_trash_list(ts3, &arr3, &n3) == -1);
                    /* dispatch through the wrapper must not crash */
                    dav_request_t req3;
                    dav_request_init(&req3);
                    req3.method = "PROPFIND";
                    req3.path = strdup("/remote.php/dav/trashbin/alice/trash");
                    CHECK(req3.path != NULL);
                    CHECK(dav_request_set_header(&req3, "Depth", "1") == 0);
                    dav_response_t resp3;
                    dav_response_init(&resp3);
                    dav_err_t fe3 = dav_nextcloud_dispatch(ts3, &req3, &g_nc, &resp3);
                    CHECK(fe3 == DAV_OK);
                    CHECK(resp3.status == 207 || resp3.status == 500);
                    dav_response_free(&resp3);
                    dav_request_free(&req3);
                    /* DELETE (empty the bin) on the unreadable root:
                     * list fails inside empty, which answers 500 */
                    {
                        dav_request_t dreq;
                        dav_request_init(&dreq);
                        dreq.method = "DELETE";
                        dreq.path = strdup("/remote.php/dav/trashbin/alice/trash");
                        CHECK(dreq.path != NULL);
                        dav_response_t dresp;
                        dav_response_init(&dresp);
                        CHECK(dav_nextcloud_dispatch(ts3, &dreq, &g_nc, &dresp) == DAV_OK);
                        CHECK(dresp.status == 500);
                        dav_response_free(&dresp);
                        dav_request_free(&dreq);
                    }
                    snprintf(p3, sizeof(p3), "%s/.alldav.d/trashbin/files", dir3);
                    CHECK(chmod(p3, 0700) == 0);
                    dav_store_close(ts3);
                    snprintf(cmd3, sizeof(cmd3), "rm -rf %s", dir3);
                    CHECK(system(cmd3) == 0);
                }
            }
        }
    }

    /* --- file versions (Tier 2) --- */
    {
        static const char *const dep1[] = {"Depth: 1"};
        static const char *const dep0[] = {"Depth: 0"};
        /* seed a file; first PUT mints the id, no snapshot yet */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/ver.txt", "gen-one", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        const char *vfh = hdr(&resp, "OC-FileId");
        CHECK(vfh != NULL && vfh[0]);
        char vid[64];
        snprintf(vid, sizeof(vid), "%s", vfh);
        dav_response_free(&resp);
        {
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, vid, &vl, &vn) == 0);
            CHECK(vn == 0);
            dav_nextcloud_version_list_free(vl, vn);
            char loc[DAV_MAX_PATH];
            CHECK(dav_nextcloud_version_location(g_store, vid, loc, sizeof(loc)) == 1);
            CHECK(dav_nextcloud_version_location(g_store, "bad/id", loc, sizeof(loc)) == 1);
            CHECK(dav_nextcloud_version_location(g_store, "", loc, sizeof(loc)) == 1);
            CHECK(dav_nextcloud_version_location(g_store, NULL, loc, sizeof(loc)) == -1);
        }
        /* overwrite PUT snapshots the previous contents */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/ver.txt", "gen-two", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 201 || resp.status == 204);
        dav_response_free(&resp);
        char vrev[64] = {0};
        {
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, vid, &vl, &vn) == 0);
            CHECK(vn == 1);
            CHECK(vl[0].rev && vl[0].rev[0]);
            CHECK(vl[0].size == 7);
            CHECK(vl[0].mtime > 0);
            snprintf(vrev, sizeof(vrev), "%s", vl[0].rev);
            CHECK(dav_nextcloud_version_put_response(NULL, &vl[0]) == -1);
            dav_prop_list_t all;
            dav_props_init(&all);
            CHECK(dav_nextcloud_version_put_response(&all, &vl[0]) == 0);
            bool saw_id = false, saw_sz = false, saw_pm = false;
            for (size_t i = 0; i < all.nprops; i++) {
                if (strcmp(all.props[i].local, "id") == 0 && all.props[i].value &&
                    strcmp(all.props[i].value, vl[0].rev) == 0)
                    saw_id = true;
                if (strcmp(all.props[i].local, "size") == 0 && all.props[i].value &&
                    strcmp(all.props[i].value, "7") == 0)
                    saw_sz = true;
                if (strcmp(all.props[i].local, "permissions") == 0 && all.props[i].value &&
                    strcmp(all.props[i].value, "RGDNVW") == 0)
                    saw_pm = true;
            }
            CHECK(saw_id && saw_sz && saw_pm);
            dav_props_free(&all);
            dav_nextcloud_version_list_free(vl, vn);
            char loc[DAV_MAX_PATH];
            CHECK(dav_nextcloud_version_location(g_store, vid, loc, sizeof(loc)) == 0);
            CHECK(strcmp(loc, "/ver.txt") == 0);
        }
        /* collection + node PROPFINDs through the versions mount */
        {
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/%s", vid);
            CHECK(nc_req("PROPFIND", p, NULL, dep1, 1, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            {
                char want[DAV_MAX_PATH + 128];
                snprintf(want, sizeof(want), "/remote.php/dav/versions/alice/versions/%s/%s", vid,
                         vrev);
                CHECK(contains(&resp, want));
            }
            CHECK(contains(&resp, ">7<"));
            dav_response_free(&resp);
            CHECK(nc_req("PROPFIND", p, NULL, dep0, 1, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            {
                char want[160];
                snprintf(want, sizeof(want), ">%s<", vid);
                CHECK(contains(&resp, want));
            }
            dav_response_free(&resp);
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/%s/%s", vid, vrev);
            CHECK(nc_req("PROPFIND", p, NULL, dep0, 1, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            {
                char want[160];
                snprintf(want, sizeof(want), ">%s<", vrev);
                CHECK(contains(&resp, want));
            }
            dav_response_free(&resp);
            /* GET the snapshot bytes */
            CHECK(nc_req("GET", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "gen-one"));
            dav_response_free(&resp);
            /* unknown revision and id 404 */
            CHECK(nc_req("GET", "/remote.php/dav/versions/alice/versions/nosuchid42/123", NULL,
                         NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            char badp[DAV_MAX_PATH + 128];
            snprintf(badp, sizeof(badp), "/remote.php/dav/versions/alice/versions/%s/999", vid);
            CHECK(nc_req("GET", badp, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions/nosuchid42", NULL,
                         dep1, 1, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
        }
        /* restore: current (gen-two) is snapshotted, rev copied over */
        {
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/versions/alice/versions/%s/%s", vid, vrev);
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/versions/alice/restore/%s",
                     vid);
            const char *hdrs[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            CHECK(nc_req("GET", "/remote.php/dav/files/alice/ver.txt", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "gen-one"));
            dav_response_free(&resp);
            /* two snapshots now: gen-one (original) + gen-two */
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, vid, &vl, &vn) == 0);
            CHECK(vn == 2);
            dav_nextcloud_version_list_free(vl, vn);
        }
        /* DELETE one version permanently */
        {
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, vid, &vl, &vn) == 0);
            CHECK(vn == 2);
            char other[64];
            snprintf(other, sizeof(other), "%s", vl[0].rev);
            dav_nextcloud_version_list_free(vl, vn);
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/%s/%s", vid, other);
            CHECK(nc_req("DELETE", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
            CHECK(nc_req("GET", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            CHECK(nc_req("DELETE", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
        }
        /* second overwrite appends another snapshot */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/ver.txt", "gen-three", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        {
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, vid, &vl, &vn) == 0);
            CHECK(vn == 2);
            dav_nextcloud_version_list_free(vl, vn);
        }
        /* MOVE keeps the id and the location record follows */
        {
            static const char *const mv[] = {
                "Destination: http://example.com/remote.php/dav/files/alice/ver-moved.txt"};
            CHECK(nc_req("MOVE", "/remote.php/dav/files/alice/ver.txt", NULL, mv, 1, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            char loc[DAV_MAX_PATH];
            CHECK(dav_nextcloud_version_location(g_store, vid, loc, sizeof(loc)) == 0);
            CHECK(strcmp(loc, "/ver-moved.txt") == 0);
            /* restore still lands at the new path */
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, vid, &vl, &vn) == 0);
            CHECK(vn >= 1);
            char firstrev[64];
            snprintf(firstrev, sizeof(firstrev), "%s", vl[0].rev);
            dav_nextcloud_version_list_free(vl, vn);
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/versions/alice/versions/%s/%s", vid,
                     firstrev);
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/versions/alice/restore/%s",
                     vid);
            const char *hdrs[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            CHECK(nc_req("GET", "/remote.php/dav/files/alice/ver-moved.txt", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 200);
            dav_response_free(&resp);
        }
        /* COPY to a fresh path snapshots nothing; COPY over a file
         * snapshots the destination's previous contents under the
         * destination id */
        {
            static const char *const cpy[] = {
                "Destination: http://example.com/remote.php/dav/files/alice/ver-copy.txt"};
            CHECK(nc_req("COPY", "/remote.php/dav/files/alice/ver-moved.txt", NULL, cpy, 1,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            const char *cid = hdr(&resp, "OC-FileId");
            CHECK(cid != NULL && cid[0] && strcmp(cid, vid) != 0);
            char copyid[64];
            snprintf(copyid, sizeof(copyid), "%s", cid);
            dav_response_free(&resp);
            static const char *const cvr[] = {
                "Destination: http://example.com/remote.php/dav/files/alice/ver-copy.txt",
                "Overwrite: T"};
            CHECK(nc_req("COPY", "/remote.php/dav/files/alice/ver-moved.txt", NULL, cvr, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            /* the first COPY minted copyid; at that point the
             * destination had no versions yet. The second COPY
             * (overwrite) snapshots the destination's previous
             * contents under copyid before the copy replaces it,
             * after which the wrapper regenerates the node's id.
             * The snapshot therefore stays reachable under the
             * pre-copy id. */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/ver-copy.txt", NULL, dep0, 1,
                         &resp) == DAV_OK);
            char did[64] = {0};
            CHECK(extract(&resp, "P0:id", did, sizeof(did)) ||
                  extract(&resp, "oc:id", did, sizeof(did)) ||
                  extract(&resp, "P1:id", did, sizeof(did)) ||
                  extract(&resp, "P2:id", did, sizeof(did)));
            dav_response_free(&resp);
            CHECK(did[0]);
            CHECK(did[0]);
            /* the live node carries the regenerated id; its
             * (empty) history is under the new id */
            CHECK(dav_nextcloud_version_list(g_store, did, &vl, &vn) == 0);
            CHECK(vn == 0);
            dav_nextcloud_version_list_free(vl, vn);
            /* the overwritten generation is kept under copyid */
            CHECK(dav_nextcloud_version_list(g_store, copyid, &vl, &vn) == 0);
            CHECK(vn == 1);
            dav_nextcloud_version_list_free(vl, vn);
        }
        /* chunked MOVE overwriting a file snapshots it */
        {
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/chunkver.txt", "chunk-v1", NULL, 0,
                         &resp) == DAV_OK);
            const char *chid = hdr(&resp, "OC-FileId");
            CHECK(chid != NULL && chid[0]);
            char chunkid[64];
            snprintf(chunkid, sizeof(chunkid), "%s", chid);
            dav_response_free(&resp);
            const char *sess = "/remote.php/dav/uploads/alice/vsess";
            static const char *const mk[] = {
                "Destination: http://example.com/remote.php/dav/files/alice/chunkver.txt"};
            CHECK(nc_req("MKCOL", sess, NULL, mk, 1, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            CHECK(nc_req("PUT", "/remote.php/dav/uploads/alice/vsess/1", "chunk-v2", NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            CHECK(nc_req("MOVE", "/remote.php/dav/uploads/alice/vsess/.file", NULL, mk, 1, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, chunkid, &vl, &vn) == 0);
            CHECK(vn == 1);
            char srev[64];
            snprintf(srev, sizeof(srev), "%s", vl[0].rev);
            dav_nextcloud_version_list_free(vl, vn);
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/%s/%s", chunkid, srev);
            CHECK(nc_req("GET", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "chunk-v1"));
            dav_response_free(&resp);
        }
        /* bulk overwrite snapshots too (direct part call with a
         * verified digest; a wrong digest must snapshot nothing) */
        {
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/bulkver.txt", "bulk-v1", NULL, 0,
                         &resp) == DAV_OK);
            const char *bid = hdr(&resp, "OC-FileId");
            CHECK(bid != NULL && bid[0]);
            char bulkid[64];
            snprintf(bulkid, sizeof(bulkid), "%s", bid);
            dav_response_free(&resp);
            dav_bulk_part_headers_t ph;
            memset(&ph, 0, sizeof(ph));
            ph.x_file_path = "/remote.php/dav/files/alice/bulkver.txt";
            ph.x_file_md5 = "9089f203556629dc568c56f30d9e4896"; /* md5("bulk-v2") */
            dav_bulk_row_t *rows = NULL;
            size_t nrows = 0, cap = 0;
            CHECK(dav_nextcloud_bulk_process_part(g_store, &g_nc, &ph, "bulk-v2", 7, &rows, &nrows,
                                                  &cap) == 0);
            CHECK(nrows == 1);
            if (nrows == 1)
                CHECK(!rows[0].error);
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, bulkid, &vl, &vn) == 0);
            CHECK(vn == 1);
            char brev[64];
            snprintf(brev, sizeof(brev), "%s", vl[0].rev);
            dav_nextcloud_version_list_free(vl, vn);
            /* wrong digest: error row, no new snapshot */
            ph.x_file_md5 = "00000000000000000000000000000000";
            CHECK(dav_nextcloud_bulk_process_part(g_store, &g_nc, &ph, "bulk-v3", 7, &rows, &nrows,
                                                  &cap) == 0);
            CHECK(nrows == 2);
            if (nrows == 2)
                CHECK(rows[1].error);
            CHECK(dav_nextcloud_version_list(g_store, bulkid, &vl, &vn) == 0);
            CHECK(vn == 1);
            dav_nextcloud_version_list_free(vl, vn);
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/%s/%s", bulkid, brev);
            CHECK(nc_req("GET", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "bulk-v1"));
            dav_response_free(&resp);
            for (size_t i = 0; i < nrows; i++) {
                free(rows[i].path);
                free(rows[i].etag);
                free(rows[i].fileid);
                free(rows[i].message);
            }
            free(rows);
        }
        /* negatives: bare root listing, restore-area reads, wrong
         * user, bad depth, garbage body, restore of a deleted file */
        CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice", NULL, dep1, 1, &resp) == DAV_OK);
        CHECK(resp.status == 207);
        CHECK(contains(&resp, "/remote.php/dav/versions/alice/versions/"));
        CHECK(contains(&resp, "/remote.php/dav/versions/alice/restore/"));
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions", NULL, dep1, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/restore", NULL, dep0, 1, &resp) ==
              DAV_OK);
        CHECK(resp.status == 207);
        dav_response_free(&resp);
        CHECK(nc_req("GET", "/remote.php/dav/versions/alice/restore/anything", NULL, NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 404);
        dav_response_free(&resp);
        CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/bob/versions", NULL, dep1, 1, &resp) ==
              DAV_ERR_NOSUPP);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/versions/alice/versions/x/1", "y", NULL, 0, &resp) ==
              DAV_OK);
        CHECK(resp.status == 405);
        dav_response_free(&resp);
        {
            static const char *const dinf[] = {
                "Depth: infinity",
                "Content-Type: text/xml",
            };
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/%s", vid);
            CHECK(nc_req("PROPFIND", p, NULL, dinf, 2, &resp) == DAV_OK);
            CHECK(resp.status == 403);
            dav_response_free(&resp);
            static const char *const prop_h[] = {"Depth: 1", "Content-Type: text/xml"};
            const char *garbage = "garbage";
            CHECK(nc_req("PROPFIND", p, garbage, prop_h, 2, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            const char *sel = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\" "
                              "xmlns:oc=\"http://nextcloud.org/ns\"><D:prop>"
                              "<oc:size/><D:displayname/></D:prop></D:propfind>";
            CHECK(nc_req("PROPFIND", p, sel, prop_h, 2, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, "size"));
            dav_response_free(&resp);
            const char *pname = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                                "<D:propname/></D:propfind>";
            CHECK(nc_req("PROPFIND", p, pname, prop_h, 2, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            CHECK(!contains(&resp, ">missions<"));
            dav_response_free(&resp);
            /* bad depth string */
            static const char *const dbad[] = {"Depth: x"};
            CHECK(nc_req("PROPFIND", p, NULL, dbad, 1, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
        }
        /* restore of a file deleted after its last snapshot -> 409 */
        {
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/gonever.txt", "gv1", NULL, 0, &resp) ==
                  DAV_OK);
            const char *gid = hdr(&resp, "OC-FileId");
            CHECK(gid != NULL && gid[0]);
            char goneid[64];
            snprintf(goneid, sizeof(goneid), "%s", gid);
            dav_response_free(&resp);
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/gonever.txt", "gv2", NULL, 0, &resp) ==
                  DAV_OK);
            dav_response_free(&resp);
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, goneid, &vl, &vn) == 0);
            CHECK(vn == 1);
            char grev[64];
            snprintf(grev, sizeof(grev), "%s", vl[0].rev);
            dav_nextcloud_version_list_free(vl, vn);
            CHECK(nc_req("DELETE", "/remote.php/dav/files/alice/gonever.txt", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 204);
            dav_response_free(&resp);
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/versions/alice/versions/%s/%s", goneid,
                     grev);
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/versions/alice/restore/%s",
                     goneid);
            const char *hdrs[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 409);
            dav_response_free(&resp);
        }
        /* cleanup snapshots created here */
        {
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/%s", vid);
            CHECK(nc_req("DELETE", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 405);
            dav_response_free(&resp);
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/%s/%s", vid, vrev);
            /* vrev may already be deleted above; only assert the
             * collection-level shape stays consistent */
            CHECK(nc_req("PROPFIND", p, NULL, dep0, 1, &resp) == DAV_OK);
            dav_response_free(&resp);
        }
    }

    /* --- versions coverage tranche: malformed metas, root shapes,
       and the byte-copy snapshot path --- */
    {
        static const char *const dep1[] = {"Depth: 1"};
        static const char *const dep0[] = {"Depth: 0"};
        char vdir[1024];
        snprintf(vdir, sizeof(vdir), "%s/.alldav.d/versions", g_dir);
        char cmd[4096];
        /* hand-craft a snapshot directory with junk + a real rev */
        int cna =
            snprintf(cmd, sizeof(cmd),
                     "mkdir -p %s/covjunk && printf x > %s/covjunk/junk && printf y > "
                     "%s/covjunk/1700000000 && printf z > %s/covjunk/1700000000-2 && printf w > "
                     "%s/covjunk/12x && mkdir -p %s/covjunk/1700000001",
                     vdir, vdir, vdir, vdir, vdir, vdir);
        CHECK(cna > 0 && (size_t)cna < sizeof(cmd));
        CHECK(system(cmd) == 0);
        {
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, "covjunk", &vl, &vn) == 0);
            CHECK(vn == 2);
            if (vn == 2) {
                CHECK(vl[0].size == 1);
                CHECK(vl[0].mtime == 1700000000);
                CHECK(vl[1].mtime == 1700000000);
                CHECK(vl[0].etag == NULL || vl[0].etag[0] == '"');
            }
            dav_nextcloud_version_list_free(vl, vn);
            dav_nextcloud_version_list_free(NULL, 0);
            dav_nextcloud_version_free(NULL);
            CHECK(dav_nextcloud_version_list(NULL, "x", &vl, &vn) == -1);
            CHECK(dav_nextcloud_version_list(g_store, NULL, &vl, &vn) == -1);
            CHECK(dav_nextcloud_version_list(g_store, "x", NULL, &vn) == -1);
            CHECK(dav_nextcloud_version_list(g_store, "x", &vl, NULL) == -1);
            CHECK(dav_nextcloud_version_list(g_store, "bad/id", &vl, &vn) == 0);
            CHECK(vn == 0 && vl == NULL);
            CHECK(dav_nextcloud_version_put_response(NULL, NULL) == -1);
            dav_prop_list_t all;
            dav_props_init(&all);
            dav_nc_version_t bare;
            memset(&bare, 0, sizeof(bare));
            CHECK(dav_nextcloud_version_put_response(&all, &bare) == -1);
            /* unquoted etag + empty etag shapes */
            bare.rev = "42";
            bare.etag = "plainetag";
            bare.size = 3;
            CHECK(dav_nextcloud_version_put_response(&all, &bare) == 0);
            bare.etag = "";
            CHECK(dav_nextcloud_version_put_response(&all, &bare) == 0);
            bare.etag = NULL;
            CHECK(dav_nextcloud_version_put_response(&all, &bare) == 0);
            dav_props_free(&all);
        }
        /* location reader: damaged shapes read as absent */
        {
            static const struct {
                const char *id;
                const char *body;
            } badmetas[] = {
                {"covbad1", "not json"},
                {"covbad2", "{}"},
                {"covbad3", "{\"location\":5}"},
                {"covbad4", "{\"locatio\""},
                {"covbad5", "{\"location}"},
                {"covbad6", "{\"location\":\"/x\""},
                {"covbad7", "{\"other\":\"v\",\"location\":\"/y.txt\",\"fileId\":\"covbad7\"}"},
                {"covbad8", "{\"location\":\"\"}"},
                {"covbad9", "{\"location\":\"/z.txt\",\"num\":42}"},
            };
            for (size_t i = 0; i < sizeof(badmetas) / sizeof(badmetas[0]); i++) {
                char mp[1024], mc[4096];
                int mn = snprintf(mp, sizeof(mp), "%s/%s.json", vdir, badmetas[i].id);
                CHECK(mn > 0 && (size_t)mn < sizeof(mp));
                int cn = snprintf(mc, sizeof(mc), "printf '%%s' '%s' > %s", badmetas[i].body, mp);
                CHECK(cn > 0 && (size_t)cn < sizeof(mc));
                /* the bodies contain no single quotes */
                CHECK(system(mc) == 0);
                char loc[DAV_MAX_PATH];
                int lr = dav_nextcloud_version_location(g_store, badmetas[i].id, loc, sizeof(loc));
                if (i == 6) {
                    CHECK(lr == 0);
                    CHECK(strcmp(loc, "/y.txt") == 0);
                } else if (i == 8) {
                    CHECK(lr == 0);
                    CHECK(strcmp(loc, "/z.txt") == 0);
                } else {
                    CHECK(lr == 1);
                }
            }
            /* tiny output buffer: a long location does not fit */
            char tiny[4];
            CHECK(dav_nextcloud_version_location(g_store, "covbad7", tiny, sizeof(tiny)) == 1);
            CHECK(dav_nextcloud_version_location(NULL, "covbad7", tiny, sizeof(tiny)) == -1);
            char loc[DAV_MAX_PATH];
            CHECK(dav_nextcloud_version_location(g_store, "covbad7", NULL, sizeof(loc)) == -1);
            CHECK(dav_nextcloud_version_location(g_store, "covbad7", loc, 0) == -1);
        }
        /* restore-area MOVE validation shapes */
        {
            CHECK(nc_req("GET", "/remote.php/dav/versions/alice/versions/covjunk", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 405);
            dav_response_free(&resp);
            CHECK(nc_req("HEAD", "/remote.php/dav/versions/alice/versions/covjunk/1700000000", NULL,
                         NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            dav_response_free(&resp);
            static const char *const badloc[] = {"Destination: http://example.com/not-the-mount/x"};
            CHECK(nc_req("MOVE", "/remote.php/dav/versions/alice/versions/covjunk/1700000000", NULL,
                         badloc, 1, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* restore area with a rev in the source tail is a MOVE
             * only form; GET on it 404s */
            CHECK(nc_req("GET", "/remote.php/dav/versions/alice/restore/covjunk/1700000000", NULL,
                         NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            /* malformed file id segment 404s before dispatch */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions/bad.id", NULL, dep1,
                         1, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            /* bare root + area collections + depth/body edges */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice", NULL, dep0, 1, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            static const char *const dinf[] = {"Depth: infinity"};
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice", NULL, dinf, 1, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 403);
            dav_response_free(&resp);
            static const char *const dbad[] = {"Depth: x"};
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions", NULL, dbad, 1,
                         &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            static const char *const prop_h[] = {"Depth: 1", "Content-Type: text/xml"};
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions", "garbage", prop_h,
                         2, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            const char *sel = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                              "<D:prop><D:displayname/></D:prop></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice", sel, prop_h, 2, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 207);
            CHECK(contains(&resp, "displayname"));
            dav_response_free(&resp);
            const char *ap = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                             "<D:allprop/></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions", ap, prop_h, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            /* node PROPFIND on a hand-crafted rev + unknown rev */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions/covjunk/1700000000",
                         NULL, dep0, 1, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions/covjunk/999", NULL,
                         dep0, 1, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions/covjunk/1700000000",
                         "garbage", prop_h, 2, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
        }
        /* clone fast path: drive the shared fs clone + byte-copy
         * helpers directly (declared below), so hosts where only
         * one kernel clone succeeds still exercise every arm */
        {
            char sp[1024], dp[1024];
            snprintf(sp, sizeof(sp), "%s/clone-src.bin", g_dir);
            {
                int f = open(sp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                CHECK(f >= 0);
                CHECK(write(f, "clone-mechanisms-payload", 24) == 24);
                CHECK(close(f) == 0);
            }
            /* automatic ladder (FICLONE, then copy_file_range),
             * twice on the same pair */
            {
                snprintf(dp, sizeof(dp), "%s/clone-dst-auto.bin", g_dir);
                int dfd = open(dp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                CHECK(dfd >= 0);
                int sfd = open(sp, O_RDONLY);
                CHECK(sfd >= 0);
                int crc = dav_clone_file_fd(sfd, dfd);
                CHECK(crc == 0 || crc == 1);
                CHECK(close(sfd) == 0);
                sfd = open(sp, O_RDONLY);
                CHECK(sfd >= 0);
                int crc2 = dav_clone_file_fd(sfd, dfd);
                CHECK(crc2 == crc);
                CHECK(close(sfd) == 0);
                CHECK(close(dfd) == 0);
                if (crc > 0) {
                    struct stat st;
                    CHECK(stat(dp, &st) == 0);
                    CHECK(st.st_size == 24);
                }
            }
            /* cross-filesystem pair: FICLONE is refused with
             * EXDEV across filesystems, which drives the
             * unsupported-classification arm (and the
             * fall-through to copy_file_range / byte copy) on
             * hosts where the same-filesystem ioctl succeeds */
            {
                char xp[1024];
                const char *xdirs[] = {"/dev/shm", "/tmp"};
                int xdone = 0;
                for (size_t xi = 0; xi < sizeof(xdirs) / sizeof(xdirs[0]) && !xdone; xi++) {
                    snprintf(xp, sizeof(xp), "%s/clone-xdst.bin", xdirs[xi]);
                    int dfd = open(xp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                    if (dfd < 0)
                        continue;
                    int sfd = open(sp, O_RDONLY);
                    CHECK(sfd >= 0);
                    int crc = dav_clone_file_fd(sfd, dfd);
                    CHECK(crc == 0 || crc == 1);
                    CHECK(close(sfd) == 0);
                    CHECK(close(dfd) == 0);
                    struct stat st;
                    CHECK(stat(xp, &st) == 0);
                    if (crc > 0)
                        CHECK(st.st_size == 24);
                    (void)unlink(xp);
                    xdone = 1;
                }
                CHECK(xdone);
            }
            /* byte loop over empty and non-empty sources */
            {
                char ep[1024];
                snprintf(ep, sizeof(ep), "%s/clone-empty.bin", g_dir);
                int ef = open(ep, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                CHECK(ef >= 0);
                CHECK(close(ef) == 0);
                int sfd = open(ep, O_RDONLY);
                CHECK(sfd >= 0);
                int dfd = open(dp, O_WRONLY | O_TRUNC);
                CHECK(dfd >= 0);
                CHECK(dav_copy_bytes_fd(sfd, dfd) == 0);
                CHECK(close(sfd) == 0);
                CHECK(close(dfd) == 0);
                sfd = open(sp, O_RDONLY);
                CHECK(sfd >= 0);
                dfd = open(dp, O_WRONLY | O_TRUNC);
                CHECK(dfd >= 0);
                CHECK(dav_copy_bytes_fd(sfd, dfd) == 0);
                CHECK(close(sfd) == 0);
                CHECK(close(dfd) == 0);
                /* bad fds fail soft */
                CHECK(dav_copy_bytes_fd(-1, -1) == -1);
                CHECK(dav_clone_file_fd(-1, -1) == -1);
            }
        }
        /* empty-file snapshot: the zero-length clone fallthrough */
        {
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/emptyver.txt", "", NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            const char *eid = hdr(&resp, "OC-FileId");
            CHECK(eid != NULL && eid[0]);
            char emptyid[64];
            snprintf(emptyid, sizeof(emptyid), "%s", eid);
            dav_response_free(&resp);
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/emptyver.txt", "now-nonempty", NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, emptyid, &vl, &vn) == 0);
            CHECK(vn == 1);
            if (vn == 1)
                CHECK(vl[0].size == 0);
            dav_nextcloud_version_list_free(vl, vn);
        }
        /* restore of an unknown rev / unknown location -> 404 */
        {
            static const char *const dst[] = {
                "Destination: http://example.com/remote.php/dav/versions/alice/restore/covjunk"};
            CHECK(nc_req("MOVE", "/remote.php/dav/versions/alice/versions/covjunk/424242", NULL,
                         dst, 1, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            /* known rev but no location record anywhere */
            CHECK(nc_req("MOVE", "/remote.php/dav/versions/alice/versions/covjunk/1700000000", NULL,
                         dst, 1, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
        }
        /* fabricated store without an fs root: every surface fails
         * soft (no crash, versioning skipped) */
        {
            dav_store_t fake;
            memset(&fake, 0, sizeof(fake));
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(&fake, "abc123", &vl, &vn) == -1);
            char loc[DAV_MAX_PATH];
            CHECK(dav_nextcloud_version_location(&fake, "abc123", loc, sizeof(loc)) == 1);
            dav_request_t req;
            dav_request_init(&req);
            req.method = "PROPFIND";
            req.path = strdup("/remote.php/dav/versions/alice/versions/abc123");
            CHECK(req.path != NULL);
            CHECK(dav_request_set_header(&req, "Depth", "1") == 0);
            dav_response_t fres;
            dav_response_init(&fres);
            CHECK(dav_nextcloud_dispatch(&fake, &req, &g_nc, &fres) == DAV_OK);
            CHECK(fres.status == 501);
            dav_response_free(&fres);
            dav_request_free(&req);
        }
        /* permission-denied snapshot: unreadable version dir makes
         * the snapshot copy fail soft (write still succeeds) */
        if (geteuid() != 0) {
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/permver.txt", "pv1", NULL, 0, &resp) ==
                  DAV_OK);
            dav_response_free(&resp);
            char pdir[1024];
            /* find the minted id via PROPFIND */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/files/alice/permver.txt", NULL, dep0, 1,
                         &resp) == DAV_OK);
            char pid2[64] = {0};
            CHECK(extract(&resp, "P0:id", pid2, sizeof(pid2)) ||
                  extract(&resp, "oc:id", pid2, sizeof(pid2)) ||
                  extract(&resp, "P1:id", pid2, sizeof(pid2)) ||
                  extract(&resp, "P2:id", pid2, sizeof(pid2)));
            dav_response_free(&resp);
            int pn = snprintf(pdir, sizeof(pdir), "%s/%s", vdir, pid2);
            CHECK(pn > 0 && (size_t)pn < sizeof(pdir));
            int cn2 = snprintf(cmd, sizeof(cmd), "mkdir -p %s && chmod 0555 %s", pdir, pdir);
            CHECK(cn2 > 0 && (size_t)cn2 < sizeof(cmd));
            CHECK(system(cmd) == 0);
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/permver.txt", "pv2", NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 201 || resp.status == 204);
            dav_response_free(&resp);
            snprintf(cmd, sizeof(cmd), "chmod 0755 %s", pdir);
            CHECK(system(cmd) == 0);
            /* the overwrite itself succeeded; no snapshot landed */
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, pid2, &vl, &vn) == 0);
            CHECK(vn == 0);
            dav_nextcloud_version_list_free(vl, vn);
        }
        /* snapshot of a collection / the root is a no-op */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/tdir", "nope", NULL, 0, &resp) == DAV_OK);
        dav_response_free(&resp);
    }

    /* --- versions coverage tranche 2: root body shapes, restore
       source form, collection-rev deletes, junk revs --- */
    {
        static const char *const dep1[] = {"Depth: 1"};
        static const char *const dep0[] = {"Depth: 0"};
        static const char *const prop_h[] = {"Depth: 1", "Content-Type: text/xml"};
        char vdir[1024];
        snprintf(vdir, sizeof(vdir), "%s/.alldav.d/versions", g_dir);
        char cmd[4096];
        /* a directory where a rev file would be, plus rev junk */
        int cnc = snprintf(cmd, sizeof(cmd),
                           "mkdir -p %s/covjunk/1700000002 && printf q > %s/covjunk/1700000003- && "
                           "printf q > %s/covjunk/1700000004-x && printf q > %s/covjunk/0 && "
                           "printf q > %s/covjunk/-5",
                           vdir, vdir, vdir, vdir, vdir);
        CHECK(cnc > 0 && (size_t)cnc < sizeof(cmd));
        CHECK(system(cmd) == 0);
        {
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, "covjunk", &vl, &vn) == 0);
            /* only the two well-formed file revs count */
            CHECK(vn == 2);
            dav_nextcloud_version_list_free(vl, vn);
        }
        /* root PROPFIND: non-propfind root element -> 400 */
        {
            const char *nx = "<?xml version=\"1.0\"?>\n<D:notaprofind xmlns:D=\"DAV:\"/>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice", nx, prop_h, 2, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            const char *pname = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                                "<D:propname/></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice", pname, prop_h, 2, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 207);
            CHECK(!contains(&resp, "displayname>"));
            dav_response_free(&resp);
            const char *sel = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\" "
                              "xmlns:oc=\"http://nextcloud.org/ns\"><D:prop><oc:id/>"
                              "<D:displayname/></D:prop></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions", sel, prop_h, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            /* file-collection PROPFIND with an allprop body */
            const char *ap = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                             "<D:allprop/></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions/covjunk", ap, prop_h,
                         2, &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            /* non-propfind body on the file collection -> 400 */
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/versions/covjunk", nx, prop_h,
                         2, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
        }
        /* restore via the restore-area source path (MOVE whose
         * request path is already under restore/{fileId}/{rev}) */
        {
            /* a real file with a snapshot, for a successful restore */
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/restsrc.txt", "rs-one", NULL, 0,
                         &resp) == DAV_OK);
            const char *rid = hdr(&resp, "OC-FileId");
            CHECK(rid != NULL && rid[0]);
            char restid[64];
            snprintf(restid, sizeof(restid), "%s", rid);
            dav_response_free(&resp);
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/restsrc.txt", "rs-two", NULL, 0,
                         &resp) == DAV_OK);
            dav_response_free(&resp);
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, restid, &vl, &vn) == 0);
            CHECK(vn == 1);
            char rrev[64];
            snprintf(rrev, sizeof(rrev), "%s", vl[0].rev);
            dav_nextcloud_version_list_free(vl, vn);
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/versions/alice/restore/%s/%s", restid,
                     rrev);
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/versions/alice/restore/%s",
                     restid);
            const char *hdrs[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 201);
            dav_response_free(&resp);
            CHECK(nc_req("GET", "/remote.php/dav/files/alice/restsrc.txt", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "rs-one"));
            dav_response_free(&resp);
            /* restore-area MOVE with a mismatched destination id */
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/versions/alice/restore/"
                     "other99");
            const char *hdrs2[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs2, 1, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
            /* other verbs on the restore area 404 */
            CHECK(nc_req("DELETE", src, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
        }
        /* DELETE shapes: directory rev 404s (resolve wants a file),
         * unknown rev 404, collection delete 405 already covered */
        {
            char p[DAV_MAX_PATH + 128];
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/covjunk/1700000002");
            CHECK(nc_req("DELETE", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            CHECK(nc_req("GET", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            /* MOVE with no Destination at all -> 400 */
            snprintf(p, sizeof(p), "/remote.php/dav/versions/alice/versions/covjunk/1700000000");
            CHECK(nc_req("MOVE", p, NULL, NULL, 0, &resp) == DAV_OK);
            CHECK(resp.status == 400);
            dav_response_free(&resp);
        }
        /* version-file junk under a real file id is ignored, and a
         * snapshot of a named pipe / dir-shaped source is skipped:
         * PUT onto the collection path fails in core, no snapshot */
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/vdir2", NULL, NULL, 0, &resp) == DAV_OK);
        dav_response_free(&resp);
        /* GET collection (no rev) -> 405 with Allow */
        CHECK(nc_req("GET", "/remote.php/dav/versions/alice/versions/covjunk", NULL, NULL, 0,
                     &resp) == DAV_OK);
        CHECK(resp.status == 405);
        CHECK(hdr(&resp, "Allow") != NULL);
        dav_response_free(&resp);
        /* PUT/POST on the versions area -> 405 */
        CHECK(nc_req("POST", "/remote.php/dav/versions/alice/versions/covjunk/1700000000", "x",
                     NULL, 0, &resp) == DAV_OK);
        CHECK(resp.status == 405);
        dav_response_free(&resp);
        (void)dep1;
        (void)dep0;
    }

    /* --- versions coverage tranche 3: fake-store error branches,
       directory meta sidecar, read-only restore target --- */
    {
        static const char *const dep1[] = {"Depth: 1"};
        static const char *const prop_h[] = {"Depth: 1", "Content-Type: text/xml"};
        /* fabricated store: resolve fails soft to 500 on every verb */
        {
            dav_store_t fake;
            memset(&fake, 0, sizeof(fake));
            static const char *const paths[][2] = {
                {"PROPFIND", "/remote.php/dav/versions/alice/versions/abc123/1700000000"},
                {"GET", "/remote.php/dav/versions/alice/versions/abc123/1700000000"},
                {"DELETE", "/remote.php/dav/versions/alice/versions/abc123/1700000000"},
            };
            for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
                dav_request_t req;
                dav_request_init(&req);
                req.method = paths[i][0];
                req.path = strdup(paths[i][1]);
                CHECK(req.path != NULL);
                CHECK(dav_request_set_header(&req, "Depth", "1") == 0);
                dav_response_t fres;
                dav_response_init(&fres);
                CHECK(dav_nextcloud_dispatch(&fake, &req, &g_nc, &fres) == DAV_OK);
                CHECK(fres.status == 500);
                dav_response_free(&fres);
                dav_request_free(&req);
            }
            /* restore MOVE through the fake store -> 500 */
            {
                dav_request_t req;
                dav_request_init(&req);
                req.method = "MOVE";
                req.path = strdup("/remote.php/dav/versions/alice/versions/abc123/1700000000");
                CHECK(req.path != NULL);
                CHECK(dav_request_set_header(
                          &req, "Destination",
                          "http://example.com/remote.php/dav/versions/alice/restore/abc123") == 0);
                dav_response_t fres;
                dav_response_init(&fres);
                CHECK(dav_nextcloud_dispatch(&fake, &req, &g_nc, &fres) == DAV_OK);
                CHECK(fres.status == 500);
                dav_response_free(&fres);
                dav_request_free(&req);
            }
            /* root PROPFIND with a parseable body on a store with
             * no versions root -> 501 */
            {
                dav_request_t req;
                dav_request_init(&req);
                req.method = "PROPFIND";
                req.path = strdup("/remote.php/dav/versions/alice");
                CHECK(req.path != NULL);
                CHECK(dav_request_set_header(&req, "Depth", "1") == 0);
                const char *body = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                                   "<D:propname/></D:propfind>";
                req.body = body;
                req.body_len = strlen(body);
                req.has_body = true;
                dav_response_t fres;
                dav_response_init(&fres);
                CHECK(dav_nextcloud_dispatch(&fake, &req, &g_nc, &fres) == DAV_OK);
                CHECK(fres.status == 501);
                dav_response_free(&fres);
                dav_request_free(&req);
            }
            /* file PROPFIND (collection) on the fake store -> 501 */
            {
                dav_request_t req;
                dav_request_init(&req);
                req.method = "PROPFIND";
                req.path = strdup("/remote.php/dav/versions/alice/versions/abc123");
                CHECK(req.path != NULL);
                CHECK(dav_request_set_header(&req, "Depth", "1") == 0);
                dav_response_t fres;
                dav_response_init(&fres);
                CHECK(dav_nextcloud_dispatch(&fake, &req, &g_nc, &fres) == DAV_OK);
                CHECK(fres.status == 501);
                dav_response_free(&fres);
                dav_request_free(&req);
            }
        }
        char vdir[1024];
        snprintf(vdir, sizeof(vdir), "%s/.alldav.d/versions", g_dir);
        char cmd[2048];
        /* a directory where the meta JSON would be: read fails */
        snprintf(cmd, sizeof(cmd), "mkdir -p %s/covdirmeta.json", vdir);
        CHECK(system(cmd) == 0);
        {
            char loc[DAV_MAX_PATH];
            int lr = dav_nextcloud_version_location(g_store, "covdirmeta", loc, sizeof(loc));
            CHECK(lr == -1);
        }
        /* root PROPFIND selections on the real store */
        {
            const char *pname = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                                "<D:propname/></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice", pname, prop_h, 2, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            const char *ap = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                             "<D:allprop/></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice", ap, prop_h, 2, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
            const char *sel = "<?xml version=\"1.0\"?>\n<D:propfind xmlns:D=\"DAV:\">"
                              "<D:prop><D:displayname/></D:prop></D:propfind>";
            CHECK(nc_req("PROPFIND", "/remote.php/dav/versions/alice/restore", sel, prop_h, 2,
                         &resp) == DAV_OK);
            CHECK(resp.status == 207);
            dav_response_free(&resp);
        }
        /* restore onto a read-only live file: copy fails -> 500,
         * and the live contents are untouched */
        if (geteuid() != 0) {
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/rover.txt", "ro-one", NULL, 0,
                         &resp) == DAV_OK);
            const char *roid = hdr(&resp, "OC-FileId");
            CHECK(roid != NULL && roid[0]);
            char roidbuf[64];
            snprintf(roidbuf, sizeof(roidbuf), "%s", roid);
            dav_response_free(&resp);
            CHECK(nc_req("PUT", "/remote.php/dav/files/alice/rover.txt", "ro-two", NULL, 0,
                         &resp) == DAV_OK);
            dav_response_free(&resp);
            dav_nc_version_t *vl = NULL;
            size_t vn = 0;
            CHECK(dav_nextcloud_version_list(g_store, roidbuf, &vl, &vn) == 0);
            CHECK(vn == 1);
            char rorev[64];
            snprintf(rorev, sizeof(rorev), "%s", vl[0].rev);
            dav_nextcloud_version_list_free(vl, vn);
            char live[1024];
            snprintf(live, sizeof(live), "%s/rover.txt", g_dir);
            CHECK(chmod(live, 0444) == 0);
            char src[DAV_MAX_PATH + 128], dsth[DAV_MAX_PATH + 128];
            snprintf(src, sizeof(src), "/remote.php/dav/versions/alice/versions/%s/%s", roidbuf,
                     rorev);
            snprintf(dsth, sizeof(dsth),
                     "Destination: http://example.com/remote.php/dav/versions/alice/restore/%s",
                     roidbuf);
            const char *hdrs[1] = {dsth};
            CHECK(nc_req("MOVE", src, NULL, hdrs, 1, &resp) == DAV_OK);
            CHECK(resp.status == 500);
            dav_response_free(&resp);
            CHECK(chmod(live, 0644) == 0);
            CHECK(nc_req("GET", "/remote.php/dav/files/alice/rover.txt", NULL, NULL, 0, &resp) ==
                  DAV_OK);
            CHECK(resp.status == 200);
            CHECK(contains(&resp, "ro-two"));
            dav_response_free(&resp);
        }
        (void)dep1;
    }

    /* --- public links (Tier 2) --- */
    {
        char pdir[512];
        snprintf(pdir, sizeof(pdir), "%s/publinks", g_dir);
        CHECK(mkdir(pdir, 0700) == 0);
        const dav_nextcloud_options_t popt = {"/remote.php/dav",
                                              "alice",
                                              0,
                                              NULL,
                                              NULL,
                                              pdir,
                                              NULL,
                                              NULL,
                                              NULL,
                                              NULL,
                                              false,
                                              NULL,
                                              NULL,
                                              false,
                                              NULL,
                                              0,
                                              0,
                                              0,
                                              NULL,
                                              0,
                                              0,
                                              NULL,
                                              NULL,
                                              false};
        const char *M = "GET";
        dav_request_t q;
        dav_response_t pr;
        /* seed the shared file + a folder with two members */
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/pubfile.txt", "pub-body", NULL, 0,
                     &resp) == DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("MKCOL", "/remote.php/dav/files/alice/pubdir", NULL, NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/pubdir/one.txt", "one", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);
        CHECK(nc_req("PUT", "/remote.php/dav/files/alice/pubdir/two.txt", "two", NULL, 0, &resp) ==
              DAV_OK);
        dav_response_free(&resp);

        /* ---- store API: add, resolve, list, update, revoke ---- */
        dav_nc_public_link_t pl;
        CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "r", 0, "My Link", NULL,
                                       &pl) == DAV_NC_PUB_OK);
        CHECK(pl.token && strlen(pl.token) == 22);
        CHECK(pl.id && pl.id[0]);
        CHECK(pl.owner && strcmp(pl.owner, "alice") == 0);
        CHECK(pl.path && strcmp(pl.path, "/pubfile.txt") == 0);
        CHECK(pl.permissions && strcmp(pl.permissions, "r") == 0);
        CHECK(strcmp(dav_nextcloud_public_link_permissions(&pl, false), "RG") == 0);
        CHECK(strcmp(dav_nextcloud_public_link_permissions(&pl, true), "RGDNV") == 0);
        char tok_ro[DAV_MAX_PATH], id_ro[128];
        snprintf(tok_ro, sizeof(tok_ro), "%s", pl.token);
        snprintf(id_ro, sizeof(id_ro), "%s", pl.id);
        dav_nextcloud_public_link_free(&pl);
        /* grant file mode 0600, dir 0700 (store parity) */
        {
            char gp[1024];
            snprintf(gp, sizeof(gp), "%s/alice.links", pdir);
            struct stat st;
            CHECK(stat(gp, &st) == 0);
            CHECK((st.st_mode & 0777) == 0600);
            CHECK(stat(pdir, &st) == 0);
            CHECK((st.st_mode & 0777) == 0700);
        }
        /* resolve by token (live) and by id */
        dav_nc_public_link_t r1;
        CHECK(dav_nextcloud_public_resolve_token(pdir, tok_ro, (int64_t)time(NULL), &r1) ==
              DAV_NC_PUB_OK);
        CHECK(strcmp(r1.permissions, "r") == 0);
        CHECK(r1.owner && strcmp(r1.owner, "alice") == 0);
        dav_nextcloud_public_link_free(&r1);
        CHECK(dav_nextcloud_public_resolve_id(pdir, "alice", id_ro, (int64_t)time(NULL), &r1) ==
              DAV_NC_PUB_OK);
        CHECK(r1.owner && strcmp(r1.owner, "alice") == 0);
        dav_nextcloud_public_link_free(&r1);
        /* unknown token / cross-user id -> NOTFOUND value */
        CHECK(dav_nextcloud_public_resolve_token(pdir, "no-such-token", (int64_t)time(NULL), &r1) ==
              DAV_NC_PUB_ERR_NOTFOUND);
        CHECK(dav_nextcloud_public_resolve_id(pdir, "bob", id_ro, (int64_t)time(NULL), &r1) ==
              DAV_NC_PUB_ERR_NOTFOUND);
        /* bad user / bad path -> INVALID */
        CHECK(dav_nextcloud_public_add(pdir, "../x", "/pubfile.txt", "r", 0, NULL, NULL, &pl) ==
              DAV_NC_PUB_ERR_INVALID);
        CHECK(dav_nextcloud_public_add(pdir, "alice", "relative", "r", 0, NULL, NULL, &pl) ==
              DAV_NC_PUB_ERR_INVALID);
        CHECK(dav_nextcloud_public_add(pdir, "alice", "/../escape", "r", 0, NULL, NULL, &pl) ==
              DAV_NC_PUB_ERR_INVALID);
        /* expired grant resolves NOTFOUND by both keys */
        int64_t past = (int64_t)time(NULL) - 60;
        CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "r", past, NULL, NULL, &pl) ==
              DAV_NC_PUB_OK);
        char tok_x[128], id_x[128];
        snprintf(tok_x, sizeof(tok_x), "%s", pl.token);
        snprintf(id_x, sizeof(id_x), "%s", pl.id);
        dav_nextcloud_public_link_free(&pl);
        CHECK(dav_nextcloud_public_resolve_token(pdir, tok_x, (int64_t)time(NULL), &r1) ==
              DAV_NC_PUB_ERR_NOTFOUND);
        CHECK(dav_nextcloud_public_resolve_id(pdir, "alice", id_x, (int64_t)time(NULL), &r1) ==
              DAV_NC_PUB_ERR_NOTFOUND);
        /* list excludes the expired record */
        dav_nc_public_link_t *pdl = NULL;
        size_t pdn = 0;
        CHECK(dav_nextcloud_public_list(pdir, "alice", &pdl, &pdn) == DAV_NC_PUB_OK);
        CHECK(pdn == 1);
        CHECK(strcmp(pdl[0].id, id_ro) == 0);
        dav_nextcloud_public_links_free(pdl, pdn);
        /* update permissions; unknown id -> NOTFOUND */
        CHECK(dav_nextcloud_public_update(pdir, "alice", "nope", NULL, "rw", 0, NULL) ==
              DAV_NC_PUB_ERR_NOTFOUND);
        CHECK(dav_nextcloud_public_update(pdir, "alice", id_ro, NULL, "rw", 0, NULL) ==
              DAV_NC_PUB_OK);
        CHECK(dav_nextcloud_public_resolve_id(pdir, "alice", id_ro, (int64_t)time(NULL), &r1) ==
              DAV_NC_PUB_OK);
        CHECK(strcmp(r1.permissions, "rw") == 0);
        CHECK(strcmp(dav_nextcloud_public_link_permissions(&r1, true), "RGDNVWK") == 0);
        CHECK(strcmp(dav_nextcloud_public_link_permissions(&r1, false), "RGDNVW") == 0);
        dav_nextcloud_public_link_free(&r1);
        CHECK(dav_nextcloud_public_update(pdir, "alice", id_ro, NULL, "r", 0, NULL) ==
              DAV_NC_PUB_OK);
        /* revoke; second revoke -> NOTFOUND */
        CHECK(dav_nextcloud_public_revoke(pdir, "alice", id_ro) == DAV_NC_PUB_OK);
        CHECK(dav_nextcloud_public_revoke(pdir, "alice", id_ro) == DAV_NC_PUB_ERR_NOTFOUND);
        CHECK(dav_nextcloud_public_resolve_token(pdir, tok_ro, (int64_t)time(NULL), &r1) ==
              DAV_NC_PUB_ERR_NOTFOUND);
        /* NULL dir -> INVALID (list guards its arguments) */
        CHECK(dav_nextcloud_public_list(NULL, "alice", &pdl, &pdn) == DAV_NC_PUB_ERR_INVALID);
        /* validation corners: empty/over-long user, over-long id,
         * over-long display name, empty id */
        {
            char biguser[160], bigid[80], bigname[160];
            memset(biguser, 'u', sizeof(biguser) - 1);
            biguser[sizeof(biguser) - 1] = '\0';
            memset(bigid, 'i', sizeof(bigid) - 1);
            bigid[sizeof(bigid) - 1] = '\0';
            memset(bigname, 'n', sizeof(bigname) - 1);
            bigname[sizeof(bigname) - 1] = '\0';
            CHECK(dav_nextcloud_public_add(pdir, "", "/pubfile.txt", "r", 0, NULL, NULL, &pl) ==
                  DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_add(pdir, biguser, "/pubfile.txt", "r", 0, NULL, NULL,
                                           &pl) == DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "r", 0, biguser, NULL,
                                           &pl) == DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_revoke(pdir, "alice", bigid) == DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_revoke(pdir, "alice", "") == DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_update(pdir, "alice", bigid, NULL, NULL, -2, NULL) ==
                  DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_resolve_id(pdir, "alice", "", 0, &r1) ==
                  DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_list(pdir, biguser, &pdl, &pdn) == DAV_NC_PUB_ERR_INVALID);
            /* absent user file: revoke/update read NOTFOUND */
            CHECK(dav_nextcloud_public_revoke(pdir, "ghost71", "0123abcd") ==
                  DAV_NC_PUB_ERR_NOTFOUND);
            CHECK(dav_nextcloud_public_update(pdir, "ghost71", "0123abcd", "x", NULL, -2, NULL) ==
                  DAV_NC_PUB_ERR_NOTFOUND);
            /* token resolve against a missing store dir reads
             * absent (1), never a crash. The missing path lives
             * under this test's own store root: a fixed absolute
             * path may exist on the host (Mercury has /definitely
             * from an earlier run) and would read NOTFOUND instead. */
            {
                char missdir[1024];
                snprintf(missdir, sizeof(missdir), "%s/no-such-store-dir", g_dir);
                CHECK(dav_nextcloud_public_resolve_token(missdir, tok_ro, 0, &r1) == 1);
            }
        }
        /* a trailing-slash dir that does not exist yet is created
         * (parent chain walk), and the grant persists */
        {
            char slashdir[1024];
            snprintf(slashdir, sizeof(slashdir), "%s/newstore/", g_dir);
            dav_nc_public_link_t sl;
            CHECK(dav_nextcloud_public_add(slashdir, "carol", "/pubfile.txt", "r", 0, NULL, NULL,
                                           &sl) == DAV_NC_PUB_OK);
            dav_nextcloud_public_link_free(&sl);
            struct stat st;
            char clean[1024];
            snprintf(clean, sizeof(clean), "%s/newstore", g_dir);
            CHECK(stat(clean, &st) == 0 && S_ISDIR(st.st_mode));
        }
        /* scan robustness: blank lines in a grant file are skipped;
         * dot-prefixed and over-long *.links names are ignored by
         * the token scan; a directory masquerading as a user file
         * fails the scan/list reads with IO */
        {
            char gp[1024];
            snprintf(gp, sizeof(gp), "%s/alice.links", pdir);
            FILE *gf = fopen(gp, "a");
            CHECK(gf != NULL);
            fputs("\n", gf);
            fclose(gf);
            dav_nc_public_link_t *bl = NULL;
            size_t bn2 = 0;
            CHECK(dav_nextcloud_public_list(pdir, "alice", &bl, &bn2) == DAV_NC_PUB_OK);
            dav_nextcloud_public_links_free(bl, bn2);
            /* skip-shaped neighbours */
            char skip1[1024], skip2[1024];
            snprintf(skip1, sizeof(skip1), "%s/.hidden.links", pdir);
            gf = fopen(skip1, "w");
            CHECK(gf != NULL);
            fclose(gf);
            char longname[160];
            memset(longname, 'x', 140);
            longname[140] = '\0';
            snprintf(skip2, sizeof(skip2), "%s/%s.links", pdir, longname);
            gf = fopen(skip2, "w");
            CHECK(gf != NULL);
            fclose(gf);
            /* token scan still answers NOTFOUND for a token that
             * matches nothing (skip-shaped neighbours ignored) */
            CHECK(dav_nextcloud_public_resolve_token(pdir, "AAAAAAAAAAAAAAAAAAAAAA",
                                                     (int64_t)time(NULL),
                                                     &r1) == DAV_NC_PUB_ERR_NOTFOUND);
            /* broken user entry: an unreadable grant file fails
             * the load, so the token scan and list report IO
             * (skipped as root, who reads regardless) */
            if (geteuid() != 0) {
                char brokendir[1024];
                snprintf(brokendir, sizeof(brokendir), "%s/broken71.links", pdir);
                gf = fopen(brokendir, "w");
                CHECK(gf != NULL);
                fclose(gf);
                CHECK(chmod(brokendir, 0000) == 0);
                CHECK(dav_nextcloud_public_resolve_token(pdir, "AAAAAAAAAAAAAAAAAAAAAA",
                                                         (int64_t)time(NULL), &r1) == -1);
                CHECK(dav_nextcloud_public_list(pdir, "broken71", &bl, &bn2) == DAV_NC_PUB_ERR_IO);
                CHECK(chmod(brokendir, 0600) == 0);
                CHECK(unlink(brokendir) == 0);
                /* scan answers again once the broken entry is gone */
                CHECK(dav_nextcloud_public_resolve_token(pdir, "AAAAAAAAAAAAAAAAAAAAAA",
                                                         (int64_t)time(NULL),
                                                         &r1) == DAV_NC_PUB_ERR_NOTFOUND);
            }
            CHECK(unlink(skip1) == 0);
            CHECK(unlink(skip2) == 0);
        }

        /* ---- OCS shares surface ---- */
        const char *shares = "/ocs/v2.php/apps/files_sharing/api/v1/shares";
        /* gate: no OCS-APIRequest header -> 412 with the CSRF body */
        dav_request_init(&q);
        q.method = M;
        q.path = strdup(shares);
        dav_response_init(&pr);
        CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
        CHECK(pr.status == 412);
        /* v2 meta mirrors the HTTP status (998 is v1-only) */
        CHECK(contains(&pr, "<statuscode>412</statuscode>"));
        dav_response_free(&pr);
        dav_request_free(&q);
        /* list (empty: store-API link revoked, expired one hidden) */
        dav_request_init(&q);
        q.method = M;
        q.path = strdup(shares);
        CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
        dav_response_init(&pr);
        CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
        CHECK(pr.status == 200);
        /* shares ride the v2 endpoint here: meta mirrors HTTP */
        CHECK(contains(&pr, "<statuscode>200</statuscode>"));
        dav_response_free(&pr);
        dav_request_free(&q);
        /* POST parameter validation: wrong type / no path / bad
         * date / past expiry all answer 400, never a link */
        {
            const char *badbodies[] = {"path=%2Fpubfile.txt&shareType=0",
                                       "shareType=3&permissions=1",
                                       "path=%2Fpubfile.txt&shareType=3&expireDate=not-a-date",
                                       "path=%2Fpubfile.txt&shareType=3&expireDate=2000-01-01"};
            for (size_t i = 0; i < sizeof(badbodies) / sizeof(badbodies[0]); i++) {
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(shares);
                q.body = badbodies[i];
                q.body_len = strlen(badbodies[i]);
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 400);
                CHECK(contains(&pr, "\"statuscode\":400"));
                dav_response_free(&pr);
                dav_request_free(&q);
            }
        }
        /* POST a read-only link on the folder (JSON) */
        char created_tok[128], created_id[128];
        {
            const char *b = "path=%2Fpubdir&shareType=3&permissions=1&name=Team+Folder";
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(shares);
            q.body = b;
            q.body_len = strlen(b);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"share_type\":3"));
            CHECK(contains(&pr, "\"permissions\":1"));
            CHECK(contains(&pr, "\"name\":\"Team Folder\""));
            CHECK(contains(&pr, "/public.php/s/"));
            const char *u = strstr(pr.body.data, "/public.php/s/");
            CHECK(u != NULL);
            u += strlen("/public.php/s/");
            size_t tl2 = 0;
            while (u[tl2] && u[tl2] != '"' && tl2 < sizeof(created_tok) - 1) {
                created_tok[tl2] = u[tl2];
                tl2++;
            }
            created_tok[tl2] = '\0';
            CHECK(tl2 == 22);
            const char *iu = strstr(pr.body.data, "\"id\":\"");
            CHECK(iu != NULL);
            iu += strlen("\"id\":\"");
            size_t il = 0;
            while (iu[il] && iu[il] != '"' && il < sizeof(created_id) - 1) {
                created_id[il] = iu[il];
                il++;
            }
            created_id[il] = '\0';
            CHECK(il > 0);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* list now shows exactly that one link */
        dav_request_init(&q);
        q.method = M;
        q.path = strdup(shares);
        CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
        CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
        dav_response_init(&pr);
        CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
        CHECK(pr.status == 200);
        CHECK(contains(&pr, created_tok));
        dav_response_free(&pr);
        dav_request_free(&q);
        /* path-filtered list (stock getSharesByPath; the iOS
         * Details Sharing tab): a second link on another path,
         * then filtered lists must select exactly one, with the
         * filter normalized like grant paths (leading slash
         * optional, trailing slash dropped, dot segments
         * resolved); prefix and unknown paths match nothing. */
        {
            char tok2[128];
            tok2[0] = '\0';
            const char *b = "path=%2Fpubfile.txt&shareType=3&permissions=1";
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(shares);
            q.body = b;
            q.body_len = strlen(b);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            {
                const char *u = pr.body.data ? strstr(pr.body.data, "/public.php/s/") : NULL;
                CHECK(u != NULL);
                if (u) {
                    u += strlen("/public.php/s/");
                    size_t tl = 0;
                    while (u[tl] && u[tl] != '"' && tl < sizeof(tok2) - 1) {
                        tok2[tl] = u[tl];
                        tl++;
                    }
                    tok2[tl] = '\0';
                }
                CHECK(tok2[0] != '\0');
            }
            dav_response_free(&pr);
            dav_request_free(&q);
            static const struct {
                const char *query; /* NULL = no query header */
                bool want_dir;
                bool want_file;
            } filters[] = {
                {NULL, true, true},
                {"path=%2Fpubdir", true, false},
                {"path=/pubdir/", true, false},
                {"path=pubdir", true, false},
                {"path=%2F.%2Fpubdir", true, false},
                {"path=%2Fpubfile.txt", false, true},
                {"path=%2Fpub", false, false},
                {"path=%2Fno-such-path", false, false},
            };
            for (size_t fi = 0; fi < sizeof(filters) / sizeof(filters[0]); fi++) {
                dav_request_init(&q);
                q.method = M;
                q.path = strdup(shares);
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                if (filters[fi].query)
                    CHECK(dav_request_set_header(&q, "X-Alldav-Query", filters[fi].query) == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, created_tok) == filters[fi].want_dir);
                CHECK(contains(&pr, tok2) == filters[fi].want_file);
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            /* the probe stamps the query for the list endpoint in
             * both spellings, never for the with-id form */
            CHECK(dav_nextcloud_wants_query(shares, &popt));
            CHECK(dav_nextcloud_wants_query("/remote.php/dav/ocs/v2.php/apps/files_sharing/api/"
                                            "v1/shares",
                                            &popt));
            {
                char ip[512];
                snprintf(ip, sizeof(ip), "%s/%s", shares, created_id);
                CHECK(!dav_nextcloud_wants_query(ip, &popt));
            }
        }
        /* GET by id (XML flavour) */
        {
            char ip[512];
            snprintf(ip, sizeof(ip), "%s/%s", shares, created_id);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(ip);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "<share_type>3</share_type>"));
            CHECK(contains(&pr, "<path>/pubdir</path>"));
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* PUT: widen to read-write + set an expiry; then clear it */
        {
            char ip[512];
            snprintf(ip, sizeof(ip), "%s/%s", shares, created_id);
            const char *b = "permissions=31&expireDate=2999-12-31";
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(ip);
            q.body = b;
            q.body_len = strlen(b);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"permissions\":31"));
            CHECK(contains(&pr, "\"expireDate\":\"2999-12-31"));
            dav_response_free(&pr);
            dav_request_free(&q);
            const char *b2 = "permissions=1&expireDate=";
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(ip);
            q.body = b2;
            q.body_len = strlen(b2);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(!contains(&pr, "expireDate"));
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* GET unknown id -> 404 OCS error */
        {
            char ip[512];
            snprintf(ip, sizeof(ip), "%s/nope", shares);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(ip);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* probe: live token is public, dead token is not */
        {
            char u[600];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s/", created_tok);
            CHECK(dav_nextcloud_is_public_request(u, &popt));
            CHECK(!dav_nextcloud_is_public_request("/public.php/dav/files/deadbeef/", &popt));
            CHECK(!dav_nextcloud_is_public_request("/remote.php/dav/files/alice/", &popt));
            const dav_nextcloud_options_t nopt = {"/remote.php/dav",
                                                  "alice",
                                                  0,
                                                  NULL,
                                                  NULL,
                                                  NULL,
                                                  NULL,
                                                  NULL,
                                                  NULL,
                                                  NULL,
                                                  false,
                                                  NULL,
                                                  NULL,
                                                  false,
                                                  NULL,
                                                  0,
                                                  0,
                                                  0,
                                                  NULL,
                                                  0,
                                                  0,
                                                  NULL,
                                                  NULL,
                                                  false};
            CHECK(!dav_nextcloud_is_public_request(u, &nopt));
        }

        /* ---- anonymous mount ---- */
        /* PROPFIND the folder grant: Depth 1 lists members */
        {
            char u[600];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s/", created_tok);
            dav_request_init(&q);
            q.method = "PROPFIND";
            char norm[DAV_MAX_PATH];
            CHECK(dav_normalize_path(u, norm, sizeof(norm)) == 0);
            q.path = strdup(norm);
            CHECK(dav_request_set_header(&q, "Depth", "1") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 207);
            CHECK(contains(&pr, "one.txt"));
            CHECK(contains(&pr, "two.txt"));
            CHECK(contains(&pr, u));
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* GET a member file through the mount (permissions header) */
        {
            char u[600], ubuf[8192];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s/one.txt", created_tok);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(hdr(&pr, "X-NC-Permissions") != NULL &&
                  strcmp(hdr(&pr, "X-NC-Permissions"), "RG") == 0);
            CHECK(pr.file_fd >= 0 && pr.file_len == 3);
            CHECK(lseek(pr.file_fd, (off_t)pr.file_off, SEEK_SET) >= 0);
            CHECK(read(pr.file_fd, ubuf, sizeof(ubuf)) == 3);
            CHECK(memcmp(ubuf, "one", 3) == 0);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* read-only grant: writes are refused 403 */
        {
            char u[600];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s/three.txt", created_tok);
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(u);
            q.body = "x";
            q.body_len = 1;
            q.has_body = true;
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 403);
            dav_response_free(&pr);
            dav_request_free(&q);
            snprintf(u, sizeof(u), "/public.php/dav/files/%s/one.txt", created_tok);
            dav_request_init(&q);
            q.method = "DELETE";
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 403);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* widen to rw over OCS, then anonymous PUT lands */
        {
            char ip[512];
            snprintf(ip, sizeof(ip), "%s/%s", shares, created_id);
            const char *b = "permissions=31";
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(ip);
            q.body = b;
            q.body_len = strlen(b);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            char u[600];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s/three.txt", created_tok);
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(u);
            q.body = "three";
            q.body_len = 5;
            q.has_body = true;
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 201);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* unknown token through the mount -> 404 */
        {
            dav_request_init(&q);
            q.method = M;
            q.path = strdup("/public.php/dav/files/deadbeefdeadbeefdeadbeefdeadbeef/");
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* expired token through the mount -> 404 */
        {
            dav_nc_public_link_t xl;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "r",
                                           (int64_t)time(NULL) - 10, NULL, NULL,
                                           &xl) == DAV_NC_PUB_OK);
            char u[600];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s", xl.token);
            dav_nextcloud_public_link_free(&xl);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* file grant: GET works, sub-path 404s; OCS DELETE kills it */
        {
            dav_nc_public_link_t fl;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "r", 0, NULL, NULL,
                                           &fl) == DAV_NC_PUB_OK);
            char u[600];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s", fl.token);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            char u2[600];
            snprintf(u2, sizeof(u2), "/public.php/dav/files/%s/inner", fl.token);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u2);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
            char ip[512];
            snprintf(ip, sizeof(ip), "%s/%s", shares, fl.id);
            dav_request_init(&q);
            q.method = "DELETE";
            q.path = strdup(ip);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* share lifecycle rows land in the owner's activity
             * stream (app files_sharing, type shared) and the
             * files_sharing filter selects them */
            {
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/all");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                CHECK(dav_request_set_header(&q, "X-Alldav-Query", "limit=200") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, "\"app\":\"files_sharing\""));
                CHECK(contains(&pr, "\"type\":\"shared\""));
                /* the OCS-created folder link (/pubdir) is "shared";
                 * the store-API link (/pubfile.txt) removed over
                 * OCS above is "unshared" */
                CHECK(contains(&pr, "You shared /pubdir as public link"));
                CHECK(contains(&pr, "\"subject_rich\":[\"You shared {file1} as public link\""));
                CHECK(contains(&pr, "You removed public link for /pubfile.txt"));
                CHECK(contains(&pr, "\"subject_rich\":[\"You removed public link for {file1}\""));
                dav_response_free(&pr);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = "GET";
                q.path = strdup("/ocs/v2.php/apps/activity/api/v2/activity/files_sharing");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, "\"type\":\"shared\""));
                CHECK(!contains(&pr, "\"type\":\"file_created\""));
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
            dav_nextcloud_public_link_free(&fl);
        }
        /* caps advertise files_sharing.public only when the
         * store is configured */
        {
            dav_request_init(&q);
            q.method = M;
            q.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"files_sharing\":{\"api_enabled\":true,"
                                "\"public\":{\"enabled\":true"));
            /* password is an object, never a bare bool: strict
             * clients (NextcloudKit) decode it into a struct and
             * reject the whole document on a type mismatch */
            CHECK(contains(&pr, "\"password\":{\"enforced\":false,"
                                "\"askForOptionalPassword\":false}"));
            CHECK(!contains(&pr, "\"password\":true"));
            dav_response_free(&pr);
            dav_request_free(&q);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(!contains(&pr, "files_sharing"));
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* ---- password-protected links ---- */
        {
            /* hashing round trip + record hygiene */
            char *rec = dav_nextcloud_public_password_hash("hunter2");
            CHECK(rec != NULL);
            CHECK(strncmp(rec, "pbkdf2-sha256$210000$", 21) == 0);
            CHECK(strstr(rec, "hunter2") == NULL); /* never plaintext */
            CHECK(dav_nextcloud_public_password_verify(rec, "hunter2"));
            CHECK(!dav_nextcloud_public_password_verify(rec, "hunter3"));
            CHECK(!dav_nextcloud_public_password_verify(rec, ""));
            CHECK(!dav_nextcloud_public_password_verify(rec, NULL));
            CHECK(!dav_nextcloud_public_password_verify("", "hunter2"));
            CHECK(!dav_nextcloud_public_password_verify("garbage", "hunter2"));
            CHECK(!dav_nextcloud_public_password_verify("pbkdf2-sha256$abc$x$y", "hunter2"));
            CHECK(dav_nextcloud_public_password_hash("") == NULL);
            CHECK(dav_nextcloud_public_password_hash(NULL) == NULL);
            /* salts differ: same password, different records */
            char *rec2 = dav_nextcloud_public_password_hash("hunter2");
            CHECK(rec2 != NULL && strcmp(rec, rec2) != 0);
            CHECK(dav_nextcloud_public_password_verify(rec2, "hunter2"));
            free(rec2);
            /* malformed records never verify (and never crash):
             * over-long record, empty/non-digit/zero/huge iteration
             * counts, short salt, wrong-length derived key, and a
             * salt field with a character outside the alphabet */
            {
                char longrec[512];
                memset(longrec, 'A', sizeof(longrec) - 1);
                longrec[sizeof(longrec) - 1] = '\0';
                CHECK(!dav_nextcloud_public_password_verify(longrec, "hunter2"));
                CHECK(!dav_nextcloud_public_password_verify(NULL, "hunter2"));
            }
            CHECK(!dav_nextcloud_public_password_verify("pbkdf2-sha256$$x$y", "hunter2"));
            CHECK(!dav_nextcloud_public_password_verify("pbkdf2-sha256$0$AAAA$AAAA", "hunter2"));
            CHECK(!dav_nextcloud_public_password_verify("pbkdf2-sha256$99999999$AAAA$AAAA",
                                                        "hunter2"));
            CHECK(
                !dav_nextcloud_public_password_verify("pbkdf2-sha256$210000$AAAA$AAAA", "hunter2"));
            CHECK(!dav_nextcloud_public_password_verify(
                "pbkdf2-sha256$210000$AAAAAAAAAAAAAAAAAAAAAA$AAAA", "hunter2"));
            CHECK(
                !dav_nextcloud_public_password_verify("pbkdf2-sha256$210000$AAA*AAAAAAAAAAAAAAAAAA$"
                                                      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                                                      "hunter2"));
            CHECK(!dav_nextcloud_public_password_verify(
                "pbkdf2-sha256$210000$AAAAAAAAAAAAAAAAAAAAAA$"
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "hunter2"));
            /* NULL link free is a safe no-op */
            dav_nextcloud_public_link_free(NULL);
            dav_nextcloud_public_links_free(NULL, 0);
            /* mint a protected link on the folder via the store */
            dav_nc_public_link_t pw_l;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubdir", "r", 0, "Locked", "opensesame",
                                           &pw_l) == DAV_NC_PUB_OK);
            CHECK(dav_nextcloud_public_link_protected(&pw_l));
            CHECK(pw_l.password_hash && strstr(pw_l.password_hash, "opensesame") == NULL);
            char pw_tok[128], pw_id[128], u[600];
            snprintf(pw_tok, sizeof(pw_tok), "%s", pw_l.token);
            snprintf(pw_id, sizeof(pw_id), "%s", pw_l.id);
            dav_nextcloud_public_link_free(&pw_l);
            /* the grant file stores only the hash record */
            {
                char gp[1024];
                snprintf(gp, sizeof(gp), "%s/alice.links", pdir);
                FILE *gf = fopen(gp, "r");
                CHECK(gf != NULL);
                char *line = NULL;
                size_t lc = 0;
                bool saw_hash = false, saw_plain = false;
                ssize_t ll;
                while ((ll = getline(&line, &lc, gf)) >= 0) {
                    if (strstr(line, "pbkdf2-sha256$210000$"))
                        saw_hash = true;
                    if (strstr(line, "opensesame"))
                        saw_plain = true;
                }
                free(line);
                fclose(gf);
                CHECK(saw_hash);
                CHECK(!saw_plain);
            }
            /* mount: no credentials -> 401 + challenge */
            snprintf(u, sizeof(u), "/public.php/dav/files/%s/one.txt", pw_tok);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 401);
            CHECK(hdr(&pr, "WWW-Authenticate") != NULL &&
                  strstr(hdr(&pr, "WWW-Authenticate"), "Basic realm=\"public\"") != NULL);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* mount: wrong password -> 401 */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            CHECK(dav_request_set_header(&q, "Authorization", "Basic YW5vbnltb3VzOndyb25n") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 401);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* mount: garbage Basic -> 401 (never a crash) */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            CHECK(dav_request_set_header(&q, "Authorization", "Basic !!!") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 401);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* mount: correct password ("anonymous:opensesame",
             * base64) -> 200, bytes flow */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            CHECK(dav_request_set_header(&q, "Authorization",
                                         "Basic YW5vbnltb3VzOm9wZW5zZXNhbWU=") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* mount: wrong user half still passes (user ignored) */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            CHECK(dav_request_set_header(&q, "Authorization", "Basic d2hvZXZlcjpvcGVuc2VzYW1l") ==
                  0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* adapter probe agrees the token is live (the 401
             * challenge is the handler's job) */
            CHECK(dav_nextcloud_is_public_request(u, &popt));
            /* update: NULL keeps the password */
            CHECK(dav_nextcloud_public_update(pdir, "alice", pw_id, NULL, NULL, -2, NULL) ==
                  DAV_NC_PUB_OK);
            dav_nc_public_link_t chk;
            CHECK(dav_nextcloud_public_resolve_id(pdir, "alice", pw_id, (int64_t)time(NULL),
                                                  &chk) == DAV_NC_PUB_OK);
            CHECK(dav_nextcloud_public_link_protected(&chk));
            dav_nextcloud_public_link_free(&chk);
            /* update: "" clears protection */
            CHECK(dav_nextcloud_public_update(pdir, "alice", pw_id, NULL, NULL, -2, "") ==
                  DAV_NC_PUB_OK);
            CHECK(dav_nextcloud_public_resolve_id(pdir, "alice", pw_id, (int64_t)time(NULL),
                                                  &chk) == DAV_NC_PUB_OK);
            CHECK(!dav_nextcloud_public_link_protected(&chk));
            dav_nextcloud_public_link_free(&chk);
            /* mount is anonymous again */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            free(rec);
        }
        /* OCS password lifecycle: create protected, flag in the
         * document, clear via PUT */
        {
            char ip[512];
            const char *b = "path=%2Fpubfile.txt&shareType=3&permissions=1&password=ocspass";
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup("/ocs/v2.php/apps/files_sharing/api/v1/shares");
            q.body = b;
            q.body_len = strlen(b);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"has_password\":true"));
            CHECK(!contains(&pr, "ocspass")); /* plaintext never echoed */
            CHECK(!contains(&pr, "pbkdf2"));  /* neither is the record */
            const char *tokp = strstr(pr.body.data, "/public.php/s/");
            CHECK(tokp != NULL);
            tokp += strlen("/public.php/s/");
            char ocspw_tok[128];
            size_t tl3 = 0;
            while (tokp[tl3] && tokp[tl3] != '"' && tl3 < sizeof(ocspw_tok) - 1) {
                ocspw_tok[tl3] = tokp[tl3];
                tl3++;
            }
            ocspw_tok[tl3] = '\0';
            const char *idi = strstr(pr.body.data, "\"id\":\"");
            CHECK(idi != NULL);
            idi += strlen("\"id\":\"");
            char ocspw_id[128];
            size_t il3 = 0;
            while (idi[il3] && idi[il3] != '"' && il3 < sizeof(ocspw_id) - 1) {
                ocspw_id[il3] = idi[il3];
                il3++;
            }
            ocspw_id[il3] = '\0';
            dav_response_free(&pr);
            dav_request_free(&q);
            /* the mount challenges without the password */
            char u2[600];
            snprintf(u2, sizeof(u2), "/public.php/dav/files/%s", ocspw_tok);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u2);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 401);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* PUT password= (empty) clears; has_password flips */
            snprintf(ip, sizeof(ip), "/ocs/v2.php/apps/files_sharing/api/v1/shares/%s", ocspw_id);
            const char *b2 = "password=";
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(ip);
            q.body = b2;
            q.body_len = strlen(b2);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"has_password\":false"));
            dav_response_free(&pr);
            dav_request_free(&q);
            /* and PUT with a fresh password re-protects */
            const char *b3 = "password=newpass42";
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(ip);
            q.body = b3;
            q.body_len = strlen(b3);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"has_password\":true"));
            dav_response_free(&pr);
            dav_request_free(&q);
            /* XML document carries the flag too */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(ip);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "<has_password>true</has_password>"));
            dav_response_free(&pr);
            dav_request_free(&q);
            /* caps advertise password support now (object form) */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup("/ocs/v2.php/cloud/capabilities");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"password\":{\"enforced\":false"));
            CHECK(!contains(&pr, "\"password\":true"));
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* ---- store edges: nested dir creation, malformed rows,
         * absent-user reads, validation corners ---- */
        {
            char deep[1024];
            snprintf(deep, sizeof(deep), "%s/deep/a/b", pdir);
            dav_nc_public_link_t dl;
            CHECK(dav_nextcloud_public_add(deep, "carol", "/pubfile.txt", NULL, 0, NULL, NULL,
                                           &dl) == DAV_NC_PUB_OK);
            struct stat st;
            CHECK(stat(deep, &st) == 0 && S_ISDIR(st.st_mode));
            CHECK((st.st_mode & 0777) == 0700);
            dav_nextcloud_public_link_free(&dl);
            /* over-long dir path and a regular file as dir fail */
            char longdir[1200];
            memset(longdir, 'x', sizeof(longdir) - 1);
            longdir[sizeof(longdir) - 1] = '\0';
            CHECK(dav_nextcloud_public_add(longdir, "carol", "/pubfile.txt", NULL, 0, NULL, NULL,
                                           &dl) == DAV_NC_PUB_ERR_IO);
            char notdir[1024];
            snprintf(notdir, sizeof(notdir), "%s/alice.links", pdir);
            CHECK(dav_nextcloud_public_add(notdir, "carol", "/pubfile.txt", NULL, 0, NULL, NULL,
                                           &dl) == DAV_NC_PUB_ERR_IO);
            /* absent user: list empty-ok, revoke/resolve NOTFOUND */
            dav_nc_public_link_t *el = NULL;
            size_t en = 99;
            CHECK(dav_nextcloud_public_list(pdir, "nobody71", &el, &en) == DAV_NC_PUB_OK);
            CHECK(en == 0);
            dav_nextcloud_public_links_free(el, en);
            CHECK(dav_nextcloud_public_revoke(pdir, "nobody71", "0123abcd") ==
                  DAV_NC_PUB_ERR_NOTFOUND);
            CHECK(dav_nextcloud_public_resolve_id(pdir, "nobody71", "0123abcd", (int64_t)time(NULL),
                                                  &r1) == DAV_NC_PUB_ERR_NOTFOUND);
            /* malformed token/id/user shapes */
            CHECK(dav_nextcloud_public_resolve_token(pdir, "bad token!", (int64_t)time(NULL),
                                                     &r1) == DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_resolve_token(pdir, "", (int64_t)time(NULL), &r1) ==
                  DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_resolve_id(pdir, ".hidden", "0123abcd", (int64_t)time(NULL),
                                                  &r1) == DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", NULL, 0, "bad\tname",
                                           NULL, &dl) == DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", NULL, -5, NULL, NULL,
                                           &dl) == DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_update(pdir, "alice", id_x, "bad\tname", NULL, -5, NULL) ==
                  DAV_NC_PUB_ERR_INVALID);
            /* malformed rows in a grant file are skipped, live
             * rows still resolve */
            char gp2[1024];
            snprintf(gp2, sizeof(gp2), "%s/alice.links", pdir);
            FILE *gf = fopen(gp2, "a");
            CHECK(gf != NULL);
            fputs("garbage line without tabs\n", gf);
            fputs("bad id!\ttoken\t/pubfile.txt\tr\t0\t0\t\t\n", gf);
            fclose(gf);
            CHECK(dav_nextcloud_public_resolve_token(pdir, tok_x, (int64_t)time(NULL), &r1) ==
                  DAV_NC_PUB_ERR_NOTFOUND);
            dav_nc_public_link_t *al = NULL;
            size_t an = 0;
            CHECK(dav_nextcloud_public_list(pdir, "alice", &al, &an) == DAV_NC_PUB_OK);
            CHECK(an >= 1);
            dav_nextcloud_public_links_free(al, an);
            /* permission edge: a stored odd value reads read-only */
            {
                dav_nc_public_link_t odd;
                memset(&odd, 0, sizeof(odd));
                odd.permissions = "xyzzy";
                CHECK(strcmp(dav_nextcloud_public_link_permissions(&odd, false), "RG") == 0);
                CHECK(strcmp(dav_nextcloud_public_link_permissions(&odd, true), "RGDNV") == 0);
                CHECK(strcmp(dav_nextcloud_public_link_permissions(NULL, false), "") == 0);
                CHECK(!dav_nextcloud_public_link_live(NULL, 0));
                CHECK(!dav_nextcloud_public_link_live(&odd, 0));
            }
            /* list for an absent dir reads NOTFOUND-free empty */
            CHECK(dav_nextcloud_public_list(pdir, "erin", &el, &en) == DAV_NC_PUB_OK && en == 0);
            dav_nextcloud_public_links_free(el, en);
            dav_nc_public_link_t rl2;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "r", 0, "Before", NULL,
                                           &rl2) == DAV_NC_PUB_OK);
            char id_ro2[128];
            snprintf(id_ro2, sizeof(id_ro2), "%s", rl2.id);
            dav_nextcloud_public_link_free(&rl2);
            /* update with a name takes effect on a live link */
            CHECK(dav_nextcloud_public_update(pdir, "alice", id_ro2, "Renamed", "r", -2, NULL) ==
                  DAV_NC_PUB_OK);
            CHECK(dav_nextcloud_public_resolve_id(pdir, "alice", id_ro2, (int64_t)time(NULL),
                                                  &r1) == DAV_NC_PUB_OK);
            CHECK(r1.name && strcmp(r1.name, "Renamed") == 0);
            dav_nextcloud_public_link_free(&r1);
        }

        /* ---- shares error arms: unknown-id mutations, principal
         * caller, expired-mount and rw-header corners ---- */
        {
            char ip[512];
            /* PUT/DELETE on an unknown id -> 404 OCS errors */
            snprintf(ip, sizeof(ip), "%s/nope", shares);
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(ip);
            q.body = "permissions=31";
            q.body_len = strlen(q.body);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
            dav_request_init(&q);
            q.method = "DELETE";
            q.path = strdup(ip);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* unsupported method on the collection -> 405 */
            dav_request_init(&q);
            q.method = "PATCH";
            q.path = strdup(shares);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 405);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* principal-scoped caller (options user unset) */
            const dav_nextcloud_options_t princ_opt = {"/remote.php/dav",
                                                       NULL,
                                                       0,
                                                       NULL,
                                                       NULL,
                                                       pdir,
                                                       NULL,
                                                       NULL,
                                                       NULL,
                                                       NULL,
                                                       false,
                                                       NULL,
                                                       NULL,
                                                       false,
                                                       NULL,
                                                       0,
                                                       0,
                                                       0,
                                                       NULL,
                                                       0,
                                                       0,
                                                       NULL,
                                                       NULL,
                                                       false};
            dav_nc_public_link_t bob_l;
            CHECK(dav_nextcloud_public_add(pdir, "bob", "/pubfile.txt", "r", 0, NULL, NULL,
                                           &bob_l) == DAV_NC_PUB_OK);
            dav_nextcloud_public_link_free(&bob_l);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(shares);
            q.principal = strdup("bob");
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &princ_opt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"path\":\"/pubfile.txt\""));
            dav_response_free(&pr);
            dav_request_free(&q);
            /* no caller at all (user unset, no principal) -> 401 */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(shares);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &princ_opt, &pr) == DAV_OK);
            CHECK(pr.status == 401);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* root-level file grant (path in the store root):
             * GET works, downloads carry the owner header */
            dav_nc_public_link_t root_l;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "rw", 0, NULL, NULL,
                                           &root_l) == DAV_NC_PUB_OK);
            char u[600];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s", root_l.token);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(hdr(&pr, "X-NC-Permissions") != NULL &&
                  strcmp(hdr(&pr, "X-NC-Permissions"), "RGDNVW") == 0);
            CHECK(hdr(&pr, "X-NC-OwnerId") != NULL &&
                  strcmp(hdr(&pr, "X-NC-OwnerId"), "alice") == 0);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* rw grant folder root reports the collection set */
            dav_nc_public_link_t fld_l;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubdir", "rw", 0, NULL, NULL, &fld_l) ==
                  DAV_NC_PUB_OK);
            snprintf(ip, sizeof(ip), "/ocs/v2.php/apps/files_sharing/api/v1/shares/%s", fld_l.id);
            const char *bb = "permissions=31";
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup(ip);
            q.body = bb;
            q.body_len = strlen(bb);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            dav_request_init(&q);
            q.method = "DELETE";
            q.path = strdup(ip);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            dav_nextcloud_public_link_free(&fld_l);
            dav_nextcloud_public_link_free(&root_l);
            /* store validation corners reached via update */
            CHECK(dav_nextcloud_public_update(pdir, "alice", "bad id!", NULL, NULL, -2, NULL) ==
                  DAV_NC_PUB_ERR_INVALID);
            CHECK(dav_nextcloud_public_update(NULL, "alice", "0123abcd", NULL, NULL, -2, NULL) ==
                  DAV_NC_PUB_ERR_INVALID);
            /* revoke of a grant whose file was removed mid-flight
             * is still just NOTFOUND */
            CHECK(dav_nextcloud_public_revoke(pdir, "nobody71", "0123abcd") ==
                  DAV_NC_PUB_ERR_NOTFOUND);
            /* add with NULL out: succeeds, record persists */
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", NULL, 0, NULL, NULL,
                                           NULL) == DAV_NC_PUB_OK);
            /* resolve with an over-long token reads INVALID */
            char longtok[200];
            memset(longtok, 'a', sizeof(longtok) - 1);
            longtok[sizeof(longtok) - 1] = '\0';
            CHECK(dav_nextcloud_public_resolve_token(pdir, longtok, (int64_t)time(NULL), &r1) ==
                  DAV_NC_PUB_ERR_INVALID);
        }

        /* ---- public chunking v2 + bulk (rw grants) ---- */
        {
            dav_nc_public_link_t chl;
            /* rw folder grant for the chunk/bulk exercise */
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubdir", "rw", 0, NULL, NULL, &chl) ==
                  DAV_NC_PUB_OK);
            char ctok[128];
            snprintf(ctok, sizeof(ctok), "%s", chl.token);
            dav_nextcloud_public_link_free(&chl);
            char mnt[600], dst[700], buf[256];
            /* read-only grant first: chunk surface refuses 403 */
            dav_nc_public_link_t rol;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubdir", "r", 0, NULL, NULL, &rol) ==
                  DAV_NC_PUB_OK);
            snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/c1", rol.token);
            dav_request_init(&q);
            q.method = "MKCOL";
            q.path = strdup(mnt);
            snprintf(dst, sizeof(dst), "Destination: http://example.com%s", mnt);
            CHECK(dav_request_set_header(&q, "Destination", dst + strlen("Destination: ")) == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 403);
            dav_response_free(&pr);
            dav_request_free(&q);
            dav_nextcloud_public_link_free(&rol);
            /* MKCOL the session on the rw grant */
            snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/c1", ctok);
            snprintf(dst, sizeof(dst), "http://example.com%s/big.bin", mnt);
            dav_request_init(&q);
            q.method = "MKCOL";
            q.path = strdup(mnt);
            CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
            CHECK(dav_request_set_header(&q, "OC-Total-Length", "10") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 201);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* session lives token-scoped in the main upload store */
            {
                char sdir[1024];
                snprintf(sdir, sizeof(sdir), "%s/.alldav.d/uploads/public-links/%s/c1", g_dir,
                         ctok);
                struct stat stc;
                CHECK(stat(sdir, &stc) == 0 && S_ISDIR(stc.st_mode));
            }
            /* out-of-order chunk PUTs */
            const char *chunks[][2] = {{"2", "world"}, {"1", "hello"}};
            for (size_t ci = 0; ci < 2; ci++) {
                char cp[700];
                snprintf(cp, sizeof(cp), "%s/%s", mnt, chunks[ci][0]);
                dav_request_init(&q);
                q.method = "PUT";
                q.path = strdup(cp);
                q.body = chunks[ci][1];
                q.body_len = strlen(chunks[ci][1]);
                q.has_body = true;
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 201);
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            /* MOVE .file under the token mount assembles */
            {
                char mp[700], dp[700];
                snprintf(mp, sizeof(mp), "%s/.file", mnt);
                snprintf(dp, sizeof(dp), "http://example.com/public.php/dav/files/%s/big.bin",
                         ctok);
                dav_request_init(&q);
                q.method = "MOVE";
                q.path = strdup(mp);
                CHECK(dav_request_set_header(&q, "Destination", dp) == 0);
                CHECK(dav_request_set_header(&q, "X-Hash", "md5") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 201 || pr.status == 204);
                CHECK(hdr(&pr, "X-Hash-MD5") != NULL && hdr(&pr, "X-Hash-MD5")[0]);
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            /* bytes landed under the grant root, session gone */
            CHECK(nc_req("GET", "/remote.php/dav/files/alice/pubdir/big.bin", NULL, NULL, 0,
                         &resp) == DAV_OK);
            CHECK(resp.status == 200);
            CHECK(resp.body.data && resp.body.len == 10 &&
                  memcmp(resp.body.data, "helloworld", 10) == 0);
            dav_response_free(&resp);
            {
                char sdir[1024];
                snprintf(sdir, sizeof(sdir), "%s/.alldav.d/uploads/public-links/%s/c1", g_dir,
                         ctok);
                struct stat stc;
                CHECK(stat(sdir, &stc) != 0);
            }
            /* a MOVE whose Destination escapes the token (files
             * mount of the owner) is refused 400 and the session
             * survives for a retry */
            snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/c2", ctok);
            dav_request_init(&q);
            q.method = "MKCOL";
            q.path = strdup(mnt);
            snprintf(dst, sizeof(dst), "http://example.com%s/x.bin", mnt);
            CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 201);
            dav_response_free(&pr);
            dav_request_free(&q);
            {
                char cp[700];
                snprintf(cp, sizeof(cp), "%s/1", mnt);
                dav_request_init(&q);
                q.method = "PUT";
                q.path = strdup(cp);
                q.body = "data";
                q.body_len = 4;
                q.has_body = true;
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 201);
                dav_response_free(&pr);
                dav_request_free(&q);
                char mp[700];
                snprintf(mp, sizeof(mp), "%s/.file", mnt);
                dav_request_init(&q);
                q.method = "MOVE";
                q.path = strdup(mp);
                CHECK(dav_request_set_header(
                          &q, "Destination",
                          "http://example.com/remote.php/dav/files/alice/evil.bin") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 400);
                dav_response_free(&pr);
                dav_request_free(&q);
                /* other-token destination refused too */
                dav_request_init(&q);
                q.method = "MOVE";
                q.path = strdup(mp);
                CHECK(dav_request_set_header(
                          &q, "Destination",
                          "http://example.com/public.php/dav/files/deadbeefdead/ex.bin") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 400);
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            /* DELETE cancels the session */
            dav_request_init(&q);
            q.method = "DELETE";
            q.path = strdup(mnt);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 204);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* verb discipline: GET into a session is refused */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(mnt);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 403);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* unknown token on the chunk surface -> 404 */
            dav_request_init(&q);
            q.method = "PUT";
            q.path = strdup("/public.php/dav/files/deadbeefdeaddeadbeef/uploads/c9/1");
            q.body = "x";
            q.body_len = 1;
            q.has_body = true;
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* a file grant cannot host assembly: 409 */
            dav_nc_public_link_t fgl;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "rw", 0, NULL, NULL,
                                           &fgl) == DAV_NC_PUB_OK);
            snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/c3", fgl.token);
            dav_request_init(&q);
            q.method = "MKCOL";
            q.path = strdup(mnt);
            snprintf(dst, sizeof(dst), "http://example.com%s/x", mnt);
            CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 409);
            dav_response_free(&pr);
            dav_request_free(&q);
            dav_nextcloud_public_link_free(&fgl);
            /* bulk on the public mount: two good parts, one
             * cross-token part, one escaping part */
            {
                char bpath[700], bpath2[700];
                snprintf(bpath, sizeof(bpath), "/public.php/dav/files/%s/bulkpub.txt", ctok);
                snprintf(bpath2, sizeof(bpath2), "/public.php/dav/files/%s/sub/bp2.txt", ctok);
                char body[4096];
                int bn = snprintf(body, sizeof(body),
                                  "--BND\r\n"
                                  "X-File-Path: %s\r\n"
                                  "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                  "Content-Length: 5\r\n"
                                  "\r\n"
                                  "hello\r\n"
                                  "--BND\r\n"
                                  "X-File-Path: %s\r\n"
                                  "X-File-MD5: 08cf82251c975a5e9734699fadf5e9c0\r\n"
                                  "Content-Length: 6\r\n"
                                  "\r\n"
                                  "world!\r\n"
                                  "--BND\r\n"
                                  "X-File-Path: /public.php/dav/files/deadbeefdead/evil.txt\r\n"
                                  "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                  "Content-Length: 5\r\n"
                                  "\r\n"
                                  "hello\r\n"
                                  "--BND\r\n"
                                  "X-File-Path: /remote.php/dav/files/alice/evil2.txt\r\n"
                                  "X-File-MD5: 5d41402abc4b2a76b9719d911017c592\r\n"
                                  "Content-Length: 5\r\n"
                                  "\r\n"
                                  "hello\r\n"
                                  "--BND--\r\n",
                                  bpath, bpath2);
                CHECK(bn > 0 && (size_t)bn < sizeof(body));
                snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/bulk", ctok);
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(mnt);
                q.body = body;
                q.body_len = (size_t)bn;
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "Content-Type",
                                             "multipart/related; boundary=BND") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                /* row keys echo the raw part paths */
                CHECK(contains(&pr, "\"error\":false"));
                CHECK(strstr(pr.body.data, "bulkpub.txt") != NULL);
                CHECK(strstr(pr.body.data, "bp2.txt") != NULL);
                CHECK(strstr(pr.body.data, "evil.txt") != NULL);
                CHECK(contains(&pr, "\"error\":true"));
                dav_response_free(&pr);
                dav_request_free(&q);
                /* bytes under the grant root; escapes absent */
                CHECK(nc_req("GET", "/remote.php/dav/files/alice/pubdir/bulkpub.txt", NULL, NULL, 0,
                             &resp) == DAV_OK);
                CHECK(resp.status == 200 && contains(&resp, "hello"));
                dav_response_free(&resp);
                struct stat ste;
                char ep[1024];
                snprintf(ep, sizeof(ep), "%s/evil.txt", g_dir);
                CHECK(stat(ep, &ste) != 0);
                snprintf(ep, sizeof(ep), "%s/evil2.txt", g_dir);
                CHECK(stat(ep, &ste) != 0);
                (void)buf;
            }
            /* bulk verb/method discipline */
            snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/bulk", ctok);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(mnt);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 405);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* protected rw grant: chunk surface challenges (401) */
            dav_nc_public_link_t pwl;
            CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubdir", "rw", 0, NULL, "chunkpw",
                                           &pwl) == DAV_NC_PUB_OK);
            snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/c9", pwl.token);
            dav_request_init(&q);
            q.method = "MKCOL";
            q.path = strdup(mnt);
            snprintf(dst, sizeof(dst), "http://example.com%s/x", mnt);
            CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 401);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* with the password it proceeds */
            dav_request_init(&q);
            q.method = "MKCOL";
            q.path = strdup(mnt);
            CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
            CHECK(dav_request_set_header(&q, "Authorization", "Basic YW5vbnltb3VzOmNodW5rcHc=") ==
                  0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 201);
            dav_response_free(&pr);
            dav_request_free(&q);
            dav_nextcloud_public_link_free(&pwl);

            /* ---- chunk refusal arms + assemble checksum/mtime/hash ---- */
            {
                /* MKCOL without Destination -> 400 */
                snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/c5", ctok);
                dav_request_init(&q);
                q.method = "MKCOL";
                q.path = strdup(mnt);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 400);
                dav_response_free(&pr);
                dav_request_free(&q);
                /* MKCOL the session, then again -> 405 */
                dav_request_init(&q);
                q.method = "MKCOL";
                q.path = strdup(mnt);
                snprintf(dst, sizeof(dst), "http://example.com%s/big.bin", mnt);
                CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 201);
                dav_response_free(&pr);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = "MKCOL";
                q.path = strdup(mnt);
                CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 405);
                dav_response_free(&pr);
                dav_request_free(&q);
                /* PUT with a non-numeric chunk name -> 400 */
                {
                    char cp[700];
                    snprintf(cp, sizeof(cp), "%s/notnum", mnt);
                    dav_request_init(&q);
                    q.method = "PUT";
                    q.path = strdup(cp);
                    q.body = "x";
                    q.body_len = 1;
                    q.has_body = true;
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 400);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                /* PUT before MKCOL (no session) -> 409 */
                {
                    char cp[700];
                    snprintf(cp, sizeof(cp), "/public.php/dav/files/%s/uploads/c6/1", ctok);
                    dav_request_init(&q);
                    q.method = "PUT";
                    q.path = strdup(cp);
                    q.body = "x";
                    q.body_len = 1;
                    q.has_body = true;
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 409);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                /* MOVE of a non-.file tail -> 400 */
                {
                    char mp[700];
                    snprintf(mp, sizeof(mp), "%s/1", mnt);
                    dav_request_init(&q);
                    q.method = "MOVE";
                    q.path = strdup(mp);
                    CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 400);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                /* MOVE .file with no session -> 404 */
                {
                    char mp[700];
                    snprintf(mp, sizeof(mp), "/public.php/dav/files/%s/uploads/c6/.file", ctok);
                    dav_request_init(&q);
                    q.method = "MOVE";
                    q.path = strdup(mp);
                    snprintf(dst, sizeof(dst), "http://example.com/public.php/dav/files/%s/x.bin",
                             ctok);
                    CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 404);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                /* seed chunks 1+2 of c5 ("helloworld") */
                {
                    const char *cc[][2] = {{"1", "hello"}, {"2", "world"}};
                    for (size_t ci = 0; ci < 2; ci++) {
                        char cp[700];
                        snprintf(cp, sizeof(cp), "%s/%s", mnt, cc[ci][0]);
                        dav_request_init(&q);
                        q.method = "PUT";
                        q.path = strdup(cp);
                        q.body = cc[ci][1];
                        q.body_len = strlen(cc[ci][1]);
                        q.has_body = true;
                        dav_response_init(&pr);
                        CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                        CHECK(pr.status == 201);
                        dav_response_free(&pr);
                        dav_request_free(&q);
                    }
                }
                /* MOVE .file to a destination whose parent is not
                 * inside the grant -> 409, session kept */
                {
                    char mp[700];
                    snprintf(mp, sizeof(mp), "%s/.file", mnt);
                    dav_request_init(&q);
                    q.method = "MOVE";
                    q.path = strdup(mp);
                    snprintf(dst, sizeof(dst),
                             "http://example.com/public.php/dav/files/%s/nodir/x.bin", ctok);
                    CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 409);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                /* MOVE .file with a wrong OC-Checksum -> 400, the
                 * assembled file is rolled back, session kept */
                {
                    char mp[700];
                    snprintf(mp, sizeof(mp), "%s/.file", mnt);
                    dav_request_init(&q);
                    q.method = "MOVE";
                    q.path = strdup(mp);
                    snprintf(dst, sizeof(dst), "http://example.com/public.php/dav/files/%s/big.bin",
                             ctok);
                    CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                    CHECK(dav_request_set_header(&q, "OC-Checksum",
                                                 "md5:00000000000000000000000000000000") == 0);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 400);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                    CHECK(nc_req("GET", "/remote.php/dav/files/alice/pubdir/big.bin", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 404);
                    dav_response_free(&resp);
                }
                /* retry with the right checksum over the (now
                 * absent) destination: 201, checksum stored,
                 * X-OC-MTime accepted, X-Hash all answered */
                {
                    char mp[700];
                    snprintf(mp, sizeof(mp), "%s/.file", mnt);
                    dav_request_init(&q);
                    q.method = "MOVE";
                    q.path = strdup(mp);
                    snprintf(dst, sizeof(dst), "http://example.com/public.php/dav/files/%s/big.bin",
                             ctok);
                    CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                    CHECK(dav_request_set_header(&q, "OC-Checksum",
                                                 "md5:fc5e038d38a57032085441e7fe7010b0") == 0);
                    CHECK(dav_request_set_header(&q, "X-OC-MTime", "1700000002") == 0);
                    CHECK(dav_request_set_header(&q, "X-Hash", "all") == 0);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 201);
                    CHECK(hdr(&pr, "X-OC-MTime") != NULL &&
                          strcmp(hdr(&pr, "X-OC-MTime"), "accepted") == 0);
                    CHECK(hdr(&pr, "X-Hash-MD5") != NULL &&
                          strcmp(hdr(&pr, "X-Hash-MD5"), "fc5e038d38a57032085441e7fe7010b0") == 0);
                    CHECK(hdr(&pr, "X-Hash-SHA1") != NULL &&
                          strcmp(hdr(&pr, "X-Hash-SHA1"),
                                 "6adfb183a4a2c94a2f92dab5ade762a47889a5a1") == 0);
                    CHECK(hdr(&pr, "X-Hash-SHA256") != NULL &&
                          strcmp(
                              hdr(&pr, "X-Hash-SHA256"),
                              "936a185caaa266bb9cbe981e9e05cb78cd732b0b3280eb944412bb6f8f8f07af") ==
                              0);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                    /* checksum persisted as a dead prop */
                    CHECK(nc_req("GET", "/remote.php/dav/files/alice/pubdir/big.bin", NULL, NULL, 0,
                                 &resp) == DAV_OK);
                    CHECK(resp.status == 200);
                    CHECK(hdr(&resp, "OC-Checksum") != NULL &&
                          strcmp(hdr(&resp, "OC-Checksum"),
                                 "MD5:fc5e038d38a57032085441e7fe7010b0") == 0);
                    dav_response_free(&resp);
                }
                /* DELETE one chunk inside a live session -> 204 */
                snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/c7", ctok);
                dav_request_init(&q);
                q.method = "MKCOL";
                q.path = strdup(mnt);
                snprintf(dst, sizeof(dst), "http://example.com%s/x", mnt);
                CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 201);
                dav_response_free(&pr);
                dav_request_free(&q);
                {
                    char cp[700];
                    snprintf(cp, sizeof(cp), "%s/1", mnt);
                    dav_request_init(&q);
                    q.method = "PUT";
                    q.path = strdup(cp);
                    q.body = "z";
                    q.body_len = 1;
                    q.has_body = true;
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 201);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                    dav_request_init(&q);
                    q.method = "DELETE";
                    q.path = strdup(cp);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 204);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                    /* DELETE the same chunk again -> 404 */
                    dav_request_init(&q);
                    q.method = "DELETE";
                    q.path = strdup(cp);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 404);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                /* DELETE a session that never existed -> 404 */
                dav_request_init(&q);
                q.method = "DELETE";
                q.path = strdup("/public.php/dav/files/deadbeefdeaddeadbeef/uploads/c7");
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                /* unknown tokens are refused at grant resolution
                 * (404) before the session logic runs */
                CHECK(pr.status == 404);
                dav_response_free(&pr);
                dav_request_free(&q);
            }

            /* ---- bulk refusal arms + root grant ---- */
            {
                /* unknown token -> 404 at grant resolution */
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup("/public.php/dav/files/deadbeefdeaddeadbeef/bulk");
                q.body = "--BND--\r\n";
                q.body_len = strlen(q.body);
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "Content-Type",
                                             "multipart/related; boundary=BND") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 404);
                dav_response_free(&pr);
                dav_request_free(&q);
                /* grant whose path vanished from the store -> 404 */
                dav_nc_public_link_t gl;
                CHECK(dav_nextcloud_public_add(pdir, "alice", "/ghostdir", "rw", 0, NULL, NULL,
                                               &gl) == DAV_NC_PUB_OK);
                snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/bulk", gl.token);
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(mnt);
                q.body = "--BND--\r\n";
                q.body_len = strlen(q.body);
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "Content-Type",
                                             "multipart/related; boundary=BND") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 404);
                dav_response_free(&pr);
                dav_request_free(&q);
                /* same vanished grant on the chunk surface -> 404 */
                snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/g1", gl.token);
                dav_request_init(&q);
                q.method = "MKCOL";
                q.path = strdup(mnt);
                snprintf(dst, sizeof(dst), "http://example.com%s/x", mnt);
                CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 404);
                dav_response_free(&pr);
                dav_request_free(&q);
                dav_nextcloud_public_link_free(&gl);
                /* file grant bulk -> 409 */
                dav_nc_public_link_t fg2;
                CHECK(dav_nextcloud_public_add(pdir, "alice", "/pubfile.txt", "rw", 0, NULL, NULL,
                                               &fg2) == DAV_NC_PUB_OK);
                snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/bulk", fg2.token);
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(mnt);
                q.body = "--BND--\r\n";
                q.body_len = strlen(q.body);
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "Content-Type",
                                             "multipart/related; boundary=BND") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 409);
                dav_response_free(&pr);
                dav_request_free(&q);
                dav_nextcloud_public_link_free(&fg2);
                /* root grant ("/"): bulk good part lands at the
                 * store root; a part naming the grant root itself
                 * and a part with a bad percent escape are
                 * per-row errors */
                dav_nc_public_link_t rl3;
                CHECK(dav_nextcloud_public_add(pdir, "alice", "/", "rw", 0, NULL, NULL, &rl3) ==
                      DAV_NC_PUB_OK);
                char rtok[128], rpath[700], badpath[700];
                snprintf(rtok, sizeof(rtok), "%s", rl3.token);
                snprintf(rpath, sizeof(rpath), "/public.php/dav/files/%s/rootfile.txt", rtok);
                snprintf(badpath, sizeof(badpath), "/public.php/dav/files/%s/bad%%zz.txt", rtok);
                char body[4096];
                int bn = snprintf(body, sizeof(body),
                                  "--BND\r\n"
                                  "X-File-Path: %s\r\n"
                                  "X-File-MD5: d888befc7af49987977e9560a44c02c2\r\n"
                                  "Content-Length: 8\r\n"
                                  "\r\n"
                                  "rootdata\r\n"
                                  "--BND\r\n"
                                  "X-File-Path: /public.php/dav/files/%s\r\n"
                                  "X-File-MD5: d888befc7af49987977e9560a44c02c2\r\n"
                                  "Content-Length: 8\r\n"
                                  "\r\n"
                                  "rootdata\r\n"
                                  "--BND\r\n"
                                  "X-File-Path: %s\r\n"
                                  "X-File-MD5: d888befc7af49987977e9560a44c02c2\r\n"
                                  "Content-Length: 8\r\n"
                                  "\r\n"
                                  "rootdata\r\n"
                                  "--BND--\r\n",
                                  rpath, rtok, badpath);
                CHECK(bn > 0 && (size_t)bn < sizeof(body));
                snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/bulk", rtok);
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(mnt);
                q.body = body;
                q.body_len = (size_t)bn;
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "Content-Type",
                                             "multipart/related; boundary=BND") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, "\"error\":false"));
                CHECK(contains(&pr, "\"error\":true"));
                dav_response_free(&pr);
                dav_request_free(&q);
                /* bytes at the store root, readable by the owner */
                CHECK(nc_req("GET", "/remote.php/dav/files/alice/rootfile.txt", NULL, NULL, 0,
                             &resp) == DAV_OK);
                CHECK(resp.status == 200 && contains(&resp, "rootdata"));
                dav_response_free(&resp);
                /* chunk assemble on the root grant: destination
                 * joins at the store root (link.path == "/") */
                snprintf(mnt, sizeof(mnt), "/public.php/dav/files/%s/uploads/rc1", rtok);
                dav_request_init(&q);
                q.method = "MKCOL";
                q.path = strdup(mnt);
                snprintf(dst, sizeof(dst), "http://example.com%s/rootbig.bin", mnt);
                CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 201);
                dav_response_free(&pr);
                dav_request_free(&q);
                {
                    char cp[700];
                    snprintf(cp, sizeof(cp), "%s/1", mnt);
                    dav_request_init(&q);
                    q.method = "PUT";
                    q.path = strdup(cp);
                    q.body = "rootchunk";
                    q.body_len = 9;
                    q.has_body = true;
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 201);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                    char mp[700];
                    snprintf(mp, sizeof(mp), "%s/.file", mnt);
                    dav_request_init(&q);
                    q.method = "MOVE";
                    q.path = strdup(mp);
                    snprintf(dst, sizeof(dst),
                             "http://example.com/public.php/dav/files/%s/rootbig.bin", rtok);
                    CHECK(dav_request_set_header(&q, "Destination", dst) == 0);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 201);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                CHECK(nc_req("GET", "/remote.php/dav/files/alice/rootbig.bin", NULL, NULL, 0,
                             &resp) == DAV_OK);
                CHECK(resp.status == 200 && contains(&resp, "rootchunk"));
                dav_response_free(&resp);
                dav_nextcloud_public_link_free(&rl3);
            }
        }

        /* ---- shares format/error arms ---- */
        {
            /* CSRF gate without the header, JSON flavour: 412 with
             * the JSON envelope (meta mirrors HTTP on v2) */
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(shares);
            CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 412);
            CHECK(contains(&pr, "\"statuscode\":412"));
            CHECK(contains(&pr, "CSRF check failed"));
            dav_response_free(&pr);
            dav_request_free(&q);
            /* GET single share, JSON flavour */
            {
                char ip[512];
                snprintf(ip, sizeof(ip), "%s/%s", shares, created_id);
                dav_request_init(&q);
                q.method = M;
                q.path = strdup(ip);
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, "\"share_type\":3"));
                CHECK(contains(&pr, "\"id\":\""));
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            /* PUT with a malformed expireDate (non-digit, then
             * month out of range) -> 400 invalid share parameters */
            {
                char ip[512];
                snprintf(ip, sizeof(ip), "%s/%s", shares, created_id);
                const char *bads[] = {"expireDate=20x0-01-01", "expireDate=2999-13-01",
                                      "expireDate=2999-12-40"};
                for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
                    dav_request_init(&q);
                    q.method = "PUT";
                    q.path = strdup(ip);
                    q.body = bads[i];
                    q.body_len = strlen(bads[i]);
                    q.has_body = true;
                    CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                    CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                    CHECK(pr.status == 400);
                    CHECK(contains(&pr, "\"statuscode\":400"));
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                /* set a far-future expiry, then render it in XML
                 * on both the single-GET and the collection list */
                const char *b = "expireDate=2999-12-31";
                dav_request_init(&q);
                q.method = "PUT";
                q.path = strdup(ip);
                q.body = b;
                q.body_len = strlen(b);
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                dav_response_free(&pr);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = M;
                q.path = strdup(ip);
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, "<expireDate>2999-12-31"));
                dav_response_free(&pr);
                dav_request_free(&q);
                dav_request_init(&q);
                q.method = M;
                q.path = strdup(shares);
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, "<expireDate>2999-12-31"));
                dav_response_free(&pr);
                dav_request_free(&q);
                /* clear it again so the DELETE probe below sees
                 * the share in its original shape */
                const char *bc = "expireDate=";
                dav_request_init(&q);
                q.method = "PUT";
                q.path = strdup(ip);
                q.body = bc;
                q.body_len = strlen(bc);
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            /* POST form decoding: lower-case hex escapes decode;
             * a bad escape makes the path un-normalizable -> 400 */
            {
                const char *bgood = "path=%2fpubfile.txt&shareType=3&permissions=1";
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(shares);
                q.body = bgood;
                q.body_len = strlen(bgood);
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, "\"path\":\"/pubfile.txt\""));
                /* remember the id to revoke it below */
                char nid[128];
                nid[0] = '\0';
                if (pr.body.data) {
                    const char *iu = strstr(pr.body.data, "\"id\":\"");
                    if (iu) {
                        iu += strlen("\"id\":\"");
                        size_t il = 0;
                        while (iu[il] && iu[il] != '"' && il < sizeof(nid) - 1) {
                            nid[il] = iu[il];
                            il++;
                        }
                        nid[il] = '\0';
                    }
                }
                dav_response_free(&pr);
                dav_request_free(&q);
                CHECK(nid[0] != '\0');
                CHECK(dav_nextcloud_public_revoke(pdir, "alice", nid) == DAV_NC_PUB_OK);
                const char *bbad = "path=%2gpubfile.txt&shareType=3&permissions=1";
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(shares);
                q.body = bbad;
                q.body_len = strlen(bbad);
                q.has_body = true;
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                CHECK(dav_request_set_header(&q, "Accept", "application/json") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 400);
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            /* capabilities XML advertises the public-sharing block
             * when a links dir is configured */
            {
                dav_request_init(&q);
                q.method = M;
                q.path = strdup("/ocs/v2.php/cloud/capabilities");
                CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                CHECK(contains(&pr, "<files_sharing><api_enabled>true</api_enabled><public>"));
                CHECK(contains(&pr, "<enabled>true</enabled>"));
                CHECK(contains(&pr, "<password><enforced>false</enforced>"
                                    "<askForOptionalPassword>false</askForOptionalPassword>"
                                    "</password>"));
                dav_response_free(&pr);
                dav_request_free(&q);
            }
        }

        /* shares with no configured store -> 404 */
        {
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(shares);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
        /* the folder grant is still live for the DELETE probe:
         * revoke it and confirm the mount answers 404 */
        {
            char ip[512];
            snprintf(ip, sizeof(ip), "%s/%s", shares, created_id);
            dav_request_init(&q);
            q.method = "DELETE";
            q.path = strdup(ip);
            CHECK(dav_request_set_header(&q, "OCS-APIRequest", "true") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            dav_response_free(&pr);
            dav_request_free(&q);
            char u[600];
            snprintf(u, sizeof(u), "/public.php/dav/files/%s/one.txt", created_tok);
            dav_request_init(&q);
            q.method = M;
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &popt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
        }
    }

    /* mount-relative route arms: login/preview spellings
     * under the DAV mount (adapters strip the mount, so
     * dispatch sees rest-relative forms) */
    {
        dav_nextcloud_options_t ropt = g_nc;
        ropt.previews_enabled = true;
        /* preview under the mount: no such file id here */
        {
            dav_request_t srq;
            dav_request_init(&srq);
            srq.method = "GET";
            srq.path = strdup("/remote.php/dav/index.php/core/preview");
            CHECK(dav_request_set_header(&srq, "X-Alldav-Query", "fileId=1&x=64&y=64") == 0);
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &srq, &ropt, &resp) == DAV_OK);
            CHECK(resp.status == 404);
            dav_response_free(&resp);
            dav_request_free(&srq);
        }
        /* login v2 init (POST) under the mount */
        {
            char lfdir[256], apdir[256];
            snprintf(lfdir, sizeof(lfdir), "%s/loginflow-mountrel", g_dir);
            snprintf(apdir, sizeof(apdir), "%s/apppw-mountrel", g_dir);
            (void)mkdir(lfdir, 0700); /* may pre-exist */
            (void)mkdir(apdir, 0700);
            ropt.login_flow_dir = lfdir;
            ropt.app_password_dir = apdir;
            ropt.auth_verify = nc_test_auth_verify;
            dav_request_t srq;
            dav_request_init(&srq);
            srq.method = "POST";
            srq.path = strdup("/remote.php/dav/index.php/login/v2");
            dav_response_init(&resp);
            CHECK(dav_nextcloud_dispatch(g_store, &srq, &ropt, &resp) == DAV_OK);
            CHECK(resp.status == 200);
            /* harvest the minted flow token for the grant */
            char flowtok[129];
            flowtok[0] = '\0';
            {
                const char *fp = resp.body.data ? strstr(ad_buf_cstr(&resp.body), "/flow/") : NULL;
                CHECK(fp != NULL);
                if (fp) {
                    fp += strlen("/flow/");
                    size_t ti = 0;
                    while (fp[ti] && fp[ti] != '"' && fp[ti] != '/' && ti < sizeof(flowtok) - 1) {
                        flowtok[ti] = fp[ti];
                        ti++;
                    }
                    flowtok[ti] = '\0';
                }
                CHECK(flowtok[0] != '\0');
            }
            dav_response_free(&resp);
            dav_request_free(&srq);
            /* grant arm: wrong method -> 405; no app-password
             * store -> 501; form credentials -> 200 */
            {
                dav_request_t gq;
                dav_response_t gr;
                /* GET -> 405 */
                dav_request_init(&gq);
                gq.method = "GET";
                gq.path = strdup("/remote.php/dav/index.php/login/v2/flow/sometoken/grant");
                dav_response_init(&gr);
                CHECK(dav_nextcloud_dispatch(g_store, &gq, &ropt, &gr) == DAV_OK);
                CHECK(gr.status == 405);
                dav_response_free(&gr);
                dav_request_free(&gq);
                /* POST without app-password store -> 501 */
                {
                    dav_nextcloud_options_t noapp = ropt;
                    noapp.app_password_dir = NULL;
                    dav_request_init(&gq);
                    gq.method = "POST";
                    gq.path = strdup("/remote.php/dav/index.php/login/v2/flow/sometoken/grant");
                    static char grant_body_noapp[] = "user=alice&password=hunter2";
                    gq.body = grant_body_noapp;
                    gq.body_len = strlen(gq.body);
                    gq.has_body = true;
                    dav_response_init(&gr);
                    CHECK(dav_nextcloud_dispatch(g_store, &gq, &noapp, &gr) == DAV_OK);
                    CHECK(gr.status == 501);
                    dav_response_free(&gr);
                    dav_request_free(&gq);
                }
                /* POST grant, dead token -> 404 */
                dav_request_init(&gq);
                gq.method = "POST";
                gq.path = strdup("/remote.php/dav/index.php/login/v2/flow/deadbeef/grant");
                static char grant_body_dead[] = "user=alice&password=hunter2";
                gq.body = grant_body_dead;
                gq.body_len = strlen(gq.body);
                gq.has_body = true;
                dav_response_init(&gr);
                CHECK(dav_nextcloud_dispatch(g_store, &gq, &ropt, &gr) == DAV_OK);
                CHECK(gr.status == 404);
                dav_response_free(&gr);
                dav_request_free(&gq);
                /* POST grant, password field missing -> 401 */
                {
                    char gpath[512];
                    snprintf(gpath, sizeof(gpath),
                             "/remote.php/dav/index.php/login/v2/flow/%s/grant", flowtok);
                    dav_request_init(&gq);
                    gq.method = "POST";
                    gq.path = strdup(gpath);
                    static char grant_body_short[] = "user=alice";
                    gq.body = grant_body_short;
                    gq.body_len = strlen(gq.body);
                    gq.has_body = true;
                    dav_response_init(&gr);
                    CHECK(dav_nextcloud_dispatch(g_store, &gq, &ropt, &gr) == DAV_OK);
                    CHECK(gr.status == 401);
                    dav_response_free(&gr);
                    dav_request_free(&gq);
                }
                /* POST with form credentials -> 200 */
                {
                    char gpath[512];
                    snprintf(gpath, sizeof(gpath),
                             "/remote.php/dav/index.php/login/v2/flow/%s/grant", flowtok);
                    dav_request_init(&gq);
                    gq.method = "POST";
                    gq.path = strdup(gpath);
                    static char grant_body_ok[] = "user=alice&password=hunter2";
                    gq.body = grant_body_ok;
                    gq.body_len = strlen(gq.body);
                    gq.has_body = true;
                    dav_response_init(&gr);
                    CHECK(dav_nextcloud_dispatch(g_store, &gq, &ropt, &gr) == DAV_OK);
                    CHECK(gr.status == 200);
                    dav_response_free(&gr);
                    dav_request_free(&gq);
                }
            }
        }
    }

    /* --- login flow v2 (Tier 2) --- */
    {
        char lfdir[512], apdir[512];
        snprintf(lfdir, sizeof(lfdir), "%s/loginflow", g_dir);
        snprintf(apdir, sizeof(apdir), "%s/app_password", g_dir);
        dav_nextcloud_options_t lf_opt;
        memset(&lf_opt, 0, sizeof(lf_opt));
        lf_opt.mount = "/remote.php/dav";
        lf_opt.user = "alice";
        lf_opt.login_flow_dir = lfdir;
        lf_opt.app_password_dir = apdir;
        lf_opt.auth_verify = nc_test_auth_verify;
        const char *init_path = "/index.php/login/v2";
        const char *poll_path = "/index.php/login/v2/poll";
        dav_request_t q;
        dav_response_t pr;

        /* adapter probe: enabled only when the store is configured */
        CHECK(dav_nextcloud_is_login_flow_request(init_path, &lf_opt));
        CHECK(dav_nextcloud_is_login_flow_request(poll_path, &lf_opt));
        CHECK(dav_nextcloud_is_login_flow_request("/remote.php/dav/index.php/login/v2", &lf_opt));
        CHECK(!dav_nextcloud_is_login_flow_request(init_path, &g_nc));
        CHECK(!dav_nextcloud_is_login_flow_request(NULL, &lf_opt));
        CHECK(!dav_nextcloud_is_login_flow_request("/index.php/login/", &lf_opt));
        CHECK(!dav_nextcloud_is_login_flow_request("/index.php/login/v2/", &lf_opt));
        CHECK(!dav_nextcloud_is_login_flow_request("/index.php/login/v2/flow/", &lf_opt));
        CHECK(!dav_nextcloud_is_login_flow_request("/index.php/login/v2/flow/x/extra", &lf_opt));

        /* disabled store: dispatch falls through (no route) */
        dav_request_init(&q);
        q.method = "POST";
        q.path = strdup(init_path);
        dav_response_init(&pr);
        CHECK(dav_nextcloud_dispatch(g_store, &q, &g_nc, &pr) == DAV_ERR_NOSUPP);
        dav_response_free(&pr);
        dav_request_free(&q);

        /* init: wrong method -> 405 */
        dav_request_init(&q);
        q.method = "GET";
        q.path = strdup(init_path);
        dav_response_init(&pr);
        CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
        CHECK(pr.status == 405);
        dav_response_free(&pr);
        dav_request_free(&q);

        /* init: JSON with poll token/endpoint and login URL */
        char poll_token[256], login_token[256];
        {
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(init_path);
            CHECK(dav_request_set_header(&q, "User-Agent", "Nextcloud-iOS/test") == 0);
            CHECK(dav_request_set_header(&q, "Host", "cloud.example.com") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(hdr(&pr, "Content-Type") != NULL &&
                  strstr(hdr(&pr, "Content-Type"), "application/json") != NULL);
            CHECK(pr.body.data != NULL);
            CHECK(contains(&pr, "\"poll\":{\"token\":\""));
            CHECK(
                contains(&pr, "\"endpoint\":\"http://cloud.example.com/index.php/login/v2/poll\""));
            CHECK(contains(&pr, "\"login\":\"http://cloud.example.com/index.php/login/v2/flow/"));
            const char *pt = strstr(pr.body.data, "\"token\":\"");
            CHECK(pt != NULL);
            pt += strlen("\"token\":\"");
            size_t pl = 0;
            while (pt[pl] && pt[pl] != '"' && pl < sizeof(poll_token) - 1) {
                poll_token[pl] = pt[pl];
                pl++;
            }
            poll_token[pl] = '\0';
            CHECK(pl == 128);
            const char *lt = strstr(pr.body.data, "/index.php/login/v2/flow/");
            CHECK(lt != NULL);
            lt += strlen("/index.php/login/v2/flow/");
            size_t ll2 = 0;
            while (lt[ll2] && lt[ll2] != '"' && ll2 < sizeof(login_token) - 1) {
                login_token[ll2] = lt[ll2];
                ll2++;
            }
            login_token[ll2] = '\0';
            CHECK(ll2 == 128);
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* poll before grant (form token) -> 404 [] */
        {
            char body[512];
            snprintf(body, sizeof(body), "token=%s", poll_token);
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(poll_path);
            q.body = body;
            q.body_len = strlen(body);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "User-Agent", "Nextcloud-iOS/test") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            CHECK(pr.body.data != NULL && strcmp(pr.body.data, "[]") == 0);
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* browser landing page for a live flow */
        {
            char u[640];
            snprintf(u, sizeof(u), "/index.php/login/v2/flow/%s", login_token);
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup(u);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(hdr(&pr, "Content-Type") != NULL &&
                  strstr(hdr(&pr, "Content-Type"), "text/html") != NULL);
            CHECK(contains(&pr, "<form method=\"post\""));
            CHECK(contains(&pr, "name=\"user\""));
            CHECK(contains(&pr, "name=\"password\""));
            CHECK(contains(&pr, "/grant"));
            dav_response_free(&pr);
            dav_request_free(&q);
            /* unknown login token -> 404 [] */
            dav_request_init(&q);
            q.method = "GET";
            q.path = strdup("/index.php/login/v2/flow/no-such-token");
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            CHECK(pr.body.data != NULL && strcmp(pr.body.data, "[]") == 0);
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* grant with bad credentials -> 401, flow stays pending */
        {
            char u[700], body[256];
            snprintf(u, sizeof(u), "/index.php/login/v2/flow/%s/grant", login_token);
            snprintf(body, sizeof(body), "user=alice&password=wrong");
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(u);
            q.body = body;
            q.body_len = strlen(body);
            q.has_body = true;
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 401);
            CHECK(contains(&pr, "Invalid username or password"));
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* grant with good credentials -> 200 and a minted app password */
        {
            char u[700], body[256];
            snprintf(u, sizeof(u), "/index.php/login/v2/flow/%s/grant", login_token);
            snprintf(body, sizeof(body), "user=alice&password=hunter2");
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(u);
            q.body = body;
            q.body_len = strlen(body);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "Host", "cloud.example.com") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "Access granted"));
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* poll with the wrong User-Agent -> still 404 (not consumed) */
        {
            char body[512];
            snprintf(body, sizeof(body), "token=%s", poll_token);
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(poll_path);
            q.body = body;
            q.body_len = strlen(body);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "User-Agent", "SomebodyElse/1.0") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* poll with the right UA via the query header (iOS shape)
         * consumes exactly once and returns working credentials */
        char minted[256];
        minted[0] = '\0';
        {
            char qh[512];
            snprintf(qh, sizeof(qh), "token=%s", poll_token);
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(poll_path);
            CHECK(dav_request_set_header(&q, "User-Agent", "Nextcloud-iOS/test") == 0);
            CHECK(dav_request_set_header(&q, "Host", "cloud.example.com") == 0);
            CHECK(dav_request_set_header(&q, "X-Alldav-Query", qh) == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            CHECK(contains(&pr, "\"server\":\"http://cloud.example.com\""));
            CHECK(contains(&pr, "\"loginName\":\"alice\""));
            const char *ap = pr.body.data ? strstr(pr.body.data, "\"appPassword\":\"") : NULL;
            CHECK(ap != NULL);
            ap += strlen("\"appPassword\":\"");
            size_t al = 0;
            while (ap[al] && ap[al] != '"' && al < sizeof(minted) - 1) {
                minted[al] = ap[al];
                al++;
            }
            minted[al] = '\0';
            CHECK(al == 43);
            dav_response_free(&pr);
            dav_request_free(&q);
            /* the minted password verifies against the app-password store */
            CHECK(ad_app_password_verify_user(apdir, "alice", minted) == AD_AUTH_OK);
            CHECK(ad_app_password_verify_user(apdir, "alice", "nope-nope") != AD_AUTH_OK);
            ad_app_password_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_app_password_list(apdir, "alice", &ents, &nents) == AD_AUTH_OK);
            CHECK(nents == 1);
            CHECK(ents[0].label && strcmp(ents[0].label, "nextcloud-login-flow") == 0);
            ad_app_password_entries_free(ents, nents);
        }

        /* grant failures are explained on the diag sink: an
         * unreadable app-password store (the production incident:
         * the store file flipped to root-owned 0600 by a
         * root-run admin rewrite, every grant 500ed silently)
         * must produce a named-step diagnostic, and must never
         * carry the submitted password. A healthy grant stays
         * silent. */
        {
            lf_opt.diag = nc_test_diag_sink;
            lf_opt.diag_ud = NULL;
            nc_test_diag_count = 0;
            nc_test_diag_buf[0] = '\0';
            /* fresh flow, healthy store -> grant 200, no diag */
            char tok2[256];
            tok2[0] = '\0';
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(init_path);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 200);
            {
                const char *lt = pr.body.data ? strstr(pr.body.data, "/flow/") : NULL;
                CHECK(lt != NULL);
                if (lt) {
                    lt += strlen("/flow/");
                    size_t ll = 0;
                    while (lt[ll] && lt[ll] != '"' && ll < sizeof(tok2) - 1) {
                        tok2[ll] = lt[ll];
                        ll++;
                    }
                    tok2[ll] = '\0';
                }
                CHECK(tok2[0] != '\0');
            }
            dav_response_free(&pr);
            dav_request_free(&q);
            {
                char u[700], body[256];
                snprintf(u, sizeof(u), "/index.php/login/v2/flow/%s/grant", tok2);
                snprintf(body, sizeof(body), "user=alice&password=hunter2");
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(u);
                q.body = body;
                q.body_len = strlen(body);
                q.has_body = true;
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                dav_response_free(&pr);
                dav_request_free(&q);
            }
            CHECK(nc_test_diag_count == 0);
            /* store file unreadable -> grant 500 + named diagnostic.
             * Skipped under root (the FreeBSD CI VM runs as root,
             * where mode bits do not deny access); the unprivileged
             * runners cover the arm. */
            char storef[640];
            snprintf(storef, sizeof(storef), "%s/alice.app_password", apdir);
            if (geteuid() != 0) {
                CHECK(chmod(storef, 0000) == 0);
                tok2[0] = '\0';
                dav_request_init(&q);
                q.method = "POST";
                q.path = strdup(init_path);
                dav_response_init(&pr);
                CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
                CHECK(pr.status == 200);
                {
                    const char *lt = pr.body.data ? strstr(pr.body.data, "/flow/") : NULL;
                    CHECK(lt != NULL);
                    if (lt) {
                        lt += strlen("/flow/");
                        size_t ll = 0;
                        while (lt[ll] && lt[ll] != '"' && ll < sizeof(tok2) - 1) {
                            tok2[ll] = lt[ll];
                            ll++;
                        }
                        tok2[ll] = '\0';
                    }
                    CHECK(tok2[0] != '\0');
                }
                dav_response_free(&pr);
                dav_request_free(&q);
                {
                    char u[700], body[256];
                    snprintf(u, sizeof(u), "/index.php/login/v2/flow/%s/grant", tok2);
                    snprintf(body, sizeof(body), "user=alice&password=hunter2");
                    dav_request_init(&q);
                    q.method = "POST";
                    q.path = strdup(u);
                    q.body = body;
                    q.body_len = strlen(body);
                    q.has_body = true;
                    dav_response_init(&pr);
                    CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
                    CHECK(pr.status == 500);
                    dav_response_free(&pr);
                    dav_request_free(&q);
                }
                CHECK(nc_test_diag_count == 1);
                CHECK(strstr(nc_test_diag_buf,
                             "login-flow: grant failed: cannot mint app password") != NULL);
                CHECK(strstr(nc_test_diag_buf, "principal=alice") != NULL);
                /* the submitted password never rides a diagnostic */
                CHECK(strstr(nc_test_diag_buf, "hunter2") == NULL);
                CHECK(chmod(storef, 0600) == 0);
            }
            lf_opt.diag = NULL;
        }

        /* second poll -> 404 (consumed exactly once) */
        {
            char body[512];
            snprintf(body, sizeof(body), "token=%s", poll_token);
            dav_request_init(&q);
            q.method = "POST";
            q.path = strdup(poll_path);
            q.body = body;
            q.body_len = strlen(body);
            q.has_body = true;
            CHECK(dav_request_set_header(&q, "User-Agent", "Nextcloud-iOS/test") == 0);
            dav_response_init(&pr);
            CHECK(dav_nextcloud_dispatch(g_store, &q, &lf_opt, &pr) == DAV_OK);
            CHECK(pr.status == 404);
            dav_response_free(&pr);
            dav_request_free(&q);
        }

        /* store API: expiry reads absent; malformed shapes INVALID;
         * plaintext tokens never appear in the record file */
        {
            dav_nc_login_flow_t rec;
            char *pt2 = NULL, *lt2 = NULL;
            int64_t t0 = (int64_t)time(NULL);
            CHECK(dav_nextcloud_login_flow_create(lfdir, "UA/1", t0, 60, &rec, &pt2, &lt2) ==
                  DAV_NC_FLOW_OK);
            CHECK(rec.poll_hash && strlen(rec.poll_hash) == 64);
            CHECK(rec.login_hash && strlen(rec.login_hash) == 64);
            CHECK(pt2 && strlen(pt2) == 128);
            CHECK(lt2 && strlen(lt2) == 128);
            CHECK(rec.granted == 0);
            /* scan the store: no plaintext token on disk */
            {
                char fpath[1024];
                snprintf(fpath, sizeof(fpath), "%s/%s.flow", lfdir, rec.login_hash);
                FILE *ff = fopen(fpath, "r");
                CHECK(ff != NULL);
                char *line = NULL;
                size_t lc = 0;
                CHECK(getline(&line, &lc, ff) >= 0);
                fclose(ff);
                CHECK(strstr(line, pt2) == NULL);
                CHECK(strstr(line, lt2) == NULL);
                free(line);
            }
            /* expired -> NOTFOUND by both keys */
            dav_nc_login_flow_t got;
            CHECK(dav_nextcloud_login_flow_poll_lookup(lfdir, pt2, t0 + 120, &got) ==
                  DAV_NC_FLOW_ERR_NOTFOUND);
            CHECK(dav_nextcloud_login_flow_login_lookup(lfdir, lt2, t0 + 120, &got) ==
                  DAV_NC_FLOW_ERR_NOTFOUND);
            /* malformed token -> INVALID */
            CHECK(dav_nextcloud_login_flow_poll_lookup(lfdir, "bad token!", t0, &got) ==
                  DAV_NC_FLOW_ERR_INVALID);
            {
                dav_nc_login_flow_t bad;
                CHECK(dav_nextcloud_login_flow_create(lfdir, "UA/1", t0, 0, &bad, NULL, NULL) ==
                      DAV_NC_FLOW_ERR_INVALID);
                dav_nextcloud_login_flow_free(&bad);
            }
            CHECK(dav_nextcloud_login_flow_grant(lfdir, lt2, t0, "http://h", "alice", "") ==
                  DAV_NC_FLOW_ERR_INVALID);
            dav_nextcloud_login_flow_free(&rec);
            free(pt2);
            free(lt2);
        }

        /* Direct store lifecycle beyond the HTTP legs: both token
         * lookups resolve the same pending record, a pending flow
         * cannot be consumed, a grant makes it consumable only for
         * the bound User-Agent, and consumption is exactly-once.
         * The expiry sweep in create also removes stale files,
         * including the expired one just created above. */
        {
            dav_nc_login_flow_t rec, got;
            char *pt = NULL, *lt = NULL;
            int64_t t0 = (int64_t)time(NULL);
            CHECK(dav_nextcloud_login_flow_create(lfdir, "UA/store", t0, 60, &rec, &pt, &lt) ==
                  DAV_NC_FLOW_OK);
            CHECK(access(lfdir, F_OK) == 0);
            CHECK(dav_nextcloud_login_flow_poll_lookup(lfdir, pt, t0, &got) == DAV_NC_FLOW_OK);
            CHECK(got.poll_hash && strcmp(got.poll_hash, rec.poll_hash) == 0);
            CHECK(got.login_hash && strcmp(got.login_hash, rec.login_hash) == 0);
            CHECK(got.user_agent && strcmp(got.user_agent, "UA/store") == 0);
            CHECK(got.granted == 0);
            dav_nextcloud_login_flow_free(&got);
            CHECK(dav_nextcloud_login_flow_login_lookup(lfdir, lt, t0, &got) == DAV_NC_FLOW_OK);
            CHECK(got.poll_hash && strcmp(got.poll_hash, rec.poll_hash) == 0);
            dav_nextcloud_login_flow_free(&got);
            /* An unreadable foreign .flow file must not poison
             * scans: plant a mode-0000 decoy (e.g. a stale record
             * owned by another uid) and verify lookups of the real
             * record still succeed. Skipped as root (perms are
             * bypassed, fopen would succeed and parse-fail-skip
             * instead - same observable outcome, different path). */
            if (geteuid() != 0) {
                char decoy[1200];
                snprintf(decoy, sizeof(decoy),
                         "%s/0000000000000000000000000000000000000000000000000000000000000000.flow",
                         lfdir);
                FILE *df = fopen(decoy, "w");
                CHECK(df != NULL);
                if (df) {
                    CHECK(fputs("not a record\n", df) >= 0);
                    fclose(df);
                    CHECK(chmod(decoy, 0) == 0);
                    CHECK(dav_nextcloud_login_flow_login_lookup(lfdir, lt, t0, &got) ==
                          DAV_NC_FLOW_OK);
                    dav_nextcloud_login_flow_free(&got);
                    CHECK(dav_nextcloud_login_flow_poll_lookup(lfdir, pt, t0, &got) ==
                          DAV_NC_FLOW_OK);
                    dav_nextcloud_login_flow_free(&got);
                    CHECK(chmod(decoy, 0600) == 0);
                    unlink(decoy);
                }
            }
            /* Missing store and malformed token shapes. */
            CHECK(dav_nextcloud_login_flow_poll_lookup(NULL, pt, t0, &got) ==
                  DAV_NC_FLOW_ERR_INVALID);
            CHECK(dav_nextcloud_login_flow_poll_lookup(lfdir, pt, t0, NULL) ==
                  DAV_NC_FLOW_ERR_INVALID);
            CHECK(dav_nextcloud_login_flow_login_lookup(lfdir, "bad token!", t0, &got) ==
                  DAV_NC_FLOW_ERR_INVALID);
            CHECK(dav_nextcloud_login_flow_create(NULL, "UA", t0, 60, &got, NULL, NULL) ==
                  DAV_NC_FLOW_ERR_INVALID);
            dav_nextcloud_login_flow_free(&got);
            {
                dav_nc_login_flow_t bad;
                char longua[514];
                memset(longua, 'a', sizeof(longua) - 1);
                longua[sizeof(longua) - 1] = '\0';
                CHECK(dav_nextcloud_login_flow_create(lfdir, longua, t0, 60, &bad, NULL, NULL) ==
                      DAV_NC_FLOW_ERR_INVALID);
                dav_nextcloud_login_flow_free(&bad);
            }
            /* A token minted for another flow is unknown here. */
            {
                dav_nc_login_flow_t other;
                char *opt = NULL, *olt = NULL;
                CHECK(dav_nextcloud_login_flow_create(lfdir, "UA/other", t0, 60, &other, &opt,
                                                      &olt) == DAV_NC_FLOW_OK);
                CHECK(dav_nextcloud_login_flow_consume(lfdir, opt, "UA/other", t0, &got) ==
                      DAV_NC_FLOW_ERR_NOTFOUND);
                dav_nextcloud_login_flow_free(&got);
                dav_nextcloud_login_flow_free(&other);
                free(opt);
                free(olt);
            }
            /* Pending, then granted but wrong User-Agent: NOTFOUND
             * and the record survives both refusals. */
            CHECK(dav_nextcloud_login_flow_consume(lfdir, pt, "UA/store", t0, &got) ==
                  DAV_NC_FLOW_ERR_NOTFOUND);
            dav_nextcloud_login_flow_free(&got);
            CHECK(dav_nextcloud_login_flow_grant(lfdir, lt, t0, "https://cloud.example", "alice",
                                                 "minted-app-password") == DAV_NC_FLOW_OK);
            CHECK(dav_nextcloud_login_flow_consume(lfdir, pt, "UA/wrong", t0, &got) ==
                  DAV_NC_FLOW_ERR_NOTFOUND);
            dav_nextcloud_login_flow_free(&got);
            CHECK(dav_nextcloud_login_flow_consume(lfdir, pt, "UA/store", t0, &got) ==
                  DAV_NC_FLOW_OK);
            CHECK(got.granted == 1);
            CHECK(got.server && strcmp(got.server, "https://cloud.example") == 0);
            CHECK(got.login_name && strcmp(got.login_name, "alice") == 0);
            CHECK(got.app_password && strcmp(got.app_password, "minted-app-password") == 0);
            dav_nextcloud_login_flow_free(&got);
            /* Exactly once: record gone, both keys read absent. */
            CHECK(dav_nextcloud_login_flow_poll_lookup(lfdir, pt, t0, &got) ==
                  DAV_NC_FLOW_ERR_NOTFOUND);
            CHECK(dav_nextcloud_login_flow_consume(lfdir, pt, "UA/store", t0, &got) ==
                  DAV_NC_FLOW_ERR_NOTFOUND);
            dav_nextcloud_login_flow_free(&got);
            CHECK(dav_nextcloud_login_flow_grant(lfdir, lt, t0, "https://cloud.example", "alice",
                                                 "again") == DAV_NC_FLOW_ERR_NOTFOUND);
            CHECK(dav_nextcloud_login_flow_grant(lfdir, "bad token!", t0, "s", "u", "p") ==
                  DAV_NC_FLOW_ERR_INVALID);
            CHECK(dav_nextcloud_login_flow_grant(lfdir, lt, t0, "bad\tserver", "alice", "pw") ==
                  DAV_NC_FLOW_ERR_INVALID);
            CHECK(dav_nextcloud_login_flow_poll_lookup(lfdir, "", t0, &got) ==
                  DAV_NC_FLOW_ERR_INVALID);
            {
                char longtok[130];
                memset(longtok, 'a', sizeof(longtok) - 1);
                longtok[sizeof(longtok) - 1] = '\0';
                CHECK(dav_nextcloud_login_flow_poll_lookup(lfdir, longtok, t0, &got) ==
                      DAV_NC_FLOW_ERR_INVALID);
                dav_nc_login_flow_t bad;
                CHECK(dav_nextcloud_login_flow_create(lfdir, "bad\tua", t0, 60, &bad, NULL, NULL) ==
                      DAV_NC_FLOW_ERR_INVALID);
                dav_nextcloud_login_flow_free(&bad);
                CHECK(dav_nextcloud_login_flow_consume(lfdir, "bad token!", "UA", t0, &got) ==
                      DAV_NC_FLOW_ERR_INVALID);
            }
            dav_nextcloud_login_flow_free(&rec);
            free(pt);
            free(lt);
        }

        /* Nested store creation, expiry sweep of hand-written stale
         * records, malformed neighbours skipped by the scan, and an
         * unreadable record reported as IO. */
        {
            char nested[1024];
            snprintf(nested, sizeof(nested), "%s/a/b/c", lfdir);
            dav_nc_login_flow_t rec;
            char *pt = NULL, *lt = NULL;
            int64_t t0 = (int64_t)time(NULL);
            CHECK(dav_nextcloud_login_flow_create(nested, NULL, t0, 60, &rec, &pt, &lt) ==
                  DAV_NC_FLOW_OK);
            CHECK(rec.user_agent && rec.user_agent[0] == '\0');
            dav_nextcloud_login_flow_free(&rec);
            /* Stale record swept by the next create in this dir. */
            char stale[2048];
            snprintf(stale, sizeof(stale), "%s/%064d.flow", nested, 7);
            {
                FILE *sf = fopen(stale, "w");
                CHECK(sf != NULL);
                CHECK(fprintf(sf, "%064d\t%064d\t%lld\t%lld\t0\t\t\t\tUA\n", 1, 2,
                              (long long)(t0 - 120), (long long)(t0 - 60)) > 0);
                fclose(sf);
            }
            {
                dav_nc_login_flow_t rec2;
                char *pt2 = NULL, *lt2 = NULL;
                CHECK(dav_nextcloud_login_flow_create(nested, "UA", t0, 60, &rec2, &pt2, &lt2) ==
                      DAV_NC_FLOW_OK);
                CHECK(access(stale, F_OK) != 0);
                dav_nextcloud_login_flow_free(&rec2);
                free(pt2);
                free(lt2);
            }
            /* Malformed and non-flow neighbours are skipped, then a
             * chmod-0000 record surfaces as IO (skipped as root). */
            {
                char junk[2048];
                snprintf(junk, sizeof(junk), "%s/nothex.flow", nested);
                FILE *jf = fopen(junk, "w");
                CHECK(jf != NULL);
                CHECK(fputs("garbage\trow\n", jf) >= 0);
                fclose(jf);
                snprintf(junk, sizeof(junk), "%s/%064d.flow", nested, 9);
                jf = fopen(junk, "w");
                CHECK(jf != NULL);
                CHECK(fputs("too\tfew\tfields\n", jf) >= 0);
                fclose(jf);
                dav_nc_login_flow_t got;
                CHECK(dav_nextcloud_login_flow_poll_lookup(nested, pt, t0, &got) == DAV_NC_FLOW_OK);
                dav_nextcloud_login_flow_free(&got);
                {
                    char emptypath[2048];
                    snprintf(emptypath, sizeof(emptypath), "%s/%064d.flow", nested, 13);
                    FILE *ef = fopen(emptypath, "w");
                    CHECK(ef != NULL);
                    fclose(ef);
                    CHECK(dav_nextcloud_login_flow_poll_lookup(nested, pt, t0, &got) ==
                          DAV_NC_FLOW_OK);
                    dav_nextcloud_login_flow_free(&got);
                }
                if (geteuid() != 0) {
                    char badpath[2048];
                    snprintf(badpath, sizeof(badpath), "%s/%064d.flow", nested, 11);
                    jf = fopen(badpath, "w");
                    CHECK(jf != NULL);
                    CHECK(fprintf(jf, "%064d\t%064d\t%lld\t%lld\t1\ts\tu\tp\tUA\n", 3, 4,
                                  (long long)t0, (long long)(t0 + 600)) > 0);
                    fclose(jf);
                    CHECK(chmod(badpath, 0000) == 0);
                    /* An unreadable entry is skipped, not fatal:
                     * the scan must still find the real record
                     * (regression: one foreign-owned .flow file
                     * used to poison every lookup into a 404). */
                    CHECK(dav_nextcloud_login_flow_poll_lookup(nested, pt, t0, &got) ==
                          DAV_NC_FLOW_OK);
                    dav_nextcloud_login_flow_free(&got);
                    CHECK(chmod(badpath, 0600) == 0);
                }
            }
            free(pt);
            free(lt);
        }
    }
    dav_store_close(g_store);
    fprintf(stderr, "test_nextcloud: ok\n");
    return 0;
}
