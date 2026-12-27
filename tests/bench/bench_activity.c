#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * Activity-journal cost benchmark (dispatch-level, in-process).
 *
 * This harness exists to measure what recording one Nextcloud
 * activity event costs the request that triggered it, as the
 * per-user NDJSON stream grows. It drives the real
 * dav_nextcloud_dispatch() files route against a temp fs store
 * whose stream file is pre-seeded with N valid rows, then times:
 *
 *   nc_put_new     PUT create via /remote.php/dav/files/alice/...
 *                  (records one file_created event)
 *   nc_put_over    PUT overwrite of an existing file (records
 *                  one file_changed event; the oc:id sidecar
 *                  already exists, so the mint cost is absent)
 *   nc_put_delete  PUT then DELETE via the files route (records
 *                  file_created + file_deleted through the trash
 *                  move-in; two journal appends per op)
 *   bare_put       PUT the same bytes at the bare DAV root mount
 *                  (records nothing today: the control baseline)
 *   act_read       GET the activity feed, newest page (loads and
 *                  parses the whole stream, then pages)
 *   act_read_old   GET the activity feed at the oldest page via
 *                  since=<newest id> ascending walk start
 *
 * The journal-attributable cost at each stream size is reported
 * as nc_put_new minus bare_put (same 1 KiB body, same store,
 * same dispatch layers below the recorder). Sizes are rows:
 * 0, 1k, 10k, 100k by default. Seeding writes rows directly in
 * the recorder's wire format (the serialise shape in
 * src/nextcloud/nextcloud.c), so a format change must update
 * the seed writer here too.
 *
 * Usage: bench-activity [iterations] [--sizes 0,1000,...]
 *        [--scale N]   (multiply every size and iteration count)
 *
 * Build with -DALLDAV_BUILD_BENCH=ON (target bench-activity).
 * Numbers are host-local medians, not network figures; run
 * before/after a recorder change on the same host and build.
 */
#include "alldav/dav.h"
#include "alldav/nextcloud.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static dav_store_t *g_store;
static char g_dir[256];
static long g_iters = 200;
static const char *g_user = "alice";
static char g_payload[1025];

/* Shared-root (pin) options, the test_nextcloud.c shape: the pin
 * user is both the files/{user} segment and the activity actor. */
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
                                             NULL};

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median_of(double *samples, long n) {
    qsort(samples, (size_t)n, sizeof(double), cmp_double);
    return samples[n / 2];
}

/* One dispatch through the Nextcloud layer. The response body is
 * drained (file_fd materialised) exactly like the unit tests do,
 * so timed bodies are the bytes a client would read. */
static dav_err_t nc_dispatch_req(const char *method, const char *path, const char *body,
                                 const char *const *hdrs, size_t nhdrs, dav_response_t *resp) {
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    char norm[DAV_MAX_PATH];
    if (dav_normalize_path(path, norm, sizeof(norm)) != 0) {
        dav_request_free(&req);
        return DAV_ERR_INVALID;
    }
    req.path = strdup(norm);
    if (!req.path) {
        dav_request_free(&req);
        return DAV_ERR_NOMEM;
    }
    for (size_t i = 0; i < nhdrs; i++) {
        const char *colon = strchr(hdrs[i], ':');
        if (!colon)
            continue;
        char *name = strndup(hdrs[i], (size_t)(colon - hdrs[i]));
        const char *v = colon + 1;
        while (*v == ' ')
            v++;
        if (name)
            (void)dav_request_set_header(&req, name, v);
        free(name);
    }
    if (body) {
        req.body = body;
        req.body_len = strlen(body);
        req.has_body = true;
    }
    dav_response_init(resp);
    dav_err_t e = dav_nextcloud_dispatch(g_store, &req, &g_nc, resp);
    if (resp->file_fd >= 0 && resp->file_len > 0) {
        (void)lseek(resp->file_fd, (off_t)resp->file_off, SEEK_SET);
        uint64_t left = resp->file_len;
        char buf[8192];
        while (left > 0) {
            size_t want = left < sizeof(buf) ? (size_t)left : sizeof(buf);
            ssize_t r = read(resp->file_fd, buf, want);
            if (r <= 0)
                break;
            (void)ad_buf_append(&resp->body, buf, (size_t)r);
            left -= (uint64_t)r;
        }
    }
    dav_request_free(&req);
    return e;
}

/* One dispatch through plain DAV (the bare-mount control: same
 * store and body, no Nextcloud wrapper, no recording). */
static dav_err_t bare_dispatch_req(const char *method, const char *path, const char *body,
                                   dav_response_t *resp) {
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    char norm[DAV_MAX_PATH];
    if (dav_normalize_path(path, norm, sizeof(norm)) != 0) {
        dav_request_free(&req);
        return DAV_ERR_INVALID;
    }
    req.path = strdup(norm);
    if (!req.path) {
        dav_request_free(&req);
        return DAV_ERR_NOMEM;
    }
    if (body) {
        req.body = body;
        req.body_len = strlen(body);
        req.has_body = true;
    }
    dav_response_init(resp);
    dav_err_t e = dav_dispatch(g_store, &req, "/", resp);
    dav_request_free(&req);
    return e;
}

static int mkdir_p(const char *path) {
    char tmp[DAV_MAX_PATH];
    size_t len = strlen(path);
    if (len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            (void)mkdir(tmp, 0755);
            tmp[i] = '/';
        }
    }
    return mkdir(tmp, 0755) == 0 || errno == EEXIST ? 0 : -1;
}

/* Seed the stream file with nrows valid rows in the recorder's
 * wire format. Rows name nonexistent objects (the recorder does
 * not care; only the parse/append cost matters) with object_ids
 * in the minted range so preview lookups miss cleanly. */
static int seed_stream(long nrows) {
    char dir[DAV_MAX_PATH], path[DAV_MAX_PATH];
    int dn = snprintf(dir, sizeof(dir), "%s/.alldav.d/activity", g_dir);
    int pn = snprintf(path, sizeof(path), "%s/%s.ndjson", dir, g_user);
    if (dn < 0 || (size_t)dn >= sizeof(dir) || pn < 0 || (size_t)pn >= sizeof(path))
        return -1;
    if (mkdir_p(dir) != 0)
        return -1;
    FILE *f = fopen(path, "w");
    if (!f)
        return -1;
    for (long i = 0; i < nrows; i++) {
        char num[64], idx[32], row[1024];
        snprintf(idx, sizeof(idx), "%ld", i);
        snprintf(num, sizeof(num), "%08ld", (long)(100000000 + i));
        int rn = snprintf(row, sizeof(row),
                          "{\"app\":\"files\",\"type\":\"file_created\",\"user\":\"%s\","
                          "\"timestamp\":1700000000,\"object_type\":\"files\","
                          "\"object_id\":\"%s\",\"object_name\":\"/seed/fill-%s.txt\","
                          "\"subject\":\"You created /seed/fill-%s.txt\","
                          "\"message\":\"\",\"verb\":\"created\"}\n",
                          g_user, num, idx, idx);
        if (rn < 0 || (size_t)rn >= sizeof(row) || fwrite(row, 1, (size_t)rn, f) != (size_t)rn) {
            fclose(f);
            return -1;
        }
    }
    if (fclose(f) != 0)
        return -1;
    struct stat st;
    return stat(path, &st) == 0 ? 0 : -1;
}

static long stream_bytes(long nrows) {
    char path[DAV_MAX_PATH];
    int pn = snprintf(path, sizeof(path), "%s/.alldav.d/activity/%s.ndjson", g_dir, g_user);
    if (pn < 0 || (size_t)pn >= sizeof(path))
        return 0;
    struct stat st;
    (void)nrows;
    return stat(path, &st) == 0 ? (long)st.st_size : 0;
}

typedef dav_err_t (*op_fn)(dav_response_t *resp, void *ud);
typedef struct {
    const char *path;
    int expect_status;
} op_expect_t;

static double bench_op(const char *name, const char *path, int expect_status, op_fn fn, void *ud,
                       long iters, long *fails_out) {
    /* warm-up (also settles the stream's first-touch costs) */
    for (long i = 0; i < 20; i++) {
        dav_response_t resp;
        (void)fn(&resp, ud);
        dav_response_free(&resp);
    }
    double *samples = malloc((size_t)iters * sizeof(double));
    if (!samples) {
        fprintf(stderr, "oom\n");
        exit(1);
    }
    long fails = 0;
    for (long i = 0; i < iters; i++) {
        dav_response_t resp;
        double t0 = now_ms();
        (void)fn(&resp, ud);
        samples[i] = now_ms() - t0;
        if (expect_status > 0 && resp.status != expect_status)
            fails++;
        dav_response_free(&resp);
    }
    if (fails_out)
        *fails_out = fails;
    double med = median_of(samples, iters);
    double mn = samples[0], mx = samples[iters - 1];
    printf("%-28s median %9.4f ms  min %9.4f  max %9.4f  (fails=%ld)\n", name, med, mn, mx, fails);
    (void)path;
    free(samples);
    return med;
}

/* measured operations ------------------------------------------------- */

static char g_nc_path[DAV_MAX_PATH];
static char g_bare_path[DAV_MAX_PATH];
static long g_op_seq;

static dav_err_t op_nc_put_new(dav_response_t *resp, void *ud) {
    (void)ud;
    char p[DAV_MAX_PATH];
    snprintf(p, sizeof(p), "/remote.php/dav/files/%s/bench-nc-%ld.txt", g_user, g_op_seq++);
    snprintf(g_nc_path, sizeof(g_nc_path), "%s", p);
    return nc_dispatch_req("PUT", p, g_payload, NULL, 0, resp);
}

static dav_err_t op_nc_put_over(dav_response_t *resp, void *ud) {
    (void)ud;
    char p[DAV_MAX_PATH];
    snprintf(p, sizeof(p), "/remote.php/dav/files/%s/bench-over.txt", g_user);
    snprintf(g_nc_path, sizeof(g_nc_path), "%s", p);
    return nc_dispatch_req("PUT", p, g_payload, NULL, 0, resp);
}

static dav_err_t op_bare_put(dav_response_t *resp, void *ud) {
    (void)ud;
    char p[DAV_MAX_PATH];
    snprintf(p, sizeof(p), "/bench-bare-%ld.txt", g_op_seq++);
    snprintf(g_bare_path, sizeof(g_bare_path), "%s", p);
    return bare_dispatch_req("PUT", p, g_payload, resp);
}

static dav_err_t op_nc_delete(dav_response_t *resp, void *ud) {
    (void)ud;
    /* create-then-delete as one timed op: the DELETE leg records
     * the file_deleted event; the create leg's own record is
     * identical for every size, so the growth curve is still
     * the recorder's. */
    char p[DAV_MAX_PATH];
    snprintf(p, sizeof(p), "/remote.php/dav/files/%s/bench-del-%ld.txt", g_user, g_op_seq++);
    dav_response_t setup;
    (void)nc_dispatch_req("PUT", p, g_payload, NULL, 0, &setup);
    dav_response_free(&setup);
    return nc_dispatch_req("DELETE", p, NULL, NULL, 0, resp);
}

static dav_err_t op_act_read(dav_response_t *resp, void *ud) {
    (void)ud;
    static const char *const hdrs[] = {"OCS-APIRequest: true", "Accept: application/json",
                                       "X-Alldav-Query: limit=50"};
    return nc_dispatch_req("GET", "/ocs/v2.php/apps/activity/api/v2/activity/all", NULL, hdrs, 3,
                           resp);
}

static dav_err_t op_act_read_search(dav_response_t *resp, void *ud) {
    (void)ud;
    static const char *const hdrs[] = {"OCS-APIRequest: true", "Accept: application/json",
                                       "X-Alldav-Query: search=bench-nc&limit=50"};
    return nc_dispatch_req("GET", "/ocs/v2.php/apps/activity/api/v2/activity/all", NULL, hdrs, 3,
                           resp);
}

static dav_err_t op_act_read_previews(dav_response_t *resp, void *ud) {
    (void)ud;
    static const char *const hdrs[] = {"OCS-APIRequest: true", "Accept: application/json",
                                       "X-Alldav-Query: search=bench-nc&previews=true&limit=50"};
    return nc_dispatch_req("GET", "/ocs/v2.php/apps/activity/api/v2/activity/all", NULL, hdrs, 3,
                           resp);
}

int main(int argc, char **argv) {
    long scale = 1;
    static long sizes[] = {0, 1000, 10000, 100000};
    long nsizes = 4;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scale") == 0 && i + 1 < argc) {
            scale = strtol(argv[++i], NULL, 10);
            if (scale < 1)
                scale = 1;
        } else if (strcmp(argv[i], "--sizes") == 0 && i + 1 < argc) {
            /* comma list replaces the default ladder */
            nsizes = 0;
            char *s = argv[++i];
            char *save = NULL;
            char *tok = strtok_r(s, ",", &save);
            while (tok && nsizes < 16) {
                sizes[nsizes++] = strtol(tok, NULL, 10);
                tok = strtok_r(NULL, ",", &save);
            }
            if (nsizes == 0)
                nsizes = 4;
        } else {
            long v = strtol(argv[i], NULL, 10);
            if (v > 0)
                g_iters = v;
        }
    }
    g_iters *= scale;
    if (g_iters < 10)
        g_iters = 10;

    strcpy(g_dir, "/tmp/alldav-bench-activity-XXXXXX");
    if (!mkdtemp(g_dir)) {
        perror("mkdtemp");
        return 1;
    }
    dav_err_t err = DAV_OK;
    g_store = dav_store_open_fs(g_dir, &err);
    if (!g_store) {
        fprintf(stderr, "cannot open store (err %d)\n", (int)err);
        return 1;
    }
    memset(g_payload, 'x', sizeof(g_payload) - 1);
    g_payload[sizeof(g_payload) - 1] = '\0';

    /* seed the overwrite/delete targets once (their oc:id sidecars
     * exist before timing, so only the recorder append is timed) */
    {
        dav_response_t resp;
        (void)nc_dispatch_req("PUT", "/remote.php/dav/files/alice/bench-over.txt", g_payload, NULL,
                              0, &resp);
        dav_response_free(&resp);
    }

    printf("alldav bench-activity: iters=%ld store=%s\n", g_iters, g_dir);
    for (long si = 0; si < nsizes; si++) {
        long nrows = sizes[si] * scale;
        if (seed_stream(nrows) != 0) {
            fprintf(stderr, "seed_stream(%ld) failed\n", nrows);
            dav_store_close(g_store);
            return 1;
        }
        long fails = 0;
        long bytes = stream_bytes(nrows);
        printf("-- stream rows=%ld bytes=%ld (iters=%ld)\n", nrows, bytes, g_iters);

        double bare =
            bench_op("bare_put (control)", g_bare_path, 201, op_bare_put, NULL, g_iters, &fails);
        double ncnew = bench_op("nc_put_new", g_nc_path, 201, op_nc_put_new, NULL, g_iters, &fails);
        double ncover =
            bench_op("nc_put_over", g_nc_path, 204, op_nc_put_over, NULL, g_iters, &fails);
        double ncdel =
            bench_op("nc_put_delete", g_nc_path, 204, op_nc_delete, NULL, g_iters, &fails);
        double rd =
            bench_op("act_read (newest page)", "/ocs/v2.php/apps/activity/api/v2/activity/all", 200,
                     op_act_read, NULL, g_iters, &fails);
        double rds = bench_op("act_read (search)", "/ocs/v2.php/apps/activity/api/v2/activity/all",
                              200, op_act_read_search, NULL, g_iters, &fails);
        double rdp =
            bench_op("act_read (previews)", "/ocs/v2.php/apps/activity/api/v2/activity/all", 200,
                     op_act_read_previews, NULL, g_iters, &fails);
        printf("   journal delta: put_new-bare=%.4f ms  put_over-bare=%.4f ms  "
               "delete-bare=%.4f ms\n",
               ncnew - bare, ncover - bare, ncdel - bare);
        printf("   read cost: newest=%.4f ms search=%.4f ms previews=%.4f ms\n", rd, rds, rdp);
        if (fails > 0)
            fprintf(stderr, "WARNING: %ld ops missed their expected status at rows=%ld\n", fails,
                    nrows);
    }

    dav_store_close(g_store);
    return 0;
}
