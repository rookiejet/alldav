#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * Micro-benchmarks for the DAV dispatch path (Phase 5 baseline).
 *
 * Methodology: single-threaded, in-process dav_dispatch() against a
 * temp fs store. No sockets, no HTTP. Each case runs a warm-up plus
 * N timed iterations; the reported figure is the median wall time per
 * operation and the throughput derived from it. File bodies are
 * materialised exactly like the unit tests do.
 *
 * Cases:
 *   put_small    PUT 1 KiB then DELETE (fsync included: it is part of
 *                the real write path)
 *   get_small    GET a pre-seeded 1 KiB file
 *   propfind_d1  PROPFIND Depth:1 over a 200-member collection
 *   lock_churn   LOCK + UNLOCK pairs on one resource
 *   xml_parse    ad_xml_parse() of a representative PROPFIND body
 *
 * Usage: bench_dav [iterations]
 */
#include "alldav/dav.h"
#include "alldav/xml.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static dav_store_t *g_store;
static char g_dir[256];
static long g_iters = 1000;

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static dav_err_t do_req(const char *method, const char *path, const char *body,
                        const char *const *hdrs, size_t nhdrs, dav_response_t *resp) {
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    /* resp is always initialised, even on early failure paths, so
     * callers may safely inspect and free it unconditionally */
    dav_response_init(resp);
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
    dav_err_t e = dav_dispatch(g_store, &req, "/dav", resp);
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

typedef void (*bench_fn)(void);

static double bench_median_ms(const char *name, bench_fn fn, long iters) {
    /* warm-up */
    for (long i = 0; i < 20; i++)
        fn();
    double *samples = malloc((size_t)iters * sizeof(double));
    if (!samples) {
        fprintf(stderr, "oom\n");
        exit(1);
    }
    for (long i = 0; i < iters; i++) {
        double t0 = now_ms();
        fn();
        samples[i] = now_ms() - t0;
    }
    /* median via insertion sort (samples are small; avoids qsort) */
    for (long i = 1; i < iters; i++) {
        double v = samples[i];
        long j = i - 1;
        while (j >= 0 && samples[j] > v) {
            samples[j + 1] = samples[j];
            j--;
        }
        samples[j + 1] = v;
    }
    double med = samples[iters / 2];
    double mn = samples[0], mx = samples[iters - 1];
    printf("%-14s median %9.4f ms  min %9.4f  max %9.4f  (%ld iters, %.0f ops/s)\n", name, med, mn,
           mx, iters, med > 0 ? 1000.0 / med : 0.0);
    free(samples);
    return med;
}

static char g_payload[1025];

static void bench_put_small(void) {
    dav_response_t resp;
    (void)do_req("PUT", "/bench-put.txt", g_payload, NULL, 0, &resp);
    dav_response_free(&resp);
    (void)do_req("DELETE", "/bench-put.txt", NULL, NULL, 0, &resp);
    dav_response_free(&resp);
}

static void bench_get_small(void) {
    dav_response_t resp;
    (void)do_req("GET", "/seed.txt", NULL, NULL, 0, &resp);
    dav_response_free(&resp);
}

static void bench_propfind_d0(void) {
    static const char *const h[] = {"Depth: 0"};
    dav_response_t resp;
    (void)do_req("PROPFIND", "/coll", NULL, h, 1, &resp);
    dav_response_free(&resp);
}

static void bench_propfind_d1(void) {
    static const char *const h[] = {"Depth: 1"};
    dav_response_t resp;
    (void)do_req("PROPFIND", "/coll", NULL, h, 1, &resp);
    dav_response_free(&resp);
}

static const char g_lock_body[] =
    "<?xml version=\"1.0\"?>"
    "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>"
    "<D:locktype><D:write/></D:locktype><D:owner>bench</D:owner></D:lockinfo>";

static void bench_lock_churn(void) {
    dav_response_t resp;
    (void)do_req("LOCK", "/seed.txt", g_lock_body, NULL, 0, &resp);
    char tok[256] = {0};
    if (resp.body.data) {
        const char *s = strstr(resp.body.data, "opaquelocktoken:");
        if (s) {
            s += strlen("opaquelocktoken:");
            const char *e = strpbrk(s, "<\r\n\0");
            /* token chars are hex-ish; stop at markup or whitespace */
            const char *stop = s;
            while (*stop && *stop != '<' && *stop != '\r' && *stop != '\n' && *stop != ' ')
                stop++;
            (void)e;
            if ((size_t)(stop - s) < sizeof(tok)) {
                memcpy(tok, s, (size_t)(stop - s));
                tok[stop - s] = '\0';
            }
        }
    }
    dav_response_free(&resp);
    if (tok[0]) {
        char locktok[320];
        snprintf(locktok, sizeof(locktok), "Lock-Token: <opaquelocktoken:%s>", tok);
        const char *h[] = {locktok};
        (void)do_req("UNLOCK", "/seed.txt", NULL, h, 1, &resp);
        dav_response_free(&resp);
    }
}

static const char g_propfind_body[] =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<D:propfind xmlns:D=\"DAV:\" xmlns:oc=\"http://owncloud.org/ns\">"
    "<D:prop><D:getetag/><D:getcontentlength/><oc:id/><oc:size/>"
    "<oc:permissions/><oc:checksums/></D:prop></D:propfind>";

static void bench_xml_parse(void) {
    ad_xml_tree_t t;
    memset(&t, 0, sizeof(t));
    int rc = ad_xml_parse(g_propfind_body, strlen(g_propfind_body), NULL, &t, NULL);
    if (rc == 0)
        ad_xml_free(&t);
}

int main(int argc, char **argv) {
    if (argc > 1)
        g_iters = strtol(argv[1], NULL, 10);
    if (g_iters < 10)
        g_iters = 10;
    strcpy(g_dir, "/tmp/alldav-bench-XXXXXX");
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

    dav_response_t resp;
    /* seed file for GET / LOCK */
    (void)do_req("PUT", "/seed.txt", g_payload, NULL, 0, &resp);
    dav_response_free(&resp);
    /* collection with 200 members for PROPFIND Depth:1 */
    (void)do_req("MKCOL", "/coll", NULL, NULL, 0, &resp);
    dav_response_free(&resp);
    for (int i = 0; i < 200; i++) {
        char p[64];
        snprintf(p, sizeof(p), "/coll/m%03d.txt", i);
        (void)do_req("PUT", p, g_payload, NULL, 0, &resp);
        dav_response_free(&resp);
    }
    /* sanity: seeding must have produced a listable collection */
    {
        static const char *const hh[] = {"Depth: 1"};
        (void)do_req("PROPFIND", "/coll", NULL, hh, 1, &resp);
        if (resp.status != 207 || !resp.body.data || resp.body.len < 200 * 20) {
            fprintf(stderr, "bench seeding failed: PROPFIND status=%d bodylen=%zu\n", resp.status,
                    resp.body.data ? resp.body.len : (size_t)0);
            dav_response_free(&resp);
            return 1;
        }
        dav_response_free(&resp);
    }

    printf("alldav bench_dav: iters=%ld store=%s\n", g_iters, g_dir);
    bench_median_ms("put_small", bench_put_small, g_iters);
    bench_median_ms("get_small", bench_get_small, g_iters);
    bench_median_ms("propfind_d0", bench_propfind_d0, g_iters);
    bench_median_ms("propfind_d1", bench_propfind_d1, g_iters);
    if (g_iters > 200)
        bench_median_ms("lock_churn", bench_lock_churn, g_iters / 4);
    else
        bench_median_ms("lock_churn", bench_lock_churn, g_iters);
    bench_median_ms("xml_parse", bench_xml_parse, g_iters);

    dav_store_close(g_store);
    return 0;
}
