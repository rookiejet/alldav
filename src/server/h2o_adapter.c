#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * alldavd-h2o - thin test-adapter main over libdavh2o.
 *
 * Usage: alldavd-h2o <root-dir> <port> [mount-prefix]
 * Env: ALLDAV_UID=<uid> selects the vdir store for that principal;
 *      ALLDAV_BASIC_USER/ALLDAV_BASIC_PASS enable the Basic stub;
 *      ALLDAV_NEXTCLOUD=1 enables /remote.php/dav (ALLDAV_NC_USER
 *      optionally restricts the user segment); ALLDAV_HTTP3=1 with
 *      ALLDAV_TLS_CERT/ALLDAV_TLS_KEY serves HTTP/3 on the same port;
 *      ALLDAV_MAX_BODY sets the request-body cap in bytes (default
 *      16 MiB; values above the adapter ceiling are clamped).
 * Plain HTTP on loopback; see davh2o.c and DESIGN Sec. 12.
 */
#include "alldav/dav.h"
#include "alldav/davh2o.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <root-dir> <port> [mount-prefix]\n", argv[0]);
        return 2;
    }
    long port = strtol(argv[2], NULL, 10);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "bad port\n");
        return 2;
    }
    dav_err_t err = DAV_OK;
    const char *uid = getenv("ALLDAV_UID");
    dav_store_t *store = (uid && uid[0]) ? dav_store_open_vdir(argv[1], uid, &err)
                                         : dav_store_open_fs(argv[1], &err);
    if (!store) {
        fprintf(stderr, "cannot open store %s (err %d)\n", argv[1], (int)err);
        return 1;
    }
    {
        const char *senv = getenv("ALLDAV_SEARCH");
        const char *pdfenv = getenv("ALLDAV_SEARCH_PDFTOTEXT");
        dav_search_config_t scfg = {!(senv && strcmp(senv, "0") == 0),
                                    (pdfenv && pdfenv[0]) ? pdfenv : "/usr/local/bin/pdftotext",
                                    16LL << 20, 1LL << 20, 10};
        dav_store_set_search_config(store, &scfg);
    }
    davh2o_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.store = store;
    opts.root_label = argv[1];
    opts.port = port;
    opts.mount = argc >= 4 ? argv[3] : "";
    const char *nc = getenv("ALLDAV_NEXTCLOUD");
#ifdef ALLDAV_HAVE_LIBCRYPTO
    opts.nextcloud_enabled = (nc && strcmp(nc, "1") == 0);
    opts.nc_options.mount = "/remote.php/dav";
    const char *ncu = getenv("ALLDAV_NC_USER");
    opts.nc_options.user = (ncu && ncu[0]) ? ncu : NULL;
    const char *pl = getenv("ALLDAV_NC_PUBLIC_LINKS_DIR");
    opts.nc_options.public_links_dir = (pl && pl[0]) ? pl : NULL;
    const char *pv = getenv("ALLDAV_NC_PREVIEWS");
    opts.nc_options.previews_enabled = !(pv && strcmp(pv, "0") == 0);
    const char *act = getenv("ALLDAV_NC_ACTIVITY");
    opts.nc_options.activity_disabled = (act && strcmp(act, "0") == 0);
    const char *pvh = getenv("ALLDAV_NC_PREVIEW_HELPER");
    opts.nc_options.preview_helper = (pvh && pvh[0]) ? pvh : NULL;
    const char *pvm = getenv("ALLDAV_NC_PREVIEW_FFMPEG");
    opts.nc_options.preview_ffmpeg = (pvm && pvm[0]) ? pvm : NULL;
    if (opts.nextcloud_enabled)
        fprintf(stderr, "alldavd-h2o nextcloud=on user=%s\n",
                opts.nc_options.user ? opts.nc_options.user : "(any)");
#else
    (void)nc;
#endif
    opts.basic_user = getenv("ALLDAV_BASIC_USER");
    opts.basic_pass = getenv("ALLDAV_BASIC_PASS");
    /* Test adapter: access log to stderr at INFO (zeroed options
       would mean DAVLOG_ERROR and silence it). */
    opts.log_level = DAVLOG_INFO;
    const char *nw = getenv("ALLDAV_WORKERS");
    if (nw && nw[0]) {
        long v = strtol(nw, NULL, 10);
        opts.workers = v > 0 ? (int)v : 1;
    }
    const char *njw = getenv("ALLDAV_JOB_WORKERS");
    if (njw && njw[0]) {
        long v = strtol(njw, NULL, 10);
        opts.job_workers = v > 0 ? (int)v : 1;
    }
    const char *nqc = getenv("ALLDAV_JOB_QUEUE_CAPACITY");
    if (nqc && nqc[0]) {
        long v = strtol(nqc, NULL, 10);
        opts.job_queue_capacity = v > 0 ? v : 1;
    }
    const char *nmb = getenv("ALLDAV_MAX_BODY");
    if (nmb && nmb[0]) {
        char *end = NULL;
        errno = 0;
        long cap = strtol(nmb, &end, 10);
        if (errno == ERANGE || !end || *end != '\0' || end == nmb || cap < 0) {
            fprintf(stderr, "alldavd-h2o: bad ALLDAV_MAX_BODY '%s'\n", nmb);
            dav_store_close(store);
            return 2;
        }
        opts.max_body_bytes = cap;
    }
    const char *h3 = getenv("ALLDAV_HTTP3");
    if (h3 && strcmp(h3, "1") == 0) {
        opts.http3_enabled = true;
        opts.tls_cert_file = getenv("ALLDAV_TLS_CERT");
        opts.tls_key_file = getenv("ALLDAV_TLS_KEY");
        if (!opts.tls_cert_file || !opts.tls_key_file) {
            fprintf(stderr,
                    "alldavd-h2o: ALLDAV_HTTP3=1 needs ALLDAV_TLS_CERT and ALLDAV_TLS_KEY\n");
            dav_store_close(store);
            return 2;
        }
    }
    signal(SIGPIPE, SIG_IGN);
    int rc = davh2o_serve(&opts);
    dav_store_close(store);
    if (rc != 0) {
        fprintf(stderr, "failed to listen 127.0.0.1:%ld: (see errors above)\n", port);
        return 1;
    }
    return 0;
}
