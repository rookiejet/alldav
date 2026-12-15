#ifndef ALLDAV_DAVH2O_H
#define ALLDAV_DAVH2O_H

/*
 * h2o adapter entry point (DESIGN Sec. 4). One server per process:
 * davh2o_serve() installs the handler, binds 127.0.0.1:port, and
 * blocks in the h2o evloop. TLS (OpenSSL backend via h2o) and
 * PROXY-protocol listeners are supported; worker pools are a
 * later daemon phase.
 */

#include "alldav/dav.h"
#include "alldav/nextcloud.h" /* options type only; linkage stays conditional */
#include <stdbool.h>

typedef struct {
    dav_store_t *store;        /* owned by caller */
    const char *root_label;    /* for the startup log line */
    const char *host;          /* bind address; NULL = 127.0.0.1 */
    long port;                 /* 1-65535 */
    const char *mount;         /* href prefix, NULL/"" = root */
    const char *tls_cert_file; /* both set (with tls_key_file) = HTTPS */
    const char *tls_key_file;
    bool proxy_protocol; /* accept PROXY v1/v2 headers first */
    bool nextcloud_enabled;
    dav_nextcloud_options_t nc_options; /* used when nextcloud_enabled */
    const char *basic_user;             /* copied; test stub, NULL = disabled */
    const char *basic_pass;             /* copied */
    const char *apppw_store_dir;        /* copied; NULL = app passwords off */
} davh2o_options_t;

/* Serve until the evloop exits. Returns 0 on clean exit, -1 on
 * setup/listen failure. */
int davh2o_serve(const davh2o_options_t *options);

#endif /* ALLDAV_DAVH2O_H */
