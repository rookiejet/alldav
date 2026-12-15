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

/* Log severity. The structured access log is emitted at INFO and
 * above; ERROR/WARN suppress it. */
typedef enum {
    DAVLOG_ERROR = 0,
    DAVLOG_WARN = 1,
    DAVLOG_INFO = 2,
    DAVLOG_DEBUG = 3
} davlog_level_t;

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
    davlog_level_t log_level;           /* access-log verbosity */
    const char *log_file;               /* copied; NULL = stderr */
    bool metrics_enabled;               /* loopback-only GET /metrics (Prometheus text) */
    long max_body_bytes;                /* request-body cap; 0 = 16 MiB default */
    const char *drop_user;              /* copied; setuid target after bind */
    const char *drop_group;             /* copied; setgid target (default: user's group) */
    /* SIGHUP reload hook: invoked on the evloop thread when SIGHUP
     * arrives. NULL = default disposition (terminate). */
    void (*on_sighup)(void *ud);
    void *sighup_ud;
} davh2o_options_t;

/* Serve until the evloop exits. Returns 0 on clean exit, -1 on
 * setup/listen failure. */
int davh2o_serve(const davh2o_options_t *options);

/* Apply new log settings to the running server (SIGHUP reload path).
 * Call only from the on_sighup callback or before serve. Returns 0
 * on success; on a log-file open failure the previous sink stays in
 * place and -1 is returned. */
int davh2o_reconfigure_log(davlog_level_t level, const char *log_file, bool metrics_enabled);

/* Apply a new request-body cap (SIGHUP reload path). Bodies larger
 * than the cap are rejected with 413 before dispatch. Returns 0, or
 * -1 (previous cap kept) on an out-of-range value. */
int davh2o_reconfigure_limits(long max_body_bytes);

#endif /* ALLDAV_DAVH2O_H */
