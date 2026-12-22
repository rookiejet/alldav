#ifndef ALLDAV_DAVH2O_H
#define ALLDAV_DAVH2O_H

/*
 * h2o adapter entry point (DESIGN Sec. 4). One server per process:
 * davh2o_serve() installs the handler, binds 127.0.0.1:port, and
 * blocks in the h2o evloop. TLS (OpenSSL backend via h2o) and
 * PROXY-protocol listeners are supported; worker pools are a
 * later daemon phase.
 */

#include "alldav/auth.h" /* ad_ldap_config_t (options type only) */
#include "alldav/dav.h"
#include "alldav/nextcloud.h" /* options type only; linkage stays conditional */
#include <stdbool.h>

/* Rights modes (DESIGN Sec. 11.2, Radicale-compatible semantics).
 * OFF disables enforcement entirely (test adapters, open mode).
 * Enforcement only bites when authentication produced a principal;
 * with no auth backend configured every request passes. */
typedef enum {
    DAVRIGHTS_OFF = 0,
    DAVRIGHTS_OWNER_ONLY,    /* read+write own tree only (+discovery) */
    DAVRIGHTS_OWNER_WRITE,   /* any authenticated read; write own tree */
    DAVRIGHTS_AUTHENTICATED, /* any authenticated principal: full access */
    DAVRIGHTS_FILE           /* grants from rights_file (see header docs) */
} davrights_mode_t;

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
    bool http3_enabled;  /* HTTP/3 (QUIC) on the same port; requires
                            tls_cert_file + tls_key_file. UDP only;
                            never carries PROXY headers */
    bool nextcloud_enabled;
    dav_nextcloud_options_t nc_options; /* used when nextcloud_enabled */
    const char *basic_user;             /* copied; test stub, NULL = disabled */
    const char *basic_pass;             /* copied */
    const char *app_password_dir;       /* copied; NULL = app passwords off */
    davlog_level_t log_level;           /* access-log verbosity */
    const char *log_file;               /* copied; NULL = stderr */
    bool metrics_enabled;               /* loopback-only GET /metrics (Prometheus text) */
    long max_body_bytes;                /* request-body cap; 0 = 16 MiB default */
    long quota_bytes;                   /* per-owner quota on the store;
                                           0 (default) = unlimited. Applied
                                           to options->store at serve start
                                           and reloadable via
                                           davh2o_reconfigure_limits. */
    long auth_max_failures;             /* auth token-bucket capacity; 0 = 10 */
    long auth_refill_seconds;           /* seconds per refill token; 0 = 6 */
    const char *drop_user;              /* copied; setuid target after bind */
    const char *drop_group;             /* copied; setgid target (default: user's group) */
    davrights_mode_t rights_mode;       /* authz mode; OFF = no enforcement */
    const char *rights_file;            /* copied; DAVRIGHTS_FILE grants, one
                                           `user:collection:perms` per line (perms
                                           chars r/w; collection is a path prefix;
                                           user "*" matches any authenticated
                                           principal; first match decides) */
    const char *storage_uid;            /* copied; owning uid in vdir mode (all
                                           paths belong to it), NULL = fs mode
                                           (owner = first path segment) */
    dav_fs_multi_t *fs_multi;           /* borrowed (caller-owned); per-user
                                           files registry: when set, files
                                           requests dispatch to the
                                           authenticated principal's delegate
                                           store instead of options->store.
                                           NULL = shared-root mode */
    const ad_ldap_config_t *ldap;       /* borrowed; opened (deep-copied) by
                                           serve; NULL = LDAP off. Requires
                                           ALLDAV_HAVE_LDAP build. */
    int workers;                        /* loop threads (one h2o context + SO_REUSEPORT
                                           listener each, DESIGN Sec. 4); <=0 = 1 */
    int job_workers;                    /* copy-to-worker handoff pool (Sec. 4):
                                           threads executing auth+dispatch off the
                                           loop threads. 0 = same as workers;
                                           -1 = disabled (inline execution) */
    long job_queue_capacity;            /* bounded handoff queue (queued+executing);
                                           <=0 = 256. Overflow gets an immediate
                                           503 + Retry-After */
    long shutdown_timeout;              /* graceful-shutdown drain budget in seconds
                                           after SIGTERM/SIGINT; <=0 = 10. serve()
                                           returns once loops drain or the budget
                                           expires, whichever comes first */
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
int davh2o_reconfigure_quota(long quota_bytes);

/* Rotate the HTTP/3 key material (CID encryptor, address-token
 * key, session-ticket keys) to a fresh random master secret.
 * Two generations stay valid for CID/address-token decrypt;
 * tickets from before the rotation stop resuming. No-op success
 * when HTTP/3 is disabled. Returns 0 on success, -1 on failure
 * (previous keys kept). Called on SIGHUP reload by alldavd. */
int davh2o_rotate_quic_keys(void);

/* Apply new rights settings (SIGHUP reload path). In FILE mode the
 * grants file is re-parsed; on a parse/open failure the previous
 * settings stay in place and -1 is returned. */
int davh2o_reconfigure_rights(davrights_mode_t mode, const char *rights_file);

/* Apply new auth rate-limit parameters (SIGHUP reload path).
 * Existing buckets keep their token counts (clamped to the new
 * capacity on next use). Returns 0, or -1 on out-of-range values. */
int davh2o_reconfigure_rate_limit(long max_failures, long refill_seconds);

#endif /* ALLDAV_DAVH2O_H */
