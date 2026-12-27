#ifndef ALLDAV_CONFIG_H
#define ALLDAV_CONFIG_H

/*
 * Strict INI configuration for alldavd (DESIGN Sec. 12).
 *
 * Radicale-style sections. Validation is strict by design: an unknown
 * section or key is a fatal error, because a typo must never silently
 * weaken security (for example `enabeld = no` in [tls]).
 *
 * Secrets are never taken from inline values where a *_file key
 * exists: *_file paths must name a regular file with mode 0600 (or
 * stricter) and the contents are trimmed of trailing newlines. Inline
 * fallback keys (environment-backed in later phases) are refused for
 * password material in this slice.
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Largest mechanically supportable request-body cap. The config
 * and adapter carry the cap in a signed long, and the adapter
 * sets h2o's protocol-layer entity bound to cap+1 in size_t.
 * Reserving that one byte keeps every downstream comparison and
 * file offset inside signed 64-bit range on LP64 hosts. This is
 * an internal invariant, not the advertised configuration
 * maximum: see AD_POLICY_MAX_BODY_BYTES. */
#define AD_MAX_BODY_BYTES (LONG_MAX - 1L)

/* User-facing request-body ceiling: 16 TiB. That is the largest
 * single-file size ext4 supports with 4 KiB blocks, and far
 * beyond any plausible DAV upload (a 16 TiB PUT needs roughly
 * four hours at a sustained 10 Gbit/s). Filesystems with larger
 * limits still apply their own; the effective ceiling is the
 * minimum of this value, the filesystem limit, available space,
 * and quota. Keeping the advertised maximum at a round,
 * filesystem-plausible number also avoids exposing the internal
 * LONG_MAX-1 arithmetic bound in config validation and docs. */
#define AD_POLICY_MAX_BODY_BYTES (16L << 40)

typedef enum {
    AD_CFG_OK = 0,
    AD_CFG_ERR_IO,      /* cannot open/read file */
    AD_CFG_ERR_PARSE,   /* syntax error (line reported) */
    AD_CFG_ERR_UNKNOWN, /* unknown section or key */
    AD_CFG_ERR_VALUE,   /* typed value out of range / malformed */
    AD_CFG_ERR_SECRET,  /* *_file missing, wrong type, or loose mode */
    AD_CFG_ERR_NOMEM,
} ad_cfg_err_t;

typedef struct ad_config ad_config_t;

/* Load and strictly validate a config file against the schema.
 * On success *out owns the config (free with ad_config_free).
 * On failure *err_out (if non-NULL) receives the error code and
 * errbuf (if non-NULL) a human-readable message with file:line. */
ad_cfg_err_t ad_config_load(const char *path, ad_config_t **out, char *errbuf, size_t errbufsz);
void ad_config_free(ad_config_t *cfg);

/* Typed accessors. Missing keys return the supplied default (or NULL
 * for strings). Values were range-checked at load time, so getters
 * never fail. */
const char *ad_config_get(const ad_config_t *cfg, const char *section, const char *key);
bool ad_config_get_bool(const ad_config_t *cfg, const char *section, const char *key, bool dflt);
long ad_config_get_long(const ad_config_t *cfg, const char *section, const char *key, long dflt);

/* Convenience views matching DESIGN Sec. 12 sections. All strings are
 * owned by the config. */
typedef struct {
    const char *host;                     /* bind address, default "127.0.0.1" */
    long port;                            /* 1-65535, default 8080 */
    bool proxy_protocol;                  /* [server] proxy_protocol (v1+v2) */
    long workers;                         /* [server] workers; 0 = auto (online CPUs) */
    long job_workers;                     /* [server] job_workers; 0 = same as workers,
                                             -1 = inline execution (no handoff) */
    long job_queue_capacity;              /* [server] job_queue_capacity; 0 = default 256 */
    const char *drop_user;                /* [server] user; NULL = no privilege drop */
    const char *drop_group;               /* [server] group; NULL = user's primary group */
    bool tls_enabled;                     /* [tls] enabled */
    const char *tls_cert;                 /* [tls] certificate_file */
    const char *tls_key;                  /* [tls] private_key_file */
    bool tls_http3;                       /* [tls] http3 (requires enabled) */
    const char *storage_root;             /* [storage] root (required) */
    const char *storage_uid;              /* [storage] uid (vdir mode; may be NULL) */
    const char *storage_vdir_root;        /* [storage] vdir_root (combined
                                             fs+vdir mode; may be NULL) */
    const char *storage_principal_prefix; /* [storage] principal_prefix
                                             (combined mode; default
                                             "/principals", "" = bare) */
    long journal_keep_entries;            /* [storage] journal_keep_entries;
                                             0 = keep all (default) */
    bool storage_per_user_files;          /* [storage] per_user_files (default
                                             yes): files served from
                                             per-principal trees under
                                             files_root; no = shared root */
    const char *storage_files_root;       /* [storage] files_root (per-user
                                             parent; defaults to root;
                                             may be NULL) */
    const char *rights_type;              /* [rights] type, default "owner_only" */
    const char *rights_file;              /* [rights] file (type=file); may be NULL */
    const char *ldap_uri;                 /* [auth_ldap] uri; NULL = LDAP off */
    const char *ldap_bind_dn;             /* [auth_ldap] bind_dn */
    const char *ldap_bind_password;       /* secret-file contents (owned by cfg) */
    const char *ldap_base_dn;             /* [auth_ldap] base_dn */
    const char *ldap_user_filter;         /* [auth_ldap] user_filter */
    bool ldap_use_start_tls;              /* [auth_ldap] use_start_tls (default yes) */
    bool ldap_allow_plaintext;            /* [auth_ldap] allow_plaintext (default no):
                                             permits ldap:// without StartTLS */
    bool app_password_enabled;            /* [auth_app_password] enabled */
    const char *app_password_store_dir;   /* [auth_app_password] store_dir */
    bool nextcloud_enabled;               /* [nextcloud] enabled */
    const char *nextcloud_user;
    const char *nextcloud_productname;      /* [nextcloud] productname */
    const char *nextcloud_public_links_dir; /* [nextcloud] public_links_dir */
    const char *nextcloud_login_flow_dir;   /* [nextcloud] login_flow_dir */
    bool nextcloud_previews;                /* [nextcloud] previews, default yes */
    bool nextcloud_activity;                /* [nextcloud] activity, default yes */
    const char *nextcloud_preview_helper;   /* [nextcloud] preview_helper */
    long nextcloud_preview_timeout_seconds; /* [nextcloud] preview_timeout_seconds, default 10 */
    long
        nextcloud_preview_max_input_bytes; /* [nextcloud] preview_max_input_bytes, default 64 MiB */
    long nextcloud_preview_max_pixels;     /* [nextcloud] preview_max_pixels, default 100 MP */
    const char *nextcloud_preview_ffmpeg;  /* [nextcloud] preview_ffmpeg */
    long nextcloud_preview_max_video_input_bytes; /* [nextcloud]
                                                     preview_max_video_input_bytes,
                                                     default 4 GiB */
    long nextcloud_preview_cache_max_bytes;       /* [nextcloud]
                                                     preview_cache_max_bytes,
                                                     default 1 GiB; 0 = unbounded */
    const char *dav_mount;                        /* [dav] mount, default "" */
    long max_body_bytes;                          /* [limits] max_body_bytes, default 16 MiB */
    long quota_bytes;                    /* [limits] quota_bytes per owner; 0 = unlimited */
    long shutdown_timeout;               /* [limits] shutdown_timeout (drain budget, s;
                                            0 = 10s default) */
    long auth_max_failures;              /* [limits] auth token-bucket capacity */
    long auth_refill_seconds;            /* [limits] seconds per refill token */
    const char *log_level;               /* [log] level: error|warn|info|debug, default "info" */
    const char *log_file;                /* [log] file; NULL = stderr */
    bool log_metrics;                    /* [log] metrics: loopback /metrics endpoint */
    bool search_enabled;                 /* [search] enabled, default yes */
    const char *search_pdftotext;        /* [search] pdftotext */
    long search_max_extract_bytes;       /* [search] max_extract_bytes, default 16 MiB */
    long search_max_text_bytes;          /* [search] max_text_bytes, default 1 MiB */
    long search_extract_timeout_seconds; /* [search] extract_timeout_seconds,
                                            default 10 */
} ad_config_view_t;

void ad_config_view(const ad_config_t *cfg, ad_config_view_t *view);

#endif /* ALLDAV_CONFIG_H */
