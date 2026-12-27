/* FreeBSD: _POSIX_C_SOURCE hides __BSD_VISIBLE
 * (_SC_NPROCESSORS_ONLN); leave feature macros unset there
 * (see src/lock/lock.c). */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
/*
 * alldavd - production daemon entry point (DESIGN Sec. 12), slice 1.
 *
 *   alldavd <config.ini>           serve (plain HTTP loopback for now)
 *   alldavd -t <config.ini>        validate config and exit
 *
 * The config is strict INI (libdavconfig): unknown keys are fatal.
 * Listeners support plain HTTP, TLS (OpenSSL via h2o), and PROXY
 * protocol v1/v2. A non-loopback plaintext bind is refused: expose
 * the daemon only over TLS (or behind a TLS-terminating proxy that
 * speaks PROXY). Worker pools and LDAP auth are later daemon
 * phases. SIGHUP reloads [log] (level, file,
 * /metrics toggle), [limits] max_body_bytes, and [rights] live.
 * The structured
 * access log and the loopback /metrics endpoint live in
 * libdavh2o. [server] user/group drops privileges after bind.
 */
#include "alldav/config.h"
#include "alldav/dav.h"
#include "alldav/davh2o.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* [server] workers: 0 = auto (online CPUs, clamped 1..64);
 * explicit values pass through (schema range 0..256). */
static long resolve_workers(long configured) {
    if (configured > 0)
        return configured;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n < 1)
        n = 1;
    if (n > 64)
        n = 64;
    return n;
}

/* Map [log] level strings (validated by libdavconfig) to the
 * adapter enum. Unknown values - impossible after validation -
 * fall back to INFO. */
static davlog_level_t parse_log_level(const char *s) {
    if (!s)
        return DAVLOG_INFO;
    if (strcmp(s, "error") == 0)
        return DAVLOG_ERROR;
    if (strcmp(s, "warn") == 0)
        return DAVLOG_WARN;
    if (strcmp(s, "debug") == 0)
        return DAVLOG_DEBUG;
    return DAVLOG_INFO;
}

/* Map [rights] type strings (validated by libdavconfig) to the
 * adapter enum. */
static davrights_mode_t parse_rights_mode(const char *s) {
    if (!s)
        return DAVRIGHTS_OWNER_ONLY;
    if (strcmp(s, "owner_write") == 0)
        return DAVRIGHTS_OWNER_WRITE;
    if (strcmp(s, "authenticated") == 0)
        return DAVRIGHTS_AUTHENTICATED;
    if (strcmp(s, "file") == 0)
        return DAVRIGHTS_FILE;
    return DAVRIGHTS_OWNER_ONLY;
}

/* SIGHUP reload (evloop thread, via libdavh2o's self-pipe):
 * re-read the config and apply the [log] settings. A config that
 * fails to load, or a log file that will not open, keeps the
 * running settings and is reported on stderr. */
typedef struct {
    const char *cfgpath;
} reload_state_t;

static void on_sighup_reload(void *ud) {
    reload_state_t *st = (reload_state_t *)ud;
    char errbuf[512];
    ad_config_t *cfg = NULL;
    ad_cfg_err_t e = ad_config_load(st->cfgpath, &cfg, errbuf, sizeof(errbuf));
    if (e != AD_CFG_OK) {
        fprintf(stderr, "alldavd: SIGHUP reload refused, keeping current config: %s\n",
                errbuf[0] ? errbuf : "config error");
        return;
    }
    ad_config_view_t v;
    ad_config_view(cfg, &v);
    if (davh2o_reconfigure_rights(parse_rights_mode(v.rights_type), v.rights_file) != 0)
        fprintf(stderr,
                "alldavd: SIGHUP reload: cannot load rights (type=%s file=%s), "
                "keeping previous rights\n",
                v.rights_type ? v.rights_type : "owner_only",
                v.rights_file ? v.rights_file : "(none)");
    if (davh2o_reconfigure_rate_limit(v.auth_max_failures, v.auth_refill_seconds) != 0)
        fprintf(stderr, "alldavd: SIGHUP reload: [limits] auth_max_failures/auth_refill_seconds "
                        "out of range, keeping previous rate limit\n");
    /* SIGHUP also rotates the HTTP/3 key material: reloading is
     * an operator action, and periodic rotation bounds the
     * exposure of any one CID/ticket key generation. */
    if (davh2o_rotate_quic_keys() != 0)
        fprintf(stderr, "alldavd: SIGHUP reload: HTTP/3 key rotation failed, "
                        "keeping previous keys\n");
    if (davh2o_reconfigure_quota(v.quota_bytes) != 0)
        fprintf(stderr,
                "alldavd: SIGHUP reload: [limits] quota_bytes=%ld out of range, "
                "keeping previous quota\n",
                v.quota_bytes);
    if (davh2o_reconfigure_limits(v.max_body_bytes) != 0)
        fprintf(stderr,
                "alldavd: SIGHUP reload: [limits] max_body_bytes=%ld out of range, "
                "keeping previous cap\n",
                v.max_body_bytes);
    if (davh2o_reconfigure_log(parse_log_level(v.log_level), v.log_file, v.log_metrics) != 0) {
        fprintf(stderr,
                "alldavd: SIGHUP reload: cannot open log file '%s', keeping current log sink\n",
                v.log_file ? v.log_file : "");
    } else {
        fprintf(stderr, "alldavd: SIGHUP reload applied (log level=%s metrics=%s)\n",
                v.log_level ? v.log_level : "info", v.log_metrics ? "yes" : "no");
    }
    ad_config_free(cfg);
}

static void usage(const char *argv0, FILE *out) {
    fprintf(out,
            "usage: %s [-t] <config.ini>\n"
            "  alldavd <config.ini>   serve using the INI config\n"
            "  alldavd -t <config.ini>  validate config, print summary, exit\n",
            argv0);
}

int main(int argc, char **argv) {
    bool test_only = false;
    const char *cfgpath = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-t") == 0) {
            test_only = true;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "alldavd: unknown option '%s'\n", argv[i]);
            usage(argv[0], stderr);
            return 2;
        } else if (!cfgpath) {
            cfgpath = argv[i];
        } else {
            fprintf(stderr, "alldavd: unexpected extra argument '%s'\n", argv[i]);
            usage(argv[0], stderr);
            return 2;
        }
    }
    if (!cfgpath) {
        usage(argv[0], stderr);
        return 2;
    }

    char errbuf[512];
    ad_config_t *cfg = NULL;
    ad_cfg_err_t e = ad_config_load(cfgpath, &cfg, errbuf, sizeof(errbuf));
    if (e != AD_CFG_OK) {
        fprintf(stderr, "alldavd: %s\n", errbuf[0] ? errbuf : "config error");
        return 1;
    }
    ad_config_view_t v;
    ad_config_view(cfg, &v);

    /* Per-user files default to yes at config load, which already
     * refuses the shapes that cannot select by principal
     * ([storage] uid, or no auth backend). The env BASIC stub is
     * an auth backend for serve purposes only: it cannot rescue
     * a config that load-time validation refused, because -t
     * must report the file's own verdict. Nothing to re-derive
     * here beyond normalising an empty files_root to unset. */
    if (v.storage_per_user_files && v.storage_files_root && !v.storage_files_root[0])
        v.storage_files_root = NULL;

    bool is_loopback = strcmp(v.host, "127.0.0.1") == 0 || strcmp(v.host, "::1") == 0 ||
                       strcmp(v.host, "localhost") == 0;
    if (!v.tls_enabled && !is_loopback && !v.proxy_protocol) {
        fprintf(stderr,
                "alldavd: plaintext bind to non-loopback host '%s' refused.\n"
                "Enable [tls], bind loopback behind a TLS proxy, or set\n"
                "[server] proxy_protocol = yes behind a PROXY-speaking terminator.\n",
                v.host);
        ad_config_free(cfg);
        return 1;
    }
    /* LDAP sends user passwords to the directory over its own
     * channel, but Basic credentials also cross *this* listener:
     * refuse LDAP on a listener that is neither TLS nor behind a
     * PROXY-speaking terminator (DESIGN Sec. 11.1). The one
     * exception is the container/single-host shape the operator
     * explicitly opted into: a plaintext directory
     * (allow_plaintext) behind a plain loopback listener, where
     * neither hop leaves the host. */
    bool ldap_on = v.ldap_uri && v.ldap_uri[0];
    if (ldap_on && !test_only && !v.tls_enabled && !v.proxy_protocol &&
        !(v.ldap_allow_plaintext && is_loopback)) {
        fprintf(stderr, "alldavd: [auth_ldap] with a plaintext listener refused: credentials\n"
                        "would cross the wire unencrypted. Enable [tls] or PROXY protocol\n"
                        "behind a TLS terminator (a loopback listener with a plaintext\n"
                        "directory needs [auth_ldap] allow_plaintext = yes).\n");
        ad_config_free(cfg);
        return 1;
    }
#ifndef ALLDAV_HAVE_LDAP
    if (ldap_on && !test_only) {
        fprintf(stderr, "alldavd: [auth_ldap] configured but built without libldap support\n");
        ad_config_free(cfg);
        return 1;
    }
#endif
    if (v.tls_enabled && test_only) {
        /* -t reports facts; serve mode loads the cert/key via davh2o. */
    }

    if (test_only) {
        printf("config ok: %s\n", cfgpath);
        printf("  server:  host=%s port=%ld proxy_protocol=%s workers=%ld job_workers=%ld "
               "job_queue_capacity=%ld\n",
               v.host, v.port, v.proxy_protocol ? "yes" : "no", resolve_workers(v.workers),
               v.job_workers, v.job_queue_capacity);
        printf("  tls:     enabled=%s cert=%s http3=%s\n", v.tls_enabled ? "yes" : "no",
               v.tls_cert ? v.tls_cert : "(none)", v.tls_http3 ? "yes" : "no");
        printf("  storage: root=%s uid=%s vdir_root=%s principal_prefix=%s per_user_files=%s "
               "files_root=%s\n",
               v.storage_root, v.storage_uid ? v.storage_uid : "(fs)",
               v.storage_vdir_root ? v.storage_vdir_root : "(none)",
               v.storage_principal_prefix && v.storage_principal_prefix[0]
                   ? v.storage_principal_prefix
                   : "(bare)",
               v.storage_per_user_files ? "yes" : "no",
               v.storage_files_root ? v.storage_files_root : "(root)");
        printf("  rights:  type=%s file=%s\n", v.rights_type ? v.rights_type : "owner_only",
               v.rights_file ? v.rights_file : "(none)");
        printf("  dav:     mount=%s\n", v.dav_mount[0] ? v.dav_mount : "/");
        printf("  nextcloud: enabled=%s user=%s\n", v.nextcloud_enabled ? "yes" : "no",
               v.nextcloud_user ? v.nextcloud_user : "(any)");
        printf("  limits:  max_body_bytes=%ld auth_max_failures=%ld auth_refill_seconds=%ld\n",
               v.max_body_bytes, v.auth_max_failures, v.auth_refill_seconds);
        printf("  log:     level=%s file=%s metrics=%s\n", v.log_level ? v.log_level : "info",
               v.log_file ? v.log_file : "(stderr)", v.log_metrics ? "yes" : "no");
        printf("  ldap:    uri=%s base=%s bind=%s start_tls=%s allow_plaintext=%s\n",
               v.ldap_uri ? v.ldap_uri : "(off)", v.ldap_base_dn ? v.ldap_base_dn : "(none)",
               v.ldap_bind_dn ? v.ldap_bind_dn : "(anonymous)", v.ldap_use_start_tls ? "yes" : "no",
               v.ldap_allow_plaintext ? "yes" : "no");
        ad_config_free(cfg);
        return 0;
    }

    if (v.storage_uid && v.storage_vdir_root) {
        fprintf(stderr, "alldavd: [storage] uid and vdir_root are mutually exclusive\n");
        ad_config_free(cfg);
        return 1;
    }

    dav_err_t derr = DAV_OK;
    dav_store_t *store;
    if (v.storage_vdir_root)
        store = dav_store_open_combined(v.storage_root, v.storage_vdir_root,
                                        v.storage_principal_prefix, &derr);
    else if (v.storage_uid)
        store = dav_store_open_vdir(v.storage_root, v.storage_uid, &derr);
    else {
        store = dav_store_open_fs(v.storage_root, &derr);
        /* Plain-fs deployment: scheduling collections are virtual
           (backed under .alldav.d/scheduling), never user folders. */
        if (store)
            dav_store_set_sched_virtual(store, true);
    }
    if (store && v.journal_keep_entries > 0)
        dav_store_set_journal_keep(store, (uint64_t)v.journal_keep_entries);
    {
        dav_search_config_t scfg = {
            v.search_enabled, v.search_pdftotext, (int64_t)v.search_max_extract_bytes,
            (int64_t)v.search_max_text_bytes, (int)v.search_extract_timeout_seconds};
        if (store)
            dav_store_set_search_config(store, &scfg);
    }
    if (!store) {
        fprintf(stderr, "alldavd: cannot open store %s (err %d)\n", v.storage_root, (int)derr);
        ad_config_free(cfg);
        return 1;
    }

    /* Per-user files (default on, opt out with
     * per_user_files = no): registry of identity-selected fs
     * delegates under files_root (default: the storage root).
     * The shared/combined store above stays the dispatch target
     * for CalDAV/CardDAV principal paths; the adapter selects
     * the caller's delegate for files requests after auth. */
    dav_fs_multi_t *fs_multi = NULL;
    if (v.storage_per_user_files) {
        const char *parent = v.storage_files_root ? v.storage_files_root : v.storage_root;
        fs_multi = dav_fs_multi_open(parent, &derr);
        if (!fs_multi) {
            fprintf(stderr, "alldavd: cannot open per-user files root %s (err %d)\n", parent,
                    (int)derr);
            dav_store_close(store);
            ad_config_free(cfg);
            return 1;
        }
        dav_fs_multi_set_quota(fs_multi, (uint64_t)v.quota_bytes);
        {
            dav_search_config_t scfg = {
                v.search_enabled, v.search_pdftotext, (int64_t)v.search_max_extract_bytes,
                (int64_t)v.search_max_text_bytes, (int)v.search_extract_timeout_seconds};
            dav_fs_multi_set_search_config(fs_multi, &scfg);
        }
    }

    davh2o_options_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.store = store;
    opts.root_label = v.storage_root;
    opts.host = v.host;
    opts.port = v.port;
    opts.mount = v.dav_mount;
    opts.proxy_protocol = v.proxy_protocol;
    if (v.tls_enabled) {
        opts.tls_cert_file = v.tls_cert;
        opts.tls_key_file = v.tls_key;
        opts.http3_enabled = v.tls_http3;
    }
#ifdef ALLDAV_HAVE_LIBCRYPTO
    opts.nextcloud_enabled = v.nextcloud_enabled;
    opts.nc_options.mount = "/remote.php/dav";
    opts.nc_options.user = v.nextcloud_user;
    opts.nc_options.productname = v.nextcloud_productname;
    opts.nc_options.public_links_dir = v.nextcloud_public_links_dir;
    opts.nc_options.login_flow_dir = v.nextcloud_login_flow_dir;
    opts.nc_options.previews_enabled = v.nextcloud_previews;
    opts.nc_options.activity_disabled = !v.nextcloud_activity;
    opts.nc_options.preview_helper = v.nextcloud_preview_helper;
    opts.nc_options.preview_timeout_seconds = (int)v.nextcloud_preview_timeout_seconds;
    opts.nc_options.preview_max_input_bytes = v.nextcloud_preview_max_input_bytes;
    opts.nc_options.preview_max_pixels = v.nextcloud_preview_max_pixels;
    opts.nc_options.preview_ffmpeg = v.nextcloud_preview_ffmpeg;
    opts.nc_options.preview_max_video_input_bytes = v.nextcloud_preview_max_video_input_bytes;
    opts.nc_options.preview_cache_max_bytes = v.nextcloud_preview_cache_max_bytes;
#else
    if (v.nextcloud_enabled) {
        fprintf(stderr, "alldavd: [nextcloud] enabled but built without libnextcloud\n");
        dav_fs_multi_close(fs_multi);
        dav_store_close(store);
        ad_config_free(cfg);
        return 1;
    }
#endif
#ifdef ALLDAV_HAVE_ARGON2
    {
        const char *sd = ad_config_get(cfg, "auth_app_password", "store_dir");
        if (ad_config_get_bool(cfg, "auth_app_password", "enabled", false)) {
            if (!sd || !sd[0]) {
                fprintf(stderr, "alldavd: [auth_app_password] enabled requires store_dir\n");
                dav_fs_multi_close(fs_multi);
                dav_store_close(store);
                ad_config_free(cfg);
                return 1;
            }
            opts.app_password_dir = sd;
        }
#ifdef ALLDAV_HAVE_LIBCRYPTO
        /* Login-flow grants mint into the app-password store
         * whenever one is named, even if the adapter auth gate
         * itself is disabled (test deployments); production
         * sets enabled = yes and verifies against the same store. */
        if (sd && sd[0])
            opts.nc_options.app_password_dir = sd;
#endif
    }
#endif
#ifdef ALLDAV_HAVE_LDAP
    if (ldap_on) {
        /* Stack config borrowed by davh2o_serve, which deep-copies
         * via ad_ldap_open. The CA pin comes from the environment
         * (ALLDAV_LDAP_CACERT) so deployments can pin a private CA
         * without a config key for a path. */
        static ad_ldap_config_t ldapcfg;
        memset(&ldapcfg, 0, sizeof(ldapcfg));
        ldapcfg.uri = v.ldap_uri;
        ldapcfg.bind_dn = v.ldap_bind_dn;
        ldapcfg.bind_password = v.ldap_bind_password;
        ldapcfg.base_dn = v.ldap_base_dn;
        ldapcfg.user_filter = v.ldap_user_filter;
        ldapcfg.use_start_tls = v.ldap_use_start_tls;
        ldapcfg.allow_plaintext = v.ldap_allow_plaintext;
        ldapcfg.tls_cacert_file = getenv("ALLDAV_LDAP_CACERT");
        opts.ldap = &ldapcfg;
    }
#endif
    /* Slice 1 keeps the test-adapter Basic stub available via env so
     * the CalDAV tester workflow keeps working against the daemon;
     * real auth (libdavauth) replaces this in a later phase. */
    opts.basic_user = getenv("ALLDAV_BASIC_USER");
    opts.basic_pass = getenv("ALLDAV_BASIC_PASS");
    opts.log_level = parse_log_level(v.log_level);
    opts.log_file = v.log_file;
    opts.metrics_enabled = v.log_metrics;
    opts.max_body_bytes = v.max_body_bytes;
    opts.auth_max_failures = v.auth_max_failures;
    opts.auth_refill_seconds = v.auth_refill_seconds;
    opts.workers = (int)resolve_workers(v.workers);
    opts.shutdown_timeout = v.shutdown_timeout;
    opts.quota_bytes = v.quota_bytes;
    opts.job_workers = (int)v.job_workers;
    opts.job_queue_capacity = v.job_queue_capacity;
    opts.drop_user = v.drop_user;
    opts.drop_group = v.drop_group;
    opts.rights_mode = parse_rights_mode(v.rights_type);
    opts.rights_file = v.rights_file;
    opts.storage_uid = v.storage_uid;
    opts.fs_multi = fs_multi;
    reload_state_t reload_state;
    reload_state.cfgpath = cfgpath;
    opts.on_sighup = on_sighup_reload;
    opts.sighup_ud = &reload_state;

    fprintf(stderr, "alldavd serving config=%s host=%s port=%ld%s%s%s\n", cfgpath, v.host, v.port,
            v.tls_enabled ? " (TLS)" : " (plain HTTP)", v.proxy_protocol ? " [PROXY]" : "",
            v.tls_http3 ? " [HTTP/3]" : "");
    int rc = davh2o_serve(&opts);
    if (rc != 0)
        fprintf(stderr, "alldavd: failed to listen on %s:%ld\n", v.host, v.port);
    dav_fs_multi_close(fs_multi);
    dav_store_close(store);
    ad_config_free(cfg);
    if (rc != 0)
        return 1;
    return 0;
}
