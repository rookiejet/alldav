#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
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
 * speaks PROXY). Worker pools, privilege drop, and LDAP auth are
 * later daemon phases; SIGHUP reload and structured logging follow.
 */
#include "alldav/config.h"
#include "alldav/dav.h"
#include "alldav/davh2o.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    if (v.tls_enabled && test_only) {
        /* -t reports facts; serve mode loads the cert/key via davh2o. */
    }

    if (test_only) {
        printf("config ok: %s\n", cfgpath);
        printf("  server:  host=%s port=%ld proxy_protocol=%s\n", v.host, v.port,
               v.proxy_protocol ? "yes" : "no");
        printf("  tls:     enabled=%s cert=%s\n", v.tls_enabled ? "yes" : "no",
               v.tls_cert ? v.tls_cert : "(none)");
        printf("  storage: root=%s uid=%s\n", v.storage_root,
               v.storage_uid ? v.storage_uid : "(fs)");
        printf("  rights:  type=%s\n", v.rights_type);
        printf("  dav:     mount=%s\n", v.dav_mount[0] ? v.dav_mount : "/");
        printf("  nextcloud: enabled=%s user=%s\n", v.nextcloud_enabled ? "yes" : "no",
               v.nextcloud_user ? v.nextcloud_user : "(any)");
        printf("  limits:  max_body_bytes=%ld\n", v.max_body_bytes);
        ad_config_free(cfg);
        return 0;
    }

    dav_err_t derr = DAV_OK;
    dav_store_t *store = v.storage_uid ? dav_store_open_vdir(v.storage_root, v.storage_uid, &derr)
                                       : dav_store_open_fs(v.storage_root, &derr);
    if (!store) {
        fprintf(stderr, "alldavd: cannot open store %s (err %d)\n", v.storage_root, (int)derr);
        ad_config_free(cfg);
        return 1;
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
    }
#ifdef ALLDAV_HAVE_LIBCRYPTO
    opts.nextcloud_enabled = v.nextcloud_enabled;
    opts.nc_options.mount = "/remote.php/dav";
    opts.nc_options.user = v.nextcloud_user;
#else
    if (v.nextcloud_enabled) {
        fprintf(stderr, "alldavd: [nextcloud] enabled but built without libnextcloud\n");
        dav_store_close(store);
        ad_config_free(cfg);
        return 1;
    }
#endif
#ifdef ALLDAV_HAVE_ARGON2
    if (ad_config_get_bool(cfg, "auth_app_password", "enabled", false)) {
        const char *sd = ad_config_get(cfg, "auth_app_password", "store_dir");
        if (!sd || !sd[0]) {
            fprintf(stderr, "alldavd: [auth_app_password] enabled requires store_dir\n");
            dav_store_close(store);
            ad_config_free(cfg);
            return 1;
        }
        opts.apppw_store_dir = sd;
    }
#endif
    /* Slice 1 keeps the test-adapter Basic stub available via env so
     * the CalDAV tester workflow keeps working against the daemon;
     * real auth (libdavauth) replaces this in a later phase. */
    opts.basic_user = getenv("ALLDAV_BASIC_USER");
    opts.basic_pass = getenv("ALLDAV_BASIC_PASS");

    fprintf(stderr, "alldavd serving config=%s host=%s port=%ld%s%s\n", cfgpath, v.host, v.port,
            v.tls_enabled ? " (TLS)" : " (plain HTTP)", v.proxy_protocol ? " [PROXY]" : "");
    int rc = davh2o_serve(&opts);
    if (rc != 0)
        fprintf(stderr, "alldavd: failed to listen on %s:%ld\n", v.host, v.port);
    dav_store_close(store);
    ad_config_free(cfg);
    if (rc != 0)
        return 1;
    return 0;
}
