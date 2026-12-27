#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/config.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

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
#include <fcntl.h>
#include <malloc.h>
#include <sys/resource.h>
/* Cap RLIMIT_AS at current VmSize + slack (arena trimmed first;
 * VmSize read with raw syscalls so the helper allocates nothing
 * after the trim). */
static void sfx_cap_as(size_t slack, struct rlimit *save) {
    malloc_trim(0);
    int sfd = open("/proc/self/status", O_RDONLY);
    CHECK(sfd >= 0);
    char sbuf[4096];
    ssize_t sn = read(sfd, sbuf, sizeof(sbuf) - 1);
    close(sfd);
    CHECK(sn > 0);
    sbuf[sn] = '\0';
    unsigned long vm = 0;
    const char *hit = strstr(sbuf, "VmSize:");
    CHECK(hit != NULL);
    CHECK(sscanf(hit, "VmSize: %lu kB", &vm) == 1);
    CHECK(vm > 0);
    CHECK(getrlimit(RLIMIT_AS, save) == 0);
    struct rlimit rl = *save;
    rl.rlim_cur = (rlim_t)(vm * 1024UL + slack);
    CHECK(setrlimit(RLIMIT_AS, &rl) == 0);
}

static void sfx_restore_as(struct rlimit *save) { CHECK(setrlimit(RLIMIT_AS, save) == 0); }

/* Drain bin classes (and heap top) by allocating each request size
 * until failure under a small cap, skipping sizes below keep_below
 * and any size in keep[]. Held blocks keep the bins empty for the
 * capped calls that follow; release with undrain_bins. */
static void drain_bins(void **blks, size_t maxblk, size_t *nout, size_t keep_below,
                       const size_t *keep, size_t nkeep, struct rlimit *save_as) {
    mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
    sfx_cap_as(64 * 1024, save_as);
    size_t n = 0;
    for (size_t sz = 16; sz <= 300000 && n < maxblk; sz += 16) {
        if (sz < keep_below)
            continue;
        bool skip = false;
        for (size_t k = 0; k < nkeep; k++)
            if (keep[k] == sz)
                skip = true;
        /* Sizes above 64 KiB are only drained when explicitly kept
           out via keep[]; otherwise pre-warmed large chunks (e.g.
           for getline growth) would be split-consumed here. */
        if (!skip && sz > 65536) {
            bool listed = false;
            for (size_t k = 0; k < nkeep; k++)
                if (keep[k] == sz)
                    listed = true;
            if (!listed)
                continue;
        }
        if (skip)
            continue;
        void *q;
        while (n < maxblk && (q = malloc(sz)) != NULL)
            blks[n++] = q;
    }
    *nout = n;
    sfx_restore_as(save_as);
}

/* Second drain pass under the final cap: consumes whatever the
 * intervening trim/cap calls left in the heap top (up to a page),
 * which would otherwise satisfy small requests. */
static void drain_more(void **blks, size_t maxblk, size_t *nout, size_t keep_below,
                       const size_t *keep, size_t nkeep) {
    size_t n = *nout;
    for (size_t sz = 16; sz <= 300000 && n < maxblk; sz += 16) {
        if (sz < keep_below)
            continue;
        bool skip = false;
        for (size_t k = 0; k < nkeep; k++)
            if (keep[k] == sz)
                skip = true;
        /* Sizes above 64 KiB are only drained when explicitly kept
           out via keep[]; otherwise pre-warmed large chunks (e.g.
           for getline growth) would be split-consumed here. */
        if (!skip && sz > 65536) {
            bool listed = false;
            for (size_t k = 0; k < nkeep; k++)
                if (keep[k] == sz)
                    listed = true;
            if (!listed)
                continue;
        }
        if (skip)
            continue;
        void *q;
        while (n < maxblk && (q = malloc(sz)) != NULL)
            blks[n++] = q;
    }
    *nout = n;
}

static void undrain_bins(void **blks, size_t n) {
    for (size_t i = 0; i < n; i++)
        free(blks[i]);
}
#endif

static void sfx_alarm_noop(int sig) { (void)sig; }

/* read() interposition for the secret-loader EINTR/EIO tests
 * (linked with -Wl,--wrap=read): while g_wrap_read_fail is armed,
 * the first wrapped read fails once with that errno and disarms.
 * Only direct read() references from linked objects are wrapped;
 * libc-internal reads (stdio) are unaffected. */
static int g_wrap_read_fail;
extern ssize_t __real_read(int fd, void *buf, size_t n);
ssize_t __wrap_read(int fd, void *buf, size_t n) {
    if (g_wrap_read_fail) {
        int e = g_wrap_read_fail;
        g_wrap_read_fail = 0;
        errno = e;
        return -1;
    }
    return __real_read(fd, buf, n);
}

static char g_dir[256];

static void write_file(const char *path, const char *content, mode_t mode) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(write(fd, content, strlen(content)) == (ssize_t)strlen(content));
    CHECK(close(fd) == 0);
    if (mode)
        CHECK(chmod(path, mode) == 0);
}

static ad_cfg_err_t try_load(const char *name, const char *content, ad_config_t **out) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", g_dir, name);
    write_file(path, content, 0);
    char err[512];
    err[0] = '\0';
    ad_cfg_err_t e = ad_config_load(path, out, err, sizeof(err));
    if (e != AD_CFG_OK)
        fprintf(stderr, "  (%s: %s)\n", name, err);
    return e;
}

int main(void) {
    strcpy(g_dir, "/tmp/alldav-config-test-XXXXXX");
    CHECK(mkdtemp(g_dir) != NULL);
    ad_config_t *cfg = NULL;
    ad_config_view_t v;

    /* --- minimal valid config + defaults --- */
    CHECK(try_load("minimal.ini",
                   "[storage]\n"
                   "root = /var/lib/alldav\n"
                   "per_user_files = no\n",
                   &cfg) == AD_CFG_OK);
    ad_config_view(cfg, &v);
    CHECK(v.port == 8080);
    CHECK(v.host && strcmp(v.host, "127.0.0.1") == 0);
    CHECK(!v.tls_enabled);
    CHECK(v.max_body_bytes == (16L << 20));
    CHECK(v.nextcloud_enabled == false);
    CHECK(v.nextcloud_activity == true); /* default yes */
    CHECK(v.rights_type && strcmp(v.rights_type, "owner_only") == 0);
    ad_config_free(cfg);
    cfg = NULL;

    /* --- unknown section is fatal --- */
    CHECK(try_load("badsec.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[servre]\n"
                   "port = 8080\n",
                   &cfg) == AD_CFG_ERR_UNKNOWN);

    /* --- unknown key is fatal (the Sec. 12 typo case) --- */
    CHECK(try_load("badkey.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[tls]\n"
                   "enabeld = no\n",
                   &cfg) == AD_CFG_ERR_UNKNOWN);

    /* --- missing required storage.root --- */
    CHECK(try_load("noroot.ini",
                   "[server]\n"
                   "port = 8080\n",
                   &cfg) == AD_CFG_ERR_VALUE);

    /* --- bad port / bad bool / bad long --- */
    CHECK(try_load("badport.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[server]\n"
                   "port = 99999\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    CHECK(try_load("badbool.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[tls]\n"
                   "enabled = perhaps\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    CHECK(try_load("badlong.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[limits]\n"
                   "max_body_bytes = huge\n",
                   &cfg) == AD_CFG_ERR_VALUE);

    /* --- duplicate key fatal --- */
    CHECK(try_load("dup.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "root = /y\n",
                   &cfg) == AD_CFG_ERR_PARSE);

    /* --- key outside section fatal --- */
    CHECK(try_load("nosection.ini",
                   "root = /x\n"
                   "per_user_files = no\n",
                   &cfg) == AD_CFG_ERR_PARSE);

    /* --- tls enabled without cert/key fatal --- */
    CHECK(try_load("tlson.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[tls]\n"
                   "enabled = yes\n",
                   &cfg) == AD_CFG_ERR_VALUE);

    /* --- tls key file with loose mode refused at load --- */
    {
        char key[512];
        snprintf(key, sizeof(key), "%s/loose-key.pem", g_dir);
        write_file(key, "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n", 0644);
        char body[1024];
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[tls]\n"
                 "enabled = yes\n"
                 "certificate_file = /etc/alldav/cert.pem\n"
                 "private_key_file = %s\n",
                 key);
        CHECK(try_load("tlskey-loose.ini", body, &cfg) == AD_CFG_ERR_SECRET);
    }

    /* --- log section: bad level fatal, defaults, explicit values --- */
    CHECK(try_load("badloglevel.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[log]\n"
                   "level = chatty\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    {
        ad_config_view_t lv;
        CHECK(try_load("logdef.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.log_level && strcmp(lv.log_level, "info") == 0);
        CHECK(lv.log_file == NULL);
        CHECK(lv.log_metrics == false);
        ad_config_free(cfg);
        cfg = NULL;

        CHECK(try_load("logfull.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "[log]\n"
                       "level = debug\n"
                       "file = /tmp/alldav.log\n"
                       "metrics = yes\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.log_level && strcmp(lv.log_level, "debug") == 0);
        CHECK(lv.log_file && strcmp(lv.log_file, "/tmp/alldav.log") == 0);
        CHECK(lv.log_metrics == true);
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* --- max_body_bytes: the 16 TiB user-facing policy ceiling --- */
    {
        ad_config_view_t lv;
        char body[256];
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[limits]\n"
                 "max_body_bytes = %ld\n",
                 AD_POLICY_MAX_BODY_BYTES);
        CHECK(try_load("bodymax.ini", body, &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.max_body_bytes == AD_POLICY_MAX_BODY_BYTES);
        ad_config_free(cfg);
        cfg = NULL;

        /* One byte above the policy ceiling is out of range, even
         * though the internal LONG_MAX-1 invariant would admit it. */
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[limits]\n"
                 "max_body_bytes = %ld\n",
                 AD_POLICY_MAX_BODY_BYTES + 1L);
        CHECK(try_load("bodyover.ini", body, &cfg) == AD_CFG_ERR_VALUE);

        /* The largest representable long is likewise above the
         * policy ceiling. */
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[limits]\n"
                 "max_body_bytes = %ld\n",
                 LONG_MAX);
        CHECK(try_load("bodylongmax.ini", body, &cfg) == AD_CFG_ERR_VALUE);

        /* Beyond the representable long range is a parse/range
         * error, never a clamped or wrapped value. */
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[limits]\n"
                 "max_body_bytes = %ld0\n",
                 LONG_MAX);
        CHECK(try_load("bodyoverflow.ini", body, &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- limits: quota_bytes default and explicit --- */
    {
        ad_config_view_t lv;
        CHECK(try_load("quotadef.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.quota_bytes == 0);
        ad_config_free(cfg);
        cfg = NULL;
        CHECK(try_load("quotafull.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "[limits]\n"
                       "quota_bytes = 1073741824\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.quota_bytes == 1073741824L);
        ad_config_free(cfg);
        cfg = NULL;
        CHECK(try_load("quotaneg.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "[limits]\n"
                       "quota_bytes = -5\n",
                       &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- per-user files (default on): schema, view, validation --- */
    {
        ad_config_view_t lv;
        /* default: per_user_files resolves yes with an auth backend */
        CHECK(try_load("puf-default.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "[auth_app_password]\n"
                       "enabled = yes\n"
                       "store_dir = /tmp/pw\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.storage_per_user_files == true);
        CHECK(lv.storage_files_root == NULL);
        CHECK(lv.app_password_enabled == true);
        CHECK(lv.app_password_store_dir && strcmp(lv.app_password_store_dir, "/tmp/pw") == 0);
        ad_config_free(cfg);
        cfg = NULL;
        /* explicit files_root lands in the view */
        CHECK(try_load("puf-root.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "files_root = /srv/users\n"
                       "per_user_files = yes\n"
                       "[auth_ldap]\n"
                       "uri = ldaps://ldap.example.com\n"
                       "base_dn = dc=example,dc=com\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.storage_per_user_files == true);
        CHECK(lv.storage_files_root && strcmp(lv.storage_files_root, "/srv/users") == 0);
        ad_config_free(cfg);
        cfg = NULL;
        /* default-on with no auth backend: refused (opt out explicitly) */
        CHECK(try_load("puf-noauth.ini",
                       "[storage]\n"
                       "root = /x\n",
                       &cfg) == AD_CFG_ERR_VALUE);
        /* explicit yes with no auth backend: refused */
        CHECK(try_load("puf-explicit-noauth.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = yes\n",
                       &cfg) == AD_CFG_ERR_VALUE);
        /* explicit shared-root opt-out loads with no auth */
        CHECK(try_load("puf-off.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.storage_per_user_files == false);
        ad_config_free(cfg);
        cfg = NULL;
        /* uid (single-user vdir) + default-on: refused */
        CHECK(try_load("puf-uid.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "uid = alice\n"
                       "[auth_app_password]\n"
                       "enabled = yes\n"
                       "store_dir = /tmp/pw\n",
                       &cfg) == AD_CFG_ERR_VALUE);
        /* files_root without per_user_files: refused */
        CHECK(try_load("puf-loneroot.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "files_root = /srv/users\n",
                       &cfg) == AD_CFG_ERR_VALUE);
        /* app-password enabled without store_dir does not count as auth */
        CHECK(try_load("puf-nodir.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "[auth_app_password]\n"
                       "enabled = yes\n",
                       &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- storage journal retention lands in the view --- */
    {
        ad_config_view_t lv;
        CHECK(try_load("journaldef.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.journal_keep_entries == 0);
        ad_config_free(cfg);
        cfg = NULL;
        CHECK(try_load("journalfull.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "uid = alice\n"
                       "journal_keep_entries = 5000\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.journal_keep_entries == 5000);
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* --- privilege drop keys land in the view --- */
    {
        ad_config_view_t lv;
        CHECK(try_load("drop.ini",
                       "[server]\n"
                       "user = alldav\n"
                       "group = alldav\n"
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.drop_user && strcmp(lv.drop_user, "alldav") == 0);
        CHECK(lv.drop_group && strcmp(lv.drop_group, "alldav") == 0);
        ad_config_free(cfg);
        cfg = NULL;

        CHECK(try_load("dropdef.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.drop_user == NULL && lv.drop_group == NULL);
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* --- rights: type=file requires file; view carries both --- */
    CHECK(try_load("rights-nofile.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[rights]\n"
                   "type = file\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    {
        ad_config_view_t lv;
        CHECK(try_load("rights-file.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "[rights]\n"
                       "type = file\n"
                       "file = /etc/alldav/rights\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.rights_type && strcmp(lv.rights_type, "file") == 0);
        CHECK(lv.rights_file && strcmp(lv.rights_file, "/etc/alldav/rights") == 0);
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* --- auth rate-limit knobs: defaults, explicit, range --- */
    {
        ad_config_view_t lv;
        CHECK(try_load("rldef.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.auth_max_failures == 10 && lv.auth_refill_seconds == 6);
        CHECK(lv.workers == 0);
        ad_config_free(cfg);
        cfg = NULL;

        CHECK(try_load("rlfull.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "[limits]\n"
                       "auth_max_failures = 25\n"
                       "auth_refill_seconds = 2\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.auth_max_failures == 25 && lv.auth_refill_seconds == 2);
        ad_config_free(cfg);
        cfg = NULL;

        CHECK(try_load("rlzero.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "[limits]\n"
                       "auth_max_failures = 0\n",
                       &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- workers: default auto (0), explicit, out of range --- */
    {
        ad_config_view_t lv;
        CHECK(try_load("wk.ini",
                       "[server]\n"
                       "workers = 8\n"
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.workers == 8);
        ad_config_free(cfg);
        cfg = NULL;
        CHECK(try_load("wkbig.ini",
                       "[server]\n"
                       "workers = 257\n"
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- LDAP config validation (Sec. 11.1) --- */
    /* plaintext ldap:// without StartTLS refused by default ... */
    CHECK(try_load("ldap-plain.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[auth_ldap]\n"
                   "uri = ldap://ldap.example.com\n"
                   "base_dn = dc=example,dc=com\n"
                   "use_start_tls = no\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* ... but the explicit opt-in loads (single-host/container
     * directories); use_start_tls defaults stay visible in the view. */
    {
        ad_config_view_t lv;
        CHECK(try_load("ldap-plain-ok.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "[auth_ldap]\n"
                       "uri = ldap://127.0.0.1:389\n"
                       "base_dn = dc=example,dc=com\n"
                       "use_start_tls = no\n"
                       "allow_plaintext = yes\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.ldap_use_start_tls == false);
        CHECK(lv.ldap_allow_plaintext == true);
        ad_config_free(cfg);
        cfg = NULL;
    }
    /* --- HTTP/3 config validation --- */
    /* http3 without TLS refused (QUIC is TLS 1.3 always) */
    CHECK(try_load("h3-notls.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[tls]\n"
                   "http3 = yes\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* http3 with TLS loads (tight-mode key fixture, like the
     * tlskey-loose case above); the view flag is set. */
    {
        char key[512];
        snprintf(key, sizeof(key), "%s/h3-key.pem", g_dir);
        write_file(key, "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n", 0600);
        char body[1024];
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[tls]\n"
                 "enabled = yes\n"
                 "certificate_file = /etc/alldav/cert.pem\n"
                 "private_key_file = %s\n"
                 "http3 = yes\n",
                 key);
        ad_config_view_t hv;
        CHECK(try_load("h3-ok.ini", body, &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &hv);
        CHECK(hv.tls_enabled == true);
        CHECK(hv.tls_http3 == true);
        ad_config_free(cfg);
        cfg = NULL;
    }
    /* http3 defaults off */
    {
        ad_config_view_t hv;
        CHECK(try_load("h3-default.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &hv);
        CHECK(hv.tls_http3 == false);
        ad_config_free(cfg);
        cfg = NULL;
    }
    /* uri without base_dn refused */
    CHECK(try_load("ldap-nobase.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[auth_ldap]\n"
                   "uri = ldaps://ldap.example.com\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* bad scheme refused */
    CHECK(try_load("ldap-badscheme.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[auth_ldap]\n"
                   "uri = http://ldap.example.com\n"
                   "base_dn = dc=example,dc=com\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* bind_dn without secret file refused */
    CHECK(try_load("ldap-nobindpw.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[auth_ldap]\n"
                   "uri = ldaps://ldap.example.com\n"
                   "base_dn = dc=example,dc=com\n"
                   "bind_dn = cn=svc,dc=example,dc=com\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* filter without {user} refused */
    CHECK(try_load("ldap-badfilter.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[auth_ldap]\n"
                   "uri = ldaps://ldap.example.com\n"
                   "base_dn = dc=example,dc=com\n"
                   "user_filter = (uid=alice)\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* valid ldaps + view fields */
    {
        ad_config_view_t lv;
        char pwfile[512];
        snprintf(pwfile, sizeof(pwfile), "%s/ldap-bind.secret", g_dir);
        write_file(pwfile, "svc-secret\n", 0600);
        char body[1024];
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[auth_ldap]\n"
                 "uri = ldaps://ldap.example.com\n"
                 "base_dn = dc=example,dc=com\n"
                 "bind_dn = cn=svc,dc=example,dc=com\n"
                 "bind_password_file = %s\n"
                 "user_filter = (|(uid={user})(mail={user}))\n",
                 pwfile);
        CHECK(try_load("ldap-ok.ini", body, &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.ldap_uri && strcmp(lv.ldap_uri, "ldaps://ldap.example.com") == 0);
        CHECK(lv.ldap_base_dn && strcmp(lv.ldap_base_dn, "dc=example,dc=com") == 0);
        CHECK(lv.ldap_bind_password && strcmp(lv.ldap_bind_password, "svc-secret") == 0);
        CHECK(lv.ldap_user_filter &&
              strcmp(lv.ldap_user_filter, "(|(uid={user})(mail={user}))") == 0);
        CHECK(lv.ldap_use_start_tls == true);
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* --- secret file: good (0600), loose mode refused, missing refused --- */
    {
        char secret[512];
        snprintf(secret, sizeof(secret), "%s/secret.txt", g_dir);
        write_file(secret, "hunter2\n", 0600);
        char body[1024];
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[auth_ldap]\n"
                 "bind_password_file = %s\n",
                 secret);
        CHECK(try_load("secret-ok.ini", body, &cfg) == AD_CFG_OK);
        const char *pw = ad_config_get(cfg, "auth_ldap", "bind_password_file");
        CHECK(pw && strcmp(pw, "hunter2") == 0);
        ad_config_free(cfg);
        cfg = NULL;

        CHECK(chmod(secret, 0644) == 0);
        CHECK(try_load("secret-loose.ini", body, &cfg) == AD_CFG_ERR_SECRET);

        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[auth_ldap]\n"
                 "bind_password_file = %s/does-not-exist\n",
                 g_dir);
        CHECK(try_load("secret-missing.ini", body, &cfg) == AD_CFG_ERR_SECRET);
    }

    /* --- secret read EINTR retry + IO error exit: the wrapped
     * read() (see __wrap_read) fails once with EINTR (the reader
     * must retry and succeed) and once with EIO (the load must
     * fail cleanly) --- */
    {
        char secret[512];
        snprintf(secret, sizeof(secret), "%s/secret-eintr.txt", g_dir);
        char big[65536];
        memset(big, 'k', sizeof(big) - 2);
        big[sizeof(big) - 2] = '\n';
        big[sizeof(big) - 1] = '\0';
        write_file(secret, big, 0600);
        char body[1024];
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[auth_ldap]\n"
                 "bind_password_file = %s\n",
                 secret);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = sfx_alarm_noop;
        sa.sa_flags = 0;
        struct sigaction oldsa;
        CHECK(sigaction(SIGALRM, &sa, &oldsa) == 0);
        g_wrap_read_fail = EINTR;
        CHECK(try_load("secret-eintr.ini", body, &cfg) == AD_CFG_OK);
        {
            const char *pw = ad_config_get(cfg, "auth_ldap", "bind_password_file");
            CHECK(pw && strlen(pw) == sizeof(big) - 2);
        }
        ad_config_free(cfg);
        cfg = NULL;
        g_wrap_read_fail = EIO;
        CHECK(try_load("secret-eio.ini", body, &cfg) == AD_CFG_ERR_IO);
        CHECK(cfg == NULL);
        g_wrap_read_fail = 0;
        CHECK(sigaction(SIGALRM, &oldsa, NULL) == 0);
    }

    /* --- full valid config exercises every section --- */
    {
        char secret[512];
        snprintf(secret, sizeof(secret), "%s/key.pem", g_dir);
        write_file(secret, "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----\n", 0600);
        char ldapsecret[512];
        snprintf(ldapsecret, sizeof(ldapsecret), "%s/ldap-bind.secret", g_dir);
        write_file(ldapsecret, "svc-secret\n", 0600);
        char body[2048];
        snprintf(body, sizeof(body),
                 "[server]\n"
                 "host = 127.0.0.1\n"
                 "port = 18765\n"
                 "[tls]\n"
                 "enabled = yes\n"
                 "certificate_file = /etc/alldav/cert.pem\n"
                 "private_key_file = %s\n"
                 "[auth_ldap]\n"
                 "uri = ldaps://ldap.example.com\n"
                 "bind_dn = cn=alldav,ou=services,dc=example\n"
                 "bind_password_file = %s\n"
                 "base_dn = dc=example\n"
                 "user_filter = (uid={user})\n"
                 "[rights]\n"
                 "type = owner_write\n"
                 "[storage]\n"
                 "root = /var/lib/alldav\n"
                 "per_user_files = no\n"
                 "uid = alice\n"
                 "vdir_root = /var/lib/alldav-vdir\n"
                 "principal_prefix = /cals\n"
                 "[dav]\n"
                 "mount = /dav\n"
                 "[nextcloud]\n"
                 "enabled = yes\n"
                 "user = alice\n"
                 "activity = no\n"
                 "[limits]\n"
                 "max_body_bytes = 1048576\n"
                 "[log]\n"
                 "level = debug\n",
                 secret, ldapsecret);
        CHECK(try_load("full.ini", body, &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &v);
        CHECK(v.port == 18765);
        CHECK(v.tls_enabled == true);
        /* private_key_file is a path; the secret contents are never
         * substituted into the view (the TLS loader reads the file). */
        CHECK(v.tls_key && strcmp(v.tls_key, secret) == 0);
        CHECK(v.storage_uid && strcmp(v.storage_uid, "alice") == 0);
        CHECK(v.storage_vdir_root && strcmp(v.storage_vdir_root, "/var/lib/alldav-vdir") == 0);
        CHECK(v.storage_principal_prefix && strcmp(v.storage_principal_prefix, "/cals") == 0);
        CHECK(v.dav_mount && strcmp(v.dav_mount, "/dav") == 0);
        CHECK(v.nextcloud_enabled == true);
        CHECK(v.nextcloud_activity == false);
        CHECK(v.max_body_bytes == 1048576);
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* --- lexical/structural parse errors --- */
    /* unterminated section header */
    CHECK(try_load("untermsec.ini",
                   "[storage\n"
                   "root = /x\n"
                   "per_user_files = no\n",
                   &cfg) == AD_CFG_ERR_PARSE);
    /* trailing data after section header */
    CHECK(try_load("trailsec.ini",
                   "[storage] junk\n"
                   "root = /x\n"
                   "per_user_files = no\n",
                   &cfg) == AD_CFG_ERR_PARSE);
    /* empty section name */
    CHECK(try_load("emptysec.ini",
                   "[]\n"
                   "root = /x\n"
                   "per_user_files = no\n",
                   &cfg) == AD_CFG_ERR_PARSE);
    /* oversized section name (>= 128 bytes) */
    {
        char body[512];
        int n = snprintf(body, sizeof(body), "[");
        for (int i = 0; i < 200; i++)
            body[n++] = 'a';
        snprintf(body + n, sizeof(body) - (size_t)n, "]\nroot = /x\n");
        CHECK(try_load("longsec.ini", body, &cfg) == AD_CFG_ERR_PARSE);
    }
    /* whitespace inside brackets is trimmed and accepted */
    {
        ad_config_view_t lv;
        CHECK(try_load("spacedsec.ini",
                       "[ storage ]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.storage_root && strcmp(lv.storage_root, "/x") == 0);
        ad_config_free(cfg);
        cfg = NULL;
    }
    /* section header with trailing comment is fine */
    CHECK(try_load("seccomment.ini",
                   "[storage] ; the store\n"
                   "root = /x\n"
                   "per_user_files = no\n",
                   &cfg) == AD_CFG_OK);
    ad_config_free(cfg);
    cfg = NULL;
    /* line without '=' is a parse error */
    CHECK(try_load("noeq.ini",
                   "[storage]\n"
                   "root /x\n",
                   &cfg) == AD_CFG_ERR_PARSE);
    /* empty key */
    CHECK(try_load("emptykey.ini",
                   "[storage]\n"
                   "= /x\n",
                   &cfg) == AD_CFG_ERR_PARSE);
    /* comments and blank lines anywhere; CRLF line endings */
    {
        ad_config_view_t lv;
        CHECK(try_load("comments.ini",
                       "# leading comment\r\n"
                       "\r\n"
                       "; another\r\n"
                       "[storage]\r\n"
                       "# inside\r\n"
                       "root = /x\r\n"
                       "per_user_files = no\r\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.storage_root && strcmp(lv.storage_root, "/x") == 0);
        /* principal_prefix defaults to the canonical namespace */
        CHECK(lv.storage_principal_prefix &&
              strcmp(lv.storage_principal_prefix, "/principals") == 0);
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* --- load-level errors: NULL args, missing file --- */
    {
        char err[256];
        ad_config_t *lc = NULL;
        CHECK(ad_config_load(NULL, &lc, err, sizeof(err)) == AD_CFG_ERR_PARSE);
        CHECK(ad_config_load("/x.ini", NULL, err, sizeof(err)) == AD_CFG_ERR_PARSE);
        CHECK(ad_config_load("/definitely/not/here.ini", &lc, err, sizeof(err)) == AD_CFG_ERR_IO);
        CHECK(lc == NULL);
        /* errbuf may be NULL */
        CHECK(ad_config_load(NULL, &lc, NULL, 0) == AD_CFG_ERR_PARSE);
    }

    /* --- secret-file error shapes: directory as secret, empty path value --- */
    {
        char body[1024];
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "per_user_files = no\n"
                 "[auth_ldap]\n"
                 "bind_password_file = %s\n",
                 g_dir); /* a directory, not a regular file */
        CHECK(try_load("secretdir.ini", body, &cfg) == AD_CFG_ERR_SECRET);

        CHECK(try_load("secret-empty.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n"
                       "[auth_ldap]\n"
                       "bind_password_file =\n",
                       &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- rights: unrecognised type; numeric/bool getter defaults --- */
    CHECK(try_load("rights-bad.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "per_user_files = no\n"
                   "[rights]\n"
                   "type = everybody\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    {
        CHECK(try_load("getters.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "per_user_files = no\n",
                       &cfg) == AD_CFG_OK);
        CHECK(ad_config_get(NULL, "storage", "root") == NULL);
        CHECK(ad_config_get(cfg, NULL, "root") == NULL);
        CHECK(ad_config_get(cfg, "storage", NULL) == NULL);
        CHECK(ad_config_get(cfg, "storage", "nosuchkey") == NULL);
        CHECK(ad_config_get_bool(NULL, "server", "http3", true) == true);
        /* schema defaults are materialised as entries: tls.enabled
           defaults to "no", so the dflt argument does not apply */
        CHECK(ad_config_get_bool(cfg, "tls", "enabled", true) == false);
        CHECK(ad_config_get_bool(cfg, "nosuchsec", "nosuchkey", true) == true);
        CHECK(ad_config_get_long(cfg, "server", "port", 4242) == 8080); /* schema default */
        CHECK(ad_config_get_long(cfg, "nosuchsec", "nosuchkey", 4242) == 4242);
        CHECK(ad_config_get_long(NULL, "server", "port", 4242) == 4242);
        ad_config_free(NULL); /* NULL-safe */
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* ---- config edge tranche: leading whitespace, tls key as a
       directory, secret-file size guard, allocation failures ---- */
    {
        ad_config_t *cfg2 = NULL;
        char body[8192];

        /* leading whitespace before a key line */
        CHECK(try_load("leading-ws.ini",
                       "[storage]\n"
                       "  root = /x\n"
                       "per_user_files = no\n",
                       &cfg2) == AD_CFG_OK);
        ad_config_free(cfg2);
        cfg2 = NULL;

        /* tls private_key_file pointing at a directory */
        {
            int wn = snprintf(body, sizeof(body),
                              "[storage]\n"
                              "root = /x\n"
                              "per_user_files = no\n"
                              "[tls]\n"
                              "enabled = yes\n"
                              "certificate_file = /etc/alldav/cert.pem\n"
                              "private_key_file = %s\n",
                              g_dir);
            CHECK(wn >= 0 && wn < (int)sizeof(body));
            CHECK(try_load("tlskey-dir.ini", body, &cfg2) == AD_CFG_ERR_SECRET);
        }
        /* secret file with invalid size (empty) */
        {
            char sec[512];
            int wn = snprintf(sec, sizeof(sec), "%s/empty-secret", g_dir);
            CHECK(wn >= 0 && wn < (int)sizeof(sec));
            write_file(sec, "", 0600);
            wn = snprintf(body, sizeof(body),
                          "[storage]\n"
                          "root = /x\n"
                          "per_user_files = no\n"
                          "[auth_ldap]\n"
                          "bind_password_file = %s\n",
                          sec);
            CHECK(wn >= 0 && wn < (int)sizeof(body));
            CHECK(try_load("secret-empty.ini", body, &cfg2) == AD_CFG_ERR_SECRET);
        }
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
        {
            struct rlimit save_as;
            char *errbuf = malloc(512);
            CHECK(errbuf != NULL);
            const size_t keep_file[] = {464}; /* FILE struct chunk */
            const size_t keep_lines[] = {464, 4096, 8192};
            const size_t keep_entries[] = {1024, 4096, 8192};
            void **blks = malloc(2000000 * sizeof(*blks));
            CHECK(blks != NULL);
            size_t nblk = 0;

            /* cfg calloc failure (331): drain every class except the
               FILE struct's, so fopen still succeeds */
            {
                char pbuf[512];
                int wn = snprintf(pbuf, sizeof(pbuf), "%s/minimal.ini", g_dir);
                CHECK(wn >= 0 && wn < (int)sizeof(pbuf));
                drain_bins(blks, 2000000, &nblk, 0, keep_file, 1, &save_as);
                sfx_cap_as(0, &save_as);
                mallopt(M_MMAP_THRESHOLD, 4096);
                drain_more(blks, 2000000, &nblk, 0, keep_file, 1);
                CHECK(ad_config_load(pbuf, &cfg2, errbuf, 512) == AD_CFG_ERR_NOMEM && cfg2 == NULL);
                sfx_restore_as(&save_as);
                undrain_bins(blks, nblk);
                nblk = 0;
            }
            /* trim_dup failure (408-412): a 400000-char key makes the
               trim_dup request (400001) exceed every hole the load
               itself can produce (getline's freed growth
               intermediates consolidate to at most 393216) and the
               drained classes, while getline's growth classes, the
               FILE struct chunk, and the cfg calloc chunk stay
               available */
            {
                const size_t keep_td[] = {1024,  2048,  4096,   8192,   16384,
                                          32768, 65536, 131072, 262144, 524288};
                char *longkey = malloc(400001);
                CHECK(longkey != NULL);
                memset(longkey, 'k', 400000);
                longkey[400000] = '\0';
                char *body2 = malloc(400300);
                CHECK(body2 != NULL);
                int wn = snprintf(body2, 400300, "[storage]\n%s = /x\n", longkey);
                CHECK(wn >= 0 && wn < 400300);
                char pbuf[512];
                wn = snprintf(pbuf, sizeof(pbuf), "%s/longkey.ini", g_dir);
                CHECK(wn >= 0 && wn < (int)sizeof(pbuf));
                write_file(pbuf, body2, 0);
                /* Pre-warm free chunks at getline's growth sizes so
                   the 400000-char line parses under cap. The filler
                   is allocated first so the warmed chunks sit below
                   it and survive the drain's malloc_trim. */
                mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
                char *warm_filler = malloc(4 * 1024 * 1024);
                CHECK(warm_filler != NULL);
                {
                    const size_t warm[] = {1024,  2048,  4096,   8192,   16384,
                                           32768, 65536, 131072, 262144, 524288};
                    for (size_t wi = 0; wi < sizeof(warm) / sizeof(warm[0]); wi++) {
                        void *q = malloc(warm[wi]);
                        CHECK(q != NULL);
                        free(q);
                    }
                }
                drain_bins(blks, 2000000, &nblk, 512, keep_td, 10, &save_as);
                sfx_cap_as(0, &save_as);
                mallopt(M_MMAP_THRESHOLD, 4096);
                drain_more(blks, 2000000, &nblk, 512, keep_td, 10);
                /* Re-cap with slack sized to the load's own
                   allocation profile, so exhaustion lands exactly
                   on trim_dup and nowhere else.  Holding exact-size
                   blocks cannot do this on glibc 2.43: getline's
                   final growth then fails first (the load returns
                   ERR_VALUE for the missing required key).  With
                   slack 860000 above the post-drain VmSize:
                   getline's peak concurrent growth (old 262144 +
                   new 524288 buffers, plus the small FILE/cfg
                   allocations) fits, while at trim_dup the live
                   524288 line buffer leaves under 400001 of
                   headroom, so the key dup must fail NOMEM in
                   either allocation mode.  save_as still holds the
                   original limit for the restore below. */
                {
                    int sfd = open("/proc/self/status", O_RDONLY);
                    CHECK(sfd >= 0);
                    char sbuf[4096];
                    ssize_t sn = read(sfd, sbuf, sizeof(sbuf) - 1);
                    close(sfd);
                    CHECK(sn > 0);
                    sbuf[sn] = '\0';
                    unsigned long vm = 0;
                    const char *hit = strstr(sbuf, "VmSize:");
                    CHECK(hit != NULL);
                    CHECK(sscanf(hit, "VmSize: %lu kB", &vm) == 1);
                    struct rlimit rl;
                    CHECK(getrlimit(RLIMIT_AS, &rl) == 0);
                    rl.rlim_cur = (rlim_t)(vm * 1024UL + 860000);
                    CHECK(setrlimit(RLIMIT_AS, &rl) == 0);
                }
                CHECK(ad_config_load(pbuf, &cfg2, errbuf, 512) == AD_CFG_ERR_NOMEM && cfg2 == NULL);
                sfx_restore_as(&save_as);
                undrain_bins(blks, nblk);
                nblk = 0;
                free(warm_filler);
                free(longkey);
                free(body2);
            }
            /* cfg_add entry-array realloc failure (153/484): small
               allocations stay available, the 1536-byte growth dies */
            {
                char pbuf[512];
                int wn = snprintf(pbuf, sizeof(pbuf), "%s/minimal.ini", g_dir);
                CHECK(wn >= 0 && wn < (int)sizeof(pbuf));
                drain_bins(blks, 2000000, &nblk, 512, keep_lines, 3, &save_as);
                sfx_cap_as(0, &save_as);
                mallopt(M_MMAP_THRESHOLD, 4096);
                drain_more(blks, 2000000, &nblk, 512, keep_lines, 3);
                CHECK(ad_config_load(pbuf, &cfg2, errbuf, 512) == AD_CFG_ERR_NOMEM && cfg2 == NULL);
                sfx_restore_as(&save_as);
                undrain_bins(blks, nblk);
                nblk = 0;
            }
            /* cfg_add strdup failure (165-167): the entries array
               (1024-byte class, kept) grows, but the section/key
               dups die.  Trim_dup runs first and needs the same
               32-byte chunk class as the dups (5/3/8-byte requests),
               so drain that class, then hand back exactly two
               blocks for trim_dup(key) and trim_dup(value); the
               first cfg_add strdup is the allocation that fails. */
            {
                char pbuf[512];
                int wn = snprintf(pbuf, sizeof(pbuf), "%s/minimal.ini", g_dir);
                CHECK(wn >= 0 && wn < (int)sizeof(pbuf));
                drain_bins(blks, 2000000, &nblk, 512, keep_entries, 3, &save_as);
                sfx_cap_as(0, &save_as);
                mallopt(M_MMAP_THRESHOLD, 4096);
                drain_more(blks, 2000000, &nblk, 512, keep_entries, 3);
                size_t extra0 = nblk;
                void *q;
                while ((q = malloc(32)) != NULL) {
                    CHECK(nblk < 2000000);
                    blks[nblk++] = q;
                }
                CHECK(nblk >= extra0 + 2);
                free(blks[--nblk]);
                free(blks[--nblk]);
                CHECK(ad_config_load(pbuf, &cfg2, errbuf, 512) == AD_CFG_ERR_NOMEM && cfg2 == NULL);
                sfx_restore_as(&save_as);
                undrain_bins(blks, nblk);
                nblk = 0;
            }
            /* secret buffer malloc failure (280-283): a 60000-byte
               secret whose buffer cannot be allocated under cap */
            {
                char sec[512];
                int wn = snprintf(sec, sizeof(sec), "%s/big-secret", g_dir);
                CHECK(wn >= 0 && wn < (int)sizeof(sec));
                {
                    int fd = open(sec, O_WRONLY | O_CREAT | O_TRUNC, 0600);
                    CHECK(fd >= 0);
                    char chunk[4096];
                    memset(chunk, 's', sizeof(chunk));
                    for (int i = 0; i < 60000 / (int)sizeof(chunk); i++)
                        CHECK(write(fd, chunk, sizeof(chunk)) == (ssize_t)sizeof(chunk));
                    CHECK(write(fd, chunk, 60000 % (int)sizeof(chunk)) ==
                          (ssize_t)(60000 % (int)sizeof(chunk)));
                    CHECK(close(fd) == 0);
                    CHECK(chmod(sec, 0600) == 0);
                }
                char pbuf[512];
                wn = snprintf(pbuf, sizeof(pbuf), "%s/secret-big.ini", g_dir);
                CHECK(wn >= 0 && wn < (int)sizeof(pbuf));
                {
                    char body2[1024];
                    wn = snprintf(body2, sizeof(body2),
                                  "[storage]\n"
                                  "root = /x\n"
                                  "per_user_files = no\n"
                                  "[auth_ldap]\n"
                                  "bind_password_file = %s\n",
                                  sec);
                    CHECK(wn >= 0 && wn < (int)sizeof(body2));
                    write_file(pbuf, body2, 0);
                }
                drain_bins(blks, 2000000, &nblk, 512, keep_entries, 3, &save_as);
                sfx_cap_as(0, &save_as);
                mallopt(M_MMAP_THRESHOLD, 4096);
                drain_more(blks, 2000000, &nblk, 512, keep_entries, 3);
                CHECK(ad_config_load(pbuf, &cfg2, errbuf, 512) == AD_CFG_ERR_NOMEM && cfg2 == NULL);
                sfx_restore_as(&save_as);
                undrain_bins(blks, nblk);
                nblk = 0;
            }
            /* defaults-loop cfg_add failure (509-512): 31 keys loaded
               (entry array at 31/32), the second defaulted key needs
               the 32->64 growth whose chunk class is drained */
            {
                char sec[512];
                int wn = snprintf(sec, sizeof(sec), "%s/ok-secret", g_dir);
                CHECK(wn >= 0 && wn < (int)sizeof(sec));
                write_file(sec, "s3cr3t", 0600);
                char body2[4096];
                wn = snprintf(body2, sizeof(body2),
                              "[server]\n"
                              "proxy_protocol = yes\n"
                              "user = u\n"
                              "group = g\n"
                              "job_workers = 2\n"
                              "job_queue_capacity = 100\n"
                              "[tls]\n"
                              "enabled = no\n"
                              "certificate_file = /c.pem\n"
                              "private_key_file = /k.pem\n"
                              "[auth_ldap]\n"
                              "uri = ldap://127.0.0.1:389\n"
                              "bind_dn = cn=svc\n"
                              "bind_password_file = %s\n"
                              "base_dn = dc=x\n"
                              "user_filter = (uid={user})\n"
                              "use_start_tls = yes\n"
                              "allow_plaintext = no\n"
                              "[auth_app_password]\n"
                              "enabled = yes\n"
                              "store_dir = /tmp/app_password\n"
                              "[rights]\n"
                              "type = owner_only\n"
                              "file = /tmp/rights\n"
                              "[storage]\n"
                              "root = /x\n"
                              "per_user_files = no\n"
                              "uid = alice\n"
                              "journal_keep_entries = 5\n"
                              "[dav]\n"
                              "mount = /dav\n"
                              "[nextcloud]\n"
                              "enabled = no\n"
                              "user = alice\n"
                              "[limits]\n"
                              "max_body_bytes = 1048576\n"
                              "auth_max_failures = 10\n"
                              "auth_refill_seconds = 6\n"
                              "shutdown_timeout = 5\n"
                              "[log]\n"
                              "file = /tmp/log.txt\n"
                              "metrics = no\n",
                              sec);
                CHECK(wn >= 0 && wn < (int)sizeof(body2));
                char pbuf[512];
                wn = snprintf(pbuf, sizeof(pbuf), "%s/manykeys.ini", g_dir);
                CHECK(wn >= 0 && wn < (int)sizeof(pbuf));
                write_file(pbuf, body2, 0);
                /* sanity: loads fine uncapped */
                CHECK(ad_config_load(pbuf, &cfg2, errbuf, 512) == AD_CFG_OK && cfg2 != NULL);
                ad_config_free(cfg2);
                cfg2 = NULL;
                drain_bins(blks, 2000000, &nblk, 512, keep_entries, 3, &save_as);
                sfx_cap_as(0, &save_as);
                mallopt(M_MMAP_THRESHOLD, 4096);
                drain_more(blks, 2000000, &nblk, 512, keep_entries, 3);
                CHECK(ad_config_load(pbuf, &cfg2, errbuf, 512) == AD_CFG_ERR_NOMEM && cfg2 == NULL);
                sfx_restore_as(&save_as);
                undrain_bins(blks, nblk);
                nblk = 0;
            }
            free(blks);
            free(errbuf);
            mallopt(M_MMAP_THRESHOLD, 128 * 1024);
        }
#endif
    }

    fprintf(stderr, "test_config: ok\n");
    return 0;
}
