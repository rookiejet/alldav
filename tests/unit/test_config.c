#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/config.h"
#include <fcntl.h>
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
                   "root = /var/lib/alldav\n",
                   &cfg) == AD_CFG_OK);
    ad_config_view(cfg, &v);
    CHECK(v.port == 8080);
    CHECK(v.host && strcmp(v.host, "127.0.0.1") == 0);
    CHECK(!v.tls_enabled);
    CHECK(v.max_body_bytes == (16L << 20));
    CHECK(v.nextcloud_enabled == false);
    CHECK(v.rights_type && strcmp(v.rights_type, "owner_only") == 0);
    ad_config_free(cfg);
    cfg = NULL;

    /* --- unknown section is fatal --- */
    CHECK(try_load("badsec.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "[servre]\n"
                   "port = 8080\n",
                   &cfg) == AD_CFG_ERR_UNKNOWN);

    /* --- unknown key is fatal (the Sec. 12 typo case) --- */
    CHECK(try_load("badkey.ini",
                   "[storage]\n"
                   "root = /x\n"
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
                   "[server]\n"
                   "port = 99999\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    CHECK(try_load("badbool.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "[tls]\n"
                   "enabled = perhaps\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    CHECK(try_load("badlong.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "[limits]\n"
                   "max_body_bytes = huge\n",
                   &cfg) == AD_CFG_ERR_VALUE);

    /* --- duplicate key fatal --- */
    CHECK(try_load("dup.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "root = /y\n",
                   &cfg) == AD_CFG_ERR_PARSE);

    /* --- key outside section fatal --- */
    CHECK(try_load("nosection.ini", "root = /x\n", &cfg) == AD_CFG_ERR_PARSE);

    /* --- tls enabled without cert/key fatal --- */
    CHECK(try_load("tlson.ini",
                   "[storage]\n"
                   "root = /x\n"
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
                   "[log]\n"
                   "level = chatty\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    {
        ad_config_view_t lv;
        CHECK(try_load("logdef.ini",
                       "[storage]\n"
                       "root = /x\n",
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
                 "[limits]\n"
                 "max_body_bytes = %ld\n",
                 AD_POLICY_MAX_BODY_BYTES + 1L);
        CHECK(try_load("bodyover.ini", body, &cfg) == AD_CFG_ERR_VALUE);

        /* The largest representable long is likewise above the
         * policy ceiling. */
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
                 "[limits]\n"
                 "max_body_bytes = %ld\n",
                 LONG_MAX);
        CHECK(try_load("bodylongmax.ini", body, &cfg) == AD_CFG_ERR_VALUE);

        /* Beyond the representable long range is a parse/range
         * error, never a clamped or wrapped value. */
        snprintf(body, sizeof(body),
                 "[storage]\n"
                 "root = /x\n"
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
                       "root = /x\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.quota_bytes == 0);
        ad_config_free(cfg);
        cfg = NULL;
        CHECK(try_load("quotafull.ini",
                       "[storage]\n"
                       "root = /x\n"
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
                       "[limits]\n"
                       "quota_bytes = -5\n",
                       &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- storage journal retention lands in the view --- */
    {
        ad_config_view_t lv;
        CHECK(try_load("journaldef.ini",
                       "[storage]\n"
                       "root = /x\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.journal_keep_entries == 0);
        ad_config_free(cfg);
        cfg = NULL;
        CHECK(try_load("journalfull.ini",
                       "[storage]\n"
                       "root = /x\n"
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
                       "root = /x\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.drop_user && strcmp(lv.drop_user, "alldav") == 0);
        CHECK(lv.drop_group && strcmp(lv.drop_group, "alldav") == 0);
        ad_config_free(cfg);
        cfg = NULL;

        CHECK(try_load("dropdef.ini",
                       "[storage]\n"
                       "root = /x\n",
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
                   "[rights]\n"
                   "type = file\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    {
        ad_config_view_t lv;
        CHECK(try_load("rights-file.ini",
                       "[storage]\n"
                       "root = /x\n"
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
                       "root = /x\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.auth_max_failures == 10 && lv.auth_refill_seconds == 6);
        CHECK(lv.workers == 0);
        ad_config_free(cfg);
        cfg = NULL;

        CHECK(try_load("rlfull.ini",
                       "[storage]\n"
                       "root = /x\n"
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
                       "root = /x\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.workers == 8);
        ad_config_free(cfg);
        cfg = NULL;
        CHECK(try_load("wkbig.ini",
                       "[server]\n"
                       "workers = 257\n"
                       "[storage]\n"
                       "root = /x\n",
                       &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- LDAP config validation (Sec. 11.1) --- */
    /* plaintext ldap:// without StartTLS refused by default ... */
    CHECK(try_load("ldap-plain.ini",
                   "[storage]\n"
                   "root = /x\n"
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
                       "root = /x\n",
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
                   "[auth_ldap]\n"
                   "uri = ldaps://ldap.example.com\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* bad scheme refused */
    CHECK(try_load("ldap-badscheme.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "[auth_ldap]\n"
                   "uri = http://ldap.example.com\n"
                   "base_dn = dc=example,dc=com\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* bind_dn without secret file refused */
    CHECK(try_load("ldap-nobindpw.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "[auth_ldap]\n"
                   "uri = ldaps://ldap.example.com\n"
                   "base_dn = dc=example,dc=com\n"
                   "bind_dn = cn=svc,dc=example,dc=com\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    /* filter without {user} refused */
    CHECK(try_load("ldap-badfilter.ini",
                   "[storage]\n"
                   "root = /x\n"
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
                 "[auth_ldap]\n"
                 "bind_password_file = %s/does-not-exist\n",
                 g_dir);
        CHECK(try_load("secret-missing.ini", body, &cfg) == AD_CFG_ERR_SECRET);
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
                 "uid = alice\n"
                 "[dav]\n"
                 "mount = /dav\n"
                 "[nextcloud]\n"
                 "enabled = yes\n"
                 "user = alice\n"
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
        CHECK(v.dav_mount && strcmp(v.dav_mount, "/dav") == 0);
        CHECK(v.nextcloud_enabled == true);
        CHECK(v.max_body_bytes == 1048576);
        ad_config_free(cfg);
        cfg = NULL;
    }

    /* --- lexical/structural parse errors --- */
    /* unterminated section header */
    CHECK(try_load("untermsec.ini",
                   "[storage\n"
                   "root = /x\n",
                   &cfg) == AD_CFG_ERR_PARSE);
    /* trailing data after section header */
    CHECK(try_load("trailsec.ini",
                   "[storage] junk\n"
                   "root = /x\n",
                   &cfg) == AD_CFG_ERR_PARSE);
    /* empty section name */
    CHECK(try_load("emptysec.ini",
                   "[]\n"
                   "root = /x\n",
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
                       "root = /x\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.storage_root && strcmp(lv.storage_root, "/x") == 0);
        ad_config_free(cfg);
        cfg = NULL;
    }
    /* section header with trailing comment is fine */
    CHECK(try_load("seccomment.ini",
                   "[storage] ; the store\n"
                   "root = /x\n",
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
                       "root = /x\r\n",
                       &cfg) == AD_CFG_OK);
        ad_config_view(cfg, &lv);
        CHECK(lv.storage_root && strcmp(lv.storage_root, "/x") == 0);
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
                 "[auth_ldap]\n"
                 "bind_password_file = %s\n",
                 g_dir); /* a directory, not a regular file */
        CHECK(try_load("secretdir.ini", body, &cfg) == AD_CFG_ERR_SECRET);

        CHECK(try_load("secret-empty.ini",
                       "[storage]\n"
                       "root = /x\n"
                       "[auth_ldap]\n"
                       "bind_password_file =\n",
                       &cfg) == AD_CFG_ERR_VALUE);
    }

    /* --- rights: unrecognised type; numeric/bool getter defaults --- */
    CHECK(try_load("rights-bad.ini",
                   "[storage]\n"
                   "root = /x\n"
                   "[rights]\n"
                   "type = everybody\n",
                   &cfg) == AD_CFG_ERR_VALUE);
    {
        CHECK(try_load("getters.ini",
                       "[storage]\n"
                       "root = /x\n",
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

    fprintf(stderr, "test_config: ok\n");
    return 0;
}
