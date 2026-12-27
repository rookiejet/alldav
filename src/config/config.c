#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1

/*
 * Strict INI parser + schema validator for alldavd (DESIGN Sec. 12).
 *
 * Grammar: blank lines, comments (# or ;), [section] headers, and
 * key = value pairs. Values are trimmed; inline comments are not
 * supported (a # inside a value is data). Duplicate keys are fatal.
 * The schema table below is the single source of truth for sections,
 * keys, types, ranges, and defaults; unknown input is rejected.
 */

#include "alldav/config.h"
#include "alldav/util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef enum { CT_STRING, CT_BOOL, CT_LONG, CT_PORT, CT_SECRET_FILE } cfg_type_t;

typedef struct {
    const char *section;
    const char *key;
    cfg_type_t type;
    long minv, maxv;  /* CT_LONG/CT_PORT range */
    const char *dflt; /* default text, NULL = no default (required if also !optional) */
    bool required;
} cfg_key_spec_t;

#define S_SERVER "server"
#define S_TLS "tls"
#define S_AUTH_LDAP "auth_ldap"
#define S_AUTH_APP "auth_app_password"
#define S_RIGHTS "rights"
#define S_STORAGE "storage"
#define S_DAV "dav"
#define S_NEXTCLOUD "nextcloud"
#define S_LIMITS "limits"
#define S_LOG "log"
#define S_SEARCH "search"

static const cfg_key_spec_t SCHEMA[] = {
    /* [server] */
    {S_SERVER, "host", CT_STRING, 0, 0, "127.0.0.1", false},
    {S_SERVER, "port", CT_PORT, 1, 65535, "8080", false},
    {S_SERVER, "proxy_protocol", CT_BOOL, 0, 0, "no", false},
    {S_SERVER, "user", CT_STRING, 0, 0, NULL, false},
    {S_SERVER, "group", CT_STRING, 0, 0, NULL, false},
    {S_SERVER, "workers", CT_LONG, 0, 256, "0", false},
    {S_SERVER, "job_workers", CT_LONG, -1, 256, "0", false},
    {S_SERVER, "job_queue_capacity", CT_LONG, 0, 100000, "0", false},
    /* [tls] */
    {S_TLS, "enabled", CT_BOOL, 0, 0, "no", false},
    {S_TLS, "certificate_file", CT_STRING, 0, 0, NULL, false},
    {S_TLS, "private_key_file", CT_STRING, 0, 0, NULL, false},
    {S_TLS, "http3", CT_BOOL, 0, 0, "no", false},
    /* [auth_ldap] */
    {S_AUTH_LDAP, "uri", CT_STRING, 0, 0, NULL, false},
    {S_AUTH_LDAP, "bind_dn", CT_STRING, 0, 0, NULL, false},
    {S_AUTH_LDAP, "bind_password_file", CT_SECRET_FILE, 0, 0, NULL, false},
    {S_AUTH_LDAP, "base_dn", CT_STRING, 0, 0, NULL, false},
    {S_AUTH_LDAP, "user_filter", CT_STRING, 0, 0, NULL, false},
    {S_AUTH_LDAP, "use_start_tls", CT_BOOL, 0, 0, "yes", false},
    {S_AUTH_LDAP, "allow_plaintext", CT_BOOL, 0, 0, "no", false},
    /* [auth_app_password] */
    {S_AUTH_APP, "enabled", CT_BOOL, 0, 0, "no", false},
    {S_AUTH_APP, "store_dir", CT_STRING, 0, 0, NULL, false},
    /* [rights] */
    {S_RIGHTS, "type", CT_STRING, 0, 0, "owner_only", false},
    {S_RIGHTS, "file", CT_STRING, 0, 0, NULL, false},
    /* [storage] */
    {S_STORAGE, "root", CT_STRING, 0, 0, NULL, true},
    {S_STORAGE, "uid", CT_STRING, 0, 0, NULL, false},
    {S_STORAGE, "vdir_root", CT_STRING, 0, 0, NULL, false},
    {S_STORAGE, "principal_prefix", CT_STRING, 0, 0, "/principals", false},
    {S_STORAGE, "journal_keep_entries", CT_LONG, 0, (1L << 31), "0", false},
    {S_STORAGE, "per_user_files", CT_BOOL, 0, 0, "yes", false},
    {S_STORAGE, "files_root", CT_STRING, 0, 0, NULL, false},
    /* [dav] */
    {S_DAV, "mount", CT_STRING, 0, 0, "", false},
    /* [nextcloud] */
    {S_NEXTCLOUD, "enabled", CT_BOOL, 0, 0, "no", false},
    {S_NEXTCLOUD, "user", CT_STRING, 0, 0, NULL, false},
    {S_NEXTCLOUD, "productname", CT_STRING, 0, 0, NULL, false},
    {S_NEXTCLOUD, "public_links_dir", CT_STRING, 0, 0, NULL, false},
    {S_NEXTCLOUD, "login_flow_dir", CT_STRING, 0, 0, NULL, false},
    {S_NEXTCLOUD, "previews", CT_BOOL, 0, 0, "yes", false},
    {S_NEXTCLOUD, "activity", CT_BOOL, 0, 0, "yes", false},
    {S_NEXTCLOUD, "preview_helper", CT_STRING, 0, 0, NULL, false},
    {S_NEXTCLOUD, "preview_timeout_seconds", CT_LONG, 0, 600, "10", false},
    {S_NEXTCLOUD, "preview_max_input_bytes", CT_LONG, 0, (1L << 31), "67108864", false},
    {S_NEXTCLOUD, "preview_max_pixels", CT_LONG, 0, (1L << 31), "100000000", false},
    {S_NEXTCLOUD, "preview_ffmpeg", CT_STRING, 0, 0, "/usr/local/bin/ffmpeg", false},
    {S_NEXTCLOUD, "preview_max_video_input_bytes", CT_LONG, 0, (1L << 40), "4294967296", false},
    {S_NEXTCLOUD, "preview_cache_max_bytes", CT_LONG, 0, (1L << 40), "1073741824", false},
    /* [search] full-text index (src/core/search_index.c) */
    {S_SEARCH, "enabled", CT_BOOL, 0, 0, "yes", false},
    {S_SEARCH, "pdftotext", CT_STRING, 0, 0, "/usr/local/bin/pdftotext", false},
    {S_SEARCH, "max_extract_bytes", CT_LONG, 0, (1L << 40), "16777216", false},
    {S_SEARCH, "max_text_bytes", CT_LONG, 0, (1L << 40), "1048576", false},
    {S_SEARCH, "extract_timeout_seconds", CT_LONG, 0, 600, "10", false},
    /* [limits] */
    {S_LIMITS, "max_body_bytes", CT_LONG, 1024, AD_POLICY_MAX_BODY_BYTES, "16777216", false},
    {S_LIMITS, "auth_max_failures", CT_LONG, 1, 100000, "10", false},
    {S_LIMITS, "auth_refill_seconds", CT_LONG, 1, 86400, "6", false},
    {S_LIMITS, "shutdown_timeout", CT_LONG, 0, 3600, "0", false},
    {S_LIMITS, "quota_bytes", CT_LONG, 0, (1L << 40), "0", false},
    /* [log] */
    {S_LOG, "level", CT_STRING, 0, 0, "info", false},
    {S_LOG, "file", CT_STRING, 0, 0, NULL, false},
    {S_LOG, "metrics", CT_BOOL, 0, 0, "no", false},
    {NULL, NULL, CT_STRING, 0, 0, NULL, false}};

typedef struct {
    char *section;
    char *key;
    char *value; /* owned; for secrets, the file contents */
    bool from_secret_file;
} cfg_entry_t;

struct ad_config {
    cfg_entry_t *entries;
    size_t n, cap;
};

static void set_err(char *buf, size_t sz, const char *path, long line, const char *fmt, ...) {
    if (!buf || sz == 0)
        return;
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (line > 0)
        snprintf(buf, sz, "%s:%ld: %s", path, line, msg);
    else
        snprintf(buf, sz, "%s: %s", path, msg);
}

static const cfg_key_spec_t *schema_find(const char *section, const char *key) {
    for (const cfg_key_spec_t *sp = SCHEMA; sp->section; sp++)
        if (strcmp(sp->section, section) == 0 && strcmp(sp->key, key) == 0)
            return sp;
    return NULL;
}

static bool schema_has_section(const char *section) {
    for (const cfg_key_spec_t *sp = SCHEMA; sp->section; sp++)
        if (strcmp(sp->section, section) == 0)
            return true;
    return false;
}

static cfg_entry_t *cfg_find(ad_config_t *cfg, const char *section, const char *key) {
    for (size_t i = 0; i < cfg->n; i++)
        if (strcmp(cfg->entries[i].section, section) == 0 && strcmp(cfg->entries[i].key, key) == 0)
            return &cfg->entries[i];
    return NULL;
}

/* Takes ownership of `value` on success only; on failure the
 * caller still owns it and must free it. */
static int cfg_add(ad_config_t *cfg, const char *section, const char *key, char *value,
                   bool from_secret) {
    if (cfg->n == cfg->cap) {
        size_t nc = cfg->cap ? cfg->cap * 2 : 32;
        cfg_entry_t *na = realloc(cfg->entries, nc * sizeof(*na));
        if (!na)
            return -1;
        cfg->entries = na;
        cfg->cap = nc;
    }
    cfg_entry_t *e = &cfg->entries[cfg->n];
    e->section = ad_xstrdup(section);
    e->key = ad_xstrdup(key);
    e->value = value;
    e->from_secret_file = from_secret;
    if (!e->section || !e->key) {
        free(e->section);
        free(e->key);
        return -1;
    }
    cfg->n++;
    return 0;
}

void ad_config_free(ad_config_t *cfg) {
    if (!cfg)
        return;
    for (size_t i = 0; i < cfg->n; i++) {
        free(cfg->entries[i].section);
        free(cfg->entries[i].key);
        free(cfg->entries[i].value);
    }
    free(cfg->entries);
    free(cfg);
}

const char *ad_config_get(const ad_config_t *cfg, const char *section, const char *key) {
    if (!cfg || !section || !key)
        return NULL;
    for (size_t i = 0; i < cfg->n; i++)
        if (strcmp(cfg->entries[i].section, section) == 0 && strcmp(cfg->entries[i].key, key) == 0)
            return cfg->entries[i].value;
    return NULL;
}

bool ad_config_get_bool(const ad_config_t *cfg, const char *section, const char *key, bool dflt) {
    const char *v = ad_config_get(cfg, section, key);
    if (!v)
        return dflt;
    return strcmp(v, "yes") == 0 || strcmp(v, "true") == 0 || strcmp(v, "1") == 0;
}

long ad_config_get_long(const ad_config_t *cfg, const char *section, const char *key, long dflt) {
    const char *v = ad_config_get(cfg, section, key);
    if (!v)
        return dflt;
    return strtol(v, NULL, 10);
}

void ad_config_view(const ad_config_t *cfg, ad_config_view_t *view) {
    memset(view, 0, sizeof(*view));
    view->host = ad_config_get(cfg, S_SERVER, "host");
    view->port = ad_config_get_long(cfg, S_SERVER, "port", 8080);
    view->tls_enabled = ad_config_get_bool(cfg, S_TLS, "enabled", false);
    view->proxy_protocol = ad_config_get_bool(cfg, S_SERVER, "proxy_protocol", false);
    view->workers = ad_config_get_long(cfg, S_SERVER, "workers", 0);
    view->job_workers = ad_config_get_long(cfg, S_SERVER, "job_workers", 0);
    view->job_queue_capacity = ad_config_get_long(cfg, S_SERVER, "job_queue_capacity", 0);
    view->drop_user = ad_config_get(cfg, S_SERVER, "user");
    view->drop_group = ad_config_get(cfg, S_SERVER, "group");
    view->tls_cert = ad_config_get(cfg, S_TLS, "certificate_file");
    view->tls_key = ad_config_get(cfg, S_TLS, "private_key_file");
    view->tls_http3 = ad_config_get_bool(cfg, S_TLS, "http3", false);
    view->storage_root = ad_config_get(cfg, S_STORAGE, "root");
    view->storage_uid = ad_config_get(cfg, S_STORAGE, "uid");
    view->storage_vdir_root = ad_config_get(cfg, S_STORAGE, "vdir_root");
    view->storage_principal_prefix = ad_config_get(cfg, S_STORAGE, "principal_prefix");
    view->journal_keep_entries = ad_config_get_long(cfg, S_STORAGE, "journal_keep_entries", 0);
    view->storage_per_user_files = ad_config_get_bool(cfg, S_STORAGE, "per_user_files", true);
    view->storage_files_root = ad_config_get(cfg, S_STORAGE, "files_root");
    view->rights_type = ad_config_get(cfg, S_RIGHTS, "type");
    view->rights_file = ad_config_get(cfg, S_RIGHTS, "file");
    view->ldap_uri = ad_config_get(cfg, S_AUTH_LDAP, "uri");
    view->ldap_bind_dn = ad_config_get(cfg, S_AUTH_LDAP, "bind_dn");
    view->ldap_bind_password = ad_config_get(cfg, S_AUTH_LDAP, "bind_password_file");
    view->ldap_base_dn = ad_config_get(cfg, S_AUTH_LDAP, "base_dn");
    view->ldap_user_filter = ad_config_get(cfg, S_AUTH_LDAP, "user_filter");
    view->ldap_use_start_tls = ad_config_get_bool(cfg, S_AUTH_LDAP, "use_start_tls", true);
    view->ldap_allow_plaintext = ad_config_get_bool(cfg, S_AUTH_LDAP, "allow_plaintext", false);
    view->app_password_enabled = ad_config_get_bool(cfg, S_AUTH_APP, "enabled", false);
    view->app_password_store_dir = ad_config_get(cfg, S_AUTH_APP, "store_dir");
    view->nextcloud_enabled = ad_config_get_bool(cfg, S_NEXTCLOUD, "enabled", false);
    view->nextcloud_user = ad_config_get(cfg, S_NEXTCLOUD, "user");
    view->nextcloud_productname = ad_config_get(cfg, S_NEXTCLOUD, "productname");
    view->nextcloud_public_links_dir = ad_config_get(cfg, S_NEXTCLOUD, "public_links_dir");
    view->nextcloud_login_flow_dir = ad_config_get(cfg, S_NEXTCLOUD, "login_flow_dir");
    view->nextcloud_previews = ad_config_get_bool(cfg, S_NEXTCLOUD, "previews", true);
    view->nextcloud_activity = ad_config_get_bool(cfg, S_NEXTCLOUD, "activity", true);
    view->nextcloud_preview_helper = ad_config_get(cfg, S_NEXTCLOUD, "preview_helper");
    view->nextcloud_preview_timeout_seconds =
        ad_config_get_long(cfg, S_NEXTCLOUD, "preview_timeout_seconds", 10);
    view->nextcloud_preview_max_input_bytes =
        ad_config_get_long(cfg, S_NEXTCLOUD, "preview_max_input_bytes", 64L << 20);
    view->nextcloud_preview_max_pixels =
        ad_config_get_long(cfg, S_NEXTCLOUD, "preview_max_pixels", 100000000L);
    view->nextcloud_preview_ffmpeg = ad_config_get(cfg, S_NEXTCLOUD, "preview_ffmpeg");
    view->nextcloud_preview_max_video_input_bytes =
        ad_config_get_long(cfg, S_NEXTCLOUD, "preview_max_video_input_bytes", 1L << 32);
    view->nextcloud_preview_cache_max_bytes =
        ad_config_get_long(cfg, S_NEXTCLOUD, "preview_cache_max_bytes", 1L << 30);
    view->search_enabled = ad_config_get_bool(cfg, S_SEARCH, "enabled", true);
    view->search_pdftotext = ad_config_get(cfg, S_SEARCH, "pdftotext");
    view->search_max_extract_bytes =
        ad_config_get_long(cfg, S_SEARCH, "max_extract_bytes", 16L << 20);
    view->search_max_text_bytes = ad_config_get_long(cfg, S_SEARCH, "max_text_bytes", 1L << 20);
    view->search_extract_timeout_seconds =
        ad_config_get_long(cfg, S_SEARCH, "extract_timeout_seconds", 10);
    view->dav_mount = ad_config_get(cfg, S_DAV, "mount");
    view->max_body_bytes = ad_config_get_long(cfg, S_LIMITS, "max_body_bytes", 16L << 20);
    view->auth_max_failures = ad_config_get_long(cfg, S_LIMITS, "auth_max_failures", 10);
    view->auth_refill_seconds = ad_config_get_long(cfg, S_LIMITS, "auth_refill_seconds", 6);
    view->shutdown_timeout = ad_config_get_long(cfg, S_LIMITS, "shutdown_timeout", 0);
    view->quota_bytes = ad_config_get_long(cfg, S_LIMITS, "quota_bytes", 0);
    view->log_level = ad_config_get(cfg, S_LOG, "level");
    view->log_file = ad_config_get(cfg, S_LOG, "file");
    view->log_metrics = ad_config_get_bool(cfg, S_LOG, "metrics", false);
}

/* Strict 0600 secret file load. Contents trimmed of one trailing
 * newline sequence. Returns malloc'd string or NULL with err set. */
static char *load_secret_file(const char *path, const char *cfgpath, long line, char *errbuf,
                              size_t errbufsz, ad_cfg_err_t *err_out) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        set_err(errbuf, errbufsz, cfgpath, line, "cannot open secret file '%s': %s", path,
                strerror(errno));
        *err_out = AD_CFG_ERR_SECRET;
        return NULL;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        set_err(errbuf, errbufsz, cfgpath, line, "secret file '%s' is not a regular file", path);
        close(fd);
        *err_out = AD_CFG_ERR_SECRET;
        return NULL;
    }
    if ((st.st_mode & 0777) != 0600 && (st.st_mode & 0777) != 0400) {
        set_err(errbuf, errbufsz, cfgpath, line,
                "secret file '%s' has mode %03o, must be 0600 or 0400", path,
                (unsigned)(st.st_mode & 0777));
        close(fd);
        *err_out = AD_CFG_ERR_SECRET;
        return NULL;
    }
    if (st.st_size <= 0 || st.st_size > 65536) {
        set_err(errbuf, errbufsz, cfgpath, line, "secret file '%s' has invalid size", path);
        close(fd);
        *err_out = AD_CFG_ERR_SECRET;
        return NULL;
    }
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) {
        close(fd);
        *err_out = AD_CFG_ERR_NOMEM;
        return NULL;
    }
    size_t off = 0;
    while (off < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + off, (size_t)st.st_size - off);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            set_err(errbuf, errbufsz, cfgpath, line, "cannot read secret file '%s'", path);
            *err_out = AD_CFG_ERR_IO;
            return NULL;
        }
        off += (size_t)r;
    }
    close(fd);
    buf[off] = '\0';
    while (off > 0 && (buf[off - 1] == '\n' || buf[off - 1] == '\r'))
        buf[--off] = '\0';
    return buf;
}

static char *trim_dup(const char *s, size_t len) {
    while (len > 0 && (s[0] == ' ' || s[0] == '\t')) {
        s++;
        len--;
    }
    while (len > 0 &&
           (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n'))
        len--;
    return ad_xstrndup(s, len);
}

ad_cfg_err_t ad_config_load(const char *path, ad_config_t **out, char *errbuf, size_t errbufsz) {
    if (errbuf && errbufsz > 0)
        errbuf[0] = '\0';
    if (!path || !out) {
        set_err(errbuf, errbufsz, path ? path : "?", 0, "invalid argument");
        return AD_CFG_ERR_PARSE;
    }
    *out = NULL;
    FILE *f = fopen(path, "r");
    if (!f) {
        set_err(errbuf, errbufsz, path, 0, "cannot open: %s", strerror(errno));
        return AD_CFG_ERR_IO;
    }
    ad_config_t *cfg = calloc(1, sizeof(*cfg));
    if (!cfg) {
        fclose(f);
        return AD_CFG_ERR_NOMEM;
    }
    char section[128];
    section[0] = '\0';
    bool have_section = false;
    char *line = NULL;
    size_t lcap = 0;
    ssize_t llen;
    long lineno = 0;
    ad_cfg_err_t err = AD_CFG_OK;
    while ((llen = getline(&line, &lcap, f)) >= 0) {
        lineno++;
        /* strip trailing newline for parsing */
        while (llen > 0 && (line[llen - 1] == '\n' || line[llen - 1] == '\r'))
            line[--llen] = '\0';
        char *p = line;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p == '\0' || *p == '#' || *p == ';')
            continue;
        if (*p == '[') {
            char *close = strchr(p, ']');
            if (!close) {
                set_err(errbuf, errbufsz, path, lineno, "unterminated section header");
                err = AD_CFG_ERR_PARSE;
                break;
            }
            /* only whitespace/comments may follow ] */
            char *rest = close + 1;
            while (*rest == ' ' || *rest == '\t')
                rest++;
            if (*rest != '\0' && *rest != '#' && *rest != ';') {
                set_err(errbuf, errbufsz, path, lineno, "trailing data after section header");
                err = AD_CFG_ERR_PARSE;
                break;
            }
            size_t sl = (size_t)(close - (p + 1));
            if (sl == 0 || sl >= sizeof(section)) {
                set_err(errbuf, errbufsz, path, lineno, "invalid section name");
                err = AD_CFG_ERR_PARSE;
                break;
            }
            memcpy(section, p + 1, sl);
            section[sl] = '\0';
            /* trim spaces inside brackets */
            char *s2 = section;
            while (*s2 == ' ' || *s2 == '\t')
                s2++;
            char *e2 = s2 + strlen(s2);
            while (e2 > s2 && (e2[-1] == ' ' || e2[-1] == '\t'))
                *--e2 = '\0';
            if (s2 != section)
                memmove(section, s2, strlen(s2) + 1);
            if (!schema_has_section(section)) {
                set_err(errbuf, errbufsz, path, lineno, "unknown section [%s]", section);
                err = AD_CFG_ERR_UNKNOWN;
                break;
            }
            have_section = true;
            continue;
        }
        /* key = value */
        char *eq = strchr(p, '=');
        if (!eq) {
            set_err(errbuf, errbufsz, path, lineno, "expected key = value");
            err = AD_CFG_ERR_PARSE;
            break;
        }
        if (!have_section) {
            set_err(errbuf, errbufsz, path, lineno, "key outside any section");
            err = AD_CFG_ERR_PARSE;
            break;
        }
        char *key = trim_dup(p, (size_t)(eq - p));
        char *val = trim_dup(eq + 1, strlen(eq + 1));
        if (!key || !val) {
            free(key);
            free(val);
            err = AD_CFG_ERR_NOMEM;
            break;
        }
        if (key[0] == '\0') {
            free(key);
            free(val);
            set_err(errbuf, errbufsz, path, lineno, "empty key");
            err = AD_CFG_ERR_PARSE;
            break;
        }
        const cfg_key_spec_t *spec = schema_find(section, key);
        if (!spec) {
            set_err(errbuf, errbufsz, path, lineno, "unknown key '%s' in [%s]", key, section);
            free(key);
            free(val);
            err = AD_CFG_ERR_UNKNOWN;
            break;
        }
        if (cfg_find(cfg, section, key)) {
            set_err(errbuf, errbufsz, path, lineno, "duplicate key '%s' in [%s]", key, section);
            free(key);
            free(val);
            err = AD_CFG_ERR_PARSE;
            break;
        }
        /* typed validation */
        char *stored = NULL;
        bool from_secret = false;
        if (spec->type == CT_BOOL) {
            if (!(strcmp(val, "yes") == 0 || strcmp(val, "no") == 0 || strcmp(val, "true") == 0 ||
                  strcmp(val, "false") == 0 || strcmp(val, "1") == 0 || strcmp(val, "0") == 0)) {
                set_err(errbuf, errbufsz, path, lineno, "key '%s' expects yes/no, got '%s'", key,
                        val);
                free(key);
                free(val);
                err = AD_CFG_ERR_VALUE;
                break;
            }
        } else if (spec->type == CT_LONG || spec->type == CT_PORT) {
            char *end = NULL;
            errno = 0;
            long v = strtol(val, &end, 10);
            if (errno != 0 || end == val || *end != '\0' || v < spec->minv || v > spec->maxv) {
                set_err(errbuf, errbufsz, path, lineno,
                        "key '%s' expects integer %ld-%ld, got '%s'", key, spec->minv, spec->maxv,
                        val);
                free(key);
                free(val);
                err = AD_CFG_ERR_VALUE;
                break;
            }
        } else if (spec->type == CT_SECRET_FILE) {
            if (val[0] == '\0') {
                set_err(errbuf, errbufsz, path, lineno, "key '%s' needs a file path", key);
                free(key);
                free(val);
                err = AD_CFG_ERR_VALUE;
                break;
            }
            stored = load_secret_file(val, path, lineno, errbuf, errbufsz, &err);
            if (!stored) {
                free(key);
                free(val);
                break;
            }
            from_secret = true;
        }
        if (!stored) {
            stored = val;
            val = NULL;
        } else {
            free(val);
        }
        if (cfg_add(cfg, section, key, stored, from_secret) != 0) {
            free(key);
            free(stored);
            err = AD_CFG_ERR_NOMEM;
            break;
        }
        free(key);
    }
    free(line);
    fclose(f);
    if (err != AD_CFG_OK) {
        ad_config_free(cfg);
        return err;
    }
    /* defaults + required check */
    for (const cfg_key_spec_t *sp = SCHEMA; sp->section; sp++) {
        if (cfg_find(cfg, sp->section, sp->key))
            continue;
        if (sp->required) {
            set_err(errbuf, errbufsz, path, 0, "missing required key '%s' in [%s]", sp->key,
                    sp->section);
            ad_config_free(cfg);
            return AD_CFG_ERR_VALUE;
        }
        if (sp->dflt) {
            char *dv = ad_xstrdup(sp->dflt);
            if (!dv || cfg_add(cfg, sp->section, sp->key, dv, false) != 0) {
                free(dv);
                ad_config_free(cfg);
                return AD_CFG_ERR_NOMEM;
            }
        }
    }
    /* cross-validation: tls enabled requires cert+key and friends. */
    {
        ad_config_view_t v;
        ad_config_view(cfg, &v);
        if (v.tls_enabled && (!v.tls_cert || !v.tls_key)) {
            set_err(errbuf, errbufsz, path, 0,
                    "[tls] enabled = yes requires certificate_file and private_key_file");
            ad_config_free(cfg);
            return AD_CFG_ERR_VALUE;
        }
        if (v.tls_http3 && !v.tls_enabled) {
            set_err(errbuf, errbufsz, path, 0,
                    "[tls] http3 = yes requires [tls] enabled = yes (HTTP/3 is QUIC over TLS)");
            ad_config_free(cfg);
            return AD_CFG_ERR_VALUE;
        }
        if (v.tls_enabled && v.tls_key) {
            struct stat kst;
            if (stat(v.tls_key, &kst) != 0 || !S_ISREG(kst.st_mode)) {
                set_err(errbuf, errbufsz, path, 0,
                        "[tls] private_key_file '%s' is not a regular file", v.tls_key);
                ad_config_free(cfg);
                return AD_CFG_ERR_SECRET;
            }
            if ((kst.st_mode & 0777) != 0600 && (kst.st_mode & 0777) != 0400) {
                set_err(errbuf, errbufsz, path, 0,
                        "[tls] private_key_file '%s' has mode %03o, must be 0600 or 0400",
                        v.tls_key, (unsigned)(kst.st_mode & 0777));
                ad_config_free(cfg);
                return AD_CFG_ERR_SECRET;
            }
        }
        const char *loglevel = v.log_level ? v.log_level : "info";
        if (!(strcmp(loglevel, "error") == 0 || strcmp(loglevel, "warn") == 0 ||
              strcmp(loglevel, "info") == 0 || strcmp(loglevel, "debug") == 0)) {
            set_err(errbuf, errbufsz, path, 0, "[log] level '%s' is not recognised", loglevel);
            ad_config_free(cfg);
            return AD_CFG_ERR_VALUE;
        }
        /* Per-user files are the default (shared root is the
         * opt-out: per_user_files = no). Identity-selected trees
         * need a principal to select by, so per-user mode
         * requires an auth backend and is meaningless on the
         * single-user vdir store; both are refused outright
         * rather than silently downgrading to shared root. An
         * explicit opt-out must not carry a files_root that
         * would be silently ignored. (The env BASIC stub counts
         * as an auth backend for main.c serve-time purposes;
         * config validation here is env-free so -t reports the
         * same verdict the file alone produces.) */
        if (v.storage_per_user_files) {
            if (v.storage_uid && v.storage_uid[0]) {
                set_err(
                    errbuf, errbufsz, path, 0,
                    "[storage] per_user_files is incompatible with uid (single-user vdir store; "
                    "set per_user_files = no for shared-root mode)");
                ad_config_free(cfg);
                return AD_CFG_ERR_VALUE;
            }
            bool have_auth =
                (v.ldap_uri && v.ldap_uri[0]) ||
                (v.app_password_enabled && v.app_password_store_dir && v.app_password_store_dir[0]);
            if (!have_auth) {
                set_err(errbuf, errbufsz, path, 0,
                        "[storage] per_user_files requires an auth backend "
                        "([auth_ldap] uri or [auth_app_password] enabled with store_dir; "
                        "set per_user_files = no for shared-root mode)");
                ad_config_free(cfg);
                return AD_CFG_ERR_VALUE;
            }
        } else if (v.storage_files_root && v.storage_files_root[0]) {
            set_err(errbuf, errbufsz, path, 0,
                    "[storage] files_root requires per_user_files = yes");
            ad_config_free(cfg);
            return AD_CFG_ERR_VALUE;
        }
        const char *rights = v.rights_type ? v.rights_type : "";
        if (!(strcmp(rights, "owner_only") == 0 || strcmp(rights, "owner_write") == 0 ||
              strcmp(rights, "authenticated") == 0 || strcmp(rights, "file") == 0)) {
            set_err(errbuf, errbufsz, path, 0, "[rights] type '%s' is not recognised", rights);
            ad_config_free(cfg);
            return AD_CFG_ERR_VALUE;
        }
        if (strcmp(rights, "file") == 0 && (!v.rights_file || !v.rights_file[0])) {
            set_err(errbuf, errbufsz, path, 0, "[rights] type = file requires a file key");
            ad_config_free(cfg);
            return AD_CFG_ERR_VALUE;
        }
        /* LDAP: uri requires base_dn; ldap:// without StartTLS is a
         * plaintext credential bind and refused unless the operator
         * explicitly opted in with allow_plaintext (loopback/container
         * directories); a bind DN requires its secret file (contents
         * loaded by the secret mechanism - NULL here means absent). */
        if (v.ldap_uri && v.ldap_uri[0]) {
            if (!v.ldap_base_dn || !v.ldap_base_dn[0]) {
                set_err(errbuf, errbufsz, path, 0, "[auth_ldap] uri requires base_dn");
                ad_config_free(cfg);
                return AD_CFG_ERR_VALUE;
            }
            bool is_ldaps = strncmp(v.ldap_uri, "ldaps://", 8) == 0;
            bool is_ldap = strncmp(v.ldap_uri, "ldap://", 7) == 0;
            if (!is_ldaps && !is_ldap) {
                set_err(errbuf, errbufsz, path, 0,
                        "[auth_ldap] uri '%s' must start with ldap:// or ldaps://", v.ldap_uri);
                ad_config_free(cfg);
                return AD_CFG_ERR_VALUE;
            }
            if (is_ldap && !v.ldap_use_start_tls && !v.ldap_allow_plaintext) {
                set_err(errbuf, errbufsz, path, 0,
                        "[auth_ldap] plaintext ldap:// without StartTLS is refused "
                        "(set allow_plaintext = yes only for a loopback/container directory)");
                ad_config_free(cfg);
                return AD_CFG_ERR_VALUE;
            }
            if (v.ldap_bind_dn && v.ldap_bind_dn[0] &&
                (!v.ldap_bind_password || !v.ldap_bind_password[0])) {
                set_err(errbuf, errbufsz, path, 0,
                        "[auth_ldap] bind_dn requires bind_password_file");
                ad_config_free(cfg);
                return AD_CFG_ERR_VALUE;
            }
            if (v.ldap_user_filter && !strstr(v.ldap_user_filter, "{user}")) {
                set_err(errbuf, errbufsz, path, 0, "[auth_ldap] user_filter must contain {user}");
                ad_config_free(cfg);
                return AD_CFG_ERR_VALUE;
            }
        }
    }
    *out = cfg;
    return AD_CFG_OK;
}
