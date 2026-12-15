/*
 * libdavauth LDAP backend (DESIGN Sec. 11.1).
 *
 * Flow: service-bind (dedicated read-only DN, or anonymous when no
 * bind DN is configured) -> subtree search under base_dn with the
 * configured filter template -> user simple-bind with the supplied
 * password as the verification. The principal is the entry's uid
 * attribute (canonical), never the raw login input, so
 * login-by-email resolves to the uid. Positive results are cached
 * for up to 60s keyed by HMAC-SHA256(user || NUL || password)
 * under a per-process random key.
 *
 * One service connection, lazily (re)connected; the evloop is
 * single-threaded today (per-worker pools arrive with the worker
 * pool phase). Infrastructure failures map to AD_LDAP_UNAVAILABLE
 * (adapter answers 503); unknown user and bad password are the
 * same AD_LDAP_DENIED, with a dummy bind on the unknown-user path
 * to rough-match round-trip timing.
 *
 * Plaintext credential binds are off unless explicitly allowed:
 * ldap:// requires StartTLS by default (config validation and
 * this backend both refuse use_start_tls=no on ldap:// unless
 * allow_plaintext is set - for loopback/container directories
 * where the directory hop never leaves the host).
 */
/* FreeBSD: _POSIX_C_SOURCE hides __BSD_VISIBLE (explicit_bzero);
 * leave feature macros unset there (see src/lock/lock.c). */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif

#include "alldav/auth.h"

#include <lber.h>
#include <ldap.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#define AD_LDAP_POS_CACHE_TTL 60
#define AD_LDAP_POS_CACHE_SIZE 256
/* Kept short because verification runs synchronously on the
 * serving thread until the worker-pool phase. */
#define AD_LDAP_NET_TIMEOUT 3
#define AD_LDAP_OP_TIMEOUT 5

typedef struct {
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len;
    char user[128];
    char principal[256];
    time_t expires;
    bool used;
} pos_cache_entry_t;

struct ad_ldap {
    char *uri;
    char *bind_dn;
    char *bind_password;
    char *base_dn;
    char *user_filter;
    bool use_start_tls;
    bool allow_plaintext;
    char *tls_cacert_file;
    bool is_ldaps;
    LDAP *svc; /* service connection; NULL until first use */
    unsigned char cache_key[32];
    pos_cache_entry_t cache[AD_LDAP_POS_CACHE_SIZE];
};

/* RFC 4515 filter escaping: * ( ) \ NUL become \xx hex. */
static char *escape_filter_value(const char *in) {
    size_t cap = strlen(in) * 2 + 1;
    char *out = malloc(cap);
    if (!out)
        return NULL;
    static const char hex[] = "0123456789abcdef";
    size_t o = 0;
    for (const unsigned char *p = (const unsigned char *)in; *p; p++) {
        unsigned char c = *p;
        if (c == '*' || c == '(' || c == ')' || c == '\\' || c == '\0') {
            out[o++] = '\\';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 0xF];
        } else {
            out[o++] = (char)c;
        }
    }
    out[o] = '\0';
    return out;
}

/* Substitute every {user} placeholder with the escaped login
 * name (templates like (|(uid={user})(mail={user})) are the
 * canonical multi-hit form). Returns NULL on shape errors. */
static char *build_filter(const char *templ, const char *user) {
    char *esc = escape_filter_value(user);
    if (!esc)
        return NULL;
    size_t count = 0;
    for (const char *p = templ; (p = strstr(p, "{user}")) != NULL; p += 6)
        count++;
    if (count == 0) {
        free(esc);
        return NULL;
    }
    size_t elen = strlen(esc);
    size_t need = strlen(templ) - count * 6 + count * elen + 1;
    char *out = malloc(need);
    if (!out) {
        free(esc);
        return NULL;
    }
    char *o = out;
    const char *p = templ;
    const char *hit;
    while ((hit = strstr(p, "{user}")) != NULL) {
        size_t pre = (size_t)(hit - p);
        memcpy(o, p, pre);
        o += pre;
        memcpy(o, esc, elen);
        o += elen;
        p = hit + 6;
    }
    strcpy(o, p);
    free(esc);
    return out;
}

static int ldap_apply_options(ad_ldap_t *l, LDAP *ld) {
    struct timeval net_tv = {AD_LDAP_NET_TIMEOUT, 0};
    struct timeval op_tv = {AD_LDAP_OP_TIMEOUT, 0};
    int off = 0; /* LDAP_OPT_OFF is ((void*)0) in the headers */
    ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &(int){LDAP_VERSION3});
    ldap_set_option(ld, LDAP_OPT_REFERRALS, &off);
    ldap_set_option(ld, LDAP_OPT_NETWORK_TIMEOUT, &net_tv);
    ldap_set_option(ld, LDAP_OPT_TIMEOUT, &op_tv);
    /* The CA pin is applied globally in ad_ldap_open: the
     * per-connection LDAP_OPT_X_TLS_CACERTFILE form is silently
     * ineffective with this libldap (TLS then fails verification),
     * while the global handle option works. One backend per
     * process makes the global setting safe. */
    if (!l->is_ldaps && l->use_start_tls) {
        int rc = ldap_start_tls_s(ld, NULL, NULL);
        if (rc != LDAP_SUCCESS)
            return rc;
    }
    return LDAP_SUCCESS;
}

/* Connect (if needed) and service-bind. Returns LDAP_SUCCESS or an
 * LDAP error code; on failure l->svc is left NULL. */
static int ldap_ensure_conn(ad_ldap_t *l) {
    if (l->svc)
        return LDAP_SUCCESS;
    LDAP *ld = NULL;
    int rc = ldap_initialize(&ld, l->uri);
    if (rc != LDAP_SUCCESS)
        return rc;
    rc = ldap_apply_options(l, ld);
    if (rc == LDAP_SUCCESS && l->bind_dn) {
        struct berval cred = {strlen(l->bind_password), l->bind_password};
        rc = ldap_sasl_bind_s(ld, l->bind_dn, LDAP_SASL_SIMPLE, &cred, NULL, NULL, NULL);
    }
    if (rc != LDAP_SUCCESS) {
        ldap_unbind_ext_s(ld, NULL, NULL);
        return rc;
    }
    l->svc = ld;
    return LDAP_SUCCESS;
}

static void ldap_drop_conn(ad_ldap_t *l) {
    if (l->svc) {
        ldap_unbind_ext_s(l->svc, NULL, NULL);
        l->svc = NULL;
    }
}

static void pos_cache_mac(ad_ldap_t *l, const char *user, const char *password,
                          unsigned char *mac_out, unsigned int *mac_len) {
    /* HMAC over user || NUL || password under the per-process key. */
    size_t ulen = strlen(user);
    size_t plen = strlen(password);
    size_t mlen = ulen + 1 + plen;
    char *msg = malloc(mlen ? mlen : 1);
    if (!msg) {
        *mac_len = 0;
        return;
    }
    memcpy(msg, user, ulen);
    msg[ulen] = '\0';
    memcpy(msg + ulen + 1, password, plen);
    HMAC(EVP_sha256(), l->cache_key, (int)sizeof(l->cache_key), (unsigned char *)msg,
         (unsigned int)mlen, mac_out, mac_len);
    explicit_bzero(msg, mlen);
    free(msg);
}

static bool pos_cache_lookup(ad_ldap_t *l, const unsigned char *mac, unsigned int mac_len,
                             const char *user, char *principal_out, size_t principal_outsz) {
    time_t now = time(NULL);
    for (size_t i = 0; i < AD_LDAP_POS_CACHE_SIZE; i++) {
        pos_cache_entry_t *e = &l->cache[i];
        if (!e->used || e->expires <= now)
            continue;
        if (e->mac_len == mac_len && memcmp(e->mac, mac, mac_len) == 0 &&
            strcmp(e->user, user) == 0) {
            snprintf(principal_out, principal_outsz, "%s", e->principal);
            return true;
        }
    }
    return false;
}

static void pos_cache_store(ad_ldap_t *l, const unsigned char *mac, unsigned int mac_len,
                            const char *user, const char *principal) {
    time_t now = time(NULL);
    size_t victim = 0;
    time_t oldest = 0;
    bool have_empty = false;
    for (size_t i = 0; i < AD_LDAP_POS_CACHE_SIZE; i++) {
        pos_cache_entry_t *e = &l->cache[i];
        if (!e->used) {
            victim = i;
            have_empty = true;
            break;
        }
        if (e->expires <= now) {
            victim = i;
            have_empty = true;
            break;
        }
        if (oldest == 0 || e->expires < oldest) {
            oldest = e->expires;
            victim = i;
        }
    }
    (void)have_empty;
    pos_cache_entry_t *e = &l->cache[victim];
    memset(e, 0, sizeof(*e));
    memcpy(e->mac, mac, mac_len);
    e->mac_len = mac_len;
    snprintf(e->user, sizeof(e->user), "%s", user);
    snprintf(e->principal, sizeof(e->principal), "%s", principal);
    e->expires = now + AD_LDAP_POS_CACHE_TTL;
    e->used = true;
}

/* One full verify attempt. `reconnect` allows a single retry after
 * dropping a stale service connection. */
static ad_ldap_err_t ldap_verify_once(ad_ldap_t *l, const char *user, const char *password,
                                      char *principal_out, size_t principal_outsz) {
    int rc = ldap_ensure_conn(l);
    if (rc != LDAP_SUCCESS)
        return AD_LDAP_UNAVAILABLE;

    char *filter = build_filter(l->user_filter, user);
    if (!filter)
        return AD_LDAP_ERR_NOMEM;
    char *attrs[] = {(char *)"uid", NULL};
    LDAPMessage *res = NULL;
    rc = ldap_search_ext_s(l->svc, l->base_dn, LDAP_SCOPE_SUBTREE, filter, attrs, 0, NULL, NULL,
                           NULL, 2, &res);
    free(filter);
    if (rc != LDAP_SUCCESS) {
        if (res)
            ldap_msgfree(res);
        return AD_LDAP_UNAVAILABLE;
    }
    int nentries = ldap_count_entries(l->svc, res);
    if (nentries != 1) {
        /* 0: unknown user. >1: ambiguous filter, refuse. Either way
         * the caller sees DENIED; the unknown-user case pays a
         * dummy bind below to roughly match bad-password timing. */
        bool unknown_user = (nentries == 0);
        ldap_msgfree(res);
        if (unknown_user && password[0]) {
            char *esc = escape_filter_value(user);
            if (esc) {
                size_t need = strlen(esc) + strlen(l->base_dn) + 16;
                char *dn = malloc(need);
                if (dn) {
                    snprintf(dn, need, "uid=%s,%s", esc, l->base_dn);
                    LDAP *tryld = NULL;
                    if (ldap_initialize(&tryld, l->uri) == LDAP_SUCCESS &&
                        ldap_apply_options(l, tryld) == LDAP_SUCCESS) {
                        struct berval cred = {strlen(password), (char *)password};
                        (void)ldap_sasl_bind_s(tryld, dn, LDAP_SASL_SIMPLE, &cred, NULL, NULL,
                                               NULL);
                    }
                    if (tryld)
                        ldap_unbind_ext_s(tryld, NULL, NULL);
                    free(dn);
                }
                free(esc);
            }
        }
        return AD_LDAP_DENIED;
    }
    LDAPMessage *entry = ldap_first_entry(l->svc, res);
    char *dn = ldap_get_dn(l->svc, entry);
    char principal[256];
    principal[0] = '\0';
    struct berval **vals = ldap_get_values_len(l->svc, entry, "uid");
    if (vals && vals[0] && vals[0]->bv_len > 0) {
        size_t cl =
            vals[0]->bv_len < sizeof(principal) - 1 ? vals[0]->bv_len : sizeof(principal) - 1;
        memcpy(principal, vals[0]->bv_val, cl);
        principal[cl] = '\0';
    }
    if (vals)
        ldap_value_free_len(vals);
    if (!principal[0] && dn)
        snprintf(principal, sizeof(principal), "%s", dn);
    ldap_msgfree(res);
    if (!dn || !principal[0]) {
        if (dn)
            ldap_memfree(dn);
        return AD_LDAP_UNAVAILABLE;
    }
    /* User simple-bind on a throwaway connection. */
    LDAP *uld = NULL;
    ad_ldap_err_t out;
    if (ldap_initialize(&uld, l->uri) != LDAP_SUCCESS ||
        ldap_apply_options(l, uld) != LDAP_SUCCESS) {
        out = AD_LDAP_UNAVAILABLE;
    } else {
        struct berval cred = {strlen(password), (char *)password};
        int brc = ldap_sasl_bind_s(uld, dn, LDAP_SASL_SIMPLE, &cred, NULL, NULL, NULL);
        if (brc == LDAP_SUCCESS) {
            snprintf(principal_out, principal_outsz, "%s", principal);
            out = AD_LDAP_OK;
        } else if (brc == LDAP_INVALID_CREDENTIALS || brc == LDAP_NO_SUCH_OBJECT ||
                   brc == LDAP_INVALID_DN_SYNTAX) {
            out = AD_LDAP_DENIED;
        } else {
            out = AD_LDAP_UNAVAILABLE;
        }
    }
    if (uld)
        ldap_unbind_ext_s(uld, NULL, NULL);
    ldap_memfree(dn);
    return out;
}

ad_ldap_err_t ad_ldap_open(const ad_ldap_config_t *cfg, ad_ldap_t **out) {
    if (!out)
        return AD_LDAP_ERR_INVALID;
    *out = NULL;
    if (!cfg || !cfg->uri || !cfg->uri[0] || !cfg->base_dn || !cfg->base_dn[0])
        return AD_LDAP_ERR_INVALID;
    bool is_ldaps = strncmp(cfg->uri, "ldaps://", 8) == 0;
    bool is_ldap = strncmp(cfg->uri, "ldap://", 7) == 0;
    if (!is_ldaps && !is_ldap)
        return AD_LDAP_ERR_INVALID;
    if (is_ldap && !cfg->use_start_tls && !cfg->allow_plaintext)
        return AD_LDAP_ERR_INVALID; /* plaintext credential binds refused by default */
    if (cfg->bind_dn && (!cfg->bind_password || !cfg->bind_password[0]))
        return AD_LDAP_ERR_INVALID;
    const char *filter = cfg->user_filter ? cfg->user_filter : "(uid={user})";
    if (!strstr(filter, "{user}"))
        return AD_LDAP_ERR_INVALID;

    ad_ldap_t *l = calloc(1, sizeof(*l));
    if (!l)
        return AD_LDAP_ERR_NOMEM;
    l->uri = strdup(cfg->uri);
    l->bind_dn = cfg->bind_dn ? strdup(cfg->bind_dn) : NULL;
    l->bind_password = cfg->bind_password ? strdup(cfg->bind_password) : NULL;
    l->base_dn = strdup(cfg->base_dn);
    l->user_filter = strdup(filter);
    l->tls_cacert_file = cfg->tls_cacert_file ? strdup(cfg->tls_cacert_file) : NULL;
    l->use_start_tls = cfg->use_start_tls;
    l->allow_plaintext = cfg->allow_plaintext;
    l->is_ldaps = is_ldaps;
    if (!l->uri || !l->base_dn || !l->user_filter || (cfg->bind_dn && !l->bind_dn) ||
        (cfg->bind_password && !l->bind_password) ||
        (cfg->tls_cacert_file && !l->tls_cacert_file)) {
        ad_ldap_close(l);
        return AD_LDAP_ERR_NOMEM;
    }
    if (l->tls_cacert_file)
        ldap_set_option(NULL, LDAP_OPT_X_TLS_CACERTFILE, (void *)l->tls_cacert_file);
    if (RAND_bytes(l->cache_key, (int)sizeof(l->cache_key)) != 1) {
        ad_ldap_close(l);
        return AD_LDAP_ERR_INVALID;
    }
    *out = l;
    return AD_LDAP_OK;
}

void ad_ldap_close(ad_ldap_t *l) {
    if (!l)
        return;
    ldap_drop_conn(l);
    free(l->uri);
    free(l->bind_dn);
    if (l->bind_password) {
        explicit_bzero(l->bind_password, strlen(l->bind_password));
        free(l->bind_password);
    }
    free(l->base_dn);
    free(l->user_filter);
    free(l->tls_cacert_file);
    free(l);
}

ad_ldap_err_t ad_ldap_verify(ad_ldap_t *l, const char *user, const char *password,
                             char *principal_out, size_t principal_outsz) {
    if (!l || !user || !user[0] || !password || !principal_out || principal_outsz == 0)
        return AD_LDAP_ERR_INVALID;
    principal_out[0] = '\0';
    /* Empty password: LDAP simple-bind with "" is an anonymous
     * bind, never a credential check. Deny without binding. */
    if (!password[0])
        return AD_LDAP_DENIED;

    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;
    pos_cache_mac(l, user, password, mac, &mac_len);
    if (mac_len > 0 && pos_cache_lookup(l, mac, mac_len, user, principal_out, principal_outsz)) {
        return AD_LDAP_OK;
    }

    ad_ldap_err_t rc = ldap_verify_once(l, user, password, principal_out, principal_outsz);
    if (rc == AD_LDAP_UNAVAILABLE) {
        /* Drop the (possibly stale) service connection and retry
         * once; a directory that is simply down stays down. */
        ldap_drop_conn(l);
        rc = ldap_verify_once(l, user, password, principal_out, principal_outsz);
    }
    if (rc == AD_LDAP_OK && mac_len > 0 && principal_out[0])
        pos_cache_store(l, mac, mac_len, user, principal_out);
    return rc;
}
