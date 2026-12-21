#ifndef ALLDAV_AUTH_H
#define ALLDAV_AUTH_H

/*
 * Authentication backends (libdavauth, DESIGN Sec. 11).
 *
 * The app-password backend verifies per-device credentials
 * against Argon2id PHC hashes in a 0600 store file per user. The
 * LDAP backend does a service-bind search + user rebind and
 * returns the canonical uid attribute as principal. The adapter
 * composes LDAP first, then app passwords, then the test stub.
 * Passwords themselves are
 * never stored, logged, or compared in plaintext anywhere.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    AD_AUTH_OK = 0,
    AD_AUTH_ERR_INVALID,  /* bad user/label/id shape */
    AD_AUTH_ERR_NOTFOUND, /* user file or credential id absent */
    AD_AUTH_ERR_IO,
    AD_AUTH_ERR_NOMEM,
    AD_AUTH_ERR_EXISTS, /* credential id collision (retry) */
} ad_auth_err_t;

/* Generate a random app password: 32 bytes, base64url without
 * padding (43 chars). Output buffer must hold >= 44 bytes. */
ad_auth_err_t ad_app_password_generate(char *out, size_t outcap);

/* Hash a plaintext password with Argon2id (t=3, m=64MiB, p=4,
 * 16-byte salt, 32-byte tag). Encoded PHC string length is bounded
 * by outcap (128 is ample). */
ad_auth_err_t ad_app_password_hash(const char *password, char *out, size_t outcap);

/* Verify a plaintext password against an encoded Argon2id hash.
 * Returns true on match. Runs the full KDF either way. */
bool ad_app_password_verify(const char *encoded, const char *password);

typedef struct {
    char *id;       /* 16 hex chars, stable per credential */
    char *label;    /* device/product label, e.g. "nextcloud-desktop" */
    long created;   /* unix seconds */
    long last_used; /* unix seconds, 0 = never */
} ad_app_password_entry_t;

void ad_app_password_entries_free(ad_app_password_entry_t *entries, size_t n);

/* Store operations on <store_dir>/<user>.app_password. store_dir is created
 * (0700) on first add. The user segment is validated (no slashes,
 * no dot segments) before any path is built. */
ad_auth_err_t ad_app_password_add(const char *store_dir, const char *user, const char *label,
                                  const char *password, char **id_out);
ad_auth_err_t ad_app_password_revoke(const char *store_dir, const char *user, const char *id);
ad_auth_err_t ad_app_password_list(const char *store_dir, const char *user,
                                   ad_app_password_entry_t **out, size_t *nout);

/* Verify (user, password) against the store. On success returns
 * AD_AUTH_OK and stamps last-used. Unknown users still pay one
 * Argon2 verification against a dummy hash (enumeration blunting).
 * AD_AUTH_ERR_NOTFOUND covers unknown user, unknown password, and
 * revoked credentials indistinguishably. */
ad_auth_err_t ad_app_password_verify_user(const char *store_dir, const char *user,
                                          const char *password);

/* ---- LDAP backend (DESIGN Sec. 11.1) ---- */

typedef enum {
    AD_LDAP_OK = 0,
    AD_LDAP_DENIED,      /* unknown user or bad password (indistinguishable) */
    AD_LDAP_UNAVAILABLE, /* directory unreachable/erroring (adapter -> 503) */
    AD_LDAP_ERR_INVALID, /* bad configuration or argument shape */
    AD_LDAP_ERR_NOMEM
} ad_ldap_err_t;

typedef struct {
    const char *uri;             /* ldap:// or ldaps:// (required) */
    const char *bind_dn;         /* service-bind DN; NULL = anonymous search */
    const char *bind_password;   /* service-bind secret; NULL with bind_dn = refused */
    const char *base_dn;         /* search base (required) */
    const char *user_filter;     /* template with {user}; default "(uid={user})" */
    bool use_start_tls;          /* require StartTLS on ldap:// */
    bool allow_plaintext;        /* permit ldap:// without StartTLS.
                                    Off by default: plaintext binds put user
                                    passwords (and the service-bind secret)
                                    on the wire unencrypted - intended for
                                    loopback/container directories only. */
    const char *tls_cacert_file; /* optional pinned CA file (NULL = system) */
} ad_ldap_config_t;

typedef struct ad_ldap ad_ldap_t;

/* Open the backend: connects lazily on first verify (connect
 * failures surface as AD_LDAP_UNAVAILABLE there, not here), but
 * invalid configuration is refused here. */
ad_ldap_err_t ad_ldap_open(const ad_ldap_config_t *cfg, ad_ldap_t **out);
void ad_ldap_close(ad_ldap_t *ldap);

/* Verify (user, password) by directory search + user simple-bind.
 * On AD_LDAP_OK, principal_out holds the canonical uid attribute
 * (falling back to the entry DN). Unknown users pay a dummy bind
 * so the LDAP round-trips roughly match the bad-password path.
 * Positive results are cached <=60s keyed by HMAC under a
 * per-process random key. Empty passwords are denied without a
 * bind (LDAP would treat them as anonymous). */
ad_ldap_err_t ad_ldap_verify(ad_ldap_t *ldap, const char *user, const char *password,
                             char *principal_out, size_t principal_outsz);

#endif /* ALLDAV_AUTH_H */
