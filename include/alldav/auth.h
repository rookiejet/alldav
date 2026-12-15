#ifndef ALLDAV_AUTH_H
#define ALLDAV_AUTH_H

/*
 * Authentication backends (libdavauth, DESIGN Sec. 11).
 *
 * This slice implements the app-password backend: per-device
 * credentials verified against Argon2id PHC hashes in a 0600 store
 * file per user. LDAP composes in front of it in a later phase
 * behind the same verify entry point. Passwords themselves are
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
} ad_apppw_entry_t;

void ad_apppw_entries_free(ad_apppw_entry_t *entries, size_t n);

/* Store operations on <store_dir>/<user>.apppw. store_dir is created
 * (0700) on first add. The user segment is validated (no slashes,
 * no dot segments) before any path is built. */
ad_auth_err_t ad_apppw_add(const char *store_dir, const char *user, const char *label,
                           const char *password, char **id_out);
ad_auth_err_t ad_apppw_revoke(const char *store_dir, const char *user, const char *id);
ad_auth_err_t ad_apppw_list(const char *store_dir, const char *user, ad_apppw_entry_t **out,
                            size_t *nout);

/* Verify (user, password) against the store. On success returns
 * AD_AUTH_OK and stamps last-used. Unknown users still pay one
 * Argon2 verification against a dummy hash (enumeration blunting).
 * AD_AUTH_ERR_NOTFOUND covers unknown user, unknown password, and
 * revoked credentials indistinguishably. */
ad_auth_err_t ad_apppw_verify_user(const char *store_dir, const char *user, const char *password);

#endif /* ALLDAV_AUTH_H */
