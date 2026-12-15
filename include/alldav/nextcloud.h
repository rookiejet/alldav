#ifndef ALLDAV_NEXTCLOUD_H
#define ALLDAV_NEXTCLOUD_H

/*
 * Nextcloud Tier-1 file-sync compatibility (DESIGN Sec. 10).
 *
 * This is an optional mount-time feature module. Requests below
 * /remote.php/dav/ are translated to the configured store and treated
 * with Nextcloud's file-sync conventions; all other requests fall
 * through to ordinary DAV dispatch.
 */

#include "alldav/dav.h"
#include <stdbool.h>

#define DAV_NS_NEXTCLOUD "http://nextcloud.org/ns"
#define DAV_NS_OWNCLOUD "http://owncloud.org/ns"

typedef struct {
    /* Public Nextcloud prefix. Requests must begin with this prefix.
     * Adapters use "/remote.php/dav". */
    const char *mount;
    /* Authenticated user expected by this test/adapter deployment.
     * When non-NULL, files/{user} and uploads/{user} must name it. */
    const char *user;
} dav_nextcloud_options_t;

/* Chunking-v2 chunk name validation (numeric 1..10000); also the
 * fuzz surface for chunk metadata. */
bool dav_nextcloud_chunk_name(const char *name, long *out);

/* Returns true when req falls under options->mount. */
bool dav_nextcloud_is_request(const dav_nextcloud_options_t *options, const dav_request_t *req);

/*
 * Dispatch a Nextcloud request. Returns DAV_OK when it handled the
 * request (resp is filled) or DAV_ERR_NOSUPP when the request is not
 * under the Nextcloud mount and the caller should use dav_dispatch().
 */
dav_err_t dav_nextcloud_dispatch(dav_store_t *store, const dav_request_t *req,
                                 const dav_nextcloud_options_t *options, dav_response_t *resp);

#endif /* ALLDAV_NEXTCLOUD_H */
