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

/* Default chunk-upload session lifetime: a session with no chunk
 * activity for this long is swept (DESIGN Sec. 10). */
#define DAV_NC_UPLOAD_EXPIRY_SECONDS (24LL * 3600)

typedef struct {
    /* Public Nextcloud prefix. Requests must begin with this prefix.
     * Adapters use "/remote.php/dav". */
    const char *mount;
    /* Authenticated user expected by this test/adapter deployment.
     * When non-NULL, files/{user} and uploads/{user} must name it. */
    const char *user;
    /* Chunk-upload session lifetime in seconds (sliding: anchored
     * on the session mtime, touched by every chunk PUT). 0 selects
     * DAV_NC_UPLOAD_EXPIRY_SECONDS; a negative value disables the
     * expiry sweep. */
    int64_t upload_expiry_seconds;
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

/* Remove chunk-upload sessions idle longer than options'
 * upload_expiry_seconds (0 = default, negative = disabled), judging
 * idleness by the newest chunk mtime in the session. Returns the
 * number of sessions removed, or -1 when the upload store cannot
 * be opened. Adapters call this opportunistically (per request to
 * the uploads area, throttled); the sweep itself is idempotent. */
int dav_nextcloud_sweep_uploads(dav_store_t *store, const dav_nextcloud_options_t *options);

#endif /* ALLDAV_NEXTCLOUD_H */
