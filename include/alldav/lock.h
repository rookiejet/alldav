#ifndef ALLDAV_LOCK_H
#define ALLDAV_LOCK_H
/* RFC 4918 lock table (liblockdav).
 *
 * Locks are shared across processes (the standalone adapter forks per
 * connection) through a small state file in the store root, guarded by
 * flock().  The file is private state: one pct-encoded TSV record per
 * lock in <dir>/locks.db.  Parsed contents are cached in the table and
 * revalidated by stat() under the flock on every operation, so reads
 * stay cheap while mutations stay atomic across processes.
 *
 * Paths are store paths ("/a/b", no trailing slash except root "/").
 * Tokens are full "opaquelocktoken:<uuid>" strings.
 */
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

#include "alldav/dav.h"

typedef struct dav_lock_table dav_lock_table_t;

typedef struct {
    char *token;     /* "opaquelocktoken:<uuid>" */
    char *root_path; /* lock target (store path) */
    bool shared;     /* false = exclusive */
    bool depth_inf;  /* Depth: infinity (collections) */
    bool lock_null;  /* targets a lock-null resource */
    char *owner;     /* inner XML fragment of <D:owner>, or NULL */
    time_t expires;  /* epoch seconds; 0 = never */
} dav_lock_info_t;

/* Open (creating the directory if needed) the lock table rooted at
 * dir (typically "<store-root>/.alldav.d").  NULL on allocation
 * failure or if dir cannot be created. */
dav_lock_table_t *dav_lock_table_open(const char *dir);
void dav_lock_table_close(dav_lock_table_t *tbl);

/* Acquire a lock.  grant_secs < 0 means no expiry.  On conflict
 * returns DAV_ERR_LOCKED and leaves *out untouched.  On success *out
 * (when non-NULL) is filled; free with dav_lock_info_clear(). */
dav_err_t dav_lock_acquire(dav_lock_table_t *tbl, const char *path, bool shared, bool depth_inf,
                           const char *owner_xml, long grant_secs, bool lock_null,
                           dav_lock_info_t *out);

/* Release by token.  DAV_ERR_NOTFOUND when the token is unknown or
 * expired.  When info_out is non-NULL it receives the released lock's
 * data (lock-null flag matters to the caller). */
dav_err_t dav_lock_unlock(dav_lock_table_t *tbl, const char *token, dav_lock_info_t *info_out);

/* Extend expiry of token's lock to now+grant_secs (grant_secs < 0
 * means no expiry).  Unknown/expired -> DAV_ERR_NOTFOUND. */
dav_err_t dav_lock_refresh(dav_lock_table_t *tbl, const char *token, long grant_secs,
                           dav_lock_info_t *info_out);

/* Look up a live lock by token (any root). */
dav_err_t dav_lock_by_token(dav_lock_table_t *tbl, const char *token, dav_lock_info_t *out);

/* True when token names a live lock covering path (root == path, or a
 * Depth-infinity ancestor). */
bool dav_lock_token_covers(dav_lock_table_t *tbl, const char *path, const char *token);

/* Write gate: true when some live lock that blocks modification of
 * path carries none of tokens[0..n).  A lock blocks path when it
 * covers path; when include_descendants is set, locks rooted strictly
 * below path block too (collection DELETE/MOVE semantics). */
bool dav_lock_write_blocked(dav_lock_table_t *tbl, const char *path, const char *const *tokens,
                            size_t ntokens, bool include_descendants);

/* Locks rooted exactly at path (discovery).  Returns count; *out is a
 * malloc'd array when count > 0 (free via dav_lock_info_list_free). */
size_t dav_lock_discover(dav_lock_table_t *tbl, const char *path, dav_lock_info_t **out);

/* Snapshot of every live lock (listing batch path): one guard +
 * journal-tail replay, then an in-memory copy the caller matches
 * against many paths. Returns count; *out is a malloc'd array when
 * count > 0 (free via dav_lock_info_list_free). A Depth:1 listing
 * otherwise pays a flock + stat pair per child through discover. */
size_t dav_lock_snapshot(dav_lock_table_t *tbl, dav_lock_info_t **out);

void dav_lock_info_clear(dav_lock_info_t *info);
void dav_lock_info_list_free(dav_lock_info_t *list, size_t n);

#endif /* ALLDAV_LOCK_H */
