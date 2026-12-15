#ifndef ALLDAV_VDIR_H
#define ALLDAV_VDIR_H

#include "alldav/util.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Radicale-compatible vdir store for CalDAV/CardDAV collections.
 *
 * On-disk layout (DESIGN Sec. 5.1):
 *   {root}/collection-root/{uid}/.Radicale.props
 *   {root}/collection-root/{uid}/{collection}/.Radicale.props
 *   {root}/collection-root/{uid}/{collection}/{member}
 *   {root}/collection-root/{uid}/{collection}/.Radicale.cache/history/{href}.jsonl
 *   {root}/.Radicale.lock
 *
 * Sync model: each collection has an incarnation id (minted when the
 * history journal is first created or found invalid) and a monotonic
 * sequence. Every member write/delete appends {seq,href,etag,deleted}
 * to the journal. A sync token is "urn:alldav:sync:{incarnation}:{seq}".
 * Tokens from a previous incarnation, or seq beyond the journal, are
 * rejected with AD_VDIR_ERR_BAD_TOKEN (HTTP 403 + DAV:valid-sync-token).
 */

typedef enum {
    AD_VDIR_OK = 0,
    AD_VDIR_ERR_INVALID, /* bad name/path/tag */
    AD_VDIR_ERR_NOTFOUND,
    AD_VDIR_ERR_EXISTS,
    AD_VDIR_ERR_BAD_TOKEN,
    AD_VDIR_ERR_IO,
    AD_VDIR_ERR_NOMEM
} ad_vdir_err_t;

typedef struct {
    char *root;  /* storage root (no trailing slash) */
    char *croot; /* {root}/collection-root */
    /* Journal retention: keep at most this many newest entries
     * per collection (0 = keep all). Pruning rewrites member
     * journal files and records a seq floor; tokens older than
     * the floor fail with AD_VDIR_ERR_BAD_TOKEN (clients fall
     * back to full sync). Set via ad_vdir_set_journal_keep. */
    uint64_t journal_keep;
} ad_vdir_t;

typedef struct {
    char *href; /* member file name (basename) */
    char *etag; /* quoted strong etag */
    uint64_t size;
    int64_t mtime_ns;
} ad_vdir_member_t;

typedef struct {
    ad_vdir_member_t *items;
    size_t count;
} ad_vdir_listing_t;

typedef struct {
    char *href;
    char *etag; /* NULL when deleted */
    bool deleted;
    uint64_t seq;
} ad_vdir_change_t;

typedef struct {
    ad_vdir_change_t *items;
    size_t count;
    uint64_t seq;        /* seq the token should now carry */
    char *token;         /* full new token string */
    bool truncated;      /* more changes remain; follow `token` (RFC 6578 3.6) */
    uint64_t resume_off; /* listing offset when truncated mid-initial-sync */
} ad_vdir_changes_t;

/* Extra keys this implementation writes into .Radicale.props (must be
 * ignored by Radicale; Radicale keys are preserved verbatim). */
#define AD_VDIR_PROP_INCARNATION "alldav-incarnation"
#define AD_VDIR_PROP_SEQ "alldav-seq"
#define AD_VDIR_PROP_JOURNAL_FLOOR "alldav-journal-floor"

/* Open/create the storage root layout. Returns 0 ok. */
int ad_vdir_open(const char *root, ad_vdir_t *v);
void ad_vdir_close(ad_vdir_t *v);
void ad_vdir_set_journal_keep(ad_vdir_t *v, uint64_t keep_entries);

/*
 * Create a principal dir + .Radicale.props if missing.
 * tag is written for collections; for principals caller passes tag="".
 * Extra JSON object entries (already-encoded "k":v pairs) are merged.
 */
int ad_vdir_create_collection(ad_vdir_t *v, const char *uid, const char *collection,
                              const char *tag, const char *extra_json_pairs);

/* Read collection tag (VCALENDAR/VADDRESSBOOK/VSUBSCRIBED or ""). Caller frees via
 * ad_vdir_free_str. */
int ad_vdir_collection_tag(ad_vdir_t *v, const char *uid, const char *collection, char **tag_out);

/* List members (files not starting with '.'). Sorted by href. */
int ad_vdir_list(ad_vdir_t *v, const char *uid, const char *collection, ad_vdir_listing_t *out);
void ad_vdir_listing_free(ad_vdir_listing_t *l);

/*
 * Read a member fully (files must be <= cap; larger -> AD_VDIR_ERR_INVALID).
 * etag_out/size_out/mtime_ns_out may be NULL.
 */
int ad_vdir_read(ad_vdir_t *v, const char *uid, const char *collection, const char *href,
                 ad_buf_t *out, char **etag_out, uint64_t *size_out);

int ad_vdir_write(ad_vdir_t *v, const char *uid, const char *collection, const char *href,
                  const char *data, size_t len, char **etag_out);

int ad_vdir_delete(ad_vdir_t *v, const char *uid, const char *collection, const char *href);

/*
 * Sync-token operations.
 * ad_vdir_current_token: mint/return the token for the current journal head.
 * ad_vdir_sync_since: if token is NULL/"" -> full change set (all members as
 *   additions). If token is a valid current-incarnation token -> changes
 *   after its seq. limit>0 caps returned changes and sets `truncated`;
 *   the returned token resumes exactly where this batch stopped (for an
 *   initial sync the token carries a listing offset until the final page,
 *   then the plain journal token). Bad token -> AD_VDIR_ERR_BAD_TOKEN.
 */
int ad_vdir_current_token(ad_vdir_t *v, const char *uid, const char *collection, char **token_out);
int ad_vdir_sync_since(ad_vdir_t *v, const char *uid, const char *collection, const char *token,
                       size_t limit, ad_vdir_changes_t *out);
void ad_vdir_changes_free(ad_vdir_changes_t *c);

void ad_vdir_free_str(char *s);

/* Compute the strong etag string ("\"<hex>\"") for content. Caller frees. */
char *ad_vdir_etag_for(const char *data, size_t len);

/* Flat .Radicale.props entries for one collection (uid dir when
 * collection==""). String values are decoded JSON strings; non-string
 * values keep their raw JSON text with is_string=false. */
typedef struct {
    char *key;
    char *value;
    bool is_string;
} ad_vdir_prop_entry_t;

int ad_vdir_collection_props(ad_vdir_t *v, const char *uid, const char *collection,
                             ad_vdir_prop_entry_t **out, size_t *nout);
void ad_vdir_prop_entries_free(ad_vdir_prop_entry_t *v, size_t n);

/* Set/delete one string key in a collection's .Radicale.props
 * (value NULL deletes). Used by the DAV layer for calendar/displayname
 * style properties so Radicale and alldav observe the same state. */
int ad_vdir_set_collection_prop(ad_vdir_t *v, const char *uid, const char *collection,
                                const char *key, const char *value);

/* Managed-name test: any basename starting with '.' is store-internal. */
bool ad_vdir_is_managed_name(const char *name);

#endif /* ALLDAV_VDIR_H */
