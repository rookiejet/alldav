/* FreeBSD: _POSIX_C_SOURCE hides __BSD_VISIBLE (explicit_bzero);
 * leave feature macros unset there (see src/lock/lock.c). */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
/*
 * libdavh2o - h2o adapter over libdavcore (DESIGN Sec. 4).
 *
 * Event-loop thread owns all h2o types. on_req classifies the
 * request (metrics shortcut, cheap auth gating), deep-copies it
 * into an owned dav_request_t, and enqueues it on the bounded
 * handoff queue; a job worker runs auth verification, rights and
 * dispatch, then posts the finished dav_response_t back to the
 * owning loop thread's multithread queue, where the response is
 * installed and streamed (in-memory bodies via a generator, file
 * bodies via pread on the plan fd). The loop thread never blocks
 * on credential verification or dispatch (DESIGN Sec. 4).
 *
 * Request bodies use the buffered path (req->entity). Callers own the
 * store and its lifetime; davh2o_serve() blocks in the evloop until it
 * exits. One server per process (file-static context below), which
 * matches every current deployment of this code.
 */
#include "alldav/davh2o.h"
#include "alldav/auth.h"
#include "alldav/config.h"
#include "alldav/dav.h"
#include "auth_backoff.h"
#ifdef ALLDAV_HAVE_LIBCRYPTO
#include "alldav/nextcloud.h"
#endif
#include "h2o.h"
#include "h2o/http3_common.h"
#include "h2o/http3_server.h"
#include "h2o/multithread.h"
#include "h2o/socket/evloop.h"
#include "picotls.h"
#include "picotls/openssl.h"
#include "quicly.h"
#include "quicly/cid.h"
#include "quicly/defaults.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* One parsed rights-file grant: `user:collection:perms`. The
 * collection is a store-path prefix; perms chars: r/R = read,
 * w/W = write. User "*" matches any authenticated principal. */
typedef struct {
    char *user;
    char *collection;
    bool can_read;
    bool can_write;
} dav_rights_grant_t;

/* Per-loop-thread state (DESIGN Sec. 4 threading): one h2o
 * context + evloop + SO_REUSEPORT listener per worker thread.
 * Handlers run on the owning loop thread; tls_worker identifies
 * the current thread's loop worker -- job workers point it at
 * their job-worker struct instead (same leading fields). */
typedef struct dav_job_s dav_job_t;
typedef struct dav_job_worker_s dav_job_worker_t;

typedef struct {
    h2o_context_t ctx;
    h2o_accept_ctx_t accept;
    h2o_loop_t *loop;
    int listen_fd;
    pthread_t tid;
    bool started;
    ad_ldap_t *ldap; /* per-thread backend; NULL = LDAP off/unbuilt */
    /* completion channel: one receiver per loop worker on the
     * h2o context queue, posted to by the job worker that
     * finished a job aimed at this loop. queue_failed means the
     * handoff is unavailable for this loop and requests run
     * inline on the loop thread instead. */
    h2o_multithread_receiver_t receiver;
    bool queue_failed;
    /* shutdown plumbing (loop-thread owned) */
    h2o_socket_t *lsock; /* listener socket (stopped on SIGTERM) */
    h2o_socket_t *tsock; /* SIGTERM pipe socket */
    int term_rfd;        /* per-worker SIGTERM pipe read end */
    h2o_timer_t drain_timer;
    bool drain_armed;
    time_t drain_deadline;
    /* HTTP/3 (quicly): UDP socket + h2o http3 server context.
     * http3_enabled mirrors the global flag; udp_fd < 0 when
     * HTTP/3 is off. next_cid is per-loop (thread_id = worker
     * index, node_id shared via h2o_context.http3.next_cid). */
    int udp_fd;
    bool http3_enabled;
    h2o_http3_server_ctx_t http3_ctx;
    quicly_cid_plaintext_t next_cid;
    /* Per-loop, per-keyset-slot address-token AEADs: ptls AEAD
     * contexts carry mutable per-call IV state (ptls_aead_set_iv),
     * so pairs are never shared across loop threads. Each loop
     * derives its own from the slot key; stale slots re-derive
     * lazily after a rotation (see worker_token_aead). */
    ptls_aead_context_t *addr_token_enc[2];
    ptls_aead_context_t *addr_token_dec[2];
    uint64_t addr_token_gen[2]; /* generation each pair was derived at; 0 = none */
    /* Per-worker copy of H2O_HTTP3_CONN_CALLBACKS with the
     * destroy_connection override for QUIC connection accounting. */
    h2o_http3_conn_callbacks_t http3_conn_callbacks;
    bool http3_conn_callbacks_set;
    /* Cross-thread QUIC forwarding (migration): this loop reads
     * fwd_rfd (packets other loops forwarded to it); sibling
     * loops write to their own write ends targeting this loop -
     * the write ends live in g_h2o->quic_fwd_wfds[] by index. */
    int fwd_rfd;
    h2o_socket_t *fwd_sock;
} davh2o_worker_t;

/* One unit of handed-off work. Owned by the job worker that
 * executes it; loop-thread fields are written before enqueue
 * and read-only afterwards, result fields are written by the
 * executing worker and read on the loop thread after the
 * completion message (whose queue mutex supplies the
 * happens-before edge). The executing worker never touches
 * h2o_req_t: if the client went away mid-dispatch the loop
 * thread sees it in the completion callback (cancelled latch
 * set by the pool-destroy hook) and discards the result. */
struct dav_job_s {
    h2o_multithread_message_t msg; /* completion message (queue-owned) */
    dav_request_t req;             /* deep copy owned by the job */
    /* unstripped public path (norm) for requests routed before
     * href generation needs it; NULL when Nextcloud is disabled.
     * Used by job_execute only to recognize the anonymous
     * discovery endpoints at the public root. */
    char *public_path;
    /* classification + log record (loop thread) */
    char peer[64];
    char logpath[DAV_MAX_PATH];
    char method[32];
    h2o_req_t *h2o_req;     /* completion target (loop only) */
    davh2o_worker_t *loopw; /* owning loop worker */
    /* cancellation latch: set on the loop thread (pool-destroy
     * hook) when the request dies before completion; read on the
     * loop thread only, so plain access is race-free. */
    bool cancelled;
    /* pointer to the dav_job_cancel_t chunk linked to the
     * request pool (loop thread writes NULL into its job field
     * when the job is delivered, before freeing the job). */
    dav_job_t **cancel_latch_job; /* &(latch->job) */
    /* refcount: loop thread (1) + pool latch (1) from enqueue,
     * executing job worker (1) from dequeue to post. The last
     * release frees. See job_unref sites. */
    _Atomic int refcnt;
    h2o_timer_t delay_timer; /* auth-backoff hold (loop thread) */
    bool timer_armed;
    uint32_t auth_delay_ms; /* set by executor on auth failure */
    /* body ownership (exactly one populated):
     * - buffered: body_copy (malloc copy of req->entity)  */
    char *body_copy;
    /* - streamed: spool_fd + spool_path (temp file, unlinked
     *   at job free; req.body_fd mirrors spool_fd while queued) */
    int spool_fd;
    char spool_path[512];
    /* execution outcome (executing worker) */
    dav_response_t resp;
    char principal[256];
    bool auth_ok;
    long long core_clen;
    /* inline rejections (429/413) complete without a worker:
     * executed stays false but status/auth are already set. */
    bool executed;
};

/* Pool-destroy cancellation latch for one handed-off request.
 * Allocated as an h2o shared chunk linked to req->pool, so its
 * dispose callback runs on the loop thread exactly when the
 * request's pool is cleared (client gone, response finished) -
 * at that point no completion may touch the request again.
 * The chunk points at the job; the job worker holds the
 * reference-counted job, so the pointer stays valid. */
typedef struct {
    dav_job_t *job;
} dav_job_cancel_t;

/* Bounded hand-off queue: loop threads push, job workers pop.
 * `pending` counts jobs queued + executing so backpressure is
 * visible as soon as workers saturate. */
typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t not_empty;
    dav_job_t **buf; /* ring buffer, capacity = queue_capacity */
    size_t cap;
    size_t head; /* pop position */
    size_t tail; /* push position */
    size_t count;
    _Atomic uint64_t pending; /* count + executing */
    bool shutdown;
} dav_job_queue_t;

/* Job worker: owns one LDAP handle (per-thread pool), executes
 * jobs sequentially. `tls_worker` on a job-worker thread points
 * at a davh2o_worker-shaped view: the first fields (ldap) are
 * read through tls_worker by auth_try. To keep that type-stable,
 * the job worker embeds a davh2o_worker_t header whose ldap
 * field auth_try uses; loop-only fields stay unused. */
struct dav_job_worker_s {
    davh2o_worker_t hdr; /* hdr.ldap = this thread's backend */
    pthread_t tid;
    dav_job_queue_t *queue;
    size_t index;
};

static _Thread_local davh2o_worker_t *tls_worker;

typedef struct {
    dav_store_t *store;
    const char *mount; /* normalized mount prefix (ctx-owned via mount_owned) */
    char *mount_owned; /* normalized mount copy; mount points here when set */
    bool nextcloud_enabled;
    dav_nextcloud_options_t nc_options;
    char *basic_user; /* copied; NULL/empty = stub disabled */
    char *basic_pass;
    char *app_password_dir; /* copied; NULL = app passwords off */
    char *host;             /* copied bind host */
    char *tls_cert_file;    /* copied; both NULL = plain HTTP */
    char *tls_key_file;
    bool proxy_protocol;
    long port;
    /* observability (DESIGN Sec. 12) */
    davlog_level_t log_level;
    char *log_file; /* copied; NULL = stderr */
    FILE *log_fp;
    bool log_fp_owned;
    _Atomic bool metrics_enabled;
    _Atomic long max_body_bytes;
    char *spool_dir; /* PUT spool dir under the store root (copied);
                        NULL = TMPDIR/P_tmpdir fallback */
    /* worker pool (Sec. 4) */
    davh2o_worker_t *workers;
    int nworkers;
    /* copy-to-worker handoff (Sec. 4): bounded job queue fed by
     * loop threads, drained by job workers. job_workers == 0 in
     * options means "same as nworkers". */
    dav_job_queue_t jobq;
    dav_job_worker_t *job_workers;
    int njob_workers; /* 0 = handoff disabled (inline execution) */
    long job_queue_capacity;
    _Atomic uint64_t n_jobs_done, n_jobs_rejected;
    const ad_ldap_config_t *ldap_cfg; /* borrowed; per-thread opens */
    pthread_mutex_t log_mu;           /* log_fp + log_level swaps */
    pthread_mutex_t rl_mu;            /* rl_buckets + rl params */
    pthread_mutex_t rights_mu;        /* grants + mode swaps */
    pthread_mutex_t auth_cache_mu;    /* auth_cache entries */
    unsigned char auth_cache_key[32]; /* per-process HMAC key; zeroed = off */
    struct auth_cache_entry {
        unsigned char mac[32]; /* HMAC-SHA256(user || NUL || password) */
        unsigned int mac_len;
        char user[256];
        char principal[256];
        time_t expires;
        bool used;
    } auth_cache[256];
    /* auth rate limiting (Sec. 11.1): token buckets keyed by
     * (effective peer, attempted username) */
    long rl_max_failures;
    long rl_refill_seconds;
    struct {
        char peer[64];
        char user[128];
        double tokens;
        time_t last_refill;
        time_t last_seen;
        unsigned streak; /* consecutive failures (backoff exponent) */
        bool used;
    } rl_buckets[1024];
    size_t rl_nbuckets;
    char *drop_user;  /* copied; NULL = no privilege drop */
    char *drop_group; /* copied; NULL = target user's primary group */
    /* rights (Sec. 11.2) */
    davrights_mode_t rights_mode;
    char *rights_file;        /* copied */
    char *storage_uid;        /* copied; NULL = fs mode */
    dav_fs_multi_t *fs_multi; /* borrowed (caller-owned); per-user files
                                 registry, NULL = shared-root mode */
    dav_rights_grant_t *grants;
    size_t ngrants;
    void (*on_sighup)(void *ud);
    void *sighup_ud;
    int hup_rfd;
    int hup_wfd;
    /* graceful shutdown (SIGTERM/SIGINT): term pipe byte read by
     * every loop thread; shutdown flag + deadline in seconds from
     * serve start (0 = no deadline). */
    /* per-loop-thread SIGTERM pipes: the handler writes one byte
     * to every write end so each loop's epoll wakes (a single
     * shared pipe would be drained by exactly one reader). */
    int *term_wfds;
    int nterm_wfds;
    _Atomic bool shutting_down;
    _Atomic long shutting_down_since; /* time(NULL) of first term signal; 0 = none */
    _Atomic bool serve_done;          /* set once davh2o_serve is past its joins */
    long shutdown_timeout;            /* drain budget once SIGTERM lands; <=0 = 10s */
    time_t started_at;
    _Atomic uint64_t n_req, n_2xx, n_3xx, n_4xx, n_5xx, n_other, n_bytes;
    _Atomic uint64_t n_auth_ok, n_auth_fail, n_auth_none, n_rate_limited;
    /* auth-cache observability: hits skip backend verification;
     * misses that reach a backend are timed (us) so a slow
     * directory or KDF shows up in /metrics instead of surfacing
     * only as client-visible latency */
    _Atomic uint64_t n_auth_cache_hit, n_auth_cache_miss;
    _Atomic uint64_t n_auth_backend_calls, auth_backend_us;
    SSL_CTX *ssl_ctx;
    bool http3_enabled;
    /* HTTP/3 (quicly) process-wide state, built once in
     * setup_quic_ctx() before any worker thread starts. The
     * picotls/quicly contexts are read-only afterwards; the QUIC
     * key material rotates in two slots (current + previous)
     * under quic_keys_mu - see davh2o_rotate_quic_keys. */
    ptls_context_t *ptls_ctx;   /* owned via ptls_fat_ctx */
    void *ptls_fat_ctx;         /* picotls context + signer storage */
    quicly_context_t *quic_ctx; /* owned; shared by all workers */
    /* Two keyset slots; slot = generation & 1, wire prefix byte
     * = slot + 1. Decrypt dispatches on the prefix, so CIDs and
     * tokens minted under the previous generation keep working
     * until the next rotation. Guarded by quic_keys_mu. */
    quicly_cid_encryptor_t *cid_enc[2]; /* wrapped by quic_cid_encryptor_cb */
    _Atomic uint64_t quic_key_generation;
    pthread_mutex_t quic_keys_mu;
    /* Derived address-token keys per slot (HKDF of the slot's
     * master secret); each loop thread turns the current slot's
     * key into its own AEAD pair (see davh2o_worker_t). */
    uint8_t addr_token_key[2][PTLS_SHA256_DIGEST_SIZE];
    bool addr_token_key_set;
    /* Stateless session-ticket material for the current slot
     * (zeroed at teardown). The name is the 16-byte ticket key
     * identifier picotls writes into each ticket. Tickets from
     * the previous slot fail decrypt after rotation (clients
     * simply do a full handshake), which is acceptable. */
    uint8_t ticket_name[16];
    uint8_t ticket_cipher_key[32]; /* AES-256 */
    uint8_t ticket_hmac_key[32];   /* HMAC-SHA256 */
    uint8_t quic_ticket_tag[8];    /* 0-RTT auth-data tag (h2o ssl.c) */
    bool ticket_key_set;
    /* HTTP/3 connection accounting (acceptor increments on
     * accept, the destroy override decrements). */
    _Atomic uint64_t n_quic_conns;
    _Atomic uint64_t n_quic_conns_total;
    /* Cross-thread QUIC forwarding write ends, indexed by loop
     * thread_id (NULL when HTTP/3 is off). */
    int *quic_fwd_wfds;
    h2o_globalconf_t config;
} davh2o_ctx_t;

static davh2o_ctx_t *g_h2o;

typedef struct {
    h2o_generator_t gen;
    dav_response_t resp;
    int fd;           /* plan fd (takes ownership from resp) */
    uint64_t off;     /* remaining offset into file */
    uint64_t left;    /* remaining bytes */
    int sent_headers; /* response headers already installed */
    bool detached;    /* resources released by gen_dispose/gen_stop */
    char *pending;    /* chunk buffer handed to h2o_send; freed at the
                         next proceed/stop (the ostream may reference it
                         until then - notably under HTTP/2 flow control) */
} adapter_gen_t;

/* Detach-once release shared by generator stop and pool disposal.
 * h2o clears req->_generator before invoking the ostream for a
 * final send, so normal completion does not reliably reach
 * gen.stop; the shared chunk's pool disposal is the guaranteed
 * end-of-request hook (the same ownership pattern h2o's file
 * handler uses). detach also owns the pending chunk buffer and
 * the plan fd moved out of the response. */
static void gen_detach(adapter_gen_t *ag) {
    if (ag->detached)
        return;
    ag->detached = true;
    free(ag->pending);
    ag->pending = NULL;
    if (ag->fd >= 0) {
        close(ag->fd);
        ag->fd = -1;
    }
    dav_response_free(&ag->resp);
}

static void gen_dispose(void *p) { gen_detach((adapter_gen_t *)p); }

static void gen_stop(h2o_generator_t *gen, h2o_req_t *req) {
    (void)req;
    gen_detach((adapter_gen_t *)gen);
}

static void gen_proceed(h2o_generator_t *gen, h2o_req_t *req) {
    adapter_gen_t *ag = (adapter_gen_t *)gen;
    if (ag->fd >= 0) {
        /* Previous chunk was consumed by the ostream (proceed is
         * only re-entered when it wants more); safe to release. */
        free(ag->pending);
        ag->pending = NULL;
        if (ag->left == 0) {
            h2o_send(req, NULL, 0, H2O_SEND_STATE_FINAL);
            return;
        }
        size_t want = ag->left < 65536 ? (size_t)ag->left : 65536;
        char *buf = h2o_mem_alloc(want);
        ssize_t r = pread(ag->fd, buf, want, (off_t)ag->off);
        if (r <= 0) {
            free(buf);
            h2o_send(req, NULL, 0, H2O_SEND_STATE_FINAL);
            return;
        }
        ag->off += (uint64_t)r;
        ag->left -= (uint64_t)r;
        h2o_iovec_t iov = {buf, (size_t)r};
        h2o_send(req, &iov, 1, ag->left == 0 ? H2O_SEND_STATE_FINAL : H2O_SEND_STATE_IN_PROGRESS);
        /* Keep the buffer alive until the next proceed/stop: ostreams
           may reference the iovec past this call (HTTP/2 queues data
           under flow control instead of copying it synchronously).
           Freeing here corrupted response bodies under HTTP/2. */
        free(ag->pending);
        ag->pending = buf;
        return;
    }
    /* in-memory body: send once (whole buffer), then FINAL on next call
       if the first send was IN_PROGRESS due to flow control. */
    if (ag->resp.body.len > 0 && !ag->sent_headers) {
        ag->sent_headers = 1;
        h2o_iovec_t iov = {ag->resp.body.data, ag->resp.body.len};
        h2o_send(req, &iov, 1, H2O_SEND_STATE_FINAL);
        return;
    }
    h2o_send(req, NULL, 0, H2O_SEND_STATE_FINAL);
}

static adapter_gen_t *make_generator(h2o_req_t *req, dav_response_t *resp) {
    adapter_gen_t *ag = h2o_mem_alloc_shared(&req->pool, sizeof(*ag), gen_dispose);
    memset(ag, 0, sizeof(*ag));
    ag->gen.proceed = gen_proceed;
    ag->gen.stop = gen_stop;
    ag->resp = *resp;
    memset(resp, 0, sizeof(*resp));
    resp->file_fd = -1;
    ag->fd = ag->resp.file_fd;
    ag->off = ag->resp.file_off;
    ag->left = ag->resp.file_len;
    ag->resp.file_fd = -1;
    ag->resp.file_close = false;
    return ag;
}

/* ---- Authentication composition (DESIGN Sec. 11).
 *
 * Order: app-password store (per-device credentials) first when
 * configured, then the env Basic stub (test adapters / tester
 * compatibility). LDAP composes in front in a later phase behind
 * the same parse. The parsed password never reaches the core. */
static bool parse_basic(const dav_request_t *req, char *user, size_t usz, char *pass, size_t psz) {
    const char *auth = dav_request_header(req, "Authorization");
    if (!auth || strncasecmp(auth, "Basic ", 6) != 0)
        return false;
    const char *b64 = auth + 6;
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char decoded[512];
    size_t dn = 0;
    uint32_t acc = 0;
    int nbits = 0;
    for (const char *p = b64; *p && dn + 1 < sizeof(decoded); p++) {
        const char *hit = strchr(tbl, *p);
        if (!hit)
            break;
        acc = (acc << 6) | (uint32_t)(hit - tbl);
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            decoded[dn++] = (char)((acc >> nbits) & 0xFF);
        }
    }
    decoded[dn] = 0;
    char *colon = strchr(decoded, ':');
    if (!colon)
        return false;
    *colon = 0;
    if (strlen(decoded) + 1 > usz || strlen(colon + 1) + 1 > psz)
        return false;
    strcpy(user, decoded);
    strcpy(pass, colon + 1);
    explicit_bzero(decoded, sizeof(decoded));
    return true;
}

static bool auth_enabled(void) {
    if (g_h2o && g_h2o->ldap_cfg)
        return true;
    if (g_h2o && g_h2o->app_password_dir && g_h2o->app_password_dir[0])
        return true;
    const char *u = g_h2o ? g_h2o->basic_user : NULL;
    return u && u[0];
}

typedef enum { AUTH_OK = 0, AUTH_DENIED, AUTH_UNAVAILABLE } auth_outcome_t;

/* Shared positive-auth cache (Sec. 11.1): one table for the whole
 * adapter, keyed by HMAC-SHA256(user || NUL || password) under a
 * per-process random key, TTL 60s. The LDAP backend's own cache
 * is per-worker-thread, so with several job workers a client's
 * requests round-robin across backends and almost never hit it;
 * app-password verification has no cache at all and pays a full
 * Argon2 verify (plus a store-file rewrite) on every request.
 * DAV clients authenticate on every request, so steady-state
 * sync would pay backend verification costs hundreds of times.
 * The shared cache collapses that to one verification per
 * credential per TTL window. A password change or app-password
 * revocation takes effect within the TTL - the same bound the
 * LDAP backend cache already accepts. Misses fall through to
 * the normal composition below; only successes are stored, so
 * failures keep paying full verification (and the failure
 * backoff in rl_fail). The password itself is never retained:
 * only its HMAC under the random key. */
#define AUTH_CACHE_TTL 60
#define AUTH_CACHE_SIZE 256

static bool auth_cache_mac(const char *user, const char *password, unsigned char *mac_out,
                           unsigned int *mac_len) {
    *mac_len = 0;
    if (!g_h2o)
        return false;
    unsigned int kl = 0;
    for (size_t i = 0; i < sizeof(g_h2o->auth_cache_key); i++)
        kl |= g_h2o->auth_cache_key[i];
    if (kl == 0)
        return false; /* key not seeded (serve not initialized) */
    size_t ulen = strlen(user);
    size_t plen = strlen(password);
    size_t mlen = ulen + 1 + plen;
    char *msg = malloc(mlen ? mlen : 1);
    if (!msg)
        return false;
    memcpy(msg, user, ulen);
    msg[ulen] = '\0';
    memcpy(msg + ulen + 1, password, plen);
    if (!HMAC(EVP_sha256(), g_h2o->auth_cache_key, (int)sizeof(g_h2o->auth_cache_key),
              (unsigned char *)msg, mlen, mac_out, mac_len)) {
        *mac_len = 0;
        explicit_bzero(msg, mlen);
        free(msg);
        return false;
    }
    explicit_bzero(msg, mlen);
    free(msg);
    return *mac_len > 0;
}

static bool auth_cache_lookup(const char *user, const unsigned char *mac, unsigned int mac_len,
                              char *principal_out, size_t principal_outsz) {
    if (!g_h2o || mac_len == 0)
        return false;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_h2o->auth_cache_mu);
    for (size_t i = 0; i < AUTH_CACHE_SIZE; i++) {
        struct auth_cache_entry *e = &g_h2o->auth_cache[i];
        if (!e->used || e->expires <= now)
            continue;
        if (e->mac_len == mac_len && memcmp(e->mac, mac, mac_len) == 0 &&
            strcmp(e->user, user) == 0) {
            if (principal_out && principal_outsz > 0)
                snprintf(principal_out, principal_outsz, "%s", e->principal);
            pthread_mutex_unlock(&g_h2o->auth_cache_mu);
            return true;
        }
    }
    pthread_mutex_unlock(&g_h2o->auth_cache_mu);
    return false;
}

static void auth_cache_store(const char *user, const unsigned char *mac, unsigned int mac_len,
                             const char *principal) {
    if (!g_h2o || mac_len == 0 || !user[0] || !principal[0])
        return;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_h2o->auth_cache_mu);
    size_t victim = 0;
    time_t oldest = 0;
    for (size_t i = 0; i < AUTH_CACHE_SIZE; i++) {
        struct auth_cache_entry *e = &g_h2o->auth_cache[i];
        if (!e->used) {
            victim = i;
            break;
        }
        if (e->mac_len == mac_len && memcmp(e->mac, mac, mac_len) == 0 &&
            strcmp(e->user, user) == 0) {
            victim = i; /* refresh in place */
            break;
        }
        if (e->expires <= now) {
            victim = i;
            break;
        }
        if (oldest == 0 || e->expires < oldest) {
            oldest = e->expires;
            victim = i;
        }
    }
    struct auth_cache_entry *e = &g_h2o->auth_cache[victim];
    memset(e, 0, sizeof(*e));
    memcpy(e->mac, mac, mac_len);
    e->mac_len = mac_len;
    snprintf(e->user, sizeof(e->user), "%s", user);
    snprintf(e->principal, sizeof(e->principal), "%s", principal);
    e->expires = now + AUTH_CACHE_TTL;
    e->used = true;
    pthread_mutex_unlock(&g_h2o->auth_cache_mu);
}

/* Close the LDAP backend when built with support; no-op otherwise
 * (cleanup paths are shared). */
static void ldap_ctx_close(davh2o_ctx_t *ctx) {
#ifdef ALLDAV_HAVE_LDAP
    for (int i = 0; i < ctx->nworkers; i++) {
        if (ctx->workers[i].ldap) {
            ad_ldap_close(ctx->workers[i].ldap);
            ctx->workers[i].ldap = NULL;
        }
    }
    for (int i = 0; i < ctx->njob_workers; i++) {
        if (ctx->job_workers[i].hdr.ldap) {
            ad_ldap_close(ctx->job_workers[i].hdr.ldap);
            ctx->job_workers[i].hdr.ldap = NULL;
        }
    }
#else
    (void)ctx;
#endif
    (void)ctx;
}

/* Credential composition (Sec. 11.1): LDAP first (when built and
 * configured), then app passwords, then the test-adapter stub.
 * LDAP DENIED falls through to the next backend (a user may exist
 * only as an app password); LDAP UNAVAILABLE also falls through
 * but is remembered: if nothing else authenticates, the caller
 * answers 503 rather than 401 so clients and operators can tell
 * "directory down" from "bad credentials". On AUTH_OK,
 * principal_out holds the canonical principal (LDAP uid attribute
 * or the username). The password is never logged or retained. */
static auth_outcome_t auth_try(const dav_request_t *req, char *principal_out,
                               size_t principal_out_sz) {
    char user[256];
    char pass[256];
    if (!parse_basic(req, user, sizeof(user), pass, sizeof(pass)))
        return AUTH_DENIED;
    /* Shared positive cache first: a hit skips backend
     * verification entirely (see auth_cache_lookup). */
    unsigned char cmac[32];
    unsigned int cmac_len = 0;
    bool have_cmac = auth_cache_mac(user, pass, cmac, &cmac_len);
    if (have_cmac && auth_cache_lookup(user, cmac, cmac_len, principal_out, principal_out_sz)) {
        if (g_h2o)
            atomic_fetch_add_explicit(&g_h2o->n_auth_cache_hit, 1, memory_order_relaxed);
        explicit_bzero(pass, sizeof(pass));
        return AUTH_OK;
    }
    if (g_h2o)
        atomic_fetch_add_explicit(&g_h2o->n_auth_cache_miss, 1, memory_order_relaxed);
    struct timespec auth_t0, auth_t1;
    (void)clock_gettime(CLOCK_MONOTONIC, &auth_t0);
    bool saw_unavailable = false;
    auth_outcome_t out = AUTH_DENIED;
#ifdef ALLDAV_HAVE_LDAP
    ad_ldap_t *ld = tls_worker ? tls_worker->ldap : NULL;
    if (ld) {
        char princ[256];
        ad_ldap_err_t e = ad_ldap_verify(ld, user, pass, princ, sizeof(princ));
        if (e == AD_LDAP_OK) {
            snprintf(principal_out, principal_out_sz, "%s", princ);
            out = AUTH_OK;
        } else if (e == AD_LDAP_UNAVAILABLE) {
            saw_unavailable = true;
        }
    }
#endif
#ifdef ALLDAV_HAVE_ARGON2
    if (out != AUTH_OK && g_h2o && g_h2o->app_password_dir && g_h2o->app_password_dir[0]) {
        if (ad_app_password_verify_user(g_h2o->app_password_dir, user, pass) == AD_AUTH_OK) {
            snprintf(principal_out, principal_out_sz, "%s", user);
            out = AUTH_OK;
        }
    }
#endif
    if (out != AUTH_OK) {
        const char *want_u = g_h2o ? g_h2o->basic_user : NULL;
        const char *want_p = g_h2o ? g_h2o->basic_pass : NULL;
        if (want_u && want_u[0] && strcmp(user, want_u) == 0 &&
            strcmp(pass, want_p ? want_p : "") == 0) {
            snprintf(principal_out, principal_out_sz, "%s", user);
            out = AUTH_OK;
        }
    }
    if (out == AUTH_DENIED && saw_unavailable)
        out = AUTH_UNAVAILABLE;
    if (g_h2o) {
        (void)clock_gettime(CLOCK_MONOTONIC, &auth_t1);
        uint64_t us = (uint64_t)(auth_t1.tv_sec - auth_t0.tv_sec) * 1000000u +
                      (uint64_t)(auth_t1.tv_nsec - auth_t0.tv_nsec) / 1000u;
        atomic_fetch_add_explicit(&g_h2o->n_auth_backend_calls, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_h2o->auth_backend_us, us, memory_order_relaxed);
    }
    if (out == AUTH_OK && have_cmac)
        auth_cache_store(user, cmac, cmac_len, principal_out);
    explicit_bzero(pass, sizeof(pass));
    return out;
}

/* Login-flow grant verification callback (dav_nextcloud_options_t
 * .auth_verify): the same credential composition as auth_try,
 * driven by the browser form's user/password instead of a Basic
 * header. Runs on a job worker (or inline), where tls_worker
 * carries this thread's LDAP handle exactly like auth_try. */
static bool auth_verify_login_flow(void *ud, const char *user, const char *password,
                                   char *principal_out, size_t principal_outsz) {
    (void)ud;
    if (!user || !user[0] || !password || !password[0])
        return false;
    /* Dedicated login-flow test stub (adapter tests): when set,
     * it is the grant's only credential source and does not
     * enable the adapter-wide Basic gate. */
    {
        const char *lf_u = getenv("ALLDAV_NC_LOGIN_FLOW_USER");
        const char *lf_p = getenv("ALLDAV_NC_LOGIN_FLOW_PASS");
        if (lf_u && lf_u[0]) {
            bool ok = strcmp(user, lf_u) == 0 && strcmp(password, lf_p ? lf_p : "") == 0;
            if (ok && principal_out && principal_outsz > 0)
                snprintf(principal_out, principal_outsz, "%s", user);
            return ok;
        }
    }
    bool saw_unavailable = false;
    bool ok = false;
#ifdef ALLDAV_HAVE_LDAP
    ad_ldap_t *ld = tls_worker ? tls_worker->ldap : NULL;
    if (ld) {
        char princ[256];
        ad_ldap_err_t e = ad_ldap_verify(ld, user, password, princ, sizeof(princ));
        if (e == AD_LDAP_OK) {
            if (principal_out && principal_outsz > 0)
                snprintf(principal_out, principal_outsz, "%s", princ);
            ok = true;
        } else if (e == AD_LDAP_UNAVAILABLE) {
            saw_unavailable = true;
        }
    }
#endif
#ifdef ALLDAV_HAVE_ARGON2
    if (!ok && g_h2o && g_h2o->app_password_dir && g_h2o->app_password_dir[0]) {
        if (ad_app_password_verify_user(g_h2o->app_password_dir, user, password) == AD_AUTH_OK) {
            if (principal_out && principal_outsz > 0)
                snprintf(principal_out, principal_outsz, "%s", user);
            ok = true;
        }
    }
#endif
    if (!ok) {
        const char *want_u = g_h2o ? g_h2o->basic_user : NULL;
        const char *want_p = g_h2o ? g_h2o->basic_pass : NULL;
        if (want_u && want_u[0] && strcmp(user, want_u) == 0 &&
            strcmp(password, want_p ? want_p : "") == 0) {
            if (principal_out && principal_outsz > 0)
                snprintf(principal_out, principal_outsz, "%s", user);
            ok = true;
        }
    }
    (void)saw_unavailable; /* grant refuses closed either way */
    return ok;
}

/* ---------- observability: access log + /metrics (Sec. 12) ---------- */

/* Make a string safe for single-line log output: anything outside
 * printable ASCII (incl. whitespace and newlines, which a crafted
 * %-decoded path or username could carry) becomes '?'. */
static void log_sanitise(char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x21 || c > 0x7E)
            *s = '?';
    }
}

/* Format the effective peer address. With PROXY protocol the
 * parsed source address has replaced the socket peername, so this
 * is the real client; without it, the TCP peer. Returns the buffer
 * ("" on failure) and sets *is_loopback. */
static const char *peer_string(h2o_req_t *req, char *buf, size_t bufsz, bool *is_loopback) {
    *is_loopback = false;
    buf[0] = '\0';
    if (!req->conn || !req->conn->callbacks || !req->conn->callbacks->get_peername)
        return buf;
    struct sockaddr_storage ss;
    socklen_t sl = req->conn->callbacks->get_peername(req->conn, (struct sockaddr *)&ss);
    if (sl == 0)
        return buf;
    if (ss.ss_family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)&ss;
        inet_ntop(AF_INET, &a->sin_addr, buf, (socklen_t)bufsz);
        unsigned char b0 = ((unsigned char *)&a->sin_addr)[0];
        *is_loopback = (b0 == 127);
    } else if (ss.ss_family == AF_INET6) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
        inet_ntop(AF_INET6, &a->sin6_addr, buf, (socklen_t)bufsz);
        static const unsigned char lo6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        static const unsigned char v4map[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        const unsigned char *b = (const unsigned char *)&a->sin6_addr;
        if (memcmp(b, lo6, 16) == 0 || (memcmp(b, v4map, 12) == 0 && b[12] == 127))
            *is_loopback = true;
    }
    return buf;
}

/* Count one completed request and write its access-log line (at
 * INFO+). auth is "ok", "fail" or "none"; principal is only ever
 * passed on success. path/peer/principal are sanitised in place on
 * copies - callers pass scratch buffers. */
static void note_request(const char *peer, const char *method, char *path, int status,
                         uint64_t bytes, const char *auth, const char *principal) {
    if (!g_h2o)
        return;
    atomic_fetch_add_explicit(&g_h2o->n_req, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_h2o->n_bytes, bytes, memory_order_relaxed);
    if (status >= 200 && status < 300)
        atomic_fetch_add_explicit(&g_h2o->n_2xx, 1, memory_order_relaxed);
    else if (status >= 300 && status < 400)
        atomic_fetch_add_explicit(&g_h2o->n_3xx, 1, memory_order_relaxed);
    else if (status >= 400 && status < 500)
        atomic_fetch_add_explicit(&g_h2o->n_4xx, 1, memory_order_relaxed);
    else if (status >= 500 && status < 600)
        atomic_fetch_add_explicit(&g_h2o->n_5xx, 1, memory_order_relaxed);
    else
        atomic_fetch_add_explicit(&g_h2o->n_other, 1, memory_order_relaxed);
    if (strcmp(auth, "ok") == 0)
        atomic_fetch_add_explicit(&g_h2o->n_auth_ok, 1, memory_order_relaxed);
    else if (strcmp(auth, "fail") == 0)
        atomic_fetch_add_explicit(&g_h2o->n_auth_fail, 1, memory_order_relaxed);
    else
        atomic_fetch_add_explicit(&g_h2o->n_auth_none, 1, memory_order_relaxed);

    pthread_mutex_lock(&g_h2o->log_mu);
    if (g_h2o->log_level < DAVLOG_INFO || !g_h2o->log_fp) {
        pthread_mutex_unlock(&g_h2o->log_mu);
        return;
    }
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    gmtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
    log_sanitise(path);
    char pbuf[80];
    snprintf(pbuf, sizeof(pbuf), "%s", *peer ? peer : "-");
    log_sanitise(pbuf);
    char usrbuf[280];
    snprintf(usrbuf, sizeof(usrbuf), "%s", (principal && principal[0]) ? principal : "-");
    log_sanitise(usrbuf);
    fprintf(g_h2o->log_fp,
            "%s peer=%s method=%s path=%s status=%d bytes=%llu auth=%s principal=%s\n", ts, pbuf,
            (method && method[0]) ? method : "-", (path && path[0]) ? path : "-", status,
            (unsigned long long)bytes, auth, usrbuf);
    fflush(g_h2o->log_fp);
    pthread_mutex_unlock(&g_h2o->log_mu);
}

/* Leveled diagnostic line to the log sink, gated by [log] level:
 * emitted only when the configured level reaches `level`
 * (DAVLOG_DEBUG lines appear only at level=debug; WARN lines at
 * warn and above). The access log above is the info-level
 * record; these lines carry the why behind interesting outcomes
 * (auth backend unavailable, queue saturation, login-flow
 * lookup misses, unknown routes) that the access log alone
 * cannot explain.
 * Thread-safe (same mutex as the access log); never logs
 * credentials, tokens, or bodies. */
static void davh2o_logf(davlog_level_t level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

/* nextcloud-layer diagnostic sink (options.diag): failures that
 * would otherwise be a bare 5xx in the access log (login-flow
 * grant store errors). Messages arrive pre-formatted and
 * credential-free from the library. */
static void davh2o_nc_diag(void *ud, const char *msg) {
    (void)ud;
    if (msg && msg[0])
        davh2o_logf(DAVLOG_WARN, "nextcloud: %s", msg);
}

static void davh2o_logf(davlog_level_t level, const char *fmt, ...) {
    if (!g_h2o || g_h2o->log_level < level)
        return;
    pthread_mutex_lock(&g_h2o->log_mu);
    if (g_h2o->log_fp) {
        char ts[32];
        time_t now = time(NULL);
        struct tm tmv;
        gmtime_r(&now, &tmv);
        strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
        fprintf(g_h2o->log_fp, "%s %s ", ts, level >= DAVLOG_DEBUG ? "debug" : "warn");
        va_list ap;
        va_start(ap, fmt);
        vfprintf(g_h2o->log_fp, fmt, ap);
        va_end(ap);
        fputc('\n', g_h2o->log_fp);
        fflush(g_h2o->log_fp);
    }
    pthread_mutex_unlock(&g_h2o->log_mu);
}

/* Render the Prometheus counters and serve them. Caller has
 * already verified: metrics enabled, exact /metrics path, GET,
 * loopback peer (the effective peer, so PROXY-supplied remote
 * addresses cannot reach this). */
static void serve_metrics(h2o_req_t *req) {
    char body[2048];
    long up = g_h2o->started_at ? (long)(time(NULL) - g_h2o->started_at) : 0;
    int n = snprintf(
        body, sizeof(body),
        "# HELP alldav_requests_total Requests by status class\n"
        "# TYPE alldav_requests_total counter\n"
        "alldav_requests_total{class=\"2xx\"} %llu\n"
        "alldav_requests_total{class=\"3xx\"} %llu\n"
        "alldav_requests_total{class=\"4xx\"} %llu\n"
        "alldav_requests_total{class=\"5xx\"} %llu\n"
        "alldav_requests_total{class=\"other\"} %llu\n"
        "# HELP alldav_response_bytes_total Response body bytes (Content-Length basis)\n"
        "# TYPE alldav_response_bytes_total counter\n"
        "alldav_response_bytes_total %llu\n"
        "# HELP alldav_auth_total Authentication outcomes\n"
        "# TYPE alldav_auth_total counter\n"
        "alldav_auth_total{result=\"ok\"} %llu\n"
        "alldav_auth_total{result=\"fail\"} %llu\n"
        "alldav_auth_total{result=\"none\"} %llu\n"
        "# HELP alldav_auth_rate_limited_total Auth attempts short-circuited by the rate limiter\n"
        "# TYPE alldav_auth_rate_limited_total counter\n"
        "alldav_auth_rate_limited_total %llu\n"
        "# HELP alldav_auth_cache_total Shared auth-cache outcomes\n"
        "# TYPE alldav_auth_cache_total counter\n"
        "alldav_auth_cache_total{result=\"hit\"} %llu\n"
        "alldav_auth_cache_total{result=\"miss\"} %llu\n"
        "# HELP alldav_auth_backend_verify_seconds Cumulative backend verification time (cache "
        "misses)\n"
        "# TYPE alldav_auth_backend_verify_seconds counter\n"
        "alldav_auth_backend_verify_seconds %.6f\n"
        "# HELP alldav_auth_backend_verify_calls Backend verification calls (cache misses)\n"
        "# TYPE alldav_auth_backend_verify_calls counter\n"
        "alldav_auth_backend_verify_calls %llu\n"
        "# HELP alldav_jobs_total Copied-to-worker handoff outcomes\n"
        "# TYPE alldav_jobs_total counter\n"
        "alldav_jobs_total{result=\"done\"} %llu\n"
        "alldav_jobs_total{result=\"rejected\"} %llu\n"
        "# HELP alldav_jobs_pending Handoff jobs queued or executing\n"
        "# TYPE alldav_jobs_pending gauge\n"
        "alldav_jobs_pending %llu\n"
        "# HELP alldav_uptime_seconds Seconds since server start\n"
        "# TYPE alldav_uptime_seconds gauge\n"
        "alldav_uptime_seconds %ld\n"
        "# HELP alldav_http3_connections_current Live HTTP/3 connections\n"
        "# TYPE alldav_http3_connections_current gauge\n"
        "alldav_http3_connections_current %llu\n"
        "# HELP alldav_http3_connections_total Accepted HTTP/3 connections\n"
        "# TYPE alldav_http3_connections_total counter\n"
        "alldav_http3_connections_total %llu\n",
        (unsigned long long)atomic_load_explicit(&g_h2o->n_2xx, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_3xx, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_4xx, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_5xx, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_other, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_bytes, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_auth_ok, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_auth_fail, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_auth_none, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_rate_limited, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_auth_cache_hit, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_auth_cache_miss, memory_order_relaxed),
        (double)atomic_load_explicit(&g_h2o->auth_backend_us, memory_order_relaxed) / 1000000.0,
        (unsigned long long)atomic_load_explicit(&g_h2o->n_auth_backend_calls,
                                                 memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_jobs_done, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_jobs_rejected, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->jobq.pending, memory_order_relaxed), up,
        (unsigned long long)atomic_load_explicit(&g_h2o->n_quic_conns, memory_order_relaxed),
        (unsigned long long)atomic_load_explicit(&g_h2o->n_quic_conns_total, memory_order_relaxed));
    if (n < 0)
        n = 0;
    if ((size_t)n >= sizeof(body))
        n = (int)sizeof(body) - 1;
    req->res.status = 200;
    req->res.reason = "OK";
    h2o_add_header_by_str(&req->pool, &req->res.headers, H2O_STRLIT("content-type"), 1,
                          "content-type", H2O_STRLIT("text/plain; version=0.0.4"));
    h2o_send_inline(req, body, (size_t)n);
}

/* ---------------- rights / authz (DESIGN Sec. 11.2) ----------------
 * Evaluated in dav_on_req after authentication, before dispatch.
 * Only authenticated principals are subject to checks: with no
 * auth backend configured every request passes (the historic
 * open/test behaviour), and with one configured, unauthenticated
 * requests already died at the 401 gate. Denials are 403. */

static void rights_grants_free(dav_rights_grant_t *g, size_t n) {
    if (!g)
        return;
    for (size_t i = 0; i < n; i++) {
        free(g[i].user);
        free(g[i].collection);
    }
    free(g);
}

static char *trim(char *s) {
    while (*s == ' ' || *s == '\t')
        s++;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r' || s[n - 1] == '\n'))
        s[--n] = '\0';
    return s;
}

/* Parse `user:collection:perms` lines (# comments, blank lines
 * skipped). Malformed lines are an error - a typo must not
 * silently widen or narrow grants at reload. On error the output
 * parameters are untouched and partial allocations freed. */
static int rights_parse_file(const char *path, dav_rights_grant_t **out, size_t *nout) {
    FILE *fp = fopen(path, "r");
    if (!fp)
        return -1;
    dav_rights_grant_t *arr = NULL;
    size_t n = 0, cap = 0;
    char *line = NULL;
    size_t lcap = 0;
    ssize_t len;
    int rc = -1;
    while ((len = getline(&line, &lcap, fp)) > 0) { /* NOLINT(clang-analyzer-deadcode.DeadStores) */
        char *s = trim(line);
        if (s[0] == '\0' || s[0] == '#')
            continue;
        char *c1 = strchr(s, ':');
        if (!c1)
            goto done;
        char *c2 = strchr(c1 + 1, ':');
        if (!c2)
            goto done;
        *c1 = '\0';
        *c2 = '\0';
        char *user = trim(s);
        char *coll = trim(c1 + 1);
        char *perms = trim(c2 + 1);
        if (!user[0] || !coll[0] || !perms[0])
            goto done;
        bool cr = false, cw = false, bad = false;
        for (const char *p = perms; *p; p++) {
            if (*p == 'r' || *p == 'R')
                cr = true;
            else if (*p == 'w' || *p == 'W')
                cw = true;
            else
                bad = true;
        }
        if (bad || (!cr && !cw))
            goto done;
        if (n == cap) {
            size_t ncap = cap ? cap * 2 : 8;
            dav_rights_grant_t *na = realloc(arr, ncap * sizeof(*na));
            if (!na)
                goto done;
            arr = na;
            cap = ncap;
        }
        char *colldup;
        if (coll[0] != '/') {
            size_t cl = strlen(coll);
            colldup = malloc(cl + 2);
            if (!colldup)
                goto done;
            colldup[0] = '/';
            memcpy(colldup + 1, coll, cl + 1);
        } else {
            colldup = strdup(coll);
            if (!colldup)
                goto done;
        }
        arr[n].user = strdup(user);
        arr[n].collection = colldup;
        arr[n].can_read = cr;
        arr[n].can_write = cw;
        if (!arr[n].user) {
            free(colldup);
            goto done;
        }
        n++;
    }
    rc = 0;
    *out = arr;
    *nout = n;
    arr = NULL;
done:
    free(line);
    fclose(fp);
    if (arr)
        rights_grants_free(arr, n);
    return rc;
}

static bool method_is_read(const char *m) {
    return strcmp(m, "GET") == 0 || strcmp(m, "HEAD") == 0 || strcmp(m, "PROPFIND") == 0 ||
           strcmp(m, "REPORT") == 0 || strcmp(m, "OPTIONS") == 0;
}

/* First path segment (after the leading '/') into buf. False for
 * "/" itself. */
static bool first_segment(const char *path, char *buf, size_t bufsz) {
    if (!path || path[0] != '/' || path[1] == '\0')
        return false;
    const char *seg = path + 1;
    const char *slash = strchr(seg, '/');
    size_t n = slash ? (size_t)(slash - seg) : strlen(seg);
    if (n >= bufsz)
        n = bufsz - 1;
    memcpy(buf, seg, n);
    buf[n] = '\0';
    return true;
}

/* Combined-mode canonical principal owner: for
 * "/principals/{uid}/..." (optional "users/" infix) return the
 * uid segment. Without this the owner of every CalDAV/CardDAV
 * path reads as "principals" under first-segment attribution,
 * which breaks owner_only outside authenticated mode. */
static bool principal_owner_of(const char *path, char *buf, size_t bufsz) {
    static const char pfx[] = "/principals/";
    if (!path || strncmp(path, pfx, sizeof(pfx) - 1) != 0)
        return false;
    const char *p = path + sizeof(pfx) - 1;
    if (strncmp(p, "users/", 6) == 0)
        p += 6;
    return first_segment(p, buf, bufsz) && buf[0] != '\0';
}

/* Owning principal for a store-relative (or Nextcloud) path: the
 * storage uid in vdir mode, the authenticated principal for
 * per-user delegate routes, the files/{user} segment for
 * Nextcloud routes, the uid segment under the combined
 * canonical prefix, else the first path segment. */
static bool rights_owner_of(const char *path, char *buf, size_t bufsz) {
    /* Per-user delegate routes: the whole delegate tree belongs
     * to the authenticated principal by construction. Extracting
     * a first segment here would compare e.g. "Documents"
     * against the principal and deny everything. */
    if (g_h2o->fs_multi) {
        if (principal_owner_of(path, buf, bufsz))
            return true;
        return false; /* caller resolves owner from the principal */
    }
    if (g_h2o->storage_uid && g_h2o->storage_uid[0]) {
        snprintf(buf, bufsz, "%s", g_h2o->storage_uid);
        return true;
    }
    const char *p = path;
    const char *pfx1 = "/remote.php/dav/files/";
    const char *pfx2 = "/remote.php/dav/uploads/";
    if (strncmp(p, pfx1, strlen(pfx1)) == 0)
        p = p + strlen(pfx1) - 1; /* keep leading '/' for first_segment */
    else if (strncmp(p, pfx2, strlen(pfx2)) == 0)
        p = p + strlen(pfx2) - 1;
    else if (principal_owner_of(p, buf, bufsz))
        return true;
    return first_segment(p, buf, bufsz);
}

static bool rights_allows_path(bool write_op, const char *path, const char *principal) {
    char seg[256];
    bool have_seg = first_segment(path, seg, sizeof(seg));
    /* Discovery allowance: root listing and well-known/principal
     * collections are readable by any authenticated principal in
     * every mode (clients cannot function without them). */
    if (!write_op && (path[0] == '/' && path[1] == '\0'))
        return true;
    if (!write_op && have_seg &&
        (strcmp(seg, "principals") == 0 || strcmp(seg, ".well-known") == 0))
        return true;

    switch (g_h2o->rights_mode) {
    case DAVRIGHTS_OFF:
    case DAVRIGHTS_AUTHENTICATED:
        return true;
    case DAVRIGHTS_OWNER_WRITE:
        if (!write_op)
            return true;
        /* fall through to owner comparison */
        break;
    case DAVRIGHTS_FILE: {
        bool allowed = false;
        pthread_mutex_lock(&g_h2o->rights_mu);
        for (size_t i = 0; i < g_h2o->ngrants; i++) {
            const dav_rights_grant_t *g = &g_h2o->grants[i];
            if (strcmp(g->user, "*") != 0 && strcmp(g->user, principal) != 0)
                continue;
            size_t cl = strlen(g->collection);
            if (strncmp(path, g->collection, cl) != 0)
                continue;
            allowed = write_op ? g->can_write : g->can_read;
            break;
        }
        pthread_mutex_unlock(&g_h2o->rights_mu);
        return allowed;
    }
    case DAVRIGHTS_OWNER_ONLY:
        break;
    }
    /* OWNER_ONLY and (for writes) OWNER_WRITE */
    char owner[256];
    if (write_op) {
        if (!rights_owner_of(path, owner, sizeof(owner)))
            /* Per-user delegate route: the tree is the
             * principal's own by construction (adapter selected
             * it post-authentication); keep the check as a
             * defence-in-depth identity comparison. */
            return g_h2o->fs_multi && principal && principal[0];
        return strcmp(owner, principal) == 0;
    }
    if (g_h2o->rights_mode == DAVRIGHTS_OWNER_WRITE)
        return true;
    if (!rights_owner_of(path, owner, sizeof(owner)))
        /* Delegate route (or root, handled above): own tree. */
        return true;
    return strcmp(owner, principal) == 0;
}

/* Store-relative Destination path for MOVE/COPY, decoded and
 * normalized exactly as dispatch will interpret it. */
static bool dest_store_path(const dav_request_t *req, char *out, size_t outcap) {
    const char *dest = dav_request_header(req, "Destination");
    if (!dest)
        return false;
    const char *path = dest;
    const char *scheme = strstr(dest, "://");
    if (scheme) {
        path = strchr(scheme + 3, '/');
        if (!path)
            return false;
    }
    char norm[DAV_MAX_PATH];
    if (dav_normalize_path(path, norm, sizeof(norm)) != 0)
        return false;
    const char *sp = norm;
    size_t ml = strlen(g_h2o->mount);
    if (ml > 0 && strncmp(norm, g_h2o->mount, ml) == 0 && (norm[ml] == '/' || norm[ml] == '\0'))
        sp = norm[ml] ? norm + ml : "/";
    snprintf(out, outcap, "%s", sp);
    return true;
}

static bool rights_allows_request(const dav_request_t *req, const char *principal) {
    if (strcmp(req->method, "MOVE") == 0) {
        char dest[DAV_MAX_PATH];
        return rights_allows_path(true, req->path, principal) &&
               dest_store_path(req, dest, sizeof(dest)) &&
               rights_allows_path(true, dest, principal);
    }
    if (strcmp(req->method, "COPY") == 0) {
        char dest[DAV_MAX_PATH];
        return rights_allows_path(false, req->path, principal) &&
               dest_store_path(req, dest, sizeof(dest)) &&
               rights_allows_path(true, dest, principal);
    }
    return rights_allows_path(!method_is_read(req->method), req->path, principal);
}

/* ---------------- auth rate limiting (DESIGN Sec. 11.1) ----------------
 * Per-(effective peer, attempted username) token bucket guarding
 * credential verification: failures consume tokens, success
 * refills, an empty bucket short-circuits to 429 BEFORE any
 * (expensive) password verification - that ordering is what stops
 * Argon2 CPU-exhaustion via app-password guessing. The effective
 * peer is PROXY-aware, so keying follows the real client behind a
 * terminator. Failed verifications additionally hold their
 * 401 for an exponentially increasing response delay (see
 * rl_fail): the delay is paid on the owning loop thread's
 * timer with the response already computed, so job workers
 * are never occupied by it and a disconnecting client cancels
 * it via the job latch. Only requests that actually present
 * credentials are throttled: a credential-less probe triggers
 * no verification work, so it always passes the gate and the
 * worker answers the plain 401 challenge. Throttling probes
 * instead broke stock clients that fan out parallel
 * unauthenticated requests (each new URL is probed first,
 * then retried with credentials): the empty-username bucket
 * drained in seconds and the credentialed retries then met
 * 429 rather than the challenge. Probes also get an audit
 * allowance (rl_probe_audit_take): the first few per peer per
 * window write the fail2ban-facing audit line, the rest are
 * counted silently, so normal client fan-out cannot pile up
 * enough identical lines to trip a fail2ban ban on a good
 * client's address - the credentialed failures that follow
 * each probe still audit individually. */

#define RL_TABLE_SIZE 1024

/* Attempted username from a parseable Basic Authorization
 * header, "" when the header is absent/invalid or names an
 * empty user. No verification happens here. The empty result
 * doubles as the "presents no credentials" signal for the
 * throttle gates below. */
static void basic_user_of(const dav_request_t *req, char *out, size_t outsz) {
    char user[256];
    char pass[256];
    out[0] = '\0';
    if (parse_basic(req, user, sizeof(user), pass, sizeof(pass)))
        snprintf(out, outsz, "%s", user);
    explicit_bzero(pass, sizeof(pass));
}

static int rl_find(const char *peer, const char *user) {
    for (size_t i = 0; i < RL_TABLE_SIZE; i++) {
        if (g_h2o->rl_buckets[i].used && strcmp(g_h2o->rl_buckets[i].peer, peer) == 0 &&
            strcmp(g_h2o->rl_buckets[i].user, user) == 0)
            return (int)i;
    }
    return -1;
}

static void rl_refill(int idx) {
    time_t now = time(NULL);
    double cap = (double)g_h2o->rl_max_failures;
    double elapsed = (double)(now - g_h2o->rl_buckets[idx].last_refill);
    if (elapsed > 0) {
        g_h2o->rl_buckets[idx].tokens += elapsed / (double)g_h2o->rl_refill_seconds;
        if (g_h2o->rl_buckets[idx].tokens > cap)
            g_h2o->rl_buckets[idx].tokens = cap;
        g_h2o->rl_buckets[idx].last_refill = now;
    }
}

/* Fetch-or-create the bucket for (peer,user), refilled. Evicts the
 * least-recently-seen entry when the table is full. */
static int rl_bucket(const char *peer, const char *user) {
    int idx = rl_find(peer, user);
    time_t now = time(NULL);
    if (idx < 0) {
        for (size_t i = 0; i < RL_TABLE_SIZE; i++) {
            if (!g_h2o->rl_buckets[i].used) {
                idx = (int)i;
                break;
            }
        }
        if (idx < 0) { /* full: evict LRU */
            idx = 0;
            for (size_t i = 1; i < RL_TABLE_SIZE; i++)
                if (g_h2o->rl_buckets[i].last_seen < g_h2o->rl_buckets[idx].last_seen)
                    idx = (int)i;
        }
        memset(&g_h2o->rl_buckets[idx], 0, sizeof(g_h2o->rl_buckets[idx]));
        g_h2o->rl_buckets[idx].used = true;
        snprintf(g_h2o->rl_buckets[idx].peer, sizeof(g_h2o->rl_buckets[idx].peer), "%s", peer);
        snprintf(g_h2o->rl_buckets[idx].user, sizeof(g_h2o->rl_buckets[idx].user), "%s", user);
        g_h2o->rl_buckets[idx].tokens = (double)g_h2o->rl_max_failures;
        g_h2o->rl_buckets[idx].last_refill = now;
        g_h2o->rl_buckets[idx].last_seen = now;
    }
    g_h2o->rl_buckets[idx].last_seen = now;
    rl_refill(idx);
    return idx;
}

/* True when the bucket has no token to spend on a verification
 * attempt; *retry_after gets seconds until the next token.
 * An empty username presents no credentials to verify, so it
 * is never limited: the request proceeds to the worker, which
 * answers the 401 challenge without spending any token. */
static bool rl_limited(const char *peer, const char *user, long *retry_after) {
    if (!user || user[0] == '\0')
        return false;
    pthread_mutex_lock(&g_h2o->rl_mu);
    int idx = rl_bucket(peer, user);
    double tokens = g_h2o->rl_buckets[idx].tokens;
    if (tokens >= 1.0) {
        pthread_mutex_unlock(&g_h2o->rl_mu);
        return false;
    }
    double wait = (1.0 - tokens) * (double)g_h2o->rl_refill_seconds;
    long w = (long)(wait + 0.999);
    *retry_after = w < 1 ? 1 : w;
    pthread_mutex_unlock(&g_h2o->rl_mu);
    return true;
}

/* Credential-less probe audit allowance: the first
 * RL_PROBE_AUDIT_MAX lines per peer per RL_PROBE_AUDIT_WINDOW
 * window are written; further probes inside the window are
 * counted and skipped, and the next written line carries the
 * suppressed count. Keyed by peer
 * only (probes carry no username) in a small LRU table under
 * rl_mu, reusing the bucket table's allocation pattern. A
 * good client's parallel fan-out therefore produces at most a
 * handful of identical auth-failure lines - below any sane
 * fail2ban maxretry - while a sustained probe flood still
 * surfaces periodically with its suppressed count. */
#define RL_PROBE_AUDIT_MAX 3u
#define RL_PROBE_AUDIT_WINDOW 600
#define RL_PROBE_TABLE_SIZE 256

typedef struct {
    char peer[64];
    time_t window_start;
    unsigned written;    /* audit lines emitted this window */
    unsigned suppressed; /* probes skipped this window */
    time_t last_seen;
    bool used;
} rl_probe_audit_t;

static rl_probe_audit_t rl_probes[RL_PROBE_TABLE_SIZE];

/* True when this probe may write its audit line (and consume
 * one allowance slot); false when it must be skipped. The
 * caller folds *suppressed_out (probes skipped since the last
 * written line) into the written line and clears it. Runs
 * under rl_mu. */
static bool rl_probe_audit_take(const char *peer, unsigned *suppressed_out) {
    time_t now = time(NULL);
    int idx = -1;
    for (size_t i = 0; i < RL_PROBE_TABLE_SIZE; i++) {
        if (rl_probes[i].used && strcmp(rl_probes[i].peer, peer) == 0) {
            idx = (int)i;
            break;
        }
    }
    if (idx < 0) {
        for (size_t i = 0; i < RL_PROBE_TABLE_SIZE; i++) {
            if (!rl_probes[i].used) {
                idx = (int)i;
                break;
            }
        }
        if (idx < 0) { /* full: evict LRU */
            idx = 0;
            for (size_t i = 1; i < RL_PROBE_TABLE_SIZE; i++)
                if (rl_probes[i].last_seen < rl_probes[idx].last_seen)
                    idx = (int)i;
        }
        memset(&rl_probes[idx], 0, sizeof(rl_probes[idx]));
        rl_probes[idx].used = true;
        snprintf(rl_probes[idx].peer, sizeof(rl_probes[idx].peer), "%s", peer);
        rl_probes[idx].window_start = now;
    }
    rl_probe_audit_t *pa = &rl_probes[idx];
    pa->last_seen = now;
    if (now - pa->window_start >= RL_PROBE_AUDIT_WINDOW) {
        pa->window_start = now;
        pa->written = 0;
        /* suppressed carries over the boundary so the count
         * is reported, not discarded */
    }
    if (pa->written >= RL_PROBE_AUDIT_MAX) {
        pa->suppressed++;
        return false;
    }
    pa->written++;
    *suppressed_out = pa->suppressed;
    pa->suppressed = 0;
    return true;
}

/* Spend one token and return the response-hold delay in
 * milliseconds (auth_backoff.h): credential failures bump the
 * streak and hold 250ms * 2^(streak-1), jittered +-25% and
 * capped at 5s so the 401 stays visible to clients. Failures
 * with no username (unauthenticated probes) spend no token,
 * advance no streak, and never hold - throttling them is what
 * turned parallel client fan-out into 429s (see the section
 * header) - and their audit line is subject to the probe
 * allowance above. The caller (loop thread at delivery time)
 * holds the 401 that long; a zero delay delivers it
 * immediately. */
static uint32_t rl_fail(const char *peer, const char *user) {
    bool has_user = user && user[0] != '\0';
    unsigned streak = 0;
    if (has_user) {
        pthread_mutex_lock(&g_h2o->rl_mu);
        int idx = rl_bucket(peer, user);
        if (g_h2o->rl_buckets[idx].tokens > 0)
            g_h2o->rl_buckets[idx].tokens -= 1.0;
        streak = ++g_h2o->rl_buckets[idx].streak;
        pthread_mutex_unlock(&g_h2o->rl_mu);
    }
    /* jitter: scale by (75..125)% using a cheap counter mix;
     * timing precision does not matter here. */
    static _Atomic uint64_t jit;
    uint64_t j = atomic_fetch_add_explicit(&jit, 2654435761u, memory_order_relaxed);
    uint32_t pct = 75 + (uint32_t)((j >> 16) % 51);
    uint32_t delay = ad_auth_fail_delay_ms(has_user, streak, pct);
    /* fail2ban-friendly audit line, emitted at every log level.
     * Sanitised like the access log; never carries the password.
     * Credential failures always audit; credential-less probes
     * audit under the probe allowance (see above) so a good
     * client's parallel fan-out cannot accumulate enough
     * identical lines to trip a fail2ban ban on its address. */
    unsigned suppressed = 0;
    bool audit = true;
    if (!has_user) {
        pthread_mutex_lock(&g_h2o->rl_mu);
        audit = rl_probe_audit_take(peer, &suppressed);
        pthread_mutex_unlock(&g_h2o->rl_mu);
    }
    if (audit) {
        pthread_mutex_lock(&g_h2o->log_mu);
        if (g_h2o->log_fp) {
            char ts[32];
            struct tm tmv;
            time_t now = time(NULL);
            gmtime_r(&now, &tmv);
            strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", &tmv);
            char ubuf[160];
            snprintf(ubuf, sizeof(ubuf), "%s", user[0] ? user : "-");
            log_sanitise(ubuf);
            char pbuf[80];
            snprintf(pbuf, sizeof(pbuf), "%s", peer[0] ? peer : "-");
            log_sanitise(pbuf);
            if (suppressed > 0)
                fprintf(g_h2o->log_fp, "auth-failure %s peer=%s user=%s suppressed=%u\n", ts, pbuf,
                        ubuf, suppressed);
            else
                fprintf(g_h2o->log_fp, "auth-failure %s peer=%s user=%s\n", ts, pbuf, ubuf);
            fflush(g_h2o->log_fp);
        }
        pthread_mutex_unlock(&g_h2o->log_mu);
    }
    return delay;
}

static void rl_reset(const char *peer, const char *user) {
    if (!user || user[0] == '\0')
        return;
    pthread_mutex_lock(&g_h2o->rl_mu);
    int idx = rl_bucket(peer, user);
    g_h2o->rl_buckets[idx].tokens = (double)g_h2o->rl_max_failures;
    g_h2o->rl_buckets[idx].streak = 0;
    pthread_mutex_unlock(&g_h2o->rl_mu);
}

/* Pending handoff jobs (mutex + cond ring). Jobs are heap
 * allocated by the loop thread and owned by the executing job
 * worker from dequeue to completion post. */
static bool jobq_try_push(dav_job_t *job) {
    dav_job_queue_t *q = &g_h2o->jobq;
    uint64_t pend = atomic_load_explicit(&q->pending, memory_order_relaxed);
    if (pend >= (uint64_t)g_h2o->job_queue_capacity)
        return false;
    pthread_mutex_lock(&q->mu);
    if (q->count >= q->cap) {
        pthread_mutex_unlock(&q->mu);
        return false;
    }
    q->buf[q->tail] = job;
    q->tail = (q->tail + 1) % q->cap;
    q->count++;
    atomic_fetch_add_explicit(&q->pending, 1, memory_order_relaxed);
    pthread_cond_signal(&q->not_empty);
    pthread_mutex_unlock(&q->mu);
    return true;
}

static dav_job_t *jobq_pop(void) {
    dav_job_queue_t *q = &g_h2o->jobq;
    pthread_mutex_lock(&q->mu);
    while (q->count == 0 && !q->shutdown)
        pthread_cond_wait(&q->not_empty, &q->mu);
    if (q->shutdown) {
        /* Stop executing queued-but-unstarted jobs. jobq_shutdown
         * runs only after the loop threads are down, so the
         * requests behind queued jobs are already dead: draining
         * the backlog would only post completions to dead loops
         * while the process waits in join. A worker finishes the
         * job it is currently executing (if any), then exits;
         * anything still queued leaks by design at shutdown,
         * like undelivered completions already did. */
        pthread_mutex_unlock(&q->mu);
        return NULL;
    }
    dav_job_t *job = q->buf[q->head];
    q->buf[q->head] = NULL;
    q->head = (q->head + 1) % q->cap;
    q->count--;
    pthread_mutex_unlock(&q->mu);
    return job;
}

static void jobq_done(void) {
    atomic_fetch_sub_explicit(&g_h2o->jobq.pending, 1, memory_order_relaxed);
}

static void jobq_shutdown(void) {
    dav_job_queue_t *q = &g_h2o->jobq;
    pthread_mutex_lock(&q->mu);
    q->shutdown = true;
    pthread_cond_broadcast(&q->not_empty);
    pthread_mutex_unlock(&q->mu);
}

static dav_job_t *job_alloc(void) {
    dav_job_t *job = calloc(1, sizeof(*job));
    if (!job)
        return NULL;
    job->msg.link = (h2o_linklist_t){.next = NULL, .prev = NULL};
    dav_request_init(&job->req);
    dav_response_init(&job->resp);
    job->core_clen = -1;
    job->spool_fd = -1;
    atomic_store_explicit(&job->refcnt, 2, memory_order_relaxed); /* loop + latch */
    return job;
}

static void job_free(dav_job_t *job) {
    if (!job)
        return;
    dav_request_free(&job->req);
    dav_response_free(&job->resp);
    free(job->public_path);
    free(job->body_copy);
    if (job->spool_fd >= 0) {
        close(job->spool_fd);
        if (job->spool_path[0])
            unlink(job->spool_path);
    }
    explicit_bzero(job->spool_path, sizeof(job->spool_path));
    free(job);
}

/* Reference counting (see dav_job_s). Job starts with refs:
 * loop (1) + latch (1) + executing worker (1, taken at dequeue).
 * job_unref frees at zero. Delivery (on_job_complete) drops the
 * loop ref, detaches the latch (dropping its ref with it) and
 * the latch's dispose later is a no-op. Cancellation drops the
 * latch ref in the dispose; the loop thread drops its ref when
 * the completion is processed (job->cancelled). The worker
 * drops its ref right after posting the completion. */
static void job_unref(dav_job_t *job) {
    if (!job)
        return;
    if (atomic_fetch_sub_explicit(&job->refcnt, 1, memory_order_acq_rel) == 1)
        job_free(job);
}

/* Drop the loop thread's latch reference (delivery path):
 * releases the shared chunk once (the pool's own reference
 * remains and will fire job_cancel_dispose at pool clear,
 * which then finds c->job NULL and no-ops). The latch chunk
 * therefore outlives the job safely: dispose only ever
 * touches c->job, never the job itself after detach. */
static void job_detach_latch(dav_job_t *job) {
    if (job->cancel_latch_job) {
        *job->cancel_latch_job = NULL;
        job->cancel_latch_job = NULL;
        job_unref(job); /* latch ref */
    }
}

/* Execute one handed-off request (job worker thread): auth
 * composition, rights, then dispatch. Fills job->resp. Never
 * touches h2o types. Caller owns the job afterwards. */
/* Per-user files: true when this request must dispatch against
 * the combined/shared store even in per-user mode, i.e. it is
 * not a plain-files request. Canonical principal paths
 * (/principals/{uid}/... and the users/ infix) and the
 * well-known collections belong to the vdir tier; everything
 * else (plain DAV mount paths, and Nextcloud files/uploads
 * routes once the NC layer has selected the delegate by
 * {user}==principal) is a files request. The bare /{uid} alias
 * is deliberately NOT reserved here: in per-user mode it is an
 * ordinary folder name in the caller's tree, and CalDAV paths
 * remain reachable at their canonical prefixed paths. */
static bool davh2o_is_principal_path(const char *store_path) {
    static const char pfx[] = "/principals/";
    if (!store_path)
        return false;
    /* The container itself (/principals or /principals/) is a
     * synthetic collection on the combined store; route it with
     * the principal tier, never to a files delegate. */
    if (strcmp(store_path, "/principals") == 0 || strcmp(store_path, "/principals/") == 0)
        return true;
    if (strncmp(store_path, pfx, sizeof(pfx) - 1) != 0)
        return false;
    const char *p = store_path + sizeof(pfx) - 1;
    if (strncmp(p, "users/", 6) == 0)
        p += 6;
    return p[0] != '\0' && p[0] != '/';
}

/* CalDAV/CardDAV discovery at the mount root: a Depth:0 PROPFIND
 * on "/" (the current-user-principal query every CalDAV client
 * starts with) and the /.well-known/caldav|carddav collections
 * belong to the combined tier in per-user mode, where the core
 * synthesizes home-sets into the caller's vdir principal
 * namespace. Depth:1 "/" stays a files listing on the delegate,
 * and the well-known redirect is answered earlier on the loop
 * thread. */
static bool davh2o_is_discovery_request(const dav_job_t *job) {
    if (!job->req.method || !job->req.path)
        return false;
    if (strcmp(job->req.path, "/") == 0) {
        if (strcmp(job->req.method, "PROPFIND") != 0)
            return false;
        const char *dh = dav_request_header(&job->req, "Depth");
        return dh && strcmp(dh, "0") == 0;
    }
    return strcmp(job->req.path, "/.well-known/caldav") == 0 ||
           strcmp(job->req.path, "/.well-known/carddav") == 0;
}

static dav_store_t *davh2o_store_for_job(dav_job_t *job) {
    if (!g_h2o->fs_multi || !job->principal[0])
        return g_h2o->store;
    if (davh2o_is_principal_path(job->req.path) || davh2o_is_discovery_request(job))
        return g_h2o->store; /* CalDAV/CardDAV tier (combined/vdir) */
    dav_err_t e = DAV_OK;
    dav_store_t *st = dav_fs_multi_for_user(g_h2o->fs_multi, job->principal, &e);
    if (!st) {
        davh2o_logf(DAVLOG_DEBUG, "per-user files: no delegate for principal=%s err=%d",
                    job->principal, (int)e);
        return NULL;
    }
    return st;
}

/* Nextcloud store_for_owner callback (anonymous public links):
 * resolve a grant owner's delegate from the per-user registry.
 * ud is the davh2o_ctx_t (see davh2o_serve). Returns a borrowed
 * registry-owned delegate, or NULL (handler answers 404). */
static dav_store_t *davh2o_store_for_owner(void *ud, const char *owner) {
    davh2o_ctx_t *ctx = (davh2o_ctx_t *)ud;
    if (!ctx || !ctx->fs_multi || !owner || !owner[0])
        return NULL;
    dav_err_t e = DAV_OK;
    dav_store_t *st = dav_fs_multi_for_user(ctx->fs_multi, owner, &e);
    if (!st)
        davh2o_logf(DAVLOG_DEBUG, "per-user files: no delegate for grant owner=%s err=%d", owner,
                    (int)e);
    return st;
}

static void job_execute(dav_job_t *job) {
    dav_response_t *resp = &job->resp;
    const char *auth_result = "none";
    job->principal[0] = '\0';
    job->auth_ok = false;
    bool auth_failed = false;
    bool auth_unavailable = false;
#ifdef ALLDAV_HAVE_LIBCRYPTO
    /* Client discovery (/.well-known/nextcloud, /status.php, the OCS
     * capabilities document) is answered anonymously, like the
     * reference server answers /status.php: stock clients probe it
     * before they have credentials. Only the discovery endpoints
     * and live public-link tokens bypass the auth gate; everything
     * else still requires auth. */
    if (g_h2o->nextcloud_enabled &&
        (dav_nextcloud_is_discovery_request(job->public_path ? job->public_path : "",
                                            &g_h2o->nc_options) ||
         dav_nextcloud_is_public_request(job->public_path ? job->public_path : "",
                                         &g_h2o->nc_options) ||
         dav_nextcloud_is_login_flow_request(job->public_path ? job->public_path : "",
                                             &g_h2o->nc_options))) {
        {
            dav_err_t nce =
                dav_nextcloud_dispatch(g_h2o->store, &job->req, &g_h2o->nc_options, resp);
            if (nce == DAV_ERR_NOSUPP)
                davh2o_logf(DAVLOG_DEBUG,
                            "unknown route peer=%s method=%s path=%.128s layer=nextcloud-anon",
                            job->peer, job->req.method ? job->req.method : "-",
                            job->public_path ? job->public_path
                                             : (job->req.path ? job->req.path : "-"));
            else if (nce != DAV_OK)
                davh2o_logf(
                    DAVLOG_DEBUG,
                    "dispatch error peer=%s method=%s path=%.128s layer=nextcloud-anon err=%d",
                    job->peer, job->req.method ? job->req.method : "-",
                    job->public_path ? job->public_path : (job->req.path ? job->req.path : "-"),
                    (int)nce);
        }
        if (resp->status == 404 && job->public_path &&
            strstr(job->public_path, "/index.php/login/v2/flow/") != NULL)
            davh2o_logf(DAVLOG_DEBUG, "login flow lookup miss path=%.64s...", job->public_path);
        if (resp->status == 0)
            davh2o_logf(
                DAVLOG_DEBUG,
                "no status from dispatch peer=%s method=%s path=%.128s layer=nextcloud-anon",
                job->peer, job->req.method ? job->req.method : "-",
                job->public_path ? job->public_path : (job->req.path ? job->req.path : "-"));
        job->executed = true;
        for (size_t i = 0; i < resp->nheaders; i++) {
            if (strcasecmp(resp->headers[i].name, "Content-Length") == 0) {
                job->core_clen = strtoll(resp->headers[i].value, NULL, 10);
                break;
            }
        }
        return;
    }
#endif
    if (auth_enabled()) {
        char cand[256];
        cand[0] = '\0';
        basic_user_of(&job->req, cand, sizeof(cand));
        auth_outcome_t oc = auth_try(&job->req, job->principal, sizeof(job->principal));
        if (oc == AUTH_OK) {
            auth_result = "ok";
            job->auth_ok = true;
            rl_reset(job->peer, cand);
        } else if (oc == AUTH_UNAVAILABLE) {
            char ubuf[272];
            snprintf(ubuf, sizeof(ubuf), "%s", cand[0] ? cand : "-");
            log_sanitise(ubuf);
            davh2o_logf(DAVLOG_DEBUG, "auth backend unavailable peer=%s user=%s", job->peer, ubuf);
            auth_result = "fail";
            auth_unavailable = true;
        } else {
            auth_result = "fail";
            auth_failed = true;
            job->auth_delay_ms = rl_fail(job->peer, cand);
        }
    }
    /* Per-user files: resolve the delegate for the authenticated
     * principal once auth succeeds (identity, never the URL,
     * selects the tree). A principal whose name cannot be a
     * directory segment fails closed here: no delegate, no
     * dispatch. Unauthenticated/open requests keep the shared
     * store (per-user mode cannot be configured without auth). */
    dav_store_t *dispatch_store = g_h2o->store;
    bool per_user_denied = false;
    if (strcmp(auth_result, "ok") == 0 && g_h2o->fs_multi && job->principal[0] &&
        !davh2o_is_principal_path(job->req.path) && !davh2o_is_discovery_request(job)) {
        dispatch_store = davh2o_store_for_job(job);
        if (!dispatch_store)
            per_user_denied = true;
    }
    if (auth_unavailable) {
        resp->status = 503;
        dav_response_set_header(resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
    } else if (auth_failed) {
        resp->status = 401;
        dav_response_set_header(resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
    } else if (per_user_denied ||
               (strcmp(auth_result, "ok") == 0 && g_h2o->rights_mode != DAVRIGHTS_OFF &&
                !rights_allows_request(&job->req, job->principal))) {
        /* Per-user delegate refusal (unusable principal name) and
         * rights denial share the plain 403 answer. */
        resp->status = 403;
    } else {
        /* Stamp the authenticated principal for core quota
           accounting (the job req is fresh from dav_request_init,
           so principal starts NULL). */
        if (job->principal[0]) {
            free(job->req.principal);
            job->req.principal = strdup(job->principal);
        }
#ifdef ALLDAV_HAVE_LIBCRYPTO
        if (g_h2o->nextcloud_enabled && dav_nextcloud_is_request(&g_h2o->nc_options, &job->req)) {
            dav_store_t *nc_store = dispatch_store;
#ifdef ALLDAV_HAVE_LIBCRYPTO
            /* Nextcloud alias routes (calendars/addressbooks/
             * principals) address the vdir tier, not the files
             * delegate: keep them on the shared/combined store.
             * The nc_options store resolver (public links)
             * resolves owner delegates separately. */
            if (dav_nextcloud_is_alias_request(&g_h2o->nc_options, &job->req))
                nc_store = g_h2o->store;
#endif
            dav_err_t nce = dav_nextcloud_dispatch(nc_store, &job->req, &g_h2o->nc_options, resp);
            if (nce == DAV_ERR_NOSUPP) {
                /* Route matched the Nextcloud surface at the gate
                 * but declined at dispatch: an unknown sub-route.
                 * resp->status is untouched (0), so the wire/log
                 * status defaults to 500 - flag it here so debug
                 * logs can tell it from a real server error. */
                davh2o_logf(
                    DAVLOG_DEBUG, "unknown route peer=%s method=%s path=%.128s layer=nextcloud",
                    job->peer, job->req.method ? job->req.method : "-",
                    job->public_path ? job->public_path : (job->req.path ? job->req.path : "-"));
            } else if (nce != DAV_OK) {
                davh2o_logf(DAVLOG_DEBUG,
                            "dispatch error peer=%s method=%s path=%.128s layer=nextcloud err=%d",
                            job->peer, job->req.method ? job->req.method : "-",
                            job->public_path ? job->public_path
                                             : (job->req.path ? job->req.path : "-"),
                            (int)nce);
            }
        } else
#endif
        {
            dav_err_t ce = dav_dispatch(dispatch_store, &job->req, g_h2o->mount, resp);
            if (ce == DAV_ERR_NOSUPP) {
                /* Core dispatch declines only on invalid input here
                 * (unknown methods answer 405 in-band); log it so a
                 * future decline path is visible at debug level. */
                davh2o_logf(DAVLOG_DEBUG, "unknown route peer=%s method=%s path=%.128s layer=dav",
                            job->peer, job->req.method ? job->req.method : "-",
                            job->public_path ? job->public_path
                                             : (job->req.path ? job->req.path : "-"));
            } else if (ce != DAV_OK) {
                davh2o_logf(
                    DAVLOG_DEBUG, "dispatch error peer=%s method=%s path=%.128s layer=dav err=%d",
                    job->peer, job->req.method ? job->req.method : "-",
                    job->public_path ? job->public_path : (job->req.path ? job->req.path : "-"),
                    (int)ce);
            }
        }
    }
    /* Dispatch left no status: install_response would default
     * the wire/log status to 500, reading as a server error.
     * Flag the real cause at debug level (declined route, or a
     * handler that returned without answering). */
    if (!auth_unavailable && !auth_failed && resp->status == 0) {
        bool rights_denied = strcmp(auth_result, "ok") == 0 &&
                             g_h2o->rights_mode != DAVRIGHTS_OFF &&
                             !rights_allows_request(&job->req, job->principal);
        if (!rights_denied)
            davh2o_logf(DAVLOG_DEBUG,
                        "no status from dispatch peer=%s method=%s path=%.128s layer=dispatch",
                        job->peer, job->req.method ? job->req.method : "-",
                        job->public_path ? job->public_path
                                         : (job->req.path ? job->req.path : "-"));
    }
    job->executed = true;
    /* Capture the core Content-Length for HEAD responses (see the
     * completion callback; duplicated there for the loop thread). */
    for (size_t i = 0; i < resp->nheaders; i++) {
        if (strcasecmp(resp->headers[i].name, "Content-Length") == 0) {
            job->core_clen = strtoll(resp->headers[i].value, NULL, 10);
            break;
        }
    }
}

/* Pool-clear hook for the cancellation latch (loop thread):
 * fired when h2o_mem_clear_pool releases the latch chunk's
 * reference count - for a handed-off request that is when the
 * request is disposed (client gone, or response finished).
 * Mark the job cancelled (if it was not already delivered,
 * in which case the loop thread detached the latch first and
 * this no-ops) and drop the latch's job reference.
 *
 * Lifetime: h2o_mem_alloc_shared(&req->pool, ...) starts the
 * chunk at refcount 1 and links it to the pool; clear_pool
 * releases once. We addref once at enqueue (the job's latch
 * reference) and release it in job_detach_latch... - simpler:
 * the job's latch ref is dropped exactly once, either here
 * (pool cleared first) or in job_detach_latch (delivered
 * first), guarded by c->job being non-NULL in exactly one of
 * them. The chunk itself is freed by h2o when its total
 * refcount reaches zero, which happens at the later of the
 * two releases; both releases happen on the loop thread. */
static void job_cancel_dispose(void *p) {
    dav_job_cancel_t *c = (dav_job_cancel_t *)p;
    dav_job_t *job = c->job;
    c->job = NULL;
    if (job) {
        job->cancelled = true;
        job->cancel_latch_job = NULL;
        /* A pending backoff hold for this job must not fire
         * into freed memory: unlink it (loop thread only, same
         * thread as pool clear), then deliver the discard
         * immediately instead of waiting for the timer. */
        if (job->timer_armed) {
            h2o_timer_unlink(&job->delay_timer);
            job->timer_armed = false;
            /* deliver now: logs, detaches (already NULL), drops refs */
            const char *auth_result = job->auth_ok ? "ok" : (auth_enabled() ? "fail" : "none");
            int status = job->resp.status ? job->resp.status : 500;
            note_request(job->peer, job->method, job->logpath, status, 0, auth_result,
                         job->auth_ok ? job->principal : NULL);
            /* pending was already decremented in on_job_complete
             * (or never incremented on the inline path). */
            job_unref(job); /* loop ref */
        }
        job_unref(job); /* latch ref */
    }
}

/* Completion callback: runs on the owning loop thread with the
 * job's result ready. Installs the response exactly as the
 * synchronous path did (headers, content-length, generator,
 * access log), then frees the job. If the request was
 * cancelled while executing, the result is discarded. */
static void install_response(h2o_req_t *req, dav_response_t *resp, long long core_clen,
                             const char *peer, const char *method, char *logpath,
                             const char *auth_result, const char *principal);

/* Deliver a completed job on its loop thread: install the
 * response (unless cancelled) and drop the loop/latch refs.
 * Shared by the completion callback and the backoff timer. */
static void job_deliver(dav_job_t *job) {
    const char *auth_result = job->auth_ok ? "ok" : (auth_enabled() ? "fail" : "none");
    const char *principal = job->auth_ok ? job->principal : NULL;
    if (job->cancelled || !job->h2o_req) {
        int status = job->resp.status ? job->resp.status : 500;
        note_request(job->peer, job->method, job->logpath, status, 0, auth_result, principal);
        job_detach_latch(job); /* no-op if already cancelled */
        job_unref(job);        /* loop ref */
        return;
    }
    install_response(job->h2o_req, &job->resp, job->core_clen, job->peer, job->method, job->logpath,
                     auth_result, principal);
    job_detach_latch(job);
    job_unref(job); /* loop ref */
}

/* Backoff hold expired (loop thread): deliver the 401 now. */
static void on_auth_delay(h2o_timer_t *timer) {
    dav_job_t *job = H2O_STRUCT_FROM_MEMBER(dav_job_t, delay_timer, timer);
    job->timer_armed = false;
    if (job->cancelled) {
        job_deliver(job); /* discards + logs */
        return;
    }
    job_deliver(job);
}

static void on_job_complete(h2o_multithread_receiver_t *receiver, h2o_linklist_t *messages) {
    (void)receiver;
    while (!h2o_linklist_is_empty(messages)) {
        dav_job_t *job = H2O_STRUCT_FROM_MEMBER(dav_job_t, msg, messages->next);
        h2o_linklist_unlink(&job->msg.link);
        jobq_done();
        atomic_fetch_add_explicit(&g_h2o->n_jobs_done, 1, memory_order_relaxed);
        if (!job->cancelled && job->auth_delay_ms > 0) {
            /* Response-delay backoff: hold the finished 401 on
             * this loop's timer. The job (and its latch) stays
             * alive; a disconnect sets cancelled and the timer
             * fire discards it. The timer is unlinked on pool
             * clear via the latch dispose path below... timers
             * are loop-owned and the pool clear runs on this
             * same thread, so unlink here if cancelled first. */
            job->delay_timer.cb = on_auth_delay;
            job->timer_armed = true;
            h2o_timer_link(job->loopw->loop, job->auth_delay_ms, &job->delay_timer);
            continue;
        }
        job_deliver(job);
    }
}

/* Job worker thread: pop jobs, execute, post the completion to
 * the owning loop's receiver. tls_worker points at this worker's
 * embedded header so auth_try finds its LDAP handle. */
static void *job_worker_main(void *arg) {
    dav_job_worker_t *jw = (dav_job_worker_t *)arg;
    tls_worker = &jw->hdr;
#ifdef ALLDAV_HAVE_LDAP
    if (g_h2o->ldap_cfg) {
        ad_ldap_err_t le = ad_ldap_open(g_h2o->ldap_cfg, &jw->hdr.ldap);
        if (le != AD_LDAP_OK)
            davh2o_logf(DAVLOG_WARN,
                        "job worker LDAP open failed (%d); LDAP auth unavailable on this thread",
                        (int)le);
    }
#endif
    for (;;) {
        dav_job_t *job = jobq_pop();
        if (!job)
            break;
        atomic_fetch_add_explicit(&job->refcnt, 1, memory_order_acq_rel); /* worker ref */
        job_execute(job);
        h2o_multithread_send_message(&job->loopw->receiver, &job->msg);
        job_unref(job); /* worker ref; loop+latch refs remain */
        /* The loop thread frees the job at delivery and
         * decrements `pending` there (see on_job_complete). */
    }
#ifdef ALLDAV_HAVE_LDAP
    if (jw->hdr.ldap) {
        ad_ldap_close(jw->hdr.ldap);
        jw->hdr.ldap = NULL;
    }
#endif
    return NULL;
}

/* Install a finished dav_response_t on a live request and
 * stream it (loop thread). Shared by the completion callback
 * and the inline fallback path. resp is consumed (ownership
 * moves to the generator). auth_result/principal feed the
 * access log exactly as the pre-handoff synchronous path did. */
static void install_response(h2o_req_t *req, dav_response_t *resp, long long core_clen,
                             const char *peer, const char *method, char *logpath,
                             const char *auth_result, const char *principal) {
    int status = resp->status ? resp->status : 500;
    req->res.status = status;
    {
        const char *rs = resp->reason ? resp->reason : dav_reason_for_status(status);
        req->res.reason = h2o_strdup(&req->pool, rs, strlen(rs)).base;
    }
    /* h2o emits Content-Length itself from res.content_length;
       the core's header would duplicate it (neon rejects that).
       core_clen (captured by the executor) covers HEAD. */
    for (size_t i = 0; i < resp->nheaders; i++) {
        if (strcasecmp(resp->headers[i].name, "Content-Length") == 0)
            continue;
        if (strcasecmp(resp->headers[i].name, "Connection") == 0)
            continue;
        char *lname =
            h2o_strdup(&req->pool, resp->headers[i].name, strlen(resp->headers[i].name)).base;
        for (char *q = lname; *q; q++)
            if (*q >= 'A' && *q <= 'Z')
                *q = (char)(*q - 'A' + 'a');
        h2o_add_header_by_str(&req->pool, &req->res.headers, lname, strlen(lname), 1,
                              resp->headers[i].name, resp->headers[i].value,
                              strlen(resp->headers[i].value));
    }
    /* Alt-Svc: advertise HTTP/3 on this port for TCP-carried
     * responses (HTTP/1.1, HTTP/2). On HTTP/3 responses the
     * header is harmless but pointless; h2o_req_t has no cheap
     * protocol discriminator here, so it is sent unconditionally
     * when enabled. ALPN h3 is only negotiated on QUIC. */
    if (g_h2o->http3_enabled) {
        char altbuf[64];
        snprintf(altbuf, sizeof(altbuf), "h3=\":%ld\"", g_h2o->port);
        /* add_header stores the value by pointer: pool-copy it. */
        h2o_iovec_t altval = h2o_strdup(&req->pool, altbuf, strlen(altbuf));
        h2o_add_header_by_str(&req->pool, &req->res.headers, H2O_STRLIT("alt-svc"), 1, "alt-svc",
                              altval.base, altval.len);
    }
    adapter_gen_t *ag = make_generator(req, resp);
    if (!ag) {
        req->res.status = 500;
        h2o_send_inline(req, "", 0);
        dav_response_free(resp);
        note_request(peer, method, logpath, 500, 0, auth_result,
                     strcmp(auth_result, "ok") == 0 ? principal : NULL);
        return;
    }
    if (ag->fd >= 0)
        req->res.content_length = (size_t)ag->resp.file_len;
    else if (ag->resp.body.len > 0)
        req->res.content_length = ag->resp.body.len;
    else if (core_clen > 0)
        req->res.content_length = (size_t)core_clen;
    else
        req->res.content_length = 0;
    note_request(peer, method, logpath, status, (uint64_t)req->res.content_length, auth_result,
                 strcmp(auth_result, "ok") == 0 ? principal : NULL);
    h2o_start_response(req, &ag->gen);
    gen_proceed(&ag->gen, req);
}

/* One request, loop thread. Classification (path sanity,
 * /metrics shortcut, cheap auth gating) happens here; the
 * expensive work (credential verification, rights, dispatch)
 * runs on a job worker against a deep copy. Returns 0 with
 * the response either already sent (inline paths) or pending
 * in h2o's deferred state (handed off: on_req returns without
 * h2o_start_response, and on_job_complete installs the plan
 * when the worker posts back - the status.c/proxy pattern). */
/* ---- PUT request streaming (DESIGN Sec. 4) -------------------
 * For PUTs (and only PUTs - every other method's body is parsed
 * whole by the core), the handler opts into h2o request
 * streaming: on_req runs at the first body fragment with
 * req->proceed_req set, installs write_req.cb to spool chunks
 * to a temp file, and pulls more via proceed_req. At end of
 * stream the spool fd moves into the job (dav_request_t.body_fd)
 * and the normal handoff/dispatch path runs - the loop thread
 * never held the body in RAM beyond one chunk, and job workers
 * write it via write_new_fd. The spool is unlinked on job free.
 * Flow control is h2o's: we pull exactly one chunk per
 * proceed_req call, so a slow disk backpressures the client.
 * The protocol-layer entity cap still applies (h2o enforces
 * max_request_entity_size in streaming mode too), so the total
 * stays bounded by [limits] max_body_bytes + 1 as before; the
 * adapter check below remains the logged 413. */

typedef struct {
    h2o_req_t *req;
    dav_job_t *job;
    int fd;
    char path[512];
    uint64_t total;
    bool failed;
    /* true: hand the spool fd to the core (streamed PUT).
     * false: materialize the spool into a memory body at finish
     * and take the buffered submit tail with identical semantics. */
    bool stream_fd;
    /* classification state carried from dav_on_req to spool_finish */
    dav_request_t dreq;
    char *public_path; /* unstripped public path (norm), or NULL */
    char *body_copy;   /* NULL in streaming mode */
    char peer[64];
    char method[32];
    char logpath[DAV_MAX_PATH];
    bool handoff;
    davh2o_worker_t *loopw;
} dav_spool_t;

static void spool_close_unlink(dav_spool_t *sp) {
    if (sp->fd >= 0) {
        close(sp->fd);
        sp->fd = -1;
        unlink(sp->path);
    }
}

/* Pool-dispose for the spool chunk: runs on the loop thread when
 * the request pool clears (client gone, or response finished).
 * If the spool was never handed to a job, close+unlink it here;
 * ownership check is sp->job's body_fd: once handed over, the
 * job owns the fd and its path (job_free unlinks). */
static void spool_dispose(void *p) {
    dav_spool_t *sp = (dav_spool_t *)p;
    dav_request_free(&sp->dreq);
    free(sp->public_path);
    free(sp->body_copy);
    spool_close_unlink(sp);
    /* sp itself is shared-chunk memory freed by h2o after us. */
}

static int spool_finish(dav_spool_t *sp);
static int spool_submit(dav_spool_t *sp);

/* write_req callback (loop thread): req->entity holds the
 * current fragment. Consume it, then pull the next fragment
 * via proceed_req (never re-entered until we do). */
static int spool_write_req(void *ctx, int is_end_stream) {
    dav_spool_t *sp = (dav_spool_t *)ctx;
    h2o_req_t *req = sp->req;
    if (sp->failed) {
        spool_close_unlink(sp);
        return -1;
    }
    if (req->entity.len > 0) {
        const char *p = req->entity.base;
        size_t left = req->entity.len;
        while (left > 0) {
            ssize_t w = write(sp->fd, p, left);
            if (w < 0) {
                if (errno == EINTR)
                    continue;
                sp->failed = true;
                spool_close_unlink(sp);
                return -1;
            }
            p += w;
            left -= (size_t)w;
        }
        sp->total += req->entity.len;
    }
    if (is_end_stream) {
        req->write_req.cb = NULL;
        req->proceed_req = NULL;
        return spool_finish(sp);
    }
    req->proceed_req(req, NULL);
    return 0;
}

/* End of streamed body (loop thread): run the body-dependent
 * tail of dav_on_req - adapter cap check, job alloc, latch,
 * handoff or inline execute - with the spool fd as the body. */
static int spool_finish(dav_spool_t *sp) {
    h2o_req_t *req = sp->req;
    long cap = atomic_load_explicit(&g_h2o->max_body_bytes, memory_order_relaxed);
    if (sp->total > (uint64_t)cap) {
        dav_response_t resp;
        dav_response_init(&resp);
        resp.status = 413;
        spool_close_unlink(sp);
        install_response(req, &resp, -1, sp->peer, sp->method, sp->logpath,
                         auth_enabled() ? "fail" : "none", NULL);
        return 0;
    }
    /* Body-accounting invariants, checked before any dispatch: the
     * spool must hold exactly the bytes accounted from fragments,
     * and a declared Content-Length (when the framing carries one)
     * must match that total. A mismatch is a framing/accounting
     * divergence; storing the body anyway would corrupt the
     * resource under a success status. */
    {
        struct stat st = {0};
        bool fd_bad = sp->fd < 0 || fstat(sp->fd, &st) != 0 || (uint64_t)st.st_size != sp->total;
        bool cl_bad = req->content_length != SIZE_MAX && (uint64_t)req->content_length != sp->total;
        if (fd_bad || cl_bad) {
            davh2o_logf(DAVLOG_WARN,
                        "spool length mismatch path=%s accounted=%llu ondisk=%lld declared_cl=%lld",
                        sp->logpath, (unsigned long long)sp->total,
                        fd_bad ? -1LL : (long long)st.st_size,
                        req->content_length == SIZE_MAX ? -1LL : (long long)req->content_length);
            dav_response_t resp;
            dav_response_init(&resp);
            resp.status = cl_bad && !fd_bad ? 400 : 500;
            spool_close_unlink(sp);
            install_response(req, &resp, -1, sp->peer, sp->method, sp->logpath,
                             auth_enabled() ? "fail" : "none", NULL);
            return 0;
        }
    }
    if (!sp->stream_fd) {
        /* Materialize: read the spool back (already cap-checked
         * above) into the owned memory body the buffered tail
         * expects, then submit exactly like a completed-entity
         * request. Pool dispose frees the leftovers on the
         * early-out paths below. */
        char *copy = NULL;
        if (sp->total > 0) {
            copy = malloc((size_t)sp->total);
            if (!copy) {
                req->res.status = 500;
                req->res.reason = "Internal Server Error";
                h2o_send_inline(req, "", 0);
                note_request(sp->peer, sp->method, sp->logpath, 500, 0, "none", NULL);
                return 0;
            }
            size_t off = 0;
            bool bad = false;
            while (off < (size_t)sp->total) {
                ssize_t r = pread(sp->fd, copy + off, (size_t)sp->total - off, (off_t)off);
                if (r < 0) {
                    if (errno == EINTR)
                        continue;
                    bad = true;
                    break;
                }
                if (r == 0) {
                    bad = true;
                    break;
                }
                off += (size_t)r;
            }
            if (bad) {
                free(copy);
                req->res.status = 500;
                req->res.reason = "Internal Server Error";
                h2o_send_inline(req, "", 0);
                note_request(sp->peer, sp->method, sp->logpath, 500, 0, "none", NULL);
                return 0;
            }
        }
        spool_close_unlink(sp);
        sp->path[0] = '\0';
        sp->body_copy = copy;
        sp->dreq.body = copy;
        sp->dreq.body_len = (size_t)sp->total;
        sp->dreq.has_body = sp->total > 0;
        sp->dreq.body_fd = -1;
        /* Cheap rate-limit gate, for parity with the buffered
         * tail (streamed PUTs had their gate at spool entry). */
        if (auth_enabled()) {
            char cand[256];
            cand[0] = '\0';
            basic_user_of(&sp->dreq, cand, sizeof(cand));
            long ra_secs = 0;
            if (rl_limited(sp->peer, cand, &ra_secs)) {
                davh2o_logf(DAVLOG_WARN, "auth rate limited peer=%s user=%s retry_after=%ld",
                            sp->peer, cand[0] ? cand : "-", ra_secs);
                dav_response_t resp;
                dav_response_init(&resp);
                char ra[32];
                snprintf(ra, sizeof(ra), "%ld", ra_secs);
                resp.status = 429;
                dav_response_set_header(&resp, "Retry-After", ra);
                dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
                atomic_fetch_add_explicit(&g_h2o->n_rate_limited, 1, memory_order_relaxed);
                install_response(req, &resp, -1, sp->peer, sp->method, sp->logpath, "fail", NULL);
                return 0;
            }
        }
        return spool_submit(sp);
    }
    sp->dreq.body = NULL;
    sp->dreq.body_len = (size_t)sp->total;
    sp->dreq.has_body = true;
    sp->dreq.body_fd = sp->fd;
    return spool_submit(sp);
}

/* Shared submit tail (loop thread): move the prepared request
 * into a job and execute inline or hand off. Used by the
 * buffered path (body_copy owned by caller state) and the
 * streamed path (body_fd + spool path). On entry:
 * - sp->dreq is fully prepared (path, headers, body/body_fd)
 * - sp->body_copy is the buffered copy (or NULL streamed)
 * - sp->{peer,method,logpath,handoff,loopw,req} are set
 * Returns 0 with the response installed/sent or deferred. */
static int spool_submit(dav_spool_t *sp) {
    h2o_req_t *req = sp->req;
    dav_request_t *dreq = &sp->dreq;
    dav_job_t *job = job_alloc();
    if (!job) {
        dav_request_free(dreq);
        free(sp->public_path);
        sp->public_path = NULL;
        free(sp->body_copy);
        sp->body_copy = NULL;
        spool_close_unlink(sp);
        req->res.status = 500;
        req->res.reason = "Internal Server Error";
        h2o_send_inline(req, "", 0);
        note_request(sp->peer, sp->method, sp->logpath, 500, 0, "none", NULL);
        return 0;
    }
    /* Move (not copy) the prepared request into the job. */
    job->req = *dreq;
    memset(dreq, 0, sizeof(*dreq));
    dreq->body_fd = -1;
    snprintf(job->peer, sizeof(job->peer), "%s", sp->peer);
    snprintf(job->logpath, sizeof(job->logpath), "%s", sp->logpath);
    snprintf(job->method, sizeof(job->method), "%s", sp->method);
    job->h2o_req = req;
    job->loopw = sp->loopw;
    /* The job owns body_copy / spool fd+path from here. */
    job->public_path = sp->public_path;
    sp->public_path = NULL;
    job->body_copy = sp->body_copy;
    sp->body_copy = NULL;
    snprintf(job->spool_path, sizeof(job->spool_path), "%s", sp->path);
    job->spool_fd = sp->fd;
    sp->fd = -1;
    sp->path[0] = '\0';

    if (!sp->handoff) {
        {
            dav_job_cancel_t *latch =
                h2o_mem_alloc_shared(&req->pool, sizeof(*latch), job_cancel_dispose);
            latch->job = job;
            job->cancel_latch_job = &latch->job;
            h2o_mem_addref_shared(latch);
        }
        job_execute(job);
        if (job->auth_delay_ms > 0) {
            job->delay_timer.cb = on_auth_delay;
            job->timer_armed = true;
            h2o_timer_link(sp->loopw->loop, job->auth_delay_ms, &job->delay_timer);
            return 0;
        }
        const char *auth_result = job->auth_ok ? "ok" : (auth_enabled() ? "fail" : "none");
        install_response(req, &job->resp, job->core_clen, job->peer, job->method, job->logpath,
                         auth_result, job->auth_ok ? job->principal : NULL);
        job_detach_latch(job);
        job_unref(job);
        return 0;
    }

    {
        dav_job_cancel_t *latch =
            h2o_mem_alloc_shared(&req->pool, sizeof(*latch), job_cancel_dispose);
        latch->job = job;
        job->cancel_latch_job = &latch->job;
        h2o_mem_addref_shared(latch);
    }

    if (!jobq_try_push(job)) {
        davh2o_logf(DAVLOG_WARN, "job queue full, rejecting request");
        atomic_fetch_add_explicit(&g_h2o->n_jobs_rejected, 1, memory_order_relaxed);
        dav_response_t resp;
        dav_response_init(&resp);
        resp.status = 503;
        dav_response_set_header(&resp, "Retry-After", "1");
        dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
        job_detach_latch(job);
        install_response(req, &resp, -1, sp->peer, sp->method, sp->logpath,
                         auth_enabled() ? "fail" : "none", NULL);
        job_unref(job);
        return 0;
    }
    return 0; /* deferred: on_job_complete installs the plan */
}

static int dav_on_req(h2o_handler_t *self, h2o_req_t *req) {
    (void)self;
    dav_request_t dreq;
    dav_request_init(&dreq);
    dreq.method = h2o_strdup(&req->pool, req->method.base, req->method.len).base;
    /* path: req->path is unnormalised abs-path; use path_normalized when
       available (no dot segments, no query) else raw path minus query. */
    h2o_iovec_t pvec = req->path_normalized.base ? req->path_normalized : req->path;
    size_t plen = pvec.len;
    for (size_t i = 0; i < plen; i++) {
        if (pvec.base[i] == '?') {
            plen = i;
            break;
        }
    }
    char norm[DAV_MAX_PATH];
    if (plen >= sizeof(norm)) {
        dav_request_free(&dreq);
        req->res.status = 414;
        req->res.reason = "URI Too Long";
        h2o_send_inline(req, "", 0);
        {
            char pbuf[DAV_MAX_PATH];
            snprintf(pbuf, sizeof(pbuf), "%.*s",
                     (int)(plen < sizeof(pbuf) - 1 ? plen : sizeof(pbuf) - 1), pvec.base);
            char peer0[64];
            bool pl0 = false;
            peer_string(req, peer0, sizeof(peer0), &pl0);
            note_request(peer0, dreq.method ? dreq.method : "", pbuf, 414, 0, "none", NULL);
        }
        return 0;
    }
    memcpy(norm, pvec.base, plen);
    norm[plen] = '\0';

    /* Observability: effective peer (PROXY-aware) for the access
     * log and the loopback gate on /metrics. */
    char peer[64];
    bool peer_loop = false;
    peer_string(req, peer, sizeof(peer), &peer_loop);
    const char *req_method = dreq.method;

    /* /metrics: exact root-relative path, GET only, loopback peer
     * only. Anything else falls through to normal dispatch (no
     * existence leak for remote callers). */
    if (atomic_load_explicit(&g_h2o->metrics_enabled, memory_order_relaxed) && peer_loop &&
        strcmp(norm, "/metrics") == 0 && strcmp(req_method, "GET") == 0) {
        serve_metrics(req);
        char mpath[DAV_MAX_PATH];
        snprintf(mpath, sizeof(mpath), "%s", norm);
        note_request(peer, req_method, mpath, 200, 0, "none", NULL);
        return 0;
    }
    /* CalDAV/CardDAV discovery (RFC 6764/5397): /.well-known/caldav
     * and /.well-known/carddav at the public root redirect (307,
     * method-preserving) to the DAV mount root, where clients then
     * PROPFIND current-user-principal. Answered anonymously on the
     * loop thread like /metrics: discovery precedes credentials.
     * An optional trailing slash is accepted. */
    {
        size_t wl = strlen(norm);
        while (wl > 1 && norm[wl - 1] == '/')
            wl--;
        if ((wl == strlen("/.well-known/caldav") &&
             strncmp(norm, "/.well-known/caldav", wl) == 0) ||
            (wl == strlen("/.well-known/carddav") &&
             strncmp(norm, "/.well-known/carddav", wl) == 0)) {
            req->res.status = 307;
            req->res.reason = "Temporary Redirect";
            const char *mnt = g_h2o->mount;
            char loc[DAV_MAX_PATH + 2];
            snprintf(loc, sizeof(loc), "%s/", mnt[0] ? mnt : "");
            h2o_iovec_t locv = h2o_strdup(&req->pool, loc, strlen(loc));
            h2o_add_header_by_str(&req->pool, &req->res.headers, H2O_STRLIT("location"), 1,
                                  "location", locv.base, locv.len);
            h2o_send_inline(req, "", 0);
            char wpath[DAV_MAX_PATH];
            snprintf(wpath, sizeof(wpath), "%s", norm);
            note_request(peer, req_method, wpath, 307, 0, "none", NULL);
            return 0;
        }
    }
    /* dav paths are store-relative; norm is already decoded by h2o
       (path_normalized is percent-decoded). Treat it as the store path
       directly, modulo the mount prefix. */
    const char *store_path = norm;
    size_t ml = strlen(g_h2o->mount);
    if (ml > 0 && strncmp(norm, g_h2o->mount, ml) == 0 && (norm[ml] == '/' || norm[ml] == '\0'))
        store_path = norm[ml] ? norm + ml : "/";
    if (store_path[0] != '/') {
        /* re-root */
        memmove(norm + 1, store_path, strlen(store_path) + 1);
        norm[0] = '/';
        store_path = norm;
    }
    /* raw '#' in the request-target = fragment delimiter smuggled into
       the path (req->path is undecoded); %23 names stay legal. */
    if (memchr(req->path.base, '#', req->path.len) != NULL) {
        dav_request_free(&dreq);
        req->res.status = 400;
        req->res.reason = "Bad Request";
        h2o_send_inline(req, "", 0);
        note_request(peer, req_method, norm, 400, 0, "none", NULL);
        return 0;
    }
    dreq.path = strdup(store_path);
    /* Client discovery is matched against the full public path:
     * with a non-root DAV mount the store-relative path above has
     * already stripped it, and the discovery endpoints live at the
     * public root. Keep the unstripped public path for the
     * anonymous-discovery bypass in job_execute (the request path
     * stored here stays the store-relative one dispatch expects
     * for DAV); the bypass keys on the public form. */
    char *dreq_public_path = NULL;
#ifdef ALLDAV_HAVE_LIBCRYPTO
    if (g_h2o->nextcloud_enabled)
        dreq_public_path = strdup(norm);
    /* The query string is stripped above (the path form drops
     * "?..." entirely); the login-flow poll carries its token
     * there on the iOS client, and unified search carries its
     * term there too, so stamp it as an internal header for
     * the library (see NC_QUERY_HEADER). */
    if (g_h2o->nextcloud_enabled && req->query_at != SIZE_MAX && req->path.base &&
        req->query_at + 1 <= req->path.len && dav_nextcloud_wants_query(norm, &g_h2o->nc_options)) {
        char *q = h2o_strdup(&req->pool, req->path.base + req->query_at + 1,
                             req->path.len - req->query_at - 1)
                      .base;
        if (q)
            dav_request_set_header(&dreq, "X-Alldav-Query", q);
    }
#endif
    for (size_t i = 0; i < req->headers.size; i++) {
        h2o_header_t *hd = &req->headers.entries[i];
        char *name = h2o_strdup(&req->pool, hd->name->base, hd->name->len).base;
        char *value = h2o_strdup(&req->pool, hd->value.base, hd->value.len).base;
        dav_request_set_header(&dreq, name, value);
    }
    /* h2o consumes Host/:authority into req->authority instead of
     * leaving it in headers.entries; the discovery redirects and
     * login-flow URLs are built from the Host header downstream,
     * so stamp it back when the copy produced none. */
    if (req->authority.base && req->authority.len > 0 && !dav_request_header(&dreq, "Host")) {
        char *hv = h2o_strdup(&req->pool, req->authority.base, req->authority.len).base;
        if (hv)
            dav_request_set_header(&dreq, "Host", hv);
    }
    /* Early dispatch (req->proceed_req set): h2o invoked us with
     * the entity still incomplete - req->entity holds only the
     * first fragment and the rest arrives via write_req callbacks
     * as we pull with proceed_req. The buffered path below must
     * never run in this state: it would store the fragment as if
     * it were the whole body. So every early-dispatched request
     * spool-accumulates its full body first. At finish, plain
     * PUTs hand the spool fd to the core (DESIGN Sec. 4 streaming,
     * no RAM copy); everything else (other methods, Nextcloud
     * routes, CalDAV/CardDAV stores - dispatch inspects those
     * bodies) materializes the spool into a memory body and takes
     * the buffered tail with identical semantics. Completed-entity
     * requests (proceed_req NULL) skip spooling entirely. */
    if (req->proceed_req != NULL) {
        bool is_put = req_method && strcmp(req_method, "PUT") == 0;
        /* Rate-limit gate first (cheap, no body needed): a
         * limited PUT client never gets its upload spooled. */
        if (auth_enabled() && is_put) {
            char cand[256];
            cand[0] = '\0';
            basic_user_of(&dreq, cand, sizeof(cand));
            long ra_secs = 0;
            if (rl_limited(peer, cand, &ra_secs)) {
                dav_response_t resp;
                dav_response_init(&resp);
                char ra[32];
                snprintf(ra, sizeof(ra), "%ld", ra_secs);
                resp.status = 429;
                dav_response_set_header(&resp, "Retry-After", ra);
                dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
                atomic_fetch_add_explicit(&g_h2o->n_rate_limited, 1, memory_order_relaxed);
                dav_request_free(&dreq);
                char logpath[DAV_MAX_PATH];
                snprintf(logpath, sizeof(logpath), "%s", norm);
                install_response(req, &resp, -1, peer, req_method, logpath, "fail", NULL);
                return 0;
            }
        }
        dav_spool_t *sp = h2o_mem_alloc_shared(&req->pool, sizeof(*sp), spool_dispose);
        memset(sp, 0, sizeof(*sp));
        sp->req = req;
        sp->fd = -1;
        sp->dreq = dreq;
        memset(&dreq, 0, sizeof(dreq));
        dreq.body_fd = -1;
        sp->public_path = dreq_public_path;
        snprintf(sp->peer, sizeof(sp->peer), "%s", peer);
        snprintf(sp->method, sizeof(sp->method), "%s", req_method ? req_method : "");
        snprintf(sp->logpath, sizeof(sp->logpath), "%s", norm);
        sp->loopw = tls_worker;
        sp->handoff = g_h2o->njob_workers > 0 && sp->loopw && !sp->loopw->queue_failed;
        /* Streamed-fd representation only where the core consumes
         * a body_fd identically to a memory body: plain PUTs on
         * stores without scheduling collections. */
        sp->stream_fd = is_put &&
#ifdef ALLDAV_HAVE_LIBCRYPTO
                        !(g_h2o->nextcloud_enabled &&
                          dav_nextcloud_is_request(&g_h2o->nc_options, &sp->dreq)) &&
#endif
                        !(g_h2o->store->caps & (DAV_CAP_CALDAV | DAV_CAP_CARDDAV));
        /* spool temp file (unlinked at job free / dispose). The
           spool lives under the store root when known: /tmp may
           be a small tmpfs, which would cap real uploads far
           below [limits] max_body_bytes; the store filesystem is
           the one that must hold the bytes anyway. */
        {
            static _Atomic uint64_t spool_counter;
            uint64_t n = atomic_fetch_add_explicit(&spool_counter, 1, memory_order_relaxed);
            const char *sdir = g_h2o->spool_dir && g_h2o->spool_dir[0] ? g_h2o->spool_dir : NULL;
            if (!sdir) {
                const char *td = getenv("TMPDIR");
                sdir = td && td[0] ? td : P_tmpdir;
            }
            snprintf(sp->path, sizeof(sp->path), "%s/alldav-spool-%ld-%llu.XXXXXX", sdir,
                     (long)getpid(), (unsigned long long)n);
            int fd = mkstemp(sp->path);
            if (fd < 0) {
                dav_request_free(&sp->dreq);
                req->res.status = 500;
                req->res.reason = "Internal Server Error";
                h2o_send_inline(req, "", 0);
                note_request(peer, req_method, norm, 500, 0, "none", NULL);
                return 0;
            }
            sp->fd = fd;
        }
        /* first fragment already sits in req->entity (h2o copied
         * it before dispatching us); consume it now, then pull. */
        req->write_req.cb = spool_write_req;
        req->write_req.ctx = sp;
        if (spool_write_req(sp, 0) != 0)
            return 0; /* error already reported as stream failure */
        return 0;
    }
    /* Buffered-path cap check before allocating the owned copy.
     * h2o has already buffered this entity under its startup
     * protocol bound (adapter cap+1), so this does not bound the
     * protocol layer's own memory; it keeps the adapter from
     * duplicating an over-cap body and preserves the logged 413
     * (including after a SIGHUP reload lowers the cap below the
     * startup protocol bound). Bodies at or below the cap are
     * still subject to narrower downstream limits (XML input,
     * CalDAV/CardDAV resources, vdir members). */
    if (req->entity.len >
        (size_t)atomic_load_explicit(&g_h2o->max_body_bytes, memory_order_relaxed)) {
        dav_response_t resp;
        dav_response_init(&resp);
        resp.status = 413;
        dav_request_free(&dreq);
        free(dreq_public_path);
        char logpath[DAV_MAX_PATH];
        snprintf(logpath, sizeof(logpath), "%s", norm);
        install_response(req, &resp, -1, peer, req_method, logpath,
                         auth_enabled() ? "fail" : "none", NULL);
        return 0;
    }
    /* Buffered path: deep-copy the entity - the job outlives
     * this call, and req->entity dies with the request pool. */
    char *body_copy = NULL;
    if (req->entity.base && req->entity.len > 0) {
        body_copy = malloc(req->entity.len);
        if (!body_copy) {
            dav_request_free(&dreq);
            req->res.status = 500;
            req->res.reason = "Internal Server Error";
            h2o_send_inline(req, "", 0);
            note_request(peer, req_method, norm, 500, 0, "none", NULL);
            free(dreq_public_path);
            return 0;
        }
        memcpy(body_copy, req->entity.base, req->entity.len);
    }
    dreq.body = body_copy;
    dreq.body_len = req->entity.len;
    dreq.has_body = req->entity.base != NULL;

    /* Cheap auth gating on the loop thread: the rate limiter
     * short-circuit (429) must precede any verification cost,
     * and it needs only the attempted username. Verification
     * itself (Argon2 / LDAP bind) runs on the job worker. */
    long retry_after = 0;
    if (auth_enabled()) {
        char cand[256];
        cand[0] = '\0';
        basic_user_of(&dreq, cand, sizeof(cand));
        if (rl_limited(peer, cand, &retry_after)) {
            char ubuf[272];
            snprintf(ubuf, sizeof(ubuf), "%s", cand[0] ? cand : "-");
            log_sanitise(ubuf);
            davh2o_logf(DAVLOG_WARN, "auth rate limited peer=%s user=%s retry_after=%ld", peer,
                        ubuf, retry_after);
            dav_response_t resp;
            dav_response_init(&resp);
            char ra[32];
            snprintf(ra, sizeof(ra), "%ld", retry_after);
            resp.status = 429;
            dav_response_set_header(&resp, "Retry-After", ra);
            dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
            atomic_fetch_add_explicit(&g_h2o->n_rate_limited, 1, memory_order_relaxed);
            dav_request_free(&dreq);
            free(dreq_public_path);
            free(body_copy);
            char logpath[DAV_MAX_PATH];
            snprintf(logpath, sizeof(logpath), "%s", norm);
            install_response(req, &resp, -1, peer, req_method, logpath, "fail", NULL);
            return 0;
        }
    }
    /* Shared submit tail (also used by the streaming path). */
    {
        dav_spool_t sp_stack;
        memset(&sp_stack, 0, sizeof(sp_stack));
        sp_stack.req = req;
        sp_stack.fd = -1;
        sp_stack.dreq = dreq;
        memset(&dreq, 0, sizeof(dreq));
        dreq.body_fd = -1;
        sp_stack.body_copy = body_copy;
        sp_stack.public_path = dreq_public_path;
        snprintf(sp_stack.peer, sizeof(sp_stack.peer), "%s", peer);
        snprintf(sp_stack.method, sizeof(sp_stack.method), "%s", req_method ? req_method : "");
        snprintf(sp_stack.logpath, sizeof(sp_stack.logpath), "%s", norm);
        sp_stack.loopw = tls_worker;
        sp_stack.handoff =
            g_h2o->njob_workers > 0 && sp_stack.loopw && !sp_stack.loopw->queue_failed;
        return spool_submit(&sp_stack);
    }
}

/* ---------------- listener: plain / TLS / PROXY ----------------
 * Plain and TLS listeners follow upstream simple.c: an SSL_CTX in
 * accept_ctx makes h2o_accept run the handshake. When PROXY
 * protocol is enabled, accepted sockets first pass through a small
 * state machine that consumes a v1 (text) or v2 (binary) header
 * from sock->input before h2o_accept sees the connection. The
 * parsed source address replaces the socket peername (see
 * on_proxy_read), so logging and loopback checks downstream see
 * the real client; connections without a valid header are closed. */

typedef struct {
    unsigned char src[16]; /* network-order source address */
    int family;            /* AF_INET / AF_INET6 / AF_UNSPEC */
    size_t header_len;     /* bytes consumed (0 = not yet parsed) */
} proxy_state_t;

static const unsigned char PROXY_V2_SIG[12] = {'\r', '\n', '\r', '\n', '\0', '\r',
                                               '\n', 'Q',  'U',  'I',  'T',  '\n'};

static void proxy_close_and_free(h2o_socket_t *sock) {
    proxy_state_t *st = (proxy_state_t *)sock->data;
    sock->data = NULL;
    h2o_socket_read_stop(sock);
    h2o_socket_close(sock);
    free(st);
}

/* Try to parse a complete PROXY header from buf[0..len).
 * Returns header length > 0 on success, 0 = need more bytes,
 * -1 = invalid (close). Fills st (family/src) on success. */
static int proxy_try_parse(const unsigned char *buf, size_t len, proxy_state_t *st) {
    /* v2 needs at least the 12-byte signature + 4-byte fixed header */
    if (len >= 12 && memcmp(buf, PROXY_V2_SIG, 12) == 0) {
        if (len < 16)
            return 0;
        unsigned ver_cmd = buf[12];
        if ((ver_cmd & 0xF0) != 0x20)
            return -1;
        unsigned fam_proto = buf[13];
        unsigned fam = fam_proto & 0xF0;
        unsigned alen = ((unsigned)buf[14] << 8) | buf[15];
        if ((ver_cmd & 0x0F) == 0x00) { /* LOCAL: ignore address, accept */
            if (len < 16 + alen)
                return 0;
            st->family = AF_UNSPEC;
            st->header_len = 16 + alen;
            return (int)st->header_len;
        }
        if ((ver_cmd & 0x0F) != 0x01)
            return -1;
        size_t need = 16 + alen;
        if (fam == 0x10) { /* INET */
            if (alen < 12)
                return -1;
            if (len < need)
                return 0;
            memcpy(st->src, buf + 16, 4);
            st->family = AF_INET;
        } else if (fam == 0x20) { /* INET6 */
            if (alen < 36)
                return -1;
            if (len < need)
                return 0;
            memcpy(st->src, buf + 16, 16);
            st->family = AF_INET6;
        } else if (fam == 0x00) { /* UNSPEC */
            if (len < need)
                return 0;
            st->family = AF_UNSPEC;
        } else {
            return -1;
        }
        st->header_len = need;
        return (int)need;
    }
    /* v1 text form: "PROXY <proto> <src> <dst> <sport> <dport>\r\n" */
    if (len >= 5 && memcmp(buf, "PROXY", 5) == 0) {
        const unsigned char *crlf = memchr(buf, '\n', len);
        if (!crlf)
            return len > 107 ? -1 : 0;
        size_t hlen = (size_t)(crlf - buf) + 1;
        if (hlen > 107)
            return -1;
        char tmp[128];
        memcpy(tmp, buf, hlen);
        tmp[hlen] = '\0';
        char proto[16], src[64], dst[64];
        int sport = 0, dport = 0;
        /* NOLINTNEXTLINE(bugprone-unchecked-string-to-number-conversion) count checked */
        int nparsed = sscanf(tmp, "PROXY %15s %63s %63s %d %d", proto, src, dst, &sport, &dport);
        if (nparsed < 3)
            return -1;
        if (strcmp(proto, "UNKNOWN") == 0) {
            st->family = AF_UNSPEC;
        } else if (strcmp(proto, "TCP4") == 0) {
            struct in_addr a4;
            if (inet_pton(AF_INET, src, &a4) != 1)
                return -1;
            memcpy(st->src, &a4, 4);
            st->family = AF_INET;
        } else if (strcmp(proto, "TCP6") == 0) {
            struct in6_addr a6;
            if (inet_pton(AF_INET6, src, &a6) != 1)
                return -1;
            memcpy(st->src, &a6, 16);
            st->family = AF_INET6;
        } else {
            return -1;
        }
        st->header_len = hlen;
        return (int)hlen;
    }
    /* Neither signature: once we have 12 bytes we can decide; a short
     * prefix of either signature still needs more data. */
    if (len < 12) {
        static const char v1pfx[] = "PROXY";
        size_t k = 0;
        while (k < len && k < 5 && buf[k] == (unsigned char)v1pfx[k])
            k++;
        if (k == len)
            return 0; /* possible v1 prefix */
        if (len >= 5 && memcmp(buf, PROXY_V2_SIG, len) == 0)
            return 0; /* possible v2 prefix */
    }
    return -1;
}

static void on_proxy_read(h2o_socket_t *sock, const char *err) {
    if (err != NULL || !sock->input) {
        proxy_close_and_free(sock);
        return;
    }
    proxy_state_t *st = (proxy_state_t *)sock->data;
    if (!st) {
        h2o_socket_close(sock);
        return;
    }
    const unsigned char *buf = (const unsigned char *)sock->input->bytes;
    size_t len = sock->input->size;
    int r = proxy_try_parse(buf, len, st);
    /* The size bound applies to the PROXY header itself, not to
     * request bytes pipelined behind it in the same read: a
     * complete header is accepted however much follows it, and
     * only an incomplete header that already overruns the bound
     * is rejected. (Bounding the whole buffer dropped small PUTs
     * whose body shared the first read with the preamble.) */
    if (r == 0 && len > 4096) {
        proxy_close_and_free(sock);
        return;
    }
    if (r > 0) {
        h2o_buffer_consume(&sock->input, (size_t)r);
        sock->data = NULL;
        h2o_socket_read_stop(sock);
        /* Replace the socket peername with the PROXY-supplied
           source address: the access log, the /metrics loopback
           gate, and future authz all see the real client. */
        if (st->family == AF_INET) {
            struct sockaddr_in a;
            memset(&a, 0, sizeof(a));
            a.sin_family = AF_INET;
            memcpy(&a.sin_addr, st->src, 4);
            h2o_socket_setpeername(sock, (struct sockaddr *)&a, (socklen_t)sizeof(a));
        } else if (st->family == AF_INET6) {
            struct sockaddr_in6 a;
            memset(&a, 0, sizeof(a));
            a.sin6_family = AF_INET6;
            memcpy(&a.sin6_addr, st->src, 16);
            h2o_socket_setpeername(sock, (struct sockaddr *)&a, (socklen_t)sizeof(a));
        }
        free(st);
        h2o_accept(&tls_worker->accept, sock);
    } else if (r < 0) {
        proxy_close_and_free(sock);
    }
    /* r == 0: need more bytes; evloop keeps calling us. */
}

static void on_accept(h2o_socket_t *listener, const char *err) {
    h2o_socket_t *sock;
    davh2o_worker_t *w = (davh2o_worker_t *)listener->data;
    if (err != NULL || !w)
        return;
    sock = h2o_evloop_socket_accept(listener);
    if (!sock)
        return;
    if (g_h2o->proxy_protocol) {
        proxy_state_t *st = calloc(1, sizeof(*st));
        if (!st) {
            h2o_socket_close(sock);
            return;
        }
        sock->data = st;
        h2o_socket_read_start(sock, on_proxy_read);
        return;
    }
    h2o_accept(&w->accept, sock);
}

static int setup_ssl_ctx(const char *cert_file, const char *key_file) {
    SSL_CTX *ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ssl_ctx)
        return -1;
    SSL_CTX_set_options(ssl_ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 |
                                     SSL_OP_NO_TLSv1_1 | SSL_OP_SINGLE_DH_USE |
                                     SSL_OP_SINGLE_ECDH_USE | SSL_OP_CIPHER_SERVER_PREFERENCE);
    if (SSL_CTX_use_certificate_chain_file(ssl_ctx, cert_file) != 1 ||
        SSL_CTX_use_PrivateKey_file(ssl_ctx, key_file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ssl_ctx) != 1) {
        fprintf(stderr, "davh2o: cannot load TLS cert/key from %s / %s\n", cert_file, key_file);
        ERR_print_errors_fp(stderr);
        SSL_CTX_free(ssl_ctx);
        return -1;
    }
    /* HTTP/2 + HTTP/1.1 via ALPN. The handler is protocol-shaped
     * (full entity buffered before on_req, generators for
     * responses) which h2o drives identically for both; the
     * generator chunk-lifetime contract (pending stash) is what
     * makes file bodies correct under HTTP/2 flow control. */
    static const h2o_iovec_t alpn_protocols[] = {
        {(char *)"h2", 2}, {(char *)"http/1.1", 8}, {NULL, 0}};
    h2o_ssl_register_alpn_protocols(ssl_ctx, alpn_protocols);
    /* Warm up OpenSSL lazy initialisation (provider/keymgmt param
     * setup) on this thread: with worker threads spawning next,
     * concurrent first handshakes otherwise race inside libcrypto
     * (TSan-verified; benign but noisy and worth avoiding). */
    SSL *warm = SSL_new(ssl_ctx);
    if (warm)
        SSL_free(warm);
    /* Per-thread accept contexts pick this up at thread start. */
    g_h2o->ssl_ctx = ssl_ctx;
    return 0;
}

/* Bind one listener (SO_REUSEPORT so N threads can share the
 * port; with one worker it is just a normal bind). The fd is
 * bound/listening here but registered with an evloop only inside
 * its owning thread. */
static int bind_listener_fd(void) {
    int fd, reuseaddr_flag = 1, reuseport_flag = 1, v6only = 1;
    char portbuf[16];
    snprintf(portbuf, sizeof(portbuf), "%ld", g_h2o->port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo *res = NULL;
    if (getaddrinfo(g_h2o->host, portbuf, &hints, &res) != 0 || !res) {
        fprintf(stderr, "davh2o: cannot resolve bind host '%s'\n", g_h2o->host);
        return -1;
    }
    fd = socket(res->ai_family, SOCK_STREAM, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuseaddr_flag, sizeof(reuseaddr_flag));
#if defined(SO_REUSEPORT)
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuseport_flag, sizeof(reuseport_flag));
#endif
    if (res->ai_family == AF_INET6)
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    if (bind(fd, res->ai_addr, res->ai_addrlen) != 0 || listen(fd, SOMAXCONN) != 0) {
        fprintf(stderr, "davh2o: bind/listen failed: %s\n", strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* ---------- HTTP/3 (quicly) ---------- */

/* Bind one UDP socket on the same host:port as the TCP listener
 * (SO_REUSEPORT so per-worker sockets share the port). The fd is
 * bound here but registered with an evloop only inside its
 * owning thread, mirroring bind_listener_fd. */
static int bind_udp_fd(void) {
    int fd, reuseaddr_flag = 1, reuseport_flag = 1, v6only = 1;
    char portbuf[16];
    snprintf(portbuf, sizeof(portbuf), "%ld", g_h2o->port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_PASSIVE;
    struct addrinfo *res = NULL;
    if (getaddrinfo(g_h2o->host, portbuf, &hints, &res) != 0 || !res) {
        fprintf(stderr, "davh2o: cannot resolve bind host '%s'\n", g_h2o->host);
        return -1;
    }
    fd = socket(res->ai_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuseaddr_flag, sizeof(reuseaddr_flag));
#if defined(SO_REUSEPORT)
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &reuseport_flag, sizeof(reuseport_flag));
#endif
    if (res->ai_family == AF_INET6)
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    if (bind(fd, res->ai_addr, res->ai_addrlen) != 0) {
        fprintf(stderr, "davh2o: UDP bind failed: %s\n", strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* Single static QUIC keyset: one CID encryptor plus the
 * address-token AEAD pair, derived from one random master secret
 * at startup. Two slots (generation parity) allow rotation via
 * davh2o_rotate_quic_keys without dropping live connections:
 * decrypt dispatches on the prefix byte. */
static ptls_aead_context_t *worker_token_aead(davh2o_worker_t *w, int slot, bool enc);

static int quic_current_slot(void) {
    return (int)(atomic_load_explicit(&g_h2o->quic_key_generation, memory_order_relaxed) & 1);
}

static void quic_encrypt_cid_cb(quicly_cid_encryptor_t *self, quicly_cid_t *encrypted,
                                void *stateless_reset_token,
                                const quicly_cid_plaintext_t *plaintext) {
    (void)self;
    quicly_cid_t tmp_cid;
    int slot = quic_current_slot();
    quicly_cid_encryptor_t *enc;
    pthread_mutex_lock(&g_h2o->quic_keys_mu);
    enc = g_h2o->cid_enc[slot];
    if (enc)
        enc->encrypt_cid(enc, &tmp_cid, stateless_reset_token, plaintext);
    pthread_mutex_unlock(&g_h2o->quic_keys_mu);
    if (!enc)
        return;
    encrypted->cid[0] = (uint8_t)(slot + 1);
    memcpy(encrypted->cid + 1, tmp_cid.cid, tmp_cid.len);
    encrypted->len = tmp_cid.len + 1;
}

static size_t quic_decrypt_cid_cb(quicly_cid_encryptor_t *self, quicly_cid_plaintext_t *plaintext,
                                  const void *_encrypted, size_t len) {
    (void)self;
    const uint8_t *encrypted = _encrypted;
    if (len == 1 || encrypted[0] == 0 || encrypted[0] > 2)
        return SIZE_MAX;
    int slot = encrypted[0] - 1;
    quicly_cid_encryptor_t *enc;
    pthread_mutex_lock(&g_h2o->quic_keys_mu);
    enc = g_h2o->cid_enc[slot];
    size_t r = SIZE_MAX;
    if (enc)
        r = enc->decrypt_cid(enc, plaintext, encrypted + 1, len != 0 ? len - 1 : 0);
    pthread_mutex_unlock(&g_h2o->quic_keys_mu);
    if (r == SIZE_MAX)
        return SIZE_MAX;
    return 1 + r;
}

static int quic_gen_reset_token_cb(quicly_cid_encryptor_t *self, void *token,
                                   const void *_encrypted) {
    (void)self;
    const uint8_t *encrypted = _encrypted;
    if (encrypted[0] == 0 || encrypted[0] > 2)
        return 0;
    int slot = encrypted[0] - 1;
    int r = 0;
    pthread_mutex_lock(&g_h2o->quic_keys_mu);
    quicly_cid_encryptor_t *enc = g_h2o->cid_enc[slot];
    if (enc)
        r = enc->generate_stateless_reset_token(enc, token, encrypted + 1);
    pthread_mutex_unlock(&g_h2o->quic_keys_mu);
    return r;
}

static uint64_t quic_cid_get_generation_cb(quicly_cid_encryptor_t *self) {
    (void)self;
    return atomic_load_explicit(&g_h2o->quic_key_generation, memory_order_relaxed);
}

static quicly_cid_encryptor_t quic_cid_encryptor_cb = {
    quic_encrypt_cid_cb, quic_decrypt_cid_cb, quic_gen_reset_token_cb, quic_cid_get_generation_cb};

static quicly_error_t quic_gen_resumption_token_cb(quicly_generate_resumption_token_t *self,
                                                   quicly_conn_t *conn, ptls_buffer_t *buf,
                                                   quicly_address_token_plaintext_t *token) {
    (void)self;
    (void)conn;
    davh2o_worker_t *w = tls_worker;
    if (!w)
        return PTLS_ERROR_CLASS_INTERNAL;
    int slot = quic_current_slot();
    ptls_aead_context_t *aead = worker_token_aead(w, slot, true);
    if (!aead)
        return PTLS_ERROR_CLASS_INTERNAL;
    int ret = ptls_buffer_reserve(buf, 1);
    if (ret != 0)
        return ret;
    buf->base[buf->off++] = (uint8_t)(slot + 1);
    return quicly_encrypt_address_token(ptls_openssl_random_bytes, aead, buf, buf->off - 1, token);
}

static quicly_generate_resumption_token_t quic_resumption_token_cb = {quic_gen_resumption_token_cb};

/* Return this loop's AEAD for `slot` (encrypt when `enc`), deriving
 * it from the slot key when the cached pair predates the current
 * generation. Loop-thread only; the global key copy is read under
 * quic_keys_mu so a concurrent rotation cannot tear it. */
static ptls_aead_context_t *worker_token_aead(davh2o_worker_t *w, int slot, bool enc) {
    uint64_t gen = atomic_load_explicit(&g_h2o->quic_key_generation, memory_order_relaxed);
    ptls_aead_context_t **cache = enc ? &w->addr_token_enc[slot] : &w->addr_token_dec[slot];
    ptls_aead_context_t *hit = *cache;
    if (hit && w->addr_token_gen[slot] == gen)
        return hit;
    pthread_mutex_lock(&g_h2o->quic_keys_mu);
    hit = *cache;
    if (hit && w->addr_token_gen[slot] == gen) {
        pthread_mutex_unlock(&g_h2o->quic_keys_mu);
        return hit;
    }
    if (*cache) {
        ptls_aead_free(*cache);
        *cache = NULL;
    }
    *cache = ptls_aead_new(&ptls_openssl_aes128gcm, &ptls_openssl_sha256, enc ? 1 : 0,
                           g_h2o->addr_token_key[slot], "");
    w->addr_token_gen[slot] = gen;
    ptls_aead_context_t *r = *cache;
    pthread_mutex_unlock(&g_h2o->quic_keys_mu);
    return r;
}

/* ALPN for QUIC: accept only the negotiated "h3" family, like
 * h2o's main.c on_client_hello. The picotls context serves QUIC
 * only, so any other ALPN list is a protocol violation. */
static int quic_on_client_hello(ptls_on_client_hello_t *self, ptls_t *tls,
                                ptls_on_client_hello_parameters_t *params) {
    (void)self;
    if (params->incompatible_version)
        return 0;
    for (size_t i = 0; i < sizeof(h2o_http3_alpn) / sizeof(h2o_http3_alpn[0]); i++) {
        for (size_t j = 0; j < params->negotiated_protocols.count; j++) {
            if (h2o_memis(h2o_http3_alpn[i].base, h2o_http3_alpn[i].len,
                          params->negotiated_protocols.list[j].base,
                          params->negotiated_protocols.list[j].len)) {
                int ret = ptls_set_negotiated_protocol(tls, (char *)h2o_http3_alpn[i].base,
                                                       h2o_http3_alpn[i].len);
                return ret;
            }
        }
    }
    return PTLS_ALERT_NO_APPLICATION_PROTOCOL;
}

typedef struct {
    ptls_context_t ctx;
    ptls_on_client_hello_t och;
    ptls_openssl_sign_certificate_t sc;
} davh2o_ptls_ctx_t;

/* Validate a decrypted address token (retry/resumption) per
 * main.c validate_token: age caps and address binding. The
 * now callback lives on the shared quic context. */
static int quic_validate_token(h2o_http3_server_ctx_t *ctx, struct sockaddr *remote,
                               ptls_iovec_t client_cid, ptls_iovec_t server_cid,
                               quicly_address_token_plaintext_t *token) {
    double now, age;
    ctx->super.quic->now->cb(ctx->super.quic->now, &now);
    age = now - (double)token->issued_at;
    if (age < 0)
        age = 0;
    int check_port = token->type == QUICLY_ADDRESS_TOKEN_TYPE_RETRY;
    token->address_mismatch =
        h2o_socket_compare_address(remote, &token->remote.sa, check_port) != 0;
    switch (token->type) {
    case QUICLY_ADDRESS_TOKEN_TYPE_RETRY:
        if (token->address_mismatch)
            return 0;
        if (age > 30 * 1000)
            return 0;
        if (!quicly_cid_is_equal(&token->retry.client_cid, client_cid))
            return 0;
        if (!quicly_cid_is_equal(&token->retry.server_cid, server_cid))
            return 0;
        break;
    case QUICLY_ADDRESS_TOKEN_TYPE_RESUMPTION:
        if (age > 10 * 60 * 1000)
            token->address_mismatch = 1;
        break;
    default:
        return 0;
    }
    return 1;
}

/* Acceptor for new QUIC connections, modeled on h2o main.c
 * on_http3_accept without the process-wide connection counters
 * (the TCP side has none either). Retry is always sent first
 * (send_retry): address validation before the handshake crypto.
 * Returns &conn->super, or NULL / the decryption-failed /
 * accept-closed sentinels per the h2o contract. */
static h2o_quic_conn_t *quic_on_accept(h2o_quic_ctx_t *_ctx, quicly_address_t *destaddr,
                                       quicly_address_t *srcaddr, quicly_decoded_packet_t *packet) {
    h2o_http3_server_ctx_t *ctx = (void *)_ctx;
    davh2o_worker_t *w = tls_worker; /* per-loop token AEADs */
    quicly_address_token_plaintext_t *token = NULL, token_buf;
    h2o_http3_conn_t *conn = NULL;

    if (packet->token.len != 0) {
        const char *err_desc = NULL;
        quicly_error_t ret;
        uint8_t tslot = packet->token.base[0];
        if (tslot < 1 || tslot > 2 || !w) {
            goto Exit;
        }
        ptls_aead_context_t *taead = worker_token_aead(w, tslot - 1, false);
        if (!taead) {
            goto Exit;
        }
        ret = quicly_decrypt_address_token(taead, &token_buf, packet->token.base, packet->token.len,
                                           1, &err_desc);
        if (ret == 0) {
            if (quic_validate_token(ctx, &srcaddr->sa, packet->cid.src, packet->cid.dest.encrypted,
                                    &token_buf))
                token = &token_buf;
        } else if (ret == QUICLY_TRANSPORT_ERROR_INVALID_TOKEN) {
            uint8_t payload[QUICLY_MIN_CLIENT_INITIAL_SIZE];
            size_t payload_size =
                quicly_send_close_invalid_token(ctx->super.quic, packet->version, packet->cid.src,
                                                packet->cid.dest.encrypted, err_desc, payload);
            if (payload_size != SIZE_MAX) {
                struct iovec vec = {.iov_base = payload, .iov_len = payload_size};
                h2o_quic_send_datagrams(&ctx->super, srcaddr, destaddr, &vec, 1, 0);
            }
            goto Exit;
        }
    }

    /* Send Retry unless the client already presented a valid
     * retry token (mirrors main.c send_retry handling). */
    if (token == NULL || token->type != QUICLY_ADDRESS_TOKEN_TYPE_RETRY) {
        uint8_t scid[16], payload[QUICLY_MIN_CLIENT_INITIAL_SIZE];
        if (!w)
            goto Exit;
        int slot = quic_current_slot();
        ptls_aead_context_t *taead = worker_token_aead(w, slot, true);
        if (!taead)
            goto Exit;
        uint8_t prefix = (uint8_t)(slot + 1);
        ptls_openssl_random_bytes(scid, sizeof(scid));
        size_t payload_size = quicly_send_retry(
            ctx->super.quic, taead, packet->version, &srcaddr->sa, packet->cid.src, &destaddr->sa,
            ptls_iovec_init(scid, sizeof(scid)), packet->cid.dest.encrypted,
            ptls_iovec_init(&prefix, 1), ptls_iovec_init(NULL, 0), NULL, payload);
        if (ctx->super.quic_stats)
            ++ctx->super.quic_stats->packet_processed;
        if (payload_size != SIZE_MAX) {
            struct iovec vec = {.iov_base = payload, .iov_len = payload_size};
            h2o_quic_send_datagrams(&ctx->super, srcaddr, destaddr, &vec, 1, 0);
        }
        goto Exit;
    }

    /* Per-worker callbacks copy (destroy override does the
     * connection accounting); falls back to the stock table if
     * this loop's copy was never installed. */
    davh2o_worker_t *cw = tls_worker;
    const h2o_http3_conn_callbacks_t *cbs = (cw && cw->http3_conn_callbacks_set)
                                                ? &cw->http3_conn_callbacks
                                                : &H2O_HTTP3_CONN_CALLBACKS;
    conn = h2o_http3_server_accept(ctx, destaddr, srcaddr, packet, token, cbs);
    if (conn == NULL || &conn->super == &h2o_quic_accept_conn_decryption_failed)
        goto Exit;
    if (conn == &h2o_http3_accept_conn_closed)
        return NULL;
    atomic_fetch_add_explicit(&g_h2o->n_quic_conns, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_h2o->n_quic_conns_total, 1, memory_order_relaxed);
    return &conn->super;

Exit:
    return NULL;
}

/* ---------- HTTP/3 cross-thread forwarding (migration) ---------- */

/* Forwarded-datagram envelope, mirroring h2o main.c: 0x80,
 * version, destaddr, srcaddr (1-byte family + addr + port),
 * ttl. The envelope is unauthenticated, hence the TTL clamp and
 * family/port checks on receipt; socketpairs never leave the
 * process, so spoofing would require local access already. */
#define DAVH2O_QUIC_FORWARDED_VERSION 0x91c17000u
#define DAVH2O_QUIC_FORWARDED_HEADER_MAX_SIZE (1 + 4 + (1 + 16 + 2) * 2 + 1)

static uint8_t *davh2o_encode_quic_address(uint8_t *dst, const quicly_address_t *addr) {
    switch (addr->sa.sa_family) {
    case AF_INET:
        *dst++ = 4;
        memcpy(dst, &addr->sin.sin_addr.s_addr, 4);
        dst += 4;
        memcpy(dst, &addr->sin.sin_port, 2);
        dst += 2;
        break;
    case AF_INET6:
        *dst++ = 6;
        memcpy(dst, addr->sin6.sin6_addr.s6_addr, 16);
        dst += 16;
        memcpy(dst, &addr->sin6.sin6_port, 2);
        dst += 2;
        break;
    case AF_UNSPEC:
    default:
        *dst++ = 0;
        break;
    }
    return dst;
}

static int davh2o_decode_quic_address(quicly_address_t *addr, const uint8_t **src,
                                      const uint8_t *end) {
    memset(addr, 0, sizeof(*addr));
    if (*src >= end)
        return 0;
    switch (*(*src)++) {
    case 4:
        if (end - *src < 6)
            return 0;
        addr->sin.sin_family = AF_INET;
        memcpy(&addr->sin.sin_addr.s_addr, *src, 4);
        *src += 4;
        memcpy(&addr->sin.sin_port, *src, 2);
        *src += 2;
        break;
    case 6:
        if (end - *src < 18)
            return 0;
        addr->sin6.sin6_family = AF_INET6;
        memcpy(addr->sin6.sin6_addr.s6_addr, *src, 16);
        *src += 16;
        memcpy(&addr->sin6.sin6_port, *src, 2);
        *src += 2;
        break;
    case 0:
        addr->sa.sa_family = AF_UNSPEC;
        break;
    default:
        return 0;
    }
    return 1;
}

static size_t davh2o_encode_forwarded_header(void *buf, const quicly_address_t *destaddr,
                                             const quicly_address_t *srcaddr, uint8_t ttl) {
    uint8_t *dst = buf;
    *dst++ = 0x80;
    dst = quicly_encode32(dst, DAVH2O_QUIC_FORWARDED_VERSION);
    dst = davh2o_encode_quic_address(dst, destaddr);
    dst = davh2o_encode_quic_address(dst, srcaddr);
    *dst++ = ttl;
    return (size_t)(dst - (uint8_t *)buf);
}

static size_t davh2o_decode_forwarded_header(quicly_address_t *destaddr, quicly_address_t *srcaddr,
                                             uint8_t *ttl, const uint8_t *base, size_t len) {
    const uint8_t *src = base, *end = base + len;
    if (end - src < 6)
        return SIZE_MAX;
    if (*src++ != 0x80)
        return SIZE_MAX;
    if (quicly_decode32(&src) != DAVH2O_QUIC_FORWARDED_VERSION)
        return SIZE_MAX;
    if (!davh2o_decode_quic_address(destaddr, &src, end))
        return SIZE_MAX;
    if (!davh2o_decode_quic_address(srcaddr, &src, end))
        return SIZE_MAX;
    if (end - src < 1)
        return SIZE_MAX;
    *ttl = *src++;
    return (size_t)(src - base);
}

/* Forward packets to the loop thread owning the connection
 * (intra-node only; node_id is always this process). Returns 1
 * when forwarded. */
static int davh2o_forward_quic_packets(h2o_quic_ctx_t *h3ctx, const uint64_t *node_id,
                                       uint32_t thread_id, quicly_address_t *destaddr,
                                       quicly_address_t *srcaddr, uint8_t ttl,
                                       quicly_decoded_packet_t *packets, size_t num_packets) {
    (void)h3ctx;
    (void)node_id;
    if (ttl == 0 || !g_h2o->quic_fwd_wfds)
        return 0;
    if (thread_id >= (uint32_t)g_h2o->nworkers)
        return 0;
    int fd = g_h2o->quic_fwd_wfds[thread_id];
    if (fd < 0)
        return 0;
    char header_buf[DAVH2O_QUIC_FORWARDED_HEADER_MAX_SIZE];
    size_t header_len = davh2o_encode_forwarded_header(header_buf, destaddr, srcaddr, ttl - 1);
    for (size_t i = 0; i != num_packets; ++i) {
        struct iovec vec[2] = {{header_buf, header_len},
                               {packets[i].octets.base, packets[i].octets.len}};
        struct msghdr mh;
        memset(&mh, 0, sizeof(mh));
        mh.msg_iov = vec;
        mh.msg_iovlen = 2;
        ssize_t w = sendmsg(fd, &mh, MSG_DONTWAIT);
        (void)w;
    }
    return 1;
}

/* Unwrap a forwarded datagram on the receiving loop: rewrite
 * dest/src addresses to the encapsulated originals and clamp
 * TTL. Returns 1 when the (possibly rewritten) packet should be
 * processed as-is, 0 to drop. */
static int davh2o_preprocess_forwarded(h2o_quic_ctx_t *h3ctx, struct msghdr *msg,
                                       quicly_address_t *destaddr, quicly_address_t *srcaddr,
                                       uint8_t *ttl) {
    quicly_address_t edest, esrc;
    uint8_t ettl = 0;
    if (msg->msg_iovlen != 1)
        return 1;
    size_t off = davh2o_decode_forwarded_header(
        &edest, &esrc, &ettl, (const uint8_t *)msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len);
    if (off == SIZE_MAX)
        return 1; /* not encapsulated: process as-is */
    if (!(esrc.sa.sa_family == AF_INET || esrc.sa.sa_family == AF_INET6))
        return 0;
    /* destination port must be this context's UDP port */
    switch (edest.sa.sa_family) {
    case AF_UNSPEC:
        break;
    case AF_INET:
        if (edest.sin.sin_port != *h3ctx->sock.port)
            return 1;
        break;
    case AF_INET6:
        if (edest.sin6.sin6_port != *h3ctx->sock.port)
            return 1;
        break;
    default:
        return 1;
    }
    if (esrc.sa.sa_family != h3ctx->sock.addr.ss_family)
        return 0; /* no alternate-family socket in v1 */
    msg->msg_iov[0].iov_base = (char *)msg->msg_iov[0].iov_base + off;
    msg->msg_iov[0].iov_len -= off;
    *destaddr = edest;
    *srcaddr = esrc;
    *ttl = ettl < h3ctx->default_ttl ? ettl : h3ctx->default_ttl;
    return 1;
}

static void davh2o_forwarded_on_read(h2o_socket_t *sock, const char *err) {
    davh2o_worker_t *w = (davh2o_worker_t *)sock->data;
    if (err != NULL || !w)
        return;
    h2o_quic_read_socket(&w->http3_ctx.super, sock);
}

/* HTTP/3 connection accounting: decrement on destroy (the
 * acceptor increments on success). Mirrors h2o main.c's
 * on_http3_conn_destroy wrapper. */
static void quic_conn_destroy(h2o_quic_conn_t *conn) {
    atomic_fetch_sub_explicit(&g_h2o->n_quic_conns, 1, memory_order_relaxed);
    H2O_HTTP3_CONN_CALLBACKS.super.destroy_connection(conn);
}

/* ---------- HTTP/3 session tickets (stateless resumption) ---------- */

/* Ticket key callback for picotls' OpenSSL ticket helpers,
 * mirroring h2o ssl.c ticket_key_callback with a single static
 * key: AES-256-CBC + HMAC-SHA256, name/key material derived
 * from the QUIC master secret at setup. Encrypt stamps a fresh
 * random IV; decrypt matches the name (only our key exists).
 * Uses picotls' EVP_MAC ticket variants: the HMAC_CTX form
 * needs the deprecated HMAC_Init_ex, which -Werror gates reject
 * on OpenSSL 3; the wire format is identical (same label/IV
 * layout and HMAC-SHA256 tag). */
static int quic_ticket_key_cb_evp(unsigned char *key_name, unsigned char *iv, EVP_CIPHER_CTX *ctx,
                                  EVP_MAC_CTX *hctx, int enc) {
    davh2o_ctx_t *g = g_h2o;
    if (!g || !g->ticket_key_set)
        return 0;
    if (enc) {
        RAND_bytes(iv, 16);
        memcpy(key_name, g->ticket_name, sizeof(g->ticket_name));
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, g->ticket_cipher_key, iv) != 1)
            return 0;
    } else {
        if (memcmp(key_name, g->ticket_name, sizeof(g->ticket_name)) != 0)
            return 0;
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, g->ticket_cipher_key, iv) != 1)
            return 0;
    }
    {
        static const char digest[] = "SHA256";
        OSSL_PARAM params[] = {OSSL_PARAM_construct_utf8_string("digest", (char *)digest, 0),
                               OSSL_PARAM_END};
        if (EVP_MAC_init(hctx, g->ticket_hmac_key, sizeof(g->ticket_hmac_key), params) != 1)
            return 0;
    }
    return 1;
}

/* encrypt_ticket with the QUIC 0-RTT tag appended, mirroring
 * h2o ssl.c encrypt_ticket_ptls: the tag binds tickets to this
 * transport-parameter/QPACK configuration, so resumption under
 * a different config is rejected as early-data-unsafe. */
static int quic_encrypt_ticket_cb(ptls_encrypt_ticket_t *_self, ptls_t *tls, int is_encrypt,
                                  ptls_buffer_t *dst, ptls_iovec_t src) {
    (void)_self;
    (void)tls;
    davh2o_ctx_t *g = g_h2o;
    if (!g)
        return PTLS_ERROR_LIBRARY;
    int ret;
    if (is_encrypt) {
        uint8_t *srcbuf = malloc(src.len + sizeof(g->quic_ticket_tag));
        if (!srcbuf)
            return PTLS_ERROR_NO_MEMORY;
        memcpy(srcbuf, src.base, src.len);
        memcpy(srcbuf + src.len, g->quic_ticket_tag, sizeof(g->quic_ticket_tag));
        ret = ptls_openssl_encrypt_ticket_evp(
            dst, ptls_iovec_init(srcbuf, src.len + sizeof(g->quic_ticket_tag)),
            quic_ticket_key_cb_evp);
        free(srcbuf);
        return ret;
    }
    size_t dst_start_off = dst->off;
    ret = ptls_openssl_decrypt_ticket_evp(dst, src, quic_ticket_key_cb_evp);
    if (ret != 0)
        return ret;
    if (dst->off - dst_start_off < sizeof(g->quic_ticket_tag))
        return PTLS_ALERT_DECODE_ERROR;
    dst->off -= sizeof(g->quic_ticket_tag);
    if (memcmp(dst->base + dst->off, g->quic_ticket_tag, sizeof(g->quic_ticket_tag)) != 0)
        return PTLS_ERROR_REJECT_EARLY_DATA;
    return 0;
}

static ptls_encrypt_ticket_t quic_encrypt_ticket_cb_inst = {quic_encrypt_ticket_cb};

/* Stateless resumption: picotls hands the ticket to the client
 * itself (NewSessionTicket); save_ticket is the server-side
 * cache hook, which stateless tickets do not need. Accept and
 * drop. */
static int quic_save_ticket_cb(ptls_save_ticket_t *_self, ptls_t *tls, ptls_iovec_t input,
                               const ptls_save_ticket_properties_t *properties) {
    (void)_self;
    (void)tls;
    (void)input;
    (void)properties;
    return 0;
}

static ptls_save_ticket_t quic_save_ticket_cb_inst = {quic_save_ticket_cb};

/* Compute the QUIC ticket tag from the amended transport
 * parameters + QPACK decoder capacity (h2o ssl.c
 * calculate_quic_tag). Called after amend, before workers. */
static void quic_calc_ticket_tag(const quicly_context_t *quic, uint32_t qpack_decoder_capacity,
                                 uint8_t *tag_out) {
    ptls_buffer_t buf;
    uint8_t digest[PTLS_SHA256_DIGEST_SIZE];
    int ret = 0;
    memset(tag_out, 0, 8);
    ptls_buffer_init(&buf, "", 0);
    ret = quicly_build_session_ticket_auth_data(&buf, quic);
    if (ret != 0)
        goto Exit;
    /* quicints encoded by hand (both values are small constants):
       avoids ptls_buffer_push_quicint's goto-Exit/ret pattern. */
    {
        uint64_t vals[2] = {H2O_HTTP3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, qpack_decoder_capacity};
        for (int i = 0; i < 2; i++) {
            uint8_t tmp[8];
            uint8_t *e = ptls_encode_quicint(tmp, vals[i]);
            size_t n = (size_t)(e - tmp);
            ret = ptls_buffer_reserve(&buf, n);
            if (ret != 0)
                goto Exit;
            memcpy(buf.base + buf.off, tmp, n);
            buf.off += n;
        }
    }
    ret = ptls_calc_hash(&ptls_openssl_sha256, digest, buf.base, buf.off);
    if (ret != 0)
        goto Exit;
    memcpy(tag_out, digest, 8);
Exit:
    ptls_buffer_dispose(&buf);
}

/* Build the shared picotls + quicly contexts for HTTP/3 from the
 * already-loaded OpenSSL identity (setup_ssl_ctx must have run).
 * All state is process-wide and read-only once loop threads
 * start. Returns 0 on success, -1 on failure (logged). */
static int setup_quic_ctx(h2o_globalconf_t *conf) {
    davh2o_ctx_t *g = g_h2o;
    if (!g->ssl_ctx) {
        fprintf(stderr, "davh2o: HTTP/3 requires a TLS certificate and key\n");
        return -1;
    }
    davh2o_ptls_ctx_t *fat = calloc(1, sizeof(*fat));
    if (!fat)
        return -1;
    static ptls_key_exchange_algorithm_t *key_exchanges[] = {
#if PTLS_OPENSSL_HAVE_X25519
        &ptls_openssl_x25519,
#else
        &ptls_minicrypto_x25519,
#endif
        &ptls_openssl_secp256r1, &ptls_openssl_secp384r1, NULL};
    fat->och.cb = quic_on_client_hello;
    fat->ctx = (ptls_context_t){
        .random_bytes = ptls_openssl_random_bytes,
        .get_time = &ptls_get_time,
        .key_exchanges = key_exchanges,
        .cipher_suites = ptls_openssl_cipher_suites,
        .tls12_cipher_suites = ptls_openssl_tls12_cipher_suites,
        .on_client_hello = &fat->och,
        .ticket_lifetime = 0, /* set after amend, with encrypt_ticket */
        .max_early_data_size = 8192,
        .require_dhe_on_psk = 1,
        .server_cipher_preference = 1,
        .send_change_cipher_spec = 0,
    };
    /* Pull cert + key out of the OpenSSL identity via a fake
     * connection (the main.c approach); picotls copies what it
     * needs, so the refs are dropped right after. */
    SSL *fake = SSL_new(g->ssl_ctx);
    if (!fake) {
        free(fat);
        return -1;
    }
    X509 *cert = SSL_get_certificate(fake);
    EVP_PKEY *key = SSL_get_privatekey(fake);
    if (cert)
        X509_up_ref(cert);
    if (key)
        EVP_PKEY_up_ref(key);
    SSL_free(fake);
    if (!cert || !key) {
        fprintf(stderr, "davh2o: cannot read identity for HTTP/3\n");
        if (cert)
            X509_free(cert);
        if (key)
            EVP_PKEY_free(key);
        free(fat);
        return -1;
    }
    if (ptls_openssl_init_sign_certificate(&fat->sc, key) != 0) {
        fprintf(stderr, "davh2o: HTTP/3 signer setup failed\n");
        X509_free(cert);
        EVP_PKEY_free(key);
        free(fat);
        return -1;
    }
    EVP_PKEY_free(key);
    fat->ctx.sign_certificate = &fat->sc.super;
    STACK_OF(X509) *chain = NULL;
    SSL_CTX_get_extra_chain_certs(g->ssl_ctx, &chain);
    int ret = ptls_openssl_load_certificates(&fat->ctx, cert, chain);
    X509_free(cert);
    if (ret != 0 || fat->ctx.certificates.count == 0) {
        fprintf(stderr, "davh2o: HTTP/3 certificate load failed (%d)\n", ret);
        ptls_openssl_dispose_sign_certificate(&fat->sc);
        free(fat);
        return -1;
    }
    /* Ticket context ties resumption to this certificate (same
     * as main.c); ticket_lifetime stays 0 so no tickets issue. */
    ptls_calc_hash(&ptls_openssl_sha256, fat->ctx.ticket_context.bytes,
                   fat->ctx.certificates.list[0].base, fat->ctx.certificates.list[0].len);
    fat->ctx.ticket_context.is_set = 1;
    quicly_amend_ptls_context(&fat->ctx);

    /* QUIC key material, slot 0 / generation 0: one random master
     * secret feeds the CID encryptor and the address-token key
     * via HKDF, matching the h2o ssl.c derivation. Keys are kept
     * (zeroed at teardown); loop threads derive their own AEAD
     * pairs lazily (mutable IV state) and re-derive on rotation. */
    uint8_t master[PTLS_SHA256_DIGEST_SIZE];
    ptls_openssl_random_bytes(master, sizeof(master));
    g->cid_enc[0] = quicly_new_default_cid_encryptor(&ptls_openssl_quiclb, &ptls_openssl_aes128ecb,
                                                     &ptls_openssl_sha256,
                                                     ptls_iovec_init(master, sizeof(master)));
    ret = ptls_hkdf_expand_label(
        &ptls_openssl_sha256, g->addr_token_key[0], sizeof(g->addr_token_key[0]),
        ptls_iovec_init(master, sizeof(master)), "address-token", ptls_iovec_init(NULL, 0), "");
    /* Stateless ticket keys, same master secret, distinct labels. */
    if (ret == 0)
        ret = ptls_hkdf_expand_label(
            &ptls_openssl_sha256, g->ticket_cipher_key, sizeof(g->ticket_cipher_key),
            ptls_iovec_init(master, sizeof(master)), "ticket-cipher", ptls_iovec_init(NULL, 0), "");
    if (ret == 0)
        ret = ptls_hkdf_expand_label(
            &ptls_openssl_sha256, g->ticket_hmac_key, sizeof(g->ticket_hmac_key),
            ptls_iovec_init(master, sizeof(master)), "ticket-hmac", ptls_iovec_init(NULL, 0), "");
    if (ret == 0)
        ret = ptls_hkdf_expand_label(&ptls_openssl_sha256, g->ticket_name, sizeof(g->ticket_name),
                                     ptls_iovec_init(master, sizeof(master)), "ticket-name",
                                     ptls_iovec_init(NULL, 0), "");
    ptls_clear_memory(master, sizeof(master));
    if (!g->cid_enc[0] || ret != 0) {
        fprintf(stderr, "davh2o: HTTP/3 key setup failed\n");
        if (g->cid_enc[0]) {
            quicly_free_default_cid_encryptor(g->cid_enc[0]);
            g->cid_enc[0] = NULL;
        }
        ptls_clear_memory(g->addr_token_key[0], sizeof(g->addr_token_key[0]));
        ptls_clear_memory(g->ticket_cipher_key, sizeof(g->ticket_cipher_key));
        ptls_clear_memory(g->ticket_hmac_key, sizeof(g->ticket_hmac_key));
        ptls_clear_memory(g->ticket_name, sizeof(g->ticket_name));
        ptls_openssl_dispose_sign_certificate(&fat->sc);
        free(fat);
        return -1;
    }
    g->addr_token_key_set = true;
    g->ticket_key_set = true;
    atomic_store_explicit(&g->quic_key_generation, 0, memory_order_relaxed);
    pthread_mutex_init(&g->quic_keys_mu, NULL);

    quicly_context_t *quic = calloc(1, sizeof(*quic));
    if (!quic) {
        quicly_free_default_cid_encryptor(g->cid_enc[0]);
        g->cid_enc[0] = NULL;
        ptls_clear_memory(g->addr_token_key[0], sizeof(g->addr_token_key[0]));
        g->addr_token_key_set = false;
        ptls_clear_memory(g->ticket_cipher_key, sizeof(g->ticket_cipher_key));
        ptls_clear_memory(g->ticket_hmac_key, sizeof(g->ticket_hmac_key));
        ptls_clear_memory(g->ticket_name, sizeof(g->ticket_name));
        g->ticket_key_set = false;
        ptls_openssl_dispose_sign_certificate(&fat->sc);
        free(fat);
        return -1;
    }
    *quic = quicly_spec_context;
    quic->tls = &fat->ctx;
    quic->cid_encryptor = &quic_cid_encryptor_cb;
    quic->generate_resumption_token = &quic_resumption_token_cb;
    h2o_http3_server_amend_quicly_context(conf, quic);

    /* Stateless session tickets: 7-day lifetime, QUIC-tagged so
       0-RTT-equivalent resumption stays bound to this transport
       configuration. The tag must be computed after amend. */
    quic_calc_ticket_tag(quic, 16384, g->quic_ticket_tag);
    fat->ctx.ticket_lifetime = 7 * 24 * 60 * 60;
    fat->ctx.encrypt_ticket = &quic_encrypt_ticket_cb_inst;
    fat->ctx.save_ticket = &quic_save_ticket_cb_inst;

    g->ptls_fat_ctx = fat;
    g->ptls_ctx = &fat->ctx;
    g->quic_ctx = quic;
    return 0;
}

/* Free a setup_quic_ctx() result. Called at serve teardown,
 * after every worker thread has joined. */
static void teardown_quic_ctx(void) {
    davh2o_ctx_t *g = g_h2o;
    if (!g)
        return;
    if (g->quic_ctx) {
        free(g->quic_ctx);
        g->quic_ctx = NULL;
    }
    if (g->ptls_fat_ctx) {
        davh2o_ptls_ctx_t *fat = g->ptls_fat_ctx;
        if (fat->ctx.certificates.list) {
            for (size_t i = 0; i < fat->ctx.certificates.count; i++)
                free(fat->ctx.certificates.list[i].base);
            free(fat->ctx.certificates.list);
        }
        ptls_openssl_dispose_sign_certificate(&fat->sc);
        free(fat);
        g->ptls_fat_ctx = NULL;
        g->ptls_ctx = NULL;
    }
    /* Per-loop AEAD pairs are freed by their owning threads. */
    if (g->addr_token_key_set) {
        ptls_clear_memory(g->addr_token_key[0], sizeof(g->addr_token_key[0]));
        ptls_clear_memory(g->addr_token_key[1], sizeof(g->addr_token_key[1]));
        g->addr_token_key_set = false;
    }
    if (g->ticket_key_set) {
        ptls_clear_memory(g->ticket_cipher_key, sizeof(g->ticket_cipher_key));
        ptls_clear_memory(g->ticket_hmac_key, sizeof(g->ticket_hmac_key));
        ptls_clear_memory(g->ticket_name, sizeof(g->ticket_name));
        g->ticket_key_set = false;
    }
    for (int i = 0; i < 2; i++) {
        if (g->cid_enc[i]) {
            quicly_free_default_cid_encryptor(g->cid_enc[i]);
            g->cid_enc[i] = NULL;
        }
    }
    pthread_mutex_destroy(&g->quic_keys_mu);
    /* Forwarding socketpairs (read ends live on workers; on the
     * normal path worker_main already adopted+closed them via
     * fwd_sock, leaving fwd_rfd = -1). */
    if (g->quic_fwd_wfds) {
        for (int i = 0; i < g->nworkers; i++) {
            if (g->workers[i].fwd_rfd >= 0)
                close(g->workers[i].fwd_rfd);
            if (g->quic_fwd_wfds[i] >= 0)
                close(g->quic_fwd_wfds[i]);
        }
        free(g->quic_fwd_wfds);
        g->quic_fwd_wfds = NULL;
    }
}

/* ---------- signal self-pipes (SIGHUP reload, SIGTERM drain) ---------- */

static volatile sig_atomic_t g_hup_wfd = -1;
/* SIGTERM write ends, one per loop thread (handler writes all).
 * Capped at DAVH2O_MAX_TERM_FDS; workers beyond the cap share
 * the last pipe (they still drain via the flag check below). */
#define DAVH2O_MAX_TERM_FDS 256
static volatile sig_atomic_t g_term_wfds[DAVH2O_MAX_TERM_FDS];
static volatile sig_atomic_t g_nterm_wfds;

static void sighup_handler(int sig) {
    (void)sig;
    int fd = (int)g_hup_wfd;
    if (fd >= 0) {
        char b = 1;
        ssize_t r = write(fd, &b, 1); /* async-signal-safe */
        (void)r;
    }
}

/* Terminal-signal count: the second SIGTERM/SIGINT during
 * shutdown is the operator saying "stop waiting" - reset the
 * disposition to default and re-raise so the process dies by
 * the signal instead of hanging in a join behind a wedged
 * thread. All calls used are async-signal-safe. */
static volatile sig_atomic_t g_term_signals;

static void sigterm_handler(int sig) {
    if (++g_term_signals > 1) {
        signal(sig, SIG_DFL);
        kill(getpid(), sig);
        _exit(128 + sig); /* unreachable unless the signal is blocked everywhere */
    }
    int n = (int)g_nterm_wfds;
    if (n > DAVH2O_MAX_TERM_FDS)
        n = DAVH2O_MAX_TERM_FDS;
    char b = 1;
    for (int i = 0; i < n; i++) {
        int fd = (int)g_term_wfds[i];
        if (fd >= 0) {
            ssize_t r = write(fd, &b, 1); /* async-signal-safe */
            (void)r;
        }
    }
}

static void on_hup_read(h2o_socket_t *sock, const char *err) {
    if (err != NULL || !sock->input)
        return;
    h2o_buffer_consume(&sock->input, sock->input->size);
    if (g_h2o && g_h2o->on_sighup)
        g_h2o->on_sighup(g_h2o->sighup_ud);
}

/* systemd readiness notification (optional): datagram to
 * $NOTIFY_SOCKET when set by the service manager. Best effort -
 * a missing/unreachable socket is silently ignored so the
 * daemon also runs fine standalone. */
static void sd_notify_best_effort(const char *state) {
    const char *path = getenv("NOTIFY_SOCKET");
    if (!path || !path[0])
        return;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (path[0] == '@') {
        /* abstract namespace: '@' becomes a leading NUL */
        addr.sun_path[0] = '\0';
        snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, "%s", path + 1);
    } else {
        snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    }
    ssize_t r = sendto(fd, state, strlen(state), 0, (struct sockaddr *)&addr, sizeof(addr));
    (void)r;
    close(fd);
}

/* Open the log sink for ctx. NULL path = stderr. On failure returns
 * -1 with ctx untouched. */
static int log_open_into(const char *path, FILE **fp_out, bool *owned_out) {
    if (!path || !path[0]) {
        *fp_out = stderr;
        *owned_out = false;
        return 0;
    }
    FILE *fp = fopen(path, "a");
    if (!fp)
        return -1;
    setvbuf(fp, NULL, _IOLBF, 0);
    *fp_out = fp;
    *owned_out = true;
    return 0;
}

static int reconfigure_log_locked(davlog_level_t level, const char *log_file, bool metrics_enabled);

int davh2o_reconfigure_log(davlog_level_t level, const char *log_file, bool metrics_enabled) {
    if (!g_h2o)
        return -1;
    pthread_mutex_lock(&g_h2o->log_mu);
    int rc = reconfigure_log_locked(level, log_file, metrics_enabled);
    pthread_mutex_unlock(&g_h2o->log_mu);
    return rc;
}

static int reconfigure_log_locked(davlog_level_t level, const char *log_file,
                                  bool metrics_enabled) {
    const char *cur = g_h2o->log_file;
    bool same = (cur == log_file) || (cur && log_file && strcmp(cur, log_file) == 0);
    if (!same) {
        FILE *fp = NULL;
        bool owned = false;
        if (log_open_into(log_file, &fp, &owned) != 0)
            return -1;
        FILE *old = g_h2o->log_fp;
        bool old_owned = g_h2o->log_fp_owned;
        g_h2o->log_fp = fp;
        g_h2o->log_fp_owned = owned;
        free(g_h2o->log_file);
        g_h2o->log_file = log_file ? strdup(log_file) : NULL;
        if (old_owned && old)
            fclose(old);
    }
    g_h2o->log_level = level;
    atomic_store_explicit(&g_h2o->metrics_enabled, metrics_enabled, memory_order_relaxed);
    return 0;
}

/* [limits] range, mirroring the config schema bounds. The
 * advertised ceiling is the 16 TiB policy bound; the internal
 * LONG_MAX-1 invariant stays one layer below it. */
#define DAVH2O_MIN_BODY 1024L
#define DAVH2O_MAX_BODY AD_POLICY_MAX_BODY_BYTES
#define DAVH2O_DEFAULT_BODY (16L << 20)

int davh2o_reconfigure_rights(davrights_mode_t mode, const char *rights_file) {
    if (!g_h2o)
        return -1;
    dav_rights_grant_t *grants = NULL;
    size_t n = 0;
    if (mode == DAVRIGHTS_FILE) {
        if (!rights_file || !rights_file[0])
            return -1;
        if (rights_parse_file(rights_file, &grants, &n) != 0)
            return -1;
    }
    pthread_mutex_lock(&g_h2o->rights_mu);
    rights_grants_free(g_h2o->grants, g_h2o->ngrants);
    g_h2o->grants = grants;
    g_h2o->ngrants = n;
    free(g_h2o->rights_file);
    g_h2o->rights_file = rights_file ? strdup(rights_file) : NULL;
    g_h2o->rights_mode = mode;
    pthread_mutex_unlock(&g_h2o->rights_mu);
    return 0;
}

int davh2o_reconfigure_rate_limit(long max_failures, long refill_seconds) {
    if (!g_h2o || max_failures < 1 || max_failures > 100000 || refill_seconds < 1 ||
        refill_seconds > 86400)
        return -1;
    pthread_mutex_lock(&g_h2o->rl_mu);
    g_h2o->rl_max_failures = max_failures;
    g_h2o->rl_refill_seconds = refill_seconds;
    pthread_mutex_unlock(&g_h2o->rl_mu);
    return 0;
}

int davh2o_rotate_quic_keys(void) {
    if (!g_h2o || !g_h2o->http3_enabled)
        return 0;
    davh2o_ctx_t *g = g_h2o;
    uint8_t master[PTLS_SHA256_DIGEST_SIZE];
    uint8_t new_addr_key[PTLS_SHA256_DIGEST_SIZE];
    uint8_t new_ticket_cipher[32], new_ticket_hmac[32], new_ticket_name[16];
    ptls_openssl_random_bytes(master, sizeof(master));
    int ret = ptls_hkdf_expand_label(&ptls_openssl_sha256, new_addr_key, sizeof(new_addr_key),
                                     ptls_iovec_init(master, sizeof(master)), "address-token",
                                     ptls_iovec_init(NULL, 0), "");
    if (ret == 0)
        ret = ptls_hkdf_expand_label(
            &ptls_openssl_sha256, new_ticket_cipher, sizeof(new_ticket_cipher),
            ptls_iovec_init(master, sizeof(master)), "ticket-cipher", ptls_iovec_init(NULL, 0), "");
    if (ret == 0)
        ret = ptls_hkdf_expand_label(&ptls_openssl_sha256, new_ticket_hmac, sizeof(new_ticket_hmac),
                                     ptls_iovec_init(master, sizeof(master)), "ticket-hmac",
                                     ptls_iovec_init(NULL, 0), "");
    if (ret == 0)
        ret = ptls_hkdf_expand_label(&ptls_openssl_sha256, new_ticket_name, sizeof(new_ticket_name),
                                     ptls_iovec_init(master, sizeof(master)), "ticket-name",
                                     ptls_iovec_init(NULL, 0), "");
    quicly_cid_encryptor_t *new_cid = NULL;
    if (ret == 0) {
        new_cid = quicly_new_default_cid_encryptor(&ptls_openssl_quiclb, &ptls_openssl_aes128ecb,
                                                   &ptls_openssl_sha256,
                                                   ptls_iovec_init(master, sizeof(master)));
        if (!new_cid)
            ret = -1;
    }
    ptls_clear_memory(master, sizeof(master));
    if (ret != 0) {
        ptls_clear_memory(new_addr_key, sizeof(new_addr_key));
        ptls_clear_memory(new_ticket_cipher, sizeof(new_ticket_cipher));
        ptls_clear_memory(new_ticket_hmac, sizeof(new_ticket_hmac));
        ptls_clear_memory(new_ticket_name, sizeof(new_ticket_name));
        return -1;
    }
    pthread_mutex_lock(&g->quic_keys_mu);
    int slot = (int)((atomic_load_explicit(&g->quic_key_generation, memory_order_relaxed) + 1) & 1);
    /* retire the encryptor two generations old in this slot */
    if (g->cid_enc[slot])
        quicly_free_default_cid_encryptor(g->cid_enc[slot]);
    g->cid_enc[slot] = new_cid;
    memcpy(g->addr_token_key[slot], new_addr_key, sizeof(new_addr_key));
    memcpy(g->ticket_name, new_ticket_name, sizeof(new_ticket_name));
    memcpy(g->ticket_cipher_key, new_ticket_cipher, sizeof(new_ticket_cipher));
    memcpy(g->ticket_hmac_key, new_ticket_hmac, sizeof(new_ticket_hmac));
    atomic_fetch_add_explicit(&g->quic_key_generation, 1, memory_order_relaxed);
    pthread_mutex_unlock(&g->quic_keys_mu);
    ptls_clear_memory(new_addr_key, sizeof(new_addr_key));
    ptls_clear_memory(new_ticket_cipher, sizeof(new_ticket_cipher));
    ptls_clear_memory(new_ticket_hmac, sizeof(new_ticket_hmac));
    ptls_clear_memory(new_ticket_name, sizeof(new_ticket_name));
    return 0;
}

int davh2o_reconfigure_quota(long quota_bytes) {
    if (!g_h2o || quota_bytes < 0)
        return -1;
    dav_store_set_quota(g_h2o->store, (uint64_t)quota_bytes);
    if (g_h2o->fs_multi)
        dav_fs_multi_set_quota(g_h2o->fs_multi, (uint64_t)quota_bytes);
    return 0;
}

int davh2o_reconfigure_limits(long max_body_bytes) {
    if (!g_h2o || max_body_bytes < DAVH2O_MIN_BODY || max_body_bytes > DAVH2O_MAX_BODY)
        return -1;
    atomic_store_explicit(&g_h2o->max_body_bytes, max_body_bytes, memory_order_relaxed);
    /* The h2o protocol-layer entity cap is intentionally NOT
     * updated here: globalconf is read by every worker thread's
     * HTTP/1.1 reader (mutating it races; TSan-verified), and the
     * adapter check above is the authoritative 413. The h2o cap
     * remains at its startup value (startup cap+1; see dav_on_req)
     * as a memory bound. Consequence: raising the limit beyond
     * the startup value needs a restart to take full effect -
     * bodies between the startup cap and the new cap get h2o's
     * unlogged protocol-layer 413. */
    return 0;
}

/* All-digit strings parse as numeric ids (container deployments
 * often have no passwd/group database); anything else is a name
 * for getpwnam/getgrnam. Returns false on junk. */
static bool parse_numeric_id(const char *s, long *out) {
    if (!s || !*s)
        return false;
    for (const char *p = s; *p; p++)
        if (*p < '0' || *p > '9')
            return false;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < 0 || v > 0xFFFFF000L)
        return false;
    *out = v;
    return true;
}

/* Drop privileges after bind (DESIGN Sec. 12). Order matters:
 * supplementary groups and gid first, uid last, and verify the
 * effective ids actually changed. Refuses (returns -1) on any
 * failure rather than serving with the wrong privileges. */
static int drop_privileges(davh2o_ctx_t *ctx) {
    if (!ctx->drop_user && !ctx->drop_group)
        return 0;
    struct passwd *pw = NULL; /* set only for named users */
    uid_t uid = (uid_t)-1;
    gid_t gid = (gid_t)-1;
    if (ctx->drop_group) {
        long num;
        if (parse_numeric_id(ctx->drop_group, &num)) {
            gid = (gid_t)num;
        } else {
            struct group *gr = getgrnam(ctx->drop_group);
            if (!gr) {
                fprintf(ctx->log_fp, "davh2o: unknown group '%s'\n", ctx->drop_group);
                return -1;
            }
            gid = gr->gr_gid;
        }
    }
    if (ctx->drop_user) {
        long num;
        if (parse_numeric_id(ctx->drop_user, &num)) {
            uid = (uid_t)num;
            /* No passwd entry: supplementary groups are left as-is
             * (no name to expand via initgroups) - container-style
             * deployments run with a single group anyway. */
            if (!ctx->drop_group) {
                struct passwd *self = getpwuid(uid);
                if (self)
                    gid = self->pw_gid;
                else
                    gid = getgid(); /* keep current gid */
            }
        } else {
            pw = getpwnam(ctx->drop_user);
            if (!pw) {
                fprintf(ctx->log_fp, "davh2o: unknown user '%s'\n", ctx->drop_user);
                return -1;
            }
            uid = pw->pw_uid;
            if (!ctx->drop_group)
                gid = pw->pw_gid;
        }
    }
    if (pw && initgroups(pw->pw_name, gid) != 0) {
        fprintf(ctx->log_fp, "davh2o: initgroups(%s) failed: %s\n", pw->pw_name, strerror(errno));
        return -1;
    }
    if (setgid(gid) != 0) {
        fprintf(ctx->log_fp, "davh2o: setgid(%u) failed: %s\n", (unsigned)gid, strerror(errno));
        return -1;
    }
    if (uid != (uid_t)-1 && setuid(uid) != 0) {
        fprintf(ctx->log_fp, "davh2o: setuid(%u) failed: %s\n", (unsigned)uid, strerror(errno));
        return -1;
    }
    if (uid != (uid_t)-1 && getuid() != uid) {
        fprintf(ctx->log_fp, "davh2o: uid drop did not take effect\n");
        return -1;
    }
    if (getgid() != gid) {
        fprintf(ctx->log_fp, "davh2o: gid drop did not take effect\n");
        return -1;
    }
    fprintf(ctx->log_fp, "davh2o: dropped privileges to uid=%u gid=%u\n", (unsigned)getuid(),
            (unsigned)getgid());
    return 0;
}

/* One loop thread: own evloop + h2o context + listener socket.
 * Thread 0 additionally owns the SIGHUP pipe socket so the reload
 * callback runs exactly once. */
/* Per-loop shutdown state, kept with the worker so the term
 * callback and the drain timer can stop accepting and exit. */
static void on_term_read(h2o_socket_t *sock, const char *err) {
    /* sock may be NULL on the defensive flag-check path (worker
     * without a pipe); the worker is then tls_worker. */
    davh2o_worker_t *w = sock ? (davh2o_worker_t *)sock->data : tls_worker;
    if (err != NULL || !w || !g_h2o)
        return;
    if (sock && sock->input)
        h2o_buffer_consume(&sock->input, sock->input->size);
    bool first = !atomic_exchange_explicit(&g_h2o->shutting_down, true, memory_order_acq_rel);
    if (first) {
        atomic_store_explicit(&g_h2o->shutting_down_since, (long)time(NULL), memory_order_release);
        sd_notify_best_effort("STOPPING=1");
    }
    /* Stop accepting new connections; in-flight requests keep
     * their connections (h2o finishes them, keep-alive disabled
     * by request_shutdown). Arm the drain deadline; worker_main
     * exits the loop when it fires (or immediately when idle -
     * epoll returns with no work and the flag is set). */
    if (w->lsock)
        h2o_socket_read_stop(w->lsock);
    /* HTTP/3 accepts no new connections either; in-flight QUIC
     * connections drain under h2o_context_request_shutdown and
     * the deadline below. */
    if (w->http3_enabled)
        w->http3_ctx.super.acceptor = NULL;
    h2o_context_request_shutdown(&w->ctx);
    long budget = g_h2o->shutdown_timeout > 0 ? g_h2o->shutdown_timeout : 10;
    w->drain_deadline = time(NULL) + budget;
    w->drain_armed = true;
    h2o_timer_link(w->loop, (uint64_t)budget * 1000, &w->drain_timer);
}

/* Shutdown watchdog: once a terminal signal lands, total stop
 * time is bounded to the drain budget plus a short grace. The
 * loop threads exit at the drain deadline by construction and
 * job workers now stop taking queued work at shutdown, but a
 * thread stuck inside a callback or a single long execution
 * would otherwise wedge davh2o_serve in pthread_join forever
 * (and with it service/jail stop). On expiry the watchdog
 * restores default dispositions and terminates the process by
 * signal; if that somehow does not take, it escalates to
 * _exit. Detached; runs for the serve lifetime and exits
 * quietly once serve_done is set. */
static void *shutdown_watchdog_main(void *arg) {
    (void)arg;
    davh2o_ctx_t *ctx = g_h2o;
    if (!ctx)
        return NULL;
    long budget = ctx->shutdown_timeout > 0 ? ctx->shutdown_timeout : 10;
    long deadline = 0;
    for (;;) {
        struct timespec ts = {0, 250L * 1000 * 1000};
        nanosleep(&ts, NULL);
        if (atomic_load_explicit(&ctx->serve_done, memory_order_acquire))
            return NULL;
        if (deadline == 0) {
            long since = atomic_load_explicit(&ctx->shutting_down_since, memory_order_acquire);
            if (since == 0 && atomic_load_explicit(&ctx->shutting_down, memory_order_acquire))
                since = (long)time(NULL); /* signal raced the timestamp store */
            if (since != 0)
                deadline = since + budget + 2; /* budget + grace */
            continue;
        }
        if (time(NULL) >= deadline) {
            fprintf(stderr, "davh2o: shutdown drain exceeded its budget; terminating\n");
            signal(SIGTERM, SIG_DFL);
            signal(SIGINT, SIG_DFL);
            kill(getpid(), SIGTERM);
            /* Give the signal a moment to land, then force it. */
            struct timespec g = {1, 0};
            nanosleep(&g, NULL);
            _exit(128 + SIGTERM);
        }
    }
}

static void on_drain_timeout(h2o_timer_t *timer) {
    /* Deadline reached: worker_main's run loop is bounded by
     * drain_deadline and exits on the next iteration; this
     * timer exists so epoll_wait does not sleep past it. The
     * timer firing is noticed on the loop thread itself. */
    (void)timer;
}

static void *worker_main(void *arg) {
    davh2o_worker_t *w = (davh2o_worker_t *)arg;
    tls_worker = w;
    w->loop = h2o_evloop_create();
    h2o_context_init(&w->ctx, w->loop, &g_h2o->config);
    w->accept.ctx = &w->ctx;
    w->accept.hosts = g_h2o->config.hosts;
    if (g_h2o->ssl_ctx)
        w->accept.ssl_ctx = g_h2o->ssl_ctx;
    /* Completion receiver on this context's multithread queue:
     * job workers post finished jobs here; the callback runs on
     * this loop thread (the status.c pattern). Registration is
     * safe from any thread (queue mutex), but must precede the
     * first enqueue, which only happens after accept starts. */
    if (g_h2o->njob_workers > 0) {
        h2o_multithread_register_receiver(w->ctx.queue, &w->receiver, on_job_complete);
        w->queue_failed = false;
    } else {
        w->queue_failed = true;
    }
#ifdef ALLDAV_HAVE_LDAP
    if (g_h2o->ldap_cfg) {
        ad_ldap_err_t le = ad_ldap_open(g_h2o->ldap_cfg, &w->ldap);
        if (le != AD_LDAP_OK)
            davh2o_logf(DAVLOG_WARN,
                        "worker LDAP open failed (%d); LDAP auth unavailable on this thread",
                        (int)le);
    }
#endif
    h2o_socket_t *lsock =
        h2o_evloop_socket_create(w->loop, w->listen_fd, H2O_SOCKET_FLAG_DONT_READ);
    lsock->data = w;
    w->lsock = lsock;
    w->drain_timer.cb = on_drain_timeout;
    h2o_socket_read_start(lsock, on_accept);
    /* HTTP/3: own UDP socket + h2o http3 server context on this
     * loop. The wrapper socket is created with DONT_READ and
     * the field assignments happen before
     * h2o_http3_server_init_context, whose setup_quic_socket
     * calls h2o_socket_read_start itself - any earlier packet
     * (impossible before the read starts) would find the
     * acceptor and accept context already in place. */
    if (w->http3_enabled && w->udp_fd >= 0) {
        /* Address-token AEAD pairs derive lazily per slot on
         * first use (worker_token_aead); nothing to do here. */
        /* Connection-accounting callbacks copy for this loop. */
        w->http3_conn_callbacks = H2O_HTTP3_CONN_CALLBACKS;
        w->http3_conn_callbacks.super.destroy_connection = quic_conn_destroy;
        w->http3_conn_callbacks_set = true;
        h2o_socket_t *usock =
            h2o_evloop_socket_create(w->loop, w->udp_fd, H2O_SOCKET_FLAG_DONT_READ);
        w->http3_ctx.accept_ctx = &w->accept;
        w->http3_ctx.send_retry = 1;
        w->http3_ctx.qpack = (h2o_http3_qpack_context_t){16384, 16384};
        /* calloc zeroed the plaintext; this process is a single
         * node (node_id 0), thread_id distinguishes the loops. */
        w->next_cid.thread_id = (unsigned)(w - g_h2o->workers) & 0xFFFFFFu;
        h2o_http3_server_init_context(&w->ctx, &w->http3_ctx.super, w->loop, usock, NULL,
                                      g_h2o->quic_ctx, &w->next_cid, quic_on_accept, NULL,
                                      g_h2o->config.http3.use_gso);
        /* h2o_evloop_socket_create adopted the fd; the raw fd is
         * owned by the quic socket now (closed by dispose). */
        w->udp_fd = -1;
        /* Cross-thread forwarding: packets for this loop's CIDs
         * that arrived on a sibling's UDP socket come in here. */
        h2o_quic_set_forwarding_context(&w->http3_ctx.super, 0, 4, davh2o_forward_quic_packets,
                                        davh2o_preprocess_forwarded);
        if (w->fwd_rfd >= 0) {
            w->fwd_sock = h2o_evloop_socket_create(w->loop, w->fwd_rfd, H2O_SOCKET_FLAG_DONT_READ);
            w->fwd_sock->data = w;
            h2o_socket_read_start(w->fwd_sock, davh2o_forwarded_on_read);
        }
    }
    /* Every loop thread reads the shared SIGTERM pipe byte so
     * shutdown begins on all loops promptly (the byte is
     * consumed by whoever wakes first; the flag is atomic). */
    if (w->term_rfd >= 0) {
        w->tsock = h2o_evloop_socket_create(w->loop, w->term_rfd, 0);
        w->tsock->data = w;
        h2o_socket_read_start(w->tsock, on_term_read);
    }
    if (w == &g_h2o->workers[0] && g_h2o->hup_rfd >= 0) {
        /* No DONT_READ flag (that is for listener sockets whose
         * accept callback does its own reads): the evloop must
         * drain the pipe itself, or the level-triggered epoll
         * entry refires forever and the callback spins. */
        h2o_socket_t *hsock = h2o_evloop_socket_create(w->loop, g_h2o->hup_rfd, 0);
        h2o_socket_read_start(hsock, on_hup_read);
    }
    /* h2o_evloop_run returns -1 when epoll_wait is interrupted
     * (EINTR, e.g. by SIGHUP): that is not a fatal error - the
     * self-pipe byte is already queued and the next iteration
     * delivers it. Any other -1 ends this worker. During
     * shutdown the loop exits once the drain deadline passes;
     * an idle loop exits as soon as the flag is set (nothing
     * left to finish). Timers keep epoll_wait bounded. */
    for (;;) {
        errno = 0;
        int32_t wait_ms = INT32_MAX;
        if (!w->drain_armed && atomic_load_explicit(&g_h2o->shutting_down, memory_order_relaxed))
            wait_ms = 250;
        if (w->drain_armed) {
            long remain = (long)(w->drain_deadline - time(NULL));
            if (remain <= 0)
                break;
            wait_ms = (int32_t)(remain > 1000 ? 1000 : remain * 1000);
        }
        /* Defensive: if another loop got the term byte first
         * (shared-pipe fallback beyond the fd cap), arm our own
         * drain from the global flag. */
        if (!w->drain_armed && atomic_load_explicit(&g_h2o->shutting_down, memory_order_relaxed)) {
            on_term_read(w->tsock, NULL);
            continue;
        }
        int rc = h2o_evloop_run(w->loop, wait_ms);
        if (rc == 0) {
            if (w->drain_armed && time(NULL) >= w->drain_deadline)
                break;
            continue;
        }
        if (errno == EINTR) {
            if (w->drain_armed && time(NULL) >= w->drain_deadline)
                break;
            continue;
        }
        break;
    }
    if (w->drain_armed)
        h2o_timer_unlink(&w->drain_timer);
    if (w->lsock) {
        h2o_socket_read_stop(w->lsock);
        h2o_socket_close(w->lsock);
        w->lsock = NULL;
    }
    if (w->tsock) {
        h2o_socket_read_stop(w->tsock);
        h2o_socket_close(w->tsock);
        w->tsock = NULL;
    }
    if (w->http3_enabled) {
        /* Stop QUIC accepting, then dispose the per-loop context
         * (closes the UDP socket and frees the connection maps).
         * h2o_quic_dispose_context asserts the maps are empty;
         * with graceful_shutdown_timeout set (see serve), live
         * QUIC connections are hard-closed well before the drain
         * deadline, so this holds on the normal path - a conn
         * still lingering at deadline expiry would trip the
         * assert, but the process exits immediately after the
         * joins either way. */
        w->http3_ctx.super.acceptor = NULL;
        h2o_quic_ctx_t *qc = &w->http3_ctx.super;
        if (qc->sock.sock) {
            h2o_quic_dispose_context(qc);
            qc->sock.sock = NULL;
        }
        if (w->udp_fd >= 0) {
            close(w->udp_fd);
            w->udp_fd = -1;
        }
        if (w->fwd_sock) {
            h2o_socket_read_stop(w->fwd_sock);
            h2o_socket_close(w->fwd_sock);
            w->fwd_sock = NULL;
            w->fwd_rfd = -1; /* adopted by the socket */
        }
        for (int s = 0; s < 2; s++) {
            if (w->addr_token_enc[s]) {
                ptls_aead_free(w->addr_token_enc[s]);
                w->addr_token_enc[s] = NULL;
            }
            if (w->addr_token_dec[s]) {
                ptls_aead_free(w->addr_token_dec[s]);
                w->addr_token_dec[s] = NULL;
            }
        }
    }
#ifdef ALLDAV_HAVE_LDAP
    if (w->ldap) {
        ad_ldap_close(w->ldap);
        w->ldap = NULL;
    }
#endif
    return NULL;
}

/* Create spool_dir and every missing parent below it. The
 * directory lives below the store root, whose own tree is
 * already created by dav_store_open_fs/vdir; this helper only
 * has to supply the managed .alldav.d/spool tail. A failure
 * leaves spool_dir unset so requests fall back to TMPDIR. */
static int ensure_spool_dir(const char *path) {
    char tmp[4096];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp))
        return -1;
    memcpy(tmp, path, len + 1);
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] != '/')
            continue;
        tmp[i] = '\0';
        if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
            return -1;
        tmp[i] = '/';
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST)
        return -1;
    struct stat st;
    if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode))
        return -1;
    return 0;
}

/* Normalize a configured DAV mount into the shape the strip
 * and href joins expect: "" for root, else "/seg[/seg...]" with
 * a leading slash and no trailing slash. A mount written as
 * "dav", "/dav/" or "/" therefore behaves exactly like "/dav"
 * or "" resp. ("/dav/" would otherwise never strip, because the
 * request path never contains the double slash the strip test
 * would look for). Returns a malloc'd string ("" possible). */
static char *davh2o_normalize_mount(const char *mount) {
    if (!mount)
        mount = "";
    size_t n = strlen(mount);
    while (n > 0 && mount[n - 1] == '/')
        n--;
    if (n == 0)
        return ad_xstrdup("");
    bool rooted = mount[0] == '/';
    char *out = malloc(n + (rooted ? 1 : 2));
    if (!out)
        return NULL;
    char *p = out;
    if (!rooted)
        *p++ = '/';
    memcpy(p, mount, n);
    p[n] = '\0';
    return out;
}

int davh2o_serve(const davh2o_options_t *options) {
    if (!options || !options->store || options->port <= 0 || options->port > 65535)
        return -1;
    davh2o_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.store = options->store;
    ctx.mount_owned = davh2o_normalize_mount(options->mount);
    ctx.mount = ctx.mount_owned ? ctx.mount_owned : (options->mount ? options->mount : "");
    ctx.nextcloud_enabled = options->nextcloud_enabled;
    ctx.nc_options = options->nc_options;
    if (!ctx.nc_options.mount || !ctx.nc_options.mount[0])
        ctx.nc_options.mount = "/remote.php/dav";
    /* Per-user files: strict {user} binding plus the owner->
     * delegate resolver for anonymous public links. fs_multi is
     * borrowed from the caller (main.c), so it must be linked
     * before any dispatch can run; the resolver ud therefore
     * points into this ctx (stable for the serve lifetime). */
    ctx.fs_multi = options->fs_multi;
    if (ctx.fs_multi) {
        ctx.nc_options.per_user_files = true;
        if (!ctx.nc_options.store_for_owner) {
            ctx.nc_options.store_for_owner = davh2o_store_for_owner;
            ctx.nc_options.store_for_owner_ud = &ctx;
        }
    }
    /* nextcloud-layer diagnostics (login-flow grant failures and
     * kin) ride the leveled log at warn severity */
    if (!ctx.nc_options.diag)
        ctx.nc_options.diag = davh2o_nc_diag;
#ifdef ALLDAV_HAVE_LIBCRYPTO
    /* the login-flow grant verifies browser credentials through
     * this adapter's own composition (LDAP/app_password/stub) */
    if (!ctx.nc_options.auth_verify) {
        ctx.nc_options.auth_verify = auth_verify_login_flow;
        ctx.nc_options.auth_verify_ud = NULL;
    }
#endif
    ctx.basic_user = options->basic_user ? strdup(options->basic_user) : NULL;
    ctx.basic_pass = options->basic_pass ? strdup(options->basic_pass) : NULL;
    ctx.app_password_dir = options->app_password_dir ? strdup(options->app_password_dir) : NULL;
    ctx.host = options->host ? strdup(options->host) : strdup("127.0.0.1");
    ctx.tls_cert_file = options->tls_cert_file ? strdup(options->tls_cert_file) : NULL;
    ctx.tls_key_file = options->tls_key_file ? strdup(options->tls_key_file) : NULL;
    ctx.port = options->port;
    ctx.proxy_protocol = options->proxy_protocol;
    ctx.log_level = options->log_level;
    ctx.log_file = options->log_file ? strdup(options->log_file) : NULL;
    ctx.log_fp = stderr;
    ctx.log_fp_owned = false;
    atomic_store_explicit(&ctx.metrics_enabled, options->metrics_enabled, memory_order_relaxed);
    atomic_store_explicit(&ctx.max_body_bytes,
                          options->max_body_bytes > DAVH2O_MAX_BODY ? DAVH2O_MAX_BODY
                          : options->max_body_bytes > 0             ? options->max_body_bytes
                                                                    : DAVH2O_DEFAULT_BODY,
                          memory_order_relaxed);
    ctx.nworkers = options->workers > 0 ? options->workers : 1;
    ctx.shutdown_timeout = options->shutdown_timeout;
    if (options->quota_bytes > 0)
        dav_store_set_quota(ctx.store, (uint64_t)options->quota_bytes);
    ctx.term_wfds = NULL;
    ctx.nterm_wfds = 0;
    atomic_store_explicit(&ctx.shutting_down, false, memory_order_relaxed);
    /* Handoff pool sizing: job_workers 0 = same as loop workers,
     * -1 (or any negative) = disabled (inline execution),
     * positive = that many job workers. Queue capacity bounds
     * queued+executing jobs; 0 = 256. */
    ctx.njob_workers = options->job_workers < 0   ? 0
                       : options->job_workers > 0 ? options->job_workers
                                                  : ctx.nworkers;
    ctx.job_queue_capacity = options->job_queue_capacity > 0 ? options->job_queue_capacity : 256;
    if (ctx.njob_workers > 0) {
        if (ctx.job_queue_capacity < 1)
            ctx.job_queue_capacity = 256;
        ctx.jobq.buf = calloc((size_t)ctx.job_queue_capacity, sizeof(dav_job_t *));
        ctx.job_workers = calloc((size_t)ctx.njob_workers, sizeof(dav_job_worker_t));
        if (!ctx.jobq.buf || !ctx.job_workers) {
            free(ctx.mount_owned);
            free(ctx.basic_user);
            free(ctx.basic_pass);
            free(ctx.app_password_dir);
            free(ctx.spool_dir);
            free(ctx.host);
            free(ctx.tls_cert_file);
            free(ctx.tls_key_file);
            free(ctx.log_file);
            free(ctx.drop_user);
            free(ctx.drop_group);
            free(ctx.rights_file);
            free(ctx.storage_uid);
            free(ctx.jobq.buf);
            free(ctx.job_workers);
            return -1;
        }
        ctx.jobq.cap = (size_t)ctx.job_queue_capacity;
        pthread_mutex_init(&ctx.jobq.mu, NULL);
        pthread_cond_init(&ctx.jobq.not_empty, NULL);
        atomic_store_explicit(&ctx.jobq.pending, 0, memory_order_relaxed);
        for (int i = 0; i < ctx.njob_workers; i++) {
            ctx.job_workers[i].queue = &ctx.jobq;
            ctx.job_workers[i].index = (size_t)i;
        }
    }
    pthread_mutex_init(&ctx.log_mu, NULL);
    pthread_mutex_init(&ctx.rl_mu, NULL);
    pthread_mutex_init(&ctx.rights_mu, NULL);
    pthread_mutex_init(&ctx.auth_cache_mu, NULL);
    /* ALLDAV_AUTH_CACHE=0 leaves the key zeroed: the shared cache
     * stays off and every request verifies against the backends
     * (operator escape hatch; the latency gate exercises this
     * shape to prove its budgets catch the uncached path) */
    const char *ac_env = getenv("ALLDAV_AUTH_CACHE");
    bool cache_disabled = ac_env && strcmp(ac_env, "0") == 0;
    if (!cache_disabled && RAND_bytes(ctx.auth_cache_key, (int)sizeof(ctx.auth_cache_key)) != 1) {
        /* Cache key unavailable: the cache stays off (zero key)
         * and every request verifies against the backends. */
        cache_disabled = true;
    }
    if (cache_disabled)
        memset(ctx.auth_cache_key, 0, sizeof(ctx.auth_cache_key));
    ctx.workers = calloc((size_t)ctx.nworkers, sizeof(davh2o_worker_t));
    if (!ctx.workers) {
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        return -1;
    }
    ctx.rl_max_failures = options->auth_max_failures > 0 ? options->auth_max_failures : 10;
    ctx.rl_refill_seconds = options->auth_refill_seconds > 0 ? options->auth_refill_seconds : 6;
    ctx.drop_user = options->drop_user ? strdup(options->drop_user) : NULL;
    ctx.drop_group = options->drop_group ? strdup(options->drop_group) : NULL;
    ctx.rights_mode = options->rights_mode;
    ctx.rights_file = options->rights_file ? strdup(options->rights_file) : NULL;
    ctx.storage_uid = options->storage_uid ? strdup(options->storage_uid) : NULL;
    /* ctx.fs_multi linked above, before nc_options use. */
#ifdef ALLDAV_HAVE_LDAP
    if (options->ldap) {
        /* Probe-open once here so a malformed LDAP configuration
         * refuses startup on this thread; each worker thread then
         * opens its own backend (per-thread pools, Sec. 11.1). */
        ad_ldap_t *probe = NULL;
        ad_ldap_err_t le = ad_ldap_open(options->ldap, &probe);
        if (le != AD_LDAP_OK) {
            fprintf(stderr, "davh2o: LDAP backend rejected configuration (%d)\n", (int)le);
            free(ctx.mount_owned);
            free(ctx.basic_user);
            free(ctx.basic_pass);
            free(ctx.app_password_dir);
            free(ctx.spool_dir);
            free(ctx.host);
            free(ctx.tls_cert_file);
            free(ctx.tls_key_file);
            free(ctx.log_file);
            free(ctx.drop_user);
            free(ctx.drop_group);
            free(ctx.rights_file);
            free(ctx.storage_uid);
            free(ctx.workers);
            return -1;
        }
        ad_ldap_close(probe);
        ctx.ldap_cfg = options->ldap;
    }
#else
    if (options->ldap) {
        fprintf(stderr, "davh2o: LDAP configured but built without libldap support\n");
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        free(ctx.workers);
        return -1;
    }
#endif
    if (ctx.rights_mode == DAVRIGHTS_FILE) {
        if (!ctx.rights_file || !ctx.rights_file[0] ||
            rights_parse_file(ctx.rights_file, &ctx.grants, &ctx.ngrants) != 0) {
            fprintf(stderr, "davh2o: cannot load rights file '%s'\n",
                    ctx.rights_file ? ctx.rights_file : "(none)");
            free(ctx.mount_owned);
            free(ctx.basic_user);
            free(ctx.basic_pass);
            free(ctx.app_password_dir);
            free(ctx.spool_dir);
            free(ctx.host);
            free(ctx.tls_cert_file);
            free(ctx.tls_key_file);
            free(ctx.log_file);
            free(ctx.drop_user);
            free(ctx.drop_group);
            free(ctx.rights_file);
            free(ctx.storage_uid);
            ldap_ctx_close(&ctx);
            free(ctx.workers);
            return -1;
        }
    }
    ctx.on_sighup = options->on_sighup;
    ctx.sighup_ud = options->sighup_ud;
    ctx.hup_rfd = -1;
    ctx.hup_wfd = -1;
    ctx.started_at = time(NULL);
    if (ctx.log_file && ctx.log_file[0]) {
        FILE *fp = NULL;
        bool owned = false;
        if (log_open_into(ctx.log_file, &fp, &owned) != 0) {
            fprintf(stderr, "davh2o: cannot open log file '%s': %s\n", ctx.log_file,
                    strerror(errno));
            free(ctx.mount_owned);
            free(ctx.basic_user);
            free(ctx.basic_pass);
            free(ctx.app_password_dir);
            free(ctx.spool_dir);
            free(ctx.host);
            free(ctx.tls_cert_file);
            free(ctx.tls_key_file);
            free(ctx.log_file);
            free(ctx.drop_user);
            free(ctx.drop_group);
            free(ctx.rights_file);
            free(ctx.storage_uid);
            ldap_ctx_close(&ctx);
            free(ctx.workers);
            return -1;
        }
        ctx.log_fp = fp;
        ctx.log_fp_owned = owned;
    }
    if ((ctx.tls_cert_file == NULL) != (ctx.tls_key_file == NULL)) {
        fprintf(stderr, "davh2o: TLS needs both cert and key files\n");
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        rights_grants_free(ctx.grants, ctx.ngrants);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        ldap_ctx_close(&ctx);
        free(ctx.workers);
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        return -1;
    }
    g_h2o = &ctx;

    signal(SIGPIPE, SIG_IGN);
    h2o_config_init(&ctx.config);
    /* h2o protocol-layer entity cap: adapter cap + 1 (see above). */
    ctx.config.max_request_entity_size =
        (size_t)atomic_load_explicit(&ctx.max_body_bytes, memory_order_relaxed) + 1;
    /* HTTP/3 graceful shutdown: h2o sends GOAWAY at
     * request_shutdown and hard-closes stragglers after this
     * timeout. Half the drain budget (default 10s) leaves room
     * for the loop deadline to fire afterwards. */
    ctx.config.http3.graceful_shutdown_timeout =
        (uint64_t)(ctx.shutdown_timeout > 0 ? ctx.shutdown_timeout : 10) * 500;
    h2o_hostconf_t *hostconf =
        h2o_config_register_host(&ctx.config, h2o_iovec_init(H2O_STRLIT("default")), 65535);
    h2o_pathconf_t *pathconf = h2o_config_register_path(hostconf, "/", 0);
    h2o_handler_t *handler = h2o_create_handler(pathconf, sizeof(*handler));
    handler->on_req = dav_on_req;
    /* PUT bodies stream to a spool file (see spool_write_req);
     * every other method keeps the buffered path. */
    handler->supports_request_streaming = 1;
    ctx.http3_enabled = options->http3_enabled;
    if (ctx.http3_enabled && !(ctx.tls_cert_file && ctx.tls_key_file)) {
        fprintf(stderr, "davh2o: HTTP/3 requires a TLS certificate and key\n");
        g_h2o = NULL;
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        rights_grants_free(ctx.grants, ctx.ngrants);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        ldap_ctx_close(&ctx);
        free(ctx.workers);
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        return -1;
    }
    if (ctx.tls_cert_file && ctx.tls_key_file &&
        setup_ssl_ctx(ctx.tls_cert_file, ctx.tls_key_file) != 0) {
        g_h2o = NULL;
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        rights_grants_free(ctx.grants, ctx.ngrants);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        ldap_ctx_close(&ctx);
        free(ctx.workers);
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        return -1;
    }
    if (ctx.http3_enabled && setup_quic_ctx(&ctx.config) != 0) {
        g_h2o = NULL;
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        rights_grants_free(ctx.grants, ctx.ngrants);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        ldap_ctx_close(&ctx);
        free(ctx.workers);
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        if (ctx.ssl_ctx)
            SSL_CTX_free(ctx.ssl_ctx);
        return -1;
    }
    int rc = 0;
    for (int i = 0; i < ctx.nworkers && rc == 0; i++) {
        ctx.workers[i].listen_fd = bind_listener_fd();
        if (ctx.workers[i].listen_fd < 0)
            rc = -1;
    }
    if (rc == 0 && ctx.http3_enabled) {
        for (int i = 0; i < ctx.nworkers && rc == 0; i++) {
            ctx.workers[i].udp_fd = bind_udp_fd();
            ctx.workers[i].http3_enabled = true;
            if (ctx.workers[i].udp_fd < 0)
                rc = -1;
        }
    }
    /* Cross-thread QUIC forwarding pairs (one per loop): created
     * here, before privdrop, like the UDP sockets. Read ends are
     * registered by each worker thread; write ends are shared
     * by index for the forward callback. */
    if (rc == 0 && ctx.http3_enabled) {
        ctx.quic_fwd_wfds = calloc((size_t)(ctx.nworkers > 0 ? ctx.nworkers : 1), sizeof(int));
        if (!ctx.quic_fwd_wfds) {
            fprintf(stderr, "davh2o: quic_fwd_wfds calloc failed; "
                            "cross-thread forwarding disabled\n");
        } else {
            bool any_pair = false;
            for (int i = 0; i < ctx.nworkers; i++) {
                int fds[2];
                ctx.workers[i].fwd_rfd = -1;
                ctx.quic_fwd_wfds[i] = -1;
                if (socketpair(AF_UNIX, SOCK_DGRAM, 0, fds) != 0) {
                    /* Some sandboxes deny socketpair; forwarding is
                     * an optimization (migration), never fatal. */
                    continue;
                }
                any_pair = true;
                ctx.workers[i].fwd_rfd = fds[0];
                ctx.quic_fwd_wfds[i] = fds[1];
            }
            if (!any_pair) {
                fprintf(stderr, "davh2o: socketpair unavailable; QUIC cross-thread "
                                "forwarding disabled (migration unsupported)\n");
                free(ctx.quic_fwd_wfds);
                ctx.quic_fwd_wfds = NULL;
            }
        }
    }
    if (rc != 0) {
        for (int i = 0; i < ctx.nworkers; i++) {
            if (ctx.workers[i].listen_fd > 0)
                close(ctx.workers[i].listen_fd);
            if (ctx.workers[i].udp_fd > 0)
                close(ctx.workers[i].udp_fd);
        }
        if (ctx.http3_enabled)
            teardown_quic_ctx();
        g_h2o = NULL;
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        rights_grants_free(ctx.grants, ctx.ngrants);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        ldap_ctx_close(&ctx);
        free(ctx.workers);
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        if (ctx.ssl_ctx)
            SSL_CTX_free(ctx.ssl_ctx);
        return -1;
    }
    /* Privilege drop now that bind + TLS load + log open are done
     * (DESIGN Sec. 12). Refusal to serve with the wrong ids. */
    if (drop_privileges(&ctx) != 0) {
        for (int i = 0; i < ctx.nworkers; i++) {
            if (ctx.workers[i].listen_fd > 0)
                close(ctx.workers[i].listen_fd);
            if (ctx.workers[i].udp_fd > 0)
                close(ctx.workers[i].udp_fd);
        }
        if (ctx.http3_enabled)
            teardown_quic_ctx();
        g_h2o = NULL;
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        rights_grants_free(ctx.grants, ctx.ngrants);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        ldap_ctx_close(&ctx);
        free(ctx.workers);
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        if (ctx.ssl_ctx)
            SSL_CTX_free(ctx.ssl_ctx);
        return -1;
    }
    /* Streamed PUTs spool below the store root when root_label
     * names it (both production entry points do). The managed
     * dot-directory keeps spool files out of DAV listings.
     * Create it only after the privilege drop: a directory made
     * by the initial (possibly root) process would not be
     * writable by the serving user. Creation failure leaves
     * spool_dir unset and requests fall back to TMPDIR. */
    if (options->root_label && options->root_label[0]) {
        size_t rl = strlen(options->root_label);
        while (rl > 1 && options->root_label[rl - 1] == '/')
            rl--;
        const char suffix[] = "/.alldav.d/spool";
        char *spool = malloc(rl + sizeof(suffix));
        if (spool) {
            memcpy(spool, options->root_label, rl);
            memcpy(spool + rl, suffix, sizeof(suffix));
            if (ensure_spool_dir(spool) == 0)
                ctx.spool_dir = spool;
            else
                free(spool);
        }
    }
    /* SIGTERM/SIGINT: one pipe per loop thread (handler writes a
     * byte to every write end; each loop reads its own and
     * drains - see on_term_read). Always installed - the test
     * adapter benefits too. */
    ctx.term_wfds = calloc((size_t)ctx.nworkers, sizeof(int));
    if (ctx.term_wfds) {
        ctx.nterm_wfds = ctx.nworkers;
        for (int i = 0; i < ctx.nworkers; i++) {
            int fds[2];
            ctx.workers[i].term_rfd = -1;
            ctx.term_wfds[i] = -1;
            if (pipe(fds) == 0) {
                ctx.workers[i].term_rfd = fds[0];
                ctx.term_wfds[i] = fds[1];
                g_term_wfds[i] = fds[1];
            }
        }
        g_nterm_wfds = ctx.nterm_wfds;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = sigterm_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_RESTART;
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
    }
    /* SIGHUP self-pipe: the signal handler only writes a byte; the
     * reload callback runs on the evloop thread. */
    if (ctx.on_sighup) {
        int fds[2];
        if (pipe(fds) == 0) {
            ctx.hup_rfd = fds[0];
            ctx.hup_wfd = fds[1];
            g_hup_wfd = fds[1];
            struct sigaction sa;
            memset(&sa, 0, sizeof(sa));
            sa.sa_handler = sighup_handler;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = SA_RESTART;
            sigaction(SIGHUP, &sa, NULL);
        }
    }
    {
        pthread_mutex_lock(&ctx.log_mu);
        fprintf(ctx.log_fp,
                "davh2o root=%s %s:%ld mount=%s%s%s%s workers=%d job_workers=%d job_queue=%ld\n",
                options->root_label ? options->root_label : "?", ctx.host, options->port,
                ctx.mount[0] ? ctx.mount : "/", ctx.ssl_ctx ? " tls" : "",
                ctx.proxy_protocol ? " proxy" : "", ctx.http3_enabled ? " http3" : "", ctx.nworkers,
                ctx.njob_workers, ctx.job_queue_capacity);
        fflush(ctx.log_fp);
        pthread_mutex_unlock(&ctx.log_mu);
    }
    /* Job workers first: the completion channel must be
     * drainable before any loop thread can accept work. Their
     * LDAP handles open here (post-privdrop, like the loops);
     * a failed open just means that worker has no LDAP backend
     * (same degradation as loop threads). */
    int job_spawned = 0;
    for (int i = 0; i < ctx.njob_workers; i++) {
        if (pthread_create(&ctx.job_workers[i].tid, NULL, job_worker_main, &ctx.job_workers[i]) !=
            0) {
            fprintf(stderr, "davh2o: pthread_create failed for job worker %d\n", i);
            break;
        }
        job_spawned++;
    }
    if (ctx.njob_workers > 0 && job_spawned == 0) {
        /* Cannot hand off at all: fall back to inline execution
         * rather than refusing to serve. Loop threads see
         * njob_workers > 0 but no queue progress - so disable
         * the handoff explicitly. */
        fprintf(stderr, "davh2o: no job workers spawned; falling back to inline execution\n");
        ctx.njob_workers = 0;
    } else if (job_spawned < ctx.njob_workers) {
        fprintf(stderr, "davh2o: only %d of %d job workers spawned\n", job_spawned,
                ctx.njob_workers);
        /* The queue is drained by whoever spawned; record the
         * live count for the drain loop at shutdown. */
        ctx.njob_workers = job_spawned;
    }
    int spawned = 0;
    for (int i = 0; i < ctx.nworkers; i++) {
        if (pthread_create(&ctx.workers[i].tid, NULL, worker_main, &ctx.workers[i]) != 0) {
            fprintf(stderr, "davh2o: pthread_create failed for worker %d\n", i);
            break;
        }
        ctx.workers[i].started = true;
        spawned++;
    }
    if (spawned == 0) {
        for (int i = 0; i < ctx.nworkers; i++) {
            if (ctx.workers[i].listen_fd > 0)
                close(ctx.workers[i].listen_fd);
            if (ctx.workers[i].udp_fd > 0)
                close(ctx.workers[i].udp_fd);
        }
        if (ctx.http3_enabled)
            teardown_quic_ctx();
        g_h2o = NULL;
        free(ctx.mount_owned);
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.app_password_dir);
        free(ctx.spool_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        rights_grants_free(ctx.grants, ctx.ngrants);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        ldap_ctx_close(&ctx);
        free(ctx.workers);
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        if (ctx.ssl_ctx)
            SSL_CTX_free(ctx.ssl_ctx);
        pthread_mutex_destroy(&ctx.log_mu);
        pthread_mutex_destroy(&ctx.rl_mu);
        pthread_mutex_destroy(&ctx.rights_mu);
        pthread_mutex_destroy(&ctx.auth_cache_mu);
        return -1;
    }
    /* All loops spawned and accepting: tell the service manager
     * (Type=notify units wait for this). No-op without
     * $NOTIFY_SOCKET. */
    sd_notify_best_effort("READY=1");
    /* Shutdown bound: detached watchdog that terminates the
     * process if a drain ever wedges past budget+grace (see
     * shutdown_watchdog_main). Failure to spawn only loses the
     * bound, never serving. */
    {
        pthread_t wtid;
        pthread_attr_t attr;
        if (pthread_attr_init(&attr) == 0) {
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            if (pthread_create(&wtid, &attr, shutdown_watchdog_main, NULL) != 0)
                fprintf(stderr, "davh2o: shutdown watchdog spawn failed; drain unbounded\n");
            pthread_attr_destroy(&attr);
        }
    }
    for (int i = 0; i < spawned; i++)
        pthread_join(ctx.workers[i].tid, NULL);
    /* Loops are down: no new jobs can arrive. Drain the queue
     * (workers finish queued jobs and post completions to now-
     * dead loops - the receiver callback will never run, so
     * those jobs leak by design at shutdown; freeing them here
     * would race the workers' posts. The process is exiting,
     * so the leak is bounded and harmless), then stop them. */
    if (ctx.njob_workers > 0) {
        jobq_shutdown();
        for (int i = 0; i < job_spawned; i++)
            pthread_join(ctx.job_workers[i].tid, NULL);
    }
    /* Joins done: the watchdog stands down (it polls serve_done
     * and exits without firing). */
    atomic_store_explicit(&ctx.serve_done, true, memory_order_release);
    for (int i = 0; i < ctx.nworkers; i++)
        if (ctx.workers[i].listen_fd > 0)
            close(ctx.workers[i].listen_fd);
    /* QUIC state is process-wide and read-only on the loops;
     * safe to release now that every worker thread joined. */
    if (ctx.http3_enabled)
        teardown_quic_ctx(); /* also closes the forwarding pairs */
    g_h2o = NULL;
    g_hup_wfd = -1;
    g_nterm_wfds = 0;
    signal(SIGHUP, SIG_DFL);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    if (ctx.term_wfds) {
        for (int i = 0; i < ctx.nworkers; i++) {
            if (ctx.term_wfds[i] >= 0)
                close(ctx.term_wfds[i]);
            if (ctx.workers[i].term_rfd >= 0)
                close(ctx.workers[i].term_rfd);
        }
        free(ctx.term_wfds);
        ctx.term_wfds = NULL;
    }
    if (ctx.hup_rfd >= 0)
        close(ctx.hup_rfd);
    if (ctx.hup_wfd >= 0)
        close(ctx.hup_wfd);
    free(ctx.mount_owned);
    free(ctx.basic_user);
    free(ctx.basic_pass);
    free(ctx.app_password_dir);
    free(ctx.spool_dir);
    free(ctx.host);
    free(ctx.tls_cert_file);
    free(ctx.tls_key_file);
    free(ctx.log_file);
    free(ctx.drop_user);
    free(ctx.drop_group);
    rights_grants_free(ctx.grants, ctx.ngrants);
    free(ctx.rights_file);
    free(ctx.storage_uid);
    ldap_ctx_close(&ctx);
    free(ctx.workers);
    free(ctx.job_workers);
    free(ctx.jobq.buf);
    if (ctx.njob_workers > 0 || ctx.jobq.buf) {
        pthread_mutex_destroy(&ctx.jobq.mu);
        pthread_cond_destroy(&ctx.jobq.not_empty);
    }
    if (ctx.log_fp_owned)
        fclose(ctx.log_fp);
    if (ctx.ssl_ctx)
        SSL_CTX_free(ctx.ssl_ctx);
    pthread_mutex_destroy(&ctx.log_mu);
    pthread_mutex_destroy(&ctx.rl_mu);
    pthread_mutex_destroy(&ctx.rights_mu);
    pthread_mutex_destroy(&ctx.auth_cache_mu);
    return 0;
}
