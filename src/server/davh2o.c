#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * libdavh2o - h2o adapter over libdavcore (DESIGN Sec. 4).
 *
 * Event-loop thread owns all h2o types. on_req copies method/path/headers
 * into owned dav_request_t, runs dav_dispatch synchronously (worker pools
 * arrive with a later phase), then streams the plan back: in-memory
 * bodies via a generator, file bodies via pread on the plan fd.
 *
 * Request bodies use the buffered path (req->entity). Callers own the
 * store and its lifetime; davh2o_serve() blocks in the evloop until it
 * exits. One server per process (file-static context below), which
 * matches every current deployment of this code.
 */
#include "alldav/davh2o.h"
#include "alldav/auth.h"
#include "alldav/dav.h"
#ifdef ALLDAV_HAVE_LIBCRYPTO
#include "alldav/nextcloud.h"
#endif
#include "h2o.h"
#include "h2o/socket/evloop.h"
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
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

typedef struct {
    dav_store_t *store;
    const char *mount;
    bool nextcloud_enabled;
    dav_nextcloud_options_t nc_options;
    char *basic_user; /* copied; NULL/empty = stub disabled */
    char *basic_pass;
    char *apppw_store_dir; /* copied; NULL = app passwords off */
    char *host;            /* copied bind host */
    char *tls_cert_file;   /* copied; both NULL = plain HTTP */
    char *tls_key_file;
    bool proxy_protocol;
    long port;
    /* observability (DESIGN Sec. 12) */
    davlog_level_t log_level;
    char *log_file; /* copied; NULL = stderr */
    FILE *log_fp;
    bool log_fp_owned;
    bool metrics_enabled;
    long max_body_bytes;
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
        bool used;
    } rl_buckets[1024];
    size_t rl_nbuckets;
    char *drop_user;  /* copied; NULL = no privilege drop */
    char *drop_group; /* copied; NULL = target user's primary group */
    /* rights (Sec. 11.2) */
    davrights_mode_t rights_mode;
    char *rights_file; /* copied */
    char *storage_uid; /* copied; NULL = fs mode */
    dav_rights_grant_t *grants;
    size_t ngrants;
    ad_ldap_t *ldap; /* opened backend; NULL = LDAP off */
    void (*on_sighup)(void *ud);
    void *sighup_ud;
    int hup_rfd;
    int hup_wfd;
    time_t started_at;
    uint64_t n_req, n_2xx, n_3xx, n_4xx, n_5xx, n_other, n_bytes;
    uint64_t n_auth_ok, n_auth_fail, n_auth_none, n_rate_limited;
    SSL_CTX *ssl_ctx;
    h2o_globalconf_t config;
    h2o_context_t ctx;
    h2o_accept_ctx_t accept;
} davh2o_ctx_t;

static davh2o_ctx_t *g_h2o;

typedef struct {
    h2o_generator_t gen;
    dav_response_t resp;
    int fd;           /* plan fd (takes ownership from resp) */
    uint64_t off;     /* remaining offset into file */
    uint64_t left;    /* remaining bytes */
    int sent_headers; /* response headers already installed */
} adapter_gen_t;

static void gen_stop(h2o_generator_t *gen, h2o_req_t *req) {
    (void)req;
    adapter_gen_t *ag = (adapter_gen_t *)gen;
    dav_response_free(&ag->resp);
    free(ag);
}

static void gen_proceed(h2o_generator_t *gen, h2o_req_t *req) {
    adapter_gen_t *ag = (adapter_gen_t *)gen;
    if (ag->fd >= 0) {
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
        /* h2o holds the buffer until proceed is called again (send is
           synchronous-copy into the ostream in evloop flavour); to be
           safe against async ostream semantics, keep a simple contract:
           the buffer is freed in the *next* proceed/stop via a one-slot
           stash. Simplest correct approach for this phase: free here only
           when FINAL was just sent has an async-use risk, so instead leak
           one buffer per chunk into the request pool? No: h2o_send in the
           evloop build copies into socket buffers before returning for
           in-order sends, and proceed is only re-entered after the
           previous chunk was flushed. Freeing now matches simple.c-style
           generators used with h2o_send_inline buffers. */
        free(buf);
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

static adapter_gen_t *make_generator(dav_response_t *resp) {
    adapter_gen_t *ag = calloc(1, sizeof(*ag));
    if (!ag)
        return NULL;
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
    if (g_h2o && g_h2o->ldap)
        return true;
    if (g_h2o && g_h2o->apppw_store_dir && g_h2o->apppw_store_dir[0])
        return true;
    const char *u = g_h2o ? g_h2o->basic_user : NULL;
    return u && u[0];
}

typedef enum { AUTH_OK = 0, AUTH_DENIED, AUTH_UNAVAILABLE } auth_outcome_t;

/* Close the LDAP backend when built with support; no-op otherwise
 * (cleanup paths are shared). */
static void ldap_ctx_close(davh2o_ctx_t *ctx) {
#ifdef ALLDAV_HAVE_LDAP
    ad_ldap_close(ctx->ldap);
    ctx->ldap = NULL;
#else
    (void)ctx;
#endif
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
    bool saw_unavailable = false;
    auth_outcome_t out = AUTH_DENIED;
#ifdef ALLDAV_HAVE_LDAP
    if (g_h2o && g_h2o->ldap) {
        char princ[256];
        ad_ldap_err_t e = ad_ldap_verify(g_h2o->ldap, user, pass, princ, sizeof(princ));
        if (e == AD_LDAP_OK) {
            snprintf(principal_out, principal_out_sz, "%s", princ);
            out = AUTH_OK;
        } else if (e == AD_LDAP_UNAVAILABLE) {
            saw_unavailable = true;
        }
    }
#endif
    if (out != AUTH_OK && g_h2o && g_h2o->apppw_store_dir && g_h2o->apppw_store_dir[0]) {
        if (ad_apppw_verify_user(g_h2o->apppw_store_dir, user, pass) == AD_AUTH_OK) {
            snprintf(principal_out, principal_out_sz, "%s", user);
            out = AUTH_OK;
        }
    }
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
    explicit_bzero(pass, sizeof(pass));
    return out;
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
        if (memcmp(b, lo6, 16) == 0)
            *is_loopback = true;
        else if (memcmp(b, v4map, 12) == 0 && b[12] == 127)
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
    g_h2o->n_req++;
    g_h2o->n_bytes += bytes;
    if (status >= 200 && status < 300)
        g_h2o->n_2xx++;
    else if (status >= 300 && status < 400)
        g_h2o->n_3xx++;
    else if (status >= 400 && status < 500)
        g_h2o->n_4xx++;
    else if (status >= 500 && status < 600)
        g_h2o->n_5xx++;
    else
        g_h2o->n_other++;
    if (strcmp(auth, "ok") == 0)
        g_h2o->n_auth_ok++;
    else if (strcmp(auth, "fail") == 0)
        g_h2o->n_auth_fail++;
    else
        g_h2o->n_auth_none++;

    if (g_h2o->log_level < DAVLOG_INFO || !g_h2o->log_fp)
        return;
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
            method[0] ? method : "-", path[0] ? path : "-", status, (unsigned long long)bytes, auth,
            usrbuf);
    fflush(g_h2o->log_fp);
}

/* Render the Prometheus counters and serve them. Caller has
 * already verified: metrics enabled, exact /metrics path, GET,
 * loopback peer (the effective peer, so PROXY-supplied remote
 * addresses cannot reach this). */
static void serve_metrics(h2o_req_t *req) {
    char body[1280];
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
        "# HELP alldav_uptime_seconds Seconds since server start\n"
        "# TYPE alldav_uptime_seconds gauge\n"
        "alldav_uptime_seconds %ld\n",
        (unsigned long long)g_h2o->n_2xx, (unsigned long long)g_h2o->n_3xx,
        (unsigned long long)g_h2o->n_4xx, (unsigned long long)g_h2o->n_5xx,
        (unsigned long long)g_h2o->n_other, (unsigned long long)g_h2o->n_bytes,
        (unsigned long long)g_h2o->n_auth_ok, (unsigned long long)g_h2o->n_auth_fail,
        (unsigned long long)g_h2o->n_auth_none, (unsigned long long)g_h2o->n_rate_limited, up);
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
    while ((len = getline(&line, &lcap, fp)) > 0) {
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

/* Owning principal for a store-relative (or Nextcloud) path: the
 * storage uid in vdir mode, the files/{user} segment for
 * Nextcloud routes, else the first path segment. */
static bool rights_owner_of(const char *path, char *buf, size_t bufsz) {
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
    case DAVRIGHTS_FILE:
        for (size_t i = 0; i < g_h2o->ngrants; i++) {
            const dav_rights_grant_t *g = &g_h2o->grants[i];
            if (strcmp(g->user, "*") != 0 && strcmp(g->user, principal) != 0)
                continue;
            size_t cl = strlen(g->collection);
            if (strncmp(path, g->collection, cl) != 0)
                continue;
            return write_op ? g->can_write : g->can_read;
        }
        return false;
    case DAVRIGHTS_OWNER_ONLY:
        break;
    }
    /* OWNER_ONLY and (for writes) OWNER_WRITE */
    char owner[256];
    if (write_op) {
        if (!rights_owner_of(path, owner, sizeof(owner)))
            return false;
        return strcmp(owner, principal) == 0;
    }
    if (g_h2o->rights_mode == DAVRIGHTS_OWNER_WRITE)
        return true;
    if (!rights_owner_of(path, owner, sizeof(owner)))
        return true; /* root already handled above; defensive */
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
 * terminator. Single-threaded evloop: plain array, no locking.
 * True response-delay exponential backoff would need deferred
 * handler responses; the escalating Retry-After is the v1 client-
 * visible backoff. */

#define RL_TABLE_SIZE 1024

/* Attempted username from the Authorization header, "" when the
 * header is absent/invalid. No verification happens here. */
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
 * attempt; *retry_after gets seconds until the next token. */
static bool rl_limited(const char *peer, const char *user, long *retry_after) {
    int idx = rl_bucket(peer, user);
    double tokens = g_h2o->rl_buckets[idx].tokens;
    if (tokens >= 1.0)
        return false;
    double wait = (1.0 - tokens) * (double)g_h2o->rl_refill_seconds;
    long w = (long)(wait + 0.999);
    *retry_after = w < 1 ? 1 : w;
    return true;
}

static void rl_fail(const char *peer, const char *user) {
    int idx = rl_bucket(peer, user);
    if (g_h2o->rl_buckets[idx].tokens > 0)
        g_h2o->rl_buckets[idx].tokens -= 1.0;
    /* fail2ban-friendly audit line, emitted at every log level.
     * Sanitised like the access log; never carries the password. */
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
        fprintf(g_h2o->log_fp, "auth-failure %s peer=%s user=%s\n", ts, pbuf, ubuf);
        fflush(g_h2o->log_fp);
    }
}

static void rl_reset(const char *peer, const char *user) {
    int idx = rl_bucket(peer, user);
    g_h2o->rl_buckets[idx].tokens = (double)g_h2o->rl_max_failures;
}

static int dav_on_req(h2o_handler_t *self, h2o_req_t *req) {
    (void)self;
    dav_request_t dreq;
    dav_request_init(&dreq);
    dreq.method = h2o_strdup(&req->pool, req->method.base, req->method.len).base;
    /* path: req->path is unnormalised abs-path; use path_normalized when
       available (no dot segments, no query) else raw path minus query. */
    h2o_iovec_t pvec = req->path_normalized.base ? req->path_normalized : req->path;
    /* strip query if present in the chosen vector */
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
    if (g_h2o->metrics_enabled && peer_loop && strcmp(norm, "/metrics") == 0 &&
        strcmp(req_method, "GET") == 0) {
        serve_metrics(req);
        char mpath[DAV_MAX_PATH];
        snprintf(mpath, sizeof(mpath), "%s", norm);
        note_request(peer, req_method, mpath, 200, 0, "none", NULL);
        return 0;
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
    for (size_t i = 0; i < req->headers.size; i++) {
        h2o_header_t *hd = &req->headers.entries[i];
        char *name = h2o_strdup(&req->pool, hd->name->base, hd->name->len).base;
        char *value = h2o_strdup(&req->pool, hd->value.base, hd->value.len).base;
        dav_request_set_header(&dreq, name, value);
    }
    dreq.body = req->entity.base;
    dreq.body_len = req->entity.len;
    dreq.has_body = req->entity.base != NULL;

    dav_response_t resp;
    dav_response_init(&resp);
    const char *auth_result = "none";
    char principal[256];
    principal[0] = '\0';
    bool auth_failed = false;
    bool auth_limited = false;
    bool auth_unavailable = false;
    long retry_after = 0;
    if (auth_enabled()) {
        char cand[256];
        cand[0] = '\0';
        basic_user_of(&dreq, cand, sizeof(cand));
        if (rl_limited(peer, cand, &retry_after)) {
            auth_result = "fail";
            auth_limited = true;
        } else {
            auth_outcome_t oc = auth_try(&dreq, principal, sizeof(principal));
            if (oc == AUTH_OK) {
                auth_result = "ok";
                rl_reset(peer, cand);
            } else if (oc == AUTH_UNAVAILABLE) {
                /* Directory down and no other backend matched: 503,
                 * no token spent (not the user's fault), no
                 * fail2ban line. Counted as auth=fail in the access
                 * log; the 503 status is the distinguishing signal. */
                auth_result = "fail";
                auth_unavailable = true;
            } else {
                auth_result = "fail";
                auth_failed = true;
                rl_fail(peer, cand);
            }
        }
    }
    if (auth_limited) {
        char ra[32];
        snprintf(ra, sizeof(ra), "%ld", retry_after);
        resp.status = 429;
        dav_response_set_header(&resp, "Retry-After", ra);
        dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
        g_h2o->n_rate_limited++;
    } else if (auth_unavailable) {
        resp.status = 503;
        dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
    } else if (auth_failed) {
        resp.status = 401;
        dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
    } else if ((long)dreq.body_len > g_h2o->max_body_bytes) {
        /* Adapter-level cap ([limits] max_body_bytes). h2o's own
         * entity cap is set one byte higher so oversize attempts
         * reach here and get logged/counted instead of dying in
         * the protocol layer unseen. */
        resp.status = 413;
    } else if (strcmp(auth_result, "ok") == 0 && g_h2o->rights_mode != DAVRIGHTS_OFF &&
               !rights_allows_request(&dreq, principal)) {
        resp.status = 403;
    } else {
#ifdef ALLDAV_HAVE_LIBCRYPTO
        if (g_h2o->nextcloud_enabled && dav_nextcloud_is_request(&g_h2o->nc_options, &dreq))
            (void)dav_nextcloud_dispatch(g_h2o->store, &dreq, &g_h2o->nc_options, &resp);
        else
#endif
            (void)dav_dispatch(g_h2o->store, &dreq, g_h2o->mount, &resp);
    }
    dav_request_free(&dreq);

    int status = resp.status ? resp.status : 500;
    req->res.status = status;
    {
        const char *rs = resp.reason ? resp.reason : dav_reason_for_status(status);
        req->res.reason = h2o_strdup(&req->pool, rs, strlen(rs)).base;
    }
    /* NOTE: resp.reason is owned by resp; h2o copies the pointer value
       into res.reason as a borrowed c-string during header serialisation
       inside h2o_start_response/h2o_send, which happens before we free
       resp (generator holds it). The generator owns resp, so the string
       outlives the header write. */
    long long core_clen = -1;
    for (size_t i = 0; i < resp.nheaders; i++) {
        /* h2o emits Content-Length itself from res.content_length; the
           core's header would duplicate it (neon rejects that). Remember
           it: HEAD responses carry Content-Length with no body at all. */
        if (strcasecmp(resp.headers[i].name, "Content-Length") == 0) {
            core_clen = strtoll(resp.headers[i].value, NULL, 10);
            continue;
        }
        if (strcasecmp(resp.headers[i].name, "Connection") == 0)
            continue;
        /* copy name/value into the request pool (h2o may retain them) */
        char *lname =
            h2o_strdup(&req->pool, resp.headers[i].name, strlen(resp.headers[i].name)).base;
        for (char *q = lname; *q; q++)
            if (*q >= 'A' && *q <= 'Z')
                *q = (char)(*q - 'A' + 'a');
        h2o_add_header_by_str(&req->pool, &req->res.headers, lname, strlen(lname), 1,
                              resp.headers[i].name, resp.headers[i].value,
                              strlen(resp.headers[i].value));
    }

    adapter_gen_t *ag = make_generator(&resp);
    /* Log path is the wire path (norm, pre-mount-strip was already
       applied in place for the re-root case; store-relative is what
       dispatch saw). Copy before resp teardown. */
    char logpath[DAV_MAX_PATH];
    snprintf(logpath, sizeof(logpath), "%s", norm);
    if (!ag) {
        req->res.status = 500;
        h2o_send_inline(req, "", 0);
        dav_response_free(&resp);
        note_request(peer, req_method, logpath, 500, 0, auth_result,
                     strcmp(auth_result, "ok") == 0 ? principal : NULL);
        return 0;
    }
    /* install body length when known so HTTP/1.1 keep-alive works */
    if (ag->fd >= 0)
        req->res.content_length = (size_t)ag->resp.file_len;
    else if (ag->resp.body.len > 0)
        req->res.content_length = ag->resp.body.len;
    else if (core_clen > 0)
        req->res.content_length = (size_t)core_clen;
    else
        req->res.content_length = 0;
    note_request(peer, req_method, logpath, status, (uint64_t)req->res.content_length, auth_result,
                 strcmp(auth_result, "ok") == 0 ? principal : NULL);
    h2o_start_response(req, &ag->gen);
    gen_proceed(&ag->gen, req);
    return 0;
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
        if (sscanf(tmp, "PROXY %15s %63s %63s %d %d", proto, src, dst, &sport, &dport) < 3)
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
    if (len > 4096) {
        proxy_close_and_free(sock);
        return;
    }
    int r = proxy_try_parse(buf, len, st);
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
        h2o_accept(&g_h2o->accept, sock);
    } else if (r < 0) {
        proxy_close_and_free(sock);
    }
    /* r == 0: need more bytes; evloop keeps calling us. */
}

static void on_accept(h2o_socket_t *listener, const char *err) {
    h2o_socket_t *sock;
    if (err != NULL)
        return;
    if ((sock = h2o_evloop_socket_accept(listener)) == NULL)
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
    h2o_accept(&g_h2o->accept, sock);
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
    /* HTTP/1.1 only in this slice: registering h2 ALPN would make
     * h2o drive HTTP/2 streams through a handler written for the
     * HTTP/1.1 request shape. HTTP/2 support is a later phase. */
    static const h2o_iovec_t http1_alpn[] = {{(char *)"http/1.1", 8}, {NULL, 0}};
    h2o_ssl_register_alpn_protocols(ssl_ctx, http1_alpn);
    g_h2o->ssl_ctx = ssl_ctx;
    g_h2o->accept.ssl_ctx = ssl_ctx;
    return 0;
}

static int create_listener(void) {
    int fd, reuseaddr_flag = 1, v6only = 1;
    h2o_socket_t *sock;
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
    if (res->ai_family == AF_INET6)
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    if (bind(fd, res->ai_addr, res->ai_addrlen) != 0 || listen(fd, SOMAXCONN) != 0) {
        fprintf(stderr, "davh2o: bind/listen failed: %s\n", strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    sock = h2o_evloop_socket_create(g_h2o->ctx.loop, fd, H2O_SOCKET_FLAG_DONT_READ);
    h2o_socket_read_start(sock, on_accept);
    return 0;
}

/* ---------- SIGHUP self-pipe (reload on the evloop thread) ---------- */

static volatile sig_atomic_t g_hup_wfd = -1;

static void sighup_handler(int sig) {
    (void)sig;
    int fd = (int)g_hup_wfd;
    if (fd >= 0) {
        char b = 1;
        ssize_t r = write(fd, &b, 1); /* async-signal-safe */
        (void)r;
    }
}

static void on_hup_read(h2o_socket_t *sock, const char *err) {
    if (err != NULL || !sock->input)
        return;
    h2o_buffer_consume(&sock->input, sock->input->size);
    if (g_h2o && g_h2o->on_sighup)
        g_h2o->on_sighup(g_h2o->sighup_ud);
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

int davh2o_reconfigure_log(davlog_level_t level, const char *log_file, bool metrics_enabled) {
    if (!g_h2o)
        return -1;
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
    g_h2o->metrics_enabled = metrics_enabled;
    return 0;
}

/* [limits] range, mirroring the config schema bounds. */
#define DAVH2O_MIN_BODY 1024L
#define DAVH2O_MAX_BODY (1L << 30)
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
    rights_grants_free(g_h2o->grants, g_h2o->ngrants);
    g_h2o->grants = grants;
    g_h2o->ngrants = n;
    free(g_h2o->rights_file);
    g_h2o->rights_file = rights_file ? strdup(rights_file) : NULL;
    g_h2o->rights_mode = mode;
    return 0;
}

int davh2o_reconfigure_rate_limit(long max_failures, long refill_seconds) {
    if (!g_h2o || max_failures < 1 || max_failures > 100000 || refill_seconds < 1 ||
        refill_seconds > 86400)
        return -1;
    g_h2o->rl_max_failures = max_failures;
    g_h2o->rl_refill_seconds = refill_seconds;
    return 0;
}

int davh2o_reconfigure_limits(long max_body_bytes) {
    if (!g_h2o || max_body_bytes < DAVH2O_MIN_BODY || max_body_bytes > DAVH2O_MAX_BODY)
        return -1;
    g_h2o->max_body_bytes = max_body_bytes;
    /* Keep h2o's protocol-layer cap one byte above the adapter cap
     * (see dav_on_req): oversize bodies still reach the handler,
     * get a logged 413, and memory stays bounded by cap+1. */
    g_h2o->config.max_request_entity_size = (size_t)max_body_bytes + 1;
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

int davh2o_serve(const davh2o_options_t *options) {
    if (!options || !options->store || options->port <= 0 || options->port > 65535)
        return -1;
    davh2o_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.store = options->store;
    ctx.mount = options->mount ? options->mount : "";
    ctx.nextcloud_enabled = options->nextcloud_enabled;
    ctx.nc_options = options->nc_options;
    if (!ctx.nc_options.mount || !ctx.nc_options.mount[0])
        ctx.nc_options.mount = "/remote.php/dav";
    ctx.basic_user = options->basic_user ? strdup(options->basic_user) : NULL;
    ctx.basic_pass = options->basic_pass ? strdup(options->basic_pass) : NULL;
    ctx.apppw_store_dir = options->apppw_store_dir ? strdup(options->apppw_store_dir) : NULL;
    ctx.host = options->host ? strdup(options->host) : strdup("127.0.0.1");
    ctx.tls_cert_file = options->tls_cert_file ? strdup(options->tls_cert_file) : NULL;
    ctx.tls_key_file = options->tls_key_file ? strdup(options->tls_key_file) : NULL;
    ctx.port = options->port;
    ctx.proxy_protocol = options->proxy_protocol;
    ctx.log_level = options->log_level;
    ctx.log_file = options->log_file ? strdup(options->log_file) : NULL;
    ctx.log_fp = stderr;
    ctx.log_fp_owned = false;
    ctx.metrics_enabled = options->metrics_enabled;
    ctx.max_body_bytes =
        options->max_body_bytes > 0 ? options->max_body_bytes : DAVH2O_DEFAULT_BODY;
    ctx.rl_max_failures = options->auth_max_failures > 0 ? options->auth_max_failures : 10;
    ctx.rl_refill_seconds = options->auth_refill_seconds > 0 ? options->auth_refill_seconds : 6;
    ctx.drop_user = options->drop_user ? strdup(options->drop_user) : NULL;
    ctx.drop_group = options->drop_group ? strdup(options->drop_group) : NULL;
    ctx.rights_mode = options->rights_mode;
    ctx.rights_file = options->rights_file ? strdup(options->rights_file) : NULL;
    ctx.storage_uid = options->storage_uid ? strdup(options->storage_uid) : NULL;
#ifdef ALLDAV_HAVE_LDAP
    if (options->ldap) {
        ad_ldap_err_t le = ad_ldap_open(options->ldap, &ctx.ldap);
        if (le != AD_LDAP_OK) {
            fprintf(stderr, "davh2o: LDAP backend rejected configuration (%d)\n", (int)le);
            free(ctx.basic_user);
            free(ctx.basic_pass);
            free(ctx.apppw_store_dir);
            free(ctx.host);
            free(ctx.tls_cert_file);
            free(ctx.tls_key_file);
            free(ctx.log_file);
            free(ctx.drop_user);
            free(ctx.drop_group);
            free(ctx.rights_file);
            free(ctx.storage_uid);
            ldap_ctx_close(&ctx);
            return -1;
        }
    }
#else
    if (options->ldap) {
        fprintf(stderr, "davh2o: LDAP configured but built without libldap support\n");
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.apppw_store_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        free(ctx.log_file);
        free(ctx.drop_user);
        free(ctx.drop_group);
        free(ctx.rights_file);
        free(ctx.storage_uid);
        ldap_ctx_close(&ctx);
        return -1;
    }
#endif
    if (ctx.rights_mode == DAVRIGHTS_FILE) {
        if (!ctx.rights_file || !ctx.rights_file[0] ||
            rights_parse_file(ctx.rights_file, &ctx.grants, &ctx.ngrants) != 0) {
            fprintf(stderr, "davh2o: cannot load rights file '%s'\n",
                    ctx.rights_file ? ctx.rights_file : "(none)");
            free(ctx.basic_user);
            free(ctx.basic_pass);
            free(ctx.apppw_store_dir);
            free(ctx.host);
            free(ctx.tls_cert_file);
            free(ctx.tls_key_file);
            free(ctx.log_file);
            free(ctx.drop_user);
            free(ctx.drop_group);
            free(ctx.rights_file);
            free(ctx.storage_uid);
            ldap_ctx_close(&ctx);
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
            free(ctx.basic_user);
            free(ctx.basic_pass);
            free(ctx.apppw_store_dir);
            free(ctx.host);
            free(ctx.tls_cert_file);
            free(ctx.tls_key_file);
            free(ctx.log_file);
            free(ctx.drop_user);
            free(ctx.drop_group);
            free(ctx.rights_file);
            free(ctx.storage_uid);
            ldap_ctx_close(&ctx);
            return -1;
        }
        ctx.log_fp = fp;
        ctx.log_fp_owned = owned;
    }
    if ((ctx.tls_cert_file == NULL) != (ctx.tls_key_file == NULL)) {
        fprintf(stderr, "davh2o: TLS needs both cert and key files\n");
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.apppw_store_dir);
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
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        return -1;
    }
    g_h2o = &ctx;

    signal(SIGPIPE, SIG_IGN);
    h2o_config_init(&ctx.config);
    /* h2o protocol-layer entity cap: adapter cap + 1 (see above). */
    ctx.config.max_request_entity_size = (size_t)ctx.max_body_bytes + 1;
    h2o_hostconf_t *hostconf =
        h2o_config_register_host(&ctx.config, h2o_iovec_init(H2O_STRLIT("default")), 65535);
    h2o_pathconf_t *pathconf = h2o_config_register_path(hostconf, "/", 0);
    h2o_handler_t *handler = h2o_create_handler(pathconf, sizeof(*handler));
    handler->on_req = dav_on_req;
    h2o_context_init(&ctx.ctx, h2o_evloop_create(), &ctx.config);
    ctx.accept.ctx = &ctx.ctx;
    ctx.accept.hosts = ctx.config.hosts;
    if (ctx.tls_cert_file && ctx.tls_key_file &&
        setup_ssl_ctx(ctx.tls_cert_file, ctx.tls_key_file) != 0) {
        g_h2o = NULL;
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.apppw_store_dir);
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
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        return -1;
    }
    int rc = create_listener();
    if (rc != 0) {
        g_h2o = NULL;
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.apppw_store_dir);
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
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        if (ctx.ssl_ctx)
            SSL_CTX_free(ctx.ssl_ctx);
        return -1;
    }
    /* Privilege drop now that bind + TLS load + log open are done
     * (DESIGN Sec. 12). Refusal to serve with the wrong ids. */
    if (drop_privileges(&ctx) != 0) {
        g_h2o = NULL;
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.apppw_store_dir);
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
        if (ctx.log_fp_owned)
            fclose(ctx.log_fp);
        if (ctx.ssl_ctx)
            SSL_CTX_free(ctx.ssl_ctx);
        return -1;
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
            /* No DONT_READ flag (that is for listener sockets whose
             * accept callback does its own reads): the evloop must
             * drain the pipe itself, or the level-triggered epoll
             * entry refires forever and the callback spins. */
            h2o_socket_t *hsock = h2o_evloop_socket_create(ctx.ctx.loop, fds[0], 0);
            h2o_socket_read_start(hsock, on_hup_read);
        }
    }
    fprintf(ctx.log_fp, "davh2o root=%s %s:%ld mount=%s%s%s\n",
            options->root_label ? options->root_label : "?", ctx.host, options->port,
            ctx.mount[0] ? ctx.mount : "/", ctx.ssl_ctx ? " tls" : "",
            ctx.proxy_protocol ? " proxy" : "");
    fflush(ctx.log_fp);
    /* h2o_evloop_run returns -1 when epoll_wait is interrupted
     * (EINTR, e.g. by SIGHUP): that is not a fatal error - the
     * self-pipe byte is already queued and the next iteration
     * delivers it. Any other -1 ends the loop. */
    for (;;) {
        errno = 0;
        if (h2o_evloop_run(ctx.ctx.loop, INT32_MAX) == 0)
            continue;
        if (errno == EINTR)
            continue;
        break;
    }
    g_h2o = NULL;
    g_hup_wfd = -1;
    signal(SIGHUP, SIG_DFL);
    if (ctx.hup_rfd >= 0)
        close(ctx.hup_rfd);
    if (ctx.hup_wfd >= 0)
        close(ctx.hup_wfd);
    free(ctx.basic_user);
    free(ctx.basic_pass);
    free(ctx.apppw_store_dir);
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
    if (ctx.log_fp_owned)
        fclose(ctx.log_fp);
    if (ctx.ssl_ctx)
        SSL_CTX_free(ctx.ssl_ctx);
    return 0;
}
