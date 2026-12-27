/* FreeBSD: _POSIX_C_SOURCE hides __BSD_VISIBLE (strcasestr,
 * INADDR_LOOPBACK); leave feature macros unset there
 * (see src/lock/lock.c). */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
/*
 * alldavd-standalone - minimal HTTP/1.1 adapter over libdavcore.
 *
 * Test/development server: single-threaded, HTTP/1.1 only, no TLS, no
 * auth. Exists so litmus/curl can exercise the DAV engine before the
 * libh2o adapter lands. Production serving must use the h2o adapter
 * (TLS, HTTP/2, worker pools); see DESIGN section 4.
 *
 * Usage: alldavd-standalone <root-dir> <port> [mount-prefix]
 * Env: ALLDAV_UID=<uid> selects the vdir store for that principal;
 *      ALLDAV_UIDS=<uid>,<uid>,... selects one vdir store per
 *      listed principal and routes each request to the store of
 *      its Basic-authenticated user (cross-principal scheduling
 *      delivery then applies, RFC 6638 Sec. 4);
 *      ALLDAV_BASIC_USER/ALLDAV_BASIC_PASS enable a Basic-auth stub
 *      (401 + WWW-Authenticate otherwise) for tester compatibility.
 *      In multiuser mode any ALLDAV_UIDS user with the shared
 *      ALLDAV_BASIC_PASS authenticates (test stub).
 *      ALLDAV_PER_USER_FILES=1 (with ALLDAV_FILES_ROOT=<parent>,
 *      default the root dir) serves plain-files requests from
 *      the authenticated principal's tree under the parent
 *      ({parent}/{uid}/...), mirroring the production daemon's
 *      default; requires Basic auth (ALLDAV_BASIC_USER or
 *      ALLDAV_UIDS). Unset/0 keeps the shared root.
 *
 * Connection handling: persistent connections (HTTP/1.1 default),
 * pipelining-safe (leftover bytes are kept for the next request),
 * Expect: 100-continue answered before the body is read.
 */
#include "alldav/dav.h"
#ifdef ALLDAV_HAVE_LIBCRYPTO
#include "alldav/nextcloud.h"
#endif
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_BODY (16u * 1024u * 1024u)
#define CONN_BUF_MAX (64u * 1024u)

static dav_store_t *g_store;
static const char *g_mount = "";
/* Normalized mount buffer (see davh2o_normalize_mount): "" for
 * root, else "/seg..." with leading slash, no trailing slash. */
static char g_mount_buf[1024];
/* Multi-principal mode (ALLDAV_UIDS): one vdir store per listed
 * uid, routed by Basic-authenticated user. g_store remains the
 * first principal's store (unauthenticated/default fallback,
 * and the fs store when no uids are configured). */
#define MAX_PRINCIPALS 16
static struct {
    char *uid;
    dav_store_t *store;
} g_principals[MAX_PRINCIPALS];
static size_t g_nprincipals = 0;
/* Per-user files (ALLDAV_PER_USER_FILES=1): plain-files requests
 * dispatch to the authenticated principal's delegate under
 * g_files_root (default: the root dir); principal paths and
 * Nextcloud alias routes stay on g_store. NULL = shared root. */
static dav_fs_multi_t *g_fs_multi = NULL;
#ifdef ALLDAV_HAVE_LIBCRYPTO
/* Nextcloud mount (DESIGN s10), enabled with ALLDAV_NEXTCLOUD=1. The
 * public prefix is /remote.php/dav; the nc options user restricts the
 * files/{user} segment (ALLDAV_NC_USER). Per-connection children
 * inherit these (fork snapshot). */
static int g_nextcloud = 0;
static dav_nextcloud_options_t g_nc_options = {"/remote.php/dav",
                                               NULL,
                                               0,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               NULL,
                                               false,
                                               NULL,
                                               NULL,
                                               true,
                                               NULL,
                                               0,
                                               0,
                                               0,
                                               NULL,
                                               0,
                                               0,
                                               NULL,
                                               NULL,
                                               false};

static int g_debug;
/* Debug logging (ALLDAV_DEBUG=1): mirror of the h2o adapter's
 * unknown-route debug line, to stderr (this adapter has no log
 * file or level config). Fires on DAV_ERR_NOSUPP declines and
 * on dispatch that left no status (which the caller answers
 * as 500); the access behaviour itself is unchanged. */
static void debug_unknown_route(const char *method, const char *path, const char *layer, int err) {
    if (!g_debug)
        return;
    fprintf(stderr, "debug unknown route method=%s path=%.128s layer=%s err=%d\n",
            method ? method : "-", path ? path : "-", layer, err);
}

static void debug_no_status(const char *method, const char *path, const char *layer) {
    if (!g_debug)
        return;
    fprintf(stderr, "debug no status from dispatch method=%s path=%.128s layer=%s\n",
            method ? method : "-", path ? path : "-", layer);
}

static int dav_dispatch_or_nextcloud(dav_store_t *store, const dav_request_t *req,
                                     const char *mount, dav_response_t *resp) {
    if (g_nextcloud && dav_nextcloud_is_request(&g_nc_options, req)) {
        dav_err_t e = dav_nextcloud_dispatch(store, req, &g_nc_options, resp);
        if (e == DAV_ERR_NOSUPP)
            debug_unknown_route(req->method, req->path, "nextcloud", (int)e);
        else if (e != DAV_OK)
            debug_unknown_route(req->method, req->path, "nextcloud-error", (int)e);
        if (resp->status == 0)
            debug_no_status(req->method, req->path, "nextcloud");
    } else {
        dav_err_t e = dav_dispatch(store, req, mount, resp);
        if (e == DAV_ERR_NOSUPP)
            debug_unknown_route(req->method, req->path, "dav", (int)e);
        else if (e != DAV_OK)
            debug_unknown_route(req->method, req->path, "dav-error", (int)e);
        if (resp->status == 0)
            debug_no_status(req->method, req->path, "dav");
    }
    return 0;
}
#endif
static volatile sig_atomic_t g_stop;
/* Parent pid as seen by a forked connection child (0 in the
 * parent itself): lets conn_fill notice it was orphaned. */
static pid_t g_parent_pid;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static ssize_t send_all(int fd, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, data + off, len - off, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (w == 0)
            return -1;
        off += (size_t)w;
    }
    return 0;
}

/* Refill buf[*have..cap) once; returns byte count (>0), 0 on EOF, -1 error.
 * A receive timeout (-1/EAGAIN from the child's SO_RCVTIMEO) is
 * retried while the parent is alive and no stop was requested;
 * forked connection children otherwise block in recv forever
 * after the parent exits, which wedges service/jail stop. */
static ssize_t conn_fill(int fd, char *buf, size_t cap, size_t *have) {
    if (*have >= cap)
        return -2;
    ssize_t r;
    do {
        r = recv(fd, buf + *have, cap - *have, 0);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && !g_stop &&
            (g_parent_pid == 0 || getppid() == g_parent_pid))
            continue; /* parent still serving; keep waiting for the request */
    } while (r < 0 && errno == EINTR);
    if (r > 0)
        *have += (size_t)r;
    return r;
}

/* Pull reader over the connection buffer (buf + socket) for the
 * chunked-transfer decoder: cursor `pos` consumes buffered bytes,
 * refills come from conn_fill. */
typedef struct {
    int fd;
    char *buf;
    size_t cap;
    size_t buffered;
    size_t pos;
} sa_reader_t;

/* Read one line (terminated by LF, optional CR stripped) into out,
 * NUL-terminated. 1 ok, 0 EOF/error, -1 line too long. */
static int sa_reader_line(sa_reader_t *r, char *out, size_t outcap) {
    for (;;) {
        if (r->pos < r->buffered) {
            char *nl = memchr(r->buf + r->pos, '\n', r->buffered - r->pos);
            if (nl) {
                size_t linelen = (size_t)(nl - (r->buf + r->pos));
                if (linelen > 0 && r->buf[r->pos + linelen - 1] == '\r')
                    linelen--;
                if (linelen >= outcap)
                    return -1;
                memcpy(out, r->buf + r->pos, linelen);
                out[linelen] = '\0';
                r->pos = (size_t)(nl - r->buf) + 1;
                return 1;
            }
            if (r->buffered - r->pos + 1 >= outcap)
                return -1; /* unterminated line past the cap */
            /* compact and refill */
            memmove(r->buf, r->buf + r->pos, r->buffered - r->pos);
            r->buffered -= r->pos;
            r->pos = 0;
        }
        if (r->pos >= r->buffered) {
            /* fully consumed: restart at buf[0] so a full buffer
             * does not make conn_fill refuse the refill */
            r->pos = 0;
            r->buffered = 0;
        }
        if (conn_fill(r->fd, r->buf, r->cap, &r->buffered) <= 0)
            return 0;
    }
}

/* Append exactly n bytes to body. 1 ok, 0 EOF/error. */
static int sa_reader_exact(sa_reader_t *r, ad_buf_t *body, size_t n) {
    while (n > 0) {
        if (r->pos >= r->buffered) {
            r->pos = 0;
            r->buffered = 0;
            if (conn_fill(r->fd, r->buf, r->cap, &r->buffered) <= 0)
                return 0;
        }
        size_t avail = r->buffered - r->pos;
        size_t take = avail < n ? avail : n;
        (void)ad_buf_append(body, r->buf + r->pos, take);
        r->pos += take;
        n -= take;
    }
    return 1;
}

/* Read one byte. 1 ok, 0 EOF/error. */
static int sa_reader_getc(sa_reader_t *r, char *out) {
    if (r->pos >= r->buffered) {
        r->pos = 0;
        r->buffered = 0;
        if (conn_fill(r->fd, r->buf, r->cap, &r->buffered) <= 0)
            return 0;
    }
    *out = r->buf[r->pos++];
    return 1;
}

static int send_status_line(int fd, int status, const char *reason) {
    char line[256];
    int n = snprintf(line, sizeof(line), "HTTP/1.1 %d %s\r\n", status, reason);
    if (n <= 0)
        return -1;
    return (int)send_all(fd, line, (size_t)n);
}

/* Simple terminal response used for adapter-level errors (400/413): fixed
 * Content-Length: 0, connection closes afterwards. */
static void send_error_close(int fd, int status) {
    static const char tail[] = "Content-Length: 0\r\nConnection: close\r\n\r\n";
    (void)send_status_line(fd, status, dav_reason_for_status(status));
    (void)send_all(fd, tail, sizeof(tail) - 1);
}

/* ---- Basic-auth test stub (adapters only; real LDAP auth is the
 * daemon's libdavauth in a later phase). Enabled when
 * ALLDAV_BASIC_USER is set. Constant-time-ish compare is unnecessary
 * for a loopback test stub; the parsed credential is checked here and
 * never reaches the core. In multi-principal mode
 * (ALLDAV_UIDS) any listed uid with the shared ALLDAV_BASIC_PASS
 * authenticates, and user_out (when given) receives the parsed
 * username for store routing. */
static bool basic_ok_user(const dav_request_t *req, char *user_out, size_t usercap) {
    if (usercap)
        user_out[0] = '\0';
    const char *want_p = getenv("ALLDAV_BASIC_PASS");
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
    decoded[dn] = '\0';
    char *colon = strchr(decoded, ':');
    if (!colon)
        return false;
    *colon = '\0';
    if (user_out && usercap) {
        size_t ul = strlen(decoded);
        if (ul >= usercap)
            ul = usercap - 1;
        memcpy(user_out, decoded, ul);
        user_out[ul] = '\0';
    }
    if (g_nprincipals > 0) {
        /* multiuser: any listed principal + shared password */
        for (size_t i = 0; i < g_nprincipals; i++)
            if (strcmp(decoded, g_principals[i].uid) == 0)
                return strcmp(colon + 1, want_p ? want_p : "") == 0;
        return false;
    }
    const char *want_u = getenv("ALLDAV_BASIC_USER");
    return want_u && strcmp(decoded, want_u) == 0 && strcmp(colon + 1, want_p ? want_p : "") == 0;
}

/* Store for a Basic-authenticated user in multi-principal mode,
 * or NULL (caller falls back to g_store). */
static dav_store_t *store_for_user(const char *user) {
    if (!user || !user[0])
        return NULL;
    for (size_t i = 0; i < g_nprincipals; i++)
        if (strcmp(user, g_principals[i].uid) == 0)
            return g_principals[i].store;
    return NULL;
}

/* Per-user files routing (mirror of the h2o adapter): canonical
 * principal paths belong to the vdir/combined tier; everything
 * else is a files request for the caller's delegate. */
static bool standalone_is_principal_path(const char *store_path) {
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

/* CalDAV/CardDAV discovery at the mount root (mirror of the h2o
 * adapter): a Depth:0 PROPFIND on "/" and the
 * /.well-known/caldav|carddav collections belong to the
 * combined tier in per-user mode. Depth:1 "/" stays a files
 * listing on the delegate. */
static bool standalone_is_discovery_request(const dav_request_t *req) {
    if (!req->method || !req->path)
        return false;
    if (strcmp(req->path, "/") == 0) {
        if (strcmp(req->method, "PROPFIND") != 0)
            return false;
        const char *dh = dav_request_header(req, "Depth");
        return dh && strcmp(dh, "0") == 0;
    }
    return strcmp(req->path, "/.well-known/caldav") == 0 ||
           strcmp(req->path, "/.well-known/carddav") == 0;
}

static dav_store_t *standalone_store_for_owner(void *ud, const char *owner) {
    (void)ud;
    if (!g_fs_multi || !owner || !owner[0])
        return NULL;
    dav_err_t e = DAV_OK;
    return dav_fs_multi_for_user(g_fs_multi, owner, &e);
}

static bool basic_enabled(void) {
    if (g_nprincipals > 0)
        return true; /* multiuser mode always authenticates */
    const char *u = getenv("ALLDAV_BASIC_USER");
    return u && u[0];
}

#ifdef ALLDAV_HAVE_LIBCRYPTO
/* nextcloud-layer diagnostic sink (options.diag): stderr,
 * matching the standalone adapter's other startup diagnostics */
static void standalone_nc_diag(void *ud, const char *msg) {
    (void)ud;
    if (msg && msg[0])
        fprintf(stderr, "nextcloud: %s\n", msg);
}

/* Login-flow grant verification for the standalone adapter: the
 * browser form's user/password against the same test stub as
 * basic_ok_user (ALLDAV_BASIC_USER/PASS, or any ALLDAV_UIDS
 * principal with the shared pass). The library mints into the
 * app-password store named by ALLDAV_NC_APP_PASSWORDS_DIR. */
static bool standalone_verify_login_flow(void *ud, const char *user, const char *password,
                                         char *principal_out, size_t principal_outsz) {
    (void)ud;
    if (!user || !user[0] || !password || !password[0])
        return false;
    /* Dedicated login-flow stub credentials win when set; they
     * do not enable the adapter-wide Basic gate (basic_enabled
     * keys on ALLDAV_BASIC_USER only). */
    const char *lf_u = getenv("ALLDAV_NC_LOGIN_FLOW_USER");
    const char *lf_p = getenv("ALLDAV_NC_LOGIN_FLOW_PASS");
    if (lf_u && lf_u[0]) {
        bool ok = strcmp(user, lf_u) == 0 && strcmp(password, lf_p ? lf_p : "") == 0;
        if (ok && principal_out && principal_outsz > 0)
            snprintf(principal_out, principal_outsz, "%s", user);
        return ok;
    }
    const char *want_p = getenv("ALLDAV_BASIC_PASS");
    bool ok = false;
    if (g_nprincipals > 0) {
        for (size_t i = 0; i < g_nprincipals && !ok; i++)
            ok = strcmp(user, g_principals[i].uid) == 0 &&
                 strcmp(password, want_p ? want_p : "") == 0;
    } else {
        const char *want_u = getenv("ALLDAV_BASIC_USER");
        ok = want_u && strcmp(user, want_u) == 0 && strcmp(password, want_p ? want_p : "") == 0;
    }
    if (ok && principal_out && principal_outsz > 0)
        snprintf(principal_out, principal_outsz, "%s", user);
    return ok;
}
#endif

/* Serve one connection. Returns 0 normally, -1 if the caller must close the
 * fd immediately (peer gone / write failure). Borrows no caller state. */
static int handle_conn(int fd) {
    char *buf = malloc((size_t)CONN_BUF_MAX);
    if (!buf)
        return -1;
    size_t buffered = 0; /* bytes held in buf, not yet consumed */
    int ret = -1;

    while (!g_stop) {
        /* --- headers: reuse leftovers from a previous pipelined send --- */
        ssize_t hlen = -1;
        size_t have = buffered;
        for (;;) {
            if (have >= 4) {
                for (size_t i = 0; i + 3 < have; i++) {
                    if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' &&
                        buf[i + 3] == '\n') {
                        hlen = (ssize_t)(i + 4);
                        break;
                    }
                }
                if (hlen < 0) {
                    for (size_t i = 0; i + 2 < have; i++) {
                        if (buf[i] == '\n' && buf[i + 1] == '\n') {
                            hlen = (ssize_t)(i + 2);
                            break;
                        }
                    }
                }
            }
            if (hlen >= 0)
                break;
            if (conn_fill(fd, buf, (size_t)CONN_BUF_MAX, &have) <= 0)
                goto done; /* EOF/error before a full header block */
        }
        buffered = have;

        char method[32] = {0};
        char rawpath[DAV_MAX_PATH] = {0};
        char version[32] = {0};
        {
            /* request line: copy without touching the buffer so the
             * leftover bookkeeping below stays exact */
            char linebuf[DAV_MAX_PATH + 64];
            size_t ll = 0;
            while ((size_t)hlen > ll && buf[ll] != '\n')
                ll++;
            if (ll >= sizeof(linebuf))
                ll = sizeof(linebuf) - 1;
            memcpy(linebuf, buf, ll);
            linebuf[ll] = '\0';
            if (sscanf(linebuf, "%31s %4095s %31s", method, rawpath, version) != 3) {
                send_error_close(fd, 400);
                ret = 0;
                goto done;
            }
        }

        /* A raw '#' in the request-target is a fragment delimiter: real
           clients never send one, and treating it as path data would let
           "DELETE /coll/#x" delete the collection itself. Percent-encoded
           %23 in names is unaffected (decoded later). */
        if (strchr(rawpath, '#') != NULL) {
            send_error_close(fd, 400);
            ret = 0;
            goto done;
        }
        dav_request_t req;
        dav_request_init(&req);
        req.method = strdup(method);
        /* split the query off before normalizing (dav_normalize_path
         * rejects '?'); the login-flow poll token rides there on
         * the iOS client, stamped below as an internal header */
        char rawquery[DAV_MAX_PATH] = {0};
        {
            char *qm = strchr(rawpath, '?');
            if (qm) {
                size_t ql = strlen(qm + 1);
                if (ql >= sizeof(rawquery))
                    ql = sizeof(rawquery) - 1;
                memcpy(rawquery, qm + 1, ql);
                rawquery[ql] = '\0';
                *qm = '\0';
            }
        }
        char norm[DAV_MAX_PATH];
        if (!req.method || dav_normalize_path(rawpath, norm, sizeof(norm)) != 0) {
            send_error_close(fd, 400);
            free((void *)req.method);
            dav_request_free(&req);
            ret = 0;
            goto done;
        }
        /* CalDAV/CardDAV discovery (RFC 6764/5397): /.well-known/
         * caldav|carddav at the public root redirects (307,
         * method-preserving) to the DAV mount root. Answered
         * anonymously here, before auth, like the h2o adapter. */
        {
            size_t wl = strlen(norm);
            while (wl > 1 && norm[wl - 1] == '/')
                wl--;
            if ((wl == strlen("/.well-known/caldav") &&
                 strncmp(norm, "/.well-known/caldav", wl) == 0) ||
                (wl == strlen("/.well-known/carddav") &&
                 strncmp(norm, "/.well-known/carddav", wl) == 0)) {
                char loc[1200];
                snprintf(loc, sizeof(loc), "%s/", g_mount);
                (void)send_status_line(fd, 307, "Temporary Redirect");
                char line[1400];
                int ln = snprintf(line, sizeof(line), "Location: %s\r\n", loc);
                if (ln > 0)
                    (void)send_all(fd, line, (size_t)ln);
                static const char tail2[] = "Content-Length: 0\r\nConnection: close\r\n\r\n";
                (void)send_all(fd, tail2, sizeof(tail2) - 1);
                free((void *)req.method);
                dav_request_free(&req);
                ret = 0;
                goto done;
            }
        }
        const char *store_path = norm;
        size_t ml = strlen(g_mount);
        if (ml > 0 && strncmp(norm, g_mount, ml) == 0 && (norm[ml] == '/' || norm[ml] == '\0'))
            store_path = norm[ml] ? norm + ml : "/";
        req.path = strdup(store_path);
#ifdef ALLDAV_HAVE_LIBCRYPTO
        if (g_nextcloud && rawquery[0] && dav_nextcloud_wants_query(store_path, &g_nc_options))
            dav_request_set_header(&req, "X-Alldav-Query", rawquery);
#endif

        long content_length = -1;
        bool chunked_te = false;
        bool conn_close = strcmp(version, "HTTP/1.0") == 0;
        bool expect_continue = false;
        {
            /* walk header lines in place copies: header block is small */
            char *save = NULL;
            char *hcopy = malloc((size_t)hlen + 1);
            if (!hcopy) {
                free((void *)req.method);
                dav_request_free(&req);
                goto done;
            }
            memcpy(hcopy, buf, (size_t)hlen);
            hcopy[hlen] = '\0';
            char *line = strtok_r(hcopy, "\r\n", &save);
            (void)line; /* request line */
            while ((line = strtok_r(NULL, "\r\n", &save)) != NULL) {
                char *colon = strchr(line, ':');
                if (!colon)
                    continue;
                *colon = '\0';
                char *val = colon + 1;
                while (*val == ' ' || *val == '\t')
                    val++;
                char *end = val + strlen(val);
                while (end > val && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
                    *--end = '\0';
                if (strcasecmp(line, "Content-Length") == 0) {
                    char *eptr = NULL;
                    long v = strtol(val, &eptr, 10);
                    content_length = (eptr && *eptr == '\0' && v >= 0) ? v : -2;
                } else if (strcasecmp(line, "Connection") == 0) {
                    if (strcasecmp(val, "close") == 0)
                        conn_close = true;
                    else if (strcasestr(val, "keep-alive") != NULL)
                        conn_close = false;
                } else if (strcasecmp(line, "Expect") == 0 &&
                           strcasecmp(val, "100-continue") == 0) {
                    expect_continue = true;
                } else if (strcasecmp(line, "Transfer-Encoding") == 0) {
                    /* token match for "chunked" (comma/space bounded) */
                    const char *p = val;
                    while (*p) {
                        while (*p == ' ' || *p == '\t' || *p == ',')
                            p++;
                        const char *tok = p;
                        while (*p && *p != ',' && *p != ' ' && *p != '\t')
                            p++;
                        if ((size_t)(p - tok) == 7 && strncasecmp(tok, "chunked", 7) == 0)
                            chunked_te = true;
                    }
                }
                dav_request_set_header(&req, line, val);
            }
            free(hcopy);
        }
        if (content_length == -2) {
            send_error_close(fd, 400);
            free((void *)req.method);
            dav_request_free(&req);
            ret = 0;
            goto done;
        }
        if (content_length > 0 && (size_t)content_length > (size_t)MAX_BODY) {
            send_error_close(fd, 413);
            free((void *)req.method);
            dav_request_free(&req);
            ret = 0;
            goto done;
        }

        /* --- body: answer Expect before waiting for it --- */
        if (expect_continue && (content_length > 0 || chunked_te)) {
            static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";
            if (send_all(fd, cont, sizeof(cont) - 1) != 0) {
                free((void *)req.method);
                dav_request_free(&req);
                goto done;
            }
        }
        ad_buf_t body;
        ad_buf_init(&body);
        if (chunked_te) {
            /* Transfer-Encoding: chunked overrides Content-Length.
             * Decode chunk framing over the connection buffer;
             * the cumulative body stays under MAX_BODY. */
            sa_reader_t rdr;
            rdr.fd = fd;
            rdr.buf = buf;
            rdr.cap = (size_t)CONN_BUF_MAX;
            rdr.buffered = buffered;
            rdr.pos = (size_t)hlen;
            int chunked_status = 0; /* 0 ok, else adapter error status */
            for (;;) {
                char szline[64];
                if (sa_reader_line(&rdr, szline, sizeof(szline)) != 1) {
                    chunked_status = 400;
                    break;
                }
                char *semi = strchr(szline, ';'); /* chunk extensions */
                if (semi)
                    *semi = '\0';
                char *eptr = NULL;
                unsigned long long csz = strtoull(szline, &eptr, 16);
                if (eptr == szline || *eptr != '\0') {
                    chunked_status = 400;
                    break;
                }
                if (csz == 0) {
                    /* trailers until the empty line */
                    for (;;) {
                        char tline[1024];
                        if (sa_reader_line(&rdr, tline, sizeof(tline)) != 1) {
                            chunked_status = 400;
                            break;
                        }
                        if (tline[0] == '\0')
                            break;
                    }
                    break;
                }
                if (csz > (16ull * 1024ull * 1024ull) - (unsigned long long)body.len) {
                    chunked_status = 413;
                    break;
                }
                if (sa_reader_exact(&rdr, &body, (size_t)csz) != 1) {
                    chunked_status = 400;
                    break;
                }
                char c1 = '\0', c2 = '\0';
                if (sa_reader_getc(&rdr, &c1) != 1 || (c1 != '\r' && c1 != '\n') ||
                    (c1 == '\r' && (sa_reader_getc(&rdr, &c2) != 1 || c2 != '\n'))) {
                    chunked_status = 400;
                    break;
                }
            }
            if (chunked_status != 0) {
                ad_buf_free(&body);
                send_error_close(fd, chunked_status);
                free((void *)req.method);
                dav_request_free(&req);
                ret = 0;
                goto done;
            }
            /* pipelined leftovers stay in buf for the next request */
            buffered = rdr.buffered - rdr.pos;
            if (buffered > 0)
                memmove(buf, buf + rdr.pos, buffered);
        } else {
            size_t want = content_length > 0 ? (size_t)content_length : 0;
            /* bytes already buffered past the headers */
            size_t avail = buffered - (size_t)hlen;
            if (want > 0 && avail > 0) {
                size_t take = avail < want ? avail : want;
                (void)ad_buf_append(&body, buf + hlen, take);
            }
            while (body.len < want) {
                char chunk[16384];
                size_t w = want - body.len;
                if (w > sizeof(chunk))
                    w = sizeof(chunk);
                ssize_t r;
                do {
                    r = recv(fd, chunk, w, 0);
                    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) && !g_stop &&
                        (g_parent_pid == 0 || getppid() == g_parent_pid))
                        continue; /* SO_RCVTIMEO tick while parent serves */
                } while (r < 0 && errno == EINTR);
                if (r <= 0)
                    break;
                (void)ad_buf_append(&body, chunk, (size_t)r);
            }
            if (body.len < want) { /* peer vanished mid-body */
                ad_buf_free(&body);
                free((void *)req.method);
                dav_request_free(&req);
                goto done;
            }
            /* Leftover pipelined bytes: only what arrived inside buf beyond
               this request's headers+body. Body bytes read straight from the
               socket were never in buf, so they must not enter the arithmetic
               (that underflow corrupted the heap under neon's send pattern). */
            {
                size_t from_buf = avail < want ? avail : want;
                size_t leftover = avail - from_buf;
                buffered = leftover;
                if (leftover > 0)
                    memmove(buf, buf + (size_t)hlen + from_buf, leftover);
            }
        }

        req.body = body.data;
        req.body_len = body.len;
        req.has_body = chunked_te || content_length > 0;
        dav_response_t resp;
        dav_response_init(&resp);
        char auth_user[256];
        auth_user[0] = '\0';
        bool auth_bad = basic_enabled() && !basic_ok_user(&req, auth_user, sizeof(auth_user));
#ifdef ALLDAV_HAVE_LIBCRYPTO
        /* Client discovery (/.well-known/nextcloud, /status.php,
         * the OCS capabilities document) and live public-link
         * tokens are answered anonymously, like the reference
         * server answers /status.php: stock clients probe them
         * before they have credentials. req.path here is the
         * mount-stripped form, so match the discovery endpoints
         * against it directly (the DAV mount stripping above
         * already removed any configured mount prefix; the
         * discovery root is "" unless the standalone is mounted
         * under a subdir, which this adapter does not support). */
        /* req.path is mount-stripped: the public probe wants the
         * root-relative form, but /public.php/... never sits under
         * the DAV mount, so the stripped form is the public form. */
        if (g_nextcloud && req.path &&
            (dav_nextcloud_is_discovery_request(req.path, &g_nc_options) ||
             dav_nextcloud_is_public_request(req.path, &g_nc_options) ||
             dav_nextcloud_is_login_flow_request(req.path, &g_nc_options))) {
            auth_bad = false;
        }
#endif
        if (auth_bad) {
            resp.status = 401;
            dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
        } else {
            /* Route to the authenticated principal's store in
               multi-principal mode; stamp req.principal for core
               quota accounting like the h2o adapter does. */
            dav_store_t *rstore = store_for_user(auth_user);
            if (auth_user[0]) {
                /* Stamp the authenticated principal even on the
                 * single-store path: the Nextcloud owner surface
                 * (shares) scopes grants by caller. */
                free(req.principal);
                req.principal = strdup(auth_user);
            }
            if (!rstore)
                rstore = g_store;
            /* Per-user files: files requests go to the caller's
             * delegate (principal paths and Nextcloud aliases stay
             * on the shared/combined store). An unusable principal
             * name fails closed with 403. */
            bool per_user_denied = false;
            if (g_fs_multi && auth_user[0] && !standalone_is_principal_path(req.path) &&
                !standalone_is_discovery_request(&req)) {
#ifdef ALLDAV_HAVE_LIBCRYPTO
                bool is_alias = g_nextcloud && dav_nextcloud_is_alias_request(&g_nc_options, &req);
#else
                bool is_alias = false;
#endif
                if (!is_alias) {
                    dav_err_t pe = DAV_OK;
                    dav_store_t *del = dav_fs_multi_for_user(g_fs_multi, auth_user, &pe);
                    if (del)
                        rstore = del;
                    else
                        per_user_denied = true;
                }
            }
            if (per_user_denied)
                resp.status = 403;
            else
#ifdef ALLDAV_HAVE_LIBCRYPTO
                (void)dav_dispatch_or_nextcloud(rstore, &req, g_mount, &resp);
#else
            {
                dav_err_t e = dav_dispatch(rstore, &req, g_mount, &resp);
                if (e == DAV_ERR_NOSUPP)
                    debug_unknown_route(req.method, req.path, "dav", (int)e);
                else if (e != DAV_OK)
                    debug_unknown_route(req.method, req.path, "dav-error", (int)e);
                if (resp.status == 0)
                    debug_no_status(req.method, req.path, "dav");
            }
#endif
        }
        int status = resp.status ? resp.status : 500;
        bool head_only = strcmp(method, "HEAD") == 0;
        /* 1xx/204/304 must not carry a body (and no Content-Length>0) */
        bool no_body_status = (status >= 100 && status < 200) || status == 204 || status == 304;
        int wfail = 0;
        if (send_status_line(fd, status,
                             resp.reason ? resp.reason : dav_reason_for_status(status)) != 0)
            wfail = 1;
        bool has_clen = false;
        for (size_t i = 0; i < resp.nheaders && !wfail; i++) {
            const char *name = resp.headers[i].name;
            const char *value = resp.headers[i].value;
            /* framing headers are owned by this adapter */
            if (strcasecmp(name, "Connection") == 0)
                continue;
            if (strcasecmp(name, "Content-Length") == 0)
                has_clen = true;
            char line[8192];
            int n = snprintf(line, sizeof(line), "%s: %s\r\n", name, value);
            if (n > 0) {
                size_t sendn = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1;
                if (send_all(fd, line, sendn) != 0)
                    wfail = 1;
            }
        }
        if (!has_clen && !wfail) {
            char line[128];
            uint64_t clen = 0;
            if (!no_body_status) {
                if (resp.file_fd >= 0)
                    clen = resp.file_len; /* HEAD advertises the GET length */
                else
                    clen = (uint64_t)resp.body.len;
            }
            int n =
                snprintf(line, sizeof(line), "Content-Length: %llu\r\n", (unsigned long long)clen);
            if (n > 0 && send_all(fd, line, (size_t)n) != 0)
                wfail = 1;
        }
        if (!wfail) {
            const char *tail =
                conn_close ? "Connection: close\r\n\r\n" : "Connection: keep-alive\r\n\r\n";
            if (send_all(fd, tail, strlen(tail)) != 0)
                wfail = 1;
        }
        if (!wfail && !head_only && !no_body_status) {
            if (resp.file_fd >= 0) {
                if (lseek(resp.file_fd, (off_t)resp.file_off, SEEK_SET) >= 0) {
                    uint64_t left = resp.file_len;
                    char chunk[65536];
                    while (left > 0) {
                        size_t wchunk = left < sizeof(chunk) ? (size_t)left : sizeof(chunk);
                        ssize_t r = read(resp.file_fd, chunk, wchunk);
                        if (r <= 0)
                            break;
                        if (send_all(fd, chunk, (size_t)r) != 0) {
                            wfail = 1;
                            break;
                        }
                        left -= (uint64_t)r;
                    }
                }
            } else if (resp.body.len > 0) {
                if (send_all(fd, resp.body.data, resp.body.len) != 0)
                    wfail = 1;
            }
        }
        dav_response_free(&resp);
        ad_buf_free(&body);
        free((void *)req.method);
        dav_request_free(&req);
        if (wfail || conn_close) {
            ret = 0;
            goto done;
        }
        ret = 0; /* loop for the next request on this connection */
    }

done:
    free(buf);
    return ret;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <root-dir> <port> [mount-prefix]\n", argv[0]);
        return 2;
    }
    const char *root = argv[1];
    {
        const char *dbg = getenv("ALLDAV_DEBUG");
        g_debug = (dbg && strcmp(dbg, "1") == 0);
    }
    long port = strtol(argv[2], NULL, 10);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "bad port\n");
        return 2;
    }
    if (argc >= 4) {
        /* Normalize like the h2o adapter: trim trailing slashes,
         * root "/" to "", prepend a missing leading slash. */
        const char *m = argv[3];
        size_t n = strlen(m);
        while (n > 0 && m[n - 1] == '/')
            n--;
        if (n == 0) {
            g_mount_buf[0] = '\0';
        } else {
            size_t o = 0;
            if (m[0] != '/')
                g_mount_buf[o++] = '/';
            if (n >= sizeof(g_mount_buf) - o)
                n = sizeof(g_mount_buf) - o - 1;
            memcpy(g_mount_buf + o, m, n);
            g_mount_buf[o + n] = '\0';
        }
        g_mount = g_mount_buf;
    }
    dav_err_t err = DAV_OK;
    /* ALLDAV_UID=<uid> serves the vdir (CalDAV/CardDAV) store for that
       principal instead of the plain fs tree; the production daemon
       gets real config/auth in later phases.
       ALLDAV_UIDS=<uid>,... (multi-principal tester mode) opens one
       vdir store per uid; the first is also g_store. */
    const char *uid = getenv("ALLDAV_UID");
    const char *uids_env = getenv("ALLDAV_UIDS");
    if (uids_env && uids_env[0]) {
        char *copy = strdup(uids_env);
        if (!copy)
            return 1;
        char *saveptr = NULL;
        for (char *tok = strtok_r(copy, ",", &saveptr); tok && g_nprincipals < MAX_PRINCIPALS;
             tok = strtok_r(NULL, ",", &saveptr)) {
            if (!tok[0])
                continue;
            dav_err_t perr = DAV_OK;
            dav_store_t *ps = dav_store_open_vdir(root, tok, &perr);
            if (!ps) {
                fprintf(stderr, "cannot open store for principal %s (err %d)\n", tok, (int)perr);
                free(copy);
                return 1;
            }
            g_principals[g_nprincipals].uid = strdup(tok);
            g_principals[g_nprincipals].store = ps;
            g_nprincipals++;
        }
        free(copy);
        if (g_nprincipals == 0)
            return 1;
        uid = g_principals[0].uid;
    }
#ifdef ALLDAV_HAVE_LIBCRYPTO
    {
        const char *nc = getenv("ALLDAV_NEXTCLOUD");
        g_nextcloud = (nc && strcmp(nc, "1") == 0);
        const char *ncu = getenv("ALLDAV_NC_USER");
        if (ncu && ncu[0])
            g_nc_options.user = ncu;
        const char *ncp = getenv("ALLDAV_NC_PRODUCTNAME");
        if (ncp && ncp[0])
            g_nc_options.productname = ncp;
        const char *pl = getenv("ALLDAV_NC_PUBLIC_LINKS_DIR");
        if (pl && pl[0])
            g_nc_options.public_links_dir = pl;
        const char *lf = getenv("ALLDAV_NC_LOGIN_FLOW_DIR");
        if (lf && lf[0])
            g_nc_options.login_flow_dir = lf;
        const char *ap = getenv("ALLDAV_NC_APP_PASSWORDS_DIR");
        if (ap && ap[0])
            g_nc_options.app_password_dir = ap;
        const char *pv = getenv("ALLDAV_NC_PREVIEWS");
        g_nc_options.previews_enabled = !(pv && strcmp(pv, "0") == 0);
        const char *act = getenv("ALLDAV_NC_ACTIVITY");
        g_nc_options.activity_disabled = (act && strcmp(act, "0") == 0);
        const char *pvh = getenv("ALLDAV_NC_PREVIEW_HELPER");
        if (pvh && pvh[0])
            g_nc_options.preview_helper = pvh;
        const char *pvm = getenv("ALLDAV_NC_PREVIEW_FFMPEG");
        if (pvm && pvm[0])
            g_nc_options.preview_ffmpeg = pvm;
        if (g_nc_options.login_flow_dir) {
            g_nc_options.auth_verify = standalone_verify_login_flow;
            g_nc_options.auth_verify_ud = NULL;
        }
        g_nc_options.diag = standalone_nc_diag;
        if (g_nextcloud)
            fprintf(stderr, "alldavd-standalone nextcloud=on user=%s\n",
                    g_nc_options.user ? g_nc_options.user : "(any)");
    }
#endif
    {
        const char *vdir_root = getenv("ALLDAV_VDIR_ROOT");
        if (vdir_root && vdir_root[0]) {
            if (g_nprincipals > 0 || (uid && uid[0])) {
                fprintf(stderr, "ALLDAV_VDIR_ROOT conflicts with ALLDAV_UID/ALLDAV_UIDS\n");
                return 1;
            }
            const char *pprefix = getenv("ALLDAV_PRINCIPAL_PREFIX");
            g_store =
                dav_store_open_combined(root, vdir_root, pprefix ? pprefix : "/principals", &err);
        }
    }
    /* Per-user files registry (ALLDAV_PER_USER_FILES=1): opened
     * independently of the dispatch store above so it composes
     * with the combined store exactly like the production
     * daemon. Requires Basic auth to select by. */
    {
        const char *puf = getenv("ALLDAV_PER_USER_FILES");
        if (puf && strcmp(puf, "1") == 0) {
            const char *froot = getenv("ALLDAV_FILES_ROOT");
            const char *parent = (froot && froot[0]) ? froot : root;
            const char *basic_user = getenv("ALLDAV_BASIC_USER");
            if (g_nprincipals == 0 && !(basic_user && basic_user[0])) {
                fprintf(stderr,
                        "ALLDAV_PER_USER_FILES requires ALLDAV_BASIC_USER or ALLDAV_UIDS\n");
                return 1;
            }
            g_fs_multi = dav_fs_multi_open(parent, &err);
            if (!g_fs_multi) {
                fprintf(stderr, "cannot open per-user files root %s (err %d)\n", parent, (int)err);
                return 1;
            }
#ifdef ALLDAV_HAVE_LIBCRYPTO
            g_nc_options.per_user_files = true;
            if (!g_nc_options.store_for_owner) {
                g_nc_options.store_for_owner = standalone_store_for_owner;
                g_nc_options.store_for_owner_ud = NULL;
            }
#endif
            fprintf(stderr, "alldavd-standalone per-user files on parent=%s\n", parent);
        } else {
            const char *froot = getenv("ALLDAV_FILES_ROOT");
            if (froot && froot[0]) {
                fprintf(stderr, "ALLDAV_FILES_ROOT requires ALLDAV_PER_USER_FILES=1\n");
                return 1;
            }
        }
    }
    if (g_store) {
        /* combined store opened above */
    } else if (g_nprincipals > 0)
        g_store = g_principals[0].store; /* already opened above */
    else if (uid && uid[0])
        g_store = dav_store_open_vdir(root, uid, &err);
    else {
        g_store = dav_store_open_fs(root, &err);
        if (g_store)
            dav_store_set_sched_virtual(g_store, true);
    }
    if (!g_store) {
        fprintf(stderr, "cannot open store %s (err %d)\n", root, (int)err);
        return 1;
    }
    {
        /* search index: on unless ALLDAV_SEARCH=0; per-user
         * delegate stores opened by the multi layer do not
         * inherit this (standalone matrix coverage uses the
         * shared store), matching the quota asymmetry there */
        const char *senv = getenv("ALLDAV_SEARCH");
        const char *pdfenv = getenv("ALLDAV_SEARCH_PDFTOTEXT");
        dav_search_config_t scfg = {!(senv && strcmp(senv, "0") == 0),
                                    (pdfenv && pdfenv[0]) ? pdfenv : "/usr/local/bin/pdftotext",
                                    16LL << 20, 1LL << 20, 10};
        dav_store_set_search_config(g_store, &scfg);
        if (g_fs_multi)
            dav_fs_multi_set_search_config(g_fs_multi, &scfg);
    }
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGCHLD, SIG_IGN); /* auto-reap forked connection handlers */
    signal(SIGPIPE, SIG_IGN);
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    (void)setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(ls, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        return 1;
    }
    if (listen(ls, 64) != 0) {
        perror("listen");
        return 1;
    }
    fprintf(stderr, "alldavd-standalone root=%s port=%ld mount=%s\n", root, port,
            g_mount[0] ? g_mount : "/");
    fflush(stderr);
    while (!g_stop) {
        /* poll with a timeout so SIGTERM (handler sets g_stop) is noticed:
           accept() alone would be restarted by the signal. */
        struct pollfd pfd;
        pfd.fd = ls;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int pr;
        do {
            pr = poll(&pfd, 1, 250);
        } while (pr < 0 && errno == EINTR && !g_stop);
        if (pr <= 0)
            continue;
        int fd = accept(ls, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR)
                continue;
            perror("accept");
            break;
        }
        /* Small DAV responses interleave badly with Nagle + delayed
           ACK (~40ms/stall per request on keep-alive connections);
           lockbomb's 400k sequential ops made that fatal. */
        {
            int nd = 1;
            (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nd, sizeof(nd));
        }
        /* Fork per connection: this is a single-threaded test adapter, but
           litmus holds its neon session open while also opening raw
           sockets (http expect100); serving strictly sequentially would
           starve the second connection. The child owns the connection;
           the parent reaps via SIGCHLD/SIG_IGN set below. */
        pid_t pid = fork();
        if (pid == 0) {
            close(ls);
            g_parent_pid = getppid();
            /* Bound recv so the child notices stop/orphan instead
             * of blocking forever on an idle keep-alive client. */
            struct timeval tv;
            tv.tv_sec = 2;
            tv.tv_usec = 0;
            (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            (void)handle_conn(fd);
            close(fd);
            _exit(0);
        }
        close(fd);
        if (pid < 0) {
            /* fork failed: serve inline rather than drop the client */
            (void)handle_conn(fd);
            close(fd);
        }
    }
    close(ls);
    dav_fs_multi_close(g_fs_multi);
    if (g_nprincipals > 0) {
        for (size_t i = 0; i < g_nprincipals; i++) {
            dav_store_close(g_principals[i].store);
            free(g_principals[i].uid);
        }
    } else {
        dav_store_close(g_store);
    }
    return 0;
}
