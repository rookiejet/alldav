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
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef struct {
    dav_store_t *store;
    const char *mount;
    bool nextcloud_enabled;
    dav_nextcloud_options_t nc_options;
    char *basic_user; /* copied; NULL/empty = stub disabled */
    char *basic_pass;
    char *apppw_store_dir; /* copied; NULL = app passwords off */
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
    if (g_h2o && g_h2o->apppw_store_dir && g_h2o->apppw_store_dir[0])
        return true;
    const char *u = g_h2o ? g_h2o->basic_user : NULL;
    return u && u[0];
}

static bool basic_ok(const dav_request_t *req) {
    char user[256];
    char pass[256];
    if (!parse_basic(req, user, sizeof(user), pass, sizeof(pass)))
        return false;
    if (g_h2o && g_h2o->apppw_store_dir && g_h2o->apppw_store_dir[0]) {
        if (ad_apppw_verify_user(g_h2o->apppw_store_dir, user, pass) == AD_AUTH_OK)
            return true;
    }
    const char *want_u = g_h2o ? g_h2o->basic_user : NULL;
    const char *want_p = g_h2o ? g_h2o->basic_pass : NULL;
    if (want_u && want_u[0] && strcmp(user, want_u) == 0 && strcmp(pass, want_p ? want_p : "") == 0)
        return true;
    return false;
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
        return 0;
    }
    memcpy(norm, pvec.base, plen);
    norm[plen] = '\0';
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
    if (auth_enabled() && !basic_ok(&dreq)) {
        resp.status = 401;
        dav_response_set_header(&resp, "WWW-Authenticate", "Basic realm=\"alldav\"");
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
    if (!ag) {
        req->res.status = 500;
        h2o_send_inline(req, "", 0);
        dav_response_free(&resp);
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
    h2o_start_response(req, &ag->gen);
    gen_proceed(&ag->gen, req);
    return 0;
}

/* listener (evloop flavour, after upstream simple.c) */
static void on_accept(h2o_socket_t *listener, const char *err) {
    h2o_socket_t *sock;
    if (err != NULL)
        return;
    if ((sock = h2o_evloop_socket_accept(listener)) == NULL)
        return;
    h2o_accept(&g_h2o->accept, sock);
}

static int create_listener(int port) {
    struct sockaddr_in addr;
    int fd, reuseaddr_flag = 1;
    h2o_socket_t *sock;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if ((fd = socket(AF_INET, SOCK_STREAM, 0)) == -1 ||
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuseaddr_flag, sizeof(reuseaddr_flag)) != 0 ||
        bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, SOMAXCONN) != 0) {
        return -1;
    }
    sock = h2o_evloop_socket_create(g_h2o->ctx.loop, fd, H2O_SOCKET_FLAG_DONT_READ);
    h2o_socket_read_start(sock, on_accept);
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
    g_h2o = &ctx;

    signal(SIGPIPE, SIG_IGN);
    h2o_config_init(&ctx.config);
    h2o_hostconf_t *hostconf =
        h2o_config_register_host(&ctx.config, h2o_iovec_init(H2O_STRLIT("default")), 65535);
    h2o_pathconf_t *pathconf = h2o_config_register_path(hostconf, "/", 0);
    h2o_handler_t *handler = h2o_create_handler(pathconf, sizeof(*handler));
    handler->on_req = dav_on_req;
    h2o_context_init(&ctx.ctx, h2o_evloop_create(), &ctx.config);
    ctx.accept.ctx = &ctx.ctx;
    ctx.accept.hosts = ctx.config.hosts;
    int rc = create_listener((int)options->port);
    if (rc != 0) {
        g_h2o = NULL;
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.apppw_store_dir);
        return -1;
    }
    fprintf(stderr, "davh2o root=%s port=%ld mount=%s\n",
            options->root_label ? options->root_label : "?", options->port,
            ctx.mount[0] ? ctx.mount : "/");
    fflush(stderr);
    while (h2o_evloop_run(ctx.ctx.loop, INT32_MAX) == 0)
        ;
    g_h2o = NULL;
    free(ctx.basic_user);
    free(ctx.basic_pass);
    free(ctx.apppw_store_dir);
    return 0;
}
