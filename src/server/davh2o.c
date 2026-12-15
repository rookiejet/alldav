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
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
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
    char *host;            /* copied bind host */
    char *tls_cert_file;   /* copied; both NULL = plain HTTP */
    char *tls_key_file;
    bool proxy_protocol;
    long port;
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

/* ---------------- listener: plain / TLS / PROXY ----------------
 * Plain and TLS listeners follow upstream simple.c: an SSL_CTX in
 * accept_ctx makes h2o_accept run the handshake. When PROXY
 * protocol is enabled, accepted sockets first pass through a small
 * state machine that consumes a v1 (text) or v2 (binary) header
 * from sock->input before h2o_accept sees the connection. The
 * parsed source address is remembered per-socket in sock->data
 * only until handoff (later phases use it for auth logging and
 * rate limiting); connections without a valid header are closed. */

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
    if ((ctx.tls_cert_file == NULL) != (ctx.tls_key_file == NULL)) {
        fprintf(stderr, "davh2o: TLS needs both cert and key files\n");
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.apppw_store_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
        return -1;
    }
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
    if (ctx.tls_cert_file && ctx.tls_key_file &&
        setup_ssl_ctx(ctx.tls_cert_file, ctx.tls_key_file) != 0) {
        g_h2o = NULL;
        free(ctx.basic_user);
        free(ctx.basic_pass);
        free(ctx.apppw_store_dir);
        free(ctx.host);
        free(ctx.tls_cert_file);
        free(ctx.tls_key_file);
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
        if (ctx.ssl_ctx)
            SSL_CTX_free(ctx.ssl_ctx);
        return -1;
    }
    fprintf(stderr, "davh2o root=%s %s:%ld mount=%s%s%s\n",
            options->root_label ? options->root_label : "?", ctx.host, options->port,
            ctx.mount[0] ? ctx.mount : "/", ctx.ssl_ctx ? " tls" : "",
            ctx.proxy_protocol ? " proxy" : "");
    fflush(stderr);
    while (h2o_evloop_run(ctx.ctx.loop, INT32_MAX) == 0)
        ;
    g_h2o = NULL;
    free(ctx.basic_user);
    free(ctx.basic_pass);
    free(ctx.apppw_store_dir);
    free(ctx.host);
    free(ctx.tls_cert_file);
    free(ctx.tls_key_file);
    if (ctx.ssl_ctx)
        SSL_CTX_free(ctx.ssl_ctx);
    return 0;
}
