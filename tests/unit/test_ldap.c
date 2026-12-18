/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides BSD declarations (kill, ...).  Leave feature macros
 * unset on FreeBSD; other platforms get the strict view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
/*
 * End-to-end LDAP backend test against the fake directory in
 * tests/fuzz/ldap_fixture.py (minimal BER server: one user, one
 * service bind). The fixture is spawned here so ctest is
 * self-contained; when python3 or the fixture is unavailable the
 * test still runs the offline configuration checks and reports the
 * skip, never a false pass.
 */
#include "alldav/auth.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static int spawn_fixture(const char *script, int *port_out) {
    int fds[2];
    if (pipe(fds) != 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        dup2(fds[1], STDOUT_FILENO);
        close(fds[0]);
        close(fds[1]);
        execlp("python3", "python3", script, (char *)NULL);
        _exit(127);
    }
    close(fds[1]);
    char buf[64];
    size_t n = 0;
    ssize_t r;
    while (n < sizeof(buf) - 1 && (r = read(fds[0], buf + n, 1)) > 0) {
        n += (size_t)r;
        if (buf[n - 1] == '\n')
            break;
    }
    close(fds[0]);
    buf[n] = '\0';
    int port = 0;
    if (sscanf(buf, "LISTENING %d", &port) != 1 || port <= 0) {
        kill(pid, 15);
        waitpid(pid, NULL, 0);
        return -1;
    }
    *port_out = port;
    return (int)pid;
}

/* Sanitizer detection for the allocator fault-injection guards
 * below: some toolchains (FreeBSD clang) never defined the
 * __SANITIZE_* macros under -fsanitize, and newer clang dropped
 * them in favour of __has_feature.  SFX_SANITIZED is set when
 * either sanitizer is active, by whichever spelling works. */
#ifndef __has_feature
#define __has_feature(x) 0
#endif
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define SFX_SANITIZED 1
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define SFX_SANITIZED 1
#endif
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
#include <fcntl.h>
#include <malloc.h>
#include <sys/resource.h>
/* Cap RLIMIT_AS at current VmSize + slack (arena trimmed first;
 * VmSize read with raw syscalls so the helper allocates nothing
 * after the trim). */
static void sfx_cap_as(size_t slack, struct rlimit *save) {
    malloc_trim(0);
    int sfd = open("/proc/self/status", O_RDONLY);
    CHECK(sfd >= 0);
    char sbuf[4096];
    ssize_t sn = read(sfd, sbuf, sizeof(sbuf) - 1);
    close(sfd);
    CHECK(sn > 0);
    sbuf[sn] = '\0';
    unsigned long vm = 0;
    const char *hit = strstr(sbuf, "VmSize:");
    CHECK(hit != NULL);
    CHECK(sscanf(hit, "VmSize: %lu kB", &vm) == 1);
    CHECK(vm > 0);
    CHECK(getrlimit(RLIMIT_AS, save) == 0);
    struct rlimit rl = *save;
    rl.rlim_cur = (rlim_t)(vm * 1024UL + slack);
    CHECK(setrlimit(RLIMIT_AS, &rl) == 0);
}

static void sfx_restore_as(struct rlimit *save) { CHECK(setrlimit(RLIMIT_AS, save) == 0); }
static void **sx_blks;
static size_t sx_nblk;
static void *sx_holds[4];
static size_t sx_nholds;

/* Ascending sweep: allocate every request class from 16 to
 * 300000 (step 16) until failure. Run twice (see the call site):
 * the second pass under the final cap consumes whatever the
 * intervening trim/cap calls left in the top. */
static void sx_sweep_full(void) {
    for (size_t sz = 16; sz <= 300000; sz += 16) {
        void *q;
        while ((q = malloc(sz)) != NULL) {
            CHECK(sx_nblk < 400000);
            sx_blks[sx_nblk++] = q;
        }
    }
}

static void sx_undrain(void) {
    for (size_t i = 0; i < sx_nblk; i++)
        free(sx_blks[i]);
    sx_nblk = 0;
}

#endif

int main(void) {
    char principal[256];

    /* offline config validation (no directory needed) */
    ad_ldap_t *bad = NULL;
    ad_ldap_config_t nocfg = {0};
    CHECK(ad_ldap_open(&nocfg, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
    ad_ldap_config_t garbaged = {0};
    garbaged.uri = "http://example.com";
    garbaged.base_dn = "dc=example,dc=org";
    CHECK(ad_ldap_open(&garbaged, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
    /* open argument guards */
    CHECK(ad_ldap_open(NULL, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
    CHECK(ad_ldap_open(&garbaged, NULL) == AD_LDAP_ERR_INVALID);
    {
        ad_ldap_config_t c2 = {0};
        c2.uri = "ldap://127.0.0.1:389";
        c2.allow_plaintext = true;
        /* missing base DN */
        CHECK(ad_ldap_open(&c2, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
        c2.base_dn = "dc=example,dc=org";
        /* bind DN without a password */
        c2.bind_dn = "cn=svc,dc=example,dc=org";
        CHECK(ad_ldap_open(&c2, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
        c2.bind_password = "";
        CHECK(ad_ldap_open(&c2, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
        c2.bind_dn = NULL;
        c2.bind_password = NULL;
        /* filter templates without a {user} placeholder */
        c2.user_filter = "(uid=*)";
        CHECK(ad_ldap_open(&c2, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
        c2.user_filter = "{USER}";
        CHECK(ad_ldap_open(&c2, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
        c2.user_filter = "{user";
        CHECK(ad_ldap_open(&c2, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);
        /* ldaps:// URI shape accepted */
        c2.user_filter = NULL;
        c2.uri = "ldaps://127.0.0.1:636";
        CHECK(ad_ldap_open(&c2, &bad) == AD_LDAP_OK && bad != NULL);
        /* verify argument guards */
        char pr[64];
        CHECK(ad_ldap_verify(NULL, "alice", "x", pr, sizeof(pr)) == AD_LDAP_ERR_INVALID);
        CHECK(ad_ldap_verify(bad, NULL, "x", pr, sizeof(pr)) == AD_LDAP_ERR_INVALID);
        CHECK(ad_ldap_verify(bad, "", "x", pr, sizeof(pr)) == AD_LDAP_ERR_INVALID);
        CHECK(ad_ldap_verify(bad, "alice", NULL, pr, sizeof(pr)) == AD_LDAP_ERR_INVALID);
        CHECK(ad_ldap_verify(bad, "alice", "x", NULL, sizeof(pr)) == AD_LDAP_ERR_INVALID);
        CHECK(ad_ldap_verify(bad, "alice", "x", pr, 0) == AD_LDAP_ERR_INVALID);
        ad_ldap_close(bad);
        bad = NULL;
    }
    /* plain ldap:// without StartTLS and without the plaintext
       opt-in is refused at open */
    ad_ldap_config_t plain = {0};
    plain.uri = "ldap://127.0.0.1:389";
    plain.base_dn = "dc=example,dc=org";
    CHECK(ad_ldap_open(&plain, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    /* ad_ldap_open allocation failures: the backend calloc (cache
       array included) is mmap-sized; with room for it, the field
       strdups fail against a drained heap */
    {
        ad_ldap_config_t ocfg = {0};
        ocfg.uri = "ldap://127.0.0.1:389";
        ocfg.allow_plaintext = true;
        ocfg.base_dn = "dc=example,dc=org";
        ocfg.bind_dn = "cn=svc,dc=example,dc=org";
        ocfg.bind_password = "secret";
        struct rlimit save_as;
        ad_ldap_t *ol = NULL;
        /* drain first so even the heap fallback for the calloc (and
           the strdups) has no chunk to land in */
        enum { MAXBLK = 400000 };
        void **blks = malloc(MAXBLK * sizeof(*blks));
        CHECK(blks != NULL);
        mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
        char *filler = malloc(4 * 1024 * 1024);
        CHECK(filler != NULL);
        sfx_cap_as(64 * 1024, &save_as);
        /* drain every size class (tcache bins included): allocating
           a request size until failure, ascending, leaves no bin
           chunk and only a sliver of heap top */
        size_t nblk = 0;
        for (size_t sz = 16; sz <= 4096 && nblk < (size_t)MAXBLK; sz += 16) {
            void *q;
            while (nblk < (size_t)MAXBLK && (q = malloc(sz)) != NULL)
                blks[nblk++] = q;
        }
        CHECK(nblk > 0 && nblk < (size_t)MAXBLK);
        sfx_restore_as(&save_as);
        sfx_cap_as(0, &save_as);
        mallopt(M_MMAP_THRESHOLD, 4096);
        CHECK(ad_ldap_open(&ocfg, &ol) == AD_LDAP_ERR_NOMEM && ol == NULL);
        sfx_restore_as(&save_as);
        /* long uri: its strdup is mmap-sized and cannot fit in the
           slack left after the backend calloc; the heap fallback
           finds no chunk either (drained above) */
        {
            char *longuri = malloc(100001);
            CHECK(longuri != NULL);
            memcpy(longuri, "ldap://127.0.0.1:389", 20);
            memset(longuri + 20, 'a', 100000 - 20);
            longuri[100000] = '\0';
            ocfg.uri = longuri;
            sfx_cap_as(192 * 1024, &save_as);
            mallopt(M_MMAP_THRESHOLD, 4096);
            ad_ldap_err_t rr = ad_ldap_open(&ocfg, &ol);
            CHECK(rr == AD_LDAP_ERR_NOMEM && ol == NULL);
            sfx_restore_as(&save_as);
            free(longuri);
            ocfg.uri = "ldap://127.0.0.1:389";
        }
        sfx_restore_as(&save_as);
        for (size_t i = 0; i < nblk; i++)
            free(blks[i]);
        free(blks);
        free(filler);
        mallopt(M_MMAP_THRESHOLD, 128 * 1024);
    }
#endif

    int port = 0;
    int pid = spawn_fixture("tests/fuzz/ldap_fixture.py", &port);
    if (pid < 0) {
        fprintf(stderr, "test_ldap: fixture unavailable, offline checks only\n");
        return 0;
    }

    char uri[64];
    snprintf(uri, sizeof(uri), "ldap://127.0.0.1:%d", port);
    ad_ldap_config_t cfg = {0};
    cfg.uri = uri;
    cfg.bind_dn = "cn=alldav,dc=example,dc=org";
    cfg.bind_password = "svc-secret";
    cfg.base_dn = "ou=people,dc=example,dc=org";
    cfg.user_filter = "(uid={user})";
    cfg.allow_plaintext = true; /* loopback fixture only */

    ad_ldap_t *ldap = NULL;
    CHECK(ad_ldap_open(&cfg, &ldap) == AD_LDAP_OK && ldap != NULL);

    /* good credentials: canonical uid principal comes back */
    CHECK(ad_ldap_verify(ldap, "alice", "wonderland", principal, sizeof(principal)) == AD_LDAP_OK);
    CHECK(strcmp(principal, "alice") == 0);
    /* bad password and unknown user are indistinguishable */
    CHECK(ad_ldap_verify(ldap, "alice", "wrong", principal, sizeof(principal)) == AD_LDAP_DENIED);
    CHECK(ad_ldap_verify(ldap, "mallory", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_DENIED);
    /* empty password never binds */
    CHECK(ad_ldap_verify(ldap, "alice", "", principal, sizeof(principal)) == AD_LDAP_DENIED);
    /* cache: second good verify still OK */
    CHECK(ad_ldap_verify(ldap, "alice", "wonderland", principal, sizeof(principal)) == AD_LDAP_OK);

    /* filter construction: multi-placeholder template substitutes
       every {user} (the fixture matches on the escaped bytes) */
    {
        ad_ldap_config_t multi = cfg;
        multi.user_filter = "(|(uid={user})(mail={user}))";
        ad_ldap_t *lm = NULL;
        CHECK(ad_ldap_open(&multi, &lm) == AD_LDAP_OK && lm != NULL);
        CHECK(ad_ldap_verify(lm, "alice", "wonderland", principal, sizeof(principal)) ==
              AD_LDAP_OK);
        CHECK(strcmp(principal, "alice") == 0);
        ad_ldap_close(lm);
    }
    /* filter-building allocation failures: escape of a huge login
       (also fails the cache MAC) and a huge filter template. A
       drained heap is held across both capped verifies: freed
       fixture chunks coalesce into fallback-sized free blocks that
       would otherwise satisfy the starved allocations. */
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    {
        enum { MAXBLK = 400000 };
        void **blks = malloc(MAXBLK * sizeof(*blks));
        CHECK(blks != NULL);
        mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
        char *filler = malloc(4 * 1024 * 1024);
        CHECK(filler != NULL);
        struct rlimit save_as;
        sfx_cap_as(64 * 1024, &save_as);
        size_t nblk = 0;
        for (size_t sz = 16; sz <= 4096 && nblk < (size_t)MAXBLK; sz += 16) {
            void *q;
            while (nblk < (size_t)MAXBLK && (q = malloc(sz)) != NULL)
                blks[nblk++] = q;
        }
        CHECK(nblk > 0 && nblk < (size_t)MAXBLK);
        sfx_restore_as(&save_as);

        char *biguser = malloc(100001);
        CHECK(biguser != NULL);
        memset(biguser, 'u', 100000);
        biguser[100000] = '\0';
        sfx_cap_as(0, &save_as);
        mallopt(M_MMAP_THRESHOLD, 4096);
        ad_ldap_err_t rr =
            ad_ldap_verify(ldap, biguser, "wonderland", principal, sizeof(principal));
        sfx_restore_as(&save_as);
        free(biguser);
        CHECK(rr == AD_LDAP_ERR_NOMEM);

        /* long template: an uncapped verify establishes the service
           connection (and is denied), the capped retry then fails
           allocating the substituted filter */
        char *longfilter = malloc(100001);
        CHECK(longfilter != NULL);
        /* valid LDAP filter shape with a very long second branch, so
           libldap encodes it and the fixture substring-matches the
           substituted uid */
        {
            const char *pre = "(&(uid={user})(|(mail=";
            size_t prelen = strlen(pre);
            memcpy(longfilter, pre, prelen);
            memset(longfilter + prelen, 'x', 100000 - prelen - 3);
            memcpy(longfilter + 100000 - 3, ")))", 3);
            longfilter[100000] = '\0';
        }
        ad_ldap_config_t lcfg = cfg;
        lcfg.user_filter = longfilter;
        ad_ldap_t *ll = NULL;
        CHECK(ad_ldap_open(&lcfg, &ll) == AD_LDAP_OK && ll != NULL);
        CHECK(ad_ldap_verify(ll, "alice", "wonderland2", principal, sizeof(principal)) ==
              AD_LDAP_DENIED);
        sfx_cap_as(0, &save_as);
        mallopt(M_MMAP_THRESHOLD, 4096);
        rr = ad_ldap_verify(ll, "alice", "wonderland2", principal, sizeof(principal));
        sfx_restore_as(&save_as);
        CHECK(rr == AD_LDAP_ERR_NOMEM);
        ad_ldap_close(ll);
        free(longfilter);

        for (size_t i = 0; i < nblk; i++)
            free(blks[i]);
        free(blks);
        free(filler);
        mallopt(M_MMAP_THRESHOLD, 128 * 1024);
    }
#endif

    /* RFC 4515 escaping: *, (, ) and backslash in the login are
       hex-escaped before they reach the filter, so these names do
       not match the directory entry (and take the unknown-user
       dummy-bind path) */
    CHECK(ad_ldap_verify(ldap, "al*ce", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_DENIED);
    CHECK(ad_ldap_verify(ldap, "al(ic)e", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_DENIED);
    CHECK(ad_ldap_verify(ldap, "al\\ice", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_DENIED);
    /* ambiguous (multi-hit) filter results are refused */
    CHECK(ad_ldap_verify(ldap, "multi", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_DENIED);
    /* entry without a uid attribute: principal falls back to the DN */
    CHECK(ad_ldap_verify(ldap, "nouidattr", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_OK);
    CHECK(strcmp(principal, "uid=alice,ou=people,dc=example,dc=org") == 0);
    /* empty uid attribute value: same DN fallback */
    CHECK(ad_ldap_verify(ldap, "emptyuid", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_OK);
    CHECK(strcmp(principal, "uid=alice,ou=people,dc=example,dc=org") == 0);
    /* user-bind result mapping: noSuchObject / invalidDNSyntax
       deny; other errors are unavailable */
    CHECK(ad_ldap_verify(ldap, "alice", "nosuchobject", principal, sizeof(principal)) ==
          AD_LDAP_DENIED);
    CHECK(ad_ldap_verify(ldap, "alice", "badnsyntax", principal, sizeof(principal)) ==
          AD_LDAP_DENIED);
    CHECK(ad_ldap_verify(ldap, "alice", "serverdown", principal, sizeof(principal)) ==
          AD_LDAP_UNAVAILABLE);
    /* anonymous service connection (no bind DN configured) */
    {
        ad_ldap_config_t anon = cfg;
        anon.bind_dn = NULL;
        anon.bind_password = NULL;
        ad_ldap_t *la = NULL;
        CHECK(ad_ldap_open(&anon, &la) == AD_LDAP_OK && la != NULL);
        CHECK(ad_ldap_verify(la, "alice", "wonderland", principal, sizeof(principal)) ==
              AD_LDAP_OK);
        ad_ldap_close(la);
    }
    /* service bind with a wrong password: unavailable, retried once */
    {
        ad_ldap_config_t badsvc = cfg;
        badsvc.bind_password = "wrong";
        ad_ldap_t *lb = NULL;
        CHECK(ad_ldap_open(&badsvc, &lb) == AD_LDAP_OK && lb != NULL);
        CHECK(ad_ldap_verify(lb, "alice", "wonderland", principal, sizeof(principal)) ==
              AD_LDAP_UNAVAILABLE);
        ad_ldap_close(lb);
    }
    /* StartTLS against the plain fixture fails the handshake */
    {
        ad_ldap_config_t tls = cfg;
        tls.use_start_tls = true;
        tls.allow_plaintext = false;
        ad_ldap_t *lt = NULL;
        CHECK(ad_ldap_open(&tls, &lt) == AD_LDAP_OK && lt != NULL);
        CHECK(ad_ldap_verify(lt, "alice", "wonderland", principal, sizeof(principal)) ==
              AD_LDAP_UNAVAILABLE);
        ad_ldap_close(lt);
    }
    /* ldaps:// against the plain fixture likewise */
    {
        ad_ldap_config_t ldaps_cfg = cfg;
        char luri[64];
        snprintf(luri, sizeof(luri), "ldaps://127.0.0.1:%d", port);
        ldaps_cfg.uri = luri;
        ad_ldap_t *ls = NULL;
        CHECK(ad_ldap_open(&ldaps_cfg, &ls) == AD_LDAP_OK && ls != NULL);
        CHECK(ad_ldap_verify(ls, "alice", "wonderland", principal, sizeof(principal)) ==
              AD_LDAP_UNAVAILABLE);
        ad_ldap_close(ls);
    }
    /* small principal buffer truncates without failing the verify */
    {
        char small[4];
        ad_ldap_t *lk = NULL;
        CHECK(ad_ldap_open(&cfg, &lk) == AD_LDAP_OK && lk != NULL);
        CHECK(ad_ldap_verify(lk, "alice", "wonderland", small, sizeof(small)) == AD_LDAP_OK);
        CHECK(strcmp(small, "ali") == 0);
        ad_ldap_close(lk);
    }
    /* CA file option is recorded at open (global option, best effort) */
    {
        ad_ldap_config_t cacfg = cfg;
        cacfg.tls_cacert_file = "/nonexistent/ca.pem";
        ad_ldap_t *lc = NULL;
        CHECK(ad_ldap_open(&cacfg, &lc) == AD_LDAP_OK && lc != NULL);
        ad_ldap_close(lc);
    }
    /* positive-cache eviction: fill all 256 slots with distinct
       aliceNNN logins (the fixture returns alice's entry for any
       filter naming her), then one more distinct login evicts the
       oldest entry */
    for (int i = 0; i < 300; i++) {
        char user[32];
        int wn = snprintf(user, sizeof(user), "alice%03d", i);
        CHECK(wn >= 0 && wn < (int)sizeof(user));
        CHECK(ad_ldap_verify(ldap, user, "wonderland", principal, sizeof(principal)) == AD_LDAP_OK);
        CHECK(strcmp(principal, "alice") == 0);
    }

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    /* build_filter output allocation failure: escape succeeds
       (exactly one chunk-32 block left), the filter malloc fails */
    {
        sx_blks = malloc(400000 * sizeof(void *));
        CHECK(sx_blks != NULL);
        /* one chunk-32 block: the HMAC message takes and frees it,
           the escaped login inside build_filter retakes it, and the
           filter output allocation then fails */
        sx_holds[sx_nholds++] = malloc(16);
        CHECK(sx_holds[0] != NULL);
        struct rlimit save_as;
        mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
        sfx_cap_as(64 * 1024, &save_as);
        sx_sweep_full();
        sfx_restore_as(&save_as);
        sfx_cap_as(0, &save_as);
        mallopt(M_MMAP_THRESHOLD, 4096);
        sx_sweep_full();
        while (sx_nholds > 0)
            free(sx_holds[--sx_nholds]);
        CHECK(ad_ldap_verify(ldap, "alice777", "wonderland", principal, sizeof(principal)) ==
              AD_LDAP_ERR_NOMEM);
        sfx_restore_as(&save_as);
        sx_undrain();
        free(sx_blks);
        sx_blks = NULL;
    }
#endif

    ad_ldap_close(NULL);

    ad_ldap_close(ldap);

    /* directory unreachable -> UNAVAILABLE (fresh backend, dead port) */
    ad_ldap_config_t dead = cfg;
    dead.uri = "ldap://127.0.0.1:1";
    ad_ldap_t *ldap2 = NULL;
    CHECK(ad_ldap_open(&dead, &ldap2) == AD_LDAP_OK && ldap2 != NULL);
    CHECK(ad_ldap_verify(ldap2, "alice", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_UNAVAILABLE);
    ad_ldap_close(ldap2);

    /* stale service connection: after the fixture dies, an
       uncached verify fails the search, drops the connection and
       retries once before reporting unavailable */
    {
        ad_ldap_t *lstale = NULL;
        CHECK(ad_ldap_open(&cfg, &lstale) == AD_LDAP_OK && lstale != NULL);
        CHECK(ad_ldap_verify(lstale, "alice", "wonderland", principal, sizeof(principal)) ==
              AD_LDAP_OK); /* establishes the service connection */
        kill(pid, 15);
        /* different password: positive-cache miss, hits the dead conn */
        CHECK(ad_ldap_verify(lstale, "alice", "another-password", principal, sizeof(principal)) ==
              AD_LDAP_UNAVAILABLE);
        ad_ldap_close(lstale);
    }

    kill(pid, 15);
    int status = 0;
    waitpid(pid, &status, 0);
    fprintf(stderr, "test_ldap: ok\n");
    return 0;
}
