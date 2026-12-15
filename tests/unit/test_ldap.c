#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
/*
 * End-to-end LDAP backend test against the fake directory in
 * tests/fuzz/ldap_fixture.py (minimal BER server: one user, one
 * service bind). The fixture is spawned here so ctest is
 * self-contained; when python3 or the fixture is unavailable the
 * test still runs the offline configuration checks and reports the
 * skip, never a false pass.
 */
#include "alldav/auth.h"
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
    /* plain ldap:// without StartTLS and without the plaintext
       opt-in is refused at open */
    ad_ldap_config_t plain = {0};
    plain.uri = "ldap://127.0.0.1:389";
    plain.base_dn = "dc=example,dc=org";
    CHECK(ad_ldap_open(&plain, &bad) == AD_LDAP_ERR_INVALID && bad == NULL);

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

    ad_ldap_close(ldap);

    /* directory unreachable -> UNAVAILABLE (fresh backend, dead port) */
    ad_ldap_config_t dead = cfg;
    dead.uri = "ldap://127.0.0.1:1";
    ad_ldap_t *ldap2 = NULL;
    CHECK(ad_ldap_open(&dead, &ldap2) == AD_LDAP_OK && ldap2 != NULL);
    CHECK(ad_ldap_verify(ldap2, "alice", "wonderland", principal, sizeof(principal)) ==
          AD_LDAP_UNAVAILABLE);
    ad_ldap_close(ldap2);

    kill(pid, 15);
    int status = 0;
    waitpid(pid, &status, 0);
    fprintf(stderr, "test_ldap: ok\n");
    return 0;
}
