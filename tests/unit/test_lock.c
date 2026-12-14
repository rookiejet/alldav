/* liblockdav unit tests: acquire/conflict rules, expiry, refresh,
 * write gating, discovery, and cross-instance persistence (the
 * standalone adapter forks per connection, so the table must behave
 * when two handles point at the same directory). */
#define _POSIX_C_SOURCE 200809L
#include "alldav/lock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static char g_dir[256];

static void rm_rf(const char *path) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", path);
    if (system(cmd) != 0) {
        /* best effort */
    }
}

int main(void) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/alldav-lock-test-%ld", (long)getpid());
    rm_rf(g_dir);

    dav_lock_table_t *t = dav_lock_table_open(g_dir);
    CHECK(t != NULL);

    dav_lock_info_t a, b;
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));

    /* exclusive lock on a file */
    CHECK(dav_lock_acquire(t, "/f.txt", false, false, "<D:href>me</D:href>", 600, false, &a) ==
          DAV_OK);
    CHECK(a.token && strncmp(a.token, "opaquelocktoken:", 16) == 0);
    CHECK(!a.shared && !a.lock_null && a.expires > time(NULL));

    /* exclusive on same path conflicts (any scope) */
    CHECK(dav_lock_acquire(t, "/f.txt", false, false, NULL, 600, false, &b) == DAV_ERR_LOCKED);
    /* shared on exclusively-locked path conflicts */
    CHECK(dav_lock_acquire(t, "/f.txt", true, false, NULL, 600, false, &b) == DAV_ERR_LOCKED);

    /* write gate: blocked without token, open with token */
    CHECK(dav_lock_write_blocked(t, "/f.txt", NULL, 0, false));
    const char *toks[] = {a.token};
    CHECK(!dav_lock_write_blocked(t, "/f.txt", toks, 1, false));
    CHECK(!dav_lock_write_blocked(t, "/other.txt", NULL, 0, false));

    /* token coverage */
    CHECK(dav_lock_token_covers(t, "/f.txt", a.token));
    CHECK(!dav_lock_token_covers(t, "/f.txt", "opaquelocktoken:nope"));
    CHECK(!dav_lock_token_covers(t, "/other.txt", a.token));

    /* depth-0 ancestor does not cover members; infinity does */
    CHECK(dav_lock_acquire(t, "/coll", false, false, NULL, 600, false, &b) == DAV_OK);
    CHECK(!dav_lock_token_covers(t, "/coll/member", b.token));
    CHECK(dav_lock_unlock(t, b.token, NULL) == DAV_OK);
    dav_lock_info_clear(&b);
    CHECK(dav_lock_acquire(t, "/coll", false, true, NULL, 600, false, &b) == DAV_OK);
    CHECK(dav_lock_token_covers(t, "/coll/member", b.token));
    CHECK(dav_lock_token_covers(t, "/coll/deep/member", b.token));
    /* infinity lock on collection blocks write to member */
    CHECK(dav_lock_write_blocked(t, "/coll/member", NULL, 0, false));

    /* descendant lock blocks new infinity lock on ancestor */
    /* a's /f.txt info is dead weight now (drain uses discovery);
       clear before reuse so its strings don't leak */
    dav_lock_info_clear(&a);
    CHECK(dav_lock_acquire(t, "/coll2/inner", false, false, NULL, 600, true, &a) == DAV_OK);
    CHECK(a.lock_null);
    dav_lock_info_t c;
    memset(&c, 0, sizeof(c));
    CHECK(dav_lock_acquire(t, "/coll2", false, true, NULL, 600, false, &c) == DAV_ERR_LOCKED);
    CHECK(dav_lock_acquire(t, "/coll2", true, true, NULL, 600, false, &c) == DAV_ERR_LOCKED);
    /* but a depth-0 lock on the ancestor itself is fine */
    CHECK(dav_lock_acquire(t, "/coll2", true, false, NULL, 600, false, &c) == DAV_OK);
    dav_lock_unlock(t, c.token, NULL);
    dav_lock_info_clear(&c);

    /* shared + shared coexist */
    dav_lock_info_t s1, s2;
    memset(&s1, 0, sizeof(s1));
    memset(&s2, 0, sizeof(s2));
    CHECK(dav_lock_acquire(t, "/shared.txt", true, false, "one", 600, false, &s1) == DAV_OK);
    CHECK(dav_lock_acquire(t, "/shared.txt", true, false, "two", 600, false, &s2) == DAV_OK);
    CHECK(strcmp(s1.token, s2.token) != 0);

    /* discovery: exactly the locks rooted at the path */
    dav_lock_info_t *list = NULL;
    size_t n = dav_lock_discover(t, "/shared.txt", &list);
    CHECK(n == 2);
    dav_lock_info_list_free(list, n);
    list = NULL;
    n = dav_lock_discover(t, "/coll", &list);
    CHECK(n == 1 && strcmp(list[0].root_path, "/coll") == 0 && list[0].depth_inf);
    dav_lock_info_list_free(list, n);
    list = NULL;
    CHECK(dav_lock_discover(t, "/nope", &list) == 0 && list == NULL);

    /* refresh extends; unknown token fails */
    time_t before = s1.expires;
    sleep(1);
    dav_lock_info_t r;
    memset(&r, 0, sizeof(r));
    CHECK(dav_lock_refresh(t, s1.token, 7200, &r) == DAV_OK);
    CHECK(r.expires >= before + 3000);
    dav_lock_info_clear(&r);
    CHECK(dav_lock_refresh(t, "opaquelocktoken:ghost", 60, NULL) == DAV_ERR_NOTFOUND);
    CHECK(dav_lock_unlock(t, "opaquelocktoken:ghost", NULL) == DAV_ERR_NOTFOUND);

    /* expiry: 1-second grant dies */
    dav_lock_info_t e1;
    memset(&e1, 0, sizeof(e1));
    CHECK(dav_lock_acquire(t, "/short.txt", false, false, NULL, 1, false, &e1) == DAV_OK);
    sleep(2);
    CHECK(dav_lock_by_token(t, e1.token, &r) == DAV_ERR_NOTFOUND);
    CHECK(dav_lock_unlock(t, e1.token, NULL) == DAV_ERR_NOTFOUND);
    /* and the path can be locked again */
    dav_lock_info_t e2;
    memset(&e2, 0, sizeof(e2));
    CHECK(dav_lock_acquire(t, "/short.txt", false, false, NULL, 600, false, &e2) == DAV_OK);
    dav_lock_info_clear(&e2);
    dav_lock_info_clear(&e1);

    /* infinite grant never expires (in table terms) */
    dav_lock_info_t inf;
    memset(&inf, 0, sizeof(inf));
    CHECK(dav_lock_acquire(t, "/inf.txt", false, false, NULL, -1, false, &inf) == DAV_OK);
    CHECK(inf.expires == 0);
    dav_lock_info_clear(&inf);

    /* second handle on same dir sees the same locks (fork model) */
    dav_lock_table_t *t2 = dav_lock_table_open(g_dir);
    CHECK(t2 != NULL);
    CHECK(dav_lock_token_covers(t2, "/shared.txt", s1.token));
    CHECK(dav_lock_write_blocked(t2, "/coll/member", NULL, 0, false));
    dav_lock_info_t cross;
    memset(&cross, 0, sizeof(cross));
    CHECK(dav_lock_acquire(t2, "/shared.txt", false, false, NULL, 600, false, &cross) ==
          DAV_ERR_LOCKED);
    /* unlock through the other handle */
    CHECK(dav_lock_unlock(t2, s2.token, NULL) == DAV_OK);
    dav_lock_table_close(t2);
    CHECK(dav_lock_by_token(t, s2.token, &r) == DAV_ERR_NOTFOUND);

    /* unlock returns lock-null info */
    dav_lock_info_t rel;
    memset(&rel, 0, sizeof(rel));
    CHECK(dav_lock_unlock(t, a.token, &rel) == DAV_OK);
    CHECK(rel.lock_null && strcmp(rel.root_path, "/coll2/inner") == 0);
    dav_lock_info_clear(&rel);

    /* drain everything */
    dav_lock_info_t *all_paths[] = {NULL};
    (void)all_paths;
    const char *roots[] = {"/f.txt", "/coll", "/shared.txt", "/inf.txt"};
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        dav_lock_info_t *lst = NULL;
        size_t cnt = dav_lock_discover(t, roots[i], &lst);
        for (size_t k = 0; k < cnt; k++)
            CHECK(dav_lock_unlock(t, lst[k].token, NULL) == DAV_OK);
        dav_lock_info_list_free(lst, cnt);
    }

    dav_lock_info_clear(&a);
    dav_lock_info_clear(&b);
    dav_lock_info_clear(&s1);
    dav_lock_info_clear(&s2);
    dav_lock_table_close(t);
    rm_rf(g_dir);
    printf("lock ok\n");
    return 0;
}
