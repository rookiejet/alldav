/* liblockdav unit tests: acquire/conflict rules, expiry, refresh,
 * write gating, discovery, and cross-instance persistence (the
 * standalone adapter forks per connection, so the table must behave
 * when two handles point at the same directory). */
#define _POSIX_C_SOURCE 200809L
#include "alldav/lock.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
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

    /* --- edge/error tranche: open failures, NULL args, persistence
       across close/reopen, corrupt/torn journal tolerance, journal
       compaction, descendant write-gate, path normalisation --- */
    {
        char dir2[256];
        snprintf(dir2, sizeof(dir2), "/tmp/alldav-lock-test2-%ld", (long)getpid());
        rm_rf(dir2);

        /* open failures */
        CHECK(dav_lock_table_open(NULL) == NULL);
        CHECK(dav_lock_table_open("") == NULL);
        {
            char longdir[8192];
            memset(longdir, 'a', sizeof(longdir) - 1);
            longdir[sizeof(longdir) - 1] = '\0';
            longdir[0] = '/';
            CHECK(dav_lock_table_open(longdir) == NULL); /* >= 4096: mkdir_p refuses */
        }
        {
            char fpath[512];
            snprintf(fpath, sizeof(fpath), "%s-afile", dir2);
            FILE *ff = fopen(fpath, "w");
            CHECK(ff != NULL);
            fputs("x", ff);
            fclose(ff);
            char sub[600];
            snprintf(sub, sizeof(sub), "%s/sub", fpath);
            CHECK(dav_lock_table_open(sub) == NULL); /* ENOTDIR inside mkdir_p */
            unlink(fpath);
        }

        dav_lock_table_t *t3 = dav_lock_table_open(dir2);
        CHECK(t3 != NULL);

        /* NULL / invalid argument guards across the API */
        dav_lock_info_t tmp;
        memset(&tmp, 0, sizeof(tmp));
        CHECK(dav_lock_acquire(NULL, "/x", false, false, NULL, 60, false, &tmp) == DAV_ERR_INVALID);
        CHECK(dav_lock_acquire(t3, NULL, false, false, NULL, 60, false, &tmp) == DAV_ERR_INVALID);
        /* out may be NULL: the lock is still acquired */
        CHECK(dav_lock_acquire(t3, "/x", false, false, NULL, 60, false, NULL) == DAV_OK);
        CHECK(dav_lock_write_blocked(t3, "/x", NULL, 0, false));
        CHECK(dav_lock_unlock(t3, NULL, NULL) == DAV_ERR_INVALID);
        CHECK(dav_lock_unlock(t3, "not-a-token", NULL) == DAV_ERR_NOTFOUND);
        CHECK(dav_lock_unlock(t3, "opaquelocktoken:zz%zz", NULL) == DAV_ERR_NOTFOUND);
        CHECK(dav_lock_refresh(t3, NULL, 60, NULL) == DAV_ERR_INVALID);
        CHECK(dav_lock_by_token(t3, NULL, &tmp) == DAV_ERR_INVALID);
        CHECK(dav_lock_by_token(t3, "opaquelocktoken:nope", NULL) == DAV_ERR_INVALID);
        CHECK(!dav_lock_token_covers(t3, "/x", NULL));
        CHECK(!dav_lock_token_covers(NULL, "/x", "opaquelocktoken:x"));
        CHECK(!dav_lock_write_blocked(NULL, "/x", NULL, 0, false));
        CHECK(dav_lock_discover(t3, "/x", NULL) == 0);
        CHECK(dav_lock_discover(NULL, "/x", NULL) == 0);
        dav_lock_info_list_free(NULL, 0); /* NULL-safe */
        dav_lock_info_clear(NULL);        /* NULL-safe */
        dav_lock_table_close(NULL);       /* NULL-safe */

        /* persistence across close/reopen */
        dav_lock_info_t keep;
        memset(&keep, 0, sizeof(keep));
        CHECK(dav_lock_acquire(t3, "/persist.txt", false, false, "owner1", 600, false, &keep) ==
              DAV_OK);
        char dbpath[512];
        snprintf(dbpath, sizeof(dbpath), "%s/locks.db", dir2);
        dav_lock_table_close(t3);
        t3 = dav_lock_table_open(dir2);
        CHECK(t3 != NULL);
        CHECK(dav_lock_token_covers(t3, "/persist.txt", keep.token));
        {
            dav_lock_info_t *dl = NULL;
            CHECK(dav_lock_discover(t3, "/persist.txt", &dl) == 1);
            CHECK(dl && dl[0].owner && strcmp(dl[0].owner, "owner1") == 0);
            dav_lock_info_list_free(dl, 1);
            /* trailing-slash normalisation */
            dl = NULL;
            CHECK(dav_lock_discover(t3, "/persist.txt/", &dl) == 1);
            dav_lock_info_list_free(dl, 1);
            /* over-long path: returned unnormalised, no match, no crash */
            static char longpath[5000];
            memset(longpath, 'a', sizeof(longpath) - 1);
            longpath[0] = '/';
            longpath[sizeof(longpath) - 1] = '\0';
            CHECK(!dav_lock_token_covers(t3, longpath, keep.token));
            CHECK(dav_lock_discover(t3, longpath, &dl) == 0);
        }

        /* corrupt journal lines are skipped on replay */
        {
            FILE *jf = fopen(dbpath, "a");
            CHECK(jf != NULL);
            fputs("X\tunknown-opcode\n", jf);
            fputs("A\ttok\tonly-three-fields\n", jf);
            fputs("A\tbad%zz\t/p\tE\t0\tnotanumber\t0\t\n", jf);
            fputs("A\tbad2\t/p\tQ\t0\t0\t0\t\n", jf); /* bad scope */
            fputs("R\tonlyonefield\n", jf);
            fputs("R\t%zz\t123\n", jf);
            fputs("U\t%zzbadpct\n", jf);
            fputs("\n", jf);
            fclose(jf);
        }
        dav_lock_table_close(t3);
        t3 = dav_lock_table_open(dir2);
        CHECK(t3 != NULL);
        CHECK(dav_lock_token_covers(t3, "/persist.txt", keep.token));

        /* torn partial last line: truncated on next append */
        {
            FILE *jf = fopen(dbpath, "a");
            CHECK(jf != NULL);
            fputs("A\ttorn-partial-no-newline", jf);
            fclose(jf);
        }
        dav_lock_info_t after;
        memset(&after, 0, sizeof(after));
        CHECK(dav_lock_acquire(t3, "/after.txt", false, false, NULL, 600, false, &after) == DAV_OK);
        CHECK(dav_lock_token_covers(t3, "/after.txt", after.token));
        /* journal tail is clean: reopening still finds both locks */
        dav_lock_table_close(t3);
        t3 = dav_lock_table_open(dir2);
        CHECK(t3 != NULL);
        CHECK(dav_lock_token_covers(t3, "/persist.txt", keep.token));
        CHECK(dav_lock_token_covers(t3, "/after.txt", after.token));

        /* descendant write-gate (include_descendants) */
        dav_lock_info_t mem;
        memset(&mem, 0, sizeof(mem));
        CHECK(dav_lock_acquire(t3, "/dcol/member", false, false, NULL, 600, false, &mem) == DAV_OK);
        CHECK(!dav_lock_write_blocked(t3, "/dcol", NULL, 0, false));
        CHECK(dav_lock_write_blocked(t3, "/dcol", NULL, 0, true));
        {
            const char *mt[] = {mem.token};
            CHECK(!dav_lock_write_blocked(t3, "/dcol", mt, 1, true));
            const char *nt[] = {NULL, mem.token};
            CHECK(
                !dav_lock_write_blocked(t3, "/dcol/member", nt, 2, false)); /* NULL slot skipped */
        }
        /* root lock covers everything below it (fresh table: a
           depth-infinity lock on "/" conflicts with existing locks) */
        {
            char dir4[256];
            snprintf(dir4, sizeof(dir4), "/tmp/alldav-lock-test4-%ld", (long)getpid());
            rm_rf(dir4);
            dav_lock_table_t *t4 = dav_lock_table_open(dir4);
            CHECK(t4 != NULL);
            dav_lock_info_t root;
            memset(&root, 0, sizeof(root));
            CHECK(dav_lock_acquire(t4, "/", false, true, NULL, 600, false, &root) == DAV_OK);
            CHECK(dav_lock_token_covers(t4, "/anything/at/all", root.token));
            CHECK(dav_lock_write_blocked(t4, "/elsewhere.txt", NULL, 0, false));
            dav_lock_unlock(t4, root.token, NULL);
            dav_lock_info_clear(&root);
            dav_lock_table_close(t4);
            rm_rf(dir4);
        }

        /* refresh with NULL out */
        CHECK(dav_lock_refresh(t3, keep.token, 700, NULL) == DAV_OK);

        /* journal compaction: pad lines past 512 KiB via long owners,
           then one more acquire rewrites the journal as a snapshot */
        {
            char *bigowner = malloc(400);
            CHECK(bigowner != NULL);
            memset(bigowner, 'o', 399);
            bigowner[399] = '\0';
            for (int i = 0; i < 1600; i++) {
                dav_lock_info_t ci;
                memset(&ci, 0, sizeof(ci));
                CHECK(dav_lock_acquire(t3, "/churn.txt", false, false, bigowner, 600, false, &ci) ==
                      DAV_OK);
                CHECK(dav_lock_unlock(t3, ci.token, NULL) == DAV_OK);
                dav_lock_info_clear(&ci);
            }
            struct stat stb, sta;
            CHECK(stat(dbpath, &stb) == 0);
            dav_lock_info_t trig;
            memset(&trig, 0, sizeof(trig));
            CHECK(dav_lock_acquire(t3, "/trigger.txt", false, false, NULL, 600, false, &trig) ==
                  DAV_OK);
            CHECK(stat(dbpath, &sta) == 0);
            if (stb.st_size >= 512 * 1024)
                CHECK(sta.st_size < stb.st_size);
            /* live locks survive compaction */
            CHECK(dav_lock_token_covers(t3, "/persist.txt", keep.token));
            CHECK(dav_lock_token_covers(t3, "/trigger.txt", trig.token));
            dav_lock_table_close(t3);
            t3 = dav_lock_table_open(dir2);
            CHECK(t3 != NULL);
            CHECK(dav_lock_token_covers(t3, "/persist.txt", keep.token));
            CHECK(dav_lock_token_covers(t3, "/trigger.txt", trig.token));
            dav_lock_info_clear(&trig);
            free(bigowner);
        }

        dav_lock_info_clear(&keep);
        dav_lock_info_clear(&after);
        dav_lock_info_clear(&mem);
        dav_lock_table_close(t3);
        rm_rf(dir2);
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
