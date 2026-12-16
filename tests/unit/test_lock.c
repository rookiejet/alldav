/* liblockdav unit tests: acquire/conflict rules, expiry, refresh,
 * write gating, discovery, and cross-instance persistence (the
 * standalone adapter forks per connection, so the table must behave
 * when two handles point at the same directory). */
#define _POSIX_C_SOURCE 200809L
#include "alldav/lock.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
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

    /* --- error-path tranche: journal IO failures (db path is a
       directory, lock path is a directory, RLIMIT_FSIZE append
       failures), cross-instance compaction reopen, journal
       unlinked under a live handle, compaction-failure tolerance,
       over-long tmp path, hand-written journal edge lines, and
       zero-grant expiry --- */
    {
        /* locks.db as a directory: every op fails in db_open/load */
        {
            char dirb[256];
            snprintf(dirb, sizeof(dirb), "/tmp/alldav-lock-testb-%ld", (long)getpid());
            rm_rf(dirb);
            CHECK(mkdir(dirb, 0700) == 0);
            char sub[300];
            snprintf(sub, sizeof(sub), "%s/locks.db", dirb);
            CHECK(mkdir(sub, 0700) == 0);
            dav_lock_table_t *tb = dav_lock_table_open(dirb);
            CHECK(tb != NULL);
            dav_lock_info_t ti;
            memset(&ti, 0, sizeof(ti));
            CHECK(dav_lock_acquire(tb, "/x", false, false, NULL, 60, false, &ti) == DAV_ERR_IO);
            CHECK(ti.token == NULL);
            CHECK(dav_lock_unlock(tb, "opaquelocktoken:x", NULL) == DAV_ERR_IO);
            CHECK(dav_lock_refresh(tb, "opaquelocktoken:x", 60, NULL) == DAV_ERR_IO);
            CHECK(dav_lock_by_token(tb, "opaquelocktoken:x", &ti) == DAV_ERR_IO);
            CHECK(!dav_lock_token_covers(tb, "/x", "opaquelocktoken:x"));
            CHECK(!dav_lock_write_blocked(tb, "/x", NULL, 0, false));
            dav_lock_info_t *lst = NULL;
            CHECK(dav_lock_discover(tb, "/x", &lst) == 0 && lst == NULL);
            dav_lock_table_close(tb);
            rm_rf(dirb);
        }
        /* locks.db.lock as a directory: the flock guard fails */
        {
            char dirl[256];
            snprintf(dirl, sizeof(dirl), "/tmp/alldav-lock-testl-%ld", (long)getpid());
            rm_rf(dirl);
            CHECK(mkdir(dirl, 0700) == 0);
            char sub[320];
            snprintf(sub, sizeof(sub), "%s/locks.db.lock", dirl);
            CHECK(mkdir(sub, 0700) == 0);
            dav_lock_table_t *tl = dav_lock_table_open(dirl);
            CHECK(tl != NULL);
            dav_lock_info_t ti;
            memset(&ti, 0, sizeof(ti));
            CHECK(dav_lock_acquire(tl, "/x", false, false, NULL, 60, false, &ti) == DAV_ERR_IO);
            CHECK(!dav_lock_token_covers(tl, "/x", "opaquelocktoken:x"));
            CHECK(!dav_lock_write_blocked(tl, "/x", NULL, 0, false));
            dav_lock_info_t *lst = NULL;
            CHECK(dav_lock_discover(tl, "/x", &lst) == 0 && lst == NULL);
            dav_lock_table_close(tl);
            rm_rf(dirl);
        }
        /* NULL-path guards */
        {
            dav_lock_table_t *tn = dav_lock_table_open(g_dir);
            CHECK(tn != NULL);
            CHECK(!dav_lock_token_covers(tn, NULL, "opaquelocktoken:x"));
            CHECK(!dav_lock_write_blocked(tn, NULL, NULL, 0, false));
            dav_lock_info_t *lst = NULL;
            CHECK(dav_lock_discover(tn, NULL, &lst) == 0);
            dav_lock_info_t ti;
            memset(&ti, 0, sizeof(ti));
            CHECK(dav_lock_by_token(NULL, "opaquelocktoken:x", &ti) == DAV_ERR_INVALID);
            dav_lock_table_close(tn);
        }
        /* append failures under RLIMIT_FSIZE: acquire/unlock/refresh
           all report IO and leave state unchanged */
        {
            char dirf[256];
            snprintf(dirf, sizeof(dirf), "/tmp/alldav-lock-testf-%ld", (long)getpid());
            rm_rf(dirf);
            dav_lock_table_t *tf = dav_lock_table_open(dirf);
            CHECK(tf != NULL);
            dav_lock_info_t li;
            memset(&li, 0, sizeof(li));
            CHECK(dav_lock_acquire(tf, "/f.txt", false, false, "owner", 600, false, &li) == DAV_OK);
            struct rlimit rl, save_rl;
            CHECK(getrlimit(RLIMIT_FSIZE, &rl) == 0);
            save_rl = rl;
            rl.rlim_cur = 64; /* journal already holds one A record > 64B */
            CHECK(setrlimit(RLIMIT_FSIZE, &rl) == 0);
            void (*old_sig)(int) = signal(SIGXFSZ, SIG_IGN);
            dav_lock_info_t ni2;
            memset(&ni2, 0, sizeof(ni2));
            CHECK(dav_lock_acquire(tf, "/g.txt", false, false, NULL, 600, false, &ni2) ==
                  DAV_ERR_IO);
            CHECK(ni2.token == NULL);
            CHECK(dav_lock_unlock(tf, li.token, NULL) == DAV_ERR_IO);
            time_t orig_exp = li.expires;
            CHECK(dav_lock_refresh(tf, li.token, 700, NULL) == DAV_ERR_IO);
            signal(SIGXFSZ, old_sig);
            CHECK(setrlimit(RLIMIT_FSIZE, &save_rl) == 0);
            /* state unchanged: lock still there with the old expiry */
            dav_lock_info_t chk;
            memset(&chk, 0, sizeof(chk));
            CHECK(dav_lock_by_token(tf, li.token, &chk) == DAV_OK);
            CHECK(chk.expires == orig_exp);
            dav_lock_info_clear(&chk);
            CHECK(dav_lock_unlock(tf, li.token, NULL) == DAV_OK);
            dav_lock_info_clear(&li);
            dav_lock_table_close(tf);
            rm_rf(dirf);
        }
        /* zero-grant locks are born expired; refresh to zero kills */
        {
            dav_lock_table_t *tz = dav_lock_table_open(g_dir);
            dav_lock_info_t zi;
            memset(&zi, 0, sizeof(zi));
            CHECK(dav_lock_acquire(tz, "/zero.txt", false, false, NULL, 0, false, &zi) == DAV_OK);
            dav_lock_info_t zr;
            memset(&zr, 0, sizeof(zr));
            CHECK(dav_lock_by_token(tz, zi.token, &zr) == DAV_ERR_NOTFOUND);
            CHECK(dav_lock_unlock(tz, zi.token, NULL) == DAV_ERR_NOTFOUND);
            dav_lock_info_clear(&zi);
            dav_lock_info_clear(&zr);
            dav_lock_info_t zi2;
            memset(&zi2, 0, sizeof(zi2));
            CHECK(dav_lock_acquire(tz, "/zero2.txt", false, false, NULL, 600, false, &zi2) ==
                  DAV_OK);
            CHECK(dav_lock_refresh(tz, zi2.token, 0, NULL) == DAV_OK);
            memset(&zr, 0, sizeof(zr));
            CHECK(dav_lock_by_token(tz, zi2.token, &zr) == DAV_ERR_NOTFOUND);
            dav_lock_info_clear(&zi2);
            dav_lock_info_clear(&zr);
            dav_lock_table_close(tz);
        }
        /* owner NULL vs empty-string round-trip */
        {
            dav_lock_table_t *to = dav_lock_table_open(g_dir);
            dav_lock_info_t oi;
            memset(&oi, 0, sizeof(oi));
            CHECK(dav_lock_acquire(to, "/own1.txt", false, false, NULL, 600, false, &oi) == DAV_OK);
            dav_lock_info_t *dl = NULL;
            CHECK(dav_lock_discover(to, "/own1.txt", &dl) == 1);
            CHECK(dl && dl[0].owner == NULL);
            dav_lock_info_list_free(dl, 1);
            dav_lock_info_clear(&oi);
            memset(&oi, 0, sizeof(oi));
            CHECK(dav_lock_acquire(to, "/own2.txt", false, false, "", 600, false, &oi) == DAV_OK);
            CHECK(oi.owner != NULL && oi.owner[0] == '\0');
            dl = NULL;
            CHECK(dav_lock_discover(to, "/own2.txt", &dl) == 1);
            CHECK(dl && dl[0].owner != NULL && dl[0].owner[0] == '\0');
            dav_lock_info_list_free(dl, 1);
            dav_lock_info_clear(&oi);
            dav_lock_table_close(to);
        }
        /* depth-0 root lock covers only "/" itself */
        {
            dav_lock_table_t *tr = dav_lock_table_open(g_dir);
            dav_lock_info_t ri;
            memset(&ri, 0, sizeof(ri));
            CHECK(dav_lock_acquire(tr, "/", false, false, NULL, 600, false, &ri) == DAV_OK);
            CHECK(dav_lock_token_covers(tr, "/", ri.token));
            CHECK(!dav_lock_token_covers(tr, "/anything", ri.token));
            CHECK(dav_lock_unlock(tr, ri.token, NULL) == DAV_OK);
            dav_lock_info_clear(&ri);
            dav_lock_table_close(tr);
        }
        /* hand-written journal edge lines replay tolerantly */
        {
            char dird[256];
            snprintf(dird, sizeof(dird), "/tmp/alldav-lock-testd-%ld", (long)getpid());
            rm_rf(dird);
            dav_lock_table_t *td = dav_lock_table_open(dird);
            CHECK(td != NULL);
            dav_lock_info_t base;
            memset(&base, 0, sizeof(base));
            CHECK(dav_lock_acquire(td, "/base.txt", false, false, "b", 600, false, &base) ==
                  DAV_OK);
            dav_lock_table_close(td);
            char dbp[512];
            snprintf(dbp, sizeof(dbp), "%s/locks.db", dird);
            FILE *jf = fopen(dbp, "a");
            CHECK(jf != NULL);
            /* lowercase pct hex decodes (%2f = '/') */
            fputs("A\ttoklow\t%2fdeep%2fpath.txt\tE\t0\t9999999999\t0\t\n", jf);
            /* expired at replay time */
            fputs("A\ttokdead\t/dead.txt\tE\t0\t1\t0\t\n", jf);
            /* empty expires field */
            fputs("A\ttokx\t/px.txt\tE\t0\t\t0\t\n", jf);
            /* truncated pct escapes */
            fputs("U\tabc%\n", jf);
            fputs("U\tabc%2\n", jf);
            /* R with unparseable expiry */
            fputs("R\ttoklow\tnotanumber\n", jf);
            /* duplicate token: second A replaces the first */
            fputs("A\tduptk\t/first.txt\tE\t0\t9999999999\t0\tfirst\n", jf);
            fputs("A\tduptk\t/second.txt\tE\t0\t9999999999\t0\tsecond\n", jf);
            fclose(jf);
            td = dav_lock_table_open(dird);
            CHECK(td != NULL);
            dav_lock_info_t *dl = NULL;
            CHECK(dav_lock_discover(td, "/deep/path.txt", &dl) == 1);
            dav_lock_info_list_free(dl, 1);
            dl = NULL;
            CHECK(dav_lock_discover(td, "/dead.txt", &dl) == 0 && dl == NULL);
            CHECK(dav_lock_discover(td, "/px.txt", &dl) == 0);
            dav_lock_info_t dr;
            memset(&dr, 0, sizeof(dr));
            CHECK(dav_lock_by_token(td, "duptk", &dr) == DAV_OK);
            CHECK(strcmp(dr.root_path, "/second.txt") == 0);
            dav_lock_info_clear(&dr);
            CHECK(dav_lock_token_covers(td, "/base.txt", base.token));
            /* U replay removes a lock written by hand */
            dav_lock_table_close(td);
            jf = fopen(dbp, "a");
            CHECK(jf != NULL);
            fputs("U\ttoklow\n", jf);
            fclose(jf);
            td = dav_lock_table_open(dird);
            CHECK(td != NULL);
            dl = NULL;
            CHECK(dav_lock_discover(td, "/deep/path.txt", &dl) == 0);
            dav_lock_info_clear(&base);
            dav_lock_table_close(td);
            rm_rf(dird);
        }
        /* journal unlinked under a live handle: load_fresh resets,
           appends recreate the journal */
        {
            char diru[256];
            snprintf(diru, sizeof(diru), "/tmp/alldav-lock-testu-%ld", (long)getpid());
            rm_rf(diru);
            dav_lock_table_t *tu = dav_lock_table_open(diru);
            CHECK(tu != NULL);
            dav_lock_info_t u1, u2;
            memset(&u1, 0, sizeof(u1));
            memset(&u2, 0, sizeof(u2));
            CHECK(dav_lock_acquire(tu, "/gone.txt", false, false, NULL, 600, false, &u1) == DAV_OK);
            char dbp[512];
            snprintf(dbp, sizeof(dbp), "%s/locks.db", diru);
            CHECK(unlink(dbp) == 0);
            dav_lock_info_t *dl = NULL;
            CHECK(dav_lock_discover(tu, "/gone.txt", &dl) == 0);
            CHECK(dav_lock_acquire(tu, "/fresh.txt", false, false, NULL, 600, false, &u2) ==
                  DAV_OK);
            CHECK(dav_lock_token_covers(tu, "/fresh.txt", u2.token));
            dav_lock_info_t ur;
            memset(&ur, 0, sizeof(ur));
            CHECK(dav_lock_by_token(tu, u1.token, &ur) == DAV_ERR_NOTFOUND);
            dav_lock_info_clear(&u1);
            dav_lock_info_clear(&u2);
            dav_lock_info_clear(&ur);
            dav_lock_table_close(tu);
            rm_rf(diru);
        }
        /* cross-instance compaction: the stale handle reopens the
           renamed journal on its next operation */
        {
            char dirx[256];
            snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx-%ld", (long)getpid());
            rm_rf(dirx);
            dav_lock_table_t *ta = dav_lock_table_open(dirx);
            dav_lock_table_t *tb2 = dav_lock_table_open(dirx);
            CHECK(ta != NULL && tb2 != NULL);
            dav_lock_info_t anchor;
            memset(&anchor, 0, sizeof(anchor));
            CHECK(dav_lock_acquire(tb2, "/anchor.txt", false, false, NULL, 600, false, &anchor) ==
                  DAV_OK);
            char *bigowner = malloc(400);
            CHECK(bigowner != NULL);
            memset(bigowner, 'o', 399);
            bigowner[399] = '\0';
            for (int i = 0; i < 1600; i++) {
                dav_lock_info_t ci;
                memset(&ci, 0, sizeof(ci));
                CHECK(dav_lock_acquire(tb2, "/churn.txt", false, false, bigowner, 600, false,
                                       &ci) == DAV_OK);
                CHECK(dav_lock_unlock(tb2, ci.token, NULL) == DAV_OK);
                dav_lock_info_clear(&ci);
            }
            free(bigowner);
            /* ta's db_fd names the pre-rename inode (compaction ran
               under tb2, or runs on ta's next append) */
            CHECK(dav_lock_token_covers(ta, "/anchor.txt", anchor.token));
            dav_lock_info_t ax;
            memset(&ax, 0, sizeof(ax));
            CHECK(dav_lock_acquire(ta, "/via-a.txt", false, false, NULL, 600, false, &ax) ==
                  DAV_OK);
            CHECK(dav_lock_token_covers(tb2, "/via-a.txt", ax.token));
            dav_lock_info_clear(&anchor);
            dav_lock_info_clear(&ax);
            dav_lock_table_close(ta);
            dav_lock_table_close(tb2);
            rm_rf(dirx);
        }
        /* compaction failure is tolerated: read-only table dir makes
           the tmp snapshot creation fail, acquires still succeed;
           with write access back the next operations compact */
        {
            char dirr[256];
            snprintf(dirr, sizeof(dirr), "/tmp/alldav-lock-testr-%ld", (long)getpid());
            rm_rf(dirr);
            dav_lock_table_t *tr2 = dav_lock_table_open(dirr);
            CHECK(tr2 != NULL);
            char dbp[512];
            snprintf(dbp, sizeof(dbp), "%s/locks.db", dirr);
            char *bigowner = malloc(400);
            CHECK(bigowner != NULL);
            memset(bigowner, 'o', 399);
            bigowner[399] = '\0';
            /* grow the journal past the compaction threshold with
               live locks (snapshots stay large, so the size holds) */
            dav_lock_info_t *kept = NULL;
            size_t nkept = 0, keptcap = 0;
            struct stat stb;
            memset(&stb, 0, sizeof(stb));
            while (1) {
                dav_lock_info_t ci;
                memset(&ci, 0, sizeof(ci));
                CHECK(dav_lock_acquire(tr2, "/bulk.txt", true, false, bigowner, 600, false, &ci) ==
                      DAV_OK);
                if (nkept == keptcap) {
                    keptcap = keptcap ? keptcap * 2 : 64;
                    kept = realloc(kept, keptcap * sizeof(*kept));
                    CHECK(kept != NULL);
                }
                kept[nkept++] = ci;
                if (nkept % 100 == 0 && stat(dbp, &stb) == 0 && stb.st_size >= 512 * 1024)
                    break;
                CHECK(nkept < 4000);
            }
            CHECK(stat(dbp, &stb) == 0 && stb.st_size >= 512 * 1024);
            CHECK(chmod(dirr, 0555) == 0);
            dav_lock_info_t trig;
            memset(&trig, 0, sizeof(trig));
            CHECK(dav_lock_acquire(tr2, "/trig.txt", false, false, NULL, 600, false, &trig) ==
                  DAV_OK);
            CHECK(dav_lock_token_covers(tr2, "/trig.txt", trig.token));
            CHECK(chmod(dirr, 0700) == 0);
            /* unlocking the bulk lets the next compaction shrink it */
            for (size_t i = 0; i < nkept; i++) {
                CHECK(dav_lock_unlock(tr2, kept[i].token, NULL) == DAV_OK);
                dav_lock_info_clear(&kept[i]);
            }
            free(kept);
            free(bigowner);
            dav_lock_info_t trig2;
            memset(&trig2, 0, sizeof(trig2));
            CHECK(dav_lock_acquire(tr2, "/trig2.txt", false, false, NULL, 600, false, &trig2) ==
                  DAV_OK);
            struct stat sta;
            CHECK(stat(dbp, &sta) == 0);
            CHECK(sta.st_size < stb.st_size);
            dav_lock_info_clear(&trig);
            dav_lock_info_clear(&trig2);
            dav_lock_table_close(tr2);
            rm_rf(dirr);
        }
        /* over-long journal tmp path: compaction reports IO and is
           skipped, locks keep working */
        {
            static char longdir[4200];
            snprintf(longdir, sizeof(longdir), "%s", g_dir);
            /* append /aa.../aa until the dir path is ~4073 chars */
            while (strlen(longdir) < 4070)
                strncat(longdir, "/aa", sizeof(longdir) - strlen(longdir) - 1);
            rm_rf(longdir);
            dav_lock_table_t *tl2 = dav_lock_table_open(longdir);
            CHECK(tl2 != NULL);
            char *bigowner = malloc(400);
            CHECK(bigowner != NULL);
            memset(bigowner, 'o', 399);
            bigowner[399] = '\0';
            dav_lock_info_t keep2;
            memset(&keep2, 0, sizeof(keep2));
            for (int i = 0; i < 1600; i++) {
                dav_lock_info_t ci;
                memset(&ci, 0, sizeof(ci));
                /* the very first acquire is kept live across churn */
                if (i == 0) {
                    CHECK(dav_lock_acquire(tl2, "/keep.txt", false, false, bigowner, 600, false,
                                           &keep2) == DAV_OK);
                    continue;
                }
                CHECK(dav_lock_acquire(tl2, "/churn.txt", false, false, bigowner, 600, false,
                                       &ci) == DAV_OK);
                CHECK(dav_lock_unlock(tl2, ci.token, NULL) == DAV_OK);
                dav_lock_info_clear(&ci);
            }
            free(bigowner);
            dav_lock_info_t trig;
            memset(&trig, 0, sizeof(trig));
            CHECK(dav_lock_acquire(tl2, "/trig.txt", false, false, NULL, 600, false, &trig) ==
                  DAV_OK);
            CHECK(dav_lock_token_covers(tl2, "/keep.txt", keep2.token));
            CHECK(dav_lock_token_covers(tl2, "/trig.txt", trig.token));
            dav_lock_info_clear(&keep2);
            dav_lock_info_clear(&trig);
            dav_lock_table_close(tl2);
            rm_rf(longdir);
        }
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
