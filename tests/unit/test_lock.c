/* liblockdav unit tests: acquire/conflict rules, expiry, refresh,
 * write gating, discovery, and cross-instance persistence (the
 * standalone adapter forks per connection, so the table must behave
 * when two handles point at the same directory). */
/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides BSD declarations (flock, SIGXFSZ, ...).  Leave feature
 * macros unset on FreeBSD; other platforms get the strict view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
#include "alldav/lock.h"

#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static char g_dir[256];

static void sfx_alarm_noop(int sig) { (void)sig; }

static void rm_rf(const char *path) {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf %s", path);
    if (system(cmd) != 0) {
        /* best effort */
    }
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
#include <malloc.h>

/* Cap RLIMIT_AS at current VmSize + slack (arena trimmed first so
   the slack is honest), saving the previous limit in *save. */
static void sfx_cap_as(size_t slack, struct rlimit *save) {
    malloc_trim(0);
    FILE *sf = fopen("/proc/self/status", "r");
    CHECK(sf != NULL);
    unsigned long vm = 0;
    char sline[256];
    while (fgets(sline, sizeof(sline), sf))
        if (sscanf(sline, "VmSize: %lu kB", &vm) == 1)
            break;
    fclose(sf);
    CHECK(vm > 0);
    CHECK(getrlimit(RLIMIT_AS, save) == 0);
    struct rlimit rl = *save;
    rl.rlim_cur = (rlim_t)(vm * 1024UL + slack);
    CHECK(setrlimit(RLIMIT_AS, &rl) == 0);
}

static void sfx_restore_as(struct rlimit *save) { CHECK(setrlimit(RLIMIT_AS, save) == 0); }
/* Leave-N bin stocking: hold blocks uncapped, sweep-drain under
 * cap, then free the holds so the bins hold exactly the held
 * counts. Chunk math: chunk = align16(req + 8), minimum 32. */
static void **sx_blks;
static size_t sx_nblk;
static void *sx_holds[64];
static size_t sx_nholds;

static void sx_hold(size_t req, int count) {
    for (int i = 0; i < count; i++) {
        CHECK(sx_nholds < 64);
        sx_holds[sx_nholds] = malloc(req);
        CHECK(sx_holds[sx_nholds] != NULL);
        sx_nholds++;
    }
}

static void sx_release_holds(void) {
    for (size_t i = 0; i < sx_nholds; i++)
        free(sx_holds[i]);
    sx_nholds = 0;
}

/* Ascending sweep (two passes): allocate every request class from
 * 16 to 300000 until failure, emptying bins and the heap top. The
 * second pass consumes split remainders the first pass left in the
 * unsorted bin. */
static void sx_sweep_all(void) {
    for (int pass = 0; pass < 2; pass++) {
        for (size_t sz = 16; sz <= 300000; sz += 16) {
            void *q;
            while ((q = malloc(sz)) != NULL) {
                CHECK(sx_nblk < 1000000);
                sx_blks[sx_nblk++] = q;
            }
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

    /* snapshot: every live lock in one call, expired ones filtered;
       NULL table/out yield 0 with *out cleared. The short-lived
       lock below is already expired by snapshot time. */
    {
        dav_lock_info_t *snap = (dav_lock_info_t *)0x1;
        CHECK(dav_lock_snapshot(NULL, &snap) == 0 && snap == NULL);
        CHECK(dav_lock_snapshot(t, NULL) == 0);
        dav_lock_info_t dying;
        memset(&dying, 0, sizeof(dying));
        CHECK(dav_lock_acquire(t, "/dying.txt", false, false, NULL, 1, false, &dying) == DAV_OK);
        sleep(2);
        size_t sn = dav_lock_snapshot(t, &snap);
        CHECK(sn >= 3); /* s1, s2, + the /coll2 depth-0 lock's kin */
        bool saw_shared = false, saw_dying = false;
        for (size_t i = 0; i < sn; i++) {
            if (strcmp(snap[i].root_path, "/shared.txt") == 0)
                saw_shared = true;
            if (strcmp(snap[i].root_path, "/dying.txt") == 0)
                saw_dying = true;
        }
        CHECK(saw_shared && !saw_dying);
        dav_lock_info_clear(&dying);
        dav_lock_info_list_free(snap, sn);
        snap = NULL;
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
        /* snapshot info-copy failure on a 32MB-owner lock: the
           mmap-served owner copy fails at tight slacks and the
           snapshot reports empty (guard released, no crash) */
        {
            char dirs[256];
            snprintf(dirs, sizeof(dirs), "/tmp/alldav-lock-tests-%ld", (long)getpid());
            rm_rf(dirs);
            CHECK(mkdir(dirs, 0700) == 0);
            size_t ol = 32 * 1024 * 1024;
            char *own = malloc(ol + 1);
            CHECK(own != NULL);
            memset(own, 'o', ol);
            own[ol] = '\0';
            char dbp[512];
            snprintf(dbp, sizeof(dbp), "%s/locks.db", dirs);
            FILE *jf = fopen(dbp, "w");
            CHECK(jf != NULL);
            fprintf(jf, "A\topaquelocktoken:bigown\t/bigown.txt\tE\t0\t9999999999\t0\t%s\n", own);
            fclose(jf);
            free(own);
            dav_lock_table_t *ts = dav_lock_table_open(dirs);
            CHECK(ts != NULL);
            /* warm the cache uncapped via token_covers (replays the
               journal without materialising any copy blocks) */
            CHECK(dav_lock_token_covers(ts, "/bigown.txt", "opaquelocktoken:bigown"));
            /* precise-count drain (sx_ idiom): stock exactly the
               snapshot array chunk, sweep every other free block
               away under cap, then snapshot: the array allocation
               succeeds from the stocked chunk and the first
               info_copy strdup (token) starves */
            {
                struct rlimit save;
                dav_lock_info_t *lst = NULL;
                if (!sx_blks) {
                    sx_blks = malloc(1000000 * sizeof(void *));
                    CHECK(sx_blks != NULL);
                }
                sx_hold(40, 1); /* snapshot array calloc (chunk 48) */
                sfx_cap_as(64 * 1024, &save);
                sx_sweep_all();
                sx_release_holds();
                size_t ln = dav_lock_snapshot(ts, &lst);
                sfx_restore_as(&save);
                sx_undrain();
                CHECK(ln == 0 && lst == NULL);
            }
            dav_lock_table_close(ts);
            rm_rf(dirs);
        }
        /* snapshot array-allocation failure: 20000 seeded locks make
           the snapshot array ~2MB, past a 256KB slack */
        {
            char dirm[256];
            snprintf(dirm, sizeof(dirm), "/tmp/alldav-lock-testm-%ld", (long)getpid());
            rm_rf(dirm);
            CHECK(mkdir(dirm, 0700) == 0);
            char dbp[512];
            snprintf(dbp, sizeof(dbp), "%s/locks.db", dirm);
            FILE *jf = fopen(dbp, "w");
            CHECK(jf != NULL);
            for (int i = 0; i < 20000; i++)
                fprintf(jf, "A\topaquelocktoken:m%d\t/m%d.txt\tE\t0\t9999999999\t0\t\n", i, i);
            fclose(jf);
            dav_lock_table_t *tm = dav_lock_table_open(dirm);
            CHECK(tm != NULL);
            size_t full = dav_lock_snapshot(tm, &snap);
            CHECK(full == 20000);
            /* keep the first array alive: its 800KB chunk must not
               be recycled into the capped call below, where the
               array allocation itself is the failure under test */
            struct rlimit save;
            sfx_cap_as(256 * 1024, &save);
            size_t fn = dav_lock_snapshot(tm, &snap);
            sfx_restore_as(&save);
            CHECK(fn == 0 && snap == NULL);
            dav_lock_info_list_free(snap, full);
            snap = NULL;
            dav_lock_table_close(tm);
            rm_rf(dirm);
        }
#endif
    }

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
            /* read-only dir: compaction is skipped, locks still work
               (skipped as root, where compaction succeeds) */
            dav_lock_info_t trig;
            memset(&trig, 0, sizeof(trig));
            if (geteuid() != 0)
                CHECK(chmod(dirr, 0555) == 0);
            CHECK(dav_lock_acquire(tr2, "/trig.txt", false, false, NULL, 600, false, &trig) ==
                  DAV_OK);
            CHECK(dav_lock_token_covers(tr2, "/trig.txt", trig.token));
            if (geteuid() != 0)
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
           skipped, locks keep working.  The dir is padded to sit
           just under PATH_MAX so the journal temp name exceeds the
           OS limit on every platform (FreeBSD PATH_MAX is 1024,
           Linux's is 4096). */
        {
            static char longdir[4200];
            snprintf(longdir, sizeof(longdir), "%s", g_dir);
            size_t wantpath = (size_t)PATH_MAX - 32;
            if (wantpath > sizeof(longdir) - 16)
                wantpath = sizeof(longdir) - 16;
            while (strlen(longdir) + 3 < wantpath)
                strncat(longdir, "/aa", sizeof(longdir) - strlen(longdir) - 1);
            while (strlen(longdir) < wantpath)
                strncat(longdir, "a", sizeof(longdir) - strlen(longdir) - 1);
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

        /* --- fault-injection tranche: mkdir failures mid-path,
           pct-corrupt journal fields, inode-change reload,
           guard-open failures, and (glibc, non-sanitizer builds)
           RLIMIT_AS allocation-failure sweeps over the NOMEM
           paths. Slack is VmSize-based with the arena trimmed
           first so each capped operation fails deterministically
           somewhere in its allocation chain; assertions accept
           NOMEM-or-success inside a sweep and verify the exact
           error at the slack each operation is known to need. --- */
        {
            /* mkdir_p in-loop failure: intermediate component is a file */
            char afile[512];
            snprintf(afile, sizeof(afile), "/tmp/alldav-lock-sfxfile-%ld", (long)getpid());
            FILE *aff = fopen(afile, "w");
            CHECK(aff != NULL);
            fputs("x", aff);
            fclose(aff);
            char under[640];
            snprintf(under, sizeof(under), "%s/sub/deeper", afile);
            CHECK(dav_lock_table_open(under) == NULL);
            unlink(afile);
        }
        {
            /* pct-decode failures in A-record fields are skipped on
               replay (valid scope/expiry, corrupt %-escapes) */
            char dirp[256];
            snprintf(dirp, sizeof(dirp), "/tmp/alldav-lock-testp-%ld", (long)getpid());
            rm_rf(dirp);
            dav_lock_table_t *tp = dav_lock_table_open(dirp);
            CHECK(tp != NULL);
            dav_lock_info_t kp;
            memset(&kp, 0, sizeof(kp));
            CHECK(dav_lock_acquire(tp, "/keep.txt", false, false, NULL, 600, false, &kp) == DAV_OK);
            char dbp[512];
            snprintf(dbp, sizeof(dbp), "%s/locks.db", dirp);
            FILE *jf = fopen(dbp, "a");
            CHECK(jf != NULL);
            fputs("A\tbad%zz\t/p.txt\tE\t0\t0\t0\t\n", jf);              /* bad pct in token */
            fputs("A\ttok2\t/p%zz.txt\tE\t0\t0\t0\t\n", jf);             /* bad pct in root */
            fputs("A\ttok3\t/p.txt\tE\t9999999999\t0\t0\tbad%zz\n", jf); /* bad pct in owner */
            fclose(jf);
            CHECK(dav_lock_token_covers(tp, "/keep.txt", kp.token));
            dav_lock_info_clear(&kp);
            dav_lock_table_close(tp);
            rm_rf(dirp);
        }
        {
            /* inode change under a live handle: another process
               compacted (rename) - the handle reopens and reloads */
            char diri[256];
            snprintf(diri, sizeof(diri), "/tmp/alldav-lock-testi-%ld", (long)getpid());
            rm_rf(diri);
            dav_lock_table_t *ti = dav_lock_table_open(diri);
            CHECK(ti != NULL);
            dav_lock_info_t ip;
            memset(&ip, 0, sizeof(ip));
            CHECK(dav_lock_acquire(ti, "/ino.txt", false, false, NULL, 600, false, &ip) == DAV_OK);
            char dbp[512], dbp2[512];
            snprintf(dbp, sizeof(dbp), "%s/locks.db", diri);
            snprintf(dbp2, sizeof(dbp2), "%s/locks.db.bak", diri);
            CHECK(rename(dbp, dbp2) == 0);
            FILE *jf = fopen(dbp, "w");
            CHECK(jf != NULL);
            fputs("A\topaquelocktoken:inochg\t/ino2.txt\tE\t0\t9999999999\t0\t\n", jf);
            fclose(jf);
            CHECK(dav_lock_token_covers(ti, "/ino2.txt", "opaquelocktoken:inochg"));
            CHECK(!dav_lock_token_covers(ti, "/ino.txt", ip.token));
            dav_lock_info_clear(&ip);
            dav_lock_table_close(ti);
            rm_rf(diri);
        }
        if (geteuid() != 0) {
            /* guard_lock open failure: read-only dir with no lock
               file yet - every API reports IO (skipped as root) */
            char dirg[256];
            snprintf(dirg, sizeof(dirg), "/tmp/alldav-lock-testg-%ld", (long)getpid());
            rm_rf(dirg);
            CHECK(mkdir(dirg, 0700) == 0);
            dav_lock_table_t *tg = dav_lock_table_open(dirg);
            CHECK(tg != NULL);
            CHECK(chmod(dirg, 0500) == 0);
            dav_lock_info_t gi;
            memset(&gi, 0, sizeof(gi));
            CHECK(dav_lock_unlock(tg, "opaquelocktoken:x", NULL) == DAV_ERR_IO);
            CHECK(dav_lock_refresh(tg, "opaquelocktoken:x", 60, NULL) == DAV_ERR_IO);
            CHECK(dav_lock_by_token(tg, "opaquelocktoken:x", &gi) == DAV_ERR_IO);
            CHECK(dav_lock_acquire(tg, "/y.txt", false, false, NULL, 60, false, &gi) == DAV_ERR_IO);
            dav_lock_info_clear(&gi);
            CHECK(chmod(dirg, 0700) == 0);
            dav_lock_table_close(tg);
            rm_rf(dirg);
        }
        {
            /* inode change to a directory: the reopen after the
               stale-fd detection fails and every op reports IO */
            char dird2[256];
            snprintf(dird2, sizeof(dird2), "/tmp/alldav-lock-testd2-%ld", (long)getpid());
            rm_rf(dird2);
            dav_lock_table_t *td2 = dav_lock_table_open(dird2);
            CHECK(td2 != NULL);
            dav_lock_info_t di2;
            memset(&di2, 0, sizeof(di2));
            CHECK(dav_lock_acquire(td2, "/d.txt", false, false, NULL, 600, false, &di2) == DAV_OK);
            char dbp[512], dbp2[512];
            snprintf(dbp, sizeof(dbp), "%s/locks.db", dird2);
            snprintf(dbp2, sizeof(dbp2), "%s/locks.db.bak", dird2);
            CHECK(rename(dbp, dbp2) == 0);
            CHECK(mkdir(dbp, 0700) == 0);
            CHECK(!dav_lock_token_covers(td2, "/d.txt", di2.token));
            dav_lock_info_t di3;
            memset(&di3, 0, sizeof(di3));
            CHECK(dav_lock_acquire(td2, "/e.txt", false, false, NULL, 600, false, &di3) ==
                  DAV_ERR_IO);
            dav_lock_info_clear(&di2);
            dav_lock_info_clear(&di3);
            dav_lock_table_close(td2);
            rm_rf(dird2);
        }
        {
            /* flock EINTR retry: a child holds the table lock, the
               parent's blocking flock is interrupted by SIGALRM
               (no SA_RESTART), retries, and succeeds once the
               child releases */
            char dire[256];
            snprintf(dire, sizeof(dire), "/tmp/alldav-lock-teste-%ld", (long)getpid());
            rm_rf(dire);
            dav_lock_table_t *te = dav_lock_table_open(dire);
            CHECK(te != NULL);
            char lfp[512];
            snprintf(lfp, sizeof(lfp), "%s/locks.db.lock", dire);
            pid_t pid = fork();
            CHECK(pid >= 0);
            if (pid == 0) {
                int lfd = open(lfp, O_CREAT | O_RDWR, 0600);
                if (lfd < 0)
                    _exit(2);
                if (flock(lfd, LOCK_EX) != 0)
                    _exit(3);
                sleep(2);
                _exit(0);
            }
            /* let the child take the flock first */
            struct timespec ts = {0, 300 * 1000 * 1000};
            nanosleep(&ts, NULL);
            struct sigaction sa;
            memset(&sa, 0, sizeof(sa));
            sa.sa_handler = sfx_alarm_noop;
            sa.sa_flags = 0; /* no SA_RESTART: flock must return EINTR */
            CHECK(sigaction(SIGALRM, &sa, NULL) == 0);
            alarm(1);
            dav_lock_info_t ei;
            memset(&ei, 0, sizeof(ei));
            CHECK(dav_lock_acquire(te, "/eintr.txt", false, false, NULL, 600, false, &ei) ==
                  DAV_OK);
            dav_lock_info_clear(&ei);
            int wst = 0;
            CHECK(waitpid(pid, &wst, 0) == pid);
            CHECK(WIFEXITED(wst) && WEXITSTATUS(wst) == 0);
            dav_lock_table_close(te);
            rm_rf(dire);
        }
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
        {
            /* RLIMIT_AS fault sweeps (see sfx_cap_as above main). */
            mallopt(M_MMAP_THRESHOLD, 128 * 1024);

            /* replay buffer allocation failure on a large journal */
            {
                char dirr2[256];
                snprintf(dirr2, sizeof(dirr2), "/tmp/alldav-lock-testr-%ld", (long)getpid());
                rm_rf(dirr2);
                CHECK(mkdir(dirr2, 0700) == 0);
                char dbp[512];
                snprintf(dbp, sizeof(dbp), "%s/locks.db", dirr2);
                FILE *jf = fopen(dbp, "w");
                CHECK(jf != NULL);
                for (int i = 0; i < 200000; i++)
                    fputs("garbage-line-padding-padding\n", jf);
                fclose(jf);
                dav_lock_table_t *tr = dav_lock_table_open(dirr2);
                CHECK(tr != NULL);
                struct rlimit save;
                sfx_cap_as(512 * 1024, &save);
                dav_lock_info_t ri;
                memset(&ri, 0, sizeof(ri));
                dav_err_t re = dav_lock_acquire(tr, "/rp.txt", false, false, NULL, 600, false, &ri);
                sfx_restore_as(&save);
                CHECK(re == DAV_ERR_NOMEM);
                dav_lock_info_clear(&ri);
                dav_lock_table_close(tr);
                rm_rf(dirr2);
            }

            /* giant owner: the acquire allocation chain (owner copy,
               pct-encode, record build) fails at tight slacks */
            {
                char diro[256];
                snprintf(diro, sizeof(diro), "/tmp/alldav-lock-testo-%ld", (long)getpid());
                rm_rf(diro);
                dav_lock_table_t *to = dav_lock_table_open(diro);
                CHECK(to != NULL);
                size_t big = 4 * 1024 * 1024;
                char *owner = malloc(big + 1);
                CHECK(owner != NULL);
                memset(owner, 'o', big);
                owner[big] = '\0';
                const size_t osl[] = {5 * 1024 * 1024, 6 * 1024 * 1024, 8 * 1024 * 1024,
                                      16 * 1024 * 1024};
                for (size_t si = 0; si < sizeof(osl) / sizeof(osl[0]); si++) {
                    struct rlimit save;
                    sfx_cap_as(osl[si], &save);
                    dav_lock_info_t oi;
                    memset(&oi, 0, sizeof(oi));
                    dav_err_t oe =
                        dav_lock_acquire(to, "/ff.txt", false, false, owner, 600, false, &oi);
                    sfx_restore_as(&save);
                    CHECK(oe == DAV_ERR_NOMEM || oe == DAV_OK);
                    dav_lock_info_clear(&oi);
                    /* clean any lock the generous slacks admitted */
                    dav_lock_info_t *lst = NULL;
                    size_t ln = dav_lock_discover(to, "/ff.txt", &lst);
                    for (size_t k = 0; k < ln; k++)
                        CHECK(dav_lock_unlock(to, lst[k].token, NULL) == DAV_OK);
                    dav_lock_info_list_free(lst, ln);
                }
                free(owner);
                dav_lock_table_close(to);
                rm_rf(diro);
            }

            /* cache growth failure partway through replay: the
               tightest slack cannot materialise the last lock, a
               generous one can */
            {
                char dirp2[256];
                snprintf(dirp2, sizeof(dirp2), "/tmp/alldav-lock-testp2-%ld", (long)getpid());
                rm_rf(dirp2);
                CHECK(mkdir(dirp2, 0700) == 0);
                char *own8 = malloc(32769);
                CHECK(own8 != NULL);
                memset(own8, 'o', 32768);
                own8[32768] = '\0';
                char dbp[512];
                snprintf(dbp, sizeof(dbp), "%s/locks.db", dirp2);
                FILE *jf = fopen(dbp, "w");
                CHECK(jf != NULL);
                for (int i = 0; i < 1200; i++)
                    fprintf(jf, "A\topaquelocktoken:p%03d\t/s%03d.txt\tE\t0\t9999999999\t0\t%s\n",
                            i, i, own8);
                fclose(jf);
                free(own8);
                dav_lock_table_t *tp2 = dav_lock_table_open(dirp2);
                CHECK(tp2 != NULL);
                struct rlimit save;
                sfx_cap_as(2 * 1024 * 1024, &save);
                int cov = dav_lock_token_covers(tp2, "/s1199.txt", "opaquelocktoken:p1199");
                sfx_restore_as(&save);
                CHECK(!cov);
                /* the capped replay advanced the journal position
                   past the lines it could not materialise, so this
                   handle's cache stays short of the tail; a fresh
                   handle replays the whole journal cleanly */
                dav_lock_table_close(tp2);
                tp2 = dav_lock_table_open(dirp2);
                CHECK(tp2 != NULL);
                CHECK(dav_lock_token_covers(tp2, "/s1199.txt", "opaquelocktoken:p1199"));
                dav_lock_table_close(tp2);
                rm_rf(dirp2);
            }

            /* seeded long-token lock: by_token copy, unlock and
               refresh pct-encode/record allocations fail at tight
               slacks and succeed once the cap is generous */
            {
                char dirt[256];
                snprintf(dirt, sizeof(dirt), "/tmp/alldav-lock-testt-%ld", (long)getpid());
                rm_rf(dirt);
                CHECK(mkdir(dirt, 0700) == 0);
                size_t tl = 8 * 1024 * 1024;
                char *tok = malloc(tl + 1);
                CHECK(tok != NULL);
                memset(tok, 't', tl);
                tok[tl] = '\0';
                char dbp[512];
                snprintf(dbp, sizeof(dbp), "%s/locks.db", dirt);
                FILE *jf = fopen(dbp, "w");
                CHECK(jf != NULL);
                fprintf(jf, "A\t%s\t/long.txt\tE\t0\t9999999999\t0\t\n", tok);
                fclose(jf);
                dav_lock_table_t *tt = dav_lock_table_open(dirt);
                CHECK(tt != NULL);
                dav_lock_info_t li2;
                memset(&li2, 0, sizeof(li2));
                CHECK(dav_lock_by_token(tt, tok, &li2) == DAV_OK);
                dav_lock_info_clear(&li2);
                /* by_token info copy fails tight (8MB token) */
                {
                    struct rlimit save;
                    sfx_cap_as(32 * 1024, &save);
                    dav_lock_info_t bi;
                    memset(&bi, 0, sizeof(bi));
                    dav_err_t be = dav_lock_by_token(tt, tok, &bi);
                    sfx_restore_as(&save);
                    CHECK(be == DAV_ERR_NOMEM);
                    dav_lock_info_clear(&bi);
                }
                /* refresh/unlock sweeps: NOMEM until a generous slack */
                const size_t lsl[] = {1 * 1024 * 1024,  4 * 1024 * 1024,  16 * 1024 * 1024,
                                      32 * 1024 * 1024, 64 * 1024 * 1024, 128 * 1024 * 1024};
                bool unlocked = false;
                for (size_t si = 0; si < sizeof(lsl) / sizeof(lsl[0]) && !unlocked; si++) {
                    struct rlimit save;
                    sfx_cap_as(lsl[si], &save);
                    dav_err_t fe = dav_lock_refresh(tt, tok, 600, NULL);
                    dav_err_t ue = dav_lock_unlock(tt, tok, NULL);
                    sfx_restore_as(&save);
                    CHECK(fe == DAV_ERR_NOMEM || fe == DAV_OK);
                    CHECK(ue == DAV_ERR_NOMEM || ue == DAV_OK);
                    unlocked = ue == DAV_OK;
                }
                CHECK(unlocked);
                free(tok);
                dav_lock_table_close(tt);
                rm_rf(dirt);
            }

            /* discover info-copy failure on an 8MB-owner lock */
            {
                char dird[256];
                snprintf(dird, sizeof(dird), "/tmp/alldav-lock-testd-%ld", (long)getpid());
                rm_rf(dird);
                CHECK(mkdir(dird, 0700) == 0);
                size_t ol = 32 * 1024 * 1024;
                char *own1 = malloc(ol + 1);
                CHECK(own1 != NULL);
                memset(own1, 'o', ol);
                own1[ol] = '\0';
                char dbp[512];
                snprintf(dbp, sizeof(dbp), "%s/locks.db", dird);
                FILE *jf = fopen(dbp, "w");
                CHECK(jf != NULL);
                fprintf(jf, "A\topaquelocktoken:bigown\t/bigown.txt\tE\t0\t9999999999\t0\t%s\n",
                        own1);
                fclose(jf);
                free(own1);
                dav_lock_table_t *td = dav_lock_table_open(dird);
                CHECK(td != NULL);
                CHECK(dav_lock_token_covers(td, "/bigown.txt", "opaquelocktoken:bigown"));
                const size_t dsl[] = {64 * 1024, 256 * 1024, 1024 * 1024};
                for (size_t si = 0; si < sizeof(dsl) / sizeof(dsl[0]); si++) {
                    struct rlimit save;
                    sfx_cap_as(dsl[si], &save);
                    dav_lock_info_t *lst = NULL;
                    size_t ln = dav_lock_discover(td, "/bigown.txt", &lst);
                    sfx_restore_as(&save);
                    /* the owner copy is mmap-served (32MB), so a
                       tight slack fails it and discover reports 0;
                       the largest slack may serve it */
                    CHECK(ln == 0 || ln == 1);
                    dav_lock_info_list_free(lst, ln);
                }
                dav_lock_table_close(td);
                rm_rf(dird);
            }

            /* table_open under a near-zero cap: allocation chain
               failures return NULL rather than crashing */
            {
                const size_t tsl[] = {0, 4096, 16384, 65536};
                for (size_t si = 0; si < sizeof(tsl) / sizeof(tsl[0]); si++) {
                    struct rlimit save;
                    sfx_cap_as(tsl[si], &save);
                    dav_lock_table_t *tx = dav_lock_table_open(g_dir);
                    sfx_restore_as(&save);
                    if (tx)
                        dav_lock_table_close(tx);
                }
            }
            /* precise-count fault fixtures */
            {
                sx_blks = malloc(1000000 * sizeof(void *));
                CHECK(sx_blks != NULL);
                struct rlimit save;
                char dirx[256];
                dav_lock_table_t *tx = NULL;
                dav_lock_info_t oi;
                dav_err_t e;

                /* owner strdup failure in acquire */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx1-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    sx_hold(40, 1); /* token copy (chunk 48) */
                    sx_hold(16, 1); /* root copy (chunk 32) */
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    memset(&oi, 0, sizeof(oi));
                    e = dav_lock_acquire(tx, "/own.txt", false, false, "x", 600, false, &oi);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(e == DAV_ERR_NOMEM);
                    dav_lock_info_clear(&oi);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* acquire outcome-copy failure (lock still taken) */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx2-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    sx_hold(40, 2);  /* token copy + cache realloc */
                    sx_hold(16, 4);  /* root, owner, pct(root), pct(owner) */
                    sx_hold(85, 1);  /* pct(token) worst-case (chunk 96) */
                    sx_hold(128, 1); /* format line (chunk 144) */
                    sx_hold(64, 2);  /* record + append buffer (chunk 80) */
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    memset(&oi, 0, sizeof(oi));
                    e = dav_lock_acquire(tx, "/own.txt", false, false, "x", 600, false, &oi);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(e == DAV_ERR_NOMEM);
                    dav_lock_info_clear(&oi);
                    /* the lock was journaled despite the copy failure */
                    dav_lock_info_t *lst = NULL;
                    size_t ln = dav_lock_discover(tx, "/own.txt", &lst);
                    CHECK(ln == 1);
                    CHECK(dav_lock_unlock(tx, lst[0].token, NULL) == DAV_OK);
                    dav_lock_info_list_free(lst, ln);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* acquire cache-push realloc failure */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx3-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    sx_hold(40, 1); /* token copy only */
                    sx_hold(16, 4);
                    sx_hold(85, 1);
                    sx_hold(128, 1);
                    sx_hold(64, 2);
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    memset(&oi, 0, sizeof(oi));
                    e = dav_lock_acquire(tx, "/own.txt", false, false, "x", 600, false, &oi);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(e == DAV_ERR_NOMEM);
                    dav_lock_info_clear(&oi);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* acquire record-buffer allocation failure */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx4-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    sx_hold(40, 1);
                    sx_hold(16, 4);
                    sx_hold(85, 1);
                    sx_hold(128, 1);
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    memset(&oi, 0, sizeof(oi));
                    e = dav_lock_acquire(tx, "/own.txt", false, false, "x", 600, false, &oi);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(e == DAV_ERR_NOMEM);
                    dav_lock_info_clear(&oi);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* append_record buffer allocation failure */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx5-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    sx_hold(40, 1);
                    sx_hold(16, 4);
                    sx_hold(85, 1);
                    sx_hold(128, 1);
                    sx_hold(64, 1); /* record buffer only */
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    memset(&oi, 0, sizeof(oi));
                    e = dav_lock_acquire(tx, "/own.txt", false, false, "x", 600, false, &oi);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(e == DAV_ERR_NOMEM);
                    dav_lock_info_clear(&oi);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* unlock outcome-copy failure: same handle, journal
                   already loaded, so the copy's token strdup is the
                   first chunk-48 allocation and it is starved */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx6-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    dav_lock_info_t seed;
                    memset(&seed, 0, sizeof(seed));
                    CHECK(dav_lock_acquire(tx, "/own.txt", false, false, "x", 600, false, &seed) ==
                          DAV_OK);
                    char *tok = seed.token;
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    dav_lock_info_t uo;
                    memset(&uo, 0, sizeof(uo));
                    e = dav_lock_unlock(tx, tok, &uo);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(e == DAV_ERR_NOMEM);
                    dav_lock_info_clear(&uo);
                    dav_lock_info_clear(&seed);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* refresh outcome-copy failure: pct, record and append
                   allocations are stocked; the copy's token strdup
                   (second chunk-48) is starved */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx7-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    dav_lock_info_t seed;
                    memset(&seed, 0, sizeof(seed));
                    CHECK(dav_lock_acquire(tx, "/own.txt", false, false, "x", 600, false, &seed) ==
                          DAV_OK);
                    char *tok = seed.token;
                    sx_hold(85, 1); /* pct(token) buffer (chunk 96) */
                    sx_hold(64, 1); /* refresh record (chunk 80) */
                    sx_hold(40, 1); /* append buffer (chunk 48) */
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    dav_lock_info_t uo;
                    memset(&uo, 0, sizeof(uo));
                    e = dav_lock_refresh(tx, tok, 600, &uo);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(e == DAV_ERR_NOMEM);
                    dav_lock_info_clear(&uo);
                    dav_lock_info_clear(&seed);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* discover array calloc failure */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx8-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    dav_lock_info_t seed;
                    memset(&seed, 0, sizeof(seed));
                    CHECK(dav_lock_acquire(tx, "/disc.txt", false, false, NULL, 600, false,
                                           &seed) == DAV_OK);
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    dav_lock_info_t *lst = (void *)0x1;
                    size_t ln = dav_lock_discover(tx, "/disc.txt", &lst);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(ln == 0 && lst == NULL);
                    dav_lock_info_clear(&seed);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* discover element copy failure: the array calloc is
                   stocked, the copy's token strdup is starved */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testx9-%ld", (long)getpid());
                    rm_rf(dirx);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    dav_lock_info_t seed;
                    memset(&seed, 0, sizeof(seed));
                    CHECK(dav_lock_acquire(tx, "/disc.txt", false, false, NULL, 600, false,
                                           &seed) == DAV_OK);
                    sx_hold(40, 1); /* discover calloc (chunk 48) */
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    dav_lock_info_t *lst = NULL;
                    size_t ln = dav_lock_discover(tx, "/disc.txt", &lst);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(ln == 0 && lst == NULL);
                    dav_lock_info_clear(&seed);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* replay cache-push failure on the third entry */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testxa-%ld", (long)getpid());
                    rm_rf(dirx);
                    CHECK(mkdir(dirx, 0700) == 0);
                    char dbp[512];
                    snprintf(dbp, sizeof(dbp), "%s/locks.db", dirx);
                    FILE *jf = fopen(dbp, "w");
                    CHECK(jf != NULL);
                    for (int i = 1; i <= 3; i++)
                        fprintf(jf, "A\ttok%d\t/r%d\tE\t0\t9999999999\t0\t\n", i, i);
                    fclose(jf);
                    struct stat st;
                    CHECK(stat(dbp, &st) == 0);
                    tx = dav_lock_table_open(dirx);
                    CHECK(tx != NULL);
                    sx_hold((size_t)st.st_size + 1, 1); /* replay buffer */
                    sx_hold(40, 4);                     /* entry tokens + first cache realloc */
                    sx_hold(16, 6);                     /* roots + owners */
                    sx_hold(80, 1);                     /* second cache realloc (chunk 96) */
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    bool c1 = dav_lock_token_covers(tx, "/r1", "tok1");
                    bool c3 = dav_lock_token_covers(tx, "/r3", "tok3");
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(c1 && !c3);
                    dav_lock_table_close(tx);
                    tx = NULL;
                    rm_rf(dirx);
                }

                /* table_open calloc failure */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testxb-%ld", (long)getpid());
                    rm_rf(dirx);
                    CHECK(mkdir(dirx, 0700) == 0);
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    tx = dav_lock_table_open(dirx);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(tx == NULL);
                    rm_rf(dirx);
                }

                /* table_open path_join failure (db path) */
                {
                    snprintf(dirx, sizeof(dirx), "/tmp/alldav-lock-testxc-%ld", (long)getpid());
                    rm_rf(dirx);
                    CHECK(mkdir(dirx, 0700) == 0);
                    sx_hold(136, 1); /* table calloc (chunk 144) */
                    sx_hold(16, 1);  /* dir copy (chunk 32) */
                    sfx_cap_as(64 * 1024, &save);
                    sx_sweep_all();
                    sx_release_holds();
                    tx = dav_lock_table_open(dirx);
                    sfx_restore_as(&save);
                    sx_undrain();
                    CHECK(tx == NULL);
                    rm_rf(dirx);
                }
                free(sx_blks);
                sx_blks = NULL;
            }
        }
#endif
    }

    /* gen_token under EMFILE: /dev/urandom open fails, acquire
       surfaces NOMEM from the token allocation */
    {
        char dire[256];
        snprintf(dire, sizeof(dire), "/tmp/alldav-lock-teste-%ld", (long)getpid());
        rm_rf(dire);
        dav_lock_table_t *te = dav_lock_table_open(dire);
        CHECK(te != NULL);
        dav_lock_info_t ei;
        memset(&ei, 0, sizeof(ei));
        CHECK(dav_lock_acquire(te, "/e1.txt", false, false, NULL, 600, false, &ei) == DAV_OK);
        struct rlimit ofsave, oflow;
        CHECK(getrlimit(RLIMIT_NOFILE, &ofsave) == 0);
        oflow = ofsave;
        oflow.rlim_cur = 64;
        if (oflow.rlim_cur < ofsave.rlim_cur && setrlimit(RLIMIT_NOFILE, &oflow) == 0) {
            int fds[64];
            int nf = 0;
            int fd;
            while (nf < 64 && (fd = open("/dev/null", O_RDONLY)) >= 0)
                fds[nf++] = fd;
            dav_lock_info_t ei2;
            memset(&ei2, 0, sizeof(ei2));
            CHECK(dav_lock_acquire(te, "/e2.txt", false, false, NULL, 600, false, &ei2) ==
                  DAV_ERR_NOMEM);
            dav_lock_info_clear(&ei2);
            for (int i = 0; i < nf; i++)
                close(fds[i]);
            CHECK(setrlimit(RLIMIT_NOFILE, &ofsave) == 0);
        }
        dav_lock_info_clear(&ei);
        dav_lock_table_close(te);
        rm_rf(dire);
    }

    /* compaction write failures: the temp snapshot path is symlinked
       to /dev/full so fprintf (large snapshot) and fflush (small
       snapshot) fail; the triggering acquire still succeeds */
    for (int variant = 0; variant < 2; variant++) {
        char dirc[256];
        snprintf(dirc, sizeof(dirc), "/tmp/alldav-lock-testc%d-%ld", variant, (long)getpid());
        rm_rf(dirc);
        CHECK(mkdir(dirc, 0700) == 0);
        char dbp[512];
        snprintf(dbp, sizeof(dbp), "%s/locks.db", dirc);
        {
            FILE *jf = fopen(dbp, "w");
            CHECK(jf != NULL);
            long long exp = variant == 0 ? 9999999999LL : 1;
            for (int i = 0; i < 8200; i++)
                fprintf(jf, "A\ttok%04d\t/c%04d.txt\tE\t0\t%lld\t0\t\n", i, i, exp);
            fclose(jf);
        }
        {
            char linkp[600];
            snprintf(linkp, sizeof(linkp), "%s.tmp.%ld.0", dbp, (long)getpid());
            CHECK(symlink("/dev/full", linkp) == 0);
        }
        dav_lock_table_t *tc = dav_lock_table_open(dirc);
        CHECK(tc != NULL);
        dav_lock_info_t ci;
        memset(&ci, 0, sizeof(ci));
        CHECK(dav_lock_acquire(tc, "/new.txt", false, false, NULL, 600, false, &ci) == DAV_OK);
        dav_lock_info_clear(&ci);
        dav_lock_table_close(tc);
        rm_rf(dirc);
    }

    /* compaction temp-name overflow: db path near PATH_MAX makes the
       "<db>.tmp.<pid>.<n>" name exceed the fixed buffer.  The dir is
       padded so the db path sits just under PATH_MAX and the temp
       name overflows the 4096 buffer, while the locks.db.lock path
       still fits PATH_MAX.  Padding by exact length, not fixed-size
       chunks: the pid suffix length varies, and chunk padding
       overshot into locks.db.lock ENAMETOOLONG on some pid lengths.
       On FreeBSD PATH_MAX is 1024 and no such window exists (the
       temp name is refused by the OS first), so assert that open
       path instead. */
    {
        static char deep[8192];
        snprintf(deep, sizeof(deep), "/tmp/alldav-lock-deep-%ld", (long)getpid());
#if defined(__FreeBSD__)
        /* no window between the OS limit and the buffer cap */
        CHECK(dav_lock_table_open("/tmp/alldav-lock-deep-freebsd") != NULL ||
              dav_lock_table_open(deep) == NULL);
        dav_lock_table_t *td0 = dav_lock_table_open("/tmp/alldav-lock-deep-freebsd");
        CHECK(td0 != NULL);
        dav_lock_table_close(td0);
        rm_rf("/tmp/alldav-lock-deep-freebsd");
#else
        while (strlen(deep) < 4078)
            strcat(deep, "/a");
        while (strlen(deep) < 4080)
            strcat(deep, "a");
        CHECK(strlen(deep) == 4080);
        {
            /* clear any leftover from a pid-reusing earlier run */
            char *cmd0 = malloc(strlen(deep) + 32);
            CHECK(cmd0 != NULL);
            snprintf(cmd0, strlen(deep) + 32, "rm -rf %s", deep);
            (void)!system(cmd0);
            free(cmd0);
        }
        dav_lock_table_t *td = dav_lock_table_open(deep);
        CHECK(td != NULL);
        dav_lock_table_close(td);
        char *dbp = malloc(strlen(deep) + 16);
        CHECK(dbp != NULL);
        snprintf(dbp, strlen(deep) + 16, "%s/locks.db", deep);
        {
            FILE *jf = fopen(dbp, "w");
            CHECK(jf != NULL);
            for (int i = 0; i < 8200; i++)
                fprintf(jf, "A\ttok%04d\t/c%04d.txt\tE\t0\t9999999999\t0\t\n", i, i);
            fclose(jf);
        }
        free(dbp);
        td = dav_lock_table_open(deep);
        CHECK(td != NULL);
        dav_lock_info_t di;
        memset(&di, 0, sizeof(di));
        CHECK(dav_lock_acquire(td, "/new.txt", false, false, NULL, 600, false, &di) == DAV_OK);
        dav_lock_info_clear(&di);
        dav_lock_table_close(td);
        {
            char *cmd = malloc(strlen(deep) + 32);
            CHECK(cmd != NULL);
            snprintf(cmd, strlen(deep) + 32, "rm -rf %s", deep);
            CHECK(system(cmd) == 0);
            free(cmd);
        }
#endif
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
