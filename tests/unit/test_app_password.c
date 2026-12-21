/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides BSD declarations (flock, SIGXFSZ, ...).  Leave feature
 * macros unset on FreeBSD; other platforms get the strict view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
#include "alldav/auth.h"
#include <fcntl.h>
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
/* Cap RLIMIT_AS at current VmSize + slack (arena trimmed first). */
static void sfx_cap_as(size_t slack, struct rlimit *save) {
    malloc_trim(0);
    /* Read VmSize with raw syscalls and a stack buffer: allocating
       here (e.g. a stdio buffer) after the trim would leave a fresh
       top chunk for the capped call to satisfy small requests from. */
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

#endif

int main(void) {
    char dir[] = "/tmp/alldav-app_password-test-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);

    /* generate: shape + randomness */
    char pw1[44], pw2[44];
    CHECK(ad_app_password_generate(pw1, sizeof(pw1)) == AD_AUTH_OK);
    CHECK(ad_app_password_generate(pw2, sizeof(pw2)) == AD_AUTH_OK);
    CHECK(strlen(pw1) == 43 && strlen(pw2) == 43);
    CHECK(strcmp(pw1, pw2) != 0);
    for (const char *p = pw1; *p; p++)
        CHECK((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') ||
              *p == '-' || *p == '_');
    CHECK(ad_app_password_generate(pw1, 10) == AD_AUTH_ERR_INVALID);

    /* hash/verify round trip + wrong password + tampered hash */
    char hash[128];
    CHECK(ad_app_password_hash(pw1, hash, sizeof(hash)) == AD_AUTH_OK);
    CHECK(strstr(hash, "$argon2id$v=19$m=65536,t=3,p=4$") == hash);
    CHECK(ad_app_password_verify(hash, pw1));
    CHECK(!ad_app_password_verify(hash, pw2));
    CHECK(!ad_app_password_verify(hash, ""));
    CHECK(!ad_app_password_verify("not-a-hash", pw1));
    CHECK(!ad_app_password_verify(NULL, pw1));

    /* distinct salts: same password hashes differently */
    char hash2[128];
    CHECK(ad_app_password_hash(pw1, hash2, sizeof(hash2)) == AD_AUTH_OK);
    CHECK(strcmp(hash, hash2) != 0);
    CHECK(ad_app_password_verify(hash2, pw1));

    /* store: add two credentials, verify, list, revoke */
    char *id1 = NULL, *id2 = NULL;
    CHECK(ad_app_password_add(dir, "alice", "nextcloud-desktop", pw1, &id1) == AD_AUTH_OK);
    CHECK(id1 && strlen(id1) == 16);
    CHECK(ad_app_password_add(dir, "alice", "phone", pw2, &id2) == AD_AUTH_OK);
    CHECK(id2 && strcmp(id1, id2) != 0);

    /* store file must be 0600 */
    char path[512];
    snprintf(path, sizeof(path), "%s/alice.app_password", dir);
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    CHECK(ad_app_password_verify_user(dir, "alice", pw1) == AD_AUTH_OK);
    CHECK(ad_app_password_verify_user(dir, "alice", pw2) == AD_AUTH_OK);
    CHECK(ad_app_password_verify_user(dir, "alice", "wrong") == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_app_password_verify_user(dir, "mallory", pw1) == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_app_password_verify_user(dir, "alice", "") == AD_AUTH_ERR_NOTFOUND);

    ad_app_password_entry_t *entries = NULL;
    size_t n = 0;
    CHECK(ad_app_password_list(dir, "alice", &entries, &n) == AD_AUTH_OK);
    CHECK(n == 2);
    CHECK(entries[0].last_used > 0); /* stamped by successful verify */
    ad_app_password_entries_free(entries, n);
    entries = NULL;
    n = 0;
    CHECK(ad_app_password_list(dir, "nobody", &entries, &n) == AD_AUTH_OK);
    CHECK(n == 0 && entries == NULL);

    CHECK(ad_app_password_revoke(dir, "alice", id1) == AD_AUTH_OK);
    CHECK(ad_app_password_verify_user(dir, "alice", pw1) == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_app_password_verify_user(dir, "alice", pw2) == AD_AUTH_OK);
    CHECK(ad_app_password_revoke(dir, "alice", id1) == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_app_password_revoke(dir, "alice", "deadbeefdeadbeef") == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_app_password_list(dir, "alice", &entries, &n) == AD_AUTH_OK);
    CHECK(n == 1 && strcmp(entries[0].id, id2) == 0);
    ad_app_password_entries_free(entries, n);

    /* invalid inputs */
    char *idx = NULL;
    CHECK(ad_app_password_add(dir, "../escape", "x", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_app_password_add(dir, "a/b", "x", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_app_password_add(dir, ".hidden", "x", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_app_password_add(dir, "bob", "bad\tlabel", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_app_password_add(dir, "bob", "", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_app_password_verify_user(dir, "../etc", pw1) == AD_AUTH_ERR_INVALID);

    /* corrupt store: malformed lines are skipped, valid lines still
       verify; a truncated final line does not break the load */
    {
        char cpath[512];
        snprintf(cpath, sizeof(cpath), "%s/carol.app_password", dir);
        FILE *f = fopen(cpath, "w");
        CHECK(f != NULL);
        fputs("garbage-no-tabs\n", f);
        fputs("\n", f);
        fputs("only\ttwo\tfields\n", f);
        /* one well-formed line with a real hash of pw2 */
        char chash[128];
        CHECK(ad_app_password_hash(pw2, chash, sizeof(chash)) == AD_AUTH_OK);
        fprintf(f, "0123456789abcdef\tvalid\t%s\t1700000000\t0\n", chash);
        /* truncated tail without trailing newline */
        fputs("truncated-line-no-newline", f);
        fclose(f);
        CHECK(ad_app_password_verify_user(dir, "carol", pw2) == AD_AUTH_OK);
        CHECK(ad_app_password_verify_user(dir, "carol", pw1) == AD_AUTH_ERR_NOTFOUND);
        ad_app_password_entry_t *ce = NULL;
        size_t cn = 0;
        CHECK(ad_app_password_list(dir, "carol", &ce, &cn) == AD_AUTH_OK);
        CHECK(cn == 1 && strcmp(ce[0].id, "0123456789abcdef") == 0);
        CHECK(ce[0].created == 1700000000);
        ad_app_password_entries_free(ce, cn);
        CHECK(ad_app_password_revoke(dir, "carol", "0123456789abcdef") == AD_AUTH_OK);
        CHECK(ad_app_password_verify_user(dir, "carol", pw2) == AD_AUTH_ERR_NOTFOUND);
        /* garbage hash field never verifies */
        f = fopen(cpath, "w");
        CHECK(f != NULL);
        fputs("aaaaaaaaaaaaaaaa\tbadhash\tnot-an-argon2-hash\t1\t0\n", f);
        fclose(f);
        CHECK(ad_app_password_verify_user(dir, "carol", pw2) == AD_AUTH_ERR_NOTFOUND);
        unlink(cpath);
    }

    /* --- error-path tranche: argument guards, IO failures from
       ensure_dir/load/save, permission fixtures, size limits --- */
    {
        /* generate/hash/verify argument guards */
        char buf44[44];
        CHECK(ad_app_password_generate(NULL, 44) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_generate(buf44, 43) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_generate(buf44, 44) == AD_AUTH_OK && strlen(buf44) == 43);
        char h128[128];
        CHECK(ad_app_password_hash(NULL, h128, sizeof(h128)) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_hash("x", NULL, sizeof(h128)) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_hash("x", h128, 127) == AD_AUTH_ERR_INVALID);
        CHECK(!ad_app_password_verify(hash, NULL));
        CHECK(!ad_app_password_verify(NULL, NULL));

        /* user/label validation across the store API */
        char *idx2 = NULL;
        ad_app_password_entry_t *le = NULL;
        size_t ln = 0;
        CHECK(ad_app_password_add(NULL, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_add(dir, "alice", "x", NULL, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_add(dir, "alice", "x", pw1, NULL) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_add(dir, NULL, "x", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_add(dir, "", "x", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_add(dir, "alice", NULL, pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_add(dir, "alice", "bad\nlabel", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_add(dir, "alice", "bad\rlabel", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_add(dir, "alice",
                                  "bad\xff"
                                  "label",
                                  pw1, &idx2) == AD_AUTH_ERR_INVALID);
        {
            char longuser[200];
            memset(longuser, 'a', sizeof(longuser) - 1);
            longuser[sizeof(longuser) - 1] = '\0';
            CHECK(ad_app_password_add(dir, longuser, "x", pw1, &idx2) == AD_AUTH_ERR_INVALID);
            char longlabel[200];
            memset(longlabel, 'b', sizeof(longlabel) - 1);
            longlabel[sizeof(longlabel) - 1] = '\0';
            CHECK(ad_app_password_add(dir, "alice", longlabel, pw1, &idx2) == AD_AUTH_ERR_INVALID);
        }
        CHECK(ad_app_password_list(NULL, "alice", &le, &ln) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_list(dir, NULL, &le, &ln) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_list(dir, "alice", NULL, &ln) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_list(dir, "alice", &le, NULL) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_list(dir, "../x", &le, &ln) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_revoke(NULL, "alice", "x") == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_revoke(dir, NULL, "x") == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_revoke(dir, "alice", NULL) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_revoke(dir, "ghostuser", "someid1234567890") == AD_AUTH_ERR_NOTFOUND);
        CHECK(ad_app_password_verify_user(NULL, "alice", pw1) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_verify_user(dir, "alice", NULL) == AD_AUTH_ERR_INVALID);
        CHECK(ad_app_password_verify_user(dir, NULL, pw1) == AD_AUTH_ERR_INVALID);
        ad_app_password_entries_free(NULL, 0);
        ad_app_password_entries_free(NULL, 3);

        /* ensure_dir: store path is an existing regular file */
        {
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/plainfile", dir);
            FILE *f = fopen(fp, "w");
            CHECK(f != NULL);
            fclose(f);
            CHECK(ad_app_password_add(fp, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
            unlink(fp);
        }
        /* ensure_dir: nested creation under a read-only parent
           (skipped as root) */
        if (geteuid() != 0) {
            char ro[512], sub[600];
            snprintf(ro, sizeof(ro), "%s/rodir", dir);
            CHECK(mkdir(ro, 0755) == 0);
            CHECK(chmod(ro, 0555) == 0);
            snprintf(sub, sizeof(sub), "%s/sub", ro);
            CHECK(ad_app_password_add(sub, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
            snprintf(sub, sizeof(sub), "%s/a/b", ro);
            CHECK(ad_app_password_add(sub, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
            CHECK(chmod(ro, 0755) == 0);
        }
        /* ensure_dir: over-long store_dir */
        {
            static char longdir[1200];
            snprintf(longdir, sizeof(longdir), "%s", dir);
            while (strlen(longdir) < 1030)
                strncat(longdir, "/aa", sizeof(longdir) - strlen(longdir) - 1);
            CHECK(ad_app_password_add(longdir, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
        }
        /* unreadable store file: fopen fails -> IO on every op;
           read-only store dir: save fails on add/revoke/verify
           (both skipped as root) */
        if (geteuid() != 0) {
            char *uidx = NULL;
            CHECK(ad_app_password_add(dir, "dave", "phone", pw2, &uidx) == AD_AUTH_OK);
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/dave.app_password", dir);
            CHECK(chmod(fp, 0000) == 0);
            CHECK(ad_app_password_list(dir, "dave", &le, &ln) == AD_AUTH_ERR_IO);
            CHECK(ad_app_password_add(dir, "dave", "two", pw2, &idx2) == AD_AUTH_ERR_IO);
            CHECK(ad_app_password_revoke(dir, "dave", uidx) == AD_AUTH_ERR_IO);
            CHECK(ad_app_password_verify_user(dir, "dave", pw2) == AD_AUTH_ERR_IO);
            CHECK(chmod(fp, 0644) == 0);
            /* read-only store dir: save fails on add/revoke/verify */
            char *uidx2 = NULL;
            CHECK(ad_app_password_add(dir, "dave", "second", pw1, &uidx2) == AD_AUTH_OK);
            CHECK(chmod(dir, 0555) == 0);
            CHECK(ad_app_password_add(dir, "dave", "third", pw1, &idx2) == AD_AUTH_ERR_IO);
            CHECK(ad_app_password_revoke(dir, "dave", uidx2) == AD_AUTH_ERR_IO);
            /* the revoked entry survives the failed save */
            CHECK(ad_app_password_list(dir, "dave", &le, &ln) == AD_AUTH_OK && ln == 2);
            ad_app_password_entries_free(le, ln);
            le = NULL;
            ln = 0;
            CHECK(ad_app_password_verify_user(dir, "dave", pw2) == AD_AUTH_ERR_IO);
            CHECK(chmod(dir, 0755) == 0);
            CHECK(ad_app_password_verify_user(dir, "dave", pw2) == AD_AUTH_OK);
            free(uidx);
            free(uidx2);
        }
        /* store file is a directory: loads as empty, saves fail in rename */
        {
            char dp[512];
            snprintf(dp, sizeof(dp), "%s/erin.app_password", dir);
            CHECK(mkdir(dp, 0755) == 0);
            CHECK(ad_app_password_list(dir, "erin", &le, &ln) == AD_AUTH_OK && ln == 0);
            ad_app_password_entries_free(le, ln);
            le = NULL;
            ln = 0;
            CHECK(ad_app_password_verify_user(dir, "erin", pw1) == AD_AUTH_ERR_NOTFOUND);
            CHECK(ad_app_password_add(dir, "erin", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
            CHECK(rmdir(dp) == 0);
        }
        /* empty store file: verifies as not-found, lists empty */
        {
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/frank.app_password", dir);
            FILE *f = fopen(fp, "w");
            CHECK(f != NULL);
            fclose(f);
            CHECK(ad_app_password_verify_user(dir, "frank", pw1) == AD_AUTH_ERR_NOTFOUND);
            CHECK(ad_app_password_list(dir, "frank", &le, &ln) == AD_AUTH_OK && ln == 0);
            ad_app_password_entries_free(le, ln);
            le = NULL;
            ln = 0;
            CHECK(ad_app_password_revoke(dir, "frank", "someid1234567890") == AD_AUTH_ERR_NOTFOUND);
            unlink(fp);
        }
        /* three-tab line (no last_used field): defaults to zero */
        {
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/grace.app_password", dir);
            FILE *f = fopen(fp, "w");
            CHECK(f != NULL);
            fputs("idthree1\tlab\tnotahash\t\n", f);
            fputs("idfour00\tlab2\tnotahash\t12345\t678\n", f);
            fclose(f);
            CHECK(ad_app_password_list(dir, "grace", &le, &ln) == AD_AUTH_OK && ln == 2);
            CHECK(le[0].created == 0 && le[0].last_used == 0);
            CHECK(le[1].created == 12345 && le[1].last_used == 678);
            ad_app_password_entries_free(le, ln);
            le = NULL;
            ln = 0;
            unlink(fp);
        }
        /* save failure under RLIMIT_FSIZE (fflush path) */
        {
            struct rlimit rl, save_rl;
            CHECK(getrlimit(RLIMIT_FSIZE, &rl) == 0);
            save_rl = rl;
            rl.rlim_cur = 16;
            CHECK(setrlimit(RLIMIT_FSIZE, &rl) == 0);
            void (*old_sig)(int) = signal(SIGXFSZ, SIG_IGN);
            char *ridx = NULL;
            ad_auth_err_t rc = ad_app_password_add(dir, "heidi", "x", pw1, &ridx);
            signal(SIGXFSZ, old_sig);
            CHECK(setrlimit(RLIMIT_FSIZE, &save_rl) == 0);
            CHECK(rc == AD_AUTH_ERR_IO);
            CHECK(ridx == NULL);
            /* the half-written temp file was cleaned up by save */
            char tp[600];
            snprintf(tp, sizeof(tp), "%s/heidi.app_password.tmp%ld", dir, (long)getpid());
            CHECK(access(tp, F_OK) != 0);
        }
        /* over-long store path: save tmp name overflows -> IO */
        {
            static char longstore[1100];
            snprintf(longstore, sizeof(longstore), "%s", dir);
            while (strlen(longstore) < 1005)
                strncat(longstore, "/aa", sizeof(longstore) - strlen(longstore) - 1);
            CHECK(ad_app_password_add(longstore, "ivan", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
        }
    }

    /* ---- app_password edge tranche: malformed store lines, save-failure
       paths, rename failure, argon2 OOM, list calloc failure,
       user_path allocation failures ---- */
    {
        char edir[] = "/tmp/alldav-app_password-edges-XXXXXX";
        CHECK(mkdtemp(edir) != NULL);
        char epath[1200];
        int wn;
        ad_auth_err_t r;

        /* malformed lines (missing fields) are skipped on load */
        {
            wn = snprintf(epath, sizeof(epath), "%s/carol.app_password", edir);
            CHECK(wn >= 0 && wn < (int)sizeof(epath));
            FILE *f = fopen(epath, "w");
            CHECK(f != NULL);
            fputs("no-tabs-here\n", f);
            fputs("id1\tonlytwo\n", f);
            fputs("id2\tlabel2\tonlythree\n", f);
            fputs("\n", f);
            fputs("goodid\tGood\t$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$"
                  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\t111\t222\n",
                  f);
            fclose(f);
            ad_app_password_entry_t *ents = NULL;
            size_t ne = 0;
            CHECK(ad_app_password_list(edir, "carol", &ents, &ne) == AD_AUTH_OK);
            CHECK(ne == 1 && strcmp(ents[0].id, "goodid") == 0 && ents[0].created == 111 &&
                  ents[0].last_used == 222);
            ad_app_password_entries_free(ents, ne);
        }
        /* store epath is an empty directory: load sees zero entries,
           the atomic rename onto it then fails */
        {
            char cmd[1400];
            wn = snprintf(cmd, sizeof(cmd), "mkdir '%s/dave.app_password'", edir);
            CHECK(wn >= 0 && wn < (int)sizeof(cmd));
            CHECK(system(cmd) == 0);
            char *id = NULL;
            CHECK(ad_app_password_add(edir, "dave", "lbl", "password-password", &id) ==
                  AD_AUTH_ERR_IO);
            CHECK(id == NULL);
        }
        /* save failures under RLIMIT_FSIZE: fflush epath (small file)
           and fprintf epath (file larger than the stdio buffer) */
        {
            struct rlimit rl, save_rl;
            CHECK(getrlimit(RLIMIT_FSIZE, &rl) == 0);
            save_rl = rl;
            void (*old_sig)(int) = signal(SIGXFSZ, SIG_IGN);
            /* two entries; revoking one leaves one buffered line whose
               flush at fflush() hits the cap */
            wn = snprintf(epath, sizeof(epath), "%s/gina.app_password", edir);
            CHECK(wn >= 0 && wn < (int)sizeof(epath));
            {
                FILE *f = fopen(epath, "w");
                CHECK(f != NULL);
                fputs("g1\tL\t$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$"
                      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\t1\t0\n",
                      f);
                fputs("g2\tL\t$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$"
                      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\t1\t0\n",
                      f);
                fclose(f);
            }
            rl.rlim_cur = 10;
            CHECK(setrlimit(RLIMIT_FSIZE, &rl) == 0);
            r = ad_app_password_revoke(edir, "gina", "g1");
            CHECK(r == AD_AUTH_ERR_IO);
            CHECK(setrlimit(RLIMIT_FSIZE, &save_rl) == 0);
            /* many entries: the fprintf loop itself flushes */
            wn = snprintf(epath, sizeof(epath), "%s/frank.app_password", edir);
            CHECK(wn >= 0 && wn < (int)sizeof(epath));
            {
                FILE *f = fopen(epath, "w");
                CHECK(f != NULL);
                for (int i = 0; i < 300; i++)
                    fprintf(f,
                            "id%04d\tLabel %d\t$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$"
                            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\t1\t0\n",
                            i, i);
                fclose(f);
            }
            rl.rlim_cur = 1024;
            CHECK(setrlimit(RLIMIT_FSIZE, &rl) == 0);
            r = ad_app_password_revoke(edir, "frank", "id0000");
            CHECK(setrlimit(RLIMIT_FSIZE, &save_rl) == 0);
            signal(SIGXFSZ, old_sig);
            CHECK(r == AD_AUTH_ERR_IO);
        }
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
        /* argon2 OOM inside add surfaces as INVALID (hash failure) */
        {
            wn = snprintf(epath, sizeof(epath), "%s/heidi.app_password", edir);
            CHECK(wn >= 0 && wn < (int)sizeof(epath));
            {
                FILE *f = fopen(epath, "w");
                CHECK(f != NULL);
                fputs("h1\tL\t$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$"
                      "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\t1\t0\n",
                      f);
                fclose(f);
            }
            struct rlimit save_as;
            char *id = NULL;
            sfx_cap_as(0, &save_as);
            r = ad_app_password_add(edir, "heidi", "lbl", "some-password", &id);
            sfx_restore_as(&save_as);
            CHECK(r == AD_AUTH_ERR_INVALID || r == AD_AUTH_ERR_IO || r == AD_AUTH_ERR_NOMEM);
            free(id);
        }
        /* list: public-array calloc fails after the store loaded */
        {
            wn = snprintf(epath, sizeof(epath), "%s/hank.app_password", edir);
            CHECK(wn >= 0 && wn < (int)sizeof(epath));
            FILE *f = fopen(epath, "w");
            CHECK(f != NULL);
            for (int i = 0; i < 1500000; i++)
                fprintf(f, "i%07d\tl\th\t1\t0\n", i);
            fclose(f);
            struct rlimit save_as;
            ad_app_password_entry_t *ents = NULL;
            size_t ne = 0;
            sfx_cap_as(210 * 1024 * 1024, &save_as);
            r = ad_app_password_list(edir, "hank", &ents, &ne);
            sfx_restore_as(&save_as);
            CHECK(r == AD_AUTH_ERR_NOMEM || r == AD_AUTH_ERR_IO);
            if (ents)
                ad_app_password_entries_free(ents, ne);
            CHECK(unlink(epath) == 0);
        }
        /* list: export strdup fails after the store loaded, and
           (second trial) a load strdup fails mid-parse.  The hank
           fixture above races the AS cap between the load dups
           (load-cleanup path) and the export dups (list-cleanup
           path), so on any given run only one of the two cleanup
           paths executes and davappauth coverage flickers by
           4-8 lines across the floor.  Make both deterministic:
           seed each chunk class the call consumes before capping
           (hold many blocks, free back exactly the keep count
           the load itself needs: user path, FILE, getline
           buffer, entry array, hash dup, export array), then
           under the cap drain the 32-byte chunk class that the
           hank churn populated unpredictably and hand back a
           counted number of blocks: two (her id/label load dups
           succeed, the first export dup fails -> NOMEM) or one
           (the label load dup fails -> IO).  Held seed blocks
           leak deliberately (out of circulation).  Per-class
           seeding, not bin leftovers: glibc 2.43 churns the hank
           bins into a different class population than 2.41, and
           relying on those leftovers made load fail with IO
           there. */
        for (int trial = 0; trial < 2; trial++) {
            struct seed_spec {
                size_t req;
                size_t keep;
            };
            const struct seed_spec specs[] = {
                {32, 1},  /* export array calloc */
                {82, 1},  /* load dup of the 81-char hash */
                {128, 1}, /* getline first buffer */
                {320, 1}, /* entry array first realloc (8*40) */
                {464, 1}, /* FILE struct */
            };
            enum { NSEED = 4096 };
            /* Freed keep-blocks come from the interior of each
               seed run, never the top edge: sfx_cap_as trims the
               heap top, and a keep-block merged into the top
               would be returned to the OS, silently shortening
               that class by one.  Interior blocks are fenced by
               held neighbours on both sides. */
            for (size_t s = 0; s < sizeof(specs) / sizeof(specs[0]); s++) {
                void *blk[NSEED];
                for (size_t i = 0; i < NSEED; i++) {
                    blk[i] = malloc(specs[s].req);
                    CHECK(blk[i] != NULL);
                }
                for (size_t k = 0; k < specs[s].keep; k++)
                    free(blk[k]);
            }
            /* user path: exact request size for this store/user */
            {
                size_t need = strlen(edir) + 1 + strlen("heidi") + 8;
                void *blk[NSEED];
                for (size_t i = 0; i < NSEED; i++) {
                    blk[i] = malloc(need);
                    CHECK(blk[i] != NULL);
                }
                free(blk[0]);
            }
            struct rlimit save_as;
            sfx_cap_as(2 * 1024 * 1024, &save_as);
            void *keep2[2] = {NULL, NULL};
            size_t n32 = 0;
            void *p = NULL;
            while ((p = malloc(24)) != NULL) {
                n32++;
                keep2[0] = keep2[1];
                keep2[1] = p;
            }
            CHECK(n32 > 2);
            free(keep2[1]);
            if (trial == 0)
                free(keep2[0]);
            ad_app_password_entry_t *ents = NULL;
            size_t ne = 0;
            r = ad_app_password_list(edir, "heidi", &ents, &ne);
            sfx_restore_as(&save_as);
            /* trial 0 starves the export dup (NOMEM); trial 1
               starves the label load dup, which load_entries
               reports as IO */
            CHECK(r == (trial == 0 ? AD_AUTH_ERR_NOMEM : AD_AUTH_ERR_IO));
            CHECK(ents == NULL);
        }
        /* user_path allocation failures across add/revoke/list/verify */
        {
            char deepstore[4100];
            wn = snprintf(deepstore, sizeof(deepstore), "%s", edir);
            CHECK(wn >= 0 && wn < (int)sizeof(deepstore));
            while (strlen(deepstore) < 4000)
                strcat(deepstore, "/aa");
            char cmd[4300];
            wn = snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", deepstore);
            CHECK(wn >= 0 && wn < (int)sizeof(cmd));
            CHECK(system(cmd) == 0);

            /* Drain every bin/top chunk of at least 512 bytes: under
               a small cap, keep allocating until failure so the
               capped calls below cannot be satisfied from leftover
               bin chunks or heap top. Blocks stay held across the
               calls. */
            enum { MAXBLK = 4000000 };
            void **blks = malloc(MAXBLK * sizeof(*blks));
            CHECK(blks != NULL);
            mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
            char *filler = malloc(4 * 1024 * 1024);
            CHECK(filler != NULL);
            struct rlimit save_as;
            sfx_cap_as(64 * 1024, &save_as);
            size_t nblk = 0;
            while (nblk < (size_t)MAXBLK && (blks[nblk] = malloc(512)) != NULL)
                nblk++;
            CHECK(nblk > 0 && nblk < (size_t)MAXBLK);
            sfx_restore_as(&save_as);
            char *id = NULL;
            sfx_cap_as(0, &save_as);
            mallopt(M_MMAP_THRESHOLD, 4096);
            r = ad_app_password_add(deepstore, "ivan2", "x", "pw", &id);
            sfx_restore_as(&save_as);
            CHECK(r == AD_AUTH_ERR_NOMEM);
            free(id);
            /* revoke/list/verify have no ensure_dir constraint: a
               100000-char store dir makes the user_path malloc
               mmap-sized and deterministically starved */
            char *hugestore = malloc(100001);
            CHECK(hugestore != NULL);
            wn = snprintf(hugestore, 100001, "%s", edir);
            CHECK(wn >= 0 && wn < 100001);
            memset(hugestore + wn, 'a', (size_t)(100000 - wn));
            hugestore[100000] = '\0';
            sfx_cap_as(0, &save_as);
            mallopt(M_MMAP_THRESHOLD, 4096);
            r = ad_app_password_revoke(hugestore, "ivan2", "someid");
            sfx_restore_as(&save_as);
            CHECK(r == AD_AUTH_ERR_NOMEM);
            ad_app_password_entry_t *ents = NULL;
            size_t ne = 0;
            sfx_cap_as(0, &save_as);
            mallopt(M_MMAP_THRESHOLD, 4096);
            r = ad_app_password_list(hugestore, "ivan2", &ents, &ne);
            sfx_restore_as(&save_as);
            CHECK(r == AD_AUTH_ERR_NOMEM);
            sfx_cap_as(0, &save_as);
            mallopt(M_MMAP_THRESHOLD, 4096);
            r = ad_app_password_verify_user(hugestore, "ivan2", "pw");
            sfx_restore_as(&save_as);
            CHECK(r == AD_AUTH_ERR_NOMEM);
            free(hugestore);
            for (size_t i = 0; i < nblk; i++)
                free(blks[i]);
            free(blks);
            free(filler);
            mallopt(M_MMAP_THRESHOLD, 128 * 1024);
        }
#endif
        /* save fails when the store directory is not writable */
        if (geteuid() != 0) {
            char rodir[] = "/tmp/alldav-app_password-ro-XXXXXX";
            CHECK(mkdtemp(rodir) != NULL);
            CHECK(chmod(rodir, 0500) == 0);
            char *id = NULL;
            CHECK(ad_app_password_add(rodir, "judy", "lbl", "password-password", &id) ==
                  AD_AUTH_ERR_IO);
            free(id);
            CHECK(chmod(rodir, 0700) == 0);
            CHECK(rmdir(rodir) == 0);
        }
        /* /dev/urandom open failure (EMFILE) falls back to the
           time/pid filler and still produces a shaped password */
        {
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
                char pw[44];
                CHECK(ad_app_password_generate(pw, sizeof(pw)) == AD_AUTH_OK);
                CHECK(strlen(pw) == 43);
                for (int i = 0; i < nf; i++)
                    close(fds[i]);
                CHECK(setrlimit(RLIMIT_NOFILE, &ofsave) == 0);
            }
        }
        {
            char cmd[1400];
            wn = snprintf(cmd, sizeof(cmd), "chmod -R u+w '%s' 2>/dev/null; rm -rf '%s'", edir,
                          edir);
            CHECK(wn >= 0 && wn < (int)sizeof(cmd));
            int rc = system(cmd);
            (void)rc;
        }
    }
    printf("app_password edges ok\n");

    free(id1);
    free(id2);
    fprintf(stderr, "test_app_password: ok\n");
    return 0;
}
