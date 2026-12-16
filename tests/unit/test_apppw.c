#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/auth.h"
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

int main(void) {
    char dir[] = "/tmp/alldav-apppw-test-XXXXXX";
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
    CHECK(ad_apppw_add(dir, "alice", "nextcloud-desktop", pw1, &id1) == AD_AUTH_OK);
    CHECK(id1 && strlen(id1) == 16);
    CHECK(ad_apppw_add(dir, "alice", "phone", pw2, &id2) == AD_AUTH_OK);
    CHECK(id2 && strcmp(id1, id2) != 0);

    /* store file must be 0600 */
    char path[512];
    snprintf(path, sizeof(path), "%s/alice.apppw", dir);
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK((st.st_mode & 0777) == 0600);

    CHECK(ad_apppw_verify_user(dir, "alice", pw1) == AD_AUTH_OK);
    CHECK(ad_apppw_verify_user(dir, "alice", pw2) == AD_AUTH_OK);
    CHECK(ad_apppw_verify_user(dir, "alice", "wrong") == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_apppw_verify_user(dir, "mallory", pw1) == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_apppw_verify_user(dir, "alice", "") == AD_AUTH_ERR_NOTFOUND);

    ad_apppw_entry_t *entries = NULL;
    size_t n = 0;
    CHECK(ad_apppw_list(dir, "alice", &entries, &n) == AD_AUTH_OK);
    CHECK(n == 2);
    CHECK(entries[0].last_used > 0); /* stamped by successful verify */
    ad_apppw_entries_free(entries, n);
    entries = NULL;
    n = 0;
    CHECK(ad_apppw_list(dir, "nobody", &entries, &n) == AD_AUTH_OK);
    CHECK(n == 0 && entries == NULL);

    CHECK(ad_apppw_revoke(dir, "alice", id1) == AD_AUTH_OK);
    CHECK(ad_apppw_verify_user(dir, "alice", pw1) == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_apppw_verify_user(dir, "alice", pw2) == AD_AUTH_OK);
    CHECK(ad_apppw_revoke(dir, "alice", id1) == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_apppw_revoke(dir, "alice", "deadbeefdeadbeef") == AD_AUTH_ERR_NOTFOUND);
    CHECK(ad_apppw_list(dir, "alice", &entries, &n) == AD_AUTH_OK);
    CHECK(n == 1 && strcmp(entries[0].id, id2) == 0);
    ad_apppw_entries_free(entries, n);

    /* invalid inputs */
    char *idx = NULL;
    CHECK(ad_apppw_add(dir, "../escape", "x", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_apppw_add(dir, "a/b", "x", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_apppw_add(dir, ".hidden", "x", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_apppw_add(dir, "bob", "bad\tlabel", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_apppw_add(dir, "bob", "", pw1, &idx) == AD_AUTH_ERR_INVALID);
    CHECK(ad_apppw_verify_user(dir, "../etc", pw1) == AD_AUTH_ERR_INVALID);

    /* corrupt store: malformed lines are skipped, valid lines still
       verify; a truncated final line does not break the load */
    {
        char cpath[512];
        snprintf(cpath, sizeof(cpath), "%s/carol.apppw", dir);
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
        CHECK(ad_apppw_verify_user(dir, "carol", pw2) == AD_AUTH_OK);
        CHECK(ad_apppw_verify_user(dir, "carol", pw1) == AD_AUTH_ERR_NOTFOUND);
        ad_apppw_entry_t *ce = NULL;
        size_t cn = 0;
        CHECK(ad_apppw_list(dir, "carol", &ce, &cn) == AD_AUTH_OK);
        CHECK(cn == 1 && strcmp(ce[0].id, "0123456789abcdef") == 0);
        CHECK(ce[0].created == 1700000000);
        ad_apppw_entries_free(ce, cn);
        CHECK(ad_apppw_revoke(dir, "carol", "0123456789abcdef") == AD_AUTH_OK);
        CHECK(ad_apppw_verify_user(dir, "carol", pw2) == AD_AUTH_ERR_NOTFOUND);
        /* garbage hash field never verifies */
        f = fopen(cpath, "w");
        CHECK(f != NULL);
        fputs("aaaaaaaaaaaaaaaa\tbadhash\tnot-an-argon2-hash\t1\t0\n", f);
        fclose(f);
        CHECK(ad_apppw_verify_user(dir, "carol", pw2) == AD_AUTH_ERR_NOTFOUND);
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
        ad_apppw_entry_t *le = NULL;
        size_t ln = 0;
        CHECK(ad_apppw_add(NULL, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_add(dir, "alice", "x", NULL, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_add(dir, "alice", "x", pw1, NULL) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_add(dir, NULL, "x", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_add(dir, "", "x", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_add(dir, "alice", NULL, pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_add(dir, "alice", "bad\nlabel", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_add(dir, "alice", "bad\rlabel", pw1, &idx2) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_add(dir, "alice",
                           "bad\xff"
                           "label",
                           pw1, &idx2) == AD_AUTH_ERR_INVALID);
        {
            char longuser[200];
            memset(longuser, 'a', sizeof(longuser) - 1);
            longuser[sizeof(longuser) - 1] = '\0';
            CHECK(ad_apppw_add(dir, longuser, "x", pw1, &idx2) == AD_AUTH_ERR_INVALID);
            char longlabel[200];
            memset(longlabel, 'b', sizeof(longlabel) - 1);
            longlabel[sizeof(longlabel) - 1] = '\0';
            CHECK(ad_apppw_add(dir, "alice", longlabel, pw1, &idx2) == AD_AUTH_ERR_INVALID);
        }
        CHECK(ad_apppw_list(NULL, "alice", &le, &ln) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_list(dir, NULL, &le, &ln) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_list(dir, "alice", NULL, &ln) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_list(dir, "alice", &le, NULL) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_list(dir, "../x", &le, &ln) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_revoke(NULL, "alice", "x") == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_revoke(dir, NULL, "x") == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_revoke(dir, "alice", NULL) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_revoke(dir, "ghostuser", "someid1234567890") == AD_AUTH_ERR_NOTFOUND);
        CHECK(ad_apppw_verify_user(NULL, "alice", pw1) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_verify_user(dir, "alice", NULL) == AD_AUTH_ERR_INVALID);
        CHECK(ad_apppw_verify_user(dir, NULL, pw1) == AD_AUTH_ERR_INVALID);
        ad_apppw_entries_free(NULL, 0);
        ad_apppw_entries_free(NULL, 3);

        /* ensure_dir: store path is an existing regular file */
        {
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/plainfile", dir);
            FILE *f = fopen(fp, "w");
            CHECK(f != NULL);
            fclose(f);
            CHECK(ad_apppw_add(fp, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
            unlink(fp);
        }
        /* ensure_dir: nested creation under a read-only parent */
        {
            char ro[512], sub[600];
            snprintf(ro, sizeof(ro), "%s/rodir", dir);
            CHECK(mkdir(ro, 0755) == 0);
            CHECK(chmod(ro, 0555) == 0);
            snprintf(sub, sizeof(sub), "%s/sub", ro);
            CHECK(ad_apppw_add(sub, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
            snprintf(sub, sizeof(sub), "%s/a/b", ro);
            CHECK(ad_apppw_add(sub, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
            CHECK(chmod(ro, 0755) == 0);
        }
        /* ensure_dir: over-long store_dir */
        {
            static char longdir[1200];
            snprintf(longdir, sizeof(longdir), "%s", dir);
            while (strlen(longdir) < 1030)
                strncat(longdir, "/aa", sizeof(longdir) - strlen(longdir) - 1);
            CHECK(ad_apppw_add(longdir, "alice", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
        }
        /* unreadable store file: fopen fails -> IO on every op */
        {
            char *uidx = NULL;
            CHECK(ad_apppw_add(dir, "dave", "phone", pw2, &uidx) == AD_AUTH_OK);
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/dave.apppw", dir);
            CHECK(chmod(fp, 0000) == 0);
            CHECK(ad_apppw_list(dir, "dave", &le, &ln) == AD_AUTH_ERR_IO);
            CHECK(ad_apppw_add(dir, "dave", "two", pw2, &idx2) == AD_AUTH_ERR_IO);
            CHECK(ad_apppw_revoke(dir, "dave", uidx) == AD_AUTH_ERR_IO);
            CHECK(ad_apppw_verify_user(dir, "dave", pw2) == AD_AUTH_ERR_IO);
            CHECK(chmod(fp, 0644) == 0);
            /* read-only store dir: save fails on add/revoke/verify */
            char *uidx2 = NULL;
            CHECK(ad_apppw_add(dir, "dave", "second", pw1, &uidx2) == AD_AUTH_OK);
            CHECK(chmod(dir, 0555) == 0);
            CHECK(ad_apppw_add(dir, "dave", "third", pw1, &idx2) == AD_AUTH_ERR_IO);
            CHECK(ad_apppw_revoke(dir, "dave", uidx2) == AD_AUTH_ERR_IO);
            /* the revoked entry survives the failed save */
            CHECK(ad_apppw_list(dir, "dave", &le, &ln) == AD_AUTH_OK && ln == 2);
            ad_apppw_entries_free(le, ln);
            le = NULL;
            ln = 0;
            CHECK(ad_apppw_verify_user(dir, "dave", pw2) == AD_AUTH_ERR_IO);
            CHECK(chmod(dir, 0755) == 0);
            CHECK(ad_apppw_verify_user(dir, "dave", pw2) == AD_AUTH_OK);
            free(uidx);
            free(uidx2);
        }
        /* store file is a directory: loads as empty, saves fail in rename */
        {
            char dp[512];
            snprintf(dp, sizeof(dp), "%s/erin.apppw", dir);
            CHECK(mkdir(dp, 0755) == 0);
            CHECK(ad_apppw_list(dir, "erin", &le, &ln) == AD_AUTH_OK && ln == 0);
            ad_apppw_entries_free(le, ln);
            le = NULL;
            ln = 0;
            CHECK(ad_apppw_verify_user(dir, "erin", pw1) == AD_AUTH_ERR_NOTFOUND);
            CHECK(ad_apppw_add(dir, "erin", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
            CHECK(rmdir(dp) == 0);
        }
        /* empty store file: verifies as not-found, lists empty */
        {
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/frank.apppw", dir);
            FILE *f = fopen(fp, "w");
            CHECK(f != NULL);
            fclose(f);
            CHECK(ad_apppw_verify_user(dir, "frank", pw1) == AD_AUTH_ERR_NOTFOUND);
            CHECK(ad_apppw_list(dir, "frank", &le, &ln) == AD_AUTH_OK && ln == 0);
            ad_apppw_entries_free(le, ln);
            le = NULL;
            ln = 0;
            CHECK(ad_apppw_revoke(dir, "frank", "someid1234567890") == AD_AUTH_ERR_NOTFOUND);
            unlink(fp);
        }
        /* three-tab line (no last_used field): defaults to zero */
        {
            char fp[512];
            snprintf(fp, sizeof(fp), "%s/grace.apppw", dir);
            FILE *f = fopen(fp, "w");
            CHECK(f != NULL);
            fputs("idthree1\tlab\tnotahash\t\n", f);
            fputs("idfour00\tlab2\tnotahash\t12345\t678\n", f);
            fclose(f);
            CHECK(ad_apppw_list(dir, "grace", &le, &ln) == AD_AUTH_OK && ln == 2);
            CHECK(le[0].created == 0 && le[0].last_used == 0);
            CHECK(le[1].created == 12345 && le[1].last_used == 678);
            ad_apppw_entries_free(le, ln);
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
            ad_auth_err_t rc = ad_apppw_add(dir, "heidi", "x", pw1, &ridx);
            signal(SIGXFSZ, old_sig);
            CHECK(setrlimit(RLIMIT_FSIZE, &save_rl) == 0);
            CHECK(rc == AD_AUTH_ERR_IO);
            CHECK(ridx == NULL);
            /* the half-written temp file was cleaned up by save */
            char tp[600];
            snprintf(tp, sizeof(tp), "%s/heidi.apppw.tmp%ld", dir, (long)getpid());
            CHECK(access(tp, F_OK) != 0);
        }
        /* over-long store path: save tmp name overflows -> IO */
        {
            static char longstore[1100];
            snprintf(longstore, sizeof(longstore), "%s", dir);
            while (strlen(longstore) < 1005)
                strncat(longstore, "/aa", sizeof(longstore) - strlen(longstore) - 1);
            CHECK(ad_apppw_add(longstore, "ivan", "x", pw1, &idx2) == AD_AUTH_ERR_IO);
        }
    }

    free(id1);
    free(id2);
    fprintf(stderr, "test_apppw: ok\n");
    return 0;
}
