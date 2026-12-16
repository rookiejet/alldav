#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/auth.h"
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

    free(id1);
    free(id2);
    fprintf(stderr, "test_apppw: ok\n");
    return 0;
}
