/* FreeBSD: defining _POSIX_C_SOURCE at all drops __BSD_VISIBLE
 * (sys/_visible.h has no _DEFAULT_SOURCE escape there), which
 * hides BSD declarations (flock, SIGXFSZ, ...).  Leave feature
 * macros unset on FreeBSD; other platforms get the strict view. */
#ifndef __FreeBSD__
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
#include "alldav/vdir.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

/* Always-on check: assert() vanishes under NDEBUG (RelWithDebInfo), and
   these tests call the API inside the predicate, so CHECK must evaluate. */
/* sync-token parser surface (src/store/internal.h) for direct tests */
extern int dav_vdir_sync_token_parse(const char *token, char **inc_out, uint64_t *seq_out,
                                     uint64_t *off_out);

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static void rm_rf(const char *path) {
    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", path);
    int rc = system(cmd);
    (void)rc;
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
/* Cap RLIMIT_AS at current VmSize + slack (arena trimmed first). */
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
#endif

int main(void) {
    char tmpl[] = "/tmp/alldav-test-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    printf("vdir test dir: %s\n", dir);

    ad_vdir_t v;
    CHECK(ad_vdir_open(dir, &v) == AD_VDIR_OK);

    /* create principal + calendar collection (Radicale shape) */
    CHECK(ad_vdir_create_collection(&v, "alice", "", "", NULL) == AD_VDIR_OK);
    CHECK(ad_vdir_create_collection(&v, "alice", "personal", "VCALENDAR",
                                    "\"displayname\":\"Personal\"") == AD_VDIR_OK);
    char *tag = NULL;
    CHECK(ad_vdir_collection_tag(&v, "alice", "personal", &tag) == AD_VDIR_OK);
    CHECK(tag && strcmp(tag, "VCALENDAR") == 0);
    free(tag);

    /* invalid names */
    CHECK(ad_vdir_create_collection(&v, "..", "x", "VCALENDAR", NULL) == AD_VDIR_ERR_INVALID);
    CHECK(ad_vdir_create_collection(&v, "alice", ".hidden", "VCALENDAR", NULL) ==
          AD_VDIR_ERR_INVALID);
    CHECK(ad_vdir_create_collection(&v, "alice", "badtag", "NOPE", NULL) == AD_VDIR_ERR_INVALID);

    /* verify on-disk layout */
    char pbuf[1024];
    snprintf(pbuf, sizeof(pbuf), "%s/collection-root/alice/personal/.Radicale.props", dir);
    struct stat st;
    CHECK(stat(pbuf, &st) == 0);
    snprintf(pbuf, sizeof(pbuf), "%s/.Radicale.lock", dir);
    CHECK(stat(pbuf, &st) == 0);

    /* write two members */
    const char *ics1 = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e1@x\r\n"
                       "DTSTART:20260101T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    const char *ics2 = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:e2@x\r\n"
                       "DTSTART:20260102T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    char *etag1 = NULL, *etag2 = NULL;
    CHECK(ad_vdir_write(&v, "alice", "personal", "e1.ics", ics1, strlen(ics1), &etag1) ==
          AD_VDIR_OK);
    CHECK(etag1 && etag1[0] == '"');
    CHECK(ad_vdir_write(&v, "alice", "personal", "e2.ics", ics2, strlen(ics2), &etag2) ==
          AD_VDIR_OK);
    CHECK(strcmp(etag1, etag2) != 0);
    free(etag1);
    free(etag2);

    /* list: managed files hidden */
    ad_vdir_listing_t lst;
    CHECK(ad_vdir_list(&v, "alice", "personal", &lst) == AD_VDIR_OK);
    CHECK(lst.count == 2);
    CHECK(strcmp(lst.items[0].href, "e1.ics") == 0);
    CHECK(strcmp(lst.items[1].href, "e2.ics") == 0);
    ad_vdir_listing_free(&lst);

    /* read back */
    ad_buf_t b;
    ad_buf_init(&b);
    char *ret = NULL;
    uint64_t sz = 0;
    CHECK(ad_vdir_read(&v, "alice", "personal", "e1.ics", &b, &ret, &sz) == AD_VDIR_OK);
    CHECK(sz == strlen(ics1) && memcmp(b.data, ics1, sz) == 0);
    free(ret);
    ad_buf_free(&b);
    CHECK(ad_vdir_read(&v, "alice", "personal", "nope.ics", &b, NULL, NULL) ==
          AD_VDIR_ERR_NOTFOUND);
    ad_buf_free(&b);

    /* full sync */
    ad_vdir_changes_t ch;
    CHECK(ad_vdir_sync_since(&v, "alice", "personal", NULL, 0, &ch) == AD_VDIR_OK);
    CHECK(ch.count == 2 && ch.seq == 2 && ch.token != NULL);
    char *tok0 = strdup(ch.token);
    ad_vdir_changes_free(&ch);

    /* increment: no changes */
    CHECK(ad_vdir_sync_since(&v, "alice", "personal", tok0, 0, &ch) == AD_VDIR_OK);
    CHECK(ch.count == 0 && ch.seq == 2 && ch.token != NULL);
    char *tok1 = strdup(ch.token);
    ad_vdir_changes_free(&ch);

    /* overwrite e1, delete e2 */
    CHECK(ad_vdir_write(&v, "alice", "personal", "e1.ics", ics2, strlen(ics2), NULL) == AD_VDIR_OK);
    CHECK(ad_vdir_delete(&v, "alice", "personal", "e2.ics") == AD_VDIR_OK);

    CHECK(ad_vdir_sync_since(&v, "alice", "personal", tok1, 0, &ch) == AD_VDIR_OK);
    CHECK(ch.count == 2 && ch.seq == 4);
    bool saw_e1 = false, saw_e2del = false;
    for (size_t i = 0; i < ch.count; i++) {
        if (strcmp(ch.items[i].href, "e1.ics") == 0 && !ch.items[i].deleted)
            saw_e1 = true;
        if (strcmp(ch.items[i].href, "e2.ics") == 0 && ch.items[i].deleted)
            saw_e2del = true;
    }
    CHECK(saw_e1 && saw_e2del);
    char *tok2 = strdup(ch.token);
    ad_vdir_changes_free(&ch);

    /* limit paging */
    CHECK(ad_vdir_sync_since(&v, "alice", "personal", tok1, 1, &ch) == AD_VDIR_OK);
    CHECK(ch.count == 1 && ch.seq == 3);
    ad_vdir_changes_free(&ch);

    /* bad tokens */
    CHECK(ad_vdir_sync_since(&v, "alice", "personal", "garbage", 0, &ch) == AD_VDIR_ERR_BAD_TOKEN);
    CHECK(ad_vdir_sync_since(&v, "alice", "personal", "urn:alldav:sync:other-incarnation:1", 0,
                             &ch) == AD_VDIR_ERR_BAD_TOKEN);
    CHECK(ad_vdir_sync_since(&v, "alice", "personal", "urn:alldav:sync:x:9999", 0, &ch) ==
          AD_VDIR_ERR_BAD_TOKEN);

    /* current token round-trips */
    char *cur = NULL;
    CHECK(ad_vdir_current_token(&v, "alice", "personal", &cur) == AD_VDIR_OK);
    CHECK(ad_vdir_sync_since(&v, "alice", "personal", cur, 0, &ch) == AD_VDIR_OK);
    CHECK(ch.count == 0);
    ad_vdir_changes_free(&ch);
    free(cur);

    /* journal pruning: keep=2, push past 2*keep entries, then a
     * pre-prune token must fail BAD_TOKEN while a fresh one works */
    {
        char *old_tok = NULL;
        CHECK(ad_vdir_current_token(&v, "alice", "personal", &old_tok) == AD_VDIR_OK);
        ad_vdir_set_journal_keep(&v, 2);
        for (int i = 0; i < 8; i++) {
            char name[32];
            snprintf(name, sizeof(name), "p%d.ics", i);
            CHECK(ad_vdir_write(&v, "alice", "personal", name, ics1, strlen(ics1), NULL) ==
                  AD_VDIR_OK);
        }
        /* this sync call loads the journal (>2*keep entries) and prunes */
        CHECK(ad_vdir_sync_since(&v, "alice", "personal", NULL, 0, &ch) == AD_VDIR_OK);
        ad_vdir_changes_free(&ch);
        /* disk check: history dir files hold at most the kept tail */
        {
            char hdir[512];
            snprintf(hdir, sizeof(hdir),
                     "%s/collection-root/alice/personal/.Radicale.cache/history", dir);
            DIR *hd = opendir(hdir);
            CHECK(hd != NULL);
            size_t total_lines = 0;
            struct dirent *de;
            while ((de = readdir(hd)) != NULL) {
                if (de->d_name[0] == '.')
                    continue;
                char fp[1024];
                CHECK(snprintf(fp, sizeof(fp), "%s/%s", hdir, de->d_name) < (int)sizeof(fp));
                FILE *f = fopen(fp, "r");
                CHECK(f != NULL);
                int c;
                while ((c = fgetc(f)) != EOF)
                    if (c == '\n')
                        total_lines++;
                fclose(f);
            }
            closedir(hd);
            CHECK(total_lines <= 2);
        }
        CHECK(ad_vdir_sync_since(&v, "alice", "personal", old_tok, 0, &ch) ==
              AD_VDIR_ERR_BAD_TOKEN);
        ad_vdir_changes_free(&ch);
        char *fresh = NULL;
        CHECK(ad_vdir_current_token(&v, "alice", "personal", &fresh) == AD_VDIR_OK);
        CHECK(ad_vdir_sync_since(&v, "alice", "personal", fresh, 0, &ch) == AD_VDIR_OK);
        CHECK(ch.count == 0);
        ad_vdir_changes_free(&ch);
        free(fresh);
        free(old_tok);
        ad_vdir_set_journal_keep(&v, 0);
    }

    /* paged initial sync: limit truncates and the returned token
       resumes the listing dump; the final page hands back the plain
       journal token (no ~offset suffix) */
    {
        ad_vdir_changes_t pc;
        CHECK(ad_vdir_sync_since(&v, "alice", "personal", NULL, 3, &pc) == AD_VDIR_OK);
        CHECK(pc.count == 3 && pc.truncated);
        CHECK(pc.token && strstr(pc.token, "~") != NULL);
        char *page_tok = pc.token;
        pc.token = NULL;
        ad_vdir_changes_free(&pc);
        size_t total = 3;
        int pages = 1;
        while (pages < 20) {
            ad_vdir_changes_t nc;
            CHECK(ad_vdir_sync_since(&v, "alice", "personal", page_tok, 3, &nc) == AD_VDIR_OK);
            total += nc.count;
            pages++;
            char *nt = nc.token;
            bool trunc = nc.truncated;
            nc.token = NULL;
            ad_vdir_changes_free(&nc);
            free(page_tok);
            page_tok = nt;
            if (!trunc)
                break;
        }
        CHECK(pages >= 2);
        CHECK(total >= 9);                                /* e1.ics + p0..p7 survive pruning */
        CHECK(page_tok && strstr(page_tok, "~") == NULL); /* final: plain token */
        /* the plain token resumes as an empty incremental */
        ad_vdir_changes_t ic;
        CHECK(ad_vdir_sync_since(&v, "alice", "personal", page_tok, 0, &ic) == AD_VDIR_OK);
        CHECK(ic.count == 0);
        ad_vdir_changes_free(&ic);
        /* a paged token with a wild offset resumes at the end (no crash) */
        char *wild = NULL;
        {
            /* build "<prefix>~99999" from the plain token's prefix */
            char *colon = strrchr(page_tok, ':');
            CHECK(colon != NULL);
            size_t plen = (size_t)(colon - page_tok) + 1;
            wild = malloc(plen + 16);
            CHECK(wild != NULL);
            memcpy(wild, page_tok, plen);
            strcpy(wild + plen, "9999~99999");
        }
        ad_vdir_changes_t wc;
        CHECK(ad_vdir_sync_since(&v, "alice", "personal", wild, 0, &wc) == AD_VDIR_OK);
        CHECK(wc.count == 0);
        ad_vdir_changes_free(&wc);
        free(wild);
        free(page_tok);
    }

    /* --- JSON props file: hand-written escapes + raw values --- */
    {
        /* write a props file with every JSON escape form plus raw
           (non-string) values, then read back through the API */
        char pp[1024];
        snprintf(pp, sizeof(pp), "%s/collection-root/alice/personal/.Radicale.props", dir);
        FILE *pf = fopen(pp, "w");
        CHECK(pf != NULL);
        fputs("{\"tag\":\"VCALENDAR\","
              "\"esc\":\"A\\u0042\\\"C\\\\D\\nE\\tF\","
              "\"uni\":\"caf\\u00e9 \\u20ac\","
              "\"nested\":{\"a\":[1,2,{\"b\":\"x,y\"}]},"
              "\"num\":42,\"flag\":true,\"nothing\":null}",
              pf);
        fclose(pf);
        ad_vdir_prop_entry_t *ents = NULL;
        size_t nents = 0;
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) == AD_VDIR_OK);
        CHECK(nents == 7);
        const char *esc = NULL, *uni = NULL, *nested = NULL, *num = NULL;
        for (size_t i = 0; i < nents; i++) {
            if (strcmp(ents[i].key, "esc") == 0)
                esc = ents[i].value;
            else if (strcmp(ents[i].key, "uni") == 0)
                uni = ents[i].value;
            else if (strcmp(ents[i].key, "nested") == 0)
                nested = ents[i].value;
            else if (strcmp(ents[i].key, "num") == 0)
                num = ents[i].value;
        }
        CHECK(esc && strcmp(esc, "AB\"C\\D\nE\tF") == 0);
        CHECK(uni && strcmp(uni, "caf\xc3\xa9 \xe2\x82\xac") == 0);
        CHECK(nested && strcmp(nested, "{\"a\":[1,2,{\"b\":\"x,y\"}]}") == 0);
        CHECK(num && strcmp(num, "42") == 0);
        ad_vdir_prop_entries_free(ents, nents);
        ents = NULL;
        /* malformed JSON props -> error, not a crash */
        pf = fopen(pp, "w");
        CHECK(pf != NULL);
        fputs("{\"tag\":\"VCALENDAR\",\"bad\":\"unterminated", pf);
        fclose(pf);
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) != AD_VDIR_OK);
        pf = fopen(pp, "w");
        CHECK(pf != NULL);
        fputs("{\"tag\":\"VCALENDAR\",\"bad\":\"\\u00zz\"}", pf);
        fclose(pf);
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) != AD_VDIR_OK);
        pf = fopen(pp, "w");
        CHECK(pf != NULL);
        fputs("{\"tag\":\"VCALENDAR\"} trailing-junk", pf);
        fclose(pf);
        /* trailing junk after } is tolerated by the flat parser loop end */
        int trc = ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents);
        if (trc == AD_VDIR_OK) {
            CHECK(nents == 1);
            ad_vdir_prop_entries_free(ents, nents);
            ents = NULL;
        }
        /* restore a clean props file for later steps */
        pf = fopen(pp, "w");
        CHECK(pf != NULL);
        fputs("{\"tag\":\"VCALENDAR\"}", pf);
        fclose(pf);

        /* set + remove a collection prop via the API */
        CHECK(ad_vdir_set_collection_prop(&v, "alice", "personal", "displayname", "My Cal\tTab") ==
              AD_VDIR_OK);
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) == AD_VDIR_OK);
        bool saw = false;
        for (size_t i = 0; i < nents; i++)
            if (strcmp(ents[i].key, "displayname") == 0 &&
                strcmp(ents[i].value, "My Cal\tTab") == 0)
                saw = true;
        CHECK(saw);
        ad_vdir_prop_entries_free(ents, nents);
        ents = NULL;
        CHECK(ad_vdir_set_collection_prop(&v, "alice", "personal", "displayname", NULL) ==
              AD_VDIR_OK);
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) == AD_VDIR_OK);
        saw = false;
        for (size_t i = 0; i < nents; i++)
            if (strcmp(ents[i].key, "displayname") == 0)
                saw = true;
        CHECK(!saw);
        ad_vdir_prop_entries_free(ents, nents);
        ents = NULL;
        CHECK(ad_vdir_set_collection_prop(&v, "alice", "personal", NULL, "x") ==
              AD_VDIR_ERR_INVALID);
        CHECK(ad_vdir_collection_props(&v, "alice", "nosuchcol", &ents, &nents) != AD_VDIR_OK);
    }

    /* --- sync token parser edges (direct) --- */
    {
        char *inc = NULL;
        uint64_t seq = 0, off = 0;
        CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc123:42", &inc, &seq, &off) == 0);
        CHECK(inc && strcmp(inc, "abc123") == 0 && seq == 42 && off == 0);
        free(inc);
        inc = NULL;
        CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc123:42~7", &inc, &seq, &off) == 0);
        CHECK(seq == 42 && off == 7);
        free(inc);
        inc = NULL;
        CHECK(dav_vdir_sync_token_parse(NULL, &inc, &seq, &off) == -1);
        CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc123:42", NULL, &seq, &off) == -1);
        CHECK(dav_vdir_sync_token_parse("garbage", &inc, &seq, &off) == -1);
        CHECK(dav_vdir_sync_token_parse("urn:alldav:sync::42", &inc, &seq, &off) == -1);
        CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc:notanumber", &inc, &seq, &off) == -1);
        CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc:", &inc, &seq, &off) == -1);
        CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc:42~", &inc, &seq, &off) == -1);
        CHECK(dav_vdir_sync_token_parse("urn:other:sync:abc:42", &inc, &seq, &off) == -1);
    }

    /* --- managed names, listing skips, tag defaults, open errors --- */
    {
        CHECK(ad_vdir_is_managed_name(".Radicale.props"));
        CHECK(ad_vdir_is_managed_name(".hidden"));
        CHECK(!ad_vdir_is_managed_name("visible.ics"));
        CHECK(!ad_vdir_is_managed_name(""));
        CHECK(!ad_vdir_is_managed_name(NULL));
        ad_vdir_free_str(NULL); /* NULL-safe */
        char *owned = strdup("x");
        ad_vdir_free_str(owned);
        char *et = ad_vdir_etag_for("abc", 3);
        CHECK(et &&
              strcmp(et, "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\"") ==
                  0);
        free(et);

        /* a managed-looking member file is excluded from listings */
        char mp[1024];
        snprintf(mp, sizeof(mp), "%s/collection-root/alice/personal/.hidden-member", dir);
        FILE *mf = fopen(mp, "w");
        CHECK(mf != NULL);
        fputs("secret", mf);
        fclose(mf);
        ad_vdir_listing_t ml;
        CHECK(ad_vdir_list(&v, "alice", "personal", &ml) == AD_VDIR_OK);
        for (size_t i = 0; i < ml.count; i++)
            CHECK(strcmp(ml.items[i].href, ".hidden-member") != 0);
        ad_vdir_listing_free(&ml);
        unlink(mp);

        /* collection without a tag prop -> empty tag string */
        CHECK(ad_vdir_create_collection(&v, "carol", "plain", NULL, NULL) == AD_VDIR_OK);
        char *ptag2 = NULL;
        CHECK(ad_vdir_collection_tag(&v, "carol", "plain", &ptag2) == AD_VDIR_OK);
        CHECK(ptag2 && ptag2[0] == '\0');
        free(ptag2);
        /* re-create on an existing collection updates its tag prop */
        CHECK(ad_vdir_create_collection(&v, "carol", "plain", "VCALENDAR", NULL) == AD_VDIR_OK);
        ptag2 = NULL;
        CHECK(ad_vdir_collection_tag(&v, "carol", "plain", &ptag2) == AD_VDIR_OK);
        CHECK(ptag2 && strcmp(ptag2, "VCALENDAR") == 0);
        free(ptag2);

        /* NULL/invalid argument guards */
        ad_vdir_t bad;
        CHECK(ad_vdir_open(NULL, &bad) == AD_VDIR_ERR_INVALID);
        CHECK(ad_vdir_open(dir, NULL) == AD_VDIR_ERR_INVALID);
        CHECK(ad_vdir_list(NULL, "alice", "personal", &ml) == AD_VDIR_ERR_INVALID);
        CHECK(ad_vdir_sync_since(&v, "alice", "personal", NULL, 0, NULL) == AD_VDIR_ERR_INVALID);
        CHECK(ad_vdir_current_token(&v, "alice", "personal", NULL) == AD_VDIR_ERR_INVALID);
        CHECK(ad_vdir_write(&v, "alice", "personal", ".hidden", "x", 1, NULL) ==
              AD_VDIR_ERR_INVALID);
        CHECK(ad_vdir_delete(&v, "alice", "personal", "nope.ics") == AD_VDIR_ERR_NOTFOUND);
    }

    /* cross-user isolation smoke */
    CHECK(ad_vdir_create_collection(&v, "bob", "work", "VADDRESSBOOK", NULL) == AD_VDIR_OK);
    ad_vdir_listing_t bl;
    CHECK(ad_vdir_list(&v, "bob", "work", &bl) == AD_VDIR_OK);
    CHECK(bl.count == 0);
    ad_vdir_listing_free(&bl);

    /* --- error-path tranche: JSON parse edges, IO failures,
       manual journal replay, token/incarnation edges --- */
    {
        char pf[1024];
        ad_vdir_prop_entry_t *ents = NULL;
        size_t nents = 0;

        /* JSON: remaining escape forms round-trip through the parser */
        snprintf(pf, sizeof(pf), "%s/collection-root/alice/personal/.Radicale.props", dir);
        FILE *f = fopen(pf, "w");
        CHECK(f != NULL);
        fputs("{\"tag\":\"VCALENDAR\","
              "\"esc2\":\"a\\/b\\bc\\fd\\re\","
              "\"\":1,"
              "\"arr\":[\"a\\\"b\",1],"
              "\"ctl\":\"x\\u0001y\"}",
              f);
        fclose(f);
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) == AD_VDIR_OK);
        const char *esc2 = NULL, *arr_v = NULL, *ctl = NULL;
        bool saw_empty_key = false;
        for (size_t i = 0; i < nents; i++) {
            if (strcmp(ents[i].key, "esc2") == 0)
                esc2 = ents[i].value;
            else if (strcmp(ents[i].key, "arr") == 0)
                arr_v = ents[i].value;
            else if (strcmp(ents[i].key, "ctl") == 0)
                ctl = ents[i].value;
            else if (ents[i].key[0] == '\0')
                saw_empty_key = true;
        }
        CHECK(esc2 && strcmp(esc2, "a/b\bc\f"
                                   "d\re") == 0);
        CHECK(arr_v && strcmp(arr_v, "[\"a\\\"b\",1]") == 0);
        CHECK(ctl && strcmp(ctl, "x\x01"
                                 "y") == 0);
        CHECK(saw_empty_key);
        ad_vdir_prop_entries_free(ents, nents);
        ents = NULL;
        nents = 0;
        /* malformed variants are errors, not crashes */
        static const char *bads[] = {
            "{\"tag\":\"VCALENDAR\",\"k\" 1}",          /* missing colon */
            "{\"tag\":\"VCALENDAR\",\"k\":\"bad\\q\"}", /* bad escape */
            "{\"tag\":\"VCALENDAR\",\"k\":\"ends\\",    /* escape at EOF */
            "{\"tag\":\"VCALENDAR\",\"k\":[1,2}",       /* unbalanced raw */
            "\"not-an-object\"",
        };
        for (size_t i = 0; i < sizeof(bads) / sizeof(bads[0]); i++) {
            f = fopen(pf, "w");
            CHECK(f != NULL);
            fputs(bads[i], f);
            fclose(f);
            CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) != AD_VDIR_OK);
        }
        /* empty object / empty value / trailing ws parse fine */
        f = fopen(pf, "w");
        CHECK(f != NULL);
        fputs("  {  }  ", f);
        fclose(f);
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) == AD_VDIR_OK);
        CHECK(nents == 0);
        ad_vdir_prop_entries_free(ents, nents);
        ents = NULL;
        nents = 0;
        f = fopen(pf, "w");
        CHECK(f != NULL);
        fputs("{\"tag\":\"VCALENDAR\",\"k\":}", f);
        fclose(f);
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) == AD_VDIR_OK);
        bool saw_k = false;
        for (size_t i = 0; i < nents; i++)
            if (strcmp(ents[i].key, "k") == 0 && !ents[i].is_string && ents[i].value[0] == '\0')
                saw_k = true;
        CHECK(saw_k);
        ad_vdir_prop_entries_free(ents, nents);
        ents = NULL;
        nents = 0;
        /* unreadable props file -> IO error (skipped as root);
           malformed -> IO on set */
        if (geteuid() != 0) {
            CHECK(chmod(pf, 0000) == 0);
            CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) ==
                  AD_VDIR_ERR_IO);
            CHECK(ad_vdir_set_collection_prop(&v, "alice", "personal", "x", "y") == AD_VDIR_ERR_IO);
            CHECK(chmod(pf, 0644) == 0);
        }
        f = fopen(pf, "w");
        CHECK(f != NULL);
        fputs("{\"tag\":\"VCALENDAR\",\"k\":\"unterminated", f);
        fclose(f);
        CHECK(ad_vdir_set_collection_prop(&v, "alice", "personal", "x", "y") == AD_VDIR_ERR_IO);
        /* restore clean props, then control-char escaping on save */
        f = fopen(pf, "w");
        CHECK(f != NULL);
        fputs("{\"tag\":\"VCALENDAR\"}", f);
        fclose(f);
        CHECK(ad_vdir_set_collection_prop(&v, "alice", "personal", "ctl",
                                          "a\x01"
                                          "b\x08"
                                          "c") == AD_VDIR_OK);
        CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) == AD_VDIR_OK);
        saw_k = false;
        for (size_t i = 0; i < nents; i++)
            if (strcmp(ents[i].key, "ctl") == 0 && strcmp(ents[i].value, "a\x01"
                                                                         "b\x08"
                                                                         "c") == 0)
                saw_k = true;
        CHECK(saw_k);
        ad_vdir_prop_entries_free(ents, nents);
        ents = NULL;
        nents = 0;
        /* raw (non-string) values survive a rewrite cycle verbatim */
        f = fopen(pf, "w");
        CHECK(f != NULL);
        fputs("{\"tag\":\"VCALENDAR\",\"num\":42}", f);
        fclose(f);
        CHECK(ad_vdir_set_collection_prop(&v, "alice", "personal", "displayname", "D") ==
              AD_VDIR_OK);
        {
            /* the rewritten file still carries the raw numeric value */
            FILE *rf = fopen(pf, "r");
            CHECK(rf != NULL);
            char rawbuf[1024];
            size_t rn = fread(rawbuf, 1, sizeof(rawbuf) - 1, rf);
            rawbuf[rn] = '\0';
            fclose(rf);
            CHECK(strstr(rawbuf, "\"num\":42") != NULL);
        }
        /* props path is a directory -> IO */
        {
            char dp[1024];
            snprintf(dp, sizeof(dp), "%s/collection-root/alice/personal/.Radicale.props", dir);
            unlink(dp);
            CHECK(mkdir(dp, 0755) == 0);
            CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, &nents) ==
                  AD_VDIR_ERR_IO);
            CHECK(rmdir(dp) == 0);
            f = fopen(pf, "w");
            CHECK(f != NULL);
            fputs("{\"tag\":\"VCALENDAR\"}", f);
            fclose(f);
        }
        ad_vdir_prop_entries_free(NULL, 0);
        ad_vdir_prop_entries_free(NULL, 4);

        /* argument guards across the API */
        {
            ad_vdir_listing_t ml2;
            ad_buf_t bb;
            ad_buf_init(&bb);
            CHECK(ad_vdir_collection_props(NULL, "alice", "personal", &ents, &nents) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_collection_props(&v, NULL, "personal", &ents, &nents) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_collection_props(&v, "alice", NULL, &ents, &nents) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_collection_props(&v, "alice", "personal", NULL, &nents) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_collection_props(&v, "alice", "personal", &ents, NULL) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_set_collection_prop(NULL, "alice", "personal", "k", "v") ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_collection_tag(&v, "alice", "personal", NULL) == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_collection_tag(&v, "../bad", "personal", (char **)&ents) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_list(&v, "alice", "a/b", &ml2) == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_list(&v, "alice", "nosuchcol", &ml2) == AD_VDIR_ERR_NOTFOUND);
            CHECK(ad_vdir_read(NULL, "alice", "personal", "e1.ics", &bb, NULL, NULL) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_read(&v, "alice", "personal", "a/b.ics", &bb, NULL, NULL) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_read(&v, "alice", "personal", ".e1.ics", &bb, NULL, NULL) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_write(&v, "alice", "personal", "a/b.ics", "x", 1, NULL) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_write(&v, "alice", "personal", "x.ics", NULL, 0, NULL) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_write(&v, "alice", "nosuchcol", "x.ics", "x", 1, NULL) ==
                  AD_VDIR_ERR_NOTFOUND);
            CHECK(ad_vdir_delete(NULL, "alice", "personal", "e1.ics") == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_delete(&v, "alice", "personal", "a/b.ics") == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_current_token(&v, "alice", "nosuchcol", (char **)&ents) ==
                  AD_VDIR_ERR_NOTFOUND);
            CHECK(ad_vdir_sync_since(NULL, "alice", "personal", NULL, 0, &ch) ==
                  AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_sync_since(&v, NULL, "personal", NULL, 0, &ch) == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_sync_since(&v, "alice", NULL, NULL, 0, &ch) == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_sync_since(&v, "alice", "nosuchcol", NULL, 0, &ch) ==
                  AD_VDIR_ERR_NOTFOUND);
            CHECK(ad_vdir_create_collection(NULL, "alice", "c", NULL, NULL) == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_create_collection(&v, NULL, "c", NULL, NULL) == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_create_collection(&v, "alice", NULL, NULL, NULL) == AD_VDIR_ERR_INVALID);
            ad_buf_free(&bb);
            ad_vdir_close(NULL);
            ad_vdir_changes_free(NULL);
            ad_vdir_listing_free(NULL);
            /* VSUBSCRIBED is an accepted tag */
            CHECK(ad_vdir_create_collection(&v, "alice", "sub1", "VSUBSCRIBED", NULL) ==
                  AD_VDIR_OK);
            char *stag = NULL;
            CHECK(ad_vdir_collection_tag(&v, "alice", "sub1", &stag) == AD_VDIR_OK);
            CHECK(stag && strcmp(stag, "VSUBSCRIBED") == 0);
            free(stag);
            /* extra pairs merging a raw numeric value */
            CHECK(ad_vdir_create_collection(&v, "alice", "sub2", "VCALENDAR",
                                            "\"num\":42,\"str\":\"v\"") == AD_VDIR_OK);
            ents = NULL;
            nents = 0;
            CHECK(ad_vdir_collection_props(&v, "alice", "sub2", &ents, &nents) == AD_VDIR_OK);
            bool saw_num = false, saw_str = false;
            for (size_t i = 0; i < nents; i++) {
                if (strcmp(ents[i].key, "num") == 0 && strcmp(ents[i].value, "42") == 0 &&
                    !ents[i].is_string)
                    saw_num = true;
                if (strcmp(ents[i].key, "str") == 0 && strcmp(ents[i].value, "v") == 0 &&
                    ents[i].is_string)
                    saw_str = true;
            }
            CHECK(saw_num && saw_str);
            ad_vdir_prop_entries_free(ents, nents);
            ents = NULL;
            nents = 0;
            /* malformed extra pairs are ignored, creation succeeds */
            CHECK(ad_vdir_create_collection(&v, "alice", "sub3", "VCALENDAR", "not json pairs") ==
                  AD_VDIR_OK);
        }

        /* open errors: empty root, file-as-root, lock file best-effort */
        {
            ad_vdir_t tv;
            CHECK(ad_vdir_open("", &tv) == AD_VDIR_ERR_IO);
            char fp[1024];
            snprintf(fp, sizeof(fp), "%s/plainfile2", dir);
            FILE *ff = fopen(fp, "w");
            CHECK(ff != NULL);
            fclose(ff);
            CHECK(ad_vdir_open(fp, &tv) == AD_VDIR_ERR_IO);
            unlink(fp);
            /* root exists (collection-root present) but is read-only:
               the .Radicale.lock creation is best-effort and skipped
               (the open itself succeeds either way; the mode only
               matters for the lock create, so guard the whole shape
               as root where the lock would be created) */
            char ro[1024];
            snprintf(ro, sizeof(ro), "%s/roroot", dir);
            char sub[1100];
            snprintf(sub, sizeof(sub), "%s/collection-root", ro);
            CHECK(mkdir(ro, 0755) == 0);
            CHECK(mkdir(sub, 0755) == 0);
            if (geteuid() != 0)
                CHECK(chmod(ro, 0555) == 0);
            CHECK(ad_vdir_open(ro, &tv) == AD_VDIR_OK);
            ad_vdir_close(&tv);
            if (geteuid() != 0)
                CHECK(chmod(ro, 0755) == 0);
            rm_rf(ro);
            /* over-long root: mkdir_p refuses */
            static char longroot[4200];
            memset(longroot, 'a', sizeof(longroot) - 1);
            longroot[0] = '/';
            longroot[sizeof(longroot) - 1] = '\0';
            CHECK(ad_vdir_open(longroot, &tv) == AD_VDIR_ERR_IO);
        }

        /* create_collection IO failures: RO user dir, RO coll dir
           (both skipped as root), malformed pre-existing props,
           RO save target */
        {
            char cdirpath[1024], collpath[1024];
            snprintf(cdirpath, sizeof(cdirpath), "%s/collection-root/alice", dir);
            if (geteuid() != 0) {
                CHECK(chmod(cdirpath, 0555) == 0);
                CHECK(ad_vdir_create_collection(&v, "alice", "ro1", "VCALENDAR", NULL) ==
                      AD_VDIR_ERR_IO);
                CHECK(chmod(cdirpath, 0755) == 0);
            }
            CHECK(snprintf(collpath, sizeof(collpath), "%s/rodir", cdirpath) <
                  (int)sizeof(collpath));
            CHECK(mkdir(collpath, 0755) == 0);
            if (geteuid() != 0) {
                CHECK(chmod(collpath, 0555) == 0);
                CHECK(ad_vdir_create_collection(&v, "alice", "rodir", "VCALENDAR", NULL) ==
                      AD_VDIR_ERR_IO);
                CHECK(chmod(collpath, 0755) == 0);
            }
            /* malformed props already in place */
            CHECK(snprintf(collpath, sizeof(collpath), "%s/badprops/.Radicale.props", cdirpath) <
                  (int)sizeof(collpath));
            {
                char dd[1024];
                CHECK(snprintf(dd, sizeof(dd), "%s/badprops", cdirpath) < (int)sizeof(dd));
                CHECK(mkdir(dd, 0755) == 0);
                FILE *bf = fopen(collpath, "w");
                CHECK(bf != NULL);
                fputs("{\"tag\":", bf);
                fclose(bf);
            }
            CHECK(ad_vdir_create_collection(&v, "alice", "badprops", "VCALENDAR", NULL) ==
                  AD_VDIR_ERR_IO);
        }

        /* list skips subdirectories; unreadable member gets "" etag */
        {
            char pdir[1024];
            snprintf(pdir, sizeof(pdir), "%s/collection-root/alice/personal/subdir", dir);
            CHECK(mkdir(pdir, 0755) == 0);
            ad_vdir_listing_t ml3;
            CHECK(ad_vdir_list(&v, "alice", "personal", &ml3) == AD_VDIR_OK);
            for (size_t i = 0; i < ml3.count; i++)
                CHECK(strcmp(ml3.items[i].href, "subdir") != 0);
            ad_vdir_listing_free(&ml3);
            /* collection path that is a regular file -> IO on list */
            char fpath[1024];
            snprintf(fpath, sizeof(fpath), "%s/collection-root/alice/afile", dir);
            FILE *ff = fopen(fpath, "w");
            CHECK(ff != NULL);
            fclose(ff);
            CHECK(ad_vdir_list(&v, "alice", "afile", &ml3) == AD_VDIR_ERR_IO);
            unlink(fpath);
            /* unreadable member: listed with the empty etag fallback
               (skipped as root) */
            char *e1tag = NULL;
            CHECK(ad_vdir_write(&v, "alice", "personal", "noperm.ics", "zz", 2, &e1tag) ==
                  AD_VDIR_OK);
            free(e1tag);
            char mp2[1024];
            snprintf(mp2, sizeof(mp2), "%s/collection-root/alice/personal/noperm.ics", dir);
            if (geteuid() != 0) {
                CHECK(chmod(mp2, 0000) == 0);
                CHECK(ad_vdir_list(&v, "alice", "personal", &ml3) == AD_VDIR_OK);
                bool saw_np = false;
                for (size_t i = 0; i < ml3.count; i++)
                    if (strcmp(ml3.items[i].href, "noperm.ics") == 0) {
                        saw_np = true;
                        CHECK(strcmp(ml3.items[i].etag, "\"\"") == 0);
                        CHECK(ml3.items[i].size == 2);
                    }
                CHECK(saw_np);
                ad_vdir_listing_free(&ml3);
                CHECK(chmod(mp2, 0644) == 0);
                /* read of the unreadable member -> IO (not NOTFOUND) */
                CHECK(chmod(mp2, 0000) == 0);
                ad_buf_t nb;
                ad_buf_init(&nb);
                CHECK(ad_vdir_read(&v, "alice", "personal", "noperm.ics", &nb, NULL, NULL) ==
                      AD_VDIR_ERR_IO);
                ad_buf_free(&nb);
                CHECK(chmod(mp2, 0644) == 0);
            }
            /* read of a directory member -> IO */
            char dp2[1024];
            snprintf(dp2, sizeof(dp2), "%s/collection-root/alice/personal/d.ics", dir);
            CHECK(mkdir(dp2, 0755) == 0);
            ad_buf_t nb;
            ad_buf_init(&nb);
            CHECK(ad_vdir_read(&v, "alice", "personal", "d.ics", &nb, NULL, NULL) ==
                  AD_VDIR_ERR_IO);
            ad_buf_free(&nb);
        }

        /* write IO failures: RO collection dir (skipped as root),
           dir-as-member rename, unreadable props at seq-bump reload,
           long href tmpname */
        {
            char cdirpath[1024];
            snprintf(cdirpath, sizeof(cdirpath), "%s/collection-root/alice/personal", dir);
            if (geteuid() != 0) {
                CHECK(chmod(cdirpath, 0555) == 0);
                CHECK(ad_vdir_write(&v, "alice", "personal", "ro.ics", "x", 1, NULL) ==
                      AD_VDIR_ERR_IO);
                CHECK(chmod(cdirpath, 0755) == 0);
            }
            /* member name collides with an existing directory -> rename fails */
            char dp3[1024];
            CHECK(snprintf(dp3, sizeof(dp3), "%s/collide.ics", cdirpath) < (int)sizeof(dp3));
            CHECK(mkdir(dp3, 0755) == 0);
            CHECK(ad_vdir_write(&v, "alice", "personal", "collide.ics", "x", 1, NULL) ==
                  AD_VDIR_ERR_IO);
            /* props unreadable at reload: member write lands, seq bump fails
               (skipped as root) */
            char pp3[1024];
            CHECK(snprintf(pp3, sizeof(pp3), "%s/.Radicale.props", cdirpath) < (int)sizeof(pp3));
            if (geteuid() != 0) {
                CHECK(chmod(pp3, 0000) == 0);
                CHECK(ad_vdir_write(&v, "alice", "personal", "landed.ics", "x", 1, NULL) ==
                      AD_VDIR_ERR_IO);
                CHECK(chmod(pp3, 0644) == 0);
                ad_buf_t lb;
                ad_buf_init(&lb);
                CHECK(ad_vdir_read(&v, "alice", "personal", "landed.ics", &lb, NULL, NULL) ==
                      AD_VDIR_OK);
                ad_buf_free(&lb);
            }
            ad_buf_t lb;
            ad_buf_init(&lb);
            /* long href (250 chars): tmp name truncates, write still works */
            char longhref[251];
            memset(longhref, 'h', 246);
            memcpy(longhref + 246, ".ics", 5);
            CHECK(ad_vdir_write(&v, "alice", "personal", longhref, "x", 1, NULL) == AD_VDIR_OK);
            ad_buf_init(&lb);
            CHECK(ad_vdir_read(&v, "alice", "personal", longhref, &lb, NULL, NULL) == AD_VDIR_OK);
            ad_buf_free(&lb);
            CHECK(ad_vdir_delete(&v, "alice", "personal", longhref) == AD_VDIR_OK);
            /* delete with malformed props: unlink still succeeds */
            {
                FILE *bf = fopen(pp3, "w");
                CHECK(bf != NULL);
                fputs("{\"broken\":", bf);
                fclose(bf);
            }
            CHECK(ad_vdir_write(&v, "alice", "personal", "willdel.ics", "x", 1, NULL) ==
                  AD_VDIR_ERR_IO); /* reload fails first, member landed */
        }

        /* journal read tolerance: hand-written history files with
           junk lines, duplicate seqs, out-of-order entries --- */
        {
            CHECK(ad_vdir_create_collection(&v, "alice", "manual", "VCALENDAR", NULL) ==
                  AD_VDIR_OK);
            char hdir[1024];
            snprintf(hdir, sizeof(hdir), "%s/collection-root/alice/manual/.Radicale.cache/history",
                     dir);
            {
                char cmd[1400];
                snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", hdir);
                CHECK(system(cmd) == 0);
            }
            char hp[1100];
            FILE *hf;
            snprintf(hp, sizeof(hp), "%s/a.ics", hdir);
            hf = fopen(hp, "w");
            CHECK(hf != NULL);
            fputs("5\ta.ics\t\"ea5\"\n1\ta.ics\t\"ea1\"\n", hf);
            fclose(hf);
            snprintf(hp, sizeof(hp), "%s/b.ics", hdir);
            hf = fopen(hp, "w");
            CHECK(hf != NULL);
            fputs("garbage-no-tabs\n5\tb.ics\t\"eb5\"\n9\tonly-two-fields\n", hf);
            fclose(hf);
            /* members on disk so the full sync lists them */
            CHECK(ad_vdir_write(&v, "alice", "manual", "a.ics", "A", 1, NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v, "alice", "manual", "b.ics", "B", 1, NULL) == AD_VDIR_OK);
            /* NOTE: the two API writes appended seq 1,2 entries after
               our hand-written ones; journal now holds seqs {5,1,5,1,2} */
            ad_vdir_changes_t mc;
            CHECK(ad_vdir_sync_since(&v, "alice", "manual", NULL, 0, &mc) == AD_VDIR_OK);
            CHECK(mc.count == 2);
            ad_vdir_changes_free(&mc);
            /* hand-craft an incremental token at seq 0 from the
               collection incarnation */
            char *ctok = NULL;
            CHECK(ad_vdir_current_token(&v, "alice", "manual", &ctok) == AD_VDIR_OK);
            char *inc = NULL;
            uint64_t hseq = 0, hoff = 0;
            CHECK(dav_vdir_sync_token_parse(ctok, &inc, &hseq, &hoff) == 0);
            char tok0buf[512];
            snprintf(tok0buf, sizeof(tok0buf), "urn:alldav:sync:%s:0", inc);
            /* unreadable journal file is skipped silently
               (skipped as root) */
            snprintf(hp, sizeof(hp), "%s/b.ics", hdir);
            if (geteuid() != 0) {
                CHECK(chmod(hp, 0000) == 0);
                CHECK(ad_vdir_sync_since(&v, "alice", "manual", tok0buf, 0, &mc) == AD_VDIR_OK);
                bool saw_a = false, saw_b = false;
                for (size_t i = 0; i < mc.count; i++) {
                    if (strcmp(mc.items[i].href, "a.ics") == 0)
                        saw_a = true;
                    if (strcmp(mc.items[i].href, "b.ics") == 0)
                        saw_b = true;
                }
                CHECK(saw_a);  /* a.ics entries replayed */
                CHECK(!saw_b); /* b.ics journal unreadable -> skipped */
                CHECK(chmod(hp, 0644) == 0);
                ad_vdir_changes_free(&mc);
            }
            CHECK(ad_vdir_sync_since(&v, "alice", "manual", tok0buf, 0, &mc) == AD_VDIR_OK);
            bool saw_a = false, saw_b = false;
            size_t cnt = mc.count;
            for (size_t i = 0; i < mc.count; i++) {
                if (strcmp(mc.items[i].href, "a.ics") == 0)
                    saw_a = true;
                if (strcmp(mc.items[i].href, "b.ics") == 0)
                    saw_b = true;
            }
            CHECK(cnt == 2 && saw_a && saw_b);
            ad_vdir_changes_free(&mc);
            /* token with seq beyond the journal head -> BAD_TOKEN */
            char farbuf[512];
            snprintf(farbuf, sizeof(farbuf), "urn:alldav:sync:%s:999999", inc);
            CHECK(ad_vdir_sync_since(&v, "alice", "manual", farbuf, 0, &mc) ==
                  AD_VDIR_ERR_BAD_TOKEN);
            ad_vdir_changes_free(&mc);
            free(inc);
            free(ctok);
            /* empty token string means full sync */
            CHECK(ad_vdir_sync_since(&v, "alice", "manual", "", 0, &mc) == AD_VDIR_OK);
            CHECK(mc.count == 2);
            ad_vdir_changes_free(&mc);
            /* token parser tilde edges */
            {
                char *i2 = NULL;
                uint64_t sq = 0, of = 0;
                CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc:42~x", &i2, &sq, &of) == -1);
                CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc:42~1x", &i2, &sq, &of) == -1);
                CHECK(dav_vdir_sync_token_parse("urn:alldav:sync:abc:42~7", &i2, &sq, NULL) == 0);
                free(i2);
            }
        }

        /* incarnation edges: numeric (non-string) incarnation,
           missing seq, mint-on-first-sync */
        {
            char incdir[1024], incprops[1100];
            snprintf(incdir, sizeof(incdir), "%s/collection-root/alice/inc1", dir);
            {
                char cmd[1400];
                snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", incdir);
                CHECK(system(cmd) == 0);
            }
            snprintf(incprops, sizeof(incprops), "%s/.Radicale.props", incdir);
            FILE *ef = fopen(incprops, "w");
            CHECK(ef != NULL);
            fputs("{\"tag\":\"VCALENDAR\",\"alldav-incarnation\":123}", ef);
            fclose(ef);
            /* token sync against a non-string incarnation: refused */
            ad_vdir_changes_t ic2;
            CHECK(ad_vdir_sync_since(&v, "alice", "inc1", "urn:alldav:sync:123:0", 0, &ic2) ==
                  AD_VDIR_ERR_BAD_TOKEN);
            ad_vdir_changes_free(&ic2);
            /* full sync mints a real incarnation and issues a token */
            CHECK(ad_vdir_sync_since(&v, "alice", "inc1", NULL, 0, &ic2) == AD_VDIR_OK);
            CHECK(ic2.token != NULL);
            char *minted_inc = NULL;
            uint64_t ms = 0, mo = 0;
            CHECK(dav_vdir_sync_token_parse(ic2.token, &minted_inc, &ms, &mo) == 0);
            CHECK(minted_inc && strcmp(minted_inc, "123") != 0);
            free(minted_inc);
            ad_vdir_changes_free(&ic2);
            /* current_token on a props file with incarnation but no seq */
            ef = fopen(incprops, "w");
            CHECK(ef != NULL);
            fputs("{\"tag\":\"VCALENDAR\",\"alldav-incarnation\":\"fixedinc\"}", ef);
            fclose(ef);
            char *ftok = NULL;
            CHECK(ad_vdir_current_token(&v, "alice", "inc1", &ftok) == AD_VDIR_OK);
            CHECK(ftok && strcmp(ftok, "urn:alldav:sync:fixedinc:0") == 0);
            free(ftok);
            /* seq prop absent: first write bumps from 0 to 1 */
            CHECK(ad_vdir_write(&v, "alice", "inc1", "gone.ics", "x", 1, NULL) == AD_VDIR_OK);
            /* delete with malformed props: the unlink still succeeds
               (the journal bump is skipped when props fail to load) */
            ef = fopen(incprops, "w");
            CHECK(ef != NULL);
            fputs("{\"tag\":\"VCALENDAR\",\"alldav-incarnation\":\"fixedinc\"", ef);
            fclose(ef);
            CHECK(ad_vdir_delete(&v, "alice", "inc1", "gone.ics") == AD_VDIR_OK);
            ad_buf_t db2;
            ad_buf_init(&db2);
            CHECK(ad_vdir_read(&v, "alice", "inc1", "gone.ics", &db2, NULL, NULL) ==
                  AD_VDIR_ERR_NOTFOUND);
            ad_buf_free(&db2);
        }

        /* journal_append IO tolerance: history dir is a file /
           read-only - writes still succeed, entries just missing */
        {
            CHECK(ad_vdir_create_collection(&v, "alice", "jfail", "VCALENDAR", NULL) == AD_VDIR_OK);
            char cachef[1024];
            snprintf(cachef, sizeof(cachef), "%s/collection-root/alice/jfail/.Radicale.cache", dir);
            FILE *cf = fopen(cachef, "w");
            CHECK(cf != NULL);
            fclose(cf);
            char *fetag = NULL;
            CHECK(ad_vdir_write(&v, "alice", "jfail", "j1.ics", "x", 1, &fetag) == AD_VDIR_OK);
            free(fetag);
            /* incremental from seq 0 sees nothing (append failed) */
            char *jtok = NULL;
            CHECK(ad_vdir_current_token(&v, "alice", "jfail", &jtok) == AD_VDIR_OK);
            char *jinc = NULL;
            uint64_t js = 0, jo = 0;
            CHECK(dav_vdir_sync_token_parse(jtok, &jinc, &js, &jo) == 0);
            char jbuf[512];
            snprintf(jbuf, sizeof(jbuf), "urn:alldav:sync:%s:0", jinc);
            ad_vdir_changes_t jc;
            CHECK(ad_vdir_sync_since(&v, "alice", "jfail", jbuf, 0, &jc) == AD_VDIR_OK);
            CHECK(jc.count == 0);
            ad_vdir_changes_free(&jc);
            free(jinc);
            free(jtok);
            /* and prune tolerates a read-only history dir */
            unlink(cachef);
            {
                char cmd[1400];
                char hd[1100];
                snprintf(hd, sizeof(hd), "%s/history", cachef);
                snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", hd);
                CHECK(system(cmd) == 0);
                ad_vdir_set_journal_keep(&v, 1);
                for (int i = 0; i < 5; i++) {
                    char nm[32];
                    snprintf(nm, sizeof(nm), "jp%d.ics", i);
                    CHECK(ad_vdir_write(&v, "alice", "jfail", nm, "x", 1, NULL) == AD_VDIR_OK);
                }
                /* journal files now hold entries; make the dir
                   read-only so prune rewrites fail silently
                   (skipped as root) */
                if (geteuid() != 0) {
                    CHECK(chmod(hd, 0555) == 0);
                    ad_vdir_changes_t pc2;
                    /* triggers maybe_prune; tmp writes fail silently */
                    CHECK(ad_vdir_sync_since(&v, "alice", "jfail", NULL, 0, &pc2) == AD_VDIR_OK);
                    ad_vdir_changes_free(&pc2);
                    CHECK(chmod(hd, 0755) == 0);
                }
                ad_vdir_set_journal_keep(&v, 0);
            }
        }
    }

    free(tok0);
    free(tok1);
    free(tok2);
    ad_vdir_close(&v);
    rm_rf(dir);

    /* ---- vdir edge tranche: corrupt props JSON, journal/token
       edges, purge/prune paths, fault injection ---- */
    {
        char tmpl2[] = "/tmp/alldav-vfx-XXXXXX";
        char *dir2 = mkdtemp(tmpl2);
        CHECK(dir2 != NULL);
        ad_vdir_t v2;
        CHECK(ad_vdir_open(dir2, &v2) == AD_VDIR_OK);
        CHECK(ad_vdir_create_collection(&v2, "alice", "jp", "VCALENDAR", NULL) == AD_VDIR_OK);
        char pp2[1024];
        int wn = snprintf(pp2, sizeof(pp2), "%s/collection-root/alice/jp/.Radicale.props", dir2);
        CHECK(wn >= 0 && wn < (int)sizeof(pp2));

        /* uppercase hex digits in a \u escape decode to UTF-8 */
        {
            FILE *f = fopen(pp2, "w");
            CHECK(f != NULL);
            fputs("{\"k\":\"\\u00ABx\"}", f);
            fclose(f);
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_vdir_collection_props(&v2, "alice", "jp", &ents, &nents) == AD_VDIR_OK);
            CHECK(nents == 1);
            CHECK((unsigned char)ents[0].value[0] == 0xC2 &&
                  (unsigned char)ents[0].value[1] == 0xAB && ents[0].value[2] == 'x');
            ad_vdir_prop_entries_free(ents, nents);
        }
        /* unterminated string value is an IO error */
        {
            FILE *f = fopen(pp2, "w");
            CHECK(f != NULL);
            fputs("{\"k\":\"abc", f);
            fclose(f);
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_vdir_collection_props(&v2, "alice", "jp", &ents, &nents) == AD_VDIR_ERR_IO);
            CHECK(ents == NULL);
        }
        /* raw value running to EOF inside nested braces */
        {
            FILE *f = fopen(pp2, "w");
            CHECK(f != NULL);
            fputs("{\"k\":{\"a\":1", f);
            fclose(f);
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_vdir_collection_props(&v2, "alice", "jp", &ents, &nents) == AD_VDIR_ERR_IO);
        }
        /* whitespace before keys/commas is valid JSON (Radicale
           writes ", " separators): raw value capture trims, and
           the loop-top skipws reaches the next key */
        {
            FILE *f = fopen(pp2, "w");
            CHECK(f != NULL);
            fputs("{\"k\":123 , \"j\":2}", f);
            fclose(f);
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_vdir_collection_props(&v2, "alice", "jp", &ents, &nents) == AD_VDIR_OK);
            CHECK(nents == 2);
            CHECK(strcmp(ents[0].key, "k") == 0 && strcmp(ents[0].value, "123") == 0);
            CHECK(strcmp(ents[1].key, "j") == 0 && strcmp(ents[1].value, "2") == 0);
            ad_vdir_prop_entries_free(ents, nents);
        }
        /* Radicale-shaped file: ", " separators and namespaced keys
           load verbatim (round-trip contract) */
        {
            FILE *f = fopen(pp2, "w");
            CHECK(f != NULL);
            fputs("{\"D:displayname\": \"Personal\", \"ICAL:calendar-color\": \"#63DA38\", "
                  "\"tag\": \"VCALENDAR\"}",
                  f);
            fclose(f);
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_vdir_collection_props(&v2, "alice", "jp", &ents, &nents) == AD_VDIR_OK);
            CHECK(nents == 3);
            CHECK(strcmp(ents[0].key, "D:displayname") == 0);
            CHECK(strcmp(ents[1].key, "ICAL:calendar-color") == 0);
            ad_vdir_prop_entries_free(ents, nents);
        }
        /* empty props file loads as zero props */
        {
            FILE *f = fopen(pp2, "w");
            CHECK(f != NULL);
            fclose(f);
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_vdir_collection_props(&v2, "alice", "jp", &ents, &nents) == AD_VDIR_OK);
            CHECK(nents == 0);
            ad_vdir_prop_entries_free(ents, nents);
        }
        /* props path replaced by a directory: every load fails IO */
        {
            char cmd[2200];
            snprintf(cmd, sizeof(cmd), "rm '%s' && mkdir '%s'", pp2, pp2);
            CHECK(system(cmd) == 0);
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_vdir_collection_props(&v2, "alice", "jp", &ents, &nents) == AD_VDIR_ERR_IO);
            char *tag2 = NULL;
            CHECK(ad_vdir_collection_tag(&v2, "alice", "jp", &tag2) == AD_VDIR_ERR_IO);
            CHECK(tag2 == NULL);
            char *tok = NULL;
            CHECK(ad_vdir_current_token(&v2, "alice", "jp", &tok) == AD_VDIR_ERR_IO);
            CHECK(tok == NULL);
            CHECK(ad_vdir_create_collection(&v2, "alice", "jp", "VCALENDAR", NULL) ==
                  AD_VDIR_ERR_IO);
            snprintf(cmd, sizeof(cmd), "rmdir '%s'", pp2);
            CHECK(system(cmd) == 0);
        }
        /* collection dir without a props file: tag2 reads as "" */
        {
            char cmd[1200];
            snprintf(cmd, sizeof(cmd), "mkdir -p '%s/collection-root/alice/noprops'", dir2);
            CHECK(system(cmd) == 0);
            char *tag2 = NULL;
            CHECK(ad_vdir_collection_tag(&v2, "alice", "noprops", &tag2) == AD_VDIR_OK);
            CHECK(tag2 != NULL && tag2[0] == '\0');
            free(tag2);
        }
        /* invalid uid passes through read/write/delete/props */
        {
            ad_buf_t bb;
            ad_buf_init(&bb);
            CHECK(ad_vdir_read(&v2, "..", "jp", "a.ics", &bb, NULL, NULL) == AD_VDIR_ERR_INVALID);
            ad_buf_free(&bb);
            CHECK(ad_vdir_write(&v2, "..", "jp", "a.ics", "A", 1, NULL) == AD_VDIR_ERR_INVALID);
            CHECK(ad_vdir_delete(&v2, "..", "jp", "a.ics") == AD_VDIR_ERR_INVALID);
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            CHECK(ad_vdir_collection_props(&v2, "..", "jp", &ents, &nents) == AD_VDIR_ERR_INVALID);
        }
        /* full sync of a nonexistent collection: NOTFOUND */
        {
            ad_vdir_changes_t ch2;
            memset(&ch2, 0, sizeof(ch2));
            CHECK(ad_vdir_sync_since(&v2, "alice", "ghost", "", 0, &ch2) == AD_VDIR_ERR_NOTFOUND);
            ad_vdir_changes_free(&ch2);
        }
        /* current_token mints (and persists) an incarnation for a
           legacy props file that lacks one */
        {
            FILE *f = fopen(pp2, "w");
            CHECK(f != NULL);
            fputs("{\"tag2\":\"VCALENDAR\"}", f);
            fclose(f);
            char *tok = NULL;
            CHECK(ad_vdir_current_token(&v2, "alice", "jp", &tok) == AD_VDIR_OK);
            CHECK(tok != NULL && strncmp(tok, "urn:alldav:sync:", 16) == 0);
            free(tok);
            /* incarnation persisted to disk */
            FILE *g = fopen(pp2, "r");
            CHECK(g != NULL);
            char buf[512];
            size_t nr = fread(buf, 1, sizeof(buf) - 1, g);
            fclose(g);
            buf[nr] = '\0';
            CHECK(strstr(buf, "alldav-incarnation") != NULL);
        }
        /* dedup coalescing: PUT a, PUT b, DELETE a -- the incremental
           result sorts by seq, so the deletion of a (newest) sorts
           after b (insertion-sort shift) */
        {
            CHECK(ad_vdir_create_collection(&v2, "alice", "dd", "VCALENDAR", NULL) == AD_VDIR_OK);
            char dpp[1024];
            wn = snprintf(dpp, sizeof(dpp), "%s/collection-root/alice/dd/.Radicale.props", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(dpp));
            FILE *f = fopen(dpp, "w");
            CHECK(f != NULL);
            fputs("{\"tag2\":\"VCALENDAR\",\"alldav-incarnation\":\"INC\","
                  "\"alldav-seq\":\"0\"}",
                  f);
            fclose(f);
            CHECK(ad_vdir_write(&v2, "alice", "dd", "a.ics", "A", 1, NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v2, "alice", "dd", "b.ics", "B", 1, NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_delete(&v2, "alice", "dd", "a.ics") == AD_VDIR_OK);
            ad_vdir_changes_t ch2;
            memset(&ch2, 0, sizeof(ch2));
            CHECK(ad_vdir_sync_since(&v2, "alice", "dd", "urn:alldav:sync:INC:0", 0, &ch2) ==
                  AD_VDIR_OK);
            CHECK(ch2.count == 2);
            CHECK(strcmp(ch2.items[0].href, "b.ics") == 0 && !ch2.items[0].deleted &&
                  ch2.items[0].seq == 2);
            CHECK(strcmp(ch2.items[1].href, "a.ics") == 0 && ch2.items[1].deleted &&
                  ch2.items[1].etag == NULL && ch2.items[1].seq == 3);
            ad_vdir_changes_free(&ch2);

            /* garbage journal lines are skipped by the loader */
            char hp[1024];
            wn = snprintf(hp, sizeof(hp),
                          "%s/collection-root/alice/dd/.Radicale.cache/history/b.ics", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(hp));
            FILE *hf = fopen(hp, "a");
            CHECK(hf != NULL);
            fputs("garbage-no-tabs\n9\tonlyhref\n", hf);
            fclose(hf);
            char *tok = NULL;
            CHECK(ad_vdir_current_token(&v2, "alice", "dd", &tok) == AD_VDIR_OK);
            free(tok);
        }
        /* prune keeps the newest entry even when it is a deletion:
           the rewritten journal line carries the "-" etag form */
        {
            CHECK(ad_vdir_create_collection(&v2, "alice", "pr", "VCALENDAR", NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v2, "alice", "pr", "a.ics", "A", 1, NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v2, "alice", "pr", "b.ics", "B", 1, NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v2, "alice", "pr", "c.ics", "C", 1, NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_delete(&v2, "alice", "pr", "a.ics") == AD_VDIR_OK);
            ad_vdir_set_journal_keep(&v2, 1);
            char *tok = NULL;
            CHECK(ad_vdir_current_token(&v2, "alice", "pr", &tok) == AD_VDIR_OK);
            free(tok);
            char hp[1024];
            wn = snprintf(hp, sizeof(hp),
                          "%s/collection-root/alice/pr/.Radicale.cache/history/a.ics", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(hp));
            FILE *hf = fopen(hp, "r");
            CHECK(hf != NULL);
            char buf[256];
            size_t nr = fread(buf, 1, sizeof(buf) - 1, hf);
            fclose(hf);
            buf[nr] = '\0';
            CHECK(strstr(buf, "\t-\n") != NULL);
            /* a floor already at/above the computed one skips pruning */
            CHECK(ad_vdir_set_collection_prop(&v2, "alice", "pr", "alldav-journal-floor",
                                              "999999") == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v2, "alice", "pr", "d.ics", "D", 1, NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v2, "alice", "pr", "e.ics", "E", 1, NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v2, "alice", "pr", "f.ics", "F", 1, NULL) == AD_VDIR_OK);
            tok = NULL;
            CHECK(ad_vdir_current_token(&v2, "alice", "pr", &tok) == AD_VDIR_OK);
            free(tok);
            ad_vdir_set_journal_keep(&v2, 0);
        }
        /* journal dir replaced by a plain file: member write still
           succeeds (the journal append failure is swallowed) */
        {
            CHECK(ad_vdir_create_collection(&v2, "alice", "jfail", "VCALENDAR", NULL) ==
                  AD_VDIR_OK);
            char cmd[1200];
            snprintf(cmd, sizeof(cmd), "touch '%s/collection-root/alice/jfail/.Radicale.cache'",
                     dir2);
            CHECK(system(cmd) == 0);
            CHECK(ad_vdir_write(&v2, "alice", "jfail", "x.ics", "X", 1, NULL) == AD_VDIR_OK);
        }
        /* sync-token parser rejects malformed shapes */
        {
            const char *bad[] = {"x",
                                 "urn:alldav:sync:nocolon",
                                 "urn:alldav:sync:inc:",
                                 "urn:alldav:sync:inc:12x",
                                 "urn:alldav:sync:inc:12~",
                                 "urn:alldav:sync:inc:12~x",
                                 "urn:alldav:sync::5"};
            for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
                char *inc = NULL;
                uint64_t sq = 0, off = 0;
                CHECK(dav_vdir_sync_token_parse(bad[i], &inc, &sq, &off) == -1);
                CHECK(inc == NULL);
            }
            char *inc = NULL;
            uint64_t sq = 0, off = 0;
            CHECK(dav_vdir_sync_token_parse(NULL, &inc, &sq, &off) == -1);
        }

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
        /* RLIMIT_FSIZE during the atomic props save */
        {
            struct rlimit rl, save_rl;
            CHECK(getrlimit(RLIMIT_FSIZE, &rl) == 0);
            save_rl = rl;
            void (*old_sig)(int) = signal(SIGXFSZ, SIG_IGN);
            rl.rlim_cur = 64;
            CHECK(setrlimit(RLIMIT_FSIZE, &rl) == 0);
            char *big = malloc(100000);
            CHECK(big != NULL);
            memset(big, 'v', 99999);
            big[99999] = '\0';
            int r = ad_vdir_set_collection_prop(&v2, "alice", "jp", "big", big);
            free(big);
            CHECK(setrlimit(RLIMIT_FSIZE, &save_rl) == 0);
            signal(SIGXFSZ, old_sig);
            CHECK(r == AD_VDIR_ERR_IO);
        }
        /* RLIMIT_AS allocation-failure sweeps */
        {
            struct rlimit save_as;
            /* many-member collection for list/sync allocation sites */
            CHECK(ad_vdir_create_collection(&v2, "alice", "many", "VCALENDAR", NULL) == AD_VDIR_OK);
            for (int i = 0; i < 300; i++) {
                char hn[32];
                snprintf(hn, sizeof(hn), "m%03d.ics", i);
                CHECK(ad_vdir_write(&v2, "alice", "many", hn, "x", 1, NULL) == AD_VDIR_OK);
            }
            {
                ad_vdir_listing_t lst2;
                sfx_cap_as(32 * 1024, &save_as);
                int r = ad_vdir_list(&v2, "alice", "many", &lst2);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_OK || r == AD_VDIR_ERR_IO ||
                      r == AD_VDIR_ERR_NOTFOUND);
                if (r == AD_VDIR_OK)
                    ad_vdir_listing_free(&lst2);
            }
            {
                ad_vdir_changes_t ch2;
                memset(&ch2, 0, sizeof(ch2));
                sfx_cap_as(8 * 1024, &save_as);
                int r = ad_vdir_sync_since(&v2, "alice", "many", "", 0, &ch2);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_OK || r == AD_VDIR_ERR_IO ||
                      r == AD_VDIR_ERR_NOTFOUND);
                ad_vdir_changes_free(&ch2);
            }
            {
                /* incremental coalescing array growth */
                char *tok = NULL;
                CHECK(ad_vdir_current_token(&v2, "alice", "many", &tok) == AD_VDIR_OK);
                ad_vdir_changes_t ch2;
                memset(&ch2, 0, sizeof(ch2));
                sfx_cap_as(8 * 1024, &save_as);
                int r = ad_vdir_sync_since(&v2, "alice", "many", tok, 0, &ch2);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_OK || r == AD_VDIR_ERR_BAD_TOKEN ||
                      r == AD_VDIR_ERR_IO);
                ad_vdir_changes_free(&ch2);
                free(tok);
            }
            {
                /* journal load array growth via current_token (the
                   loader failure is tolerated there) */
                char *tok = NULL;
                sfx_cap_as(8 * 1024, &save_as);
                int r = ad_vdir_current_token(&v2, "alice", "many", &tok);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_OK || r == AD_VDIR_ERR_NOMEM);
                free(tok);
            }
            {
                /* legacy props (no incarnation): minting under
                   pressure fails the sync rather than minting */
                CHECK(ad_vdir_create_collection(&v2, "alice", "legacy", "VCALENDAR", NULL) ==
                      AD_VDIR_OK);
                char lpp[1024];
                wn = snprintf(lpp, sizeof(lpp), "%s/collection-root/alice/legacy/.Radicale.props",
                              dir2);
                CHECK(wn >= 0 && wn < (int)sizeof(lpp));
                FILE *f = fopen(lpp, "w");
                CHECK(f != NULL);
                fputs("{\"tag2\":\"VCALENDAR\"}", f);
                fclose(f);
                ad_vdir_changes_t ch2;
                memset(&ch2, 0, sizeof(ch2));
                sfx_cap_as(0, &save_as);
                int r = ad_vdir_sync_since(&v2, "alice", "legacy", "", 0, &ch2);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_OK || r == AD_VDIR_ERR_BAD_TOKEN ||
                      r == AD_VDIR_ERR_IO);
                ad_vdir_changes_free(&ch2);
            }
            {
                /* fat props file: parse/entries allocation failures */
                char mpp[1024];
                wn =
                    snprintf(mpp, sizeof(mpp), "%s/collection-root/alice/jp/.Radicale.props", dir2);
                CHECK(wn >= 0 && wn < (int)sizeof(mpp));
                FILE *f = fopen(mpp, "w");
                CHECK(f != NULL);
                fputs("{", f);
                for (int i = 0; i < 20000; i++)
                    fprintf(f, "%s\"k%d\":\"v\"", i ? "," : "", i);
                fputs("}", f);
                fclose(f);
                ad_vdir_prop_entry_t *ents = NULL;
                size_t nents = 0;
                sfx_cap_as(64 * 1024, &save_as);
                int r = ad_vdir_collection_props(&v2, "alice", "jp", &ents, &nents);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_ERR_IO);
                if (ents)
                    ad_vdir_prop_entries_free(ents, nents);
            }
            {
                /* create_collection allocation failures */
                sfx_cap_as(0, &save_as);
                int r =
                    ad_vdir_create_collection(&v2, "alice", "nomem1", "VCALENDAR", "\"a\":\"b\"");
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_OK || r == AD_VDIR_ERR_IO ||
                      r == AD_VDIR_ERR_NOTFOUND);
            }
            {
                /* read of a large member: buffer growth failure */
                {
                    char *big = malloc(4 * 1024 * 1024);
                    CHECK(big != NULL);
                    memset(big, 'R', 4 * 1024 * 1024);
                    CHECK(ad_vdir_write(&v2, "alice", "many", "big.ics", big, 4 * 1024 * 1024,
                                        NULL) == AD_VDIR_OK);
                    free(big);
                }
                ad_buf_t bb;
                ad_buf_init(&bb);
                sfx_cap_as(256 * 1024, &save_as);
                int r = ad_vdir_read(&v2, "alice", "many", "big.ics", &bb, NULL, NULL);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_OK || r == AD_VDIR_ERR_IO ||
                      r == AD_VDIR_ERR_NOTFOUND);
                ad_buf_free(&bb);
            }
            {
                /* open allocation failures on a long root path */
                char longroot[4400];
                wn = snprintf(longroot, sizeof(longroot), "%s/long", dir2);
                CHECK(wn >= 0 && wn < (int)sizeof(longroot));
                for (int i = 0; i < 1400; i++)
                    strcat(longroot, "/aa");
                ad_vdir_t v3;
                sfx_cap_as(0, &save_as);
                int r = ad_vdir_open(longroot, &v3);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_OK || r == AD_VDIR_ERR_IO);
                if (r == AD_VDIR_OK)
                    ad_vdir_close(&v3);
            }
        }
#endif

        /* mkdir_p length guard: a collection path past the fixed
           4096 buffer fails IO.  The root length targets the 4096
           cap directly; on FreeBSD (PATH_MAX 1024) mkdir cannot
           create such a path at all, so the equivalent reachable
           behaviour is that open fails IO in mkdir_p. */
        {
            char longroot[4400];
            wn = snprintf(longroot, sizeof(longroot), "%s/long2", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(longroot));
            for (int i = 0; i < 1350; i++)
                strcat(longroot, "/aa");
#if defined(__FreeBSD__)
            ad_vdir_t v3;
            CHECK(ad_vdir_open(longroot, &v3) == AD_VDIR_ERR_IO);
#else
            char cmd[4600];
            snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", longroot);
            CHECK(system(cmd) == 0);
            ad_vdir_t v3;
            CHECK(ad_vdir_open(longroot, &v3) == AD_VDIR_OK);
            /* 20-char uid puts the user dir path over the 4096 cap */
            int r = ad_vdir_create_collection(&v3, "uid-uid-uid-uid-1234", "c1", "VCALENDAR", NULL);
            CHECK(r == AD_VDIR_ERR_IO);
            ad_vdir_close(&v3);
#endif
        }

        /* journal_append open failure: history dir read-only
           (skipped as root) */
        if (geteuid() != 0) {
            CHECK(ad_vdir_create_collection(&v2, "alice", "jro", "VCALENDAR", NULL) == AD_VDIR_OK);
            CHECK(ad_vdir_write(&v2, "alice", "jro", "a.ics", "A", 1, NULL) == AD_VDIR_OK);
            char cmd[1200];
            snprintf(cmd, sizeof(cmd),
                     "chmod 0500 '%s/collection-root/alice/jro/.Radicale.cache/history'", dir2);
            CHECK(system(cmd) == 0);
            /* member write succeeds; the journal append fails silently */
            CHECK(ad_vdir_write(&v2, "alice", "jro", "b.ics", "B", 1, NULL) == AD_VDIR_OK);
            snprintf(cmd, sizeof(cmd),
                     "chmod 0700 '%s/collection-root/alice/jro/.Radicale.cache/history'", dir2);
            CHECK(system(cmd) == 0);
        }
        /* mkdir_p mid-path failure: collection-root replaced by a file
           after open makes the user-dir mkdir fail ENOTDIR */
        {
            char tmpl3[] = "/tmp/alldav-vfx-mid-XXXXXX";
            char *dir3 = mkdtemp(tmpl3);
            CHECK(dir3 != NULL);
            ad_vdir_t v4;
            CHECK(ad_vdir_open(dir3, &v4) == AD_VDIR_OK);
            char cmd[800];
            snprintf(cmd, sizeof(cmd), "rm -rf '%s/collection-root' && touch '%s/collection-root'",
                     dir3, dir3);
            CHECK(system(cmd) == 0);
            CHECK(ad_vdir_create_collection(&v4, "alice", "c1", "VCALENDAR", NULL) ==
                  AD_VDIR_ERR_IO);
            ad_vdir_close(&v4);
            rm_rf(dir3);
        }
        /* write_atomic_file truncation guard: collection dir just
           under the cap, tmp path over it.  On FreeBSD (PATH_MAX
           1024) such a root cannot be created; open fails IO in
           mkdir_p instead. */
        {
            char longroot2[4400];
            wn = snprintf(longroot2, sizeof(longroot2), "%s/long3", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(longroot2));
            for (int i = 0; i < 1341; i++)
                strcat(longroot2, "/aa");
#if defined(__FreeBSD__)
            ad_vdir_t v5;
            CHECK(ad_vdir_open(longroot2, &v5) == AD_VDIR_ERR_IO);
#else
            char cmd[4600];
            snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", longroot2);
            CHECK(system(cmd) == 0);
            ad_vdir_t v5;
            CHECK(ad_vdir_open(longroot2, &v5) == AD_VDIR_OK);
            CHECK(ad_vdir_create_collection(&v5, "alice", "c1", "VCALENDAR", NULL) ==
                  AD_VDIR_ERR_IO);
            ad_vdir_close(&v5);
#endif
        }
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
        /* Slack-ladder sweeps with mmap-threshold lowering: every
           allocation >= 1 KiB goes through mmap, so the RLIMIT_AS cap
           starves each call site in turn as the slack grows. */
        {
            struct rlimit save_as;
            const size_t slacks[] = {0, 1024, 4096, 16384, 65536, 262144};
            char longroot3[4400];
            wn = snprintf(longroot3, sizeof(longroot3), "%s/sweep", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(longroot3));
            for (int i = 0; i < 1324; i++)
                strcat(longroot3, "/aa");
            char cmd[4600];
            snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", longroot3);
            CHECK(system(cmd) == 0);
            ad_vdir_t v6;
            CHECK(ad_vdir_open(longroot3, &v6) == AD_VDIR_OK);
            CHECK(ad_vdir_create_collection(&v6, "alice", "sw", "VCALENDAR", NULL) == AD_VDIR_OK);
            for (int i = 0; i < 200; i++) {
                char hn[32];
                snprintf(hn, sizeof(hn), "s%03d.ics", i);
                CHECK(ad_vdir_write(&v6, "alice", "sw", hn, "x", 1, NULL) == AD_VDIR_OK);
            }
            for (size_t si = 0; si < sizeof(slacks) / sizeof(slacks[0]); si++) {
                /* create: walks the udir/colldir/propspath/props_set/
                   save allocation ladder */
                mallopt(M_MMAP_THRESHOLD, 1024);
                mallopt(M_TRIM_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                int r = ad_vdir_create_collection(&v6, "alice", "sw2", "VCALENDAR",
                                                  "\"displayname\":\"Sweep\"");
                sfx_restore_as(&save_as);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* write: ladder reaches the journal_append joins at
                   larger slacks */
                char hn[32];
                snprintf(hn, sizeof(hn), "w%03d.ics", (int)si);
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                r = ad_vdir_write(&v6, "alice", "sw", hn, "x", 1, NULL);
                sfx_restore_as(&save_as);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* delete: fp join + journal joins */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                r = ad_vdir_delete(&v6, "alice", "sw", hn);
                sfx_restore_as(&save_as);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* read: fp join failure */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                ad_buf_t bb;
                ad_buf_init(&bb);
                r = ad_vdir_read(&v6, "alice", "sw", "s000.ics", &bb, NULL, NULL);
                sfx_restore_as(&save_as);
                ad_buf_free(&bb);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* collection_tag: props path join failure */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                char *tag2 = NULL;
                r = ad_vdir_collection_tag(&v6, "alice", "sw", &tag2);
                sfx_restore_as(&save_as);
                free(tag2);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* list: member array growth */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                ad_vdir_listing_t lst2;
                r = ad_vdir_list(&v6, "alice", "sw", &lst2);
                sfx_restore_as(&save_as);
                if (r == AD_VDIR_OK)
                    ad_vdir_listing_free(&lst2);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* sync_since full: changes array calloc */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                ad_vdir_changes_t ch2;
                memset(&ch2, 0, sizeof(ch2));
                r = ad_vdir_sync_since(&v6, "alice", "sw", "", 0, &ch2);
                sfx_restore_as(&save_as);
                ad_vdir_changes_free(&ch2);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* sync_since incremental: coalescing realloc */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                memset(&ch2, 0, sizeof(ch2));
                r = ad_vdir_sync_since(&v6, "alice", "sw", "urn:alldav:sync:INC:0", 0, &ch2);
                sfx_restore_as(&save_as);
                ad_vdir_changes_free(&ch2);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* current_token on legacy props: incarnation minting
                   under pressure */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                char *tok3 = NULL;
                r = ad_vdir_current_token(&v6, "alice", "sw", &tok3);
                sfx_restore_as(&save_as);
                free(tok3);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* set_collection_prop: load + save ladder */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                r = ad_vdir_set_collection_prop(&v6, "alice", "sw", "displayname", "Sweep");
                sfx_restore_as(&save_as);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
                /* open: strndup / croot join failures */
                mallopt(M_MMAP_THRESHOLD, 1024);
                sfx_cap_as(slacks[si], &save_as);
                ad_vdir_t v7;
                r = ad_vdir_open(longroot3, &v7);
                sfx_restore_as(&save_as);
                if (r == AD_VDIR_OK)
                    ad_vdir_close(&v7);
                CHECK(r >= AD_VDIR_OK && r <= AD_VDIR_ERR_NOMEM);
            }
            mallopt(M_MMAP_THRESHOLD, 128 * 1024);
            mallopt(M_TRIM_THRESHOLD, 128 * 1024);
            ad_vdir_close(&v6);
        }
#endif
        /* mkdir_p mid-path component failure: a non-searchable
           intermediate directory makes the component mkdir fail EACCES
           before the final component is reached (skipped as root) */
        if (geteuid() != 0) {
            char deeproot[512];
            wn = snprintf(deeproot, sizeof(deeproot), "%s/deep/aa/aa/aa/aa", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(deeproot));
            char cmd[700];
            snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", deeproot);
            CHECK(system(cmd) == 0);
            char mid[512];
            wn = snprintf(mid, sizeof(mid), "%s/deep/aa", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(mid));
            CHECK(chmod(mid, 0400) == 0);
            ad_vdir_t v8;
            int r = ad_vdir_open(deeproot, &v8);
            CHECK(chmod(mid, 0700) == 0);
            CHECK(r == AD_VDIR_ERR_IO);
        }
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
        /* fp-join allocation failures: a 100000-char href makes the
           path_join2 malloc mmap-sized, starved by a zero-slack cap */
        {
            char *href = malloc(100001);
            CHECK(href != NULL);
            href[0] = 'h';
            memset(href + 1, 'x', 99998);
            href[99999] = '\0';
            struct rlimit save_as;
            ad_buf_t bb;
            ad_buf_init(&bb);
            /* Pin a large brk-heap block so the heap top has no room:
               under the cap both the mmap path and glibc's heap
               fallback for the join malloc then fail. The filler is
               allocated before capping (so it is inside VmSize) and
               held across both calls. mallopt is re-applied after
               sfx_cap_as because its trim can raise the dynamic mmap
               threshold. */
            mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
            char *filler = malloc(2 * 1024 * 1024);
            CHECK(filler != NULL);
            sfx_cap_as(0, &save_as);
            mallopt(M_MMAP_THRESHOLD, 4096);
            int r = ad_vdir_read(&v2, "alice", "jp", href, &bb, NULL, NULL);
            sfx_restore_as(&save_as);
            ad_buf_free(&bb);
            CHECK(r == AD_VDIR_ERR_NOMEM);
            sfx_cap_as(0, &save_as);
            mallopt(M_MMAP_THRESHOLD, 4096);
            r = ad_vdir_delete(&v2, "alice", "jp", href);
            sfx_restore_as(&save_as);
            CHECK(r == AD_VDIR_ERR_NOMEM);
            free(filler);
            mallopt(M_MMAP_THRESHOLD, 128 * 1024);
            free(href);
        }
        /* open: croot join fails after the root strndup succeeded */
        {
            char root79[4400];
            wn = snprintf(root79, sizeof(root79), "%s/opencroot", dir2);
            CHECK(wn >= 0 && wn < (int)sizeof(root79));
            for (int i = 0; i < 1349; i++)
                strcat(root79, "/aa");
            char cmd[4600];
            snprintf(cmd, sizeof(cmd), "mkdir -p '%s'", root79);
            CHECK(system(cmd) == 0);
            struct rlimit save_as;
            ad_vdir_t v9;
            sfx_cap_as(8192, &save_as);
            mallopt(M_MMAP_THRESHOLD, 4096);
            int r = ad_vdir_open(root79, &v9);
            sfx_restore_as(&save_as);
            mallopt(M_MMAP_THRESHOLD, 128 * 1024);
            CHECK(r == AD_VDIR_ERR_NOMEM || r == AD_VDIR_ERR_IO || r == AD_VDIR_OK);
            if (r == AD_VDIR_OK)
                ad_vdir_close(&v9);
        }
#endif
        /* open with a trailing slash exercises the strip loop */
        {
            char *slashed = NULL;
            {
                char tmp[1024];
                int sn = snprintf(tmp, sizeof(tmp), "%s/", dir2);
                CHECK(sn >= 0 && sn < (int)sizeof(tmp));
                slashed = strdup(tmp);
            }
            CHECK(slashed != NULL);
            ad_vdir_t v10;
            CHECK(ad_vdir_open(slashed, &v10) == AD_VDIR_OK);
            ad_vdir_close(&v10);
            free(slashed);
        }
#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
        /* Bin-drained allocation failures: holding many same-class
           blocks plus a brk filler leaves neither bin chunks nor heap
           top for the capped calls, so even sub-4096 joins fail. */
        {
            struct rlimit save_as;
            enum { NBLK = 1500 };
            void **blks = malloc(NBLK * sizeof(*blks));
            CHECK(blks != NULL);
            mallopt(M_MMAP_THRESHOLD, 32 * 1024 * 1024);
            for (int i = 0; i < NBLK; i++) {
                blks[i] = malloc(4096);
                CHECK(blks[i] != NULL);
            }
            char *filler = malloc(2 * 1024 * 1024);
            CHECK(filler != NULL);

            /* collection_dir path_join3 failure on the long-root store */
            {
                char longroot3[4400];
                wn = snprintf(longroot3, sizeof(longroot3), "%s/sweep", dir2);
                CHECK(wn >= 0 && wn < (int)sizeof(longroot3));
                for (int i = 0; i < 1324; i++)
                    strcat(longroot3, "/aa");
                ad_vdir_t v11;
                mallopt(M_MMAP_THRESHOLD, 128 * 1024);
                int r = ad_vdir_open(longroot3, &v11);
                CHECK(r == AD_VDIR_OK);
                ad_buf_t bb;
                ad_buf_init(&bb);
                sfx_cap_as(0, &save_as);
                mallopt(M_MMAP_THRESHOLD, 4096);
                r = ad_vdir_read(&v11, "alice", "sw", "s000.ics", &bb, NULL, NULL);
                sfx_restore_as(&save_as);
                ad_buf_free(&bb);
                CHECK(r == AD_VDIR_ERR_NOMEM);
                ad_vdir_close(&v11);
            }
            /* open croot join failure: root strndup fits the slack,
               the collection-root join does not */
            {
                char root79[4400];
                wn = snprintf(root79, sizeof(root79), "%s/opencroot", dir2);
                CHECK(wn >= 0 && wn < (int)sizeof(root79));
                for (int i = 0; i < 1349; i++)
                    strcat(root79, "/aa");
                ad_vdir_t v12;
                sfx_cap_as(12288, &save_as);
                mallopt(M_MMAP_THRESHOLD, 4096);
                int r = ad_vdir_open(root79, &v12);
                sfx_restore_as(&save_as);
                CHECK(r == AD_VDIR_ERR_NOMEM);
            }
            for (int i = 0; i < NBLK; i++)
                free(blks[i]);
            free(blks);
            free(filler);
            mallopt(M_MMAP_THRESHOLD, 128 * 1024);
        }
#endif
        ad_vdir_close(&v2);
        rm_rf(dir2);
    }

    /* --- malformed props JSON, readonly collections, journal and
       open-guard edges on an isolated store (the main store above is
       already removed by now) --- */
    {
        char tmpl8[] = "/tmp/alldav-vdir-edge-XXXXXX";
        char *dir8 = mkdtemp(tmpl8);
        CHECK(dir8 != NULL);
        ad_vdir_t v8;
        CHECK(ad_vdir_open(dir8, &v8) == AD_VDIR_OK);
        CHECK(ad_vdir_create_collection(&v8, "alice", "personal", "VCALENDAR", NULL) == AD_VDIR_OK);
        char pp[1024];
        snprintf(pp, sizeof(pp), "%s/collection-root/alice/personal/.Radicale.props", dir8);
        struct stat pst;
        /* save the good props, then corrupt variants one at a time */
        char goodprops[4096];
        {
            FILE *f = fopen(pp, "r");
            CHECK(f != NULL);
            size_t nr = fread(goodprops, 1, sizeof(goodprops) - 1, f);
            goodprops[nr] = '\0';
            fclose(f);
        }
        const char *bads[] = {
            "{\"tag\": \"VCALENDAR\"",           /* truncated object */
            "{\"tag\" \"VCALENDAR\"}",           /* missing colon */
            "{\"tag\": \"VCALENDAR\" \"x\": 1}", /* junk between pairs */
            "{\"tag\": \"VCALENDAR\",}",         /* trailing comma */
            "{\"n\": 42, \"m\": true}",          /* non-string values */
            "[]",                                /* not an object */
            "\"justastring\"",                   /* not an object */
        };
        for (size_t bi = 0; bi < 7; bi++) {
            FILE *f = fopen(pp, "w");
            CHECK(f != NULL);
            CHECK(fputs(bads[bi], f) >= 0);
            fclose(f);
            char *t2 = NULL;
            int r = ad_vdir_collection_tag(&v8, "alice", "personal", &t2);
            /* each malformed file is either rejected or yields no tag;
               never a crash and never the old tag */
            CHECK(r != AD_VDIR_OK || t2 == NULL || strcmp(t2, "VCALENDAR") != 0);
            free(t2);
            /* collection_props must not crash on the same bytes */
            ad_vdir_prop_entry_t *ents = NULL;
            size_t nents = 0;
            int r2 = ad_vdir_collection_props(&v8, "alice", "personal", &ents, &nents);
            CHECK(r2 == AD_VDIR_OK || r2 == AD_VDIR_ERR_IO || r2 == AD_VDIR_ERR_INVALID);
            if (ents)
                ad_vdir_prop_entries_free(ents, nents);
        }
        /* restore the good props */
        {
            FILE *f = fopen(pp, "w");
            CHECK(f != NULL);
            CHECK(fputs(goodprops, f) >= 0);
            fclose(f);
        }
        CHECK(stat(pp, &pst) == 0);

        /* read-only collection dir: props set fails with IO
           (skipped as root) */
        if (geteuid() != 0) {
            char cd[1024];
            snprintf(cd, sizeof(cd), "%s/collection-root/alice/personal", dir8);
            CHECK(chmod(cd, 0500) == 0);
            int r = ad_vdir_set_collection_prop(&v8, "alice", "personal", "displayname", "Nope");
            CHECK(r == AD_VDIR_ERR_IO || r == AD_VDIR_OK);
            CHECK(chmod(cd, 0700) == 0);
            /* and the same set succeeds once writable again */
            r = ad_vdir_set_collection_prop(&v8, "alice", "personal", "displayname",
                                            "Personal Restored");
            CHECK(r == AD_VDIR_OK);
        }

        /* journal with garbage lines: sync ignores malformed entries */
        {
            char jp[1024];
            char jp1[1024];
            snprintf(jp1, sizeof(jp1), "%s/collection-root/alice/personal/.Radicale.cache", dir8);
            CHECK(mkdir(jp1, 0700) == 0 || errno == EEXIST);
            snprintf(jp, sizeof(jp), "%s/collection-root/alice/personal/.Radicale.cache/history",
                     dir8);
            CHECK(mkdir(jp, 0700) == 0 || errno == EEXIST);
            char jf[1200];
            int jw = snprintf(jf, sizeof(jf), "%s/garbagehref", jp);
            CHECK(jw >= 0 && jw < (int)sizeof(jf));
            FILE *f = fopen(jf, "w");
            CHECK(f != NULL);
            fputs("notabs\there\n", f);
            fputs("7\tonlyone\n", f);
            fputs("garbage\n", f);
            fclose(f);
            ad_vdir_changes_t chg;
            char tokbuf[512];
            snprintf(tokbuf, sizeof(tokbuf), "urn:alldav:sync:dummy:0");
            int r = ad_vdir_sync_since(&v8, "alice", "personal", tokbuf, 0, &chg);
            CHECK(r == AD_VDIR_OK || r == AD_VDIR_ERR_BAD_TOKEN);
            if (r == AD_VDIR_OK)
                ad_vdir_changes_free(&chg);
            CHECK(unlink(jf) == 0);
        }

        /* open guards: NULL root/out already covered; closed-store
           ops on a zeroed handle fail cleanly */
        ad_vdir_t zv;
        memset(&zv, 0, sizeof(zv));
        ad_vdir_changes_t zc;
        CHECK(ad_vdir_sync_since(&zv, "alice", "personal", NULL, 0, &zc) != AD_VDIR_OK);
        CHECK(ad_vdir_create_collection(&zv, NULL, "x", "VCALENDAR", NULL) == AD_VDIR_ERR_INVALID);
        ad_vdir_close(&zv); /* zeroed: must be a no-op */
        ad_vdir_close(NULL);
        ad_vdir_close(&v8);
        rm_rf(dir8);
    }

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    /* --- allocation-failure ladders over props/tag/token paths on a
       fresh store: every rung either succeeds or fails cleanly --- */
    {
        char tmpl9[] = "/tmp/alldav-vdir-fault-XXXXXX";
        char *dir9 = mkdtemp(tmpl9);
        CHECK(dir9 != NULL);
        struct rlimit save_as;
        const size_t islacks[] = {0, 4096, 16384, 65536, 262144, 1048576, 4194304};
        for (size_t si = 0; si < 7; si++) {
            ad_vdir_t vf;
            memset(&vf, 0, sizeof(vf));
            sfx_cap_as(islacks[si], &save_as);
            int r = ad_vdir_open(dir9, &vf);
            CHECK(r == AD_VDIR_OK || r == AD_VDIR_ERR_IO || r == AD_VDIR_ERR_NOMEM);
            if (r == AD_VDIR_OK) {
                int cr = ad_vdir_create_collection(&vf, "alice", "fault", "VCALENDAR",
                                                   "\"displayname\":\"Fault\"");
                CHECK(cr == AD_VDIR_OK || cr == AD_VDIR_ERR_IO || cr == AD_VDIR_ERR_NOMEM);
                char *tg = NULL;
                int tr = ad_vdir_collection_tag(&vf, "alice", "fault", &tg);
                CHECK(tr == AD_VDIR_OK || tr == AD_VDIR_ERR_IO || tr == AD_VDIR_ERR_NOMEM ||
                      tr == AD_VDIR_ERR_NOTFOUND);
                free(tg);
                ad_vdir_prop_entry_t *ents = NULL;
                size_t nents = 0;
                int pr = ad_vdir_collection_props(&vf, "alice", "fault", &ents, &nents);
                CHECK(pr == AD_VDIR_OK || pr == AD_VDIR_ERR_IO || pr == AD_VDIR_ERR_NOMEM ||
                      pr == AD_VDIR_ERR_NOTFOUND);
                if (ents)
                    ad_vdir_prop_entries_free(ents, nents);
                char *tok = NULL;
                int kr = ad_vdir_current_token(&vf, "alice", "fault", &tok);
                CHECK(kr == AD_VDIR_OK || kr == AD_VDIR_ERR_IO || kr == AD_VDIR_ERR_NOMEM ||
                      kr == AD_VDIR_ERR_NOTFOUND);
                free(tok);
                ad_vdir_close(&vf);
            }
            sfx_restore_as(&save_as);
        }
        rm_rf(dir9);
    }
#endif
    printf("vdir edges ok\n");
    printf("test_vdir: all ok\n");
    return 0;
}
