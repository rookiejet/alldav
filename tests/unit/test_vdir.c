#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/vdir.h"
#include <assert.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

    free(tok0);
    free(tok1);
    free(tok2);
    ad_vdir_close(&v);
    rm_rf(dir);
    printf("test_vdir: all ok\n");
    return 0;
}
