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
