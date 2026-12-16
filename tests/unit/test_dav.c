#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/dav.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* If-header parser fuzz/test surface (src/core/internal.h). */
int dav_if_header_wellformed(const char *v);

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                           \
            abort();                                                                               \
        }                                                                                          \
    } while (0)

static dav_store_t *g_store;
static char g_dir[256];

static dav_err_t do_req(const char *method, const char *path, const char *body,
                        dav_response_t *resp) {
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    char norm[DAV_MAX_PATH];
    CHECK(dav_normalize_path(path, norm, sizeof(norm)) == 0);
    req.path = strdup(norm);
    CHECK(req.path != NULL);
    if (body) {
        req.body = body;
        req.body_len = strlen(body);
        req.has_body = true;
    }
    dav_response_init(resp);
    dav_err_t e = dav_dispatch(g_store, &req, NULL, resp);
    /* materialise streamed file body for assertions */
    if (resp->file_fd >= 0 && resp->file_len > 0) {
        CHECK(lseek(resp->file_fd, (off_t)resp->file_off, SEEK_SET) >= 0);
        uint64_t left = resp->file_len;
        char buf[8192];
        while (left > 0) {
            size_t want = left < sizeof(buf) ? (size_t)left : sizeof(buf);
            ssize_t r = read(resp->file_fd, buf, want);
            CHECK(r > 0);
            CHECK(ad_buf_append(&resp->body, buf, (size_t)r) == 0);
            left -= (uint64_t)r;
        }
    }
    dav_request_free(&req);
    return e;
}

/* do_req with explicit headers ("Name: value" lines). */
static dav_err_t do_req_h(const char *method, const char *path, const char *body,
                          const char *const *hdrs, size_t nhdrs, dav_response_t *resp) {
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    char norm[DAV_MAX_PATH];
    CHECK(dav_normalize_path(path, norm, sizeof(norm)) == 0);
    req.path = strdup(norm);
    CHECK(req.path != NULL);
    for (size_t i = 0; i < nhdrs; i++) {
        const char *colon = strchr(hdrs[i], ':');
        CHECK(colon != NULL);
        char *name = strndup(hdrs[i], (size_t)(colon - hdrs[i]));
        const char *v = colon + 1;
        while (*v == ' ')
            v++;
        CHECK(name && dav_request_set_header(&req, name, v) == 0);
        free(name);
    }
    if (body) {
        req.body = body;
        req.body_len = strlen(body);
        req.has_body = true;
    }
    dav_response_init(resp);
    dav_err_t e = dav_dispatch(g_store, &req, "/dav", resp);
    dav_request_free(&req);
    return e;
}

static bool body_contains(const dav_response_t *r, const char *needle) {
    if (!r->body.data || r->body.len == 0)
        return needle[0] == '\0';
    return strstr(r->body.data, needle) != NULL;
}

static void mkcol(const char *path) {
    dav_response_t r;
    CHECK(do_req("MKCOL", path, NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
}

static void put(const char *path, const char *data, int expect_status) {
    dav_response_t r;
    CHECK(do_req("PUT", path, data, &r) == DAV_OK);
    if (r.status != expect_status) {
        fprintf(stderr, "PUT %s -> %d (want %d)\n", path, r.status, expect_status);
    }
    CHECK(r.status == expect_status);
    dav_response_free(&r);
}

static void test_scheduling(void) {
    /* RFC 6638 on a vdir store owned by "alice". */
    char tmpl[] = "/tmp/alldav-schedtest-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    dav_err_t err = DAV_OK;
    dav_store_t *vs = dav_store_open_vdir(dir, "alice", &err);
    CHECK(vs != NULL && err == DAV_OK);
    dav_store_t *save = g_store;
    g_store = vs;
    dav_response_t r;
    /* principal props: after first discovery, inbox/outbox exist */
    CHECK(do_req("PROPFIND", "/", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "schedule-inbox-URL"));
    CHECK(body_contains(&r, "schedule-outbox-URL"));
    CHECK(body_contains(&r, "free-busy-set"));
    CHECK(body_contains(&r, "calendar-user-type"));
    CHECK(body_contains(&r, "INDIVIDUAL"));
    CHECK(body_contains(&r, "calendar-user-address-set"));
    CHECK(body_contains(&r, "mailto:alice@localhost"));
    dav_response_free(&r);
    /* resourcetype markers on the scheduling collections */
    CHECK(do_req("PROPFIND", "/inbox", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "schedule-inbox"));
    dav_response_free(&r);
    CHECK(do_req("PROPFIND", "/outbox", NULL, &r) == DAV_OK);
    CHECK(body_contains(&r, "schedule-outbox"));
    dav_response_free(&r);
    /* a calendar must exist before attendee delivery (Sec. 4.3) */
    CHECK(do_req("MKCALENDAR", "/home-cal", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    /* POST REQUEST with a self attendee -> filed into /inbox */
    const char *req_body =
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n"
        "BEGIN:VEVENT\r\nUID:sched-uid-1\r\nDTSTAMP:20261215T120000Z\r\n"
        "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Sync\r\n"
        "ORGANIZER:mailto:bob@example.com\r\n"
        "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
        "ATTENDEE:mailto:carol@example.com\r\n"
        "END:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(do_req("POST", "/outbox", req_body, &r) == DAV_OK);
    CHECK(r.status == 200);
    bool saw20 = false, saw53 = false;
    for (size_t i = 0; i < r.nheaders; i++) {
        if (strcmp(r.headers[i].name, "SCHEDULE-STATUS") == 0) {
            if (strncmp(r.headers[i].value, "2.0", 3) == 0)
                saw20 = true;
            if (strncmp(r.headers[i].value, "5.3", 3) == 0)
                saw53 = true;
        }
    }
    CHECK(saw20 && saw53);
    CHECK(body_contains(&r, "METHOD:REQUEST"));
    dav_response_free(&r);
    CHECK(do_req("GET", "/inbox/sched-sched-uid-1.ics", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "UID:sched-uid-1"));
    dav_response_free(&r);
    /* Sec. 4: the same REQUEST was auto-created in the first calendar */
    CHECK(do_req("GET", "/home-cal/sched-sched-uid-1.ics", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "UID:sched-uid-1"));
    dav_response_free(&r);
    /* --- RFC 6638 schedule-tag (Sec. 3.2.10) ---
     * A scheduling object (ORGANIZER present) gets a persisted
     * CALDAV:schedule-tag: PUT/GET/COPY/MOVE carry the Schedule-Tag
     * header, PROPFIND surfaces the property, PROPPATCH cannot set
     * it, and If-Schedule-Tag-Match gates PUT/DELETE/COPY/MOVE. */
    {
        CHECK(do_req("MKCALENDAR", "/work", NULL, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        const char *ev_org =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:tag-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Tagged\r\n"
            "ORGANIZER:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.com\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/work/tag1.ics", ev_org, &r) == DAV_OK);
        CHECK(r.status == 201);
        const char *tag1 = dav_response_header(&r, "Schedule-Tag");
        CHECK(tag1 != NULL && tag1[0] == '"');
        char tag1_copy[256];
        snprintf(tag1_copy, sizeof(tag1_copy), "%s", tag1);
        dav_response_free(&r);
        /* GET carries the same header; PROPFIND surfaces the property */
        CHECK(do_req("GET", "/work/tag1.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 200);
        const char *gtag = dav_response_header(&r, "Schedule-Tag");
        CHECK(gtag && strcmp(gtag, tag1_copy) == 0);
        dav_response_free(&r);
        const char *pf_tag = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\" "
                             "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                             "<C:schedule-tag/></D:prop></D:propfind>";
        CHECK(do_req("PROPFIND", "/work/tag1.ics", pf_tag, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(body_contains(&r, "schedule-tag"));
        CHECK(body_contains(&r, tag1_copy));
        dav_response_free(&r);
        /* non-scheduling objects get no tag */
        const char *ev_plain =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:plain-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Plain\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/work/plain.ics", ev_plain, &r) == DAV_OK);
        CHECK(r.status == 201);
        CHECK(dav_response_header(&r, "Schedule-Tag") == NULL);
        dav_response_free(&r);
        /* PROPPATCH cannot set or remove schedule-tag (protected) */
        const char *pp_set =
            "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
            "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>"
            "<C:schedule-tag>\"bogus\"</C:schedule-tag></D:prop></D:set></D:propertyupdate>";
        CHECK(do_req("PROPPATCH", "/work/tag1.ics", pp_set, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(body_contains(&r, "403"));
        dav_response_free(&r);
        /* stale If-Schedule-Tag-Match -> 412 on PUT */
        const char *ev_org2 =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:tag-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T120000Z\r\nDTEND:20261216T130000Z\r\nSUMMARY:Tagged v2\r\n"
            "ORGANIZER:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.com\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        char hline[512];
        snprintf(hline, sizeof(hline), "If-Schedule-Tag-Match: \"stale-tag\"");
        const char *hdrs_stale[] = {hline};
        CHECK(do_req_h("PUT", "/work/tag1.ics", ev_org2, hdrs_stale, 1, &r) == DAV_OK);
        CHECK(r.status == 412);
        dav_response_free(&r);
        /* matching tag -> PUT succeeds, tag advances, and bob's stored
         * PARTSTAT (simulated by a first PUT below) would merge; here
         * bob is NEEDS-ACTION in both, so just check advancement. */
        snprintf(hline, sizeof(hline), "If-Schedule-Tag-Match: %s", tag1_copy);
        const char *hdrs_ok[] = {hline};
        CHECK(do_req_h("PUT", "/work/tag1.ics", ev_org2, hdrs_ok, 1, &r) == DAV_OK);
        CHECK(r.status == 204);
        const char *tag2 = dav_response_header(&r, "Schedule-Tag");
        CHECK(tag2 && strcmp(tag2, tag1_copy) != 0);
        char tag2_copy[256];
        snprintf(tag2_copy, sizeof(tag2_copy), "%s", tag2);
        dav_response_free(&r);
        /* stale tag on DELETE -> 412; current tag deletes */
        snprintf(hline, sizeof(hline), "If-Schedule-Tag-Match: %s", tag1_copy);
        CHECK(do_req_h("DELETE", "/work/tag1.ics", NULL, hdrs_ok, 1, &r) == DAV_OK);
        CHECK(r.status == 412);
        dav_response_free(&r);
        /* COPY carries a fresh destination tag header */
        snprintf(hline, sizeof(hline), "Destination: http://example.com/dav/work/tagcopy.ics");
        /* do_req_h uses mount /dav; Destination path is normalised by the engine */
        const char *hdrs_copy[] = {hline};
        CHECK(do_req_h("COPY", "/work/tag1.ics", NULL, hdrs_copy, 1, &r) == DAV_OK);
        CHECK(r.status == 201);
        const char *ctag = dav_response_header(&r, "Schedule-Tag");
        CHECK(ctag != NULL && ctag[0] == '"');
        dav_response_free(&r);
        /* MOVE with the current tag succeeds and keeps a tag */
        snprintf(hline, sizeof(hline), "If-Schedule-Tag-Match: %s", tag2_copy);
        char dline[512];
        snprintf(dline, sizeof(dline), "Destination: http://example.com/dav/work/tagmoved.ics");
        const char *hdrs_move[] = {hline, dline};
        CHECK(do_req_h("MOVE", "/work/tag1.ics", NULL, hdrs_move, 2, &r) == DAV_OK);
        CHECK(r.status == 201);
        CHECK(dav_response_header(&r, "Schedule-Tag") != NULL);
        dav_response_free(&r);
        /* the MOVE minted a fresh destination tag; read it back and
         * delete with that value */
        CHECK(do_req("GET", "/work/tagmoved.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 200);
        const char *mtag = dav_response_header(&r, "Schedule-Tag");
        CHECK(mtag != NULL);
        char mtag_copy[256];
        snprintf(mtag_copy, sizeof(mtag_copy), "%s", mtag);
        dav_response_free(&r);
        snprintf(hline, sizeof(hline), "If-Schedule-Tag-Match: %s", mtag_copy);
        CHECK(do_req_h("DELETE", "/work/tagmoved.ics", NULL, hdrs_ok, 1, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
        /* tagcopy.ics shared the UID and was removed as the local
         * counterpart of the tagmoved DELETE (Sec. 3.2.1.3); it may
         * already be gone. */
        CHECK(do_req("DELETE", "/work/tagcopy.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204 || r.status == 404);
        dav_response_free(&r);
        CHECK(do_req("DELETE", "/work/plain.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
    }
    /* webcal feed: GET on a calendar collection merges members */
    CHECK(do_req("MKCALENDAR", "/feed", NULL, &r) == DAV_OK);
    dav_response_free(&r);
    const char *ev1 = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                      "BEGIN:VEVENT\r\nUID:feed-1\r\nDTSTAMP:20261215T120000Z\r\n"
                      "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:One\r\n"
                      "END:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(do_req("PUT", "/feed/a.ics", ev1, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    CHECK(do_req("GET", "/feed", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "UID:feed-1"));
    CHECK(body_contains(&r, "BEGIN:VCALENDAR"));
    dav_response_free(&r);
    /* --- RFC 6638 Sec. 5: VFREEBUSY via outbox ---
     * Self recipient gets a schedule-response with busy periods from
     * the owner's calendars; a foreign recipient gets 3.7; a bad
     * organizer is 403 valid-organizer. */
    {
        CHECK(do_req("MKCALENDAR", "/busy", NULL, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        const char *busy_ev =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:busy-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Busy\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/busy/b1.ics", busy_ev, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        const char *fb_req =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n"
            "BEGIN:VFREEBUSY\r\nUID:fb-uid-1\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T000000Z\r\nDTEND:20261217T000000Z\r\n"
            "ORGANIZER:mailto:alice@localhost\r\n"
            "ATTENDEE:mailto:alice@localhost\r\n"
            "ATTENDEE:mailto:nobody@example.com\r\n"
            "END:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("POST", "/outbox", fb_req, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(body_contains(&r, "schedule-response"));
        CHECK(body_contains(&r, "2.0;Success"));
        CHECK(body_contains(&r, "3.7;Invalid calendar user"));
        CHECK(body_contains(&r, "FREEBUSY"));
        CHECK(body_contains(&r, "20261216T100000Z/20261216T110000Z"));
        CHECK(body_contains(&r, "mailto:alice@localhost"));
        CHECK(body_contains(&r, "mailto:nobody@example.com"));
        dav_response_free(&r);
        /* foreign organizer -> 403 valid-organizer */
        const char *fb_bad =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n"
            "BEGIN:VFREEBUSY\r\nUID:fb-uid-2\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T000000Z\r\nDTEND:20261217T000000Z\r\n"
            "ORGANIZER:mailto:mallory@example.com\r\n"
            "ATTENDEE:mailto:alice@localhost\r\n"
            "END:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("POST", "/outbox", fb_bad, &r) == DAV_OK);
        CHECK(r.status == 403);
        CHECK(body_contains(&r, "valid-organizer"));
        dav_response_free(&r);
        CHECK(do_req("DELETE", "/busy/b1.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
    }
    /* --- RFC 6638 Sec. 4: inbox processing ---
     * REQUEST creates/updates the attendee copy; CANCEL deletes it;
     * REPLY merges PARTSTAT/SCHEDULE-STATUS into the organizer copy
     * without moving its schedule-tag. */
    {
        /* REQUEST -> auto-created above as /home-cal/sched-sched-uid-1.ics;
         * re-delivery with a changed SUMMARY updates the same copy */
        const char *req_upd =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n"
            "BEGIN:VEVENT\r\nUID:sched-uid-1\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Sync v2\r\n"
            "ORGANIZER:mailto:bob@example.com\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("POST", "/outbox", req_upd, &r) == DAV_OK);
        CHECK(r.status == 200);
        dav_response_free(&r);
        CHECK(do_req("GET", "/home-cal/sched-sched-uid-1.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(body_contains(&r, "SUMMARY:Sync v2"));
        dav_response_free(&r);
        /* CANCEL deletes the attendee copy */
        const char *req_cxl =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:CANCEL\r\n"
            "BEGIN:VEVENT\r\nUID:sched-uid-1\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Sync v2\r\n"
            "STATUS:CANCELLED\r\n"
            "ORGANIZER:mailto:bob@example.com\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("POST", "/outbox", req_cxl, &r) == DAV_OK);
        CHECK(r.status == 200);
        dav_response_free(&r);
        CHECK(do_req("GET", "/home-cal/sched-sched-uid-1.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 404);
        dav_response_free(&r);
        /* REPLY merge: organizer copy in /work (created by schedtag
         * tests above is gone; make a fresh one) */
        CHECK(do_req("MKCALENDAR", "/org-cal", NULL, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        const char *org_ev =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:reply-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Org event\r\n"
            "ORGANIZER:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.com\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/org-cal/ev.ics", org_ev, &r) == DAV_OK);
        CHECK(r.status == 201);
        const char *otag = dav_response_header(&r, "Schedule-Tag");
        CHECK(otag != NULL);
        char otag_copy[256];
        snprintf(otag_copy, sizeof(otag_copy), "%s", otag);
        dav_response_free(&r);
        const char *reply_body =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REPLY\r\n"
            "REQUEST-STATUS:2.0;Success\r\n"
            "BEGIN:VEVENT\r\nUID:reply-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Org event\r\n"
            "ORGANIZER:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@example.com\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("POST", "/outbox", reply_body, &r) == DAV_OK);
        CHECK(r.status == 200);
        dav_response_free(&r);
        CHECK(do_req("GET", "/org-cal/ev.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(body_contains(&r, "PARTSTAT=ACCEPTED"));
        CHECK(body_contains(&r, "SCHEDULE-STATUS"));
        const char *otag2 = dav_response_header(&r, "Schedule-Tag");
        CHECK(otag2 && strcmp(otag2, otag_copy) == 0);
        dav_response_free(&r);
        CHECK(do_req("DELETE", "/org-cal/ev.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
    }
    /* --- RFC 6638 Sec. 9.1: schedule-calendar-transp ---
     * MKCALENDAR with <C:transparent/> stores it; PROPFIND reads it
     * back; PROPPATCH flips it; transparent collections contribute
     * no busy time to either the REPORT or the Sec. 5 outbox path. */
    {
        const char *mkc =
            "<?xml version=\"1.0\"?><C:mkcalendar xmlns:D=\"DAV:\" "
            "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>"
            "<C:schedule-calendar-transp><C:transparent/></C:schedule-calendar-transp>"
            "</D:prop></D:set></C:mkcalendar>";
        CHECK(do_req("MKCALENDAR", "/ghost", mkc, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        const char *pf_transp = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\" "
                                "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                                "<C:schedule-calendar-transp/></D:prop></D:propfind>";
        CHECK(do_req("PROPFIND", "/ghost", pf_transp, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(body_contains(&r, "transparent"));
        dav_response_free(&r);
        /* an event in the transparent calendar must not appear in
         * the Sec. 5 reply (single-calendar store view: /ghost only
         * contributes nothing; /busy test above already deleted its
         * event, /home-cal holds sched-uid-1 at 10:00 on the 16th) --
         * instead assert directly: put a distinct-time event in
         * /ghost and re-run the Sec. 5 query for a window covering
         * only that event. */
        const char *ghost_ev =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:ghost-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261218T090000Z\r\nDTEND:20261218T100000Z\r\nSUMMARY:Ghost\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/ghost/g1.ics", ghost_ev, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        const char *fb_ghost =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n"
            "BEGIN:VFREEBUSY\r\nUID:fb-ghost\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261218T000000Z\r\nDTEND:20261219T000000Z\r\n"
            "ORGANIZER:mailto:alice@localhost\r\n"
            "ATTENDEE:mailto:alice@localhost\r\n"
            "END:VFREEBUSY\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("POST", "/outbox", fb_ghost, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(!body_contains(&r, "20261218T090000Z/20261218T100000Z"));
        dav_response_free(&r);
        /* REPORT free-busy-query on /ghost likewise empty */
        const char *fbq = "<?xml version=\"1.0\"?><C:free-busy-query "
                          "xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">"
                          "<C:time-range start=\"20261218T000000Z\" end=\"20261219T000000Z\"/>"
                          "</C:free-busy-query>";
        CHECK(do_req("REPORT", "/ghost", fbq, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(!body_contains(&r, "FREEBUSY;"));
        dav_response_free(&r);
        /* flip to opaque via PROPPATCH */
        const char *pp_opaque =
            "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
            "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>"
            "<C:schedule-calendar-transp><C:opaque/></C:schedule-calendar-transp>"
            "</D:prop></D:set></D:propertyupdate>";
        CHECK(do_req("PROPPATCH", "/ghost", pp_opaque, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(!body_contains(&r, "403"));
        dav_response_free(&r);
        CHECK(do_req("PROPFIND", "/ghost", pf_transp, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(body_contains(&r, "opaque"));
        CHECK(!body_contains(&r, "transparent"));
        dav_response_free(&r);
        /* now the REPORT sees the event */
        CHECK(do_req("REPORT", "/ghost", fbq, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(body_contains(&r, "20261218T090000Z/20261218T100000Z"));
        dav_response_free(&r);
        CHECK(do_req("DELETE", "/ghost/g1.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
    }
    /* --- RFC 6638 Sec. 3.2.1/3.2.2: implicit scheduling on PUT ---
     * An organizer PUT stamps SCHEDULE-STATUS on attendee rows
     * (remote -> 5.3 no transport); an attendee PUT stamps the
     * ORGANIZER row (2.0). DELETE removes the local counterpart. */
    {
        CHECK(do_req("MKCALENDAR", "/impl", NULL, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        const char *org_put =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:impl-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Impl\r\n"
            "ORGANIZER:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.com\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/impl/imp.ics", org_put, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        CHECK(do_req("GET", "/impl/imp.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(body_contains(&r, "SCHEDULE-STATUS"));
        CHECK(body_contains(&r, "5.3"));
        dav_response_free(&r);
        /* attendee PUT: organizer row gets SCHEDULE-STATUS 2.0 */
        const char *att_put =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:impl-2@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Att\r\n"
            "ORGANIZER:mailto:bob@example.com\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/impl/att.ics", att_put, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        CHECK(do_req("GET", "/impl/att.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(body_contains(&r, "ORGANIZER;SCHEDULE-STATUS=2.0"));
        dav_response_free(&r);
        /* CLIENT agent on the organizer row: no stamping */
        const char *cli_put =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
            "BEGIN:VEVENT\r\nUID:impl-3@test\r\nDTSTAMP:20261215T120000Z\r\n"
            "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Cli\r\n"
            "ORGANIZER;SCHEDULE-AGENT=CLIENT:mailto:bob@example.com\r\n"
            "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/impl/cli.ics", cli_put, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        CHECK(do_req("GET", "/impl/cli.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 200);
        CHECK(!body_contains(&r, "SCHEDULE-STATUS"));
        dav_response_free(&r);
        /* DELETE counterpart: deleting the organizer copy removes
         * the attendee copy with the same UID */
        const char *dup_ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                             "BEGIN:VEVENT\r\nUID:impl-dup@test\r\nDTSTAMP:20261215T120000Z\r\n"
                             "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:Dup\r\n"
                             "ORGANIZER:mailto:alice@localhost\r\n"
                             "END:VEVENT\r\nEND:VCALENDAR\r\n";
        CHECK(do_req("PUT", "/impl/dupa.ics", dup_ev, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        /* second copy with same UID in another calendar (PUT allows
         * same UID across collections; duplicate check is per-coll) */
        CHECK(do_req("MKCALENDAR", "/impl2", NULL, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        CHECK(do_req("PUT", "/impl2/dupb.ics", dup_ev, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
        CHECK(do_req("DELETE", "/impl/dupa.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
        CHECK(do_req("GET", "/impl2/dupb.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 404);
        dav_response_free(&r);
        CHECK(do_req("DELETE", "/impl/imp.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
        CHECK(do_req("DELETE", "/impl/att.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
        CHECK(do_req("DELETE", "/impl/cli.ics", NULL, &r) == DAV_OK);
        CHECK(r.status == 204);
        dav_response_free(&r);
    }
    /* POST somewhere else -> 405 */
    CHECK(do_req("POST", "/inbox", req_body, &r) == DAV_OK);
    CHECK(r.status == 405);
    dav_response_free(&r);
    CHECK(do_req("POST", "/", req_body, &r) == DAV_OK);
    CHECK(r.status == 405);
    dav_response_free(&r);
    g_store = save;
    dav_store_close(vs);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    int rc = system(cmd);
    (void)rc;
    printf("scheduling ok\n");
}

static void test_report_queries(void) {
    /* REPORT dispatch (queries.c/report.c): calendar-multiget,
     * calendar-query (with expand), and sync-collection on a vdir
     * store. These paths are otherwise only reached by litmus and
     * the caldav tester, so ctest replay covered ~17-25% of them. */
    char tmpl[] = "/tmp/alldav-reporttest-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    dav_err_t err = DAV_OK;
    dav_store_t *vs = dav_store_open_vdir(dir, "alice", &err);
    CHECK(vs != NULL && err == DAV_OK);
    dav_store_t *save = g_store;
    g_store = vs;
    dav_response_t r;
    CHECK(do_req("MKCALENDAR", "/cal", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    const char *ev1 = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                      "BEGIN:VEVENT\r\nUID:rep-1@test\r\nDTSTAMP:20261215T120000Z\r\n"
                      "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:One\r\n"
                      "ORGANIZER:mailto:alice@localhost\r\n"
                      "ATTENDEE:mailto:bob@example.com\r\n"
                      "END:VEVENT\r\n"
                      "BEGIN:VEVENT\r\nUID:rep-2@test\r\nDTSTAMP:20261215T120000Z\r\n"
                      "DTSTART:20261217T100000Z\r\nDTEND:20261217T110000Z\r\nSUMMARY:Two\r\n"
                      "RRULE:FREQ=DAILY;COUNT=3\r\n"
                      "END:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(do_req("PUT", "/cal/ev1.ics", ev1, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    const char *ev2 = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                      "BEGIN:VEVENT\r\nUID:rep-3@test\r\nDTSTAMP:20261215T120000Z\r\n"
                      "DTSTART:20261220T090000Z\r\nDTEND:20261220T100000Z\r\nSUMMARY:Three\r\n"
                      "END:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(do_req("PUT", "/cal/ev2.ics", ev2, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);

    /* calendar-multiget: one hit, one miss */
    const char *mg = "<?xml version=\"1.0\"?><C:calendar-multiget xmlns:D=\"DAV:\" "
                     "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                     "<D:getetag/><C:calendar-data/></D:prop>"
                     "<D:href>/cal/ev1.ics</D:href><D:href>/cal/missing.ics</D:href>"
                     "</C:calendar-multiget>";
    CHECK(do_req("REPORT", "/cal", mg, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "UID:rep-1@test"));
    CHECK(body_contains(&r, "404"));
    dav_response_free(&r);

    /* calendar-query with a time-range filter + expand */
    const char *cq = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                     "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                     "<D:getetag/><C:calendar-data><C:expand start=\"20261216T000000Z\" "
                     "end=\"20261219T000000Z\"/></C:calendar-data></D:prop>"
                     "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter "
                     "name=\"VEVENT\"><C:time-range start=\"20261216T000000Z\" "
                     "end=\"20261219T000000Z\"/></C:comp-filter></C:comp-filter>"
                     "</C:filter></C:calendar-query>";
    const char *hdrs_d1[] = {"Depth: 1"};
    CHECK(do_req_h("REPORT", "/cal", cq, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "rep-1@test"));
    CHECK(body_contains(&r, "rep-2@test"));
    dav_response_free(&r);

    /* calendar-query on a missing collection -> 404; on a file -> 403 */
    CHECK(do_req_h("REPORT", "/nope", cq, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    CHECK(do_req_h("REPORT", "/cal/ev1.ics", cq, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 403);
    dav_response_free(&r);

    /* sync-collection: full sync, then incremental with the token */
    const char *sc0 = "<?xml version=\"1.0\"?><D:sync-collection xmlns:D=\"DAV:\">"
                      "<D:sync-token/><D:sync-level>1</D:sync-level><D:prop>"
                      "<D:getetag/></D:prop></D:sync-collection>";
    CHECK(do_req("REPORT", "/cal", sc0, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "ev1.ics"));
    CHECK(body_contains(&r, "ev2.ics"));
    CHECK(body_contains(&r, "sync-token"));
    dav_response_free(&r);
    /* token from a fresh full sync drives an (empty) incremental */
    char tokbuf[256];
    CHECK(do_req("REPORT", "/cal", sc0, &r) == DAV_OK);
    CHECK(body_contains(&r, "sync-token"));
    {
        /* crude token scrape: text between <D:sync-token> and </D:sync-token> */
        const char *b = r.body.data;
        const char *s = strstr(b, "<D:sync-token>");
        CHECK(s != NULL);
        s += strlen("<D:sync-token>");
        const char *e = strstr(s, "</D:sync-token>");
        CHECK(e != NULL && (size_t)(e - s) < sizeof(tokbuf));
        memcpy(tokbuf, s, (size_t)(e - s));
        tokbuf[e - s] = '\0';
    }
    dav_response_free(&r);
    char sc1[1024];
    snprintf(sc1, sizeof(sc1),
             "<?xml version=\"1.0\"?><D:sync-collection xmlns:D=\"DAV:\">"
             "<D:sync-token>%s</D:sync-token><D:sync-level>1</D:sync-level>"
             "<D:prop><D:getetag/></D:prop></D:sync-collection>",
             tokbuf);
    CHECK(do_req("REPORT", "/cal", sc1, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);
    /* delete one member: incremental sync reports the deletion */
    CHECK(do_req("DELETE", "/cal/ev2.ics", NULL, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    CHECK(do_req("REPORT", "/cal", sc1, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "ev2.ics"));
    CHECK(body_contains(&r, "404"));
    dav_response_free(&r);
    /* bad token -> 403 D:valid-sync-token */
    const char *sc_bad = "<?xml version=\"1.0\"?><D:sync-collection xmlns:D=\"DAV:\">"
                         "<D:sync-token>bogus-token</D:sync-token><D:sync-level>1</D:sync-level>"
                         "<D:prop><D:getetag/></D:prop></D:sync-collection>";
    CHECK(do_req("REPORT", "/cal", sc_bad, &r) == DAV_OK);
    CHECK(r.status == 403);
    CHECK(body_contains(&r, "valid-sync-token"));
    dav_response_free(&r);
    /* unknown REPORT root -> 501; empty body -> 400 */
    const char *unk = "<?xml version=\"1.0\"?><D:blah xmlns:D=\"DAV:\"></D:blah>";
    CHECK(do_req("REPORT", "/cal", unk, &r) == DAV_OK);
    CHECK(r.status == 501);
    dav_response_free(&r);
    CHECK(do_req("REPORT", "/cal", NULL, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);

    g_store = save;
    dav_store_close(vs);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    int rc = system(cmd);
    (void)rc;
    printf("report queries ok\n");
}

static void test_report_surface2(void) {
    /* REPORT surface part 2 (ctest replay coverage for queries.c /
       report.c paths litmus and the tester reach but ctest did not:
       prop-filter text-match variants, param-filters, VALARM
       time-range, addressbook-query/multiget, free-busy-query,
       principal-property-search, sync-collection limits). */
    char tmpl[] = "/tmp/alldav-rep2test-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    dav_err_t err = DAV_OK;
    dav_store_t *vs = dav_store_open_vdir(dir, "alice", &err);
    CHECK(vs != NULL && err == DAV_OK);
    dav_store_t *save = g_store;
    g_store = vs;
    dav_response_t r;
    const char *hdrs_d1[] = {"Depth: 1"};
    const char *hdrs_d0[] = {"Depth: 0"};

    CHECK(do_req("MKCALENDAR", "/cal", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    const char *ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                     "BEGIN:VEVENT\r\nUID:q1@test\r\nDTSTAMP:20261215T120000Z\r\n"
                     "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\n"
                     "SUMMARY:Team Lunch Meeting\r\n"
                     "ORGANIZER:mailto:alice@localhost\r\n"
                     "ATTENDEE;CN=Alice Liddell:mailto:alice@example.com\r\n"
                     "BEGIN:VALARM\r\nTRIGGER:-PT15M\r\nACTION:DISPLAY\r\n"
                     "END:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(do_req("PUT", "/cal/ev.ics", ev, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);

    /* calendar-query: prop-filter text-match, one variant per request.
       Each expects the single event to match or not. */
    struct {
        const char *filter;
        bool want;
    } pf_cases[] = {
        /* contains, default caseless */
        {"<C:prop-filter name=\"SUMMARY\"><C:text-match>Lunch</C:text-match>"
         "</C:prop-filter>",
         true},
        /* equals, exact case */
        {"<C:prop-filter name=\"SUMMARY\"><C:text-match match-type=\"equals\" "
         "collation=\"i;ascii-case-sensitive\">Team Lunch Meeting</C:text-match>"
         "</C:prop-filter>",
         true},
        /* equals, wrong case with case-sensitive collation -> no match */
        {"<C:prop-filter name=\"SUMMARY\"><C:text-match match-type=\"equals\" "
         "collation=\"i;ascii-case-sensitive\">team lunch meeting</C:text-match>"
         "</C:prop-filter>",
         false},
        /* starts-with / ends-with */
        {"<C:prop-filter name=\"SUMMARY\"><C:text-match match-type=\"starts-with\">"
         "Team</C:text-match></C:prop-filter>",
         true},
        {"<C:prop-filter name=\"SUMMARY\"><C:text-match match-type=\"ends-with\">"
         "Meeting</C:text-match></C:prop-filter>",
         true},
        {"<C:prop-filter name=\"SUMMARY\"><C:text-match match-type=\"ends-with\">"
         "Lunch</C:text-match></C:prop-filter>",
         false},
        /* i;octet is exact too */
        {"<C:prop-filter name=\"SUMMARY\"><C:text-match collation=\"i;octet\">lunch"
         "</C:text-match></C:prop-filter>",
         false},
        /* negate-condition flips a non-match into a match */
        {"<C:prop-filter name=\"SUMMARY\"><C:text-match negate-condition=\"yes\">"
         "Dinner</C:text-match></C:prop-filter>",
         true},
        /* is-not-defined on a present prop -> no match; on absent -> match */
        {"<C:prop-filter name=\"SUMMARY\"><C:is-not-defined/></C:prop-filter>", false},
        {"<C:prop-filter name=\"LOCATION\"><C:is-not-defined/></C:prop-filter>", true},
        /* bare prop-filter with no children tests defined-ness */
        {"<C:prop-filter name=\"SUMMARY\"></C:prop-filter>", true},
        {"<C:prop-filter name=\"LOCATION\"></C:prop-filter>", false},
        /* param-filter on ATTENDEE CN */
        {"<C:prop-filter name=\"ATTENDEE\"><C:param-filter name=\"CN\">"
         "<C:text-match>Liddell</C:text-match></C:param-filter></C:prop-filter>",
         true},
        {"<C:prop-filter name=\"ATTENDEE\"><C:param-filter name=\"CN\">"
         "<C:is-not-defined/></C:param-filter></C:prop-filter>",
         false},
        {"<C:prop-filter name=\"ATTENDEE\"><C:param-filter name=\"X-FOO\">"
         "<C:is-not-defined/></C:param-filter></C:prop-filter>",
         true},
        /* test=any at prop-filter level: first fails, second matches */
        {"<C:prop-filter name=\"SUMMARY\" test=\"any\">"
         "<C:text-match>Dinner</C:text-match><C:text-match>Lunch</C:text-match>"
         "</C:prop-filter>",
         true},
        /* test=all (default): first fails -> no match */
        {"<C:prop-filter name=\"SUMMARY\">"
         "<C:text-match>Dinner</C:text-match><C:text-match>Lunch</C:text-match>"
         "</C:prop-filter>",
         false},
    };
    for (size_t i = 0; i < sizeof(pf_cases) / sizeof(pf_cases[0]); i++) {
        char body[2048];
        snprintf(body, sizeof(body),
                 "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                 "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop>"
                 "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter "
                 "name=\"VEVENT\">%s</C:comp-filter></C:comp-filter></C:filter>"
                 "</C:calendar-query>",
                 pf_cases[i].filter);
        CHECK(do_req_h("REPORT", "/cal", body, hdrs_d1, 1, &r) == DAV_OK);
        CHECK(r.status == 207);
        bool hit = body_contains(&r, "q1@test") || body_contains(&r, "ev.ics");
        if (hit != pf_cases[i].want)
            fprintf(stderr, "pf case %zu: hit=%d want=%d filter=%s\n", i, hit, pf_cases[i].want,
                    pf_cases[i].filter);
        CHECK(hit == pf_cases[i].want);
        dav_response_free(&r);
    }

    /* absent subcomponent with is-not-defined matches (VTODO here) */
    const char *absent = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                         "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop>"
                         "<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter "
                         "name=\"VTODO\"><C:is-not-defined/></C:comp-filter>"
                         "</C:comp-filter></C:filter></C:calendar-query>";
    CHECK(do_req_h("REPORT", "/cal", absent, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "ev.ics"));
    dav_response_free(&r);
    /* a present VTODO is required and absent -> no match */
    const char *present_todo = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                               "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                               "<D:getetag/></D:prop><C:filter><C:comp-filter "
                               "name=\"VCALENDAR\"><C:comp-filter name=\"VTODO\"/>"
                               "</C:comp-filter></C:filter></C:calendar-query>";
    CHECK(do_req_h("REPORT", "/cal", present_todo, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(body_contains(&r, "404") || !body_contains(&r, "ev.ics"));
    dav_response_free(&r);

    /* VALARM time-range: the alarm fires 15 min before DTSTART
       (20261216T094500Z); a range covering it matches, one after not */
    const char *alarm_hit = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                            "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                            "<D:getetag/></D:prop><C:filter><C:comp-filter "
                            "name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">"
                            "<C:comp-filter name=\"VALARM\"><C:time-range "
                            "start=\"20261216T090000Z\" end=\"20261216T100000Z\"/>"
                            "</C:comp-filter></C:comp-filter></C:comp-filter>"
                            "</C:filter></C:calendar-query>";
    CHECK(do_req_h("REPORT", "/cal", alarm_hit, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(body_contains(&r, "ev.ics"));
    dav_response_free(&r);
    const char *alarm_miss = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                             "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                             "<D:getetag/></D:prop><C:filter><C:comp-filter "
                             "name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">"
                             "<C:comp-filter name=\"VALARM\"><C:time-range "
                             "start=\"20261216T110000Z\" end=\"20261216T120000Z\"/>"
                             "</C:comp-filter></C:comp-filter></C:comp-filter>"
                             "</C:filter></C:calendar-query>";
    CHECK(do_req_h("REPORT", "/cal", alarm_miss, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(!body_contains(&r, "ev.ics"));
    dav_response_free(&r);

    /* bad time-range attribute -> filter does not match (no 500) */
    const char *bad_tr = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                         "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                         "<D:getetag/></D:prop><C:filter><C:comp-filter "
                         "name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">"
                         "<C:time-range start=\"bogus\" end=\"20261216T120000Z\"/>"
                         "</C:comp-filter></C:comp-filter></C:filter>"
                         "</C:calendar-query>";
    CHECK(do_req_h("REPORT", "/cal", bad_tr, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(!body_contains(&r, "ev.ics"));
    dav_response_free(&r);

    /* limit/nresults caps emitted resources */
    const char *lim0 = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                       "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop>"
                       "<C:filter><C:comp-filter name=\"VCALENDAR\"/></C:filter>"
                       "<D:limit><D:nresults>0</D:nresults></D:limit></C:calendar-query>";
    CHECK(do_req_h("REPORT", "/cal", lim0, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(!body_contains(&r, "ev.ics"));
    dav_response_free(&r);
    /* depth 0 emits nothing */
    const char *allq = "<?xml version=\"1.0\"?><C:calendar-query xmlns:D=\"DAV:\" "
                       "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop>"
                       "<C:filter><C:comp-filter name=\"VCALENDAR\"/></C:filter>"
                       "</C:calendar-query>";
    CHECK(do_req_h("REPORT", "/cal", allq, hdrs_d0, 1, &r) == DAV_OK);
    CHECK(!body_contains(&r, "ev.ics"));
    dav_response_free(&r);

    /* free-busy-query: busy period present, error shapes, depth 0 */
    const char *fb = "<?xml version=\"1.0\"?><C:free-busy-query xmlns:D=\"DAV:\" "
                     "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range "
                     "start=\"20261216T000000Z\" end=\"20261217T000000Z\"/>"
                     "</C:free-busy-query>";
    CHECK(do_req_h("REPORT", "/cal", fb, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "VFREEBUSY"));
    CHECK(body_contains(&r, "FREEBUSY:20261216T100000Z/20261216T110000Z"));
    dav_response_free(&r);
    CHECK(do_req_h("REPORT", "/cal", fb, hdrs_d0, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(!body_contains(&r, "FREEBUSY:"));
    dav_response_free(&r);
    /* transparent collection contributes no busy time */
    const char *pp_tr = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
                        "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>"
                        "<C:schedule-calendar-transp>transparent"
                        "</C:schedule-calendar-transp></D:prop></D:set></D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/cal", pp_tr, &r) == DAV_OK);
    dav_response_free(&r);
    CHECK(do_req_h("REPORT", "/cal", fb, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(!body_contains(&r, "FREEBUSY:"));
    dav_response_free(&r);
    const char *pp_op = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
                        "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>"
                        "<C:schedule-calendar-transp>opaque"
                        "</C:schedule-calendar-transp></D:prop></D:set></D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/cal", pp_op, &r) == DAV_OK);
    dav_response_free(&r);
    /* missing/invalid time-range -> 400; on a file -> 403; missing -> 404 */
    const char *fb_notr = "<?xml version=\"1.0\"?><C:free-busy-query xmlns:D=\"DAV:\" "
                          "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"></C:free-busy-query>";
    CHECK(do_req_h("REPORT", "/cal", fb_notr, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    CHECK(do_req_h("REPORT", "/cal/ev.ics", fb, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 403);
    dav_response_free(&r);
    CHECK(do_req_h("REPORT", "/nope", fb, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);

    /* addressbook: members, addressbook-query filters, multiget */
    CHECK(do_req("MKCOL", "/addr", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    const char *vc1 = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:bob-1@test\r\nFN:Bobs Burgers\r\n"
                      "EMAIL;TYPE=HOME:bob@example.com\r\nTEL;TYPE=WORK:+1-555\r\n"
                      "END:VCARD\r\n";
    const char *vc2 = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:alice-1@test\r\nFN:Alice Aardvark\r\n"
                      "EMAIL;TYPE=HOME:alice@example.com\r\nEND:VCARD\r\n";
    CHECK(do_req("PUT", "/addr/bob.vcf", vc1, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    CHECK(do_req("PUT", "/addr/alice.vcf", vc2, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);

    /* no filter: every parseable member matches */
    const char *aq_all = "<?xml version=\"1.0\"?><CR:addressbook-query xmlns:D=\"DAV:\" "
                         "xmlns:CR=\"urn:ietf:params:xml:ns:carddav\"><D:prop>"
                         "<D:getetag/></D:prop></CR:addressbook-query>";
    CHECK(do_req_h("REPORT", "/addr", aq_all, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "bob.vcf") && body_contains(&r, "alice.vcf"));
    dav_response_free(&r);
    /* FN text-match equals / contains, param-filter TYPE, is-not-defined */
    const char *aq_fn = "<?xml version=\"1.0\"?><CR:addressbook-query xmlns:D=\"DAV:\" "
                        "xmlns:CR=\"urn:ietf:params:xml:ns:carddav\"><D:prop>"
                        "<D:getetag/><CR:addressbook-data/></D:prop>"
                        "<CR:filter><CR:prop-filter name=\"FN\">"
                        "<CR:text-match match-type=\"equals\" "
                        "collation=\"i;ascii-case-sensitive\">Bobs Burgers</CR:text-match>"
                        "</CR:prop-filter></CR:filter></CR:addressbook-query>";
    CHECK(do_req_h("REPORT", "/addr", aq_fn, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(body_contains(&r, "bob.vcf"));
    CHECK(!body_contains(&r, "alice.vcf"));
    CHECK(body_contains(&r, "Bobs Burgers")); /* addressbook-data payload */
    dav_response_free(&r);
    const char *aq_param = "<?xml version=\"1.0\"?><CR:addressbook-query xmlns:D=\"DAV:\" "
                           "xmlns:CR=\"urn:ietf:params:xml:ns:carddav\"><D:prop>"
                           "<D:getetag/></D:prop><CR:filter><CR:prop-filter name=\"TEL\">"
                           "<CR:param-filter name=\"TYPE\"><CR:text-match>WORK"
                           "</CR:text-match></CR:param-filter></CR:prop-filter>"
                           "</CR:filter></CR:addressbook-query>";
    CHECK(do_req_h("REPORT", "/addr", aq_param, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(body_contains(&r, "bob.vcf"));
    CHECK(!body_contains(&r, "alice.vcf"));
    dav_response_free(&r);
    const char *aq_nodef = "<?xml version=\"1.0\"?><CR:addressbook-query xmlns:D=\"DAV:\" "
                           "xmlns:CR=\"urn:ietf:params:xml:ns:carddav\"><D:prop>"
                           "<D:getetag/></D:prop><CR:filter><CR:prop-filter name=\"TEL\">"
                           "<CR:param-filter name=\"TYPE\"><CR:is-not-defined/>"
                           "</CR:param-filter></CR:prop-filter></CR:filter>"
                           "</CR:addressbook-query>";
    CHECK(do_req_h("REPORT", "/addr", aq_nodef, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(!body_contains(&r, "bob.vcf"));
    CHECK(body_contains(&r, "alice.vcf"));
    dav_response_free(&r);
    /* addressbook-query error shapes */
    CHECK(do_req_h("REPORT", "/addr/bob.vcf", aq_all, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 403);
    dav_response_free(&r);
    CHECK(do_req_h("REPORT", "/nope", aq_all, hdrs_d1, 1, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    /* depth 0 emits nothing */
    CHECK(do_req_h("REPORT", "/addr", aq_all, hdrs_d0, 1, &r) == DAV_OK);
    CHECK(!body_contains(&r, "bob.vcf"));
    dav_response_free(&r);

    /* addressbook-multiget: hit, miss, absolute-URL href */
    const char *amg = "<?xml version=\"1.0\"?><CR:addressbook-multiget xmlns:D=\"DAV:\" "
                      "xmlns:CR=\"urn:ietf:params:xml:ns:carddav\"><D:prop>"
                      "<CR:addressbook-data/></D:prop>"
                      "<D:href>/addr/bob.vcf</D:href>"
                      "<D:gethref>http://127.0.0.1:8080/addr/alice.vcf</D:gethref>"
                      "<D:href>/addr/missing.vcf</D:href></CR:addressbook-multiget>";
    CHECK(do_req("REPORT", "/addr", amg, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "Bobs Burgers"));
    CHECK(body_contains(&r, "Alice Aardvark"));
    CHECK(body_contains(&r, "404"));
    dav_response_free(&r);

    /* calendar-multiget with expand + limit-recurrences */
    const char *mgx = "<?xml version=\"1.0\"?><C:calendar-multiget xmlns:D=\"DAV:\" "
                      "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                      "<C:calendar-data><C:expand start=\"20261216T000000Z\" "
                      "end=\"20261217T000000Z\"/><C:limit-recurrences>5"
                      "</C:limit-recurrences></C:calendar-data></D:prop>"
                      "<D:href>/cal/ev.ics</D:href></C:calendar-multiget>";
    CHECK(do_req("REPORT", "/cal", mgx, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "q1@test"));
    dav_response_free(&r);
    /* bad expand bounds -> 400 */
    const char *mgx_bad = "<?xml version=\"1.0\"?><C:calendar-multiget xmlns:D=\"DAV:\" "
                          "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                          "<C:calendar-data><C:expand start=\"bogus\" "
                          "end=\"20261217T000000Z\"/></C:calendar-data></D:prop>"
                          "<D:href>/cal/ev.ics</D:href></C:calendar-multiget>";
    CHECK(do_req("REPORT", "/cal", mgx_bad, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);

    /* principal-property-search: match, no-match, wrong-prop, empty prop */
    const char *pps_match = "<?xml version=\"1.0\"?><D:principal-property-search "
                            "xmlns:D=\"DAV:\"><D:property-search><D:prop>"
                            "<D:displayname/></D:prop><D:match>ali</D:match>"
                            "</D:property-search><D:prop><D:displayname/></D:prop>"
                            "</D:principal-property-search>";
    CHECK(do_req("REPORT", "/principals/alice", pps_match, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "alice"));
    dav_response_free(&r);
    const char *pps_nomatch = "<?xml version=\"1.0\"?><D:principal-property-search "
                              "xmlns:D=\"DAV:\"><D:property-search><D:prop>"
                              "<D:displayname/></D:prop><D:match>zzz-no-such-user"
                              "</D:match></D:property-search><D:prop>"
                              "<D:displayname/></D:prop></D:principal-property-search>";
    CHECK(do_req("REPORT", "/principals/alice", pps_nomatch, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(!body_contains(&r, ">alice<"));
    dav_response_free(&r);
    const char *pps_wrongprop = "<?xml version=\"1.0\"?><D:principal-property-search "
                                "xmlns:D=\"DAV:\"><D:property-search><D:prop>"
                                "<D:calendar-home-set/></D:prop><D:match>ali</D:match>"
                                "</D:property-search><D:prop><D:displayname/></D:prop>"
                                "</D:principal-property-search>";
    CHECK(do_req("REPORT", "/principals/alice", pps_wrongprop, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(!body_contains(&r, ">alice<"));
    dav_response_free(&r);
    const char *pps_empty = "<?xml version=\"1.0\"?><D:principal-property-search "
                            "xmlns:D=\"DAV:\"><D:prop/></D:principal-property-search>";
    CHECK(do_req("REPORT", "/principals/alice", pps_empty, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);

    /* sync-collection: limit handling and error shapes */
    const char *sc_lim = "<?xml version=\"1.0\"?><D:sync-collection xmlns:D=\"DAV:\">"
                         "<D:sync-token/><D:sync-level>1</D:sync-level><D:prop>"
                         "<D:getetag/></D:prop><D:limit><D:nresults>1</D:nresults>"
                         "</D:limit></D:sync-collection>";
    CHECK(do_req("REPORT", "/addr", sc_lim, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "507")); /* truncated at limit 1 with 2 members */
    dav_response_free(&r);
    const char *sc_badlim = "<?xml version=\"1.0\"?><D:sync-collection xmlns:D=\"DAV:\">"
                            "<D:sync-token/><D:sync-level>1</D:sync-level><D:prop>"
                            "<D:getetag/></D:prop><D:limit><D:nresults>many"
                            "</D:nresults></D:limit></D:sync-collection>";
    CHECK(do_req("REPORT", "/addr", sc_badlim, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    const char *sc0 = "<?xml version=\"1.0\"?><D:sync-collection xmlns:D=\"DAV:\">"
                      "<D:sync-token/><D:sync-level>1</D:sync-level><D:prop>"
                      "<D:getetag/></D:prop></D:sync-collection>";
    CHECK(do_req("REPORT", "/addr/bob.vcf", sc0, &r) == DAV_OK);
    CHECK(r.status == 403);
    dav_response_free(&r);
    CHECK(do_req("REPORT", "/nope", sc0, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);

    /* malformed XML body -> 400 */
    CHECK(do_req("REPORT", "/cal", "<not-xml", &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);

    g_store = save;
    dav_store_close(vs);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    int rc = system(cmd);
    (void)rc;
    printf("report surface2 ok\n");
}

static void test_filter_files(void) {
    /* Nextcloud Tier 2: oc:favorite + filter-files REPORT. */
    dav_response_t r;
    CHECK(do_req("MKCOL", "/ff", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    put("/ff/a.txt", "A", 201);
    put("/ff/b.txt", "B", 201);
    const char *pp = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
                     "xmlns:oc=\"http://nextcloud.org/ns\"><D:set><D:prop>"
                     "<oc:favorite>true</oc:favorite></D:prop></D:set></D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/ff/a.txt", pp, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);
    const char *rep = "<?xml version=\"1.0\"?><oc:filter-files xmlns:D=\"DAV:\" "
                      "xmlns:oc=\"http://nextcloud.org/ns\"><D:prop><D:getetag/></D:prop>"
                      "<oc:filter-rules><oc:favorite>true</oc:favorite></oc:filter-rules>"
                      "</oc:filter-files>";
    CHECK(do_req("REPORT", "/ff", rep, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "a.txt"));
    CHECK(!body_contains(&r, "b.txt"));
    dav_response_free(&r);
    printf("filter-files ok\n");
}

static void test_options(void) {
    dav_response_t r;
    CHECK(do_req("OPTIONS", "/", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    const char *dav = dav_response_header(&r, "DAV");
    CHECK(dav != NULL && strstr(dav, "1") != NULL);
    dav_response_free(&r);
    printf("options ok\n");
}

static void test_basic_cycle(void) {
    mkcol("/litmus");
    put("/litmus/hello.txt", "hello world", 201);
    put("/litmus/hello.txt", "hello world v2", 204);

    /* GET + etag + HEAD */
    dav_response_t r;
    CHECK(do_req("GET", "/litmus/hello.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "hello world v2"));
    const char *etag = dav_response_header(&r, "ETag");
    CHECK(etag != NULL && etag[0] == '"');
    char etag_copy[128];
    snprintf(etag_copy, sizeof(etag_copy), "%s", etag);
    dav_response_free(&r);

    CHECK(do_req("HEAD", "/litmus/hello.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(r.body.len == 0);
    CHECK(dav_response_header(&r, "Content-Length") != NULL);
    CHECK(strcmp(dav_response_header(&r, "Content-Length"), "14") == 0);
    dav_response_free(&r);

    /* Range */
    dav_request_t req;
    dav_request_init(&req);
    req.method = "GET";
    req.path = strdup("/litmus/hello.txt");
    dav_request_set_header(&req, "Range", "bytes=6-10");
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 206);
    /* materialise */
    if (r.file_fd >= 0) {
        CHECK(r.file_len == 5);
        CHECK(lseek(r.file_fd, (off_t)r.file_off, SEEK_SET) >= 0);
        char buf[64];
        ssize_t n = read(r.file_fd, buf, (size_t)r.file_len);
        CHECK(n == 5);
        buf[n] = '\0';
        CHECK(memcmp(buf, "world", 5) == 0);
    }
    dav_request_free(&req);
    dav_response_free(&r);

    /* If-None-Match -> 304 */
    dav_request_init(&req);
    req.method = "GET";
    req.path = strdup("/litmus/hello.txt");
    dav_request_set_header(&req, "If-None-Match", etag_copy);
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 304);
    dav_request_free(&req);
    dav_response_free(&r);

    /* DELETE + GET 404 */
    CHECK(do_req("DELETE", "/litmus/hello.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    CHECK(do_req("GET", "/litmus/hello.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    printf("basic cycle ok\n");
}

static void test_quota(void) {
    /* fs store: owner root = first segment. Quota 16 bytes under
     * /alice; /bob is a separate owner root with its own budget. */
    dav_response_t r;
    CHECK(do_req("MKCOL", "/alice", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    CHECK(do_req("MKCOL", "/bob", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    /* occupy 1 byte under /bob so a 16-byte cross-owner MOVE
     * cannot fit /bob's 16-byte budget */
    CHECK(do_req("PUT", "/bob/tiny", "x", &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    dav_store_set_quota(g_store, 16);
    /* 10-byte file fits */
    CHECK(do_req("PUT", "/alice/f1", "0123456789", &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    /* another 10 would exceed 16 */
    CHECK(do_req("PUT", "/alice/f2", "0123456789", &r) == DAV_OK);
    CHECK(r.status == 507);
    dav_response_free(&r);
    /* overwrite credit: replacing the 10-byte file with 16 bytes fits */
    CHECK(do_req("PUT", "/alice/f1", "0123456789abcdef", &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    /* and 17 does not */
    CHECK(do_req("PUT", "/alice/f1", "0123456789abcdefg", &r) == DAV_OK);
    CHECK(r.status == 507);
    dav_response_free(&r);
    /* COPY charges the destination root */
    {
        const char *hdrs[] = {"Destination: /dav/alice/f3"};
        CHECK(do_req_h("COPY", "/alice/f1", NULL, hdrs, 1, &r) == DAV_OK);
        CHECK(r.status == 507);
        dav_response_free(&r);
    }
    /* MOVE within the same owner root is free (201: fresh destination) */
    {
        const char *hdrs[] = {"Destination: /dav/alice/f1moved"};
        CHECK(do_req_h("MOVE", "/alice/f1", NULL, hdrs, 1, &r) == DAV_OK);
        CHECK(r.status == 201);
        dav_response_free(&r);
    }
    /* cross-owner MOVE charges the destination root */
    {
        const char *hdrs[] = {"Destination: /dav/bob/big"};
        CHECK(do_req_h("MOVE", "/alice/f1moved", NULL, hdrs, 1, &r) == DAV_OK);
        CHECK(r.status == 507);
        dav_response_free(&r);
    }
    /* PROPFIND reports remaining bytes under a quota */
    CHECK(do_req("PROPFIND", "/alice", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "quota-used-bytes"));
    CHECK(body_contains(&r, "quota-available-bytes"));
    dav_response_free(&r);
    /* unlimited again: writes flow */
    dav_store_set_quota(g_store, 0);
    CHECK(do_req("PUT", "/alice/f2", "0123456789", &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    printf("quota ok\n");
}

static void test_put_errors(void) {
    dav_response_t r;
    /* no parent -> 409 */
    CHECK(do_req("PUT", "/no-such-dir/file.txt", "x", &r) == DAV_OK);
    CHECK(r.status == 409);
    dav_response_free(&r);
    /* PUT onto collection -> 405 */
    CHECK(do_req("PUT", "/litmus", "x", &r) == DAV_OK);
    CHECK(r.status == 405);
    dav_response_free(&r);
    /* MKCOL existing -> 405 */
    CHECK(do_req("MKCOL", "/litmus", NULL, &r) == DAV_OK);
    CHECK(r.status == 405);
    dav_response_free(&r);
    /* MKCOL with body -> 415 */
    CHECK(do_req("MKCOL", "/litmus/withbody", "<x/>", &r) == DAV_OK);
    CHECK(r.status == 415);
    dav_response_free(&r);
    printf("put errors ok\n");
}

static void test_propfind(void) {
    put("/litmus/a.txt", "AAA", 201);
    put("/litmus/b.txt", "BBBB", 201);
    dav_response_t r;
    const char *body =
        "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\">"
        "<D:prop><D:getetag/><D:resourcetype/><D:displayname/></D:prop></D:propfind>";
    CHECK(do_req("PROPFIND", "/litmus", body, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "a.txt") && body_contains(&r, "b.txt"));
    CHECK(body_contains(&r, "getetag"));
    CHECK(body_contains(&r, "<D:collection/>"));
    dav_response_free(&r);
    /* allprop (empty body) */
    CHECK(do_req("PROPFIND", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "getcontentlength"));
    dav_response_free(&r);
    /* missing -> 404 */
    CHECK(do_req("PROPFIND", "/litmus/nope", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    printf("propfind ok\n");
}

static void test_proppatch(void) {
    dav_response_t r;
    const char *body =
        "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\">"
        "<D:set><D:prop><x:author xmlns:x=\"urn:test\">alice</x:author></D:prop></D:set>"
        "</D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/litmus/a.txt", body, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "200"));
    dav_response_free(&r);
    /* visible in PROPFIND allprop */
    CHECK(do_req("PROPFIND", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "alice"));
    dav_response_free(&r);
    /* delete it */
    const char *del = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\">"
                      "<D:remove><D:prop><x:author xmlns:x=\"urn:test\"/></D:prop></D:remove>"
                      "</D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/litmus/a.txt", del, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);
    CHECK(do_req("PROPFIND", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(!body_contains(&r, "alice"));
    dav_response_free(&r);
    /* live prop patch -> per-prop 403 inside 207 */
    const char *live = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\">"
                       "<D:set><D:prop><D:getetag>\"x\"</D:getetag></D:prop></D:set>"
                       "</D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/litmus/a.txt", live, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "403"));
    dav_response_free(&r);
    printf("proppatch ok\n");
}

static void test_copy_move(void) {
    dav_response_t r;
    put("/litmus/src.txt", "copy-me", 201);
    dav_request_t req;
    dav_request_init(&req);
    req.method = "COPY";
    req.path = strdup("/litmus/src.txt");
    dav_request_set_header(&req, "Destination", "/litmus/dst.txt");
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_request_free(&req);
    dav_response_free(&r);
    CHECK(do_req("GET", "/litmus/dst.txt", NULL, &r) == DAV_OK);
    CHECK(body_contains(&r, "copy-me"));
    dav_response_free(&r);
    /* MOVE */
    dav_request_init(&req);
    req.method = "MOVE";
    req.path = strdup("/litmus/dst.txt");
    dav_request_set_header(&req, "Destination", "/litmus/moved.txt");
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_request_free(&req);
    dav_response_free(&r);
    CHECK(do_req("GET", "/litmus/dst.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    /* COPY collection */
    mkcol("/litmus/coll");
    put("/litmus/coll/inner.txt", "inner", 201);
    dav_request_init(&req);
    req.method = "COPY";
    req.path = strdup("/litmus/coll");
    dav_request_set_header(&req, "Destination", "/litmus/coll2");
    dav_response_init(&r);
    CHECK(dav_dispatch(g_store, &req, NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_request_free(&req);
    dav_response_free(&r);
    CHECK(do_req("GET", "/litmus/coll2/inner.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200 && body_contains(&r, "inner"));
    dav_response_free(&r);
    printf("copy/move ok\n");
}

static void test_security(void) {
    dav_response_t r;
    /* managed dotfile invisible */
    CHECK(do_req("GET", "/litmus/.hidden", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);
    /* traversal clamps to root: /litmus/../secret -> /secret (404 here) */
    CHECK(do_req("PUT", "/litmus/../escape.txt", "x", &r) == DAV_OK);
    CHECK(r.status == 201); /* created at /escape.txt, NOT outside root */
    dav_response_free(&r);
    CHECK(do_req("GET", "/escape.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    dav_response_free(&r);
    /* empty LOCK without If/token is a bad refresh request */
    CHECK(do_req("LOCK", "/litmus/a.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    printf("lock-badrefresh ok\n");
    printf("security ok\n");
}

static void test_locks(void) {
    dav_response_t r;
    put("/litmus/lockme.txt", "data", 201);
    const char *lockinfo =
        "<?xml version=\"1.0\"?>"
        "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype><D:owner><D:href>tester</D:href></D:owner>"
        "</D:lockinfo>";
    const char *dh0[] = {"Depth: 0"};
    CHECK(do_req_h("LOCK", "/litmus/lockme.txt", lockinfo, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    const char *lt = dav_response_header(&r, "Lock-Token");
    CHECK(lt != NULL);
    char token[128];
    snprintf(token, sizeof(token), "%s", lt);
    CHECK(strstr(token, "opaquelocktoken:") != NULL);
    CHECK(body_contains(&r, "tester"));
    dav_response_free(&r);

    /* second LOCK conflicts */
    CHECK(do_req_h("LOCK", "/litmus/lockme.txt", lockinfo, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 423);
    dav_response_free(&r);

    /* PUT without If is refused; with the token it succeeds */
    put("/litmus/lockme.txt", "nope", 423);
    char ifhdr[256];
    snprintf(ifhdr, sizeof(ifhdr), "If: (%s)", token);
    const char *hdrs[] = {ifhdr};
    CHECK(do_req_h("PUT", "/litmus/lockme.txt", "yes", hdrs, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    /* bogus-token If fails the precondition (412) */
    const char *bad[] = {"If: (<opaquelocktoken:bogus>)"};
    CHECK(do_req_h("PUT", "/litmus/lockme.txt", "no", bad, 1, &r) == DAV_OK);
    CHECK(r.status == 412);
    dav_response_free(&r);

    /* refresh via empty LOCK + If */
    CHECK(do_req_h("LOCK", "/litmus/lockme.txt", NULL, hdrs, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    dav_response_free(&r);

    /* lockdiscovery visible via PROPFIND */
    const char *pf = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\">"
                     "<D:prop><D:lockdiscovery/><D:supportedlock/></D:prop></D:propfind>";
    CHECK(do_req_h("PROPFIND", "/litmus/lockme.txt", pf, NULL, 0, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "activelock"));
    CHECK(body_contains(&r, "supportedlock"));
    dav_response_free(&r);

    /* UNLOCK with bogus token fails; with ours succeeds */
    const char *badlt[] = {"Lock-Token: <opaquelocktoken:bogus>"};
    CHECK(do_req_h("UNLOCK", "/litmus/lockme.txt", NULL, badlt, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    CHECK(do_req_h("UNLOCK", "/litmus/lockme.txt", NULL, hdrs, 1, &r) == DAV_OK);
    /* note: hdrs carries If:, not Lock-Token: -- swap in a proper one */
    dav_response_free(&r);
    char lthdr[256];
    snprintf(lthdr, sizeof(lthdr), "Lock-Token: %s", token);
    const char *lth[] = {lthdr};
    CHECK(do_req_h("UNLOCK", "/litmus/lockme.txt", NULL, lth, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    /* unlocked again: plain PUT works */
    put("/litmus/lockme.txt", "free", 204);
    printf("locks ok\n");
}

static void test_if_header_parser(void) {
    /* well-formed shapes */
    CHECK(dav_if_header_wellformed("") == 1);
    CHECK(dav_if_header_wellformed("   ") == 1);
    CHECK(dav_if_header_wellformed("(<opaquelocktoken:abc>)") == 1);
    CHECK(dav_if_header_wellformed("(Not <opaquelocktoken:abc>)") == 1);
    CHECK(dav_if_header_wellformed("(Not<opaquelocktoken:abc>)") == 1);
    CHECK(dav_if_header_wellformed("([\"abc123\"])") == 1);
    CHECK(dav_if_header_wellformed("(Not [\"abc123\"])") == 1);
    CHECK(dav_if_header_wellformed("(<t1> [\"e1\"]) (<t2>)") == 1);
    CHECK(dav_if_header_wellformed("<http://127.0.0.1:8080/dav/x> (<t>)") == 1);
    CHECK(dav_if_header_wellformed("<http://127.0.0.1:8080/dav/x> (<t>) (Not <u>)") == 1);
    CHECK(dav_if_header_wellformed("()") == 1); /* empty list: vacuously true */
    CHECK(dav_if_header_wellformed("(<t>   [\"e\" ]	)") == 1);
    /* malformed shapes */
    CHECK(dav_if_header_wellformed("(<opaquelocktoken:abc>") == 0); /* no ) */
    CHECK(dav_if_header_wellformed("(<opaquelocktoken:abc)") == 0); /* no > */
    CHECK(dav_if_header_wellformed("<http://x/y>") == 0);           /* tag, no list */
    CHECK(dav_if_header_wellformed("<http://x/y") == 0);            /* no > at all */
    CHECK(dav_if_header_wellformed("(plainword)") == 0);            /* bare word cond */
    CHECK(dav_if_header_wellformed("<t>") == 0);                    /* token w/o list */
    CHECK(dav_if_header_wellformed("(<t>) garbage") == 0);          /* trailing junk */
    CHECK(dav_if_header_wellformed("(Not)") == 0);                  /* Not then ) */
    CHECK(dav_if_header_wellformed("(<t> [])") == 1);               /* empty etag cond */
    printf("if-header parser ok\n");
}

static void test_locking_surface(void) {
    /* locking.c branches beyond test_locks: Timeout parsing/clamping,
       Depth handling, shared scope + owner serialisation, lock-null
       lifecycle, refresh errors, UNLOCK header shapes, If gate
       etag/tagged/negated semantics. Runs on the fs store (locks on). */
    dav_response_t r;
    put("/litmus/lock2.txt", "data", 201);
    const char *lockinfo =
        "<?xml version=\"1.0\"?>"
        "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype><D:owner><D:href>tester</D:href></D:owner>"
        "</D:lockinfo>";
    const char *dh0[] = {"Depth: 0"};

    /* Timeout: Second-60 honored; response Timeout echoes ~60 */
    const char *to60[] = {"Depth: 0", "Timeout: Second-60"};
    CHECK(do_req_h("LOCK", "/litmus/lock2.txt", lockinfo, to60, 2, &r) == DAV_OK);
    CHECK(r.status == 200);
    const char *to = dav_response_header(&r, "Timeout");
    CHECK(to && (strstr(to, "Second-6") == to || strstr(to, "Second-59") == to ||
                 strstr(to, "Second-60") == to));
    char token[128];
    snprintf(token, sizeof(token), "%s", dav_response_header(&r, "Lock-Token"));
    dav_response_free(&r);

    /* refresh with an unknown token -> 400; without If -> 400;
       with malformed If -> 400 */
    const char *bad_tok[] = {"If: (<opaquelocktoken:bogus>)"};
    CHECK(do_req_h("LOCK", "/litmus/lock2.txt", NULL, bad_tok, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    CHECK(do_req_h("LOCK", "/litmus/lock2.txt", NULL, NULL, 0, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    const char *bad_if[] = {"If: (<opaquelocktoken:x>"};
    CHECK(do_req_h("LOCK", "/litmus/lock2.txt", NULL, bad_if, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);

    /* If gate: negated wrong-token list passes 412 but lock gate
       still blocks (423) */
    const char *neg[] = {"If: (Not <opaquelocktoken:bogus>)"};
    CHECK(do_req_h("PUT", "/litmus/lock2.txt", "no", neg, 1, &r) == DAV_OK);
    CHECK(r.status == 423);
    dav_response_free(&r);
    /* If gate: tagged list for another path does not satisfy 412 for
       this path, but a valid token under any tag pools for the lock
       gate -- here the tag names this file, token valid -> allowed */
    char tagged[512];
    snprintf(tagged, sizeof(tagged), "If: </dav/litmus/lock2.txt> (%s)", token);
    const char *th[] = {tagged};
    CHECK(do_req_h("PUT", "/litmus/lock2.txt", "tagged", th, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    /* tagged for a different existing resource, token valid for this
       lock: applicable(412) is vacuous for this path, token pools */
    snprintf(tagged, sizeof(tagged), "If: </litmus/other.txt> (%s)", token);
    char ifother[256];
    snprintf(ifother, sizeof(ifother), "If: (<opaquelocktoken:other>) (%s)", token);
    const char *oh[] = {ifother};
    CHECK(do_req_h("PUT", "/litmus/lock2.txt", "pooled", oh, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    /* malformed If on PUT -> 400 (before any lock check) */
    const char *mif[] = {"If: (<x>"};
    CHECK(do_req_h("PUT", "/litmus/lock2.txt", "no", mif, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    /* etag condition: need current etag via PROPFIND */
    {
        const char *pf = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\">"
                         "<D:prop><D:getetag/></D:prop></D:propfind>";
        CHECK(do_req("PROPFIND", "/litmus/lock2.txt", pf, &r) == DAV_OK);
        CHECK(r.status == 207);
        /* crude scrape of the etag value from the multistatus */
        const char *b = r.body.data;
        const char *s = strstr(b, "<D:getetag>");
        CHECK(s != NULL);
        s += strlen("<D:getetag>");
        const char *e = strstr(s, "</D:getetag>");
        CHECK(e != NULL);
        char etag[128];
        size_t el = (size_t)(e - s);
        CHECK(el < sizeof(etag));
        memcpy(etag, s, el);
        etag[el] = '\0';
        dav_response_free(&r);
        /* etag matches -> 412 gate passes (lock gate still 423s) */
        char eif[256];
        snprintf(eif, sizeof(eif), "If: ([%s])", etag);
        const char *eh[] = {eif};
        CHECK(do_req_h("PUT", "/litmus/lock2.txt", "no", eh, 1, &r) == DAV_OK);
        CHECK(r.status == 423);
        dav_response_free(&r);
        /* weak form W/<etag> also matches */
        snprintf(eif, sizeof(eif), "If: ([W/%s])", etag);
        CHECK(do_req_h("PUT", "/litmus/lock2.txt", "no", eh, 1, &r) == DAV_OK);
        CHECK(r.status == 423);
        dav_response_free(&r);
        /* etag mismatch -> 412 */
        const char *em[] = {"If: ([\"no-such-etag\"])"};
        CHECK(do_req_h("PUT", "/litmus/lock2.txt", "no", em, 1, &r) == DAV_OK);
        CHECK(r.status == 412);
        dav_response_free(&r);
        /* negated etag mismatch holds -> passes 412, lock gate 423 */
        const char *en[] = {"If: (Not [\"no-such-etag\"])"};
        CHECK(do_req_h("PUT", "/litmus/lock2.txt", "no", en, 1, &r) == DAV_OK);
        CHECK(r.status == 423);
        dav_response_free(&r);
    }

    /* UNLOCK header shapes: missing, no brackets, unterminated */
    CHECK(do_req_h("UNLOCK", "/litmus/lock2.txt", NULL, NULL, 0, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    const char *lt_plain[] = {"Lock-Token: opaquelocktoken:xyz"};
    CHECK(do_req_h("UNLOCK", "/litmus/lock2.txt", NULL, lt_plain, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    const char *lt_unterm[] = {"Lock-Token: <opaquelocktoken:xyz"};
    CHECK(do_req_h("UNLOCK", "/litmus/lock2.txt", NULL, lt_unterm, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    char lth[256];
    snprintf(lth, sizeof(lth), "Lock-Token: %s", token);
    const char *lth_h[] = {lth};
    CHECK(do_req_h("UNLOCK", "/litmus/lock2.txt", NULL, lth_h, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    /* Timeout clamping: Infinite -> Second-3600 (LOCK_MAX_TIMEOUT);
       huge Second- -> 86400 cap; list picks first recognized value */
    put("/litmus/lock3.txt", "data", 201);
    const char *to_inf[] = {"Depth: 0", "Timeout: Infinite"};
    CHECK(do_req_h("LOCK", "/litmus/lock3.txt", lockinfo, to_inf, 2, &r) == DAV_OK);
    CHECK(r.status == 200);
    const char *h_inf = dav_response_header(&r, "Timeout");
    CHECK(h_inf && strstr(h_inf, "Second-36") == h_inf);
    snprintf(token, sizeof(token), "%s", dav_response_header(&r, "Lock-Token"));
    dav_response_free(&r);
    snprintf(lth, sizeof(lth), "Lock-Token: %s", token);
    CHECK(do_req_h("UNLOCK", "/litmus/lock3.txt", NULL, lth_h, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    const char *to_huge[] = {"Depth: 0", "Timeout: Second-999999999"};
    CHECK(do_req_h("LOCK", "/litmus/lock3.txt", lockinfo, to_huge, 2, &r) == DAV_OK);
    CHECK(r.status == 200);
    const char *h_huge = dav_response_header(&r, "Timeout");
    CHECK(h_huge && strstr(h_huge, "Second-86400") == h_huge);
    dav_response_free(&r);
    /* unlock lock3 (token from body scrape not needed: reuse lock
       token header of this response is gone; LOCK again conflicts,
       so expire via UNLOCK with the header we saved) -- simpler:
       refresh-unlock dance is covered above; delete the file under
       a fresh lock is not needed here. */
    put("/litmus/lock3.txt", "x", 423);

    /* Depth: bogus -> 400; Depth: infinity on a collection locks subtree */
    const char *dh_bad[] = {"Depth: sideways"};
    CHECK(do_req_h("LOCK", "/litmus/lock3.txt", lockinfo, dh_bad, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);

    /* shared scope + owner fragment with entity escapes */
    const char *shared_info =
        "<?xml version=\"1.0\"?>"
        "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:shared/></D:lockscope>"
        "<D:locktype><D:write/></D:locktype>"
        "<D:owner><D:href url=\"x&amp;y\">A &amp; B &lt;tag&gt;</D:href></D:owner>"
        "</D:lockinfo>";
    put("/litmus/shared.txt", "s", 201);
    CHECK(do_req_h("LOCK", "/litmus/shared.txt", shared_info, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "<D:shared/>"));
    CHECK(body_contains(&r, "A &amp; B &lt;tag&gt;"));
    snprintf(token, sizeof(token), "%s", dav_response_header(&r, "Lock-Token"));
    dav_response_free(&r);
    /* lockdiscovery serialises the same escapes */
    const char *pf = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\">"
                     "<D:prop><D:lockdiscovery/></D:prop></D:propfind>";
    CHECK(do_req("PROPFIND", "/litmus/shared.txt", pf, &r) == DAV_OK);
    CHECK(body_contains(&r, "url=\"x&amp;y\""));
    CHECK(body_contains(&r, "A &amp; B &lt;tag&gt;"));
    dav_response_free(&r);
    snprintf(lth, sizeof(lth), "Lock-Token: %s", token);
    CHECK(do_req_h("UNLOCK", "/litmus/shared.txt", NULL, lth_h, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    /* invalid locktype and malformed bodies */
    const char *bad_type = "<?xml version=\"1.0\"?>"
                           "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope>"
                           "<D:locktype><D:read/></D:locktype></D:lockinfo>";
    CHECK(do_req_h("LOCK", "/litmus/lock3.txt", bad_type, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    CHECK(do_req_h("LOCK", "/litmus/lock3.txt", "<not-xml", dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);
    CHECK(do_req_h("LOCK", "/litmus/lock3.txt", "<D:other xmlns:D=\"DAV:\"/>", dh0, 1, &r) ==
          DAV_OK);
    CHECK(r.status == 400);
    dav_response_free(&r);

    /* lock-null lifecycle: LOCK under missing parent -> 409;
       LOCK new file -> 201 lock-null; second LOCK -> 423 and the
       lock-null is rolled back (file gone); UNLOCK of a lock-null
       removes the empty file */
    CHECK(do_req_h("LOCK", "/litmus/noparent/x.txt", lockinfo, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 409);
    dav_response_free(&r);
    CHECK(do_req_h("LOCK", "/litmus/null1.txt", lockinfo, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 201);
    snprintf(token, sizeof(token), "%s", dav_response_header(&r, "Lock-Token"));
    dav_response_free(&r);
    CHECK(do_req_h("LOCK", "/litmus/null1.txt", lockinfo, dh0, 1, &r) == DAV_OK);
    CHECK(r.status == 423);
    dav_response_free(&r);
    /* lock-null still exists (first lock holds it) */
    CHECK(do_req("PROPFIND", "/litmus/null1.txt", pf, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);
    snprintf(lth, sizeof(lth), "Lock-Token: %s", token);
    CHECK(do_req_h("UNLOCK", "/litmus/null1.txt", NULL, lth_h, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    /* empty lock-null file removed by UNLOCK */
    CHECK(do_req("PROPFIND", "/litmus/null1.txt", pf, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);

    /* locking a collection with Depth: infinity: member writes
       outside the token are blocked, inside allowed. Use a fresh
       collection: lock3.txt above is still locked, and a parent
       infinity LOCK would conflict with the child lock. */
    const char *dh_inf[] = {"Depth: infinity"};
    CHECK(do_req("MKCOL", "/lockcol", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    put("/lockcol/inner.txt", "i", 201);
    CHECK(do_req_h("LOCK", "/lockcol", lockinfo, dh_inf, 1, &r) == DAV_OK);
    CHECK(r.status == 200);
    snprintf(token, sizeof(token), "%s", dav_response_header(&r, "Lock-Token"));
    dav_response_free(&r);
    put("/lockcol/inner.txt", "blocked", 423);
    char ifh[256];
    snprintf(ifh, sizeof(ifh), "If: (%s)", token);
    const char *ih[] = {ifh};
    CHECK(do_req_h("PUT", "/lockcol/inner.txt", "ok", ih, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    snprintf(lth, sizeof(lth), "Lock-Token: %s", token);
    CHECK(do_req_h("UNLOCK", "/lockcol", NULL, lth_h, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    printf("locking surface ok\n");
}

/* PUT with a streamed fd body (req.body_fd) instead of memory body. */
static dav_err_t do_req_fd(const char *method, const char *path, const char *payload,
                           dav_response_t *resp) {
    char tmpl[] = "/tmp/alldav-fdbody-XXXXXX";
    int fd = mkstemp(tmpl);
    CHECK(fd >= 0);
    size_t len = strlen(payload);
    CHECK(write(fd, payload, len) == (ssize_t)len);
    dav_request_t req;
    dav_request_init(&req);
    req.method = method;
    char norm[DAV_MAX_PATH];
    CHECK(dav_normalize_path(path, norm, sizeof(norm)) == 0);
    req.path = strdup(norm);
    CHECK(req.path != NULL);
    req.body_fd = fd;
    req.body_len = len;
    req.has_body = true;
    dav_response_init(resp);
    dav_err_t e = dav_dispatch(g_store, &req, NULL, resp);
    dav_request_free(&req);
    close(fd);
    unlink(tmpl);
    return e;
}

static void test_fs_surface(void) {
    /* fs.c branches ctest replay missed: fd-streamed PUT, recursive
       collection delete, extension content types, dead-prop sidecar
       escaping + corrupt sidecar tolerance, COPY depth/overwrite
       shapes, store-open errors, journal-keep guard. */
    dav_response_t r;

    /* streamed fd PUT round-trips */
    CHECK(do_req_fd("PUT", "/fsstream.txt", "streamed-bytes", &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    CHECK(do_req("GET", "/fsstream.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "streamed-bytes"));
    dav_response_free(&r);
    /* fd PUT under a missing parent fails (409) */
    CHECK(do_req_fd("PUT", "/no-such-dir/x.txt", "x", &r) == DAV_OK);
    CHECK(r.status == 409);
    dav_response_free(&r);
    /* fd PUT overwrite of an existing file */
    CHECK(do_req_fd("PUT", "/fsstream.txt", "v2", &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);

    /* recursive collection delete */
    CHECK(do_req("MKCOL", "/tree", NULL, &r) == DAV_OK);
    dav_response_free(&r);
    CHECK(do_req("MKCOL", "/tree/sub", NULL, &r) == DAV_OK);
    dav_response_free(&r);
    put("/tree/a.txt", "a", 201);
    put("/tree/sub/b.txt", "b", 201);
    const char *d1[] = {"Depth: 1"};
    CHECK(do_req_h("DELETE", "/tree", NULL, d1, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    CHECK(do_req("GET", "/tree/sub/b.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);

    /* MOVE collection onto an existing collection with Overwrite: T
       (fs_move overwrite-recursion path) */
    CHECK(do_req("MKCOL", "/mvsrc", NULL, &r) == DAV_OK);
    dav_response_free(&r);
    put("/mvsrc/f.txt", "f", 201);
    CHECK(do_req("MKCOL", "/mvdst", NULL, &r) == DAV_OK);
    dav_response_free(&r);
    put("/mvdst/old.txt", "old", 201);
    const char *mv_h[] = {"Destination: /mvdst", "Overwrite: T"};
    CHECK(do_req_h("MOVE", "/mvsrc", NULL, mv_h, 2, &r) == DAV_OK);
    CHECK(r.status == 204); /* replaced an existing resource */
    dav_response_free(&r);
    CHECK(do_req("GET", "/mvdst/f.txt", NULL, &r) == DAV_OK);
    CHECK(body_contains(&r, "f"));
    dav_response_free(&r);
    CHECK(do_req("GET", "/mvdst/old.txt", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);

    /* COPY a collection with Depth: 0 creates an empty collection */
    const char *cp0[] = {"Destination: /cp0dst", "Depth: 0"};
    CHECK(do_req_h("COPY", "/mvdst", NULL, cp0, 2, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    const char *pf0[] = {"Depth: 0"};
    const char *pfb = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\">"
                      "<D:prop><D:resourcetype/></D:prop></D:propfind>";
    CHECK(do_req_h("PROPFIND", "/cp0dst", pfb, pf0, 1, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "collection"));
    dav_response_free(&r);
    /* COPY file onto existing with Overwrite: F -> 412 */
    const char *cpf[] = {"Destination: /mvdst/f.txt", "Overwrite: F"};
    CHECK(do_req_h("COPY", "/fsstream.txt", NULL, cpf, 2, &r) == DAV_OK);
    CHECK(r.status == 412);
    dav_response_free(&r);

    /* extension content types on GET */
    static const struct {
        const char *name;
        const char *ct;
    } cts[] = {
        {"ct.html", "text/html"},
        {"ct.xml", "application/xml"},
        {"ct.json", "application/json"},
        {"ct.png", "image/png"},
        {"ct.jpg", "image/jpeg"},
        {"ct.jpeg", "image/jpeg"},
        {"ct.gif", "image/gif"},
        {"ct.pdf", "application/pdf"},
        {"ct.zip", "application/zip"},
        {"ct.md", "text/markdown"},
        {"ct.css", "text/css"},
        {"ct.js", "application/javascript"},
        {"ct.bin", "application/octet-stream"},
        {"ctnoext", "application/octet-stream"},
    };
    for (size_t i = 0; i < sizeof(cts) / sizeof(cts[0]); i++) {
        char path[64];
        snprintf(path, sizeof(path), "/%s", cts[i].name);
        put(path, "x", 201);
        CHECK(do_req("GET", path, NULL, &r) == DAV_OK);
        CHECK(r.status == 200);
        const char *h = dav_response_header(&r, "Content-Type");
        if (!h || strcmp(h, cts[i].ct) != 0)
            fprintf(stderr, "%s Content-Type=%s want %s\n", path, h ? h : "(null)", cts[i].ct);
        CHECK(h && strcmp(h, cts[i].ct) == 0);
        dav_response_free(&r);
    }

    /* dead-prop sidecar escaping: value with backslash, tab, newline
       round-trips through PROPPATCH -> sidecar -> PROPFIND */
    put("/esc.txt", "e", 201);
    const char *pp = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
                     "xmlns:Z=\"urn:test:z\"><D:set><D:prop><Z:note>a&#92;b&#9;c&#10;d</Z:note>"
                     "</D:prop></D:set></D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/esc.txt", pp, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);
    const char *pfn = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\">"
                      "<D:prop><Z:note xmlns:Z=\"urn:test:z\"/></D:prop></D:propfind>";
    CHECK(do_req("PROPFIND", "/esc.txt", pfn, &r) == DAV_OK);
    CHECK(body_contains(&r, "a\\b\tc\nd"));
    dav_response_free(&r);
    /* corrupt sidecar: garbage lines skipped, valid line still served */
    {
        char sp[512];
        snprintf(sp, sizeof(sp), "%s/.alldav.d/esc.txt.props", g_dir);
        FILE *f = fopen(sp, "w");
        CHECK(f != NULL);
        fputs("no-tabs-at-all\n", f);
        fputs("urn:test:z\tZ:note\tplain-value\n", f);
        fputs("one\ttab-only-no-value-field\n", f);
        fclose(f);
        CHECK(do_req("PROPFIND", "/esc.txt", pfn, &r) == DAV_OK);
        CHECK(r.status == 207);
        CHECK(body_contains(&r, "plain-value"));
        dav_response_free(&r);
    }

    /* store-open errors + journal-keep guards (direct API) */
    {
        dav_err_t e = DAV_OK;
        CHECK(dav_store_open_fs(NULL, &e) == NULL && e != DAV_OK);
        CHECK(dav_store_open_fs("/definitely/not/a/real/dir", &e) == NULL);
        CHECK(dav_store_open_vdir(NULL, "alice", &e) == NULL);
        CHECK(dav_store_open_vdir(g_dir, NULL, &e) == NULL);
        CHECK(dav_store_open_vdir(g_dir, "bad/name", &e) == NULL);
        dav_store_set_journal_keep(NULL, 5); /* NULL-safe */
        dav_store_set_journal_keep(g_store, 5);
        dav_store_set_journal_keep(g_store, 0);
        /* fs store opened on a regular file path fails */
        char fp[512];
        snprintf(fp, sizeof(fp), "%s/esc.txt", g_dir);
        CHECK(dav_store_open_fs(fp, &e) == NULL);
    }

    printf("fs surface ok\n");
}

static void test_vdir_dispatch(void) {
    /* vdir-store dispatch paths ctest replay missed: collection-prop
       key routing (displayname/calendar-timezone/color/order/
       description through .Radicale.props), recursive collection
       DELETE (rm_tree_path), MOVE of a vdir collection. */
    char tmpl[] = "/tmp/alldav-vdtest-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    dav_err_t err = DAV_OK;
    dav_store_t *vs = dav_store_open_vdir(dir, "alice", &err);
    CHECK(vs != NULL && err == DAV_OK);
    dav_store_t *save = g_store;
    g_store = vs;
    dav_response_t r;

    CHECK(do_req("MKCALENDAR", "/cal", NULL, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    /* set every collection prop key that routes to .Radicale.props */
    const char *pp = "<?xml version=\"1.0\"?><D:propertyupdate xmlns:D=\"DAV:\" "
                     "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop>"
                     "<D:displayname>Work Calendar</D:displayname>"
                     "<C:calendar-timezone>BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\n"
                     "TZID:Europe/Berlin\r\nEND:VTIMEZONE\r\nEND:VCALENDAR</C:calendar-timezone>"
                     "<C:calendar-color>#ff0000</C:calendar-color>"
                     "<C:calendar-order>3</C:calendar-order>"
                     "<C:calendar-description>Team events</C:calendar-description>"
                     "</D:prop></D:set></D:propertyupdate>";
    CHECK(do_req("PROPPATCH", "/cal", pp, &r) == DAV_OK);
    CHECK(r.status == 207);
    dav_response_free(&r);
    /* read them all back via PROPFIND propname */
    const char *pf = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\" "
                     "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                     "<D:displayname/><C:calendar-timezone/><C:calendar-color/>"
                     "<C:calendar-order/><C:calendar-description/>"
                     "</D:prop></D:propfind>";
    const char *d0[] = {"Depth: 0"};
    CHECK(do_req_h("PROPFIND", "/cal", pf, d0, 1, &r) == DAV_OK);
    CHECK(r.status == 207);
    CHECK(body_contains(&r, "Work Calendar"));
    CHECK(body_contains(&r, "Europe/Berlin"));
    CHECK(body_contains(&r, "#ff0000"));
    CHECK(body_contains(&r, "Team events"));
    dav_response_free(&r);
    /* supported components surface on a calendar collection */
    const char *pf2 = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\" "
                      "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop>"
                      "<C:supported-calendar-component-set/>"
                      "</D:prop></D:propfind>";
    CHECK(do_req_h("PROPFIND", "/cal", pf2, d0, 1, &r) == DAV_OK);
    CHECK(body_contains(&r, "VEVENT"));
    dav_response_free(&r);

    /* nested tree delete on the vdir store (rm_tree_path) */
    CHECK(do_req("MKCOL", "/tree", NULL, &r) == DAV_OK);
    dav_response_free(&r);
    CHECK(do_req("MKCOL", "/tree/sub", NULL, &r) == DAV_OK);
    dav_response_free(&r);
    const char *ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                     "BEGIN:VEVENT\r\nUID:vd1@test\r\nDTSTAMP:20261215T120000Z\r\n"
                     "DTSTART:20261216T100000Z\r\nDTEND:20261216T110000Z\r\nSUMMARY:x\r\n"
                     "END:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(do_req("PUT", "/tree/sub/ev.ics", ev, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    const char *d1[] = {"Depth: 1"};
    CHECK(do_req_h("DELETE", "/tree", NULL, d1, 1, &r) == DAV_OK);
    CHECK(r.status == 204);
    dav_response_free(&r);
    CHECK(do_req("GET", "/tree/sub/ev.ics", NULL, &r) == DAV_OK);
    CHECK(r.status == 404);
    dav_response_free(&r);

    /* MOVE a vdir collection (with a member) to a new name */
    CHECK(do_req("PUT", "/cal/ev.ics", ev, &r) == DAV_OK);
    CHECK(r.status == 201);
    dav_response_free(&r);
    const char *mv[] = {"Destination: /cal-moved"};
    CHECK(do_req_h("MOVE", "/cal", NULL, mv, 1, &r) == DAV_OK);
    CHECK(r.status == 201 || r.status == 204);
    dav_response_free(&r);
    CHECK(do_req("GET", "/cal-moved/ev.ics", NULL, &r) == DAV_OK);
    CHECK(r.status == 200);
    CHECK(body_contains(&r, "vd1@test"));
    dav_response_free(&r);
    /* collection props survive the move */
    CHECK(do_req_h("PROPFIND", "/cal-moved", pf, d0, 1, &r) == DAV_OK);
    CHECK(body_contains(&r, "Work Calendar"));
    dav_response_free(&r);

    g_store = save;
    dav_store_close(vs);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    int rc = system(cmd);
    (void)rc;
    printf("vdir dispatch ok\n");
}

int main(void) {
    char tmpl[] = "/tmp/alldav-davtest-XXXXXX";
    char *dir = mkdtemp(tmpl);
    CHECK(dir != NULL);
    snprintf(g_dir, sizeof(g_dir), "%s", dir);
    dav_err_t err = DAV_OK;
    g_store = dav_store_open_fs(dir, &err);
    CHECK(g_store != NULL && err == DAV_OK);

    test_options();
    test_scheduling();
    test_report_queries();
    test_report_surface2();
    test_filter_files();
    test_quota();
    test_basic_cycle();
    test_put_errors();
    test_propfind();
    test_proppatch();
    test_copy_move();
    test_security();
    test_locks();
    test_if_header_parser();
    test_locking_surface();
    test_fs_surface();
    test_vdir_dispatch();

    dav_store_close(g_store);
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
    int rc = system(cmd);
    (void)rc;
    printf("test_dav: all ok\n");
    return 0;
}
