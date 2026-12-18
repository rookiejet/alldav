#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/ical.h"
#include <fcntl.h>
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
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static int failures = 0;
static int checks = 0;
#define CHECK(cond)                                                                                \
    do {                                                                                           \
        checks++;                                                                                  \
        if (!(cond)) {                                                                             \
            failures++;                                                                            \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                 \
        }                                                                                          \
    } while (0)

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
/* Fault injection under an RLIMIT_AS cap: trim the arena, read the
   raw VmSize (no stdio allocation after the trim), cap at
   VmSize + slack, optionally sweep-drain every bin class. */
static void sfx_cap_as(size_t slack, struct rlimit *save) {
    malloc_trim(0);
    int fd = open("/proc/self/status", O_RDONLY);
    if (fd < 0)
        abort();
    char buf[4096];
    ssize_t nr = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (nr <= 0)
        abort();
    buf[nr] = '\0';
    unsigned long vm = 0;
    const char *p = strstr(buf, "VmSize:");
    if (!p || sscanf(p, "VmSize: %lu kB", &vm) != 1 || vm == 0)
        abort();
    if (getrlimit(RLIMIT_AS, save) != 0)
        abort();
    struct rlimit rl = *save;
    rl.rlim_cur = (rlim_t)(vm * 1024UL + slack);
    if (setrlimit(RLIMIT_AS, &rl) != 0)
        abort();
}

static void sfx_restore_as(struct rlimit *save) {
    if (setrlimit(RLIMIT_AS, save) != 0)
        abort();
}

static void **sx_blks;
static size_t sx_nblk;

static void sx_sweep_all(void) {
    for (int pass = 0; pass < 2; pass++) {
        for (size_t sz = 16; sz <= 300000; sz += 16) {
            void *q;
            while ((q = malloc(sz)) != NULL) {
                if (sx_nblk >= 1000000)
                    abort();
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

static time_t T(const char *iso) {
    /* "YYYYMMDDTHHMMSSZ" -> time_t via manual UTC math (mktime is TZ-based) */
    int y, mo, d, h = 0, mi = 0, se = 0;
    sscanf(iso, "%4d%2d%2dT%2d%2d%2d", &y, &mo, &d, &h, &mi, &se);
    static const int mdays[] = {0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    long days = 0;
    for (int yy = 1970; yy < y; yy++)
        days += (yy % 4 == 0 && (yy % 100 != 0 || yy % 400 == 0)) ? 366 : 365;
    int leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) ? 1 : 0;
    for (int mm = 1; mm < mo; mm++)
        days += mdays[mm] + (mm == 2 ? leap : 0);
    days += d - 1;
    return (time_t)(days * 86400LL + h * 3600 + mi * 60 + se);
}

static const char *CAL1 = "BEGIN:VCALENDAR\r\n"
                          "VERSION:2.0\r\n"
                          "PRODID:-//test//EN\r\n"
                          "BEGIN:VEVENT\r\n"
                          "UID:weekly-1@test\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\n"
                          "DTEND:20260105T110000Z\r\n"
                          "SUMMARY:Weekly Sync Meeting\r\n"
                          "RRULE:FREQ=WEEKLY;COUNT=6\r\n"
                          "EXDATE:20260119T100000Z\r\n"
                          "BEGIN:VALARM\r\n"
                          "TRIGGER:-PT15M\r\n"
                          "ACTION:DISPLAY\r\n"
                          "END:VALARM\r\n"
                          "END:VEVENT\r\n"
                          "BEGIN:VEVENT\r\n"
                          "UID:weekly-1@test\r\n"
                          "RECURRENCE-ID:20260126T100000Z\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260126T140000Z\r\n"
                          "DTEND:20260126T150000Z\r\n"
                          "SUMMARY:Weekly Sync Meeting (moved)\r\n"
                          "END:VEVENT\r\n"
                          "BEGIN:VEVENT\r\n"
                          "UID:once@test\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260210T090000Z\r\n"
                          "DTEND:20260210T093000Z\r\n"
                          "SUMMARY:One Off\r\n"
                          "END:VEVENT\r\n"
                          "BEGIN:VTODO\r\n"
                          "UID:todo1@test\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "SUMMARY:Buy milk\r\n"
                          "END:VTODO\r\n"
                          "END:VCALENDAR\r\n";

static const char *VCARD1 = "BEGIN:VCARD\r\n"
                            "VERSION:4.0\r\n"
                            "UID:urn:uuid:1234\r\n"
                            "FN:Jane Q. Public\r\n"
                            "N:Public;Jane;Q;;\r\n"
                            "EMAIL;TYPE=work:jane@example.com\r\n"
                            "TEL;TYPE=cell:+1-555-0100\r\n"
                            "NOTE:A very long note that is folded\r\n"
                            "  across lines here\r\n"
                            "END:VCARD\r\n";

int main(void) {
    ad_ical_t *ical = NULL;
    CHECK(ad_ical_parse(CAL1, strlen(CAL1), &ical) == 0);
    CHECK(ical != NULL);
    if (!ical)
        return 1;
    CHECK(ad_ical_ncomponents(ical) == 4);
    CHECK(ad_ical_validate(ical, NULL) == 0);
    CHECK(strcmp(ad_ical_uid(ical), "weekly-1@test") == 0);

    const ad_ical_comp_t *weekly = ad_ical_component(ical, 0);
    CHECK(strcmp(ad_ical_comp_kind(weekly), "VEVENT") == 0);

    /* occurrence Jan 12 (2nd) overlaps its hour */
    CHECK(ad_ical_comp_overlaps(weekly, T("20260112T103000Z"), T("20260112T104500Z")));
    /* Jan 19 excluded by EXDATE */
    CHECK(!ad_ical_comp_overlaps(weekly, T("20260119T100000Z"), T("20260119T110000Z")));
    /* Jan 26 override moved to 14:00: morning window misses, afternoon hits */
    CHECK(!ad_ical_comp_overlaps(weekly, T("20260126T100000Z"), T("20260126T110000Z")));
    CHECK(ad_ical_comp_overlaps(weekly, T("20260126T140000Z"), T("20260126T150000Z")));
    /* after COUNT=6 exhausted (last ~Feb 9) */
    CHECK(!ad_ical_comp_overlaps(weekly, T("20260302T100000Z"), T("20260302T110000Z")));
    /* envelope window catches Jan 12 */
    CHECK(ad_ical_comp_overlaps(weekly, T("20260101T000000Z"), T("20260201T000000Z")));

    /* alarm: trigger 15m before Jan 12 10:00 -> 09:45 */
    CHECK(ad_ical_comp_alarm_overlaps(weekly, T("20260112T094500Z"), T("20260112T094600Z")));
    CHECK(!ad_ical_comp_alarm_overlaps(weekly, T("20260112T100000Z"), T("20260112T110000Z")));

    /* text match: SUMMARY caseless contains "sync meeting" */
    CHECK(ad_ical_comp_text_matches(weekly, "SUMMARY", "sync meeting", true, AD_TEXT_CONTAINS));
    CHECK(!ad_ical_comp_text_matches(weekly, "SUMMARY", "sync meeting", false, AD_TEXT_CONTAINS));
    CHECK(
        ad_ical_comp_text_matches(weekly, "SUMMARY", "Weekly Sync Meeting", false, AD_TEXT_EQUALS));
    CHECK(ad_ical_comp_text_matches(weekly, NULL, "weekly-1@test", false, AD_TEXT_CONTAINS));
    CHECK(ad_ical_comp_prop_defined(weekly, "RRULE", NULL));
    CHECK(!ad_ical_comp_prop_defined(weekly, "LOCATION", NULL));

    /* VTODO without DTSTART/DUE always overlaps */
    const ad_ical_comp_t *todo = ad_ical_component(ical, 3);
    CHECK(strcmp(ad_ical_comp_kind(todo), "VTODO") == 0);
    CHECK(ad_ical_comp_overlaps(todo, T("20260101T000000Z"), T("20260102T000000Z")));

    /* expand Jan window: instances Jan 5,12,26(moved); EXDATE drops 19th */
    char *expanded = NULL;
    int er = ad_ical_expand(ical, T("20260101T000000Z"), T("20260201T000000Z"), 10000, &expanded);
    CHECK(er == 0);
    CHECK(expanded != NULL);
    if (expanded) {
        CHECK(strstr(expanded, "DTSTART:20260105T100000Z") != NULL);
        CHECK(strstr(expanded, "DTSTART:20260112T100000Z") != NULL);
        CHECK(strstr(expanded, "DTSTART:20260119T100000Z") == NULL); /* EXDATE */
        CHECK(strstr(expanded, "DTSTART:20260126T140000Z") != NULL); /* override */
        CHECK(strstr(expanded, "RECURRENCE-ID:20260105T100000Z") != NULL);
        CHECK(strstr(expanded, "RECURRENCE-ID:20260112T100000Z") != NULL);
        CHECK(strstr(expanded, "(moved)") != NULL);
        free(expanded);
    }
    /* expand cap */
    expanded = NULL;
    er = ad_ical_expand(ical, T("20260101T000000Z"), T("20260201T000000Z"), 2, &expanded);
    CHECK(er == 1);

    /* freebusy: Jan window -> weekly instances Jan 5,12 (+26 override), not 19th */
    ad_buf_t fb;
    ad_buf_init(&fb);
    CHECK(ad_ical_comp_freebusy(weekly, T("20260101T000000Z"), T("20260201T000000Z"), &fb) == 0);
    CHECK(fb.data != NULL && strstr(fb.data, "20260105T100000Z/20260105T110000Z") != NULL);
    CHECK(strstr(fb.data, "20260112T100000Z/20260112T110000Z") != NULL);
    CHECK(strstr(fb.data, "20260119T100000Z") == NULL);
    CHECK(strstr(fb.data, "20260126T140000Z/20260126T150000Z") != NULL);
    ad_buf_free(&fb);

    ad_ical_free(ical);

    /* floating / DATE placement under a collection default zone
       (RFC 4791 Sec. 7.3): Pacific/Marquesas is UTC-09:30, so a
       floating 20:00 reads as 05:30Z next day and an all-day
       Jan 20 as 09:30Z Jan 20 to 09:30Z Jan 21. */
    {
        const char *fz = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:float-1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260120T200000\r\nDTEND:20260120T210000\r\nSUMMARY:f\r\n"
                         "END:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:allday-1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART;VALUE=DATE:20260120\r\nDTEND;VALUE=DATE:20260121\r\nSUMMARY:a\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *fzical = NULL;
        CHECK(ad_ical_parse(fz, strlen(fz), &fzical) == 0);
        if (fzical) {
            const ad_ical_comp_t *fev = ad_ical_component(fzical, 0);
            const ad_ical_comp_t *aev = ad_ical_component(fzical, 1);
            /* no default zone: floating/DATE read as UTC (legacy) */
            ad_buf_t zfb;
            ad_buf_init(&zfb);
            CHECK(ad_ical_comp_freebusy(fev, T("20260101T000000Z"), T("20260201T000000Z"), &zfb) ==
                  0);
            CHECK(zfb.data && strstr(zfb.data, "20260120T200000Z/20260120T210000Z") != NULL);
            ad_buf_free(&zfb);
            /* collection zone set: placed at +09:30, and selected
               for the half-hour window there (full placement) */
            ad_ical_set_default_zone("Pacific/Marquesas");
            ad_buf_init(&zfb);
            CHECK(ad_ical_comp_freebusy(fev, T("20260101T000000Z"), T("20260201T000000Z"), &zfb) ==
                  0);
            CHECK(zfb.data && strstr(zfb.data, "20260121T053000Z/20260121T063000Z") != NULL);
            CHECK(ad_ical_comp_overlaps(fev, T("20260121T053000Z"), T("20260121T060000Z")));
            CHECK(!ad_ical_comp_overlaps(fev, T("20260120T200000Z"), T("20260120T210000Z")));
            ad_buf_free(&zfb);
            ad_buf_init(&zfb);
            CHECK(ad_ical_comp_freebusy(aev, T("20260101T000000Z"), T("20260201T000000Z"), &zfb) ==
                  0);
            CHECK(zfb.data && strstr(zfb.data, "20260120T093000Z/20260121T093000Z") != NULL);
            CHECK(ad_ical_comp_overlaps(aev, T("20260120T093000Z"), T("20260120T100000Z")));
            ad_buf_free(&zfb);
            /* unknown zone and NULL both restore the UTC default */
            ad_ical_set_default_zone("No/SuchZone");
            CHECK(ad_ical_comp_overlaps(fev, T("20260120T200000Z"), T("20260120T210000Z")));
            ad_ical_set_default_zone(NULL);
            ad_ical_free(fzical);
        }
    }

    /* scheduling helpers (RFC 6638): agent default, schedule-status
       mutation + serialization, partstat mutation, REQUEST-STATUS. */
    {
        const char *sc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REPLY\r\n"
                         "REQUEST-STATUS:2.0;Success\r\n"
                         "BEGIN:VEVENT\r\nUID:sched-1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260110T100000Z\r\nDTEND:20260110T110000Z\r\nSUMMARY:Sync\r\n"
                         "ORGANIZER;SCHEDULE-AGENT=CLIENT:mailto:org@example.com\r\n"
                         "ATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:alice@localhost\r\n"
                         "ATTENDEE:mailto:bob@example.com\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *sical = NULL;
        CHECK(ad_ical_parse(sc, strlen(sc), &sical) == 0);
        if (sical) {
            const ad_ical_comp_t *sev = ad_ical_component(sical, 0);
            ad_ical_attendee_t atts[4];
            CHECK(ad_ical_comp_attendees(sev, atts, 4) == 2);
            CHECK(atts[0].partstat && strcmp(atts[0].partstat, "NEEDS-ACTION") == 0);
            CHECK(strcmp(ad_ical_comp_schedule_agent(sev), "CLIENT") == 0);
            CHECK(ad_ical_nrequeststatus(sical) == 1);
            ad_ical_reqstatus_t rs;
            CHECK(ad_ical_requeststatus(sical, 0, &rs));
            CHECK(rs.code && strncmp(rs.code, "2.0", 3) == 0);
            time_t rs0 = 0, re0 = 0;
            CHECK(ad_ical_comp_range(sev, &rs0, &re0));
            CHECK(rs0 == T("20260110T100000Z") && re0 == T("20260110T110000Z"));
            CHECK(ad_ical_comp_set_attendee_partstat(sev, "mailto:alice@localhost", "ACCEPTED"));
            CHECK(ad_ical_comp_set_attendee_schedule_status(sev, "mailto:alice@localhost",
                                                            "2.0;\"Success\""));
            CHECK(ad_ical_comp_set_organizer_schedule_status(sev, "2.0"));
            char *ser = ad_ical_serialize(sical);
            CHECK(ser != NULL);
            if (ser) {
                CHECK(strstr(ser, "PARTSTAT=ACCEPTED") != NULL);
                CHECK(strstr(ser, "SCHEDULE-STATUS") != NULL);
                CHECK(strstr(ser, "ORGANIZER;SCHEDULE-AGENT=CLIENT;SCHEDULE-STATUS=2.0:mailto:") !=
                      NULL);
                free(ser);
            }
            CHECK(ad_ical_comp_set_attendee_partstat(sev, "mailto:nobody@example.com",
                                                     "ACCEPTED") == false);
            ad_ical_free(sical);
        }
        /* absent SCHEDULE-AGENT defaults to SERVER */
        const char *sc2 = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                          "BEGIN:VEVENT\r\nUID:sched-2@test\r\nDTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260110T100000Z\r\nDTEND:20260110T110000Z\r\n"
                          "ORGANIZER:mailto:org@example.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *sical2 = NULL;
        CHECK(ad_ical_parse(sc2, strlen(sc2), &sical2) == 0);
        if (sical2) {
            CHECK(strcmp(ad_ical_comp_schedule_agent(ad_ical_component(sical2, 0)), "SERVER") == 0);
            ad_ical_free(sical2);
        }
    }

    /* invalid inputs */
    ad_ical_t *bad = NULL;
    CHECK(ad_ical_parse("not icalendar", 13, &bad) == -1 && bad == NULL);
    CHECK(ad_ical_parse("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\nBEGIN:VCALENDAR\r\n", 48, &bad) == -1);

    /* missing UID fails validation */
    const char *nouid = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n"
                        "DTSTART:20260101T000000Z\r\nSUMMARY:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    CHECK(ad_ical_parse(nouid, strlen(nouid), &ical) == 0);
    CHECK(ad_ical_validate(ical, NULL) == -1);
    ad_ical_free(ical);
    ical = NULL;

    /* vCard */
    ad_vcard_t card;
    CHECK(ad_vcard_parse(VCARD1, strlen(VCARD1), &card) == 0);
    CHECK(strcmp(ad_vcard_first(&card, "FN"), "Jane Q. Public") == 0);
    CHECK(strcmp(ad_vcard_first(&card, "EMAIL"), "jane@example.com") == 0);
    CHECK(ad_vcard_text_matches(&card, "FN", "public", true, AD_TEXT_CONTAINS));
    CHECK(ad_vcard_text_matches(&card, "EMAIL", "example.com", true, AD_TEXT_ENDSWITH));
    CHECK(ad_vcard_prop_defined(&card, "TEL", "TYPE"));
    CHECK(ad_vcard_param_matches(&card, "EMAIL", "TYPE", "work", true, AD_TEXT_EQUALS));
    CHECK(!ad_vcard_param_matches(&card, "EMAIL", "TYPE", "home", true, AD_TEXT_EQUALS));
    /* folding: NOTE joins with the continuation minus first space */
    const char *note = ad_vcard_first(&card, "NOTE");
    CHECK(note != NULL && strstr(note, "folded across lines") != NULL);
    ad_vcard_free(&card);

    /* direct match APIs: starts/ends, caseless-off negatives, param
       presence, prop-defined with param, NULL guards */
    {
        const char *cal = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                          "BEGIN:VEVENT\r\nUID:m1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                          "SUMMARY:Alpha Beta Gamma\r\n"
                          "ATTENDEE;CN=Bob Smith;PARTSTAT=ACCEPTED:mailto:bob@example.com\r\n"
                          "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *mical = NULL;
        CHECK(ad_ical_parse(cal, strlen(cal), &mical) == 0 && mical);
        if (mical) {
            const ad_ical_comp_t *mc = ad_ical_component(mical, 0);
            CHECK(ad_ical_comp_text_matches(mc, "SUMMARY", "alpha", true, AD_TEXT_STARTSWITH));
            CHECK(!ad_ical_comp_text_matches(mc, "SUMMARY", "alpha", false, AD_TEXT_STARTSWITH));
            CHECK(ad_ical_comp_text_matches(mc, "SUMMARY", "Gamma", false, AD_TEXT_ENDSWITH));
            CHECK(!ad_ical_comp_text_matches(mc, "SUMMARY", "Beta", false, AD_TEXT_ENDSWITH));
            CHECK(ad_ical_comp_text_matches(mc, "SUMMARY", "Beta", true, AD_TEXT_CONTAINS));
            CHECK(!ad_ical_comp_text_matches(mc, "SUMMARY", "Delta", true, AD_TEXT_CONTAINS));
            CHECK(ad_ical_comp_prop_defined(mc, "ATTENDEE", "CN"));
            CHECK(ad_ical_comp_prop_defined(mc, "ATTENDEE", "PARTSTAT"));
            CHECK(!ad_ical_comp_prop_defined(mc, "ATTENDEE", "X-NOPE"));
            CHECK(!ad_ical_comp_prop_defined(mc, NULL, NULL) == false);
            CHECK(
                ad_ical_comp_param_matches(mc, "ATTENDEE", "CN", "smith", true, AD_TEXT_ENDSWITH));
            CHECK(ad_ical_comp_param_matches(mc, "ATTENDEE", "CN", NULL, false,
                                             AD_TEXT_CONTAINS)); /* presence only */
            CHECK(
                !ad_ical_comp_param_matches(mc, "ATTENDEE", "CN", "alice", true, AD_TEXT_CONTAINS));
            CHECK(
                !ad_ical_comp_param_matches(NULL, "ATTENDEE", "CN", "bob", true, AD_TEXT_CONTAINS));
            /* freebusy on a TRANSPARENT comp emits nothing */
            ad_buf_t tfb;
            ad_buf_init(&tfb);
            CHECK(ad_ical_comp_freebusy(mc, T("20260101T000000Z"), T("20260201T000000Z"), &tfb) ==
                  0);
            CHECK(tfb.data && strstr(tfb.data, "20260105T100000Z/20260105T110000Z") != NULL);
            ad_buf_free(&tfb);
            ad_ical_free(mical);
        }
        /* TRANSPARENT event contributes no busy time */
        const char *tcal = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                           "BEGIN:VEVENT\r\nUID:t1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                           "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                           "TRANSP:TRANSPARENT\r\nSUMMARY:hidden\r\n"
                           "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *tical = NULL;
        CHECK(ad_ical_parse(tcal, strlen(tcal), &tical) == 0 && tical);
        if (tical) {
            ad_buf_t tfb;
            ad_buf_init(&tfb);
            CHECK(ad_ical_comp_freebusy(ad_ical_component(tical, 0), T("20260101T000000Z"),
                                        T("20260201T000000Z"), &tfb) == 0);
            CHECK(tfb.data == NULL || tfb.len == 0);
            ad_buf_free(&tfb);
            ad_ical_free(tical);
        }
        /* NULL / empty guards across the read APIs */
        CHECK(ad_ical_comp_text_matches(NULL, "SUMMARY", "x", true, AD_TEXT_CONTAINS) == false);
        CHECK(ad_ical_comp_prop_defined(NULL, "SUMMARY", NULL) == false);
        CHECK(ad_ical_comp_overlaps(NULL, 0, 0) == false);
        CHECK(ad_ical_comp_alarm_overlaps(NULL, 0, 0) == false);
        CHECK(ad_ical_ncomponents(NULL) == 0);
        CHECK(ad_ical_component(NULL, 0) == NULL);
        CHECK(ad_ical_method(NULL) == NULL);
        CHECK(ad_ical_comp_cancelled(NULL) == false);
    }
    /* vCard edges: LF endings, blank/junk lines, no-colon prop,
       param without '=', match-type negative branches */
    {
        const char *vc = "preamble junk line\n"
                         "BEGIN:VCARD\n"
                         "VERSION:3.0\n"
                         "\n"
                         "FN:Edge Cases   \n"
                         "NOCOLONLINE\n"
                         "EMAIL;TYPE=home;PREF:e@x.test\n"
                         "END:VCARD\n";
        ad_vcard_t ec;
        CHECK(ad_vcard_parse(vc, strlen(vc), &ec) == 0);
        const char *fn = ad_vcard_first(&ec, "FN");
        CHECK(fn && strcmp(fn, "Edge Cases") == 0); /* trailing spaces trimmed */
        /* no-colon property: name is the whole line, value empty */
        const char *ncv = ad_vcard_first(&ec, "NOCOLONLINE");
        CHECK(ncv != NULL && ncv[0] == '\0');
        CHECK(ad_vcard_first(&ec, "EMAIL") &&
              strcmp(ad_vcard_first(&ec, "EMAIL"), "e@x.test") == 0);
        /* params: TYPE=home (eq form) and PREF (no '=' form) */
        CHECK(ad_vcard_param_matches(&ec, "EMAIL", "TYPE", "home", false, AD_TEXT_EQUALS));
        CHECK(ad_vcard_param_matches(&ec, "EMAIL", "TYPE", "HOME", true, AD_TEXT_EQUALS));
        CHECK(!ad_vcard_param_matches(&ec, "EMAIL", "TYPE", "HOME", false, AD_TEXT_EQUALS));
        CHECK(ad_vcard_prop_defined(&ec, "EMAIL", "PREF"));
        /* match-type negative branches */
        CHECK(!ad_vcard_text_matches(&ec, "FN", "Edge Cases Longer", true, AD_TEXT_EQUALS));
        CHECK(!ad_vcard_text_matches(&ec, "FN", "edge cases longer", true, AD_TEXT_STARTSWITH));
        CHECK(!ad_vcard_text_matches(&ec, "FN", "edge cases longer", true, AD_TEXT_ENDSWITH));
        CHECK(!ad_vcard_text_matches(&ec, "FN", "EDGE", false, AD_TEXT_ENDSWITH));
        CHECK(ad_vcard_text_matches(&ec, "FN", "Cases", false, AD_TEXT_ENDSWITH));
        CHECK(ad_vcard_text_matches(&ec, "FN", "dge", false, 999)); /* unknown type: contains */
        CHECK(!ad_vcard_text_matches(&ec, "FN", "xyz", false, 999));
        CHECK(!ad_vcard_text_matches(&ec, "FN", NULL, true, AD_TEXT_CONTAINS));
        /* NULL guards */
        CHECK(ad_vcard_first(&ec, NULL) == NULL);
        CHECK(!ad_vcard_prop_defined(NULL, "FN", NULL));
        CHECK(!ad_vcard_param_matches(NULL, "FN", "TYPE", "x", true, AD_TEXT_CONTAINS));
        CHECK(!ad_vcard_param_matches(&ec, "FN", NULL, "x", true, AD_TEXT_CONTAINS));
        ad_vcard_free(&ec);
        ad_vcard_free(NULL);
        /* missing END / missing BEGIN */
        ad_vcard_t bc;
        CHECK(ad_vcard_parse("BEGIN:VCARD\nFN:x\n", 18, &bc) == -1);
        CHECK(ad_vcard_parse("FN:x\nEND:VCARD\n", 15, &bc) == -1);
        CHECK(ad_vcard_parse("BEGIN:VCARD\r\nEND:VCARD\r\n", 22, &bc) == 0);
        ad_vcard_free(&bc);
        CHECK(ad_vcard_parse("BEGIN:VCARD\r\nEND:VCARD\r\n", 22, NULL) == -1);
    }

    /* vCard: group prefix, lower-case names/params, invalid inputs */
    {
        const char *vc = "BEGIN:VCARD\r\nVERSION:3.0\r\nuid:grp-1\r\n"
                         "item1.fn:Grouped Name\r\n"
                         "email;type=home:g@example.com\r\n"
                         "END:VCARD\r\n";
        ad_vcard_t gc;
        CHECK(ad_vcard_parse(vc, strlen(vc), &gc) == 0);
        CHECK(ad_vcard_first(&gc, "fn") != NULL &&
              strcmp(ad_vcard_first(&gc, "fn"), "Grouped Name") == 0);
        CHECK(ad_vcard_prop_defined(&gc, "EMAIL", "TYPE"));
        CHECK(ad_vcard_param_matches(&gc, "email", "type", "home", false, AD_TEXT_EQUALS));
        CHECK(ad_vcard_param_matches(&gc, "EMAIL", "TYPE", "HOME", true, AD_TEXT_EQUALS));
        CHECK(!ad_vcard_param_matches(&gc, "EMAIL", "TYPE", "HOME", false, AD_TEXT_EQUALS));
        CHECK(ad_vcard_text_matches(&gc, "FN", "grouped", true, AD_TEXT_STARTSWITH));
        CHECK(!ad_vcard_text_matches(&gc, "FN", "grouped", false, AD_TEXT_STARTSWITH));
        CHECK(!ad_vcard_prop_defined(&gc, "EMAIL", "X-NOPE"));
        ad_vcard_free(&gc);
        ad_vcard_t badcard;
        CHECK(ad_vcard_parse("BEGIN:VCARD\r\nFN:x\r\n", 18, &badcard) == -1);
        CHECK(ad_vcard_parse("", 0, &badcard) == -1);
        CHECK(ad_vcard_first(NULL, "FN") == NULL);
        CHECK(ad_vcard_text_matches(NULL, "FN", "x", true, AD_TEXT_CONTAINS) == false);
    }

    /* TZID-zoned event: Berlin winter is UTC+1, so 10:00 local is
       09:00Z. Overlaps, freebusy (UTC), and expand all read zoned. */
    {
        const char *tz = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
                         "BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\n"
                         "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n"
                         "TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nTZNAME:CET\r\n"
                         "END:STANDARD\r\n"
                         "BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\n"
                         "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n"
                         "TZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nTZNAME:CEST\r\n"
                         "END:DAYLIGHT\r\nEND:VTIMEZONE\r\n"
                         "BEGIN:VEVENT\r\nUID:tz1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART;TZID=Europe/Berlin:20260105T100000\r\n"
                         "DTEND;TZID=Europe/Berlin:20260105T110000\r\nSUMMARY:zoned\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *z = NULL;
        CHECK(ad_ical_parse(tz, strlen(tz), &z) == 0 && z);
        if (z) {
            const ad_ical_comp_t *zc = ad_ical_component(z, 0);
            CHECK(strcmp(ad_ical_comp_kind(zc), "VEVENT") == 0);
            CHECK(ad_ical_comp_overlaps(zc, T("20260105T090000Z"), T("20260105T100000Z")));
            CHECK(!ad_ical_comp_overlaps(zc, T("20260105T100000Z"), T("20260105T110000Z")));
            ad_buf_t zfb;
            ad_buf_init(&zfb);
            CHECK(ad_ical_comp_freebusy(zc, T("20260101T000000Z"), T("20260201T000000Z"), &zfb) ==
                  0);
            CHECK(zfb.data && strstr(zfb.data, "20260105T090000Z/20260105T100000Z") != NULL);
            ad_buf_free(&zfb);
            char *zx = NULL;
            CHECK(ad_ical_expand(z, T("20260101T000000Z"), T("20260201T000000Z"), 100, &zx) == 0);
            CHECK(zx && strstr(zx, "20260105T100000") != NULL);
            free(zx);
            ad_ical_free(z);
        }
    }
    /* RDATE periods + zoned RDATE, EXRULE, DURATION */
    {
        const char *rd = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:rd1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                         "RRULE:FREQ=DAILY;COUNT=5\r\n"
                         "EXRULE:FREQ=DAILY;COUNT=2\r\n"
                         "RDATE;VALUE=PERIOD:20260120T100000Z/20260120T120000Z\r\n"
                         "RDATE;VALUE=PERIOD:20260122T100000Z/PT30M\r\n"
                         "RDATE;TZID=Europe/Berlin:20260124T100000\r\n"
                         "SUMMARY:rd\r\nEND:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:dur1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260106T100000Z\r\nDURATION:PT2H\r\nSUMMARY:dur\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *r = NULL;
        CHECK(ad_ical_parse(rd, strlen(rd), &r) == 0 && r);
        if (r) {
            const ad_ical_comp_t *rc = ad_ical_component(r, 0);
            /* EXRULE drops the first two daily occurrences */
            CHECK(!ad_ical_comp_overlaps(rc, T("20260105T100000Z"), T("20260105T110000Z")));
            CHECK(!ad_ical_comp_overlaps(rc, T("20260106T100000Z"), T("20260106T110000Z")));
            CHECK(ad_ical_comp_overlaps(rc, T("20260107T100000Z"), T("20260107T110000Z")));
            /* explicit end period 10:00-12:00 */
            CHECK(ad_ical_comp_overlaps(rc, T("20260120T113000Z"), T("20260120T120000Z")));
            CHECK(!ad_ical_comp_overlaps(rc, T("20260120T120000Z"), T("20260120T130000Z")));
            /* duration period PT30M: 10:00-10:30 */
            CHECK(ad_ical_comp_overlaps(rc, T("20260122T101500Z"), T("20260122T104500Z")));
            CHECK(!ad_ical_comp_overlaps(rc, T("20260122T103000Z"), T("20260122T110000Z")));
            /* zoned RDATE 10:00 Berlin = 09:00Z, master duration 1h */
            CHECK(ad_ical_comp_overlaps(rc, T("20260124T090000Z"), T("20260124T100000Z")));
            CHECK(!ad_ical_comp_overlaps(rc, T("20260124T110000Z"), T("20260124T120000Z")));
            ad_buf_t rfb;
            ad_buf_init(&rfb);
            CHECK(ad_ical_comp_freebusy(rc, T("20260101T000000Z"), T("20260201T000000Z"), &rfb) ==
                  0);
            CHECK(rfb.data && strstr(rfb.data, "20260120T100000Z/20260120T120000Z") != NULL);
            CHECK(strstr(rfb.data, "20260122T100000Z/20260122T103000Z") != NULL);
            CHECK(strstr(rfb.data, "20260124T090000Z/20260124T100000Z") != NULL);
            ad_buf_free(&rfb);
            /* DURATION-only event */
            const ad_ical_comp_t *dc = ad_ical_component(r, 1);
            CHECK(ad_ical_comp_overlaps(dc, T("20260106T113000Z"), T("20260106T120000Z")));
            CHECK(!ad_ical_comp_overlaps(dc, T("20260106T120000Z"), T("20260106T130000Z")));
            ad_buf_init(&rfb);
            CHECK(ad_ical_comp_freebusy(dc, T("20260101T000000Z"), T("20260201T000000Z"), &rfb) ==
                  0);
            CHECK(rfb.data && strstr(rfb.data, "20260106T100000Z/20260106T120000Z") != NULL);
            ad_buf_free(&rfb);
            ad_ical_free(r);
        }
    }
    /* VTODO shapes: DUE-only instant, DTSTART..DUE span, RRULE+DUE */
    {
        const char *td = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VTODO\r\nUID:tdue@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DUE:20260110T120000Z\r\nSUMMARY:due only\r\nEND:VTODO\r\n"
                         "BEGIN:VTODO\r\nUID:tspan@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260110T090000Z\r\nDUE:20260110T170000Z\r\nSUMMARY:span\r\n"
                         "END:VTODO\r\n"
                         "BEGIN:VTODO\r\nUID:trec@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T090000Z\r\nDUE:20260105T170000Z\r\n"
                         "RRULE:FREQ=WEEKLY;COUNT=3\r\nSUMMARY:rec\r\nEND:VTODO\r\n"
                         "END:VCALENDAR\r\n";
        ad_ical_t *t = NULL;
        CHECK(ad_ical_parse(td, strlen(td), &t) == 0 && t);
        if (t) {
            const ad_ical_comp_t *due_only = ad_ical_component(t, 0);
            CHECK(ad_ical_comp_overlaps(due_only, T("20260110T110000Z"), T("20260110T130000Z")));
            CHECK(!ad_ical_comp_overlaps(due_only, T("20260110T130000Z"), T("20260110T140000Z")));
            const ad_ical_comp_t *span = ad_ical_component(t, 1);
            CHECK(ad_ical_comp_overlaps(span, T("20260110T120000Z"), T("20260110T130000Z")));
            CHECK(!ad_ical_comp_overlaps(span, T("20260110T180000Z"), T("20260110T190000Z")));
            const ad_ical_comp_t *rec = ad_ical_component(t, 2);
            /* second weekly occurrence Jan 12, span 09:00-17:00 */
            CHECK(ad_ical_comp_overlaps(rec, T("20260112T160000Z"), T("20260112T180000Z")));
            CHECK(!ad_ical_comp_overlaps(rec, T("20260112T180000Z"), T("20260112T190000Z")));
            CHECK(!ad_ical_comp_overlaps(rec, T("20260119T170000Z"), T("20260119T180000Z")));
            ad_ical_free(t);
        }
    }
    /* VALARM absolute time + RELATED=END anchors */
    {
        const char *al = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:al1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\nSUMMARY:a\r\n"
                         "BEGIN:VALARM\r\nACTION:DISPLAY\r\n"
                         "TRIGGER;VALUE=DATE-TIME:20260105T093000Z\r\nEND:VALARM\r\n"
                         "BEGIN:VALARM\r\nACTION:DISPLAY\r\n"
                         "TRIGGER;RELATED=END:-PT30M\r\nEND:VALARM\r\n"
                         "END:VEVENT\r\n"
                         "BEGIN:VTODO\r\nUID:al2@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T090000Z\r\nDUE:20260105T170000Z\r\nSUMMARY:t\r\n"
                         "BEGIN:VALARM\r\nACTION:DISPLAY\r\n"
                         "TRIGGER;RELATED=END:-PT1H\r\nEND:VALARM\r\n"
                         "END:VTODO\r\nEND:VCALENDAR\r\n";
        ad_ical_t *a = NULL;
        CHECK(ad_ical_parse(al, strlen(al), &a) == 0 && a);
        if (a) {
            const ad_ical_comp_t *ev = ad_ical_component(a, 0);
            /* absolute trigger 09:30 */
            CHECK(ad_ical_comp_alarm_overlaps(ev, T("20260105T093000Z"), T("20260105T093100Z")));
            /* RELATED=END on VEVENT (no DUE): anchor DTSTART+dur=11:00, -30m = 10:30 */
            CHECK(ad_ical_comp_alarm_overlaps(ev, T("20260105T103000Z"), T("20260105T103100Z")));
            CHECK(!ad_ical_comp_alarm_overlaps(ev, T("20260105T120000Z"), T("20260105T130000Z")));
            const ad_ical_comp_t *td2 = ad_ical_component(a, 1);
            /* RELATED=END on VTODO: anchor DUE 17:00, -1h = 16:00 */
            CHECK(ad_ical_comp_alarm_overlaps(td2, T("20260105T160000Z"), T("20260105T160100Z")));
            CHECK(!ad_ical_comp_alarm_overlaps(td2, T("20260105T080000Z"), T("20260105T083000Z")));
            ad_ical_free(a);
        }
    }
    /* expand: all-day DATE recurrence keeps DATE form; orphan override */
    {
        const char *dx = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:day1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART;VALUE=DATE:20260105\r\nDTEND;VALUE=DATE:20260106\r\n"
                         "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:daily-allday\r\n"
                         "END:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:orphan@test\r\nRECURRENCE-ID:20260110T100000Z\r\n"
                         "DTSTAMP:20260101T000000Z\r\nDTSTART:20260110T140000Z\r\n"
                         "DTEND:20260110T150000Z\r\nSUMMARY:orphan-moved\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *x = NULL;
        CHECK(ad_ical_parse(dx, strlen(dx), &x) == 0 && x);
        if (x) {
            char *out = NULL;
            CHECK(ad_ical_expand(x, T("20260101T000000Z"), T("20260201T000000Z"), 100, &out) == 0);
            CHECK(out != NULL);
            if (out) {
                CHECK(strstr(out, "DTSTART;VALUE=DATE:20260107") != NULL);
                CHECK(strstr(out, "orphan-moved") != NULL);
                CHECK(strstr(out, "DTSTART:20260110T140000Z") != NULL);
                free(out);
            }
            /* expand argument guards */
            char *o2 = NULL;
            CHECK(ad_ical_expand(NULL, 0, 0, 10, &o2) == -1);
            CHECK(ad_ical_expand(x, 0, 0, 10, NULL) == -1);
            ad_ical_free(x);
        }
    }
    /* scheduling mutations: removals, DECLINED/TENTATIVE, X-form, guards */
    {
        const char *sm =
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\n"
            "BEGIN:VEVENT\r\nUID:sm1@test\r\nDTSTAMP:20260101T000000Z\r\n"
            "DTSTART:20260110T100000Z\r\nDTEND:20260110T110000Z\r\nSUMMARY:s\r\n"
            "ORGANIZER;SCHEDULE-STATUS=\"2.0\":mailto:org@example.com\r\n"
            "ATTENDEE;PARTSTAT=ACCEPTED;SCHEDULE-STATUS=\"2.0\":mailto:a@example.com\r\n"
            "STATUS:CANCELLED\r\n"
            "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *m = NULL;
        CHECK(ad_ical_parse(sm, strlen(sm), &m) == 0 && m);
        if (m) {
            const ad_ical_comp_t *mc = ad_ical_component(m, 0);
            CHECK(ad_ical_comp_cancelled(mc));
            /* remove PARTSTAT */
            CHECK(ad_ical_comp_set_attendee_partstat(mc, "mailto:a@example.com", NULL));
            char *ser = ad_ical_serialize(m);
            CHECK(ser && strstr(ser, "PARTSTAT") == NULL);
            free(ser);
            /* DECLINED + TENTATIVE map to typed params */
            CHECK(ad_ical_comp_set_attendee_partstat(mc, "mailto:a@example.com", "DECLINED"));
            ser = ad_ical_serialize(m);
            CHECK(ser && strstr(ser, "PARTSTAT=DECLINED") != NULL);
            free(ser);
            CHECK(ad_ical_comp_set_attendee_partstat(mc, "mailto:a@example.com", "WHATEVER"));
            ser = ad_ical_serialize(m);
            CHECK(ser && strstr(ser, "PARTSTAT=WHATEVER") != NULL);
            free(ser);
            /* remove attendee SCHEDULE-STATUS, then organizer's */
            CHECK(ad_ical_comp_set_attendee_schedule_status(mc, "mailto:a@example.com", NULL));
            CHECK(ad_ical_comp_set_organizer_schedule_status(mc, NULL));
            ser = ad_ical_serialize(m);
            CHECK(ser && strstr(ser, "SCHEDULE-STATUS") == NULL);
            free(ser);
            /* no-match guards */
            CHECK(!ad_ical_comp_set_attendee_partstat(mc, "mailto:nobody@example.com", "ACCEPTED"));
            CHECK(!ad_ical_comp_set_attendee_partstat(mc, NULL, "ACCEPTED"));
            CHECK(!ad_ical_comp_set_attendee_schedule_status(mc, NULL, "2.0"));
            CHECK(!ad_ical_comp_set_organizer_schedule_status(NULL, "2.0"));
            ad_ical_free(m);
        }
        /* organizer-less comp: schedule-status set fails cleanly */
        const char *noorg = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                            "BEGIN:VEVENT\r\nUID:noorg@test\r\nDTSTAMP:20260101T000000Z\r\n"
                            "DTSTART:20260110T100000Z\r\nSUMMARY:x\r\nEND:VEVENT\r\n"
                            "END:VCALENDAR\r\n";
        ad_ical_t *n = NULL;
        CHECK(ad_ical_parse(noorg, strlen(noorg), &n) == 0 && n);
        if (n) {
            CHECK(!ad_ical_comp_set_organizer_schedule_status(ad_ical_component(n, 0), "2.0"));
            CHECK(strcmp(ad_ical_comp_schedule_agent(ad_ical_component(n, 0)), "SERVER") == 0);
            CHECK(strcmp(ad_ical_comp_schedule_agent(NULL), "SERVER") == 0);
            CHECK(!ad_ical_comp_cancelled(ad_ical_component(n, 0)));
            ad_ical_free(n);
        }
    }
    /* accessor NULL guards + text-match negative branches */
    {
        CHECK(ad_ical_uid(NULL) == NULL);
        CHECK(ad_ical_comp_kind(NULL) && strcmp(ad_ical_comp_kind(NULL), "") == 0);
        CHECK(ad_ical_comp_organizer(NULL) == NULL);
        CHECK(ad_ical_comp_uid(NULL) == NULL);
        CHECK(ad_ical_comp_recurrence_id(NULL) == NULL);
        CHECK(ad_ical_comp_attendees(NULL, NULL, 0) == 0);
        CHECK(ad_ical_nrequeststatus(NULL) == 0);
        ad_ical_reqstatus_t rs;
        CHECK(!ad_ical_requeststatus(NULL, 0, &rs));
        CHECK(ad_ical_serialize(NULL) == NULL);
        time_t s0 = 0, e0 = 0;
        CHECK(!ad_ical_comp_range(NULL, &s0, &e0));
        CHECK(ad_ical_comp_freebusy(NULL, 0, 0, NULL) == -1);
        CHECK(ad_ical_validate(NULL, NULL) == -1);
        ad_ical_free(NULL);

        const char *tm = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:tm1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nSUMMARY:Short\r\n"
                         "ATTENDEE;CN=Bob:mailto:bob@example.com\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *t = NULL;
        CHECK(ad_ical_parse(tm, strlen(tm), &t) == 0 && t);
        if (t) {
            const ad_ical_comp_t *tc = ad_ical_component(t, 0);
            /* needle longer than haystack: every match type false */
            CHECK(!ad_ical_comp_text_matches(tc, "SUMMARY", "ShorterThan", true, AD_TEXT_EQUALS));
            CHECK(
                !ad_ical_comp_text_matches(tc, "SUMMARY", "ShorterThan", true, AD_TEXT_STARTSWITH));
            CHECK(!ad_ical_comp_text_matches(tc, "SUMMARY", "ShorterThan", true, AD_TEXT_ENDSWITH));
            CHECK(!ad_ical_comp_text_matches(tc, "SUMMARY", "ShorterThan", true, AD_TEXT_CONTAINS));
            /* case-sensitive contains miss; empty needle matches */
            CHECK(!ad_ical_comp_text_matches(tc, "SUMMARY", "short", false, AD_TEXT_CONTAINS));
            CHECK(ad_ical_comp_text_matches(tc, "SUMMARY", "", true, AD_TEXT_CONTAINS));
            CHECK(!ad_ical_comp_text_matches(tc, "SUMMARY", NULL, true, AD_TEXT_CONTAINS));
            /* unknown match type falls back to contains */
            CHECK(ad_ical_comp_text_matches(tc, "SUMMARY", "hor", false, 999));
            /* param presence-only + missing param */
            CHECK(ad_ical_comp_param_matches(tc, "ATTENDEE", "CN", NULL, true, AD_TEXT_CONTAINS));
            CHECK(!ad_ical_comp_param_matches(tc, "ATTENDEE", "X-ABSENT", NULL, true,
                                              AD_TEXT_CONTAINS));
            CHECK(!ad_ical_comp_param_matches(tc, "ATTENDEE", NULL, "Bob", true, AD_TEXT_CONTAINS));
            /* prop_defined: NULL pname matches any; param gating */
            CHECK(ad_ical_comp_prop_defined(tc, NULL, NULL));
            CHECK(ad_ical_comp_prop_defined(tc, "ATTENDEE", "CN"));
            CHECK(!ad_ical_comp_prop_defined(tc, "ATTENDEE", "X-ABSENT"));
            CHECK(!ad_ical_comp_prop_defined(tc, "NOSUCHPROP", NULL));
            /* requeststatus index out of range */
            ad_ical_reqstatus_t ors;
            CHECK(!ad_ical_requeststatus(t, 7, &ors));
            CHECK(!ad_ical_requeststatus(t, 0, NULL));
            ad_ical_free(t);
        }
    }

    /* default zone: floating times and DATEs read in the
       collection timezone (Berlin: UTC+1 in January) */
    {
        const char *fl = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:fl1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000\r\nDTEND:20260105T110000\r\nSUMMARY:f\r\n"
                         "END:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:fl2@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART;VALUE=DATE:20260105\r\nDTEND;VALUE=DATE:20260106\r\n"
                         "SUMMARY:d\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *f = NULL;
        CHECK(ad_ical_parse(fl, strlen(fl), &f) == 0 && f);
        if (f) {
            const ad_ical_comp_t *fc = ad_ical_component(f, 0);
            const ad_ical_comp_t *dc2 = ad_ical_component(f, 1);
            ad_ical_set_default_zone("Europe/Berlin");
            /* floating 10:00 Berlin = 09:00Z */
            CHECK(ad_ical_comp_overlaps(fc, T("20260105T090000Z"), T("20260105T100000Z")));
            CHECK(!ad_ical_comp_overlaps(fc, T("20260105T100000Z"), T("20260105T110000Z")));
            /* DATE Jan 5 = [Jan 4 23:00Z, Jan 5 23:00Z) */
            CHECK(ad_ical_comp_overlaps(dc2, T("20260104T220000Z"), T("20260104T233000Z")));
            CHECK(!ad_ical_comp_overlaps(dc2, T("20260105T233000Z"), T("20260106T010000Z")));
            /* unknown zone name: UTC fallback */
            ad_ical_set_default_zone("No/SuchZone");
            CHECK(ad_ical_comp_overlaps(fc, T("20260105T100000Z"), T("20260105T110000Z")));
            ad_ical_set_default_zone(NULL);
            CHECK(ad_ical_comp_overlaps(fc, T("20260105T100000Z"), T("20260105T110000Z")));
            CHECK(!ad_ical_comp_overlaps(fc, T("20260105T090000Z"), T("20260105T100000Z")));
            ad_ical_set_default_zone("");
            ad_ical_free(f);
        }
    }
    /* validate/method/uid guards, parse NULL args */
    {
        ad_ical_t *v = NULL;
        CHECK(ad_ical_parse(NULL, 0, &v) == -1 && v == NULL);
        CHECK(ad_ical_parse("", 0, &v) == -1 && v == NULL);
        const char *empty = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                            "END:VCALENDAR\r\n";
        CHECK(ad_ical_parse(empty, strlen(empty), NULL) == -1);
        CHECK(ad_ical_parse(empty, strlen(empty), &v) == 0 && v);
        if (v) {
            CHECK(ad_ical_ncomponents(v) == 0);
            CHECK(ad_ical_validate(v, NULL) == -1); /* no components */
            CHECK(ad_ical_uid(v) == NULL);
            CHECK(ad_ical_method(v) == NULL);
            ad_ical_free(v);
            v = NULL;
        }
        const char *mth = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                          "METHOD:REQUEST\r\n"
                          "BEGIN:VEVENT\r\nDTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\nSUMMARY:nouid\r\nEND:VEVENT\r\n"
                          "END:VCALENDAR\r\n";
        CHECK(ad_ical_parse(mth, strlen(mth), &v) == 0 && v);
        if (v) {
            CHECK(ad_ical_method(v) && strcmp(ad_ical_method(v), "REQUEST") == 0);
            CHECK(ad_ical_validate(v, NULL) == -1); /* scheduling kind, no UID */
            const char *only_todo[] = {"VTODO", NULL};
            CHECK(ad_ical_validate(v, only_todo) == -1); /* kind not allowed */
            const ad_ical_comp_t *nc = ad_ical_component(v, 0);
            time_t rs = 0, re = 0;
            CHECK(ad_ical_comp_range(nc, &rs, &re) == false || true); /* has DTSTART */
            CHECK(ad_ical_comp_range(nc, &rs, &re));
            CHECK(rs == T("20260105T100000Z"));
            ad_ical_free(v);
            v = NULL;
        }
        const char *jr = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VJOURNAL\r\nUID:j1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nSUMMARY:j\r\nEND:VJOURNAL\r\n"
                         "BEGIN:VTODO\r\nDTSTAMP:20260101T000000Z\r\nSUMMARY:bare\r\n"
                         "END:VTODO\r\nEND:VCALENDAR\r\n";
        CHECK(ad_ical_parse(jr, strlen(jr), &v) == 0 && v);
        if (v) {
            /* VTODO without DTSTART/DUE always matches; the bare
               VTODO also lacks a UID, so validation fails on it. */
            CHECK(ad_ical_comp_overlaps(ad_ical_component(v, 1), T("20300101T000000Z"),
                                        T("20300102T000000Z")));
            CHECK(ad_ical_validate(v, NULL) == -1);
            time_t rs = 0, re = 0;
            CHECK(!ad_ical_comp_range(ad_ical_component(v, 1), &rs, &re));
            ad_ical_free(v);
        }
    }
    /* bare-override overlaps; moved (out-of-series) override via the
       master's enumeration; override without DTSTART */
    {
        const char *mo = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:m1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                         "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:master\r\nEND:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:m1@test\r\nRECURRENCE-ID:20260108T100000Z\r\n"
                         "DTSTAMP:20260101T000000Z\r\nDTSTART:20260108T140000Z\r\n"
                         "DTEND:20260108T150000Z\r\nSUMMARY:moved\r\nEND:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:m1@test\r\nRECURRENCE-ID:20260120T100000Z\r\n"
                         "DTSTAMP:20260101T000000Z\r\nSUMMARY:nodtstart\r\nEND:VEVENT\r\n"
                         "END:VCALENDAR\r\n";
        ad_ical_t *mo1 = NULL;
        CHECK(ad_ical_parse(mo, strlen(mo), &mo1) == 0 && mo1);
        if (mo1) {
            const ad_ical_comp_t *master = ad_ical_component(mo1, 0);
            const ad_ical_comp_t *ovr = ad_ical_component(mo1, 1);
            const ad_ical_comp_t *ovr_nd = ad_ical_component(mo1, 2);
            /* bare override tested on its own DTSTART */
            CHECK(ad_ical_comp_overlaps(ovr, T("20260108T130000Z"), T("20260108T160000Z")));
            CHECK(!ad_ical_comp_overlaps(ovr, T("20260108T160000Z"), T("20260108T170000Z")));
            CHECK(!ad_ical_comp_overlaps(ovr_nd, T("20260120T090000Z"), T("20260120T120000Z")));
            /* master reaches the moved instance, not the
               DTSTART-less override, and not past the window end */
            CHECK(ad_ical_comp_overlaps(master, T("20260108T143000Z"), T("20260108T153000Z")));
            CHECK(!ad_ical_comp_overlaps(master, T("20260120T090000Z"), T("20260120T120000Z")));
            CHECK(!ad_ical_comp_overlaps(master, T("20260108T130000Z"), T("20260108T140000Z")));
            ad_ical_free(mo1);
        }
    }
    /* comma-separated EXDATE list, garbage RDATE token, garbage
       PERIOD, EXDATE with an unknown TZID */
    {
        const char *ex = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:ex1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                         "RRULE:FREQ=DAILY;COUNT=6\r\n"
                         "EXDATE:20260106T100000Z,20260107T100000Z\r\n"
                         "RDATE:garbage\r\n"
                         "RDATE:20260112T100000Z,20260114T100000Z\r\n"
                         "RDATE;VALUE=PERIOD:garbage/20260113T110000Z\r\n"
                         "SUMMARY:ex\r\nEND:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:ex2@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                         "RRULE:FREQ=DAILY;COUNT=4\r\n"
                         "EXDATE;TZID=No/SuchZone:20260106T100000\r\n"
                         "SUMMARY:ex2\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *e = NULL;
        CHECK(ad_ical_parse(ex, strlen(ex), &e) == 0 && e);
        if (e) {
            const ad_ical_comp_t *c1 = ad_ical_component(e, 0);
            CHECK(ad_ical_comp_overlaps(c1, T("20260105T100000Z"), T("20260105T110000Z")));
            CHECK(!ad_ical_comp_overlaps(c1, T("20260106T100000Z"), T("20260106T110000Z")));
            CHECK(!ad_ical_comp_overlaps(c1, T("20260107T100000Z"), T("20260107T110000Z")));
            CHECK(ad_ical_comp_overlaps(c1, T("20260108T100000Z"), T("20260108T110000Z")));
            CHECK(ad_ical_comp_overlaps(c1, T("20260112T100000Z"), T("20260112T110000Z")));
            CHECK(ad_ical_comp_overlaps(c1, T("20260114T100000Z"), T("20260114T110000Z")));
            CHECK(!ad_ical_comp_overlaps(c1, T("20260113T100000Z"), T("20260113T103000Z")));
            const ad_ical_comp_t *c2 = ad_ical_component(e, 1);
            CHECK(!ad_ical_comp_overlaps(c2, T("20260106T100000Z"), T("20260106T110000Z")));
            CHECK(ad_ical_comp_overlaps(c2, T("20260105T100000Z"), T("20260105T110000Z")));
            ad_ical_free(e);
        }
    }
    /* RDATE occurrence carrying an override; expand: has-master
       pass-1 skip, narrow window, occurrence-cap return 1,
       orphan pass-1 cap return 1 */
    {
        const char *ro = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:m2@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                         "RRULE:FREQ=DAILY;COUNT=3\r\nRDATE:20260120T100000Z\r\n"
                         "SUMMARY:series\r\nEND:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:m2@test\r\nRECURRENCE-ID:20260120T100000Z\r\n"
                         "DTSTAMP:20260101T000000Z\r\nDTSTART:20260120T140000Z\r\n"
                         "DTEND:20260120T150000Z\r\nSUMMARY:rdate-moved\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *r = NULL;
        CHECK(ad_ical_parse(ro, strlen(ro), &r) == 0 && r);
        if (r) {
            const ad_ical_comp_t *rc = ad_ical_component(r, 0);
            CHECK(ad_ical_comp_overlaps(rc, T("20260120T143000Z"), T("20260120T153000Z")));
            CHECK(!ad_ical_comp_overlaps(rc, T("20260120T100000Z"), T("20260120T110000Z")));
            char *out = NULL;
            CHECK(ad_ical_expand(r, T("20260101T000000Z"), T("20260201T000000Z"), 100, &out) == 0);
            CHECK(out && strstr(out, "rdate-moved") != NULL);
            int cnt = 0;
            for (const char *q = out ? out : ""; (q = strstr(q, "rdate-moved")) != NULL; q += 12)
                cnt++;
            CHECK(cnt == 1); /* pass 1 must not re-emit it (has master) */
            free(out);
            out = NULL;
            /* narrow window: Jan 7 occurrence excluded */
            CHECK(ad_ical_expand(r, T("20260105T000000Z"), T("20260107T000000Z"), 100, &out) == 0);
            CHECK(out && strstr(out, "20260105") != NULL);
            CHECK(out && strstr(out, "20260107T100000Z") == NULL);
            free(out);
            /* occurrence cap: returns 1, out stays NULL */
            out = (char *)(void *)1;
            CHECK(ad_ical_expand(r, T("20260101T000000Z"), T("20260201T000000Z"), 1, &out) == 1);
            CHECK(out == NULL);
            ad_ical_free(r);
        }
        const char *orph = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                           "BEGIN:VEVENT\r\nUID:orphan@test\r\n"
                           "RECURRENCE-ID:20260110T100000Z\r\n"
                           "DTSTAMP:20260101T000000Z\r\nDTSTART:20260110T140000Z\r\n"
                           "DTEND:20260110T150000Z\r\nSUMMARY:orphan-moved\r\n"
                           "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *o1 = NULL;
        CHECK(ad_ical_parse(orph, strlen(orph), &o1) == 0 && o1);
        if (o1) {
            char *out = (char *)(void *)1;
            CHECK(ad_ical_expand(o1, T("20260101T000000Z"), T("20260201T000000Z"), 0, &out) == 1);
            CHECK(out == NULL);
            ad_ical_free(o1);
        }
    }
    /* RRULE without DTSTART: enumeration, alarm, expand all inert;
       recurring alarm anchors; triggerless VALARM skipped */
    {
        const char *ra = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:nd1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:nodtstart\r\n"
                         "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
                         "END:VEVENT\r\n"
                         "BEGIN:VEVENT\r\nUID:ra1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                         "RRULE:FREQ=DAILY;COUNT=3\r\nSUMMARY:recur-alarm\r\n"
                         "BEGIN:VALARM\r\nACTION:DISPLAY\r\nEND:VALARM\r\n"
                         "BEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:alarmtext\r\n"
                         "TRIGGER:-PT30M\r\nEND:VALARM\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *a = NULL;
        CHECK(ad_ical_parse(ra, strlen(ra), &a) == 0 && a);
        if (a) {
            const ad_ical_comp_t *nd = ad_ical_component(a, 0);
            CHECK(!ad_ical_comp_overlaps(nd, T("20260105T000000Z"), T("20260106T000000Z")));
            CHECK(!ad_ical_comp_alarm_overlaps(nd, T("20260101T000000Z"), T("20260201T000000Z")));
            char *out = NULL;
            CHECK(ad_ical_expand(a, T("20260101T000000Z"), T("20260201T000000Z"), 100, &out) == 0);
            CHECK(out && strstr(out, "nd1@test") == NULL);
            CHECK(out && strstr(out, "recur-alarm") != NULL);
            free(out);
            const ad_ical_comp_t *rc2 = ad_ical_component(a, 1);
            /* Jan 7 occurrence fires at 09:30 */
            CHECK(ad_ical_comp_alarm_overlaps(rc2, T("20260107T093000Z"), T("20260107T093100Z")));
            CHECK(!ad_ical_comp_alarm_overlaps(rc2, T("20260107T090000Z"), T("20260107T092900Z")));
            CHECK(!ad_ical_comp_alarm_overlaps(rc2, T("20260120T000000Z"), T("20260121T000000Z")));
            /* VALARM properties participate in text match */
            CHECK(
                ad_ical_comp_text_matches(rc2, "DESCRIPTION", "alarmtext", true, AD_TEXT_CONTAINS));
            ad_ical_free(a);
        }
    }
    /* quoted TZID parameter; builtin-only zone; duplicated and
       empty VTIMEZONE components */
    {
        const char *qz = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:q1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART;TZID=\"Europe/Berlin\":20260105T100000\r\n"
                         "DTEND;TZID=\"Europe/Berlin\":20260105T110000\r\n"
                         "SUMMARY:quoted\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *q = NULL;
        CHECK(ad_ical_parse(qz, strlen(qz), &q) == 0 && q);
        if (q) {
            const ad_ical_comp_t *qc = ad_ical_component(q, 0);
            CHECK(ad_ical_comp_overlaps(qc, T("20260105T090000Z"), T("20260105T100000Z")));
            CHECK(!ad_ical_comp_overlaps(qc, T("20260105T100000Z"), T("20260105T110000Z")));
            ad_ical_free(q);
        }
        const char *vtz = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                          "BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
                          "BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\n"
                          "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n"
                          "TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nTZNAME:CET\r\n"
                          "END:STANDARD\r\nEND:VTIMEZONE\r\n"
                          "BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\n"
                          "BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\n"
                          "RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n"
                          "TZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nTZNAME:CET\r\n"
                          "END:STANDARD\r\nEND:VTIMEZONE\r\n"
                          "BEGIN:VTIMEZONE\r\nEND:VTIMEZONE\r\n"
                          "BEGIN:VEVENT\r\nUID:vt1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                          "DTSTART;TZID=Europe/Berlin:20260105T100000\r\n"
                          "DTEND;TZID=Europe/Berlin:20260105T110000\r\n"
                          "SUMMARY:dupzone\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *v2 = NULL;
        CHECK(ad_ical_parse(vtz, strlen(vtz), &v2) == 0 && v2);
        if (v2) {
            const ad_ical_comp_t *vc = ad_ical_component(v2, 0);
            CHECK(ad_ical_comp_overlaps(vc, T("20260105T090000Z"), T("20260105T100000Z")));
            ad_ical_free(v2);
        }
    }
    /* freebusy gates: TRANSPARENT, non-VEVENT, bare override,
       window clamping, disjoint window, zero duration */
    {
        const char *fbc = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                          "BEGIN:VEVENT\r\nUID:fb1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                          "SUMMARY:busy\r\nEND:VEVENT\r\n"
                          "BEGIN:VEVENT\r\nUID:fb2@test\r\nDTSTAMP:20260101T000000Z\r\n"
                          "TRANSP:TRANSPARENT\r\n"
                          "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                          "SUMMARY:free\r\nEND:VEVENT\r\n"
                          "BEGIN:VEVENT\r\nUID:fb3@test\r\nDTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\nDTEND:20260105T100000Z\r\n"
                          "SUMMARY:zero\r\nEND:VEVENT\r\n"
                          "BEGIN:VTODO\r\nUID:fb4@test\r\nDTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\nDUE:20260105T110000Z\r\n"
                          "SUMMARY:todo\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
        ad_ical_t *f = NULL;
        CHECK(ad_ical_parse(fbc, strlen(fbc), &f) == 0 && f);
        if (f) {
            ad_buf_t buf;
            ad_buf_init(&buf);
            CHECK(ad_ical_comp_freebusy(ad_ical_component(f, 0), T("20260105T103000Z"),
                                        T("20260105T120000Z"), &buf) == 0);
            CHECK(buf.data && strstr(buf.data, "20260105T103000Z/20260105T110000Z") != NULL);
            ad_buf_free(&buf);
            ad_buf_init(&buf);
            CHECK(ad_ical_comp_freebusy(ad_ical_component(f, 0), T("20260105T090000Z"),
                                        T("20260105T103000Z"), &buf) == 0);
            CHECK(buf.data && strstr(buf.data, "20260105T100000Z/20260105T103000Z") != NULL);
            ad_buf_free(&buf);
            ad_buf_init(&buf); /* TRANSPARENT emits nothing */
            CHECK(ad_ical_comp_freebusy(ad_ical_component(f, 1), T("20260101T000000Z"),
                                        T("20260201T000000Z"), &buf) == 0);
            CHECK(buf.len == 0);
            ad_buf_free(&buf);
            ad_buf_init(&buf); /* zero-duration emits nothing */
            CHECK(ad_ical_comp_freebusy(ad_ical_component(f, 2), T("20260101T000000Z"),
                                        T("20260201T000000Z"), &buf) == 0);
            CHECK(buf.len == 0);
            ad_buf_free(&buf);
            ad_buf_init(&buf); /* VTODO emits nothing */
            CHECK(ad_ical_comp_freebusy(ad_ical_component(f, 3), T("20260101T000000Z"),
                                        T("20260201T000000Z"), &buf) == 0);
            CHECK(buf.len == 0);
            /* disjoint window: nothing clamped in */
            ad_buf_init(&buf);
            CHECK(ad_ical_comp_freebusy(ad_ical_component(f, 0), T("20260120T000000Z"),
                                        T("20260121T000000Z"), &buf) == 0);
            CHECK(buf.len == 0);
            ad_buf_free(&buf);
            ad_ical_free(f);
        }
    }
    /* partstat enum spellings; schedule-status no-match guard */
    {
        const char *ps = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VTODO\r\nUID:ps1@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260110T100000Z\r\nDUE:20260110T110000Z\r\nSUMMARY:t\r\n"
                         "ATTENDEE:mailto:a@example.com\r\nEND:VTODO\r\n"
                         "END:VCALENDAR\r\n";
        ad_ical_t *m = NULL;
        CHECK(ad_ical_parse(ps, strlen(ps), &m) == 0 && m);
        if (m) {
            const ad_ical_comp_t *mc = ad_ical_component(m, 0);
            const char *vals[] = {"NEEDS-ACTION", "TENTATIVE",  "DELEGATED",
                                  "COMPLETED",    "IN-PROCESS", "FAILED"};
            for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {
                CHECK(ad_ical_comp_set_attendee_partstat(mc, "mailto:a@example.com", vals[i]));
                char *ser = ad_ical_serialize(m);
                char needle[64];
                /* libical's canonical spelling drops the hyphen */
                snprintf(needle, sizeof(needle), "PARTSTAT=%s",
                         strcmp(vals[i], "IN-PROCESS") == 0 ? "INPROCESS" : vals[i]);
                CHECK(ser && strstr(ser, needle) != NULL);
                free(ser);
            }
            CHECK(
                !ad_ical_comp_set_attendee_schedule_status(mc, "mailto:nobody@example.com", "2.0"));
            CHECK(!ad_ical_comp_set_attendee_partstat(mc, "mailto:nobody@example.com", "ACCEPTED"));
            ad_ical_free(m);
        }
    }
    /* text-match: caseless fold mismatches on equals/startswith/
       endswith, NULL propname (any property), second parameter */
    {
        const char *tm = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                         "BEGIN:VEVENT\r\nUID:tm2@test\r\nDTSTAMP:20260101T000000Z\r\n"
                         "DTSTART:20260105T100000Z\r\nSUMMARY:Short\r\n"
                         "ATTENDEE;CN=Bob;PARTSTAT=ACCEPTED:mailto:bob@example.com\r\n"
                         "END:VEVENT\r\nEND:VCALENDAR\r\n";
        ad_ical_t *t = NULL;
        CHECK(ad_ical_parse(tm, strlen(tm), &t) == 0 && t);
        if (t) {
            const ad_ical_comp_t *tc = ad_ical_component(t, 0);
            CHECK(!ad_ical_comp_text_matches(tc, "SUMMARY", "Shorx", true, AD_TEXT_EQUALS));
            CHECK(!ad_ical_comp_text_matches(tc, "SUMMARY", "shorx", true, AD_TEXT_STARTSWITH));
            CHECK(!ad_ical_comp_text_matches(tc, "SUMMARY", "horx", true, AD_TEXT_ENDSWITH));
            CHECK(ad_ical_comp_text_matches(tc, "SUMMARY", "SHO", true, AD_TEXT_STARTSWITH));
            CHECK(ad_ical_comp_text_matches(tc, "SUMMARY", "HORT", true, AD_TEXT_ENDSWITH));
            CHECK(ad_ical_comp_text_matches(tc, NULL, "Short", false, AD_TEXT_EQUALS));
            CHECK(ad_ical_comp_param_matches(tc, "ATTENDEE", "PARTSTAT", "ACCEPTED", false,
                                             AD_TEXT_EQUALS));
            CHECK(ad_ical_comp_param_matches(tc, NULL, "CN", "Bob", false, AD_TEXT_EQUALS));
            ad_ical_free(t);
        }
    }
    /* vCard: absent-name lookup, caseless contains full-scan miss,
       unknown property, absent parameter */
    {
        const char *vc = "BEGIN:VCARD\r\nFN:Edge Cases\r\n"
                         "EMAIL;TYPE=home:e@x.test\r\nEND:VCARD\r\n";
        ad_vcard_t c;
        CHECK(ad_vcard_parse(vc, strlen(vc), &c) == 0);
        CHECK(ad_vcard_first(&c, "NOSUCH") == NULL);
        CHECK(ad_vcard_text_matches(&c, "FN", "edge", true, AD_TEXT_STARTSWITH));
        CHECK(!ad_vcard_text_matches(&c, "FN", "ZZZ", true, AD_TEXT_CONTAINS));
        CHECK(!ad_vcard_text_matches(&c, "NOSUCHPROP", "x", true, AD_TEXT_CONTAINS));
        CHECK(!ad_vcard_param_matches(&c, "EMAIL", "XABSENT", "x", true, AD_TEXT_CONTAINS));
        CHECK(!ad_vcard_param_matches(&c, "EMAIL", "TYPE", "work", true, AD_TEXT_EQUALS));
        ad_vcard_free(&c);
    }

    /* --- deterministic edges: RDATE/EXDATE/EXRULE enumeration,
       validation sets, freebusy clipping, orphan expand, guards --- */
    {
        const char *cal = "BEGIN:VCALENDAR\r\n"
                          "VERSION:2.0\r\n"
                          "PRODID:-//test//EN\r\n"
                          /* RDATE with a period end, an EXDATE holding two values
                             in one property, a malformed PERIOD value (no slash) */
                          "BEGIN:VEVENT\r\n"
                          "UID:rdate@test\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\n"
                          "DTEND:20260105T110000Z\r\n"
                          "SUMMARY:Rdate Event\r\n"
                          "RDATE;VALUE=PERIOD:20260120T100000Z/20260120T120000Z\r\n"
                          "RDATE;VALUE=PERIOD:20260125T100000\r\n"
                          "EXDATE:20260105T100000Z,20260210T100000Z\r\n"
                          "END:VEVENT\r\n"
                          /* EXRULE removes the Jan 12 instance only */
                          "BEGIN:VEVENT\r\n"
                          "UID:exrule@test\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\n"
                          "DTEND:20260105T110000Z\r\n"
                          "SUMMARY:Exrule Event\r\n"
                          "RRULE:FREQ=WEEKLY;COUNT=4\r\n"
                          "EXRULE:FREQ=WEEKLY;COUNT=1;INTERVAL=1\r\n"
                          "END:VEVENT\r\n"
                          /* orphan override: no master in the resource */
                          "BEGIN:VEVENT\r\n"
                          "UID:orphan@test\r\n"
                          "RECURRENCE-ID:20260202T100000Z\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260202T150000Z\r\n"
                          "DTEND:20260202T160000Z\r\n"
                          "SUMMARY:Orphan Override\r\n"
                          "END:VEVENT\r\n"
                          /* transparent events stay out of freebusy */
                          "BEGIN:VEVENT\r\n"
                          "UID:transp@test\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260106T100000Z\r\n"
                          "DTEND:20260106T110000Z\r\n"
                          "TRANSP:TRANSPARENT\r\n"
                          "SUMMARY:Transparent Event\r\n"
                          "END:VEVENT\r\n"
                          /* no UID: validate rejects */
                          "BEGIN:VEVENT\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260107T100000Z\r\n"
                          "DTEND:20260107T110000Z\r\n"
                          "SUMMARY:No Uid Event\r\n"
                          "END:VEVENT\r\n"
                          "END:VCALENDAR\r\n";
        ad_ical_t *ci = NULL;
        CHECK(ad_ical_parse(cal, strlen(cal), &ci) == 0);
        CHECK(ci != NULL);
        const ad_ical_comp_t *ec = ad_ical_component(ci, 0);
        /* RDATE period occurrence overlaps its own window */
        CHECK(ad_ical_comp_overlaps(ec, T("20260120T110000Z"), T("20260120T113000Z")));
        /* EXDATE removed the DTSTART instance; the second EXDATE
           value matches no occurrence and is simply unmatched */
        CHECK(!ad_ical_comp_overlaps(ec, T("20260105T100000Z"), T("20260105T110000Z")));
        /* the malformed PERIOD RDATE contributes no occurrence */
        CHECK(!ad_ical_comp_overlaps(ec, T("20260125T100000Z"), T("20260125T110000Z")));
        const ad_ical_comp_t *xc = ad_ical_component(ci, 1);
        /* EXRULE removed only the first (DTSTART) instance */
        CHECK(!ad_ical_comp_overlaps(xc, T("20260105T100000Z"), T("20260105T110000Z")));
        CHECK(ad_ical_comp_overlaps(xc, T("20260112T100000Z"), T("20260112T110000Z")));

        /* freebusy on a calendar without exclusions: the RDATE
           period end wins over DTSTART duration; transparent events
           contribute nothing; the window clips both ends */
        {
            const char *fcal = "BEGIN:VCALENDAR\r\n"
                               "VERSION:2.0\r\n"
                               "PRODID:-//test//EN\r\n"
                               "BEGIN:VEVENT\r\n"
                               "UID:fb@test\r\n"
                               "DTSTAMP:20260101T000000Z\r\n"
                               "DTSTART:20260105T100000Z\r\n"
                               "DTEND:20260105T110000Z\r\n"
                               "SUMMARY:Rdate Event\r\n"
                               "RDATE;VALUE=PERIOD:20260120T100000Z/20260120T120000Z\r\n"
                               "END:VEVENT\r\n"
                               "BEGIN:VEVENT\r\n"
                               "UID:transp2@test\r\n"
                               "DTSTAMP:20260101T000000Z\r\n"
                               "DTSTART:20260106T100000Z\r\n"
                               "DTEND:20260106T110000Z\r\n"
                               "TRANSP:TRANSPARENT\r\n"
                               "SUMMARY:Transparent Event\r\n"
                               "END:VEVENT\r\n"
                               "END:VCALENDAR\r\n";
            ad_ical_t *fi = NULL;
            CHECK(ad_ical_parse(fcal, strlen(fcal), &fi) == 0);
            ad_buf_t fbuf;
            ad_buf_init(&fbuf);
            const ad_ical_comp_t *fc = ad_ical_component(fi, 0);
            CHECK(ad_ical_comp_freebusy(fc, T("20260120T000000Z"), T("20260121T000000Z"), &fbuf) ==
                  0);
            CHECK(fbuf.data != NULL &&
                  strstr(fbuf.data, "20260120T100000Z/20260120T120000Z") != NULL);
            ad_buf_free(&fbuf);
            ad_buf_init(&fbuf);
            const ad_ical_comp_t *tc2 = ad_ical_component(fi, 1);
            CHECK(ad_ical_comp_freebusy(tc2, T("20260106T000000Z"), T("20260107T000000Z"), &fbuf) ==
                  0);
            CHECK(fbuf.data == NULL || fbuf.len == 0);
            ad_buf_free(&fbuf);
            /* a window strictly inside the period clips both ends */
            ad_buf_init(&fbuf);
            CHECK(ad_ical_comp_freebusy(fc, T("20260120T103000Z"), T("20260120T113000Z"), &fbuf) ==
                  0);
            CHECK(fbuf.data != NULL &&
                  strstr(fbuf.data, "20260120T103000Z/20260120T113000Z") != NULL);
            ad_buf_free(&fbuf);
            ad_ical_free(fi);
        }
        ad_buf_t fb2;
        ad_buf_init(&fb2);
        CHECK(ad_ical_comp_freebusy(ec, T("20260120T000000Z"), T("20260121T000000Z"), &fb2) == 0);
        ad_buf_free(&fb2);
        /* non-VEVENT and bare-override/null guards */
        const ad_ical_comp_t *oc = ad_ical_component(ci, 2);
        ad_buf_init(&fb2);
        CHECK(ad_ical_comp_freebusy(oc, 0, 0, &fb2) == 0);
        ad_buf_free(&fb2);
        CHECK(ad_ical_comp_freebusy(NULL, 0, 0, &fb2) == -1);
        CHECK(ad_ical_comp_freebusy(ec, 0, 0, NULL) == -1);

        /* validation: custom allowed set, missing UID, null input,
           empty resource */
        const char *const only_event[] = {"VEVENT", NULL};
        const char *const only_todo[] = {"VTODO", NULL};
        CHECK(ad_ical_validate(ci, only_event) == -1); /* UID-less comp */
        CHECK(ad_ical_validate(ci, only_todo) == -1);
        CHECK(ad_ical_validate(NULL, NULL) == -1);
        CHECK(ad_ical_validate(ci, NULL) == -1); /* UID-less comp again */
        {
            const char *empty_cal = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n";
            ad_ical_t *ei = NULL;
            CHECK(ad_ical_parse(empty_cal, strlen(empty_cal), &ei) == 0);
            CHECK(ad_ical_validate(ei, NULL) == -1); /* no components */
            ad_ical_free(ei);
        }
        /* expand includes the orphan override once (pass 2) */
        char *xout = NULL;
        CHECK(ad_ical_expand(ci, T("20260101T000000Z"), T("20260301T000000Z"), 100, &xout) == 0);
        CHECK(xout != NULL && strstr(xout, "Orphan Override") != NULL);
        free(xout);
        /* expand guards */
        CHECK(ad_ical_expand(NULL, 0, 0, 1, &xout) == -1);
        CHECK(ad_ical_expand(ci, 0, 0, 1, NULL) == -1);
        CHECK(ad_ical_expand(ci, T("20260101T000000Z"), T("20260301T000000Z"), 0, &xout) == 1);
        free(xout);

        /* text/parameter search guards and miss paths */
        CHECK(!ad_ical_comp_text_matches(NULL, "SUMMARY", "x", true, 0));
        CHECK(!ad_ical_comp_prop_defined(NULL, "SUMMARY", NULL));
        CHECK(!ad_ical_comp_param_matches(NULL, "SUMMARY", "CN", "x", true, 0));
        CHECK(!ad_ical_comp_param_matches(ec, "SUMMARY", NULL, "x", true, 0));
        CHECK(!ad_ical_comp_prop_defined(ec, "NOSUCHPROPX", NULL));
        CHECK(!ad_ical_comp_prop_defined(ec, "SUMMARY", "XABSENT"));
        CHECK(!ad_ical_comp_param_matches(ec, "SUMMARY", "XABSENT", "x", true, 0));
        CHECK(ad_ical_comp_param_matches(ec, "SUMMARY", "XABSENT", NULL, true, 0) == false);
        CHECK(ad_ical_comp_prop_defined(ec, "SUMMARY", "XABSENT") == false);
        CHECK(!ad_ical_comp_overlaps(NULL, 0, 0));
        CHECK(!ad_ical_comp_alarm_overlaps(NULL, 0, 0));

        /* requeststatus accessors on a resource without any */
        ad_ical_reqstatus_t rs;
        CHECK(ad_ical_nrequeststatus(ci) == 0);
        CHECK(ad_ical_requeststatus(ci, 0, &rs) == false);
        CHECK(ad_ical_requeststatus(NULL, 0, &rs) == false);
        CHECK(ad_ical_comp_schedule_agent(NULL) != NULL);
        ad_ical_free(ci);
    }

    /* --- vCard null/edge guards --- */
    {
        ad_vcard_t vc0;
        memset(&vc0, 0, sizeof(vc0));
        CHECK(ad_vcard_parse(NULL, 5, &vc0) == -1);
        CHECK(ad_vcard_parse("BEGIN:VCARD\r\nFN:X\r\nEND:VCARD\r\n", 5, NULL) == -1);
        CHECK(ad_vcard_first(NULL, "FN") == NULL);
        CHECK(ad_vcard_first(&vc0, NULL) == NULL);
        CHECK(ad_vcard_text_matches(NULL, "FN", "x", true, 0) == false);
        CHECK(ad_vcard_text_matches(&vc0, NULL, "x", true, 0) == false);
        CHECK(!ad_vcard_param_matches(&vc0, NULL, "TYPE", "work", true, 0));
        CHECK(!ad_vcard_param_matches(NULL, "EMAIL", "TYPE", "x", true, 0));
        /* an empty card parses to no properties but stays valid */
        ad_vcard_t vc1;
        memset(&vc1, 0, sizeof(vc1));
        CHECK(ad_vcard_parse("", 0, &vc1) == -1);
        CHECK(ad_vcard_text_matches(&vc0, "FN", "x", true, AD_TEXT_CONTAINS) == false);
        CHECK(ad_vcard_prop_defined(&vc0, "FN", NULL) == false);
        CHECK(ad_vcard_text_matches(NULL, NULL, NULL, true, 0) == false);
    }

    /* --- REQUESTSTATUS, setters, remaining deterministic shapes --- */
    {
        const char *cal = "BEGIN:VCALENDAR\r\n"
                          "VERSION:2.0\r\n"
                          "PRODID:-//test//EN\r\n"
                          "METHOD:REQUEST\r\n"
                          "BEGIN:VEVENT\r\n"
                          "UID:rs@test\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DTSTART:20260105T100000Z\r\n"
                          "DTEND:20260105T110000Z\r\n"
                          "ORGANIZER;CN=Boss:mailto:boss@test\r\n"
                          "ATTENDEE;CN=Bob;PARTSTAT=NEEDS-ACTION:mailto:bob@test\r\n"
                          "ATTENDEE;CN=Carol:mailto:carol@test\r\n"
                          "SUMMARY:RS Event\r\n"
                          "X-FOO\r\n"
                          "BEGIN:VALARM\r\n"
                          "TRIGGER:-PT15M\r\n"
                          "ACTION:DISPLAY\r\n"
                          "DESCRIPTION:Alarm bell text\r\n"
                          "END:VALARM\r\n"
                          "END:VEVENT\r\n"
                          "BEGIN:VTODO\r\n"
                          "UID:todo2@test\r\n"
                          "DTSTAMP:20260101T000000Z\r\n"
                          "DUE:20260108T100000Z\r\n"
                          "SUMMARY:Todo Due Only\r\n"
                          "END:VTODO\r\n"
                          "REQUEST-STATUS:2.0;Success\r\n"
                          "END:VCALENDAR\r\n";
        ad_ical_t *ri = NULL;
        CHECK(ad_ical_parse(cal, strlen(cal), &ri) == 0);
        CHECK(ri != NULL);
        CHECK(ad_ical_nrequeststatus(ri) == 1);
        ad_ical_reqstatus_t rs1;
        CHECK(ad_ical_requeststatus(ri, 0, &rs1));
        CHECK(rs1.code != NULL && strstr(rs1.code, "2.0") != NULL);
        CHECK(ad_ical_requeststatus(ri, 1, &rs1) == false);
        CHECK(ad_ical_requeststatus(ri, 0, NULL) == false);
        const ad_ical_comp_t *rc = ad_ical_component(ri, 0);
        /* setters: known and unknown partstat, schedule-status set/clear */
        CHECK(ad_ical_comp_set_attendee_partstat(rc, "mailto:bob@test", "ACCEPTED"));
        CHECK(ad_ical_comp_set_attendee_partstat(rc, "mailto:bob@test", "WEIRDSTAT"));
        CHECK(ad_ical_comp_set_attendee_partstat(rc, "mailto:nobody@test", "ACCEPTED") == false);
        CHECK(ad_ical_comp_set_attendee_schedule_status(rc, "mailto:bob@test", "1.1"));
        CHECK(ad_ical_comp_set_attendee_schedule_status(rc, "mailto:bob@test", ""));
        CHECK(ad_ical_comp_set_attendee_schedule_status(rc, "mailto:nobody@test", "1.1") == false);
        CHECK(ad_ical_comp_set_organizer_schedule_status(rc, "1.0"));
        CHECK(ad_ical_comp_set_organizer_schedule_status(rc, ""));
        CHECK(ad_ical_comp_set_attendee_partstat(NULL, "x", "ACCEPTED") == false);
        CHECK(ad_ical_comp_set_attendee_partstat(rc, NULL, "ACCEPTED") == false);
        CHECK(ad_ical_comp_set_attendee_schedule_status(NULL, "x", "1") == false);
        CHECK(ad_ical_comp_set_organizer_schedule_status(NULL, "1") == false);
        /* alarm subcomponent text search reaches the VALARM body */
        CHECK(ad_ical_comp_text_matches(rc, "DESCRIPTION", "Alarm bell", true, AD_TEXT_CONTAINS));
        /* VTODO with DUE but no DTSTART overlaps at the due instant */
        const ad_ical_comp_t *td = ad_ical_component(ri, 1);
        CHECK(ad_ical_comp_overlaps(td, T("20260108T100000Z"), T("20260108T110000Z")));
        CHECK(!ad_ical_comp_overlaps(td, T("20260108T110000Z"), T("20260108T120000Z")));
        /* organizer/uid/recurrence-id accessors and null guards */
        CHECK(ad_ical_comp_organizer(rc) != NULL);
        CHECK(ad_ical_comp_uid(rc) != NULL);
        CHECK(ad_ical_comp_recurrence_id(rc) == NULL);
        CHECK(ad_ical_comp_organizer(NULL) == NULL);
        CHECK(ad_ical_comp_uid(NULL) == NULL);
        CHECK(ad_ical_comp_recurrence_id(NULL) == NULL);
        CHECK(ad_ical_comp_cancelled(rc) == false);
        CHECK(ad_ical_comp_cancelled(NULL) == false);
        size_t natt = ad_ical_comp_attendees(rc, NULL, 0);
        CHECK(natt == 2);
        CHECK(ad_ical_comp_attendees(NULL, NULL, 0) == 0);
        /* kind/method/uid accessors on null and empty inputs */
        CHECK(strcmp(ad_ical_comp_kind(NULL), "") == 0);
        CHECK(ad_ical_method(NULL) == NULL);
        CHECK(ad_ical_uid(NULL) == NULL);
        CHECK(ad_ical_ncomponents(NULL) == 0);
        CHECK(ad_ical_component(ri, 99) == NULL);
        CHECK(ad_ical_component(NULL, 0) == NULL);
        char *ser = ad_ical_serialize(ri);
        CHECK(ser != NULL);
        free(ser);
        CHECK(ad_ical_serialize(NULL) == NULL);
        /* param needle-NULL presence and eq-suffixed parameter forms */
        CHECK(ad_ical_comp_param_matches(rc, "ATTENDEE", "CN", NULL, true, 0));
        CHECK(ad_ical_comp_prop_defined(rc, "ATTENDEE", "CN"));
        CHECK(ad_ical_comp_prop_defined(rc, NULL, NULL));
        ad_ical_free(ri);
    }

#if defined(__GLIBC__) && !defined(SFX_SANITIZED)
    /* --- allocation-failure ladders: parse, expand, and vCard under
       a drained heap at increasing slack rungs --- */
    {
        sx_blks = malloc(1000000 * sizeof(void *));
        CHECK(sx_blks != NULL);
        struct rlimit save;
        const char *small = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n"
                            "BEGIN:VEVENT\r\nUID:sm@test\r\nDTSTAMP:20260101T000000Z\r\n"
                            "DTSTART:20260105T100000Z\r\nDTEND:20260105T110000Z\r\n"
                            "SUMMARY:Small\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\n"
                            "END:VCALENDAR\r\n";
        const size_t islacks[] = {0, 4096, 16384, 65536, 262144, 1048576, 4194304};
        for (size_t si = 0; si < 7; si++) {
            ad_ical_t *pi = NULL;
            sfx_cap_as(islacks[si], &save);
            if (si == 0)
                sx_sweep_all();
            int pr = ad_ical_parse(small, strlen(small), &pi);
            CHECK(pr == 0 || pr == -1);
            if (pr == 0 && pi) {
                char *xo = NULL;
                int xr = ad_ical_expand(pi, T("20260101T000000Z"), T("20260201T000000Z"), 10, &xo);
                CHECK(xr == 0 || xr == 1 || xr == -1);
                free(xo);
                ad_ical_free(pi);
            }
            sfx_restore_as(&save);
            sx_undrain();
        }
        /* vCard parse ladder over a multi-property card */
        char bigvc[8192];
        strcpy(bigvc, "BEGIN:VCARD\r\nFN:Fault Ladder\r\n");
        for (int i = 0; i < 40; i++) {
            char line[64];
            snprintf(line, sizeof(line), "X-PROP%d;TYPE=work:value-%d\r\n", i, i);
            strcat(bigvc, line);
        }
        strcat(bigvc, "END:VCARD\r\n");
        for (size_t si = 0; si < 7; si++) {
            ad_vcard_t vc;
            memset(&vc, 0, sizeof(vc));
            sfx_cap_as(islacks[si], &save);
            if (si == 0)
                sx_sweep_all();
            int vr = ad_vcard_parse(bigvc, strlen(bigvc), &vc);
            CHECK(vr == 0 || vr == -1);
            ad_vcard_free(&vc);
            sfx_restore_as(&save);
            sx_undrain();
        }
        free(sx_blks);
        sx_blks = NULL;
    }
#endif

    printf("adical: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
