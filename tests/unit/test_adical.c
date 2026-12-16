#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#include "alldav/ical.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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

    printf("adical: %d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
