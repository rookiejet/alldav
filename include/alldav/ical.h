#ifndef ALLDAV_ICAL_H
#define ALLDAV_ICAL_H

#include "alldav/util.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/*
 * libadical - iCalendar (iCal) and vCard access behind a small internal
 * interface (DESIGN Sec. 0/Sec. 2): libical does the parsing/recurrence work,
 * this layer adds the exact semantics CalDAV/CardDAV REPORT needs
 * (overlap incl. recurrence sets with EXDATE/EXRULE/RECURRENCE-ID
 * exceptions, expand, text-match, free-busy extraction) and a minimal
 * own vCard parser.
 *
 * Threading: the deployment adapters are single-threaded today; libical
 * keeps some global state (timezone cache), so callers serialising
 * parses is the safe default until the worker-pool phase audits it.
 */

typedef struct ad_ical ad_ical_t;
typedef struct ad_ical_comp ad_ical_comp_t;

/* Text-match kinds (RFC 4791 Sec. 9.2 / RFC 6352 Sec. 7.7.1). */
#define AD_TEXT_CONTAINS 0
#define AD_TEXT_EQUALS 1
#define AD_TEXT_STARTSWITH 2
#define AD_TEXT_ENDSWITH 3

/* Parse a full iCalendar object stream. The object must contain exactly
 * one VCALENDAR component (anything else -> -1). Input need not be
 * NUL-terminated; it is copied. Returns 0 ok. */
int ad_ical_parse(const char *data, size_t len, ad_ical_t **out);
void ad_ical_free(ad_ical_t *ical);

/* Top-level components (VEVENT/VTODO/...), in document order. */
size_t ad_ical_ncomponents(const ad_ical_t *ical);
const ad_ical_comp_t *ad_ical_component(const ad_ical_t *ical, size_t index);

/* Component kind name, e.g. "VEVENT". */
const char *ad_ical_comp_kind(const ad_ical_comp_t *comp);

/* UID of the first component carrying one, else NULL. */
const char *ad_ical_uid(const ad_ical_t *ical);

/* Validate for PUT into a calendar: every top-level component kind must
 * be in allowed_kinds (NULL-terminated, e.g. {"VEVENT","VTODO",NULL};
 * NULL allowed_kinds accepts the RFC 4791 defaults), and every
 * scheduling component must carry a UID. 0 ok, -1 invalid. */
int ad_ical_validate(const ad_ical_t *ical, const char *const *allowed_kinds);

/* True when any occurrence of this component (recurrence set incl.
 * DTSTART, RRULE/RDATE, minus EXDATE/EXRULE, with RECURRENCE-ID
 * overrides taken from sibling components of the same resource)
 * overlaps [start,end). start==0 -> -inf, end==0 -> +inf. Zero-duration
 * occurrences count when start <= t < end. */
bool ad_ical_comp_overlaps(const ad_ical_comp_t *comp, time_t start, time_t end);

/* True when any VALARM of the component fires inside [start,end)
 * (absolute triggers, and relative triggers resolved against
 * DTSTART/DUE). */
bool ad_ical_comp_alarm_overlaps(const ad_ical_comp_t *comp, time_t start, time_t end);

/* Text property search over the component (and its VALARMs): propname
 * NULL searches all text-valued properties. caseless folds ASCII case
 * (RFC i;ascii-caseless). match_type is one of AD_TEXT_*. */
bool ad_ical_comp_text_matches(const ad_ical_comp_t *comp, const char *propname, const char *needle,
                               bool caseless, int match_type);

/* Property/parameter presence for is-defined filters. pname NULL checks
 * any property; param != NULL additionally requires that parameter. */
bool ad_ical_comp_prop_defined(const ad_ical_comp_t *comp, const char *pname, const char *param);

/* Parameter text-match: pname required ("" = any property), needle NULL
 * means presence only. */
bool ad_ical_comp_param_matches(const ad_ical_comp_t *comp, const char *pname, const char *param,
                                const char *needle, bool caseless, int match_type);

/* Expand the resource: recurring components become one instance per
 * occurrence inside [start,end) (RECURRENCE-ID overrides substituted,
 * properties inherited from the master), non-recurring components are
 * included when they overlap the range. Returns:
 *   0 ok (*out_ical is a malloc'd CRLF iCalendar stream, caller frees)
 *   1 occurrence cap exceeded
 *  -1 invalid/other error */
int ad_ical_expand(const ad_ical_t *ical, time_t start, time_t end, size_t max_occurrences,
                   char **out_ical);

/* Set the zone floating times and DATE values are read in for
 * subsequent evaluations on this thread (typically the queried
 * collection's calendar-timezone, RFC 4791 Sec. 7.3). NULL or an
 * unknown zone id restores the UTC default. Does not affect times
 * carrying an explicit TZID or UTC marker. */
void ad_ical_set_default_zone(const char *tzid);

/* Append FREEBUSY period lines ("start/end\r\n", UTC) for every busy
 * occurrence of the component overlapping [start,end). TRANSPARENT
 * components contribute nothing. Returns 0 ok. */
int ad_ical_comp_freebusy(const ad_ical_comp_t *comp, time_t start, time_t end, ad_buf_t *out);

/* ---- iTIP scheduling extraction (RFC 5545 METHOD, RFC 6638) ---- */

/* VCALENDAR METHOD value ("REQUEST", "REPLY", ...), or NULL. */
const char *ad_ical_method(const ad_ical_t *ical);

/* ORGANIZER cal-address value of a component (e.g. "mailto:a@b"), or
 * NULL. Returned pointer is owned by the parsed object. */
const char *ad_ical_comp_organizer(const ad_ical_comp_t *comp);

/* One ATTENDEE of a component. address/partstat point into the
 * parsed object (partstat NULL when absent). */
typedef struct {
    const char *address;
    const char *partstat;
} ad_ical_attendee_t;

/* Fill ATTENDEE entries of comp (up to cap). Returns total count. */
size_t ad_ical_comp_attendees(const ad_ical_comp_t *comp, ad_ical_attendee_t *out, size_t cap);

/* ---- vCard (own minimal parser, RFC 6350/2426 subset) ---- */

typedef struct {
    char *group;   /* may be "" */
    char *name;    /* upper-case property name, e.g. "EMAIL" */
    char **params; /* "NAME=value" strings (values as written, unquoted) */
    size_t nparams;
    char *value; /* unfolded value, escapes NOT decoded (match on raw) */
} ad_vcard_prop_t;

typedef struct {
    ad_vcard_prop_t *props;
    size_t nprops;
} ad_vcard_t;

/* Parse one vCard (BEGIN:VCARD..END:VCARD). Line unfolding and
 * group/param splitting; folding continuations joined without the
 * leading whitespace. 0 ok, -1 invalid. */
int ad_vcard_parse(const char *data, size_t len, ad_vcard_t *out);
void ad_vcard_free(ad_vcard_t *card);

/* First value of property name (case-insensitive), else NULL. */
const char *ad_vcard_first(const ad_vcard_t *card, const char *name);

bool ad_vcard_text_matches(const ad_vcard_t *card, const char *pname, const char *needle,
                           bool caseless, int match_type);
bool ad_vcard_prop_defined(const ad_vcard_t *card, const char *pname, const char *param);
bool ad_vcard_param_matches(const ad_vcard_t *card, const char *pname, const char *param,
                            const char *needle, bool caseless, int match_type);

#endif
