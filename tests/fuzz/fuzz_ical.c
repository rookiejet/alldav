#include "alldav/ical.h"
#include "alldav/util.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

/* iCalendar parse + scheduling extraction + overlap/expand surfaces. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ad_ical_t *ical = NULL;
    if (ad_ical_parse((const char *)data, size, &ical) != 0 || !ical)
        return 0;
    (void)ad_ical_validate(ical, NULL);
    (void)ad_ical_uid(ical);
    (void)ad_ical_method(ical);
    size_t n = ad_ical_ncomponents(ical);
    for (size_t i = 0; i < n; i++) {
        const ad_ical_comp_t *c = ad_ical_component(ical, i);
        (void)ad_ical_comp_kind(c);
        (void)ad_ical_comp_organizer(c);
        ad_ical_attendee_t atts[16];
        (void)ad_ical_comp_attendees(c, atts, 16);
        (void)ad_ical_comp_overlaps(c, 0, 0);
        (void)ad_ical_comp_alarm_overlaps(c, 0, 0);
        (void)ad_ical_comp_prop_defined(c, NULL, NULL);
        ad_buf_t fb;
        ad_buf_init(&fb);
        (void)ad_ical_comp_freebusy(c, 0, 0, &fb);
        ad_buf_free(&fb);
    }
    char *expanded = NULL;
    if (ad_ical_expand(ical, 0, 0, 100, &expanded) == 0)
        free(expanded);
    ad_ical_free(ical);
    return 0;
}
