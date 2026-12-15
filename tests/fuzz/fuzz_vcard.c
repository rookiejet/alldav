#include "alldav/ical.h"
#include <stddef.h>
#include <stdint.h>

/* vCard parse + query surfaces. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ad_vcard_t card;
    if (ad_vcard_parse((const char *)data, size, &card) != 0)
        return 0;
    (void)ad_vcard_first(&card, "FN");
    (void)ad_vcard_first(&card, "EMAIL");
    (void)ad_vcard_text_matches(&card, NULL, "a", true, AD_TEXT_CONTAINS);
    (void)ad_vcard_prop_defined(&card, "EMAIL", NULL);
    (void)ad_vcard_param_matches(&card, "EMAIL", "TYPE", "work", true, AD_TEXT_CONTAINS);
    ad_vcard_free(&card);
    return 0;
}
