#include "alldav/xml.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ad_xml_tree_t t;
    size_t pos = 0;
    int rc = ad_xml_parse((const char *)data, size, NULL, &t, &pos);
    if (rc == 0)
        ad_xml_free(&t);
    return 0;
}
