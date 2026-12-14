#include "alldav/util.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *copy = malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';
    if (memchr(copy, '\0', size) == NULL) {
        char norm[1024];
        char dec[1024];
        size_t ol = 0;
        if (ad_uri_decode(copy, size, dec, sizeof(dec), &ol) == 0) {
            (void)ad_path_normalize(dec, norm, sizeof(norm), true);
            (void)ad_path_normalize(dec, norm, sizeof(norm), false);
        }
        (void)ad_utf8_valid(copy, size);
        (void)ad_segment_valid(copy, size);
    }
    free(copy);
    return 0;
}
