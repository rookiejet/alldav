#include "alldav/util.h"
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ad_exif_t ex;
    (void)ad_exif_parse_jpeg(data, size, &ex);
    (void)ad_exif_parse_heif(data, size, &ex);
    if (size >= 2 && data[0] == 0xff && data[1] == 0xd8) {
        /* the shape the daemon actually feeds: APP1 head of a JPEG */
        ad_exif_t ex2;
        (void)ad_exif_parse_jpeg(data, size, &ex2);
        (void)ad_exif_parse_jpeg(data, size > 64 ? 64 : size, &ex2);
    }
    if (size >= 12 && data[4] == 'f' && data[5] == 't' && data[6] == 'y' && data[7] == 'p') {
        /* the shape the daemon actually feeds: ISOBMFF head of a
         * HEIF/AVIF file, full and window-truncated */
        ad_exif_t ex2;
        (void)ad_exif_parse_heif(data, size, &ex2);
        (void)ad_exif_parse_heif(data, size > 65536 ? 65536 : size, &ex2);
    }
    return 0;
}
