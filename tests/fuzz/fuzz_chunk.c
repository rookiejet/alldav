#include "alldav/nextcloud.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Chunking-v2 chunk name metadata (numeric 1..10000). */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *s = malloc(size + 1);
    if (!s)
        return 0;
    memcpy(s, data, size);
    s[size] = 0;
    long v = 0;
    (void)dav_nextcloud_chunk_name(s, &v);
    free(s);
    return 0;
}
