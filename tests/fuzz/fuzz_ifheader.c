#include "internal.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* If-header grammar (RFC 4918 Sec. 10.4) via the locking.c parser. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *s = malloc(size + 1);
    if (!s)
        return 0;
    memcpy(s, data, size);
    s[size] = 0;
    (void)dav_if_header_wellformed(s);
    free(s);
    return 0;
}
