#include "internal.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* vdir sync-token grammar ("urn:alldav:sync:{inc}:{seq}[~{off}]"). */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *s = malloc(size + 1);
    if (!s)
        return 0;
    memcpy(s, data, size);
    s[size] = 0;
    char *inc = NULL;
    uint64_t seq = 0, off = 0;
    if (dav_vdir_sync_token_parse(s, &inc, &seq, &off) == 0)
        free(inc);
    free(s);
    return 0;
}
