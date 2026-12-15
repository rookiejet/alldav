#ifndef ALLDAV_STORE_INTERNAL_H
#define ALLDAV_STORE_INTERNAL_H
/* Internal surface for the store backends. Not installed. */
#include <stdint.h>

/* Parse a vdir sync token ("urn:alldav:sync:{inc}:{seq}[~{off}]").
 * 0 ok (*inc_out malloc'd, caller frees), -1 malformed. */
int dav_vdir_sync_token_parse(const char *token, char **inc_out, uint64_t *seq_out,
                              uint64_t *off_out);

#endif
