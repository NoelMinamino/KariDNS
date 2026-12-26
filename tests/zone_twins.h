/*
 * zone_twins.h - the reference for "an RRset holds one RR once" (RFC 2181 section 5): every pair of an owner is compared, whatever zone_image_freeze() does.
 * Used by tests/test_zone_image.c and tests/fuzz/fuzz_zone_image.c.
 */
#ifndef ZONE_TWINS_H
#define ZONE_TWINS_H

#include <stdlib.h>
#include <strings.h>
#include "dns_zone_parser.h"

static uint16_t twins_class(const dns_record_t *r) {
    if (r->class_val) return r->class_val;
    if (!r->class_str) return 1;
    return strcasecmp(r->class_str, "CH") == 0 ? 3 : strcasecmp(r->class_str, "NONE") == 0 ? 254 : strcasecmp(r->class_str, "ANY") == 0 ? 255 : 1;
}

/* Takes every RR out of an indexed builder that repeats an earlier one, and makes the index again.  The number taken out, -1 = no memory. */
static long zone_drop_twins(zone_arena_t *a) {
    long n = 0;
    uint8_t *twin = calloc(a->count ? a->count : 1, 1);
    if (!twin) return -1;
    for (size_t i = 0; i < a->count; i++) {
        const dns_record_t *r = &a->records[i];
        if (!r->name || twin[i]) continue;
        for (int j = r->next_record; j != -1; j = a->records[j].next_record) {          /* (a chain is in record order) */
            const dns_record_t *o = &a->records[j];
            if (!twin[j] && o->name && twins_class(o) == twins_class(r) && compare_records(r, o, true)) { twin[j] = 1; n++; }
        }
    }
    size_t k = 0;
    for (size_t i = 0; n && i < a->count; i++)
        if (!twin[i]) a->records[k++] = a->records[i];
    free(twin);
    if (n) {
        a->count = k;
        if (build_zone_index(a, true) != 0) return -1;
    }
    return n;
}

#endif
