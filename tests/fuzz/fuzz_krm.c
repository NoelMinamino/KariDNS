/*
 * fuzz_krm.c - the manifest of another server (KRM1: dns_krm.c, docs/krs1-spec.md section 8).
 *
 * The first octet chooses a root (0) or a bucket; the number of the bucket that is asked for is the one in the input.  What is accepted must be
 * encoded again as the same octets.  Seeds: tests/vectors/krs1.txt.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dns_krm.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    const char *why = NULL;
    const uint8_t kind = *data++;
    size--;
    uint8_t *out = malloc(size + 1);
    if (!out) abort();
    if (kind == 0) {
        static krm_root_t r;
        static uint8_t enc[KRM_ROOT_MAX];
        if (krm_root_decode(&r, data, size, &why)) {
            if (krm_root_encode(&r, enc) != size || memcmp(enc, data, size) != 0) abort();
        } else if (!why) {
            abort();
        }
    } else {
        krm_bucket_t b;
        const unsigned number = size >= 6 ? (unsigned)data[4] << 8 | data[5] : 0;
        if (krm_bucket_open(&b, number, data, size, &why)) {
            const uint32_t n = b.left;
            krm_entry_t *e = calloc(n, sizeof(*e));
            if (!e) abort();
            for (uint32_t i = 0; i < n; i++)
                if (!krm_bucket_next(&b, &e[i])) abort();
            krm_entry_t last;
            size_t len = 0;
            if (krm_bucket_next(&b, &last) || !krm_bucket_encode(number, e, n, out, size, &len, &why) || len != size || memcmp(out, data, size) != 0) abort();
            free(e);
        } else if (!why) {
            abort();
        }
    }
    free(out);
    return 0;
}
