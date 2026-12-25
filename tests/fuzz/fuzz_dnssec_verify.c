/*
 * fuzz_dnssec_verify.c - libFuzzer harness for the zone verifier (src/zone/dns_zone_dnssec_verify.c) and the shared code under it
 * (dns_zone_dnssec.c, the wire-form part of dns_zone_canon.c): arbitrary zone text for example.com. (for the root zone when it starts with ". ":
 * only there an RRSIG may have Labels 0, the parser refuses fewer Labels than the signer has) is read and verified at a fixed time.  The
 * verifier reads untrusted text (the signed zone of a database, or a zone from anywhere, for `karidns-signzone verify`) and untrusted signatures,
 * keys and type bitmaps: any answer is fine, but no crash, no leak, no out-of-bounds access, and no hang.  The seeds are signed zones.
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/types.h>
#include <unistd.h>

#include "dns_zone_dnssec_verify.h"
#include "dns_zone_rows.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1 || size > (1u << 18)) return 0;
    zone_arena_t arena;
    char apex[512], err[256];
    const char *zone = size > 1 && data[0] == '.' && data[1] == ' ' ? "." : "example.com.";
    if (!zrows_load_zone_text((const char *)data, size, NULL, zone, &arena, apex, sizeof(apex), NULL, err, sizeof(err))) return 0;
    zv_stats_t vs;
    zv_params_t vp = { .now = 1790000000u };                                    /* the default: what BIND's dnssec-verify checks */
    (void)zv_verify_zone(&arena, zone, &vp, NULL, NULL, &vs, err, sizeof(err));
    vp.strict = true;                                                            /* ... and the checks of the RFCs that BIND does not make (ZONEMD included) */
    vp.zonemd = true;
    (void)zv_verify_zone(&arena, zone, &vp, NULL, NULL, &vs, err, sizeof(err));
    vp.ignore_kskflag = true;
    (void)zv_verify_zone(&arena, zone, &vp, NULL, NULL, &vs, err, sizeof(err));
    zone_arena_destroy(&arena);
    return 0;
}
