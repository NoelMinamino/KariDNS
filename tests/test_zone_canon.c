/*
 * test_zone_canon.c - dns_zone_canon.c against RFC 8976 appendix A (A.1 simple zone, A.2 complex zone with duplicates, an occluded RR,
 * upper-case names, a wildcard, a non-apex ZONEMD and out-of-zone data, A.3 SHA-384 and SHA-512 digests of one zone): the digest the RFC
 * prints must equal the one the shared canonical code computes (the karicheck verification and the signer both use it).
 * Run from the repository root (the zones are tests/zones/zonemd_a*.zone).
 */
#include <assert.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>
#include <openssl/evp.h>

#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_parser.h"
#include "dns_zone_canon.h"

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode; (void)writable;
    return open(path, flags);
}

static size_t zc_hex_to_bytes(const char *h, uint8_t *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v; assert(sscanf(h + 2 * i, "%2x", &v) == 1); out[i] = (uint8_t)v; }
    return n;
}

static void check_zone(const char *path, size_t expect_dups) {
    printf("[TEST] canonical set and ZONEMD digests of %s...\n", path);
    FILE *f = fopen(path, "rb");
    assert(f);
    char *buf = calloc(1, 65536);
    size_t len = fread(buf, 1, 65535, f);
    fclose(f);
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.", .is_standalone_mode = true, .err_out = &err };
    assert(parse_zone_fast(buf, len, &arena, &ctx) >= 0);
    (void)zone_arena_drop_out_of_zone(&arena, "example.", NULL, NULL);
    assert(build_zone_index(&arena, true) == 0);

    zone_canon_rr_t *rrs = NULL;
    size_t n = 0;
    const dns_record_t *bad = NULL;
    assert(zone_canon_zonemd_set(&arena, "example.", &rrs, &n, &bad) == ZONE_CANON_OK && n > 0);
    size_t dups = 0;
    for (size_t i = 1; i < n; i++) {
        assert(zone_canon_cmp(&rrs[i - 1], &rrs[i]) <= 0);                 /* sorted: RFC 4034 section 6.1 / 6.3, RFC 8976 section 3.3.1 */
        if (zone_canon_cmp(&rrs[i - 1], &rrs[i]) == 0) dups++;
    }
    assert(dups == expect_dups);
    for (size_t i = 0; i < n; i++) assert(rrs[i].rec->type_code != 63 || strcmp(rrs[i].rec->name, "example.") != 0);   /* no apex ZONEMD */

    int checked = 0;
    for (size_t i = 0; i < arena.count; i++) {
        const dns_record_t *r = &arena.records[i];
        if (r->type_code != 63 || strcmp(r->name, "example.") != 0 || r->rdata_count < 4) continue;
        uint8_t scheme = (uint8_t)atoi(r->rdata[1]), halg = (uint8_t)atoi(r->rdata[2]);
        if (scheme != 1 || (halg != 1 && halg != 2)) continue;            /* private-range digests are not verifiable (A.3) */
        char hex[300] = "";
        for (int k = 3; k < r->rdata_count; k++) strcat(hex, r->rdata[k]);
        uint8_t want[64], md[EVP_MAX_MD_SIZE];
        unsigned mdl = 0;
        size_t wl = zc_hex_to_bytes(hex, want);
        assert(wl == (halg == 1 ? 48u : 64u));
        assert(zone_canon_digest(rrs, n, halg, md, &mdl));
        assert(mdl == wl && memcmp(md, want, wl) == 0);                      /* the digest printed in the RFC */
        checked++;
    }
    assert(checked >= 1);
    zone_canon_free(rrs, n);
    zone_canon_free(NULL, 0);
    zone_arena_destroy(&arena);
    free(buf);
}

int main(void) {
    printf("=== zone canon tests ===\n");
    check_zone("tests/zones/zonemd_a1.zone", 0);
    check_zone("tests/zones/zonemd_a2.zone", 1);
    check_zone("tests/zones/zonemd_a3.zone", 0);
    printf("=== PASSED ===\n");
    return 0;
}
