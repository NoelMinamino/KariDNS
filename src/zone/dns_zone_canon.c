/*
 * dns_zone_canon.c - canonical RRs of a parsed zone, their order, and the ZONEMD SIMPLE digest.  See dns_zone_canon.h.
 * Moved from dns_zone_lint.c (kc_canonical_rr, kc_cmp_canon_rr, kc_zone_digest and the record selection of verify_zonemd).
 */
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

#include "dns_zone_canon.h"
#include "dns_utils.h"
#include "dns_wire.h"

bool zone_canon_rr(const dns_record_t *rec, zone_canon_rr_t *out) {
    uint8_t buf[65535];
    uint16_t len = 0;
    /* owner_name を渡すと所有者名は非圧縮形で書かれる (rec->name_wire は元の大文字小文字のまま)。D17-4 以降
     * serialize_dns_record() は名前の大文字小文字を変えないので、正規形 (RFC 4034 §6.2) の小文字化はここで行う */
    if (serialize_dns_record(buf, sizeof(buf), &len, rec, NULL, rec->name, 0xFFFFFFFF) != 0) return false;
    size_t owner = 0;
    while (owner < len && buf[owner] != 0) owner += 1 + (size_t)buf[owner];
    owner++;
    if (owner + 10 > len) return false;
    dns_canonical_downcase_rdata(2 /* one name */, buf, owner);
    size_t rdlen = ((size_t)buf[owner + 8] << 8) | buf[owner + 9];
    if (owner + 10 + rdlen != len) return false;
    /* RFC 4034 §6.2 item 3 の型の RDATA 内の名前を小文字に (K-01。共通関数は dns_wire.c) */
    dns_canonical_downcase_rdata(rec->type_code, buf + owner + 10, rdlen);
    out->wire = malloc(len);
    if (!out->wire) return false;
    memcpy(out->wire, buf, len);
    out->rec = rec;
    out->len = len;
    out->rdata_off = (uint16_t)(owner + 10);
    return true;
}

/* RFC 4034 §6.1 (所有者名)、RFC 8976 §3.3.1 (同じ所有者名の RRset は TYPE の昇順)、RFC 4034 §6.3 (RDATA を
 * 左詰めのオクテット列として比べ、短い方が先)。全順序なので、重複した RR は qsort() 後に必ず隣り合う。 */
int zone_canon_cmp(const void *a, const void *b) {
    const zone_canon_rr_t *x = a, *y = b;
    int c = compare_canonical_name(x->rec->name, y->rec->name);
    if (c != 0) return c;
    if (x->rec->type_code != y->rec->type_code) return x->rec->type_code < y->rec->type_code ? -1 : 1;
    size_t lx = (size_t)(x->len - x->rdata_off), ly = (size_t)(y->len - y->rdata_off);
    int m = memcmp(x->wire + x->rdata_off, y->wire + y->rdata_off, lx < ly ? lx : ly);
    if (m != 0) return m;
    return lx < ly ? -1 : (lx > ly ? 1 : 0);
}

/* RFC 8976 §3.3.1 の SIMPLE scheme でゾーンのダイジェストを計算する。halg 1 = SHA-384, 2 = SHA-512。 */
bool zone_canon_digest(const zone_canon_rr_t *rrs, size_t n, uint8_t halg, uint8_t *md, unsigned int *md_len) {
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) return false;
    bool ok = EVP_DigestInit_ex(mdctx, halg == 1 ? EVP_sha384() : EVP_sha512(), NULL) == 1;
    for (size_t i = 0; ok && i < n; i++) {
        /* RFC 8976 §3.3.1.1 / RFC 4034 §6.3: 所有者名・CLASS・TYPE・RDATA が等しい重複は 1 回だけ含める */
        if (i > 0 && zone_canon_cmp(&rrs[i - 1], &rrs[i]) == 0 &&
            rrs[i - 1].rec->class_val == rrs[i].rec->class_val) continue;
        ok = EVP_DigestUpdate(mdctx, rrs[i].wire, rrs[i].len) == 1;
    }
    if (ok) ok = EVP_DigestFinal_ex(mdctx, md, md_len) == 1;
    EVP_MD_CTX_free(mdctx);
    return ok;
}

void zone_canon_free(zone_canon_rr_t *rrs, size_t n) {
    if (!rrs) return;
    for (size_t i = 0; i < n; i++) free(rrs[i].wire);
    free(rrs);
}

zone_canon_status_t zone_canon_zonemd_set(const zone_arena_t *arena, const char *domain, zone_canon_rr_t **rrs_out, size_t *n_out,
                                          const dns_record_t **bad) {
    *rrs_out = NULL;
    *n_out = 0;
    zone_canon_rr_t *rrs = calloc(arena->count ? arena->count : 1, sizeof(*rrs));
    if (!rrs) return ZONE_CANON_OOM;
    size_t n = 0;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        bool at_apex = domain_names_match_ci(r->name, domain);
        /* RFC 8976 §3.3.1.1: apex の ZONEMD とそれを覆う RRSIG は含めない。apex 以外の ZONEMD は普通の RR として
         * 含める (Appendix A.2 の non-apex)。ゾーン外のデータは zone_arena_drop_out_of_zone() で除いてある。 */
        if (at_apex && r->type_code == 63) continue;
        if (at_apex && r->type_code == 46 &&
            (r->generic_data ? (r->generic_len >= 2 && (((unsigned)r->generic_data[0] << 8) | r->generic_data[1]) == 63)
                             : (r->rdata_count > 0 && get_type_code(r->rdata[0]) == 63))) continue;
        if (!zone_canon_rr(r, &rrs[n])) {
            if (bad) *bad = r;
            zone_canon_free(rrs, n);
            return ZONE_CANON_RECORD;
        }
        n++;
    }
    qsort(rrs, n, sizeof(*rrs), zone_canon_cmp);
    *rrs_out = rrs;
    *n_out = n;
    return ZONE_CANON_OK;
}
