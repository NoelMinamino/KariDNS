/*
 * dns_zone_lint.c - the zone checks of karicheck that work on a parsed zone (see dns_zone_lint.h).
 *
 * Moved out of tools/admin/karicheck.c in B12 so that `karidns-dbloader --check` can run them on a zone built from database rows.
 * Behaviour and message texts are those of `karicheck zone`.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <ctype.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <openssl/evp.h>
#include "dns_zone_lint.h"
#include "dns_zone_canon.h"
#include "dns_zone_cut.h"
#include "dns_dnssec_key.h"
#include "dns_utils.h"
#include "dns_wire.h"

/* K-04: every [ERROR] / [WARNING] a zone check prints goes through kc_error() / kc_warning(), which count it, so that the [RESULT]
 * numbers equal the lines printed.  t == NULL: print without counting.  With t->sink the text goes to the sink instead. */
static void kc_vreport(kc_tally_t *t, int *counter, char level, int dsev, dns_diag_code_t code, const char *fmt, va_list ap) {
    if (t && t->sink) {
        char buf[2048];
        int need = vsnprintf(buf, sizeof(buf), fmt, ap);
        if (need >= (int)sizeof(buf)) memcpy(buf + sizeof(buf) - 4, "...", 4); /* review lint.h [2.3]: mark the cut-off */
        size_t n = strlen(buf);
        while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = '\0';
        dns_diag_code_note(code);
        t->sink(t->sink_ud, level, code, buf);
    } else if (level == 'O') {
        dns_vdiag_ok(fmt, ap);                          /* an OK line is no diagnostic: JSON mode has the zones[] entry instead */
    } else if (level == 'D') {
        dns_vdiag_detail(fmt, ap);
    } else {
        dns_vdiag(dsev, code, NULL, 0, fmt, ap);
    }
    if (counter) (*counter)++;
}

void kc_error(kc_tally_t *t, dns_diag_code_t code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    kc_vreport(t, t ? &t->errors : NULL, 'E', DIAG_ERROR, code, fmt, ap);
    va_end(ap);
}

void kc_warning(kc_tally_t *t, dns_diag_code_t code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    kc_vreport(t, t ? &t->warnings : NULL, 'W', DIAG_WARNING, code, fmt, ap);
    va_end(ap);
}

void kc_info(kc_tally_t *t, dns_diag_code_t code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    kc_vreport(t, NULL, 'I', DIAG_INFO, code, fmt, ap);
    va_end(ap);
}

void kc_ok(kc_tally_t *t, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    kc_vreport(t, NULL, 'O', 0, DC_NONE, fmt, ap);
    va_end(ap);
}

/* ---- The check-* policy as text, for karidns-dbloader --check (--zone-checks): "mx-cname=warn,integrity=fail,names=ignore".  `names` is check-names
 * of a primary zone (the zone type of a database zone). ---- */
static const struct { const char *name; int chk; } k_lint_policy_names[] = {
    {"names", ZC_NAMES_PRIMARY}, {"dup-records", ZC_DUP_RECORDS}, {"integrity", ZC_INTEGRITY}, {"mx", ZC_MX}, {"mx-cname", ZC_MX_CNAME},
    {"sibling", ZC_SIBLING}, {"spf", ZC_SPF}, {"srv-cname", ZC_SRV_CNAME}, {"svcb", ZC_SVCB}, {"wildcard", ZC_WILDCARD},
};
static const char *const k_lint_sev_names[] = { "fail", "warn", "ignore" };

int zone_lint_policy_parse(const char *spec, uint8_t chk[ZC_N], uint8_t *names, char *err, size_t errlen) {
    for (int i = 0; i < ZC_N; i++) chk[i] = CHK_DEFAULT;
    *names = CHK_DEFAULT;
    const char *p = spec;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        size_t n = comma ? (size_t)(comma - p) : strlen(p);
        const char *eq = memchr(p, '=', n);
        int ci = -1, sev = -1;
        if (eq) {
            for (size_t i = 0; i < sizeof(k_lint_policy_names) / sizeof(k_lint_policy_names[0]); i++)
                if (strlen(k_lint_policy_names[i].name) == (size_t)(eq - p) && strncmp(k_lint_policy_names[i].name, p, (size_t)(eq - p)) == 0) ci = k_lint_policy_names[i].chk;
            for (int i = 0; i < 3; i++)
                if (strlen(k_lint_sev_names[i]) == n - (size_t)(eq - p) - 1 && strncmp(k_lint_sev_names[i], eq + 1, n - (size_t)(eq - p) - 1) == 0) sev = i;
        }
        if (ci < 0 || sev < 0) {
            snprintf(err, errlen, "invalid check policy '%.*s' (expected name=fail|warn|ignore)", (int)n, p);
            return -1;
        }
        if (ci == ZC_NAMES_PRIMARY) *names = (uint8_t)sev;
        else chk[ci] = (uint8_t)sev;
        p = comma ? comma + 1 : NULL;
    }
    return 0;
}

size_t zone_lint_policy_format(const uint8_t chk[ZC_N], uint8_t names, char *out, size_t cap) {
    size_t len = 0;
    if (cap) out[0] = '\0';
    for (size_t i = 0; i < sizeof(k_lint_policy_names) / sizeof(k_lint_policy_names[0]); i++) {
        uint8_t sev = k_lint_policy_names[i].chk == ZC_NAMES_PRIMARY ? names : chk[k_lint_policy_names[i].chk];
        if (sev > CHK_IGNORE) continue;   /* CHK_DEFAULT: nothing written */
        int w = snprintf(out + len, cap - len, "%s%s=%s", len ? "," : "", k_lint_policy_names[i].name, k_lint_sev_names[sev]);
        if (w < 0 || (size_t)w >= cap - len) break;
        len += (size_t)w;
    }
    return len;
}

/* A finding of a check whose severity the configuration may set (check-* options, batch 7): sev is CHK_FAIL (an error), CHK_WARN (a warning),
 * CHK_IGNORE (nothing), or CHK_DEFAULT, which keeps the severity KariDNS always gave the finding: dflt = 'E', 'W' or 'N' (nothing). */
void kc_finding(kc_tally_t *t, uint8_t sev, char dflt, dns_diag_code_t code, const char *fmt, ...) {
    char lvl = sev == CHK_FAIL ? 'E' : sev == CHK_WARN ? 'W' : sev == CHK_IGNORE ? 'N' : dflt;
    if (lvl == 'N') return;
    va_list ap;
    va_start(ap, fmt);
    if (lvl == 'E') kc_vreport(t, t ? &t->errors : NULL, 'E', DIAG_ERROR, code, fmt, ap);
    else kc_vreport(t, t ? &t->warnings : NULL, 'W', DIAG_WARNING, code, fmt, ap);
    va_end(ap);
}

/* a continuation line of the finding before it (stderr, no tag; the text carries its own indent) */
void kc_detail(kc_tally_t *t, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    kc_vreport(t, NULL, 'D', 0, DC_NONE, fmt, ap);
    va_end(ap);
}

/* [T6] RFC 2181 §5.2 TTL不整合検出用ソート比較関数
 * build_zone_index() 実行前の生データを qsort で正規化前に冗丸を検出する */
static int cmp_rec_by_name_type(const void *pa, const void *pb) {
    const dns_record_t *ra = *(const dns_record_t **)pa;
    const dns_record_t *rb = *(const dns_record_t **)pb;
    if (!ra->name || !rb->name) return ra->name ? 1 : (rb->name ? -1 : 0);
    int c = strcasecmp(ra->name, rb->name);
    if (c != 0) return c;
    if (ra->type_code != rb->type_code) return (ra->type_code < rb->type_code) ? -1 : 1;
    return 0;
}

static int cmp_tag_ci(const char *a, const char *b) {
    if (!a || !b) return (a != NULL) - (b != NULL);
    return strcasecmp(a, b);
}

/* the RRs of one RRset by visibility (the fields dns_record_same_visibility() compares), then TTL: RRs of one visibility are adjacent */
static int cmp_rec_by_visibility_ttl(const void *pa, const void *pb) {
    const dns_record_t *a = *(const dns_record_t **)pa, *b = *(const dns_record_t **)pb;
    int c;
    if (a->tinydns_loc[0] != b->tinydns_loc[0]) return (unsigned char)a->tinydns_loc[0] < (unsigned char)b->tinydns_loc[0] ? -1 : 1;
    if (a->tinydns_loc[1] != b->tinydns_loc[1]) return (unsigned char)a->tinydns_loc[1] < (unsigned char)b->tinydns_loc[1] ? -1 : 1;
    if (a->tinydns_ttd != b->tinydns_ttd) return a->tinydns_ttd < b->tinydns_ttd ? -1 : 1;
    if (a->tinydns_ttl_countdown != b->tinydns_ttl_countdown) return a->tinydns_ttl_countdown ? 1 : -1;
    if ((c = cmp_tag_ci(a->bind_location_tag, b->bind_location_tag)) != 0) return c;
    if ((c = cmp_tag_ci(a->ecs_subnet_tag, b->ecs_subnet_tag)) != 0) return c;
    return a->ttl_value < b->ttl_value ? -1 : a->ttl_value > b->ttl_value;
}

typedef struct { int alg_num; const char *name; const char *status; bool discouraged; } dnssec_alg_info_t;

/* IANA "DNS Security Algorithm Numbers" registry, column "Use for DNSSEC Signing" (RFC 9904, which obsoletes RFC 8624, makes the registry
 * the canonical source; RFC 9905 deprecates SHA-1 algorithms 5 and 7 to MUST NOT for signing); discouraged = MUST NOT / NOT RECOMMENDED
 * (the warning).  17 SM2SM3 (RFC 9563), 18 MLDSA44 (draft-westerbaan-dnssec-mldsa), 19 MTLMLDSA44 (draft-kaizer-dnsop-ml-dsa-mtl-dnssec),
 * 23 ECC-GOST12 (RFC 9558) and the private algorithms 252 INDIRECT, 253 PRIVATEDNS, 254 PRIVATEOID (RFC 4034 appendix A.1) are valid. */
static const dnssec_alg_info_t KNOWN_DNSSEC_ALGS[] = {
    {1,  "RSAMD5",              "MUST NOT (非推奨・危殆化)", true},
    {3,  "DSA",                 "MUST NOT (非推奨)", true},
    {5,  "RSASHA1",             "MUST NOT (非推奨)", true},
    {6,  "DSA-NSEC3-SHA1",      "MUST NOT (非推奨)", true},
    {7,  "RSASHA1-NSEC3-SHA1",  "MUST NOT (非推奨)", true},
    {8,  "RSASHA256",           "RECOMMENDED", false},
    {10, "RSASHA512",           "NOT RECOMMENDED", true},
    {12, "ECC-GOST",            "MUST NOT (非推奨)", true},
    {13, "ECDSAP256SHA256",     "RECOMMENDED", false},
    {14, "ECDSAP384SHA384",     "MAY", false},
    {15, "ED25519",             "RECOMMENDED", false},
    {16, "ED448",               "MAY", false},
    {17, "SM2SM3",              "MAY", false},
    {18, "MLDSA44",             "MAY", false},  // draft-westerbaan-dnssec-mldsa (IANA: MAY for signing and validation)
    {19, "MTLMLDSA44",          "MAY", false},  // draft-kaizer-dnsop-ml-dsa-mtl-dnssec (IANA: MAY for signing and validation)
    {23, "ECC-GOST12",          "MAY", false},
    {252, "INDIRECT",           "MAY", false},
    {253, "PRIVATEDNS",         "MAY", false},
    {254, "PRIVATEOID",         "MAY", false},
};

static void check_dnssec_algorithm(kc_tally_t *t, int alg_num, const char *rec_name, const char *rec_type, int flags, int protocol) {
    // RFC 8078 §4: CDNSKEY delete signal (flags=0, protocol=3, algorithm=0)
    if (strcmp(rec_type, "CDNSKEY") == 0 && alg_num == 0 && flags == 0 && protocol == 3) {
        return;
    }
    for (size_t i = 0; i < sizeof(KNOWN_DNSSEC_ALGS)/sizeof(KNOWN_DNSSEC_ALGS[0]); i++) {
        if (KNOWN_DNSSEC_ALGS[i].alg_num == alg_num) {
            if (KNOWN_DNSSEC_ALGS[i].discouraged) {
                kc_warning(t, DC_ZONE_DNSSEC_ALGORITHM_DEPRECATED, "%s '%s': DNSSEC algorithm %d (%s) is %s (RFC 9904)\n",
                        rec_type, rec_name, alg_num, KNOWN_DNSSEC_ALGS[i].name, KNOWN_DNSSEC_ALGS[i].status);
            }
            return;
        }
    }
    kc_warning(t, DC_ZONE_DNSSEC_ALGORITHM_UNKNOWN, "%s '%s': unknown DNSSEC algorithm number %d\n", rec_type, rec_name, alg_num);
}

/* Decoded length of base64 text split over several fields (whitespace inside the value is allowed), or -1 when the
 * text is not a whole number of base64 quanta. */
static long b64_fields_decoded_len(char *const *fields, int count) {
    size_t chars = 0, pad = 0;
    for (int i = 0; i < count; i++) {
        for (const char *c = fields[i]; *c; c++) {
            if (*c == '=') pad++;
            else if (isalnum((unsigned char)*c) || *c == '+' || *c == '/') { if (pad) return -1; }
            else return -1;
            chars++;
        }
    }
    if (chars == 0 || chars % 4 != 0 || pad > 2) return -1;
    return (long)(chars / 4 * 3 - pad);
}

/* Algorithms whose public key / signature has a fixed size: a DNSKEY or RRSIG of another size cannot validate.
 * ML-DSA-44 (algorithm 18, draft-westerbaan-dnssec-mldsa): 1312-octet public key, 2420-octet signature. */
static void check_dnssec_blob_length(kc_tally_t *t, int alg_num, const char *rec_name, const char *rec_type,
                                              bool is_signature, char *const *fields, int count) {
    long want;
    if (alg_num == 18) want = is_signature ? 2420 : 1312;
    else return;
    long got = b64_fields_decoded_len(fields, count);
    if (got < 0) {
        kc_warning(t, DC_ZONE_DNSSEC_KEY_BASE64, "%s '%s': %s is not valid base64\n", rec_type, rec_name, is_signature ? "signature" : "public key");
    } else if (got != want) {
        kc_warning(t, DC_ZONE_DNSSEC_MLDSA_LENGTH, "%s '%s': algorithm %d (MLDSA44) %s must be %ld octets, found %ld "
                      "(draft-westerbaan-dnssec-mldsa)\n",
                   rec_type, rec_name, alg_num, is_signature ? "signature" : "public key", want, got);
    }
}

typedef struct { int digest_type; const char *name; const char *status; int octets; } ds_digest_info_t;
/* octets: the length of the digest, RFC 4034 5.1.4 (SHA-1), RFC 4509 2 (SHA-256), RFC 5933 4 (GOST), RFC 6605 5 (SHA-384) */
static const ds_digest_info_t KNOWN_DS_DIGESTS[] = {
    {1, "SHA-1",            "MUST NOT (非推奨・危殆化, RFC 9904 Table 3)", 20},
    {2, "SHA-256",          "MUST", 32},
    {3, "GOST R 34.11-94",  "MUST NOT (非推奨, RFC 9904 Table 3)", 32},
    {4, "SHA-384",          "MAY", 48},
};

/* The number of octets the hex text of fields[0..count-1] (joined, as the zone parser joins them) stands for; -1 when it is not an even
 * number of hex digits (the zone parser refused such a record already, so the length is simply not checked). */
static long hex_fields_octets(char *const *fields, int count) {
    size_t digits = 0;
    for (int i = 0; i < count; i++)
        for (const char *c = fields[i]; *c; c++) {
            if (!isxdigit((unsigned char)*c)) return -1;
            digits++;
        }
    return (digits % 2 == 0) ? (long)(digits / 2) : -1;
}

static void check_ds_digest_type(kc_tally_t *t, int digest_type, int algorithm, int key_tag,
                                 const char *rec_name, const char *rec_type, char *const *digest_fields, int digest_count) {
    // RFC 8078 §4: CDS delete signal (digest_type=0, algorithm=0, key_tag=0)
    if (strcmp(rec_type, "CDS") == 0 && digest_type == 0 &&
        algorithm == 0 && key_tag == 0) {
        /* RFC 8078 section 4: the delete signal is "0 0 0 00" */
        if (digest_count != 1 || strcmp(digest_fields[0], "00") != 0)
            kc_warning(t, DC_ZONE_CDS_DELETE_CONTENT, "CDS '%s': the delete signal (key tag 0, algorithm 0, digest type 0) must be \"0 0 0 00\" (RFC 8078 section 4)\n", rec_name);
        return; // RFC 8078 delete signal: 正当、警告不要
    }
    if (digest_type == 0) {
        kc_warning(t, DC_ZONE_DS_DIGEST_NULL, "%s '%s': digest type 0 (NULL) is invalid outside of the RFC 8078 CDS delete signal\n",
                rec_type, rec_name);
        return;
    }
    for (size_t i = 0; i < sizeof(KNOWN_DS_DIGESTS)/sizeof(KNOWN_DS_DIGESTS[0]); i++) {
        if (KNOWN_DS_DIGESTS[i].digest_type == digest_type) {
            if (strstr(KNOWN_DS_DIGESTS[i].status, "MUST NOT")) {
                kc_warning(t, DC_ZONE_DS_DIGEST_DEPRECATED, "%s '%s': DS digest type %d (%s) is %s\n",
                        rec_type, rec_name, digest_type,
                        KNOWN_DS_DIGESTS[i].name, KNOWN_DS_DIGESTS[i].status);
            }
            /* BIND (ds_43.c) refuses a digest of the wrong length for the digest types SHA-1, SHA-256 and SHA-384; a GOST digest (type 3) of
             * another length than 32 octets (RFC 5933 4) it takes, so the zone loads (only its deprecation is warned about above) */
            long got = hex_fields_octets(digest_fields, digest_count);
            if (got >= 0 && digest_type != 3 && got != KNOWN_DS_DIGESTS[i].octets)
                kc_error(t, DC_ZONE_DS_DIGEST_LENGTH, "%s '%s': a %s digest is %d octets, found %ld (RFC 4034 5.1.4, RFC 4509 2, RFC 6605 5)\n",
                         rec_type, rec_name, KNOWN_DS_DIGESTS[i].name, KNOWN_DS_DIGESTS[i].octets, got);
            return;
        }
    }
    kc_warning(t, DC_ZONE_DS_DIGEST_UNKNOWN, "%s '%s': unknown DS digest type %d\n", rec_type, rec_name, digest_type);
}

static bool validate_zonemd_scheme_halg(const dns_record_t *zm, uint8_t *out_scheme,
                                        uint8_t *out_halg, bool warn, kc_tally_t *t) {
    if (!zm || zm->rdata_count < 3 || !zm->rdata[1] || !zm->rdata[2]) return false;
    char *scheme_endptr, *halg_endptr;
    long scheme_val = strtol(zm->rdata[1], &scheme_endptr, 10);
    long halg_val = strtol(zm->rdata[2], &halg_endptr, 10);
    if (*scheme_endptr != '\0' || scheme_val < 0 || scheme_val > 255) {
        if (warn) {
            kc_warning(t, DC_ZONE_ZONEMD_SCHEME_INVALID, "ZONEMD scheme '%s' is not a valid number (0-255) for name '%s'\n",
                    zm->rdata[1], zm->name);
        }
        return false;
    }
    if (*halg_endptr != '\0' || halg_val < 0 || halg_val > 255) {
        if (warn) {
            kc_warning(t, DC_ZONE_ZONEMD_HASH_INVALID, "ZONEMD hash algorithm '%s' is not a valid number (0-255) for name '%s'\n",
                    zm->rdata[2], zm->name);
        }
        return false;
    }
    if (out_scheme) *out_scheme = (uint8_t)scheme_val;
    if (out_halg) *out_halg = (uint8_t)halg_val;
    return true;
}

/* The Scheme and Hash Algorithm of a ZONEMD (RFC 8976 section 2.2: serial 4 octets, scheme 1, hash algorithm 1, digest), whether
 * it was written as text fields or in the RFC 3597 "\#" form (the octets are in generic_data, the text fields are only its tokens). */
static bool zonemd_scheme_halg(const dns_record_t *zm, uint8_t *scheme, uint8_t *halg) {
    if (zm->generic_data) {
        if (zm->generic_len < 6) return false;
        *scheme = zm->generic_data[4];
        *halg = zm->generic_data[5];
        return true;
    }
    return zm->rdata_count >= 4 && validate_zonemd_scheme_halg(zm, scheme, halg, false, NULL);
}

/* The serial and the digest (as hex text) of a ZONEMD.  false when the digest does not fit hexcap. */
static bool zonemd_serial_digest(const dns_record_t *zm, uint32_t *serial, char *hex, size_t hexcap) {
    size_t hex_len = 0;
    hex[0] = '\0';
    if (zm->generic_data) {
        const uint8_t *d = zm->generic_data;
        *serial = ((uint32_t)d[0] << 24) | ((uint32_t)d[1] << 16) | ((uint32_t)d[2] << 8) | d[3];
        for (size_t k = 6; k < zm->generic_len; k++) {
            if (hex_len + 2 >= hexcap) return false;
            snprintf(hex + hex_len, hexcap - hex_len, "%02x", d[k]);
            hex_len += 2;
        }
        return true;
    }
    *serial = (uint32_t)strtoul(zm->rdata[0], NULL, 10);
    for (int k = 3; k < zm->rdata_count; k++) {
        size_t flen = strlen(zm->rdata[k]);
        if (hex_len + flen >= hexcap) return false;
        memcpy(hex + hex_len, zm->rdata[k], flen);
        hex_len += flen;
        hex[hex_len] = '\0';
    }
    return true;
}

/* RFC 8976 §4: apex の ZONEMD を全て検証する。対応している scheme と hash algorithm の ZONEMD は全て一致しなければ
 * エラーとする (§4 の注記は「どれか 1 つが一致すれば十分」だが、karicheck は公開する側の検査なので、受け手が
 * 扱えるどの ZONEMD も正しいことを求める)。 */
static bool verify_zonemd(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    const dns_record_t *soa = NULL;
    size_t zm_count = 0;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        if (!domain_names_match_ci(r->name, domain)) continue;
        if (r->type_code == 63) zm_count++;
        if (r->type_code == 6 && !soa) soa = r;
    }
    if (zm_count == 0) return true; // ZONEMD がなければ検証しない

    uint32_t soa_serial = 0;
    if (soa) (void)dns_record_soa_serial(soa, &soa_serial);

    /* the records the digest covers, in canonical form and order (RFC 8976 §3.3.1.1; dns_zone_canon.c, shared with the signer) */
    zone_canon_rr_t *rrs = NULL;
    size_t n = 0;
    const dns_record_t *bad = NULL;
    zone_canon_status_t cs = zone_canon_zonemd_set(arena, domain, &rrs, &n, &bad);
    if (cs == ZONE_CANON_OOM) {
        kc_error(t, DC_INTERNAL_OOM, "Out of memory computing the ZONEMD digest of zone '%s'\n", domain);
        return false;
    }
    if (cs == ZONE_CANON_RECORD) {
        kc_error(t, DC_ZONE_ZONEMD_CANONICAL, "Record '%s %s' cannot be converted to canonical wire form; the ZONEMD digest of zone '%s' "
                    "is not computed\n", bad->name, bad->type ? bad->type : "", domain);
        return false;
    }

    /* step 4, once for all: how many apex ZONEMDs there are for each supported (Scheme 1, Hash 1 / 2) and which is the first (R3-Z1: a scan of the arena for each
     * ZONEMD was ZONEMDs x records) */
    size_t zm_n[3] = {0, 0, 0}, zm_first[3] = {0, 0, 0};
    for (size_t j = 0; j < arena->count; j++) {
        const dns_record_t *o = &arena->records[j];
        uint8_t os, oh;
        if (o->type_code != 63 || !domain_names_match_ci(o->name, domain) || !zonemd_scheme_halg(o, &os, &oh) || os != 1 || (oh != 1 && oh != 2)) continue;
        if (zm_n[oh]++ == 0) zm_first[oh] = j;
    }
    bool all_valid = true;
    bool have_md[3] = {false, false, false};
    uint8_t md[3][EVP_MAX_MD_SIZE];
    unsigned int md_len[3] = {0, 0, 0};
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *zm = &arena->records[i];
        if (zm->type_code != 63 || !domain_names_match_ci(zm->name, domain)) continue;
        uint8_t scheme, halg;
        /* フィールドの不足や範囲外は check_zone() の RR ごとの検査で警告済み */
        if (!zonemd_scheme_halg(zm, &scheme, &halg)) continue;

        /* RFC 8976 §4 step 5a */
        uint32_t zm_serial;
        char hex[2048];
        bool hex_overflow = !zonemd_serial_digest(zm, &zm_serial, hex, sizeof(hex));
        if (soa && zm_serial != soa_serial) {
            kc_warning(t, DC_ZONE_ZONEMD_SERIAL_MISMATCH, "ZONEMD serial %u does not match SOA serial %u in zone '%s'\n", zm_serial, soa_serial, domain);
            all_valid = false;
            continue;
        }
        /* step 5b, 5c */
        if (scheme != 1 || (halg != 1 && halg != 2)) {
            kc_info(t, DC_ZONE_ZONEMD_UNSUPPORTED, "ZONEMD (Scheme %d, Hash %d) for '%s' is not verified: unsupported scheme or hash "
                       "algorithm (RFC 8976 section 4)\n", scheme, halg, domain);
            continue;
        }
        /* step 4: 同じ (Scheme, Hash Algorithm) の ZONEMD が複数あれば、それらでの検証は成功としない */
        const bool dup_before = zm_first[halg] != i, dup_after = zm_first[halg] == i && zm_n[halg] > 1;
        if (dup_before) continue; // 最初の 1 件で報告済み
        if (dup_after) {
            kc_warning(t, DC_ZONE_ZONEMD_DUPLICATE, "Zone '%s' has more than one ZONEMD with Scheme %d and Hash %d; none of them can be "
                          "verified (RFC 8976 section 4, step 4)\n", domain, scheme, halg);
            all_valid = false;
            continue;
        }
        /* step 5d: ダイジェストの長さはハッシュの出力長 (SHA-384 は 48、SHA-512 は 64 オクテット) */
        uint8_t expected[EVP_MAX_MD_SIZE];
        size_t exp_len = hex_overflow ? (size_t)-1 : hex_decode(hex, expected, sizeof(expected));
        size_t want = halg == 1 ? 48 : 64;
        if (exp_len != want) {
            kc_error(t, DC_ZONE_ZONEMD_DIGEST_LENGTH, "ZONEMD (Scheme %d, Hash %d) for '%s': the digest is not %zu octets "
                        "(RFC 8976 section 4, step 5d)\n", scheme, halg, domain, want);
            all_valid = false;
            continue;
        }
        if (!have_md[halg]) {
            if (!zone_canon_digest(rrs, n, halg, md[halg], &md_len[halg])) {
                kc_error(t, DC_ZONE_ZONEMD_COMPUTE_FAILED, "Computing the ZONEMD digest (Hash %d) of zone '%s' failed\n", halg, domain);
                all_valid = false;
                continue;
            }
            have_md[halg] = true;
        }
        if (md_len[halg] == exp_len && memcmp(md[halg], expected, exp_len) == 0) {
            kc_ok(t, "ZONEMD (Scheme %d, Hash %d) for '%s' is VALID.\n", scheme, halg, domain);
        } else {
            kc_warning(t, DC_ZONE_ZONEMD_MISMATCH, "ZONEMD (Scheme %d, Hash %d) for '%s' is INVALID.\n", scheme, halg, domain);
            char got[2 * EVP_MAX_MD_SIZE + 1];
            for (unsigned int j = 0; j < md_len[halg]; j++) snprintf(got + 2 * j, sizeof(got) - 2 * j, "%02x", md[halg][j]);
            kc_detail(t, "       Expected: %s\n", hex);
            kc_detail(t, "       Computed: %s\n", got);
            all_valid = false;
        }
    }

    zone_canon_free(rrs, n);
    return all_valid;
}

static bool is_cname(const zone_arena_t *arena, const char *name) {
    if (!arena->hash_table || arena->hash_size == 0) return false;
    for (int j = *zone_arena_slot(arena, name); j != -1; j = arena->records[j].next_record) {
        if (arena->records[j].type_code == 5 && domain_names_match_ci(arena->records[j].name, name)) {
            return true;
        }
    }
    return false;
}

/* 以下 2 つは名前 (ゾーンパーサが作る正規形) のラベル単位の包含判定。ラベル境界はエスケープ
 * されない '.' だけ (R-29 / O-08 と同じ規則。domain_name_is_at_or_below() を使う)。 */
static bool is_subdomain_of(const char *name, const char *parent) {
    if (!name || !parent) return false;
    return domain_name_is_at_or_below(name, parent);
}

static bool is_strict_subdomain_of(const char *name, const char *parent) {
    if (!name || !parent) return false;
    return domain_name_is_at_or_below(name, parent) && !domain_names_match_ci(name, parent);
}

/* NS のターゲットに名前があり、そのアドレスがこのゾーンに無ければ委任/ゾーンが引けない (ERROR、RFC 9471 は委任の
 * グルー)。MX/SRV のターゲットにアドレスを求める RFC はないので警告にとどめる (K-02、RFC 8976 Appendix A.2)。
 * 重複の検査は NS と MX/SRV で分ける (同じ名前の MX が先にあっても NS のエラーを隠さない)。 */
static uint8_t lint_sev(const zone_lint_in_t *in, int c) { return (in && in->chk) ? in->chk[c] : CHK_DEFAULT; }

/* review zone_lint: the checks below used to scan every record for every record (O(n^2): hours for a zone of 10^5+ RRs).
 * They look names up in the arena's hash index instead (build_zone_index(), zone_arena_slot(): both root forms of a name,
 * "a.example." / "a.example", are in one chain, and the chains are in record order), so the findings come out in the
 * order of the old scans.  Without an index (no caller lints one) the arena is scanned. */
typedef bool (*lint_pred_t)(const dns_record_t *r, const void *ctx);

/* the smallest index >= from (other than skip) of a record named `name` for which pred holds (pred NULL: any); -1 if none */
static long lint_at_from(const zone_arena_t *a, const char *name, size_t from, size_t skip, lint_pred_t pred,
                         const void *ctx) {
    if (!name) return -1;
    if (!a->hash_table || a->hash_size == 0) {
        for (size_t j = from; j < a->count; j++)
            if (j != skip && a->records[j].name && domain_names_match_ci(a->records[j].name, name) &&
                (!pred || pred(&a->records[j], ctx)))
                return (long)j;
        return -1;
    }
    for (int j = *zone_arena_slot(a, name); j != -1; j = a->records[j].next_record) {
        const dns_record_t *r = &a->records[j];
        if ((size_t)j >= from && (size_t)j != skip && r->name && domain_names_match_ci(r->name, name) && (!pred || pred(r, ctx))) return j;
    }
    return -1;
}

/* R3-Z1 (review of 2026-12-11): the records of one name in index order, each once.  Asking lint_at_from() for the next one from j + 1 starts at the
 * head of the chain again and skips what is below `from`, so stepping through the M records of a name that way costs M^2 / 2; this keeps a cursor
 * in the chain, so the whole walk is one pass. */
typedef struct { const zone_arena_t *a; const char *name; long cur; size_t lin; bool hashed; } lint_iter_t;

static void lint_iter_init(lint_iter_t *it, const zone_arena_t *a, const char *name) {
    it->a = a;
    it->name = name;
    it->lin = 0;
    it->hashed = name && a->hash_table && a->hash_size;
    it->cur = it->hashed ? *zone_arena_slot(a, name) : -1;
}

/* the next record of the name, -1 at the end */
static long lint_iter_next(lint_iter_t *it) {
    const zone_arena_t *a = it->a;
    if (!it->name) return -1;
    if (!it->hashed) {
        for (; it->lin < a->count; it->lin++)
            if (a->records[it->lin].name && domain_names_match_ci(a->records[it->lin].name, it->name)) return (long)it->lin++;
        return -1;
    }
    while (it->cur >= 0) {
        const long j = it->cur;
        it->cur = a->records[j].next_record;
        if (a->records[j].name && domain_names_match_ci(a->records[j].name, it->name)) return j;
    }
    return -1;
}

static long lint_first_at(const zone_arena_t *a, const char *name, size_t skip, lint_pred_t pred, const void *ctx) {
    return lint_at_from(a, name, 0, skip, pred, ctx);
}

#ifdef KARIDNS_UNIT_TEST
int zone_lint_test_nomem;                       /* tests: the n-th buffer of the checks that ask LINT_TEST_NOMEM() cannot be allocated (0: off) */
#define LINT_TEST_NOMEM() (zone_lint_test_nomem > 0 && --zone_lint_test_nomem == 0)
#else
#define LINT_TEST_NOMEM() false
#endif

/* ---- records in the RFC 3597 form ("\#", a tinydns ':' line).  Their RDATA is in generic_data; the text fields are only the tokens "\#", the
 * length and the hex digits, which are neither a name nor an address ---- */

/* the address of an A or AAAA record in either form: its length (4 or 16), 0 when the record holds none */
static size_t lint_address_octets(const dns_record_t *r, uint8_t out[16]) {
    const size_t want = r->type_code == 1 ? 4 : 16;
    if (r->generic_data) {
        if (r->generic_len != want) return 0;
        memcpy(out, r->generic_data, want);
        return want;
    }
    return r->rdata_count >= 1 && r->rdata[0] && inet_pton(want == 4 ? AF_INET : AF_INET6, r->rdata[0], out) == 1 ? want : 0;
}

/* the text field that holds the target of a record; -1 for the types without one */
static int lint_target_field(uint16_t type) {
    switch (type) {
    case 2: case 5: return 0;            /* NS, CNAME */
    case 15: return 1;                   /* MX */
    case 33: return 3;                   /* SRV */
    default: return -1;
    }
}

/* the target in the octets of such a record as text; false when they hold no name there (RFC 3597 section 4: a compressed one is none) */
static bool lint_wire_target(const dns_record_t *r, char out[DNS_NAME_TEXT_SIZE]) {
    const size_t off = dns_rdata_name_row(r->type_code)->skip, len = r->generic_len;
    size_t next;
    return off < len && zone_canon_wire_name_len(r->generic_data + off, len - off) != 0 &&
           expand_wire_name_to_buffer(r->generic_data, len, off, &next, out, DNS_NAME_TEXT_SIZE) >= 0;
}

/* The zone with its NS, CNAME, MX and SRV records all in text form, for the checks that follow targets: a record in the RFC 3597 form has its target in
 * the field of the target ("" in the fields before it), or no field at all when its octets hold no name.  Everything else is the zone's own; without
 * such a record it is just the zone. */
typedef struct lint_text_s { struct lint_text_s *next; char *rdata[4]; char text[]; } lint_text_t;
typedef struct { zone_arena_t arena; dns_record_t *records; lint_text_t *text; } lint_view_t;

static void lint_view_free(lint_view_t *v) {
    while (v->text) {
        lint_text_t *next = v->text->next;
        free(v->text);
        v->text = next;
    }
    free(v->records);
    v->records = NULL;
}

/* false: out of memory */
static bool lint_view_init(lint_view_t *v, const zone_arena_t *arena) {
    memset(v, 0, sizeof(*v));
    v->arena = *arena;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        const int field = r->generic_data ? lint_target_field(r->type_code) : -1;
        if (field < 0) continue;
        if (!v->records) {
            v->records = LINT_TEST_NOMEM() ? NULL : malloc(arena->count * sizeof(*v->records));
            if (!v->records) return false;
            memcpy(v->records, arena->records, arena->count * sizeof(*v->records));
            v->arena.records = v->records;
        }
        dns_record_t *w = &v->records[i];
        w->generic_data = NULL;
        w->generic_len = 0;
        w->rdata_count = 0;
        char target[DNS_NAME_TEXT_SIZE];
        if (!lint_wire_target(r, target)) continue;
        const size_t l = strlen(target);
        lint_text_t *x = LINT_TEST_NOMEM() ? NULL : malloc(sizeof(*x) + l + 1);
        if (!x) return false;
        x->next = v->text;
        v->text = x;
        memcpy(x->text, target, l + 1);
        for (int k = 0; k < field; k++) x->rdata[k] = x->text + l;
        x->rdata[field] = x->text;
        w->rdata = x->rdata;
        w->rdata_count = field + 1;
    }
    return true;
}

static bool lint_is_cname(const dns_record_t *r, const void *ctx) { (void)ctx; return r->type_code == 5; }
/* the record makes a zone cut of its owner, when that is below the apex (dns_zone_cut.h) */
static bool lint_is_cut(const dns_record_t *r, const void *ctx) { (void)ctx; return zone_cut_makes(r->type_code, r->name && r->name[0] == '*' && r->name[1] == '.'); }
static bool lint_is_ptr(const dns_record_t *r, const void *ctx) { (void)ctx; return r->type_code == 12; }
static bool lint_is_address(const dns_record_t *r, const void *ctx) { (void)ctx; return r->type_code == 1 || r->type_code == 28; }
/* a type that may not share its owner with a CNAME, as BIND 9.20.32: all but CNAME, RRSIG and NSEC (RFC 4035 2.5; SIG and KEY were let through before), and
 * NSEC3, which BIND keeps apart from the names of the zone */
static bool lint_not_beside_cname(const dns_record_t *r, const void *ctx) {
    (void)ctx;
    return r->type_code != 5 && r->type_code != 46 && r->type_code != 47 && r->type_code != 50;
}
/* R3-Z1 (review of 2026-12-11): lint_first_at() of a name with a predicate and no skip, remembered per name.  A check that asks it for each of N records
 * (N TXT at one owner and "is there an NS here", N MX with one target and "is that a CNAME") walks the owner's chain N times, M records long each:
 * N x M.  The answer depends on the name only, so it is asked once.  A table that cannot grow (no memory) just does not remember. */
typedef struct { const char **key; long *val; size_t cap, n; bool own;   /* own: the names are copied (the caller's buffer changes) */
                 bool via_is_cname; /* the answer is is_cname() of the name (0 or -1) */ } lint_memo_t;

static void lint_memo_free(lint_memo_t *m) {
    if (m->own)
        for (size_t k = 0; k < m->cap; k++) free((char *)m->key[k]);
    free(m->key);
    free(m->val);
    memset(m, 0, sizeof(*m));
}

static long lint_memo_first(lint_memo_t *m, const zone_arena_t *a, const char *name, lint_pred_t pred) {
    if (!name) return -1;
    size_t hs = 0;
    if (m->cap) {
        for (hs = dns_name_hash_ci(name) & (m->cap - 1); m->key[hs]; hs = (hs + 1) & (m->cap - 1))
            if (m->via_is_cname ? strcasecmp(m->key[hs], name) == 0 : domain_names_match_ci(m->key[hs], name)) return m->val[hs];
    }
    long r = m->via_is_cname ? (is_cname(a, name) ? 0 : -1) : lint_first_at(a, name, SIZE_MAX, pred, NULL);
    const char *kept = name;
    if (m->own && !(kept = strdup(name))) return r;
    if ((m->n + 1) * 2 > m->cap) {
        size_t nc = m->cap ? m->cap * 2 : 64;
        const char **nk = calloc(nc, sizeof(*nk));
        long *nv = nk ? malloc(nc * sizeof(*nv)) : NULL;
        if (!nv) {
            free(nk);
            if (m->own) free((char *)kept);
            return r;
        }
        for (size_t k = 0; k < m->cap; k++) {
            if (!m->key[k]) continue;
            size_t s = dns_name_hash_ci(m->key[k]) & (nc - 1);
            while (nk[s]) s = (s + 1) & (nc - 1);
            nk[s] = m->key[k];
            nv[s] = m->val[k];
        }
        free(m->key);
        free(m->val);
        m->key = nk;
        m->val = nv;
        m->cap = nc;
        hs = dns_name_hash_ci(name) & (nc - 1);
        while (m->key[hs]) hs = (hs + 1) & (nc - 1);
    }
    m->key[hs] = kept;
    m->val[hs] = r;
    m->n++;
    return r;
}

/* a type that a CNAME at the same owner is reported beside by the RFC 1912 check: not CNAME, RRSIG, NSEC, NSEC3 */
static bool lint_not_cname_dnssec(const dns_record_t *r, const void *ctx) {
    (void)ctx;
    return r->type_code != 5 && r->type_code != 46 && r->type_code != 47 && r->type_code != 50;
}

/* lint_checkzone_integrity() examines the targets of this type (NS, MX, SRV) */
static bool lint_checkzone_has(const zone_lint_in_t *in, uint16_t type) {
    const zone_lint_checkzone_t *cz = in ? in->cz : NULL;
    return cz && (type == 2 ? cz->ns_targets : type == 15 ? cz->mx_targets : cz->srv_targets);
}

static void lint_glue_consistency(const zone_lint_in_t *in, const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    const bool integrity_ignored = lint_sev(in, ZC_INTEGRITY) == CHK_IGNORE;   /* check-integrity no: neither the glue of a delegation nor the MX / SRV addresses are looked for */
    if (lint_checkzone_has(in, 2) && lint_checkzone_has(in, 15) && lint_checkzone_has(in, 33)) return;      /* (nothing is left to look at) */
    /* review dns_zone_lint.c [B9]: the targets that were checked, per kind (NS, MX / SRV), in an open-addressing table of the name pointers
     * (the old list held 64 names of 256 bytes on the stack, and after the 64th the same error was repeated) */
    size_t set_cap = 16;
    while (set_cap < arena->count * 2) set_cap <<= 1;
    const char **checked[3];
    checked[0] = calloc(set_cap, sizeof(char *));
    checked[1] = calloc(set_cap, sizeof(char *));
    checked[2] = calloc(set_cap, sizeof(char *));
    if (!checked[0] || !checked[1] || !checked[2]) {
        free(checked[0]);
        free(checked[1]);
        free(checked[2]);
        kc_error(t, DC_INTERNAL_OOM, "out of memory while checking the glue of zone '%s'\n", domain);
        return;
    }

    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *rec = &arena->records[i];
        const char *target = NULL;
        const char *type_str = NULL;
        if (rec->type_code == 2 && rec->rdata_count >= 1) {
            target = rec->rdata[0];
            type_str = "NS";
        } else if (rec->type_code == 15 && rec->rdata_count >= 2) {
            target = rec->rdata[1];
            type_str = "MX";
        } else if (rec->type_code == 33 && rec->rdata_count >= 4) {
            target = rec->rdata[3];
            type_str = "SRV";
        }
        if (!target || lint_checkzone_has(in, rec->type_code) || !is_subdomain_of(target, domain)) continue;
        /* 0: a delegation NS, 1: MX / SRV, 2: the apex NS RRset (BIND 9.20 zone_check_ns(): "has no address records", the zone is not loaded,
         * also with check-integrity no; a delegation is a warning of check-integrity: "has no REQUIRED GLUE address records") */
        int kind = rec->type_code == 2 ? (domain_names_match_ci(rec->name, domain) ? 2 : 0) : 1;
        if (kind != 2 && integrity_ignored) continue;

        bool already_checked = false;
        size_t hs = dns_name_hash_ci(target) & (set_cap - 1);
        for (; checked[kind][hs]; hs = (hs + 1) & (set_cap - 1)) {
            if (domain_names_match_ci(checked[kind][hs], target)) {
                already_checked = true;
                break;
            }
        }
        if (already_checked) continue;
        checked[kind][hs] = target;

        // If target points to a CNAME, it will be flagged as ERROR by lint_cname_targets (RFC 2181 §10.3).
        if (lint_first_at(arena, target, SIZE_MAX, lint_is_cname, NULL) >= 0) continue;
        if (lint_first_at(arena, target, SIZE_MAX, lint_is_address, NULL) >= 0) continue;
        if (kind == 2) {
            kc_error(t, DC_ZONE_NS_NO_ADDRESS, "NS target '%s' of the apex of zone '%s' has no A/AAAA record\n", target, domain);
        } else if (kind == 0) {
            kc_warning(t, DC_ZONE_GLUE_MISSING, "In-bailiwick NS target '%s' of delegation '%s' lacks A/AAAA glue record in zone '%s'\n", target, rec->name, domain);
        } else {
            kc_warning(t, DC_ZONE_TARGET_NO_ADDRESS, "In-bailiwick %s target '%s' has no A/AAAA record in zone '%s'\n", type_str, target, domain);
        }
    }
    free(checked[0]);
    free(checked[1]);
    free(checked[2]);
    /* グルーのアドレスの書式はゾーンパーサが検査済み。ゾーン外のアドレス (ゾーン外のターゲットのグルー) は
     * check_zone() の zone_arena_drop_out_of_zone() で報告して除いてある (R-27)。 */
}

static void lint_cname_coexistence(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    (void)domain;
    lint_memo_t memo = {0};      /* (the predicate never takes a CNAME, so the record itself, which is skipped, could not be the answer: it depends on the name only) */
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r1 = &arena->records[i];
        if (r1->type_code != 5) continue; // CNAME
        // Exceptions: RRSIG (46), NSEC (47), NSEC3 (50)
        long j = lint_memo_first(&memo, arena, r1->name, lint_not_beside_cname);
        if (j >= 0) {
            const dns_record_t *r2 = &arena->records[j];
            kc_error(t, DC_ZONE_CNAME_COEXISTS, "CNAME record at '%s' coexists with other record type '%s'\n",
                    r1->name, r2->type ? r2->type : "<unknown>");
        }
    }
    lint_memo_free(&memo);
}

/* (NS record, occluded record): one warning each, in the order of the old scan (NS record first, then the record) */
typedef struct { size_t ns, rec; } lint_occ_t;

static int lint_occ_cmp(const void *pa, const void *pb) {
    const lint_occ_t *a = pa, *b = pb;
    if (a->ns != b->ns) return a->ns < b->ns ? -1 : 1;
    return a->rec < b->rec ? -1 : (a->rec > b->rec);
}

static int lint_name_cmp(const void *pa, const void *pb) {
    return compare_canonical_name(*(const char *const *)pa, *(const char *const *)pb);
}

/* the hash of an (owner, target) pair of an NS record, without case (the table of the glue test) */
static size_t lint_pair_hash(const char *owner, const char *target) {
    return (size_t)((dns_name_hash_ci(owner) * 16777619u) ^ dns_name_hash_ci(target));
}

/* every record strictly below a delegation (an NS RRset other than the apex's, or an NS-Omitting Delegation Type) is occluded, except the glue: an
 * address record whose name is the target of an NS record of that delegation (RFC 1034 4.2.1) or of another delegation of the
 * zone (sibling glue, RFC 9471 s2.1; BIND's named-checkzone does not call it occluded either).  Each record looks for
 * the delegations above it (its ancestors in the hash index) instead of each NS record scanning the zone. */
static void lint_delegation_occlusion(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    lint_occ_t *occ = NULL;
    size_t n_occ = 0, cap_occ = 0;
    bool oom = false;
    /* the targets of the NS records of the delegations, sorted, built when the first address record below a delegation needs them */
    const char **ns_targets = NULL;
    size_t n_targets = 0;
    bool targets_built = false;
    /* R3-Z1 (review of 2026-12-11): "is there an NS at this name" is asked once per name (nsm), and "does an NS at this name name this host" is looked up in a
     * table of the pairs (owner, target) of the NS records, built when it is first needed; walking the cut's chain for each of the N records below it
     * cost N x M for the M records at the cut (and N x M for N records below a name that has no NS at all, the first question alone) */
    lint_memo_t nsm = {0};
    int *pair_tab = NULL;
    size_t pair_cap = 0;
    bool pairs_built = false;
    for (size_t j = 0; j < arena->count && !oom; j++) {
        const dns_record_t *r = &arena->records[j];
        if (!r->name) continue;
        for (const char *anc = strchr_unescaped(r->name, '.'); anc && anc[1] && !oom; anc = strchr_unescaped(anc + 1, '.')) {
            const char *del_name = anc + 1;
            if (domain_names_match_ci(del_name, domain)) break; // apex NS is not child delegation
            if (!is_strict_subdomain_of(del_name, domain)) break;
            const long ns_first = lint_memo_first(&nsm, arena, del_name, lint_is_cut);
            if (ns_first < 0) continue;   /* no delegation here */
            bool is_glue = false;
            if (r->type_code == 1 || r->type_code == 28) {
                if (!pairs_built) {
                    pairs_built = true;
                    pair_cap = 16;
                    while (pair_cap < arena->count * 2) pair_cap <<= 1;
                    pair_tab = malloc(pair_cap * sizeof(*pair_tab));
                    if (!pair_tab) { oom = true; break; }
                    for (size_t k = 0; k < pair_cap; k++) pair_tab[k] = -1;
                    for (size_t k = 0; k < arena->count; k++) {
                        const dns_record_t *ns = &arena->records[k];
                        if (ns->type_code != 2 || !ns->name || ns->rdata_count < 1 || !ns->rdata[0]) continue;
                        size_t h = lint_pair_hash(ns->name, ns->rdata[0]) & (pair_cap - 1);
                        while (pair_tab[h] >= 0) h = (h + 1) & (pair_cap - 1);
                        pair_tab[h] = (int)k;
                    }
                }
                for (size_t h = lint_pair_hash(del_name, r->name) & (pair_cap - 1); pair_tab[h] >= 0; h = (h + 1) & (pair_cap - 1)) {
                    const dns_record_t *ns = &arena->records[pair_tab[h]];
                    if (domain_names_match_ci(ns->name, del_name) && domain_names_match_ci(r->name, ns->rdata[0])) {
                        is_glue = true;
                        break;
                    }
                }
            }
            if (!is_glue && (r->type_code == 1 || r->type_code == 28)) {
                if (!targets_built) {
                    targets_built = true;
                    ns_targets = malloc((arena->count ? arena->count : 1) * sizeof(*ns_targets));
                    if (!ns_targets) { oom = true; break; }
                    for (size_t k = 0; k < arena->count; k++) {
                        const dns_record_t *ns = &arena->records[k];
                        if (ns->type_code == 2 && ns->name && ns->rdata_count >= 1 && ns->rdata[0] &&
                            is_strict_subdomain_of(ns->name, domain))
                            ns_targets[n_targets++] = ns->rdata[0];
                    }
                    if (n_targets > 1) qsort(ns_targets, n_targets, sizeof(*ns_targets), lint_name_cmp);
                }
                is_glue = n_targets > 0 && bsearch(&r->name, ns_targets, n_targets, sizeof(*ns_targets), lint_name_cmp) != NULL;
            }
            if (is_glue) continue;
            /* review dns_zone_lint.c [B6]: one warning per occluded record (it used to be one per NS record of the cut, which inflated the
             * count); the first NS record of the cut names the delegation */
            for (long i = ns_first; i >= 0; i = -1) {
                if (n_occ == cap_occ) {
                    size_t nc = cap_occ ? cap_occ * 2 : 64;
                    lint_occ_t *p = realloc(occ, nc * sizeof(*occ));
                    if (!p) { oom = true; break; }
                    occ = p;
                    cap_occ = nc;
                }
                occ[n_occ].ns = (size_t)i;
                occ[n_occ].rec = j;
                n_occ++;
            }
        }
    }
    if (oom) kc_error(t, DC_ZONE_RECORD_OCCLUDED, "out of memory while checking delegations in zone '%s'\n", domain);
    if (n_occ > 1) qsort(occ, n_occ, sizeof(*occ), lint_occ_cmp);
    for (size_t k = 0; k < n_occ; k++) {
        const dns_record_t *r = &arena->records[occ[k].rec];
        kc_warning(t, DC_ZONE_RECORD_OCCLUDED, "Record '%s %s' is occluded by delegation at '%s'\n",
                r->name, r->type ? r->type : "<type>", arena->records[occ[k].ns].name);
    }
    free(occ);
    free(ns_targets);
    free(pair_tab);
    lint_memo_free(&nsm);
}

/* review dns_zone_lint.c [B7]: data that the zone cannot serve.  At a delegation point below the apex only NS, DS, the Delegation Types and the DNSSEC records
 * belong (RFC 4035 section 2.2; A / AAAA are left alone because the glue of an NS record that names the cut itself sits there; a CNAME is
 * reported by lint_cname_coexistence()).  A name below a DNAME is refused by validate_zone_dname() for every source, so it never gets here.  One warning per record. */
static void lint_cut_data(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    lint_memo_t memo = {0};      /* (is there an NS at this owner: asked once per owner, not for each of its records) */
    for (size_t j = 0; j < arena->count; j++) {
        const dns_record_t *r = &arena->records[j];
        if (!r->name) continue;
        if (is_strict_subdomain_of(r->name, domain)) {
            switch (r->type_code) {
            case 1: case 2: case 5: case 28: case 43: case 46: case 47: case 50: break;
            default:
                if (!dns_type_is_delegation(r->type_code) && lint_memo_first(&memo, arena, r->name, lint_is_cut) >= 0)
                    kc_warning(t, DC_ZONE_CUT_DATA, "Record '%s %s' is at a delegation point, where only NS, DS, Delegation Types and DNSSEC records belong (RFC 4035 section 2.2)\n",
                               r->name, r->type ? r->type : "<type>");
            }
        }
    }
    lint_memo_free(&memo);
}

static void lint_cname_targets(const zone_lint_in_t *in, const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    (void)domain;
    const bool mx = !lint_checkzone_has(in, 15), srv = !lint_checkzone_has(in, 33);
    lint_memo_t cm = {0};      /* (is the target a CNAME: asked once per target name, not for each record that points to it) */
    // 1. RFC 2181 section 10.3: NS and MX targets must not point to CNAME (ERROR)
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *rec = &arena->records[i];
        const char *target = NULL;
        const char *type_name = NULL;
        if (rec->type_code == 2 && rec->rdata_count >= 1) {
            target = rec->rdata[0];
            type_name = "NS";
        } else if (rec->type_code == 15 && rec->rdata_count >= 2 && mx) {
            target = rec->rdata[1];
            type_name = "MX";
        }
        if (!target) continue;

        if (lint_memo_first(&cm, arena, target, lint_is_cname) >= 0) {
            /* an NS target that is an alias always fails; check-mx-cname sets the severity of an MX target (BIND default warn, here error) */
            kc_finding(t, rec->type_code == 15 ? lint_sev(in, ZC_MX_CNAME) : (uint8_t)CHK_DEFAULT, 'E', DC_ZONE_CNAME_TARGET,
                       "%s record '%s' points to CNAME target '%s' (RFC 2181 section 10.3)\n", type_name, rec->name, target);
        }
    }

    /* X-39: RFC 2782 "Target": the name "MUST NOT be an alias". BIND の check-srv-cname の既定 (warn) に合わせて
     * 警告にする。"." はサービスが無いことを表す (同じ節) ので調べない。 */
    for (size_t i = 0; i < arena->count && srv; i++) {
        const dns_record_t *rec = &arena->records[i];
        if (rec->type_code != 33 || rec->rdata_count < 4 || !rec->rdata[3] || strcmp(rec->rdata[3], ".") == 0) continue;
        if (lint_memo_first(&cm, arena, rec->rdata[3], lint_is_cname) >= 0)
            kc_finding(t, lint_sev(in, ZC_SRV_CNAME), 'W', DC_ZONE_SRV_CNAME, "SRV record '%s' points to CNAME target '%s' (RFC 2782)\n", rec->name, rec->rdata[3]);
    }

    // 2. CNAME loops (ERROR) and CNAME chains (WARNING)
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *cname = &arena->records[i];
        if (cname->type_code != 5) continue;
        if (cname->rdata_count < 1 || !cname->rdata[0]) continue;
        const char *target = cname->rdata[0];

        if (domain_names_match_ci(cname->name, target)) {
            kc_error(t, DC_ZONE_CNAME_LOOP, "CNAME loop detected: '%s' points to itself\n", cname->name);
            continue;
        }

        /* review dns_zone_lint.c [B4]: follow the chain (at most 16 hops); a CNAME that leads back to itself is a loop, not two chain warnings.
         * BIND's named-checkzone does not look for loops, and a zone with one has always imported (tests/matrix/zones/cname_chain.zone), so
         * it stays a warning (the self-loop of one name stays an error). */
        {
            const char *cur = target;
            bool loop = false;
            for (int hop = 0; hop < 16 && !loop; hop++) {
                long k = lint_memo_first(&cm, arena, cur, lint_is_cname);
                if (k < 0 || arena->records[k].rdata_count < 1 || !arena->records[k].rdata[0]) break;
                cur = arena->records[k].rdata[0];
                loop = domain_names_match_ci(cur, cname->name);
            }
            if (loop) {
                kc_warning(t, DC_ZONE_CNAME_CHAIN, "CNAME loop detected: '%s' leads back to itself (via '%s'); a lookup of it fails\n", cname->name, target);
                continue;
            }
        }
        if (lint_memo_first(&cm, arena, target, lint_is_cname) >= 0)
            kc_warning(t, DC_ZONE_CNAME_CHAIN, "CNAME chain detected: '%s' points to CNAME '%s'\n",
                    cname->name, target);
    }
    lint_memo_free(&cm);
}

/* ---- Batch 7: checks selected by check-wildcard, check-dup-records, check-mx and check-names (BIND 9.20 bin/named/zoneconf.c, lib/dns/master.c,
 * lib/dns/zone.c).  Their default (check-* not written) is "no finding": KariDNS has never reported these, so a zone that karicheck passed
 * yesterday still passes; BIND's own defaults (warn, warn, warn, fail) apply only to what the configuration writes. ---- */

/* an owner name with a `*` label that is not the leftmost one: BIND dns_name_internalwildcard() ("ownername '%s' contains a non-terminal wildcard") */
static bool lint_internal_wildcard(const char *name) {
    size_t n = dns_name_len_no_root(name, strlen(name));
    for (size_t i = 0; i < n; i++) {
        if (name[i] == '\\') { i++; continue; }
        if (name[i] != '*') continue;
        bool lstart = i == 0 || name[i - 1] == '.';
        bool lend = i + 1 == n || name[i + 1] == '.';
        if (lstart && lend && i != 0) return true;   /* a whole label `*` that is not the first label */
    }
    return false;
}

static void lint_wildcard(const zone_lint_in_t *in, const zone_arena_t *arena, kc_tally_t *t) {
    uint8_t sev = lint_sev(in, ZC_WILDCARD);
    if (sev == CHK_DEFAULT || sev == CHK_IGNORE) return;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        if (!r->name || !lint_internal_wildcard(r->name)) continue;
        bool seen = lint_first_at(arena, r->name, SIZE_MAX, NULL, NULL) < (long)i;   /* once per name */
        if (!seen) kc_finding(t, CHK_WARN, 'W', DC_ZONE_WILDCARD_NON_TERMINAL, "ownername '%s' contains a non-terminal wildcard (check-wildcard)\n", r->name);
    }
}

/* the hash of what compare_records(a, b, true) compares: the owner (without case), type, visibility and the canonical RDATA (two records that it
 * calls equal have the same hash; the text of the RDATA stands in for a RDATA that has no canonical form: only the same text is equal then) */
static uint32_t lint_dup_hash(const dns_record_t *r, uint8_t *buf) {
    uint32_t h = (uint32_t)zone_build_hash(r->name, 0);
#define LINT_MIX(v) (h = (h ^ (uint32_t)(v)) * 16777619u)
    LINT_MIX(r->type_code);
    LINT_MIX((uint64_t)r->tinydns_ttd);
    LINT_MIX((uint64_t)r->tinydns_ttd >> 32);
    LINT_MIX(r->tinydns_ttl_countdown);
    LINT_MIX((uint8_t)r->tinydns_loc[0]);
    LINT_MIX((uint8_t)r->tinydns_loc[1]);
    LINT_MIX(r->ecs_subnet_tag ? calc_fnv1a_str(r->ecs_subnet_tag) : 0x51u);
    LINT_MIX(r->bind_location_tag ? calc_fnv1a_str(r->bind_location_tag) : 0xa7u);
    long l = dns_record_canonical_rdata(r, buf, 65535);
    if (l >= 0) {
        for (long k = 0; k < l; k++) LINT_MIX(buf[k]);
    } else {
        for (int k = 0; k < r->rdata_count; k++)
            if (r->rdata[k]) LINT_MIX(calc_fnv1a_str(r->rdata[k]) ^ 0x9e3779b9u);
        for (size_t k = 0; r->generic_data && k < r->generic_len; k++) LINT_MIX(r->generic_data[k]);
    }
#undef LINT_MIX
    return h;
}

/* a decimal number, signed and with a fraction where `sign` (the GPOS fields, RFC 1712 section 3) */
static bool lint_decimal(const char *s, bool sign) {
    if (!s) return false;
    const char *p = s;
    if (sign && (*p == '+' || *p == '-')) p++;
    size_t digits = 0;
    while (*p >= '0' && *p <= '9') { p++; digits++; }
    if (sign && *p == '.') {
        p++;
        while (*p >= '0' && *p <= '9') { p++; digits++; }
    }
    return digits > 0 && *p == 0;
}

/* RDATA that breaks its RFC where BIND 9.20 takes it, so the zone loads (as in BIND) and karicheck warns: the size of a TLSA / SMIMEA hash
 * (RFC 6698 2.1.3, dns_tlsa_data_size_ok()), the SVCB / HTTPS ohttp and tls-supported-groups values (dns_svcb_registry_check()), a GPOS field that
 * is not a decimal number (RFC 1712 section 3; text only, as before: the octets of "\#" are not looked at) */
static void lint_bind_loads(const zone_arena_t *arena, kc_tally_t *t) {
    uint8_t *buf = NULL;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        if (!r->name) continue;
        const uint16_t tc = r->type_code;
        if (tc == 27) {
            if (!r->generic_data && r->rdata_count == 3 && (!lint_decimal(r->rdata[0], true) || !lint_decimal(r->rdata[1], true) || !lint_decimal(r->rdata[2], true)))
                kc_warning(t, DC_ZONE_GPOS_COORDINATE, "GPOS '%s': a longitude, latitude or altitude is not a decimal number (RFC 1712 section 3)\n", r->name);
            continue;
        }
        if (tc != 52 && tc != 53 && tc != 64 && tc != 65) continue;
        if (!buf && !(buf = malloc(65535))) return;
        const long n = dns_record_canonical_rdata(r, buf, 65535);
        if (n < 0) continue;   /* (the parser refused it) */
        if (tc == 52 || tc == 53) {
            if (!dns_tlsa_data_size_ok(buf, (size_t)n))
                kc_warning(t, DC_ZONE_TLSA_DATA_LENGTH, "%s '%s': the data of matching type %u is %ld octets, not %d (RFC 6698 section 2.1.3)\n", r->type ? r->type : "TLSA", r->name,
                           (unsigned)buf[2], n - 3, buf[2] == 1 ? 32 : 64);
        } else {
            const char *why = dns_svcb_registry_check(buf, (size_t)n);
            if (why) kc_warning(t, DC_ZONE_SVCB_PARAM_VALUE, "%s '%s': %s\n", r->type ? r->type : "SVCB", r->name, why);
        }
    }
    free(buf);
}

/* the same RR twice in one RRset (BIND check-dup-records: "<name>: <type>/<class> has duplicate rdata" at load).
 * R3-Z1 (review of 2026-12-11): a record has a later twin when one is in the table of the records after it, which is filled from the last record to
 * the first; comparing each record with the rest of its owner's chain cost N^2 / 2 compare_records() for the N records of one owner and type
 * (karidns-zone passes check-dup-records on, the WebAdmin runs it on every dry run).  Same findings, same order (by record).  Without memory
 * for the table the chain walk of before runs. */
static void lint_dup_records(const zone_lint_in_t *in, const zone_arena_t *arena, kc_tally_t *t) {
    uint8_t sev = lint_sev(in, ZC_DUP_RECORDS);
    if (sev == CHK_DEFAULT || sev == CHK_IGNORE || !arena->hash_table || arena->hash_size == 0) return;
    size_t tab_size = 16;
    while (tab_size < arena->count * 2) tab_size <<= 1;
    int *tab= malloc(sizeof(int) * tab_size);       /* the newest record of each hash value (open addressing on the hash) */
    int *nxt = tab ? malloc(sizeof(int) * arena->count) : NULL;                  /* the next older record of the same hash value */
    uint32_t *hv = nxt ? malloc(sizeof(uint32_t) * tab_size) : NULL;             /* the hash value of a slot */
    uint8_t *twin = hv ? calloc(arena->count, 1) : NULL;
    uint8_t *buf = twin ? malloc(65535) : NULL;
    if (buf) {
        for (size_t s = 0; s < tab_size; s++) tab[s] = -1;
        for (size_t i = arena->count; i-- > 0; ) {
            const dns_record_t *a = &arena->records[i];
            if (!a->name) continue;
            uint32_t h = lint_dup_hash(a, buf);
            size_t s = h & (tab_size - 1);
            while (tab[s] >= 0 && hv[s] != h) s = (s + 1) & (tab_size - 1);
            for (int j = tab[s]; j >= 0; j = nxt[j]) {
                if (compare_records(a, &arena->records[j], true)) { twin[i] = 1; break; }
            }
            nxt[i] = tab[s];
            tab[s] = (int)i;
            hv[s] = h;
        }
        for (size_t i = 0; i < arena->count; i++) {
            const dns_record_t *a = &arena->records[i];
            if (twin[i])
                kc_finding(t, sev, 'W', DC_ZONE_DUP_RECORDS, "'%s' %s has duplicate rdata (check-dup-records)\n", a->name, a->type ? a->type : "(type)");
        }
        free(buf);
        free(twin);
        free(hv);
        free(nxt);
        free(tab);
        return;
    }
    free(twin);
    free(hv);
    free(nxt);
    free(tab);
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *a = &arena->records[i];
        if (!a->name) continue;
        for (int j = *zone_arena_slot(arena, a->name); j != -1; j = arena->records[j].next_record) {
            const dns_record_t *b = &arena->records[j];
            if ((size_t)j <= i || !b->name || b->type_code != a->type_code || !domain_names_match_ci(a->name, b->name)) continue;
            if (!compare_records(a, b, true)) continue;
            kc_finding(t, sev, 'W', DC_ZONE_DUP_RECORDS, "'%s' %s has duplicate rdata (check-dup-records)\n", a->name, a->type ? a->type : "(type)");
            break;   /* one finding per record that has a later twin */
        }
    }
}

/* the first `len` octets of a name as an address: true, and the text in out */
static bool lint_is_ip(const char *name, size_t len, char out[64]) {
    uint8_t b[16];
    if (len == 0 || len >= 64) return false;
    memcpy(out, name, len);
    out[len] = '\0';
    return inet_pton(AF_INET, out, b) == 1 || inet_pton(AF_INET6, out, b) == 1;
}

/* a target that is an address.  origin: also one that was written without the final dot, so that the parser appended $ORIGIN (a name at or below the
 * zone): the address is then the first label (IPv6) or the first four (IPv4, and IPv6 with an IPv4 tail). */
static bool lint_target_is_ip(const char *target, const char *origin, char out[64]) {
    if (lint_is_ip(target, dns_name_len_no_root(target, strlen(target)), out)) return true;
    int labels = 0;
    for (const char *p = origin ? strchr_unescaped(target, '.') : NULL; p && p[1] && labels < 4; p = strchr_unescaped(p + 1, '.')) {
        labels++;
        if ((labels != 1 && labels != 4) || !is_subdomain_of(p + 1, origin) || !lint_is_ip(target, (size_t)(p - target), out)) continue;
        if (domain_names_match_ci(p + 1, origin) || strspn(p + 1, "0123456789") != strcspn(p + 1, ".")) return true;      /* (1.2.3.4.5 is a name) */
    }
    return false;
}

/* an MX whose target is an IP address: the target must be a host name (RFC 1035 §3.3.9, RFC 5321 §5.1; BIND check-mx: "MX is an address"); an NS
 * with one (named-checkzone -n: "appears to be an address") */
static void lint_mx_address(const zone_lint_in_t *in, const zone_arena_t *arena, kc_tally_t *t) {
    const uint8_t mx = lint_sev(in, ZC_MX), ns = in && in->cz ? in->cz->ns_address : (uint8_t)CHK_IGNORE;
    const char *mx_origin = in && in->cz && in->cz->mx_address ? in->domain : NULL;
    if ((mx == CHK_DEFAULT || mx == CHK_IGNORE) && ns == CHK_IGNORE) return;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        char ip[64];
        if (r->generic_data) continue;     /* (BIND finds these while it reads the text: a target in the RFC 3597 form is not looked at) */
        if (r->type_code == 15 && mx != CHK_DEFAULT && r->rdata_count >= 2 && r->rdata[1] && lint_target_is_ip(r->rdata[1], mx_origin, ip))
            kc_finding(t, mx, 'W', DC_ZONE_MX_ADDRESS, "MX record '%s' has the IP address '%s' as its target (check-mx)\n", r->name, ip);
        if (r->type_code == 2 && ns != CHK_IGNORE && r->rdata_count >= 1 && r->rdata[0] && lint_target_is_ip(r->rdata[0], in->domain, ip))
            kc_finding(t, ns, 'W', DC_ZONE_NS_ADDRESS, "NS record '%s' has the IP address '%s' as its target (-n)\n", r->name, ip);
    }
}

/* check-names: a host name is letters, digits and hyphens, no label starting or ending with a hyphen (RFC 952, RFC 1123 §2.1; BIND
 * dns_name_ishostname()).  A leading `*` label is allowed in an owner name.  `\` escapes make a name something else than a host name. */
static bool lint_is_hostname(const char *name, bool wildcard_ok) {
    size_t n = dns_name_len_no_root(name, strlen(name));
    if (n == 0) return true;   /* the root */
    size_t label_start = 0;
    for (size_t i = 0; i <= n; i++) {
        if (i < n && name[i] != '.') {
            char c = name[i];
            bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                      (c == '*' && wildcard_ok && i == 0 && (n == 1 || name[1] == '.'));
            if (!ok) return false;
            continue;
        }
        if (i == label_start) return false;   /* an empty label */
        if (name[label_start] == '-' || name[i - 1] == '-') return false;
        label_start = i + 1;
    }
    return true;
}

/* a mailbox in the form of a domain name (BIND dns_name_ismailbox()): the first label is any printable text, a host name follows */
static bool lint_is_mailbox(const char *name) {
    if (dns_name_len_no_root(name, strlen(name)) == 0) return true;
    const char *dot = strchr_unescaped(name, '.');
    if (!dot || !dot[1]) return false;
    for (const char *p = name; p < dot; p++)
        if (*p == '\\' && *++p >= '0' && *p <= '9') return false;      /* \DDD: an octet that is not printable (the names are normalized) */
    return lint_is_hostname(dot + 1, false);
}

/* the next label of a name whose text starts at p; NULL when p is the last one */
static const char *lint_next_label(const char *p) {
    const char *dot = strchr_unescaped(p, '.');
    return dot && dot[1] ? dot + 1 : NULL;
}

/* the owner of an A or AAAA record as BIND checks it (checkowner_in_a(), checkowner_in_aaaa()): a host name, gc._msdcs.<host name> (Active
 * Directory), or for A a name with a label _spf, _spf_verify or _spf_rate (RFC 7208 section 5.7 and appendix D.1) other than the last one */
static bool lint_is_address_owner(const char *name, uint16_t type) {
    if (lint_is_hostname(name, true)) return true;
    if (strncasecmp(name, "gc._msdcs.", 10) == 0 && lint_is_hostname(name + 10, false)) return true;
    const char *next;
    for (const char *p = name; type == 1 && (next = lint_next_label(p)) != NULL; p = next) {
        const size_t n = (size_t)(next - p) - 1;
        if ((n == 4 && strncasecmp(p, "_spf", 4) == 0) || (n == 11 && strncasecmp(p, "_spf_verify", 11) == 0) || (n == 9 && strncasecmp(p, "_spf_rate", 9) == 0)) return true;
    }
    return false;
}

/* a PTR record whose target BIND checks: one of the reverse trees, and no DNS-SD browsing name (RFC 6763 section 11) */
static bool lint_is_host_ptr(const char *owner) {
    static const char *const sd[] = { "b._dns-sd._udp.", "db._dns-sd._udp.", "r._dns-sd._udp.", "dr._dns-sd._udp.", "lb._dns-sd._udp." };
    for (size_t i = 0; i < sizeof(sd) / sizeof(sd[0]); i++)
        if (strncasecmp(owner, sd[i], strlen(sd[i])) == 0) return false;
    return is_subdomain_of(owner, "in-addr.arpa.") || is_subdomain_of(owner, "ip6.arpa.") || is_subdomain_of(owner, "ip6.int.");
}

/* the names of a record that BIND's check-names looks at: the owner (dns_rdata_checkowner()) and the names in the RDATA (dns_rdata_checknames()), the
 * latter of text RDATA only (dns_rdata_fromtext(): not of the RFC 3597 form) */
static void lint_checkzone_names(const dns_record_t *r, uint8_t sev, kc_tally_t *t) {
    const char *host = NULL, *mbox[2] = { NULL, NULL };
    const int n = r->generic_data ? 0 : r->rdata_count;
    bool owner_ok = true;
    switch (r->type_code) {
    case 1: case 28: owner_ok = lint_is_address_owner(r->name, r->type_code); break;
    case 11: case 15: case 38: owner_ok = lint_is_hostname(r->name, true); break;                    /* WKS, MX, A6 */
    case 7: case 8: owner_ok = lint_is_mailbox(r->name); break;                                       /* MB, MG */
    }
    switch (r->type_code) {
    case 2: if (n >= 1) host = r->rdata[0]; break;
    case 6: if (n >= 2) { host = r->rdata[0]; mbox[0] = r->rdata[1]; } break;
    case 12: if (n >= 1 && lint_is_host_ptr(r->name)) host = r->rdata[0]; break;
    case 14: if (n >= 2) { mbox[0] = r->rdata[0]; mbox[1] = r->rdata[1]; } break;                    /* MINFO */
    case 15: case 18: case 21: if (n >= 2) host = r->rdata[1]; break;                                 /* MX, AFSDB, RT */
    case 17: if (n >= 1) mbox[0] = r->rdata[0]; break;                                                /* RP */
    case 33: case 66: if (n >= 4) host = r->rdata[3]; break;                                          /* SRV, DSYNC */
    case 38: if (n >= 3) host = r->rdata[2]; break;                                                   /* A6 with a prefix name */
    case 64: case 65: if (n >= 2 && r->rdata[0] && strtoul(r->rdata[0], NULL, 10) != 0) host = r->rdata[1]; break;   /* SVCB, HTTPS: not AliasMode */
    }
    const char *type = r->type ? r->type : "?";
    if (!owner_ok) kc_finding(t, sev, 'E', DC_ZONE_NAMES_OWNER, "%s record owner '%s' is not a valid host name (check-names)\n", type, r->name);
    if (host && !lint_is_hostname(host, false))
        kc_finding(t, sev, 'E', DC_ZONE_NAMES_TARGET, "%s record '%s': the name '%s' is not a valid host name (check-names)\n", type, r->name, host);
    for (int k = 0; k < 2; k++)
        if (mbox[k] && !lint_is_mailbox(mbox[k]))
            kc_finding(t, sev, 'E', DC_ZONE_NAMES_TARGET, "%s record '%s': the name '%s' is not a valid mailbox name (check-names)\n", type, r->name, mbox[k]);
}

static void lint_check_names(const zone_lint_in_t *in, const zone_arena_t *arena, kc_tally_t *t) {
    uint8_t sev = (in && in->chk) ? in->chk_names : (uint8_t)CHK_DEFAULT;   /* a caller without a policy (chk == NULL) leaves chk_names at 0, which is fail */
    if (sev == CHK_DEFAULT || sev == CHK_IGNORE) return;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        if (!r->name) continue;
        if (in->cz && in->cz->names) {
            lint_checkzone_names(r, sev, t);
            continue;
        }
        const char *target = NULL;
        bool owner = r->type_code == 1 || r->type_code == 28 || r->type_code == 15;   /* A, AAAA, MX: the owner is a host */
        if (!r->generic_data) {
            if (r->type_code == 2 && r->rdata_count >= 1) target = r->rdata[0];
            else if (r->type_code == 15 && r->rdata_count >= 2) target = r->rdata[1];
            else if (r->type_code == 33 && r->rdata_count >= 4) target = r->rdata[3];
            else if (r->type_code == 6 && r->rdata_count >= 1) target = r->rdata[0];
        }
        if (owner && !lint_is_hostname(r->name, true))
            kc_finding(t, sev, 'E', DC_ZONE_NAMES_OWNER, "%s record owner '%s' is not a valid host name (check-names)\n", r->type ? r->type : "?", r->name);
        if (target && strcmp(target, ".") != 0 && !lint_is_hostname(target, false))
            kc_finding(t, sev, 'E', DC_ZONE_NAMES_TARGET, "%s record '%s': the name '%s' is not a valid host name (check-names)\n", r->type ? r->type : "?", r->name, target);
    }
}

/* 表示用: NSEC3 の salt ("" と "-" は salt なし) */
static const char *kc_salt_text(const char *salt) {
    return (!salt || salt[0] == '\0') ? "-" : salt;
}

static bool kc_has_salt(const char *salt) {
    return salt && salt[0] != '\0' && strcmp(salt, "-") != 0;
}

/* K-05: NSEC3PARAM (RFC 5155 §4、RFC 9276 §3.1) と NSEC3 チェーン。チェーンはサーバーと同じ build_zone_index() の
 * 索引 (arena->nsec3_chains) と、サーバーが選んだ NSEC3PARAM (arena->nsec3_active、R-31) を使う。NSEC3 の警告は
 * RR ごとではなくチェーンごとに 1 回出す (署名済みゾーンの全 NSEC3 RR で同じ警告を繰り返さない)。 */
static void lint_nsec3(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    size_t params = 0, usable = 0;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        if (r->type_code != 51 || r->generic_data || r->rdata_count < 4) continue; // 欠けたフィールドはシリアライズの試行で報告される
        if (!domain_names_match_ci(r->name, domain)) {
            kc_warning(t, DC_ZONE_NSEC3PARAM_NOT_APEX, "NSEC3PARAM '%s' is not at the zone apex '%s'; the owner name of an NSEC3PARAM is the zone "
                          "apex (RFC 5155 section 4), so the server ignores it\n", r->name, domain);
            continue;
        }
        params++;
        long algo = strtol(r->rdata[0], NULL, 10);
        long flags = strtol(r->rdata[1], NULL, 10);
        long iterations = strtol(r->rdata[2], NULL, 10);
        uint8_t salt_buf[255];
        bool salt_ok = hex_to_bytes(r->rdata[3], salt_buf, sizeof(salt_buf)) != (size_t)-1;
        if (algo != 1) {
            kc_warning(t, DC_ZONE_NSEC3PARAM_HASH_ALGORITHM, "NSEC3PARAM for '%s' uses hash algorithm %ld; only 1 (SHA-1) is defined "
                          "(RFC 5155 section 4.1.1), so the server ignores this NSEC3PARAM\n", r->name, algo);
        }
        if (flags != 0) {   /* a warning: named-checkzone / named 9.20 load the zone (measured) */
            kc_warning(t, DC_ZONE_NSEC3PARAM_FLAGS, "NSEC3PARAM for '%s' has Flags %ld; the Flags field must be 0 (the opt-out flag is only "
                        "meaningful in NSEC3 records) and an NSEC3PARAM with other Flags MUST be ignored "
                        "(RFC 5155 section 4.1.2), so the server ignores it\n", r->name, flags);
        }
        if (iterations > 100) {   /* a warning: BIND 9.20 loads the zone ("excessive NSEC3PARAM iterations"); the server does not use it above 150 */
            kc_warning(t, DC_ZONE_NSEC3PARAM_ITERATIONS_HIGH, "NSEC3PARAM for '%s': iterations value is excessively high (%ld) and may cause severe "
                          "performance/DoS issues%s\n", r->name, iterations,
                       iterations > (long)ZONE_MAX_NSEC3_ITERATIONS ? "; above 150 (RFC 9276 section 3.2) the server does not use this NSEC3PARAM "
                                                                    "for denial of existence" : "");
        } else if (iterations != 0) {
            kc_warning(t, DC_ZONE_NSEC3PARAM_ITERATIONS, "NSEC3PARAM for '%s': iterations %ld; the iteration count MUST be 0 (RFC 9276 section 3.1)\n",
                       r->name, iterations);
        }
        if (kc_has_salt(r->rdata[3])) {
            kc_warning(t, DC_ZONE_NSEC3PARAM_SALT, "NSEC3PARAM for '%s' uses salt %s; operators SHOULD NOT use a salt (RFC 9276 section 3.1)\n",
                       r->name, r->rdata[3]);
        }
        if (algo == 1 && flags == 0 && salt_ok && iterations <= (long)ZONE_MAX_NSEC3_ITERATIONS) usable++;   /* select_nsec3_params() */
    }
    if (params > 0 && usable == 0) {
        kc_warning(t, DC_ZONE_NSEC3PARAM_UNUSABLE, "None of the %zu NSEC3PARAM RRs of zone '%s' is usable (Flags 0, hash algorithm 1, at most 150 iterations); the server "
                      "does not use NSEC3 for denial of existence\n", params, domain);
    }
    const nsec3_params_t *active = &arena->nsec3_active;
    if (active->param && !active->chain) {
        char sbuf[512];
        static const char hx[] = "0123456789abcdef";
        if (active->salt_len == 0) { sbuf[0] = '-'; sbuf[1] = '\0'; }
        else {
            for (uint8_t si = 0; si < active->salt_len; si++) { sbuf[si * 2] = hx[active->salt[si] >> 4]; sbuf[si * 2 + 1] = hx[active->salt[si] & 0x0f]; }
            sbuf[active->salt_len * 2] = '\0';
        }
        kc_warning(t, DC_ZONE_NSEC3_CHAIN_MISSING, "Zone '%s' has no NSEC3 RRs with the parameters of the NSEC3PARAM the server uses "
                      "(1 0 %u %s); the zone MUST contain a complete NSEC3 chain with these parameters (RFC 5155 section 4)\n",
                   domain, active->iterations, sbuf);
    }

    /* R3-Z1 (review of 2026-12-11): the chain each usable apex NSEC3PARAM selects, found once for all the chains; a scan of the arena for each chain (one per set of
     * parameters, and there is no limit to them) cost chains x records.  Without memory for the flags the scan of before runs for each chain. */
    bool *used = arena->nsec3_chain_count ? calloc(arena->nsec3_chain_count, sizeof(*used)) : NULL;
    for (size_t i = 0; used && i < arena->count; i++) {
        const dns_record_t *p = &arena->records[i];
        if (p->type_code != 51 || !domain_names_match_ci(p->name, domain)) continue;
        if (p->generic_data) {
            if (p->generic_len < 5 || p->generic_data[1] != 0) continue;
        } else {
            if (p->rdata_count < 4 || strtol(p->rdata[1], NULL, 10) != 0) continue; // RFC 5155 §4.1.2: 無視される NSEC3PARAM
        }
        const nsec3_chain_t *pc = zone_find_nsec3_chain(arena, p);
        if (pc >= arena->nsec3_chains && pc < arena->nsec3_chains + arena->nsec3_chain_count) used[pc - arena->nsec3_chains] = true;
    }
    for (size_t c = 0; c < arena->nsec3_chain_count; c++) {
        const nsec3_chain_t *ch = &arena->nsec3_chains[c];
        size_t optout = 0, reserved = 0;
        for (size_t k = 0; k < ch->count; k++) {
            const dns_record_t *nr = ch->entries[k].rec;
            long flags = (nr->generic_data && nr->generic_len >= 2) ? (long)nr->generic_data[1] : strtol(nr->rdata[1], NULL, 10);
            if (flags & 0x01) optout++;
            if (flags & ~0x01) reserved++;
        }
        bool matched = used ? used[c] : false;
        for (size_t i = 0; !used && i < arena->count && !matched; i++) {
            const dns_record_t *p = &arena->records[i];
            if (p->type_code != 51 || !domain_names_match_ci(p->name, domain)) continue;
            if (p->generic_data) {
                if (p->generic_len < 5 || p->generic_data[1] != 0) continue;
            } else {
                if (p->rdata_count < 4 || strtol(p->rdata[1], NULL, 10) != 0) continue; // RFC 5155 §4.1.2: 無視される NSEC3PARAM
            }
            matched = zone_find_nsec3_chain(arena, p) == ch;
        }
        const char *salt = kc_salt_text(ch->salt);
        if (ch->algorithm != 1) {
            kc_warning(t, DC_ZONE_NSEC3_HASH_ALGORITHM, "NSEC3 chain (hash algorithm %u, iterations %u, salt %s; %zu RRs) in zone '%s': only hash "
                          "algorithm 1 (SHA-1) is defined (RFC 5155 section 3.1.1)\n",
                       ch->algorithm, ch->iterations, salt, ch->count, domain);
        }
        if (reserved > 0) {
            kc_warning(t, DC_ZONE_NSEC3_FLAGS_RESERVED, "%zu NSEC3 RR(s) of the chain (iterations %u, salt %s) in zone '%s' have reserved Flags bits "
                          "set; only bit 0 (opt-out) is defined (RFC 5155 section 3.1.2)\n",
                       reserved, ch->iterations, salt, domain);
        }
        if (optout > 0) {
            kc_warning(t, DC_ZONE_NSEC3_OPT_OUT, "NSEC3 opt-out is set on %zu RR(s) of the chain (iterations %u, salt %s) in zone '%s'; "
                          "RFC 9276 section 3.1 recommends opt-out only for very large, sparsely signed zones\n",
                       optout, ch->iterations, salt, domain);
        }
        if (ch->iterations > 100) {   /* a warning: BIND 9.20 loads the zone */
            kc_warning(t, DC_ZONE_NSEC3_ITERATIONS_HIGH, "NSEC3 chain (iterations %u, salt %s; %zu RRs) in zone '%s': iterations value is excessively "
                          "high and may cause severe performance/DoS issues%s\n", ch->iterations, salt, ch->count, domain,
                       ch->iterations > ZONE_MAX_NSEC3_ITERATIONS ? "; above 150 (RFC 9276 section 3.2) the server does not use this chain for "
                                                                   "denial of existence" : "");
        } else if (ch->iterations != 0) {
            kc_warning(t, DC_ZONE_NSEC3_ITERATIONS, "NSEC3 chain (iterations %u, salt %s; %zu RRs) in zone '%s': the iteration count MUST be 0 "
                          "(RFC 9276 section 3.1)\n", ch->iterations, salt, ch->count, domain);
        }
        if (kc_has_salt(ch->salt)) {
            kc_warning(t, DC_ZONE_NSEC3_SALT, "NSEC3 chain (iterations %u, salt %s; %zu RRs) in zone '%s' uses a salt; operators SHOULD NOT "
                          "use a salt (RFC 9276 section 3.1)\n", ch->iterations, salt, ch->count, domain);
        }
        if (!matched) {
            kc_warning(t, DC_ZONE_NSEC3_CHAIN_ORPHAN, "NSEC3 chain (hash algorithm %u, iterations %u, salt %s; %zu RRs) in zone '%s' matches no "
                          "NSEC3PARAM with Flags 0 at the apex; the server does not use it (RFC 5155 section 4)\n",
                       ch->algorithm, ch->iterations, salt, ch->count, domain);
        }
    }
    free(used);
}

/* ---- 0.7 review: the NSEC chain (RFC 4034 section 4, RFC 4035 section 2.3) ---- */

static bool lint_is_dname(const dns_record_t *r, const void *ctx) { (void)ctx; return r->type_code == 39; }

/* what a name is for the NSEC chain: 0 authoritative data, 1 a delegation point (dns_zone_cut.h), 2 occluded (below a delegation
 * or a DNAME: no NSEC belongs there, RFC 4035 2.3 / RFC 6672 2.3), 3 outside the zone */
/* R3-Z1 (review of 2026-12-11): the answers "is there an NS / a DNAME at this name" are remembered per name (one memo for each question): the apex is asked
 * for every name of the zone, and the names above them each time, and a chain walk of the apex (N TXT there) is N steps. */
typedef struct { lint_memo_t ns, dname; } lint_kind_t;

static int lint_nsec_name_kind(const zone_arena_t *a, const char *domain, const char *name, lint_kind_t *k) {
    if (!is_subdomain_of(name, domain)) return 3;
    const bool apex = domain_names_match_ci(name, domain);
    if (!apex && lint_memo_first(&k->dname, a, domain, lint_is_dname) >= 0) return 2;
    for (const char *anc = strchr_unescaped(name, '.'); !apex && anc && anc[1]; anc = strchr_unescaped(anc + 1, '.')) {
        const char *up = anc + 1;
        if (domain_names_match_ci(up, domain) || !is_strict_subdomain_of(up, domain)) break;
        if (lint_memo_first(&k->ns, a, up, lint_is_cut) >= 0 || lint_memo_first(&k->dname, a, up, lint_is_dname) >= 0) return 2;
    }
    return (!apex && lint_memo_first(&k->ns, a, name, lint_is_cut) >= 0) ? 1 : 0;
}

/* A set of RR types: the type bitmap of an NSEC can name any of the 65536 codes (RFC 4034 section 4.1.2), so no fixed-size list (a name used to
 * be cut at 256 types, H5-2).  bits answers "is it in", v keeps the order of arrival (and what lint_tset_clear() has to reset). */
typedef struct {
    uint8_t *bits;       /* 8192 bytes */
    uint16_t *v;
    size_t n, cap;
} lint_tset_t;

static bool lint_tset_init(lint_tset_t *s) {
    memset(s, 0, sizeof(*s));
    s->bits = calloc(65536 / 8, 1);
    return s->bits != NULL;
}

static void lint_tset_free(lint_tset_t *s) {
    free(s->bits);
    free(s->v);
    memset(s, 0, sizeof(*s));
}

static bool lint_tset_has(const lint_tset_t *s, uint16_t ty) { return (s->bits[ty >> 3] >> (ty & 7)) & 1; }

/* false: out of memory */
static bool lint_tset_add(lint_tset_t *s, uint16_t ty) {
    if (lint_tset_has(s, ty)) return true;
    if (s->n == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 64;
        uint16_t *nv = realloc(s->v, cap * sizeof(*nv));
        if (!nv) return false;
        s->v = nv;
        s->cap = cap;
    }
    s->v[s->n++] = ty;
    s->bits[ty >> 3] |= (uint8_t)(1u << (ty & 7));
    return true;
}

static void lint_tset_clear(lint_tset_t *s) {
    for (size_t i = 0; i < s->n; i++) s->bits[s->v[i] >> 3] = 0;   /* (the other types of that byte are in v too) */
    s->n = 0;
}

/* the types the NSEC of `name` must list (RFC 4034 4.1.2): every type at the name, the NSEC and its RRSIGs included; at a delegation point
 * only what the parent has there, NSEC and RRSIG (the rest is glue or occluded, RFC 4035 2.3; zone_cut_holds()).  false: out of memory */
static bool lint_nsec_types_at(const zone_arena_t *a, const char *name, bool cut, lint_tset_t *out) {
    lint_iter_t it;
    lint_iter_init(&it, a, name);
    for (long j; (j = lint_iter_next(&it)) >= 0; ) {
        const uint16_t ty = a->records[j].type_code;
        if (ty == 0 || (cut && !zone_cut_holds(ty))) continue;
        if (!lint_tset_add(out, ty)) return false;
    }
    return true;
}

/* the types of a that are not in b, by name into out (cut at cap, which is only the text); returns how many there are */
static size_t lint_type_diff(const lint_tset_t *a, const lint_tset_t *b, char *out, size_t cap) {
    size_t o = 0, n = 0;
    out[0] = '\0';
    for (size_t i = 0; i < a->n; i++) {
        if (lint_tset_has(b, a->v[i])) continue;
        if (o + 16 < cap) {
            char tb[24];
            const char *tn = format_type_name(a->v[i], tb, sizeof(tb));
            o += (size_t)snprintf(out + o, cap - o, "%s%s", n ? " " : "", tn);
        }
        n++;
    }
    return n;
}

/* The chain of a zone that has NSEC records: one NSEC per name with authoritative data and per delegation point, none elsewhere
 * (RFC 4035 2.3); in canonical order (RFC 4034 6.1) each names the next, and the last names the apex (RFC 4034 4.1.1); the type bitmap lists the
 * types at its owner (RFC 4034 4.1.2).  The RFCs say MUST; these are warnings all the same: the server serves such a zone as it is (its
 * denials are then wrong for the names concerned), and named-checkzone does not look at the chain (dnssec-verify does). */
static void lint_nsec(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    if (arena->nsec_count == 0 || !arena->nsec_records) return;
    dns_record_t **nv = arena->nsec_records;                    /* sorted by owner in canonical order (build_zone_index()) */
    lint_kind_t kd = {{0}, {0}};
    size_t *chain = malloc(arena->nsec_count * sizeof(*chain));
    if (!chain) {
        kc_error(t, DC_INTERNAL_OOM, "out of memory while checking the NSEC chain of zone '%s'\n", domain);
        return;
    }
    size_t nc = 0;
    for (size_t i = 0; i < arena->nsec_count; i++) {
        const dns_record_t *r = nv[i];
        if (i > 0 && compare_canonical_name(r->name, nv[i - 1]->name) == 0) {
            kc_warning(t, DC_ZONE_NSEC_DUPLICATE, "Name '%s' in zone '%s' has more than one NSEC record; a name has one NSEC (RFC 4035 section 2.3)\n", r->name, domain);
            continue;
        }
        const int kind = lint_nsec_name_kind(arena, domain, r->name, &kd);
        if (kind >= 2) {
            kc_warning(t, DC_ZONE_NSEC_NOT_AUTHORITATIVE, "NSEC record at '%s' in zone '%s': the name is %s, where no NSEC belongs (RFC 4035 section 2.3)\n", r->name, domain,
                       kind == 2 ? "below a delegation or a DNAME" : "outside the zone");
            continue;
        }
        chain[nc++] = i;
    }
    /* the next names, and the closure at the apex */
    for (size_t k = 0; k < nc; k++) {
        const dns_record_t *r = nv[chain[k]];
        if (r->generic_data) continue;
        const char *next = r->rdata_count >= 1 ? r->rdata[0] : NULL;
        const char *want = k + 1 < nc ? nv[chain[k + 1]]->name : domain;
        if (next && domain_names_match_ci(next, want)) continue;
        if (k + 1 == nc)
            kc_warning(t, DC_ZONE_NSEC_NOT_CLOSED, "The NSEC chain of zone '%s' is not closed: the last NSEC (at '%s') names '%s', not the apex (RFC 4034 section 4.1.1)\n", domain, r->name,
                       next ? next : "");
        else
            kc_warning(t, DC_ZONE_NSEC_NEXT, "NSEC record at '%s' in zone '%s' names '%s' as the next name; the next owner of the chain in canonical order is '%s' (RFC 4034 sections 4.1.1, 6.1)\n",
                       r->name, domain, next ? next : "", want);
    }
    /* the gaps: a name with authoritative data, or a delegation point, without an NSEC */
    for (size_t i = 0; i < arena->sorted_unique_count; i++) {
        const char *name = arena->sorted_unique_names[i];
        if (lint_nsec_name_kind(arena, domain, name, &kd) >= 2) continue;
        bool found = false;
        size_t lo = 0, hi = nc;
        while (lo < hi && !found) {
            const size_t mid = lo + (hi - lo) / 2;
            const int c = compare_canonical_name(nv[chain[mid]]->name, name);
            if (c == 0) found = true;
            else if (c < 0) lo = mid + 1;
            else hi = mid;
        }
        if (!found)
            kc_warning(t, DC_ZONE_NSEC_MISSING, "Name '%s' in zone '%s' has %s but no NSEC record; the zone has an NSEC chain, which must cover it (RFC 4035 section 2.3)\n", name, domain,
                       lint_nsec_name_kind(arena, domain, name, &kd) == 1 ? "a delegation" : "authoritative data");
    }
    /* the type bitmaps */
    lint_tset_t have = {0}, listed = {0};      /* (both are freed when the first cannot be made) */
    if (!lint_tset_init(&have) || !lint_tset_init(&listed)) {
        lint_tset_free(&have);
        lint_tset_free(&listed);
        free(chain);
        lint_memo_free(&kd.ns);
        lint_memo_free(&kd.dname);
        kc_error(t, DC_INTERNAL_OOM, "out of memory while checking the NSEC chain of zone '%s'\n", domain);
        return;
    }
    for (size_t k = 0; k < nc; k++) {
        const dns_record_t *r = nv[chain[k]];
        if (r->generic_data) continue;
        bool ok = lint_nsec_types_at(arena, r->name, lint_nsec_name_kind(arena, domain, r->name, &kd) == 1, &have);
        for (int f = 1; ok && f < r->rdata_count; f++) {
            const uint16_t ty = get_type_code(r->rdata[f]);
            if (ty) ok = lint_tset_add(&listed, ty);
        }
        if (!ok) {
            kc_error(t, DC_INTERNAL_OOM, "out of memory while checking the NSEC chain of zone '%s'\n", domain);
            break;
        }
        char ms[512], es[512];
        const size_t nm = lint_type_diff(&have, &listed, ms, sizeof(ms));
        const size_t ne = lint_type_diff(&listed, &have, es, sizeof(es));
        lint_tset_clear(&have);
        lint_tset_clear(&listed);
        if (nm == 0 && ne == 0) continue;
        kc_warning(t, DC_ZONE_NSEC_BITMAP, "The type bitmap of the NSEC record at '%s' in zone '%s' does not match the types there:%s%s%s%s (RFC 4034 section 4.1.2)\n", r->name, domain,
                   nm ? " not listed: " : "", ms, ne ? (nm ? "; listed but not there: " : " listed but not there: ") : "", es);
    }
    lint_tset_free(&have);
    lint_tset_free(&listed);
    free(chain);
    lint_memo_free(&kd.ns);
    lint_memo_free(&kd.dname);
}

/* ---- 0.7 review: the SOA timers (RFC 1035 3.3.13, RFC 1912 2.2, RFC 2308 5) ----
 * Warnings: the values work, but not as a secondary needs them.  RFC 1912 2.2: the retry interval is "some fraction of the refresh interval",
 * and the expire time "must be greater than the minimum and retry intervals"; a zone whose expire is shorter than refresh + retry expires on a
 * secondary that misses one refresh and its retry.  The minimum: RFC 1912 2.2 (written before RFC 2308) calls 1-5 days typical, RFC 2308 4 made it
 * the TTL of negative answers, which live min(SOA MINIMUM, SOA TTL) (RFC 2308 5); resolvers cap that (BIND 9.20 max-ncache-ttl: 3 hours by default,
 * "cannot exceed 7 days and is silently truncated").  So the warning is for a negative TTL above 7 days: none of the sources calls it sane, and no
 * resolver keeps it.  (A day, RFC 2308 5's "problematic" for a resolver default, would warn on zones RFC 1912 calls typical.) */
#define LINT_SOA_NEG_TTL_MAX 604800u
static void lint_soa_timers(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    lint_iter_t it;
    lint_iter_init(&it, arena, domain);
    for (long j; (j = lint_iter_next(&it)) >= 0; ) {
        const dns_record_t *r = &arena->records[j];
        if (r->type_code != 6 || r->rdata_count < 7) continue;
        uint32_t refresh, retry, expire, minimum;
        if (!parse_ttl_strict(r->rdata[3], UINT32_MAX, &refresh) || !parse_ttl_strict(r->rdata[4], UINT32_MAX, &retry) ||
            !parse_ttl_strict(r->rdata[5], UINT32_MAX, &expire) || !parse_ttl_strict(r->rdata[6], UINT32_MAX, &minimum))
            continue;                                            /* (the parser judged the fields) */
        if (retry > refresh)
            kc_warning(t, DC_ZONE_SOA_RETRY, "SOA of zone '%s': the retry interval %u is longer than the refresh interval %u; retry is a fraction of refresh (RFC 1912 section 2.2)\n",
                       domain, retry, refresh);
        if ((uint64_t)expire < (uint64_t)refresh + retry)
            kc_warning(t, DC_ZONE_SOA_EXPIRE, "SOA of zone '%s': the expire time %u is shorter than refresh + retry (%u + %u); a secondary that misses one refresh expires the zone "
                       "before it retries (RFC 1912 section 2.2)\n", domain, expire, refresh, retry);
        else if (expire <= minimum)
            kc_warning(t, DC_ZONE_SOA_EXPIRE, "SOA of zone '%s': the expire time %u is not greater than the minimum %u (RFC 1912 section 2.2)\n", domain, expire, minimum);
        const uint32_t neg = r->ttl_value < minimum ? r->ttl_value : minimum;       /* (RFC 2308 section 5: min(SOA TTL, MINIMUM)) */
        if (neg > LINT_SOA_NEG_TTL_MAX)
            kc_warning(t, DC_ZONE_SOA_MINIMUM, "SOA of zone '%s': the TTL of negative answers is %u (min(SOA TTL %u, minimum %u), RFC 2308 section 5), over 7 days; resolvers "
                       "keep it 7 days at most (BIND max-ncache-ttl) and RFC 1912 section 2.2 calls 1-5 days typical\n", domain, neg, r->ttl_value, minimum);
    }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* checks on a whole parsed zone (called by karicheck zone and karidns-dbloader --check)                          */
/* ------------------------------------------------------------------------------------------------------------- */


void zone_lint_ttl(const zone_arena_t *arena_in, const char *what, kc_tally_t *t) {
    const zone_arena_t *arena = arena_in;
    if (arena->count > 0) {
        /* review Z L14: without the buffer the TTLs were not checked and nothing said so: an error now, as the other checks report theirs */
        dns_record_t **sorted = LINT_TEST_NOMEM() || arena->count > SIZE_MAX / sizeof(dns_record_t *) ? NULL : malloc(sizeof(dns_record_t *) * arena->count);
        if (!sorted) kc_error(t, DC_INTERNAL_OOM, "out of memory while checking the TTLs of the RRsets in the %s: they were not checked\n", what);
        if (sorted) {
            for (size_t k = 0; k < arena->count; k++) sorted[k] = &arena->records[k];
            qsort(sorted, arena->count, sizeof(dns_record_t *), cmp_rec_by_name_type);
            /* B8t-2: the TTLs of an RRset are harmonized (lowest wins) among the RRs that have the same visibility only (location, time
             * stamp, tag); an RR that only some clients see keeps its TTL, so an unrestricted RR and a restricted RR of one name and type
             * with different TTLs make a client that sees both get an RRset with differing TTLs (tinydns serves them that way). */
            for (size_t k = 0; k < arena->count;) {
                size_t e = k + 1;
                while (e < arena->count && sorted[e]->name && sorted[k]->name && sorted[e]->type_code == sorted[k]->type_code &&
                       domain_names_match_ci(sorted[e]->name, sorted[k]->name))
                    e++;
                if (!sorted[k]->name || sorted[k]->type_code == 46 || e - k < 2) {
                    k = e;
                    continue;
                }
                /* review Z-6: the pairs of the first 64 RRs only were compared (O(n^2)), so a larger RRset was not checked past them.  Now the
                 * RRset is sorted by visibility and TTL and read once: a group of one visibility whose first and last TTL differ, and the
                 * lowest and highest TTL of the unrestricted and of the restricted RRs. */
                qsort(sorted + k, e - k, sizeof(dns_record_t *), cmp_rec_by_visibility_ttl);
                bool warned_norm = false;
                bool have_u = false, have_r = false;
                uint32_t umin = 0, umax = 0, rmin = 0, rmax = 0;
                for (size_t g = k; g < e;) {
                    size_t ge = g + 1;
                    while (ge < e && dns_record_same_visibility(sorted[g], sorted[ge])) ge++;
                    uint32_t lo = sorted[g]->ttl_value, hi = sorted[ge - 1]->ttl_value;
                    if (lo != hi && !warned_norm) {
                        warned_norm = true;
                        kc_warning(t, DC_ZONE_TTL_INCONSISTENT,
                            "RRset '%s' type %d has inconsistent TTLs (%u vs %u) in the source "
                            "%s; RFC 2181 §5.2 requires all RRs in an RRset to share the same TTL. "
                            "KariDNS will normalize this to the minimum value at load time, "
                            "but the %s should be corrected.\n",
                            sorted[g]->name, sorted[g]->type_code, lo, hi, what, what);
                    }
                    bool restricted = dns_record_is_restricted(sorted[g]);
                    bool *have = restricted ? &have_r : &have_u;
                    uint32_t *mn = restricted ? &rmin : &umin, *mx = restricted ? &rmax : &umax;
                    if (!*have || lo < *mn) *mn = lo;
                    if (!*have || hi > *mx) *mx = hi;
                    *have = true;
                    g = ge;
                }
                if (have_u && have_r && !(umin == umax && rmin == rmax && umin == rmin)) {
                    /* an unrestricted and a restricted TTL that differ */
                    uint32_t u = umin != rmin ? umin : (umax != umin ? umax : umin), r = umin != rmin ? rmin : (umax != umin ? rmin : rmax);
                    kc_warning(t, DC_ZONE_TTL_INCONSISTENT_VISIBILITY,
                        "RRset '%s' type %d: an RR that every client sees and an RR with a location, time stamp or tag have "
                        "different TTLs (%u vs %u). A client that sees both gets an RRset with differing TTLs (RFC 2181 §5.2); "
                        "KariDNS keeps the TTL written on each RR, as tinydns does.\n",
                        sorted[k]->name, sorted[k]->type_code, u, r);
                }
                k = e;
            }
            free(sorted);
        }
    }
}

/* a record and the type its signature covers (RRSIG; 0 for the other types): BIND keeps the RRSIG records of one owner as an RRset for each covered
 * type (lib/dns/master.c; RFC 2181 section 5.2 and RFC 4034 section 3).  SIG is a plain type, one RRset at its owner (BIND 9.20.32) */
typedef struct { const dns_record_t *r; uint16_t covers; } lint_rrset_ref_t;

static uint16_t lint_covered_type(const dns_record_t *r) {
    if (r->type_code != 46) return 0;
    if (r->generic_data) return r->generic_len >= 2 ? (uint16_t)((r->generic_data[0] << 8) | r->generic_data[1]) : 0;
    return r->rdata_count >= 1 && r->rdata[0] ? get_type_code(r->rdata[0]) : 0;
}

static int lint_rrset_cmp(const lint_rrset_ref_t *a, const lint_rrset_ref_t *b) {
    const dns_record_t *ra = a->r, *rb = b->r;
    const int c = cmp_rec_by_name_type(&ra, &rb);
    return c != 0 ? c : (a->covers > b->covers) - (a->covers < b->covers);
}

/* by RRset, then by place in the file (the records are in one array) */
static int lint_rrset_place_cmp(const void *pa, const void *pb) {
    const lint_rrset_ref_t *a = pa, *b = pb;
    const int c = lint_rrset_cmp(a, b);
    return c != 0 ? c : (a->r > b->r) - (a->r < b->r);
}

long zone_lint_max_ttl(const zone_arena_t *arena, uint32_t max) {
    size_t above = 0;
    for (size_t i = 0; i < arena->count; i++) above += arena->records[i].name && arena->records[i].ttl_value > max;
    if (above == 0) return -1;
    lint_rrset_ref_t *sorted = LINT_TEST_NOMEM() ? NULL : calloc(arena->count, sizeof(*sorted));
    if (!sorted) return -2;
    size_t n = 0;
    for (size_t i = 0; i < arena->count; i++) {
        if (!arena->records[i].name) continue;
        sorted[n].r = &arena->records[i];
        sorted[n++].covers = lint_covered_type(&arena->records[i]);
    }
    qsort(sorted, n, sizeof(*sorted), lint_rrset_place_cmp);
    long found = -1;
    for (size_t k = 0; k < n; k++) {
        if (k > 0 && lint_rrset_cmp(&sorted[k - 1], &sorted[k]) == 0) continue;   /* (not the first of its RRset) */
        const long i = (long)(sorted[k].r - arena->records);
        if (sorted[k].r->ttl_value > max && (found < 0 || i < found)) found = i;
    }
    free(sorted);
    return found;
}

/* ---- Delegation Types (draft-ietf-dnsop-delext-14, draft-ietf-deleg-13; dns_deleg.h, dns_zone_cut.h) ---- */

static bool lint_is_type(const dns_record_t *r, const void *ctx) { return r->type_code == *(const uint16_t *)ctx; }

/* the RRset of this type at the name has an RRSIG */
static bool lint_has_rrsig(const zone_arena_t *a, const char *name, uint16_t type) {
    lint_iter_t it;
    lint_iter_init(&it, a, name);
    for (long j; (j = lint_iter_next(&it)) >= 0; )
        if (a->records[j].type_code == 46 && lint_covered_type(&a->records[j]) == type) return true;
    return false;
}

/* does the type bitmap of the NSEC3 record that matches the name list the type?  true when there is no way to tell (no usable chain).  A name in an Opt-Out span has no NSEC3: false */
static bool lint_nsec3_lists(const zone_arena_t *a, const char *name, uint16_t type) {
    const nsec3_params_t *np = &a->nsec3_active;
    if (!np->param || !np->chain) return true;
    uint8_t wire[256], hash[20];
    const long wl = write_uncompressed_name_ext(wire, 0, sizeof(wire), name, true);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    const bool ok = md && wl > 0 && dns_nsec3_hash(md, wire, (size_t)wl, np->salt, np->salt_len, np->iterations, hash) == 0;
    EVP_MD_CTX_free(md);
    if (!ok) return true;
    char label[33];                                                       /* base32hex (RFC 5155 section 3.3) */
    if (dns_base32hex_encode(hash, sizeof(hash), label, sizeof(label)) != 32) return true;
    size_t lo = 0, hi = np->chain->count;                                 /* (the chain is in the order of the hashes, build_zone_index()) */
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        const nsec3_index_entry_t *e = &np->chain->entries[mid];
        if (strncasecmp(e->rec->name, label, 32) < 0) lo = mid + 1;
        else hi = mid;
    }
    if (lo == np->chain->count || strncasecmp(np->chain->entries[lo].rec->name, label, 32) != 0) return false;
    const dns_record_t *r = np->chain->entries[lo].rec;
    for (int f = 5; !r->generic_data && f < r->rdata_count; f++)
        if (get_type_code(r->rdata[f]) == type) return true;
    return r->generic_data != NULL;
}

static void lint_deleg(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    lint_kind_t kd = {{0}, {0}};
    bool have_dnskey = false, have_adt = false, any = false;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        const uint16_t ty = r->type_code;
        if (ty == 48 && r->name && domain_names_match_ci(r->name, domain)) {
            uint16_t flags = 0;
            have_dnskey = true;
            if (r->generic_data) flags = r->generic_len >= 2 ? (uint16_t)((r->generic_data[0] << 8) | r->generic_data[1]) : 0;
            else if (r->rdata_count >= 1) (void)parse_u16(r->rdata[0], &flags);
            if (flags & DNS_DNSKEY_FLAG_ADT) have_adt = true;
        }
    }
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        const uint16_t ty = r->type_code;
        if (!r->name || !(dns_type_is_delegation(ty) || dns_type_has_deleginfos(ty))) continue;
        const char *tn = r->type ? r->type : "DELEG";
        if (dns_type_has_deleginfos(ty) && r->generic_data) {
            const unsigned n = dns_deleg_lint(r->generic_data, r->generic_len, ty == DNS_TYPE_DELEG ? r->name : NULL);
            if (n & DNS_DELEG_L_COMBINATION)
                kc_error(t, DC_ZONE_DELEG_KEYS, "%s record '%s' has server keys that may not be together; resolvers do not use it (one of server-ipv4 and server-ipv6, server-name, include-delegparam; "
                         "draft-ietf-deleg section 3.4)\n", tn, r->name);
            if (n & DNS_DELEG_L_MANDATORY)
                kc_error(t, DC_ZONE_DELEG_KEYS, "%s record '%s': mandatory lists a key that the record does not have; resolvers do not use it (draft-ietf-deleg section 3.5)\n", tn, r->name);
            if (n & DNS_DELEG_L_BELOW)
                kc_error(t, DC_ZONE_DELEG_KEYS, "%s record '%s': a server-name or include-delegparam name is at or below the delegated name; resolvers do not use the record, there is no glue for it "
                         "(draft-ietf-deleg sections 3.4, 5.1.2)\n", tn, r->name);
            if (n & DNS_DELEG_L_NO_SERVER)
                kc_warning(t, DC_ZONE_DELEG_NO_SERVER, "%s record '%s' names no server (no server-ipv4, server-ipv6, server-name or include-delegparam; draft-ietf-deleg section 3.4)\n", tn, r->name);
        }
        if (!dns_type_is_delegation(ty) || lint_first_at(arena, r->name, SIZE_MAX, lint_is_type, &ty) != (long)i) continue;       /* (the rest is said once for an RRset) */
        const int kind = lint_nsec_name_kind(arena, domain, r->name, &kd);
        if (domain_names_match_ci(r->name, domain)) {
            kc_error(t, DC_ZONE_DELEG_PLACE, "%s record at the apex of zone '%s': a Delegation Type belongs to the zone above; it delegates nothing here (draft-ietf-deleg section 5)\n", tn, domain);
        } else if (r->name[0] == '*' && r->name[1] == '.') {
            kc_error(t, DC_ZONE_DELEG_PLACE, "%s record at the wildcard '%s': a wildcard MUST NOT have Delegation Types; it delegates nothing (draft-ietf-dnsop-delext section 4.4)\n", tn, r->name);
        } else if (kind == 0) {
            kc_error(t, DC_ZONE_DELEG_PLACE, "%s record '%s': there is no delegation at the name, and this Delegation Type makes none (draft-ietf-dnsop-delext sections 3.2, 3.3)\n", tn, r->name);
        } else if (kind == 1) {
            any = true;
            if (have_dnskey && (!lint_has_rrsig(arena, r->name, ty) || !lint_nsec3_lists(arena, r->name, ty)))
                kc_error(t, DC_ZONE_DELEG_UNSIGNED, "%s record '%s': the zone is signed, and this RRset has no RRSIG or is missing in the NSEC3 record of the name; sign the zone with a tool that knows "
                         "Delegation Types (draft-ietf-dnsop-delext section 6)\n", tn, r->name);
        }
    }
    if (any && have_dnskey && !have_adt)
        kc_warning(t, DC_ZONE_DELEG_ADT, "Zone '%s' is signed and has Delegation Types, but no DNSKEY with the ADT flag (0x0002): resolvers cannot see that somebody took DELEG out of a referral "
                   "(draft-ietf-dnsop-delext sections 6.1, 8.2; karidns-signzone keygen -f ADT)\n", domain);
    lint_memo_free(&kd.ns);
    lint_memo_free(&kd.dname);
}

/* B9a (design 3.6b): the notes about PowerDNS ALIAS and LUA records of a zone */
void zone_lint_pdns_types(const zone_arena_t *arena, const char *domain, kc_tally_t *t) {
    size_t n_alias = 0, n_lua = 0;
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        if (r->class_val != 1 && r->class_val != 0) continue;
        if (r->type_code == DNS_TYPE_PDNS_ALIAS) n_alias++;
        else if (r->type_code == DNS_TYPE_PDNS_LUA) n_lua++;
    }
    if (n_alias > 0)
        kc_info(t, DC_ZONE_ALIAS_PRESENT, "Zone '%s': %zu ALIAS record(s); A/AAAA at those names are NODATA unless an alias-resolver { } is configured for the zone (design 3.6b)\n",
                domain, n_alias);
    if (n_lua > 0)
        kc_warning(t, DC_ZONE_LUA_PRESENT, "Zone '%s': %zu LUA record(s) are kept for zone transfers and never answered (PowerDNS enable-lua-records=no behaviour; LUA records are not executed)\n",
                   domain, n_lua);
}

/* RFC 9432 section 4.1: a member node is one label directly below "zones.<catalog>" */
static bool lint_catalog_member(const dns_record_t *r, const char *suffix, size_t suffix_len) {
    if (r->type_code != 12 || r->generic_data || !r->name || r->rdata_count < 1 || !r->rdata[0]) return false;
    size_t nl = strlen(r->name);
    if (nl <= suffix_len || strcasecmp(r->name + nl - suffix_len, suffix) != 0) return false;
    for (size_t i = 0; i < nl - suffix_len; i++) {
        if (r->name[i] == '\\') { i++; continue; }
        if (r->name[i] == '.') return false;
    }
    return true;
}

/* RFC 9432 section 5.1: a catalog zone is broken when one member node has several PTR records, or when two member nodes name the same
 * zone; karidns refuses to process such a catalog zone (dns_catalog_zone.c), so karicheck says so too. */
static void lint_catalog_members(const char *domain, const zone_arena_t *arena, kc_tally_t *t) {
    char suffix[DNS_NAME_TEXT_SIZE + 16];
    snprintf(suffix, sizeof(suffix), ".zones.%s", domain);
    size_t sl = strlen(suffix), m = 0;
    for (size_t i = 0; i < arena->count; i++)
        if (lint_catalog_member(&arena->records[i], suffix, sl)) m++;
    if (m == 0) return;
    size_t cap = 16;
    while (cap < m * 2) cap <<= 1;
    long *tab = LINT_TEST_NOMEM() ? NULL : malloc(cap * sizeof(*tab));
    if (!tab) {                                 /* (review Z L14, the sibling: not a silent return as if checked) */
        kc_error(t, DC_INTERNAL_OOM, "out of memory while checking the member nodes of catalog zone '%s': they were not checked\n", domain);
        return;
    }
    for (size_t s = 0; s < cap; s++) tab[s] = -1;
    lint_memo_t pm = {0};      /* (R3-Z1: the first PTR of a name is asked once per name; the second walk below is only made for that first one) */
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        if (!lint_catalog_member(r, suffix, sl)) continue;
        if (lint_memo_first(&pm, arena, r->name, lint_is_ptr) == (long)i &&
            lint_at_from(arena, r->name, i + 1, SIZE_MAX, lint_is_ptr, NULL) >= 0)
            kc_error(t, DC_ZONE_CATALOG_MEMBER_PTRS, "Catalog zone '%s': member node '%s' has more than one PTR record (RFC 9432 section 5.1); the catalog zone is broken and karidns will not process it\n",
                     domain, r->name);
        size_t s = dns_name_hash_ci(r->rdata[0]) & (cap - 1);
        bool dup = false;
        for (; tab[s] >= 0; s = (s + 1) & (cap - 1)) {
            const dns_record_t *o = &arena->records[tab[s]];
            if (domain_names_match_ci(o->rdata[0], r->rdata[0]) && !domain_names_match_ci(o->name, r->name)) {
                kc_error(t, DC_ZONE_CATALOG_MEMBER_DUPLICATE, "Catalog zone '%s': the member nodes '%s' and '%s' name the same zone '%s' (RFC 9432 section 5.1); the catalog zone is broken and karidns will not process it\n",
                         domain, o->name, r->name, r->rdata[0]);
                dup = true;
                break;
            }
            if (domain_names_match_ci(o->rdata[0], r->rdata[0])) {   /* the same name and zone again: the entry is there (a zone listed N times at one name was N^2 probes) */
                dup = true;
                break;
            }
        }
        if (!dup) tab[s] = (long)i;
    }
    lint_memo_free(&pm);
    free(tab);
}

/* ---- the checks of BIND 9.20 named-checkzone (zone_lint_in_t.cz; lib/dns/zone.c integrity_checks(), zone_check_mx(), zone_check_srv(),
 * zone_check_glue(), zone_check_ns(), zone_check_dup(); bin/check/check-tool.c checkmx(), checksrv(), checkns()) ---- */

/* what a query for the address of a name finds */
typedef enum { LF_OUTSIDE, LF_DELEGATED, LF_DNAME, LF_CNAME, LF_ADDRESS, LF_NOTHING } lint_found_t;

typedef struct {
    const zone_arena_t *a;
    const char *domain;
    lint_kind_t kind;
    lint_memo_t any, cname, addr;          /* (own: the wildcard names are made in a buffer) */
    lint_memo_t spf_txt;
    const char **seen;                     /* what was reported or looked up: the name of a slot, and what for */
    uint8_t *seen_what;
    size_t seen_cap;
} lint_find_t;

/* the name owns a record or is an empty non-terminal */
static bool lint_name_exists(lint_find_t *f, const char *name) {
    if (lint_memo_first(&f->any, f->a, name, NULL) >= 0) return true;
    const size_t n = f->a->sorted_unique_names ? f->a->sorted_unique_count : 0;
    size_t lo = 0, hi = n;
    while (lo < hi) {                      /* the first name after this one in canonical order is below it when any is */
        const size_t mid = lo + (hi - lo) / 2;
        if (compare_canonical_name(f->a->sorted_unique_names[mid], name) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && is_subdomain_of(f->a->sorted_unique_names[lo], name);
}

/* *direct: the records are the name's own, not a wildcard's; *at: the DNAME or the delegation */
static lint_found_t lint_find(lint_find_t *f, const char *name, bool *direct, const char **at) {
    *direct = true;
    *at = NULL;
    if (!is_subdomain_of(name, f->domain)) return LF_OUTSIDE;
    lint_found_t above = LF_NOTHING;
    for (const char *p = name; p; p = lint_next_label(p)) {            /* the cut nearest to the apex is the one a query meets first */
        const bool apex = domain_names_match_ci(p, f->domain);
        if (p != name && lint_memo_first(&f->kind.dname, f->a, p, lint_is_dname) >= 0) { above = LF_DNAME; *at = p; }
        if (!apex && lint_memo_first(&f->kind.ns, f->a, p, lint_is_cut) >= 0) { above = LF_DELEGATED; *at = p; }
        if (apex) break;
    }
    if (above != LF_NOTHING) return above;
    char wild[1100];
    const char *own = name;
    if (!lint_name_exists(f, name)) {
        *direct = false;
        const char *enc = lint_next_label(name);                       /* the closest encloser (RFC 4592 section 3.3.1); the apex is one */
        while (enc && !domain_names_match_ci(enc, f->domain) && !lint_name_exists(f, enc)) enc = lint_next_label(enc);
        if (!enc || (size_t)snprintf(wild, sizeof(wild), "*.%s", enc) >= sizeof(wild)) return LF_NOTHING;
        own = wild;
    }
    if (lint_memo_first(&f->cname, f->a, own, lint_is_cname) >= 0) return LF_CNAME;
    return lint_memo_first(&f->addr, f->a, own, lint_is_address) >= 0 ? LF_ADDRESS : LF_NOTHING;
}

/* true the first time that `name` comes with `what`.  (The table has four slots for each record, and a record brings two names at most.) */
static bool lint_first_time(lint_find_t *f, const char *name, uint8_t what) {
    size_t s = (dns_name_hash_ci(name) * 31u + what) & (f->seen_cap - 1);
    for (; f->seen[s]; s = (s + 1) & (f->seen_cap - 1))
        if (f->seen_what[s] == what && domain_names_match_ci(f->seen[s], name)) return false;
    f->seen[s] = name;
    f->seen_what[s] = what;
    return true;
}

/* a TXT record of the form BIND takes for an SPF record (isspf()): the joined strings are "v=spf1", or start with it and a space */
static bool lint_is_spf_txt(const dns_record_t *r, const void *ctx) {
    (void)ctx;
    uint8_t rd[65535];
    const long len = r->type_code == 16 ? dns_record_canonical_rdata(r, rd, sizeof(rd)) : -1;
    char head[8] = "";
    size_t n = 0;
    for (long p = 0; p < len && n < 7; p += 1 + rd[p])
        for (long k = 1; k <= rd[p] && p + k < len && n < 7; k++) head[n++] = (char)rd[p + k];
    return n >= 6 && memcmp(head, "v=spf1", 6) == 0 && (n == 6 || head[6] == ' ');
}

/* the canonical name the resolver gave is another one than the name asked for */
static bool lint_is_alias(const zone_lint_addrs_t *ad, const char *name) {
    return ad->status == ZLA_FOUND && ad->canon[0] && !domain_names_match_ci(ad->canon, name);
}

/* checkmx(), checksrv(): the target of an MX or SRV record that the zone does not answer for.  Only an alias can be an error. */
static void lint_lookup_target(const zone_lint_in_t *in, const char *type, const char *owner, const char *target, uint8_t alias_sev, dns_diag_code_t alias_code, kc_tally_t *t) {
    zone_lint_addrs_t ad;
    memset(&ad, 0, sizeof(ad));
    in->cz->lookup(in->cz->lookup_ud, target, &ad);
    if (ad.status == ZLA_FAILED)
        kc_warning(t, DC_ZONE_LOOKUP_FAILED, "%s record '%s': the look-up of the target '%s' failed: %s\n", type, owner, target, ad.why);
    else if (ad.status == ZLA_NONE)
        kc_warning(t, DC_ZONE_TARGET_NO_ADDRESS, "%s record '%s': the target '%s' (outside the zone) has no A/AAAA record\n", type, owner, target);
    else if (lint_is_alias(&ad, target))
        kc_finding(t, alias_sev, 'W', alias_code, "%s record '%s' points to '%s' (outside the zone), which is an alias of '%s'\n", type, owner, target, ad.canon);
}

/* checkns(): the glue in the zone against the addresses that the resolver gives for the name server.  Warnings only, as in BIND. */
static void lint_lookup_glue(const zone_lint_in_t *in, const zone_arena_t *a, const char *owner, const char *target, kc_tally_t *t) {
    zone_lint_addrs_t ad;
    memset(&ad, 0, sizeof(ad));
    in->cz->lookup(in->cz->lookup_ud, target, &ad);
    if (ad.status == ZLA_FAILED) {
        kc_warning(t, DC_ZONE_LOOKUP_FAILED, "NS record '%s': the look-up of '%s' failed: %s\n", owner, target, ad.why);
        return;
    }
    if (ad.status == ZLA_NONE) {
        kc_warning(t, DC_ZONE_TARGET_NO_ADDRESS, "NS record '%s': '%s' has no A/AAAA record in the child zone\n", owner, target);
        return;
    }
    if (lint_is_alias(&ad, target)) kc_warning(t, DC_ZONE_CNAME_TARGET, "NS record '%s' points to '%s', which is an alias of '%s' in the child zone\n", owner, target, ad.canon);
    if (ad.more) return;                   /* (the list is not complete) */
    bool in_zone[ZONE_LINT_ADDRS_MAX] = { false };
    lint_iter_t it;
    lint_iter_init(&it, a, target);
    for (long j; (j = lint_iter_next(&it)) >= 0;) {
        const dns_record_t *g = &a->records[j];
        uint8_t b[16];
        char text[INET6_ADDRSTRLEN];
        if (!lint_is_address(g, NULL) || lint_address_octets(g, b) == 0 || !inet_ntop(g->type_code == 1 ? AF_INET : AF_INET6, b, text, sizeof(text))) continue;
        bool match = false;
        for (size_t k = 0; k < ad.n; k++) {
            if (ad.addr[k].v6 != (g->type_code == 28) || memcmp(ad.addr[k].a, b, ad.addr[k].v6 ? 16 : 4) != 0) continue;
            in_zone[k] = match = true;
        }
        if (!match) kc_warning(t, DC_ZONE_GLUE_MISMATCH, "NS record '%s': the glue %s %s of '%s' is not an address of it in the child zone\n", owner, g->type_code == 1 ? "A" : "AAAA", text, target);
    }
    for (size_t k = 0; k < ad.n; k++) {
        char text[INET6_ADDRSTRLEN];
        if (in_zone[k] || !inet_ntop(ad.addr[k].v6 ? AF_INET6 : AF_INET, ad.addr[k].a, text, sizeof(text))) continue;
        kc_warning(t, DC_ZONE_GLUE_MISMATCH, "NS record '%s': '%s' has the address %s in the child zone, which is not in the glue\n", owner, target, text);
    }
}

enum { LS_APEX_NS = 1, LS_GLUE, LS_ADDRESS, LS_LOOKUP_MX, LS_LOOKUP_SRV, LS_LOOKUP_NS, LS_SPF, LS_DS };

/* an NS record of the apex (its target needs an address, also with -i none) or of a delegation (glue; skip: -i none) */
static void lint_checkzone_ns(const zone_lint_in_t *in, lint_find_t *f, const dns_record_t *r, bool skip, kc_tally_t *t) {
    const char *target = r->rdata[0], *at;
    bool direct;
    const bool apex = domain_names_match_ci(r->name, in->domain);
    if (!is_subdomain_of(target, in->domain) || (skip && !apex)) return;
    if (lint_memo_first(&f->cname, f->a, target, lint_is_cname) >= 0) return;          /* (lint_cname_targets() reports it) */
    const lint_found_t found = lint_find(f, target, &direct, &at);
    const bool glue = lint_memo_first(&f->addr, f->a, target, lint_is_address) >= 0;
    if (apex) {
        if (!glue && found != LF_ADDRESS && lint_first_time(f, target, LS_APEX_NS))
            kc_error(t, DC_ZONE_NS_NO_ADDRESS, "NS target '%s' of the apex of zone '%s' has no A/AAAA record\n", target, in->domain);
        return;
    }
    if (found == LF_ADDRESS) return;
    if (found == LF_CNAME || found == LF_DNAME) {
        if (lint_first_time(f, target, LS_GLUE))
            kc_warning(t, DC_ZONE_CNAME_TARGET, "NS record '%s' points to '%s', which is an alias (%s%s)\n", r->name, target, at ? "below the DNAME " : "of a wildcard CNAME", at ? at : "");
        return;
    }
    if (!glue) {
        if (found == LF_DELEGATED && in->cz->no_sibling && !is_subdomain_of(target, r->name)) return;
        if (lint_first_time(f, target, LS_GLUE))
            kc_warning(t, DC_ZONE_GLUE_MISSING, "In-bailiwick NS target '%s' of delegation '%s' lacks A/AAAA glue record in zone '%s'\n", target, r->name, in->domain);
    }
    if (found == LF_DELEGATED && in->cz->lookup && lint_first_time(f, target, LS_LOOKUP_NS)) lint_lookup_glue(in, f->a, r->name, target, t);
}

/* the target of an MX or SRV record (skip: check-integrity no in karidns.conf, which leaves the addresses out but not the aliases) */
static void lint_checkzone_target(const zone_lint_in_t *in, lint_find_t *f, const dns_record_t *r, bool skip, kc_tally_t *t) {
    const bool mx = r->type_code == 15;
    const char *target = r->rdata[mx ? 1 : 3], *type = mx ? "MX" : "SRV", *rfc = mx ? "RFC 2181 section 10.3" : "RFC 2782", *at;
    const uint8_t alias_sev = lint_sev(in, mx ? ZC_MX_CNAME : ZC_SRV_CNAME);
    const dns_diag_code_t alias_code = mx ? DC_ZONE_CNAME_TARGET : DC_ZONE_SRV_CNAME;
    bool direct;
    if (strcmp(target, ".") == 0) return;                                              /* no service (RFC 7505, RFC 2782) */
    switch (lint_find(f, target, &direct, &at)) {
    case LF_OUTSIDE: case LF_DELEGATED:
        if (!skip && in->cz->lookup && lint_first_time(f, target, mx ? LS_LOOKUP_MX : LS_LOOKUP_SRV)) lint_lookup_target(in, type, r->name, target, alias_sev, alias_code, t);
        break;
    case LF_CNAME:   /* (without -M an MX target that is a CNAME is an error, as with karidns.conf; what only this look-up finds is a warning) */
        kc_finding(t, alias_sev, mx && direct ? 'E' : 'W', alias_code, "%s record '%s' points to CNAME target '%s' (%s)\n", type, r->name, target, rfc);
        break;
    case LF_DNAME:
        kc_finding(t, alias_sev, 'W', alias_code, "%s record '%s' points to '%s', which is below the DNAME '%s' (%s)\n", type, r->name, target, at, rfc);
        break;
    case LF_NOTHING:
        if (!skip && lint_first_time(f, target, LS_ADDRESS))
            kc_finding(t, mx && in->cz->mx_address && lint_sev(in, ZC_MX) == CHK_FAIL ? CHK_FAIL : CHK_WARN, 'W', DC_ZONE_TARGET_NO_ADDRESS, "In-bailiwick %s target '%s' has no A/AAAA record in zone '%s'\n", type, target,
                       in->domain);
        break;
    case LF_ADDRESS: break;
    }
}

/* the integrity checks (-i), and -M, -S and -T, which are part of them in BIND: those that zone_lint_in_t.cz asks for */
static void lint_checkzone_integrity(const zone_lint_in_t *in, const zone_arena_t *arena, kc_tally_t *t) {
    const zone_lint_checkzone_t *cz = in->cz;
    if (!cz->ns_targets && !cz->mx_targets && !cz->srv_targets && cz->ds == CHK_IGNORE && cz->spf == CHK_IGNORE) return;
    const bool skip = lint_sev(in, ZC_INTEGRITY) == CHK_IGNORE;
    lint_find_t f;
    memset(&f, 0, sizeof(f));
    f.a = arena;
    f.domain = in->domain;
    f.any.own = f.cname.own = f.addr.own = true;
    f.seen_cap = 64;
    while (f.seen_cap < arena->count * 4) f.seen_cap <<= 1;
    f.seen = LINT_TEST_NOMEM() ? NULL : calloc(f.seen_cap, sizeof(*f.seen));
    f.seen_what = f.seen ? calloc(f.seen_cap, 1) : NULL;
    if (!f.seen_what) kc_error(t, DC_INTERNAL_OOM, "out of memory while checking the glue of zone '%s'\n", in->domain);
    for (size_t i = 0; f.seen_what && i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        const uint16_t tc = r->type_code;
        if (!r->name || (tc != 2 && tc != 15 && tc != 33 && tc != 43 && tc != 99)) continue;
        const int kind = lint_nsec_name_kind(arena, in->domain, r->name, &f.kind);
        if (tc == 2 && cz->ns_targets && kind <= 1 && r->rdata_count >= 1 && r->rdata[0]) lint_checkzone_ns(in, &f, r, skip, t);
        if (kind != 0 || cz->no_integrity) continue;                                    /* (only NS and DS belong at a delegation, nothing below it) */
        if ((tc == 15 && cz->mx_targets && r->rdata_count >= 2 && r->rdata[1]) || (tc == 33 && cz->srv_targets && r->rdata_count >= 4 && r->rdata[3])) lint_checkzone_target(in, &f, r, skip, t);
        if (tc == 43 && cz->ds != CHK_IGNORE && lint_first_time(&f, r->name, LS_DS))
            kc_finding(t, cz->ds, 'W', DC_ZONE_CUT_DATA, "DS record '%s' is not at a delegation point\n", r->name);
        if (tc == 99 && cz->spf != CHK_IGNORE && lint_first_time(&f, r->name, LS_SPF) && lint_memo_first(&f.spf_txt, arena, r->name, lint_is_spf_txt) < 0)
            kc_finding(t, cz->spf, 'W', DC_ZONE_SPF_NO_TXT, "'%s' has an SPF record (type 99) but no TXT record that starts with v=spf1; only the TXT record is used (RFC 7208 section 3.1)\n", r->name);
    }
    lint_memo_free(&f.kind.ns);
    lint_memo_free(&f.kind.dname);
    lint_memo_free(&f.any);
    lint_memo_free(&f.cname);
    lint_memo_free(&f.addr);
    lint_memo_free(&f.spf_txt);
    free(f.seen);
    free(f.seen_what);
}

/* the wire form of the RDATA of a type with a name whose case DNSSEC keeps (RFC 6840 section 5.1, and the types that RFC 4034 section 6.2 does not
 * list): *from = where the first name starts, *names = how many there are at most.  Records of other types that differ in case only are equal in both. */
static bool lint_cased_names(uint16_t type, const uint8_t *rd, size_t len, size_t *from, size_t *names) {
    *names = 1;
    *from = len;
    switch (type) {
    case 47: *from = 0; break;                                                          /* NSEC */
    case 107: *from = 2; break;                                                         /* LP */
    case 45: if (len > 3 && rd[1] == 3) *from = 3; break;                               /* IPSECKEY with a name as its gateway */
    case 260: if (len > 2 && (rd[1] & 0x7f) == 3) *from = 2; break;                     /* AMTRELAY with a name */
    case 55:                                                                            /* HIP: the rendezvous servers */
        if (len > 4) *from = 4 + (size_t)rd[0] + (((size_t)rd[2] << 8) | rd[3]);
        *names = SIZE_MAX;
        break;
    }
    return *from < len;
}

/* one record of such a type: the RDATA as written, and with its names in lower case */
typedef struct { const dns_record_t *r; size_t len; uint8_t *raw, *folded; } lint_cased_t;

static int lint_cased_cmp_folded(const lint_cased_t *a, const lint_cased_t *b) {
    const dns_record_t *ra = a->r, *rb = b->r;
    const int c = cmp_rec_by_name_type(&ra, &rb);
    if (c != 0) return c;
    if (a->len != b->len) return a->len < b->len ? -1 : 1;
    return memcmp(a->folded, b->folded, a->len);
}

static int lint_cased_cmp(const void *pa, const void *pb) {
    const lint_cased_t *a = pa, *b = pb;
    const int c = lint_cased_cmp_folded(a, b);
    return c != 0 ? c : memcmp(a->raw, b->raw, a->len);
}

/* -r (zone_check_dup()): records of an RRset that are different for DNSSEC and the same for plain DNS.  Records that are the same in both are one record
 * (BIND drops the second when it loads the zone and says nothing).  One finding for each RRset. */
static void lint_identical_records(const zone_lint_in_t *in, const zone_arena_t *arena, kc_tally_t *t) {
    const uint8_t sev = in->cz->identical;
    if (sev == CHK_IGNORE) return;
    lint_cased_t *v = NULL;
    size_t n = 0, cap = 0;
    bool oom = LINT_TEST_NOMEM();
    for (size_t i = 0; i < arena->count && !oom; i++) {
        const dns_record_t *r = &arena->records[i];
        if (!r->name || (r->type_code != 45 && r->type_code != 47 && r->type_code != 55 && r->type_code != 107 && r->type_code != 260) || dns_record_is_restricted(r)) continue;
        uint8_t rd[65535];
        size_t from, names;
        const long len = dns_record_canonical_rdata(r, rd, sizeof(rd));
        if (len <= 0 || !lint_cased_names(r->type_code, rd, (size_t)len, &from, &names)) continue;
        if (n == cap) {
            const size_t nc = cap ? cap * 2 : 64;
            lint_cased_t *nv = realloc(v, nc * sizeof(*v));
            if (!nv) { oom = true; break; }
            v = nv;
            cap = nc;
        }
        lint_cased_t *e = &v[n];
        e->r = r;
        e->len = (size_t)len;
        e->raw = malloc((size_t)len * 2);
        if (!e->raw) { oom = true; break; }
        n++;
        e->folded = e->raw + len;
        memcpy(e->raw, rd, (size_t)len);
        for (size_t p = from; names > 0 && p < (size_t)len; names--) {
            while (p < (size_t)len && rd[p] != 0) {
                const size_t end = p + 1 + rd[p];
                for (size_t k = p + 1; k < end && k < (size_t)len; k++)
                    if (rd[k] >= 'A' && rd[k] <= 'Z') rd[k] = (uint8_t)(rd[k] + ('a' - 'A'));
                p = end;
            }
            p++;
        }
        memcpy(e->folded, rd, (size_t)len);
    }
    if (oom) kc_error(t, DC_INTERNAL_OOM, "out of memory while looking for identical records in zone '%s'\n", in->domain);
    if (n > 1) qsort(v, n, sizeof(*v), lint_cased_cmp);
    const dns_record_t *last = NULL;
    for (size_t k = 1; k < n && !oom; k++) {
        if (lint_cased_cmp_folded(&v[k - 1], &v[k]) != 0 || memcmp(v[k - 1].raw, v[k].raw, v[k].len) == 0) continue;
        if (last && cmp_rec_by_name_type(&last, &v[k].r) == 0) continue;
        last = v[k].r;
        kc_finding(t, sev, 'W', DC_ZONE_DUP_RECORDS, "'%s' %s has semantically identical records (-r): they differ only in the case of a name\n", last->name, last->type ? last->type : "(type)");
    }
    for (size_t k = 0; k < n; k++) free(v[k].raw);
    free(v);
}

void zone_lint_records(const zone_arena_t *arena, const zone_lint_in_t *in, kc_tally_t *t);

/* ---- the reason a text record cannot be encoded (the parser asks on its error path, zone_unencodable_explainer) ---- */
typedef struct { const char *owner; char *out; size_t cap; char level; } explain_ud_t;

static void explain_sink(void *ud, char level, dns_diag_code_t code, const char *text) {
    explain_ud_t *e = ud;
    if (code == DC_ZONE_RECORD_WIRE) return;                                          /* (that is the question: the finding that names a rule is wanted) */
    if ((level != 'E' && level != 'W') || !strstr(text, e->owner)) return;
    const char *zp = strstr(text, "explain.invalid.");
    if (zp && (zp < text + 10 || strncmp(zp - 10, " in zone '", 10) != 0)) return;      /* (a finding about the zone, not about the record: "... is not at the zone apex 'explain.invalid.'") */       /* (a finding about this record: the zone-level ones of a zone of one record do not name it) */
    if (e->level == 'E' || (e->level == 'W' && level == 'W')) return;           /* the first error, else the first warning */
    snprintf(e->out, e->cap, "%s", text);
    char *zn = strstr(e->out, " in zone 'explain.invalid.'");                         /* (the zone is not known to the rules here) */
    if (zn) memmove(zn, zn + strlen(" in zone 'explain.invalid.'"), strlen(zn + strlen(" in zone 'explain.invalid.'")) + 1);
    size_t l = strlen(e->out);
    while (l > 0 && (e->out[l - 1] == '\n' || e->out[l - 1] == ' ')) e->out[--l] = '\0';
    e->level = level;
}

/* the rules of zone_lint_records() on a zone of this one record (a copy of it: the strings are the parser's) */
static bool lint_explain_record(const dns_record_t *rec, char *out, size_t cap) {
    if (!rec || !rec->name || cap == 0) return false;
    dns_record_t copy = *rec;
    zone_arena_t a;
    memset(&a, 0, sizeof(a));
    a.records = &copy;
    a.count = 1;
    explain_ud_t e = { rec->name, out, cap, 0 };
    kc_tally_t t = { 0, 0, explain_sink, &e };
    zone_lint_in_t in;
    memset(&in, 0, sizeof(in));
    in.domain = "explain.invalid.";
    in.src = "";
    zone_lint_records(&a, &in, &t);
    return e.level != 0;
}

static void __attribute__((constructor)) lint_register_explainer(void) { zone_unencodable_explainer = lint_explain_record; }

void zone_lint_records(const zone_arena_t *arena, const zone_lint_in_t *in, kc_tally_t *t) {
    const char *domain = in->domain;
    const char *raw = in->raw_text;
    bool has_soa = false;
    int soa_count = 0; /* [T3] SOA重複検出用 */
    int soa_plain_count = 0; /* B8t-1: apex SOA RRs that every client sees (no location, time stamp or tag); the same RR again is one RR (RFC 2181 section 5) */
    const dns_record_t *soa_plain = NULL;
    bool has_apex_ns = false;

    if (arena->is_tinydns_format) {
        for (int i = 0; i < arena->location_count; i++) {
            const tinydns_location_entry_t *loc = &arena->locations[i];
            if (loc->prefix_bits > 32) {
                kc_error(t, DC_ZONE_LOCATION_PREFIX, "Location prefix length /%u exceeds /32 for location '%.2s' in zone '%s'\n",
                        loc->prefix_bits, loc->code, domain);
            }
            for (int j = i + 1; j < arena->location_count; j++) {
                if (arena->locations[j].code[0] == loc->code[0] &&
                    arena->locations[j].code[1] == loc->code[1]) {
                    kc_warning(t, DC_ZONE_LOCATION_DUPLICATE, "Duplicate location code '%.2s' in zone '%s' (%s)\n",
                            loc->code, domain, in->src);
                    break;
                }
            }
        }

        /* The raw lines of the data file.  The field checks of the 3 / 6, S, N and _ lines (ip6 hex, SRV / NAPTR / SSHFP numbers and the
         * fingerprint) are the parser's (dns_tinydns_parser.c): it refuses such a line, with the code of the check (zone.tinydns.ipv6-hex,
         * zone.srv.port-range, ...), before these checks run, and the record checks below see the SSHFP records of the lines it keeps. */
        size_t linestart = 0;
        size_t buflen = raw ? strlen(raw) : 0;
        unsigned long linenum = 1;
        while (linestart < buflen) {
            dns_diag_set_line((long)linenum);       /* JSON mode: the messages below are about this line */
            size_t lineend = linestart;
            while (lineend < buflen && raw[lineend] != '\n') lineend++;
            if (raw[linestart] == '6')
                dns_diag(DIAG_INFO, DC_ZONE_TINYDNS_IP6INT, NULL, 0, "Zone '%s' (line %lu): type '6' generates deprecated PTR in 'ip6.int'; consider using type '3' with explicit '^' PTR record instead\n",
                        domain, linenum);
            linestart = lineend + 1;
            linenum++;
        }
        dns_diag_set_line(0);
    }

    const ecs_tag_def_t *active_ecs_tags = (arena->bind_ecs_tags && arena->bind_ecs_tag_count > 0) ? arena->bind_ecs_tags : in->ecs_tags;
    int active_ecs_tag_count = (arena->bind_ecs_tags && arena->bind_ecs_tag_count > 0) ? arena->bind_ecs_tag_count : in->ecs_tag_count;
    const ecs_tag_def_t *active_loc_tags = (arena->bind_location_tags && arena->bind_location_tag_count > 0) ? arena->bind_location_tags : in->loc_tags;
    int active_loc_tag_count = (arena->bind_location_tags && arena->bind_location_tag_count > 0) ? arena->bind_location_tag_count : in->loc_tag_count;

    lint_memo_t cname_other_memo = {0};
    lint_memo_t soa_cname_memo = {0};
    soa_cname_memo.via_is_cname = true;      /* (is_cname() of the MNAME, asked once per name: R3-Z1) */
    for (size_t i = 0; i < arena->count; i++) {
        if (arena->records[i].ecs_subnet_tag != NULL) {
            bool tag_found = false;
            for (int ti = 0; ti < active_ecs_tag_count; ti++) {
                if (strcasecmp(active_ecs_tags[ti].tag, arena->records[i].ecs_subnet_tag) == 0) {
                    tag_found = true;
                    break;
                }
            }
            if (!tag_found) {
                kc_error(t, DC_ZONE_ECS_TAG_UNDEFINED, "Zone '%s': record '%s' references undefined ECS subnet tag '%s'\n",
                        domain, arena->records[i].name, arena->records[i].ecs_subnet_tag);
            }
        }

        if (arena->records[i].bind_location_tag != NULL) {
            bool tag_found = false;
            for (int ti = 0; ti < active_loc_tag_count; ti++) {
                if (strcasecmp(active_loc_tags[ti].tag, arena->records[i].bind_location_tag) == 0) {
                    tag_found = true;
                    break;
                }
            }
            if (!tag_found) {
                kc_error(t, DC_ZONE_LOCATION_TAG_UNDEFINED, "Zone '%s': record '%s' references undefined location tag '%s'\n",
                        domain, arena->records[i].name, arena->records[i].bind_location_tag);
            }
        }

        uint16_t tcode = arena->records[i].type_code;
        int rcount = arena->records[i].rdata_count;
        char **rdata = arena->records[i].rdata;

        if (tcode == 6 && domain_names_match_ci(arena->records[i].name, domain)) {
            has_soa = true;
            /* [T3] SOA重複検出: apexに2度以上の SOAは破損ゾーンファイル */
            soa_count++;
            if (!dns_record_is_restricted(&arena->records[i]) && !(soa_plain && !in->soa_rows && compare_records(soa_plain, &arena->records[i], true))) {
                if (soa_plain_count++ == 0) soa_plain = &arena->records[i];
            }
        }
        if (tcode == 2 && domain_names_match_ci(arena->records[i].name, domain)) {
            has_apex_ns = true;
        }
        if (tcode == 5) { // CNAME
            if (arena->hash_table && arena->hash_size > 0) {
                /* the first record of the owner that is not a CNAME or a DNSSEC record (one answer for the name: asked once per owner, R3-Z1) */
                long j = lint_memo_first(&cname_other_memo, arena, arena->records[i].name, lint_not_cname_dnssec);
                if (j >= 0)
                    kc_warning(t, DC_ZONE_CNAME_COEXISTS_OTHER, "CNAME '%s' co-exists with other records (type %d) (RFC 1912)\n", arena->records[i].name, arena->records[j].type_code);
            }
        }

        /* The checks of the text fields.  A record in the RFC 3597 generic form ("\# <length> <hex>", a tinydns ':' line) has its RDATA
         * octets in generic_data and its text fields are only the tokens of that form, so none of them applies; the octets were checked
         * where they came in (dns_zone_parser.c, dns_tinydns_parser.c) and the dry-run serialization below covers the record. */
        if (!arena->records[i].generic_data) {
            if (tcode == 1) { // A
                if (rcount != 1) {
                    kc_error(t, DC_ZONE_A_FIELDS, "A record must have exactly 1 parameter for name '%s' in zone '%s'\n", arena->records[i].name, domain);
                } else {
                    struct in_addr tmp;
                    if (inet_pton(AF_INET, rdata[0], &tmp) != 1) {
                        kc_error(t, DC_ZONE_A_ADDRESS, "Invalid IPv4 address '%s' for name '%s' in zone '%s'\n", rdata[0], arena->records[i].name, domain);
                    }
                }
            }
            if (tcode == 28) { // AAAA
                if (rcount != 1) {
                    kc_error(t, DC_ZONE_AAAA_FIELDS, "AAAA record must have exactly 1 parameter for name '%s' in zone '%s'\n", arena->records[i].name, domain);
                } else {
                    struct in6_addr tmp;
                    if (inet_pton(AF_INET6, rdata[0], &tmp) != 1) {
                        kc_error(t, DC_ZONE_AAAA_ADDRESS, "Invalid IPv6 address '%s' for name '%s' in zone '%s'\n", rdata[0], arena->records[i].name, domain);
                    }
                }
            }

            if (tcode == 62) { // CSYNC
                for (int j = 2; j < rcount; j++) {
                    if (get_type_code(rdata[j]) == 0) {
                        kc_warning(t, DC_ZONE_CSYNC_TYPE_UNKNOWN, "CSYNC record contains unknown type '%s' in zone '%s' (%s)\n", rdata[j], domain, in->src);
                    }
                }
            }
            if (tcode == 64 || tcode == 65) { // SVCB / HTTPS
                if (rcount > 1) {
                    const char *target = rdata[1];
                    size_t len = strlen(target);
                    if (len > 0 && dns_name_len_no_root(target, len) == len) {   /* ("a\." has no final dot) */
                        kc_warning(t, DC_ZONE_SVCB_TARGET_DOT, "%s record TargetName '%s' does not end with a dot in zone '%s' (%s)\n",
                                tcode == 64 ? "SVCB" : "HTTPS",
                                target, domain, in->src);
                    }
                }
            }
            
            // --- Add specific field validations ---
            if (tcode == 63) { // ZONEMD
                if (!domain_names_match_ci(arena->records[i].name, domain)) {
                    kc_warning(t, DC_ZONE_ZONEMD_NOT_APEX, "ZONEMD record '%s' is not at the zone apex '%s' (RFC 8976 section 2.1)\n",
                            arena->records[i].name, domain);
                }
                if (rcount < 4) {
                    kc_warning(t, DC_ZONE_ZONEMD_FIELDS, "ZONEMD record for '%s' has fewer than 4 fields "
                                    "(serial, scheme, hash-algorithm, digest)\n", arena->records[i].name);
                } else {
                    validate_zonemd_scheme_halg(&arena->records[i], NULL, NULL, true, t);
                }
            }
            if (tcode == 48 || tcode == 60) { // DNSKEY / CDNSKEY
                if (rcount >= 3) {
                    int flags = (int)strtol(rdata[0], NULL, 10);
                    int protocol = (int)strtol(rdata[1], NULL, 10);
                    int alg = (int)strtol(rdata[2], NULL, 10);
                    check_dnssec_algorithm(t, alg, arena->records[i].name, tcode == 48 ? "DNSKEY" : "CDNSKEY", flags, protocol);
                    /* RFC 4034 section 2.1.2: the Protocol Field MUST have value 3 (a validator treats the key as invalid otherwise) */
                    if (protocol != 3)
                        kc_warning(t, DC_ZONE_DNSKEY_PROTOCOL, "%s '%s': protocol field is %d; it must be 3 (RFC 4034 section 2.1.2)\n",
                                   tcode == 48 ? "DNSKEY" : "CDNSKEY", arena->records[i].name, protocol);
                    /* RFC 8078 section 4: the CDNSKEY delete signal is "0 3 0 AA==" (the key field is one zero octet; the RFC text also writes 0) */
                    if (tcode == 60 && flags == 0 && protocol == 3 && alg == 0 &&
                        (rcount != 4 || (strcmp(rdata[3], "AA==") != 0 && strcmp(rdata[3], "0") != 0)))
                        kc_warning(t, DC_ZONE_CDS_DELETE_CONTENT, "CDNSKEY '%s': the delete signal (algorithm 0) must be \"0 3 0 AA==\" (RFC 8078 section 4)\n",
                                   arena->records[i].name);
                    if (rcount >= 4)
                        check_dnssec_blob_length(t, alg, arena->records[i].name, tcode == 48 ? "DNSKEY" : "CDNSKEY",
                                                 false, &rdata[3], rcount - 3);
                }
            }
            if (tcode == 43 || tcode == 59) { // DS / CDS
                if (rcount >= 4) {
                    int key_tag = (int)strtol(rdata[0], NULL, 10);
                    int algorithm = (int)strtol(rdata[1], NULL, 10);
                    int digest_type = (int)strtol(rdata[2], NULL, 10);
                    check_ds_digest_type(t, digest_type, algorithm, key_tag,
                                         arena->records[i].name, tcode == 43 ? "DS" : "CDS", &rdata[3], rcount - 3);
                }
            }
            if (tcode == 46) { // RRSIG
                if (rcount >= 2) {
                    check_dnssec_algorithm(t, (int)strtol(rdata[1], NULL, 10), arena->records[i].name, "RRSIG", -1, -1);
                    if (rcount >= 9)
                        check_dnssec_blob_length(t, (int)strtol(rdata[1], NULL, 10), arena->records[i].name, "RRSIG",
                                                 true, &rdata[8], rcount - 8);
                }
            }
            if (tcode == 55) { // HIP
                if (rcount < 3) {
                    kc_warning(t, DC_ZONE_HIP_FIELDS, "HIP record requires at least 3 fields: HIT algorithm, HIT (hex), and public key (base64) for name '%s'\n", arena->records[i].name);
                } else {
                    /* The public key is the one base64 token rdata[2] (RFC 8005 s5; the serializer reads it so; the tokens after it are the
                     * Rendezvous Servers).  Reject lengths that are not a non-zero multiple of 4: such input makes EVP_DecodeBlock's
                     * returned length smaller than the base64 padding count, which underflows the RR's public-key length field at
                     * response time. */
                    size_t pk_b64_len = strlen(rdata[2]);
                    if (pk_b64_len == 0 || (pk_b64_len % 4) != 0) {
                        kc_error(t, DC_ZONE_HIP_KEY_BASE64, "HIP record public key for name '%s' is not valid base64 (length %zu is not a non-zero multiple of 4) in zone '%s'\n",
                                arena->records[i].name, pk_b64_len, domain);
                    }
                }
            }
            if (tcode == 11) { // WKS
                /* K-03: プロトコルはサーバーのシリアライザと同じ規則で読む (番号 0-255、または TCP/UDP) */
                uint8_t proto = 0;
                bool proto_ok = true; /* review dns_zone_lint.c [B16]: with a bad protocol every port would be warned about again */
                if (rcount >= 2 && !dns_wks_protocol_from_text(rdata[1], &proto)) {
                    kc_warning(t, DC_ZONE_WKS_PROTOCOL, "WKS record protocol '%s' is neither a number (0-255) nor TCP/UDP for name '%s'\n",
                               rdata[1], arena->records[i].name);
                    proto_ok = false;
                }
                /* X-38: ポート名はサーバーと同じ固定表で引く。読めないポートがあるとレコードは書けない (下の試し書き) */
                for (int j = 2; proto_ok && j < rcount; j++) {
                    uint16_t port;
                    if (!dns_wks_port_from_text(rdata[j], proto, &port)) {
                        kc_warning(t, DC_ZONE_WKS_PORT, "WKS record port '%s' for name '%s' is neither a number (0-65535) nor a known "
                                           "service name for protocol %u\n", rdata[j], arena->records[i].name, proto);
                    }
                }
            }
            if (tcode == 27 && rcount != 3) { // GPOS
                kc_warning(t, DC_ZONE_GPOS_FIELDS, "GPOS record requires exactly 3 fields (Longitude, Latitude, Altitude) for name '%s'\n", arena->records[i].name);
            }
            if (tcode == 19 && rcount < 1) { // X25
                kc_warning(t, DC_ZONE_X25_FIELDS, "X25 record requires at least 1 field for name '%s'\n", arena->records[i].name);
            }
            if (tcode == 33) { // SRV
                if (rcount < 4) {
                    kc_error(t, DC_ZONE_SRV_FIELDS, "SRV record requires 4 fields (priority, weight, port, target) for name '%s' in zone '%s'\n",
                            arena->records[i].name, domain);
                } else {
                    char *endp;
                    unsigned long prio = strtoul(rdata[0], &endp, 10);
                    if (*endp != '\0' || prio > 65535) {
                        kc_error(t, DC_ZONE_SRV_PRIORITY_RANGE, "SRV priority '%s' out of range (0-65535) for name '%s' in zone '%s'\n",
                                rdata[0], arena->records[i].name, domain);
                    }
                    unsigned long weight = strtoul(rdata[1], &endp, 10);
                    if (*endp != '\0' || weight > 65535) {
                        kc_error(t, DC_ZONE_SRV_WEIGHT_RANGE, "SRV weight '%s' out of range (0-65535) for name '%s' in zone '%s'\n",
                                rdata[1], arena->records[i].name, domain);
                    }
                    unsigned long port = strtoul(rdata[2], &endp, 10);
                    if (*endp != '\0' || port > 65535) {
                        kc_error(t, DC_ZONE_SRV_PORT_RANGE, "SRV port '%s' out of range (0-65535) for name '%s' in zone '%s'\n",
                                rdata[2], arena->records[i].name, domain);
                    }
                }
            }
            if (tcode == 35) { // NAPTR
                if (rcount < 6) {
                    kc_error(t, DC_ZONE_NAPTR_FIELDS, "NAPTR record requires 6 fields (order, preference, flags, service, regexp, replacement) for name '%s' in zone '%s'\n",
                            arena->records[i].name, domain);
                } else {
                    char *endp;
                    unsigned long ord = strtoul(rdata[0], &endp, 10);
                    if (*endp != '\0' || ord > 65535) {
                        kc_error(t, DC_ZONE_NAPTR_ORDER_RANGE, "NAPTR order '%s' out of range (0-65535) for name '%s' in zone '%s'\n",
                                rdata[0], arena->records[i].name, domain);
                    }
                    unsigned long pref = strtoul(rdata[1], &endp, 10);
                    if (*endp != '\0' || pref > 65535) {
                        kc_error(t, DC_ZONE_NAPTR_PREFERENCE_RANGE, "NAPTR preference '%s' out of range (0-65535) for name '%s' in zone '%s'\n",
                                rdata[1], arena->records[i].name, domain);
                    }
                    /* [T5] RFC 3403 §4.1: flags は [A-Za-z0-9] のみ許容 (BIND 9.20 は検査せずゾーンを読む: 警告) */
                    const char *naptr_flags = rdata[2];
                    size_t naptr_flags_len = strlen(naptr_flags);
                    bool naptr_flags_ok = true;
                    for (size_t fi = 0; fi < naptr_flags_len; fi++) {
                        char c = naptr_flags[fi];
                        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) {
                            naptr_flags_ok = false;
                            break;
                        }
                    }
                    if (!naptr_flags_ok) {
                        kc_warning(t, DC_ZONE_NAPTR_FLAGS, "NAPTR flags '%s' for name '%s' in zone '%s' must contain only "
                                "[A-Za-z0-9] characters (RFC 3403 §4.1)\n",
                                naptr_flags, arena->records[i].name, domain);
                    }
                    /* [T5] RFC 3403 §4.1: regexp と replacement は同時に非空であってはならない (BIND 9.20 は検査せずゾーンを読む: 警告) */
                    bool naptr_has_regexp = (strlen(rdata[4]) > 0);
                    bool naptr_has_replacement = (strlen(rdata[5]) > 0 && strcmp(rdata[5], ".") != 0);
                    if (naptr_has_regexp && naptr_has_replacement) {
                        kc_warning(t, DC_ZONE_NAPTR_REGEXP_REPLACEMENT, "NAPTR record for '%s' in zone '%s' sets both a regexp and a "
                                "non-root replacement field; RFC 3403 section 4.1 requires exactly one of them to be empty\n",
                                arena->records[i].name, domain);
                    }
                }
            }
            if (tcode == 257) { // CAA (RFC 8659)
                /* [T4] RFC 8659 CAAレコード検証 */
                if (rcount < 3) {
                    kc_error(t, DC_ZONE_CAA_FIELDS, "CAA record requires 3 fields (flags, tag, value) for name '%s' in zone '%s'\n",
                            arena->records[i].name, domain);
                } else {
                    char *endp;
                    unsigned long caa_flags = strtoul(rdata[0], &endp, 10);
                    if (*endp != '\0' || caa_flags > 255) {
                        kc_error(t, DC_ZONE_CAA_FLAGS_RANGE, "CAA flags '%s' out of range (0-255) for name '%s' in zone '%s'\n",
                                rdata[0], arena->records[i].name, domain);
                    } else if ((caa_flags & ~0x80UL) != 0) {
                        /* RFC 8659 §4: bit0(critical=0x80)以外の未定義ビット */
                        kc_warning(t, DC_ZONE_CAA_FLAGS_UNDEFINED, "CAA record for '%s' sets undefined flag bits (0x%02lx); "
                                "only the critical bit (0x80) is defined by RFC 8659\n",
                                arena->records[i].name, caa_flags);
                    }
                    const char *caa_tag = rdata[1];
                    size_t caa_tag_len = strlen(caa_tag);
                    bool caa_tag_ok = caa_tag_len >= 1;
                    for (size_t ti = 0; caa_tag_ok && ti < caa_tag_len; ti++) {
                        char c = caa_tag[ti];
                        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')))
                            caa_tag_ok = false;
                    }
                    if (!caa_tag_ok) {
                        kc_error(t, DC_ZONE_CAA_TAG_SYNTAX, "CAA tag '%s' for name '%s' does not match RFC 8659 syntax "
                                "([a-zA-Z0-9] only, at least one)\n",
                                caa_tag, arena->records[i].name);
                    } else {
                        /* RFC 6844 5.1: "SHOULD be no more than 15" (RFC 8659 4.1 sets no limit); BIND 9.20 takes any length up to 255: a warning */
                        if (caa_tag_len > 15)
                            kc_warning(t, DC_ZONE_CAA_TAG_LENGTH, "CAA tag '%s' for name '%s' is longer than 15 characters (RFC 6844 section 5.1)\n",
                                       caa_tag, arena->records[i].name);
                        bool known_tag = (strcasecmp(caa_tag, "issue") == 0 ||
                                          strcasecmp(caa_tag, "issuewild") == 0 ||
                                          strcasecmp(caa_tag, "iodef") == 0 ||
                                          strcasecmp(caa_tag, "contactemail") == 0 ||
                                          strcasecmp(caa_tag, "contactphone") == 0 ||
                                          strcasecmp(caa_tag, "issuemail") == 0 ||      /* RFC 9495 */
                                          strcasecmp(caa_tag, "issuevmc") == 0);        /* IANA "Certification Authority Restriction Properties" */
                        if (!known_tag) {
                            bool is_critical = ((strtoul(rdata[0], NULL, 10) & 0x80) != 0);
                            if (is_critical) {
                                kc_warning(t, DC_ZONE_CAA_TAG_CRITICAL, "CAA record for '%s' has unknown tag '%s' with the critical flag set; "
                                        "RFC 8659 requires issuers to refuse issuance\n",
                                        arena->records[i].name, caa_tag);
                            } else {
                                kc_warning(t, DC_ZONE_CAA_TAG_UNKNOWN, "CAA record for '%s' has unrecognized tag '%s' "
                                        "(not one of issue/issuewild/issuemail/issuevmc/iodef/contactemail/contactphone)\n",
                                        arena->records[i].name, caa_tag);
                            }
                        }
                    }
                }
            }
            if (tcode == 44) { // SSHFP
                if (rcount < 2) {   /* (the fingerprint may be empty: "1 0", as BIND takes it for fp_type 0 and unknown types) */
                    kc_error(t, DC_ZONE_SSHFP_FIELDS, "SSHFP record requires the algorithm and the fp_type (and the fingerprint) for name '%s' in zone '%s'\n",
                            arena->records[i].name, domain);
                } else {
                    char *endp;
                    unsigned long alg = strtoul(rdata[0], &endp, 10);
                    if (*endp != '\0' || alg > 255) {
                        kc_error(t, DC_ZONE_SSHFP_ALGORITHM_RANGE, "SSHFP algorithm '%s' out of range (0-255) for name '%s' in zone '%s'\n",
                                rdata[0], arena->records[i].name, domain);
                    } else if (alg == 0 || alg == 5 || alg > 6) {   /* 6 = Ed448, RFC 8709 */
                        kc_warning(t, DC_ZONE_SSHFP_ALGORITHM_UNASSIGNED, "SSHFP record for '%s' uses algorithm '%lu' which is outside standard RFC assignments (1=RSA, 2=DSA, 3=ECDSA, 4=Ed25519, 6=Ed448)\n",
                                arena->records[i].name, alg);
                    }
                    unsigned long fpt = strtoul(rdata[1], &endp, 10);
                    if (*endp != '\0' || fpt > 255) {
                        kc_error(t, DC_ZONE_SSHFP_FPTYPE_RANGE, "SSHFP fp_type '%s' out of range (0-255) for name '%s' in zone '%s'\n",
                                rdata[1], arena->records[i].name, domain);
                    } else if (fpt == 0 || fpt > 2) {
                        kc_warning(t, DC_ZONE_SSHFP_FPTYPE_UNASSIGNED, "SSHFP record for '%s' uses fp_type '%lu' which is outside standard RFC assignments (1=SHA-1, 2=SHA-256)\n",
                                arena->records[i].name, fpt);
                    }
                    long fplen = rcount > 2 ? hex_fields_octets(&rdata[2], rcount - 2) : 0;
                    if (fplen < 0) {
                        kc_error(t, DC_ZONE_SSHFP_FINGERPRINT_HEX, "SSHFP invalid fingerprint hex string '%s' for name '%s' in zone '%s'\n",
                                rdata[2], arena->records[i].name, domain);
                    } else if (*endp == '\0' && (fpt == 1 || fpt == 2)) {
                        /* RFC 4255 3.1.2 (SHA-1: 20 octets), RFC 6594 5 (SHA-256: 32); BIND refuses the other lengths */
                        if (fplen != (fpt == 1 ? 20 : 32))
                            kc_error(t, DC_ZONE_SSHFP_FINGERPRINT_LENGTH, "SSHFP fingerprint for '%s' is %ld octets, a %s fingerprint is %d (RFC 4255 3.1.2, RFC 6594 5)\n",
                                    arena->records[i].name, fplen, fpt == 1 ? "SHA-1" : "SHA-256", fpt == 1 ? 20 : 32);
                    }
                }
            }

            // --- RFC 1912 Operational Checks ---
            /* in-bailiwick の NS ターゲットのアドレスは lint_glue_consistency() が ERROR として検査する */
            if (tcode == 6 && rcount >= 2) { // SOA
                if (lint_memo_first(&soa_cname_memo, arena, rdata[0], lint_is_cname) >= 0) {
                    kc_warning(t, DC_ZONE_SOA_MNAME_CNAME, "SOA MNAME for '%s' points to a CNAME '%s' (RFC 1912)\n", arena->records[i].name, rdata[0]);
                }
            }
            if (tcode == 20 && (rcount < 1 || rcount > 2)) { // ISDN
                kc_warning(t, DC_ZONE_ISDN_FIELDS, "ISDN record requires 1 or 2 fields for name '%s'\n", arena->records[i].name);
            }
            if (tcode == 108 || tcode == 109) { // EUI48 / EUI64
                if (rcount >= 1) {
                    int dashes = 0;
                    for (const char *p = rdata[0]; *p; p++) {
                        if (*p == '-') dashes++;
                    }
                    if (tcode == 108 && dashes != 5) {
                        kc_warning(t, DC_ZONE_EUI48, "EUI48 requires 6 octets (5 dashes) for name '%s'\n", arena->records[i].name);
                    } else if (tcode == 109 && dashes != 7) {
                        kc_warning(t, DC_ZONE_EUI64, "EUI64 requires 8 octets (7 dashes) for name '%s'\n", arena->records[i].name);
                    }
                }
            }

        }   /* the checks of the text fields */

        // Meta-types (OPT/TKEY/TSIG/IXFR/AXFR/MAILB/MAILA/ANY, and NXNAME
        // per RFC 9824) must NOT appear as standalone RRsets in zone data.
        // Shared with the runtime loader's check in dns_zone_parser.c so
        // karicheck and the actual server never disagree on this.
        if (is_meta_rrtype(tcode)) {
            kc_error(t, DC_ZONE_META_TYPE, "type %u is a meta-type and must not appear "
                    "as a standalone RRset in zone '%s' (name '%s')\n", tcode, domain, arena->records[i].name);
        }

        // DSYNC (66, RFC 9859): validate RRtype mnemonic
        if (tcode == 66 && rcount >= 1 && !arena->records[i].generic_data) {
            uint16_t dsync_type;
            if (!dns_rrtype_from_text(rdata[0], &dsync_type)) {
                kc_warning(t, DC_ZONE_DSYNC_TYPE_UNKNOWN, "DSYNC record has unknown RRtype mnemonic '%s' for name '%s'\n",
                        rdata[0], arena->records[i].name);
            }
        }

        /* (the structure of the RDATA, dns_rdata_structure_check(), is a parse error of the record's line since 0.7 #338, with the
         * code of the rule: zone_text_rdata_check() in the zone parser) */

        /* LP (107): RFC 6742 2.4.1.2, the FQDN "MUST NOT have the same value as the owner name".  A rule on the zone data;
         * the RFC gives a server that receives such an LP nothing to do (and section 3.1 leaves a server that does not know
         * the type to RFC 3597), so the server keeps it as it is and only this check reports it.  The FQDN is in the text
         * fields, or in the RDATA octets (written as "\#", a tinydns ':' line) after the 16-bit Preference. */
        if (tcode == 107) {
            char lp_fqdn[DNS_NAME_TEXT_SIZE];
            const char *fq = NULL;
            size_t lp_next;
            const dns_record_t *lr = &arena->records[i];
            if (lr->generic_data) {     /* (the text fields of a "\#" record are its tokens) */
                if (lr->generic_len >= 3 &&
                    expand_wire_name_to_buffer(lr->generic_data, lr->generic_len, 2, &lp_next, lp_fqdn, sizeof(lp_fqdn)) >= 0)
                    fq = lp_fqdn;
            } else if (rcount >= 2) {
                fq = rdata[1];
            }
            if (fq && lr->name && domain_names_match_ci(fq, lr->name))
                kc_warning(t, DC_ZONE_LP_FQDN_OWNER, "LP record '%s': the FQDN is the owner name itself; it MUST NOT be (RFC 6742 section 2.4.1.2)\n",
                           lr->name);
        }

        /* NSEC3 / NSEC3PARAM は lint_nsec3() でチェーンごとに検査する (K-05) */

        // --- Dry-run serialize_dns_record ---
        uint8_t scratch[65535];
        uint16_t scratch_offset = 0;
        compress_ctx_t comp_ctx = {0};
        compress_ctx_init_packet(&comp_ctx);
        int wire_result = serialize_dns_record(
            scratch, sizeof(scratch), &scratch_offset,
            &arena->records[i], &comp_ctx,
            NULL,          // owner_name: NULL
            0xFFFFFFFF     // override_ttl: use record TTL
        );
        if (wire_result < 0) {
            kc_error(t, DC_ZONE_RECORD_WIRE,
                "Record '%s %s' at index %zu cannot be serialized to wire format "
                "(the server leaves this record out with a warning when it loads the zone). "
                "Check field count and value ranges for this record type.\n",
                arena->records[i].name, arena->records[i].type ? arena->records[i].type : "?", i);
        }
    }
    lint_memo_free(&cname_other_memo);
    lint_memo_free(&soa_cname_memo);

    if (!has_soa) {
        kc_error(t, DC_ZONE_SOA_MISSING, "No SOA record found in zone '%s' (%s) at origin\n", domain, in->src);
        return;                                         /* the rest of the checks need the SOA */
    }
    /* [T3] SOA重複検出: apexに 2以上の SOAは失敗 */
    /* B8t-1: a tinydns zone (one Z line per location) and a zone with $LOCATION / $ECS-SUBNET tags may hold several SOA RRs when the
     * others are restricted; at most one is for everybody, and all have one serial */
    if (soa_plain_count > 1) {
        kc_error(t, DC_ZONE_SOA_MULTIPLE, "Zone '%s' (%s) has %d SOA records at the apex that every client sees; "
                "exactly one SOA record is required (more only with a location, time stamp or tag on the others)\n",
                domain, in->src, soa_plain_count);
    }
    (void)soa_count;
    {
        char soa_err[320];
        if (zone_arena_check_soa_set(arena, domain, soa_err, sizeof(soa_err)) < 0)
            kc_error(t, DC_ZONE_SOA_INVALID, "%s (%s)\n", soa_err, in->src);
        /* BIND 9.20 dns_zone_cdscheck(): named-checkzone and named refuse a primary zone whose CDS / CDNSKEY RRset names an algorithm no DNSKEY
         * has, or holds the delete signal with other records (every zone this checks is a primary one: karicheck zone / zones, karidns-dbloader
         * --check, karidns-zone import) */
        char cds_err[400];
        int cds_rc = zone_arena_check_cds(arena, domain, NULL, cds_err, sizeof(cds_err));
        if (cds_rc != 0) kc_error(t, cds_rc == -2 ? DC_INTERNAL_OOM : DC_ZONE_CDS_INCONSISTENT, "%s (%s)\n", cds_err, in->src);
        /* a SOA that no client can see: a location the zone does not define, or a countdown time stamp that is over (tdlookup.c) */
        time_t soa_now = time(NULL);
        for (size_t i = 0; i < arena->count; i++) {
            const dns_record_t *sr = &arena->records[i];
            if (sr->type_code != 6 || !sr->name || !domain_names_match_ci(sr->name, domain) || !dns_record_is_restricted(sr)) continue;
            bool defined = true;
            if (sr->tinydns_loc[0] || sr->tinydns_loc[1]) {
                defined = false;
                for (int li = 0; li < arena->location_count; li++)
                    if (arena->locations[li].code[0] == sr->tinydns_loc[0] && arena->locations[li].code[1] == sr->tinydns_loc[1]) defined = true;
            }
            if (!defined)
                kc_warning(t, DC_ZONE_SOA_LOCATION_UNDEFINED, "The SOA record of zone '%s' (%s) is restricted to location '%.2s', which the zone does not define: no client sees it\n",
                        domain, in->src, sr->tinydns_loc);
            else if (sr->tinydns_ttd != 0 && sr->tinydns_ttl_countdown && sr->tinydns_ttd < soa_now)
                kc_warning(t, DC_ZONE_SOA_EXPIRED, "The SOA record of zone '%s' (%s) has expired (countdown time stamp in the past): no client sees it\n",
                        domain, in->src);
        }
    }

    if (!has_apex_ns) {
        kc_error(t, DC_ZONE_NS_MISSING, "No NS record found at zone apex '%s' (%s); this zone cannot be properly delegated\n", domain, in->src);
    }

    if (in->is_catalog) {
        char version_txt[DNS_NAME_TEXT_SIZE + 16];
        snprintf(version_txt, sizeof(version_txt), "version.%s", domain);
        bool found_version = false;
        int n_version = 0;
        for (size_t i = 0; i < arena->count; i++) {
            if (arena->records[i].type_code == 16 && domain_names_match_ci(arena->records[i].name, version_txt)) {
                n_version++;
                /* the first character-string, as the server reads it (dns_catalog_zone.c); of a "\#" record that is the first length-prefixed string of
                 * its octets, its text fields being only the tokens of that form (zone-parse-io#2) */
                const dns_record_t *vr = &arena->records[i];
                const bool is_two = vr->generic_data ? (vr->generic_len >= 2 && vr->generic_data[0] == 1 && vr->generic_data[1] == '2')
                                                     : (vr->rdata_count > 0 && vr->rdata[0] && strcmp(vr->rdata[0], "2") == 0);
                if (is_two) found_version = true;
            }
        }
        if (n_version > 1) {   /* (exactly one, as the server wants it: dns_catalog_zone.c, RFC 9432 sections 4.2.1 and 5.1) */
            kc_error(t, DC_ZONE_CATALOG_VERSION, "Catalog zone '%s': '%s' has %d TXT records (RFC 9432 section 4.2.1 wants exactly one); the catalog zone is broken and karidns will not process it\n", domain, version_txt, n_version);
        } else if (!found_version) {
            kc_error(t, DC_ZONE_CATALOG_VERSION, "Catalog zone '%s' is missing '%s TXT \"2\"'\n", domain, version_txt);
        }

        lint_catalog_members(domain, arena, t);

        // Check for orphaned group TXT records
        static const char group_prefix[] = "group.";
        char zones_suffix[DNS_NAME_TEXT_SIZE + 16];
        snprintf(zones_suffix, sizeof(zones_suffix), ".zones.%s", domain);
        size_t zones_suffix_len = strlen(zones_suffix);
        lint_memo_t ptr_memo = {0};
        ptr_memo.own = true;       /* (ptr_name below is a buffer; is there a PTR at that name: asked once per name, R3-Z1) */
        for (size_t i = 0; i < arena->count; i++) {
            if (arena->records[i].type_code == 16) { // TXT
                size_t name_len = strlen(arena->records[i].name);
                if (name_len > 6 && strncasecmp(arena->records[i].name, group_prefix, 6) == 0) {
                    if (name_len > zones_suffix_len && strcasecmp(arena->records[i].name + name_len - zones_suffix_len, zones_suffix) == 0) {
                        // This is a group.<unique-N>.zones.$CATZ record. Check if PTR exists for <unique-N>.zones.$CATZ
                        size_t ptr_name_len = name_len - 6;
                        char ptr_name[512];
                        if (ptr_name_len >= sizeof(ptr_name)) {
                            kc_error(t, DC_ZONE_CATALOG_NAME_TOO_LONG,
                                    "Catalog zone '%s': owner name '%s' is too long to process (unique-id part exceeds %zu bytes); skipping orphan check for this record\n",
                                    domain, arena->records[i].name, sizeof(ptr_name) - 1);
                            continue; // このTXTレコードについてはスキップし、境界外書き込みを回避
                        }
                        strncpy(ptr_name, arena->records[i].name + 6, ptr_name_len);
                        ptr_name[ptr_name_len] = '\0';
                        
                        bool has_ptr = lint_memo_first(&ptr_memo, arena, ptr_name, lint_is_ptr) >= 0;
                        if (!has_ptr) {
                            kc_warning(t, DC_ZONE_CATALOG_ORPHAN_GROUP, "Orphaned group TXT record '%s' (no corresponding PTR record '%s')\n", arena->records[i].name, ptr_name);
                        }
                    }
                }
            }
        }
        lint_memo_free(&ptr_memo);
    }

    lint_view_t view;                  /* (for the checks that follow targets) */
    const bool viewed = lint_view_init(&view, arena);
    if (!viewed) kc_error(t, DC_INTERNAL_OOM, "out of memory while reading the targets of zone '%s': they were not checked\n", domain);
    if (viewed) {
        if (in->cz) lint_checkzone_integrity(in, &view.arena, t);
        lint_glue_consistency(in, domain, &view.arena, t);
    }
    lint_cname_coexistence(domain, arena, t);
    if (viewed) lint_delegation_occlusion(domain, &view.arena, t);
    lint_cut_data(domain, arena, t);
    if (viewed) lint_cname_targets(in, domain, &view.arena, t);
    lint_wildcard(in, arena, t);
    lint_dup_records(in, arena, t);
    if (in->cz) lint_identical_records(in, arena, t);
    lint_bind_loads(arena, t);
    lint_view_free(&view);
    lint_mx_address(in, arena, t);
    lint_check_names(in, arena, t);
    lint_nsec3(domain, arena, t);
    lint_nsec(domain, arena, t);
    lint_deleg(domain, arena, t);
    lint_soa_timers(domain, arena, t);
    /* K-02: 他のエラーがあっても ZONEMD は検証する (結果は件数に入る) */
    verify_zonemd(domain, arena, t);
}
