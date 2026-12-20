/*
 * dns_zone_dnssec_verify.c - the check of a signed zone.  See dns_zone_dnssec_verify.h.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

#include "dns_zone_dnssec_verify.h"
#include "dns_zone_dnssec.h"
#include "dns_dnssec_key.h"
#include "dns_utils.h"
#include "dns_wire.h"

#define ZV_REPORT_MAX 100

typedef struct {
    uint8_t alg;
    uint16_t tag, flags;
    EVP_PKEY *pub;
} vkey_t;

typedef struct {
    const zone_arena_t *arena;
    const char *domain;
    uint8_t apex[256];
    size_t apex_len;
    uint32_t now;
    zv_report_t report;
    void *ud;
    zv_stats_t *st;
    size_t reported;

    zone_canon_rr_t *data, *sigs, *nsec, *n3;
    size_t ndata, nsigs, nnsec, nn3;
    zd_zone_t z;
    zd_sigent_t *sidx;
    size_t nsidx;
    vkey_t *keys;
    size_t nkeys;
    bool algs[256];
    uint8_t *buf;
    size_t bufcap;
    uint32_t soa_ttl, soa_minimum, soa_serial;
} vctx_t;

static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(((unsigned)p[0] << 8) | p[1]); }
static inline uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

static void vfail(vctx_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void vfail(vctx_t *c, const char *fmt, ...) {
    c->st->errors++;
    if (c->reported >= ZV_REPORT_MAX || !c->report) return;
    c->reported++;
    char buf[400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    c->report(c->ud, buf);
}

static void vwarn(vctx_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void vwarn(vctx_t *c, const char *fmt, ...) {
    c->st->warnings++;
    if (c->reported >= ZV_REPORT_MAX || !c->report) return;
    c->reported++;
    char buf[400];
    int n = snprintf(buf, sizeof(buf), "warning: ");
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf + n, sizeof(buf) - (size_t)n, fmt, ap);
    va_end(ap);
    c->report(c->ud, buf);
}

static const char *owner_text(const zone_canon_rr_t *rr) { return rr->rec ? rr->rec->name : "?"; }

/* ------------------------------------------------------------------------------------------------------------- */
/* one RRSIG                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

/* true: the signature is made by the zone and verifies; the flags of its key in *kflags.  false: reported */
static bool check_sig(vctx_t *c, const zd_sigent_t *se, const zone_canon_rr_t *set, size_t n, uint8_t labels, uint32_t ttl, uint16_t type, bool dnskey_apex, uint16_t *kflags) {
    size_t rl;
    const uint8_t *rd = zd_rr_rdata(se->rr, &rl);
    zd_rrsig_t h;
    const char *own = owner_text(&set[0]);
    const char *tn = dns_type_to_string(type);
    c->st->rrsigs++;
    if (!zd_rrsig_parse(rd, rl, &h)) { vfail(c, "%s RRSIG %s: the RDATA is not an RRSIG", own, tn); return false; }
    if (zone_canon_name_wire_cmp(h.signer, h.signer_len, c->apex, c->apex_len) != 0) { vfail(c, "%s RRSIG %s: the signer is not the zone apex", own, tn); return false; }
    if (h.labels != labels) { vfail(c, "%s RRSIG %s: Labels is %u, the owner has %u (RFC 4034 section 3.1.3)", own, tn, h.labels, labels); return false; }
    if (h.orig_ttl != ttl) { vfail(c, "%s RRSIG %s: Original TTL %u is not the TTL of the RRset (%u)", own, tn, h.orig_ttl, ttl); return false; }
    if (zd_serial_gt(h.inception, c->now)) { vfail(c, "%s RRSIG %s (key %u): the inception is in the future", own, tn, h.tag); return false; }
    if (!zd_serial_gt(h.expiration, c->now)) { vfail(c, "%s RRSIG %s (key %u): expired", own, tn, h.tag); return false; }
    if (zd_serial_gt(h.inception, h.expiration)) { vfail(c, "%s RRSIG %s (key %u): the expiration is before the inception", own, tn, h.tag); return false; }
    bool have = false, refused = false;
    for (size_t i = 0; i < c->nkeys; i++) {
        const vkey_t *k = &c->keys[i];
        if (k->alg != h.alg || k->tag != h.tag) continue;
        have = true;
        /* RFC 4034 section 2.1.1: a DNSKEY with the Zone Key bit clear MUST NOT verify an RRSIG over an RRset; RFC 5011 section 2.1: a revoked key signs only the
         * DNSKEY RRset (its self-signature), so it is no key for another RRset */
        if (!(k->flags & ZD_KEYFLAG_ZONE) || ((k->flags & ZD_KEYFLAG_REVOKE) && !dnskey_apex)) { refused = true; continue; }
        size_t need = zd_signed_data_size(set, n, h.signer_len);
        if (need > c->bufcap) {
            uint8_t *nb = realloc(c->buf, need);
            if (!nb) { vfail(c, "out of memory"); return false; }
            c->buf = nb;
            c->bufcap = need;
        }
        size_t dl = zd_signed_data(c->buf, &h, set, n);
        if (dns_dnssec_verify(k->pub, k->alg, c->buf, dl, h.sig, h.sig_len) == 1) {
            *kflags = k->flags;
            c->st->rrsigs_ok++;
            return true;
        }
    }
    if (!have) vfail(c, "%s RRSIG %s: no DNSKEY with algorithm %u and key tag %u", own, tn, h.alg, h.tag);
    else if (refused) vfail(c, "%s RRSIG %s (algorithm %u, key %u): the key is no zone key (RFC 4034 section 2.1.1), or it is revoked and signs more than the DNSKEY RRset (RFC 5011 section 2.1)", own, tn, h.alg, h.tag);
    else vfail(c, "%s RRSIG %s (algorithm %u, key %u): the signature does not verify", own, tn, h.alg, h.tag);
    return false;
}

/* an RRset: the RRs set[0 .. n) (one owner and type); required: it must be signed */
static void check_rrset(vctx_t *c, const zone_canon_rr_t *set, size_t n, uint16_t type, uint8_t labels, bool required, bool sep_apex) {
    /* sep_apex: an apex RRset that a key-signing key must sign: DNSKEY, and CDS / CDNSKEY.  RFC 7344 section 4.1: the CDS / CDNSKEY RRset "MUST be signed with a key that is
     * represented in both the current DNSKEY and DS RRsets"; the verifier does not know the DS RRset, so a signature of a SEP key of the DNSKEY RRset stands in for it */
    bool dnskey_apex = sep_apex && type == 48;
    size_t ol = zd_rr_owner_len(&set[0]);
    uint32_t ttl = zd_rr_ttl(&set[0]);
    for (size_t i = 1; i < n; i++)
        if (zd_rr_ttl(&set[i]) != ttl) { vfail(c, "%s %s: the RRs of the RRset have different TTLs (RFC 2181 section 5.2)", owner_text(&set[0]), dns_type_to_string(type)); break; }
    c->st->rrsets++;
    size_t lo, hi;
    zd_sig_range(c->sidx, c->nsidx, set[0].wire, ol, type, &lo, &hi);
    if (!required) {
        for (size_t i = lo; i < hi; i++) {
            c->sidx[i].used = 1;
            vfail(c, "%s %s: an RRSIG over an RRset that is not signed (a delegation NS RRset, glue or an occluded name: RFC 4035 section 2.2)", owner_text(&set[0]), dns_type_to_string(type));
        }
        return;
    }
    bool alg_ok[256], sep_ok[256];
    memset(alg_ok, 0, sizeof(alg_ok));
    memset(sep_ok, 0, sizeof(sep_ok));
    for (size_t i = lo; i < hi; i++) {
        c->sidx[i].used = 1;
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(c->sidx[i].rr, &rl);
        zd_rrsig_t h;
        uint16_t kf = 0;
        if (check_sig(c, &c->sidx[i], set, n, labels, ttl, type, dnskey_apex, &kf) && zd_rrsig_parse(rd, rl, &h)) {
            alg_ok[h.alg] = true;
            /* RFC 5011 section 2.1: a revoked key is no trust anchor, its self-signature does not make it the key-signing key (CDS / CDNSKEY: check_sig takes no revoked key for them) */
            if ((kf & ZD_KEYFLAG_SEP) && !(kf & ZD_KEYFLAG_REVOKE)) sep_ok[h.alg] = true;
        }
    }
    for (unsigned a = 0; a < 256; a++) {
        if (!c->algs[a]) continue;
        if (!alg_ok[a]) vfail(c, "%s %s: no valid RRSIG of algorithm %u (RFC 4035 section 2.2, RFC 6840 section 5.11)", owner_text(&set[0]), dns_type_to_string(type), a);
        else if (sep_apex && !sep_ok[a]) vfail(c, "%s %s: no valid RRSIG of a key-signing key (SEP) of algorithm %u%s", owner_text(&set[0]), dns_type_to_string(type), a, type == 48 ? "" : " (RFC 7344 section 4.1)");
    }
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the chains                                                                                                      */
/* ------------------------------------------------------------------------------------------------------------- */

#define ZV_TYPES_CAP 65600

/* the types a name has, from the RRs of the zone: its bitmap is derived from them (RFC 4034 section 4.1.2) */
static size_t expected_types(const vctx_t *c, const zd_name_t *nm, bool nsec3, uint16_t *types) {
    size_t n = 0;
    for (size_t k = nm->first; k < nm->first + nm->n; k++) {
        uint16_t t = zd_rr_type(&c->data[k]);
        if (n > 0 && types[n - 1] == t) continue;
        if (nm->kind == ZD_DELEG && t != 2 && t != 43) continue;
        types[n++] = t;
    }
    if (!nsec3) types[n++] = 47;
    if (!nsec3 || nm->kind == ZD_AUTH || nm->has_ds) types[n++] = 46;
    for (size_t i = 1; i < n; i++) {
        uint16_t v = types[i];
        size_t j = i;
        while (j > 0 && types[j - 1] > v) { types[j] = types[j - 1]; j--; }
        types[j] = v;
    }
    size_t m = 0;
    for (size_t i = 0; i < n; i++)
        if (m == 0 || types[m - 1] != types[i]) types[m++] = types[i];
    return m;
}

static bool bitmap_equal(const uint8_t *bm, size_t bl, const uint16_t *types, size_t nt, uint8_t *tmp) {
    size_t el = zd_bitmap_encode(types, nt, tmp);
    return el == bl && memcmp(tmp, bm, bl) == 0;
}

static void check_nsec_chain(vctx_t *c, uint16_t *types, uint8_t *tmp) {
    size_t cnt = 0;
    for (size_t i = 0; i < c->z.nnames; i++)
        if (c->z.names[i].kind != ZD_OCCLUDED) cnt++;
    size_t *idx = malloc((cnt + 1) * sizeof(*idx)), q = 0;
    if (!idx) { vfail(c, "out of memory"); return; }
    for (size_t i = 0; i < c->z.nnames; i++)
        if (c->z.names[i].kind != ZD_OCCLUDED) idx[q++] = i;
    size_t i = 0, j = 0;
    while (i < cnt || j < c->nnsec) {
        int cmp;
        if (i >= cnt) cmp = 1;
        else if (j >= c->nnsec) cmp = -1;
        else cmp = zone_canon_name_wire_cmp(c->z.names[idx[i]].wire, c->z.names[idx[i]].wlen, c->nsec[j].wire, zd_rr_owner_len(&c->nsec[j]));
        if (cmp < 0) {
            vfail(c, "%s: no NSEC record", owner_text(&c->data[c->z.names[idx[i]].first]));
            i++;
            continue;
        }
        if (cmp > 0) {
            vfail(c, "%s: an NSEC record at a name that has none (an empty non-terminal, glue or occluded data: RFC 4035 section 2.3)", owner_text(&c->nsec[j]));
            j++;
            continue;
        }
        size_t e = j + 1;
        while (e < c->nnsec && zone_canon_name_wire_cmp(c->nsec[e].wire, zd_rr_owner_len(&c->nsec[e]), c->nsec[j].wire, zd_rr_owner_len(&c->nsec[j])) == 0) e++;
        if (e - j > 1) vfail(c, "%s: more than one NSEC record", owner_text(&c->nsec[j]));
        const zd_name_t *nm = &c->z.names[idx[i]];
        const zd_name_t *nx = &c->z.names[idx[(i + 1) % cnt]];
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->nsec[j], &rl);
        size_t nl = zone_canon_wire_name_len(rd, rl);
        if (nl == 0) vfail(c, "%s NSEC: the RDATA is malformed", owner_text(&c->nsec[j]));
        else {
            if (zone_canon_name_wire_cmp(rd, nl, nx->wire, nx->wlen) != 0)
                vfail(c, "%s NSEC: the next name is not the next name of the zone (%s)", owner_text(&c->nsec[j]), owner_text(&c->data[nx->first]));
            size_t nt = expected_types(c, nm, false, types);
            uint16_t have[ZV_TYPES_CAP / 4];
            size_t nh = 0;
            if (!zd_bitmap_decode(rd + nl, rl - nl, have, sizeof(have) / sizeof(have[0]), &nh)) vfail(c, "%s NSEC: the type bitmap is malformed", owner_text(&c->nsec[j]));
            else if (!bitmap_equal(rd + nl, rl - nl, types, nt, tmp)) vfail(c, "%s NSEC: the type bitmap is not the types of the name", owner_text(&c->nsec[j]));
        }
        i++;
        j = e;
    }
    c->st->chain_records = c->nnsec;
    free(idx);
}

static int b32v(int ch) {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'v') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'V') return ch - 'A' + 10;
    return -1;
}

/* a 32-character base32hex label (RFC 4648 section 7) of a 20-octet hash */
static bool b32hex_hash(const uint8_t *label, size_t len, uint8_t out[20]) {
    if (len != 32) return false;
    uint64_t acc = 0;
    int bits = 0;
    size_t o = 0;
    for (size_t i = 0; i < 32; i++) {
        int v = b32v(label[i]);
        if (v < 0) return false;
        acc = (acc << 5) | (uint64_t)v;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            if (o < 20) out[o++] = (uint8_t)(acc >> bits);
            acc &= ((uint64_t)1 << bits) - 1;
        }
    }
    return o == 20 && acc == 0;
}

/* The NSEC3 owners the chain must have, and may have.  Without opt-out: the set of RFC 5155 section 7.1.  With opt-out the insecure delegations (and the empty
 * non-terminals derived only from them) MAY be left out (RFC 5155 section 7.1: the owner name of an unsigned delegation "MAY be excluded"), they need not be:
 * such a name that has an NSEC3 record in the zone is part of the chain, one that has none is not.  The result is in hash order. */
static bool nsec3_chain_set(vctx_t *c, bool optout, const uint8_t *salt, size_t sl, uint16_t iter, zd_n3_t **out, size_t *nout, char *em, size_t emlen) {
    if (!optout) return zd_nsec3_set(&c->z, false, salt, sl, iter, out, nout, em, emlen);
    zd_n3_t *strict = NULL, *full = NULL;
    size_t ns = 0, nf = 0;
    if (!zd_nsec3_set(&c->z, true, salt, sl, iter, &strict, &ns, em, emlen)) return false;
    if (!zd_nsec3_set(&c->z, false, salt, sl, iter, &full, &nf, em, emlen)) { free(strict); return false; }
    uint8_t (*have)[20] = malloc((c->nn3 + 1) * sizeof(*have));
    zd_n3_t *m = malloc((nf + 1) * sizeof(*m));
    if (!have || !m) { free(have); free(m); free(strict); free(full); snprintf(em, emlen, "out of memory"); return false; }
    size_t nh = 0, cnt = 0;
    for (size_t j = 0; j < c->nn3; j++) {
        const uint8_t *ow = c->n3[j].wire;
        if (zd_rr_owner_len(&c->n3[j]) == 33 + c->apex_len && ow[0] == 32 && b32hex_hash(ow + 1, 32, have[nh])) nh++;
    }
    size_t si = 0, hi = 0;
    for (size_t i = 0; i < nf; i++) {
        while (si < ns && memcmp(strict[si].hash, full[i].hash, 20) < 0) si++;
        while (hi < nh && memcmp(have[hi], full[i].hash, 20) < 0) hi++;
        bool in_strict = si < ns && memcmp(strict[si].hash, full[i].hash, 20) == 0;
        bool present = hi < nh && memcmp(have[hi], full[i].hash, 20) == 0;
        if (in_strict || present) m[cnt++] = full[i];
    }
    free(have);
    free(strict);
    free(full);
    *out = m;
    *nout = cnt;
    return true;
}

static void check_nsec3_chain(vctx_t *c, uint16_t *types, uint8_t *tmp) {
    /* the parameters: the NSEC3PARAM at the apex (RFC 5155 section 4) */
    const zone_canon_rr_t *par = NULL;
    size_t npar = 0;
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        if (!nm->apex) continue;
        for (size_t k = nm->first; k < nm->first + nm->n; k++)
            if (zd_rr_type(&c->data[k]) == 51) { if (!par) par = &c->data[k]; npar++; }
    }
    if (npar != 1) { vfail(c, "the apex has %zu NSEC3PARAM records, one is needed", npar); return; }
    size_t pl;
    const uint8_t *pr = zd_rr_rdata(par, &pl);
    if (pl < 5 || (size_t)pr[4] + 5 != pl) { vfail(c, "NSEC3PARAM: the RDATA is malformed"); return; }
    if (pr[0] != 1) vfail(c, "NSEC3PARAM: hash algorithm %u is not SHA-1 (1)", pr[0]);
    if (pr[1] != 0) vfail(c, "NSEC3PARAM: flags %u (RFC 5155 section 4.1.2: must be 0)", pr[1]);
    uint16_t iter = rd16(pr + 2);
    size_t sl = pr[4];
    const uint8_t *salt = pr + 5;
    bool optout = false;
    if (c->nn3 > 0) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->n3[0], &rl);
        optout = rl > 1 && (rd[1] & 1);
    }
    c->st->optout = optout;
    zd_n3_t *ex = NULL;
    size_t nex = 0;
    char em[200];
    if (iter > 50) vwarn(c, "NSEC3PARAM: %u iterations (RFC 9276 section 3.1 says 0; section 3.2: a resolver may treat the zone as insecure above its limit)", iter);
    if (!nsec3_chain_set(c, optout, salt, sl, iter, &ex, &nex, em, sizeof(em))) { vfail(c, "NSEC3: %s", em); return; }
    size_t i = 0, j = 0;
    while (i < nex || j < c->nn3) {
        uint8_t ah[20];
        bool owner_ok = true;
        int cmp;
        if (j < c->nn3) {
            const uint8_t *ow = c->n3[j].wire;
            size_t ol = zd_rr_owner_len(&c->n3[j]);
            owner_ok = ol == 33 + c->apex_len && ow[0] == 32 && zone_canon_name_wire_cmp(ow + 33, ol - 33, c->apex, c->apex_len) == 0 && b32hex_hash(ow + 1, 32, ah);
            if (!owner_ok) {
                vfail(c, "%s NSEC3: the owner is not a hash label of the zone", owner_text(&c->n3[j]));
                j++;
                continue;
            }
        }
        if (i >= nex) cmp = 1;
        else if (j >= c->nn3) cmp = -1;
        else cmp = memcmp(ex[i].hash, ah, 20);
        if (cmp < 0) {
            vfail(c, "%s: no NSEC3 record (hash owner missing from the chain)", ex[i].name_idx >= 0 ? owner_text(&c->data[c->z.names[ex[i].name_idx].first]) : "an empty non-terminal");
            i++;
            continue;
        }
        if (cmp > 0) {
            vfail(c, "%s NSEC3: this hash is no name of the zone%s", owner_text(&c->n3[j]), optout ? " (or an opt-out name)" : "");
            j++;
            continue;
        }
        size_t e = j + 1;
        while (e < c->nn3 && zone_canon_name_wire_cmp(c->n3[e].wire, zd_rr_owner_len(&c->n3[e]), c->n3[j].wire, zd_rr_owner_len(&c->n3[j])) == 0) e++;
        if (e - j > 1) vfail(c, "%s: more than one NSEC3 record", owner_text(&c->n3[j]));
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->n3[j], &rl);
        const char *own = owner_text(&c->n3[j]);
        bool bad = false;
        if (rl < 6 || (size_t)rd[4] + 6 > rl) { vfail(c, "%s NSEC3: the RDATA is malformed", own); bad = true; }
        else {
            size_t ss = rd[4], hl = rd[5 + ss];
            if (6 + ss + hl > rl || hl != 20) { vfail(c, "%s NSEC3: the RDATA is malformed", own); bad = true; }
            else {
                if (rd[0] != 1 || rd16(rd + 2) != iter || ss != sl || memcmp(rd + 5, salt, sl) != 0)
                    vfail(c, "%s NSEC3: the parameters are not those of the NSEC3PARAM", own);
                if ((rd[1] & 0xFE) != 0 || (rd[1] & 1) != (optout ? 1 : 0)) vfail(c, "%s NSEC3: the Opt-Out flag differs from the first record of the chain", own);
                const uint8_t *next = rd + 6 + ss;
                if (memcmp(next, ex[(i + 1) % nex].hash, 20) != 0) vfail(c, "%s NSEC3: the next hashed owner is not the next of the chain", own);
                size_t nt = ex[i].name_idx >= 0 ? expected_types(c, &c->z.names[ex[i].name_idx], true, types) : 0;
                uint16_t have[ZV_TYPES_CAP / 4];
                size_t nh = 0;
                if (!zd_bitmap_decode(next + 20, rl - 6 - ss - 20, have, sizeof(have) / sizeof(have[0]), &nh)) vfail(c, "%s NSEC3: the type bitmap is malformed", own);
                else if (!bitmap_equal(next + 20, rl - 6 - ss - 20, types, nt, tmp)) vfail(c, "%s NSEC3: the type bitmap is not the types of the name", own);
            }
        }
        (void)bad;
        i++;
        j = e;
    }
    c->st->chain_records = c->nn3;
    free(ex);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* ZONEMD                                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

static void check_zonemd(vctx_t *c) {
    zone_canon_rr_t *set = NULL;
    size_t n = 0;
    bool any = false;
    bool seen[3][3];                  /* [scheme 0..2][hash algorithm 0..2]: the combinations of the ZONEMD RRs met (RFC 8976 section 4 item 4) */
    memset(seen, 0, sizeof(seen));
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        if (!nm->apex) continue;
        for (size_t k = nm->first; k < nm->first + nm->n; k++) {
            if (zd_rr_type(&c->data[k]) != 63) continue;
            size_t rl;
            const uint8_t *rd = zd_rr_rdata(&c->data[k], &rl);
            if (rl < 6 + 12) { vfail(c, "ZONEMD: the RDATA is malformed"); continue; }
            any = true;
            c->st->zonemd = true;
            if (rd[4] <= 2 && rd[5] <= 2) {
                if (seen[rd[4]][rd[5]]) vfail(c, "ZONEMD: more than one ZONEMD record with scheme %u and hash algorithm %u (RFC 8976 section 4: each MUST be a unique combination)", rd[4], rd[5]);
                seen[rd[4]][rd[5]] = true;
            }
            if (rd32(rd) != c->soa_serial) vfail(c, "ZONEMD: the serial %u is not the SOA serial %u (RFC 8976 section 3.3.2)", rd32(rd), c->soa_serial);
            if (rd[4] != 1 || (rd[5] != 1 && rd[5] != 2)) continue;          /* a scheme or hash algorithm this check does not know: ignored (RFC 8976 section 4) */
            size_t want = rd[5] == 1 ? 48 : 64;
            if (rl - 6 != want) { vfail(c, "ZONEMD: the digest is %zu octets, the hash algorithm needs %zu", rl - 6, want); continue; }
            if (!set) {
                const dns_record_t *bad = NULL;
                zone_canon_status_t zs = zone_canon_zonemd_set(c->arena, c->domain, &set, &n, &bad);
                if (zs != ZONE_CANON_OK) { vfail(c, "ZONEMD: the zone cannot be put in canonical form"); return; }
            }
            uint8_t md[64];
            unsigned int ml = 0;
            if (!zone_canon_digest(set, n, rd[5], md, &ml) || ml != want || memcmp(md, rd + 6, want) != 0) vfail(c, "ZONEMD: the digest is not the digest of the zone (RFC 8976 section 3.3)");
        }
    }
    (void)any;
    zone_canon_free(set, n);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the run                                                                                                         */
/* ------------------------------------------------------------------------------------------------------------- */

static bool take_keys(vctx_t *c) {
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        if (!nm->apex) continue;
        for (size_t k = nm->first; k < nm->first + nm->n; k++) {
            if (zd_rr_type(&c->data[k]) != 48) continue;
            size_t rl;
            const uint8_t *rd = zd_rr_rdata(&c->data[k], &rl);
            char em[160];
            if (rl < 5 || rd[2] != 3) { vfail(c, "DNSKEY: the RDATA is malformed or the protocol is not 3"); continue; }
            EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, em, sizeof(em));
            if (!pub) { vfail(c, "DNSKEY (algorithm %u): %s", rd[3], em); continue; }
            vkey_t *nk = realloc(c->keys, (c->nkeys + 1) * sizeof(*nk));
            if (!nk) { EVP_PKEY_free(pub); return false; }
            c->keys = nk;
            c->keys[c->nkeys].alg = rd[3];
            c->keys[c->nkeys].tag = dns_dnssec_key_tag(rd, rl);
            c->keys[c->nkeys].flags = rd16(rd);
            c->keys[c->nkeys].pub = pub;
            c->nkeys++;
            if ((rd16(rd) & ZD_KEYFLAG_ZONE) && !(rd16(rd) & ZD_KEYFLAG_REVOKE)) c->algs[rd[3]] = true;     /* an algorithm only a non-zone or revoked key has asks nothing of the signatures */
        }
    }
    return true;
}

int zv_verify_zone(const zone_arena_t *arena, const char *domain, const zv_params_t *p, zv_report_t report, void *ud, zv_stats_t *st, char *err, size_t errlen) {
    vctx_t *c = calloc(1, sizeof(*c));
    if (!c) { snprintf(err, errlen, "out of memory"); return -1; }
    memset(st, 0, sizeof(*st));
    c->arena = arena;
    c->domain = domain;
    c->now = p->now;
    c->report = report;
    c->ud = ud;
    c->st = st;
    int rc = -1;
    uint16_t *types = NULL;
    uint8_t *tmp = NULL;
    long al = write_uncompressed_name(c->apex, 0, sizeof(c->apex), domain);
    if (al < 0) { snprintf(err, errlen, "the zone name is not a domain name"); goto out; }
    c->apex_len = (size_t)al;
    size_t cap = arena->count ? arena->count : 1;
    c->data = calloc(cap, sizeof(*c->data));
    c->sigs = calloc(cap, sizeof(*c->sigs));
    c->nsec = calloc(cap, sizeof(*c->nsec));
    c->n3 = calloc(cap, sizeof(*c->n3));
    c->sidx = calloc(cap, sizeof(*c->sidx));
    types = malloc(ZV_TYPES_CAP * sizeof(*types));
    tmp = malloc(ZD_BITMAP_MAX + 16);
    if (!c->data || !c->sigs || !c->nsec || !c->n3 || !c->sidx || !types || !tmp) { snprintf(err, errlen, "out of memory"); goto out; }
    for (size_t i = 0; i < arena->count; i++) {
        const dns_record_t *r = &arena->records[i];
        zone_canon_rr_t rr;
        if (!zone_canon_rr(r, &rr)) { vfail(c, "%s %s: the record cannot be put in wire form", r->name, dns_type_to_string(r->type_code)); continue; }
        if (r->type_code == 46) c->sigs[c->nsigs++] = rr;
        else if (r->type_code == 47) c->nsec[c->nnsec++] = rr;
        else if (r->type_code == 50) c->n3[c->nn3++] = rr;
        else c->data[c->ndata++] = rr;
    }
    zd_sort_rrs(c->data, c->ndata);
    zd_sort_rrs(c->sigs, c->nsigs);
    zd_sort_rrs(c->nsec, c->nnsec);
    zd_sort_rrs(c->n3, c->nn3);
    if (!zd_zone_build(&c->z, c->data, c->ndata, c->apex, c->apex_len, err, errlen)) goto out;
    size_t bad = 0;
    c->nsidx = zd_sig_index(c->sigs, c->nsigs, c->sidx, &bad);
    if (bad) vfail(c, "%zu RRSIG records are not readable", bad);
    /* the apex: SOA, DNSKEY */
    bool have_soa = false;
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        if (!nm->apex) continue;
        for (size_t k = nm->first; k < nm->first + nm->n; k++)
            if (zd_rr_type(&c->data[k]) == 6) {
                size_t rl;
                const uint8_t *rd = zd_rr_rdata(&c->data[k], &rl);
                if (rl >= 22 && !have_soa) {
                    have_soa = true;
                    c->soa_ttl = zd_rr_ttl(&c->data[k]);
                    c->soa_serial = rd32(rd + rl - 20);
                    c->soa_minimum = rd32(rd + rl - 4);
                }
            }
    }
    if (!have_soa) { vfail(c, "the zone has no SOA record at the apex"); rc = 1; goto out; }
    if (!take_keys(c)) { snprintf(err, errlen, "out of memory"); goto out; }
    if (c->nkeys == 0) { vfail(c, "the apex has no DNSKEY record"); rc = 1; goto out; }

    /* the RRsets of the data, then the chain's */
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        size_t k = nm->first, end = nm->first + nm->n;
        while (k < end) {
            uint16_t t = zd_rr_type(&c->data[k]);
            size_t e = k + 1;
            while (e < end && zd_rr_type(&c->data[e]) == t) e++;
            bool required = nm->kind == ZD_AUTH || (nm->kind == ZD_DELEG && t == 43);
            check_rrset(c, &c->data[k], e - k, t, nm->labels, required, nm->apex && (t == 48 || t == 59 || t == 60));
            k = e;
        }
    }
    for (int pass = 0; pass < 2; pass++) {
        const zone_canon_rr_t *arr = pass ? c->n3 : c->nsec;
        size_t na = pass ? c->nn3 : c->nnsec;
        for (size_t k = 0; k < na;) {
            size_t e = k + 1, ol = zd_rr_owner_len(&arr[k]);
            while (e < na && zd_rr_owner_len(&arr[e]) == ol && memcmp(arr[e].wire, arr[k].wire, ol) == 0) e++;
            check_rrset(c, &arr[k], e - k, pass ? 50 : 47, zd_rrsig_labels(arr[k].wire, ol), true, false);
            k = e;
        }
    }
    for (size_t i = 0; i < c->nsidx; i++)
        if (!c->sidx[i].used) {
            vfail(c, "%s RRSIG %s: there is no such RRset", owner_text(c->sidx[i].rr), dns_type_to_string(c->sidx[i].covered));
        }
    /* the chain */
    bool nsec3_zone = false;
    for (size_t i = 0; i < c->z.nnames; i++)
        if (c->z.names[i].apex)
            for (size_t k = c->z.names[i].first; k < c->z.names[i].first + c->z.names[i].n; k++)
                if (zd_rr_type(&c->data[k]) == 51) nsec3_zone = true;
    c->st->nsec3 = nsec3_zone;
    if (nsec3_zone) {
        if (c->nnsec) vfail(c, "the zone has NSEC3PARAM and also %zu NSEC records", c->nnsec);
        check_nsec3_chain(c, types, tmp);
    } else {
        if (c->nn3) vfail(c, "the zone has %zu NSEC3 records but no NSEC3PARAM", c->nn3);
        if (c->nnsec == 0 && c->nn3 == 0) vfail(c, "the zone has no NSEC or NSEC3 chain");
        else check_nsec_chain(c, types, tmp);
    }
    check_zonemd(c);
    rc = st->errors ? 1 : 0;
out:
    free(types);
    free(tmp);
    free(c->buf);
    for (size_t i = 0; i < c->nkeys; i++) EVP_PKEY_free(c->keys[i].pub);
    free(c->keys);
    free(c->sidx);
    zd_zone_free(&c->z);
    zone_canon_free(c->data, c->ndata);
    zone_canon_free(c->sigs, c->nsigs);
    zone_canon_free(c->nsec, c->nnsec);
    zone_canon_free(c->n3, c->nn3);
    free(c);
    return rc;
}
