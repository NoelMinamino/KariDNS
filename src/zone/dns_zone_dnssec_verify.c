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
#include "dns_dnssec_alg.h"
#include "dns_dnssec_key.h"
#include "dns_utils.h"
#include "dns_wire.h"

#define ZV_REPORT_MAX 100
#define ZV_BIND_MAXITER 50       /* BIND 9.20: DNS_NSEC3_MAXITERATIONS, the iterations an NSEC3PARAM may have for the chain to be used */

typedef struct {
    uint8_t alg;
    uint16_t tag, flags;
    EVP_PKEY *pub;
    size_t rr;                 /* the index of its RR in data */
    unsigned nth;              /* the keys before it that have its algorithm and key tag */
} vkey_t;

typedef struct {
    const zone_arena_t *arena;
    const char *domain;
    uint8_t apex[256];
    size_t apex_len;
    uint32_t now;
    bool ignore_kskflag, keyset_kskonly;     /* dnssec-verify -z, -x */
    bool strict, zonemd;                    /* the checks that BIND's dnssec-verify does not make (see dns_zone_dnssec_verify.h) */
    unsigned char act[256], bad[256];       /* the algorithms the zone is checked for, and those found not fully signed */
    bool has_sep[256];                      /* the DNSKEY RRset has a zone key with the SEP flag, not revoked, of the algorithm */
    bool goodksk;                           /* a key-signing key signs the DNSKEY RRset */
    zv_report_t report;
    void *ud;
    zv_report_t info;
    void *info_ud;
    zv_stats_t *st;
    size_t reported;

    zone_canon_rr_t *data, *sigs, *nsec, *n3;
    size_t ndata, nsigs, nnsec, nn3, datacap;
    zd_zone_t z;
    zd_sigent_t *sidx;
    size_t nsidx;
    vkey_t *keys;
    size_t nkeys;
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
    char buf[2560];                         /* (the longest: a revoked KSK in BIND's text, 1024 characters and the zone name) */
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    c->report(c->ud, buf);
}

/* a line that is no error (BIND: a warning of the verification) */
static void vwarn(vctx_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void vwarn(vctx_t *c, const char *fmt, ...) {
    if (!c->report) return;
    char buf[400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    c->report(c->ud, buf);
}

static const char *owner_text(const zone_canon_rr_t *rr) { return rr->rec ? rr->rec->name : "?"; }

/* ------------------------------------------------------------------------------------------------------------- */
/* one RRSIG                                                                                                       */
/* ------------------------------------------------------------------------------------------------------------- */

#define ZV_WHY 360

/* Does the RRSIG `se` verify over the RRset set[0 .. n) (BIND: dns_dnssec_verify(), and the TTL test of verifyset())?  true: it does, the flags of its key in *kflags.  false: *why says
 * what is wrong with it (nothing is reported here: the caller says what it needs to say).  dnskey_apex: the RRset is the apex DNSKEY RRset (a revoked key may sign it, RFC 5011 section 2.1).
 * only: the signature is to be of this key; NULL: of any key with its algorithm and key tag (RFC 4035 section 5.3.1: each is tried, at most ZD_SAME_TAG_MAX). */
static bool check_sig(vctx_t *c, const zd_sigent_t *se, const zone_canon_rr_t *set, size_t n, uint8_t labels, uint32_t ttl, bool dnskey_apex, const vkey_t *only, uint16_t *kflags, char *why) {
    size_t rl;
    const uint8_t *rd = zd_rr_rdata(se->rr, &rl);
    zd_rrsig_t h;
    why[0] = '\0';
    if (!zd_rrsig_parse(rd, rl, &h)) { snprintf(why, ZV_WHY, "the RDATA is not an RRSIG"); return false; }
    if (h.orig_ttl != ttl) { snprintf(why, ZV_WHY, "TTL mismatch for keytag %u: Original TTL %u is not the TTL of the RRset (%u)", h.tag, h.orig_ttl, ttl); return false; }
    if (zone_canon_name_wire_cmp(h.signer, h.signer_len, c->apex, c->apex_len) != 0) { snprintf(why, ZV_WHY, "the signer is not the zone apex"); return false; }
    /* BIND: Labels over the labels of the owner is wrong; less is the expansion of a wildcard (RFC 4034 section 3.1.3), the signed data has the wildcard as the owner (section 3.1.8.3).
     * KariDNS (strict): a signature in a zone file has the Labels of its owner, the expansion is the resolver's business. */
    if (h.labels > labels || (c->strict && h.labels != labels)) { snprintf(why, ZV_WHY, "Labels is %u, the owner has %u (RFC 4034 section 3.1.3)", h.labels, labels); return false; }
    if (zd_serial_gt(h.inception, c->now)) { snprintf(why, ZV_WHY, "(key %u): the inception is in the future", h.tag); return false; }
    if (zd_serial_gt(c->now, h.expiration)) { snprintf(why, ZV_WHY, "(key %u): expired", h.tag); return false; }
    if (zd_serial_gt(h.inception, h.expiration)) { snprintf(why, ZV_WHY, "(key %u): the expiration is before the inception", h.tag); return false; }
    bool have = false, refused = false;
    for (size_t i = 0; i < c->nkeys; i++) {
        const vkey_t *k = &c->keys[i];
        if (k->alg != h.alg || k->tag != h.tag || k->nth >= ZD_SAME_TAG_MAX || (only && k != only)) continue;
        have = true;
        /* RFC 4034 section 2.1.1: a DNSKEY with the Zone Key bit clear MUST NOT verify an RRSIG over an RRset; RFC 5011 section 2.1: a revoked key signs only the
         * DNSKEY RRset (its self-signature), so it is no key for another RRset */
        if (c->strict && (!(k->flags & ZD_KEYFLAG_ZONE) || ((k->flags & ZD_KEYFLAG_REVOKE) && !dnskey_apex))) { refused = true; continue; }     /* BIND does not look at the flags of the key */
        bool wild = h.labels < labels;
        size_t need = wild ? zd_signed_data_wild_size(set, n, h.signer_len, h.labels) : zd_signed_data_size(set, n, h.signer_len);
        if (need > c->bufcap) {
            uint8_t *nb = realloc(c->buf, need);
            if (!nb) { snprintf(why, ZV_WHY, "out of memory"); return false; }
            c->buf = nb;
            c->bufcap = need;
        }
        size_t dl = wild ? zd_signed_data_wild(c->buf, &h, set, n) : zd_signed_data(c->buf, &h, set, n);
        if (dns_dnssec_verify(k->pub, k->alg, c->buf, dl, h.sig, h.sig_len) == 1) {
            *kflags = k->flags;
            return true;
        }
    }
    if (!have) snprintf(why, ZV_WHY, "no DNSKEY with algorithm %u and key tag %u", h.alg, h.tag);
    else if (refused) snprintf(why, ZV_WHY, "(algorithm %u, key %u): the key is no zone key (RFC 4034 section 2.1.1), or it is revoked and signs more than the DNSKEY RRset (RFC 5011 section 2.1)", h.alg, h.tag);
    else snprintf(why, ZV_WHY, "(algorithm %u, key %u): the signature does not verify", h.alg, h.tag);
    return false;
}

static const char *alg_name(unsigned a, char *buf, size_t cap) {
    const char *m = dns_dnssec_alg_mnemonic(a);
    if (m) snprintf(buf, cap, "%s", m);
    else snprintf(buf, cap, "%u", a);
    return buf;
}

/* an RRset: the RRs set[0 .. n) (one owner and type); required: it must be signed.
 * BIND 9.20 verifyset(): every algorithm the zone is checked for (act) needs one signature that verifies; a signature of another algorithm, or one that is not good next to a good one
 * of its algorithm, is no error.  What is wrong with the signatures that did not verify is reported after the line that says the algorithm is not complete (the text of a problem is ours). */
static void check_rrset(vctx_t *c, const zone_canon_rr_t *set, size_t n, uint16_t type, uint8_t labels, bool required, bool sep_apex, bool deleg_ns) {
    /* sep_apex: an apex RRset that a key-signing key must sign: DNSKEY, and CDS / CDNSKEY.  RFC 7344 section 4.1: the CDS / CDNSKEY RRset "MUST be signed with a key that is
     * represented in both the current DNSKEY and DS RRsets"; the verifier does not know the DS RRset, so a signature of the keys that BIND lets sign the DNSKEY RRset stands in for
     * it (a key with the SEP flag, a key of an algorithm that has none, any key with -z) */
    bool dnskey_apex = sep_apex && type == 48;
    size_t ol = zd_rr_owner_len(&set[0]);
    uint32_t ttl = zd_rr_ttl(&set[0]);
    const char *own = owner_text(&set[0]), *tn = dns_type_to_string(type);
    c->st->rrsets++;
    size_t lo, hi;
    zd_sig_range(c->sidx, c->nsidx, set[0].wire, ol, type, &lo, &hi);
    if (!required) {
        /* BIND 9.20 verifynode(): the signatures of a delegation's NS RRset are a warning, those of glue and of occluded data are not looked at.  KariDNS (strict): all of them are errors
         * (RFC 4035 section 2.2: such RRsets are not signed). */
        for (size_t i = lo; i < hi; i++) {
            c->sidx[i].used = 1;
            if (c->strict) vfail(c, "%s %s: an RRSIG over an RRset that is not signed (a delegation NS RRset, glue or an occluded name: RFC 4035 section 2.2)", own, tn);
            else if (deleg_ns && i == lo) vwarn(c, "Warning: Found unexpected signatures for %.*s/NS", (int)(strlen(own) - (own[strlen(own) - 1] == '.' ? 1 : 0)), own);
        }
        return;
    }
    if (lo == hi) {
        vfail(c, "No signatures for %s/%s", own, tn);
        for (unsigned a = 0; a < 256; a++) if (c->act[a]) c->bad[a] = 1;
        return;
    }
    bool good[256], keyok[256];
    memset(good, 0, sizeof(good));
    memset(keyok, 0, sizeof(keyok));
    char (*why)[ZV_WHY] = malloc((hi - lo) * sizeof(*why));
    uint8_t *walg = malloc(hi - lo);
    if (!why || !walg) { free(why); free(walg); vfail(c, "out of memory"); return; }
    for (size_t i = lo; i < hi; i++) {
        c->sidx[i].used = 1;
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(c->sidx[i].rr, &rl);
        zd_rrsig_t h;
        uint16_t kf = 0;
        c->st->rrsigs++;
        walg[i - lo] = 0;
        why[i - lo][0] = '\0';
        if (!zd_rrsig_parse(rd, rl, &h)) { snprintf(why[i - lo], ZV_WHY, "the RDATA is not an RRSIG"); continue; }
        walg[i - lo] = h.alg;
        if (!c->act[h.alg]) continue;                      /* an algorithm the zone is not checked for: BIND does not look at it */
        if (check_sig(c, &c->sidx[i], set, n, labels, ttl, dnskey_apex, NULL, &kf, why[i - lo])) {
            good[h.alg] = true;
            c->st->rrsigs_ok++;
            /* RFC 5011 section 2.1: a revoked key is no trust anchor and signs no CDS / CDNSKEY; the keys that BIND lets sign the DNSKEY RRset are those with the SEP flag, the keys of an
             * algorithm without a key-signing key, and every key with -z */
            if (!(kf & ZD_KEYFLAG_REVOKE) && ((kf & ZD_KEYFLAG_SEP) || c->ignore_kskflag || !c->has_sep[h.alg])) keyok[h.alg] = true;
        }
    }
    for (unsigned a = 0; a < 256; a++) {
        if (!c->act[a]) continue;
        char an[24];
        if (!good[a]) {
            vfail(c, "No correct %s signature for %s %s", alg_name(a, an, sizeof(an)), own, tn);
            c->bad[a] = 1;
            for (size_t i = lo; i < hi; i++)
                if (walg[i - lo] == a && why[i - lo][0]) vfail(c, "%s RRSIG %s: %s", own, tn, why[i - lo]);
        } else if (c->strict && sep_apex && !keyok[a] && !(dnskey_apex)) {
            vfail(c, "%s %s: no valid RRSIG of a key that signs the DNSKEY RRset (a key-signing key) of algorithm %u (RFC 7344 section 4.1)", own, tn, a);
            c->bad[a] = 1;
        }
    }
    free(why);
    free(walg);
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
    /* BIND 9.20 isoptout(): the zone is opt-out when the NSEC3 of the apex (its hash is the first of the expected chain without opt-out) has the flag.  The flags of the other NSEC3 RRs
     * are not compared (KariDNS, strict: they must equal it). */
    bool optout = false;
    zd_n3_t *ex = NULL;
    size_t nex = 0;
    char em[200];
    if (!zd_nsec3_set(&c->z, false, salt, sl, iter, &ex, &nex, em, sizeof(em))) { vfail(c, "NSEC3: %s", em); return; }
    for (size_t q = 0; q < nex && c->nn3 > 0; q++) {
        if (ex[q].name_idx < 0 || !c->z.names[ex[q].name_idx].apex) continue;
        for (size_t j = 0; j < c->nn3; j++) {
            uint8_t ah[20];
            const uint8_t *ow = c->n3[j].wire;
            size_t ol = zd_rr_owner_len(&c->n3[j]), rl;
            const uint8_t *rd = zd_rr_rdata(&c->n3[j], &rl);
            if (ol == 33 + c->apex_len && ow[0] == 32 && b32hex_hash(ow + 1, 32, ah) && memcmp(ah, ex[q].hash, 20) == 0 && rl > 1) { optout = (rd[1] & 1) != 0; break; }
        }
        break;
    }
    c->st->optout = optout;
    if (optout) {
        free(ex);
        ex = NULL;
        nex = 0;
        if (!nsec3_chain_set(c, true, salt, sl, iter, &ex, &nex, em, sizeof(em))) { vfail(c, "NSEC3: %s", em); return; }
    }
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
                if (c->strict) vfail(c, "%s NSEC3: the owner is not a hash label of the zone", owner_text(&c->n3[j]));       /* BIND does not look at it */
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
        /* BIND: of the NSEC3 RRs of a name those with the parameters of the NSEC3PARAM count, and two of them are an error ("Multiple NSEC3 records with the same parameter set"); the others
         * are not looked at.  KariDNS (strict): one NSEC3 RR per name. */
        size_t pick = j, same = 0;
        for (size_t q = j; q < e; q++) {
            size_t ql;
            const uint8_t *qd = zd_rr_rdata(&c->n3[q], &ql);
            if (ql >= 5 + 1 && (size_t)qd[4] + 6 <= ql && qd[0] == 1 && rd16(qd + 2) == iter && qd[4] == sl && memcmp(qd + 5, salt, sl) == 0) { if (same++ == 0) pick = q; }
        }
        if (c->strict ? e - j > 1 : same > 1) vfail(c, "%s: %s", owner_text(&c->n3[j]), c->strict ? "more than one NSEC3 record" : "Multiple NSEC3 records with the same parameter set");
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&c->n3[pick], &rl);
        const char *own = owner_text(&c->n3[pick]);
        bool bad = false;
        if (rl < 6 || (size_t)rd[4] + 6 > rl) { vfail(c, "%s NSEC3: the RDATA is malformed", own); bad = true; }
        else {
            size_t ss = rd[4], hl = rd[5 + ss];
            if (6 + ss + hl > rl || hl != 20) { vfail(c, "%s NSEC3: the RDATA is malformed", own); bad = true; }
            else {
                if (rd[0] != 1 || rd16(rd + 2) != iter || ss != sl || memcmp(rd + 5, salt, sl) != 0)
                    vfail(c, "%s NSEC3: the parameters are not those of the NSEC3PARAM", own);
                if (c->strict && ((rd[1] & 0xFE) != 0 || (rd[1] & 1) != (optout ? 1 : 0))) vfail(c, "%s NSEC3: the flags are not those of the NSEC3 of the apex (RFC 5155 section 3.1.2)", own);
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
    bool chk = c->zonemd || c->strict;          /* BIND's dnssec-verify does not look at a ZONEMD */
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
            if (rl < 6 + 12) { if (chk) vfail(c, "ZONEMD: the RDATA is malformed"); continue; }
            any = true;
            c->st->zonemd = true;
            if (!chk) continue;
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
            /* a key that cannot be read signs nothing; BIND counts it (apex_checks) and goes on, KariDNS (strict) reports it */
            if (rl < 5 || rd[2] != 3) { if (c->strict) vfail(c, "DNSKEY: the RDATA is malformed or the protocol is not 3"); continue; }
            EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, em, sizeof(em));
            if (!pub) { if (c->strict) vfail(c, "DNSKEY (algorithm %u): %s", rd[3], em); continue; }
            /* a key OpenSSL takes that BIND 9.20 does not read (dst_key_fromdns(): an RSA exponent that is even or above 2^32 + 1, ...): it verifies nothing for BIND either */
            const char *be = dns_dnssec_dnskey_bind_error(rd, rl);
            if (be) { if (c->strict) vfail(c, "DNSKEY (algorithm %u): %s", rd[3], be); EVP_PKEY_free(pub); continue; }
            vkey_t *nk = realloc(c->keys, (c->nkeys + 1) * sizeof(*nk));
            if (!nk) { EVP_PKEY_free(pub); return false; }
            c->keys = nk;
            c->keys[c->nkeys].alg = rd[3];
            c->keys[c->nkeys].tag = dns_dnssec_key_tag(rd, rl);
            c->keys[c->nkeys].flags = rd16(rd);
            c->keys[c->nkeys].pub = pub;
            c->keys[c->nkeys].rr = k;
            c->keys[c->nkeys].nth = 0;
            for (size_t j = 0; j < c->nkeys; j++) if (c->keys[j].alg == rd[3] && c->keys[j].tag == c->keys[c->nkeys].tag) c->keys[c->nkeys].nth++;
            if (c->keys[c->nkeys].nth == ZD_SAME_TAG_MAX)
                vwarn(c, "Warning: more than %d keys have the algorithm %u and the key tag %u: only the first %d are tried", ZD_SAME_TAG_MAX, rd[3], c->keys[c->nkeys].tag, ZD_SAME_TAG_MAX);
            c->nkeys++;
            if ((rd16(rd) & ZD_KEYFLAG_ZONE) && !(rd16(rd) & ZD_KEYFLAG_REVOKE) && (rd16(rd) & ZD_KEYFLAG_SEP)) c->has_sep[rd[3]] = true;
        }
    }
    return true;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the apex: BIND 9.20 lib/dns/zoneverify.c check_apex_rrsets(), check_dnskey(), determine_active_algorithms()      */
/* ------------------------------------------------------------------------------------------------------------- */

static void info(vctx_t *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void info(vctx_t *c, const char *fmt, ...) {
    if (!c->info) return;
    char buf[400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    c->info(c->info_ud, buf);
}

/* a signature over the RRset set[0 .. n) by the key that is good now (BIND dns_dnssec_selfsigns() / dns_dnssec_signs(): by this key, not by another one that has its key tag).
 * key NULL: a DNSKEY that cannot be read signs nothing */
static bool key_signs(vctx_t *c, const zone_canon_rr_t *set, size_t n, uint16_t type, uint8_t labels, const vkey_t *key) {
    size_t lo, hi;
    if (!key) return false;
    zd_sig_range(c->sidx, c->nsidx, set[0].wire, zd_rr_owner_len(&set[0]), type, &lo, &hi);
    for (size_t i = lo; i < hi; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(c->sidx[i].rr, &rl);
        zd_rrsig_t h;
        uint16_t kf;
        char why[ZV_WHY];
        if (!zd_rrsig_parse(rd, rl, &h) || h.alg != key->alg || h.tag != key->tag) continue;
        if (check_sig(c, &c->sidx[i], set, n, labels, zd_rr_ttl(&set[0]), type == 48, key, &kf, why)) return true;
    }
    return false;
}


/* why the signatures of an RRset do not verify, when the zone is refused before the RRsets are looked at */
static void explain_sigs(vctx_t *c, const zone_canon_rr_t *set, size_t n, uint16_t type, uint8_t labels) {
    size_t lo, hi;
    zd_sig_range(c->sidx, c->nsidx, set[0].wire, zd_rr_owner_len(&set[0]), type, &lo, &hi);
    for (size_t i = lo; i < hi; i++) {
        uint16_t kf;
        char why[ZV_WHY];
        if (!check_sig(c, &c->sidx[i], set, n, labels, zd_rr_ttl(&set[0]), type == 48, NULL, &kf, why) && why[0]) vfail(c, "%s RRSIG %s: %s", owner_text(&set[0]), dns_type_to_string(type), why);
    }
}

static bool apex_checks(vctx_t *c) {
    const zone_canon_rr_t *dk = NULL, *soa = NULL;
    size_t ndk = 0, nsoa = 0;
    uint8_t labels = 0;
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        if (!nm->apex) continue;
        labels = nm->labels;
        for (size_t k = nm->first; k < nm->first + nm->n; k++) {
            uint16_t t = zd_rr_type(&c->data[k]);
            if (t == 48) { if (!dk) dk = &c->data[k]; ndk++; }
            else if (t == 6) { if (!soa) soa = &c->data[k]; nsoa++; }
        }
    }
    if (!dk || c->nkeys == 0) { vfail(c, "Zone contains no DNSSEC keys"); return false; }
    size_t lo, hi;
    zd_sig_range(c->sidx, c->nsidx, dk[0].wire, zd_rr_owner_len(&dk[0]), 48, &lo, &hi);
    if (lo == hi) { vfail(c, "DNSKEY is not signed (keys offline or inactive?)"); return false; }
    zd_sig_range(c->sidx, c->nsidx, soa[0].wire, zd_rr_owner_len(&soa[0]), 6, &lo, &hi);
    if (lo == hi) { vfail(c, "SOA is not signed (keys offline or inactive?)"); return false; }
    /* NSEC / NSEC3PARAM at the apex that are not signed; a usable chain */
    bool apex_nsec = false, n3p_ok = false;
    for (size_t j = 0; j < c->nnsec; j++)
        if (zone_canon_name_wire_cmp(c->nsec[j].wire, zd_rr_owner_len(&c->nsec[j]), c->apex, c->apex_len) == 0) apex_nsec = true;
    if (apex_nsec) {
        size_t a, b;
        const zone_canon_rr_t *nr = NULL;
        for (size_t j = 0; j < c->nnsec && !nr; j++)
            if (zone_canon_name_wire_cmp(c->nsec[j].wire, zd_rr_owner_len(&c->nsec[j]), c->apex, c->apex_len) == 0) nr = &c->nsec[j];
        zd_sig_range(c->sidx, c->nsidx, nr->wire, zd_rr_owner_len(nr), 47, &a, &b);
        if (a == b) { vfail(c, "NSEC is not signed (keys offline or inactive?)"); return false; }
    }
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        if (!nm->apex) continue;
        for (size_t k = nm->first; k < nm->first + nm->n; k++) {
            if (zd_rr_type(&c->data[k]) != 51) continue;
            size_t a, b, rl;
            zd_sig_range(c->sidx, c->nsidx, c->data[k].wire, zd_rr_owner_len(&c->data[k]), 51, &a, &b);
            if (a == b) { vfail(c, "NSEC3PARAM is not signed (keys offline or inactive?)"); return false; }
            const uint8_t *pr = zd_rr_rdata(&c->data[k], &rl);
            if (rl >= 5 && pr[1] == 0 && rd16(pr + 2) <= ZV_BIND_MAXITER && pr[0] == 1) n3p_ok = true;
        }
    }
    if (!apex_nsec && !n3p_ok) {
        vfail(c, "No usable NSEC/NSEC3 chain for testing");
        size_t np = 0;
        for (size_t i = 0; i < c->z.nnames; i++) {
            const zd_name_t *nm = &c->z.names[i];
            if (!nm->apex) continue;
            for (size_t k = nm->first; k < nm->first + nm->n; k++) {
                if (zd_rr_type(&c->data[k]) != 51) continue;
                size_t rl;
                const uint8_t *pr = zd_rr_rdata(&c->data[k], &rl);
                np++;
                if (rl < 5 || (size_t)pr[4] + 5 != rl) vfail(c, "NSEC3PARAM: the RDATA is malformed");
                else {
                    if (pr[0] != 1) vfail(c, "NSEC3PARAM: hash algorithm %u is not SHA-1 (1)", pr[0]);
                    if (pr[1] != 0) vfail(c, "NSEC3PARAM: flags %u (RFC 5155 section 4.1.2: must be 0)", pr[1]);
                    if (rd16(pr + 2) > ZV_BIND_MAXITER) vfail(c, "NSEC3PARAM: %u iterations: more than %d (BIND dnssec-verify does not use the chain)", rd16(pr + 2), ZV_BIND_MAXITER);
                }
            }
        }
        if (!np && c->nn3) vfail(c, "the zone has %zu NSEC3 records but no NSEC3PARAM", c->nn3);
        return false;
    }

    /* check_dnskey(): every key of the RRset: revoked keys, keys that sign the RRset */
    bool goodksk = false, goodzsk = false;
    size_t ki = 0;                                              /* c->keys has the keys that could be read, in the order of the RRset (vkey_t.rr) */
    for (size_t k = 0; k < ndk; k++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&dk[k], &rl);
        if (rl < 5 || rd[2] != 3) continue;
        uint16_t flags = rd16(rd);
        uint8_t alg = rd[3];
        bool ksk = (flags & ZD_KEYFLAG_SEP) != 0, rev = (flags & ZD_KEYFLAG_ZONE) && (flags & ZD_KEYFLAG_REVOKE);
        while (ki < c->nkeys && &c->data[c->keys[ki].rr] < &dk[k]) ki++;
        const vkey_t *key = ki < c->nkeys && &c->data[c->keys[ki].rr] == &dk[k] ? &c->keys[ki] : NULL;
        bool self = key_signs(c, dk, ndk, 48, labels, key);
        unsigned char *act = ksk ? c->st->ksk_active : c->st->zsk_active, *stb = ksk ? c->st->ksk_standby : c->st->zsk_standby;
        if (rev) {
            if (ksk && !self) {
                /* BIND 9.20 check_dnskey(): dns_rdata_totext() of the RDATA into a buffer of 1024 octets: "flags protocol algorithm", a space, and the key in base64 with a space after
                 * every 56 characters (isc_base64_totext() with the width 60 - 2 of the single-line style); a text that does not fit is "ran out of space".  The RDATA comes from the
                 * zone (up to 65535 octets): its length is checked before anything is written */
                const size_t b64len = 4 * ((rl - 4 + 2) / 3), textlen = (size_t)snprintf(NULL, 0, "%u 3 %u ", flags, alg) + b64len + (b64len ? (b64len - 1) / 56 : 0);
                if (textlen > 1024) { vfail(c, "dns_rdata_totext: ran out of space"); return false; }
                char b64[1024 + 1], text[1024 + 1];
                zd_b64_encode(rd + 4, rl - 4, b64);
                size_t w = (size_t)snprintf(text, sizeof(text), "%u 3 %u ", flags, alg);
                for (size_t i = 0; i < b64len; i++) {
                    if (i > 0 && i % 56 == 0) text[w++] = ' ';
                    text[w++] = b64[i];
                }
                text[w] = '\0';
                const char *own = owner_text(&dk[0]);                  /* dns_name_format(): no final dot, except for the root */
                size_t ol = strlen(own);
                if (ol > 1 && own[ol - 1] == '.') ol--;
                vfail(c, "revoked KSK is not self signed:\n%.*s DNSKEY %s", (int)ol, own, text);
                return false;
            }
            unsigned char *rv = ksk ? c->st->ksk_revoked : c->st->zsk_revoked;
            if (rv[alg] != 255) rv[alg]++;
            continue;
        }
        if (self) {
            if (act[alg] != 255) act[alg]++;
            if (ksk) goodksk = true; else goodzsk = true;
        } else if (!ksk && soa && key_signs(c, soa, nsoa, 6, labels, key)) {
            if (act[alg] != 255) act[alg]++;
        } else if (stb[alg] != 255) {
            stb[alg]++;
        }
    }
    c->goodksk = goodksk;
    if (c->ignore_kskflag) {
        if (!goodksk && !goodzsk) { vfail(c, "No self-signed DNSKEY found"); explain_sigs(c, dk, ndk, 48, labels); return false; }
    } else if (!goodksk) {
        vfail(c, "No self-signed KSK DNSKEY found");
        explain_sigs(c, dk, ndk, 48, labels);
        return false;
    }

    /* determine_active_algorithms() */
    info(c, "Verifying the zone using the following algorithms:");
    for (unsigned a = 0; a < 256; a++) {
        c->act[a] = (c->ignore_kskflag ? (c->st->ksk_active[a] || c->st->zsk_active[a]) : c->st->ksk_active[a] != 0) ? 1 : 0;
        c->st->act_alg[a] = c->act[a];
        if (c->act[a]) { char an[24]; info(c, "- %s", alg_name(a, an, sizeof(an))); }
    }
    if (!c->ignore_kskflag && !c->keyset_kskonly) {
        for (unsigned a = 0; a < 256; a++) {
            if ((c->st->ksk_active[a] != 0) == (c->st->zsk_active[a] != 0)) continue;
            char an[24];
            vfail(c, "Missing %s for algorithm %s", c->st->ksk_active[a] ? "ZSK" : "self-signed KSK", alg_name(a, an, sizeof(an)));
            c->bad[a] = 1;
        }
    }
    return true;
}

/* The RRs of an RRset have one TTL.  BIND's zone loader gives them the TTL of the first RR of the file ("TTL set to prior TTL"), so a signed zone whose RRs differ is one RRset with
 * that TTL for dnssec-verify.  KariDNS (strict): different TTLs in a zone text are an error (RFC 2181 section 5.2). */
static inline void wr32_at(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void same_ttls(vctx_t *c, zone_canon_rr_t *a, size_t n) {
    for (size_t i = 0; i < n;) {
        size_t ol = zd_rr_owner_len(&a[i]);
        uint16_t t = zd_rr_type(&a[i]);
        size_t e = i + 1;
        while (e < n && zd_rr_owner_len(&a[e]) == ol && memcmp(a[e].wire, a[i].wire, ol) == 0 && zd_rr_type(&a[e]) == t) e++;
        size_t first = i;
        for (size_t k = i + 1; k < e; k++)
            if (a[k].rec && a[first].rec && a[k].rec < a[first].rec) first = k;           /* the arena is in the order of the file */
        uint32_t ttl = zd_rr_ttl(&a[first]);
        for (size_t k = i; k < e; k++) {
            if (zd_rr_ttl(&a[k]) == ttl) continue;
            if (c->strict) { vfail(c, "%s %s: the RRs of the RRset have different TTLs (RFC 2181 section 5.2)", owner_text(&a[i]), dns_type_to_string(t)); break; }
            wr32_at(a[k].wire + ol + 4, ttl);
        }
        i = e;
    }
}

/* BIND counts a name that has only an RRSIG as a name of the zone (it needs an NSEC / NSEC3 and gets the bitmap "RRSIG NSEC"): the first RRSIG of such a name goes to the data as a
 * record of the name.  KariDNS (strict) says the signature has no RRset. */
static bool orphan_names(vctx_t *c) {
    size_t d = 0, q = 0;
    size_t extra = 0;
    for (size_t i = 0; i < c->nsigs; i++) {
        size_t ol = zd_rr_owner_len(&c->sigs[i]);
        if (i > 0 && ol == zd_rr_owner_len(&c->sigs[i - 1]) && memcmp(c->sigs[i].wire, c->sigs[i - 1].wire, ol) == 0) continue;
        while (d < c->ndata && zone_canon_name_wire_cmp(c->data[d].wire, zd_rr_owner_len(&c->data[d]), c->sigs[i].wire, ol) < 0) d++;
        if (d < c->ndata && zone_canon_name_wire_cmp(c->data[d].wire, zd_rr_owner_len(&c->data[d]), c->sigs[i].wire, ol) == 0) continue;
        while (q < c->nn3 && zone_canon_name_wire_cmp(c->n3[q].wire, zd_rr_owner_len(&c->n3[q]), c->sigs[i].wire, ol) < 0) q++;
        if (q < c->nn3 && zone_canon_name_wire_cmp(c->n3[q].wire, zd_rr_owner_len(&c->n3[q]), c->sigs[i].wire, ol) == 0) continue;      /* the RRSIG of an NSEC3 RRset */
        if (c->ndata + extra >= c->datacap) break;
        uint8_t *w = malloc(c->sigs[i].len);
        if (!w) return false;
        memcpy(w, c->sigs[i].wire, c->sigs[i].len);
        c->data[c->ndata + extra] = c->sigs[i];
        c->data[c->ndata + extra].wire = w;
        extra++;
    }
    if (extra) {
        c->ndata += extra;
        zd_sort_rrs(c->data, c->ndata);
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
    c->ignore_kskflag = p->ignore_kskflag;
    c->keyset_kskonly = p->keyset_kskonly;
    c->strict = p->strict;
    c->zonemd = p->zonemd;
    c->info = p->info;
    c->info_ud = p->info_ud;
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
    c->datacap = cap;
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
    same_ttls(c, c->data, c->ndata);
    same_ttls(c, c->nsec, c->nnsec);
    same_ttls(c, c->n3, c->nn3);
    if (!orphan_names(c)) { snprintf(err, errlen, "out of memory"); goto out; }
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
    if (!have_soa) { vfail(c, "Zone contains no SOA record"); rc = 1; goto out; }
    if (!take_keys(c)) { snprintf(err, errlen, "out of memory"); goto out; }
    if (!apex_checks(c)) { rc = 1; goto out; }

    /* the RRsets of the data, then the chain's */
    for (size_t i = 0; i < c->z.nnames; i++) {
        const zd_name_t *nm = &c->z.names[i];
        size_t k = nm->first, end = nm->first + nm->n;
        while (k < end) {
            uint16_t t = zd_rr_type(&c->data[k]);
            size_t e = k + 1;
            while (e < end && zd_rr_type(&c->data[e]) == t) e++;
            if (t == 46) { k = e; continue; }                  /* the RRSIG of a name that has nothing else (orphan_names()) */
            bool required = nm->kind == ZD_AUTH || (nm->kind == ZD_DELEG && t == 43);
            check_rrset(c, &c->data[k], e - k, t, nm->labels, required, nm->apex && (t == 48 || t == 59 || t == 60), nm->kind == ZD_DELEG && t == 2);
            k = e;
        }
    }
    for (int pass = 0; pass < 2; pass++) {
        const zone_canon_rr_t *arr = pass ? c->n3 : c->nsec;
        size_t na = pass ? c->nn3 : c->nnsec;
        for (size_t k = 0; k < na;) {
            size_t e = k + 1, ol = zd_rr_owner_len(&arr[k]);
            while (e < na && zd_rr_owner_len(&arr[e]) == ol && memcmp(arr[e].wire, arr[k].wire, ol) == 0) e++;
            check_rrset(c, &arr[k], e - k, pass ? 50 : 47, zd_rrsig_labels(arr[k].wire, ol), true, false, false);
            k = e;
        }
    }
    for (size_t i = 0; i < c->nsidx && c->strict; i++)          /* BIND does not look for the RRset of a signature */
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
    /* check_bad_algorithms() and print_summary() */
    bool anybad = false;
    for (unsigned a = 0; a < 256; a++) {
        if (!c->bad[a]) continue;
        char an[24];
        if (!anybad) info(c, "The zone is not fully signed for the following algorithms:");
        info(c, " %s", alg_name(a, an, sizeof(an)));
        anybad = true;
    }
    if (anybad) info(c, ".");
    if (anybad || st->errors) info(c, "DNSSEC completeness test failed.");
    else if (c->goodksk || c->ignore_kskflag) {
        st->complete = true;
        info(c, "Zone fully signed:");
        for (unsigned a = 0; a < 256; a++) {
            if (!st->ksk_active[a] && !st->ksk_standby[a] && !st->ksk_revoked[a] && !st->zsk_active[a] && !st->zsk_standby[a] && !st->zsk_revoked[a]) continue;
            char an[24];
            alg_name(a, an, sizeof(an));
            info(c, "Algorithm: %s: KSKs: %u active, %u stand-by, %u revoked", an, st->ksk_active[a], st->ksk_standby[a], st->ksk_revoked[a]);
            info(c, "%*sZSKs: %u active, %u %s, %u revoked", (int)strlen(an) + 13, "", st->zsk_active[a], st->zsk_standby[a], c->keyset_kskonly ? "present" : "stand-by", st->zsk_revoked[a]);
        }
    }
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
