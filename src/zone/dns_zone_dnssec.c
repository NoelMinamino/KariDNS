/*
 * dns_zone_dnssec.c - what the zone signer and the zone verifier share.  See dns_zone_dnssec.h.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>

#include "dns_zone_dnssec.h"
#include "dns_dnssec_key.h"
#include "dns_utils.h"
#include "dns_wire.h"

static inline uint8_t lc(uint8_t c) { return (c >= 'A' && c <= 'Z') ? (uint8_t)(c + 32) : c; }
static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)(((unsigned)p[0] << 8) | p[1]); }
static inline uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void wr16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void wr32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

/* ------------------------------------------------------------------------------------------------------------- */
/* RRs in wire form                                                                                                */
/* ------------------------------------------------------------------------------------------------------------- */

static int rr_cmp(const void *a, const void *b) {
    const zone_canon_rr_t *x = a, *y = b;
    zone_canon_wire_t wx = { x->wire, x->len }, wy = { y->wire, y->len };
    return zone_canon_wire_cmp(&wx, &wy);
}

void zd_sort_rrs(zone_canon_rr_t *rrs, size_t n) {
    if (n > 1) qsort(rrs, n, sizeof(*rrs), rr_cmp);
}

bool zd_make_rr(zone_canon_rr_t *out, const uint8_t *owner, size_t owner_len, uint16_t type, uint32_t ttl, const uint8_t *rdata, size_t rdlen) {
    size_t total = owner_len + 10 + rdlen;
    if (total > 65535) return false;
    uint8_t *w = malloc(total);
    if (!w) return false;
    memcpy(w, owner, owner_len);
    wr16(w + owner_len, type);
    wr16(w + owner_len + 2, 1);
    wr32(w + owner_len + 4, ttl);
    wr16(w + owner_len + 8, (unsigned)rdlen);
    if (rdlen) memcpy(w + owner_len + 10, rdata, rdlen);
    out->rec = NULL;
    out->wire = w;
    out->len = (uint16_t)total;
    out->rdata_off = (uint16_t)(owner_len + 10);
    return true;
}

size_t zd_rr_owner_len(const zone_canon_rr_t *rr) { return (size_t)rr->rdata_off - 10; }
uint16_t zd_rr_type(const zone_canon_rr_t *rr) { return rd16(rr->wire + zd_rr_owner_len(rr)); }
uint32_t zd_rr_ttl(const zone_canon_rr_t *rr) { return rd32(rr->wire + zd_rr_owner_len(rr) + 4); }
const uint8_t *zd_rr_rdata(const zone_canon_rr_t *rr, size_t *rdlen) {
    if (rdlen) *rdlen = (size_t)rr->len - rr->rdata_off;
    return rr->wire + rr->rdata_off;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* names                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------- */

static size_t label_offsets(const uint8_t *n, size_t len, uint16_t *offs) {
    size_t cnt = 0, i = 0;
    while (i < len && n[i] != 0 && cnt < ZD_MAX_LABELS) {
        offs[cnt++] = (uint16_t)i;
        i += 1 + (size_t)n[i];
    }
    return cnt;
}

size_t zd_name_label_count(const uint8_t *name, size_t nlen) {
    uint16_t offs[ZD_MAX_LABELS + 1];
    return label_offsets(name, nlen, offs);
}

uint8_t zd_rrsig_labels(const uint8_t *name, size_t nlen) {
    size_t n = zd_name_label_count(name, nlen);
    if (n > 0 && name[0] == 1 && name[1] == '*') n--;      /* RFC 4034 section 3.1.3: not the wildcard label */
    return (uint8_t)n;
}

static bool label_eq(const uint8_t *a, const uint8_t *b) {
    if (a[0] != b[0]) return false;
    for (size_t i = 1; i <= a[0]; i++)
        if (lc(a[i]) != lc(b[i])) return false;
    return true;
}

bool zd_name_in(const uint8_t *name, size_t nlen, const uint8_t *anc, size_t alen) {
    uint16_t no[ZD_MAX_LABELS + 1], ao[ZD_MAX_LABELS + 1];
    size_t nn = label_offsets(name, nlen, no), na = label_offsets(anc, alen, ao);
    if (na > nn) return false;
    for (size_t i = 1; i <= na; i++)
        if (!label_eq(name + no[nn - i], anc + ao[na - i])) return false;
    return true;
}

static bool same_owner(const zone_canon_rr_t *a, const zone_canon_rr_t *b) {
    size_t la = zd_rr_owner_len(a);
    return la == zd_rr_owner_len(b) && memcmp(a->wire, b->wire, la) == 0;
}

bool zd_zone_build(zd_zone_t *z, const zone_canon_rr_t *rrs, size_t nrr, const uint8_t *apex, size_t apex_len, char *err, size_t errlen) {
    memset(z, 0, sizeof(*z));
    z->rrs = rrs;
    z->nrr = nrr;
    z->apex = apex;
    z->apex_len = apex_len;
    z->names = calloc(nrr ? nrr : 1, sizeof(*z->names));
    if (!z->names) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    const uint8_t *cut = NULL;
    size_t cut_len = 0;
    for (size_t i = 0; i < nrr;) {
        size_t j = i + 1;
        while (j < nrr && same_owner(&rrs[i], &rrs[j])) j++;
        size_t ol = zd_rr_owner_len(&rrs[i]);
        const uint8_t *ow = rrs[i].wire;
        if (!zd_name_in(ow, ol, apex, apex_len)) {
            snprintf(err, errlen, "a record is outside the zone");
            zd_zone_free(z);
            return false;
        }
        zd_name_t *nm = &z->names[z->nnames++];
        nm->first = i;
        nm->n = j - i;
        nm->wire = ow;
        nm->wlen = ol;
        nm->apex = (ol == apex_len && memcmp(ow, apex, ol) == 0);
        nm->labels = zd_rrsig_labels(ow, ol);
        const bool wildcard = ow[0] == 1 && ow[1] == '*';
        bool cuts = false;
        for (size_t k = i; k < j; k++) {
            uint16_t t = zd_rr_type(&rrs[k]);
            if (zone_cut_makes(t, wildcard)) cuts = true;
            if (zone_cut_signs(t)) nm->has_signed = true;
            if (t == 43) nm->has_ds = true;
            else if (t == 39) nm->has_dname = true;
        }
        if (cut && !(ol > cut_len && zd_name_in(ow, ol, cut, cut_len))) cut = NULL;   /* sub-names of a name follow it: once outside, always */
        if (cut) {
            nm->kind = ZD_OCCLUDED;
        } else if (!nm->apex && cuts) {
            nm->kind = ZD_DELEG;
            cut = ow;
            cut_len = ol;
        } else {
            nm->kind = ZD_AUTH;
            if (nm->has_dname) {                     /* RFC 6672 section 2.3: the DNAME owner is the zone's, the names below it are not */
                cut = ow;
                cut_len = ol;
            }
        }
        i = j;
    }
    return true;
}

void zd_zone_free(zd_zone_t *z) {
    free(z->names);
    z->names = NULL;
    z->nnames = 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* type bitmap                                                                                                     */
/* ------------------------------------------------------------------------------------------------------------- */

size_t zd_bitmap_encode(const uint16_t *types, size_t n, uint8_t *out) {
    size_t w = 0;
    size_t i = 0;
    while (i < n) {
        unsigned win = types[i] >> 8;
        uint8_t blk[32];
        memset(blk, 0, sizeof(blk));
        size_t maxo = 0;
        while (i < n && (types[i] >> 8) == win) {
            unsigned bit = types[i] & 0xFF;
            blk[bit >> 3] |= (uint8_t)(0x80 >> (bit & 7));
            if ((bit >> 3) + 1 > maxo) maxo = (bit >> 3) + 1;
            i++;
        }
        out[w++] = (uint8_t)win;
        out[w++] = (uint8_t)maxo;
        memcpy(out + w, blk, maxo);
        w += maxo;
    }
    return w;
}

bool zd_bitmap_decode(const uint8_t *bm, size_t len, uint16_t *types, size_t cap, size_t *n) {
    size_t i = 0, cnt = 0;
    int last_win = -1;
    while (i < len) {
        if (i + 2 > len) return false;
        unsigned win = bm[i], bl = bm[i + 1];
        i += 2;
        if ((int)win <= last_win || bl == 0 || bl > 32 || i + bl > len) return false;
        if (bm[i + bl - 1] == 0) return false;                  /* a trailing zero octet: not the shortest form */
        last_win = (int)win;
        for (unsigned o = 0; o < bl; o++)
            for (unsigned b = 0; b < 8; b++)
                if (bm[i + o] & (0x80 >> b)) {
                    if (cnt >= cap) return false;
                    types[cnt++] = (uint16_t)((win << 8) | (o * 8 + b));
                }
        i += bl;
    }
    *n = cnt;
    return true;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* NSEC3                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------- */

void (*zd_nsec3_hash_override)(const uint8_t *wire, size_t wlen, uint8_t hash[20]) = NULL;

static int n3_cmp(const void *a, const void *b) { return memcmp(((const zd_n3_t *)a)->hash, ((const zd_n3_t *)b)->hash, 20); }

bool zd_nsec3_hash_name(const uint8_t *wire, size_t wlen, const uint8_t *salt, size_t salt_len, uint16_t iterations, uint8_t hash[20]) {
    if (zd_nsec3_hash_override) {
        zd_nsec3_hash_override(wire, wlen, hash);
        return true;
    }
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!md) return false;
    bool ok = dns_nsec3_hash(md, wire, wlen, salt, salt_len, iterations, hash) == 0;
    EVP_MD_CTX_free(md);
    return ok;
}

bool zd_nsec3_set(const zd_zone_t *z, bool optout, const uint8_t *salt, size_t salt_len, uint16_t iterations, zd_n3_t **out, size_t *n,
                  char *err, size_t errlen) {
    *out = NULL;
    *n = 0;
    /* the names that have an NSEC3, then the empty non-terminals between them and the apex */
    size_t cap = z->nnames * 2 + 8, cnt = 0;
    zd_n3_t *e = malloc(cap * sizeof(*e));
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (!e || !md) {
        free(e);
        EVP_MD_CTX_free(md);
        snprintf(err, errlen, "out of memory");
        return false;
    }
    uint16_t po[ZD_MAX_LABELS + 1], no[ZD_MAX_LABELS + 1];
    const uint8_t *pw = z->apex;
    size_t plen = z->apex_len;
    size_t pn = label_offsets(pw, plen, po), an = pn;
    bool ok = true;
    for (size_t i = 0; ok && i < z->nnames; i++) {
        const zd_name_t *nm = &z->names[i];
        if (nm->kind == ZD_OCCLUDED) continue;
        if (optout && nm->kind == ZD_DELEG && !nm->has_signed) continue;     /* RFC 5155 section 7.1: an insecure delegation is not in an opt-out chain; one with a Delegation Type is (delext-14 section 6.4) */
        size_t nn = label_offsets(nm->wire, nm->wlen, no);
        /* the labels N shares with the previous name P from the right */
        size_t common = 0;
        while (common < nn && common < pn && label_eq(nm->wire + no[nn - 1 - common], pw + po[pn - 1 - common])) common++;
        size_t from = common > an ? common : an;
        for (size_t d = from + 1; d + 1 <= nn && ok; d++) {          /* the ancestors of N that have d labels (below the apex, above N) */
            if (cnt + 2 > cap) {
                cap *= 2;
                zd_n3_t *ne = realloc(e, cap * sizeof(*e));
                if (!ne) { ok = false; break; }
                e = ne;
            }
            e[cnt].wire = nm->wire + no[nn - d];
            e[cnt].wlen = nm->wlen - no[nn - d];
            e[cnt].name_idx = -1;
            cnt++;
        }
        if (cnt + 1 > cap) {
            cap *= 2;
            zd_n3_t *ne = realloc(e, cap * sizeof(*e));
            if (!ne) { ok = false; break; }
            e = ne;
        }
        e[cnt].wire = nm->wire;
        e[cnt].wlen = nm->wlen;
        e[cnt].name_idx = (ptrdiff_t)i;
        cnt++;
        pw = nm->wire;
        plen = nm->wlen;
        pn = nn;
        memcpy(po, no, sizeof(po));
    }
    if (!ok) {
        snprintf(err, errlen, "out of memory");
        goto fail;
    }
    for (size_t i = 0; i < cnt; i++) {
        if (zd_nsec3_hash_override) zd_nsec3_hash_override(e[i].wire, e[i].wlen, e[i].hash);
        else if (dns_nsec3_hash(md, e[i].wire, e[i].wlen, salt, salt_len, iterations, e[i].hash) != 0) {
            snprintf(err, errlen, "the NSEC3 hash cannot be computed");
            goto fail;
        }
    }
    if (cnt > 1) qsort(e, cnt, sizeof(*e), n3_cmp);
    for (size_t i = 1; i < cnt; i++)
        if (memcmp(e[i - 1].hash, e[i].hash, 20) == 0) {
            /* RFC 5155 section 7.1: "If a hash collision is detected, then a new salt has to be chosen" */
            snprintf(err, errlen, "NSEC3 hash collision between two names of the zone: choose another salt");
            goto fail;
        }
    EVP_MD_CTX_free(md);
    *out = e;
    *n = cnt;
    return true;
fail:
    EVP_MD_CTX_free(md);
    free(e);
    return false;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* RRSIG                                                                                                           */
/* ------------------------------------------------------------------------------------------------------------- */

bool zd_serial_gt(uint32_t a, uint32_t b) { return a != b && (uint32_t)(a - b) < 0x80000000u; }

bool zd_rrsig_parse(const uint8_t *rd, size_t len, zd_rrsig_t *o) {
    if (len < 19) return false;
    o->covered = rd16(rd);
    o->alg = rd[2];
    o->labels = rd[3];
    o->orig_ttl = rd32(rd + 4);
    o->expiration = rd32(rd + 8);
    o->inception = rd32(rd + 12);
    o->tag = rd16(rd + 16);
    size_t sl = zone_canon_wire_name_len(rd + 18, len - 18);
    if (sl == 0) return false;
    o->signer = rd + 18;
    o->signer_len = sl;
    o->sig = rd + 18 + sl;
    o->sig_len = len - 18 - sl;
    return true;
}

size_t zd_rrsig_header(const zd_rrsig_t *h, uint8_t *out) {
    wr16(out, h->covered);
    out[2] = h->alg;
    out[3] = h->labels;
    wr32(out + 4, h->orig_ttl);
    wr32(out + 8, h->expiration);
    wr32(out + 12, h->inception);
    wr16(out + 16, h->tag);
    for (size_t i = 0; i < h->signer_len; i++) out[18 + i] = lc(h->signer[i]);   /* the signer name is in canonical (lower case) form: RFC 6840 section 5.1 */
    return 18 + h->signer_len;
}

static bool dup_of_prev(const zone_canon_rr_t *set, size_t i) {
    if (i == 0) return false;
    zone_canon_wire_t a = { set[i - 1].wire, set[i - 1].len }, b = { set[i].wire, set[i].len };
    return zone_canon_wire_cmp(&a, &b) == 0;
}

static int sigent_cmp(const void *a, const void *b) {
    const zd_sigent_t *x = a, *y = b;
    int c = zone_canon_name_wire_cmp(x->owner, x->olen, y->owner, y->olen);
    if (c) return c;
    return x->covered < y->covered ? -1 : (x->covered > y->covered ? 1 : 0);
}

size_t zd_sig_index(const zone_canon_rr_t *sigs, size_t n, zd_sigent_t *out, size_t *unparsable) {
    size_t m = 0, bad = 0;
    for (size_t i = 0; i < n; i++) {
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&sigs[i], &rl);
        zd_rrsig_t h;
        if (!zd_rrsig_parse(rd, rl, &h)) { bad++; continue; }
        out[m].rr = &sigs[i];
        out[m].owner = sigs[i].wire;
        out[m].olen = zd_rr_owner_len(&sigs[i]);
        out[m].covered = h.covered;
        out[m].used = 0;
        m++;
    }
    if (unparsable) *unparsable = bad;
    if (m > 1) qsort(out, m, sizeof(*out), sigent_cmp);
    return m;
}

void zd_sig_range(const zd_sigent_t *idx, size_t n, const uint8_t *owner, size_t olen, uint16_t type, size_t *lo, size_t *hi) {
    size_t a = 0, b = n;
    zd_sigent_t key = { NULL, owner, olen, type, 0 };
    while (a < b) {                      /* the first entry >= (owner, type) */
        size_t m = a + (b - a) / 2;
        if (sigent_cmp(&idx[m], &key) < 0) a = m + 1;
        else b = m;
    }
    size_t e = a;
    while (e < n && sigent_cmp(&idx[e], &key) == 0) e++;
    *lo = a;
    *hi = e;
}

size_t zd_signed_data_size(const zone_canon_rr_t *set, size_t n, size_t signer_len) {
    size_t t = 18 + signer_len;
    for (size_t i = 0; i < n; i++)
        if (!dup_of_prev(set, i)) t += set[i].len;
    return t;
}

size_t zd_signed_data(uint8_t *buf, const zd_rrsig_t *h, const zone_canon_rr_t *set, size_t n) {
    size_t w = zd_rrsig_header(h, buf);
    for (size_t i = 0; i < n; i++) {
        if (dup_of_prev(set, i)) continue;
        memcpy(buf + w, set[i].wire, set[i].len);
        wr32(buf + w + zd_rr_owner_len(&set[i]) + 4, h->orig_ttl);       /* RFC 4034 section 3.1.8.1: the Original TTL, not the TTL of the RR */
        w += set[i].len;
    }
    return w;
}

/* The owner an RRSIG with fewer Labels than its owner has was made over: "*." and the rightmost `labels` labels of the owner (RFC 4034 section 3.1.3: the RRset was
 * a wildcard's and the owner is its expansion; section 3.1.8.3 builds the signed data from the wildcard).  *wl is the length of that name, w gets it (>= 2 + olen octets). */
static size_t wild_owner(const uint8_t *owner, size_t olen, uint8_t labels, uint8_t *w) {
    uint16_t offs[ZD_MAX_LABELS + 1];
    size_t n = label_offsets(owner, olen, offs);
    if (labels >= n) { memcpy(w, owner, olen); return olen; }
    size_t from = labels ? offs[n - labels] : olen - 1;                /* Labels 0: the wildcard of the root, "*." */
    w[0] = 1;
    w[1] = '*';
    memcpy(w + 2, owner + from, olen - from);
    return 2 + olen - from;
}

size_t zd_signed_data_wild_size(const zone_canon_rr_t *set, size_t n, size_t signer_len, uint8_t labels) {
    uint8_t w[258];
    size_t ol = zd_rr_owner_len(&set[0]), wl = wild_owner(set[0].wire, ol, labels, w), t = 18 + signer_len;
    for (size_t i = 0; i < n; i++)
        if (!dup_of_prev(set, i)) t += set[i].len - ol + wl;
    return t;
}

size_t zd_signed_data_wild(uint8_t *buf, const zd_rrsig_t *h, const zone_canon_rr_t *set, size_t n) {
    uint8_t w[258];
    size_t ol = zd_rr_owner_len(&set[0]), wl = wild_owner(set[0].wire, ol, h->labels, w);
    size_t o = zd_rrsig_header(h, buf);
    for (size_t i = 0; i < n; i++) {
        if (dup_of_prev(set, i)) continue;
        memcpy(buf + o, w, wl);
        memcpy(buf + o + wl, set[i].wire + ol, set[i].len - ol);
        wr32(buf + o + wl + 4, h->orig_ttl);
        o += set[i].len - ol + wl;
    }
    return o;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* text                                                                                                            */
/* ------------------------------------------------------------------------------------------------------------- */

void zd_str_init(zd_str_t *s) { memset(s, 0, sizeof(*s)); }
void zd_str_free(zd_str_t *s) { free(s->p); memset(s, 0, sizeof(*s)); }
void zd_str_reset(zd_str_t *s) { s->len = 0; if (s->p) s->p[0] = '\0'; }

static bool str_grow(zd_str_t *s, size_t need) {
    if (s->oom) return false;
    if (s->len + need + 1 <= s->cap) return true;
    size_t nc = s->cap ? s->cap : 256;
    while (nc < s->len + need + 1) nc *= 2;
    char *np = realloc(s->p, nc);
    if (!np) { s->oom = true; return false; }
    s->p = np;
    s->cap = nc;
    return true;
}

void zd_str_mem(zd_str_t *s, const void *p, size_t n) {
    if (!str_grow(s, n)) return;
    memcpy(s->p + s->len, p, n);
    s->len += n;
    s->p[s->len] = '\0';
}

void zd_str_printf(zd_str_t *s, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    char tmp[512];
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n < sizeof(tmp)) {
        zd_str_mem(s, tmp, (size_t)n);
        return;
    }
    if (!str_grow(s, (size_t)n)) return;
    va_start(ap, fmt);
    vsnprintf(s->p + s->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    s->len += (size_t)n;
}

size_t zd_b64_encode(const uint8_t *in, size_t n, char *out) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        out[o++] = i + 1 < n ? tbl[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? tbl[v & 63] : '=';
    }
    out[o] = '\0';
    return o;
}

void zd_time_text(uint32_t t, char out[16]) {
    time_t tt = (time_t)t;
    struct tm tm;
    if (!gmtime_r(&tt, &tm)) {
        snprintf(out, 16, "%u", t);
        return;
    }
    /* (a 32-bit time is a date from 1970 to 2106: the fields are in range; the remainders only tell the compiler so) */
    snprintf(out, 16, "%04u%02u%02u%02u%02u%02u", ((unsigned)tm.tm_year + 1900u) % 10000u, ((unsigned)tm.tm_mon + 1u) % 100u, (unsigned)tm.tm_mday % 100u,
             (unsigned)tm.tm_hour % 100u, (unsigned)tm.tm_min % 100u, (unsigned)tm.tm_sec % 100u);
}

static void str_b64(zd_str_t *s, const uint8_t *p, size_t n) {
    size_t cap = 4 * ((n + 2) / 3) + 1;
    char *b = malloc(cap);
    if (!b) { s->oom = true; return; }
    zd_b64_encode(p, n, b);
    zd_str_mem(s, b, cap - 1);
    free(b);
}

static void str_hex(zd_str_t *s, const uint8_t *p, size_t n) {
    static const char hx[] = "0123456789ABCDEF";
    for (size_t i = 0; i < n; i++) {
        char c[2] = { hx[p[i] >> 4], hx[p[i] & 15] };
        zd_str_mem(s, c, 2);
    }
}

void zd_n3_label(const uint8_t hash[20], char out[33]) {
    size_t l = dns_base32hex_encode(hash, 20, out, 33);
    out[l < 32 ? l : 32] = '\0';
}

size_t zd_name_text(const uint8_t *wire, size_t wlen, char *out, size_t cap) {
    size_t nl = zone_canon_wire_name_len(wire, wlen), o = 0;
    if (nl == 0) return 0;
    if (nl == 1) {
        if (cap < 2) return 0;
        out[0] = '.';
        out[1] = '\0';
        return 1;
    }
    for (size_t i = 0; wire[i] != 0; i += 1 + (size_t)wire[i]) {
        for (size_t k = 1; k <= wire[i]; k++) {
            uint8_t ch = wire[i + k];
            /* BIND dns_name_totext(): the special characters " ( ) . ; \ @ $ are written \c, the other printable octets (0x21 to 0x7E) as they are, every other octet as \DDD */
            bool dec = ch <= 0x20 || ch >= 0x7F, special = !dec && strchr("\"().;\\@$", ch) != NULL;
            size_t need = dec ? 4 : (special ? 2 : 1);
            if (o + need + 2 > cap) return 0;
            if (dec) o += (size_t)snprintf(out + o, 5, "\\%03u", ch);
            else {
                if (special) out[o++] = '\\';
                out[o++] = (char)ch;
            }
        }
        if (o + 2 > cap) return 0;
        out[o++] = '.';
    }
    out[o] = '\0';
    return o;
}

void zd_fmt_rrsig(zd_str_t *s, const char *owner, uint32_t ttl, const zd_rrsig_t *h, const char *signer_text) {
    char ts[16], te[16];
    zd_time_text(h->expiration, te);
    zd_time_text(h->inception, ts);
    zd_str_printf(s, "%s %u IN RRSIG %s %u %u %u %s %s %u %s ", owner, ttl, dns_type_to_string(h->covered), h->alg, h->labels, h->orig_ttl, te, ts,
                  h->tag, signer_text);
    str_b64(s, h->sig, h->sig_len);
    zd_str_mem(s, "\n", 1);
}

void zd_fmt_rr(zd_str_t *s, const char *owner, uint32_t ttl, uint16_t type, const uint8_t *rd, size_t len, const char *next_text) {
    zd_str_printf(s, "%s %u IN %s ", owner, ttl, dns_type_to_string(type));
    if ((type == 48 || type == 60) && len >= 4) {
        zd_str_printf(s, "%u %u %u ", rd16(rd), rd[2], rd[3]);
        str_b64(s, rd + 4, len - 4);
    } else if ((type == 43 || type == 59) && len >= 4) {
        zd_str_printf(s, "%u %u %u ", rd16(rd), rd[2], rd[3]);
        str_hex(s, rd + 4, len - 4);
    } else if (type == 47 && next_text) {
        size_t nl = zone_canon_wire_name_len(rd, len);
        uint16_t types[ZD_BITMAP_MAX];
        size_t nt = 0;
        zd_str_printf(s, "%s", next_text);
        if (nl && zd_bitmap_decode(rd + nl, len - nl, types, sizeof(types) / sizeof(types[0]), &nt))
            for (size_t i = 0; i < nt; i++) zd_str_printf(s, " %s", dns_type_to_string(types[i]));
    } else if ((type == 50 || type == 51) && len >= 5 && (size_t)rd[4] + 5 <= len) {
        size_t sl = rd[4];
        zd_str_printf(s, "%u %u %u ", rd[0], rd[1], rd16(rd + 2));
        if (sl == 0) zd_str_mem(s, "-", 1);
        else str_hex(s, rd + 5, sl);
        if (type == 50 && 5 + sl + 1 <= len && (size_t)rd[5 + sl] + 6 + sl <= len) {
            size_t hl = rd[5 + sl];
            char lab[64];
            size_t ll = dns_base32hex_encode(rd + 6 + sl, hl, lab, sizeof(lab));
            uint16_t types[ZD_BITMAP_MAX];
            size_t nt = 0;
            zd_str_mem(s, " ", 1);
            zd_str_mem(s, lab, ll < sizeof(lab) ? ll : sizeof(lab) - 1);
            if (zd_bitmap_decode(rd + 6 + sl + hl, len - 6 - sl - hl, types, sizeof(types) / sizeof(types[0]), &nt))
                for (size_t i = 0; i < nt; i++) zd_str_printf(s, " %s", dns_type_to_string(types[i]));
        }
    } else if (type == 63 && len >= 6) {
        zd_str_printf(s, "%u %u %u ", rd32(rd), rd[4], rd[5]);
        str_hex(s, rd + 6, len - 6);
    } else if (dns_type_has_deleginfos(type)) {
        char *t = dns_deleg_text_dup(rd, len);
        if (t) zd_str_mem(s, t, strlen(t));
        else s->oom = true;
        free(t);
    } else {
        zd_str_printf(s, "\\# %zu ", len);
        if (len) str_hex(s, rd, len);
        else zd_str_mem(s, "", 0);
    }
    zd_str_mem(s, "\n", 1);
}
