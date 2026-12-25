/* dnsswarm: DNS messages as octets (dnsswarm_msg.h).  Every offset of an answer is checked: it is untrusted input (tests/fuzz/fuzz_dnsswarm_resp.c). */
#include "dnsswarm_msg.h"
#include "dq_resp.h"
#include <string.h>

#define T_CNAME 5
#define T_SOA   6
#define T_OPT   41
#define T_ANY   255
#define TTL_MAX 604800u   /* seven days (RFC 8767 4) */

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void wr16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static uint32_t ttl_of(const uint8_t *p) { uint32_t t = rd32(p); return t > TTL_MAX ? TTL_MAX : t; }
static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : c; }

void sw_name_lower(uint8_t *out, const uint8_t *in, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = lower(in[i]);   /* (a length octet is at most 63, below 'A') */
}

size_t sw_query_build(uint8_t *out, size_t cap, const sw_query_t *q) {
    size_t len = 12 + q->nlen + 4 + (q->edns ? 11 + q->optlen : 0);
    if (len > cap || q->nlen == 0) return 0;
    memset(out, 0, 12);
    wr16(out, q->id);
    out[2] = q->rd ? 0x01 : 0;
    out[3] = q->cd ? 0x10 : 0;
    out[5] = 1;
    memcpy(out + 12, q->name, q->nlen);
    uint8_t *p = out + 12 + q->nlen;
    wr16(p, q->qtype);
    wr16(p + 2, 1);
    if (q->edns) {   /* RFC 6891 6.1.2: root, OPT, the UDP payload size, extended RCODE and version 0, DO, the options */
        p += 4;
        out[11] = 1;
        p[0] = 0;
        wr16(p + 1, T_OPT);
        wr16(p + 3, q->bufsize);
        p[5] = p[6] = 0;
        p[7] = q->dobit ? 0x80 : 0;
        p[8] = 0;
        wr16(p + 9, (unsigned)q->optlen);
        if (q->optlen) memcpy(p + 11, q->opt, q->optlen);
    }
    return len;
}

/* the fixed part of the record at off: the offset of its type (the 10 octets and the RDATA are inside the message), 0 = cut */
static size_t rr_fixed(const uint8_t *p, size_t n, size_t off) {
    size_t t = dq_skip_name(p, n, off);
    if (!t || n - t < 10 || n - t - 10 < rd16(p + t + 8)) return 0;
    return t;
}

int sw_resp_parse(const uint8_t *p, size_t n, sw_resp_t *r) {
    memset(r, 0, sizeof *r);
    if (n < 12 || !(p[2] & 0x80)) return -1;
    r->id = rd16(p);
    r->tc = (p[2] & 0x02) != 0;
    r->rcode = p[3] & 15;
    r->qd = rd16(p + 4);
    r->an = rd16(p + 6);
    r->ns = rd16(p + 8);
    r->ar = rd16(p + 10);
    size_t off = 12;
    r->bad = true;
    for (unsigned i = 0; i < r->qd; i++) {
        off = dq_skip_name(p, n, off);
        if (!off || n - off < 4) return 0;
        off += 4;
    }
    size_t an_off = off, ns_off = off;
    unsigned nopt = 0, before = (unsigned)r->an + r->ns, all = before + r->ar;
    for (unsigned i = 0; i < all; i++) {
        if (i == r->an) ns_off = off;
        size_t t = rr_fixed(p, n, off);
        if (!t) return 0;
        size_t rl = rd16(p + t + 8);
        if (i >= before && rd16(p + t) == T_OPT) {
            if (p[off] != 0) return 0;   /* the owner must be the root (RFC 6891 6.1.2) */
            nopt++;
            r->opt_off = t + 10;
            r->opt_len = rl;
            r->rcode = (uint16_t)((r->rcode & 15) | (p[t + 4] << 4));
        }
        off = t + 10 + rl;
    }
    if (r->an == all) ns_off = off;
    if (nopt > 1) return 0;   /* RFC 6891 6.1.1 */
    r->opt = nopt == 1;
    r->bad = false;
    r->an_off = an_off;
    r->ns_off = ns_off;
    return 0;
}

size_t sw_name_read(const uint8_t *p, size_t n, size_t off, uint8_t out[255], size_t *next) {
    size_t len = 0, floor = off;   /* a pointer must go to before the part of the name it is in: no loops */
    bool jumped = false;
    for (;;) {
        if (off >= n) return 0;
        uint8_t c = p[off];
        if ((c & 0xC0) == 0xC0) {
            if (n - off < 2) return 0;
            size_t to = (size_t)(c & 0x3F) << 8 | p[off + 1];
            if (to >= floor) return 0;
            if (!jumped && next) *next = off + 2;
            jumped = true;
            off = floor = to;
            continue;
        }
        if (c & 0xC0) return 0;
        if ((size_t)c + 1 > n - off || len + c + 1 > 255) return 0;
        sw_name_lower(out + len, p + off, (size_t)c + 1);
        len += (size_t)c + 1;
        off += (size_t)c + 1;
        if (c == 0) {
            if (!jumped && next) *next = off;
            return len;
        }
    }
}

bool sw_resp_is_for(const uint8_t *p, size_t n, const sw_resp_t *r, const uint8_t *name, size_t nlen, uint16_t qtype) {
    if (r->qd == 0) return r->rcode != 0 && r->rcode != SW_RC_NXDOMAIN;
    uint8_t got[255], want[255];
    size_t end = 0;
    if (r->qd != 1 || nlen > sizeof want || sw_name_read(p, n, 12, got, &end) != nlen || n - end < 4) return false;
    sw_name_lower(want, name, nlen);
    return !memcmp(got, want, nlen) && rd16(p + end) == qtype && rd16(p + end + 2) == 1;
}

/* name is zone, or below it (whole names in wire form and lower case) */
static bool in_zone(const uint8_t *name, size_t nlen, const uint8_t *zone, size_t zlen) {
    while (nlen > zlen) {
        size_t l = (size_t)name[0] + 1;
        name += l;
        nlen -= l;
    }
    return nlen == zlen && !memcmp(name, zone, zlen);
}

/* the lower of the TTL and the MINIMUM of the SOA record in the authority section (RFC 2308 5); false = there is none.  The SOA is that of the zone the
 * denied name is in (RFC 2308 2, 5), so one of another class, or whose owner is not above the name (or the name itself), says nothing about it */
static bool soa_ttl(const uint8_t *p, size_t n, const sw_resp_t *r, const uint8_t *name, size_t nlen, uint32_t *ttl) {
    size_t off = r->ns_off;
    for (unsigned i = 0; i < r->ns; i++) {
        uint8_t owner[255];
        size_t t = 0, ol = sw_name_read(p, n, off, owner, &t);
        if (!ol) return false;
        size_t end = t + 10 + rd16(p + t + 8);   /* (inside the message: sw_resp_parse() looked at every record) */
        if (rd16(p + t) == T_SOA && rd16(p + t + 2) == 1 && in_zone(name, nlen, owner, ol)) {
            size_t q = dq_skip_name(p, end, t + 10);
            if (q) q = dq_skip_name(p, end, q);
            if (!q || end - q < 20) return false;
            uint32_t a = ttl_of(p + t + 4), m = ttl_of(p + q + 16);
            *ttl = a < m ? a : m;
            return true;
        }
        off = end;
    }
    return false;
}

void sw_resp_answer(const uint8_t *p, size_t n, const sw_resp_t *r, const uint8_t *name, size_t nlen, uint16_t qtype, sw_ans_t *a) {
    a->kind = SW_ANS_NONE;
    a->n = 0;
    a->ttl = 0;
    if (r->bad || nlen > 255) return;
    sw_name_lower(a->name[0], name, nlen);
    a->nlen[0] = (uint8_t)nlen;
    if (qtype == T_ANY) return;
    for (;;) {   /* one pass over the answer section per name of the chain: the order of the records does not matter */
        const uint8_t *cur = a->name[a->n];
        size_t clen = a->nlen[a->n], off = r->an_off;
        bool data = false, alias = false;
        uint32_t cttl = 0;
        uint8_t owner[255], target[255];
        size_t tlen = 0;
        for (unsigned i = 0; i < r->an; i++) {
            size_t t = 0, ol = sw_name_read(p, n, off, owner, &t);
            if (!ol) return;
            size_t rl = rd16(p + t + 8);
            uint16_t type = rd16(p + t);
            off = t + 10 + rl;
            if (rd16(p + t + 2) != 1 || ol != clen || memcmp(owner, cur, clen)) continue;
            if (type == qtype) {
                uint32_t v = ttl_of(p + t + 4);
                if (!data || v < a->ttl) a->ttl = v;
                data = true;
            } else if (type == T_CNAME && !alias) {
                tlen = sw_name_read(p, off, t + 10, target, NULL);
                if (!tlen) return;
                cttl = ttl_of(p + t + 4);
                alias = true;
            }
        }
        if (data) { a->kind = SW_ANS_DATA; return; }
        if (!alias) break;
        if (a->n >= SW_MAXCHAIN) return;   /* too long, or a loop: nothing is kept */
        a->cttl[a->n++] = cttl;
        memcpy(a->name[a->n], target, tlen);
        a->nlen[a->n] = (uint8_t)tlen;
    }
    bool soa = soa_ttl(p, n, r, a->name[a->n], a->nlen[a->n], &a->ttl);
    if (r->rcode == SW_RC_NXDOMAIN) a->kind = SW_ANS_NXDOMAIN;
    else if (soa) a->kind = SW_ANS_NODATA;
    else if (a->n) a->kind = SW_ANS_ALIAS;
}
