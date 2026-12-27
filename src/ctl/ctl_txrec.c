/*
 * ctl_txrec.c - records, configuration sets and guards of the egress helper (docs/kdctl1-spec.md 14.2, 14.3).  See ctl_txrec.h.
 */
#include "ctl_txrec.h"

#define SET_BODY 18                              /* of a set without prefixes; each prefix is 18 octets too */
#define SET_ALLOW 0x01                           /* flags: allow-from is configured */
#define HS_RATE ((ctl_rate_t){ 160, CTL_SEC, 160 })                      /* 20 answers per second of at most 8 datagrams */
static const uint8_t SET_MAGIC[4] = { 'K', 'C', 'C', '1' };

/* --- records ------------------------------------------------------------------------------------------------------------------------------------------ */

size_t ctl_txrec_put(uint8_t out[CTL_TXREC_MAX], const ctl_txrec_t *r, const uint8_t *payload) {
    out[0] = r->kind;
    out[1] = r->sock;
    out[2] = r->to.family;
    out[3] = 0;
    ctl_put16(out + 4, r->to.port);
    ctl_put16(out + 6, r->len);
    memcpy(out + 8, r->to.addr, 16);
    if (r->len) memcpy(out + CTL_TXREC_HDR, payload, r->len);
    return CTL_TXREC_HDR + (size_t)r->len;
}

/* the 16 octets of an address of this family */
static bool addr_form_ok(uint8_t family, const uint8_t addr[16]) { return family == 6 || (family == 4 && ctl_is_zero(addr + 4, 12)); }

int ctl_txrec_get(const uint8_t in[CTL_TXREC_HDR], ctl_txrec_t *r) {
    r->kind = in[0];
    r->sock = in[1];
    r->to.family = in[2];
    r->to.port = ctl_get16(in + 4);
    r->len = ctl_get16(in + 6);
    memcpy(r->to.addr, in + 8, 16);
    if (r->kind == CTL_TX_FLUSH) return ctl_is_zero(in + 1, CTL_TXREC_HDR - 1) ? CTL_OK : CTL_ERR;
    if (r->kind != CTL_TX_SEND || in[3] != 0 || r->sock >= CTL_TX_SOCKS || !addr_form_ok(r->to.family, r->to.addr)) return CTL_ERR;
    return r->len >= CTL_TX_PAYLOAD_MIN && r->len <= CTL_DGRAM_MAX ? CTL_OK : CTL_ERR;
}

uint8_t *ctl_txrec_room(ctl_txrec_rd_t *r, size_t *n) {
    if (r->have >= CTL_TXREC_HDR && r->have == CTL_TXREC_HDR + (size_t)r->rec.len) r->have = 0;      /* the last one has been used */
    *n = (r->have < CTL_TXREC_HDR ? CTL_TXREC_HDR : CTL_TXREC_HDR + (size_t)r->rec.len) - r->have;
    return r->b + r->have;
}

int ctl_txrec_took(ctl_txrec_rd_t *r, size_t n) {
    r->have += n;
    if (r->have < CTL_TXREC_HDR) return 0;
    if (r->have == CTL_TXREC_HDR && ctl_txrec_get(r->b, &r->rec) != CTL_OK) return CTL_ERR;
    return r->have == CTL_TXREC_HDR + (size_t)r->rec.len;
}

/* --- configuration sets --------------------------------------------------------------------------------------------------------------------------------- */

uint32_t ctl_set_dgrams(uint64_t rate) {
    const uint64_t n = rate + rate / 2;
    return n / 9600 > 20000 ? (uint32_t)(n / 9600) : 20000;
}

size_t ctl_set_put(uint8_t out[CTL_SET_MAX], const ctl_set_t *s) {
    const size_t body = SET_BODY + 18 * (size_t)s->nallow;
    memcpy(out, SET_MAGIC, 4);
    out[4] = CTL_LINK_VERSION;
    out[5] = s->allow_set ? SET_ALLOW : 0;
    ctl_put16(out + 6, 0);
    ctl_put32(out + 8, (uint32_t)body);
    ctl_put32(out + 12, s->ceiling);
    ctl_put64(out + 16, s->rate);
    ctl_put32(out + 24, s->dgrams);
    ctl_put16(out + 28, s->nallow);
    for (unsigned i = 0; i < s->nallow; i++) {
        uint8_t *const p = out + CTL_SET_HDR + SET_BODY + 18 * (size_t)i;
        p[0] = s->allow[i].family;
        p[1] = s->allow[i].prefix;
        memcpy(p + 2, s->allow[i].addr, 16);
    }
    return CTL_SET_HDR + body;
}

static bool set_hdr_ok(const uint8_t *b) {
    const uint32_t body = ctl_get32(b + 8);
    return memcmp(b, SET_MAGIC, 4) == 0 && b[4] == CTL_LINK_VERSION && !(b[5] & ~SET_ALLOW) && ctl_get16(b + 6) == 0 && body >= SET_BODY && body <= CTL_SET_MAX - CTL_SET_HDR
           && (body - SET_BODY) % 18 == 0;
}

static int set_get(const uint8_t *b, size_t len, ctl_set_t *s) {
    ctl_set_t t;
    memset(&t, 0, sizeof(t));
    t.allow_set = b[5] & SET_ALLOW;
    t.ceiling = ctl_get32(b + 12);
    t.rate = ctl_get64(b + 16);
    t.dgrams = ctl_get32(b + 24);
    t.nallow = ctl_get16(b + 28);
    if (t.rate < CTL_RATE_MIN || t.rate > CTL_RATE_MAX || t.dgrams == 0 || len != CTL_SET_HDR + SET_BODY + 18 * (size_t)t.nallow || (t.nallow && !t.allow_set)) return CTL_ERR;
    for (unsigned i = 0; i < t.nallow; i++) {
        const uint8_t *const p = b + CTL_SET_HDR + SET_BODY + 18 * (size_t)i;
        t.allow[i].family = p[0];
        t.allow[i].prefix = p[1];
        memcpy(t.allow[i].addr, p + 2, 16);
        if (!addr_form_ok(p[0], p + 2) || p[1] > (p[0] == 4 ? 32 : 128)) return CTL_ERR;
    }
    *s = t;
    return CTL_OK;
}

static bool prefix_match(const ctl_prefix_t *p, const ctl_addr_t *a) {
    const unsigned whole = p->prefix / 8, rest = p->prefix % 8;
    if (p->family != a->family || memcmp(p->addr, a->addr, whole) != 0) return false;
    return rest == 0 || ((p->addr[whole] ^ a->addr[whole]) & (0xff00 >> rest) & 0xff) == 0;
}

bool ctl_set_allowed(const ctl_set_t *s, const ctl_addr_t *a) {
    if (!s->allow_set) return true;
    for (unsigned i = 0; i < s->nallow; i++) if (prefix_match(&s->allow[i], a)) return true;
    return false;
}

/* the octets of the set at the start of b: known from its header on */
static size_t set_len(const ctl_set_rd_t *r) { return r->have < CTL_SET_HDR ? CTL_SET_HDR : CTL_SET_HDR + (size_t)ctl_get32(r->b + 8); }

uint8_t *ctl_set_room(ctl_set_rd_t *r, size_t *n) {
    *n = set_len(r) - r->have;
    return r->b + r->have;
}

int ctl_set_took(ctl_set_rd_t *r, size_t n, ctl_set_t *s) {
    r->have += n;
    if (r->have < CTL_SET_HDR) return 0;
    if (!set_hdr_ok(r->b)) return CTL_ERR;
    if (r->have < set_len(r)) return 0;
    const size_t len = r->have;
    r->have = 0;
    return set_get(r->b, len, s) == CTL_OK ? 1 : CTL_ERR;
}

/* --- the sockets to the upstreams ---------------------------------------------------------------------------------------------------------------------------------- */

void ctl_upmsg_put(uint8_t out[CTL_UPMSG_LEN], const ctl_upmsg_t *m) {
    memcpy(out, "KCU1", 4);
    out[4] = !m->gone;
    out[5] = m->to.family;
    ctl_put16(out + 6, m->to.port);
    memcpy(out + 8, m->to.addr, 16);
}

int ctl_upmsg_get(const uint8_t *in, size_t len, ctl_upmsg_t *m) {
    memset(m, 0, sizeof(*m));
    if (len != CTL_UPMSG_LEN || memcmp(in, "KCU1", 4) != 0 || in[4] > 1 || ctl_get16(in + 6) == 0 || !addr_form_ok(in[5], in + 8)) return CTL_ERR;
    m->gone = in[4] == 0;
    m->to.family = in[5];
    m->to.port = ctl_get16(in + 6);
    memcpy(m->to.addr, in + 8, 16);
    return CTL_OK;
}

/* --- guards ---------------------------------------------------------------------------------------------------------------------------------------------------- */

bool ctl_tx_address_ok(const ctl_addr_t *a) {
    static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (a->family == 4) return a->addr[0] != 0 && a->addr[0] < 224;      /* 0.0.0.0/8; 224.0.0.0/4 and 240.0.0.0/4 */
    if (a->family != 6 || ctl_is_zero(a->addr, 16) || a->addr[0] == 0xff) return false;
    return !(a->addr[0] == 0xfe && (a->addr[1] & 0xc0) == 0x80) && memcmp(a->addr, mapped, 12) != 0;
}

/* The bursts are what one second allows, and never less than 1 MiB: the rate is what counts, and a small bulk-rate-limit must not cut the answers of the
 * protocol, which it does not limit */
void ctl_txguard_init(ctl_txguard_t *g, const ctl_set_t *s, uint64_t mono) {
    const uint64_t octets = s->rate / 8 + s->rate / 80;                  /* + 10 % */
    g->r_dgrams = (ctl_rate_t){ s->dgrams, CTL_SEC, s->dgrams };
    g->r_octets = (ctl_rate_t){ octets, CTL_SEC, octets > 1048576 ? octets : 1048576 };
    ctl_bucket_fill(&g->hs, HS_RATE, mono);
    ctl_bucket_fill(&g->dgrams, g->r_dgrams, mono);
    ctl_bucket_fill(&g->octets, g->r_octets, mono);
}

int ctl_txguard(ctl_txguard_t *g, const ctl_set_t *s, uint8_t family, const ctl_txrec_t *r, const uint8_t *payload, uint64_t mono) {
    const bool answer = payload[0] == CTL_HS2 || payload[0] == CTL_EN2;
    if ((!answer && payload[0] != CTL_DATA) || payload[1] != CTL_VERSION) return CTL_TXG_TYPE;
    if (r->to.family != family || r->to.port == 0 || !ctl_tx_address_ok(&r->to)) return CTL_TXG_ADDRESS;
    if (!ctl_set_allowed(s, &r->to)) return CTL_TXG_ALLOW;
    if (answer && !ctl_bucket_ready(&g->hs, HS_RATE, mono, 1)) return CTL_TXG_HS_RATE;
    if (!ctl_bucket_ready(&g->dgrams, g->r_dgrams, mono, 1) || !ctl_bucket_take(&g->octets, g->r_octets, mono, r->len)) return CTL_TXG_RATE;
    ctl_bucket_take(&g->dgrams, g->r_dgrams, mono, 1);
    if (answer) ctl_bucket_take(&g->hs, HS_RATE, mono, 1);
    return CTL_TXG_SEND;
}
