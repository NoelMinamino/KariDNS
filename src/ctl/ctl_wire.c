/*
 * ctl_wire.c - KDCTL/1 encoders and parsers (docs/kdctl1-spec.md sections 5, 11.1, 11.3, 12.2, 13.2).  See ctl_wire.h.
 */
#include "ctl_wire.h"

bool ctl_is_zero(const uint8_t *p, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

bool ctl_addr_eq(const ctl_addr_t *a, const ctl_addr_t *b) {
    return a->family == b->family && a->port == b->port && memcmp(a->addr, b->addr, sizeof(a->addr)) == 0;
}

bool ctl_addr_same_source(const ctl_addr_t *a, const ctl_addr_t *b) {
    return a->family == b->family && memcmp(a->addr, b->addr, a->family == 4 ? 4 : 8) == 0;
}

/* --- handshake datagram ------------------------------------------------------------------------------------------------------------ */

size_t ctl_body_len(uint8_t type) {
    switch (type) {
    case CTL_HS1: return CTL_HS1_LEN;
    case CTL_HS2: return CTL_HS2_LEN;
    case CTL_EN1: return CTL_EN1_LEN;
    case CTL_EN2: return CTL_EN2_LEN;
    default: return 0;
    }
}

unsigned ctl_frag_count(uint8_t type) { return (unsigned)((ctl_body_len(type) + CTL_FRAG_PAYLOAD - 1) / CTL_FRAG_PAYLOAD); }

size_t ctl_frag_dgram_len(uint8_t type, unsigned index) {
    const unsigned count = ctl_frag_count(type);
    if (index >= count) return 0;
    const size_t n = index + 1 < count ? CTL_FRAG_PAYLOAD : ctl_body_len(type) - (size_t)(count - 1) * CTL_FRAG_PAYLOAD;
    return CTL_FRAG_HDR + n + CTL_TAG_LEN;
}

int ctl_frag_parse(const uint8_t *d, size_t len, ctl_frag_t *f) {
    if (len < CTL_FRAG_HDR + 1 + CTL_TAG_LEN) return CTL_ERR;
    const uint8_t type = d[0];
    if (ctl_body_len(type) == 0 || d[1] != CTL_VERSION || d[2] != CTL_SUITE || d[5] != 0) return CTL_ERR;
    if (d[4] != ctl_frag_count(type) || d[3] >= d[4] || ctl_get16(d + 6) != ctl_body_len(type)) return CTL_ERR;
    if (len != ctl_frag_dgram_len(type, d[3])) return CTL_ERR;
    f->type = type;
    f->index = d[3];
    f->count = d[4];
    f->msg_len = ctl_get16(d + 6);
    f->timestamp = ctl_get64(d + 8);
    f->locator = d + 16;
    f->hs_id = d + 32;
    f->data = d + CTL_FRAG_HDR;
    f->data_len = len - CTL_FRAG_HDR - CTL_TAG_LEN;
    f->signed_len = len - CTL_TAG_LEN;
    f->tag = d + f->signed_len;
    return CTL_OK;
}

size_t ctl_frag_put(uint8_t *out, uint8_t type, unsigned index, uint64_t ts, const uint8_t *locator, const uint8_t *hs_id, const uint8_t *body) {
    const size_t n = ctl_frag_dgram_len(type, index) - CTL_FRAG_HDR - CTL_TAG_LEN;
    out[0] = type;
    out[1] = CTL_VERSION;
    out[2] = CTL_SUITE;
    out[3] = (uint8_t)index;
    out[4] = (uint8_t)ctl_frag_count(type);
    out[5] = 0;
    ctl_put16(out + 6, (uint16_t)ctl_body_len(type));
    ctl_put64(out + 8, ts);
    memcpy(out + 16, locator, CTL_LOCATOR_LEN);
    memcpy(out + 32, hs_id, CTL_HSID_LEN);
    memcpy(out + CTL_FRAG_HDR, body + (size_t)index * CTL_FRAG_PAYLOAD, n);
    return CTL_FRAG_HDR + n;
}

void ctl_hdr(uint8_t out[CTL_HDR_LEN], uint8_t type, uint64_t ts, const uint8_t *locator, const uint8_t *hs_id) {
    out[0] = type;
    out[1] = CTL_VERSION;
    out[2] = CTL_SUITE;
    out[3] = (uint8_t)ctl_frag_count(type);
    ctl_put16(out + 4, (uint16_t)ctl_body_len(type));
    ctl_put64(out + 6, ts);
    memcpy(out + 14, locator, CTL_LOCATOR_LEN);
    memcpy(out + 30, hs_id, CTL_HSID_LEN);
}

bool ctl_name_ok(const char *name) {
    size_t n = 0;
    for (; name[n]; n++) {
        const char c = name[n];
        if (n >= CTL_NAME_LEN - 1) return false;
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) return false;
    }
    return n > 0;
}

int ctl_name_put(uint8_t out[CTL_NAME_LEN], const char *name) {
    if (!ctl_name_ok(name)) return CTL_ERR;
    memset(out, 0, CTL_NAME_LEN);
    memcpy(out, name, strlen(name));
    return CTL_OK;
}

int ctl_name_get(const uint8_t in[CTL_NAME_LEN], char out[CTL_NAME_LEN]) {
    const uint8_t *e = memchr(in, 0, CTL_NAME_LEN);
    if (!e || !ctl_is_zero(e, (size_t)(in + CTL_NAME_LEN - e))) return CTL_ERR;
    memcpy(out, in, CTL_NAME_LEN);
    return ctl_name_ok(out) ? CTL_OK : CTL_ERR;
}

bool ctl_zone_name_ok(const uint8_t *p, size_t n) {
    size_t at = 0;
    while (at < n && p[at]) {
        const size_t l = p[at];
        if (l > 63 || l >= n - at) return false;
        for (size_t i = 1; i <= l; i++) if (p[at + i] >= 'A' && p[at + i] <= 'Z') return false;
        at += l + 1;
    }
    return n <= 255 && at + 1 == n;
}

/* --- params ------------------------------------------------------------------------------------------------------------------------ */

void ctl_params_default(ctl_params_t *p, bool responder, uint32_t receiver_index) {
    p->receiver_index = receiver_index;
    p->max_rpc = p->max_rpc_stream = responder ? CTL_RPC_WIN_R : CTL_RPC_WIN_I;
    p->max_bulk = CTL_BULK_WIN0;
    p->max_bulk_stream = CTL_BULK_STREAM_WIN0;
    p->max_rpc_streams = responder ? CTL_MAX_RPC_STREAMS : 0;            /* in v1 the responder opens no stream (11.2) */
    p->max_bulk_streams = responder ? CTL_MAX_BULK_STREAMS : 0;
}

void ctl_params_put(uint8_t out[CTL_PARAMS_LEN], const ctl_params_t *p) {
    memset(out, 0, CTL_PARAMS_LEN);
    ctl_put32(out, p->receiver_index);
    ctl_put32(out + 4, p->max_rpc);
    ctl_put32(out + 8, p->max_rpc_stream);
    ctl_put32(out + 12, p->max_bulk);
    ctl_put32(out + 16, p->max_bulk_stream);
    ctl_put16(out + 20, p->max_rpc_streams);
    ctl_put16(out + 22, p->max_bulk_streams);
    out[24] = 1;                                                         /* frame_version */
}

int ctl_params_get(const uint8_t in[CTL_PARAMS_LEN], bool from_responder, ctl_params_t *p) {
    p->receiver_index = ctl_get32(in);
    p->max_rpc = ctl_get32(in + 4);
    p->max_rpc_stream = ctl_get32(in + 8);
    p->max_bulk = ctl_get32(in + 12);
    p->max_bulk_stream = ctl_get32(in + 16);
    p->max_rpc_streams = ctl_get16(in + 20);
    p->max_bulk_streams = ctl_get16(in + 22);
    const uint32_t least = from_responder ? CTL_RPC_WIN_R : CTL_RPC_WIN_I;
    if (in[24] != 1 || !ctl_is_zero(in + 25, 7) || p->receiver_index == 0) return CTL_ERR;
    if (p->max_rpc < least || p->max_rpc_stream < least) return CTL_ERR;
    if (p->max_rpc_stream > p->max_rpc || p->max_bulk_stream > p->max_bulk) return CTL_ERR;
    if (from_responder && p->max_rpc_streams < 1) return CTL_ERR;
    return CTL_OK;
}

/* --- DATA header -------------------------------------------------------------------------------------------------------------------- */

void ctl_data_hdr_put(uint8_t out[CTL_DATA_HDR], uint32_t receiver_index, uint64_t pn) {
    out[0] = CTL_DATA;
    out[1] = CTL_VERSION;
    ctl_put16(out + 2, 0);
    ctl_put32(out + 4, receiver_index);
    ctl_put64(out + 8, pn);
}

int ctl_data_hdr_get(const uint8_t *d, size_t len, uint32_t *receiver_index, uint64_t *pn) {
    if (len < CTL_DATA_OVERHEAD + 1 || len > CTL_DGRAM_RX_MAX) return CTL_ERR;
    if (d[0] != CTL_DATA || d[1] != CTL_VERSION || d[2] != 0 || d[3] != 0) return CTL_ERR;
    *receiver_index = ctl_get32(d + 4);
    *pn = ctl_get64(d + 8);
    return CTL_OK;
}

/* --- frames --------------------------------------------------------------------------------------------------------------------------- */

static int ack_get(const uint8_t *b, size_t n, ctl_ack_t *a) {
    if (n < 17) return CTL_ERR;
    a->largest = ctl_get64(b);
    a->delay_us = ctl_get32(b + 8);
    a->first_len = ctl_get32(b + 12);
    a->n = b[16];
    if (a->n > CTL_ACK_RANGES || n != 17 + (size_t)a->n * 8 || a->first_len == 0) return CTL_ERR;
    if (a->largest == UINT64_MAX || a->first_len > a->largest + 1) return CTL_ERR;
    uint64_t left = a->largest + 1 - a->first_len;                       /* how many packet numbers are below the range just read */
    for (unsigned i = 0; i < a->n; i++) {
        const uint32_t gap = ctl_get32(b + 17 + 8 * i), len = ctl_get32(b + 21 + 8 * i);
        if (gap == 0 || len == 0 || (uint64_t)gap + len > left) return CTL_ERR;
        left -= (uint64_t)gap + len;
        a->r[i].gap = gap;
        a->r[i].len = len;
    }
    return CTL_OK;
}

int ctl_frame_next(const uint8_t *p, size_t len, size_t *off, ctl_frame_t *f) {
    if (*off >= len) return 0;
    if (len - *off < CTL_FRAME_HDR) return CTL_ERR;
    const uint8_t *h = p + *off, *b = h + CTL_FRAME_HDR;
    const size_t n = ctl_get16(h + 2);
    if (n > len - *off - CTL_FRAME_HDR) return CTL_ERR;
    f->type = h[0];
    f->flags = h[1];
    if (f->flags & ~(f->type == CTL_F_STREAM ? CTL_STREAM_FIN : 0)) return CTL_ERR;
    switch (f->type) {
    case CTL_F_PADDING:
        if (!ctl_is_zero(b, n)) return CTL_ERR;
        break;
    case CTL_F_PING:
        if (n != 0) return CTL_ERR;
        break;
    case CTL_F_ACK:
        if (ack_get(b, n, &f->u.ack) != CTL_OK) return CTL_ERR;
        break;
    case CTL_F_CLOSE:
        if (n < 2 || n > 2 + CTL_CLOSE_TEXT) return CTL_ERR;
        f->u.close.code = ctl_get16(b);
        f->u.close.text = b + 2;
        f->u.close.text_len = n - 2;
        break;
    case CTL_F_STREAM:
        if (n < 12) return CTL_ERR;
        f->u.stream.id = ctl_get32(b);
        f->u.stream.off = ctl_get64(b + 4);
        f->u.stream.data = b + 12;
        f->u.stream.len = n - 12;
        f->u.stream.fin = (f->flags & CTL_STREAM_FIN) != 0;
        if (f->u.stream.off > UINT64_MAX - f->u.stream.len - 1) return CTL_ERR;
        break;
    case CTL_F_MAX_DATA:
        if (n != 9 || b[0] > 1) return CTL_ERR;
        f->u.max_data.cls = b[0];
        f->u.max_data.limit = ctl_get64(b + 1);
        break;
    case CTL_F_MAX_STREAM_DATA:
        if (n != 12) return CTL_ERR;
        f->u.max_stream.id = ctl_get32(b);
        f->u.max_stream.limit = ctl_get64(b + 4);
        break;
    case CTL_F_RESET_STREAM:
        if (n != 14) return CTL_ERR;
        f->u.reset.id = ctl_get32(b);
        f->u.reset.code = ctl_get16(b + 4);
        f->u.reset.final_size = ctl_get64(b + 6);
        if (f->u.reset.final_size == UINT64_MAX) return CTL_ERR;
        break;
    case CTL_F_STOP_STREAM:
        if (n != 6) return CTL_ERR;
        f->u.stop.id = ctl_get32(b);
        f->u.stop.code = ctl_get16(b + 4);
        break;
    default:
        return CTL_ERR;                                                  /* extensions come with a new frame_version (11.1) */
    }
    *off += CTL_FRAME_HDR + n;
    return 1;
}

static uint8_t *frame_start(uint8_t *p, size_t cap, uint8_t type, uint8_t flags, size_t body) {
    if (body > UINT16_MAX || cap < CTL_FRAME_HDR || cap - CTL_FRAME_HDR < body) return NULL;
    p[0] = type;
    p[1] = flags;
    ctl_put16(p + 2, (uint16_t)body);
    return p + CTL_FRAME_HDR;
}

size_t ctl_put_ping(uint8_t *p, size_t cap) { return frame_start(p, cap, CTL_F_PING, 0, 0) ? CTL_FRAME_HDR : 0; }

size_t ctl_put_padding(uint8_t *p, size_t cap, size_t zeros) {
    uint8_t *b = frame_start(p, cap, CTL_F_PADDING, 0, zeros);
    if (!b) return 0;
    memset(b, 0, zeros);
    return CTL_FRAME_HDR + zeros;
}

size_t ctl_put_ack(uint8_t *p, size_t cap, const ctl_ack_t *a) {
    if (cap < CTL_FRAME_HDR + 17) return 0;
    size_t n = a->n;
    if (n > (cap - CTL_FRAME_HDR - 17) / 8) n = (cap - CTL_FRAME_HDR - 17) / 8;
    uint8_t *b = frame_start(p, cap, CTL_F_ACK, 0, 17 + 8 * n);
    ctl_put64(b, a->largest);
    ctl_put32(b + 8, a->delay_us);
    ctl_put32(b + 12, a->first_len);
    b[16] = (uint8_t)n;
    for (size_t i = 0; i < n; i++) {
        ctl_put32(b + 17 + 8 * i, a->r[i].gap);
        ctl_put32(b + 21 + 8 * i, a->r[i].len);
    }
    return CTL_FRAME_HDR + 17 + 8 * n;
}

size_t ctl_put_close(uint8_t *p, size_t cap, uint16_t code, const char *text) {
    size_t n = text ? strlen(text) : 0;
    if (n > CTL_CLOSE_TEXT) n = CTL_CLOSE_TEXT;
    uint8_t *b = frame_start(p, cap, CTL_F_CLOSE, 0, 2 + n);
    if (!b) return 0;
    ctl_put16(b, code);
    if (n) memcpy(b + 2, text, n);
    return CTL_FRAME_HDR + 2 + n;
}

size_t ctl_put_stream_hdr(uint8_t *p, size_t cap, uint32_t id, uint64_t off, size_t len, bool fin) {
    if (len > UINT16_MAX - 12) return 0;
    uint8_t *b = frame_start(p, cap, CTL_F_STREAM, fin ? CTL_STREAM_FIN : 0, 12 + len);
    if (!b) return 0;
    ctl_put32(b, id);
    ctl_put64(b + 4, off);
    return CTL_FRAME_HDR + 12;
}

size_t ctl_put_max_data(uint8_t *p, size_t cap, uint8_t cls, uint64_t limit) {
    uint8_t *b = frame_start(p, cap, CTL_F_MAX_DATA, 0, 9);
    if (!b) return 0;
    b[0] = cls;
    ctl_put64(b + 1, limit);
    return CTL_FRAME_HDR + 9;
}

size_t ctl_put_max_stream(uint8_t *p, size_t cap, uint32_t id, uint64_t limit) {
    uint8_t *b = frame_start(p, cap, CTL_F_MAX_STREAM_DATA, 0, 12);
    if (!b) return 0;
    ctl_put32(b, id);
    ctl_put64(b + 4, limit);
    return CTL_FRAME_HDR + 12;
}

size_t ctl_put_reset(uint8_t *p, size_t cap, uint32_t id, uint16_t code, uint64_t final_size) {
    uint8_t *b = frame_start(p, cap, CTL_F_RESET_STREAM, 0, 14);
    if (!b) return 0;
    ctl_put32(b, id);
    ctl_put16(b + 4, code);
    ctl_put64(b + 6, final_size);
    return CTL_FRAME_HDR + 14;
}

size_t ctl_put_stop(uint8_t *p, size_t cap, uint32_t id, uint16_t code) {
    uint8_t *b = frame_start(p, cap, CTL_F_STOP_STREAM, 0, 6);
    if (!b) return 0;
    ctl_put32(b, id);
    ctl_put16(b + 4, code);
    return CTL_FRAME_HDR + 6;
}

/* --- RPC envelope and TLVs ------------------------------------------------------------------------------------------------------------ */

void ctl_env_put(uint8_t out[CTL_ENV_LEN], const ctl_env_t *e) {
    memset(out, 0, CTL_ENV_LEN);
    out[0] = e->kind;
    out[1] = CTL_RPC_VERSION;
    ctl_put16(out + 2, e->op);
    ctl_put16(out + 4, e->status);
    ctl_put16(out + 6, e->flags);
    ctl_put32(out + 8, e->body_len);
    ctl_put32(out + 12, e->deadline_ms);
    memcpy(out + 16, e->request_id, CTL_REQID_LEN);
}

int ctl_env_get(const uint8_t in[CTL_ENV_LEN], ctl_env_t *e) {
    e->kind = in[0];
    e->op = ctl_get16(in + 2);
    e->status = ctl_get16(in + 4);
    e->flags = ctl_get16(in + 6);
    e->body_len = ctl_get32(in + 8);
    e->deadline_ms = ctl_get32(in + 12);
    memcpy(e->request_id, in + 16, CTL_REQID_LEN);
    if (in[1] != CTL_RPC_VERSION || !ctl_is_zero(in + 32, 8)) return CTL_ERR;
    if (e->kind == CTL_RPC_REQUEST) {
        if (e->status != 0 || e->flags != 0 || e->body_len > CTL_RPC_REQ_MAX - CTL_ENV_LEN) return CTL_ERR;
        return e->deadline_ms >= CTL_DEADLINE_MIN && e->deadline_ms <= CTL_DEADLINE_MAX ? CTL_OK : CTL_ERR;
    }
    if (e->kind != CTL_RPC_RESPONSE || e->status > CTL_ST_MAX || (e->flags & ~CTL_RPC_MORE)) return CTL_ERR;
    return e->body_len <= CTL_RPC_RESP_MAX - CTL_ENV_LEN ? CTL_OK : CTL_ERR;
}

/* what 12.2 says about each tag */
static const struct tag_rule {
    uint16_t tag;
    uint8_t repeat;
    uint32_t min, max;
} TAGS[] = {
    { CTL_T_ZONE, 0, 1, 1004 },
    { CTL_T_VIEW, 0, 1, 63 },
    { CTL_T_OPTIONS, 0, 4, 4 },
    { CTL_T_IF_SERIAL, 0, 4, 4 },
    { CTL_T_IF_INSTANCE, 0, 16, 16 },
    { CTL_T_CURSOR, 0, 0, 1100 },
    { CTL_T_PATTERN, 0, 0, 255 },
    { CTL_T_LIMIT, 0, 4, 4 },
    { CTL_T_QUERY_REQUEST_ID, 0, 16, 16 },
    { CTL_T_INSTANCE_ID, 0, 16, 16 },
    { CTL_T_NEW_PUBKEY, 0, CTL_PK_LEN, CTL_PK_LEN },
    { CTL_T_NEW_LOCATOR, 0, CTL_LOCATOR_LEN, CTL_LOCATOR_LEN },
    { CTL_T_SIG_OLD, 0, CTL_SIG_LEN, CTL_SIG_LEN },
    { CTL_T_SIG_NEW, 0, CTL_SIG_LEN, CTL_SIG_LEN },
    { CTL_T_FEED, 0, 1, CTL_NAME_LEN - 1 },
    { CTL_T_MANIFEST, 0, CTL_HASH_LEN, CTL_HASH_LEN },
    { CTL_T_WAIT, 0, 4, 4 },
    { CTL_T_ZONES, 0, 0, UINT32_MAX },
    { CTL_T_BATCH, 0, CTL_HASH_LEN, CTL_HASH_LEN },
    { CTL_T_BUCKETS, 0, 0, UINT32_MAX },
    { CTL_T_ENTRIES, 0, 0, UINT32_MAX },
    { CTL_T_AGE, 0, 4, 4 },
    { CTL_T_TIMES, 0, 8, 8 },
    { CTL_T_LEFT, 0, 4, 4 },
    { CTL_T_TEXT, 0, 0, UINT32_MAX },
    { CTL_T_DETAIL_CODE, 0, 0, UINT32_MAX },
    { CTL_T_NAMED_U64, 1, 10, 264 },
    { CTL_T_NAMED_I64, 1, 10, 264 },
    { CTL_T_NAMED_TEXT, 1, 2, UINT32_MAX },
    { CTL_T_NAMED_BOOL, 1, 3, 257 },
    { CTL_T_RECORD, 1, 0, UINT32_MAX },
};
#define NTAGS (sizeof(TAGS) / sizeof(TAGS[0]))

int ctl_tlv_next(const uint8_t *b, size_t len, size_t *off, ctl_tlv_t *t) {
    if (*off >= len) return 0;
    if (len - *off < CTL_TLV_HDR) return CTL_ERR;
    t->tag = ctl_get16(b + *off);
    t->len = ctl_get32(b + *off + 2);
    if (t->len > len - *off - CTL_TLV_HDR) return CTL_ERR;
    t->val = b + *off + CTL_TLV_HDR;
    *off += CTL_TLV_HDR + (size_t)t->len;
    return 1;
}

static int named_check(const ctl_tlv_t *t) {
    const size_t nl = t->val[0];
    if (nl == 0 || nl + 1 > t->len) return CTL_ERR;
    const size_t vl = t->len - 1 - nl;
    if ((t->tag == CTL_T_NAMED_U64 || t->tag == CTL_T_NAMED_I64) && vl != 8) return CTL_ERR;
    if (t->tag == CTL_T_NAMED_BOOL && (vl != 1 || t->val[1 + nl] > 1)) return CTL_ERR;
    return CTL_OK;
}

static int tlv_check_level(const uint8_t *b, size_t len, unsigned depth, unsigned *count) {
    size_t off = 0;
    uint32_t seen = 0;
    ctl_tlv_t t;
    int r;
    while ((r = ctl_tlv_next(b, len, &off, &t)) == 1) {
        if (++*count > CTL_RPC_TLVS) return CTL_ERR;
        size_t i = 0;
        while (i < NTAGS && TAGS[i].tag != t.tag) i++;
        if (i == NTAGS) {
            if (t.tag & 0x8000) return CTL_ERR;                          /* it must be understood */
            continue;
        }
        if (t.len < TAGS[i].min || t.len > TAGS[i].max) return CTL_ERR;
        if (!TAGS[i].repeat && (seen & (1u << i))) return CTL_ERR;
        seen |= 1u << i;
        if (t.tag >= CTL_T_NAMED_U64 && t.tag <= CTL_T_NAMED_BOOL && named_check(&t) != CTL_OK) return CTL_ERR;
        if (t.tag == CTL_T_RECORD && (depth > 0 || tlv_check_level(t.val, t.len, depth + 1, count) != CTL_OK)) return CTL_ERR;
    }
    return r;
}

int ctl_tlv_check(const uint8_t *b, size_t len) {
    unsigned count = 0;
    return tlv_check_level(b, len, 0, &count);
}

bool ctl_tlv_find(const uint8_t *b, size_t len, uint16_t tag, ctl_tlv_t *t) {
    size_t off = 0;
    while (ctl_tlv_next(b, len, &off, t) == 1) if (t->tag == tag) return true;
    return false;
}

int ctl_tlv_put(uint8_t *b, size_t cap, size_t *off, uint16_t tag, const void *val, size_t len) {
    if (*off > cap || cap - *off < CTL_TLV_HDR || cap - *off - CTL_TLV_HDR < len || len > UINT32_MAX) return CTL_ERR;
    ctl_put16(b + *off, tag);
    ctl_put32(b + *off + 2, (uint32_t)len);
    if (len) memcpy(b + *off + CTL_TLV_HDR, val, len);
    *off += CTL_TLV_HDR + len;
    return CTL_OK;
}

int ctl_tlv_put_u32(uint8_t *b, size_t cap, size_t *off, uint16_t tag, uint32_t v) {
    uint8_t x[4];
    ctl_put32(x, v);
    return ctl_tlv_put(b, cap, off, tag, x, sizeof(x));
}

int ctl_tlv_put_named(uint8_t *b, size_t cap, size_t *off, uint16_t tag, const char *name, const void *val, size_t len) {
    const size_t nl = strlen(name);
    if (nl == 0 || nl > 255 || *off > cap || cap - *off < CTL_TLV_HDR + 1 + nl || cap - *off - CTL_TLV_HDR - 1 - nl < len) return CTL_ERR;
    uint8_t *p = b + *off;
    ctl_put16(p, tag);
    ctl_put32(p + 2, (uint32_t)(1 + nl + len));
    p[CTL_TLV_HDR] = (uint8_t)nl;
    memcpy(p + CTL_TLV_HDR + 1, name, nl);
    if (len) memcpy(p + CTL_TLV_HDR + 1 + nl, val, len);
    *off += CTL_TLV_HDR + 1 + nl + len;
    return CTL_OK;
}

void ctl_tlv_named(const ctl_tlv_t *t, const uint8_t **name, size_t *name_len, const uint8_t **val, size_t *val_len) {
    *name_len = t->val[0];
    *name = t->val + 1;
    *val = *name + *name_len;
    *val_len = t->len - 1 - *name_len;
}

/* --- bulk messages ----------------------------------------------------------------------------------------------------------------------- */

bool ctl_chunk_size_ok(uint32_t size) { return size >= CTL_CHUNK_MIN && size <= CTL_CHUNK_MAX && (size & (size - 1)) == 0; }

/* the body length each fixed type has; 0: it varies */
static uint32_t bulk_fixed_len(uint8_t type) {
    switch (type) {
    case CTL_B_GET: return 64;
    case CTL_B_PUT: return 160;
    case CTL_B_HEADER: return 136;
    case CTL_B_END: return 12;
    case CTL_B_DONE: return 50;
    case CTL_B_ACCEPT: return 16;
    default: return 0;
    }
}

int ctl_bulk_hdr_get(const uint8_t in[CTL_BULK_MSG_HDR], uint8_t *type, uint32_t *len) {
    *type = in[0];
    *len = ctl_get32(in + 4);
    if (*type < CTL_B_GET || *type > CTL_B_ACCEPT || !ctl_is_zero(in + 1, 3)) return CTL_ERR;
    const uint32_t fixed = bulk_fixed_len(*type);
    if (fixed) return *len == fixed ? CTL_OK : CTL_ERR;
    if (*type == CTL_B_CHUNK) return *len > CTL_BULK_CHUNK_HDR && *len <= CTL_BULK_CHUNK_HDR + CTL_CHUNK_MAX ? CTL_OK : CTL_ERR;
    if (*type == CTL_B_NACK) return *len >= 10 && *len <= 2 + 8 * CTL_BULK_NACK_MAX && (*len - 2) % 8 == 0 ? CTL_OK : CTL_ERR;
    return *len >= 2 && *len <= CTL_BULK_CTRL_MAX - CTL_BULK_MSG_HDR ? CTL_OK : CTL_ERR;      /* BULK_EXT */
}

void ctl_bulk_hdr_put(uint8_t out[CTL_BULK_MSG_HDR], uint8_t type, uint32_t len) {
    memset(out, 0, 4);
    out[0] = type;
    ctl_put32(out + 4, len);
}

int ctl_bulk_body_get(uint8_t type, const uint8_t *b, size_t len, ctl_bulk_msg_t *m) {
    const uint32_t fixed = bulk_fixed_len(type);
    if (fixed && len != fixed) return CTL_ERR;
    memset(m, 0, sizeof(*m));
    m->type = type;
    m->len = (uint32_t)len;
    ctl_bulk_desc_t *d = &m->u.desc;
    switch (type) {
    case CTL_B_GET:
        d->object_type = ctl_get16(b);
        d->chunk_size = ctl_get32(b + 4);
        memcpy(d->object_id, b + 8, CTL_HASH_LEN);
        d->start_chunk = ctl_get64(b + 56);
        return ctl_get16(b + 2) == 0 ? CTL_OK : CTL_ERR;
    case CTL_B_PUT:
        d->object_type = ctl_get16(b);
        d->hash_alg = b[2];
        d->chunk_size = ctl_get32(b + 4);
        d->total_len = ctl_get64(b + 8);
        memcpy(d->object_id, b + 16, CTL_HASH_LEN);
        memcpy(d->object_hash, b + 64, CTL_HASH_LEN);
        memcpy(d->chunk_root, b + 112, CTL_HASH_LEN);
        return b[3] == 0 ? CTL_OK : CTL_ERR;                             /* flags: none defined in v1 */
    case CTL_B_HEADER:
        memcpy(d->transfer_id, b, 16);
        d->object_type = ctl_get16(b + 16);
        d->hash_alg = b[18];
        d->chunk_size = ctl_get32(b + 20);
        d->total_len = ctl_get64(b + 24);
        memcpy(d->object_hash, b + 32, CTL_HASH_LEN);
        memcpy(d->chunk_root, b + 80, CTL_HASH_LEN);
        d->start_chunk = ctl_get64(b + 128);
        return b[19] == 0 ? CTL_OK : CTL_ERR;
    case CTL_B_ACCEPT:
        d->status = ctl_get16(b);
        d->chunk_size = ctl_get32(b + 4);
        d->start_chunk = ctl_get64(b + 8);
        return ctl_get16(b + 2) == 0 && d->status <= CTL_ST_MAX ? CTL_OK : CTL_ERR;
    case CTL_B_END:
        m->u.end.end = b[0];
        m->u.end.status = ctl_get16(b + 2);
        m->u.end.next_chunk = ctl_get64(b + 4);
        return b[0] <= CTL_END_ABORTED && b[1] == 0 && m->u.end.status <= CTL_ST_MAX ? CTL_OK : CTL_ERR;
    case CTL_B_DONE:
        m->u.done.status = ctl_get16(b);
        m->u.done.hash = b + 2;
        return m->u.done.status <= CTL_ST_MAX ? CTL_OK : CTL_ERR;
    case CTL_B_NACK:
        if (len < 10) return CTL_ERR;
        m->u.nack.n = ctl_get16(b);
        m->u.nack.idx = b + 2;
        return m->u.nack.n <= CTL_BULK_NACK_MAX && len == 2 + (size_t)m->u.nack.n * 8 ? CTL_OK : CTL_ERR;
    case CTL_B_EXT:
        if (len < 2) return CTL_ERR;
        m->u.ext.type = ctl_get16(b);
        m->u.ext.data = b + 2;
        m->u.ext.len = len - 2;
        return CTL_OK;
    case CTL_B_CHUNK:
        if (len < CTL_BULK_CHUNK_HDR) return CTL_ERR;
        m->u.chunk.index = ctl_get64(b);
        m->u.chunk.hash = b + 8;
        return CTL_OK;
    default:
        return CTL_ERR;
    }
}

size_t ctl_bulk_put_desc(uint8_t *out, uint8_t type, const ctl_bulk_desc_t *d) {
    const uint32_t len = bulk_fixed_len(type);
    uint8_t *b = out + CTL_BULK_MSG_HDR;
    ctl_bulk_hdr_put(out, type, len);
    memset(b, 0, len);
    switch (type) {
    case CTL_B_GET:
        ctl_put16(b, d->object_type);
        ctl_put32(b + 4, d->chunk_size);
        memcpy(b + 8, d->object_id, CTL_HASH_LEN);
        ctl_put64(b + 56, d->start_chunk);
        break;
    case CTL_B_PUT:
        ctl_put16(b, d->object_type);
        b[2] = d->hash_alg;
        ctl_put32(b + 4, d->chunk_size);
        ctl_put64(b + 8, d->total_len);
        memcpy(b + 16, d->object_id, CTL_HASH_LEN);
        memcpy(b + 64, d->object_hash, CTL_HASH_LEN);
        memcpy(b + 112, d->chunk_root, CTL_HASH_LEN);
        break;
    case CTL_B_HEADER:
        memcpy(b, d->transfer_id, 16);
        ctl_put16(b + 16, d->object_type);
        b[18] = d->hash_alg;
        ctl_put32(b + 20, d->chunk_size);
        ctl_put64(b + 24, d->total_len);
        memcpy(b + 32, d->object_hash, CTL_HASH_LEN);
        memcpy(b + 80, d->chunk_root, CTL_HASH_LEN);
        ctl_put64(b + 128, d->start_chunk);
        break;
    case CTL_B_ACCEPT:
        ctl_put16(b, d->status);
        ctl_put32(b + 4, d->chunk_size);
        ctl_put64(b + 8, d->start_chunk);
        break;
    default:
        return 0;
    }
    return CTL_BULK_MSG_HDR + len;
}

size_t ctl_bulk_put_end(uint8_t *out, uint8_t end, uint16_t status, uint64_t next_chunk) {
    ctl_bulk_hdr_put(out, CTL_B_END, 12);
    out[8] = end;
    out[9] = 0;
    ctl_put16(out + 10, status);
    ctl_put64(out + 12, next_chunk);
    return CTL_BULK_MSG_HDR + 12;
}

size_t ctl_bulk_put_nack(uint8_t *out, const uint64_t *idx, unsigned n) {
    ctl_bulk_hdr_put(out, CTL_B_NACK, 2 + 8 * n);
    ctl_put16(out + 8, (uint16_t)n);
    for (unsigned i = 0; i < n; i++) ctl_put64(out + 10 + 8 * i, idx[i]);
    return CTL_BULK_MSG_HDR + 2 + 8 * (size_t)n;
}

size_t ctl_bulk_put_done(uint8_t *out, uint16_t status, const uint8_t hash[CTL_HASH_LEN]) {
    ctl_bulk_hdr_put(out, CTL_B_DONE, 50);
    ctl_put16(out + 8, status);
    memcpy(out + 10, hash, CTL_HASH_LEN);
    return CTL_BULK_MSG_HDR + 50;
}

const char *ctl_status_name(uint16_t status) {
    static const char *const N[] = { "ok", "in-progress", "denied", "unknown-op", "bad-request", "not-found", "ambiguous-view", "precondition",
                                     "busy", "timeout", "failed", "instance-changed", "backend-down", "postponed", "too-large" };
    return status <= CTL_ST_MAX ? N[status] : "unknown";
}
