/*
 * fuzz_ctl_wire.c - libFuzzer harness for every parser of the control channel (src/ctl/ctl_wire.c and the enrollment code of ctl_keys.c).  The
 * first byte names the parser, the rest is its input.  Besides the memory checks: what a parser accepts and a writer can write again has to
 * come out as the same bytes, and every pointer has to stay inside the input.
 */
#include <stdlib.h>
#include <string.h>

#include "ctl_keys.h"

#define MUST(c) do { if (!(c)) abort(); } while (0)

static void inside(const uint8_t *d, size_t size, const uint8_t *p, size_t n) { MUST(n == 0 || (p >= d && n <= size && (size_t)(p - d) <= size - n)); }

static void frag(const uint8_t *d, size_t size) {
    ctl_frag_t f;
    if (ctl_frag_parse(d, size, &f) != CTL_OK) return;
    inside(d, size, f.data, f.data_len);
    inside(d, size, f.locator, CTL_LOCATOR_LEN);
    inside(d, size, f.hs_id, CTL_HSID_LEN);
    inside(d, size, f.tag, CTL_TAG_LEN);
    MUST(f.signed_len + CTL_TAG_LEN == size && f.index < f.count && f.count <= CTL_FRAG_MAX && size == ctl_frag_dgram_len(f.type, f.index));
    static uint8_t body[CTL_BODY_MAX];
    uint8_t o[CTL_DGRAM_MAX];
    memcpy(body + f.index * CTL_FRAG_PAYLOAD, f.data, f.data_len);
    MUST(ctl_frag_put(o, f.type, f.index, f.timestamp, f.locator, f.hs_id, body) == f.signed_len && memcmp(o, d, f.signed_len) == 0);
}

static void frames(const uint8_t *d, size_t size) {
    size_t off = 0, was = 0, n;
    ctl_frame_t f;
    int r;
    uint8_t o[2048];
    if (size > sizeof(o)) return;
    while ((r = ctl_frame_next(d, size, &off, &f)) == 1) {
        MUST(off > was && off <= size);
        n = 0;
        switch (f.type) {
        case CTL_F_PING: n = ctl_put_ping(o, sizeof(o)); break;
        case CTL_F_ACK: n = ctl_put_ack(o, sizeof(o), &f.u.ack); break;
        case CTL_F_CLOSE: inside(d, size, f.u.close.text, f.u.close.text_len); break;
        case CTL_F_STREAM:
            inside(d, size, f.u.stream.data, f.u.stream.len);
            n = ctl_put_stream_hdr(o, sizeof(o), f.u.stream.id, f.u.stream.off, f.u.stream.len, f.u.stream.fin);
            MUST(n && n + f.u.stream.len == off - was && memcmp(o, d + was, n) == 0);
            n = 0;
            break;
        case CTL_F_MAX_DATA: n = ctl_put_max_data(o, sizeof(o), f.u.max_data.cls, f.u.max_data.limit); break;
        case CTL_F_MAX_STREAM_DATA: n = ctl_put_max_stream(o, sizeof(o), f.u.max_stream.id, f.u.max_stream.limit); break;
        case CTL_F_RESET_STREAM: n = ctl_put_reset(o, sizeof(o), f.u.reset.id, f.u.reset.code, f.u.reset.final_size); break;
        case CTL_F_STOP_STREAM: n = ctl_put_stop(o, sizeof(o), f.u.stop.id, f.u.stop.code); break;
        default: break;
        }
        if (n) MUST(n == off - was && memcmp(o, d + was, n) == 0);
        was = off;
    }
    MUST(r == CTL_ERR || off == size);
}

static void tlvs(const uint8_t *d, size_t size) {
    size_t off = 0, o = 0;
    ctl_tlv_t t;
    if (ctl_tlv_check(d, size) != CTL_OK) return;
    uint8_t *copy = malloc(size + 1);
    MUST(copy);
    while (ctl_tlv_next(d, size, &off, &t) == 1) {
        inside(d, size, t.val, t.len);
        MUST(ctl_tlv_put(copy, size, &o, t.tag, t.val, t.len) == CTL_OK);
        if (t.tag < CTL_T_NAMED_U64 || t.tag > CTL_T_NAMED_BOOL) continue;
        const uint8_t *n, *v;
        size_t nl, vl;
        ctl_tlv_named(&t, &n, &nl, &v, &vl);
        inside(t.val, t.len, n, nl);
        inside(t.val, t.len, v, vl);
    }
    MUST(o == size && memcmp(copy, d, size) == 0);
    for (unsigned tag = 0x8001; tag <= 0x8015; tag++) if (ctl_tlv_find(d, size, (uint16_t)tag, &t)) inside(d, size, t.val, t.len);
    free(copy);
}

static void bulk(const uint8_t *d, size_t size) {
    uint8_t type, o[CTL_BULK_CTRL_MAX + 200];
    uint32_t len;
    ctl_bulk_msg_t m;
    if (size < CTL_BULK_MSG_HDR || ctl_bulk_hdr_get(d, &type, &len) != CTL_OK) return;
    const size_t have = size - CTL_BULK_MSG_HDR, need = type == CTL_B_CHUNK ? CTL_BULK_CHUNK_HDR : len;
    if (type != CTL_B_CHUNK) MUST(CTL_BULK_MSG_HDR + (size_t)len <= CTL_BULK_CTRL_MAX);
    if (have < need || ctl_bulk_body_get(type, d + CTL_BULK_MSG_HDR, need, &m) != CTL_OK) return;
    size_t n = 0;
    switch (type) {
    case CTL_B_GET:
    case CTL_B_PUT:
    case CTL_B_HEADER:
    case CTL_B_ACCEPT: n = ctl_bulk_put_desc(o, type, &m.u.desc); break;
    case CTL_B_END: n = ctl_bulk_put_end(o, m.u.end.end, m.u.end.status, m.u.end.next_chunk); break;
    case CTL_B_NACK: inside(d, size, m.u.nack.idx, 8 * (size_t)m.u.nack.n); break;
    case CTL_B_DONE: n = ctl_bulk_put_done(o, m.u.done.status, m.u.done.hash); break;
    case CTL_B_EXT: inside(d, size, m.u.ext.data, m.u.ext.len); break;
    case CTL_B_CHUNK: inside(d, size, m.u.chunk.hash, CTL_HASH_LEN); break;
    default: abort();
    }
    if (n) MUST(n == CTL_BULK_MSG_HDR + need && memcmp(o, d, n) == 0);
}

static void small(ctl_crypto_t *c, const uint8_t *d, size_t size) {
    uint8_t o[CTL_NAME_LEN], secret[CTL_CODE_SECRET], fpr[CTL_FPR_LEN];
    char name[CTL_NAME_LEN], code[CTL_CODE_TEXT], text[200];
    ctl_params_t p;
    ctl_env_t e;
    uint32_t index;
    uint64_t pn;
    for (int r = 0; size >= CTL_PARAMS_LEN && r < 2; r++) {
        if (ctl_params_get(d, r, &p) != CTL_OK) continue;
        ctl_params_put(o, &p);
        MUST(memcmp(o, d, CTL_PARAMS_LEN) == 0);
    }
    if (size >= CTL_ENV_LEN && ctl_env_get(d, &e) == CTL_OK) {
        ctl_env_put(o, &e);
        MUST(memcmp(o, d, CTL_ENV_LEN) == 0);
    }
    if (size >= CTL_NAME_LEN && ctl_name_get(d, name) == CTL_OK) MUST(ctl_name_ok(name) && ctl_name_put(o, name) == CTL_OK && memcmp(o, d, CTL_NAME_LEN) == 0);
    if (ctl_data_hdr_get(d, size, &index, &pn) == CTL_OK) {
        ctl_data_hdr_put(o, index, pn);
        MUST(size >= CTL_DATA_OVERHEAD && memcmp(o, d, CTL_DATA_HDR) == 0);
    }
    if (size >= sizeof(text)) return;
    memcpy(text, d, size);
    text[size] = 0;
    if (ctl_code_get(c, text, secret, fpr) == CTL_OK) MUST(ctl_code_put(c, secret, fpr, code) == CTL_OK);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static ctl_crypto_t *c;
    if (!c) ctl_crypto_new(&c);
    if (size < 1 || size > 100000 || !c) return 0;
    uint8_t *d = malloc(size);                                           /* its own block, so that one byte too far is seen */
    MUST(d);
    memcpy(d, data + 1, --size);
    switch (data[0] % 5) {
    case 0: frag(d, size); break;
    case 1: frames(d, size); break;
    case 2: tlvs(d, size); break;
    case 3: bulk(d, size); break;
    default: small(c, d, size); break;
    }
    free(d);
    return 0;
}
