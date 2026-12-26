/*
 * ctl_kcw.c - the frames between karidns-ctrl and the Backend (docs/kdctl1-spec.md 14.7).  See ctl_kcw.h.
 */
#include "ctl_kcw.h"

static const uint8_t MAGIC[4] = { 'K', 'C', 'W', '1' };

static void hdr_put(uint8_t out[CTL_KCW_HDR], uint8_t type, size_t body) {
    memcpy(out, MAGIC, 4);
    out[4] = type;
    memset(out + 5, 0, 3);
    ctl_put32(out + 8, (uint32_t)body);
}

/* may this frame come from there, now, with this length? */
static bool hdr_ok(uint8_t type, size_t n, ctl_kcw_side_t from, bool first) {
    if (first != (type == CTL_KCW_HELLO)) return false;
    switch (type) {
        case CTL_KCW_HELLO: return n == CTL_KCW_HELLO_LEN - CTL_KCW_HDR;
        case CTL_KCW_CEILING: return from == CTL_KCW_BACKEND && n == CTL_KCW_CEILING_LEN - CTL_KCW_HDR;
        case CTL_KCW_REQUEST: return from == CTL_KCW_DAEMON && n >= CTL_KCW_REQ_HDR - CTL_KCW_HDR && n <= CTL_KCW_REQ_MAX - CTL_KCW_HDR;
        case CTL_KCW_RESPONSE: return from == CTL_KCW_BACKEND && n >= CTL_KCW_RESP_HDR - CTL_KCW_HDR && n <= CTL_KCW_RESP_MAX - CTL_KCW_HDR;
        default: return false;
    }
}

/* the envelope and the TLVs that fill the rest of a body */
static bool message_ok(const uint8_t *b, size_t n, uint8_t kind, ctl_kcw_t *f) {
    if (ctl_env_get(b, &f->env) != CTL_OK || f->env.kind != kind || f->env.body_len != n - CTL_ENV_LEN) return false;
    f->tlv = b + CTL_ENV_LEN;
    return ctl_tlv_check(f->tlv, f->env.body_len) == CTL_OK;
}

int ctl_kcw_next(const uint8_t *b, size_t len, ctl_kcw_side_t from, bool first, ctl_kcw_t *f) {
    memset(f, 0, sizeof(*f));
    if (len < CTL_KCW_HDR) return memcmp(b, MAGIC, len < 4 ? len : 4) == 0 ? 0 : CTL_ERR;
    const size_t n = ctl_get32(b + 8);
    f->type = b[4];
    if (memcmp(b, MAGIC, 4) != 0 || !ctl_is_zero(b + 5, 3) || !hdr_ok(f->type, n, from, first)) return CTL_ERR;
    if (len - CTL_KCW_HDR < n) return 0;
    const uint8_t *const p = b + CTL_KCW_HDR;
    bool ok = false;
    switch (f->type) {
        case CTL_KCW_HELLO:
            f->version = ctl_get16(p);
            f->ceiling = ctl_get32(p + 4);
            ok = ctl_is_zero(p + 2, 2) && (f->ceiling & ~(uint32_t)(from == CTL_KCW_BACKEND ? CTL_R_ALL : 0)) == 0;
            break;
        case CTL_KCW_CEILING:
            f->ceiling = ctl_get32(p);
            ok = (f->ceiling & ~(uint32_t)CTL_R_ALL) == 0;
            break;
        case CTL_KCW_REQUEST:
            f->rights = ctl_get32(p + CTL_NAME_LEN);
            ok = ctl_name_get(p, f->peer) == CTL_OK && (f->rights & ~(uint32_t)CTL_R_ALL) == 0 && ctl_is_zero(p + CTL_NAME_LEN + 4, 4) && message_ok(p + 72, n - 72, CTL_RPC_REQUEST, f);
            break;
        default:                                 /* RESPONSE: hdr_ok() lets nothing else through.  It is the one and final answer */
            ok = message_ok(p, n, CTL_RPC_RESPONSE, f) && f->env.flags == 0 && f->env.status != CTL_ST_IN_PROGRESS && f->env.deadline_ms == 0;
            break;
    }
    return ok ? (int)(CTL_KCW_HDR + n) : CTL_ERR;
}

size_t ctl_kcw_put_hello(uint8_t out[CTL_KCW_HELLO_LEN], uint32_t ceiling) {
    hdr_put(out, CTL_KCW_HELLO, CTL_KCW_HELLO_LEN - CTL_KCW_HDR);
    ctl_put16(out + CTL_KCW_HDR, CTL_KCW_VERSION);
    ctl_put16(out + CTL_KCW_HDR + 2, 0);
    ctl_put32(out + CTL_KCW_HDR + 4, ceiling);
    return CTL_KCW_HELLO_LEN;
}

size_t ctl_kcw_put_ceiling(uint8_t out[CTL_KCW_CEILING_LEN], uint32_t ceiling) {
    hdr_put(out, CTL_KCW_CEILING, CTL_KCW_CEILING_LEN - CTL_KCW_HDR);
    ctl_put32(out + CTL_KCW_HDR, ceiling);
    return CTL_KCW_CEILING_LEN;
}

size_t ctl_kcw_put_request(uint8_t *out, size_t cap, const char *peer, uint32_t rights, uint16_t op, uint32_t deadline_ms, const uint8_t token[CTL_REQID_LEN], const uint8_t *tlv, size_t len) {
    ctl_env_t e = { .kind = CTL_RPC_REQUEST, .op = op, .body_len = (uint32_t)len, .deadline_ms = deadline_ms };
    if (cap > CTL_KCW_REQ_MAX) cap = CTL_KCW_REQ_MAX;
    if (cap < CTL_KCW_REQ_HDR || len > cap - CTL_KCW_REQ_HDR) return 0;
    uint8_t *const p = out + CTL_KCW_HDR;
    hdr_put(out, CTL_KCW_REQUEST, CTL_KCW_REQ_HDR - CTL_KCW_HDR + len);
    if (ctl_name_put(p, peer) != CTL_OK) return 0;
    ctl_put32(p + CTL_NAME_LEN, rights);
    ctl_put32(p + CTL_NAME_LEN + 4, 0);
    memcpy(e.request_id, token, CTL_REQID_LEN);
    ctl_env_put(p + 72, &e);
    if (len) memcpy(out + CTL_KCW_REQ_HDR, tlv, len);
    return CTL_KCW_REQ_HDR + len;
}

void ctl_kcw_put_response(uint8_t out[CTL_KCW_RESP_HDR], uint16_t op, uint16_t status, const uint8_t token[CTL_REQID_LEN], size_t len) {
    ctl_env_t e = { .kind = CTL_RPC_RESPONSE, .op = op, .status = status, .body_len = (uint32_t)len };
    memcpy(e.request_id, token, CTL_REQID_LEN);
    hdr_put(out, CTL_KCW_RESPONSE, CTL_ENV_LEN + len);
    ctl_env_put(out + CTL_KCW_HDR, &e);
}

void ctl_kcw_token_put(uint8_t out[CTL_REQID_LEN], uint32_t slot, uint64_t seq) {
    ctl_put32(out, slot);
    ctl_put64(out + 4, seq);
    ctl_put32(out + 12, 0);
}

bool ctl_kcw_token_get(const uint8_t in[CTL_REQID_LEN], uint32_t *slot, uint64_t *seq) {
    *slot = ctl_get32(in);
    *seq = ctl_get64(in + 4);
    return ctl_is_zero(in + 12, 4);
}
