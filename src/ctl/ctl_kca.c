/*
 * ctl_kca.c - the frames of the zones that this server takes from others, between karidns-ctrl and the Backend (docs/kdctl1-spec.md 14.11).  See ctl_kca.h.
 */
#include "ctl_kca.h"

static const uint8_t MAGIC[4] = { 'K', 'C', 'A', '1' };
#define SUB_FIX (8 + CTL_NAME_LEN)               /* what stands before the upstreams, or before the name */
#define NEED_FIX 108
#define BEGIN_FIX 76
#define MANIFEST_LEN 60                          /* STATE, FRESH */
#define TOKEN_LEN 12                             /* DONE, END */
#define LINK_FIX 8

static size_t hdr_put(uint8_t *out, uint8_t type, size_t body) {
    memcpy(out, MAGIC, 4);
    out[4] = type;
    memset(out + 5, 0, 3);
    ctl_put32(out + 8, (uint32_t)body);
    return CTL_KCA_HDR + body;
}

/* n octets of a body that ends with a name, or without one */
static bool named_len(size_t n, size_t fix) { return n >= fix && n <= fix + CTL_KCA_NAME_MAX; }

/* may this frame come from there, now, with this length? */
static bool hdr_ok(uint8_t type, size_t n, ctl_kca_side_t from, bool first) {
    if (first != (type == CTL_KCA_HELLO)) return false;
    if (type == CTL_KCA_HELLO) return n == 4;
    if (from == CTL_KCA_BACKEND) switch (type) {
        case CTL_KCA_SUB: return n > SUB_FIX && n <= CTL_KCA_SUB_MAX - CTL_KCA_HDR;
        case CTL_KCA_SUBS_ARE: return n == 4;
        case CTL_KCA_NEED: return named_len(n, NEED_FIX);
        case CTL_KCA_DONE: return n == TOKEN_LEN;
        case CTL_KCA_STATE: return n == MANIFEST_LEN;
        default: return false;
    }
    switch (type) {
        case CTL_KCA_BEGIN: return named_len(n, BEGIN_FIX);
        case CTL_KCA_DATA: return n > 8 && n <= 8 + CTL_KCA_DATA_MAX;
        case CTL_KCA_END: return n == TOKEN_LEN;
        case CTL_KCA_NOT_THERE: return n == 8;
        case CTL_KCA_FRESH: return n == MANIFEST_LEN;
        case CTL_KCA_LINK: return n >= LINK_FIX && n <= LINK_FIX + CTL_KCA_TEXT_MAX;
        default: return false;
    }
}

static bool up_get(const uint8_t *p, ctl_kca_up_t *u) {
    memset(u, 0, sizeof(*u));
    u->addr.family = p[CTL_NAME_LEN];
    u->addr.port = ctl_get16(p + CTL_NAME_LEN + 2);
    memcpy(u->addr.addr, p + CTL_NAME_LEN + 4, 16);
    return ctl_name_get(p, u->name) == CTL_OK && (u->addr.family == 6 || (u->addr.family == 4 && ctl_is_zero(u->addr.addr + 4, 12))) && p[CTL_NAME_LEN + 1] == 0 && u->addr.port != 0;
}

static bool sub_get(const uint8_t *p, size_t n, ctl_kca_t *f) {
    ctl_kca_up_t u;
    f->nup = p[4];
    f->ups = p + SUB_FIX;
    if (f->nup == 0 || f->nup > CTL_KCA_UPSTREAMS || !ctl_is_zero(p + 5, 3) || n != SUB_FIX + (size_t)f->nup * CTL_KCA_UP_LEN || ctl_name_get(p + 8, f->feed) != CTL_OK) return false;
    for (unsigned i = 0; i < f->nup; i++) if (!up_get(f->ups + i * CTL_KCA_UP_LEN, &u)) return false;
    return true;
}

/* the name behind fix octets: there is one for a zone, and for nothing else */
static bool name_get(const uint8_t *p, size_t n, size_t fix, ctl_kca_t *f) {
    if (n > fix) f->zone = p + fix;
    f->zone_len = (uint16_t)(n - fix);
    return f->object == CTL_KCA_ZONE ? f->zone && ctl_zone_name_ok(f->zone, f->zone_len) : !f->zone;
}

static bool text_ok(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i] < 0x20 || p[i] > 0x7e) return false;
    return true;
}

static bool body_get(const uint8_t *p, size_t n, ctl_kca_t *f) {
    if (f->type == CTL_KCA_HELLO) {
        f->version = ctl_get16(p);
        return ctl_is_zero(p + 2, 2);
    }
    if (n >= 8) f->token = ctl_get64(p);         /* (only of the types that have one) */
    f->sub = ctl_get32(p);
    switch (f->type) {
        case CTL_KCA_SUB: return f->sub != 0 && sub_get(p, n, f);
        case CTL_KCA_SUBS_ARE: return f->sub <= CTL_KCA_SUBS;
        case CTL_KCA_STATE:
        case CTL_KCA_FRESH:
            f->id = p + 8;
            f->age = ctl_get32(p + 4);
            f->had = f->type == CTL_KCA_STATE && p[MANIFEST_LEN - 1] == 1;
            if (f->had && (ctl_is_zero(f->id, CTL_KCA_HAD) || !ctl_is_zero(f->id + CTL_KCA_HAD, CTL_KCA_ID - CTL_KCA_HAD))) return false;
            f->mark = ctl_get32(p + 8 + CTL_KCA_ID);
            if (f->type == CTL_KCA_STATE) f->mark >>= 8;
            return f->sub != 0 && (f->type == CTL_KCA_FRESH ? f->age != CTL_AGE_NONE : p[MANIFEST_LEN - 1] == f->had);
        case CTL_KCA_NEED:
            f->need = f->sub;
            f->sub = ctl_get32(p + 4);
            f->object = p[8];
            f->id = p + 12;
            f->has = p + 12 + CTL_KCA_ID;
            return f->need != 0 && f->sub != 0 && (f->object == CTL_KCA_BUCKET || f->object == CTL_KCA_ZONE) && ctl_is_zero(p + 9, 3) && name_get(p, n, NEED_FIX, f);
        case CTL_KCA_BEGIN:
            f->sub = ctl_get32(p + 8);
            f->need = ctl_get32(p + 12);
            f->object = p[16];
            f->kind = p[17];
            f->listed = p[18];
            f->id = p + 20;
            f->age = ctl_get32(p + 20 + CTL_KCA_ID);
            return f->sub != 0 && f->object >= CTL_KCA_ROOT && f->object <= CTL_KCA_TIMES && (f->need != 0) == (f->object == CTL_KCA_BUCKET || f->object == CTL_KCA_ZONE) &&
                   (f->object == CTL_KCA_ZONE ? p[17] <= CTL_KCA_KRD1 && p[18] <= 1 && f->age != CTL_AGE_NONE : ctl_is_zero(p + 17, 2) && (f->age == CTL_AGE_NONE || f->object == CTL_KCA_ROOT || f->object == CTL_KCA_CHANGES)) && p[19] == 0 &&
                   ctl_is_zero(p + 24 + CTL_KCA_ID, 4) && name_get(p, n, BEGIN_FIX, f);
        case CTL_KCA_DATA:
            f->data = p + 8;
            f->len = n - 8;
            return true;
        case CTL_KCA_END:
        case CTL_KCA_DONE:
            f->state = p[8];
            return f->state <= (f->type == CTL_KCA_END ? CTL_KCA_BROKEN : CTL_KCA_MISFIT) && ctl_is_zero(p + 9, 3);
        case CTL_KCA_NOT_THERE:
            f->need = f->sub;
            f->sub = ctl_get32(p + 4);
            return f->need != 0 && f->sub != 0;
        default:                                 /* LINK: hdr_ok() lets nothing else through */
            f->up = p[4];
            f->state = p[5];
            f->data = p + LINK_FIX;
            f->len = n - LINK_FIX;
            return f->sub != 0 && f->up < CTL_KCA_UPSTREAMS && f->state <= 1 && ctl_is_zero(p + 6, 2) && text_ok(f->data, f->len);
    }
}

int ctl_kca_next(const uint8_t *b, size_t len, ctl_kca_side_t from, bool first, ctl_kca_t *f) {
    memset(f, 0, sizeof(*f));
    if (len < CTL_KCA_HDR) return memcmp(b, MAGIC, len < 4 ? len : 4) == 0 ? 0 : CTL_ERR;
    const size_t n = ctl_get32(b + 8);
    f->type = b[4];
    if (memcmp(b, MAGIC, 4) != 0 || !ctl_is_zero(b + 5, 3) || !hdr_ok(f->type, n, from, first)) return CTL_ERR;
    if (len - CTL_KCA_HDR < n) return 0;
    return body_get(b + CTL_KCA_HDR, n, f) ? (int)(CTL_KCA_HDR + n) : CTL_ERR;
}

void ctl_kca_up(const ctl_kca_t *f, unsigned i, ctl_kca_up_t *out) { (void)up_get(f->ups + i * CTL_KCA_UP_LEN, out); }

/* --- the writers ---------------------------------------------------------------------------------------------------------------------------------------------------- */

size_t ctl_kca_put_hello(uint8_t *out) {
    ctl_put16(out + CTL_KCA_HDR, CTL_KCA_VERSION);
    ctl_put16(out + CTL_KCA_HDR + 2, 0);
    return hdr_put(out, CTL_KCA_HELLO, 4);
}

size_t ctl_kca_put_subs(uint8_t *out, uint32_t subs) {
    ctl_put32(out + CTL_KCA_HDR, subs);
    return hdr_put(out, CTL_KCA_SUBS_ARE, 4);
}

size_t ctl_kca_put_sub(uint8_t *out, uint32_t sub, const char *feed, const ctl_kca_up_t *up, unsigned n) {
    uint8_t *const p = out + CTL_KCA_HDR;
    ctl_kca_t f;
    if (n == 0 || n > CTL_KCA_UPSTREAMS || ctl_name_put(p + 8, feed) != CTL_OK) return 0;
    ctl_put32(p, sub);
    ctl_put32(p + 4, (uint32_t)n << 24);
    for (unsigned i = 0; i < n; i++) {
        uint8_t *const u = p + SUB_FIX + i * CTL_KCA_UP_LEN;
        if (ctl_name_put(u, up[i].name) != CTL_OK) return 0;
        u[CTL_NAME_LEN] = up[i].addr.family;
        u[CTL_NAME_LEN + 1] = 0;
        ctl_put16(u + CTL_NAME_LEN + 2, up[i].addr.port);
        memcpy(u + CTL_NAME_LEN + 4, up[i].addr.addr, 16);
    }
    const size_t len = hdr_put(out, CTL_KCA_SUB, SUB_FIX + (size_t)n * CTL_KCA_UP_LEN);
    return ctl_kca_next(out, len, CTL_KCA_BACKEND, false, &f) == (int)len ? len : 0;
}

/* a name behind fix octets: the length of the body */
static size_t put_zone(uint8_t *p, size_t fix, const uint8_t *zone, size_t zone_len) {
    if (!zone) return fix;
    memcpy(p + fix, zone, zone_len);
    return fix + zone_len;
}

size_t ctl_kca_put_need(uint8_t *out, uint32_t need, uint32_t sub, uint8_t object, const uint8_t want[CTL_KCA_ID], const uint8_t *has, const uint8_t *zone, size_t zone_len) {
    uint8_t *const p = out + CTL_KCA_HDR;
    memset(p, 0, NEED_FIX);
    ctl_put32(p, need);
    ctl_put32(p + 4, sub);
    p[8] = object;
    memcpy(p + 12, want, CTL_KCA_ID);
    if (has) memcpy(p + 12 + CTL_KCA_ID, has, CTL_KCA_ID);
    return hdr_put(out, CTL_KCA_NEED, put_zone(p, NEED_FIX, zone, zone_len));
}

static size_t put_token(uint8_t *out, uint8_t type, uint64_t token, uint8_t state) {
    uint8_t *const p = out + CTL_KCA_HDR;
    memset(p, 0, TOKEN_LEN);
    ctl_put64(p, token);
    p[8] = state;
    return hdr_put(out, type, TOKEN_LEN);
}

size_t ctl_kca_put_done(uint8_t *out, uint64_t token, uint8_t result) { return put_token(out, CTL_KCA_DONE, token, result); }
size_t ctl_kca_put_end(uint8_t *out, uint64_t token, uint8_t status) { return put_token(out, CTL_KCA_END, token, status); }

static size_t put_manifest(uint8_t *out, uint8_t type, uint32_t sub, const uint8_t *id, uint32_t age) {
    uint8_t *const p = out + CTL_KCA_HDR;
    memset(p, 0, MANIFEST_LEN);
    ctl_put32(p, sub);
    ctl_put32(p + 4, age);
    if (id) memcpy(p + 8, id, CTL_KCA_ID);
    return hdr_put(out, type, MANIFEST_LEN);
}

size_t ctl_kca_put_state(uint8_t *out, uint32_t sub, const uint8_t *id, uint32_t age) { return put_manifest(out, CTL_KCA_STATE, sub, id, age); }
size_t ctl_kca_put_had(uint8_t *out, uint32_t sub, const uint8_t id[CTL_KCA_HAD], uint32_t age) {
    const size_t n = put_manifest(out, CTL_KCA_STATE, sub, NULL, age);
    memcpy(out + CTL_KCA_HDR + 8, id, CTL_KCA_HAD);
    out[n - 1] = 1;
    return n;
}
size_t ctl_kca_put_fresh(uint8_t *out, uint32_t sub, const uint8_t id[CTL_KCA_ID], uint32_t age) { return put_manifest(out, CTL_KCA_FRESH, sub, id, age); }

void ctl_kca_put_mark(uint8_t *frame, int64_t now_ms, ctl_when_t when) {
    uint8_t *const p = frame + CTL_KCA_HDR + 8 + CTL_KCA_ID;
    if (frame[4] == CTL_KCA_FRESH) ctl_put32(p, ctl_when_mark(now_ms, when, CTL_MARK32));
    else ctl_put32(p, ctl_when_mark(now_ms, when, CTL_MARK24) << 8 | p[3]);
}

size_t ctl_kca_put_begin(uint8_t *out, uint64_t token, uint32_t sub, uint32_t need, uint8_t object, const ctl_kca_zone_t *z, const uint8_t id[CTL_KCA_ID], const uint8_t *zone, size_t zone_len) {
    uint8_t *const p = out + CTL_KCA_HDR;
    memset(p, 0, BEGIN_FIX);
    ctl_put64(p, token);
    ctl_put32(p + 8, sub);
    ctl_put32(p + 12, need);
    p[16] = object;
    if (z) p[17] = z->kind;
    if (z) p[18] = z->listed;
    memcpy(p + 20, id, CTL_KCA_ID);
    ctl_put32(p + 20 + CTL_KCA_ID, z ? z->age : CTL_AGE_NONE);
    return hdr_put(out, CTL_KCA_BEGIN, put_zone(p, BEGIN_FIX, zone, zone_len));
}

size_t ctl_kca_put_data(uint8_t *out, uint64_t token, size_t len) {
    ctl_put64(out + CTL_KCA_HDR, token);
    return hdr_put(out, CTL_KCA_DATA, 8 + len);
}

size_t ctl_kca_put_not_there(uint8_t *out, uint32_t need, uint32_t sub) {
    ctl_put32(out + CTL_KCA_HDR, need);
    ctl_put32(out + CTL_KCA_HDR + 4, sub);
    return hdr_put(out, CTL_KCA_NOT_THERE, 8);
}

size_t ctl_kca_put_link(uint8_t *out, uint32_t sub, uint8_t up, uint8_t state, const char *text) {
    uint8_t *const p = out + CTL_KCA_HDR;
    size_t n = 0;
    ctl_put32(p, sub);
    p[4] = up;
    p[5] = state;
    p[6] = p[7] = 0;
    for (; text[n] && n < CTL_KCA_TEXT_MAX; n++) p[LINK_FIX + n] = text[n] < 0x20 || text[n] > 0x7e ? '?' : (uint8_t)text[n];
    return hdr_put(out, CTL_KCA_LINK, LINK_FIX + n);
}
