/*
 * ctl_kcr.c - the frames of the feeds between the Backend and karidns-ctrl (docs/kdctl1-spec.md 14.10).  See ctl_kcr.h.
 */
#include "ctl_kcr.h"

static const uint8_t MAGIC[4] = { 'K', 'C', 'R', '1' };
#define ZONE_FIX 64                              /* what stands before the name */
#define WANT_FIX 112
#define END_LEN 68

static size_t hdr_put(uint8_t *out, uint8_t type, size_t body) {
    memcpy(out, MAGIC, 4);
    out[4] = type;
    memset(out + 5, 0, 3);
    ctl_put32(out + 8, (uint32_t)body);
    return CTL_KCR_HDR + body;
}

#define FEED_FIX 12                              /* what stands before the name of the feed */

/* may this frame come from there, now, with this length? */
static bool hdr_ok(uint8_t type, size_t n, ctl_kcr_side_t from, bool first) {
    if (first != (type == CTL_KCR_HELLO)) return false;
    if (type == CTL_KCR_HELLO) return n == 4;
    if (from == CTL_KCR_DAEMON) return type == CTL_KCR_WANT ? n > WANT_FIX && n <= WANT_FIX + CTL_KCR_NAME_MAX : type == CTL_KCR_CANCEL && n == 8;
    switch (type) {
        case CTL_KCR_FEED: return n >= FEED_FIX + CTL_NAME_LEN && n <= FEED_FIX + CTL_NAME_LEN * (1 + CTL_KCR_PEERS);
        case CTL_KCR_FEEDS_ARE: case CTL_KCR_COMPLETE: return n == 4;
        case CTL_KCR_ZONE: return n > ZONE_FIX && n <= ZONE_FIX + CTL_KCR_NAME_MAX;
        case CTL_KCR_GONE: return n > 4 && n <= 4 + CTL_KCR_NAME_MAX;
        case CTL_KCR_BEGIN: return n == 8;
        case CTL_KCR_DATA: return n > 8 && n <= 8 + CTL_KCR_DATA_MAX;
        case CTL_KCR_END: return n == END_LEN;
        default: return false;
    }
}

/* a domain name in wire form that fills all of it, without an upper case letter */
static bool zone_ok(const uint8_t *p, size_t n) {
    size_t at = 0;
    while (at < n && p[at]) {
        const size_t l = p[at];
        if (l > 63 || l >= n - at) return false;
        for (size_t i = 1; i <= l; i++) if (p[at + i] >= 'A' && p[at + i] <= 'Z') return false;
        at += l + 1;
    }
    return at + 1 == n;
}

static bool feed_get(const uint8_t *p, size_t n, ctl_kcr_t *f) {
    char peer[CTL_NAME_LEN];
    f->npeers = ctl_get16(p + 2);
    f->def = ctl_get64(p + 4);
    f->peers = p + FEED_FIX + CTL_NAME_LEN;
    if (f->feed >= CTL_KCR_FEEDS || f->npeers > CTL_KCR_PEERS || n != FEED_FIX + CTL_NAME_LEN * (1 + (size_t)f->npeers) || ctl_name_get(p + FEED_FIX, f->name) != CTL_OK) return false;
    for (unsigned i = 0; i < f->npeers; i++) if (ctl_name_get(f->peers + i * CTL_NAME_LEN, peer) != CTL_OK) return false;
    return true;
}

static bool zone_get(const uint8_t *p, size_t n, ctl_kcr_t *f) {
    f->state = p[2];
    f->serial = ctl_get32(p + 4);
    f->size = ctl_get64(p + 8);
    f->id = p + 16;
    f->zone = p + ZONE_FIX;
    f->zone_len = (uint16_t)(n - ZONE_FIX);
    return f->feed < CTL_KCR_FEEDS && f->state <= 1 && p[3] == 0 && (f->state == 0 ? f->size > 0 : ctl_is_zero(p + 4, ZONE_FIX - 4)) && zone_ok(f->zone, f->zone_len);
}

static bool end_get(const uint8_t *p, ctl_kcr_t *f) {
    f->state = p[8];
    f->size = ctl_get64(p + 12);
    f->id = p + 20;
    return f->state <= CTL_KCR_FAILED && ctl_is_zero(p + 9, 3) && (f->state == CTL_KCR_OK ? f->size > 0 : ctl_is_zero(p + 12, END_LEN - 12));
}

int ctl_kcr_next(const uint8_t *b, size_t len, ctl_kcr_side_t from, bool first, ctl_kcr_t *f) {
    memset(f, 0, sizeof(*f));
    if (len < CTL_KCR_HDR) return memcmp(b, MAGIC, len < 4 ? len : 4) == 0 ? 0 : CTL_ERR;
    const size_t n = ctl_get32(b + 8);
    f->type = b[4];
    if (memcmp(b, MAGIC, 4) != 0 || !ctl_is_zero(b + 5, 3) || !hdr_ok(f->type, n, from, first)) return CTL_ERR;
    if (len - CTL_KCR_HDR < n) return 0;
    const uint8_t *const p = b + CTL_KCR_HDR;
    bool ok = false;
    f->feed = ctl_get16(p);
    if (n >= 8) f->token = ctl_get64(p);         /* (only of the types that have one) */
    switch (f->type) {
        case CTL_KCR_HELLO:
            f->version = ctl_get16(p);
            ok = ctl_is_zero(p + 2, 2);
            break;
        case CTL_KCR_FEED: ok = feed_get(p, n, f); break;
        case CTL_KCR_FEEDS_ARE: ok = f->feed <= CTL_KCR_FEEDS && ctl_is_zero(p + 2, 2); break;
        case CTL_KCR_COMPLETE: ok = f->feed < CTL_KCR_FEEDS && ctl_is_zero(p + 2, 2); break;
        case CTL_KCR_ZONE: ok = zone_get(p, n, f); break;
        case CTL_KCR_GONE:
            f->zone = p + 4;
            f->zone_len = (uint16_t)(n - 4);
            ok = f->feed < CTL_KCR_FEEDS && ctl_is_zero(p + 2, 2) && zone_ok(f->zone, f->zone_len);
            break;
        case CTL_KCR_DATA:
            f->data = p + 8;
            f->len = n - 8;
            ok = true;
            break;
        case CTL_KCR_END: ok = end_get(p, f); break;
        case CTL_KCR_WANT:
            f->feed = ctl_get16(p + 8);
            f->id = p + 16;
            f->has = p + 64;
            f->zone = p + WANT_FIX;
            f->zone_len = (uint16_t)(n - WANT_FIX);
            ok = f->feed < CTL_KCR_FEEDS && ctl_is_zero(p + 10, 6) && zone_ok(f->zone, f->zone_len);
            break;
        default: ok = true; break;               /* BEGIN, CANCEL: hdr_ok() lets nothing else through */
    }
    return ok ? (int)(CTL_KCR_HDR + n) : CTL_ERR;
}

void ctl_kcr_peer(const ctl_kcr_t *f, unsigned i, char out[CTL_NAME_LEN]) { (void)ctl_name_get(f->peers + i * CTL_NAME_LEN, out); }

size_t ctl_kcr_put_hello(uint8_t *out) {
    ctl_put16(out + CTL_KCR_HDR, CTL_KCR_VERSION);
    ctl_put16(out + CTL_KCR_HDR + 2, 0);
    return hdr_put(out, CTL_KCR_HELLO, 4);
}

size_t ctl_kcr_put_feed(uint8_t *out, uint16_t feed, uint64_t def, const char *name, char *const *peers, unsigned n) {
    uint8_t *const p = out + CTL_KCR_HDR;
    if (feed >= CTL_KCR_FEEDS || n > CTL_KCR_PEERS || ctl_name_put(p + FEED_FIX, name) != CTL_OK) return 0;
    ctl_put16(p, feed);
    ctl_put16(p + 2, (uint16_t)n);
    ctl_put64(p + 4, def);
    for (unsigned i = 0; i < n; i++) if (ctl_name_put(p + FEED_FIX + CTL_NAME_LEN * (i + 1), peers[i]) != CTL_OK) return 0;
    return hdr_put(out, CTL_KCR_FEED, FEED_FIX + CTL_NAME_LEN * (1 + (size_t)n));
}

static size_t put_number(uint8_t *out, uint8_t type, uint16_t v) {
    ctl_put16(out + CTL_KCR_HDR, v);
    ctl_put16(out + CTL_KCR_HDR + 2, 0);
    return hdr_put(out, type, 4);
}

size_t ctl_kcr_put_feeds(uint8_t *out, uint16_t feeds) { return put_number(out, CTL_KCR_FEEDS_ARE, feeds); }
size_t ctl_kcr_put_complete(uint8_t *out, uint16_t feed) { return put_number(out, CTL_KCR_COMPLETE, feed); }

size_t ctl_kcr_put_gone(uint8_t *out, uint16_t feed, const uint8_t *zone, size_t zone_len) {
    (void)put_number(out, CTL_KCR_GONE, feed);
    memcpy(out + CTL_KCR_HDR + 4, zone, zone_len);
    return hdr_put(out, CTL_KCR_GONE, 4 + zone_len);
}

size_t ctl_kcr_put_zone(uint8_t *out, uint16_t feed, const uint8_t *zone, size_t zone_len, uint32_t serial, uint64_t size, const uint8_t *id) {
    uint8_t *const p = out + CTL_KCR_HDR;
    memset(p, 0, ZONE_FIX);
    ctl_put16(p, feed);
    p[2] = id == NULL;
    if (id) {
        ctl_put32(p + 4, serial);
        ctl_put64(p + 8, size);
        memcpy(p + 16, id, CTL_KCR_ID);
    }
    memcpy(p + ZONE_FIX, zone, zone_len);
    return hdr_put(out, CTL_KCR_ZONE, ZONE_FIX + zone_len);
}

size_t ctl_kcr_put_token(uint8_t *out, uint8_t type, uint64_t token) {
    ctl_put64(out + CTL_KCR_HDR, token);
    return hdr_put(out, type, 8);
}

size_t ctl_kcr_put_data(uint8_t *out, uint64_t token, size_t len) {
    ctl_put64(out + CTL_KCR_HDR, token);
    return hdr_put(out, CTL_KCR_DATA, 8 + len);
}

size_t ctl_kcr_put_end(uint8_t *out, uint64_t token, uint8_t status, uint64_t size, const uint8_t *id) {
    uint8_t *const p = out + CTL_KCR_HDR;
    memset(p, 0, END_LEN);
    ctl_put64(p, token);
    p[8] = status;
    if (status == CTL_KCR_OK) {
        ctl_put64(p + 12, size);
        memcpy(p + 20, id, CTL_KCR_ID);
    }
    return hdr_put(out, CTL_KCR_END, END_LEN);
}

size_t ctl_kcr_put_want(uint8_t *out, uint64_t token, uint16_t feed, const uint8_t *zone, size_t zone_len, const uint8_t want[CTL_KCR_ID], const uint8_t *has) {
    uint8_t *const p = out + CTL_KCR_HDR;
    memset(p, 0, WANT_FIX);
    ctl_put64(p, token);
    ctl_put16(p + 8, feed);
    memcpy(p + 16, want, CTL_KCR_ID);
    if (has) memcpy(p + 64, has, CTL_KCR_ID);
    memcpy(p + WANT_FIX, zone, zone_len);
    return hdr_put(out, CTL_KCR_WANT, WANT_FIX + zone_len);
}
