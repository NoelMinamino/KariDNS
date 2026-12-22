/* dns_cookie_wire.c - the COOKIE option of RFC 7873 as octets (dns_cookie_wire.h): caller buffers only, no allocation, no state */
#include "dns_cookie_wire.h"

#include <string.h>

size_t ckc_option_put(uint8_t *p, size_t cap, const uint8_t cc[8], const uint8_t *sc, size_t sclen) {
    if (sclen != 0 && (sclen < 8 || sclen > 32 || !sc)) return 0;   /* a server cookie is 8 to 32 octets (RFC 7873 section 4) */
    size_t olen = 4 + 8 + sclen;
    if (!cc || cap < olen) return 0;
    /* RFC 7873 section 4: OPTION-CODE 10, the 8-octet client cookie, then the server cookie when one is known (section 5.1: every
     * request carries a COOKIE option; the longer form with the server cookie last received from this server) */
    p[0] = 0;
    p[1] = CKC_OPT_COOKIE;
    p[2] = (uint8_t)((8 + sclen) >> 8);
    p[3] = (uint8_t)(8 + sclen);
    memcpy(p + 4, cc, 8);
    if (sclen) memcpy(p + 12, sc, sclen);
    return olen;
}

bool ckc_option_parse(const uint8_t *rd, size_t rdlen, const uint8_t cc[8], ckc_seen_t *out) {
    size_t o = 0;
    bool seen = false;
    while (o < rdlen) {
        if (rdlen - o < 4) return false;
        uint16_t code = (uint16_t)((rd[o] << 8) | rd[o + 1]);
        size_t olen = (size_t)((rd[o + 2] << 8) | rd[o + 3]);
        o += 4;
        if (olen > rdlen - o) return false;
        if (code == CKC_OPT_COOKIE) {
            /* RFC 7873 section 5.3 would use the first of several COOKIE options; two are discarded here: a forger cannot know the
             * client cookie, so the real server never needs a second one */
            if (seen) return false;
            seen = true;
            if (olen < 8 || (olen > 8 && olen < 16) || olen > 40) return false;
            if (memcmp(rd + o, cc, 8) != 0) return false;
            out->kind = olen == 8 ? CKC_CLIENT : CKC_SERVER;
            out->sc_len = (uint8_t)(olen - 8);
            memcpy(out->sc, rd + o + 8, olen - 8);   /* opaque to the client (RFC 7873 section 4.2; RFC 9018 section 4 defines the server's own form) */
        }
        o += olen;
    }
    return true;
}
