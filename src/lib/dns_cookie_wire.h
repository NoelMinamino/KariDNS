#ifndef DNS_COOKIE_WIRE_H
#define DNS_COOKIE_WIRE_H

/*
 * dns_cookie_wire.h - the COOKIE option of DNS Cookies (RFC 7873 section 4) as a client writes and checks it.  Octets only: no state, no
 * allocation, no I/O.  Used by the queries the server sends upstream (src/server/query/dns_cookie_client.c, which has the state per server
 * address) and by tools/dnsswarm.  The server side (the cookies this server hands to its own clients, their secret and their check, RFC 9018)
 * is not here: src/server/query/dns_edns_ecs.c.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CKC_OPT_COOKIE       10       /* RFC 7873 section 8 */
#define CKC_RCODE_BADCOOKIE  23       /* RFC 7873 section 8 (extended RCODE: 1 << 4 | 7) */
#define CKC_OPTION_MAX       (4 + 8 + 32)

enum {
    CKC_NONE = 0,                     /* no COOKIE option (or none was looked for) */
    CKC_CLIENT = 1,                   /* our client cookie, no server cookie (option length 8) */
    CKC_SERVER = 2                    /* our client cookie and a server cookie of sc_len (8..32) octets */
};

typedef struct {
    uint8_t kind;                     /* CKC_* */
    uint8_t sc_len;                   /* 0, or 8..32 with CKC_SERVER */
    uint8_t sc[32];
    bool opt;                         /* ckc_msg_check(): the message has an OPT RR */
    bool badcookie;                   /* ckc_msg_check(): the RCODE is BADCOOKIE */
} ckc_seen_t;

/* writes {10, 8 + sclen, cc, sc} (RFC 7873 section 4); the length written, 0 when it does not fit or sclen is not 0 or 8..32 */
size_t ckc_option_put(uint8_t *p, size_t cap, const uint8_t cc[8], const uint8_t *sc, size_t sclen);
/* The options of an OPT RR (RFC 6891 section 6.1.2: {code, length, data} to the end of the RDATA) against the client cookie sent.
 * false = discard the response (RFC 7873 section 5.3: an illegal COOKIE length - valid are 8 and 16 to 40, section 5.2.2 -, an incorrect
 * client cookie; here also two COOKIE options or an option list that runs past the RDATA, where the cookie cannot be checked).
 * out->kind / sc_len / sc are set when a COOKIE option is there (the caller clears them first). */
bool ckc_option_parse(const uint8_t *rd, size_t rdlen, const uint8_t cc[8], ckc_seen_t *out);

#endif
