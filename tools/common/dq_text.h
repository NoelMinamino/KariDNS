/* the text parsers the client tools share (dnsqps, dnsswarm): numbers, addresses, type lists, source prefixes, names.  The prefix dq_ is that of all modules
 * dnsqps and dnsswarm share in tools/common/. */
#ifndef DQ_TEXT_H
#define DQ_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DQ_MAXTYPES  16

bool dq_parse_u64(const char *s, uint64_t *out, uint64_t max);   /* decimal digits, then k, m or g */
bool dq_parse_dbl(const char *s, double *out, double min, double max);
bool dq_parse_ip(const char *s, uint8_t ip[16], int *family);    /* family: 1 = IPv4, 2 = IPv6 */
/* "A:70,AAAA:20": types and weights; returns the number of types or -1 */
int dq_parse_qtypes(const char *s, uint16_t *types, uint32_t *weights, char *err, size_t errlen);
/* "10.0.0.1" / "[2001:db8::1]:53" / "53" (loopback); the port is 53 when none is given; false when not of that form */
bool dq_split_hostport(const char *s, char *host, size_t hostlen, int *port);
/* the same with the port required */
bool dq_hostport_strict(const char *s, char *host, size_t hostlen, int *port);
/* the name of a text form ("a.example.test", "\046" escapes) to wire form; the length, 0 = invalid */
size_t dq_name_to_wire(const char *s, uint8_t *out, size_t cap);
/* xorshift64* : the generator of the cookies, the source addresses and the generated queries; *s must not be 0 */
uint64_t dq_rng_next(uint64_t *s);

/* ---------------------------------------------------------------- source prefix (-b ADDR/LEN) */
typedef struct {
    bool on, v6;
    unsigned len;                 /* the prefix length in bits */
    uint8_t base[16], mask[16];   /* the network address (host bits cleared) and the network bits */
} dq_srcpfx_t;

/* "198.18.0.0/16", "2001:db8::/48": the host bits of the address are cleared; false when not of that form */
bool dq_parse_prefix(const char *s, dq_srcpfx_t *p);
/* true when the whole range is inside 198.18.0.0/15 (RFC 2544), 240.0.0.0/4 or 2001:db8::/32 (RFC 3849) */
bool dq_prefix_reserved(const dq_srcpfx_t *p);
/* an address of the range: the network bits of base, random host bits (uniform) */
void dq_prefix_pick(const dq_srcpfx_t *p, uint64_t *rng, uint8_t out[16]);
/* slice i of k disjoint, equal sub-prefixes (k >= 1; the length grows by ceil(log2 k)); false when there are not enough host bits */
bool dq_prefix_slice(const dq_srcpfx_t *p, unsigned k, unsigned i, dq_srcpfx_t *out);
/* "198.18.0.0/16" */
void dq_prefix_format(const dq_srcpfx_t *p, char *buf, size_t n);

#endif
