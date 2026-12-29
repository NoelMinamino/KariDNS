#ifndef DNS_DELEG_H
#define DNS_DELEG_H

/*
 * Extensible delegations: DELEG and DELEGPARAM (draft-ietf-deleg-13) and the Delegation Types (draft-ietf-dnsop-delext-14).
 *
 * The numbers are the temporary assignments of IANA (until 2027): should the RFCs bring others, they change here only.
 * A Delegation Type belongs to the parent side of a zone cut, as DS does (delext-14 section 3, by its number):
 *   0xF000-0xF07F  NS-Omitting     makes a zone cut, and takes the place of NS in a referral
 *   0xF080-0xF0FF  NS-Preserving   goes into a referral beside NS or the types above
 *   0xF100-0xF1FF  On-Demand       is answered only when it is asked for
 * What makes a cut, and what a cut hides, is in src/zone/dns_zone_cut.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DNS_TYPE_DELEG 61440u          /* deleg-13 section 8.1: "from the NS-Omitting Delegation Types range" */
#define DNS_TYPE_DELEGPARAM 54u        /* an ordinary type (deleg-13 section 3.3) */
#define DNS_EDNS_FLAG_DE 0x2000u       /* delext-14 section 2.3: bit 2 of the extended flags */
#define DNS_EDE_NEW_DELEGATION_ONLY 34 /* deleg-13 section 8.1 */
#define DNS_DNSKEY_FLAG_ADT 0x0002u    /* delext-14 section 6.1: bit 14, Authoritative Delegation Types */

static inline bool dns_type_is_delegation(uint16_t t) { return (t & 0xFE00u) == 0xF000u; }
static inline bool dns_type_ns_omitting(uint16_t t) { return (t & 0xFF80u) == 0xF000u; }
static inline bool dns_type_ns_preserving(uint16_t t) { return (t & 0xFF80u) == 0xF080u; }
static inline bool dns_type_has_deleginfos(uint16_t t) { return t == DNS_TYPE_DELEG || t == DNS_TYPE_DELEGPARAM; }
/* the types that are the parent's data at a zone cut and are answered there (delext-14 section 4.2): DS and, for a client that sets DE, the Delegation Types */
static inline bool dns_type_parent_side(uint16_t t, bool de) { return t == 43 || (de && dns_type_is_delegation(t)); }
/* The QTYPE by which the zone of a query is looked for (find_zone_for_query()): DS for all that the parent of a zone cut answers */
static inline uint16_t dns_type_for_route(uint16_t t, bool de) { return dns_type_parent_side(t, de) ? 43 : t; }

/* The RDATA of DELEG and DELEGPARAM: a list of DelegInfos (key 2 octets, length 2 octets, value; the wire form of SvcParams, RFC 9460 section 2.2), which may be empty.
 * NULL, or why the octets are none: cut short, keys not in increasing order, or the value of a known key that is not in its format (mandatory, server-ipv4, server-ipv6, server-name,
 * include-delegparam; deleg-13 sections 3.4 and 3.5).  The names are not compressed (section 3.4). */
const char *dns_deleg_check(const uint8_t *rd, size_t len);

/* The DelegInfos one after the other: *p is the offset, 0 at first.  false: no more of them */
bool dns_deleg_next(const uint8_t *rd, size_t len, size_t *p, unsigned *key, const uint8_t **v, size_t *vl);

/* What a resolver makes of a well-formed RDATA (deleg-13 section 5.1.2): the record is served all the same, karicheck reports it */
enum {
    DNS_DELEG_L_NO_SERVER = 1,     /* no server information key: the record says nothing about name servers */
    DNS_DELEG_L_COMBINATION = 2,   /* server information keys that may not be together (section 3.4) */
    DNS_DELEG_L_MANDATORY = 4,     /* mandatory lists a key that the record does not have (section 3.5) */
    DNS_DELEG_L_BELOW = 8          /* a server-name or include-delegparam name at or below the owner of the DELEG record (section 5.1.2 step 4) */
};
/* owner: of a DELEG record, NULL for a DELEGPARAM (its names may be anywhere) */
unsigned dns_deleg_lint(const uint8_t *rd, size_t len, const char *owner);

/* DelegInfos in presentation form (deleg-13 section 3.1, RFC 9460 section 2.1), one token of the zone file for each, a value in quotes with them.  The names of server-name and
 * include-delegparam are read as the example of deleg-13 section 3.4 and Knot DNS 3.6 write them, with one level of escapes ("\," is a comma, "\." a dot, "\\" a backslash in a label); relative
 * ones get the origin (a name in canonical text).  The keys may come in any order.  NULL and the RDATA in out (*len octets), or why not. */
const char *dns_deleg_from_text(const char *const *tok, int n, const char *origin, uint8_t *out, size_t cap, size_t *len);

/* The other way: the length of the text, or -1 (no room, or octets that dns_deleg_check() refuses).  DNS_DELEG_TEXT_MAX(len) octets are enough.  An empty RDATA is "\# 0" */
#define DNS_DELEG_TEXT_MAX(len) (10 * (size_t)(len) + 32)
long dns_deleg_to_text(const uint8_t *rd, size_t len, char *out, size_t cap);
/* the same in memory of its own (free()); NULL also without memory */
char *dns_deleg_text_dup(const uint8_t *rd, size_t len);

#endif
