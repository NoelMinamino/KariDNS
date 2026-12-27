#ifndef KARIDNS_DNS_CIDR_H
#define KARIDNS_DNS_CIDR_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

/*
 * cidr_entry_t: Pre-parsed binary CIDR entry.
 * Note: `family` holds the host OS address family constant (AF_INET or AF_INET6, or 0 if 'any' / invalid).
 * It is NOT the RFC 7871 EDNS Client Subnet family field (which uses 1 for IPv4 and 2 for IPv6).
 */
typedef struct {
    bool valid;
    bool is_any;
    int family;         /* Host OS address family: AF_INET or AF_INET6 */
    uint8_t prefix;     /* 0..128 */
    uint8_t addr[16];   /* Network byte order */
    uint8_t mask[16];   /* Precomputed prefix bitmask */
} cidr_entry_t;

/*
 * acl_entry_t: Pre-parsed binary ACL entry with optional negation ('!').
 */
typedef struct {
    cidr_entry_t cidr;
    bool is_deny;
} acl_entry_t;

/* What an entry of a flat ACL list is about, and in *deny whether a match of it denies (a leading '!').  `none` is `!any`, and `!none` is `any`, as in BIND 9.20 (lib/isccfg/aclconf.c
 * cfg_acl_fromconfig(), "none == !any"): nothing behind it is looked at.  The address match lists have it the same way (dns_config_parser.c parse_aml_body()) */
static inline const char *acl_rule_split(const char *rule, bool *deny) {
    *deny = rule[0] == '!';
    if (*deny) rule++;
    if (strcmp(rule, "none") != 0) return rule;
    *deny = !*deny;
    return "any";
}

/* Parse a list of ACL rules (CIDR strings, a leading '!' denies) into a calloc()ed array of count entries (an entry that does not parse stays invalid, see cidr_entry_parse()); NULL for an empty list or out of memory */
acl_entry_t *acl_list_parse(char **acl_list, int count);

/* Parse a CIDR string (e.g., "192.0.2.0/24", "2001:db8::/32", "any", "192.0.2.1") into cidr_entry_t */
bool cidr_entry_parse(cidr_entry_t *entry, const char *cidr_str);

/* Match raw network bytes against parsed CIDR (family: AF_INET or AF_INET6);
 * addr_bytes must hold 4 bytes for AF_INET and 16 for AF_INET6 (the length follows from family) */
bool cidr_entry_match(const cidr_entry_t *net, int family, const uint8_t *addr_bytes);

/* Match sockaddr / sockaddr_storage / ipc_sockaddr against parsed CIDR */
bool cidr_entry_match_sockaddr(const cidr_entry_t *net, const struct sockaddr_storage *sa);

/* Match client IP string (e.g. "192.0.2.1", "2001:db8::1") against parsed CIDR (ip_text_parse()) */
bool cidr_entry_match_str(const cidr_entry_t *net, const char *addr_str);

/* The text of an address: the longest is "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255" and its NUL.  Buffers of INET6_ADDRSTRLEN octets (46 on
 * FreeBSD, glibc and macOS, 65 on Windows) are written with ip_text() too, so they must hold it. */
#define IP_TEXT_SIZE 46
_Static_assert(IP_TEXT_SIZE == sizeof("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"), "IP_TEXT_SIZE holds the longest address text");
_Static_assert(INET6_ADDRSTRLEN >= IP_TEXT_SIZE, "an INET6_ADDRSTRLEN buffer holds an ip_text() text");

/* inet_ntop(af, addr, dst, IP_TEXT_SIZE) byte for byte (RFC 5952 compression, the IPv4-compatible and IPv4-mapped forms, lowercase), without
 * sprintf: the length; "" and 0 for a family other than AF_INET / AF_INET6.  No allocation. */
size_t ip_text(int af, const void *addr, char dst[IP_TEXT_SIZE]);

/* The address of a client's sockaddr (sockaddr_in / sockaddr_in6, as received) as ip_text(); the thread remembers it, so that
 * ip_text_parse() of the same text (the ACL, view, cookie and server lookups of the same request) needs no inet_pton().  "" and 0 for
 * another family or NULL. */
size_t client_ip_text(const void *sa, char dst[IP_TEXT_SIZE]);

/* client_ip_text() without the copy: the thread remembers the client of the request it works on (the engine's query_set_client_addr()
 * calls it, for the transports that made the text elsewhere).  false (nothing remembered) for another family or NULL. */
bool client_ip_note(const void *sa);

/* An address text as inet_pton(AF_INET) and then inet_pton(AF_INET6) take it: the family (AF_INET with 4 octets in out, AF_INET6 with
 * 16) or 0 when neither does.  The text of this thread's last client_ip_text() is answered from the address it was made from. */
int ip_text_parse(const char *ip, uint8_t out[16]);

#endif /* KARIDNS_DNS_CIDR_H */
