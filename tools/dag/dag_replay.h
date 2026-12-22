#ifndef DAG_REPLAY_H
#define DAG_REPLAY_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>

#include "dns_wire.h"
#include "dns_utils.h"
#include "dnstap_decode.h"

#define DIFF_RCODE           (1U << 0)
#define DIFF_FLAGS           (1U << 1)
#define DIFF_ANCOUNT         (1U << 2)
#define DIFF_NSCOUNT         (1U << 3)
#define DIFF_ARCOUNT         (1U << 4)
#define DIFF_ANSWER_RRSET    (1U << 5)
#define DIFF_AUTH_RRSET      (1U << 6)
#define DIFF_ADD_RRSET       (1U << 7)
#define DIFF_GLUE_MISSING    (1U << 8)
#define DIFF_EDNS            (1U << 9)
#define DIFF_DNSSEC_RRSIG    (1U << 10)
#define DIFF_DNSSEC_NSEC     (1U << 11)
#define DIFF_CNAME_CHAIN     (1U << 12)
#define DIFF_QUESTION        (1U << 13)

/* Differences that the defaults of BIND 9.20 and KariDNS make (docs/dag_replay.md "Known BIND differences").  They say what a difference is; the
 * DIFF_* flags stay set. */
#define KNOWN_BIND_AUTHORITY  (1U << 0)   /* minimal-responses: NS records of the authority section on one side only */
#define KNOWN_BIND_ADDITIONAL (1U << 1)   /* minimal-responses: addresses of the additional section on one side only */
#define KNOWN_BIND_ANY        (1U << 2)   /* minimal-any: the RFC 8482 answer on one side only */
#define KNOWN_BIND_EDNS       (1U << 3)   /* the EDNS payload size, an EDE option (RFC 8914), a COOKIE on one side only */
#define KNOWN_BIND_COUNT 4

typedef struct {
    bool match;
    uint32_t diff_flags; // Bitmask of DIFF_*
    bool rcode_match;
    bool flags_match;
    bool ancount_match;
    bool rrset_match;
    bool glue_missing;
    bool edns_diff;
    bool dnssec_rrsig_diff;
    bool dnssec_nsec_diff;
    bool cname_chain_diff;
    bool incomparable;    // no answer or an unreadable one: neither a match nor a mismatch
    bool out_of_memory;   // incomparable for want of memory, not for what the answers are
    bool form_only;       // match, but the bytes differ (record order, compression, case of names)
    uint32_t known_flags; // Bitmask of KNOWN_BIND_*
    bool known_only;      // known_flags explain every difference
    bool ttl_diff;        // the same record with another TTL
    bool ttl_only;        // nothing but TTLs differs
    char diff_desc[512];
} diff_result_t;

int run_replay_mode(int argc, char **argv);

bool parse_pcap_packet(const uint8_t *data, size_t len, uint32_t linktype, uint8_t *out_dns, size_t *out_dns_len);
bool parse_pcap_packet_ex(const uint8_t *data, size_t len, uint32_t linktype, uint8_t *out_dns, size_t *out_dns_len, char *out_transport, size_t out_transport_len);
void diff_dns_responses(const uint8_t *resp1, size_t len1, const uint8_t *resp2, size_t len2, bool ignore_ttl, diff_result_t *out_diff);

#endif /* DAG_REPLAY_H */
