#ifndef DNS_UPDATE_APPLY_H
#define DNS_UPDATE_APPLY_H

/* The server side of RFC 2136 UPDATE (0.8 R4-2: moved out of dns_wire.h / dns_wire.c).  The update-policy rule types (update_rule_t,
 * update_policy_t) stay in dns_wire.h: the configuration parser fills them. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "dns_wire.h"

// UPDATE (RFC 2136) の処理結果。changed が false なら standby は active と同じ内容。
typedef struct {
    int prcount;
    int upcount;
    bool changed;       // ゾーンのデータが変わった
    bool soa_replaced;  // SOA が新しいシリアルの SOA で置き換わった (§3.4.2.2, §3.6)
    uint32_t soa_serial; // そのシリアル (soa_replaced のとき)
    /* batch 14 (for the log): why a REFUSED (5) was returned.  UPD_WHY_POLICY: update-policy did not grant the change of deny_name / deny_type
     * (deny_name is the owner name in the zone's canonical text, cut at 255 octets); UPD_WHY_TOO_MANY: more than 1000 RRs in the prerequisite and update sections. */
    uint8_t why;
    uint16_t deny_type;
    char deny_name[256];
} update_result_t;
#define UPD_WHY_NONE 0
#define UPD_WHY_POLICY 1
#define UPD_WHY_TOO_MANY 2
#define UPD_WHY_DELEG 3      /* a Delegation Type (DELEG) at a name that cannot have one: the apex, a wildcard, or for those that make no zone cut themselves a name that is none (draft-ietf-deleg-13 5, draft-ietf-dnsop-delext-14 3.2, 3.3, 4.4) */

int process_update_sections(const uint8_t *req, size_t req_len,
                             const char *zone_name,
                             zone_arena_t *standby,
                             update_result_t *out);

/* The first rule that matches decides: true = grant.  signer == NULL (unsigned) never matches. */
bool update_policy_allows(const update_policy_t *pol, const char *signer, const char *name, uint16_t type);
/* 0.8: what can be said of an UPDATE under an update-policy before it gets a place in the queue (dns_update_queue.h), in the order of BIND 9.20 (lib/ns/update.c send_update(): the prescan, then
 * the quota): a message that does not parse, a name outside the zone, a type or class that cannot be, an RR that the policy does not grant.  0: nothing against it, else the RCODE, with *out for the
 * log.  Nothing is allocated for an UPDATE that passes.  all_types: does the policy grant every type that the zone has at the name ("delete all RRsets of a name")?  Else *denied is one it does
 * not.  The prerequisites are not looked at, as in BIND: a client that may not change anything does not learn from them what the zone has */
int update_policy_prescan(const uint8_t *req, size_t req_len, const char *zone_name, const update_policy_t *pol, const char *signer, update_result_t *out,
                          bool (*all_types)(void *zone, const char *name, const update_policy_t *pol, const char *signer, uint16_t *denied), void *zone);
/* process_update_sections() with an update-policy: before anything is changed, every add / delete of the UPDATE is checked (a delete of every RRset
 * of a name checks each type found there); one that is not granted makes the whole UPDATE REFUSED (5). pol == NULL: no policy. */
int process_update_sections_policy(const uint8_t *req, size_t req_len, const char *zone_name, zone_arena_t *standby, update_result_t *out,
                                   const update_policy_t *pol, const char *signer);

#endif /* DNS_UPDATE_APPLY_H */
