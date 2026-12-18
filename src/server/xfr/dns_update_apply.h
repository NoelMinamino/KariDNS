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

int process_update_sections(const uint8_t *req, size_t req_len,
                             const char *zone_name,
                             zone_arena_t *standby,
                             update_result_t *out);

/* The first rule that matches decides: true = grant.  signer == NULL (unsigned) never matches. */
bool update_policy_allows(const update_policy_t *pol, const char *signer, const char *name, uint16_t type);
/* process_update_sections() with an update-policy: before anything is changed, every add / delete of the UPDATE is checked (a delete of every RRset
 * of a name checks each type found there); one that is not granted makes the whole UPDATE REFUSED (5). pol == NULL: no policy. */
int process_update_sections_policy(const uint8_t *req, size_t req_len, const char *zone_name, zone_arena_t *standby, update_result_t *out,
                                   const update_policy_t *pol, const char *signer);

#endif /* DNS_UPDATE_APPLY_H */
