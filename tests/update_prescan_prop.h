/* What update_prescan() says of an UPDATE, which it does without the zone's builder, against process_update_sections_policy(), which applies it.  For test_dynamic_update_engine.c (random
 * messages) and fuzz_dynamic_update.c.  The zone section of the message is good and names the zone of entry, as the engine has seen to before */
#ifndef UPDATE_PRESCAN_PROP_H
#define UPDATE_PRESCAN_PROP_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dns_dynamic_update.h"
#include "dns_update_apply.h"

static int prescan_compare(zone_db_entry_t *entry, const update_policy_t *pol, const char *signer, const uint8_t *msg, size_t len) {
    uint8_t *const m = malloc(len);        /* (its end is the end of the message: a read behind it is seen) */
    if (!m) abort();
    memcpy(m, msg, len);
    update_result_t rp, rq;
    const int p = update_prescan(m, len, entry, pol, signer, &rp);
    zone_arena_t z;
    zone_arena_init(&z);
    if (thaw_zone_arena(atomic_load_explicit(&entry->rcu.active, memory_order_acquire), &z) != 0) abort();
    const int q = process_update_sections_policy(m, len, entry->domain, &z, &rq, pol, signer);
    zone_arena_destroy(&z);
    const bool prereq = m[6] || m[7], q_policy = q == 5 && rq.why == UPD_WHY_POLICY;
    bool good = p ? q != 0 : !q_policy;                                          /* nothing that is refused would have been done, and the policy has nothing left to refuse */
    if (!prereq && p) good = good && q == p && rq.why == rp.why && strcmp(rq.deny_name, rp.deny_name) == 0;      /* the same answer, for the same RR */
    if (!prereq && !p) good = good && (q != 5 || rq.why == UPD_WHY_DELEG) && q != 10;      /* (1 and 2: RDATA, which the prescan leaves to the other.  A Delegation Type without a zone cut: seen when every RR is applied) */
    if (!good) {
        fprintf(stderr, "prescan %d (why %d, %s), applied %d (why %d, %s), prerequisites %d:", p, rp.why, rp.deny_name, q, rq.why, rq.deny_name, prereq);
        for (size_t i = 0; i < len; i++) fprintf(stderr, " %02x", m[i]);
        fputc('\n', stderr);
        abort();
    }
    free(m);
    return p;
}
#endif
