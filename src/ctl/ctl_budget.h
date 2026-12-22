#ifndef CTL_BUDGET_H
#define CTL_BUDGET_H

/*
 * ctl_budget.h - token buckets of the control channel (docs/kdctl1-spec.md 8.3, 8.4, 12.4a).
 *
 * Tags and verifications have two levels.  Every locator owns a small guaranteed budget that nothing else can use up; only when it is empty
 * does the shared part count, and there the locator's cap, the limit per source and the shared pool must all have a token.
 */

#include "ctl_wire.h"

/* num tokens per den_us microseconds, at most burst.  A bucket counts 1/den_us tokens, so that no fraction is ever lost. */
typedef struct {
    uint64_t num, den_us, burst;
} ctl_rate_t;

typedef struct {
    uint64_t level, last;
} ctl_bucket_t;

void ctl_bucket_fill(ctl_bucket_t *b, ctl_rate_t r, uint64_t mono);
/* refills by the elapsed time; a clock that goes back is no elapsed time */
bool ctl_bucket_ready(ctl_bucket_t *b, ctl_rate_t r, uint64_t mono, uint64_t n);
bool ctl_bucket_take(ctl_bucket_t *b, ctl_rate_t r, uint64_t mono, uint64_t n);

/* per locator.  The cap of the shared part (tags 50/s, burst 24; verifications 4/s, burst 8) is kept as two buckets: `cap` for everyone, and
 * `cap_good` for the source address of the peer's last good handshake only. */
typedef struct {
    ctl_bucket_t tag, tag_cap, tag_cap_good;
    ctl_bucket_t ver, ver_cap, ver_cap_good;
    ctl_addr_t good;                             /* family 0: none yet */
} ctl_loc_budget_t;

typedef struct {
    ctl_bucket_t handshake, rotate, rpc, clock_log;
} ctl_peer_budget_t;

#define CTL_SOURCES 1024                         /* buckets of the limit per source; sources with the same keyed hash share one */
typedef struct {
    ctl_bucket_t tag_pool, ver_pool, handshake, next_key, clock_check, reject;
    ctl_bucket_t source[CTL_SOURCES];
    uint64_t key[2];                             /* of the hash, random */
    uint64_t paused_until;
    uint64_t tag_guarantee_used, tag_shared_used, ver_guarantee_used, ver_shared_used;
} ctl_budget_t;

void ctl_budget_init(ctl_budget_t *b, const uint64_t key[2], uint64_t mono);
void ctl_loc_budget_init(ctl_loc_budget_t *l, uint64_t mono);
void ctl_peer_budget_init(ctl_peer_budget_t *p, uint64_t mono);

bool ctl_budget_tag(ctl_budget_t *b, ctl_loc_budget_t *l, const ctl_addr_t *src, uint64_t mono);          /* S5 */
bool ctl_budget_verify(ctl_budget_t *b, ctl_loc_budget_t *l, const ctl_addr_t *src, uint64_t mono);       /* S8 */
bool ctl_budget_handshake(ctl_budget_t *b, ctl_peer_budget_t *p, uint64_t mono);                          /* S10; p NULL: the enrollment window */
bool ctl_budget_rotate(ctl_peer_budget_t *p, uint64_t mono);                                              /* KEY_ROTATE, apart from S8 */
bool ctl_budget_next_key(ctl_budget_t *b, uint64_t mono);
bool ctl_budget_clock_check(ctl_budget_t *b, uint64_t mono);
bool ctl_budget_clock_log(ctl_peer_budget_t *p, uint64_t mono);
bool ctl_budget_rpc(ctl_peer_budget_t *p, uint64_t mono);

/* failed DATA authentications of one session: `ok` before the opening, `failed` after one that failed (7.4) */
void ctl_fail_budget_init(ctl_bucket_t *b, uint64_t mono);
bool ctl_fail_budget_ok(ctl_bucket_t *b, uint64_t mono);
void ctl_fail_budget_failed(ctl_bucket_t *b, uint64_t mono);

/* the ingress governor (8.4): after each rejected datagram, and before each read */
#define CTL_GOV_PAUSE (20 * CTL_MSEC)
#define CTL_GOV_BATCH 64
void ctl_gov_rejected(ctl_budget_t *b, uint64_t mono);
bool ctl_gov_may_read(const ctl_budget_t *b, uint64_t mono);

#endif
