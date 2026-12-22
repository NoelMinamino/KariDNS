#ifndef CTL_REASM_H
#define CTL_REASM_H

/*
 * ctl_reasm.h - reassembly of handshake messages: the responder's slot table (docs/kdctl1-spec.md 8.2) and the initiator's table of
 * candidates (7.1).  Both are fixed arrays; a datagram never causes an allocation.  The caller has checked the datagram's tag.
 */

#include "ctl_wire.h"

#define CTL_SLOTS 64
#define CTL_SLOT_TTL (2 * CTL_SEC)
#define CTL_SLOTS_LOCATOR 8
#define CTL_SLOTS_SOURCE 4                       /* per IPv4 address or IPv6 /64, within one locator */
#define CTL_SLOTS_ENROLL 2

typedef struct {
    ctl_addr_t src, dst;
    uint64_t ts, started;
    uint8_t locator[CTL_LOCATOR_LEN], hs_id[CTL_HSID_LEN];
    uint8_t type;                                /* 0: free */
    uint8_t have;                                /* one bit per fragment */
    uint8_t body[CTL_BODY_MAX];
} ctl_slot_t;

typedef struct {
    ctl_slot_t slot[CTL_SLOTS];
    uint64_t rng;
    uint64_t evicted, expired;
} ctl_reasm_t;

void ctl_reasm_init(ctl_reasm_t *r, uint64_t seed);
/* 1: the message is complete, *body is valid until the next call with this table, and the slot is free again.  0: stored or ignored.
 * CTL_ERR: another timestamp than the first fragment of the slot. */
int ctl_reasm_add(ctl_reasm_t *r, uint64_t mono, const ctl_addr_t *src, const ctl_addr_t *dst, const ctl_frag_t *f, const uint8_t **body);
/* frees the slots of a locator with a timestamp of at most ts (S10); UINT64_MAX: all of them */
void ctl_reasm_drop(ctl_reasm_t *r, const uint8_t *locator, uint64_t ts);
unsigned ctl_reasm_used(const ctl_reasm_t *r, const uint8_t *locator);     /* NULL: of all locators */

/* --- the initiator: several candidates for each fragment, because the first datagram may be a stray one --------------------------------- */
#define CTL_CANDS 4
#define CTL_COMBOS_MAX 4096
#define CTL_PAIRS (CTL_CANDS * CTL_CANDS)

typedef struct {
    uint8_t type;
    uint8_t count;                               /* fragments of the message */
    uint8_t n[CTL_FRAG_MAX];                     /* candidates of each fragment */
    uint8_t idx[CTL_FRAG_MAX];                   /* the combination that comes next */
    uint8_t fix;                                 /* the fragment whose newest candidate is in every combination of this round */
    bool active;
    uint16_t bad_pairs;                          /* bit = pair */
    unsigned combos;
    uint64_t dropped;
    uint8_t data[CTL_FRAG_MAX][CTL_CANDS][CTL_FRAG_PAYLOAD];
} ctl_cand_t;

void ctl_cand_init(ctl_cand_t *c, uint8_t type);
/* true: a new candidate; ctl_cand_next() now returns every combination that contains it.  False: a duplicate, or the fifth (counted). */
bool ctl_cand_add(ctl_cand_t *c, const ctl_frag_t *f);
/* the next untried combination in body[CTL_BODY_MAX]; false when there is none.  *pair names its (ct, x_R): equal bytes, equal number. */
bool ctl_cand_next(ctl_cand_t *c, uint8_t *body, unsigned *pair);
/* no combination with this (ct, x_R) is returned any more: it opened, and sig_R was false (7.1) */
void ctl_cand_bad_pair(ctl_cand_t *c, unsigned pair);

#endif
