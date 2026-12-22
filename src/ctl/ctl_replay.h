#ifndef CTL_REPLAY_H
#define CTL_REPLAY_H

/*
 * ctl_replay.h - the largest timestamp of each locator, kept through restarts and crashes (docs/kdctl1-spec.md 7.3, 10.4, 14.5).
 *
 * A record exists twice, in area A and in area B of the file, and updates alternate.  A torn write damages the copy being written, for which
 * no answer was sent.  If either copy of a record is damaged at start, the newer value may be the lost one: the locator goes through
 * recovery, that is, it is refused for 2W + 10 s.
 */

#include "ctl_keys.h"

#define CTL_REPLAY_RECORDS CTL_LOCATORS
#define CTL_REPLAY_REC 64
#define CTL_REPLAY_AREA 32768                    /* 512 records; a multiple of 4,096 */
#define CTL_REPLAY_FILE (2 * CTL_REPLAY_AREA)
#define CTL_BLOCKS 4

/* pwrite() of the whole record at this offset, and fdatasync(); CTL_OK only when both succeeded */
typedef int (*ctl_replay_write_fn)(void *arg, size_t off, const uint8_t rec[CTL_REPLAY_REC]);

/* timestamps in (lo, hi] are refused (10.4) */
typedef struct {
    uint64_t lo, hi;
} ctl_block_t;

typedef struct {
    uint8_t locator[CTL_LOCATOR_LEN];
    uint64_t last_ts;
    uint64_t seq;                                /* of the last copy written */
    uint64_t recover_until;                      /* monotonic; 0: not in recovery */
    ctl_block_t block[CTL_BLOCKS];               /* disjoint, ascending; stored in `peers` */
    uint8_t nblocks;
    uint8_t area;                                /* the next write goes here */
    bool used;
} ctl_replay_rec_t;

typedef struct {
    ctl_crypto_t *c;
    ctl_replay_write_fn write;
    void *arg;
    ctl_replay_rec_t rec[CTL_REPLAY_RECORDS];
    int64_t drift;                               /* wall minus monotonic, as of the last step of the clock */
    uint64_t next_due;                           /* the earliest end of a recovery; 0: none */
    uint64_t write_errors;
} ctl_replay_t;

void ctl_replay_init(ctl_replay_t *r, ctl_crypto_t *c, ctl_now_t now, ctl_replay_write_fn write, void *arg);
/* builds the table from the file (its bytes, or fewer if it is short) for the n locators that are in `peers`; idx[i] is the record of locs[i].
 * Returns how many went into recovery. */
unsigned ctl_replay_load(ctl_replay_t *r, const uint8_t *file, size_t len, const uint8_t (*locs)[CTL_LOCATOR_LEN], unsigned n, ctl_now_t now, int *idx);
/* a new locator: both copies are durable when this returns the record's index; else CTL_ERR_LIMIT or CTL_ERR_IO */
int ctl_replay_create(ctl_replay_t *r, const uint8_t locator[CTL_LOCATOR_LEN]);
/* only after the locator has left `peers` durably (14.5) */
void ctl_replay_release(ctl_replay_t *r, int idx);

/* the clock checks of S4 for any timestamp: abs(ts - now) <= W */
bool ctl_replay_in_window(uint64_t ts, uint64_t wall);
/* S4 */
bool ctl_replay_ok(const ctl_replay_t *r, int idx, uint64_t ts, ctl_now_t now);
void ctl_replay_note(ctl_replay_t *r, int idx, uint64_t ts);               /* S10, in memory */
int ctl_replay_persist(ctl_replay_t *r, int idx);                          /* S14 */

/* call it before S4 of every datagram and once per second: ends recoveries, and notices steps of the wall clock of more than 5 s */
enum { CTL_CLOCK_STEADY = 0, CTL_CLOCK_AHEAD = 1, CTL_CLOCK_BEHIND = 2 };
int ctl_replay_tick(ctl_replay_t *r, ctl_now_t now);

/* reset-clock (10.4): last_ts = now + W, and what may have been recorded above it is blocked.  save_peers writes `peers`, durably, with the
 * new blocks.  CTL_ERR_BUSY during recovery, CTL_ERR_IO: nothing has changed for S4 except that more may be blocked.
 * *locked_until: the end of a blocked interval that contains now, or 0. */
int ctl_replay_reset_clock(ctl_replay_t *r, int idx, ctl_now_t now, int (*save_peers)(void *arg), void *arg, uint64_t *locked_until);
/* the union with (lo, hi]; a fifth interval is merged with its nearest neighbour, together with the gap */
void ctl_block_add(ctl_block_t *b, uint8_t *n, uint64_t lo, uint64_t hi);

int ctl_replay_rec_put(ctl_crypto_t *c, uint8_t out[CTL_REPLAY_REC], const uint8_t *locator, uint64_t last_ts, uint64_t seq);
bool ctl_replay_rec_get(ctl_crypto_t *c, const uint8_t in[CTL_REPLAY_REC], const uint8_t **locator, uint64_t *last_ts, uint64_t *seq);

#endif
