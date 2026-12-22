/*
 * ctl_replay.c - replay records, recovery and blocked intervals (docs/kdctl1-spec.md 7.3, 10.4, 14.5).  See ctl_replay.h.
 */
#include "ctl_replay.h"

#define REC_SIGNED 48

_Static_assert(CTL_REPLAY_AREA == CTL_REPLAY_RECORDS * CTL_REPLAY_REC && CTL_REPLAY_AREA % 4096 == 0, "14.5: aligned areas of 512 records");

int ctl_replay_rec_put(ctl_crypto_t *c, uint8_t out[CTL_REPLAY_REC], const uint8_t *locator, uint64_t last_ts, uint64_t seq) {
    uint8_t h[CTL_HASH_LEN];
    memset(out, 0, CTL_REPLAY_REC);
    memcpy(out, locator, CTL_LOCATOR_LEN);
    ctl_put64(out + 16, last_ts);
    ctl_put64(out + 24, seq);
    if (ctl_hash1(c, out, REC_SIGNED, h) != CTL_OK) return CTL_ERR;
    memcpy(out + REC_SIGNED, h, CTL_REPLAY_REC - REC_SIGNED);
    return CTL_OK;
}

bool ctl_replay_rec_get(ctl_crypto_t *c, const uint8_t in[CTL_REPLAY_REC], const uint8_t **locator, uint64_t *last_ts, uint64_t *seq) {
    uint8_t h[CTL_HASH_LEN];
    if (ctl_hash1(c, in, REC_SIGNED, h) != CTL_OK || memcmp(h, in + REC_SIGNED, CTL_REPLAY_REC - REC_SIGNED) != 0) return false;
    *locator = in;
    *last_ts = ctl_get64(in + 16);
    *seq = ctl_get64(in + 24);
    return true;
}

static int64_t drift_of(ctl_now_t now) { return (int64_t)(now.wall - now.mono); }

void ctl_replay_init(ctl_replay_t *r, ctl_crypto_t *c, ctl_now_t now, ctl_replay_write_fn write, void *arg) {
    memset(r, 0, sizeof(*r));
    r->c = c;
    r->write = write;
    r->arg = arg;
    r->drift = drift_of(now);
}

static void recover_from(ctl_replay_t *r, ctl_replay_rec_t *e, ctl_now_t now) {
    if (e->last_ts < now.wall + CTL_CLOCK_WINDOW) e->last_ts = now.wall + CTL_CLOCK_WINDOW;
    e->recover_until = now.mono + CTL_RECOVERY_WAIT;
    if (!r->next_due || e->recover_until < r->next_due) r->next_due = e->recover_until;
}

/* the copies of one place in the file */
typedef struct {
    bool ok[2];
    const uint8_t *loc[2];
    uint64_t ts[2], seq[2];
} place_t;

static void place_get(ctl_replay_t *r, const uint8_t *file, size_t len, unsigned pos, place_t *p) {
    static const uint8_t NONE[CTL_LOCATOR_LEN];
    for (unsigned a = 0; a < 2; a++) {
        const size_t off = a * (size_t)CTL_REPLAY_AREA + pos * (size_t)CTL_REPLAY_REC;
        p->loc[a] = NONE;
        p->ts[a] = p->seq[a] = 0;
        p->ok[a] = off + CTL_REPLAY_REC <= len && ctl_replay_rec_get(r->c, file + off, &p->loc[a], &p->ts[a], &p->seq[a]);
    }
}

unsigned ctl_replay_load(ctl_replay_t *r, const uint8_t *file, size_t len, const uint8_t (*locs)[CTL_LOCATOR_LEN], unsigned n, ctl_now_t now, int *idx) {
    unsigned damaged = 0;
    for (unsigned i = 0; i < n; i++) idx[i] = -1;
    for (unsigned pos = 0; pos < CTL_REPLAY_RECORDS; pos++) {
        place_t p;
        place_get(r, file, len, pos, &p);
        for (unsigned i = 0; i < n && !r->rec[pos].used; i++) {
            const bool m0 = p.ok[0] && memcmp(p.loc[0], locs[i], CTL_LOCATOR_LEN) == 0, m1 = p.ok[1] && memcmp(p.loc[1], locs[i], CTL_LOCATOR_LEN) == 0;
            if (idx[i] >= 0 || (!m0 && !m1)) continue;
            ctl_replay_rec_t *e = &r->rec[pos];
            e->used = true;
            memcpy(e->locator, locs[i], CTL_LOCATOR_LEN);
            idx[i] = (int)pos;
            const unsigned newer = m0 && m1 ? p.seq[1] > p.seq[0] : m1;
            e->last_ts = p.ts[newer];
            e->seq = p.seq[newer];
            e->area = (uint8_t)!newer;                                   /* the older copy, or the damaged one */
            if (m0 && m1) continue;
            damaged++;
            recover_from(r, e, now);
        }
    }
    for (unsigned i = 0; i < n; i++) {                                   /* no copy at all: any free place */
        for (unsigned pos = 0; idx[i] < 0 && pos < CTL_REPLAY_RECORDS; pos++) {
            ctl_replay_rec_t *e = &r->rec[pos];
            if (e->used) continue;
            e->used = true;
            memcpy(e->locator, locs[i], CTL_LOCATOR_LEN);
            idx[i] = (int)pos;
            damaged++;
            recover_from(r, e, now);
        }
    }
    return damaged;
}

/* one copy; the area changes only after a success, so the last good copy is never overwritten while the other one is in doubt */
static int write_copy(ctl_replay_t *r, ctl_replay_rec_t *e, uint64_t ts) {
    uint8_t rec[CTL_REPLAY_REC];
    const size_t off = e->area * (size_t)CTL_REPLAY_AREA + (size_t)(e - r->rec) * CTL_REPLAY_REC;
    if (ctl_replay_rec_put(r->c, rec, e->locator, ts, e->seq + 1) != CTL_OK || r->write(r->arg, off, rec) != CTL_OK) {
        r->write_errors++;
        return CTL_ERR_IO;
    }
    e->seq++;
    e->area ^= 1;
    return CTL_OK;
}

static int write_both(ctl_replay_t *r, ctl_replay_rec_t *e, uint64_t ts) {
    const int rc = write_copy(r, e, ts);
    return rc == CTL_OK ? write_copy(r, e, ts) : rc;
}

int ctl_replay_create(ctl_replay_t *r, const uint8_t locator[CTL_LOCATOR_LEN]) {
    for (int i = 0; i < CTL_REPLAY_RECORDS; i++) {
        ctl_replay_rec_t *e = &r->rec[i];
        if (e->used) continue;
        memset(e, 0, sizeof(*e));
        memcpy(e->locator, locator, CTL_LOCATOR_LEN);
        if (write_both(r, e, 0) != CTL_OK) return CTL_ERR_IO;
        e->used = true;
        return i;
    }
    return CTL_ERR_LIMIT;
}

void ctl_replay_release(ctl_replay_t *r, int idx) { memset(&r->rec[idx], 0, sizeof(r->rec[idx])); }

bool ctl_replay_in_window(uint64_t ts, uint64_t wall) { return (ts > wall ? ts - wall : wall - ts) <= CTL_CLOCK_WINDOW; }

bool ctl_replay_ok(const ctl_replay_t *r, int idx, uint64_t ts, ctl_now_t now) {
    const ctl_replay_rec_t *e = &r->rec[idx];
    if (e->recover_until || ts <= e->last_ts || !ctl_replay_in_window(ts, now.wall)) return false;
    for (unsigned i = 0; i < e->nblocks; i++) if (ts > e->block[i].lo && ts <= e->block[i].hi) return false;
    return true;
}

void ctl_replay_note(ctl_replay_t *r, int idx, uint64_t ts) {
    if (ts > r->rec[idx].last_ts) r->rec[idx].last_ts = ts;
}

int ctl_replay_persist(ctl_replay_t *r, int idx) { return write_copy(r, &r->rec[idx], r->rec[idx].last_ts); }

int ctl_replay_tick(ctl_replay_t *r, ctl_now_t now) {
    int ret = CTL_CLOCK_STEADY;
    const int64_t d = drift_of(now) - r->drift;
    if (d > (int64_t)CTL_CLOCK_STEP) ret = CTL_CLOCK_AHEAD;
    if (d < -(int64_t)CTL_CLOCK_STEP) ret = CTL_CLOCK_BEHIND;
    if (ret != CTL_CLOCK_STEADY) r->drift += d;
    if (!r->next_due || (ret != CTL_CLOCK_AHEAD && now.mono < r->next_due)) return ret;
    r->next_due = 0;
    for (int i = 0; i < CTL_REPLAY_RECORDS; i++) {
        ctl_replay_rec_t *e = &r->rec[i];
        if (!e->used || !e->recover_until) continue;
        if (ret == CTL_CLOCK_AHEAD) {
            recover_from(r, e, now);                                     /* 7.3 step 3: the wait starts again */
        } else if (now.mono >= e->recover_until) {
            /* step 4: the damaged copy is e->area.  While nothing can be written nothing may be answered: try again in a second. */
            e->recover_until = write_both(r, e, e->last_ts) == CTL_OK ? 0 : now.mono + CTL_SEC;
        }
        if (e->recover_until && (!r->next_due || e->recover_until < r->next_due)) r->next_due = e->recover_until;
    }
    return ret;
}

void ctl_block_add(ctl_block_t *b, uint8_t *n, uint64_t lo, uint64_t hi) {
    if (lo >= hi) return;
    ctl_block_t v[CTL_BLOCKS + 1];
    unsigned m = 0;
    bool placed = false;
    for (unsigned i = 0; i < *n; i++) {
        if (b[i].hi < lo) {
            v[m++] = b[i];
        } else if (b[i].lo > hi) {
            if (!placed) v[m++] = (ctl_block_t){ lo, hi };
            placed = true;
            v[m++] = b[i];
        } else {                                                         /* they overlap or touch */
            if (b[i].lo < lo) lo = b[i].lo;
            if (b[i].hi > hi) hi = b[i].hi;
        }
    }
    if (!placed) v[m++] = (ctl_block_t){ lo, hi };
    if (m > CTL_BLOCKS) {
        unsigned at = 0;                                                 /* the new one, and the smaller of the gaps beside it */
        while (v[at].lo != lo) at++;
        if (at == m - 1 || (at > 0 && v[at].lo - v[at - 1].hi <= v[at + 1].lo - v[at].hi)) at--;
        v[at].hi = v[at + 1].hi;
        for (unsigned i = at + 1; i + 1 < m; i++) v[i] = v[i + 1];
        m--;
    }
    memcpy(b, v, m * sizeof(*b));
    *n = (uint8_t)m;
}

int ctl_replay_reset_clock(ctl_replay_t *r, int idx, ctl_now_t now, int (*save_peers)(void *arg), void *arg, uint64_t *locked_until) {
    ctl_replay_rec_t *e = &r->rec[idx];
    *locked_until = 0;
    if (e->recover_until) return CTL_ERR_BUSY;
    const uint64_t ts = now.wall + CTL_CLOCK_WINDOW;
    const ctl_replay_rec_t old = *e;
    ctl_block_add(e->block, &e->nblocks, ts, e->last_ts);
    if (save_peers(arg) != CTL_OK) {
        memcpy(e->block, old.block, sizeof(old.block));
        e->nblocks = old.nblocks;
        return CTL_ERR_IO;
    }
    if (write_both(r, e, ts) != CTL_OK) return CTL_ERR_IO;
    e->last_ts = ts;
    for (unsigned i = 0; i < e->nblocks; i++) if (now.wall > e->block[i].lo && now.wall <= e->block[i].hi) *locked_until = e->block[i].hi;
    return CTL_OK;
}
