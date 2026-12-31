#ifndef CTL_AGE_H
#define CTL_AGE_H

/*
 * ctl_age.h - how long ago the server where a zone begins was last known to have a version of it (docs/kdctl1-spec.md 13.5, "The age").  All of that arithmetic is here, once for the Backend
 * and for karidns-ctrl, because every mistake in it lets a zone live for ever or ends it too early.
 *
 *   ctl_when_t  a moment: milliseconds of the monotonic clock of this process.  Signed, and it can be before the start of the host: a zone can be older than that.  CTL_WHEN_NEVER: nobody has
 *               ever confirmed it
 *   age         what goes from one process or server to another: seconds, rounded up, at most CTL_AGE_MAX.  CTL_AGE_NONE: as CTL_WHEN_NEVER
 *
 * Whoever gets an age turns it into a moment at once, and an age is made anew from the moment each time one is given out: an age that is kept stands still, and so does the EXPIRE that hangs
 * on it.  Rounding, and `now` taken before the question and not after the answer, make a zone older than it is, never younger.
 *
 * No I/O, no clock and no memory of its own.
 */

#include <stdbool.h>
#include <stdint.h>
#include <time.h>

#define CTL_AGE_NONE 0xffffffffu
#define CTL_AGE_MAX 0xfffffffeu              /* 136 years: longer than any SOA EXPIRE */
typedef int64_t ctl_when_t;
#define CTL_WHEN_NEVER INT64_MIN

static inline ctl_when_t ctl_when(int64_t now_ms, uint32_t age) { return age == CTL_AGE_NONE ? CTL_WHEN_NEVER : now_ms - (int64_t)age * 1000; }

/* A moment that is still to come is now */
static inline uint32_t ctl_age(int64_t now_ms, ctl_when_t when) {
    if (when == CTL_WHEN_NEVER) return CTL_AGE_NONE;
    if (when >= now_ms) return 0;
    const uint64_t ms = (uint64_t)now_ms - (uint64_t)when, s = ms / 1000 + (ms % 1000 != 0);
    return s > CTL_AGE_MAX ? CTL_AGE_MAX : (uint32_t)s;
}

/* What is known of one version from two sides: the later one is true too.  Only for the same version */
static inline ctl_when_t ctl_when_later(ctl_when_t a, ctl_when_t b) { return a > b ? a : b; }
/* A moment that must not be later than another one */
static inline ctl_when_t ctl_when_most(ctl_when_t a, ctl_when_t most) { return a < most ? a : most; }

/* Is a later than b, by more than ms?  With ms < 0: is it at most so much earlier?  Never is earlier than every moment, and not later than itself.  Nothing outside this file adds to a moment or
 * puts two of them in an order */
static inline bool ctl_when_after(ctl_when_t a, ctl_when_t b, int64_t ms) {
    if (a == CTL_WHEN_NEVER) return ms < 0 && b == CTL_WHEN_NEVER;
    return b == CTL_WHEN_NEVER || a > b + ms;
}

/* Between two processes of one host, which have the same clock: beside the age goes what the moment is, in ms modulo something, and then nothing is lost, neither by the rounding of the age nor by the time that
 * it waits in a pipe.  0: it is not said */
#define CTL_MARK32 0xffffffffu
#define CTL_MARK24 0xffffffu
#define CTL_MARK_AHEAD 60000
static inline uint32_t ctl_when_mark(int64_t now_ms, ctl_when_t when, uint32_t mod) {
    if (when == CTL_WHEN_NEVER) return 0;
    const int64_t m = ctl_when_most(when, now_ms) % (int64_t)mod;            /* (one that is still to come is now, as in ctl_age()) */
    return (uint32_t)(m < 0 ? m + (int64_t)mod : m) + 1;
}
/* base: the age was said after this moment, for one that comes without a mark.  now: it is read; with a mark that is right when it has waited for less than mod ms (4.6 hours, 49 days) */
static inline ctl_when_t ctl_when_marked(int64_t now_ms, int64_t base_ms, uint32_t age, uint32_t mark, uint32_t mod) {
    if (age == CTL_AGE_NONE || !mark || age == CTL_AGE_MAX) return ctl_when(base_ms, age);
    const ctl_when_t most = age ? ctl_when(now_ms, age - 1) : now_ms;                /* (the age was rounded up) */
    int64_t over = (int64_t)ctl_when_mark(most, most, mod) - (int64_t)mark;
    if (over < 0) over += (int64_t)mod;
    /* (a reader whose clock is behind that of the writer, by a millisecond or on another CPU: for it the moment is just now, and not one of mod ms ago.  Nothing waits for as long as mod less a minute) */
    return over > (int64_t)mod - CTL_MARK_AHEAD ? most : most - over;
}

/* The same moment by the clock of the wall, as the entry of a zone and its record on the disk have it.  Never 0 or less: that means "never transferred" there, and such a zone does not expire.
 * What is older than 1970, or was never confirmed, is the second 1: expired long ago */
static inline time_t ctl_when_wall(int64_t now_ms, ctl_when_t when, time_t wall_now) {
    const uint32_t age = ctl_age(now_ms, when);
    if (wall_now < 1) return 1;
    return age == CTL_AGE_NONE || (uint64_t)age >= (uint64_t)wall_now ? 1 : wall_now - (time_t)age;
}

/* ... and back, once after a start.  A time that is still to come is now: the clock was wrong when it was stored, or is */
static inline ctl_when_t ctl_when_stored(int64_t now_ms, time_t stored, time_t wall_now) {
    if (stored <= 0) return CTL_WHEN_NEVER;
    if (stored >= wall_now) return now_ms;
    const uint64_t s = (uint64_t)wall_now - (uint64_t)stored;
    return ctl_when(now_ms, s > CTL_AGE_MAX ? CTL_AGE_MAX : (uint32_t)s);
}

/* May the manifest of an upstream take the place of what is here (13.5)?  Ages are rounded, and the way takes a moment, so what two servers know of the same moment can seem to be that much
 * apart: with less than that nobody would ever keep what it has */
#define CTL_WHEN_SLACK 3000
/* same: it is the manifest that is here.  have: when that was confirmed.  as_old: one that is as old is good enough: from the upstream in use, whose next manifest comes with the moment when it
 * was confirmed itself; and from any upstream while this server has zones and no manifest, after a start, because nobody can say that it is the same.  age: what the upstream says; 0 is said
 * only by a server where the zones begin, and that one is always right */
static inline bool ctl_when_takes(int64_t asked_ms, uint32_t age, bool same, bool as_old, ctl_when_t have) {
    if (age == CTL_AGE_NONE) return false;
    return same || age == 0 || ctl_when_after(ctl_when(asked_ms, age), have, as_old ? -CTL_WHEN_SLACK - 1 : CTL_WHEN_SLACK);
}

#endif
