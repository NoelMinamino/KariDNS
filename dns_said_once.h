#ifndef DNS_SAID_ONCE_H
#define DNS_SAID_ONCE_H

/*
 * dns_said_once.h - a line that is said at most once in an interval ("at most once a minute").
 *
 * One shape for the many lines of the server and the loader that repeat while a state lasts (a full disk, a reload that waits, a snapshot that a
 * reader holds): *last is when the line was last said, 0 = never.  dns_said_once_per() is true when the line is due -- never said, or said at
 * least `interval` before `now` -- and only for the one caller whose compare-and-swap moves *last to its `now` (1 when `now` is 0, so that 0
 * keeps meaning never).  Every other caller of the same moment, and a caller whose `now` is older than the stored time (it read its clock
 * before the winner), gets false.
 *
 * No mutex and no allocation: one relaxed load and one relaxed compare-and-swap (the decision publishes no data; what the line says is read by
 * the caller as before).  No clock of its own: `now` and `interval` are in the unit of the clock the caller already reads (CLOCK_MONOTONIC in
 * ms, time(NULL) in seconds), so it is usable in the Backend's capability mode.  A caller resets a state's line ("the next trouble is said at
 * once") by storing 0.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

static inline bool dns_said_once_per(_Atomic int64_t *last, int64_t now, int64_t interval) {
  int64_t l = atomic_load_explicit(last, memory_order_relaxed);
  if (l != 0 && now - l < interval) return false;
  return atomic_compare_exchange_strong_explicit(last, &l, now ? now : 1, memory_order_relaxed, memory_order_relaxed);
}

#endif
