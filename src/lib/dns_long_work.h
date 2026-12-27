#ifndef DNS_LONG_WORK_H
#define DNS_LONG_WORK_H

/* 0.8: the loops that build a zone (thaw, index, freeze) in a thread that shares its CPU with a worker: the threads of the dynamic updates (dns_update_queue.c).
 *
 * The scheduler of FreeBSD (ULE) takes a thread that has slept for long for an interactive one and lets it run before a busy worker until it has worked for about a second.  An update of 200,000
 * records takes 0.6 s or more: on one CPU the worker stood still for all of it, though another thread did the update.  So such a thread leaves the CPU for 1 ms after 2 ms of work, whatever the
 * scheduler thinks of it.  Work is the CPU time of the thread, not the time of day: beside a busy worker most of 2 ms is waiting, and a thread that slept for that too needed up to 10 s for an update.
 * Nor is the time that others took from it set against the sleeps: it need not have been the worker that got it.  (burst_yield() of dns_server_internal.h,
 * 0.5 ms after 4, is for threads that share the CPU with a worker that has time to spare: with 120,000 queries a second some of the runs still had waits of 0.3 s.)  A zone that is built in 2 ms
 * does not wait at all.
 *
 * The thread sleeps where it works: in the read section of the update (RCU) and, but for the first steps, with the writer lock of its zone.  Nobody may be made to wait for it who answers
 * queries, and nobody is: the workers take no writer lock and wait for no reader.  Those who do wait, wait longer by the pauses: a reload of this zone, a rollback, a transfer or an install of a new
 * version of it (without a limit, as before), a reload of the configuration (reload_previous_readers_wait_ms(), dns_control.c), what is freed after a grace period (later, that is all).  When the
 * server stops nobody asks any more, and the stop waits for the readers: no pauses from then on (long_work_hurry()).
 *
 * It leaves the CPU to somebody: before it sleeps it asks give_way(), and goes on when no worker has anything to do (queries_watch(), dns_server_core.c).
 *
 * Only a thread that has set t_long_work does so; for every other one a step is one load.  A step does not sleep before LONG_WORK_STEPS of them, and the clock is read then only. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LONG_WORK_STEPS 256
#define LONG_WORK_US 2000
#define LONG_WORK_SLEEP_US 1000

typedef struct long_work {
  unsigned steps;
  int64_t cpu_us;                          /* the CPU time of the thread at the last sleep (or when none was needed); 0: not begun */
  bool (*give_way)(struct long_work *w);   /* does anybody need the CPU?  NULL: always yes */
  unsigned looks;                          /* of give_way(): how often it was asked, */
  uint64_t seen;                           /* what it saw the last time, */
  int64_t until_ms;                        /* and how long its answer is yes in any case */
} long_work_t;

extern _Thread_local long_work_t *t_long_work;       /* (dns_zone_parser.c) */
void long_work_look(long_work_t *w);
void long_work_hurry(void);                /* the server stops */
static inline void long_work_step(void) {
  long_work_t *const w = t_long_work;
  if (__builtin_expect(w != NULL, 0) && ++w->steps >= LONG_WORK_STEPS) long_work_look(w);
}

#endif
