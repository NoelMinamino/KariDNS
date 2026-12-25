#ifndef DNS_LONG_WORK_H
#define DNS_LONG_WORK_H

/* 0.8: the loops that build a zone (thaw, index, freeze) in a thread that shares its CPU with a worker: the threads of the dynamic updates (dns_update_queue.c).
 *
 * The scheduler of FreeBSD (ULE) takes a thread that has slept for long for an interactive one and lets it run before a busy worker until it has worked for about a second.  An update of 200,000
 * records takes 0.6 s: on one CPU the worker stood still for all of it, though another thread did the update.  So such a thread sleeps for 1 ms after 2 ms of work, whatever the scheduler thinks of
 * it: the worker has at least a third of the CPU.  (burst_yield() of dns_server_internal.h, 0.5 ms after 4, is for threads that share the CPU with a worker that has time to spare: with 120,000
 * queries a second some of the runs still had waits of 0.3 s.)  A zone that is built in 2 ms, some thousand records, does not wait at all.
 *
 * Only a thread that has set t_long_work does so; for every other one a step is one load.  A step does not sleep before LONG_WORK_STEPS of them, and the clock is read then only. */
#include <stddef.h>
#include <stdint.h>

#define LONG_WORK_STEPS 256
#define LONG_WORK_US 2000
#define LONG_WORK_SLEEP_US 1000

typedef struct {
  unsigned steps;
  int64_t since_us;                        /* the end of the last sleep; 0: not begun */
} long_work_t;

extern _Thread_local long_work_t *t_long_work;       /* (dns_zone_parser.c) */
void long_work_look(long_work_t *w);
static inline void long_work_step(void) {
  long_work_t *const w = t_long_work;
  if (__builtin_expect(w != NULL, 0) && ++w->steps >= LONG_WORK_STEPS) long_work_look(w);
}

#endif
