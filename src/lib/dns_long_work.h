#ifndef DNS_LONG_WORK_H
#define DNS_LONG_WORK_H

/* 0.8: the loops that build or check a zone (the parsers, index, freeze, the check of an image, thaw, the difference of two versions), in a thread that shares its CPU with a worker: the dynamic
 * updates (dns_update_queue.c), the control thread (reload, reconfig, addzone, rollback), an incoming transfer, the builders of the database's zones, the restore of the secondaries' copies, the
 * walk for the glue.  Not in a thread that a query waits for: the attach of a zone that is not in memory, a body that was fetched for a query (job_run(), dns_db_ingest.c).
 *
 * The scheduler of FreeBSD (ULE) takes a thread that has slept for long for an interactive one and lets it run before a busy worker until it has worked for about a second.  An update of 200,000
 * records takes 0.6 s or more, a reload of a million 2.7 s: on one CPU the worker stood still for the first 0.6 to 1.5 s of it.  So such a thread leaves the CPU for 1 ms after 2 ms of work, whatever
 * the scheduler thinks of it.  Work is the CPU time of the thread, not the time of day: beside a busy worker most of 2 ms is waiting, and a thread that slept for that too needed up to 10 s for an
 * update.  Nor is the time that others took from it set against the sleeps: it need not have been the worker that got it.  (burst_yield() of dns_server_internal.h, 0.5 ms after 4, is for threads
 * that share the CPU with a worker that has time to spare: with 120,000 queries a second some of the runs still had waits of 0.3 s.)  A zone that is built in 2 ms does not wait at all.
 *
 * With pauses the thread stays an interactive one for longer, and 2 ms of every 3 are more than busy workers can spare.  So a pause goes on, 1 ms at a time, as long as every worker still has something
 * that it has not taken: no CPU is free (all_busy()).  How long at most depends on the CPUs (sleeps_max, long_work_sleeps()): 8 ms with one, 4 with two, 2 with four and more, after 2 ms of work.  One CPU
 * at 80 % has a fifth of itself to spare, and with 2 ms the work took half of it: 18 % of the queries of a reload lost (20 % without any pause); eight CPUs hardly notice one thread.  That is also the
 * bound of what the work takes longer, whatever the load: five times its CPU time with one CPU, twice with four.  A server with time to spare takes the first pause only.
 *
 * The thread sleeps where it works.  An update: in its read section (RCU) and, but for the first steps, with the writer lock of its zone.  A reload or a transfer: with that lock only.  Nobody may be
 * made to wait for it who answers queries, and nobody is: the workers take no writer lock and wait for no reader.  Those who do wait, wait longer by the pauses: another change of this zone (without a
 * limit, as before), a reload of the configuration while an update is done (reload_previous_readers_wait_ms(), dns_control.c), the next command on the control channel, what is freed after a grace
 * period (later, that is all).  With the lock of the registry (g_zone_db_rebuild_lock) no zone is built with pauses: the attaches of zones that queries wait for want it (rebuild_snapshot()).
 * When the server stops nobody asks any more, and the stop waits for the threads: no pauses from then on (long_work_hurry()).
 *
 * It leaves the CPU to somebody: before it sleeps it asks give_way(), and goes on when no worker has anything to do (queries_watch(), dns_server_core.c); so nothing pauses at the start.
 *
 * Only a thread that has set t_long_work does so; for every other one a step is one load.  A step does not sleep before LONG_WORK_STEPS of them, and the clock is read then only; what takes long in one
 * call (a big copy, a big block that is cleared or given back) has a step of its own for each megabyte or block. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define LONG_WORK_STEPS 256
#define LONG_WORK_US 2000
#define LONG_WORK_SLEEP_US 1000
#define LONG_WORK_COPY ((size_t)1 << 20)
#define LONG_WORK_SLEEPS_MIN 2             /* the most pauses in a row, while no CPU is free: with 4 CPUs and more, */
#define LONG_WORK_SLEEPS_MAX 8             /* ... and with one */

typedef struct long_work {
  unsigned steps;
  int64_t cpu_us;                          /* the CPU time of the thread at the last sleep (or when none was needed); 0: not begun */
  bool (*give_way)(struct long_work *w);   /* does anybody need the CPU?  NULL: always yes */
  unsigned looks;                          /* of give_way(): how often it was asked, */
  uint64_t seen;                           /* what it saw the last time, */
  int64_t seen_ms;                         /* when that was, */
  int64_t until_ms;                        /* and how long its answer is yes in any case */
  bool (*all_busy)(void);                  /* after a pause: has every worker more to do than it has taken?  NULL: no */
  int sleeps_max;                          /* so many pauses in a row at most; 0: one */
} long_work_t;

extern _Thread_local long_work_t *t_long_work;       /* (dns_zone_parser.c) */
void long_work_look(long_work_t *w);
/* sleeps_max for a server that may run on `cpus` CPUs */
static inline int long_work_sleeps(int cpus) {
  const int n = LONG_WORK_SLEEPS_MAX / (cpus > 0 ? cpus : 1);
  return n > LONG_WORK_SLEEPS_MIN ? n : LONG_WORK_SLEEPS_MIN;
}
void long_work_hurry(void);                /* the server stops */
void long_work_thread(void);               /* all that this thread builds from now on is such work (nothing, where nobody has said who needs the CPU: the tools) */
void long_work_watch_set(void (*watch)(long_work_t *));      /* watch: fills in give_way and all_busy */
static inline void long_work_step(void) {
  long_work_t *const w = t_long_work;
  if (__builtin_expect(w != NULL, 0) && ++w->steps >= LONG_WORK_STEPS) long_work_look(w);
}
/* no pauses from here on, with a lock that a query or the answer to a transfer waits for; long_work_resume() gets what this returned */
static inline long_work_t *long_work_suspend(void) {
  long_work_t *const w = t_long_work;
  t_long_work = NULL;
  return w;
}
static inline void long_work_resume(long_work_t *w) { t_long_work = w; }
/* one step that takes long by itself */
static inline void long_work_big_step(void) {
  if (t_long_work) long_work_look(t_long_work);
}
/* memcpy(), memset() and calloc(), a megabyte for each step */
void long_work_copy(void *dst, const void *src, size_t n);
void long_work_fill(void *p, int byte, size_t n);
void *long_work_calloc(size_t n, size_t size);

#endif
