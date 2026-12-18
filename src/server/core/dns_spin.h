/* dns_spin.h - the spin lock of the short holds between threads (a copy of a key, a reason, a bucket's counters).
 *
 * A waiter spins a little (the hold is a few instructions), then yields, then sleeps (SPIN_NAP_NS, doubling up to SPIN_NAP_MAX_NS) until the lock is free.  It never spins without
 * bound: when the holder is preempted (a CPU shared with other work, a vCPU the host does not run), a waiter that only spun took the CPU the holder needed to
 * give the lock back.  Flake row 103 (0.7): the producers of a worker's wake ring (the ingest thread and the store threads) spun on its lock while the holder
 * waited for a CPU (the spinners, which had slept before, likely kept a better ULE priority than the busy holder) for 1 to 3 s, and every
 * query that waited for the ingest thread or a store thread (a cold walk, an attach, a fetch: names with no zone too) waited as long (measured on a FreeBSD VM with
 * the CPUs busy: a producer off its CPU for 3.3 s inside park_wake_push_ask(), store.cold.max_us 3.3 s). */
#ifndef DNS_SPIN_H
#define DNS_SPIN_H

#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <time.h>

#define SPIN_PAUSES 64u      /* (spins first: a holder that runs gives the lock back within a few hundred ns) */
#define SPIN_YIELDS 16u      /* (then the CPU goes to a thread of the same priority: the holder, when it waits on this CPU) */
#define SPIN_NAP_NS 20000L   /* (then naps: the waiter leaves the run queue, so a holder of any priority gets the CPU; the nap doubles up to SPIN_NAP_MAX_NS) */
#define SPIN_NAP_MAX_NS 1000000L

#if defined(__x86_64__) || defined(__i386__)
#define SPIN_CPU_RELAX() __asm__ volatile("pause" ::: "memory")
#elif defined(__aarch64__)
#define SPIN_CPU_RELAX() __asm__ volatile("yield" ::: "memory")
#else
#define SPIN_CPU_RELAX() atomic_signal_fence(memory_order_seq_cst)
#endif

/* One round of the wait (n: the rounds so far, nap_ns: the next nap; both start at 0 and SPIN_NAP_NS).  A macro, not a function: a wait that a test never meets leaves no
 * function unexecuted (function coverage).  The added delay once the awaited thread is done is at most one nap (SPIN_NAP_MAX_NS doubled once: about 1.3 ms), and only after the
 * pause and the yield rounds.  nanosleep(2) is allowed in capability mode (Capsicum: it names no global namespace), and the Backend uses it already (seq_wait(), attach_thread()). */
#define SPIN_BACKOFF(n, nap_ns) \
  do { \
    if ((n) < SPIN_PAUSES) SPIN_CPU_RELAX(); \
    else if ((n) < SPIN_PAUSES + SPIN_YIELDS) sched_yield(); \
    else { \
      const struct timespec spin_nap_ = { 0, (nap_ns) }; \
      nanosleep(&spin_nap_, NULL); \
      if ((nap_ns) < SPIN_NAP_MAX_NS) (nap_ns) *= 2; \
    } \
    (n)++; \
  } while (0)

/* Wait while `cond` holds, for another thread that may not be running (a post in progress, a thread that starts): the same back-off */
#define SPIN_WAIT_WHILE(cond) \
  do { \
    unsigned spin_n_ = 0; \
    long spin_ns_ = SPIN_NAP_NS; \
    while (cond) SPIN_BACKOFF(spin_n_, spin_ns_); \
  } while (0)

static inline void spin_lock(_Atomic bool *l) {
  if (__builtin_expect(!atomic_exchange_explicit(l, true, memory_order_acquire), 1)) return;
  unsigned n = 0;
  long nap_ns = SPIN_NAP_NS;
  do {
    while (atomic_load_explicit(l, memory_order_relaxed)) SPIN_BACKOFF(n, nap_ns);      /* (read only while it is held: the line stays shared) */
  } while (atomic_exchange_explicit(l, true, memory_order_acquire));
}

static inline void spin_unlock(_Atomic bool *l) { atomic_store_explicit(l, false, memory_order_release); }

#endif
