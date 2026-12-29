#ifndef DNS_CPU_REST_H
#define DNS_CPU_REST_H

/*
 * dns_cpu_rest.h - for threads that work for long and that nobody waits for, on a server that answers queries: the feeds (dns_repl_pub.c, ctrl_serve.c).
 *
 * The scheduler of FreeBSD (ULE) takes a thread that has slept for long for an interactive one, and lets it run before a busy worker for about a second of work; `nice 20` does not change that.
 * So such a thread rests by itself.  With many CPUs that needs little, because the worker goes on with another one.  With one or two it has to leave nearly all of the time to the queries: at 80 %
 * load a peer that fetched 10,000 zones cost up to 1.2 % of them.
 */
#include <unistd.h>
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/cpuset.h>
#endif

#define CPU_REST_WORK_US 2000              /* so long it works at a stretch */

/* The CPUs that this process may run on: its affinity mask (cpuset(1), a jail's cpuset), not the CPUs of the machine; those when the mask cannot be read.  To be asked before the sandbox */
static inline int cpus_usable(void) {
  const long n = sysconf(_SC_NPROCESSORS_ONLN);
  int cpus = n > 0 ? (int)n : 1;
#ifdef __FreeBSD__
  cpuset_t set;
  if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1, sizeof(set), &set) == 0 && CPU_COUNT(&set) >= 1) cpus = CPU_COUNT(&set);
#endif
  return cpus;
}

/* ... and then it rests so many times as long: 16 with one CPU, 8 with two, 2 with 4, 1 with 5 and more.  There are two such threads, in two programs that know nothing of each other: together they
 * take a ninth of a single CPU */
static inline unsigned cpu_rest_times(void) {
  const int cpus = cpus_usable();
  return cpus > 8 ? 1 : (unsigned)((cpus < 4 ? 16 : 8) / cpus);
}

#endif
