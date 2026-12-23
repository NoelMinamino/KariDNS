#ifndef DNS_THREAD_NAME_H
#define DNS_THREAD_NAME_H

/* Names of the threads (and of the main threads of the processes), for `ps -H -o tdname`, `top -H`, `procstat -t` and dtrace.  The names are listed in
 * docs/karidns.md ("Thread names").  No allocation: a stack buffer, called once when a thread starts.  FreeBSD keeps MAXCOMLEN (19) characters; Linux
 * (the portable unit tests) 15, so every name is at most 15 characters long and the kernel cuts nothing.
 * thr_set_name() is allowed in capability mode (cap_enter(2) lists it with the thread system calls), so a thread of the Backend names itself after
 * cap_enter() as well; the test tests/run_thread_names_test.sh checks the names of the Backend's threads on the running server. */

#include <pthread.h>
#include <stdio.h>
#if defined(__FreeBSD__)
#include <pthread_np.h>
#endif

/* 0.8 B4: called by a thread that names itself, with its name (the crash record of the server, dns_crash_record.c: the alternate signal stack of the
 * thread).  Set before the process has a second thread; NULL, as in every other program: nothing. */
__attribute__((weak)) void (*g_dns_thread_hook)(const char *name);

static inline void dns_thread_set_name(pthread_t t, const char *name) {
#if defined(__FreeBSD__)
  pthread_set_name_np(t, name);
#elif defined(__linux__)
  (void)pthread_setname_np(t, name);
#else
  (void)t;
  (void)name;
#endif
}

/* The calling thread: dns_thread_name("kd-gc"). */
static inline void dns_thread_name(const char *name) {
  dns_thread_set_name(pthread_self(), name);
  if (g_dns_thread_hook) g_dns_thread_hook(name);
}

/* With an index: dns_thread_namef("kd-worker", 3) is "kd-worker3". */
static inline void dns_thread_set_namef(pthread_t t, const char *prefix, unsigned idx) {
  char nm[24];
  snprintf(nm, sizeof(nm), "%s%u", prefix, idx);
  dns_thread_set_name(t, nm);
}
static inline void dns_thread_namef(const char *prefix, unsigned idx) {
  char nm[24];
  snprintf(nm, sizeof(nm), "%s%u", prefix, idx);
  dns_thread_name(nm);
}
/* A thread that its creator names (dns_thread_set_namef()): it only says that it runs. */
static inline void dns_thread_started(const char *name) {
  if (g_dns_thread_hook) g_dns_thread_hook(name);
}

#endif
