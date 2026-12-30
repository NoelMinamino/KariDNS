/* 0.8: does a path give way to the queries (dns_long_work.h)?  Between lwp_begin() and lwp_end() the thread is one that builds beside them; it is asked for each 2 ms of its CPU time whether it
 * has to pause, and the answer is no: so nothing sleeps, and what is counted does not depend on what else the host does. */
#ifndef LONG_WORK_PROBE_H
#define LONG_WORK_PROBE_H
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "dns_long_work.h"

static struct {
    long_work_t w;
    unsigned asked;
    int64_t begun, last, longest;      /* us */
    void (*hook)(void);                /* called at each question */
} g_lwp __attribute__((unused));

/* long_work_watch_set(lwp_watch): how many threads have said that what they build is such work */
static _Atomic unsigned g_lwp_threads __attribute__((unused));
static inline void lwp_watch(long_work_t *w) {
    (void)w;
    atomic_fetch_add(&g_lwp_threads, 1);
}

static inline int64_t lwp_cpu(void) {
    struct timespec t;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return (int64_t)t.tv_sec * 1000000 + t.tv_nsec / 1000;
}
static inline bool lwp_ask(long_work_t *w) {
    (void)w;
    if (g_lwp.hook) g_lwp.hook();
    const int64_t now = lwp_cpu();
    if (now - g_lwp.last > g_lwp.longest) g_lwp.longest = now - g_lwp.last;
    g_lwp.last = now;
    g_lwp.asked++;
    return false;
}
static inline void lwp_begin(void (*hook)(void)) {
    memset(&g_lwp, 0, sizeof(g_lwp));
    g_lwp.w.give_way = lwp_ask;
    g_lwp.hook = hook;
    g_lwp.begun = g_lwp.last = lwp_cpu();
    t_long_work = &g_lwp.w;
}
/* true: it was asked often enough (one for 12 ms at least: the longest stretches without a step are some ms, memory that is cleared and given back), and no stretch was longer than a third of all.
 * The work has to take 20 ms or more */
static inline bool lwp_end(const char *what) {
    t_long_work = NULL;
    const int64_t now = lwp_cpu(), all = now - g_lwp.begun;
    if (now - g_lwp.last > g_lwp.longest) g_lwp.longest = now - g_lwp.last;
    printf("  %-34s %7.1f ms of CPU, asked %5u times, longest stretch %.1f ms\n", what, (double)all / 1000, g_lwp.asked, (double)g_lwp.longest / 1000);
    return all >= 20000 && g_lwp.asked >= all / 12000 && g_lwp.longest <= all / 3;
}
#endif
