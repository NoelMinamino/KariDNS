/*
 * test_said_once.c - dns_said_once.h: a line said at most once in an interval (0.7, the "once a minute" lines of the server and the loader).
 *
 * The rule with a clock of the test's own (never said, inside the interval, at its end, a `now` older than the stored one, a `now` of 0, the reset to
 * 0), then N threads that call it at the same moments (one winner per interval, whatever the order) and N threads on CLOCK_MONOTONIC (the times of
 * the winners are an interval apart).  Also built for ThreadSanitizer (test_said_once-tsan, tests/run_rcu_tsan_units_test.sh).
 */
#include "../dns_said_once.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int g_run, g_fail;
#define CHECK(cond, ...) do { g_run++; if (!(cond)) { g_fail++; fprintf(stderr, "[FAIL] line %d: ", __LINE__); fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); } } while (0)

static void test_rule(void) {
    _Atomic int64_t last = 0;
    CHECK(dns_said_once_per(&last, 1000, 60000), "never said: due");
    CHECK(atomic_load(&last) == 1000, "the time is kept: %lld", (long long)atomic_load(&last));
    CHECK(!dns_said_once_per(&last, 1000, 60000), "the same moment: not again");
    CHECK(!dns_said_once_per(&last, 60999, 60000), "1 ms before the interval is over");
    CHECK(dns_said_once_per(&last, 61000, 60000), "the interval is over");
    CHECK(!dns_said_once_per(&last, 60000, 60000), "a time older than the stored one (a caller that read its clock before the winner)");
    CHECK(atomic_load(&last) == 61000, "a loser leaves the time: %lld", (long long)atomic_load(&last));
    atomic_store(&last, 0);
    CHECK(dns_said_once_per(&last, 61001, 60000), "reset to 0: said at once");
    /* a `now` of 0 is kept as 1, so that 0 still means never */
    atomic_store(&last, 0);
    CHECK(dns_said_once_per(&last, 0, 1000), "now 0, never said: due");
    CHECK(atomic_load(&last) == 1, "now 0 is kept as 1: %lld", (long long)atomic_load(&last));
    CHECK(!dns_said_once_per(&last, 5, 1000), "and the interval runs from it");
    CHECK(dns_said_once_per(&last, 1001, 1000), "until 1 + interval");
    /* the unit is the caller's: seconds of time(NULL) */
    atomic_store(&last, 0);
    CHECK(dns_said_once_per(&last, 1700000000, 60), "seconds: first");
    CHECK(!dns_said_once_per(&last, 1700000059, 60), "seconds: 59 s later");
    CHECK(dns_said_once_per(&last, 1700000060, 60), "seconds: 60 s later");
}

/* ---- N threads at the same moments: a spin barrier between the rounds, every thread calls with a `now` inside the round's interval ---- */
#define NTHREADS 8
#define ROUNDS 500
#define CALLS 16
#define IVL 100
static _Atomic int64_t g_last;
static _Atomic unsigned g_arrived, g_phase;
static _Atomic unsigned g_wins[ROUNDS];

static void barrier(void) {
    const unsigned ph = atomic_load(&g_phase);
    if (atomic_fetch_add(&g_arrived, 1) + 1 == NTHREADS) {
        atomic_store(&g_arrived, 0);
        atomic_store(&g_phase, ph + 1);
    } else {
        while (atomic_load(&g_phase) == ph) sched_yield();   /* (more threads than CPUs: give the others the CPU) */
    }
}

static void *round_thread(void *arg) {
    const int64_t tid = (int64_t)(intptr_t)arg;
    for (int r = 0; r < ROUNDS; r++) {
        barrier();
        for (int c = 0; c < CALLS; c++) {
            const int64_t now = (int64_t)(r + 1) * 2 * IVL + (tid * CALLS + c) % IVL;   /* (rounds 2 intervals apart; inside a round less than one, different per thread and call) */
            if (dns_said_once_per(&g_last, now, IVL)) atomic_fetch_add(&g_wins[r], 1);
        }
        barrier();
    }
    return NULL;
}

static void test_rounds(void) {
    pthread_t t[NTHREADS];
    for (intptr_t i = 0; i < NTHREADS; i++) pthread_create(&t[i], NULL, round_thread, (void *)i);
    for (int i = 0; i < NTHREADS; i++) pthread_join(t[i], NULL);
    int bad = 0;
    for (int r = 0; r < ROUNDS; r++)
        if (atomic_load(&g_wins[r]) != 1) {
            if (bad++ < 5) fprintf(stderr, "round %d: %u winners\n", r, atomic_load(&g_wins[r]));
        }
    CHECK(bad == 0, "%d of %d rounds had not exactly one winner (%d threads, %d calls each)", bad, ROUNDS, NTHREADS, CALLS);
}

/* ---- N threads on the real clock for a while: the winners' times are at least the interval apart ---- */
#define RT_IVL_MS 5
#define RT_RUN_MS 300
#define RT_MAX 1024
static _Atomic int64_t g_rt_last;
static int64_t g_rt_won[NTHREADS][RT_MAX];
static int g_rt_n[NTHREADS];

static int64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void *rt_thread(void *arg) {
    const int tid = (int)(intptr_t)arg;
    const int64_t end = mono_ms() + RT_RUN_MS;
    for (int64_t now; (now = mono_ms()) < end;)
        if (dns_said_once_per(&g_rt_last, now, RT_IVL_MS) && g_rt_n[tid] < RT_MAX) g_rt_won[tid][g_rt_n[tid]++] = now;
    return NULL;
}

static int cmp64(const void *a, const void *b) {
    const int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y;
}

static void test_real_clock(void) {
    pthread_t t[NTHREADS];
    for (intptr_t i = 0; i < NTHREADS; i++) pthread_create(&t[i], NULL, rt_thread, (void *)i);
    for (int i = 0; i < NTHREADS; i++) pthread_join(t[i], NULL);
    static int64_t all[NTHREADS * RT_MAX];
    int n = 0;
    for (int i = 0; i < NTHREADS; i++) {
        memcpy(all + n, g_rt_won[i], (size_t)g_rt_n[i] * sizeof(all[0]));
        n += g_rt_n[i];
    }
    qsort(all, (size_t)n, sizeof(all[0]), cmp64);
    int near = 0;
    for (int i = 1; i < n; i++)
        if (all[i] - all[i - 1] < RT_IVL_MS) near++;
    CHECK(n >= 2, "the line was said more than once in %d ms (%d)", RT_RUN_MS, n);
    CHECK(n >= 2 && n <= (all[n - 1] - all[0]) / RT_IVL_MS + 1, "at most once in %d ms: said %d times in %lld ms", RT_IVL_MS, n, n ? (long long)(all[n - 1] - all[0]) : 0LL);
    CHECK(near == 0, "%d of %d lines were said less than %d ms after the one before", near, n, RT_IVL_MS);
}

int main(void) {
    test_rule();
    test_rounds();
    test_real_clock();
    printf("test_said_once: %d checks, %d failed\n", g_run, g_fail);
    return g_fail ? 1 : 0;
}
