/* dns_kq_retry.h - 0.7: a thread whose kevent() wait fails makes a new kqueue (the worker threads and the Frontend routers in
 * dns_server_core.c, the control thread in dns_control.c, the ingest thread in dns_db_ingest.c).
 *
 * Before 0.7 a kevent() error other than EINTR ended such a loop: without a word for a worker and the control thread, with status 0 for a router, with
 * one log line for the ingest thread.  Now the loop logs the error (kq_fail_wait(): LOG_CRIT with errno, at most once a second per thread), waits
 * KQ_BACKOFF_MS (doubled per failure in a row, at most KQ_BACKOFF_MAX_MS), makes a new kqueue that watches all it watched (the loop's own rebuild
 * function), publishes it to whoever triggers events on it, triggers its own user events once (a trigger that went to the old kqueue in between
 * is not lost; every handler takes a trigger that finds nothing) and closes the old one (kq_swap(): not on EBADF, whose number may be another
 * descriptor now).  What the loop does after KQ_TRIES failures in a row is its own (dns_server_core.c "a loop whose kevent() wait fails").
 * Capsicum: kqueue(2) and kevent(2) are allowed in capability mode; EVFILT_READ / EVFILT_WRITE need CAP_EVENT on the descriptor, EVFILT_USER,
 * EVFILT_TIMER, EVFILT_SIGNAL and EVFILT_PROC no right (checked on FreeBSD 15.1).  Header only: the files that use it are linked without each other
 * (the fuzz harness of the server core has the ingest thread, not dns_server_core.c). */
#ifndef DNS_KQ_RETRY_H
#define DNS_KQ_RETRY_H

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define KQ_TRIES 5
#define KQ_BACKOFF_MS 10
#define KQ_BACKOFF_MAX_MS 1000

typedef struct { time_t last; unsigned long held; } kq_rl1_t;   /* one log line a second; the lines held back are counted in the next */
typedef struct { kq_rl1_t wait, rebuild; } kq_rl_t;              /* (one each: a rebuild that fails right after a failed wait is logged too) */

static inline bool kq_rl_ok(kq_rl1_t *rl, unsigned long *held) {
  const time_t now = time(NULL);
  if (now == rl->last) {
    rl->held++;
    return false;
  }
  rl->last = now;
  *held = rl->held;
  rl->held = 0;
  return true;
}

/* The log line of a failed wait of `who` (what: what it watches; note: appended) and the back-off before the next kqueue */
static inline void kq_fail_wait(kq_rl_t *rl, const char *who, const char *what, int err, int fails, const char *note) {
  unsigned long held = 0;
  if (kq_rl_ok(&rl->wait, &held))
    syslog(LOG_CRIT, "%s: waiting for its events failed: kevent: %s (%d in a row): it makes a new kqueue and watches %s again%s (+%lu not logged in the "
           "last second)", who, strerror(err), fails, what, note, held);
  int ms = KQ_BACKOFF_MS << (fails <= 1 ? 0 : fails - 1 < 7 ? fails - 1 : 7);
  if (ms > KQ_BACKOFF_MAX_MS) ms = KQ_BACKOFF_MAX_MS;
  struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
  while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

/* No new kqueue could be made (errno): logged; the caller's next wait fails again and counts */
static inline void kq_rebuild_failed(kq_rl_t *rl, const char *who) {
  const int err = errno;
  unsigned long held = 0;
  if (kq_rl_ok(&rl->rebuild, &held)) syslog(LOG_CRIT, "%s: cannot make a new kqueue: %s (+%lu not logged in the last second)", who, strerror(err), held);
}

/* nkq in place of *kq (published already by the caller); the old one is closed unless its wait said EBADF */
static inline void kq_swap(int *kq, int nkq, int wait_err) {
  if (wait_err != EBADF && *kq >= 0) close(*kq);
  *kq = nkq;
}

#ifdef KARIDNS_TEST_EVICT
/* TEST ONLY (karidns-evict, and the instrumented karidns of `make coverage`; never a production build): a loop's kevent() wait made to fail (EIO,
 * kevent() not called) once, or every time, from <ms> after the loop started (tests/run_worker_kqueue_test.sh, tests/run_db_ingest_kqueue_test.sh).
 * The switches: KARIDNS_TEST_WORKER_KEVENT_FAIL=<worker>:once|always[:<ms>], KARIDNS_TEST_ROUTER_KEVENT_FAIL=<router>:...,
 * KARIDNS_TEST_CTRL_KEVENT_FAIL=once|always[:<ms>], KARIDNS_TEST_INGEST_KEVENT_FAIL=once|always[:<ms>].  Mode nokq (the worker's switch): the wait
 * fails twice and the kqueue() of the first rebuild fails (test_kq_nokq_now()): the "cannot make a new kqueue" path, then a rebuild that works */
typedef struct { int id; int mode; long after_ms; } test_kq_fail_t;   /* id -1: none; mode 1: once, 2: always, 3: nokq */

static inline int64_t test_kq_now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* *done: 0 at the start, counted up by the failures of mode 3 (two), set to 1 by the one of mode 1 */
static inline bool test_kq_fail_now(const test_kq_fail_t *t, int id, int64_t start_ms, int *done) {
  if (id != t->id || t->mode == 0 || (t->mode == 1 && *done) || (t->mode == 3 && *done >= 2) || test_kq_now_ms() - start_ms < t->after_ms) return false;
  ++*done;
  errno = EIO;
  return true;
}

/* Mode 3: the kqueue() of the first rebuild of loop id fails (EMFILE), once (*used) */
static inline bool test_kq_nokq_now(const test_kq_fail_t *t, int id, bool *used) {
  if (t->mode != 3 || id != t->id || *used) return false;
  *used = true;
  errno = EMFILE;
  return true;
}

/* "[<id>:]once|always[:<ms>]" (the id only when nmax > 0: 0 .. nmax-1; else id 0) */
static inline void test_kq_fail_parse(const char *v, int nmax, test_kq_fail_t *t) {
  if (!v || !*v) return;
  long id = 0;
  if (nmax > 0) {
    char *e = NULL;
    id = strtol(v, &e, 10);
    if (e == v || *e != ':' || id < 0 || id >= nmax) return;
    v = e + 1;
  }
  const int mode = strncmp(v, "once", 4) == 0 ? 1 : strncmp(v, "always", 6) == 0 ? 2 : strncmp(v, "nokq", 4) == 0 ? 3 : 0;
  if (!mode) return;
  const char *after = strchr(v, ':');
  t->id = (int)id;
  t->mode = mode;
  t->after_ms = after ? atol(after + 1) : 0;
}
#endif

#endif
