/*
 * Epoch RCU (dns_epoch_rcu.c) unit tests — R-25.
 *
 *  1. rcu_writer_publish(): the new pointer is visible before the epoch moves,
 *     and the returned retire epoch is the pre-publish epoch.
 *  2. A reader that entered before the publish blocks rcu_writer_wait_until_safe(retire);
 *     a reader that enters after it does not, and sees the new pointer.
 *  3. Auxiliary reader slots: nesting, pinning and slot release.
 *  4. Concurrent double-buffer stress (the arena / config pattern): the writer
 *     reuses the retired buffer only after the grace period and poisons it first,
 *     so a reader that is not protected sees the poison. Run under
 *     test_epoch_rcu-tsan as well.
 *  5. rcu_writer_wait_until_safe_in_reader(): skips the caller's own read section (zone_publish() when it cannot queue the retired
 *     version), still waits for every other one, and times out with false.
 */
#include <assert.h>
#include <stdarg.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dns_epoch_rcu.h"

/* dns_epoch_rcu.c logs through kdns_syslog() (dns_log.h, defined in dns_log_front.c, which this test does not link): the messages are not
 * what is tested here. */
static char g_stall_log[512];   /* the last stall line (R1: it names the slots; written by the test's own thread only) */
void kdns_syslog(int prio, const char *fmt, ...) {
    (void)prio;
    va_list ap;
    va_start(ap, fmt);
    char m[512];
    vsnprintf(m, sizeof(m), fmt, ap);
    if (strstr(m, "stalled")) snprintf(g_stall_log, sizeof(g_stall_log), "%s", m);
    va_end(ap);
}

_Atomic(worker_ctx_t *) g_worker_ctxs = ATOMIC_VAR_INIT(NULL);
_Atomic int g_worker_count = ATOMIC_VAR_INIT(0);

#define STRESS_READERS 3
#define STRESS_ROUNDS 3000

/* worker_ctx_t は大きい (ログ用リングを含む) ので静的領域に置く */
static worker_ctx_t g_test_workers[STRESS_READERS];

static int count_aux_slots_in_use(void) {
  int n = 0;
  for (int i = 0; i < MAX_AUX_RCU_READERS; i++) {
    if (atomic_load_explicit(&g_aux_rcu_slots[i].in_use, memory_order_acquire)) n++;
  }
  return n;
}

static void register_workers(int n) {
  for (int i = 0; i < n; i++) {
    atomic_init(&g_test_workers[i].rcu_observed_epoch, RCU_EPOCH_IDLE);
  }
  atomic_store_explicit(&g_worker_ctxs, g_test_workers, memory_order_release);
  atomic_store_explicit(&g_worker_count, n, memory_order_release);
}

static void unregister_workers(void) {
  atomic_store_explicit(&g_worker_count, 0, memory_order_release);
  atomic_store_explicit(&g_worker_ctxs, NULL, memory_order_release);
}

static void test_publish_order(void) {
  printf("[TEST] rcu_writer_publish: publish before advancing the epoch...\n");
  static int obj_a = 1, obj_b = 2;
  static _Atomic(int *) slot;
  atomic_init(&slot, &obj_a);
  register_workers(1);
  worker_ctx_t *r = &g_test_workers[0];

  // A reader enters and loads the current object before the publish.
  rcu_reader_enter(r);
  int *seen_old = atomic_load_explicit(&slot, memory_order_acquire);
  assert(seen_old == &obj_a);

  uint64_t before = atomic_load_explicit(&g_global_epoch, memory_order_acquire);
  uint64_t retire = rcu_writer_publish(&slot, &obj_b);
  assert(retire == before);
  assert(atomic_load_explicit(&g_global_epoch, memory_order_acquire) == retire + 1);
  assert(atomic_load_explicit(&slot, memory_order_acquire) == &obj_b);

  // The early reader may still hold obj_a: the grace period must not end.
  assert(rcu_writer_wait_until_safe(retire, 20) == false);
  rcu_reader_exit(r);
  assert(rcu_writer_wait_until_safe(retire, 50) == true);

  // A reader that enters after the publish observes retire + 1 and the new object,
  // and does not delay the writer.
  rcu_reader_enter(r);
  assert(atomic_load_explicit(&r->rcu_observed_epoch, memory_order_acquire) == retire + 1);
  assert(atomic_load_explicit(&slot, memory_order_acquire) == &obj_b);
  assert(rcu_writer_wait_until_safe(retire, 50) == true);
  rcu_reader_exit(r);

  unregister_workers();
  printf("  [PASS] new pointer visible before the epoch moves; early reader blocks, late reader does not\n");
}

static void test_aux_slots(void) {
  printf("[TEST] auxiliary reader slots: nesting, pinning, release...\n");
  int base = count_aux_slots_in_use();

  // Unpinned: a slot is held only while a section is open.
  rcu_aux_read_lock();
  assert(count_aux_slots_in_use() == base + 1);
  uint64_t e = atomic_load_explicit(&g_global_epoch, memory_order_acquire);
  rcu_aux_read_lock();                 // nested section keeps the outer epoch
  rcu_writer_advance_epoch();
  rcu_aux_read_unlock();
  assert(count_aux_slots_in_use() == base + 1);
  assert(rcu_writer_wait_until_safe(e, 20) == false);
  rcu_aux_read_unlock();
  assert(count_aux_slots_in_use() == base);
  assert(rcu_writer_wait_until_safe(e, 50) == true);

  // Pinned: the slot survives sections and is released by unpin.
  rcu_aux_thread_pin();
  assert(count_aux_slots_in_use() == base + 1);
  rcu_aux_read_lock();
  e = atomic_load_explicit(&g_global_epoch, memory_order_acquire);
  assert(rcu_writer_wait_until_safe(e, 20) == false);
  rcu_aux_read_unlock();
  assert(count_aux_slots_in_use() == base + 1);
  assert(rcu_writer_wait_until_safe(e, 50) == true);
  rcu_aux_thread_unpin();
  assert(count_aux_slots_in_use() == base);

  // Unbalanced unlock is ignored.
  rcu_aux_read_unlock();
  assert(count_aux_slots_in_use() == base);
  printf("  [PASS] nesting keeps the outer epoch; slots are released on exit / unpin\n");
}

/* A thread that ends while it holds an auxiliary slot (pinned and never unpinned, or ended inside a section) gives the slot back, with the
 * epoch it had observed: otherwise it would keep the slot, and hold up the writers, for good. */
static void *exit_pinned_thread(void *arg) {
  (void)arg;
  rcu_aux_thread_pin();
  return NULL;
}

static void *exit_in_section_thread(void *arg) {
  (void)arg;
  rcu_aux_read_lock();
  return NULL;
}

static void test_aux_slot_released_at_thread_exit(void) {
  printf("[TEST] auxiliary slot of a thread that ends is released...\n");
  int base = count_aux_slots_in_use();
  pthread_t th;
  assert(pthread_create(&th, NULL, exit_pinned_thread, NULL) == 0);
  assert(pthread_join(th, NULL) == 0);
  assert(count_aux_slots_in_use() == base);
  uint64_t e = atomic_load_explicit(&g_global_epoch, memory_order_acquire);
  assert(pthread_create(&th, NULL, exit_in_section_thread, NULL) == 0);
  assert(pthread_join(th, NULL) == 0);
  assert(count_aux_slots_in_use() == base);
  rcu_writer_advance_epoch();
  assert(rcu_writer_wait_until_safe(e, 50) == true);      /* the section it ended in does not hold the writers up */
  printf("  [PASS] pinned and in-section threads give the slot back when they end\n");
}

/* A thread that is in its own worker / slot read section takes no auxiliary slot for the sections it enters inside it: more such threads than the table has slots all get through
 * (a worker that attaches a stored zone makes an entry in auxiliary sections; with a slot each, 126 workers and the pinned threads used up the table and the claim waited for ever). */
#define COV_N (MAX_AUX_RCU_READERS + 72)
static rcu_reader_slot_t g_cov_slot[COV_N];
static _Atomic int g_cov_in, g_cov_go;
static void *cov_thread(void *arg) {
  rcu_reader_slot_t *s = &g_cov_slot[(size_t)(uintptr_t)arg];
  rcu_slot_reader_enter(s);
  rcu_aux_read_lock();
  rcu_aux_read_lock();                                  /* (nested: still no slot) */
  atomic_fetch_add(&g_cov_in, 1);
  while (!atomic_load(&g_cov_go)) usleep(1000);
  rcu_aux_read_unlock();
  rcu_aux_read_unlock();
  rcu_slot_reader_exit(s);
  return NULL;
}

static void test_aux_covered_by_own_section(void) {
  printf("[TEST] an auxiliary section inside the thread's own read section claims no slot...\n");
  int base = count_aux_slots_in_use();
  pthread_t th[COV_N];
  alarm(60);                                            /* (the claim would wait for ever) */
  for (int i = 0; i < COV_N; i++) {
    atomic_store(&g_cov_slot[i].rcu_observed_epoch, RCU_EPOCH_IDLE);
    assert(pthread_create(&th[i], NULL, cov_thread, (void *)(uintptr_t)i) == 0);
  }
  while (atomic_load(&g_cov_in) < COV_N) usleep(1000);
  assert(count_aux_slots_in_use() == base);
  atomic_store(&g_cov_go, 1);
  for (int i = 0; i < COV_N; i++) assert(pthread_join(th[i], NULL) == 0);
  alarm(0);
  assert(count_aux_slots_in_use() == base);
  printf("  [PASS] %d threads in their own sections, %d auxiliary slots: no slot claimed\n", COV_N, MAX_AUX_RCU_READERS);
}

/* --- concurrent stress: double buffer reused after the grace period --------- */

#define BUF_WORDS 64
#define POISON 0xDEADDEADu

typedef struct {
  unsigned words[BUF_WORDS];
} test_buf_t;

static test_buf_t g_bufs[2];
static _Atomic(test_buf_t *) g_active_buf;
static _Atomic bool g_stop;
static _Atomic unsigned long g_bad_reads;
static _Atomic unsigned long g_reads;

static void fill_buf(test_buf_t *b, unsigned gen) {
  for (int i = 0; i < BUF_WORDS; i++) b->words[i] = gen;
}

static bool check_buf(const test_buf_t *b) {
  unsigned first = b->words[0];
  if (first == POISON) return false;
  for (int i = 1; i < BUF_WORDS; i++) {
    if (b->words[i] != first) return false;
  }
  return true;
}

typedef struct {
  worker_ctx_t *ctx;   // NULL: use an auxiliary slot
} reader_arg_t;

static void *stress_reader(void *arg) {
  reader_arg_t *ra = (reader_arg_t *)arg;
  while (!atomic_load_explicit(&g_stop, memory_order_acquire)) {
    if (ra->ctx) rcu_reader_enter(ra->ctx); else rcu_aux_read_lock();
    test_buf_t *b = atomic_load_explicit(&g_active_buf, memory_order_acquire);
    if (!check_buf(b)) atomic_fetch_add_explicit(&g_bad_reads, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_reads, 1, memory_order_relaxed);
    if (ra->ctx) rcu_reader_exit(ra->ctx); else rcu_aux_read_unlock();
  }
  return NULL;
}

static void test_concurrent_reuse(void) {
  printf("[TEST] concurrent publish / grace period / reuse of the retired buffer...\n");
  register_workers(STRESS_READERS - 1);
  fill_buf(&g_bufs[0], 0);
  atomic_init(&g_active_buf, &g_bufs[0]);
  atomic_store(&g_stop, false);
  atomic_store(&g_bad_reads, 0);
  atomic_store(&g_reads, 0);

  pthread_t th[STRESS_READERS];
  reader_arg_t args[STRESS_READERS];
  for (int i = 0; i < STRESS_READERS; i++) {
    // the last reader uses an auxiliary slot (control / transfer thread path)
    args[i].ctx = (i < STRESS_READERS - 1) ? &g_test_workers[i] : NULL;
    assert(pthread_create(&th[i], NULL, stress_reader, &args[i]) == 0);
  }

  // Start publishing only after every reader has read at least once, so that a
  // loaded machine cannot finish all rounds before the readers are scheduled.
  while (atomic_load(&g_reads) < STRESS_READERS) sched_yield();

  uint64_t retire = 0;
  bool have_retire = false;
  for (unsigned gen = 1; gen <= STRESS_ROUNDS; gen++) {
    test_buf_t *cur = atomic_load_explicit(&g_active_buf, memory_order_acquire);
    test_buf_t *standby = (cur == &g_bufs[0]) ? &g_bufs[1] : &g_bufs[0];
    // Same order as the arena writers: wait for the previous retire epoch,
    // then overwrite the standby buffer.
    if (have_retire) assert(rcu_writer_wait_until_safe(retire, 10000));
    for (int i = 0; i < BUF_WORDS; i++) standby->words[i] = POISON;
    fill_buf(standby, gen);
    retire = rcu_writer_publish(&g_active_buf, standby);
    have_retire = true;
  }

  atomic_store_explicit(&g_stop, true, memory_order_release);
  for (int i = 0; i < STRESS_READERS; i++) pthread_join(th[i], NULL);
  unregister_workers();

  unsigned long bad = atomic_load(&g_bad_reads);
  unsigned long reads = atomic_load(&g_reads);
  printf("  reads=%lu inconsistent=%lu\n", reads, bad);
  assert(reads > 0);
  assert(bad == 0);
  assert(count_aux_slots_in_use() == 0);
  printf("  [PASS] no reader observed a buffer that was being reused\n");
}

/* A reader that stays in its read section for a while (the control thread's one-second tick, a long query): the writer's
 * wait ends shortly after the reader leaves.  The sleeps of the wait used to double up to 131 ms, so a reader of 40 ms
 * cost the writer 131 ms (262 / 524 ms for longer ones) - the "0.5 s one-zone reload" of the database path. */
static _Atomic int64_t g_reader_left_ns;
static int64_t now_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (int64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static void *hold_reader(void *arg) {
  worker_ctx_t *r = arg;
  rcu_reader_enter(r);
  usleep(200000);
  rcu_reader_exit(r);
  atomic_store(&g_reader_left_ns, now_ns());
  return NULL;
}

/* The lag is measured from the moment the reader left, not from the start of the wait, so a slow runner that delays the whole
 * test does not matter; only a preemption of the writer after the reader left does, and the best of three tries is taken.  The old
 * doubling sleeps (1, 2, 4 ... 131 ms) woke at about 127 and 258 ms for a reader that leaves after 195 ms: a lag of 60 ms or more. */
static void test_wait_granularity(void) {
  printf("[TEST] rcu_writer_wait_until_safe: returns soon after a 200 ms reader leaves (sleeps capped at 1 ms)...\n");
  static int obj_a = 1, obj_b = 2;
  static _Atomic(int *) slot;
  atomic_init(&slot, &obj_a);
  int64_t best = INT64_MAX;
  for (int attempt = 0; attempt < 3 && best >= 30000000; attempt++) {
    register_workers(1);
    atomic_store(&g_reader_left_ns, 0);
    pthread_t th;
    assert(pthread_create(&th, NULL, hold_reader, &g_test_workers[0]) == 0);
    usleep(5000);                                 /* the reader is inside its section */
    uint64_t retire = rcu_writer_publish(&slot, attempt % 2 ? &obj_a : &obj_b);
    assert(rcu_writer_wait_until_safe(retire, 5000) == true);
    int64_t t1 = now_ns();
    pthread_join(th, NULL);
    unregister_workers();
    int64_t left = atomic_load(&g_reader_left_ns);
    assert(left != 0);                            /* the wait did not end before the reader left */
    int64_t lag = t1 - left;
    printf("  attempt %d: the wait ended %lld us after the reader left\n", attempt + 1, (long long)(lag / 1000));
    if (lag < best) best = lag;
  }
  assert(best < 30000000);                        /* well under the 60 ms or more of the doubled sleeps */
  printf("  [PASS] the grace period ends with the reader, not with the backoff\n");
}

/* zone_publish() waits for the grace period of the version it retires while it is itself inside a read section (the thread that
 * publishes has its own slot entered): rcu_writer_wait_until_safe_in_reader() skips that slot and no other. */
static void test_wait_in_reader(void) {
  printf("[TEST] rcu_writer_wait_until_safe_in_reader: the caller's own read section does not block it, another one does...\n");
  static int obj_a = 1, obj_b = 2;
  static _Atomic(int *) slot;
  atomic_init(&slot, &obj_a);
  register_workers(2);
  worker_ctx_t *other = &g_test_workers[1], *self = &g_test_workers[0];
  rcu_reader_enter(other);
  rcu_reader_enter(self);                         /* the last enter names the caller's own slot (t_rcu_own_observed) */
  uint64_t retire = rcu_writer_publish(&slot, &obj_b);

  assert(rcu_writer_wait_until_safe(retire, 20) == false);             /* both sections are older than the publish */
  assert(rcu_writer_wait_until_safe_in_reader(retire, 20) == false);   /* the other one still blocks: timeout */
  /* the stall line of the wait names what it waits for: the other worker's slot, not the caller's own (review low, 0.7) */
  g_stall_log[0] = '\0';
  assert(rcu_writer_wait_until_safe_in_reader(retire, 1300) == false);
  assert(strstr(g_stall_log, "held by 1 worker slot(s) (the first: 1))") != NULL);
  g_stall_log[0] = '\0';
  assert(rcu_writer_wait_until_safe(retire, 1300) == false);            /* the plain wait counts both */
  assert(strstr(g_stall_log, "held by 2 worker slot(s) (the first: 0))") != NULL);
  rcu_reader_exit(other);
  assert(rcu_writer_wait_until_safe_in_reader(retire, 50) == true);    /* only its own section is left */
  assert(rcu_writer_wait_until_safe(retire, 20) == false);             /* the plain wait does not skip it */
  rcu_reader_exit(self);
  assert(rcu_writer_wait_until_safe_in_reader(retire, 50) == true);
  assert(rcu_writer_wait_until_safe(retire, 50) == true);

  unregister_workers();
  printf("  [PASS] only the caller's own slot is skipped; the timeout result is false\n");
}

/* R1 (0.7): rcu_describe_blockers() names the kinds of slot that hold a grace period, and the stall line of a long wait carries it */
static void test_describe_blockers(void) {
  printf("[TEST] the slots that hold a grace period, by kind...\n");
  char buf[256];
  (void)rcu_writer_advance_epoch();               /* (so that e - 1 below is an epoch) */
  register_workers(3);
  rcu_aux_read_lock();                          /* observes the epoch that advance_epoch() returns: it blocks it */
  uint64_t e = rcu_writer_advance_epoch();
  assert(rcu_describe_blockers(e - 1, buf, sizeof(buf)) == 0 && buf[0] == '\0');   /* an older epoch: nobody holds it */
  assert(rcu_describe_blockers(e, buf, sizeof(buf)) == 1);
  assert(strstr(buf, "1 auxiliary (control, transfer or other thread) slot(s) (the first: ") == buf);
  atomic_store_explicit(&g_test_workers[1].rcu_observed_epoch, e, memory_order_release);
  atomic_store_explicit(&g_test_workers[2].rcu_observed_epoch, e - 1, memory_order_release);
  atomic_store_explicit(&g_query_logger_rcu_ctx.rcu_observed_epoch, e, memory_order_release);
  atomic_store_explicit(&g_async_io_rcu_ctxs[3].rcu_observed_epoch, e, memory_order_release);
  assert(rcu_describe_blockers(e, buf, sizeof(buf)) == 5);
  assert(strstr(buf, "2 worker slot(s) (the first: 1), 1 logger slot(s), 1 async I/O slot(s) (the first: 3), 1 auxiliary") == buf);
  /* a small buffer is cut, never overrun */
  char small[12];
  memset(small, 'x', sizeof(small));
  assert(rcu_describe_blockers(e, small, sizeof(small)) == 5 && strlen(small) < sizeof(small));
  assert(rcu_describe_blockers(e, small, 0) == 5);
  /* the stall line of a wait that goes on names them (the first after 1 s) */
  g_stall_log[0] = '\0';
  assert(rcu_writer_wait_until_safe(e, 1300) == false);
  assert(strstr(g_stall_log, "held by 2 worker slot(s) (the first: 1), 1 logger slot(s)") != NULL);
  atomic_store_explicit(&g_test_workers[1].rcu_observed_epoch, RCU_EPOCH_IDLE, memory_order_release);
  atomic_store_explicit(&g_test_workers[2].rcu_observed_epoch, RCU_EPOCH_IDLE, memory_order_release);
  atomic_store_explicit(&g_query_logger_rcu_ctx.rcu_observed_epoch, RCU_EPOCH_IDLE, memory_order_release);
  atomic_store_explicit(&g_async_io_rcu_ctxs[3].rcu_observed_epoch, RCU_EPOCH_IDLE, memory_order_release);
  rcu_aux_read_unlock();
  assert(rcu_describe_blockers(e, buf, sizeof(buf)) == 0);
  unregister_workers();
  printf("  [PASS] workers, loggers, async I/O and auxiliary slots are told apart; the text is cut to the buffer\n");
}

/* 0.7: rcu_writer_try_wait() waits at most its budget and writes no line: true at once without a reader, false after the budget with one */
static void test_try_wait(void) {
  printf("[TEST] rcu_writer_try_wait(): a short, quiet try...\n");
  uint64_t e = rcu_writer_advance_epoch();
  assert(rcu_writer_try_wait(e, 20));
  rcu_aux_read_lock();
  e = rcu_writer_advance_epoch();
  struct timespec t0, t1;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  g_stall_log[0] = '\0';
  assert(!rcu_writer_try_wait(e, 30));
  clock_gettime(CLOCK_MONOTONIC, &t1);
  const int64_t ms = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
  assert(ms >= 30 && ms < 1000 && g_stall_log[0] == '\0');
  rcu_aux_read_unlock();
  assert(rcu_writer_try_wait(e, 30));
  printf("  [PASS] no reader: true at once; a reader: false after the budget, no log line\n");
}

/* rcu_writer_wait_or_leak(): the out-of-memory fallback of a retire frees only after a grace period that really ended */
static void test_wait_or_leak(void) {
  printf("[TEST] rcu_writer_wait_or_leak: free only when the readers left...\n");
  uint64_t e = rcu_writer_advance_epoch();
  assert(rcu_writer_wait_or_leak(e, 50, "a test object"));      // no reader: free
  rcu_aux_read_lock();
  e = rcu_writer_advance_epoch();
  assert(!rcu_writer_wait_or_leak(e, 30, "a test object"));     // a reader older than e stays past the bound: keep (leak)
  rcu_aux_read_unlock();
  assert(rcu_writer_wait_or_leak(e, 50, "a test object"));      // it left: free
  printf("  [PASS] true without a reader and after it left, false while it holds the epoch\n");
}

int main(void) {
  printf("=== Epoch RCU tests (R-25) ===\n");
  test_describe_blockers();
  test_try_wait();
  test_wait_or_leak();
  test_publish_order();
  test_aux_slots();
  test_aux_slot_released_at_thread_exit();
  test_aux_covered_by_own_section();
  test_wait_granularity();
  test_wait_in_reader();
  test_concurrent_reuse();
  printf("=== All Epoch RCU tests passed ===\n");
  return 0;
}
