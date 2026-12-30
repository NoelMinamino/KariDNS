/*
 * The queue of the dynamic updates (dns_update_queue.c) without the server: the query engine, the logs and the answers are the test's, so that it says when an update begins and ends.
 *
 *  1. The updates of a zone are done one at a time in the order they came, whatever way its name is written; those of other zones go past them, as many at once as there are threads.
 *  2. Past update-quota an update is dropped, counted and logged; a place that is free again is given out again; a quota of 0 and one of more than there are places; one that is made smaller.
 *  3. One that waited 120 s for its turn is not done: the engine is asked for the refusal (UPDATE_REFUSED), and only for this one.
 *  4. The signature is held against the time of arrival, the client is the one of the message, and the connection stays open when tcp-connection-reuse says so or nothing is answered yet.
 *  5. What waits when the queue is stopped is done.  A start without memory fails.
 *  6. Many threads that queue at once (test_update_queue-tsan).
 */
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dns_dnstap.h"
#include "dns_dynamic_update.h"
#include "dns_epoch_rcu.h"
#include "dns_log.h"
#include "dns_long_work.h"
#include "dns_query_engine.h"
#include "dns_snapshot_rcu.h"
#include "dns_update_queue.h"
#include "dns_wire.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); abort(); } } while (0)

/* ---- what the queue calls ---- */

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond = PTHREAD_COND_INITIALIZER;
static bool g_hold;                        /* an update ends only when it is let go (go()) */
static int g_go;                           /* how many may end */
static unsigned g_begun[4096], g_nbegun, g_done[4096], g_ndone;      /* the numbers of the updates */
static int g_runs, g_runs_max;
static bool g_elsewhere_at[4096];
static time_t g_at[4096];
static int g_port[4096];
static bool g_keep[4096];
static int g_len[4096];
static bool g_answer_none;                 /* the engine says DNS_NR_DROP */
static _Atomic bool g_no_rights;           /* ... and REFUSED, whether the update is late or not */
static server_config_t g_cfg;
static _Atomic int g_logged, g_sent, g_unanswered, g_rings, g_ring_fail_at = -1;
static char g_log[512];

_Atomic(worker_ctx_t *) g_worker_ctxs;     /* (dns_epoch_rcu.c) */
_Atomic int g_worker_count;

_Thread_local long_work_t *t_long_work;    /* (dns_zone_parser.c) */
static _Thread_local bool t_elsewhere, t_passed;
static _Thread_local time_t t_at;
static _Thread_local int t_port;
void update_who(update_who_t who) { t_elsewhere = who == UPDATE_REFUSED; }
bool update_passed(void) { const bool p = t_passed; t_passed = false; return p; }
void tsig_received_at(time_t when) { t_at = when; }
static bool give_way(long_work_t *w) { return w != NULL; }
void queries_watch(long_work_t *w) { w->give_way = give_way; }
void query_set_client_addr(const void *sa) { t_port = ntohs(((const struct sockaddr_in *)sa)->sin_port); }
void query_set_local_addr(const void *sa) { (void)sa; }
int query_client_port(void) { return t_port; }
/* the questions of this test: one label of one letter, and "test" */
bool parse_query_question_fast(const uint8_t *buf, size_t len, char *qname, size_t qname_size, uint16_t *qtype, uint16_t *qclass, size_t *question_end) {
  CHECK(len == 24 && buf[12] == 1);
  snprintf(qname, qname_size, "%c.test.", buf[13]);
  *qtype = buf[21];
  *qclass = buf[23];
  *question_end = 24;
  return true;
}
server_config_t *acquire_config_snapshot(void) { return &g_cfg; }
static uint32_t g_quota = 100;
uint32_t xfr_cfg_limit(const server_config_t *cfg, int which) {
  CHECK(cfg == &g_cfg && which == XL_UPDATE_QUOTA);
  return g_quota;
}
static update_queue_stats_t stats(void) {
  update_queue_stats_t s;
  update_queue_stats(&s);
  return s;
}
zone_db_snapshot_t *acquire_zone_snapshot(void) { return NULL; }
unsigned dns_response_rcode(const uint8_t *res, size_t len) { return len > 3 ? res[3] & 15u : 0; }
static _Thread_local int t_transport;      /* edns_resp_transport(): 0 not TLS, 1 TLS, 2 with padding */
void edns_resp_transport(bool tls, bool pad) { t_transport = tls ? 1 + pad : 0; }
void submit_response_log(log_action_t action, const char *client_ip, int client_port, const char *qname, uint16_t qclass, uint16_t qtype, uint8_t rcode, bool has_edns, bool dnssec_ok) {
  CHECK(action == LOG_ACT_SENT && strcmp(client_ip, "192.0.2.1") == 0 && client_port == 5300 && qname[0] && qclass == 1 && qtype == 6 && (rcode == 0 || rcode == 2 || rcode == 5) && has_edns && !dnssec_ok);
  atomic_fetch_add(&g_sent, 1);
}
void submit_unanswered_log(int res_len, const char *client_ip, int client_port, const char *qname, uint16_t qclass, uint16_t qtype, bool has_edns, bool dnssec_ok) {
  (void)client_ip, (void)qname, (void)qclass, (void)qtype, (void)has_edns, (void)dnssec_ok;
  CHECK(res_len == DNS_NR_DROP && client_port == 5300);
  atomic_fetch_add(&g_unanswered, 1);
}
bool async_ev_ring_make(int i) {
  CHECK(i >= ASYNC_IO_POOL_SIZE && i < ASYNC_IO_POOL_SIZE + UPDATE_THREADS_MAX);
  return atomic_fetch_add(&g_rings, 1) != atomic_load(&g_ring_fail_at);
}
_Atomic bool g_dnstap_connected = true, g_dnstap_configured;
static _Atomic int g_tapped;
static _Atomic int g_tls;                  /* what t_transport is while the update is done: 0 but for DNS over TLS */
void dnstap_write_event(worker_ctx_t *ctx, uint8_t message_type, const uint8_t *wire, size_t wire_len, const void *client_addr, socklen_t client_addr_len, const void *server_addr, bool has_server_addr,
                        uint8_t protocol) {
  CHECK(!ctx && message_type == 2 && wire[2] == 5 << 3 && wire_len == 24 && client_addr && client_addr_len == sizeof(struct sockaddr_in) && !server_addr && !has_server_addr && protocol == (g_tls ? DNSTAP_PROTO_DOT : IPPROTO_TCP));
  atomic_fetch_add(&g_tapped, 1);
}

static void log_sink(void *ctx, int cat, int level, const char *client_ip, int client_port, const char *msg) {
  (void)ctx;
  CHECK(cat == LOGC_UPDATE && level == LOG_LVL_WARNING && strcmp(client_ip, "192.0.2.1") == 0 && client_port == 5300);
  pthread_mutex_lock(&g_lock);
  snprintf(g_log, sizeof(g_log), "%s", msg);
  pthread_mutex_unlock(&g_lock);
  atomic_fetch_add(&g_logged, 1);
}
void async_ev_ring_use(int i) {
  CHECK(i >= ASYNC_IO_POOL_SIZE && i < ASYNC_IO_POOL_SIZE + UPDATE_THREADS_MAX);
  logev_set_thread_sink(log_sink, NULL);
}

static const rate_limit_config_t g_rrl;
static _Atomic char g_held;                /* a reload has the zone of this letter */
static _Atomic int g_held_seen;
static _Atomic int g_no_zone, g_no_zone_seen, g_last_try;      /* the next calls find no zone; how many have; calls that say that they do not come again */
int process_dns_update_again(const uint8_t *req, size_t req_len, uint8_t *res, size_t max_res_len, size_t res_cap, const char *qname, uint16_t qtype, const char *client_ip, compress_ctx_t *comp_ctx,
                          bool is_tcp, const rate_limit_config_t **out_rrl_cfg, zone_db_snapshot_t *snap, zone_db_entry_t **entry, bool can_wait) {
  *entry = NULL;
  if ((qname[0] | 32) == atomic_load(&g_held) && !t_elsewhere) {
    atomic_fetch_add(&g_held_seen, 1);
    return DNS_UPDATE_HELD;
  }
  if (atomic_load(&g_no_zone) > 0) {         /* (a zone out of memory: nothing is written, and nothing is forgotten) */
    CHECK(!can_wait || !t_elsewhere);
    if (can_wait) {
      atomic_fetch_sub(&g_no_zone, 1);
      atomic_fetch_add(&g_no_zone_seen, 1);
      return DNS_UPDATE_NO_ZONE;
    }
  }
  if (!can_wait) atomic_fetch_add(&g_last_try, 1);
  (void)comp_ctx, (void)snap;
  CHECK(qtype == 6 && qname[0] && strcmp(client_ip, "192.0.2.1") == 0 && t_long_work && t_long_work->cpu_us == 0 && t_long_work->give_way == give_way);
  CHECK(is_tcp ? max_res_len == 65535 && res_cap == 0 && !out_rrl_cfg : max_res_len == 512 && res_cap == 65535 && out_rrl_cfg != NULL);
  CHECK(t_transport == g_tls);
  if (out_rrl_cfg) *out_rrl_cfg = &g_rrl;
  const unsigned n = (unsigned)req[0] << 8 | req[1];
  pthread_mutex_lock(&g_lock);
  g_begun[g_nbegun++] = n;
  g_elsewhere_at[n] = t_elsewhere;
  g_at[n] = t_at;
  g_port[n] = t_port;
  if (++g_runs > g_runs_max) g_runs_max = g_runs;
  pthread_cond_broadcast(&g_cond);
  if (!t_elsewhere) {
    while (g_hold && g_go == 0) pthread_cond_wait(&g_cond, &g_lock);
    if (g_hold) g_go--;
  }
  g_runs--;
  pthread_mutex_unlock(&g_lock);
  t_port = 0;                              /* (as the engine: when it has the answer it forgets the client) */
  if (t_elsewhere && !g_no_rights) t_passed = true;
  if (g_answer_none) return DNS_NR_DROP;
  memcpy(res, req, req_len);
  res[3] = g_no_rights ? 5 : t_elsewhere ? 2 : 0;
  return (int)req_len;
}

/* ---- the test's side ---- */

static msg_peer_t g_peer;
static uint8_t g_msg[4096][64];

size_t udp_late_frame(uint8_t *full, const udp_ipc_t *ipc, int res_len, const char *client_ip, int client_port, const char *qname, uint16_t qtype, uint16_t qclass, bool has_edns, bool dnssec_ok,
                      const rate_limit_config_t *rrl_cfg, zone_db_entry_t *zone) {
  CHECK(full && ipc->sock_fd_idx == 77 && res_len == 24 && strcmp(client_ip, "192.0.2.1") == 0 && client_port == 5300 && qname[0] && qtype == 6 && qclass == 1 && has_edns && !dnssec_ok && rrl_cfg == &g_rrl && !zone);
  return 1234;
}

static void answer(update_place_t *p, uint8_t *full, int len, bool keep) {
  CHECK(((uintptr_t)full & 63) == 0 && p->udp_frame == (p->udp ? 1234 : 0));
  const uint8_t *const res = full + sizeof(udp_ipc_t);
  const unsigned n = (unsigned)p->msg[0] << 8 | p->msg[1];
  CHECK(t_at == 0 && !t_elsewhere && !t_long_work && !t_transport);      /* (nothing of this update is left for the next one) */
  CHECK(len <= 0 || (len == (int)p->len && res[0] == p->msg[0] && res[1] == p->msg[1]));
  pthread_mutex_lock(&g_lock);
  g_keep[n] = keep;
  g_len[n] = len > 0 ? res[3] : len;
  g_done[g_ndone++] = n;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

/* update number n of the zone "x.test", x is one letter */
static update_place_t *place(unsigned n, char x) {
  uint8_t *const m = g_msg[n];
  const uint8_t q[] = {(uint8_t)(n >> 8), (uint8_t)n, 5 << 3, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, (uint8_t)x, 4, 't', 'e', 's', 't', 0, 0, 6, 0, 1};
  memcpy(m, q, sizeof(q));
  char name[] = "x.test.";
  name[0] = x;
  update_place_t *const p = update_place(name, "192.0.2.1", 5300);
  if (!p) return NULL;
  CHECK(!p->answer && !p->tcp && p->len == 0);        /* (nothing is left of the one before) */
  p->msg = m;
  p->len = sizeof(q);
  p->peer = &g_peer;
  p->has_edns = true;
  p->answer = answer;
  return p;
}

static void put(unsigned n, char x) {
  update_place_t *const p = place(n, x);
  CHECK(p);
  update_queue(p);
}

/* waits until c holds (with the lock) */
#define AWAIT(c) do { \
    struct timespec ts_; \
    clock_gettime(CLOCK_REALTIME, &ts_); \
    ts_.tv_sec += 30; \
    pthread_mutex_lock(&g_lock); \
    while (!(c)) if (pthread_cond_timedwait(&g_cond, &g_lock, &ts_) != 0) { fprintf(stderr, "%s:%d: not in 30 s: %s\n", __FILE__, __LINE__, #c); abort(); } \
    pthread_mutex_unlock(&g_lock); \
  } while (0)

static void go(int n) {
  pthread_mutex_lock(&g_lock);
  g_go += n;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
}

static void begin(int threads, bool hold) {
  g_hold = hold;
  g_go = 0;
  g_nbegun = g_ndone = 0;
  g_runs = g_runs_max = 0;
  CHECK(update_queue_start(threads));
}

static bool begun(unsigned n) {
  for (unsigned i = 0; i < g_nbegun; i++)
    if (g_begun[i] == n) return true;
  return false;
}

static void test_order(void) {
  begin(2, true);
  put(1, 'a');
  AWAIT(begun(1));
  put(2, 'A');                             /* the same zone */
  put(3, 'a');
  put(4, 'b');                             /* another one: past the two that wait */
  AWAIT(begun(4));
  put(5, 'c');                             /* both threads are busy */
  usleep(20000);
  pthread_mutex_lock(&g_lock);
  CHECK(g_nbegun == 2 && g_ndone == 0);
  pthread_mutex_unlock(&g_lock);
  go(1);                                   /* 1 or 4 ends */
  AWAIT(g_ndone == 1 && g_nbegun == 3);
  pthread_mutex_lock(&g_lock);
  CHECK(g_begun[2] == (g_done[0] == 1 ? 2 : 5));      /* the oldest one whose zone is free */
  pthread_mutex_unlock(&g_lock);
  go(4);
  AWAIT(g_ndone == 5);
  unsigned a[3], na = 0;
  for (unsigned i = 0; i < 5; i++)
    if (g_done[i] <= 3) a[na++] = g_done[i];
  CHECK(na == 3 && a[0] == 1 && a[1] == 2 && a[2] == 3 && g_runs_max == 2);
  update_queue_stop();

  begin(99, true);                         /* never more than UPDATE_THREADS_MAX */
  for (unsigned i = 0; i < 6; i++) put(i, (char)('a' + i));
  AWAIT(g_nbegun == UPDATE_THREADS_MAX);
  usleep(20000);
  go(6);
  AWAIT(g_ndone == 6);
  CHECK(g_runs_max == UPDATE_THREADS_MAX);
  update_queue_stop();

  begin(0, true);                          /* nor less than one */
  put(1, 'a');
  put(2, 'b');
  AWAIT(g_nbegun == 1);
  usleep(20000);
  go(2);
  AWAIT(g_ndone == 2);
  CHECK(g_runs_max == 1 && g_done[0] == 1);
  update_queue_stop();
}

static void *let_go(void *arg) {
  usleep(60000);
  atomic_store(&g_held, 0);
  return arg;
}
/* 0.8: a reload has a zone for as long as it reads files: its updates go aside, in their order, and those of other zones are done meanwhile, also with one thread */
static void test_aside(void) {
  for (int threads = 1; threads <= 2; threads++) {
    begin(threads, false);
    const update_queue_stats_t s0 = stats();
    atomic_store(&g_held_seen, 0);
    atomic_store(&g_held, 'a');
    put(1, 'a');
    put(2, 'A');
    put(3, 'a');
    for (int i = 0; i < 30000 && atomic_load(&g_held_seen) == 0; i++) usleep(1000);
    CHECK(atomic_load(&g_held_seen) > 0);
    for (unsigned n = 10; n < 20; n++) put(n, (char)('b' + n % 3));
    AWAIT(g_ndone == 10);
    pthread_mutex_lock(&g_lock);
    for (unsigned i = 0; i < 10; i++) CHECK(g_done[i] >= 10);
    pthread_mutex_unlock(&g_lock);
    for (int i = 0; i < 30000 && stats().done != s0.done + 10; i++) usleep(1000);      /* (the queue counts an update when its work has come back, and says that to nobody) */
    CHECK(stats().waiting + stats().running == 3 && stats().done == s0.done + 10);
    const int seen = atomic_load(&g_held_seen);
    usleep(100000);
    CHECK(atomic_load(&g_held_seen) > seen && atomic_load(&g_held_seen) <= seen + 10);      /* (it is looked at again and again, not all the time) */
    atomic_store(&g_held, 0);
    AWAIT(g_ndone == 13);
    CHECK(g_done[10] == 1 && g_done[11] == 2 && g_done[12] == 3);
    /* a stop waits for them */
    g_ndone = 0;
    atomic_store(&g_held, 'a');
    put(4, 'a');
    put(5, 'a');
    usleep(30000);
    pthread_t t;
    CHECK(pthread_create(&t, NULL, let_go, NULL) == 0);
    update_queue_stop();
    pthread_join(t, NULL);
    CHECK(g_ndone == 2 && g_done[0] == 4 && g_done[1] == 5);
  }
}

static void test_full(void) {
  begin(1, true);
  const int logged = atomic_load(&g_logged);
  const update_queue_stats_t s0 = stats();
  const uint64_t dropped = s0.dropped;
  CHECK(s0.waiting == 0 && s0.running == 0);
  for (unsigned i = 0; i < 100; i++) put(i, 'a');
  CHECK(!place(200, 'b') && !place(201, 'b'));
  CHECK(stats().dropped == dropped + 2 && atomic_load(&g_logged) == logged + 2);
  CHECK(strcmp(g_log, "updating zone 'b.test/IN': update failed: too many DNS UPDATEs queued (dropped)") == 0);
  go(1);
  AWAIT(g_ndone == 1 && g_nbegun == 2);    /* the thread has the next one: the place of the first is free */
  update_queue_stats_t s = stats();
  CHECK(s.waiting == 98 && s.running == 1 && s.done == s0.done + 1);
  put(202, 'b');
  CHECK(!place(203, 'b'));
  go(100);
  AWAIT(g_ndone == 101);
  for (unsigned i = 0; i < 100; i++) CHECK(g_done[i] == i);
  CHECK(g_done[100] == 202);
  update_queue_stop();
  s = stats();
  CHECK(s.waiting == 0 && s.running == 0 && s.done == s0.done + 101 && s.dropped == dropped + 3 && s.expired == s0.expired);

  /* a quota of 0 (no limit in BIND) and one of more than there are places are the number of places; one that is made smaller holds from the next update on */
  for (int r = 0; r < 2; r++) {
    g_quota = r ? UINT32_MAX : 0;
    begin(1, true);
    for (unsigned i = 0; i < UPDATE_PLACES; i++) put(i, 'a');
    CHECK(!place(2000, 'b'));
    g_quota = 3;
    AWAIT(g_nbegun == 1);
    go(UPDATE_PLACES - 3);
    AWAIT(g_ndone == UPDATE_PLACES - 3 && g_nbegun == UPDATE_PLACES - 2);
    CHECK(!place(2001, 'b'));
    go(1);
    AWAIT(g_ndone == UPDATE_PLACES - 2 && g_nbegun == UPDATE_PLACES - 1);
    put(2002, 'b');
    CHECK(!place(2003, 'b'));
    go(3);
    AWAIT(g_ndone == UPDATE_PLACES + 1);
    update_queue_stop();
  }
  g_quota = 100;
}

static void test_late(void) {
  begin(1, true);
  const int logged = atomic_load(&g_logged);
  const update_queue_stats_t s0 = stats();
  put(1, 'a');
  AWAIT(g_nbegun == 1);
  update_place_t *const late = place(2, 'a'), *const just = place(3, 'a');
  CHECK(late && just);
  update_queue(late);
  update_queue(just);
  pthread_mutex_lock(&g_lock);             /* (the queue's thread is in update 1 and looks at neither) */
  late->since_ms -= UPDATE_QUEUE_WAIT_MS;
  just->since_ms -= UPDATE_QUEUE_WAIT_MS - 60000;
  pthread_mutex_unlock(&g_lock);
  go(2);
  AWAIT(g_ndone == 3);
  CHECK(g_done[1] == 2 && g_elsewhere_at[2] && g_len[2] == 2);
  CHECK(!g_elsewhere_at[1] && !g_elsewhere_at[3] && g_len[3] == 0);
  CHECK(atomic_load(&g_logged) == logged + 1 && strcmp(g_log, "updating zone 'a.test/IN': update failed: it waited too long for its turn (SERVFAIL)") == 0);
  update_queue_stop();
  CHECK(stats().expired == s0.expired + 1 && stats().done == s0.done + 2);

  /* one that is late and may not be done any more in any case (the zone or the key has gone meanwhile): the answer says that, and it is not one that has expired */
  const update_queue_stats_t s1 = stats();
  const int logged1 = atomic_load(&g_logged);
  begin(1, true);
  put(1, 'a');
  AWAIT(g_nbegun == 1);
  update_place_t *const gone = place(2, 'a');
  CHECK(gone);
  update_queue(gone);
  pthread_mutex_lock(&g_lock);
  gone->since_ms -= UPDATE_QUEUE_WAIT_MS;
  pthread_mutex_unlock(&g_lock);
  atomic_store(&g_no_rights, true);
  go(1);
  AWAIT(g_ndone == 2);
  CHECK(g_elsewhere_at[2] && g_len[2] == 5 && atomic_load(&g_logged) == logged1);
  update_queue_stop();
  atomic_store(&g_no_rights, false);
  CHECK(stats().expired == s1.expired && stats().done == s1.done + 2);
}

static void test_answer(void) {
  const int sent = atomic_load(&g_sent), tapped = atomic_load(&g_tapped), un = atomic_load(&g_unanswered);
  begin(1, false);
  const time_t t0 = time(NULL);
  put(1, 'a');
  AWAIT(g_ndone == 1);
  CHECK(!g_keep[1] && g_at[1] >= t0 && g_at[1] <= time(NULL) && g_port[1] == 5300);
  update_queue_stop();
  g_cfg.tcp_connection_reuse = true;
  begin(1, false);
  put(2, 'a');
  AWAIT(g_ndone == 1);
  CHECK(g_keep[2]);
  update_queue_stop();
  g_cfg.tcp_connection_reuse = false;
  g_answer_none = true;
  begin(1, false);
  put(3, 'a');
  AWAIT(g_ndone == 1);
  CHECK(g_keep[3] && g_len[3] == DNS_NR_DROP);
  update_queue_stop();
  g_answer_none = false;
  begin(1, false);                         /* over UDP: the frame of the reply is made in the read section; no log and no dnstap here (udp_late_frame() has them) */
  update_place_t *const p = place(4, 'a');
  CHECK(p);
  p->udp = true;
  p->udp_ipc.sock_fd_idx = 77;
  update_queue(p);
  AWAIT(g_ndone == 1);
  CHECK(g_len[4] == 0);
  update_queue_stop();
  CHECK(atomic_load(&g_sent) == sent + 2 && atomic_load(&g_tapped) == tapped + 2 && atomic_load(&g_unanswered) == un + 1);
  for (int pad = 0; pad < 2; pad++) {      /* over TLS: the engine is told so, with the padding of the request, and dnstap */
    atomic_store(&g_tls, 1 + pad);
    begin(1, false);
    update_place_t *const t = place(5, 'a');
    CHECK(t);
    t->tls = (struct tls_late *)&g_peer;   /* (only its being there counts here) */
    t->pad = pad;
    update_queue(t);
    AWAIT(g_ndone == 1);
    CHECK(g_len[5] == 0);
    update_queue_stop();
  }
  atomic_store(&g_tls, 0);
  CHECK(atomic_load(&g_sent) == sent + 4 && atomic_load(&g_tapped) == tapped + 4);
  begin(1, false);                         /* a place that is given back is free again */
  const uint32_t quota = g_quota;
  g_quota = 1;
  update_place_t *const b = place(6, 'a');
  CHECK(b && !place(7, 'a') && stats().waiting == 1);
  update_place_back(b);
  CHECK(stats().waiting == 0);
  put(7, 'a');
  AWAIT(g_ndone == 1);
  g_quota = quota;
  update_queue_stop();
}

/* the zone was taken out of memory: it is tried again until it is there, or 0.8 s are over; one that is too late in any case does not wait */
static void test_no_zone(void) {
  begin(1, false);
  atomic_store(&g_no_zone, 5);
  atomic_store(&g_last_try, 0);
  put(1, 'a');
  AWAIT(g_ndone == 1);
  CHECK(g_len[1] == 0 && atomic_load(&g_no_zone_seen) == 5 && atomic_load(&g_last_try) == 0 && g_nbegun == 1);
  CHECK(g_port[1] == 5300 && g_at[1] > 0);
  update_queue_stop();
  begin(1, false);
  atomic_store(&g_no_zone, 100000);
  const int64_t t0 = dns_mono_ms();
  put(2, 'a');
  AWAIT(g_ndone == 1);
  CHECK(dns_mono_ms() - t0 >= 800 && atomic_load(&g_last_try) == 1 && g_nbegun == 1);
  update_queue_stop();
  atomic_store(&g_no_zone, 0);
  begin(1, true);
  put(3, 'a');
  AWAIT(g_nbegun == 1);
  update_place_t *const late = place(4, 'a');
  CHECK(late);
  update_queue(late);
  pthread_mutex_lock(&g_lock);
  late->since_ms -= UPDATE_QUEUE_WAIT_MS;
  pthread_mutex_unlock(&g_lock);
  atomic_store(&g_no_zone, 1);
  go(1);
  AWAIT(g_ndone == 2);
  CHECK(g_elsewhere_at[4] && g_len[4] == 2 && atomic_load(&g_no_zone) == 1 && atomic_load(&g_last_try) == 2);
  atomic_store(&g_no_zone, 0);
  update_queue_stop();
}

static void test_stop(void) {
  begin(3, true);
  for (unsigned i = 0; i < 30; i++) put(i, (char)('a' + i % 2));
  AWAIT(g_nbegun == 2);
  pthread_mutex_lock(&g_lock);
  g_hold = false;
  pthread_cond_broadcast(&g_cond);
  pthread_mutex_unlock(&g_lock);
  update_queue_stop();
  CHECK(g_ndone == 30);
  atomic_store(&g_ring_fail_at, atomic_load(&g_rings) + 1);
  CHECK(!update_queue_start(2));           /* (no thread runs: the Backend ends) */
  atomic_store(&g_ring_fail_at, -1);
}

#define PUTTERS 8
#define EACH 400
static void *putter(void *arg) {
  const unsigned me = (unsigned)(uintptr_t)arg;
  for (unsigned i = 0; i < EACH; i++) {
    update_place_t *p;
    while (!(p = place(me * EACH + i, (char)('a' + me % 5)))) usleep(100);
    update_queue(p);
  }
  return NULL;
}
static void test_many(void) {
  begin(4, false);
  pthread_t t[PUTTERS];
  for (unsigned i = 0; i < PUTTERS; i++) CHECK(pthread_create(&t[i], NULL, putter, (void *)(uintptr_t)i) == 0);
  for (unsigned i = 0; i < PUTTERS; i++) pthread_join(t[i], NULL);
  update_queue_stop();
  CHECK(g_ndone == PUTTERS * EACH);
  unsigned next[PUTTERS] = {0};            /* those of one putter are of one zone, and came in order */
  for (unsigned i = 0; i < g_ndone; i++) CHECK(g_done[i] % EACH == next[g_done[i] / EACH]++);
}

int main(void) {
  struct sockaddr_in *const a = (struct sockaddr_in *)&g_peer.client_addr;
  a->sin_family = AF_INET;
  a->sin_port = htons(5300);
  g_peer.client_len = sizeof(*a);
  snprintf(g_peer.client_ip, sizeof(g_peer.client_ip), "192.0.2.1");
  logev_set_mask(LOGC_UPDATE, LOGEV_BIT(LOG_LVL_WARNING));
  logev_set_thread_sink(log_sink, NULL);
  test_order();
  test_aside();
  test_full();
  test_late();
  test_answer();
  test_no_zone();
  test_stop();
  test_many();
  puts("test_update_queue: all passed");
  return 0;
}
