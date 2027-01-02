/* 0.8: the queue of the dynamic updates and its threads (dns_update_queue.h) */
#include "dns_update_queue.h"

#include <netinet/in.h>
#include <pthread.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "dns_long_work.h"
#include "dns_dnstap.h"
#include "dns_dynamic_update.h"
#include "dns_edns_resp.h"
#include "dns_epoch_rcu.h"
#include "dns_log.h"
#include "dns_park.h"
#include "dns_query_engine.h"
#include "dns_snapshot_rcu.h"
#include "dns_thread_name.h"
#include "dns_utils.h"
#include "dns_wire.h"

#define UPDATE_RES_SIZE ((UDP_IPC_BUFFER_SIZE + 63) / 64 * 64)      /* the header of a UDP reply and the longest answer */
_Static_assert(ASYNC_IO_POOL_SIZE + UPDATE_THREADS_MAX <= MAX_ASYNC_IO_RCU_WORKERS, "each thread has a reader slot of its own, after those of the asynchronous threads");

static struct {
  pthread_mutex_t lock;
  pthread_cond_t cond;
  update_place_t *free, *wait;             /* those that were in use before; those that wait, oldest first, */
  update_place_t **end;                    /* and where the next one goes */
  uint32_t fresh;                          /* the places from here on were never in use */
  uint32_t used, nrun;                     /* places in use; updates that are being done */
  uint64_t done, dropped, expired;
  uint32_t zone[UPDATE_THREADS_MAX];       /* what thread i works on */
  bool busy[UPDATE_THREADS_MAX];
  int threads;
  bool running;
  uint8_t *res;                            /* UPDATE_RES_SIZE octets for each thread */
  pthread_t tid[UPDATE_THREADS_MAX];
} g_uq = {.lock = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER, .end = &g_uq.wait};
static update_place_t g_uq_place[UPDATE_PLACES];      /* (4.5 MB: in g_uq, which has initial values, they would be in the file and in the memory of every process) */

update_place_t *update_place(const char *qname, const char *client_ip, int client_port) {
  const uint32_t quota = xfr_cfg_limit(acquire_config_snapshot(), XL_UPDATE_QUOTA);
  update_place_t *p = NULL;
  pthread_mutex_lock(&g_uq.lock);
  if (g_uq.used < (quota == 0 || quota > UPDATE_PLACES ? UPDATE_PLACES : quota)) {
    g_uq.used++;
    p = g_uq.free;
    if (p) g_uq.free = p->next;
    else p = &g_uq_place[g_uq.fresh++];
  } else {
    g_uq.dropped++;
  }
  pthread_mutex_unlock(&g_uq.lock);
  if (!p) {
    char zn[DNS_NAME_TEXT_SIZE];
    logev_name_text(qname, zn, sizeof(zn));
    logev_post(LOGC_UPDATE, LOG_LVL_WARNING, client_ip, client_port, "updating zone '%s/IN': update failed: too many DNS UPDATEs queued (dropped)", zn);
    return NULL;
  }
  memset(p, 0, offsetof(update_place_t, own_msg));
  p->zone = dns_name_hash_ci(qname);
  return p;
}

static void put_back(update_place_t *p) {      /* with the lock */
  p->next = g_uq.free;
  g_uq.free = p;
  g_uq.used--;
}

void update_place_back(update_place_t *p) {
  pthread_mutex_lock(&g_uq.lock);
  put_back(p);
  pthread_mutex_unlock(&g_uq.lock);
}

void update_queue(update_place_t *p) {
  p->next = NULL;
  p->since_ms = dns_mono_ms();
  p->at = time(NULL);
  pthread_mutex_lock(&g_uq.lock);

  *g_uq.end = p;
  g_uq.end = &p->next;
  pthread_cond_signal(&g_uq.cond);
  pthread_mutex_unlock(&g_uq.lock);
}

/* A reload has the zone of an update: it is tried again after this time, and those of its zone that came later wait behind it */
#define UPDATE_ASIDE_MS 20

/* The oldest one whose zone no thread works on, and no reload has.  With the lock.  *aside: there is one that waits for a reload */
static update_place_t *update_next(bool *aside) {
  const int64_t now = dns_mono_ms();
  *aside = false;
  for (update_place_t **at = &g_uq.wait; *at; at = &(*at)->next) {
    update_place_t *const p = *at;
    bool busy = p->aside_until > now;
    *aside |= busy;
    for (int i = 0; i < g_uq.threads; i++) busy |= g_uq.busy[i] && g_uq.zone[i] == p->zone;
    for (const update_place_t *q = *aside && !busy ? g_uq.wait : p; q != p && !busy; q = q->next) busy = q->aside_until > now && q->zone == p->zone;
    if (busy) continue;
    *at = p->next;
    if (g_uq.end == &p->next) g_uq.end = at;
    return p;
  }
  return NULL;
}

/* Does it.  Every check is made again: the configuration, the zone and its keys may be others than when it came.  The signature is held against the clock of its arrival */
static int update_run(update_place_t *p, uint8_t *full, compress_ctx_t *cc, rcu_reader_slot_t *slot, bool late, bool *expired) {
  uint8_t *const res = full + sizeof(udp_ipc_t);
  const rate_limit_config_t *rrl_cfg = NULL;
  char qname[DNS_NAME_TEXT_SIZE];
  qname[0] = '\0';
  uint16_t qtype = 0, qclass = 1;
  size_t question_end = DNS_HEADER_SIZE;
  parse_query_question_fast(p->msg, p->len, qname, sizeof(qname), &qtype, &qclass, &question_end);
  const msg_peer_t *const peer = p->peer;
  query_set_client_addr(&peer->client_addr);
  const int port = query_client_port();      /* (now: the engine forgets the address when it has the answer, and the logs below come after that) */
  query_set_local_addr(peer->has_server_addr ? &peer->server_addr : NULL);
  tsig_received_at(p->at);
  if (late) update_who(UPDATE_REFUSED);        /* (the answer that says that it was not done, signed as any other) */
#ifdef KARIDNS_TEST_EVICT
  {
    /* TEST ONLY (karidns-evict, and ./karidns of `make coverage`): an update takes this long (tests/run_reload_long_reader_test.sh) */
    const char *const d = getenv("KARIDNS_TEST_UPDATE_MS");
    const long ms = d ? atol(d) : 0;
    struct timespec ts = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L};
    if (ms > 0) nanosleep(&ts, NULL);
  }
#endif
  if (p->tls) edns_resp_transport(true, p->pad);
  zone_db_entry_t *zone;
  int len;
  /* memory-limit can have taken the zone of a database out of memory while the update waited: it is waited for as a query waits (park-timeout is no longer), and the updates of other zones go on meanwhile when there is a second thread */
  for (const int64_t until = dns_mono_ms() + (late ? 0 : PARK_DEFAULT_TIMEOUT_MS);;) {
    len = process_dns_update_again(p->msg, p->len, res, p->udp ? UDP_DEFAULT_MAX_RES_LEN : UDP_IPC_PAYLOAD_MAX, p->udp ? UDP_IPC_PAYLOAD_MAX : 0, qname, qtype, peer->client_ip, cc, !p->udp,
                                   p->udp ? &rrl_cfg : NULL, acquire_zone_snapshot(), &zone, dns_mono_ms() < until);
    if (len != DNS_UPDATE_NO_ZONE) break;
    rcu_slot_reader_exit(slot);              /* (the zone comes with a new snapshot) */
    nanosleep(&(struct timespec){0, 2000000}, NULL);
    rcu_slot_reader_enter(slot);
  }
  if (p->tls) edns_resp_transport(false, false);
  if (len == DNS_UPDATE_HELD) {
    tsig_received_at(0);
    return len;
  }
  if (late) {
    update_who(UPDATE_HERE);
    *expired = update_passed();              /* (not when it would have been refused in any case: that is an answer like any other) */
    if (*expired) {
      char zn[DNS_NAME_TEXT_SIZE];
      logev_name_text(qname, zn, sizeof(zn));
      logev_post(LOGC_UPDATE, LOG_LVL_WARNING, peer->client_ip, port, "updating zone '%s/IN': update failed: it waited too long for its turn (SERVFAIL)", zn);
    }
  }
  tsig_received_at(0);
  if (p->udp) p->udp_frame = udp_late_frame(full, &p->udp_ipc, len, peer->client_ip, port, qname, qtype, qclass, p->has_edns, p->dnssec_ok, rrl_cfg, zone);
  else if (len > 0) submit_response_log(LOG_ACT_SENT, peer->client_ip, port, qname, qclass, qtype, (uint8_t)dns_response_rcode(res, (size_t)len), p->has_edns, p->dnssec_ok);
  else submit_unanswered_log(len, peer->client_ip, port, qname, qclass, qtype, p->has_edns, p->dnssec_ok);
  return len;
}

static void *update_thread(void *arg) {
  const int me = (int)(uintptr_t)arg;
  dns_thread_namef("kd-upd", (unsigned)me);
  async_ev_ring_use(ASYNC_IO_POOL_SIZE + me);
  rcu_reader_slot_t *const slot = &g_async_io_rcu_ctxs[ASYNC_IO_POOL_SIZE + me];
  uint8_t *const full = g_uq.res + (size_t)me * UPDATE_RES_SIZE;
  compress_ctx_t cc = {0};
  pthread_mutex_lock(&g_uq.lock);
  for (;;) {
    bool aside;
    update_place_t *const p = update_next(&aside);
    if (!p && aside) {
      struct timespec t;
      clock_gettime(CLOCK_REALTIME, &t);
      t.tv_nsec += UPDATE_ASIDE_MS * 1000000;
      if (t.tv_nsec >= 1000000000) {
        t.tv_nsec -= 1000000000;
        t.tv_sec++;
      }
      (void)pthread_cond_timedwait(&g_uq.cond, &g_uq.lock, &t);
      continue;
    }
    if (!p) {
      if (!g_uq.running) break;            /* (what still waits is of a zone that a thread works on: that one does it) */
      pthread_cond_wait(&g_uq.cond, &g_uq.lock);
      continue;
    }
    g_uq.zone[me] = p->zone;
    g_uq.busy[me] = true;
    g_uq.nrun++;
    pthread_mutex_unlock(&g_uq.lock);

    const bool late = dns_mono_ms() - p->since_ms >= UPDATE_QUEUE_WAIT_MS;
    rcu_slot_reader_enter(slot);
    long_work_t work = {0};
    queries_watch(&work);
    t_long_work = &work;
    bool expired = false;
    const int len = update_run(p, full, &cc, slot, late, &expired);
    t_long_work = NULL;
    if (len == DNS_UPDATE_HELD) {              /* (nothing was done and nobody is answered: back to the place it had) */
      rcu_slot_reader_exit(slot);
      pthread_mutex_lock(&g_uq.lock);
      g_uq.busy[me] = false;
      g_uq.nrun--;
      p->aside_until = dns_mono_ms() + UPDATE_ASIDE_MS;
      p->next = g_uq.wait;
      g_uq.wait = p;
      if (g_uq.end == &g_uq.wait) g_uq.end = &p->next;
      continue;
    }
    const server_config_t *const cfg = acquire_config_snapshot();
    const bool keep = len == DNS_NR_DROP || (cfg && cfg->tcp_connection_reuse);
    rcu_slot_reader_exit(slot);
    if (len > 0 && !p->udp) {
      const msg_peer_t *const peer = p->peer;
      write_dnstap_event(NULL, 2 /*AUTH_RESPONSE*/, full + sizeof(udp_ipc_t), (size_t)len, &peer->client_addr, peer->client_len, peer->has_server_addr ? &peer->server_addr : NULL, peer->has_server_addr, p->tls ? DNSTAP_PROTO_DOT : IPPROTO_TCP);
    }
    p->answer(p, full, len, keep);

    pthread_mutex_lock(&g_uq.lock);
    g_uq.busy[me] = false;                 /* (this thread looks for the next one itself: nobody has to be woken for the zone that is free now) */
    put_back(p);
    g_uq.nrun--;
    if (expired) g_uq.expired++;
    else g_uq.done++;
  }
  pthread_mutex_unlock(&g_uq.lock);
  return NULL;
}

bool update_queue_start(int n) {
  g_uq.threads = n < 1 ? 1 : n > UPDATE_THREADS_MAX ? UPDATE_THREADS_MAX : n;
  g_uq.res = aligned_alloc(64, (size_t)g_uq.threads * UPDATE_RES_SIZE);
  if (!g_uq.res) return false;
  for (int i = 0; i < g_uq.threads; i++)
    if (!async_ev_ring_make(ASYNC_IO_POOL_SIZE + i)) return false;
  g_uq.running = true;
  for (int i = 0; i < g_uq.threads; i++)
    if (pthread_create(&g_uq.tid[i], NULL, update_thread, (void *)(uintptr_t)i) != 0) return false;      /* (the Backend does not start) */
  return true;
}

void update_queue_stats(update_queue_stats_t *s) {
  pthread_mutex_lock(&g_uq.lock);
  *s = (update_queue_stats_t){g_uq.used - g_uq.nrun, g_uq.nrun, g_uq.done, g_uq.dropped, g_uq.expired};
  pthread_mutex_unlock(&g_uq.lock);
}

#ifdef KARIDNS_UNIT_TEST
void update_queue_stop(void) {
  pthread_mutex_lock(&g_uq.lock);
  g_uq.running = false;
  pthread_cond_broadcast(&g_uq.cond);
  pthread_mutex_unlock(&g_uq.lock);
  for (int i = 0; i < g_uq.threads; i++) pthread_join(g_uq.tid[i], NULL);
  free(g_uq.res);
  g_uq.res = NULL;
  g_uq.free = NULL;
  g_uq.fresh = 0;
}
#endif
