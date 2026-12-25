/* 0.8: the queue of the dynamic updates and its threads (dns_update_queue.h) */
#include "dns_update_queue.h"

#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "dns_dnstap.h"
#include "dns_dynamic_update.h"
#include "dns_epoch_rcu.h"
#include "dns_log.h"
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
  update_place_t *free, *wait;             /* oldest first */
  uint32_t zone[UPDATE_THREADS_MAX];       /* what thread i works on */
  bool busy[UPDATE_THREADS_MAX];
  int threads;
  bool running;
  uint8_t *res;                            /* UPDATE_RES_SIZE octets for each thread */
  update_place_t place[UPDATE_PLACES];
  pthread_t tid[UPDATE_THREADS_MAX];
} g_uq = {.lock = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER};
static _Atomic uint64_t g_uq_dropped;

update_place_t *update_place(const char *qname, const char *client_ip, int client_port) {
  pthread_mutex_lock(&g_uq.lock);
  update_place_t *const p = g_uq.free;
  if (p) g_uq.free = p->next;
  pthread_mutex_unlock(&g_uq.lock);
  if (!p) {
    atomic_fetch_add_explicit(&g_uq_dropped, 1, memory_order_relaxed);
    char zn[DNS_NAME_TEXT_SIZE];
    logev_name_text(qname, zn, sizeof(zn));
    logev_post(LOGC_UPDATE, LOG_LVL_WARNING, client_ip, client_port, "updating zone '%s/IN': update failed: too many DNS UPDATEs queued (dropped)", zn);
    return NULL;
  }
  memset(p, 0, offsetof(update_place_t, udp_msg));
  p->zone = dns_name_hash_ci(qname);
  return p;
}

void update_queue(update_place_t *p) {
  p->next = NULL;
  p->since_ms = dns_mono_ms();
  p->at = time(NULL);
  pthread_mutex_lock(&g_uq.lock);
  update_place_t **end = &g_uq.wait;
  while (*end) end = &(*end)->next;
  *end = p;
  pthread_cond_signal(&g_uq.cond);
  pthread_mutex_unlock(&g_uq.lock);
}

/* The oldest one whose zone no thread works on.  With the lock */
static update_place_t *update_next(void) {
  for (update_place_t **at = &g_uq.wait; *at; at = &(*at)->next) {
    update_place_t *const p = *at;
    bool busy = false;
    for (int i = 0; i < g_uq.threads; i++) busy |= g_uq.busy[i] && g_uq.zone[i] == p->zone;
    if (busy) continue;
    *at = p->next;
    return p;
  }
  return NULL;
}

/* Does it.  Every check is made again: the configuration, the zone and its keys may be others than when it came.  The signature is held against the clock of its arrival */
static int update_run(update_place_t *p, uint8_t *full, compress_ctx_t *cc, bool late) {
  uint8_t *const res = full + sizeof(udp_ipc_t);
  const rate_limit_config_t *rrl_cfg = NULL;
  char qname[DNS_NAME_TEXT_SIZE];
  qname[0] = '\0';
  uint16_t qtype = 0, qclass = 1;
  size_t question_end = DNS_HEADER_SIZE;
  parse_query_question_fast(p->msg, p->len, qname, sizeof(qname), &qtype, &qclass, &question_end);
  const msg_peer_t *const peer = p->peer;
  query_set_client_addr(&peer->client_addr);
  query_set_local_addr(peer->has_server_addr ? &peer->server_addr : NULL);
  tsig_received_at(p->at);
  if (late) update_elsewhere(true);        /* (the answer that says that it was not done, signed as any other) */
  const int len = process_dns_query_cap(p->msg, p->len, res, p->udp ? UDP_DEFAULT_MAX_RES_LEN : UDP_IPC_PAYLOAD_MAX, p->udp ? UDP_IPC_PAYLOAD_MAX : 0, qname, qtype, peer->client_ip, cc, !p->udp,
                                        p->udp ? &rrl_cfg : NULL, acquire_zone_snapshot());
  const int port = query_client_port();
  if (late) {
    update_elsewhere(false);
    if (update_passed()) {
      char zn[DNS_NAME_TEXT_SIZE];
      logev_name_text(qname, zn, sizeof(zn));
      logev_post(LOGC_UPDATE, LOG_LVL_WARNING, peer->client_ip, port, "updating zone '%s/IN': update failed: it waited too long for its turn (SERVFAIL)", zn);
    }
  }
  tsig_received_at(0);
  if (p->udp) p->udp_frame = udp_late_frame(full, &p->udp_ipc, len, peer->client_ip, port, qname, qtype, qclass, p->has_edns, p->dnssec_ok, rrl_cfg);
  else if (len > 0) submit_response_log(LOG_ACT_SENT, peer->client_ip, port, qname, qclass, qtype, res[3] & 0x0F, p->has_edns, p->dnssec_ok);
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
    update_place_t *const p = update_next();
    if (!p) {
      if (!g_uq.running && !g_uq.wait) break;
      pthread_cond_wait(&g_uq.cond, &g_uq.lock);
      continue;
    }
    g_uq.zone[me] = p->zone;
    g_uq.busy[me] = true;
    pthread_mutex_unlock(&g_uq.lock);

    const bool late = dns_mono_ms() - p->since_ms >= UPDATE_QUEUE_WAIT_MS;
    rcu_slot_reader_enter(slot);
    const int len = update_run(p, full, &cc, late);
    const server_config_t *const cfg = acquire_config_snapshot();
    const bool keep = len == DNS_NR_DROP || (cfg && cfg->tcp_connection_reuse);
    rcu_slot_reader_exit(slot);
    if (len > 0 && !p->udp) {
      const msg_peer_t *const peer = p->peer;
      write_dnstap_event(NULL, 2 /*AUTH_RESPONSE*/, full + sizeof(udp_ipc_t), (size_t)len, &peer->client_addr, peer->client_len, peer->has_server_addr ? &peer->server_addr : NULL, peer->has_server_addr, IPPROTO_TCP);
    }
    p->answer(p, full, len, keep);

    pthread_mutex_lock(&g_uq.lock);
    g_uq.busy[me] = false;                 /* (this thread looks for the next one itself: nobody has to be woken for the zone that is free now) */
    p->next = g_uq.free;
    g_uq.free = p;
  }
  pthread_cond_broadcast(&g_uq.cond);
  pthread_mutex_unlock(&g_uq.lock);
  return NULL;
}

bool update_queue_start(int n) {
  g_uq.threads = n < 1 ? 1 : n > UPDATE_THREADS_MAX ? UPDATE_THREADS_MAX : n;
  g_uq.res = aligned_alloc(64, (size_t)g_uq.threads * UPDATE_RES_SIZE);
  if (!g_uq.res) return false;
  for (int i = 0; i < g_uq.threads; i++)
    if (!async_ev_ring_make(ASYNC_IO_POOL_SIZE + i)) return false;
  g_uq.free = NULL;
  for (int i = UPDATE_PLACES; i-- > 0;) {
    g_uq.place[i].next = g_uq.free;
    g_uq.free = &g_uq.place[i];
  }
  g_uq.running = true;
  for (int i = 0; i < g_uq.threads; i++)
    if (pthread_create(&g_uq.tid[i], NULL, update_thread, (void *)(uintptr_t)i) != 0) return false;      /* (the Backend does not start) */
  return true;
}

#ifdef KARIDNS_UNIT_TEST
uint64_t update_queue_dropped(void) { return atomic_load_explicit(&g_uq_dropped, memory_order_relaxed); }

void update_queue_stop(void) {
  pthread_mutex_lock(&g_uq.lock);
  g_uq.running = false;
  pthread_cond_broadcast(&g_uq.cond);
  pthread_mutex_unlock(&g_uq.lock);
  for (int i = 0; i < g_uq.threads; i++) pthread_join(g_uq.tid[i], NULL);
  free(g_uq.res);
  g_uq.res = NULL;
  g_uq.free = NULL;
}
#endif
