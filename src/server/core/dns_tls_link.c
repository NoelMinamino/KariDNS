/* dns_tls_link.c - see dns_tls_link.h */
#include "dns_tls_link.h"

#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include "dns_utils.h"

int g_tls_listen_fd[KARIDNS_TLS_LISTEN_MAX] = { [0 ... KARIDNS_TLS_LISTEN_MAX - 1] = -1 };
int g_tls_req_fd = -1;
tls_shm_t *g_tls_shm;

/* ---- the reload ---- */

static uint32_t g_reload_seq;              /* (the control thread's) */

void tls_reload_request(void) {
  if (g_tls_req_fd < 0) return;
  if (++g_reload_seq == 0) g_reload_seq = 1;
  (void)!write(g_tls_req_fd, &g_reload_seq, sizeof(g_reload_seq));     /* (full: requests wait there already; the last number is lost, not the reload) */
}

int tls_reload_wait(int ms) {
  if (g_tls_req_fd < 0 || !g_tls_shm) return 0;
  const int64_t end = dns_mono_ms() + ms;
  static const struct timespec nap = { 0, 5000000 };
  for (;;) {
    if ((int32_t)(atomic_load_explicit(&g_tls_shm->set_seq, memory_order_acquire) - g_reload_seq) >= 0) return (int)(atomic_load_explicit(&g_tls_shm->set_refused, memory_order_relaxed) & 0xff);
    if (dns_mono_ms() >= end) return -1;
    if (atomic_load_explicit(&g_tls_shm->pid, memory_order_relaxed) == 0) return -2;
    nanosleep(&nap, NULL);
  }
}

/* ---- the counters ---- */

size_t tls_format_stats(char *buf, size_t cap) {
  const tls_shm_t *t = g_tls_shm;
  int n;
  if (!t) {
    n = snprintf(buf, cap, "tls.enabled=0\n");
  } else {
#define V(f) ((unsigned long long)atomic_load_explicit(&t->f, memory_order_relaxed))
    n = snprintf(buf, cap,
                 "tls.enabled=1\ntls.running=%d\ntls.active=%llu\ntls.accepted=%llu\ntls.refused=%llu\ntls.handshakes=%llu\ntls.handshake_errors=%llu\n"
                 "tls.memory_closes=%llu\ntls.reloads=%llu\ntls.reload_errors=%llu\ntls.starts=%llu\ntls.listeners_down=%d\n"
                 "tls.late_wakes=%llu\ntls.unanswered=%llu\ntls.late_answers=%llu\ntls.link_broken=%llu\ntls.channel_full=%llu\ntls.updates_refused=%llu\n",
                 V(pid) != 0, V(active), V(accepted), V(refused), V(handshakes), V(handshake_errors), V(memory_closes), V(reloads), V(reload_errors), V(starts),
                 __builtin_popcount(atomic_load_explicit(&t->listeners_down, memory_order_relaxed)),
                 V(late_wakes), V(unanswered), V(late_answers), V(link_broken), V(channel_full), V(updates_refused));
#undef V
  }
  return snprintf_len(n, cap);
}
