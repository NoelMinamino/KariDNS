/* dns_tls_link.c - see dns_tls_link.h */
#include "dns_tls_link.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/mman.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include "dns_log.h"
#include "dns_utils.h"

int g_tls_listen_fd[KARIDNS_TLS_LISTEN_MAX] = { [0 ... KARIDNS_TLS_LISTEN_MAX - 1] = -1 };
listen_addr_t g_tls_listen_addr[KARIDNS_TLS_LISTEN_MAX];
uint32_t g_tls_max_clients;
tls_end_t g_tls_srv = { .what = "DNS over TLS", .size = sizeof(tls_link_mem_t), .n = TLS_XFER_CHANNELS, .ctl_fd = -1, .req_fd = -1 };
tls_end_t g_tls_cli = { .what = "TLS towards primaries and NOTIFY targets", .size = sizeof(tls_peer_mem_t), .n = TLS_PEER_PLACES, .ctl_fd = -1, .req_fd = -1 };
static tls_end_t *const k_ends[] = { &g_tls_srv, &g_tls_cli };
#define ENDS (sizeof(k_ends) / sizeof(k_ends[0]))
_Atomic int g_tls_listen_closed;
_Atomic int g_tls_transfers;

uint32_t tls_channels_for(long long left, uint32_t most) {
  const long long each = TLS_BACKEND_FDS(1) - TLS_BACKEND_FDS(0), n = (left - TLS_BACKEND_FDS(0)) / each;
  return left < 0 || n > (long long)most ? most : n > 0 ? (uint32_t)n : 0;
}

static void request(const tls_end_t *e, uint32_t type, uint32_t a, uint32_t b) {
  const tls_req_msg_t q = { type, a, b };
  if (e->req_fd >= 0) (void)!write(e->req_fd, &q, sizeof(q));      /* (whole or not at all, also with several writers: it is shorter than PIPE_BUF) */
}

/* ---- the link ---- */

/* The descriptors are what the manager meant to send, and get no more rights than that: looked at first, because with PROC_TRAPCAP the first use without the right ends the process */
static bool link_fds_ok(const int *fd, int n) {
  cap_rights_t want[TLS_LINK_FDS_MAX], have;
  cap_rights_init(&want[TLS_LINK_MEM], CAP_MMAP_RW);
  cap_rights_init(&want[TLS_LINK_BELL], CAP_EVENT);
  cap_rights_init(&want[TLS_LINK_PEER_BELL], CAP_WRITE);
  cap_rights_init(&want[TLS_LINK_CHAN], CAP_SEND);
  for (int i = TLS_LINK_XBELL; i < n; i++) cap_rights_init(&want[i], CAP_EVENT);
  for (int i = 0; i < n; i++) {
    if (cap_rights_get(fd[i], &have) != 0) {
      if (errno == ENOSYS) continue;       /* (a kernel without Capsicum) */
      return false;
    }
    if (!cap_rights_contains(&have, &want[i]) || cap_rights_limit(fd[i], &want[i]) != 0) return false;
  }
  return true;
}

static void link_free(tls_link_t *l) {
  if (l->map) (void)munmap(l->map, l->size);
  l->map = NULL;
  for (int i = 0; i < TLS_LINK_FDS_MAX; i++) {
    if (l->fd[i] >= 0) close(l->fd[i]);
    l->fd[i] = -1;
  }
  atomic_store_explicit(&l->used, false, memory_order_release);      /* (the acquire is in link_new()) */
}

/* A place for the next link, which nobody can find yet: its `users` is 0.  NULL: none is free */
static tls_link_t *link_new(tls_end_t *e, uint32_t epoch) {
  for (int i = 0; i <= TLS_OLD_LINKS; i++) {
    tls_link_t *const l = &e->link[i];
    if (atomic_load_explicit(&l->used, memory_order_acquire)) continue;
    atomic_store_explicit(&l->used, true, memory_order_relaxed);
    atomic_store_explicit(&l->gone, true, memory_order_relaxed);      /* (nobody gets it by tls_link_try() before tls_peers_link()) */
    atomic_store_explicit(&l->bad, TLS_OK, memory_order_relaxed);
    l->epoch = epoch;
    l->map = NULL;
    l->size = e->size;
    return l;
  }
  return NULL;
}

tls_link_t *tls_link_get(tls_link_t *l) {
  atomic_fetch_add_explicit(&l->users, 1, memory_order_relaxed);
  return l;
}

bool tls_link_try(tls_link_t *l) {
  unsigned n = atomic_load_explicit(&l->users, memory_order_relaxed);
  /* never from 0: then the last one is closing it, or the place waits for its next link.  acquire: with the release in tls_link_recv() what is in it is there */
  while (n > 0) {
    if (!atomic_compare_exchange_weak_explicit(&l->users, &n, n + 1, memory_order_acquire, memory_order_relaxed)) continue;
    if (!atomic_load_explicit(&l->gone, memory_order_acquire)) return true;
    tls_link_put(l);
    return false;
  }
  return false;
}

void tls_link_put(tls_link_t *l) {
  /* acq_rel: whatever the others did with the link comes before the end of it */
  if (l && atomic_fetch_sub_explicit(&l->users, 1, memory_order_acq_rel) == 1) link_free(l);
}

int tls_link_recv(tls_end_t *e, tls_link_t **out, uint32_t *epoch) {
  tls_ctl_msg_t m;
  int fd[TLS_LINK_FDS_MAX];
  const int n = tls_recv_fds(e->ctl_fd, &m, sizeof(m), fd, TLS_LINK_FDS_MAX);
  if (n == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) return -1;
  if (n < 0) {                             /* (EMFILE, ENFILE, ENOBUFS: the kernel has thrown the message away) */
    if (n == -2) errno = EBADMSG;
    syslog(LOG_ERR, "[TLS] (tls.link.lost) a message about karidns-tls was lost: %m.  No %s until this works; karidns-tls is started again and tried anew", e->what);
    return 0;
  }
  if (m.magic == TLS_CTL_MAGIC && m.type == TLS_CTL_DOWN && n == 0) {
    *epoch = m.epoch;
    return TLS_CTL_DOWN;
  }
  if (m.magic == TLS_CTL_MAGIC && m.type == TLS_CTL_LISTENER && e == &g_tls_srv && n == 1 && m.epoch < KARIDNS_TLS_LISTEN_MAX && g_tls_listen_fd[m.epoch] == -1) {
    *epoch = m.epoch;
    g_tls_listen_fd[m.epoch] = fd[0];
    atomic_fetch_sub_explicit(&g_tls_listen_closed, 1, memory_order_relaxed);
    request(e, TLS_REQ_LISTENER, m.epoch, 0);
    return TLS_CTL_LISTENER;
  }
  const bool link = m.magic == TLS_CTL_MAGIC && m.type == TLS_CTL_LINK && n == TLS_LINK_XBELL + (int)e->n && m.epoch != 0;
  tls_link_t *const l = link ? link_new(e, m.epoch) : NULL;
  if (!l) {
    for (int i = 0; i < n; i++) close(fd[i]);
    if (link) syslog(LOG_ERR, "[TLS] (tls.link.lost) the link to karidns-tls is not taken: zone transfers over %d older ones have not ended yet.  No %s until they have; karidns-tls is started again and tried anew", TLS_OLD_LINKS, e->what);
    else syslog(LOG_ERR, "[TLS] (tls.link.lost) a message about karidns-tls cannot be used (type %u, %d descriptors).  No %s until this works; karidns-tls is started again and tried anew", m.type, n, e->what);
    return 0;
  }
  for (int i = 0; i < TLS_LINK_FDS_MAX; i++) l->fd[i] = i < n ? fd[i] : -1;
  void *const p = link_fds_ok(l->fd, n) ? mmap(NULL, l->size, PROT_READ | PROT_WRITE, MAP_SHARED, l->fd[TLS_LINK_MEM], 0) : MAP_FAILED;
  if (p == MAP_FAILED) {
    syslog(LOG_ERR, "[TLS] (tls.link.lost) the link to karidns-tls cannot be used: %m.  No %s until this works; karidns-tls is started again and tried anew", e->what);
    link_free(l);
    return 0;
  }
  l->map = p;
  close(l->fd[TLS_LINK_MEM]);
  l->fd[TLS_LINK_MEM] = -1;
  atomic_store_explicit(&l->users, 1, memory_order_release);
  *out = l;
  return TLS_CTL_LINK;
}

void tls_off(tls_end_t *e, const char *why) {
  atomic_store_explicit(&e->off, true, memory_order_relaxed);
  if (e == &g_tls_cli) {
    syslog(LOG_CRIT, "[TLS] (tls.off) the server runs without TLS towards primaries and NOTIFY targets after the crash: %s.  Zones whose primaries have a `tls` are not refreshed (never over clear text); "
           "restart the server when that is repaired", why);
    return;
  }
  syslog(LOG_CRIT, "[TLS] (tls.off) the server runs without DNS over TLS after the crash: %s.  UDP and TCP are there; restart the server when that is repaired", why);
  for (int i = 0; i < KARIDNS_TLS_LISTEN_MAX; i++) {
    if (g_tls_listen_fd[i] >= 0) close(g_tls_listen_fd[i]);
    g_tls_listen_fd[i] = -1;
  }
  request(e, TLS_REQ_OFF, 0, 0);
}

bool tls_off_all(const char *why) {
  bool any = false;
  for (size_t i = 0; i < ENDS; i++) {
    if (!k_ends[i]->wanted) continue;
    if (!k_ends[i]->may_miss) return false;
    any = true;
  }
  for (size_t i = 0; i < ENDS; i++)
    if (k_ends[i]->wanted) tls_off(k_ends[i], why);
  return any;
}

void tls_link_bad(const tls_end_t *e, uint32_t epoch, tls_broken_t why) { request(e, TLS_REQ_BAD, epoch, (uint32_t)why); }

/* ---- clients ---- */

int tls_accept(int fd, struct sockaddr_storage *peer, socklen_t *len) {
  *len = sizeof(*peer);
  memset(peer, 0, sizeof(*peer));
  return accept4(fd, (struct sockaddr *)peer, len, SOCK_NONBLOCK | SOCK_CLOEXEC);
}

bool tls_pass_socket(int chan, const void *m, size_t len, int fd) {
  struct iovec iov = { (void *)(uintptr_t)m, len };
  union {
    struct cmsghdr h;
    char buf[CMSG_SPACE(sizeof(int))];
  } u;
  memset(&u, 0, sizeof(u));
  u.h.cmsg_level = SOL_SOCKET;
  u.h.cmsg_type = SCM_RIGHTS;
  u.h.cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(&u.h), &fd, sizeof(fd));
  const struct msghdr h = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.buf, .msg_controllen = sizeof(u.buf) };
  ssize_t n;
  do {
    n = sendmsg(chan, &h, MSG_DONTWAIT | MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  return n == (ssize_t)len;
}

/* ---- the reload ---- */

static uint32_t g_reload_seq;              /* (the control thread's) */

/* The one number is that of both processes: what the clients of the listeners are compared with is that of the server role */
uint32_t tls_reload_request(void) {
  if (g_tls_srv.req_fd < 0 && g_tls_cli.req_fd < 0) return 0;
  if (++g_reload_seq == 0) g_reload_seq = 1;
  for (size_t i = 0; i < ENDS; i++) request(k_ends[i], TLS_REQ_RELOAD, g_reload_seq, 0);      /* (full: tls_reload_again()) */
  return g_reload_seq;
}

static bool reload_answered(const tls_end_t *e) {
  return e->req_fd < 0 || !e->shm || (int32_t)(atomic_load_explicit(&e->shm->set_seq, memory_order_acquire) - g_reload_seq) >= 0;
}

void tls_reload_again(void) {
  for (size_t i = 0; i < ENDS; i++)
    if (!reload_answered(k_ends[i])) request(k_ends[i], TLS_REQ_RELOAD, g_reload_seq, 0);
}

int tls_reload_wait(int ms) {
  const int64_t end = dns_mono_ms() + ms;
  static const struct timespec nap = { 0, 5000000 };
  int refused = 0;
  for (size_t i = 0; i < ENDS; i++) {
    const tls_end_t *const e = k_ends[i];
    while (!reload_answered(e)) {
      if (dns_mono_ms() >= end) return -1;
      if (atomic_load_explicit(&e->shm->pid, memory_order_relaxed) == 0) return -2;
      nanosleep(&nap, NULL);
    }
    if (e->req_fd >= 0 && e->shm) refused += (int)(atomic_load_explicit(&e->shm->set_refused, memory_order_relaxed) & 0xff);
  }
  return refused;
}

/* ---- the counters ---- */

size_t tls_format_stats(char *buf, size_t cap, uint64_t queries) {
  const tls_shm_t *t = g_tls_srv.shm;
  int n;
  if (!t || atomic_load_explicit(&g_tls_srv.off, memory_order_relaxed)) {
    n = snprintf(buf, cap, "tls.enabled=0\n%s", atomic_load_explicit(&g_tls_srv.off, memory_order_relaxed) ? "tls.off=1\n" : "");
  } else {
#define V(f) ((unsigned long long)atomic_load_explicit(&t->f, memory_order_relaxed))
    n = snprintf(buf, cap,
                 "tls.enabled=1\ntls.running=%d\ntls.active=%llu\ntls.accepted=%llu\ntls.refused=%llu\ntls.handshakes=%llu\ntls.handshake_errors=%llu\n"
                 "tls.memory_closes=%llu\ntls.reloads=%llu\ntls.reload_errors=%llu\ntls.starts=%llu\ntls.listeners_down=%d\ntls.listeners_closed=%d\n"
                 "tls.late_wakes=%llu\ntls.unanswered=%llu\ntls.late_answers=%llu\ntls.link_broken=%llu\ntls.channel_full=%llu\ntls.updates_refused=%llu\n"
                 "tls.queries=%llu\ntls.down_why=%llu\ntls.down_detail=%llu\ntls.handshakes_delayed=%llu\ntls.handshake_cpu_ms=%llu\ntls.transfers=%d\n",
                 V(pid) != 0, V(active), V(accepted), V(refused), V(handshakes), V(handshake_errors), V(memory_closes), V(reloads), V(reload_errors), V(starts),
                 __builtin_popcount(atomic_load_explicit(&t->listeners_down, memory_order_relaxed)), atomic_load_explicit(&g_tls_listen_closed, memory_order_relaxed),
                 V(late_wakes), V(unanswered), V(late_answers), V(link_broken), V(channel_full), V(updates_refused), (unsigned long long)queries, V(down_why), V(down_detail),
                 V(handshakes_delayed), V(handshake_cpu_us) / 1000, atomic_load_explicit(&g_tls_transfers, memory_order_relaxed));
  }
  const size_t o = snprintf_len(n, cap);
  t = g_tls_cli.wanted ? g_tls_cli.shm : NULL;           /* (--role client: towards primaries and NOTIFY targets) */
  if (!t) return o;
  if (atomic_load_explicit(&g_tls_cli.off, memory_order_relaxed)) n = snprintf(buf + o, cap - o, "tls.peers.off=1\n");
  else
    n = snprintf(buf + o, cap - o,
                 "tls.peers.enabled=1\ntls.peers.running=%d\ntls.peers.active=%llu\ntls.peers.handshakes=%llu\ntls.peers.handshake_errors=%llu\ntls.peers.reloads=%llu\ntls.peers.reload_errors=%llu\n"
                 "tls.peers.starts=%llu\ntls.peers.unusable=%d\ntls.peers.link_broken=%llu\ntls.peers.down_why=%llu\ntls.peers.down_detail=%llu\n",
                 V(pid) != 0, V(active), V(handshakes), V(handshake_errors), V(reloads), V(reload_errors), V(starts), __builtin_popcount(atomic_load_explicit(&t->listeners_down, memory_order_relaxed)),
                 V(link_broken), V(down_why), V(down_detail));
#undef V
  return o + snprintf_len(n, cap - o);
}
