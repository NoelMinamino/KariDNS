/*
 * test_tls_proxy.c - karidns-tls (0.8 A3): src/tls/tls_proxy.c and karidns_tls.c with real TLS clients (OpenSSL) on loopback sockets.
 *
 * The Backend is played by a thread with the real code of its side of the link (dns_tls_conn.c): it accepts, hands the sockets over the channel, and answers by a policy that the test sets
 * (at once, late and in another order, with large answers, not at all, with a close).  The rules of the link are test_tls_link.c, its bells test_tls_bell.c, the manager's side test_tls.c;
 * the whole server with dag and dig is run_dot_test.sh.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "dns_tls_conn.h"
#include "dns_tls_xfer.h"
#include "tls_msg.h"
#include "tls_proxy.h"
#include "tls_ring.h"
#include "tls_share.h"
#include "test_fork.h"
#include "tls_test_certs.h"

/* karidns_tls.c, whose main() is not in this binary */
bool tls_warm_up(void);
int tls_arg_num(const char *s, int min, int max);
int tls_parse_args(int argc, char **argv, tls_proxy_cfg_t *c, uint32_t *places);

static int g_checks, g_fails;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fails++; printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #c); } } while (0)

static int64_t ms_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static int64_t us_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}
#define WAIT_FOR(cond, ms) ({ const int64_t end_ = ms_now() + (ms); bool ok_; while (!(ok_ = (cond)) && ms_now() < end_) usleep(2000); ok_; })

static int open_fds(void) {
  int n = 0;
  for (int fd = 0; fd < 1000; fd++) n += fcntl(fd, F_GETFD) >= 0;
  return n;
}

/* ==== the Backend ==== */

#define SLOTS 24
#define HELD 64
enum { ECHO = 0, HOLD, NONE, CLOSE, XFER, RAW };

typedef struct rig rig_t;
typedef struct {                           /* a zone transfer: the thread of its channel */
  rig_t *r;
  tls_xout_t *x;
  pthread_t th;
  bool there;
  uint16_t id;                             /* of its first message; they count up */
  unsigned n, size;
  bool whole;
} xfer_t;

struct rig {
  tls_proxy_t *p;
  pid_t pid;                               /* karidns-tls as a process of its own (g_free_fds); 0: a thread */
  pthread_t proxy, backend;
  int cert[2], chan[2], bell_b, bell_t, xbell[TLS_XFER_CHANNELS], xkq[TLS_XFER_CHANNELS];
  tls_link_mem_t *mem;
  tls_shm_t shm;
  int lfd, kq;
  uint16_t port;
  tls_back_t b;                            /* the thread's */
  tls_slot_t slot[SLOTS];
  tls_query_t held[HELD];
  uint16_t held_id[HELD];
  int nheld;
  tls_xfers_t x;
  xfer_t xfer[TLS_XFER_CHANNELS];
  uint32_t xtick;
  /* what the test says */
  _Atomic unsigned xmsgs, xsize;           /* of the next transfers */
  _Atomic bool xcut;                       /* they end without being complete */
  _Atomic int raw;                         /* RAW: what a Backend that has been taken over does with a channel */
  _Atomic int mode;
  _Atomic unsigned size;                   /* of an answer, 0: that of the query */
  _Atomic unsigned listener;               /* of the next connections */
  _Atomic bool release, no_socket, poison, stop;
  _Atomic bool close_last;                 /* the connection of the last query of 40 octets is to end */
  tls_query_t last;
  /* what was seen */
  _Atomic unsigned queries, taken, closed[TLS_WHY_N], waiting;
  _Atomic uint32_t version, flags, set;    /* of the connection of the last query */
  _Atomic unsigned xended[2];              /* transfers whose thread has ended: cut, and complete */
  _Atomic unsigned xbegun, xlast;          /* transfers whose thread was started, and the channel of the last one */
};

static void answer(rig_t *r, const tls_query_t *q, uint16_t id) {
  static uint8_t a[TLS_FRAME_MAX];
  unsigned n = atomic_load(&r->size);
  if (n < 12) n = 12;
  for (unsigned i = 0; i < n; i++) a[i] = (uint8_t)(id + i);
  a[0] = (uint8_t)(id >> 8);
  a[1] = (uint8_t)id;
  if (!tls_back_end(&r->b, q, a, n)) abort();      /* (its room was looked at) */
}

static void *xfer_thread(void *arg) {
  xfer_t *const t = arg;
  uint8_t *const m = malloc(TLS_FRAME_MAX);
  bool ok = m != NULL;
  for (unsigned k = 0; ok && k < t->n; k++) {
    const uint16_t id = (uint16_t)(t->id + k);
    for (unsigned i = 0; i < t->size; i++) m[i] = (uint8_t)(id + i);
    m[0] = (uint8_t)(id >> 8);
    m[1] = (uint8_t)id;
    ok = tls_x_send(t->x, m, t->size);
  }
  free(m);
  ok = ok && t->whole;
  tls_x_finish(t->x, ok);
  atomic_fetch_add(&t->r->xended[ok], 1);
  tls_x_gone(t->x);
  return NULL;
}

static void backend_xfer(rig_t *r, const tls_query_t *q, uint16_t id) {
  const int i = tls_xfers_free(&r->x);
  if (i < 0) abort();
  xfer_t *const t = &r->xfer[i];
  if (t->there) pthread_join(t->th, NULL);
  tls_xout_t *const x = tls_xfers_take(&r->x, i, q->slot, q->gen);
  tls_x_limits(x, 0, 0, ms_now());
  tls_sleeper_init(&x->sleeper, r->xkq[i], r->xbell[i], &x->m->wait.v, &r->shm.late_wakes);
  x->t_wait = &r->mem->t_wait.v;
  x->t_bell = r->bell_t;
  *t = (xfer_t){ .r = r, .x = x, .there = true, .id = id, .n = atomic_load(&r->xmsgs), .size = atomic_load(&r->xsize), .whole = !atomic_load(&r->xcut) };
  if (pthread_create(&t->th, NULL, xfer_thread, t) != 0 || tls_back_xfer(&r->b, q, (uint32_t)i, x->use) != 1) abort();
  tls_xfers_named(&r->x, i);
  atomic_store(&r->xlast, (unsigned)i);
  atomic_fetch_add(&r->xbegun, 1);
}

/* A Backend that has been taken over: it names a channel, with no thread behind it, and puts there what it likes */
enum { R_EMPTY = 0, R_UNREAD, R_RUNNING_MARK, R_OLD_MARK, R_POSITION, R_FRAME, R_TWICE, R_MARK, R_KIND, R_OTHER_USE, R_N };
static void backend_raw(rig_t *r, const tls_query_t *q) {
  static uint8_t m[60000];
  tls_xmem_t *const c = &r->mem->x[5];
  const int how = atomic_load(&r->raw);
  tls_ring_t w;
  tls_frame_t f = { .type = TLS_F_DATA, .slot = 5, .gen = how == R_OTHER_USE ? 78 : 77, .len = sizeof(m) };
  const struct iovec v = { m, sizeof(m) };
  const int n = how == R_UNREAD ? 4 : how == R_OTHER_USE ? 1 : 0;
  /* (a transfer that had this channel before is over, and may not have been looked at since: tls_xfers_tick() would take the words that are cleared here for its own, and the link for broken) */
  if (atomic_load(&r->x.x[5].runs)) abort();
  r->x.x[5].named = false;
  memset(c, 0, 4096);
  tls_ring_x_writer(&w, c, TLS_X_CAP);
  for (int i = 0; i < n; i++)
    if (tls_ring_put(&w, &f, &v, 1) != 1) abort();
  if (how == R_POSITION) atomic_store(&c->tail.v, TLS_X_CAP * 3 + 8);
  if (how == R_FRAME) atomic_store(&c->tail.v, 4096);
  if (how == R_MARK) atomic_store(&c->end.v, tls_x_end(77, TLS_X_COMPLETE, 64));
  if (how == R_KIND) atomic_store(&c->end.v, tls_x_end(77, 9, 0));
  if (how == R_RUNNING_MARK) atomic_store(&c->end.v, tls_x_end(77, TLS_X_RUNS, 12345));
  if (how == R_OLD_MARK) atomic_store(&c->end.v, tls_x_end(76, TLS_X_ABORTED, 0));      /* (of a use that is over) */
  if (tls_back_xfer(&r->b, q, 5, 77) != 1) abort();
  if (how == R_TWICE) {                    /* the same channel for the next query of this connection too */
    tls_query_t o = *q;
    if (r->nheld == 0) abort();
    o = r->held[--r->nheld];
    if (tls_back_xfer(&r->b, &o, 5, 78) != 1) abort();
  }
}

static void backend_accept(rig_t *r) {
  int s;
  while ((s = accept4(r->lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC)) >= 0) {
    struct {
      tls_open_msg_t m;
    } d;
    const int slot = tls_back_open(&r->b, atomic_load(&r->listener), &d.m);
    if (slot >= 0) {
      struct iovec iov = { &d.m, sizeof(d.m) };
      union { struct cmsghdr h; char c[CMSG_SPACE(sizeof(int))]; } u;
      memset(&u, 0, sizeof(u));
      struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.c, .msg_controllen = sizeof(u.c) };
      u.h.cmsg_level = SOL_SOCKET;
      u.h.cmsg_type = SCM_RIGHTS;
      u.h.cmsg_len = CMSG_LEN(sizeof(int));
      memcpy(CMSG_DATA(&u.h), &s, sizeof(int));
      if (atomic_load(&r->no_socket)) {      /* (what a full table of descriptors looks like at the other end) */
        mh.msg_control = NULL;
        mh.msg_controllen = 0;
      }
      if (sendmsg(r->chan[0], &mh, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)sizeof(d.m)) atomic_fetch_add(&r->taken, 1);
      else tls_back_unopen(&r->b, (uint32_t)slot);
    }
    close(s);
  }
}

static void backend_query(rig_t *r, const tls_back_got_t *e, const uint8_t *msg) {
  const uint16_t id = e->len >= 2 ? (uint16_t)(msg[0] << 8 | msg[1]) : 0;
  atomic_store(&r->version, r->slot[e->q.slot].version);
  atomic_store(&r->flags, r->slot[e->q.slot].flags);
  atomic_store(&r->set, r->slot[e->q.slot].set);
  if (e->len == 40) r->last = e->q;
  switch (e->len < 12 ? CLOSE : atomic_load(&r->mode)) {
    case HOLD:
      if (r->nheld == HELD) abort();
      r->held_id[r->nheld] = id;
      r->held[r->nheld++] = e->q;
      atomic_store(&r->waiting, (unsigned)r->nheld);
      break;
    case NONE: (void)tls_back_end(&r->b, &e->q, NULL, 0); break;
    case CLOSE: tls_back_close(&r->b, e->q.slot, e->q.gen); break;
    case XFER: backend_xfer(r, &e->q, id); break;
    case RAW: backend_raw(r, &e->q); break;
    default: answer(r, &e->q, id);
  }
  atomic_fetch_add(&r->queries, 1);
}

static void *backend_thread(void *arg) {
  rig_t *const r = arg;
  static uint8_t buf[TLS_FRAME_MAX];
  tls_sleeper_t sl;
  struct kevent ev[8];
  tls_sleeper_init(&sl, r->kq, r->bell_b, &r->mem->b_wait.v, &r->shm.late_wakes);
  while (!atomic_load(&r->stop)) {
    tls_back_got_t e;
    tls_back_event_t t;
    (void)tls_back_tick(&r->b, ms_now());
    if (r->xtick != r->b.tick) {
      r->xtick = r->b.tick;
      const tls_broken_t bad = tls_xfers_tick(&r->x, r->xtick);
      if (bad != TLS_OK) tls_back_break(&r->b, bad);
    }
    while ((t = tls_back_next(&r->b, &e, buf)) > TLS_B_FULL) {
      if (t == TLS_B_QUERY) backend_query(r, &e, buf);
      if (t != TLS_B_CLOSED) continue;
      tls_xfers_closed(&r->x, e.q.slot, e.q.gen);
      atomic_fetch_add(&r->closed[e.why < TLS_WHY_N ? e.why : 0], 1);
    }
    if (atomic_load(&r->release)) {          /* newest first */
      while (r->nheld > 0 && tls_back_room(&r->b)) {
        r->nheld--;
        answer(r, &r->held[r->nheld], r->held_id[r->nheld]);
      }
      if (r->nheld == 0) atomic_store(&r->release, false);
      atomic_store(&r->waiting, (unsigned)r->nheld);
    }
    if (atomic_exchange(&r->poison, false)) atomic_store(&r->mem->a_tail.v, 0xfffffff0u);
    if (atomic_exchange(&r->close_last, false)) tls_back_close(&r->b, r->last.slot, r->last.gen);
    if (r->b.broken) break;                  /* (the test looks at it after the join) */
    backend_accept(r);
    tls_bell(&r->mem->t_wait.v, TLS_WANT_DATA, &r->mem->b_rings, r->bell_t);
    tls_bell(&r->mem->t_wait.v, TLS_WANT_ROOM, &r->mem->b_rings, r->bell_t);
    (void)tls_sleep(&sl, tls_back_wants(&r->b), tls_back_work, &r->b, atomic_load(&r->release) ? 1 : -1, r->b.in_use > 0, ev, 8);
  }
  return NULL;
}

static void poke(rig_t *r) {
  struct kevent ev;
  EV_SET(&ev, 1, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  if (kevent(r->kq, &ev, 1, NULL, 0, NULL) != 0) abort();
}

/* ==== the manager ==== */

static tls_ctx_msg_t ctx_msg(uint32_t listeners, uint32_t seq) {
  tls_ctx_msg_t m;
  memset(&m, 0, sizeof(m));
  m.magic = TLS_MSG_MAGIC;
  m.type = TLS_MSG_CTX;
  m.listeners = listeners;
  m.session_tickets = 1;
  m.seq = seq;
  snprintf(m.name, sizeof(m.name), "t");
  return m;
}

static bool send_msg(rig_t *r, const void *m, size_t len, const int *fds, int n) {
  struct iovec iov = { (void *)(uintptr_t)m, len };
  union { struct cmsghdr h; char c[CMSG_SPACE(4 * sizeof(int))]; } u;
  memset(&u, 0, sizeof(u));
  struct msghdr mh = { .msg_iov = &iov, .msg_iovlen = 1 };
  if (n > 0) {
    mh.msg_control = u.c;
    mh.msg_controllen = (socklen_t)CMSG_SPACE(sizeof(int) * (size_t)n);
    u.h.cmsg_level = SOL_SOCKET;
    u.h.cmsg_type = SCM_RIGHTS;
    u.h.cmsg_len = (socklen_t)CMSG_LEN(sizeof(int) * (size_t)n);
    memcpy(CMSG_DATA(&u.h), fds, sizeof(int) * (size_t)n);
  }
  return sendmsg(r->cert[0], &mh, MSG_NOSIGNAL) == (ssize_t)len;
}

static int text_fd(const char *s) {
  const int fd = memfd_create("pem", MFD_CLOEXEC);
  if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s) || lseek(fd, 0, SEEK_SET) != 0) abort();
  return fd;
}

static void send_ctx(rig_t *r, tls_ctx_msg_t m, const char *crt, const char *key, const char *ca) {
  const int n = ca ? 3 : 2, fds[3] = { text_fd(crt), text_fd(key), ca ? text_fd(ca) : -1 };
  m.files = (uint8_t)((n > 0 ? TLS_FILE_CERT : 0) | (n > 1 ? TLS_FILE_KEY : 0) | (n > 2 ? TLS_FILE_CA : 0));
  CHECK(send_msg(r, &m, sizeof(m), fds, n));
  for (int i = 0; i < n; i++) close(fds[i]);
}

/* The end of a set, and the wait until it is in force */
static void commit_limits(rig_t *r, uint32_t seq, uint32_t idle_ms, uint32_t initial_ms, uint32_t handshake_ms) {
  tls_ctx_msg_t m = ctx_msg(0, seq);
  m.type = TLS_MSG_COMMIT;
  m.idle_ms = idle_ms;
  m.initial_ms = initial_ms;
  m.handshake_ms = handshake_ms;
  CHECK(send_msg(r, &m, sizeof(m), NULL, 0) && WAIT_FOR(atomic_load(&r->shm.set_seq) == seq, 10000));
}
static void commit(rig_t *r, uint32_t seq, uint32_t idle_ms) { commit_limits(r, seq, idle_ms, 0, 0); }

/* ==== both, and karidns-tls ==== */

static _Atomic bool g_proxy_ended;
static void *proxy_thread(void *arg) {
  const int rc = tls_proxy_run(arg);
  atomic_store(&g_proxy_ended, true);
  return (void *)(intptr_t)rc;
}

static void dgram_pair(int p[2]) {
  const int sz = 200000;
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, p) != 0) abort();
  for (int i = 0; i < 2; i++) {
    setsockopt(p[i], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    setsockopt(p[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
  }
}

static int listen_tcp(uint16_t *port) {
  const int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1, room = 65536;
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  socklen_t sl = sizeof(a);
  const struct linger cut = { 1, 0 };        /* (as dns_tls_sup.c listener_open(): every close() of karidns-tls is a reset, so all ends in this file show whether it waits when it has to) */
  setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &room, sizeof(room));
  setsockopt(fd, SOL_SOCKET, SO_LINGER, &cut, sizeof(cut));
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  if (fd < 0 || bind(fd, (struct sockaddr *)&a, sl) != 0 || listen(fd, 128) != 0 || getsockname(fd, (struct sockaddr *)&a, &sl) != 0) abort();
  *port = ntohs(a.sin_port);
  return fd;
}

static int g_ticket_ms = 3600000;
static int g_free_fds = -1;                /* >= 0: karidns-tls is a process of its own, which can have so many descriptors more than it needs for itself */

static void proxy_process(const tls_proxy_cfg_t *c) {
  int last = -1, d;
  tls_proxy_t *const p = tls_proxy_new(c);
  while ((d = fcntl(0, F_DUPFD_CLOEXEC, 0)) >= 0 && d < 200) last = d;      /* (every hole below 200 is filled, and the limit is there) */
  if (d >= 0) close(d);
  const struct rlimit rl = { 200, 200 };
  if (!p || last < 100 || setrlimit(RLIMIT_NOFILE, &rl) != 0) _exit(9);
  for (int i = 0; i < g_free_fds; i++) close(last - i);
  _exit(tls_proxy_run(p));
}

static rig_t *rig_start(int nlisten) {
  rig_t *const r = mmap(NULL, sizeof(*r), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);      /* (the counters are shared) */
  if (r == MAP_FAILED) abort();
  dgram_pair(r->cert);
  dgram_pair(r->chan);
  r->bell_b = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  r->bell_t = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  r->mem = mmap(NULL, sizeof(*r->mem), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANON, -1, 0);
  r->kq = kqueue();
  if (r->bell_b < 0 || r->bell_t < 0 || r->mem == MAP_FAILED || r->kq < 0) abort();
  tls_xfers_init(&r->x);
  tls_xfers_link(&r->x, r->mem, 1);
  for (int i = 0; i < (int)TLS_XFER_CHANNELS; i++) {
    struct kevent xev[2];
    r->xbell[i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    r->xkq[i] = kqueue();
    EV_SET(&xev[0], r->xbell[i], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    EV_SET(&xev[1], 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(r->xkq[i], xev, 2, NULL, 0, NULL) != 0) abort();
  }
  r->lfd = listen_tcp(&r->port);
  if (fcntl(r->cert[1], F_SETFL, O_NONBLOCK) != 0) abort();
  tls_proxy_cfg_t c = { .cert_fd = r->cert[1], .chan_fd = r->chan[1], .bell_fd = r->bell_t, .peer_bell_fd = r->bell_b, .mem = r->mem, .shm = &r->shm, .nlisten = nlisten,
                        .max_clients = SLOTS, .channels = TLS_XFER_CHANNELS, .ticket_key_ms = g_ticket_ms };
  memcpy(c.xbell_fd, r->xbell, sizeof(c.xbell_fd));
  fflush(stdout);
  const pid_t pid = g_free_fds >= 0 ? test_fork() : 0;
  if (g_free_fds >= 0 && pid == 0) proxy_process(&c);
  r->pid = pid;                            /* (the parent alone: *r is shared) */
  if (g_free_fds < 0) r->p = tls_proxy_new(&c);
  if (g_free_fds < 0 ? !r->p : r->pid < 0) abort();
  tls_back_init(&r->b, r->slot, SLOTS, &r->shm);
  tls_back_link(&r->b, r->mem, 1, ms_now());
  struct kevent ev[3];
  EV_SET(&ev[0], r->bell_b, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
  EV_SET(&ev[1], r->lfd, EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&ev[2], 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
  if (kevent(r->kq, ev, 3, NULL, 0, NULL) != 0) abort();
  atomic_store(&g_proxy_ended, false);
  if (r->p) pthread_create(&r->proxy, NULL, proxy_thread, r->p);
  pthread_create(&r->backend, NULL, backend_thread, r);
  return r;
}

/* Everything but karidns-tls and the thread of the Backend, which have ended */
static void rig_free(rig_t *r) {
  tls_xfers_down(&r->x);
  for (int i = 0; i < (int)TLS_XFER_CHANNELS; i++) {
    if (r->xfer[i].there) pthread_join(r->xfer[i].th, NULL);
    close(r->xbell[i]);
    close(r->xkq[i]);
  }
  close(r->cert[0]);
  close(r->cert[1]);
  close(r->chan[0]);
  close(r->chan[1]);
  close(r->bell_b);
  close(r->bell_t);
  close(r->lfd);
  close(r->kq);
  munmap(r->mem, sizeof(*r->mem));
  munmap(r, sizeof(*r));
}

/* rc: how karidns-tls is to end */
static void rig_stop(rig_t *r, int rc) {
  void *got = NULL;
  int st = 0;
  if (r->pid) CHECK(waitpid(r->pid, &st, WNOHANG) == 0 && kill(r->pid, SIGKILL) == 0 && waitpid(r->pid, &st, 0) == r->pid);
  else if (rc == 0) tls_proxy_stop(r->p);
  if (!r->pid) pthread_join(r->proxy, &got);
  CHECK((int)(intptr_t)got == rc);
  atomic_store(&r->stop, true);
  poke(r);
  pthread_join(r->backend, NULL);
  const bool fair = r->b.broken == TLS_OK && atomic_load(&r->shm.link_broken) == (rc == TLS_EXIT_LINK) && atomic_load(&r->shm.unanswered) == 0;
  if (!fair) printf("  the link: %s, counted %llu, %llu queries without an end\n", tls_broken_text(r->b.broken), (unsigned long long)atomic_load(&r->shm.link_broken), (unsigned long long)atomic_load(&r->shm.unanswered));
  CHECK(fair);
  tls_proxy_free(r->p);
  rig_free(r);
}

/* karidns-tls has nothing to do: it sleeps.  (Every state in which something is left on a list and nobody takes it shows here) */
static bool sleeps(rig_t *r, const char *when) {
  clockid_t clk;
  struct timespec a, b;
  usleep(150000);                          /* (what was on its way) */
  if (pthread_getcpuclockid(r->proxy, &clk) != 0 || clock_gettime(clk, &a) != 0) abort();
  usleep(400000);
  clock_gettime(clk, &b);
  const long us = (b.tv_sec - a.tv_sec) * 1000000 + (b.tv_nsec - a.tv_nsec) / 1000;
  if (us >= 40000) printf("  %s: %ld us of CPU in 400 ms\n", when, us);
  return us < 40000;
}

static rig_t *rig_ready(void) {
  rig_t *const r = rig_start(1);
  send_ctx(r, ctx_msg(1, 0), g_a.crt, g_a.key, NULL);
  commit(r, 1, 0);
  return r;
}

static unsigned long long v64(_Atomic uint64_t *c) { return (unsigned long long)atomic_load(c); }

/* ==== clients ==== */

static SSL_CTX *g_cli, *g_cli12;

static int dial(const rig_t *r) {
  const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
  const struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(r->port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  const struct timeval tv = { 20, 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  /* (one that is turned away at once can hear of the reset here already) */
  if (fd < 0 || (connect(fd, (const struct sockaddr *)&a, sizeof(a)) != 0 && errno != ECONNRESET && errno != ECONNREFUSED)) abort();
  return fd;
}

/* A client after its handshake; NULL when it is refused.  alpn: NULL or the wire form; se: a session to resume */
static SSL *tls_dial(const rig_t *r, SSL_CTX *ctx, const char *alpn, SSL_SESSION *se) {
  const int fd = dial(r);
  SSL *const s = SSL_new(ctx ? ctx : g_cli);
  SSL_set_fd(s, fd);
  if (alpn) SSL_set_alpn_protos(s, (const unsigned char *)alpn, (unsigned)strlen(alpn));
  if (se) SSL_set_session(s, se);
  if (SSL_connect(s) == 1) return s;
  SSL_free(s);
  close(fd);
  return NULL;
}

/* The same for a client that comes after many others: it is turned away while all places are taken, and those of clients that have gone come free when their kernel has said so.  FreeBSD sends 200 resets a
 * second at most, for the whole host: beside a program that uses them up that is some seconds later */
static SSL *tls_dial_later(const rig_t *r, SSL_CTX *ctx, SSL_SESSION *se) {
  SSL *s;
  for (const int64_t end = ms_now() + 60000; !(s = tls_dial(r, ctx, NULL, se)) && ms_now() < end;) usleep(20000);
  ERR_clear_error();
  return s;
}

static void hangup(SSL *s) {
  if (!s) return;
  const int fd = SSL_get_fd(s);
  SSL_free(s);
  close(fd);
  ERR_clear_error();
}

/* A client that goes away in the middle: a FIN, and then the reset that the kernel here sends otherwise when more comes for it, if its limit of resets lets it */
static void walk_away(SSL *s) {
  const struct linger now = { 1, 0 };
  shutdown(SSL_get_fd(s), SHUT_WR);
  setsockopt(SSL_get_fd(s), SOL_SOCKET, SO_LINGER, &now, sizeof(now));
  hangup(s);
}

static bool peer_is(SSL *s, const char *cn) {
  char b[200] = "";
  X509 *const x = SSL_get1_peer_certificate(s);
  if (x) X509_NAME_oneline(X509_get_subject_name(x), b, sizeof(b));
  X509_free(x);
  return strstr(b, cn) != NULL;
}

/* [length][id][zeros]: n octets of message */
static size_t message(uint8_t *b, uint16_t id, unsigned n) {
  memset(b, 0, n + 2);
  b[0] = (uint8_t)(n >> 8);
  b[1] = (uint8_t)n;
  if (n >= 2) {
    b[2] = (uint8_t)(id >> 8);
    b[3] = (uint8_t)id;
  }
  return n + 2;
}

static bool ask(SSL *s, uint16_t id, unsigned n) {
  static _Thread_local uint8_t b[65537];
  const size_t len = message(b, id, n);
  return s && SSL_write(s, b, (int)len) == (int)len;
}

static bool read_all(SSL *s, uint8_t *b, size_t n) {
  size_t got = 0;
  while (got < n) {
    const int k = SSL_read(s, b + got, (int)(n - got));
    if (k <= 0) return false;
    got += (size_t)k;
  }
  return true;
}

/* The id of the next answer, whose octets are right and as many as n (0: any number); -1: the end; -2: another answer than that */
static int hear(SSL *s, unsigned n) {
  static _Thread_local uint8_t b[65535];
  uint8_t l[2];
  if (!s || !read_all(s, l, 2)) return -1;
  const unsigned len = (unsigned)(l[0] << 8 | l[1]);
  if (len < 12 || (n && len != n)) return -2;
  if (!read_all(s, b, len)) return -1;
  const uint16_t id = (uint16_t)(b[0] << 8 | b[1]);
  for (unsigned i = 2; i < len; i++)
    if (b[i] != (uint8_t)(id + i)) return -2;
  return id;
}

/* The end of a connection, with the close_notify of karidns-tls */
static bool clean_end(SSL *s) { return hear(s, 0) == -1 && (SSL_get_shutdown(s) & SSL_RECEIVED_SHUTDOWN); }

static bool answered(SSL *s, int ms) { return poll(&(struct pollfd){ SSL_get_fd(s), POLLIN, 0 }, 1, ms) == 1; }

/* ==== the tests ==== */

extern _Atomic int64_t g_tls_test_later_ms, g_tls_test_clock_ms;
extern _Atomic unsigned g_tls_test_reads, g_tls_test_all_reads;
static void test_basic(void) {
  const int before = open_fds();
  rig_t *const r = rig_start(1);
  /* a client that comes before the certificates waits, and gets its answer when they are there */
  _Atomic unsigned *const why = r->closed;
  const int early = dial(r);
  CHECK(WAIT_FOR(atomic_load(&r->taken) == 1, 5000));
  send_ctx(r, ctx_msg(1, 6), g_a.crt, g_a.key, NULL);
  commit(r, 7, 0);
  SSL *s = SSL_new(g_cli);
  SSL_set_fd(s, early);
  CHECK(SSL_connect(s) == 1 && peer_is(s, "a.example.test") && SSL_version(s) == TLS1_3_VERSION);
  CHECK(ask(s, 1, 30) && hear(s, 12) == 1);
  CHECK(atomic_load(&r->version) == TLS1_3_VERSION && atomic_load(&r->flags) == 0 && atomic_load(&r->set) == 6);      /* (the set of its certificate, not of the word that ended it) */
  /* its close_notify, the one that comes back, and the reason */
  CHECK(SSL_shutdown(s) == 0 && clean_end(s));
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == 1, 5000));

  /* TLS 1.2, with ALPN */
  s = tls_dial(r, g_cli12, "\2h2\3dot", NULL);
  const unsigned char *sel = NULL;
  unsigned sl = 0;
  if (s) SSL_get0_alpn_selected(s, &sel, &sl);
  CHECK(s && sl == 3 && memcmp(sel, "dot", 3) == 0);
  CHECK(ask(s, 2, 12) && hear(s, 12) == 2 && atomic_load(&r->version) == TLS1_2_VERSION && atomic_load(&r->flags) == TLS_READY_ALPN_DOT);
  hangup(s);                                 /* (a FIN without a close_notify is an end as well) */
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == 2, 5000));
  CHECK(tls_dial(r, NULL, "\2h2", NULL) == NULL && ERR_GET_REASON(ERR_peek_last_error()) == SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL);
  ERR_clear_error();
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_HANDSHAKE]) == 1 && v64(&r->shm.handshake_errors) == 1, 5000));

  /* messages of every size around the borders, the largest too; an answer of the largest size */
  s = tls_dial(r, NULL, NULL, NULL);
  static const unsigned size[] = { 12, 13, 1013, 1014, 1015, 1016, 1017, 2030, 16382, 16383, 16384, 16385, 65534, 65535 };
  for (size_t i = 0; i < sizeof(size) / sizeof(size[0]); i++) {
    atomic_store(&r->size, size[i]);
    CHECK(ask(s, (uint16_t)(100 + i), size[i]) && hear(s, size[i]) == (int)(100 + i));
  }
  atomic_store(&r->size, 0);
  /* no answer to one query, and the connection stays */
  atomic_store(&r->mode, NONE);
  CHECK(ask(s, 3, 20) && WAIT_FOR(atomic_load(&r->queries) == 17, 5000));
  atomic_store(&r->mode, ECHO);
  CHECK(ask(s, 4, 20) && hear(s, 12) == 4);
  /* the Backend closes: a message that is shorter than a header, and one of no octets */
  CHECK(ask(s, 5, 11) && clean_end(s));
  hangup(s);
  s = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(s, 0, 0) && clean_end(s));
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_ASKED]) == 2, 5000));

  /* a reset */
  s = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(s, 6, 20) && hear(s, 12) == 6);
  const struct linger lg = { 1, 0 };
  setsockopt(SSL_get_fd(s), SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_LOST]) == 1, 5000));

  /* a datagram without a socket, and one that is none */
  atomic_store(&r->no_socket, true);
  int fd = dial(r);
  char x;
  CHECK(read(fd, &x, 1) <= 0 && WAIT_FOR(atomic_load(&why[TLS_WHY_NOT_TAKEN]) == 1, 5000));
  close(fd);
  atomic_store(&r->no_socket, false);
  CHECK(send(r->chan[0], "junk", 4, 0) == 4);
  s = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(s, 7, 20) && hear(s, 12) == 7);
  /* (a connection is open while karidns-tls ends) */
  rig_stop(r, 0);
  CHECK(hear(s, 0) == -1);
  hangup(s);
  CHECK(open_fds() == before);
}

/* What the octets look like on the way must not matter: one at a time from the first of the handshake on, the first query in one segment with the end of the handshake (v 2, 3), two messages
 * in one record, one message in many */
static void test_pieces(void) {
  rig_t *const r = rig_ready();
  for (int v = 0; v < 4; v++) {
    const int fd = dial(r);
    SSL *const s = SSL_new(v & 1 ? g_cli12 : g_cli);
    BIO *const in = BIO_new(BIO_s_mem()), *const out = BIO_new(BIO_s_mem());
    SSL_set_bio(s, in, out);
    SSL_set_connect_state(s);
    uint8_t q[60], a[14], b[4096];
    const size_t qn = message(q, 77, 58);
    size_t got = 0;
    bool asked = false;
    for (const int64_t end = ms_now() + 20000; got < sizeof(a) && ms_now() < end;) {
      if (!SSL_is_init_finished(s)) (void)SSL_do_handshake(s);
      if (SSL_is_init_finished(s) && !asked) asked = SSL_write(s, q, (int)qn) == (int)qn;
      const int n = BIO_read(out, b, sizeof(b));
      if (v >= 2 && n > 0) CHECK(send(fd, b, (size_t)n, MSG_NOSIGNAL) == n);
      for (int i = 0; v < 2 && i < n; i++) {
        CHECK(send(fd, b + i, 1, MSG_NOSIGNAL) == 1);
        if (i % 16 == 0) usleep(300);        /* (so that most of them arrive alone) */
      }
      const ssize_t k = recv(fd, b, sizeof(b), MSG_DONTWAIT);
      if (k > 0) BIO_write(in, b, (int)k);
      const int m = asked ? SSL_read(s, a + got, (int)(sizeof(a) - got)) : 0;
      if (m > 0) got += (size_t)m;
    }
    CHECK(got == sizeof(a) && a[1] == 12 && a[3] == 77);
    SSL_free(s);
    close(fd);
    ERR_clear_error();
  }

  SSL *const s = tls_dial(r, NULL, NULL, NULL);
  uint8_t b[4000];
  size_t n = 0;
  for (int i = 0; i < 40; i++) n += message(b + n, (uint16_t)(i + 1), 12 + (unsigned)i);      /* 40 in one record: more than may be open at once */
  atomic_store(&r->mode, HOLD);
  CHECK(SSL_write(s, b, (int)n) == (int)n && WAIT_FOR(atomic_load(&r->waiting) == TLS_OPEN_MAX, 5000));
  usleep(50000);
  CHECK(atomic_load(&r->waiting) == TLS_OPEN_MAX);
  atomic_store(&r->mode, ECHO);
  atomic_store(&r->release, true);
  poke(r);
  bool seen[41] = { false };
  int first = 0, good = 0;
  for (int i = 0; i < 40; i++) {
    const int id = hear(s, 12);
    if (i == 0) first = id;
    if (id >= 1 && id <= 40 && !seen[id]) good++;
    if (id >= 1 && id <= 40) seen[id] = true;
  }
  CHECK(good == 40 && first == (int)TLS_OPEN_MAX);      /* (RFC 7766 7: in the order in which they are ready, the newest here) */
  n = message(b, 900, 3000);
  for (size_t i = 0; i < n; i += 7) CHECK(SSL_write(s, b + i, (int)(n - i < 7 ? n - i : 7)) > 0);
  CHECK(hear(s, 12) == 900);
  hangup(s);
  rig_stop(r, 0);
}

/* Only what is there is read from a socket: two reads for a record, none that finds nothing; and nothing is left lying in the socket or in OpenSSL, however the octets come.  Each case ends with an answer,
 * or with the end of the connection, that would not come if something had been overlooked: no other event would follow */
#define READS() atomic_load(&g_tls_test_all_reads)
static size_t taken_out(SSL *s, BIO *mem, uint8_t *b, size_t cap) {      /* what s has written into mem */
  (void)s;
  const int n = BIO_read(mem, b, (int)cap);
  return n > 0 ? (size_t)n : 0;
}
static void test_reads(void) {
  rig_t *const r = rig_ready();
  for (int v = 0; v < 2; v++) {              /* TLS 1.3, 1.2 */
    SSL *const s = tls_dial(r, v ? g_cli12 : NULL, NULL, NULL);
    const int fd = SSL_get_fd(s);
    CHECK(ask(s, 1, 20) && hear(s, 12) == 1);
    usleep(20000);
    unsigned n0 = READS();
    for (int i = 0; i < 100; i++) CHECK(ask(s, (uint16_t)i, 20) && hear(s, 12) == i);
    CHECK(READS() - n0 == 200);
    BIO *const m = BIO_new(BIO_s_mem());
    static uint8_t b[70000], x[4096];
    SSL_set0_wbio(s, m);                     /* (from here on we send) */
    /* two records in one segment, then many */
    for (int k = 2; k <= 60; k += 29) {
      for (int i = 0; i < k; i++) CHECK(ask(s, (uint16_t)(100 + i), 20));
      const size_t n = taken_out(s, m, b, sizeof(b));
      CHECK(send(fd, b, n, MSG_NOSIGNAL) == (ssize_t)n);
      int sum = 0;
      for (int i = 0; i < k; i++) sum += hear(s, 12) - 100;
      CHECK(sum == k * (k - 1) / 2);
    }
    /* a record cut at each octet, the second part with the whole of the next record */
    CHECK(ask(s, 7, 20));
    const size_t one = taken_out(s, m, b, sizeof(b));
    CHECK(send(fd, b, one, MSG_NOSIGNAL) == (ssize_t)one && hear(s, 12) == 7);
    for (size_t cut = 1; cut < one; cut++) {
      CHECK(ask(s, 8, 20) && ask(s, 9, 20));
      const size_t n = taken_out(s, m, b, sizeof(b));
      const unsigned long long before = v64(&r->shm.handshakes);
      CHECK(send(fd, b, cut, MSG_NOSIGNAL) == (ssize_t)cut);
      if (cut % 2) usleep(500);              /* (mostly read alone) */
      CHECK(send(fd, b + cut, n - cut, MSG_NOSIGNAL) == (ssize_t)(n - cut) && hear(s, 12) + hear(s, 12) == 17 && before == v64(&r->shm.handshakes));
    }
    /* key updates between queries, in one segment, and one that is alone and asks for ours */
    if (!v) {
      CHECK(ask(s, 11, 20) && SSL_key_update(s, SSL_KEY_UPDATE_NOT_REQUESTED) == 1 && SSL_do_handshake(s) == 1 && ask(s, 12, 20));
      size_t n = taken_out(s, m, b, sizeof(b));
      CHECK(send(fd, b, n, MSG_NOSIGNAL) == (ssize_t)n && hear(s, 12) + hear(s, 12) == 23);
      CHECK(SSL_key_update(s, SSL_KEY_UPDATE_REQUESTED) == 1 && SSL_do_handshake(s) == 1);
      n = taken_out(s, m, b, sizeof(b));
      CHECK(send(fd, b, n, MSG_NOSIGNAL) == (ssize_t)n);
      usleep(2000);
      CHECK(ask(s, 13, 20));
      n = taken_out(s, m, b, sizeof(b));
      CHECK(send(fd, b, n, MSG_NOSIGNAL) == (ssize_t)n && hear(s, 12) == 13);
    }
    /* held back: no more is read while a whole message waits, and all of it when the answers have gone, without another octet of the client */
    atomic_store(&r->mode, HOLD);
    for (int i = 0; i < 60; i++) CHECK(ask(s, (uint16_t)(200 + i), 1000));
    size_t n = taken_out(s, m, b, sizeof(b));
    CHECK(send(fd, b, n, MSG_NOSIGNAL) == (ssize_t)n && WAIT_FOR(atomic_load(&r->waiting) == TLS_OPEN_MAX, 5000));
    usleep(20000);
    CHECK(sleeps(r, "a client that is held back"));
    atomic_store(&r->mode, ECHO);
    atomic_store(&r->release, true);
    poke(r);
    int sum = 0;
    for (int i = 0; i < 60; i++) sum += hear(s, 12) - 200;
    CHECK(sum == 60 * 59 / 2);
    /* the end right behind a query, in the same segment: close_notify and FIN (1.2: what is not sent yet may be thrown away, so the FIN alone) */
    CHECK(ask(s, 14, 20) && (v || SSL_shutdown(s) == 0));
    n = taken_out(s, m, b, sizeof(b));
    const int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NOPUSH, &on, sizeof(on));      /* (the FIN goes with the octets) */
    CHECK(send(fd, b, n, MSG_NOSIGNAL) == (ssize_t)n && shutdown(fd, SHUT_WR) == 0 && hear(s, 12) == 14);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &(struct timeval){ 10, 0 }, sizeof(struct timeval));
    ssize_t e;
    while ((e = recv(fd, x, sizeof(x), 0)) > 0) {
    }
    CHECK(e == 0);
    hangup(s);
  }
  /* a FIN alone, when the event of the last query is long over */
  SSL *const f = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(f, 1, 20) && hear(f, 12) == 1);
  usleep(20000);
  CHECK(shutdown(SSL_get_fd(f), SHUT_WR) == 0 && hear(f, 12) == -1);
  hangup(f);
  CHECK(WAIT_FOR(atomic_load(&r->shm.active) == 0, 10000));
  rig_stop(r, 0);
}

/* A client that does not read holds nobody up, and gets everything when it does; one that leaves too much lying loses its connection */
static void test_slow(void) {
  rig_t *const r = rig_ready();
  SSL *const slow = tls_dial(r, NULL, NULL, NULL), *s = tls_dial(r, NULL, NULL, NULL);
  const int small = 65536;                   /* (and 64 KB at the other end, listen_tcp(): most of what follows has to wait in karidns-tls) */
  setsockopt(SSL_get_fd(slow), SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
  atomic_store(&r->size, 65535);
  for (int i = 0; i < 12; i++) CHECK(ask(slow, (uint16_t)(i + 1), 40));
  CHECK(WAIT_FOR(atomic_load(&r->queries) >= 1, 5000));
  int ok = 0;
  for (int i = 0; i < 200; i++) ok += ask(s, (uint16_t)(1000 + i), 40) && hear(s, 65535) == 1000 + i;
  CHECK(ok == 200);                         /* (held up, they would get nothing: SO_RCVTIMEO) */
  ok = 0;
  for (int i = 0; i < 12; i++) ok += hear(slow, 65535) == i + 1;
  CHECK(ok == 12);
  /* the two directions at once: more questions than fit anywhere, and nothing is read until none goes any more */
  hangup(s);
  s = tls_dial(r, NULL, NULL, NULL);
  atomic_store(&r->size, 5000);
  fcntl(SSL_get_fd(s), F_SETFL, O_NONBLOCK);
  SSL_set_mode(s, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  static uint8_t q[4002], in[65536];
  const size_t total = 3000 * sizeof(q);
  size_t sent = 0, got = 0;
  bool lost = false;
  for (const int64_t end = ms_now() + 60000; !lost && got < 3000u * 5002 && ms_now() < end;) {
    message(q, 9, 4000);
    int k = 0;
    if (sent < total) {
      ERR_clear_error();
      k = SSL_write(s, q + sent % sizeof(q), (int)(sizeof(q) - sent % sizeof(q)));
      if (k > 0) sent += (size_t)k;
      else if (SSL_get_error(s, k) != SSL_ERROR_WANT_WRITE && SSL_get_error(s, k) != SSL_ERROR_WANT_READ) lost = true;
      if (k > 0) continue;
    }
    ERR_clear_error();
    const int n = SSL_read(s, in, sizeof(in));
    if (n > 0) got += (size_t)n;
    else if (SSL_get_error(s, n) != SSL_ERROR_WANT_READ && SSL_get_error(s, n) != SSL_ERROR_WANT_WRITE) lost = true;
    else usleep(200);
  }
  CHECK(!lost && sent == total && got == 3000u * 5002);
  hangup(s);
  hangup(slow);
  rig_stop(r, 0);
}

/* The end of a client while queries are open */
static void test_ends(void) {
  rig_t *const r = rig_ready();
  _Atomic unsigned *const why = r->closed;
  for (int v = 0; v < 3; v++) {              /* TLS 1.3 with close_notify, TLS 1.2 with a FIN alone: the answers still come; TLS 1.2 with close_notify: RFC 5246 7.2.1 */
    SSL *const s = tls_dial(r, v ? g_cli12 : NULL, NULL, NULL);
    atomic_store(&r->mode, HOLD);
    const unsigned q0 = atomic_load(&r->queries), c0 = atomic_load(&why[TLS_WHY_CLIENT]);
    uint8_t half[20];
    CHECK(ask(s, 21, 30) && ask(s, 22, 30));
    (void)message(half, 23, 18);
    CHECK(SSL_write(s, half, 9) == 9);       /* (and it stops in the middle of a message) */
    CHECK(WAIT_FOR(atomic_load(&r->queries) == q0 + 2, 5000));
    if (v == 1) CHECK(shutdown(SSL_get_fd(s), SHUT_WR) == 0);
    else CHECK(SSL_shutdown(s) == 0);
    if (v == 2) {
      CHECK(hear(s, 0) == -1 && (SSL_get_shutdown(s) & SSL_RECEIVED_SHUTDOWN) && atomic_load(&why[TLS_WHY_CLIENT]) == c0);      /* (at once; its place is free when it has ended too) */
      CHECK(shutdown(SSL_get_fd(s), SHUT_WR) == 0 && WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == c0 + 1, 5000));
      const unsigned long long late = v64(&r->shm.late_answers);
      atomic_store(&r->release, true);
      poke(r);
      CHECK(WAIT_FOR(v64(&r->shm.late_answers) == late + 2, 5000));
    } else {
      usleep(100000);
      CHECK(atomic_load(&why[TLS_WHY_CLIENT]) == c0);
      atomic_store(&r->release, true);
      poke(r);
      CHECK(hear(s, 12) == 22 && hear(s, 12) == 21 && hear(s, 0) == -1);
      if (v == 0) CHECK(shutdown(SSL_get_fd(s), SHUT_WR) == 0);
      CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == c0 + 1, 5000));
    }
    atomic_store(&r->mode, ECHO);
    hangup(s);
  }
  /* the Backend closes while large answers are on their way: they arrive whole, and then the end */
  SSL *s = tls_dial(r, NULL, NULL, NULL);
  atomic_store(&r->size, 65535);
  for (int i = 0; i < 8; i++) CHECK(ask(s, (uint16_t)(i + 1), 40));
  CHECK(ask(s, 9, 5));
  int ok = 0;
  for (int i = 0; i < 8; i++) ok += hear(s, 65535) == i + 1;
  CHECK(ok == 8 && clean_end(s));
  hangup(s);
  atomic_store(&r->size, 0);
  /* idle: a connection is closed after the time that the manager said, one with traffic is not, one that has sent nothing yet has another time, and one without a handshake a third one */
  s = tls_dial(r, NULL, NULL, NULL);         /* (before the limits: a handshake on a busy host can take longer than the one here) */
  SSL *const busy = tls_dial(r, NULL, NULL, NULL), *const first = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(busy, 76, 20) && hear(busy, 12) == 76);
  commit_limits(r, 2, 2000, 60000, 2500);
  const int64_t t0 = ms_now();
  const int raw = dial(r);
  CHECK(ask(s, 77, 20) && hear(s, 12) == 77);
  int alive = 0;
  int64_t gap = 0, before = ms_now();
  for (int i = 0; i < 10; i++) {
    const int64_t at = ms_now();
    alive += ask(busy, (uint16_t)i, 20) && hear(busy, 12) == i;
    if (ms_now() - before > gap) gap = ms_now() - before;
    before = at;
    usleep(300000);
  }
  if (alive != 10) printf("  idle: %d of 10 answers, the longest pause %lld ms\n", alive, (long long)gap);
  CHECK(alive == 10 || gap >= 2000);         /* (a host that stood still for the whole idle time: then it was right to close it) */
  CHECK(clean_end(s) && ms_now() - t0 >= 2000);
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) >= 1, 5000) && WAIT_FOR(atomic_load(&why[TLS_WHY_HANDSHAKE_TIME]) == 1, 5000));
  CHECK(ask(first, 78, 20) && hear(first, 12) == 78);
  hangup(first);
  close(raw);
  CHECK(clean_end(busy));
  hangup(busy);
  /* ... and the other way round: one that says nothing has to go first */
  s = tls_dial(r, NULL, NULL, NULL);
  SSL *const spoke = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(spoke, 79, 20) && hear(spoke, 12) == 79);
  commit_limits(r, 3, 60000, 400, 10000);
  CHECK(clean_end(s));
  CHECK(ask(spoke, 80, 20) && hear(spoke, 12) == 80);
  hangup(s);
  hangup(spoke);
  rig_stop(r, 0);
}

/* Is there still a connection in the kernel, on the side of karidns-tls, with the client of port `from`?  (netstat: also one that no process has any more.)  In that state, if one is named; *sendq: the octets
 * that its client has not taken.  The kernel can refuse the list while connections of other tests come ("net.inet.tcp.pcblist: Cannot allocate memory"): netstat says nothing on its output then, which is no answer, and it
 * is asked again.  (A list has its title: our listener at least is in it.) */
static bool in_kernel_as(const rig_t *r, unsigned from, const char *state, long *sendq) {
  char line[300], here[40], there[40];
  bool yes = false;
  snprintf(here, sizeof(here), "127.0.0.1.%u ", (unsigned)r->port);
  snprintf(there, sizeof(there), "127.0.0.1.%u ", from);
  for (int i = 0; i < 200; i++) {
    bool list = false;
    FILE *const f = popen("/usr/bin/netstat -an -p tcp", "r");
    if (!f) abort();
    while (fgets(line, sizeof(line), f)) {
      if (strncmp(line, "Active Internet", 15) == 0) list = true;
      const char *const a = strstr(line, here), *const b = strstr(line, there);
      if (!a || !b || a > b || (state && !strstr(b, state))) continue;
      yes = true;
      if (sendq) (void)sscanf(line, "%*s %*s %ld", sendq);
    }
    pclose(f);
    if (list) return yes;
    usleep(20000);
  }
  printf("  netstat has no list of the connections\n");
  abort();
}
static bool in_kernel(const rig_t *r, unsigned from) { return in_kernel_as(r, from, NULL, NULL); }
/* karidns-tls has sent what it can, and its client takes no more of it */
static bool stuck(const rig_t *r, unsigned from) {
  long a = 0, b = 0;
  return in_kernel_as(r, from, NULL, &a) && a > 10000 && (usleep(100000), in_kernel_as(r, from, NULL, &b)) && a == b;
}
static unsigned port_of(SSL *s) {
  struct sockaddr_in a = { 0 };
  socklen_t sl = sizeof(a);
  return getsockname(SSL_get_fd(s), (struct sockaddr *)&a, &sl) == 0 ? ntohs(a.sin_port) : 0;
}
/* A client whose kernel takes little.  It has had an answer: what comes to it from now on is that to its next query (and not the tickets of the handshake) */
static SSL *tls_dial_small(rig_t *r) {
  const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), small = 4096;
  const struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(r->port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  const struct timeval tv = { 20, 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small));
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  if (fd < 0 || connect(fd, (const struct sockaddr *)&a, sizeof(a)) != 0) abort();
  SSL *const s = SSL_new(g_cli);
  SSL_set_fd(s, fd);
  const unsigned size = atomic_exchange(&r->size, 0);
  const int mode = atomic_exchange(&r->mode, ECHO);
  CHECK(SSL_connect(s) == 1 && ask(s, 1, 20) && hear(s, 12) == 1);
  atomic_store(&r->size, size);
  atomic_store(&r->mode, mode);
  return s;
}
/* The answer `id` of n octets, read slowly to the last one */
static bool hear_slowly(SSL *s, int id, unsigned n) {
  uint8_t b[700];
  unsigned got = 0, bad = 0;
  while (got < n + 2) {
    const int k = SSL_read(s, b, (int)(n + 2 - got < sizeof(b) ? n + 2 - got : sizeof(b)));
    if (k <= 0) return false;
    for (int i = 0; i < k; i++) {
      const unsigned at = got + (unsigned)i;
      bad += b[i] != (at == 0 ? (uint8_t)(n >> 8) : at == 1 ? (uint8_t)n : at == 2 ? (uint8_t)(id >> 8) : at == 3 ? (uint8_t)id : (uint8_t)(id + (int)at - 2));
    }
    got += (unsigned)k;
    usleep(2000);
  }
  return bad == 0;
}
/* close_notify, then the end of the TCP connection and no reset */
static bool ends_well(SSL *s) {
  char x;
  return clean_end(s) && recv(SSL_get_fd(s), &x, 1, 0) == 0;
}

/* What is left of a connection when it is over: of one that was cut nothing, however much the client did not read; one that ends well has everything */
static void test_leave(void) {
  rig_t *const r = rig_ready();
  _Atomic unsigned *const why = r->closed;
  /* a client that has stopped reading, after half a minute (the clock is put forward, and never back) */
  SSL *s = tls_dial_small(r);
  unsigned from = port_of(s);
  atomic_store(&r->size, 65535);
  for (int i = 0; i < 12; i++) CHECK(ask(s, (uint16_t)i, 40));
  CHECK(WAIT_FOR(stuck(r, from), 10000));
  /* (the clock stands still from here on: when the half a minute is over nothing more is waited for, not even a moment) */
  const int64_t stands = ms_now() + atomic_load(&g_tls_test_later_ms) + 100;
  atomic_store(&g_tls_test_clock_ms, stands);
  CHECK(WAIT_FOR(stuck(r, from), 10000));
  atomic_store(&g_tls_test_clock_ms, stands + 31000);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_STALLED]) == 1, 10000) && WAIT_FOR(!in_kernel(r, from), 10000));
  atomic_store(&g_tls_test_later_ms, stands + 32000 - ms_now());      /* (and goes on from there: whole seconds count) */
  atomic_store(&g_tls_test_clock_ms, -1);
  hangup(s);

  /* a client that reads slowly and says that it will ask no more: it gets the last octet, the close_notify and a FIN, and its place is taken for as long */
  for (int v = 0; v < 2; v++) {              /* with close_notify; with a FIN alone */
    s = tls_dial_small(r);
    from = port_of(s);
    const unsigned c0 = atomic_load(&why[TLS_WHY_CLIENT]);
    atomic_store(&r->size, 60000);
    CHECK(ask(s, 300, 40) && (v ? shutdown(SSL_get_fd(s), SHUT_WR) : SSL_shutdown(s)) == 0 && answered(s, 5000));
    CHECK(!WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) != c0, 300));
    CHECK(hear_slowly(s, 300, 60000) && ends_well(s));
    if (v == 0) CHECK(!WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) != c0, 200));      /* (it has not ended its side yet) */
    hangup(s);
    const bool over = WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == c0 + 1, 5000), left = !WAIT_FOR(!in_kernel(r, from), 10000);
    if (!over || left) {                     /* (seen once in some 400 runs with stalls: what it was is not known) */
      printf("  round %d: %s; ends by reason, %u of this one before:", v, !over ? "its place is still taken after 5 s" : "it is still in the kernel", c0);
      for (int i = 0; i < TLS_WHY_N; i++) printf(" %u", atomic_load(&why[i]));
      printf("; %s, FIN_WAIT_2 %d, CLOSE_WAIT %d\n", left ? "in the kernel" : "not in the kernel", in_kernel_as(r, from, "FIN_WAIT_2", NULL), in_kernel_as(r, from, "CLOSE_WAIT", NULL));
    }
    CHECK(over && !left);
  }
  /* one that says the same and then neither reads nor ends: it is cut after 30 s */
  s = tls_dial_small(r);
  from = port_of(s);
  atomic_store(&r->size, 15000);             /* (all of it is in the kernel then) */
  const unsigned c0 = atomic_load(&why[TLS_WHY_CLIENT]);
  CHECK(ask(s, 301, 40) && SSL_shutdown(s) == 0 && answered(s, 5000) && WAIT_FOR(in_kernel_as(r, from, "FIN_WAIT_1", NULL), 10000));      /* (our end is on its way: the 30 s have begun) */
  atomic_fetch_add(&g_tls_test_later_ms, 24000);
  CHECK(!WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) != c0, 1300) && in_kernel(r, from));
  atomic_fetch_add(&g_tls_test_later_ms, 7000);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == c0 + 1, 10000) && WAIT_FOR(!in_kernel(r, from), 10000));
  hangup(s);
  /* the idle time: the last answer is still on its way when it is over */
  s = tls_dial_small(r);
  CHECK(ask(s, 302, 40) && answered(s, 5000));
  atomic_fetch_add(&g_tls_test_later_ms, 31000);
  CHECK(!WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) != 0, 1300) && hear_slowly(s, 302, 15000) && ends_well(s));
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) == 1, 5000));
  /* an alert arrives, in the handshake and behind it */
  int fd = dial(r);
  uint8_t b[600] = { 0x16, 3, 1, 1, 0xf0, 1 };
  memset(b + 6, 0xee, sizeof(b) - 6);
  CHECK(write(fd, b, sizeof(b)) == (ssize_t)sizeof(b) && recv(fd, b, sizeof(b), 0) == 7 && b[0] == 21 && recv(fd, b, sizeof(b), 0) == 0);
  /* ... and a client that does not end its side then has its place for 2 s more, not for 10 */
  const unsigned h0 = atomic_load(&why[TLS_WHY_HANDSHAKE]);
  CHECK(!WAIT_FOR(atomic_load(&why[TLS_WHY_HANDSHAKE]) != h0, 200));
  atomic_fetch_add(&g_tls_test_later_ms, 2100);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_HANDSHAKE]) == h0 + 1, 5000));
  close(fd);
  s = tls_dial(r, g_cli12, NULL, NULL);
  CHECK(ask(s, 5, 20) && hear(s, 15000) == 5 && write(SSL_get_fd(s), "\x17\x03\x03\0\x10" "0123456789abcdef", 21) == 21 && hear(s, 0) == -1 && ERR_GET_REASON(ERR_peek_last_error()) != 0);
  if (ERR_GET_REASON(ERR_peek_last_error()) <= SSL_AD_REASON_OFFSET) printf("  %s\n", ERR_error_string(ERR_peek_last_error(), NULL));
  CHECK(ERR_GET_REASON(ERR_peek_last_error()) > SSL_AD_REASON_OFFSET);      /* (an alert has come; which one depends on the cipher) */
  CHECK(recv(SSL_get_fd(s), b, 1, 0) == 0);  /* (a FIN is behind it: a reset can take it away on its way) */
  hangup(s);

  /* the end of karidns-tls: what is on its way arrives, with a close_notify; it does not wait for who takes nothing */
  s = tls_dial_small(r);
  SSL *const deaf = tls_dial_small(r), *const quiet = tls_dial_small(r);
  CHECK(ask(s, 303, 40) && answered(s, 5000) && ask(deaf, 304, 40) && answered(deaf, 5000));
  from = port_of(deaf);
  const int64_t t0 = ms_now();
  tls_proxy_stop(r->p);
  CHECK(hear_slowly(s, 303, 15000) && clean_end(s) && clean_end(quiet));
  rig_stop(r, 0);
  CHECK(ms_now() - t0 >= 2000 - 100 && ms_now() - t0 < 8000);
  atomic_store(&g_tls_test_later_ms, 0);
  hangup(s);
  hangup(quiet);
  hangup(deaf);
}

/* An answer of 60 KB for a client that is slow: all of it is in the kernel at once, and what counts is what the client takes from there */
static void test_tail(void) {
  rig_t *const r = rig_ready();
  _Atomic unsigned *const why = r->closed;
  SSL *const old = tls_dial(r, NULL, NULL, NULL);
  char raw[4096];
/* So much later; and karidns-tls has looked at its deadlines, and has heard how much room there is */
#define LATER(ms) do { atomic_fetch_add(&g_tls_test_later_ms, (ms)); atomic_store(&r->size, 0); for (int j_ = 0; j_ < 3; j_++) CHECK(ask(old, 7, 20) && hear(old, 12) == 7); atomic_store(&r->size, 60000); } while (0)
  /* it stands still for 45 s: the idle time is over after 30 s, but the end waits, and everything arrives */
  SSL *s = tls_dial_small(r);
  unsigned from = port_of(s);
  atomic_store(&r->size, 60000);
  CHECK(ask(s, 310, 40) && WAIT_FOR(stuck(r, from), 10000));
  LATER(31000);
  CHECK(WAIT_FOR(in_kernel_as(r, from, "FIN_WAIT_1", NULL), 10000));
  LATER(14000);
  CHECK(atomic_load(&why[TLS_WHY_IDLE]) == 0 && hear_slowly(s, 310, 60000) && ends_well(s));
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) == 1, 10000));
  /* 1,000 octets a second, for a minute: the idle time begins when it has everything.  (OpenSSL takes a record of 16 KB from the socket at a time, the last one some 15 s before we
   * have read it all) */
  s = tls_dial_small(r);
  from = port_of(s);
  CHECK(ask(s, 311, 40) && WAIT_FOR(stuck(r, from), 10000));
  static uint8_t all[60002];
  for (int i = 0; i < 12; i++) {
    CHECK(read_all(s, all + i * 5000, i < 11 ? 5000 : 5002));
    LATER(5000);
  }
  CHECK(all[0] == 60000 >> 8 && all[1] == (60000 & 255) && all[60001] == (uint8_t)(311 + 59999));
  LATER(10000);
  CHECK(ask(s, 312, 40) && hear(s, 60000) == 312 && atomic_load(&why[TLS_WHY_IDLE]) == 1);
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == 1, 10000));
  /* the same from one that has said that it will ask no more: the end waits for as long, and 10 s for its own end when it has everything */
  s = tls_dial_small(r);
  from = port_of(s);
  CHECK(ask(s, 315, 40) && SSL_shutdown(s) == 0 && WAIT_FOR(in_kernel_as(r, from, "FIN_WAIT_1", NULL), 10000));
  for (int i = 0; i < 12; i++) {
    CHECK(read_all(s, all + i * 5000, i < 11 ? 5000 : 5002));
    if (i < 8) LATER(5000);                /* (40 s: a while later its kernel has everything) */
  }
  CHECK(all[60001] == (uint8_t)(315 + 59999) && ends_well(s) && WAIT_FOR(in_kernel_as(r, from, "FIN_WAIT_2", NULL), 10000));
  LATER(0);
  LATER(12000);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == 2, 10000));
  hangup(s);
  /* a little now and then, which would take six minutes: what its small buffer holds, 4 KB each 25 s, makes good 8 s of them, and it is cut */
  s = tls_dial_small(r);
  from = port_of(s);
  CHECK(ask(s, 313, 40) && WAIT_FOR(stuck(r, from), 10000));
  int n = 0;
  long got = 0;
  for (; n < 12 && atomic_load(&why[TLS_WHY_IDLE]) == 1; n++) {
    CHECK(answered(s, 10000));             /* (all of it is read: then its kernel tells ours at once that there is room, and not when that asks, seconds later.  Once: more is on its way already) */
    const ssize_t k = recv(SSL_get_fd(s), raw, sizeof(raw), MSG_DONTWAIT);
    CHECK(k > 0);
    got += k;
    for (int i = 0; i < 5; i++) LATER(5000);
    (void)WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) != 1, 200);
  }
  printf("  %ld octets, some each 25 s: cut after %d s\n", got, n * 25);
  CHECK(n >= 3 && n <= 7 && got < 50000 && WAIT_FOR(!in_kernel(r, from), 10000));
  hangup(s);
  /* nothing at all: the idle time, and 30 s */
  s = tls_dial_small(r);
  from = port_of(s);
  CHECK(ask(s, 314, 40) && WAIT_FOR(stuck(r, from), 10000));
  LATER(31000);
  CHECK(WAIT_FOR(in_kernel_as(r, from, "FIN_WAIT_1", NULL), 10000));
  LATER(24000);
  CHECK(!WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) != 2, 300) && in_kernel(r, from));
  LATER(7000);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) == 3, 10000) && WAIT_FOR(!in_kernel(r, from), 10000));
  hangup(s);
  /* one that has everything and says nothing more, not even its own end: when the idle time is over it has its place for 2 s, for the close_notify, and not for 30 */
  s = tls_dial_small(r);
  from = port_of(s);
  atomic_store(&r->size, 0);
  long due = -1;                           /* (its kernel says a moment later that it has the answer) */
  CHECK(ask(s, 317, 40) && hear(s, 12) == 317 && WAIT_FOR(in_kernel_as(r, from, NULL, &due) && due == 0, 10000));
  LATER(31000);
  CHECK(answered(s, 10000) && !WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) != 3, 200));
  LATER(2100);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) == 4, 5000));
  hangup(s);
  /* the Backend asks for the end when the client has already said that it will ask no more: it waits for that end, and no client makes it wait longer than 10 s, however well it reads */
  s = tls_dial_small(r);
  from = port_of(s);
  const unsigned c0 = atomic_load(&why[TLS_WHY_CLIENT]);
  CHECK(ask(s, 316, 40) && WAIT_FOR(stuck(r, from), 10000) && SSL_shutdown(s) == 0 && WAIT_FOR(in_kernel_as(r, from, "FIN_WAIT_1", NULL), 10000));
  atomic_store(&r->close_last, true);
  poke(r);
  CHECK(WAIT_FOR(!atomic_load(&r->close_last), 10000));
  LATER(0);
  CHECK(answered(s, 5000) && recv(SSL_get_fd(s), raw, sizeof(raw), MSG_DONTWAIT) > 0);
  LATER(5000);
  CHECK(answered(s, 5000) && recv(SSL_get_fd(s), raw, sizeof(raw), MSG_DONTWAIT) > 0 && !WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) != c0, 200));
  LATER(6000);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_CLIENT]) == c0 + 1, 10000) && WAIT_FOR(!in_kernel(r, from), 10000));
  hangup(s);
  /* four of them, and the kernel takes one: 400 octets a second are progress, although a whole record of 16 KB needs 41 s.  And then 30 s without any */
  s = tls_dial_small(r);
  from = port_of(s);
  for (int i = 0; i < 4; i++) CHECK(ask(s, (uint16_t)(320 + i), 40));
  CHECK(WAIT_FOR(stuck(r, from), 10000));
  for (int i = 0; i < 15; i++) {
    CHECK(answered(s, 10000) && recv(SSL_get_fd(s), raw, sizeof(raw), MSG_DONTWAIT) > 0);
    LATER(10000);
  }
  CHECK(atomic_load(&why[TLS_WHY_STALLED]) == 0 && in_kernel(r, from));
  LATER(15000);
  LATER(16000);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_STALLED]) == 1, 10000) && WAIT_FOR(!in_kernel(r, from), 10000));
  hangup(s);
#undef LATER
  hangup(old);
  atomic_store(&r->size, 0);
  rig_stop(r, 0);
  atomic_store(&g_tls_test_later_ms, 0);
}

/* Octets that are no TLS, or TLS no more: that connection is over and no other */
static void test_garbage(void) {
  rig_t *const r = rig_ready();
  _Atomic unsigned *const why = r->closed;
  SSL *const other = tls_dial(r, NULL, NULL, NULL);
  char b[512];
  unsigned seed = 4711;
  for (int i = 0; i < 40; i++) {
    const int fd = dial(r);
    for (size_t k = 0; k < sizeof(b); k++) b[k] = (char)rand_r(&seed);
    if (i % 4 == 1) memcpy(b, "\x16\x03\x01\x01\xf0\x01", 6);      /* (looks like a ClientHello) */
    if (i % 4 == 2) memcpy(b, "\0\035\x12\x34\1\0\0\1", 8);        /* (plain DNS over TCP) */
    if (i % 4 != 3) (void)!write(fd, b, i % 8 < 4 ? sizeof(b) : 7);
    if (i % 8 >= 4 || i % 4 == 3) shutdown(fd, SHUT_WR);
    (void)!read(fd, b, sizeof(b));           /* (an alert, or nothing) */
    close(fd);
    CHECK(ask(other, (uint16_t)i, 20) && hear(other, 12) == i);
  }
  CHECK(WAIT_FOR(v64(&r->shm.handshake_errors) == 40 && atomic_load(&why[TLS_WHY_HANDSHAKE]) == 40, 10000));
  for (int i = 0; i < 10; i++) {             /* behind the handshake: a record that does not decrypt, one that is none */
    SSL *const s = tls_dial(r, i & 1 ? g_cli12 : NULL, NULL, NULL);
    CHECK(ask(s, 5, 20) && hear(s, 12) == 5);
    memset(b, 0xa0 + i, sizeof(b));
    if (i % 3) memcpy(b, "\x17\x03\x03\0\x30", 5);
    CHECK(write(SSL_get_fd(s), b, 100) == 100);
    CHECK(hear(s, 0) == -1);
    hangup(s);
    CHECK(ask(other, (uint16_t)(i + 50), 20) && hear(other, 12) == i + 50);
  }
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_LOST]) == 10, 5000));
  hangup(other);
  rig_stop(r, 0);
}

static bool errors_are(rig_t *r, unsigned long long n) { return WAIT_FOR(v64(&r->shm.reload_errors) == n, 5000); }

/* Records that OpenSSL takes without giving anything back: it goes on inside one call as long as they come.  One client sends 100,000 of them at once; the others are served meanwhile */
typedef struct { rig_t *r; _Atomic bool stop; int asked, good; int64_t worst; } beside_t;
static void *beside_thread(void *arg) {
  beside_t *const b = arg;
  SSL *const s = tls_dial(b->r, NULL, NULL, NULL);
  while (s && !atomic_load(&b->stop)) {
    const int64_t t0 = us_now();
    b->good += ask(s, (uint16_t)b->asked, 20) && hear(s, 12) == (uint16_t)b->asked;
    b->asked++;
    if (us_now() - t0 > b->worst) b->worst = us_now() - t0;
  }
  hangup(s);
  return NULL;
}

/* (within a minute: should karidns-tls overlook what it has not read, the probes of TCP bring it a little every few seconds, and that would go on for hours) */
static bool send_all(int fd, const uint8_t *p, size_t n) {
  for (const int64_t end = ms_now() + 60000; n > 0;) {
    if (ms_now() > end) return false;
    const ssize_t k = send(fd, p, n < 65536 ? n : 65536, MSG_NOSIGNAL);
    if (k <= 0) return false;
    p += k;
    n -= (size_t)k;
  }
  return true;
}

/* The flood is n octets at p on fd; it is over when karidns-tls has said something after it (a byte comes back).  true: in each turn it has read 64 times from one client at most, and then the others had
 * theirs.  (That is counted, and not how long they waited: a busy host lets them wait as well) */
static bool flood(rig_t *r, const char *what, int fd, const uint8_t *p, size_t n, unsigned records) {
  beside_t b = { .r = r };
  pthread_t th;
  char x[4096];
  while (recv(fd, x, sizeof(x), MSG_DONTWAIT) > 0) {
  }
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &(struct timeval){ 60, 0 }, sizeof(struct timeval));      /* (half a second of work on a quiet host, 16 s on a small one with much else to do) */
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &(struct timeval){ 60, 0 }, sizeof(struct timeval));
  pthread_create(&th, NULL, beside_thread, &b);
  usleep(50000);
  atomic_store(&g_tls_test_reads, 0);
  const unsigned all = atomic_load(&g_tls_test_all_reads);
  const int64_t t0 = us_now();
  CHECK(send_all(fd, p, n) && recv(fd, x, sizeof(x), 0) > 0);
  const int64_t took = us_now() - t0;
  atomic_store(&b.stop, true);
  pthread_join(th, NULL);
  CHECK(b.asked == b.good);
  CHECK(atomic_load(&g_tls_test_all_reads) - all >= records);      /* (one for each record at least: were many of them read at once, OpenSSL would go through all of those in one call) */
  const unsigned most = atomic_load(&g_tls_test_reads);
  printf("  %s: %.1f ms, %u reads in a turn; beside it %d answers, the slowest after %.1f ms\n", what, (double)took / 1000, most, b.good, (double)b.worst / 1000);
  return most == 64;
}

static void test_no_end(void) {
  rig_t *const r = rig_ready();
  commit_limits(r, 2, 600000, 600000, 0);    /* (making 100,000 key updates and reading them takes longer than the idle time where there is much else to do, and none of them is a query) */
  static uint8_t out[6 << 20];
  /* TLS 1.3 KeyUpdate (RFC 8446 4.6.3: any time after the handshake, as many as one likes), and a query behind them */
  const int fd = dial(r);
  SSL *const s = SSL_new(g_cli);
  BIO *const wb = BIO_new(BIO_s_mem());
  SSL_set_fd(s, fd);
  CHECK(SSL_connect(s) == 1 && ask(s, 1, 20) && hear(s, 12) == 1);
  SSL_set0_wbio(s, wb);                      /* (from here on into memory) */
  int ok = 0;
  for (int i = 0; i < 100000; i++) ok += SSL_key_update(s, SSL_KEY_UPDATE_NOT_REQUESTED) == 1 && SSL_do_handshake(s) == 1;
  CHECK(ok == 100000 && ask(s, 2, 20));
  int n = BIO_read(wb, out, sizeof(out));
  CHECK(n > 100000 * 20 && flood(r, "100,000 key updates", fd, out, (size_t)n, 100000));
  SSL_free(s);
  close(fd);
  ERR_clear_error();
  /* a ClientHello with 20,000 octets of padding (RFC 7685), one octet in each record */
  SSL *const h = SSL_new(g_cli);
  BIO *const hb = BIO_new(BIO_s_mem());
  SSL_set_bio(h, BIO_new(BIO_s_mem()), hb);
  SSL_set_connect_state(h);
  static uint8_t hello[70000];
  (void)SSL_do_handshake(h);
  n = BIO_read(hb, hello, 4096);
  CHECK(n > 100 && hello[0] == 22 && hello[5] == 1);
  const size_t pad = 20000, len = (size_t)n - 5 + 4 + pad;      /* the message with the extension: type 21, its length, zeros */
  uint8_t *const m = hello + 5;
  size_t x = 4 + 2 + 32;                     /* the place of the length of the extensions: behind the session id, the cipher suites and the compression methods */
  x += 1 + (size_t)m[x];
  x += 2 + (size_t)(m[x] << 8 | m[x + 1]);
  x += 1 + (size_t)m[x];
  const size_t ext = (size_t)(m[x] << 8 | m[x + 1]) + 4 + pad;
  CHECK(ext <= 65535);
  m[x] = (uint8_t)(ext >> 8);
  m[x + 1] = (uint8_t)ext;
  m[1] = (uint8_t)((len - 4) >> 16);
  m[2] = (uint8_t)((len - 4) >> 8);
  m[3] = (uint8_t)(len - 4);
  uint8_t *const e = m + (n - 5);
  e[0] = 0;
  e[1] = 21;
  e[2] = (uint8_t)(pad >> 8);
  e[3] = (uint8_t)pad;
  size_t k = 0;
  for (size_t i = 0; i < len; i++) {
    const uint8_t rec[6] = { 22, 3, 1, 0, 1, m[i] };
    memcpy(out + k, rec, 6);
    k += 6;
  }
  SSL_free(h);
  /* (the clock stands still: a slow host can need longer for them than the 10 s that a handshake has, and that is not looked at here) */
  atomic_store(&g_tls_test_clock_ms, ms_now() + atomic_load(&g_tls_test_later_ms) + 1000);
  const int fd2 = dial(r);
  CHECK(flood(r, "a ClientHello of 20,000 records", fd2, out, k, 20000));
  close(fd2);
  atomic_store(&g_tls_test_clock_ms, -1);
  ERR_clear_error();
  rig_stop(r, 0);
}

static void test_certificates(void) {
  rig_t *const r = rig_start(2);
  _Atomic unsigned *const why = r->closed;
  /* no certificate that can be used: the connections are closed, the process stays */
  send_ctx(r, ctx_msg(3, 1), g_a.crt, g_b.key, NULL);
  commit(r, 1, 0);
  CHECK(v64(&r->shm.reload_errors) == 1 && atomic_load(&r->shm.set_refused) == 1 && atomic_load(&r->shm.listeners_down) == 3);
  CHECK(tls_dial(r, NULL, NULL, NULL) == NULL && WAIT_FOR(atomic_load(&why[TLS_WHY_NOT_TAKEN]) == 1, 5000));
  /* one for each listener */
  send_ctx(r, ctx_msg(1, 2), g_a.crt, g_a.key, NULL);
  commit(r, 2, 0);
  CHECK(v64(&r->shm.reloads) == 1 && atomic_load(&r->shm.set_refused) == 0 && atomic_load(&r->shm.listeners_down) == 2);
  send_ctx(r, ctx_msg(2, 3), g_b.crt, g_b.key, NULL);
  commit(r, 3, 0);
  SSL *const held = tls_dial(r, NULL, NULL, NULL);
  CHECK(held && peer_is(held, "a.example.test"));
  atomic_store(&r->listener, 1);
  SSL *s = tls_dial(r, NULL, NULL, NULL);
  CHECK(s && peer_is(s, "b.example.test") && ask(s, 1, 20) && hear(s, 12) == 1 && atomic_load(&r->set) == 3);
  hangup(s);
  /* every bad one leaves b in use: another key, a key with a passphrase, no PEM, an empty file, one that is too large, one that cannot be read, a file too few, one too many */
  char *const big = malloc(1200000);
  memset(big, 'x', 1199999);
  big[1199999] = '\0';
  const char *const bad[][2] = { { g_a.crt, g_b.key }, { g_a.crt, g_enc }, { "x", g_a.key }, { "", g_a.key }, { big, g_a.key } };
  unsigned long long e = v64(&r->shm.reload_errors);
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    send_ctx(r, ctx_msg(2, 4), bad[i][0], bad[i][1], NULL);
    CHECK(errors_are(r, ++e));
  }
  free(big);
  tls_ctx_msg_t m = ctx_msg(2, 4);
  m.files = TLS_FILE_CERT | TLS_FILE_KEY;
  const int wo = open("/dev/null", O_WRONLY | O_CLOEXEC);
  const int good[3] = { text_fd(g_a.crt), text_fd(g_a.key), text_fd(g_ca.crt) }, unread[2] = { wo, good[1] };
  CHECK(send_msg(r, &m, sizeof(m), unread, 2) && errors_are(r, ++e));
#define FROM_THE_START() do { for (int i_ = 0; i_ < 3; i_++) CHECK(lseek(good[i_], 0, SEEK_SET) == 0); } while (0)      /* (what was sent shares the position: else they would be refused as empty) */
  FROM_THE_START();
  m.files |= TLS_FILE_CA;                    /* (the ca-file was lost: never without it) */
  CHECK(send_msg(r, &m, sizeof(m), good, 2) && errors_are(r, ++e));
  m.files = TLS_FILE_CERT | TLS_FILE_CA;     /* (a listener without a key) */
  CHECK(send_msg(r, &m, sizeof(m), good, 2) && errors_are(r, ++e));
  m.files = TLS_FILE_CERT | TLS_FILE_KEY;
  FROM_THE_START();
  CHECK(send_msg(r, &m, sizeof(m), good, 3) && errors_are(r, ++e));
  /* messages that are none: dropped.  One of another length may have been a certificate: the set is not complete */
  m.magic = 0;
  CHECK(send_msg(r, &m, sizeof(m), good, 2) && send_msg(r, &m, 5, good, 2) && send_msg(r, &m, sizeof(m), good, 0));
  CHECK(errors_are(r, ++e));
  for (int i = 0; i < 3; i++) close(good[i]);
  close(wo);
  commit(r, 5, 0);
  CHECK(atomic_load(&r->shm.set_refused) == e - 1 && atomic_load(&r->shm.listeners_down) == 0);
  s = tls_dial(r, NULL, NULL, NULL);
  CHECK(s && peer_is(s, "b.example.test"));
  hangup(s);
  /* the connection from before all that still works, with its old set */
  CHECK(ask(held, 9, 20) && hear(held, 12) == 9 && atomic_load(&r->set) == 2);
  hangup(held);

  /* ca-file: only with a certificate of that CA (TLS 1.2: the client learns it in the handshake) */
  send_ctx(r, ctx_msg(2, 6), g_b.crt, g_b.key, g_ca.crt);
  commit(r, 6, 0);
  SSL_CTX *const c12 = SSL_CTX_new(TLS_client_method());
  SSL_CTX_set_max_proto_version(c12, TLS1_2_VERSION);
  CHECK(tls_dial(r, c12, NULL, NULL) == NULL);
  BIO *const cb = BIO_new_mem_buf(g_leaf.crt, -1), *const kb = BIO_new_mem_buf(g_leaf.key, -1);
  X509 *const x = PEM_read_bio_X509(cb, NULL, NULL, NULL);
  EVP_PKEY *const k = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
  CHECK(SSL_CTX_use_certificate(c12, x) == 1 && SSL_CTX_use_PrivateKey(c12, k) == 1);
  s = tls_dial(r, c12, NULL, NULL);
  CHECK(s && ask(s, 3, 20) && hear(s, 12) == 3 && atomic_load(&r->flags) == TLS_READY_CLIENT_CERT);
  hangup(s);
  X509_free(x);
  EVP_PKEY_free(k);
  BIO_free(cb);
  BIO_free(kb);
  SSL_CTX_free(c12);
  ERR_clear_error();
  rig_stop(r, 0);
}

/* What OpenSSL, and so BIND, takes; a ticket is good until its key is replaced (RFC 9325 3.4) */
static void test_handshakes(void) {
  g_ticket_ms = 2500;
  rig_t *const r = rig_ready();
  g_ticket_ms = 3600000;
  static const char *const curve[] = { "P-256", "P-384", "P-521", "X25519", "X448" };
  for (size_t i = 0; i < sizeof(curve) / sizeof(curve[0]); i++) {
    SSL_CTX *const cc = SSL_CTX_new(TLS_client_method());
    CHECK(SSL_CTX_set1_groups_list(cc, curve[i]) == 1);
    SSL *const s = tls_dial(r, cc, NULL, NULL);
    if (!s) printf("  %s\n", curve[i]);
    CHECK(s != NULL);
    hangup(s);
    SSL_CTX_free(cc);
  }
  /* (when the key was replaced between the first connection and the second, nothing was resumed: once more) */
  for (int v = 0, again_v = 0; v < 2; v++) {
    SSL_CTX *const cc = v ? g_cli12 : g_cli;
    SSL *s = tls_dial_later(r, cc, NULL);
    CHECK(s && ask(s, 1, 20) && hear(s, 12) == 1);      /* (TLS 1.3: the tickets come with the first answer) */
    if (!s) break;
    SSL_SESSION *const old = SSL_get1_session(s);
    SSL_shutdown(s);                         /* (without it OpenSSL takes the session for broken) */
    hangup(s);
    int resumed = 0, tries = 0;
    for (const int64_t end = ms_now() + 9000; ms_now() < end; usleep(100000)) {
      s = tls_dial_later(r, cc, old);
      const bool again = s && SSL_session_reused(s);
      CHECK(s && ask(s, 2, 20) && hear(s, 12) == 2);
      if (s) SSL_shutdown(s);
      hangup(s);
      tries++;
      if (!again) break;
      resumed++;
    }
    SSL_SESSION_free(old);
    CHECK(tries == resumed + 1);
    if (resumed == 0 && again_v++ < 4) v--;
    else CHECK(resumed >= 1);
  }
  rig_stop(r, 0);
}

/* Many at once: some that come and go, some that ask much; every answer belongs to its question, and nothing is left at the end */
typedef struct { rig_t *r; unsigned seed; int asked, good, conns; } worker_t;
static void *client_thread(void *arg) {
  worker_t *const w = arg;
  for (int c = 0; c < 12; c++) {
    SSL_CTX *const ctx = rand_r(&w->seed) & 1 ? g_cli12 : NULL;
    SSL *const s = tls_dial_later(w->r, ctx, NULL);
    if (!s) continue;
    w->conns++;
    const int total = 1 + rand_r(&w->seed) % 60, wide = 1 + rand_r(&w->seed) % 30;
    int sent = 0, got = 0;
    while (got < total) {
      while (sent < total && sent - got < wide) {
        if (!ask(s, (uint16_t)(c * 100 + sent), 12 + (unsigned)(rand_r(&w->seed) % 900))) break;
        sent++;
        w->asked++;
      }
      if (hear(s, 0) != c * 100 + got) break;
      got++;
      w->good++;
    }
    if (rand_r(&w->seed) & 1) SSL_shutdown(s);
    hangup(s);
  }
  return NULL;
}

static void test_many(void) {
  const int before = open_fds();
  rig_t *const r = rig_ready();
  worker_t w[8];
  pthread_t th[8];
  atomic_store(&r->size, 700);
  for (int i = 0; i < 8; i++) {
    w[i] = (worker_t){ .r = r, .seed = (unsigned)i + 1 };
    pthread_create(&th[i], NULL, client_thread, &w[i]);
  }
  int asked = 0, good = 0, conns = 0;
  for (int i = 0; i < 8; i++) {
    pthread_join(th[i], NULL);
    asked += w[i].asked;
    good += w[i].good;
    conns += w[i].conns;
  }
  CHECK(conns == 96 && asked == good && asked > 1000);
  unsigned ends = 0;
  CHECK(WAIT_FOR((ends = atomic_load(&r->closed[TLS_WHY_CLIENT]) + atomic_load(&r->closed[TLS_WHY_LOST])) == 96, 30000));
  printf("  %d connections, %d queries, %u ends\n", conns, asked, ends);
  /* more than there are places: the Backend closes them, and karidns-tls does not hear of them */
  int fd[SLOTS + 4];
  for (int i = 0; i < SLOTS; i++) fd[i] = dial(r);
  CHECK(WAIT_FOR(atomic_load(&r->taken) == 96 + SLOTS, 5000));
  char x;
  for (int i = SLOTS; i < SLOTS + 4; i++) {
    fd[i] = dial(r);
    CHECK(read(fd[i], &x, 1) <= 0);
  }
  for (int i = 0; i < SLOTS + 4; i++) close(fd[i]);
  CHECK(WAIT_FOR(v64(&r->shm.handshake_errors) == SLOTS, 5000));
  rig_stop(r, 0);
  CHECK(open_fds() == before);
}

/* karidns-tls has found that the Backend breaks the rules of the link: it ends, with the number that says so */
static void rig_broken(rig_t *r) {
  void *got = NULL;
  const bool ended = WAIT_FOR(atomic_load(&g_proxy_ended), 20000);
  CHECK(ended);
  if (!ended) tls_proxy_stop(r->p);
  pthread_join(r->proxy, &got);
  CHECK((int)(intptr_t)got == TLS_EXIT_LINK && v64(&r->shm.link_broken) == 0);      /* (counted by the Backend alone) */
  atomic_store(&r->stop, true);
  poke(r);
  pthread_join(r->backend, NULL);
  tls_proxy_free(r->p);
  rig_free(r);
}

static void test_broken(void) {
  rig_t *const r = rig_ready();
  SSL *const s = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(s, 1, 20) && hear(s, 12) == 1);
  atomic_store(&r->poison, true);
  poke(r);
  rig_broken(r);
  CHECK(hear(s, 0) == -1);
  hangup(s);
}

/* The messages first ... first + n - 1 of a transfer, whole and in order; answers of 12 octets may come in between: how many in *others.  How many of the transfer came */
static unsigned hear_transfer(SSL *s, uint16_t first, unsigned n, unsigned *others) {
  unsigned k = 0;
  while (k < n) {
    const int id = hear(s, 0);
    if (id == first + (int)k) k++;
    else if (id >= 0 && id < 1000 && others) ++*others;
    else break;
  }
  return k;
}

/* So many transfers have had their end, and no channel is in use any more */
static bool channels_free(rig_t *r, unsigned uses) {
  bool back = WAIT_FOR(atomic_load(&r->xended[0]) + atomic_load(&r->xended[1]) == uses, 10000);
  /* (the use that has said its last word is the one that was given back) */
  for (int i = 0; i < (int)TLS_XFER_CHANNELS; i++) back = back && WAIT_FOR((uint32_t)(atomic_load(&r->mem->x[i].end.v) >> 40) == atomic_load(&r->mem->x[i].rel.v), 10000);
  return back;
}

/* Zone transfers: each through its channel, from a thread that waits for room and for the end */
static void test_transfers(void) {
  rig_t *const r = rig_ready();
  _Atomic unsigned *const why = r->closed;
  unsigned others = 0;
  /* 6 MB in 100 messages, and queries on the same connection that are answered in between (the client asks while it reads) */
  SSL *s = tls_dial(r, NULL, NULL, NULL);
  atomic_store(&r->xmsgs, 100);
  atomic_store(&r->xsize, 60000);
  atomic_store(&r->mode, XFER);
  const int64_t t0 = us_now();
  CHECK(ask(s, 2000, 40) && hear(s, 60000) == 2000);
  atomic_store(&r->mode, ECHO);
  for (int i = 0; i < 5; i++) CHECK(ask(s, (uint16_t)i, 20) && hear_transfer(s, (uint16_t)(2001 + 10 * i), 10, &others) == 10);
  CHECK(others >= 3 && hear_transfer(s, 2051, 49, &others) == 49);      /* (not behind the transfer) */
  /* its thread was rung each time there was room: four messages lie in the channel, so 24 waits for the net of a second otherwise */
  printf("  a transfer of 6 MB: %lld ms\n", (long long)(us_now() - t0) / 1000);
  CHECK(us_now() - t0 < 12000000);
  while (others < 5 && hear(s, 12) >= 0) others++;
  CHECK(others == 5 && channels_free(r, 1) && atomic_load(&r->xended[1]) == 1 && WAIT_FOR(atomic_load(&r->mem->x[0].rel.v) == 1, 5000));
  CHECK(sleeps(r, "after a transfer"));
  /* the connection stays: the next one, of one message */
  atomic_store(&r->xmsgs, 1);
  atomic_store(&r->xsize, 12);
  atomic_store(&r->mode, XFER);
  CHECK(ask(s, 3000, 40) && hear(s, 12) == 3000 && channels_free(r, 2) && atomic_load(&r->xended[1]) == 2);
  hangup(s);

  /* a client that does not read: its thread waits and karidns-tls sleeps, and the others are served; then it reads, and gets all of it */
  s = tls_dial_small(r);
  atomic_store(&r->xmsgs, 40);
  atomic_store(&r->xsize, 65535);
  atomic_store(&r->mode, XFER);
  CHECK(ask(s, 4000, 40) && answered(s, 5000));
  atomic_store(&r->mode, ECHO);
  SSL *const t = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(t, 7, 20) && hear(t, 12) == 7 && sleeps(r, "a transfer that is not read") && atomic_load(&r->xended[0]) + atomic_load(&r->xended[1]) == 2);
  atomic_fetch_add(&g_tls_test_later_ms, 40000);      /* (its thread has the limits, and nobody else: not the 30 s of a client that takes nothing, and not the idle time) */
  CHECK(!WAIT_FOR(atomic_load(&why[TLS_WHY_STALLED]) + atomic_load(&why[TLS_WHY_IDLE]) > 1, 1300) && atomic_load(&why[TLS_WHY_STALLED]) == 0);
  CHECK(hear_transfer(s, 4000, 40, NULL) == 40 && channels_free(r, 3) && atomic_load(&r->xended[1]) == 3);
  hangup(t);

  /* one that was cut: the client sees the end of the connection, without a close_notify (RFC 5936 2.3), and never a message in part as a whole one */
  atomic_store(&r->xcut, true);
  atomic_store(&r->xmsgs, 3);
  atomic_store(&r->mode, XFER);
  CHECK(ask(s, 5000, 40) && hear_transfer(s, 5000, 4, NULL) <= 3 && !(SSL_get_shutdown(s) & SSL_RECEIVED_SHUTDOWN) && WAIT_FOR(atomic_load(&why[TLS_WHY_CUT]) == 1, 5000));
  CHECK(channels_free(r, 4) && atomic_load(&r->xended[0]) == 1);
  hangup(s);
  atomic_store(&r->xcut, false);

  /* the client goes away in the middle: the thread hears it, and the channel comes back */
  s = tls_dial(r, NULL, NULL, NULL);
  atomic_store(&r->xmsgs, 1000);
  CHECK(ask(s, 6000, 40) && ask(s, 7000, 40) && hear(s, 65535) >= 6000);
  walk_away(s);
  CHECK(channels_free(r, 6) && atomic_load(&r->xended[0]) == 3 && sleeps(r, "transfers whose client has gone"));

  /* a message that is none while a transfer runs (CLOSE): the transfer is cut; the answers that were on their way arrive, to the last octet, and then the end without a close_notify and no reset */
  s = tls_dial_small(r);
  atomic_store(&r->mode, ECHO);
  /* (3 * 30000: what the kernel does not take of them, 36 KB at least, stays below TLS_GATE_MAX.  With more waiting for the client its next query is not sent, and how much the kernel takes depends on the
   * connections that this host has had before) */
  atomic_store(&r->size, 30000);
  const unsigned q3 = atomic_load(&r->queries);
  for (int i = 0; i < 3; i++) CHECK(ask(s, (uint16_t)(100 + i), 40));
  CHECK(WAIT_FOR(atomic_load(&r->queries) == q3 + 3, 5000) && answered(s, 5000));
  usleep(100000);
  atomic_store(&r->mode, XFER);
  CHECK(ask(s, 8000, 40) && WAIT_FOR(atomic_load(&r->xbegun) == 7 && atomic_load(&r->mem->x[atomic_load(&r->xlast)].tail.v) > 0, 5000));
  usleep(100000);
  CHECK(ask(s, 0, 5));
  CHECK(hear_slowly(s, 100, 30000) && hear_slowly(s, 101, 30000) && hear_slowly(s, 102, 30000));
  while (hear(s, 0) >= 8000) {
  }
  char x;
  CHECK(!(SSL_get_shutdown(s) & SSL_RECEIVED_SHUTDOWN) && recv(SSL_get_fd(s), &x, 1, 0) == 0);
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_ASKED]) == 1, 5000));
  CHECK(channels_free(r, 7) && atomic_load(&r->xended[0]) == 4);
  atomic_store(&r->size, 0);

  /* as many as there are channels, on several connections */
  atomic_store(&r->xmsgs, 30);
  atomic_store(&r->xsize, 30000);
  SSL *c[8];
  for (int i = 0; i < 8; i++) {
    c[i] = tls_dial(r, NULL, NULL, NULL);
    for (int k = 0; k < 4; k++) CHECK(ask(c[i], (uint16_t)(10000 + 100 * (4 * i + k)), 40));
  }
  for (int i = 0; i < 8; i++) {
    unsigned at[4] = { 0 }, n = 0, wrong = 0;
    for (; n < 120; n++) {
      const int id = hear(c[i], 30000), k = (id - 10000) / 100 - 4 * i;
      if (id < 10000 || k < 0 || k > 3 || (unsigned)(id % 100) != at[k]++) wrong++;
      if (id < 0) break;
    }
    CHECK(n == 120 && wrong == 0);
  }
  CHECK(channels_free(r, 7 + 32) && atomic_load(&r->xended[1]) == 3 + 32 && sleeps(r, "after 32 transfers"));
  for (int i = 0; i < 8; i++) hangup(c[i]);
  /* the end of karidns-tls while one runs: a close_notify for the others, and none for the client that has a part of a zone */
  s = tls_dial_small(r);
  SSL *const quiet = tls_dial(r, NULL, NULL, NULL), *const waits = tls_dial(r, NULL, NULL, NULL);
  atomic_store(&r->xmsgs, 40);
  CHECK(ask(s, 9000, 40) && answered(s, 5000));
  const unsigned q0 = atomic_load(&r->queries);
  atomic_store(&r->raw, R_EMPTY);          /* (one whose thread has nothing yet) */
  atomic_store(&r->mode, RAW);
  CHECK(ask(waits, 9100, 40) && WAIT_FOR(atomic_load(&r->queries) == q0 + 1, 5000) && sleeps(r, "two transfers that wait"));
  rig_stop(r, 0);
  CHECK(hear_transfer(s, 9000, 40, NULL) < 40 && !(SSL_get_shutdown(s) & SSL_RECEIVED_SHUTDOWN) && clean_end(quiet) && hear(waits, 0) == -1 && !(SSL_get_shutdown(waits) & SSL_RECEIVED_SHUTDOWN));
  hangup(s);
  hangup(waits);
  hangup(quiet);
  atomic_store(&g_tls_test_later_ms, 0);
}

/* What a transfer has written is an answer like any other: its thread has ended, and nobody but the time limits of the connection waits for the client.  All of the zone is in the kernel here */
static void test_transfer_end(void) {
  rig_t *const r = rig_ready();
  _Atomic unsigned *const why = r->closed, *const cut = &r->xended[0], *const whole = &r->xended[1];
  const size_t all = 5 * 12002;
  atomic_store(&r->xmsgs, 5);
  atomic_store(&r->xsize, 12000);
  unsigned n = 0;
  /* a client that stands still for 50 s, or for 25 s when it has said that it will ask no more (there is no idle time before the 30 s then): everything arrives, and the end is in order.  One that is slow:
   * test_tail() */
  for (unsigned k = 0; k < 2; k++) {
    SSL *const s = tls_dial_small(r);
    const unsigned from = port_of(s);
    atomic_store(&r->mode, XFER);
    CHECK(ask(s, 1000, 40) && (k == 0 || SSL_shutdown(s) == 0) && WAIT_FOR(stuck(r, from), 10000));
    n++;
    CHECK(channels_free(r, n) && atomic_load(whole) == n && WAIT_FOR(atomic_load(&r->mem->x[0].rel.v) == n, 5000));      /* (it has read nothing) */
    CHECK(sleeps(r, "the end of a transfer that is not read"));
    uint8_t some[4000];
    atomic_fetch_add(&g_tls_test_later_ms, k ? 25000 : 50000);
    usleep(1300000);                       /* (a look at the deadlines) */
    for (size_t i = 0; i < all; i += sizeof(some)) {
      CHECK(read_all(s, some, all - i < sizeof(some) ? all - i : sizeof(some)));
    }
    if (k) CHECK(ends_well(s));
    hangup(s);
  }
  CHECK(atomic_load(&why[TLS_WHY_STALLED]) == 0 && atomic_load(cut) == 0);
  /* the Backend wants the end (a message that is none) while the last octets are on their way: no client makes that longer, also not one that goes on taking a little */
  SSL *s = tls_dial_small(r);
  unsigned from = port_of(s);
  atomic_store(&r->mode, XFER);
  CHECK(ask(s, 1000, 40) && WAIT_FOR(stuck(r, from), 10000) && ask(s, 0, 5));
  const int64_t close_at = us_now();
  int turns = 0;
  for (char b[100]; turns < 1500 && in_kernel(r, from); turns++) {
    (void)recv(SSL_get_fd(s), b, sizeof(b), MSG_DONTWAIT);
    usleep(10000);
  }
  n++;
  CHECK(!in_kernel(r, from) && us_now() - close_at < 15000000 && channels_free(r, n) && WAIT_FOR(atomic_load(&why[TLS_WHY_ASKED]) == 1, 5000));
  hangup(s);
  /* 4,000 small ones on one connection, 16 open at a time, with a client that is slow to look: no more channels are in use than he has transfers open (backend_xfer() ends the test without one) */
  s = tls_dial(r, NULL, NULL, NULL);
  atomic_store(&r->xmsgs, 1);
  atomic_store(&r->xsize, 280);
  atomic_store(&r->mode, XFER);
  const int64_t t0 = us_now();
  unsigned asked = 0, got = 0;
  for (; asked < 16; asked++) CHECK(ask(s, (uint16_t)(1000 + asked), 40));
  while (got < 4000) {
    if (got % 16 == 0) usleep(300);
    if (hear(s, 280) < 1000) break;
    got++;
    if (asked < 4000 && !ask(s, (uint16_t)(1000 + asked++), 40)) break;
  }
  printf("  4000 small transfers: %lld ms\n", (long long)(us_now() - t0) / 1000);
  CHECK(got == 4000 && channels_free(r, n + 4000) && us_now() - t0 < 60000000);
  hangup(s);
  /* karidns-tls ends while the last octets are on their way: they are waited for, as those of an answer are, and the client sees an end in order */
  SSL *const last = tls_dial_small(r);
  from = port_of(last);
  atomic_store(&r->xmsgs, 5);
  atomic_store(&r->xsize, 12000);
  atomic_store(&r->mode, XFER);
  CHECK(ask(last, 1000, 40) && WAIT_FOR(stuck(r, from), 10000));
  tls_proxy_stop(r->p);
  CHECK(hear_transfer(last, 1000, 5, NULL) == 5 && ends_well(last));
  hangup(last);
  rig_stop(r, 0);
  atomic_store(&g_tls_test_later_ms, 0);
}

/* A Backend that has been taken over names a channel.  What it puts there costs karidns-tls no time: it is taken, breaks the link, or is nothing to do (a state that is called work and that nobody
 * takes would keep it awake for ever).  No transfer of a channel lasts longer than its connection */
static void test_hostile_channel(void) {
  static const char *const name[] = { "a channel with nothing in it", "messages for a client that does not read", "an end mark that says that the transfer runs", "the end mark of another use",
                                      "a position that cannot be", "octets that are no frame", "the same channel twice", "an end mark with another position", "an end mark of no kind", "a frame of another use" };
  _Static_assert(sizeof(name) / sizeof(name[0]) == R_N, "a name for each");
  for (int how = 0; how < R_N; how++) {
    rig_t *const r = rig_ready();
    SSL *const s = tls_dial_small(r);
    if (how == R_TWICE) {
      atomic_store(&r->mode, HOLD);
      CHECK(ask(s, 50, 40) && WAIT_FOR(atomic_load(&r->waiting) == 1, 5000));
    }
    atomic_store(&r->raw, how);
    atomic_store(&r->mode, RAW);
    CHECK(ask(s, 51, 40));
    if (how >= R_POSITION) {
      rig_broken(r);
      CHECK(hear(s, 0) == -1);
      hangup(s);
      continue;
    }
    CHECK(WAIT_FOR(atomic_load(&r->queries) == 2, 5000) && sleeps(r, name[how]));
    atomic_store(&r->mode, ECHO);
    SSL *const t = tls_dial(r, NULL, NULL, NULL);
    CHECK(ask(t, 52, 20) && hear(t, 12) == 52 && atomic_load(&r->mem->x[5].rel.v) == 0);
    /* (reset: after a FIN alone the client may still read, and nothing here would find out that it does not) */
    CHECK(setsockopt(SSL_get_fd(s), SOL_SOCKET, SO_LINGER, &(struct linger){ 1, 0 }, sizeof(struct linger)) == 0);
    hangup(s);
    CHECK(WAIT_FOR(atomic_load(&r->mem->x[5].rel.v) == 77, 5000) && sleeps(r, name[how]));
    hangup(t);
    rig_stop(r, 0);
  }
}

/* Whatever a client leaves behind, karidns-tls sleeps when there is nothing to do */
static void test_sleeps(void) {
  rig_t *const r = rig_start(2);
  send_ctx(r, ctx_msg(1, 1), g_a.crt, g_a.key, NULL);
  commit(r, 1, 0);
  CHECK(sleeps(r, "nobody is there"));
  /* a client for a listener without a certificate, and nobody else: it is not taken, and that is all */
  atomic_store(&r->listener, 1);
  for (int i = 1; i <= 3; i++) {
    CHECK(tls_dial(r, NULL, NULL, NULL) == NULL && WAIT_FOR(atomic_load(&r->closed[TLS_WHY_NOT_TAKEN]) == (unsigned)i, 5000));
    CHECK(sleeps(r, "after a client that was not taken"));
  }
  atomic_store(&r->no_socket, true);
  close(dial(r));
  CHECK(WAIT_FOR(atomic_load(&r->closed[TLS_WHY_NOT_TAKEN]) == 4, 5000) && sleeps(r, "after a datagram without a socket"));
  atomic_store(&r->no_socket, false);
  atomic_store(&r->listener, 0);
  /* one that says nothing, one in the middle of its handshake, one in the middle of a message */
  const int fd = dial(r), fd2 = dial(r);
  CHECK(write(fd2, "\x16\x03\x01\x02\x00\x01\x00", 7) == 7 && sleeps(r, "handshakes that do not go on"));
  SSL *const s = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(s, 1, 20) && hear(s, 12) == 1 && SSL_write(s, "\0\x20" "abc", 5) == 5 && sleeps(r, "half a message"));
  /* queries that wait for their answers, more than may be open */
  SSL *const q = tls_dial(r, NULL, NULL, NULL);
  atomic_store(&r->mode, HOLD);
  for (int i = 0; i < 30; i++) CHECK(ask(q, (uint16_t)i, 20));
  CHECK(WAIT_FOR(atomic_load(&r->waiting) == TLS_OPEN_MAX, 5000) && sleeps(r, "queries that wait"));
  CHECK(SSL_shutdown(q) == 0 && sleeps(r, "queries that wait, and a client that sends no more"));
  /* large answers for a client that reads nothing */
  atomic_store(&r->size, 65535);
  atomic_store(&r->mode, ECHO);
  atomic_store(&r->release, true);
  poke(r);
  CHECK(sleeps(r, "answers that are not read"));
  /* its reads used up in a turn, and nothing more in the socket: 32 key updates are 64 reads */
  for (int i = 0; i < 96; i++) CHECK(SSL_key_update(s, SSL_KEY_UPDATE_NOT_REQUESTED) == 1 && SSL_do_handshake(s) == 1);
  CHECK(sleeps(r, "after key updates"));
  /* a client that has gone while others are there */
  close(fd);
  CHECK(sleeps(r, "after one that left"));
  close(fd2);
  hangup(q);
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&r->shm.handshake_errors) >= 2, 5000) && sleeps(r, "all have gone"));
  rig_stop(r, 0);
}

/* No descriptor is left for a client, really: it is turned away at once, its place in the Backend is free again, and those that are there go on.  So for a certificate: the reload is refused, not
 * called complete without it */
static void test_full_table(void) {
  g_free_fds = 4;
  rig_t *const r = rig_ready();
  g_free_fds = -1;
  SSL *s[4];
  for (int i = 0; i < 4; i++) {
    s[i] = tls_dial(r, NULL, NULL, NULL);
    CHECK(ask(s[i], (uint16_t)i, 20) && hear(s[i], 12) == i);
  }
  for (unsigned i = 1; i <= 40; i++) {       /* (more than there are places: each place comes back) */
    CHECK(tls_dial(r, NULL, NULL, NULL) == NULL);
    CHECK(WAIT_FOR(atomic_load(&r->closed[TLS_WHY_NOT_TAKEN]) == i, 5000));
  }
  CHECK(atomic_load(&r->taken) == 44);
  const unsigned long long e0 = v64(&r->shm.reload_errors);
  send_ctx(r, ctx_msg(1, 2), g_b.crt, g_b.key, NULL);
  commit(r, 2, 0);
  CHECK(atomic_load(&r->shm.set_refused) == 1 && v64(&r->shm.reload_errors) == e0 + 1);
  for (int i = 0; i < 4; i++) CHECK(ask(s[i], 7, 20) && hear(s[i], 12) == 7);
  hangup(s[0]);
  hangup(s[1]);
  CHECK(WAIT_FOR(atomic_load(&r->closed[TLS_WHY_CLIENT]) == 2, 5000));
  SSL *t = tls_dial(r, NULL, NULL, NULL);
  CHECK(t && peer_is(t, "a.example.test") && ask(t, 8, 20) && hear(t, 12) == 8);
  hangup(t);
  CHECK(WAIT_FOR(atomic_load(&r->closed[TLS_WHY_CLIENT]) == 3, 5000));
  send_ctx(r, ctx_msg(1, 3), g_b.crt, g_b.key, NULL);
  commit(r, 3, 0);
  CHECK(atomic_load(&r->shm.set_refused) == 0);
  t = tls_dial(r, NULL, NULL, NULL);
  CHECK(t && peer_is(t, "b.example.test"));
  hangup(t);
  hangup(s[2]);
  hangup(s[3]);
  rig_stop(r, 0);
}

/* What a reload does to handshakes and sessions that have begun before it */
static void test_reload_between(void) {
  rig_t *const r = rig_ready();
  SSL *s = SSL_new(g_cli);
  SSL_set_fd(s, dial(r));
  SSL_set_connect_state(s);
  /* the ClientHello has been answered with a; then comes b */
  fcntl(SSL_get_fd(s), F_SETFL, O_NONBLOCK);
  CHECK(SSL_do_handshake(s) != 1);
  CHECK(poll(&(struct pollfd){ SSL_get_fd(s), POLLIN, 0 }, 1, 10000) == 1);
  send_ctx(r, ctx_msg(1, 2), g_b.crt, g_b.key, NULL);
  commit(r, 2, 0);
  fcntl(SSL_get_fd(s), F_SETFL, 0);
  CHECK(SSL_connect(s) == 1 && peer_is(s, "a.example.test") && ask(s, 1, 20) && hear(s, 12) == 1 && atomic_load(&r->set) == 0);
  hangup(s);
  /* a session from before a ca-file does not get past it: the certificate of the client is asked for, TLS 1.3 and 1.2.  With one of that CA it is served, and karidns-tls says that it had one */
  for (int v = 0; v < 2; v++) {
    SSL_CTX *const cc = v ? g_cli12 : g_cli;
    send_ctx(r, ctx_msg(1, 3), g_a.crt, g_a.key, NULL);
    commit(r, 10 + 10 * (uint32_t)v, 0);
    s = tls_dial(r, cc, NULL, NULL);
    CHECK(ask(s, 1, 20) && hear(s, 12) == 1 && atomic_load(&r->flags) == 0);
    SSL_SESSION *const old = SSL_get1_session(s);
    SSL_shutdown(s);
    hangup(s);
    send_ctx(r, ctx_msg(1, 4), g_a.crt, g_a.key, g_ca.crt);
    commit(r, 11 + 10 * (uint32_t)v, 0);
    s = tls_dial(r, cc, NULL, old);
    CHECK(!s || (!SSL_session_reused(s) && ask(s, 2, 20) && hear(s, 12) == -1));      /* (TLS 1.3: the client's handshake ends before it hears that) */
    hangup(s);
    SSL_SESSION_free(old);
    SSL_CTX *const mine = SSL_CTX_new(TLS_client_method());
    if (v) SSL_CTX_set_max_proto_version(mine, TLS1_2_VERSION);
    BIO *const cb = BIO_new_mem_buf(g_leaf.crt, -1), *const kb = BIO_new_mem_buf(g_leaf.key, -1);
    X509 *const x = PEM_read_bio_X509(cb, NULL, NULL, NULL);
    EVP_PKEY *const k = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
    CHECK(SSL_CTX_use_certificate(mine, x) == 1 && SSL_CTX_use_PrivateKey(mine, k) == 1);
    s = tls_dial(r, mine, NULL, NULL);
    CHECK(ask(s, 3, 20) && hear(s, 12) == 3 && atomic_load(&r->flags) == TLS_READY_CLIENT_CERT && atomic_load(&r->version) == (v ? TLS1_2_VERSION : TLS1_3_VERSION));
    SSL_SESSION *const good = SSL_get1_session(s);
    SSL_shutdown(s);
    hangup(s);
    /* another CA: the session of the old one is worth nothing either */
    send_ctx(r, ctx_msg(1, 5), g_a.crt, g_a.key, g_b.crt);
    commit(r, 12 + 10 * (uint32_t)v, 0);
    s = tls_dial(r, mine, NULL, good);
    CHECK(!s || (!SSL_session_reused(s) && ask(s, 4, 20) && hear(s, 12) == -1));
    hangup(s);
    SSL_SESSION_free(good);
    X509_free(x);
    EVP_PKEY_free(k);
    BIO_free(cb);
    BIO_free(kb);
    SSL_CTX_free(mine);
  }
  ERR_clear_error();
  rig_stop(r, 0);
}

static BIO *text_bio(const char *s) { return BIO_new_mem_buf(s, -1); }

/* A client with the certificate of p.  version: at most this one, 0: any */
static SSL_CTX *client_with(const pem_pair_t *p, int version) {
  SSL_CTX *const c = SSL_CTX_new(TLS_client_method());
  BIO *const cb = text_bio(p->crt), *const kb = text_bio(p->key);
  X509 *const x = PEM_read_bio_X509(cb, NULL, NULL, NULL);
  EVP_PKEY *const k = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL);
  if (version) SSL_CTX_set_max_proto_version(c, version);
  CHECK(SSL_CTX_use_certificate(c, x) == 1 && SSL_CTX_use_PrivateKey(c, k) == 1);
  X509_free(x);
  EVP_PKEY_free(k);
  BIO_free(cb);
  BIO_free(kb);
  return c;
}

/* A client that is let in: it is served, and what the Backend hears of its certificate */
static bool served(rig_t *r, SSL *s, uint16_t id, uint32_t flags, uint32_t set) { return ask(s, id, 20) && hear(s, 12) == id && atomic_load(&r->flags) == flags && atomic_load(&r->set) == set; }
/* ... or not.  (TLS 1.3: the client's own handshake ends before it hears that) */
static bool turned_away(SSL *s) {
  const bool no = !s || (ask(s, 1, 20), hear(s, 12) == -1);
  hangup(s);
  ERR_clear_error();
  return no;
}

/* The ca-file of a listener changes: who was let in by the old rule has to come again, whatever it was, and gets what the Backend has of it.  Listener 1 is another one, which is not touched */
static void test_ca_change(void) {
  rig_t *const r = rig_start(2);
  SSL_CTX *const leaf = client_with(&g_leaf, 0), *const b = client_with(&g_b, 0);
  send_ctx(r, ctx_msg(3, 1), g_a.crt, g_a.key, NULL);
  commit(r, 1, 0);
  atomic_store(&r->listener, 1);
  SSL *const other = tls_dial(r, NULL, NULL, NULL);
  CHECK(served(r, other, 1, 0, 1));
  atomic_store(&r->listener, 0);
  /* one that does nothing; one with 18 queries, of which the Backend takes 16; one that gets a zone; one in its handshake */
  SSL *const idle = tls_dial(r, leaf, NULL, NULL), *const busy = tls_dial(r, leaf, NULL, NULL), *const zone = tls_dial_small(r), *const shaking = SSL_new(leaf);
  CHECK(served(r, idle, 2, 0, 1));         /* (a certificate that nobody asked for says nothing) */
  atomic_store(&r->mode, XFER);
  atomic_store(&r->xmsgs, 100);
  atomic_store(&r->xsize, 60000);
  CHECK(ask(zone, 4000, 40) && answered(zone, 5000));
  atomic_store(&r->mode, HOLD);
  for (int i = 0; i < 18; i++) CHECK(ask(busy, (uint16_t)(100 + i), 20));
  CHECK(WAIT_FOR(atomic_load(&r->waiting) == TLS_OPEN_MAX, 5000));
  SSL_set_fd(shaking, dial(r));
  fcntl(SSL_get_fd(shaking), F_SETFL, O_NONBLOCK);
  CHECK(SSL_connect(shaking) != 1 && poll(&(struct pollfd){ SSL_get_fd(shaking), POLLIN, 0 }, 1, 10000) == 1);
  const unsigned before = atomic_load(&r->queries);
  send_ctx(r, ctx_msg(1, 2), g_a.crt, g_a.key, g_ca.crt);
  commit(r, 2, 0);
  CHECK(clean_end(idle));
  fcntl(SSL_get_fd(shaking), F_SETFL, 0);
  CHECK(SSL_connect(shaking) == 1 && clean_end(shaking));
  atomic_store(&r->release, true);
  poke(r);
  int got = 0;
  for (int id; (id = hear(busy, 12)) >= 0; got++) CHECK(id >= 100 && id < 116);
  CHECK(got == 16 && (SSL_get_shutdown(busy) & SSL_RECEIVED_SHUTDOWN));
  unsigned others = 0;
  CHECK(hear_transfer(zone, 4000, 100, &others) == 100 && others == 0 && clean_end(zone) && WAIT_FOR(atomic_load(&r->xended[1]) == 1, 5000));
  CHECK(atomic_load(&r->queries) == before);      /* (the last two of busy, and nothing of shaking) */
  hangup(idle);
  hangup(busy);
  hangup(zone);
  hangup(shaking);
  atomic_store(&r->mode, ECHO);
  /* the same ca-file with another certificate of the server, and a set that is refused: nobody has to go */
  CHECK(turned_away(tls_dial(r, NULL, NULL, NULL)));
  SSL *s = tls_dial(r, leaf, NULL, NULL);
  CHECK(served(r, s, 3, TLS_READY_CLIENT_CERT, 2));
  send_ctx(r, ctx_msg(1, 3), g_b.crt, g_b.key, g_ca.crt);
  commit(r, 3, 0);
  send_ctx(r, ctx_msg(1, 4), g_b.crt, g_b.key, "x");
  commit(r, 4, 0);
  CHECK(atomic_load(&r->shm.set_refused) == 1 && served(r, s, 4, TLS_READY_CLIENT_CERT, 2));
  /* the same text in a file of another name: for the Backend that is another ca-file, and it would refuse this client every transfer until he comes again (tls_ca_since()) */
  tls_ctx_msg_t named = ctx_msg(1, 4);
  named.ca_path = 77;
  send_ctx(r, named, g_b.crt, g_b.key, g_ca.crt);
  commit(r, 40, 0);
  CHECK(clean_end(s));
  hangup(s);
  s = tls_dial(r, leaf, NULL, NULL);
  CHECK(served(r, s, 4, TLS_READY_CLIENT_CERT, 4));
  send_ctx(r, named, g_b.crt, g_b.key, g_ca.crt);
  commit(r, 41, 0);
  CHECK(served(r, s, 4, TLS_READY_CLIENT_CERT, 4));
  SSL *t = tls_dial(r, leaf, NULL, NULL);
  CHECK(served(r, t, 5, TLS_READY_CLIENT_CERT, 4));
  /* another one: its clients are others */
  send_ctx(r, ctx_msg(1, 5), g_a.crt, g_a.key, g_b.crt);
  commit(r, 5, 0);
  CHECK(clean_end(s) && clean_end(t) && turned_away(tls_dial(r, leaf, NULL, NULL)));
  hangup(s);
  hangup(t);
  s = tls_dial(r, b, NULL, NULL);
  CHECK(served(r, s, 6, TLS_READY_CLIENT_CERT, 5));
  /* none any more */
  send_ctx(r, ctx_msg(1, 6), g_a.crt, g_a.key, NULL);
  commit(r, 6, 0);
  CHECK(clean_end(s));
  hangup(s);
  s = tls_dial(r, b, NULL, NULL);
  CHECK(served(r, s, 7, 0, 6));
  hangup(s);
  CHECK(served(r, other, 8, 0, 1) && sleeps(r, "after the changes"));
  hangup(other);
  SSL_CTX_free(leaf);
  SSL_CTX_free(b);
  rig_stop(r, 0);
}

/* A listener with a ca-file gives no tickets, although the setting says yes: a client whose certificate has expired is not let in by its old session */
static void test_expired(void) {
  rig_t *const r = rig_ready();
  send_ctx(r, ctx_msg(1, 2), g_a.crt, g_a.key, g_ca.crt);
  commit(r, 2, 0);
  BIO *const cb = text_bio(g_ca.crt), *const kb = text_bio(g_ca.key);
  X509 *const ca = PEM_read_bio_X509(cb, NULL, NULL, NULL);
  EVP_PKEY *const cak = PEM_read_bio_PrivateKey(kb, NULL, NULL, NULL), *const k = EVP_EC_gen("P-256");
  for (int v = 0; v < 2; v++) {
    SSL_CTX *mine = NULL;
    SSL *s = NULL;
    time_t end = 0;
    for (long life = 3; !s && life < 100; life *= 3) {      /* (a slow host: not in time for the first handshake) */
      pem_pair_t p;
      SSL_CTX_free(mine);
      end = time(NULL) + life;
      X509 *const x = make_cert(k, "short.example.test", ca, cak, -60, life);
      to_pem(&p, x, k);
      X509_free(x);
      mine = client_with(&p, v ? TLS1_2_VERSION : 0);
      s = tls_dial(r, mine, NULL, NULL);
      if (s && served(r, s, 1, TLS_READY_CLIENT_CERT, 2)) break;
      hangup(s);
      s = NULL;
    }
    CHECK(s != NULL);
    SSL_SESSION *const old = SSL_get1_session(s);
    CHECK(!SSL_SESSION_has_ticket(old));
    CHECK(WAIT_FOR(time(NULL) > end + 1, 40000));
    CHECK(turned_away(tls_dial(r, mine, NULL, old)) && turned_away(tls_dial(r, mine, NULL, NULL)));
    CHECK(served(r, s, 2, TLS_READY_CLIENT_CERT, 2));      /* (looked at when the connection is made, not later: docs/karidns.md) */
    SSL_SESSION_free(old);
    hangup(s);
    SSL_CTX_free(mine);
  }
  X509_free(ca);
  EVP_PKEY_free(cak);
  EVP_PKEY_free(k);
  BIO_free(cb);
  BIO_free(kb);
  ERR_clear_error();
  rig_stop(r, 0);
}

/* What the manager asks before the first start (--role check) */
static int verdict(const char *crt, const char *key, const char *ca, const char *ciphers, uint32_t listeners, bool end) {
  rig_t r;
  tls_ctx_msg_t m = ctx_msg(listeners, 0);
  dgram_pair(r.cert);
  if (fcntl(r.cert[1], F_SETFL, O_NONBLOCK) != 0) abort();
  if (ciphers) snprintf(m.ciphers, sizeof(m.ciphers), "%s", ciphers);
  if (crt) send_ctx(&r, m, crt, key, ca);
  else CHECK(send_msg(&r, &m, sizeof(m), NULL, 0));
  send_ctx(&r, ctx_msg(2, 0), g_b.crt, g_b.key, NULL);
  m = ctx_msg(0, 0);
  m.type = TLS_MSG_COMMIT;
  if (end) CHECK(send_msg(&r, &m, sizeof(m), NULL, 0));
  const int rc = tls_proxy_check(r.cert[1]);
  close(r.cert[0]);
  close(r.cert[1]);
  return rc;
}

static void test_check(void) {
  const int before = open_fds();
  CHECK(verdict(g_a.crt, g_a.key, NULL, NULL, 1, true) == 0 && verdict(g_a.crt, g_a.key, g_ca.crt, "HIGH", 1, true) == 0);
  CHECK(verdict(g_a.crt, g_b.key, NULL, NULL, 1, true) == TLS_EXIT_CERT && verdict(g_a.crt, g_enc, NULL, NULL, 1, true) == TLS_EXIT_CERT);
  CHECK(verdict(g_a.crt, g_a.key, "x", NULL, 1, true) == TLS_EXIT_CERT && verdict(g_a.crt, g_a.key, NULL, "NOSUCH", 1, true) == TLS_EXIT_CERT);
  CHECK(verdict(NULL, NULL, NULL, "HIGH", 0, true) == 0 && verdict(NULL, NULL, NULL, "NOSUCH", 0, true) == TLS_EXIT_CERT);
  CHECK(verdict(NULL, NULL, NULL, NULL, 1, true) == TLS_EXIT_CERT);      /* (one that a listener uses needs its files) */
  CHECK(verdict(g_a.crt, g_a.key, NULL, NULL, 1, false) == 1);
  CHECK(open_fds() == before);
}

/* tls-handshake-share, the arithmetic (tls_share.c): percent * 10 us for a millisecond, 100 ms at most */
static void test_share_count(void) {
  tls_share_t s;
  tls_share_init(&s);
  /* no limit until somebody says one */
  tls_share_spend(&s, 1000000000);
  CHECK(tls_share_may(&s) && tls_share_count(&s, 5) && tls_share_wait_ms(&s) == 0 && s.credit_us == 100000);
  tls_share_set(&s, 25, 1000);
  CHECK(s.percent == 25 && s.credit_us == 100000 && tls_share_may(&s));
  /* a debt is paid by waiting, and not a millisecond longer */
  tls_share_spend(&s, 99999);
  CHECK(tls_share_may(&s) && tls_share_wait_ms(&s) == 0);
  tls_share_spend(&s, 1);
  CHECK(!tls_share_may(&s) && tls_share_wait_ms(&s) == 1);
  tls_share_spend(&s, 1000);
  CHECK(tls_share_wait_ms(&s) == 5 && !tls_share_count(&s, 1004) && s.credit_us == 0 && tls_share_count(&s, 1005) && s.credit_us == 250);
  /* the same time counts once, and a clock that goes back not at all */
  CHECK(tls_share_count(&s, 1005) && s.credit_us == 250 && tls_share_count(&s, 900) && s.credit_us == 250 && tls_share_count(&s, 1006) && s.credit_us == 500);
  /* over a long time it is the share: every millisecond somebody wants a step of 700 us */
  int64_t used = 0;
  for (int64_t t = 1006; t < 1006 + 100000; t++)
    if (tls_share_count(&s, t)) {
      tls_share_spend(&s, 700);
      used += 700;
    }
  CHECK(used >= 24990000 && used <= 25010000);
  /* what is saved up has an end, also after a month */
  CHECK(tls_share_count(&s, 1000000) && s.credit_us == 100000 && tls_share_count(&s, 3000000000) && s.credit_us == 100000);
  /* a change holds from now on: the time before it counts with the share of then, and a debt stays */
  tls_share_spend(&s, 300000);
  tls_share_set(&s, 50, 3000000400);
  CHECK(s.credit_us == -100000 && tls_share_wait_ms(&s) == 201 && !tls_share_count(&s, 3000000200) && !tls_share_count(&s, 3000000600) && tls_share_count(&s, 3000000601));
  tls_share_spend(&s, 1000000);
  tls_share_set(&s, 100, 3000000602);
  CHECK(s.percent == 0 && tls_share_may(&s) && tls_share_wait_ms(&s) == 0);
  tls_share_set(&s, 1, 3000000603);
  CHECK(s.percent == 1 && s.credit_us == 100000);

  /* the line: after a second of waiting again and again, then once a minute; when they ask for less in between, the second begins anew */
  tls_share_init(&s);
  tls_share_set(&s, 10, 0);
  tls_share_spend(&s, 200000);
  CHECK(!tls_share_say(&s, 0) && !tls_share_say(&s, 999) && tls_share_say(&s, 1000) && !tls_share_say(&s, 1001) && !tls_share_say(&s, 60999) && tls_share_say(&s, 61000));
  CHECK(tls_share_count(&s, 1499) && s.credit_us == 49900 && s.since_ms == 0 && tls_share_count(&s, 1500) && s.since_ms == -1);
  CHECK(!tls_share_say(&s, 130000) && !tls_share_say(&s, 130999) && tls_share_say(&s, 131000));
}

/* ... and who is next */
static void test_share_sources(void) {
  static tls_sources_t t;
  t = (tls_sources_t){ .secret = 0x123456789abcdefu };
  struct sockaddr_storage a[6];
  static const char *const text[] = { "192.0.2.1", "192.0.2.2", "2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:3::1" };
  memset(a, 0, sizeof(a));                   /* (the last one: no address) */
  for (int i = 0; i < 5; i++) {
    a[i].ss_family = i < 2 ? AF_INET : AF_INET6;
    CHECK(inet_pton(a[i].ss_family, text[i], i < 2 ? (void *)&((struct sockaddr_in *)(void *)&a[i])->sin_addr : (void *)&((struct sockaddr_in6 *)(void *)&a[i])->sin6_addr) == 1);
  }
  uint32_t n[6];
  for (int i = 0; i < 6; i++) n[i] = tls_source_of(&t, &a[i]);
  CHECK(n[2] == n[3] && n[0] != n[1] && n[2] != n[4] && n[0] < TLS_SOURCES && n[5] < TLS_SOURCES);
  ((struct sockaddr_in *)(void *)&a[0])->sin_port = 77;
  CHECK(tls_source_of(&t, &a[0]) == n[0]);
  /* spread over the places, and another way in another process */
  static bool seen[TLS_SOURCES];
  int places = 0, same = 0;
  for (uint32_t i = 0; i < 4096; i++) {
    ((struct sockaddr_in *)(void *)&a[0])->sin_addr.s_addr = htonl(0x0a000000u + i);
    t.secret = 0x123456789abcdefu;
    const uint32_t x = tls_source_of(&t, &a[0]);
    places += !seen[x];
    seen[x] = true;
    t.secret = 0x123456789abcdeeu;
    same += tls_source_of(&t, &a[0]) == x;
  }
  CHECK(places > 960 && same < 40);
  /* a few handshakes make no difference; begun before not begun; much before little is what never happens */
  tls_source_spend(&t, 3, 4095);
  CHECK(tls_source_rank(&t, 3, 0, true) == 0 && tls_source_rank(&t, 3, 0, false) == 1 && tls_source_rank(&t, 4, 0, false) == 1);
  tls_source_spend(&t, 3, 1);
  CHECK(tls_source_rank(&t, 3, 0, true) == 2 && tls_source_rank(&t, 3, 0, true) > tls_source_rank(&t, 4, 0, false));
  /* ... but what the client itself has cost, and never less than nothing */
  CHECK(tls_source_rank(&t, 3, 1, true) == 0 && tls_source_rank(&t, 3, 1, false) == 1 && tls_source_rank(&t, 3, 5000, true) == 0);
  tls_source_spend(&t, 3, -5);
  CHECK(t.used_us[3] == 4096);
  /* halved every second, whatever the steps are in which it is counted */
  t.at_ms = 1000;
  tls_source_spend(&t, 3, 4096 * 7);
  tls_sources_count(&t, 1999);
  CHECK(t.used_us[3] == 32768);
  tls_sources_count(&t, 3500);
  CHECK(t.used_us[3] == 8192 && t.at_ms == 3000);
  tls_sources_count(&t, 4000);
  CHECK(t.used_us[3] == 4096);
  for (int i = 0; i < 4; i++) tls_source_spend(&t, 3, 0x7fffffff);
  CHECK(t.used_us[3] == UINT32_MAX / 2);
  tls_sources_count(&t, 4000 + 40000);
  CHECK(t.used_us[3] == 0);
}

extern _Atomic int g_tls_test_step_us, g_tls_test_source;
static void share(rig_t *r, uint32_t seq, uint32_t percent) {
  tls_ctx_msg_t m = ctx_msg(0, seq);
  m.type = TLS_MSG_COMMIT;
  m.handshake_share = percent;
  CHECK(send_msg(r, &m, sizeof(m), NULL, 0) && WAIT_FOR(atomic_load(&r->shm.set_seq) == seq, 10000));
}
/* A client that has sent its ClientHello, and the rest of its handshake.  (It reads from an empty BIO at first: when this thread stands still after the ClientHello, the answer is in the socket already) */
static SSL *tls_begin(const rig_t *r) {
  SSL *const s = SSL_new(g_cli);
  const int fd = dial(r);
  SSL_set_wfd(s, fd);
  SSL_set0_rbio(s, BIO_new(BIO_s_mem()));
  CHECK(SSL_connect(s) != 1);
  ERR_clear_error();
  SSL_set_rfd(s, fd);
  return s;
}
static bool tls_end(SSL *s) { return SSL_connect(s) == 1; }

/* New handshakes wait when their share is used up, and nobody else does.  The clock stands still, and each step in which karidns-tls sends something costs 400 ms: nothing here depends on the host.  A
 * handshake of TLS 1.3 has two of them, the answer to the ClientHello and the tickets */
static void test_share(void) {
  int64_t now = 1000000;
  atomic_store(&g_tls_test_clock_ms, now);
  rig_t *const r = rig_ready();
  _Atomic uint64_t *const done = &r->shm.handshakes, *const cpu = &r->shm.handshake_cpu_us, *const delayed = &r->shm.handshakes_delayed;
#define LATER(ms) do { atomic_store(&g_tls_test_clock_ms, now += (ms)); CHECK(ask(old, 7, 20) && hear(old, 12) == 7); } while (0)
/* The steps that have been counted.  A step is over when it is: a client that goes on before that can be served in the same step */
#define PAID(steps) (WAIT_FOR(v64(cpu) - c0 >= (steps) * 400000ull, 10000) && v64(cpu) - c0 == (steps) * 400000ull)
  SSL *const old = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(old, 1, 20) && hear(old, 12) == 1 && v64(done) == 1 && v64(cpu) > 0 && v64(delayed) == 0);
  atomic_store(&g_tls_test_step_us, 400000);
  atomic_store(&g_tls_test_source, 5);
  share(r, 2, 10);
  const unsigned long long c0 = v64(cpu);
  /* the first step is paid with what was saved up; the second one has to wait: -300 ms at 10 % are 3 s and a moment */
  SSL *const a = tls_begin(r);
  CHECK(answered(a, 10000) && PAID(1) && tls_end(a) && ask(a, 21, 20) && WAIT_FOR(v64(delayed) == 1, 10000) && v64(done) == 1 && PAID(1));
  int ok = 0;
  for (int i = 0; i < 50; i++) ok += ask(old, (uint16_t)i, 20) && hear(old, 12) == i;      /* (the connections that are there) */
  CHECK(ok == 50 && v64(done) == 1);
  LATER(3000);
  CHECK(v64(done) == 1);
  LATER(1);
  CHECK(WAIT_FOR(v64(done) == 2, 10000) && hear(a, 12) == 21 && PAID(2) && v64(delayed) == 1);
  /* two more: the first is ended before the second is begun, although that has waited longer by then */
  SSL *const b = tls_begin(r), *const c = tls_begin(r);
  CHECK(WAIT_FOR(v64(delayed) == 3, 10000) && !answered(b, 100) && !answered(c, 0));
  LATER(4000);
  CHECK(answered(b, 10000) && PAID(3) && tls_end(b) && ask(b, 22, 20) && ask(old, 8, 20) && hear(old, 12) == 8 && !answered(c, 100) && v64(done) == 2);
  LATER(4000);
  CHECK(WAIT_FOR(v64(done) == 3, 10000) && hear(b, 12) == 22 && !answered(c, 100) && PAID(4));
  /* those who wait do not keep the thread awake */
  CHECK(sleeps(r, "handshakes that wait for their share"));
  /* a reload without a limit lets go of those who wait */
  share(r, 3, 100);
  CHECK(answered(c, 10000) && PAID(5) && tls_end(c) && ask(c, 23, 20) && hear(c, 12) == 23 && v64(done) == 4 && v64(delayed) == 3 && PAID(6));
  /* a client of another source, which has used nothing, comes before one that has waited longer */
  share(r, 4, 10);
  const unsigned gone = atomic_load(&r->closed[TLS_WHY_HANDSHAKE]);
  SSL *const g = tls_begin(r);
  CHECK(answered(g, 10000));
  SSL *const h = tls_begin(r);
  CHECK(WAIT_FOR(v64(delayed) == 4, 10000));
  atomic_store(&g_tls_test_source, 6);
  SSL *const f = tls_begin(r);
  CHECK(WAIT_FOR(v64(delayed) == 5, 10000));
  LATER(3001);
  CHECK(answered(f, 10000) && !answered(h, 100) && PAID(8));
  share(r, 5, 100);
  CHECK(answered(h, 10000) && PAID(9));
  hangup(f);
  hangup(g);
  hangup(h);
  CHECK(WAIT_FOR(atomic_load(&r->closed[TLS_WHY_HANDSHAKE]) == gone + 3, 10000));
  /* who waits too long is closed, and does not count as begun */
  share(r, 6, 1);
  SSL *const d = tls_begin(r);
  CHECK(answered(d, 10000));
  SSL *const e = tls_begin(r);
  CHECK(WAIT_FOR(v64(delayed) == 6, 10000));
  LATER(10001);
  CHECK(WAIT_FOR(atomic_load(&r->closed[TLS_WHY_HANDSHAKE_TIME]) == 2, 10000) && v64(done) == 4 && PAID(10));
  atomic_store(&g_tls_test_source, -1);
  /* with the real clock: it wakes up when their time has come, and not at its next look at the deadlines.  A step costs all that can be saved up, so each one has to wait: 40 handshakes are 80 steps of
   * 101 ms, 8 s in all (some 40 s when only the next client or the look at the deadlines wakes it).  When karidns-tls stands still after its answer, OpenSSL finds that of the client and ends the
   * handshake in the same step: so the least time goes by what was counted, but for the first step, which was saved up, and the last one, which nobody waits for */
  atomic_store(&g_tls_test_step_us, 100000);
  atomic_store(&g_tls_test_clock_ms, -1);
  share(r, 7, 99);
  const unsigned long long c1 = v64(cpu);
  const int64_t t0 = ms_now();
  ok = 0;
  for (int i = 0; i < 40; i++) {
    SSL *const n = tls_dial(r, NULL, NULL, NULL);
    ok += ask(n, (uint16_t)i, 20) && hear(n, 12) == i;
    hangup(n);
  }
  const int64_t took = ms_now() - t0, counted = (int64_t)(v64(cpu) - c1) / 1000;
  if (counted < 3900 || took * 99 / 100 < counted - 205 || took >= 25000) printf("  40 handshakes took %lld ms, %lld ms were counted\n", (long long)took, (long long)counted);
  CHECK(ok == 40 && counted >= 3900 && counted <= 8000 && took * 99 / 100 >= counted - 205 && took < 25000);
  atomic_store(&g_tls_test_step_us, -1);
  hangup(a);
  hangup(b);
  hangup(c);
  hangup(d);
  hangup(e);
  hangup(old);
  rig_stop(r, 0);
#undef LATER
#undef PAID
}

/* Who gives up while he waits, and who is next then.  The clock stands still as in test_share(); a step costs 200 ms, which are 2 s at 10 % */
static void test_give_up(void) {
  int64_t now = 1000000;
  atomic_store(&g_tls_test_clock_ms, now);
  rig_t *const r = rig_ready();
  _Atomic uint64_t *const done = &r->shm.handshakes, *const cpu = &r->shm.handshake_cpu_us, *const delayed = &r->shm.handshakes_delayed;
  _Atomic unsigned *const gone = &r->closed[TLS_WHY_HANDSHAKE];
  unsigned g0;
#define LATER(ms) do { atomic_store(&g_tls_test_clock_ms, now += (ms)); CHECK(ask(old, 7, 20) && hear(old, 12) == 7); } while (0)
#define PAID(steps) (WAIT_FOR(v64(cpu) - c0 >= (steps) * 200000ull, 10000) && v64(cpu) - c0 == (steps) * 200000ull)
#define WAITS(s) do { const unsigned long long d_ = v64(delayed); s = tls_begin(r); CHECK(WAIT_FOR(v64(delayed) == d_ + 1, 10000)); } while (0)
  SSL *const old = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(old, 1, 20) && hear(old, 12) == 1);
  atomic_store(&g_tls_test_step_us, 200000);
  atomic_store(&g_tls_test_source, 5);
  share(r, 2, 10);
  const unsigned long long c0 = v64(cpu), d0 = v64(done);
  SSL *const a = tls_begin(r), *x[5], *y[3], *z[3];
  CHECK(answered(a, 10000) && PAID(1));
  /* nobody has given up: the oldest is next */
  for (int i = 0; i < 5; i++) WAITS(x[i]);
  LATER(1001);
  CHECK(answered(x[0], 10000) && PAID(2) && !answered(x[4], 100) && !answered(x[1], 0));
  /* one gives up: it costs nothing, its place is free at once, and the newest is next */
  g0 = atomic_load(gone);
  hangup(x[1]);
  CHECK(WAIT_FOR(atomic_load(gone) == g0 + 1, 10000));
  LATER(2000);
  CHECK(answered(x[4], 10000) && PAID(3) && !answered(x[2], 100) && !answered(x[3], 0));
  LATER(2000);
  CHECK(answered(x[3], 10000) && PAID(4) && !answered(x[2], 100));
  LATER(2000);
  CHECK(answered(x[2], 10000) && PAID(5));
  /* ... but the fourth is the oldest again, and after 10 s everyone is */
  for (int i = 0; i < 3; i++) WAITS(y[i]);
  LATER(2000);
  CHECK(answered(y[0], 10000) && PAID(6) && !answered(y[1], 100) && !answered(y[2], 0));
  LATER(2001);
  CHECK(answered(y[1], 10000) && PAID(7) && !answered(y[2], 100));
  /* one that goes before it has waited for long says nothing about the wait */
  for (int i = 0; i < 3; i++) WAITS(z[i]);
  LATER(400);
  g0 = atomic_load(gone);
  hangup(z[0]);
  CHECK(WAIT_FOR(atomic_load(gone) == g0 + 1, 10000));
  LATER(1600);
  CHECK(answered(y[2], 10000) && PAID(8) && !answered(z[2], 100) && !answered(z[1], 0));
  /* one that is still there when its time is over has waited in vain as well */
  share(r, 3, 1);
  LATER(10001);
  CHECK(WAIT_FOR(atomic_load(&r->closed[TLS_WHY_HANDSHAKE_TIME]) >= 2, 10000) && PAID(8));
  for (int i = 0; i < 5; i++) hangup(i == 1 ? NULL : x[i]);
  for (int i = 0; i < 3; i++) hangup(y[i]);
  hangup(z[1]);
  hangup(z[2]);
  hangup(a);
  share(r, 4, 10);
  for (int i = 0; i < 3; i++) WAITS(z[i]);
  LATER(2001);
  CHECK(answered(z[2], 10000) && PAID(9) && !answered(z[0], 100) && !answered(z[1], 0));

  /* what a client has cost itself does not put it behind others: it is ended before one of another address, which has used nothing, is begun */
  share(r, 5, 100);                        /* (the rest of them; and all is made good) */
  CHECK(answered(z[0], 10000) && answered(z[1], 10000) && PAID(11));
  for (int i = 0; i < 3; i++) hangup(z[i]);
  share(r, 6, 10);
  atomic_store(&g_tls_test_source, 7);
  SSL *b = tls_begin(r), *c;
  CHECK(answered(b, 10000) && PAID(12));
  atomic_store(&g_tls_test_source, 8);
  WAITS(c);
  const unsigned long long d1 = v64(delayed);
  CHECK(tls_end(b) && ask(b, 31, 20) && WAIT_FOR(v64(delayed) == d1 + 1, 10000));
  LATER(2001);
  CHECK(WAIT_FOR(v64(done) == d0 + 1, 10000) && hear(b, 12) == 31 && PAID(13) && !answered(c, 100));
  /* a client that has sent the end of its handshake, a query and then a FIN can still read: it is served.  One that has reset the connection is not */
  LATER(2001);
  CHECK(answered(c, 10000) && PAID(14) && tls_end(c) && ask(c, 32, 20) && shutdown(SSL_get_fd(c), SHUT_WR) == 0);
  LATER(2001);
  CHECK(WAIT_FOR(v64(done) == d0 + 2, 10000) && hear(c, 12) == 32 && PAID(15));
  hangup(b);
  hangup(c);
  LATER(2001);
  b = tls_begin(r);
  CHECK(answered(b, 10000) && PAID(16) && tls_end(b) && ask(b, 33, 20));
  g0 = atomic_load(gone);
  const struct linger cut = { 1, 0 };
  CHECK(setsockopt(SSL_get_fd(b), SOL_SOCKET, SO_LINGER, &cut, sizeof(cut)) == 0);
  hangup(b);
  CHECK(WAIT_FOR(atomic_load(gone) == g0 + 1, 10000));
  LATER(3000);
  CHECK(v64(done) == d0 + 2 && PAID(16));

  /* what an address has used is forgotten: after 8 s its next client is like one of an address that has used nothing, and it came first */
  atomic_store(&g_tls_test_source, 9);
  b = tls_begin(r);
  CHECK(answered(b, 10000) && PAID(17));
  LATER(4000);
  LATER(4000);
  share(r, 7, 100);
  share(r, 8, 10);
  atomic_store(&g_tls_test_source, 10);
  SSL *const f = tls_begin(r);             /* (it uses up what is left) */
  CHECK(answered(f, 10000) && PAID(18));
  SSL *g, *h;
  atomic_store(&g_tls_test_source, 9);
  WAITS(g);
  atomic_store(&g_tls_test_source, 11);
  WAITS(h);
  LATER(2001);
  CHECK(answered(g, 10000) && PAID(19) && !answered(h, 100));
  atomic_store(&g_tls_test_step_us, -1);
  atomic_store(&g_tls_test_source, -1);
  hangup(b);
  hangup(f);
  hangup(g);
  hangup(h);
  hangup(old);
  rig_stop(r, 0);
  atomic_store(&g_tls_test_clock_ms, -1);
#undef PAID
}

/* More clients than the share can serve, and than there are places: they give up after 3 s and come again at once.  A step costs 25 ms (an RSA key of 4096 bits on a slow CPU), so 25 % of a CPU are 5
 * handshakes a second, and with 23 places the oldest has waited for 4.6 s: whoever is served in the order in which they came has gone, or is about to.  With "patient" the first
 * five of them wait for 9.5 s, and the others go after 0.6 s: these five may not stay behind them for ever.  The clock goes on by 100 ms at a time */
static void crowd(bool many_addresses, bool patient) {
  enum { CROWD = 30, TICKS = 400, FIRST = 100, PATIENT = 5 };
  int64_t now = 1000000;
  atomic_store(&g_tls_test_clock_ms, now);
  atomic_store(&g_tls_test_source, 5);
  rig_t *const r = rig_ready();
  SSL *const old = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(old, 1, 20) && hear(old, 12) == 1);
  atomic_store(&g_tls_test_step_us, 25000);
  share(r, 2, 25);
  struct { SSL *s; int64_t since; bool half; } c[CROWD] = { 0 };
  const struct linger cut = { 1, 0 };
  int good = 0, tired = 0, good_patient = 0;
  for (int t = 0; t < TICKS; t++) {
    if (many_addresses) atomic_store(&g_tls_test_source, 100 + t);
    for (int i = 0; i < CROWD; i++) {
      const int64_t waits = !patient ? 3000 : i < PATIENT ? 9500 : 600;
      if (!c[i].s) {
        c[i].s = tls_begin(r);
        c[i].since = now;
        c[i].half = false;
      } else if (answered(c[i].s, 0)) {      /* (our answer; the tickets, with which the handshake is done here too; or it was turned away) */
        char x;
        const bool end = c[i].half || !tls_end(c[i].s);
        if (c[i].half && recv(SSL_get_fd(c[i].s), &x, 1, MSG_PEEK) == 1) {
          good += t >= FIRST;
          good_patient += t >= FIRST && i < PATIENT;
        }
        c[i].half = true;
        ERR_clear_error();
        if (!end) continue;
        setsockopt(SSL_get_fd(c[i].s), SOL_SOCKET, SO_LINGER, &cut, sizeof(cut));      /* (the server's end of it would get a reset, and those are 200 a second at most) */
        hangup(c[i].s);
        c[i].s = NULL;
      } else if (now - c[i].since >= waits) {
        tired += t >= FIRST;
        hangup(c[i].s);
        c[i].s = NULL;
      }
    }
    atomic_store(&g_tls_test_clock_ms, now += 100);
    CHECK(ask(old, 7, 20) && hear(old, 12) == 7 && ask(old, 8, 20) && hear(old, 12) == 8);
  }
  const int could = (TICKS - FIRST) / 10 * 5;
  printf("  %s: %d handshakes, %d of them for %d patient clients, %d are possible; %d clients gave up\n", many_addresses ? "many addresses" : "one address", good, patient ? good_patient : 0, patient ? PATIENT : 0, could, tired);
  CHECK(good >= could * 6 / 10 && good <= could + 10 && tired > 0 && (!patient || good_patient >= could / 10));      /* (a quarter of all is theirs) */
  atomic_store(&g_tls_test_step_us, -1);
  atomic_store(&g_tls_test_source, -1);
  for (int i = 0; i < CROWD; i++) hangup(c[i].s);
  hangup(old);
  rig_stop(r, 0);
  atomic_store(&g_tls_test_clock_ms, -1);
#undef LATER
}
/* Those who wait for their handshake cost nothing in the turns of the others: each one is looked at once when it begins to wait, and once when it leaves */
extern _Atomic unsigned g_tls_test_looked;
static void test_waiting(void) {
  enum { WAIT = 20, LEAVE = 10 };
  int64_t now = 1000000;
  atomic_store(&g_tls_test_clock_ms, now);
  rig_t *const r = rig_ready();
  SSL *const old = tls_dial(r, NULL, NULL, NULL), *w[WAIT];
  CHECK(ask(old, 1, 20) && hear(old, 12) == 1);
  atomic_store(&g_tls_test_step_us, 400000);
  share(r, 2, 1);
  SSL *const first = tls_begin(r);          /* (it uses up the share for half a minute) */
  CHECK(answered(first, 10000));
  atomic_store(&g_tls_test_looked, 0);
  const unsigned long long d0 = v64(&r->shm.handshakes_delayed);
  for (int i = 0; i < WAIT; i++) w[i] = tls_begin(r);
  CHECK(WAIT_FOR(v64(&r->shm.handshakes_delayed) == d0 + WAIT, 10000) && atomic_load(&g_tls_test_looked) == WAIT);
  for (int i = 0; i < 100; i++) CHECK(ask(old, (uint16_t)i, 20) && hear(old, 12) == i);
  CHECK(atomic_load(&g_tls_test_looked) == WAIT);
  /* some leave, from the front, the middle and the end: they are found, and nobody else is looked at */
  const unsigned gone = atomic_load(&r->closed[TLS_WHY_HANDSHAKE]);
  for (int i = 0; i < LEAVE; i++) {
    const int k = i < 3 ? i : i < 7 ? 5 + i : WAIT - 1 - (i - 7);
    hangup(w[k]);
    w[k] = NULL;
  }
  CHECK(WAIT_FOR(atomic_load(&r->closed[TLS_WHY_HANDSHAKE]) == gone + LEAVE, 10000) && atomic_load(&g_tls_test_looked) == WAIT + LEAVE);
  /* the others are all served when they may */
  atomic_store(&g_tls_test_step_us, 0);
  share(r, 3, 100);
  int good = 0;
  for (int i = 0; i < WAIT; i++) good += w[i] && tls_end(w[i]) && ask(w[i], (uint16_t)(i + 1), 20) && hear(w[i], 12) == i + 1;
  CHECK(good == WAIT - LEAVE && tls_end(first) && ask(first, 9, 20) && hear(first, 12) == 9);
  for (int i = 0; i < WAIT; i++) hangup(w[i]);
  hangup(first);
  hangup(old);
  atomic_store(&g_tls_test_step_us, -1);
  rig_stop(r, 0);
  atomic_store(&g_tls_test_clock_ms, -1);
}
static void test_crowd(void) {
  for (int i = 0; i < 4; i++) crowd(i & 1, i & 2);
}

/* The time limits, with a clock that is put forward; a handshake that was not finished in time is counted as failed */
static void test_time(void) {
  rig_t *const r = rig_ready();
  _Atomic unsigned *const why = r->closed;
  char x;
  const int fd = dial(r), fd2 = dial(r);
  CHECK(write(fd2, "\x16\x03\x01\x02\x00\x01\x00", 7) == 7 && WAIT_FOR(atomic_load(&r->taken) == 2, 5000));
  SSL *const s = tls_dial(r, NULL, NULL, NULL);
  CHECK(ask(s, 1, 20) && hear(s, 12) == 1);
  const unsigned long long e0 = v64(&r->shm.handshake_errors);
  atomic_store(&g_tls_test_later_ms, 11000);
  CHECK(ask(s, 2, 20) && hear(s, 12) == 2);
  CHECK(read(fd, &x, 1) <= 0 && read(fd2, &x, 1) <= 0 && WAIT_FOR(atomic_load(&why[TLS_WHY_HANDSHAKE_TIME]) == 2, 5000) && v64(&r->shm.handshake_errors) == e0 + 2);
  close(fd);
  close(fd2);
  atomic_store(&g_tls_test_later_ms, 45000);
  CHECK(clean_end(s));
  hangup(s);
  CHECK(WAIT_FOR(atomic_load(&why[TLS_WHY_IDLE]) == 1, 5000));
  atomic_store(&g_tls_test_later_ms, 0);
  /* TLS 1.2: a client that wants to negotiate anew is refused, and that harms nobody else (RFC 9325 3.5) */
  SSL *const other = tls_dial(r, NULL, NULL, NULL), *const n = tls_dial(r, g_cli12, NULL, NULL);
  CHECK(ask(n, 1, 20) && hear(n, 12) == 1);
  CHECK(SSL_renegotiate(n) == 1);
  (void)SSL_do_handshake(n);                 /* (OpenSSL's client gives up when it is refused) */
  CHECK(ask(other, 3, 20) && hear(other, 12) == 3 && sleeps(r, "after a renegotiation"));
  hangup(n);
  hangup(other);
  rig_stop(r, 0);
}

/* ---- karidns_tls.c ---- */

static void test_main_parts(void) {
  tls_proxy_cfg_t c;
  uint32_t np = 9;
  char num[12];
  snprintf(num, sizeof(num), "%u", TLS_LAYOUT);
  char *const ok[] = { "karidns-tls", "--link", num, "--role", "server", "--listeners", "2", "--max-clients", "50", "--manager-pid", "77", "--channels", "5", NULL };
  memset(&c, 0, sizeof(c));
  CHECK(tls_parse_args(13, (char **)(uintptr_t)ok, &c, &np) == 0 && c.manager == 77 && c.nlisten == 2 && c.max_clients == 50 && c.channels == 5);
  static const struct { int at; const char *v; int rc; } bad[] = {
    { 1, "--role", TLS_EXIT_USAGE }, { 2, "x", TLS_EXIT_USAGE }, { 2, "0", TLS_EXIT_LAYOUT }, { 2, "1", TLS_EXIT_LAYOUT }, { 4, "client", TLS_EXIT_USAGE }, { 6, "0", TLS_EXIT_USAGE },
    { 6, "33", TLS_EXIT_USAGE }, { 8, "-1", TLS_EXIT_USAGE }, { 8, "", TLS_EXIT_USAGE }, { 8, "9x", TLS_EXIT_USAGE }, { 7, "--other", TLS_EXIT_USAGE }, { 10, "0", TLS_EXIT_USAGE }, { 12, "33", TLS_EXIT_USAGE }, { 12, "-1", TLS_EXIT_USAGE }, { 12, "0", 0 },
  };
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    char *v[14];
    memcpy(v, ok, sizeof(ok));
    v[bad[i].at] = (char *)(uintptr_t)bad[i].v;
    memset(&c, 0, sizeof(c));
    CHECK(tls_parse_args(13, v, &c, &np) == bad[i].rc);
  }
  /* an argument that nobody knows, and one without its value, behind all that is needed */
  char *more[16];
  memcpy(more, ok, sizeof(ok));
  more[13] = (char *)(uintptr_t)"--other";
  more[14] = (char *)(uintptr_t)"1";
  more[15] = NULL;
  CHECK(tls_parse_args(15, more, &c, &np) == TLS_EXIT_USAGE);
  more[13] = (char *)(uintptr_t)"--listeners";
  CHECK(tls_parse_args(14, more, &c, &np) == TLS_EXIT_USAGE && tls_parse_args(15, more, &c, &np) == 0 && c.nlisten == 1);
  /* --role check needs nothing but the manager */
  char *const chk[] = { "karidns-tls", "--link", num, "--role", "check", "--manager-pid", "77", "--channels", "1", NULL };
  memset(&c, 0, sizeof(c));
  CHECK(tls_parse_args(7, (char **)(uintptr_t)chk, &c, &np) == 0 && c.max_clients == 0 && c.manager == 77 && tls_parse_args(9, (char **)(uintptr_t)chk, &c, &np) == TLS_EXIT_USAGE);
  /* --role client: its places and the manager, and nothing of the other role */
  char *cli[] = { "karidns-tls", "--link", num, "--role", "client", "--places", "48", "--manager-pid", "77", "--channels", "1", NULL };
  memset(&c, 0, sizeof(c));
  CHECK(tls_parse_args(9, cli, &c, &np) == 0 && np == 48 && c.manager == 77 && c.max_clients == 0 && c.channels == 0 && tls_parse_args(11, cli, &c, &np) == TLS_EXIT_USAGE);
  static const char *const places[] = { "0", "49", "x" };
  for (int i = 0; i < 3; i++) {
    cli[6] = (char *)(uintptr_t)places[i];
    CHECK(tls_parse_args(9, cli, &c, &np) == TLS_EXIT_USAGE);
  }
  cli[6] = (char *)(uintptr_t)"1";
  for (int i = 0; i < 2; i++) {              /* places are for this role only; and it needs them */
    cli[4] = (char *)(uintptr_t)(i ? "server" : "check");
    CHECK(tls_parse_args(9, cli, &c, &np) == TLS_EXIT_USAGE);
  }
  cli[4] = (char *)(uintptr_t)"client";
  cli[5] = (char *)(uintptr_t)"--manager-pid";
  CHECK(tls_parse_args(7, cli, &c, &np) == TLS_EXIT_USAGE);
  /* another layout is said before anything else is looked at: a newer server may have arguments that this program does not know */
  char *const newer[] = { "karidns-tls", "--link", "4000000", "--something", "new", "--role", NULL };
  CHECK(tls_parse_args(6, (char **)(uintptr_t)newer, &c, &np) == TLS_EXIT_LAYOUT);
  for (int n = 1; n < 13; n++) {
    memset(&c, 0, sizeof(c));
    CHECK(tls_parse_args(n, (char **)(uintptr_t)ok, &c, &np) == TLS_EXIT_USAGE);
  }
  CHECK(tls_parse_args(11, (char **)(uintptr_t)ok, &c, &np) == TLS_EXIT_USAGE);      /* (without --channels) */
  CHECK(tls_arg_num("7", 1, 7) == 7 && tls_arg_num("8", 1, 7) == -1 && tls_arg_num("0", 1, 7) == -1 && tls_arg_num("99999999999999999999", 1, 7) == -1);
  CHECK(tls_warm_up());

  /* the manager's end and its signals (tls_proxy_new()): SIGTERM is taken before it is ignored; a manager that is not the parent (any more) is found out */
  fflush(stdout);
  const pid_t pid = test_fork();
  if (pid == 0) {
    static tls_shm_t shm;
    static tls_link_mem_t mem;
    int q[2], h[2];
    dgram_pair(q);
    dgram_pair(h);
    c = (tls_proxy_cfg_t){ .cert_fd = q[1], .chan_fd = h[1], .bell_fd = eventfd(0, EFD_NONBLOCK), .peer_bell_fd = eventfd(0, EFD_NONBLOCK), .mem = &mem, .shm = &shm, .nlisten = 1,
                           .max_clients = 1, .ticket_key_ms = 1000, .manager = 1 };      /* (init: a process that is there, and not our parent) */
    if (getppid() == 1 || tls_proxy_new(&c) != NULL) _exit(1);
    c.manager = getppid();
    tls_proxy_t *const p = tls_proxy_new(&c);
    if (!p) _exit(2);
    raise(SIGTERM);
    _exit(tls_proxy_run(p) == 0 ? 0 : 3);
  }
  int st = 0;
  CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

  /* a line for the manager: whole, whatever its length, and never two */
  int e[2];
  const int keep = dup(2);
  char line[2000], text[1500];
  memset(text, 'y', sizeof(text) - 1);
  text[sizeof(text) - 1] = '\0';
  if (pipe(e) != 0) abort();
  dup2(e[1], 2);
  tls_log(3, "%s", text);
  dup2(keep, 2);
  close(keep);
  const ssize_t n = read(e[0], line, sizeof(line));
  CHECK(n > 100 && n <= 600 && memcmp(line, "<3>[TLS] yyy", 12) == 0 && line[n - 1] == '\n' && memchr(line, '\n', (size_t)n) == line + n - 1);
  close(e[0]);
  close(e[1]);
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  setvbuf(stdout, NULL, _IOLBF, 0);        /* (a check that failed is seen also when a later one never ends) */
  make_certs();
  g_cli = SSL_CTX_new(TLS_client_method());
  g_cli12 = SSL_CTX_new(TLS_client_method());
  if (!g_cli || !g_cli12) return 1;
  SSL_CTX_set_max_proto_version(g_cli12, TLS1_2_VERSION);
  static const struct { const char *name; void (*f)(void); } part[] = {
    { "queries and ends", test_basic }, { "octets one at a time, many messages at once", test_pieces }, { "no read for nothing, and nothing overlooked", test_reads }, { "clients that do not read", test_slow }, { "the end while queries are open", test_ends }, { "what is left of a connection", test_leave }, { "a slow client and the end of its answer", test_tail },
    { "garbage", test_garbage }, { "records without an end", test_no_end }, { "certificates", test_certificates }, { "curves and tickets", test_handshakes }, { "many clients", test_many }, { "a Backend that breaks the link", test_broken },
    { "zone transfers", test_transfers }, { "the end of a zone transfer", test_transfer_end }, { "a Backend that misuses a transfer channel", test_hostile_channel },
    { "sleep", test_sleeps }, { "no descriptor left", test_full_table }, { "reloads in between", test_reload_between }, { "another ca-file", test_ca_change }, { "a client's certificate that expires", test_expired }, { "time limits", test_time },
    { "the share of the handshakes: the arithmetic", test_share_count }, { "... and who is next", test_share_sources }, { "... and with clients", test_share },
    { "clients that give up", test_give_up }, { "... and a crowd of them", test_crowd }, { "... and those who wait", test_waiting },
    { "the check before the first start", test_check },
    { "arguments, signals, messages (karidns_tls.c)", test_main_parts },
  };
  for (size_t i = 0; i < sizeof(part) / sizeof(part[0]); i++) {
    printf("[TEST] %s\n", part[i].name);
    fflush(stdout);
    part[i].f();
  }
  SSL_CTX_free(g_cli);
  SSL_CTX_free(g_cli12);
  printf("test_tls_proxy: %d checks, %d failed\n", g_checks, g_fails);
  return g_fails ? 1 : 0;
}
