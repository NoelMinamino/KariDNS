/*
 * test_tls_peer.c - the places of karidns-tls --role client (0.8 A3 PR 3): the Backend's side (dns_tls_peer.c, with the links of dns_tls_link.c) and that of karidns-tls (src/tls/tls_peer.c) against
 * each other, over real shared memory and real bells, without TLS.
 *
 *   the model      tls_place_model.h: every order in which threads take links and places while kd-tls changes the link; and one run for each rule that is left out
 *   by hand        who gets which place; the course of a connection; what an UP must say; each limit; each breach of the rules by either side; what karidns-tls owes; the end of a link
 *   many threads   threads that take places, ask and read while the links change and karidns-tls dies: every message comes whole, once and in order, and in the end everything has come back
 *
 *   test_tls_peer [SECONDS]      SECONDS: the length of the last part (1)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "dns_tls_link.h"
#include "dns_tls_peer.h"
#include "dns_utils.h"
#include "tls_peer.h"

#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
#define THREAD_SAN 1
#endif
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
#define SLOW_BUILD 1                       /* the model has no memory of the program to look at: it runs in the plain build */
#endif
#endif
#ifndef THREAD_SAN
#define THREAD_SAN 0
#endif
#ifndef SLOW_BUILD
#define SLOW_BUILD 0
#endif

static _Atomic long g_checks, g_failed;
#define CHECK(cond) do { atomic_fetch_add(&g_checks, 1); if (!(cond)) { if (atomic_fetch_add(&g_failed, 1) < 20) printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }

#include "tls_place_model.h"

static void test_model(void) {
  static const char *const left_out[PM_RULES] = { "", "the number of the link goes back", "a user from 0", "no look at rel", "a slot is free before it is unmapped", "a link without a user" };
  const char *why;
  printf("[the model]\n");
  const size_t n = pm_all(PM_AS_IS, 2, 2, &why);
  CHECK(n > 1000000);
  if (why) printf("  the code as it is: %s\n", why);
  else printf("  %zu states\n", n);
  for (int r = 1; r < PM_RULES; r++) {
    CHECK(pm_all(r, 2, 2, &why) == 0);
    printf("  %s: %s\n", left_out[r], why ? why : "NOT FOUND");
  }
}

/* ---- the manager, and karidns-tls ---- */

static int g_ctl;                          /* the manager's end */
static uint32_t g_epoch;
static tls_shm_t g_shm;
static int g_sock[2];                      /* stands for the socket to a peer */

typedef struct {
  tls_peer_mem_t *mem;
  int chan, bell, xbell[TLS_PEER_PLACES];
  tls_pfront_t f;
} rig_t;                                   /* karidns-tls of one link */

static void dgram_pair(int p[2]) {
  const int sz = 200000;
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, p) != 0) abort();
  for (int i = 0; i < 2; i++)
    if (setsockopt(p[i], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz)) != 0 || setsockopt(p[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz)) != 0) abort();
}

static void send_fds(int sock, const void *m, size_t len, const int *fds, int n) {
  struct iovec iov = { (void *)(uintptr_t)m, len };
  union { struct cmsghdr h; char c[CMSG_SPACE(TLS_LINK_FDS_MAX * sizeof(int))]; } u;
  memset(&u, 0, sizeof(u));
  struct msghdr h = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = u.c, .msg_controllen = (socklen_t)CMSG_SPACE(sizeof(int) * (size_t)n) };
  u.h.cmsg_level = SOL_SOCKET;
  u.h.cmsg_type = SCM_RIGHTS;
  u.h.cmsg_len = (socklen_t)CMSG_LEN(sizeof(int) * (size_t)n);
  memcpy(CMSG_DATA(&u.h), fds, sizeof(int) * (size_t)n);
  if (sendmsg(sock, &h, 0) != (ssize_t)len) abort();
}

/* A start of karidns-tls: *r is its part, the result the Backend's.  NULL: the Backend did not take it */
static tls_link_t *rig_new(rig_t *r) {
  int fd[TLS_LINK_FDS_MAX], chan[2];
  memset(r, 0, sizeof(*r));
  fd[TLS_LINK_MEM] = memfd_create("test", MFD_CLOEXEC);
  if (fd[TLS_LINK_MEM] < 0 || ftruncate(fd[TLS_LINK_MEM], (off_t)sizeof(tls_peer_mem_t)) != 0) abort();
  r->mem = mmap(NULL, sizeof(tls_peer_mem_t), PROT_READ | PROT_WRITE, MAP_SHARED, fd[TLS_LINK_MEM], 0);
  if (r->mem == MAP_FAILED) abort();
  dgram_pair(chan);
  fd[TLS_LINK_CHAN] = chan[0];
  r->chan = chan[1];
  fd[TLS_LINK_BELL] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  fd[TLS_LINK_PEER_BELL] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  r->bell = dup(fd[TLS_LINK_PEER_BELL]);
  for (uint32_t i = 0; i < g_tls_cli.n; i++) {
    fd[TLS_LINK_XBELL + i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    r->xbell[i] = dup(fd[TLS_LINK_XBELL + i]);
    if (r->xbell[i] < 0) abort();
  }
  tls_pf_init(&r->f, r->mem, g_tls_cli.n);
  const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_LINK, ++g_epoch, 0 };
  send_fds(g_ctl, &m, sizeof(m), fd, TLS_LINK_XBELL + (int)g_tls_cli.n);
  for (int i = 0; i < TLS_LINK_XBELL + (int)g_tls_cli.n; i++) close(fd[i]);
  tls_link_t *l = NULL;
  uint32_t epoch;
  if (tls_link_recv(&g_tls_cli, &l, &epoch) != TLS_CTL_LINK) return NULL;
  for (uint32_t i = 0; i < g_tls_cli.n; i++) {      /* (as kd-tls does) */
    struct kevent ev;
    EV_SET(&ev, l->fd[TLS_LINK_XBELL + i], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kevent(tls_peers_kq_of(i), &ev, 1, NULL, 0, NULL) != 0) abort();
  }
  return l;
}

static void rig_free(rig_t *r) {
  munmap(r->mem, sizeof(*r->mem));
  if (r->chan >= 0) close(r->chan);
  close(r->bell);
  for (uint32_t i = 0; i < g_tls_cli.n; i++) close(r->xbell[i]);
}

static void link_down(tls_link_t *l) {
  tls_peers_down(l);
  tls_link_put(l);
}

/* The next socket for karidns-tls: its place, -1: none, -2: refused */
static int rig_open(rig_t *r, tls_dial_msg_t *m) {
  int fd;
  if (tls_recv_fds(r->chan, m, sizeof(*m), &fd, 1) != 1) return -1;
  close(fd);
  const int i = tls_pf_open(&r->f, m);
  return i < 0 ? -2 : i;
}

static void rig_ring(rig_t *r) {
  const uint64_t bits = tls_pf_rings(&r->f);
  for (uint32_t i = 0; i < r->f.n; i++)
    if (bits >> i & 1) tls_bell(&r->mem->place[i].wait.v, TLS_WANT_DATA, &r->mem->t_rings, r->xbell[i]);
}

static tls_dial_msg_t want(uint32_t check, const char *host) {
  tls_dial_msg_t w;
  memset(&w, 0, sizeof(w));
  w.check = check;
  w.ca_path = 77;
  memcpy(w.addr, "\xc0\x00\x02\x01", 4);
  snprintf(w.profile, sizeof(w.profile), "x");
  snprintf(w.host, sizeof(w.host), "%s", host);
  return w;
}

static tls_up_msg_t up_for(const tls_dial_msg_t *w) {
  tls_up_msg_t u;
  memset(&u, 0, sizeof(u));
  u.version = 0x0304;
  u.dot = 1;
  u.check = (uint8_t)w->check;
  u.v6 = w->v6;
  memcpy(u.addr, w->addr, sizeof(u.addr));
  memcpy(u.host, w->host, sizeof(u.host));
  return u;
}

/* A place whose socket karidns-tls has */
static tls_peer_t *dialed(rig_t *r, const tls_dial_msg_t *w) {
  int why;
  tls_dial_msg_t m;
  tls_peer_t *const p = tls_peer_take(false, false, &why);
  if (!p) abort();
  CHECK(tls_peer_dial(p, w, g_sock[0]) && rig_open(r, &m) == (int)p->i && m.use == p->use && m.check == w->check && strcmp(m.host, w->host) == 0 && m.ca_path == 77);
  return p;
}

/* ... and that is up */
static tls_peer_t *up(rig_t *r) {
  const tls_dial_msg_t w = want(TLS_CHECK_CA_NAME, "primary.example.test");
  const tls_up_msg_t u = up_for(&w);
  tls_up_msg_t got;
  tls_peer_t *const p = dialed(r, &w);
  CHECK(tls_pf_up(&r->f, p->i, &u) == 1 && tls_peer_up(p, &got) && memcmp(&got, &u, sizeof(u)) == 0);
  (void)tls_pf_rings(&r->f);
  return p;
}

/* The thread leaves, and karidns-tls gives the place back */
static void given(rig_t *r, tls_peer_t *p) {
  const uint32_t i = p->i;
  CHECK(tls_pf_left(&r->f, i) == 0);
  atomic_store(&r->mem->t_wait.v, TLS_WANT_DATA);      /* (it sleeps) */
  tls_peer_give(p);
  CHECK(tls_pf_work(&r->f) && tls_pf_left(&r->f, i) == 1 && atomic_load(&r->mem->t_wait.v) == 0);
  tls_pf_close(&r->f, i);
}

/* ---- who gets which place ---- */

static void test_take(void) {
  printf("[places]\n");
  rig_t r;
  int why = 0;
  tls_dial_msg_t m;
  const tls_dial_msg_t w = want(TLS_CHECK_NONE, "");
  CHECK(tls_peer_take(false, false, &why) == NULL && why == TLS_E_LINK);
  tls_link_t *const l = rig_new(&r);
  CHECK(tls_peer_take(false, false, &why) == NULL && why == TLS_E_LINK);      /* (kd-tls has not said that it is there) */
  tls_peers_link(l);
  tls_peer_t *x[32], *n[16];
  CHECK((n[0] = tls_peer_take(true, true, &why)) != NULL && n[0]->i == 32);      /* (not one of those for transfers, also when they are free) */
  tls_peer_give(n[0]);
  for (int i = 0; i < 32; i++) CHECK((x[i] = tls_peer_take(false, false, &why)) != NULL && x[i]->i == (uint32_t)i);
  CHECK(tls_peer_take(false, true, &why) == NULL && why == TLS_E_FULL);
  /* NOTIFY has its own 16, and 4 of them are for targets that have answered */
  for (int i = 0; i < 12; i++) CHECK((n[i] = tls_peer_take(true, false, &why)) != NULL && n[i]->i == 32u + (uint32_t)i);
  CHECK(tls_peer_take(true, false, &why) == NULL && why == TLS_E_FULL);
  for (int i = 12; i < 16; i++) CHECK((n[i] = tls_peer_take(true, true, &why)) != NULL && n[i]->i == 32u + (uint32_t)i);
  CHECK(tls_peer_take(true, true, &why) == NULL && atomic_load(&l->users) == 49);
  /* one whose socket was never handed over is free at once; one that karidns-tls has, when that has given it back */
  const uint32_t use = x[3]->use;
  tls_peer_give(x[3]);
  CHECK((x[3] = tls_peer_take(false, false, &why)) != NULL && x[3]->i == 3 && x[3]->use == use + 1);
  CHECK(tls_peer_dial(x[3], &w, g_sock[0]) && rig_open(&r, &m) == 3);
  tls_peer_give(x[3]);
  CHECK(tls_peer_take(false, false, &why) == NULL && why == TLS_E_FULL && tls_pf_left(&r.f, 3) == 1 && tls_peer_take(false, false, &why) == NULL);
  tls_pf_close(&r.f, 3);
  CHECK((x[3] = tls_peer_take(false, false, &why)) != NULL && x[3]->i == 3 && r.f.used == 0);
  for (int i = 0; i < 32; i++) tls_peer_give(x[i]);
  for (int i = 0; i < 16; i++) tls_peer_give(n[i]);
  CHECK(atomic_load(&l->users) == 1);
  /* a full channel, and one that nobody reads any more: nothing was sent, and the place is free */
  tls_peer_t *p = tls_peer_take(false, false, &why);
  int sent = 0;
  while (sent < 100000 && tls_peer_dial(p, &w, g_sock[0])) sent++;
  CHECK(sent > 50 && sent < 100000 && p->why == TLS_E_FULL && !p->dialed);
  tls_peer_give(p);
  close(r.chan);
  r.chan = -1;
  p = tls_peer_take(false, false, &why);
  CHECK(p && p->i == 0 && !tls_peer_dial(p, &w, g_sock[0]) && p->why == TLS_E_FULL && tls_peer_step(p, NULL, NULL) == -1);
  link_down(l);
  tls_peer_give(p);
  CHECK(tls_peer_take(false, false, &why) == NULL && why == TLS_E_LINK && !atomic_load(&l->used));
  rig_free(&r);

  /* fewer places, when the limit on open files leaves no room for more: a third is for NOTIFY */
  g_tls_cli.n = 5;
  tls_link_t *const s = rig_new(&r);
  tls_peers_link(s);
  for (int i = 0; i < 4; i++) CHECK((x[i] = tls_peer_take(false, false, &why)) != NULL && x[i]->i == (uint32_t)i);
  CHECK(tls_peer_take(false, false, &why) == NULL && (n[0] = tls_peer_take(true, false, &why)) != NULL && n[0]->i == 4 && tls_peer_take(true, true, &why) == NULL);
  for (int i = 0; i < 4; i++) tls_peer_give(x[i]);
  tls_peer_give(n[0]);
  link_down(s);
  rig_free(&r);
  g_tls_cli.n = TLS_PEER_PLACES;
}

/* ---- the course ---- */

static void test_course(void) {
  printf("[a connection]\n");
  static uint8_t msg[TLS_FRAME_MAX + 5], buf[TLS_FRAME_MAX];
  rig_t r;
  tls_link_t *const l = rig_new(&r);
  tls_peers_link(l);
  for (size_t i = 0; i < sizeof(msg); i++) msg[i] = (uint8_t)(i * 7 + i / 251);
  tls_peer_t *p = up(&r);
  const uint32_t i = p->i;
  CHECK(!tls_pf_work(&r.f) && tls_pf_request(&r.f, i, buf) == 0 && tls_pf_wants(&r.f) == TLS_WANT_DATA);
  CHECK(tls_peer_send(p, msg, 1000) && tls_pf_work(&r.f) && tls_pf_request(&r.f, i, buf) == 1000 && memcmp(buf, msg, 1000) == 0 && !tls_pf_work(&r.f));
  uint32_t len = 0;
  CHECK(tls_peer_step(p, buf, &len) == 0);
  (void)tls_pf_rings(&r.f);
  CHECK(tls_pf_data(&r.f, i, msg, 12) == 1 && tls_pf_data(&r.f, i, msg + 5, 65535) == 1 && tls_pf_rings(&r.f) == 1ull << i && tls_pf_rings(&r.f) == 0);
  CHECK(tls_peer_read(p, buf, 0, 0) == 12 && memcmp(buf, msg, 12) == 0 && tls_peer_read(p, buf, 0, 0) == 65535 && memcmp(buf, msg + 5, 65535) == 0);
  /* a full ring: karidns-tls waits for room, and is rung when there is */
  int n = 0;
  while (n < 100 && tls_pf_data(&r.f, i, msg, 65535) == 1) n++;
  CHECK(n == 3 && r.f.broken == TLS_OK && tls_pf_wants(&r.f) == (TLS_WANT_DATA | TLS_WANT_ROOM) && !tls_pf_work(&r.f));
  uint64_t bell = 0;
  (void)!read(r.bell, &bell, sizeof(bell));
  atomic_store(&r.mem->t_wait.v, TLS_WANT_ROOM);
  CHECK(tls_peer_read(p, buf, 0, 0) == 65535 && tls_pf_work(&r.f) && atomic_load(&r.mem->t_wait.v) == 0);
  CHECK(read(r.bell, &bell, sizeof(bell)) == sizeof(bell) && bell == 1);
  CHECK(tls_pf_data(&r.f, i, msg, 65535) == 1 && tls_pf_wants(&r.f) == TLS_WANT_DATA);
  /* what is in the ring comes before the end; the first end counts */
  tls_pf_end(&r.f, i, TLS_E_CLOSED, 5);
  tls_pf_end(&r.f, i, TLS_E_LOST, 6);
  for (int k = 0; k < 3; k++) CHECK(tls_peer_read(p, buf, 1, dns_mono_ms() + 1) == 65535);
  CHECK(tls_peer_read(p, buf, 0, 0) == 0 && p->why == TLS_E_CLOSED && p->note == 5 && tls_peer_read(p, buf, 0, 0) == 0 && !tls_peer_send(p, msg, 100));
  given(&r, p);
  CHECK(r.f.used == 0 && !tls_pf_work(&r.f));

  /* the thread may leave at any moment, also without an UP */
  const tls_dial_msg_t w = want(TLS_CHECK_NONE, "");
  given(&r, dialed(&r, &w));
  given(&r, up(&r));

  /* no request before the UP, none that is too short or too long; a reader with nothing to read runs into its limits */
  p = dialed(&r, &w);
  CHECK(!tls_peer_send(p, msg, 100) && p->why == TLS_E_RULES);
  given(&r, p);
  for (int k = 0; k < 2; k++) {
    p = up(&r);
    CHECK(!tls_peer_send(p, msg, k ? TLS_R_MAX + 1 : 11) && p->why == TLS_E_RULES);
    given(&r, p);
  }
  p = up(&r);
  CHECK(tls_peer_send(p, msg, TLS_R_MAX) && tls_pf_request(&r.f, p->i, buf) == (int)TLS_R_MAX);
  given(&r, p);
  p = up(&r);
  int64_t t = dns_mono_ms();
  CHECK(tls_peer_read(p, buf, 80, 0) == 0 && p->why == TLS_E_IDLE && dns_mono_ms() - t >= 80);
  given(&r, p);
  p = up(&r);
  t = dns_mono_ms();
  CHECK(tls_peer_read(p, buf, 60000, t + 80) == 0 && p->why == TLS_E_UNTIL && dns_mono_ms() - t >= 80 && dns_mono_ms() - t < 50000);
  given(&r, p);
  link_down(l);
  rig_free(&r);
  for (int k = -1; k < 100; k++) {
    const bool there = (k >= 0 && k < TLS_E_N) || (k >= TLS_E_LINK && k <= TLS_E_RULES);
    CHECK((strcmp(tls_peer_why_text(k), "an unknown reason") != 0) == there);
  }
}

/* A primary that sends a long message slowly does not run into the idle limit: karidns-tls counts what comes, not the messages */
static rig_t *g_slow;
static uint32_t g_slow_place;
static bool g_slow_moves;
static void *slow_primary(void *arg) {
  const struct timespec nap = { 0, 20000000 };
  (void)arg;
  for (int i = 0; i < 40; i++) {           /* 800 ms */
    nanosleep(&nap, NULL);
    if (g_slow_moves) tls_pf_moved(&g_slow->f, g_slow_place);
  }
  const uint8_t m[100] = { 1 };
  CHECK(tls_pf_data(&g_slow->f, g_slow_place, m, sizeof(m)) == 1);
  rig_ring(g_slow);
  return NULL;
}

static void test_slow(void) {
  printf("[a slow primary]\n");
  static uint8_t buf[TLS_FRAME_MAX];
  rig_t r;
  pthread_t t;
  tls_link_t *const l = rig_new(&r);
  tls_peers_link(l);
  g_slow = &r;
  for (int k = 0; k < 2; k++) {
    tls_peer_t *const p = up(&r);
    g_slow_place = p->i;
    g_slow_moves = k == 0;
    if (pthread_create(&t, NULL, slow_primary, NULL) != 0) abort();
    const uint32_t n = tls_peer_read(p, buf, 400, 0);
    if (k == 0) CHECK(n == 100);
    else CHECK(n == 0 && p->why == TLS_E_IDLE);
    pthread_join(t, NULL);
    given(&r, p);
  }
  link_down(l);
  rig_free(&r);
}

/* ---- what an UP must say ---- */

static void test_up(void) {
  printf("[what was checked]\n");
  rig_t r;
  tls_up_msg_t got;
  tls_link_t *const l = rig_new(&r);
  tls_peers_link(l);
  tls_dial_msg_t name = want(TLS_CHECK_CA_NAME, "primary.example.test"), addr = want(TLS_CHECK_CA_ADDR, ""), sys = want(TLS_CHECK_SYSTEM_NAME, "primary.example.test"), none = want(TLS_CHECK_NONE, ""),
                 addr6 = want(TLS_CHECK_CA_ADDR, ""), unset = want(TLS_CHECK_UNSET, ""), empty = want(TLS_CHECK_CA_NAME, "");
  addr6.v6 = 1;
  addr6.addr[15] = 9;
  const struct { const tls_dial_msg_t *w; int what; bool ok; } c[] = {
    { &name, 0, true }, { &addr, 0, true }, { &addr6, 0, true }, { &sys, 0, true }, { &none, 0, true },
    { &unset, 0, false }, { &empty, 0, false },                                                /* a name that got lost is never "any name" */
    { &name, 1, false }, { &addr, 1, false }, { &sys, 1, false },                              /* nothing was checked */
    { &name, 2, false }, { &sys, 2, false }, { &name, 3, false }, { &sys, 3, false },          /* another name, none */
    { &addr, 4, false }, { &addr6, 4, false }, { &addr6, 5, false }, { &addr, 5, false },      /* another address; the other family */
    { &name, 6, false }, { &none, 6, false }, { &name, 7, false }, { &none, 7, false },        /* TLS 1.2; no ALPN */
    { &sys, 8, false }, { &none, 8, false },                                                   /* the CA of a file instead of those of the system; more than was wanted is another setting too */
  };
  for (size_t k = 0; k < sizeof(c) / sizeof(c[0]); k++) {
    tls_up_msg_t u = up_for(c[k].w);
    switch (c[k].what) {
      case 1: u.check = TLS_CHECK_NONE; break;
      case 2: u.host[0] = 'q'; break;
      case 3: u.host[0] = '\0'; break;
      case 4: u.addr[c[k].w->v6 ? 15 : 3]++; break;
      case 5: u.v6 = !u.v6; break;
      case 6: u.version = 0x0303; break;
      case 7: u.dot = 0; break;
      case 8: u.check = TLS_CHECK_CA_NAME; break;
      default: break;
    }
    tls_peer_t *const p = dialed(&r, c[k].w);
    CHECK(tls_pf_up(&r.f, p->i, &u) == 1);
    const bool ok = tls_peer_up(p, &got);
    if (ok != c[k].ok) printf("  case %zu\n", k);
    CHECK(ok == c[k].ok && (ok || p->why == TLS_E_CHECKED));
    const uint8_t q[12] = { 0 };
    CHECK(tls_peer_send(p, q, sizeof(q)) == ok && tls_ring_any(&r.f.p[p->i].in) == ok);        /* (no request goes to it) */
    given(&r, p);
  }
  /* no UP: the reason, with its number */
  tls_peer_t *p = dialed(&r, &name);
  tls_pf_end(&r.f, p->i, TLS_E_EXPIRED, 1764547200);
  CHECK(!tls_peer_up(p, &got) && p->why == TLS_E_EXPIRED && p->note == 1764547200);
  given(&r, p);
  /* ... and a karidns-tls that says nothing at all */
  p = dialed(&r, &name);
  g_tls_test_peer_up_ms = 50;
  CHECK(!tls_peer_up(p, &got) && p->why == TLS_E_TIME);
  g_tls_test_peer_up_ms = 12000;
  given(&r, p);
  link_down(l);
  rig_free(&r);
}

/* ---- those who break the rules ---- */

/* karidns-tls does something that it must not: the thread leaves, and kd-tls hears of it */
static void test_hostile_tls(void) {
  printf("[karidns-tls breaks the rules]\n");
  static uint8_t buf[TLS_FRAME_MAX], zero[TLS_FRAME_MAX];
  static const char *const name[] = { "a position", "a position that goes back", "DATA before the UP", "a short UP", "a long UP", "a second UP", "another type", "another place", "another use", "11 octets",
                                      "the end of another use", "an end without a reason", "a reason that is none", "an end behind the last octet", "a header that is none" };
  const tls_dial_msg_t w = want(TLS_CHECK_NONE, "");
  for (int k = 0; k < (int)(sizeof(name) / sizeof(name[0])); k++) {
    rig_t r;
    tls_link_t *const l = rig_new(&r);
    tls_peers_link(l);
    const bool early = k == 2 || k == 3 || k == 4;
    tls_peer_t *const p = early ? dialed(&r, &w) : up(&r);
    tls_pmem_t *const m = p->m;
    tls_ring_t *const o = &r.f.p[p->i].out;
    tls_frame_t f = { .type = TLS_F_DATA, .len = 100, .slot = p->i, .gen = p->use };
    CHECK(tls_peers_tick(l, 1) == TLS_OK);
    switch (k) {
      case 0: atomic_store(&m->p_tail.v, o->pos + TLS_P_CAP + 8); break;
      case 1: atomic_store(&m->p_tail.v, o->pos - 8); break;
      case 2: f.len = sizeof(tls_up_msg_t); break;
      case 3: f.type = TLS_F_UP; break;
      case 4: f.type = TLS_F_UP, f.len = sizeof(tls_up_msg_t) + 8; break;
      case 5: f.type = TLS_F_UP, f.len = sizeof(tls_up_msg_t); break;
      case 6: f.type = TLS_F_ANSWER; break;
      case 7: f.slot++; break;
      case 8: f.gen++; break;
      case 9: f.len = 11; break;
      case 10: atomic_store(&m->end.v, tls_x_end(p->use + 1, TLS_E_CLOSED, o->pos)); break;
      case 11: atomic_store(&m->end.v, tls_x_end(p->use, TLS_E_RUNS, o->pos)); break;
      case 12: atomic_store(&m->end.v, tls_x_end(p->use, TLS_E_N, o->pos)); break;
      case 13: atomic_store(&m->end.v, tls_x_end(p->use, TLS_E_CLOSED, o->pos + 8)); break;
      case 14: atomic_store(&m->p_tail.v, o->pos + 64); break;
      default: break;
    }
    if (k >= 2 && k <= 9) {
      const struct iovec v = { zero, f.len };
      CHECK(tls_ring_put(o, &f, &v, 1) == 1);
    }
    uint32_t len = 0;
    tls_up_msg_t *const got = malloc(sizeof(*got));      /* (as long as an UP is, and no longer) */
    const bool bad = (k == 4 ? !tls_peer_up(p, got) : tls_peer_step(p, buf, &len) == -1) && p->why == TLS_E_RULES && tls_peers_tick(l, 2) != TLS_OK;
    free(got);
    if (!bad) printf("  %s\n", name[k]);
    CHECK(bad);
    link_down(l);
    tls_peer_give(p);
    rig_free(&r);
  }
  /* a head of the request ring that cannot be */
  rig_t r;
  tls_link_t *const l = rig_new(&r);
  tls_peers_link(l);
  tls_peer_t *const p = up(&r);
  atomic_store(&p->m->r_head.v, 8);
  CHECK(!tls_peer_send(p, zero, 100) && p->why == TLS_E_RULES && tls_peers_tick(l, 3) == TLS_BAD_POSITION);
  link_down(l);
  tls_peer_give(p);
  rig_free(&r);
}

/* The Backend does something that it must not: karidns-tls ends */
static void test_hostile_backend(void) {
  printf("[the Backend breaks the rules]\n");
  static uint8_t buf[TLS_R_MAX], zero[TLS_FRAME_MAX];
  static tls_peer_mem_t mem;
  tls_pmem_t *const pm = &mem.place[7];
  tls_pfront_t f;
  for (int k = 0; k < 18; k++) {
    memset(pm, 0, sizeof(*pm));
    tls_pf_init(&f, &mem, 40);
    atomic_store(&pm->use.v, 5);
    tls_dial_msg_t m = want(TLS_CHECK_NONE, "");
    m.magic = TLS_DIAL_MAGIC, m.place = 7, m.use = 5;
    tls_broken_t bad = TLS_BAD_FRAME;
    if (k < 6) {
      switch (k) {
        case 0: m.magic++; break;
        case 1: m.place = 40; break;
        case 2: m.use = 0; atomic_store(&pm->use.v, 0); break;
        case 3: m.use = TLS_X_USE_MAX + 1; atomic_store(&pm->use.v, m.use); break;
        case 4: m.use = 6; bad = TLS_BAD_CHANNEL; break;
        default: CHECK(tls_pf_open(&f, &m) == 7); bad = TLS_BAD_CHANNEL; break;      /* twice */
      }
      CHECK(tls_pf_open(&f, &m) == -1 && f.broken == bad);
      continue;
    }
    CHECK(tls_pf_open(&f, &m) == 7 && f.used == 1);
    tls_ring_t w;
    tls_ring_r_writer(&w, pm);
    tls_frame_t h = { .type = TLS_F_DATA, .len = 100, .slot = 7, .gen = 5 };
    const tls_up_msg_t u = up_for(&m);
    if (k != 6) CHECK(tls_pf_up(&f, 7, &u) == 1);
    switch (k) {
      case 6: bad = TLS_BAD_STATE; break;  /* a request before the UP */
      case 7: h.type = TLS_F_UP; break;
      case 8: h.slot = 6; break;
      case 9: h.gen = 6; break;
      case 10: h.len = 11; break;
      case 11: h.len = TLS_R_MAX + 1; break;
      case 12: {                           /* two */
        const struct iovec v = { zero, 100 };
        CHECK(tls_ring_put(&w, &h, &v, 1) == 1 && tls_pf_request(&f, 7, buf) == 100);
        bad = TLS_BAD_STATE;
        break;
      }
      default: break;
    }
    if (k <= 12) {
      const struct iovec v = { zero, h.len };
      CHECK(tls_ring_put(&w, &h, &v, 1) == 1 && tls_pf_work(&f) && tls_pf_request(&f, 7, buf) == -1 && f.broken == bad);
    } else if (k == 13) {
      atomic_store(&pm->r_tail.v, 4);
      CHECK(tls_pf_request(&f, 7, buf) == -1 && f.broken == TLS_BAD_POSITION);
    } else if (k == 14) {                  /* a bye of another use */
      atomic_store(&pm->bye.v, 4);
      CHECK(tls_pf_work(&f) && tls_pf_left(&f, 7) == -1 && f.broken == TLS_BAD_CHANNEL);
    } else if (k == 15) {                  /* a head that cannot be, when something is written; the first reason stays */
      atomic_store(&pm->p_head.v, 1 << 20);
      CHECK(tls_pf_data(&f, 7, zero, 100) == -1 && f.broken == TLS_BAD_POSITION);
      atomic_store(&pm->bye.v, 4);
      CHECK(tls_pf_left(&f, 7) == -1 && f.broken == TLS_BAD_POSITION);
    } else if (k == 16) {                  /* and while it waits for room */
      while (tls_pf_data(&f, 7, zero, 60000) == 1) {}
      CHECK(f.broken == TLS_OK && !tls_pf_work(&f));
      atomic_store(&pm->p_head.v, 3);
      CHECK(tls_pf_work(&f));
    } else {                               /* (nobody breaks one here) the end of a use takes its wish for room and its bell with it */
      while (tls_pf_data(&f, 7, zero, 60000) == 1) {}
      tls_pf_end(&f, 7, TLS_E_LOST, 0);
      CHECK(tls_pf_wants(&f) == TLS_WANT_DATA);
      atomic_store(&pm->bye.v, 5);
      CHECK(tls_pf_left(&f, 7) == 1);
      tls_pf_close(&f, 7);
      CHECK(tls_pf_rings(&f) == 0 && atomic_load(&pm->rel.v) == 5 && f.used == 0 && !tls_pf_work(&f));
    }
  }
}

/* ---- what is owed, and the end of a link ---- */

static void test_owed(void) {
  printf("[places that do not come back, and links that end]\n");
  static uint8_t buf[TLS_FRAME_MAX];
  rig_t r, r2;
  int why;
  uint32_t len;
  tls_dial_msg_t m;
  const tls_dial_msg_t w = want(TLS_CHECK_NONE, "");
  tls_link_t *l = rig_new(&r);
  tls_peers_link(l);
  tls_peer_t *p = up(&r);
  /* nothing is owed while the thread has it, however long */
  for (uint32_t t = 1; t < 200; t++) CHECK(tls_peers_tick(l, t) == TLS_OK);
  tls_peer_give(p);
  CHECK(tls_peers_tick(l, 200) == TLS_OK && tls_peers_tick(l, 200 + TLS_PEER_OWED_TICKS - 1) == TLS_OK);
  CHECK(tls_pf_left(&r.f, 0) == 1);
  tls_pf_close(&r.f, 0);
  CHECK(tls_peers_tick(l, 1000) == TLS_OK);
  /* the next use of the same place has its own time */
  p = up(&r);
  tls_peer_give(p);
  CHECK(tls_peers_tick(l, 1001) == TLS_OK && tls_peers_tick(l, 1000 + TLS_PEER_OWED_TICKS) == TLS_OK);
  /* ... also when kd-tls has not looked in between */
  CHECK(tls_pf_left(&r.f, 0) == 1);
  tls_pf_close(&r.f, 0);
  tls_peer_give(up(&r));
  CHECK(tls_peers_tick(l, 2000) == TLS_OK && tls_peers_tick(l, 1999 + TLS_PEER_OWED_TICKS) == TLS_OK && tls_peers_tick(l, 2000 + TLS_PEER_OWED_TICKS) == TLS_BAD_SILENT);
  link_down(l);
  rig_free(&r);

  /* the end of a link: what has come whole is still read; then the thread hears of it.  Nothing is owed on the next one, and the old memory stays until the thread has gone */
  l = rig_new(&r);
  tls_peers_link(l);
  p = up(&r);
  tls_peer_t *const q = up(&r), *const never = tls_peer_take(false, false, &why);
  const uint8_t a[20] = { 3 };
  CHECK(tls_pf_data(&r.f, p->i, a, 20) == 1 && tls_pf_data(&r.f, q->i, a, 20) == 1);
  tls_pf_end(&r.f, q->i, TLS_E_CLOSED, 0);
  link_down(l);
  CHECK(tls_peer_take(false, false, &why) == NULL && why == TLS_E_LINK && atomic_load(&l->users) == 3);
  tls_link_t *const l2 = rig_new(&r2);
  CHECK(l2 && l2 != l);
  tls_peers_link(l2);
  CHECK(tls_peer_step(p, buf, &len) == 1 && len == 20 && tls_peer_step(p, buf, &len) == -1 && p->why == TLS_E_LINK);
  CHECK(tls_peer_step(q, buf, &len) == 1 && tls_peer_step(q, buf, &len) == -1 && q->why == TLS_E_CLOSED);
  close(r.chan);
  r.chan = -1;
  CHECK(!tls_peer_dial(never, &w, g_sock[0]) && never->why == TLS_E_LINK);
  tls_peer_give(p);
  tls_peer_give(q);
  tls_peer_give(never);
  CHECK(!atomic_load(&l->used) && atomic_load(&l2->users) == 1);
  for (uint32_t t = 0; t < 100; t++) CHECK(tls_peers_tick(l2, 2000 + t) == TLS_OK);
  p = tls_peer_take(false, false, &why);
  CHECK(p && p->i == 0 && p->link == l2 && tls_peer_dial(p, &w, g_sock[0]) && rig_open(&r2, &m) == 0);
  given(&r2, p);
  rig_free(&r);

  /* a thread that got the link just before its end, and finds a place that the next link still waits for: refused (the model has found it) */
  CHECK(tls_link_try(l2));                 /* that thread */
  link_down(l2);
  CHECK(!tls_link_try(l2) && atomic_load(&l2->users) == 1);      /* (nobody any more from now on) */
  tls_link_t *const l3 = rig_new(&r);
  tls_peers_link(l3);
  tls_peer_give(up(&r));                   /* left, and not given back */
  atomic_store(&l2->gone, false);          /* (it has looked at that already) */
  tls_peers_link(l2);
  CHECK(tls_peer_take(false, false, &why) == NULL && why == TLS_E_LINK && atomic_load(&l2->users) == 1);
  atomic_store(&l2->gone, true);
  tls_peers_link(l3);
  p = tls_peer_take(false, false, &why);
  CHECK(p && p->i == 1);                   /* (place 0 is still owed) */
  tls_peer_give(p);
  tls_link_put(l2);
  atomic_store(&l2->gone, false);          /* (as a place that waits for its next link) */
  CHECK(!tls_link_try(l2) && atomic_load(&l2->users) == 0);
  link_down(l3);
  rig_free(&r);
  rig_free(&r2);
}

/* A thread that sleeps is woken: by a message, by the end of the connection, and by the end of the link */
static rig_t *g_wake;
static tls_link_t *g_wake_link;
static int g_wake_how;
static void *waker(void *arg) {
  (void)arg;
  const struct timespec nap = { 0, 50000000 };
  const uint8_t a[20] = { 0 };
  nanosleep(&nap, NULL);
  if (g_wake_how == 0) CHECK(tls_pf_data(&g_wake->f, 0, a, 20) == 1);
  else if (g_wake_how == 1) tls_pf_end(&g_wake->f, 0, TLS_E_LOST, 0);
  else tls_peers_down(g_wake_link);
  rig_ring(g_wake);
  return NULL;
}

static void test_wake(void) {
  printf("[wake-ups]\n");
  static uint8_t buf[TLS_FRAME_MAX];
  rig_t r;
  pthread_t t;
  g_wake = &r;
  for (g_wake_how = 0; g_wake_how < 3; g_wake_how++) {
    g_wake_link = rig_new(&r);
    tls_peers_link(g_wake_link);
    tls_peer_t *const p = up(&r);
    p->sleeper.net_ms = 60000;             /* (not the net) */
    if (pthread_create(&t, NULL, waker, NULL) != 0) abort();
    const int64_t from = dns_mono_ms();
    const uint32_t n = tls_peer_read(p, buf, 0, from + 30000);
    CHECK(dns_mono_ms() - from < 20000 && (g_wake_how == 0 ? n == 20 : n == 0 && p->why == (g_wake_how == 1 ? (int)TLS_E_LOST : (int)TLS_E_LINK)));
    pthread_join(t, NULL);
    if (g_wake_how < 2) tls_peers_down(g_wake_link);
    tls_link_put(g_wake_link);
    tls_peer_give(p);
    rig_free(&r);
  }
  /* a kqueue that has failed: an end, not a loop */
  g_wake_link = rig_new(&r);
  tls_peers_link(g_wake_link);
  tls_peer_t *const p = up(&r);
  p->sleeper.kq = -1;
  CHECK(tls_peer_read(p, buf, 0, 0) == 0 && p->why == TLS_E_OWN);
  link_down(g_wake_link);
  tls_peer_give(p);
  rig_free(&r);
}

/* ---- many threads ---- */

#define ST_THREADS 12
static _Atomic bool g_st_stop, g_st_tls_stop;
static _Atomic long g_st_done, g_st_lost, g_st_full, g_st_links;
static rig_t g_st_rig;                     /* (under ThreadSanitizer it plays on the memory that the Backend has mapped: only so does that see both sides) */

static uint8_t st_octet(uint32_t place, uint32_t use, uint32_t msg, uint32_t at) { return (uint8_t)(place * 31 + use * 7 + msg * 13 + at); }
static uint32_t st_len(uint32_t use, uint32_t msg) { return 12 + (use * 97 + msg * 511) % 2900; }

/* karidns-tls: answers each request with three messages, whose octets say whose they are.  It can end in the middle of everything */
static void *st_tls(void *arg) {
  rig_t *const r = &g_st_rig;
  static uint8_t buf[TLS_R_MAX], msg[3000];
  uint32_t sent[TLS_PEER_PLACES] = { 0 };
  const int64_t until = dns_mono_ms() + *(const int *)arg;
  const struct timespec nap = { 0, 20000 };
  while (!atomic_load(&g_st_tls_stop) && dns_mono_ms() < until) {
    tls_dial_msg_t m;
    for (int i; (i = rig_open(r, &m)) != -1;) {
      CHECK(i >= 0);
      if (i < 0) return NULL;
      const tls_up_msg_t u = up_for(&m);
      sent[i] = 0;
      if (m.use % 11 == 0) tls_pf_end(&r->f, (uint32_t)i, TLS_E_TIME, 0);
      else CHECK(tls_pf_up(&r->f, (uint32_t)i, &u) == 1);
    }
    for (uint32_t i = 0; i < r->f.n; i++) {
      const uint32_t use = r->f.p[i].use;
      if (!use) continue;
      if (tls_pf_left(&r->f, i) == 1) {
        tls_pf_close(&r->f, i);
        continue;
      }
      const int n = tls_pf_request(&r->f, i, buf);
      CHECK(n == 0 || (n == 40 && buf[0] == (uint8_t)i && buf[1] == (uint8_t)use));
      if (!r->f.p[i].asked || r->f.p[i].ended) continue;
      while (sent[i] < 3) {
        const uint32_t len = st_len(use, sent[i]);
        for (uint32_t k = 0; k < len; k++) msg[k] = st_octet(i, use, sent[i], k);
        if (tls_pf_data(&r->f, i, msg, len) != 1) break;
        sent[i]++;
      }
      if (sent[i] == 3) tls_pf_end(&r->f, i, TLS_E_CLOSED, use);
    }
    CHECK(r->f.broken == TLS_OK);
    rig_ring(r);
    nanosleep(&nap, NULL);
  }
  return NULL;
}

static void *st_thread(void *arg) {
  const bool notify = (uintptr_t)arg % 3 == 0;
  uint8_t *const buf = malloc(TLS_FRAME_MAX);
  const tls_dial_msg_t w = want(TLS_CHECK_CA_NAME, "primary.example.test");
  tls_up_msg_t u;
  if (!buf) abort();
  for (long round = 0; !atomic_load(&g_st_stop); round++) {
    int why;
    tls_peer_t *const p = tls_peer_take(notify, round % 2, &why);
    if (!p) {
      const struct timespec nap = { 0, 50000 };
      atomic_fetch_add(&g_st_full, 1);
      nanosleep(&nap, NULL);
      continue;
    }
    const uint32_t i = p->i, use = p->use;
    const uint8_t q[40] = { (uint8_t)i, (uint8_t)use };
    uint32_t n = 0, len = 0;
    if (tls_peer_dial(p, &w, g_sock[0]) && round % 17 != 0 && tls_peer_up(p, &u) && tls_peer_send(p, q, sizeof(q))) {
      while ((len = tls_peer_read(p, buf, 20000, 0)) > 0) {
        bool ok = len == st_len(use, n);
        for (uint32_t k = 0; ok && k < len; k++) ok = buf[k] == st_octet(i, use, n, k);
        CHECK(ok);
        n++;
      }
      CHECK((n == 3 && p->why == TLS_E_CLOSED && p->note == use) || p->why == TLS_E_LINK);
      atomic_fetch_add(p->why == TLS_E_CLOSED ? &g_st_done : &g_st_lost, 1);
    } else {
      CHECK(round % 17 == 0 || p->why == TLS_E_TIME || p->why == TLS_E_LINK || p->why == TLS_E_FULL);
    }
    CHECK(p->use == use && p->i == i);
    tls_peer_give(p);
  }
  free(buf);
  return NULL;
}

/* This thread is kd-tls and the manager */
static void test_threads(int seconds) {
  printf("[many threads, for %d s]\n", seconds);
  pthread_t t[ST_THREADS], tls;
  const int64_t end = dns_mono_ms() + seconds * 1000;
  g_tls_cli.n = 9;                         /* (6 for transfers, 3 for NOTIFYs: fewer than threads that want them) */
  for (uintptr_t i = 0; i < ST_THREADS; i++)
    if (pthread_create(&t[i], NULL, st_thread, (void *)i) != 0) abort();
  for (uint32_t k = 0; dns_mono_ms() < end; k++) {
    int ms = 5 + (int)(k * 7 % 40);
    tls_link_t *const l = rig_new(&g_st_rig);
    if (!l) {                              /* (older links still have users) */
      rig_free(&g_st_rig);
      continue;
    }
    if (THREAD_SAN) {                      /* one mapping for both */
      munmap(g_st_rig.mem, sizeof(*g_st_rig.mem));
      CHECK(tls_link_get(l) == l);
      g_st_rig.mem = l->peer;
      tls_pf_init(&g_st_rig.f, l->peer, g_tls_cli.n);
    }
    atomic_store(&g_st_tls_stop, false);
    if (pthread_create(&tls, NULL, st_tls, &ms) != 0) abort();
    tls_peers_link(l);
    atomic_fetch_add(&g_st_links, 1);
    if (k % 2) {                           /* it dies, and kd-tls hears of that later */
      pthread_join(tls, NULL);
    } else {                               /* the link is given up while it runs */
      const struct timespec nap = { 0, (long)ms * 500000 };
      nanosleep(&nap, NULL);
    }
    CHECK(tls_peers_tick(l, k) == TLS_OK);
    link_down(l);
    if (!(k % 2)) {
      atomic_store(&g_st_tls_stop, true);
      pthread_join(tls, NULL);
    }
    if (THREAD_SAN) {
      g_st_rig.mem = mmap(NULL, sizeof(tls_peer_mem_t), PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0);
      tls_link_put(l);
    }
    rig_free(&g_st_rig);
  }
  atomic_store(&g_st_stop, true);
  for (int i = 0; i < ST_THREADS; i++) pthread_join(t[i], NULL);
  for (int i = 0; i <= TLS_OLD_LINKS; i++) CHECK(!atomic_load(&g_tls_cli.link[i].used) && atomic_load(&g_tls_cli.link[i].users) == 0);
  printf("  %ld links, %ld connections, %ld cut by the end of a link, %ld times no place\n", atomic_load(&g_st_links), atomic_load(&g_st_done), atomic_load(&g_st_lost), atomic_load(&g_st_full));
  CHECK(atomic_load(&g_st_links) > 5 && atomic_load(&g_st_done) > 100);
  g_tls_cli.n = TLS_PEER_PLACES;
}

int main(int argc, char **argv) {
  int p[2];
  setvbuf(stdout, NULL, _IOLBF, 0);
  dgram_pair(p);
  g_ctl = p[0];
  g_tls_cli.ctl_fd = p[1];
  g_tls_cli.shm = &g_shm;
  g_tls_cli.wanted = true;
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, g_sock) != 0) abort();
  for (uint32_t i = 0; i < TLS_PEER_PLACES; i++) {
    struct kevent ev;
    const int kq = kqueue();
    EV_SET(&ev, 1, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    if (kq < 0 || kevent(kq, &ev, 1, NULL, 0, NULL) != 0) abort();
    tls_peers_kq(i, kq);
  }
  if (!SLOW_BUILD) test_model();
  test_take();
  test_course();
  test_slow();
  test_up();
  test_hostile_tls();
  test_hostile_backend();
  test_owed();
  test_wake();
  test_threads(argc > 1 ? atoi(argv[1]) : 1);
  printf("%ld checks, %ld failed\n", atomic_load(&g_checks), atomic_load(&g_failed));
  return atomic_load(&g_failed) ? 1 : 0;
}
