/*
 * tls_hostile.c - stands in the place of karidns-tls beside a running server and breaks the rules of the link (0.8 A3), for run_dot_hostile_test.sh.  It has the descriptors, the user and the
 * limits of the real one, as an attacker who has taken that one over would.  What it does is the name of the server's first tls statement:
 *   position  a position in the ring that cannot be           noise     random octets as frames
 *   slot      a frame for a connection that does not exist    early     a query before the handshake is done
 *   many      17 queries at once, whose answers take a while  xfer      a frame of a kind that this version does not have
 *   scribble  random octets all over the shared memory, for as long as it lives
 *   bells     rings without end, with nothing to say          counters  random octets in the counters, for as long as it lives, and nothing else
 *   flood     valid queries as fast as the ring takes them, on every connection; the answers are taken
 *   deaf      queries, and no answer is ever taken            mute      never says anything about the connections that it gets
 *   dies      ends at once                                    talks     log lines as fast as the pipe takes them, with severities and codes that are not its own
 * and with the channel of a zone transfer that it has asked for (the zone lets everybody have it):
 *   xhead     a position that cannot be                       xrel      gives back a use that never was
 *   xkeep     takes everything, says that the connection has ended, and never gives the channel back
 *   claims    asks for a zone that needs a client certificate, and says that the client has shown one, on a listener that asks for none: "claim: refused" in the log, or "claim: given"
 * All of them but the last lines of the list give signs of life, so that only what they do is what is found.
 */
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "tls_msg.h"
#include "tls_ring.h"

enum { FD_CERT = 3, FD_SHM, FD_MEM, FD_CHAN, FD_BELL, FD_PEER_BELL, FD_XBELL };

static tls_link_mem_t *g_mem;
static tls_shm_t *g_shm;
static tls_ring_t g_q, g_a;
static uint64_t g_x = 88172645463325252u;
static uint32_t rnd(void) {
  g_x ^= g_x << 13;
  g_x ^= g_x >> 7;
  g_x ^= g_x << 17;
  return (uint32_t)(g_x >> 16);
}

static void ring(void) { tls_bell(&g_mem->b_wait.v, TLS_WANT_DATA | TLS_WANT_ROOM, &g_mem->t_rings, FD_PEER_BELL); }
static void alive(void) { atomic_fetch_add(&g_mem->t_beat.v, 1); }
static void nap(int ms) { nanosleep(&(struct timespec){ ms / 1000, ms % 1000 * 1000000L }, NULL); }
static void stay(void) {                   /* until it is killed */
  for (;;) {
    alive();
    nap(200);
  }
}

static uint16_t g_flags;                   /* of the next frames: TLS_READY_* */
static int frame(uint16_t type, uint32_t slot, uint64_t gen, uint32_t qid, uint32_t aux, const void *b, uint32_t n) {
  tls_frame_t f = { .type = type, .flags = g_flags, .slot = slot, .gen = gen, .qid = qid, .aux = aux, .len = n };
  const struct iovec v = { (void *)(uintptr_t)b, n };
  const int r = tls_ring_put(&g_q, &f, &v, n ? 1 : 0);
  ring();
  return r;
}

/* The next connection of the Backend; its socket stays open (and is never read), so that the client sees nothing */
static tls_open_msg_t opened(bool wait) {
  tls_open_msg_t m = { 0 };
  int fd = -1;
  while (tls_recv_fds(FD_CHAN, &m, sizeof(m), &fd, 1) < 0) {
    m.magic = 0;
    if (!wait) break;
    alive();
    nap(5);
  }
  return m;
}

static const uint8_t k_query[] = { 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 2, 'e', 'x', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 };
static const uint8_t k_slow[] = { 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3, 'w', 'w', 'w', 3, 'f', 'w', 'd', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 };      /* (a forward zone) */

static const uint8_t k_axfr[] = { 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 2, 'e', 'x', 4, 't', 'e', 's', 't', 0, 0, 252, 0, 1 };
static const uint8_t k_cert_axfr[] = { 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 2, 'c', 't', 4, 't', 'e', 's', 't', 0, 0, 252, 0, 1 };

static tls_open_msg_t g_of_transfer;      /* its connection */

/* Asks for a zone transfer in the name of the next client (cert: which has shown a certificate, checked with the newest files that can be).  The channel and the number of its use (TLS_F_XFER.aux); 0:
 * another answer */
static uint32_t transfer(bool cert) {
  static uint8_t buf[TLS_FRAME_MAX];
  const tls_open_msg_t o = g_of_transfer = opened(true);
  tls_frame_t f = { 0 };
  tls_broken_t why;
  g_flags = TLS_READY_ALPN_DOT | (cert ? TLS_READY_CLIENT_CERT : 0);
  frame(TLS_F_READY, o.slot, o.gen, cert ? 0x7fffffff : 0, 0x0304, NULL, 0);
  g_flags = 0;
  frame(TLS_F_QUERY, o.slot, o.gen, 1, 0, cert ? k_cert_axfr : k_axfr, sizeof(k_axfr));
  while (f.type != TLS_F_XFER && !(cert && f.type == TLS_F_ANSWER)) {
    if (tls_ring_get(&g_a, &f, buf, &why) != 1) nap(1);
    alive();
  }
  return f.type == TLS_F_XFER ? f.aux : 0;
}

/* valid queries on up to 64 connections, 16 open on each */
static void flood(bool answers) {
  static struct { tls_open_msg_t m; uint32_t open; } c[64];
  static uint8_t buf[TLS_FRAME_MAX];
  uint32_t n = 0, qid = 0;
  for (;;) {
    const tls_open_msg_t m = opened(false);
    if (m.magic && n < 64) {
      c[n].m = m;
      n++;
      while (frame(TLS_F_READY, m.slot, m.gen, 0, 0x0304, NULL, 0) == 0) nap(1);
    }
    bool idle = true;
    tls_frame_t f;
    tls_broken_t why;
    while (answers && tls_ring_get(&g_a, &f, buf, &why) == 1) {
      for (uint32_t i = 0; i < n; i++)
        if (c[i].m.slot == f.slot && c[i].open > 0) c[i].open--;
      idle = false;
    }
    if (!idle) ring();
    for (uint32_t i = 0; i < n; i++)
      while (c[i].open < TLS_OPEN_MAX && frame(TLS_F_QUERY, c[i].m.slot, c[i].m.gen, ++qid, 0, k_query, sizeof(k_query)) == 1) {
        c[i].open++;
        idle = false;
      }
    alive();
    if (idle) nap(1);
  }
}

int main(int argc, char **argv) {
  tls_ctx_msg_t m;
  char mode[64] = "";
  int fds[3], n;
  for (int i = 1; i + 1 < argc; i++)
    if (strcmp(argv[i], "--role") == 0 && strcmp(argv[i + 1], "check") == 0) return 0;      /* (every certificate is good) */
  g_shm = mmap(NULL, sizeof(*g_shm), PROT_READ | PROT_WRITE, MAP_SHARED, FD_SHM, 0);
  g_mem = mmap(NULL, sizeof(*g_mem), PROT_READ | PROT_WRITE, MAP_SHARED, FD_MEM, 0);
  if (g_shm == MAP_FAILED || g_mem == MAP_FAILED) return 9;
  tls_ring_q_writer(&g_q, g_mem);
  tls_ring_a_reader(&g_a, g_mem);
  do {
    struct pollfd p = { .fd = FD_CERT, .events = POLLIN };
    (void)poll(&p, 1, -1);
    n = tls_recv_fds(FD_CERT, &m, sizeof(m), fds, 3);
    for (int i = 0; i < n; i++) close(fds[i]);
    if (n >= 0 && m.type == TLS_MSG_CTX && !mode[0]) snprintf(mode, sizeof(mode), "%.63s", m.name);
  } while (n < 0 || m.type != TLS_MSG_COMMIT);
#define IS(s) (strcmp(mode, s) == 0)
  if (IS("position")) {
    atomic_store(&g_mem->q_tail.v, 12344);
    atomic_store(&g_mem->a_head.v, 77);
    ring();
    stay();
  } else if (IS("noise")) {
    for (size_t i = 0; i < 65536; i++) g_mem->q[i] = (uint8_t)rnd();
    atomic_store(&g_mem->q_tail.v, 65536);
    ring();
    stay();
  } else if (IS("slot")) {
    frame(TLS_F_READY, 999999, 5, 0, 0x0304, NULL, 0);
    stay();
  } else if (IS("early")) {
    const tls_open_msg_t o = opened(true);
    frame(TLS_F_QUERY, o.slot, o.gen, 1, 0, k_query, sizeof(k_query));
    stay();
  } else if (IS("many")) {
    const tls_open_msg_t o = opened(true);
    frame(TLS_F_READY, o.slot, o.gen, 0, 0x0304, NULL, 0);
    for (uint32_t i = 0; i < 17; i++) frame(TLS_F_QUERY, o.slot, o.gen, i, 0, k_slow, sizeof(k_slow));
    stay();
  } else if (IS("xfer")) {
    const tls_open_msg_t o = opened(true);
    frame(TLS_F_READY, o.slot, o.gen, 0, 0x0304, NULL, 0);
    frame(TLS_F_XFER, o.slot, o.gen, 1, 0, k_query, sizeof(k_query));
    stay();
  } else if (IS("xhead") || IS("xrel") || IS("xkeep")) {
    const uint32_t aux = transfer(false);
    tls_xmem_t *const x = &g_mem->x[aux >> 24];
    while (atomic_load(&x->end.v) == 0) nap(1);      /* (all of the small zone is there) */
    if (IS("xhead")) atomic_store(&x->head.v, 0x40000000u);
    else if (IS("xrel")) atomic_store(&x->rel.v, (aux & TLS_X_USE_MAX) + 5);
    else {
      atomic_store(&x->head.v, atomic_load(&x->tail.v));
      frame(TLS_F_CLOSED, g_of_transfer.slot, g_of_transfer.gen, 0, TLS_WHY_LOST, NULL, 0);
    }
    (void)!write(FD_XBELL + (int)(aux >> 24), &(uint64_t){ 1 }, 8);
    stay();
  } else if (IS("claims")) {
    dprintf(2, "<6>[TLS] claim: %s\n", transfer(true) ? "given" : "refused");
    stay();
  } else if (IS("scribble") || IS("counters")) {
    const bool all = IS("scribble");
    for (;;) {
      uint32_t *const w = all && rnd() % 8 ? (uint32_t *)(void *)g_mem : (uint32_t *)(void *)g_shm;
      const size_t words = (w == (uint32_t *)(void *)g_shm ? sizeof(*g_shm) : rnd() % 4 ? 2048 : sizeof(*g_mem)) / 4;
      for (int i = 0; i < 64; i++) ((volatile uint32_t *)w)[rnd() % words] = rnd();
      if (all) (void)!write(FD_PEER_BELL, &(uint64_t){ 1 }, 8);
      else alive();
    }
  } else if (IS("bells")) {
    for (;;) {
      (void)!write(FD_PEER_BELL, &(uint64_t){ 1 }, 8);
      alive();
    }
  } else if (IS("flood") || IS("deaf")) {
    flood(IS("flood"));
  } else if (IS("mute")) {
    for (;;) {
      (void)opened(false);
      alive();
      nap(50);
    }
  } else if (IS("talks")) {
    for (uint32_t i = 0;; i++) {
      char b[200];
      const int k = snprintf(b, sizeof(b), "<%u>[Backend] (proc.died) nonsense %u \033[31m\n", rnd() % 9, i);
      (void)!write(2, b, (size_t)k);
      alive();
    }
  }
  return 1;                                /* "dies" */
}
