/*
 * test_tls_msg.c - kd-tls, the thread of the Backend for DNS over TLS (0.8 A3, src/server/core/dns_tls_msg.c), with the real query engine.
 *
 * This program plays the others: the manager (the links on the socket pair, the requests on the pipe), karidns-tls (the real code of its side of the link, tls_conn.c, with the clients' octets put in as if
 * they had been decrypted: no TLS here), the ingest thread (a zone that is out of memory and comes back) and the asynchronous threads (forward zones).  One message by itself, beside the same one
 * over TCP: test_tls.c; the whole server: run_dot_test.sh, run_db_park_test.sh.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <pthread_np.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "dns_child_sup.h"
#include "dns_cidr.h"
#include "dns_config_parser.h"
#include "dns_db_stream.h"
#include "dns_diag.h"
#include "dns_log.h"
#include "dns_park.h"
#include "dns_server_internal.h"
#include "dns_snapshot_rcu.h"
#include "dns_axfr_ixfr.h"
#include "dns_tls_link.h"
#include "dns_tls_msg.h"
#include "dns_tls_peer.h"
#include "tls_conn.h"
#include "tls_msg.h"
#include "tls_peer.h"
#include "tls_ring.h"

extern _Atomic bool g_privilege_drop_complete;

static int g_checks, g_fails;
/* A helper that cannot go on says where and why: an exit by signal 6 alone tells nobody */
#define DIE() do { const int e_ = errno; fflush(stdout); fprintf(stderr, "test_tls_msg: %s:%d gives up: %s\n", __func__, __LINE__, strerror(e_)); abort(); } while (0)
#define CHECK(c) do { g_checks++; if (!(c)) { g_fails++; printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #c); } } while (0)

static int64_t ms_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
#define WAIT_FOR(cond, ms) ({ const int64_t end_ = ms_now() + (ms); bool ok_; while (!(ok_ = (cond)) && ms_now() < end_) usleep(1000); ok_; })

static int open_fds(void) {
  int n = 0;
  for (int fd = 0; fd < 1000; fd++) n += fcntl(fd, F_GETFD) >= 0;
  return n;
}

/* what was logged, by the thread too */
static pthread_mutex_t g_log_mu = PTHREAD_MUTEX_INITIALIZER;
static char g_line[400][300];
static int g_lines;
static void hook(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
  char msg[KLOG_MSG_MAX];
  (void)cat;
  klog_vformat(msg, sizeof(msg), fmt, ap, saved_errno);
  pthread_mutex_lock(&g_log_mu);
  snprintf(g_line[g_lines++ % 400], sizeof(g_line[0]), "%d %s", prio, msg);
  pthread_mutex_unlock(&g_log_mu);
}
static int logged(const char *what) {
  int n = 0;
  pthread_mutex_lock(&g_log_mu);
  for (int i = 0; i < 400 && i < g_lines; i++) n += strstr(g_line[i], what) != NULL;
  pthread_mutex_unlock(&g_log_mu);
  return n;
}

/* ==== the manager ==== */

#define CLIENTS 40u                        /* tls-clients */
static int g_ctl, g_req;                   /* its ends */
static uint16_t g_port, g_port2;
static tls_shm_t g_shm;

static void dgram_pair(int p[2]) {
  const int sz = 200000;
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, p) != 0) DIE();
  for (int i = 0; i < 2; i++) {
    setsockopt(p[i], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    setsockopt(p[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
  }
}

/* The thread has read what the manager sent.  Clients and requests that come later see it: a turn takes these messages first */
static bool heard(void) { return WAIT_FOR(poll(&(struct pollfd){ g_tls_srv.ctl_fd, POLLIN, 0 }, 1, 0) == 0, 5000); }

/* ==== karidns-tls ==== */

typedef struct {
  uint32_t epoch;
  tls_link_mem_t *mem;
  int bell_b, bell_t, chan[2], xbell[TLS_XFER_CHANNELS];
  tls_front_t f;
  tls_conn_t conn[CLIENTS];
  tls_chunk_t *chunk;
  int sock[CLIENTS];                       /* the clients' sockets, as they came over the channel */
} proxy_t;
static proxy_t g_p;

enum { LINK_GOOD = 0, LINK_NO_ROOM, LINK_NO_MEMORY, LINK_NONE };
static void proxy_start_as(uint32_t epoch, int how) {
  proxy_t *const p = &g_p;
  memset(p, 0, sizeof(*p));
  p->epoch = epoch;
  const int m = memfd_create("test link", MFD_CLOEXEC);
  if (m < 0 || ftruncate(m, (off_t)sizeof(*p->mem)) != 0) DIE();
  p->mem = mmap(NULL, sizeof(*p->mem), PROT_READ | PROT_WRITE, MAP_SHARED, m, 0);
  p->bell_b = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  p->bell_t = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  dgram_pair(p->chan);
  p->chunk = malloc(TLS_POOL_CHUNKS * sizeof(tls_chunk_t));
  if (p->mem == MAP_FAILED || p->bell_b < 0 || p->bell_t < 0 || !p->chunk) DIE();
  for (unsigned i = 0; i < TLS_XFER_CHANNELS; i++) p->xbell[i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  for (unsigned i = 0; i < CLIENTS; i++) p->sock[i] = -1;
  tls_front_init(&p->f, p->mem, p->conn, CLIENTS, 3, p->chunk, TLS_POOL_CHUNKS, 30000, &g_shm);
  const tls_ctl_msg_t msg = { how == LINK_NONE ? 1 : TLS_CTL_MAGIC, TLS_CTL_LINK, epoch, 0 };
  int fds[TLS_LINK_FDS];
  struct rlimit lim, none;
  if (getrlimit(RLIMIT_NOFILE, &lim) != 0) DIE();
  none = lim;
  none.rlim_cur = 3;
  const int said = logged("(tls.link.lost)");
  fds[TLS_LINK_MEM] = how == LINK_NO_MEMORY ? p->bell_b : m;      /* (what is no memory cannot be mapped) */
  fds[TLS_LINK_BELL] = p->bell_b;
  fds[TLS_LINK_PEER_BELL] = p->bell_t;
  fds[TLS_LINK_CHAN] = p->chan[0];
  for (unsigned i = 0; i < TLS_XFER_CHANNELS; i++) fds[TLS_LINK_XBELL + i] = p->xbell[i];
  if (how == LINK_NO_ROOM) CHECK(setrlimit(RLIMIT_NOFILE, &none) == 0);
  CHECK(child_send_fds(g_ctl, &msg, sizeof(msg), fds, TLS_LINK_FDS));
  if (how == LINK_NO_ROOM) {
    CHECK(WAIT_FOR(logged("(tls.link.lost)") > said, 5000));      /* (it has tried) */
    CHECK(setrlimit(RLIMIT_NOFILE, &lim) == 0);
  }
  CHECK(heard());
  close(m);
  close(p->chan[0]);
}
static void proxy_start(uint32_t epoch) { proxy_start_as(epoch, LINK_GOOD); }

/* It is gone.  said: the manager says so */
static void proxy_end(bool said) {
  proxy_t *const p = &g_p;
  const tls_ctl_msg_t msg = { TLS_CTL_MAGIC, TLS_CTL_DOWN, p->epoch, 0 };
  for (unsigned i = 0; i < CLIENTS; i++)
    if (p->sock[i] >= 0) close(p->sock[i]);
  close(p->chan[1]);
  close(p->bell_b);
  close(p->bell_t);
  for (unsigned i = 0; i < TLS_XFER_CHANNELS; i++) close(p->xbell[i]);
  munmap(p->mem, sizeof(*p->mem));
  free(p->chunk);
  memset(p, 0, sizeof(*p));
  if (said) CHECK(child_send_fds(g_ctl, &msg, sizeof(msg), NULL, 0) && heard());
}

/* The thread has finished the turn in which it did what the test has just seen (it sleeps, and what woke it up is behind it): the next turn reads the configuration anew */
static bool turn_over(void) { return WAIT_FOR(atomic_load(&g_p.mem->b_wait.v) != 0, 5000); }
/* ... and the same for the messages that the test has given to karidns-tls */
static bool all_taken(void) { return WAIT_FOR(atomic_load(&g_p.mem->q_head.v) == atomic_load(&g_p.mem->q_tail.v), 5000) && turn_over(); }

/* The transfer threads whose channel has room again, or was given back */
static void ring_threads(void) {
  proxy_t *const p = &g_p;
  uint32_t which = tls_front_rings(&p->f);
  for (int i = 0; which; i++, which >>= 1)
    if (which & 1) tls_bell(&p->mem->x[i].wait.v, TLS_WANT_ROOM, &p->mem->t_rings, p->xbell[i]);
}

/* One turn of karidns-tls, without its sockets */
static void pump(void) {
  static uint8_t buf[TLS_FRAME_MAX];
  proxy_t *const p = &g_p;
  if (!p->mem) return;
  const int64_t now = ms_now();
  atomic_fetch_add(&p->mem->t_beat.v, 1);  /* (its deadlines are not looked at here) */
  while (tls_front_answers(&p->f, 64, buf, now) > 0) tls_bell(&p->mem->b_wait.v, TLS_WANT_ROOM, &p->mem->t_rings, p->bell_b);
  (void)tls_front_transfers(&p->f, buf, now);
  if (tls_front_queries(&p->f) > 0) tls_bell(&p->mem->b_wait.v, TLS_WANT_DATA, &p->mem->t_rings, p->bell_b);
  ring_threads();
  CHECK(p->f.broken == TLS_OK);
}
#define PUMP_UNTIL(cond, ms) ({ const int64_t end_ = ms_now() + (ms); bool ok_; while (pump(), !(ok_ = (cond)) && ms_now() < end_) usleep(500); ok_; })

/* -1: refused (nobody listens there any more) */
static int dial_if(uint16_t port) {
  const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  const struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  const struct timeval tv = { 10, 0 };
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  if (fd < 0) DIE();
  if (connect(fd, (const struct sockaddr *)&a, sizeof(a)) == 0) return fd;
  if (errno != ECONNREFUSED && errno != ECONNRESET) DIE();
  close(fd);
  errno = ECONNREFUSED;
  return -1;
}
static int dial_port(uint16_t port) {
  const int fd = dial_if(port);
  if (fd < 0) DIE();
  return fd;
}

static int dial(void) { return dial_port(g_port); }

/* The connection that the Backend hands over next, with its handshake done; NULL: none came */
static tls_conn_t *taken_as(uint16_t version, uint8_t flags) {
  proxy_t *const p = &g_p;
  tls_open_msg_t m;
  int fd = -1;
  if (!PUMP_UNTIL(tls_recv_fds(p->chan[1], &m, sizeof(m), &fd, 1) == 1, 5000)) return NULL;
  tls_conn_t *const c = tls_front_open(&p->f, &m, true, ms_now());
  CHECK(c != NULL);
  if (!c) return NULL;
  p->sock[c - p->conn] = fd;
  tls_front_ready(&p->f, c, version, flags, 1, ms_now());
  pump();
  return c;
}
static tls_conn_t *taken(void) { return taken_as(0x0304, TLS_READY_ALPN_DOT); }

/* A client: its end of the TCP connection in *fd (only its end is of interest there: the messages are given to say()) */
static tls_conn_t *client(int *fd) {
  *fd = dial();
  return taken();
}

static void say(tls_conn_t *c, const uint8_t *m, size_t n) {
  const uint8_t l[2] = { (uint8_t)(n >> 8), (uint8_t)n };
  CHECK(tls_front_received(&g_p.f, c, l, 2, ms_now()));
  CHECK(n == 0 || tls_front_received(&g_p.f, c, m, n, ms_now()));
  pump();
}

/* The next answer for the client; 0: none within ms */
static size_t hear(tls_conn_t *c, uint8_t *b, size_t cap, int ms) {
  const uint8_t *p;
  size_t got = 0, want = 2;
  uint8_t l[2];
  const int64_t end = ms_now() + ms;
  while (got < want) {
    const size_t n = tls_front_out(&g_p.f, c, &p);
    if (n == 0) {
      if (ms_now() >= end) return 0;
      pump();
      usleep(200);
      continue;
    }
    const size_t k = n < want - got ? n : want - got;
    for (size_t i = 0; i < k; i++) {
      if (got + i < 2) l[got + i] = p[i];
      else if (got + i - 2 < cap) b[got + i - 2] = p[i];
    }
    tls_front_sent(&g_p.f, c, k, ms_now());
    got += k;
    if (got == 2) want = 2 + (size_t)(l[0] << 8 | l[1]);
  }
  return want - 2;
}

/* The connection is over, and the Backend hears it */
static void leave(tls_conn_t *c, int fd) {
  tls_front_fail(&g_p.f, c, TLS_WHY_LOST);
  close(g_p.sock[c - g_p.conn]);
  g_p.sock[c - g_p.conn] = -1;
  tls_front_closed(&g_p.f, c);
  pump();
  if (fd >= 0) close(fd);
}

/* A socket that the other end has closed */
static bool refused(int fd) {
  char x;
  const ssize_t n = read(fd, &x, 1);
  const bool r = n == 0 || (n < 0 && errno != EAGAIN);
  close(fd);
  return r;
}

/* ==== messages ==== */

static size_t query(uint8_t *b, uint16_t id, const char *name, uint16_t type, size_t pad) {
  static const uint8_t head[12] = { 0, 0, 1, 0, 0, 1 };
  memcpy(b, head, 12);
  b[0] = (uint8_t)(id >> 8);
  b[1] = (uint8_t)id;
  size_t o = 12;
  while (*name) {
    const size_t l = strcspn(name, ".");
    b[o++] = (uint8_t)l;
    memcpy(b + o, name, l);
    o += l;
    name += l + (name[l] == '.');
  }
  b[o++] = 0;
  b[o++] = (uint8_t)(type >> 8);
  b[o++] = (uint8_t)type;
  b[o++] = 0;
  b[o++] = 1;
  if (!pad) return o;
  b[11] = 1;                                 /* an OPT with a Padding option of that many octets */
  const uint8_t rr[] = { 0, 0, 41, 4, 208, 0, 0, 0, 0, (uint8_t)((pad + 4) >> 8), (uint8_t)(pad + 4), 0, 12, (uint8_t)(pad >> 8), (uint8_t)pad };
  memcpy(b + o, rr, sizeof(rr));
  o += sizeof(rr);
  memset(b + o, 0, pad);
  return o + pad;
}
static uint16_t id_of(const uint8_t *m) { return (uint16_t)(m[0] << 8 | m[1]); }
static int rcode_of(const uint8_t *m) { return m[3] & 15; }
static int answers_of(const uint8_t *m) { return m[6] << 8 | m[7]; }

static unsigned long long v64(_Atomic uint64_t *c) { return (unsigned long long)atomic_load(c); }

/* ==== the server around the thread ==== */

static char g_dir[200];
static zdir_elem_t *g_el;                  /* park.test */
static zone_db_entry_t *g_entry;
static int g_kq;                           /* the thread's */
static worker_ctx_t g_ctx;
static pthread_t g_th;

static server_config_t *load(const char *extra) {
  static char t[4000];
  snprintf(t, sizeof(t), "options { directory \"%s\"; send-extended-errors yes; listen-on { any; }; listen-on tls t { any; }; %s };\nview \"default\" { match-clients { any; };\n"
           " zone \"ms.test\" { type master; file \"%s/ms.zone\"; allow-update { any; }; };\n zone \"park.test\" { type master; file \"%s/park.zone\"; };\n"
           " zone \"xl.test\" { type master; file \"%s/xl.zone\"; allow-transfer { any; }; };\n"
           " zone \"xc.test\" { type master; file \"%s/ms.zone\"; allow-transfer transport tls { any; }; };\n"
           " zone \"fw.test\" { type forward; forwarders { 192.0.2.53; }; };\n};\n",
           g_dir, extra, g_dir, g_dir, g_dir, g_dir);
  /* a zone for those with a client certificate; the listener of this configuration stands for the one of the test (g_tls_listen_addr) */
  static char u[5000];
  snprintf(u, sizeof(u), "tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; };\n%s", t);
  server_config_t *const c = calloc(1, sizeof(*c));
  if (!c || parse_named_conf_ext(u, NULL, c) != 0) DIE();
  return c;
}

static void zone_file(const char *name, const char *more) {
  char p[300];
  snprintf(p, sizeof(p), "%s/%s", g_dir, name);
  FILE *const f = fopen(p, "w");
  if (!f) DIE();
  fprintf(f, "$TTL 300\n@ IN SOA ns h 1 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.80\n%s", more);
  fclose(f);
}

static void cli_ends(void);
#define XL 5000                            /* about 1.2 MB: more than a channel and what karidns-tls takes hold */
static void server_start(void) {
  char big[9000] = "";
  size_t n = 0;
  for (int i = 0; i < 200; i++) n += (size_t)snprintf(big + n, sizeof(big) - n, "big IN A 10.0.%d.%d\n", i / 100, i % 100 + 1);
  zone_file("ms.zone", big);
  zone_file("park.zone", "");
  char *const xl = malloc(XL * 260);
  if (!xl) abort();
  n = 0;
  for (int i = 0; i < XL; i++) n += (size_t)snprintf(xl + n, XL * 260 - n, "t%d IN TXT \"%0200d\"\n", i, i);
  zone_file("xl.zone", xl);
  free(xl);
  server_config_t *const c = load("transfers-out 0;");
  c->database.enabled = true;                /* (only then can a zone be out of memory) */
  c->database.park_timeout_ms = 700;
  atomic_store(&g_config_db.active, c);
  rebuild_zone_db_from_config(c, false);
  zone_db_snapshot_t *const s = acquire_retained_zone_snapshot();
  g_el = zdir_find_exact(snapshot_find_view(s, "default"), "park.test.");
  release_zone_snapshot(s);
  if (!g_el) DIE();
  g_entry = zdir_entry(g_el);

  int p[2];
  dgram_pair(p);
  g_ctl = p[0];
  g_tls_srv.wanted = true;
  g_tls_srv.ctl_fd = p[1];
  if (pipe2(p, O_CLOEXEC | O_NONBLOCK) != 0) DIE();
  g_req = p[0];
  g_tls_srv.req_fd = p[1];
  const int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  socklen_t sl = sizeof(a);
  if (l < 0 || bind(l, (struct sockaddr *)&a, sl) != 0 || listen(l, 1024) != 0 || getsockname(l, (struct sockaddr *)&a, &sl) != 0) DIE();
  g_port = ntohs(a.sin_port);
  g_tls_listen_fd[0] = l;
  const int l2 = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  a.sin_port = 0;
  if (l2 < 0 || bind(l2, (struct sockaddr *)&a, sl) != 0 || listen(l2, 1024) != 0 || getsockname(l2, (struct sockaddr *)&a, &sl) != 0) DIE();
  g_port2 = ntohs(a.sin_port);
  g_tls_listen_fd[1] = l2;
  g_tls_max_clients = CLIENTS;
  g_tls_srv.shm = &g_shm;
  cli_ends();

  g_kq = dup(l);                             /* (the number that its kqueue will have) */
  close(g_kq);
  g_ctx.thread_id = 0;
  const int b0 = atomic_load(&g_bound_workers), f0 = atomic_load(&g_worker_start_failures);
  if (pthread_create(&g_th, NULL, tls_thread_func, &g_ctx) != 0) DIE();
  CHECK(WAIT_FOR(atomic_load(&g_bound_workers) == b0 + 1, 10000) && atomic_load(&g_worker_start_failures) == f0);
  atomic_store(&g_privilege_drop_complete, true);
}

/* ==== the tests ==== */

/* A thread that cannot start (there is no socket to the manager): the end of a first start; after a crash the server goes on without DNS over TLS, and the listeners are closed */
static void no_thread(void) {
  static worker_ctx_t ctx;
  g_tls_srv.wanted = true;
  for (int again = 0; again < 2; again++) {
    const int b0 = atomic_load(&g_bound_workers), f0 = atomic_load(&g_worker_start_failures);
    pthread_t th;
    g_tls_srv.may_miss = again;
    g_tls_listen_fd[0] = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(pthread_create(&th, NULL, tls_thread_func, &ctx) == 0 && pthread_join(th, NULL) == 0);
    CHECK(atomic_load(&g_bound_workers) == b0 + 1 && atomic_load(&g_worker_start_failures) == f0 + !again && g_tls_srv.off == again && (g_tls_listen_fd[0] == -1) == again);
    CHECK(logged("2 [TLS] (tls.off) ") == again);
    if (g_tls_listen_fd[0] >= 0) close(g_tls_listen_fd[0]);
    g_tls_listen_fd[0] = -1;
  }
  /* the two processes: one that may be missing does not excuse the other.  Both may: both are off */
  g_tls_cli.wanted = g_tls_cli.may_miss = true;
  for (int all = 0; all < 2; all++) {
    const int f0 = atomic_load(&g_worker_start_failures), l0 = logged("(tls.off) the server runs without TLS towards primaries and NOTIFY targets");
    pthread_t th;
    g_tls_srv.may_miss = all;
    atomic_store(&g_tls_srv.off, false);
    CHECK(pthread_create(&th, NULL, tls_thread_func, &ctx) == 0 && pthread_join(th, NULL) == 0);
    CHECK(atomic_load(&g_worker_start_failures) == f0 + !all && g_tls_srv.off == all && g_tls_cli.off == all && logged("(tls.off) the server runs without TLS towards primaries and NOTIFY targets") == l0 + all);
  }
  /* nobody wants it */
  g_tls_srv.wanted = g_tls_cli.wanted = false;
  const int f0 = atomic_load(&g_worker_start_failures);
  (void)tls_thread_func(&ctx);
  CHECK(atomic_load(&g_worker_start_failures) == f0 + 1);
  g_tls_srv.may_miss = g_tls_cli.may_miss = false;
  atomic_store(&g_tls_srv.off, false);
  atomic_store(&g_tls_cli.off, false);
}

/* ==== the other process: connections to primaries and NOTIFY targets ==== */

static int g_cctl, g_creq;                 /* the manager's ends */
static tls_shm_t g_cshm;
typedef struct {
  uint32_t epoch;
  tls_peer_mem_t *mem;
  int bell, chan, xbell[TLS_PEER_PLACES];
  tls_pfront_t f;
} pproxy_t;

static void cli_ends(void) {
  int p[2];
  dgram_pair(p);
  g_cctl = p[0];
  g_tls_cli.ctl_fd = p[1];
  if (pipe2(p, O_CLOEXEC | O_NONBLOCK) != 0) DIE();
  g_creq = p[0];
  g_tls_cli.req_fd = p[1];
  g_tls_cli.shm = &g_cshm;
  g_tls_cli.wanted = true;
}

static void pproxy_start(pproxy_t *p, uint32_t epoch, bool good) {
  int fds[TLS_LINK_FDS_MAX], chan[2];
  memset(p, 0, sizeof(*p));
  p->epoch = epoch;
  fds[TLS_LINK_MEM] = memfd_create("test link", MFD_CLOEXEC);
  if (fds[TLS_LINK_MEM] < 0 || ftruncate(fds[TLS_LINK_MEM], (off_t)sizeof(*p->mem)) != 0) DIE();
  p->mem = mmap(NULL, sizeof(*p->mem), PROT_READ | PROT_WRITE, MAP_SHARED, fds[TLS_LINK_MEM], 0);
  if (p->mem == MAP_FAILED) DIE();
  dgram_pair(chan);
  fds[TLS_LINK_CHAN] = chan[0];
  p->chan = chan[1];
  fds[TLS_LINK_BELL] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  p->bell = fds[TLS_LINK_PEER_BELL] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  for (unsigned i = 0; i < TLS_PEER_PLACES; i++) p->xbell[i] = fds[TLS_LINK_XBELL + i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  tls_pf_init(&p->f, p->mem, TLS_PEER_PLACES);
  const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_LINK, epoch, 0 };
  CHECK(child_send_fds(g_cctl, &m, sizeof(m), fds, good ? TLS_LINK_FDS_MAX : TLS_LINK_FDS));      /* (as many as the other process has: not enough) */
  close(fds[TLS_LINK_MEM]);
  close(chan[0]);
  close(fds[TLS_LINK_BELL]);
}

static void pproxy_end(pproxy_t *p) {
  const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_DOWN, p->epoch, 0 };
  close(p->chan);
  close(p->bell);
  for (unsigned i = 0; i < TLS_PEER_PLACES; i++) close(p->xbell[i]);
  munmap(p->mem, sizeof(*p->mem));
  CHECK(child_send_fds(g_cctl, &m, sizeof(m), NULL, 0));
}

/* A place, when the thread has heard of the link */
static tls_peer_t *place(void) {
  int why;
  tls_peer_t *p = NULL;
  CHECK(WAIT_FOR((p = tls_peer_take(false, false, &why)) != NULL, 5000));
  return p;
}
static bool no_place(void) {
  int why = 0;
  tls_peer_t *p;
  return WAIT_FOR((p = tls_peer_take(false, false, &why)) == NULL || (tls_peer_give(p), false), 5000) && why == TLS_E_LINK;
}

static void cli_course(uint32_t first) {
  static uint8_t buf[TLS_FRAME_MAX];
  pproxy_t x;
  tls_req_msg_t r;
  tls_dial_msg_t want = { .check = TLS_CHECK_NONE }, m;
  tls_up_msg_t u = { .version = 0x0304, .dot = 1, .check = TLS_CHECK_NONE }, got;
  int fd = -1;
  CHECK(no_place());
  pproxy_start(&x, first, true);
  tls_peer_t *p = place();
  if (!p) return;
  /* a question and its answer; the bell of the place is on the kqueue of the place */
  p->sleeper.net_ms = 60000;
  CHECK(tls_peer_dial(p, &want, g_req) && WAIT_FOR(tls_recv_fds(x.chan, &m, sizeof(m), &fd, 1) == 1, 5000) && tls_pf_open(&x.f, &m) == (int)p->i);
  close(fd);
  CHECK(tls_pf_up(&x.f, p->i, &u) == 1 && tls_peer_up(p, &got, INT64_MAX));
  const uint8_t q[20] = { 7 };
  CHECK(tls_peer_send(p, q, sizeof(q)) && tls_pf_request(&x.f, p->i, buf) == 20 && tls_pf_data(&x.f, p->i, q, 20) == 1 && tls_peer_read(p, buf, 0, 0) == 20 && buf[0] == 7);
  /* its end, while a thread waits: the word of the manager wakes it */
  pproxy_end(&x);
  const int64_t t0 = ms_now();
  CHECK(tls_peer_read(p, buf, 0, dns_mono_ms() + 20000) == 0 && p->why == TLS_E_LINK && ms_now() - t0 < 10000);
  tls_peer_give(p);
  CHECK(no_place());

  /* one that breaks a rule: given up within two seconds, and the manager hears it again every second until it says that the link is gone */
  pproxy_start(&x, first + 1, true);
  p = place();
  if (!p) return;
  const unsigned long long b0 = v64(&g_cshm.link_broken);
  const int l0 = logged("3 [TLS] (tls.link.broken) karidns-tls (for primaries and NOTIFY targets)");
  CHECK(tls_peer_dial(p, &want, g_req));
  atomic_store(&p->m->end.v, tls_x_end(p->use + 1, TLS_E_CLOSED, 0));
  CHECK(tls_peer_read(p, buf, 0, 0) == 0 && p->why == TLS_E_RULES);
  tls_peer_give(p);
  while (read(g_creq, &r, sizeof(r)) > 0) {}
  for (int i = 0; i < 2; i++) CHECK(WAIT_FOR(read(g_creq, &r, sizeof(r)) == sizeof(r), 5000) && r.type == TLS_REQ_BAD && r.a == first + 1 && r.b == TLS_BAD_CHANNEL);
  CHECK(no_place() && v64(&g_cshm.link_broken) == b0 + 1 && logged("3 [TLS] (tls.link.broken) karidns-tls (for primaries and NOTIFY targets)") == l0 + 1);
  pproxy_end(&x);

  /* a message with the descriptors of the other process: it cannot be used; the next one is good, and comes without a word about the end of this one */
  pproxy_start(&x, first + 2, false);
  CHECK(WAIT_FOR(read(g_creq, &r, sizeof(r)) == sizeof(r) && r.a == 0, 5000) && r.type == TLS_REQ_BAD && r.b == TLS_LINK_LOST && no_place());
  CHECK(logged("No TLS towards primaries and NOTIFY targets until this works") > 0);
  pproxy_end(&x);
  pproxy_t y;
  pproxy_start(&x, first + 3, true);
  p = place();
  pproxy_start(&y, first + 4, true);
  tls_peer_t *n = NULL;
  int why;
  CHECK(WAIT_FOR((n = tls_peer_take(true, false, &why)) != NULL && (n->link->epoch == first + 4 || (tls_peer_give(n), false)), 5000));
  CHECK(p && p->link->epoch == first + 3 && atomic_load(&p->link->gone));
  tls_peer_give(p);
  if (n) tls_peer_give(n);
  pproxy_end(&x);                          /* (a late word about an old one changes nothing) */
  usleep(20000);
  tls_peer_give(place());
  pproxy_end(&y);
  CHECK(no_place());
}

/* A server without a listener whose primaries have a `tls`: the thread runs for them alone */
static void cli_alone(void) {
  static worker_ctx_t ctx;
  pthread_t th;
  cli_ends();
  const int kq = dup(g_cctl), b0 = atomic_load(&g_bound_workers), f0 = atomic_load(&g_worker_start_failures);
  close(kq);                               /* (the number that its kqueue will have) */
  if (pthread_create(&th, NULL, tls_thread_func, &ctx) != 0) DIE();
  CHECK(WAIT_FOR(atomic_load(&g_bound_workers) == b0 + 1, 10000) && atomic_load(&g_worker_start_failures) == f0);
  atomic_store(&g_privilege_drop_complete, true);
  cli_course(1);
  if (dup2(g_creq, kq) != kq) DIE();       /* (a descriptor that is no kqueue: the end of the thread, once something has woken it) */
  const tls_ctl_msg_t old = { TLS_CTL_MAGIC, TLS_CTL_DOWN, 1, 0 };
  CHECK(child_send_fds(g_cctl, &old, sizeof(old), NULL, 0) && pthread_join(th, NULL) == 0);
  close(kq);
  for (uint32_t i = 0; i < TLS_PEER_PLACES; i++) close(tls_peers_kq_of(i));
  close(g_cctl);
  close(g_creq);
  close(g_tls_cli.ctl_fd);
  close(g_tls_cli.req_fd);
  atomic_store(&g_privilege_drop_complete, false);
}

/* ... and beside the clients of the listeners: nothing of the one touches the other */
static void test_two_links(void) {
  uint8_t q[600], a[2000];
  int fd;
  proxy_start(70);
  tls_conn_t *const c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  cli_course(500);
  const size_t n = query(q, 0x7001, "www.ms.test", 1, 0);
  say(c, q, n);
  CHECK(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x7001);
  proxy_end(true);
  close(fd);
  CHECK(WAIT_FOR(atomic_load(&g_shm.active) == 0, 5000));
}

/* A listener that comes later (it could not be opened when the server came back after a crash) */
static void test_listener_later(void) {
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  socklen_t sl = sizeof(a);
  const int l = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (l < 0 || bind(l, (struct sockaddr *)&a, sl) != 0 || listen(l, 1024) != 0 || getsockname(l, (struct sockaddr *)&a, &sl) != 0) DIE();
  const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_LISTENER, 2, 0 };
  tls_req_msg_t r;
  uint8_t q[600], b[65535];
  while (read(g_req, &r, sizeof(r)) > 0) {
  }
  atomic_store(&g_tls_listen_closed, 1);
  const int fd = dial_port(ntohs(a.sin_port));      /* (a client that is there before) */
  CHECK(child_send_fds(g_ctl, &m, sizeof(m), &l, 1));
  close(l);
  tls_conn_t *const c = taken();
  CHECK(c && c->listener == 2 && atomic_load(&g_tls_listen_closed) == 0);
  CHECK(WAIT_FOR(read(g_req, &r, sizeof(r)) == sizeof(r), 5000) && r.type == TLS_REQ_LISTENER && r.a == 2);
  if (!c) return;
  say(c, q, query(q, 0x6001, "www.ms.test", 1, 0));
  CHECK(hear(c, b, sizeof(b), 5000) > 0 && id_of(b) == 0x6001);
  leave(c, fd);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000));
}

static int g_base_fds;                     /* without a link */
static void test_no_link(void) {
  g_base_fds = open_fds();
  /* karidns-tls has not started yet: a client is closed at once, not left to wait */
  CHECK(refused(dial()) && WAIT_FOR(v64(&g_shm.refused) == 1, 5000) && v64(&g_shm.accepted) == 1);
}

static void test_queries(void) {
  uint8_t q[2000], a[65535];
  int fd;
  proxy_start(1);
  tls_conn_t *c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  CHECK(WAIT_FOR(atomic_load(&g_shm.active) == 1, 5000));
  size_t n = query(q, 0x1001, "www.ms.test", 1, 0);
  say(c, q, n);
  size_t len = hear(c, a, sizeof(a), 5000);
  CHECK(len > 40 && id_of(a) == 0x1001 && rcode_of(a) == 0 && answers_of(a) == 1);
  /* an answer that is larger than any UDP message, padded because the query was (RFC 7830 4, RFC 8467 4.1) */
  n = query(q, 0x1002, "big.ms.test", 1, 100);
  say(c, q, n);
  len = hear(c, a, sizeof(a), 5000);
  CHECK(len > 3000 && len % 468 == 0 && id_of(a) == 0x1002 && answers_of(a) == 200 && !(a[2] & 2));
  /* more than one turn takes, and more than a connection may have open: every one is answered */
  unsigned seen = 0;
  for (int i = 0; i < 300; i++) {
    n = query(q, (uint16_t)(0x2000 + i), "www.ms.test", 1, 0);
    while (tls_front_whole(c)) {             /* (karidns-tls reads no more while a whole message waits) */
      pump();
      if (hear(c, a, sizeof(a), 0)) seen++;
    }
    say(c, q, n);
  }
  while (seen < 300 && hear(c, a, sizeof(a), 5000)) seen++;
  CHECK(seen == 300);
  /* a message that is none: the connection is closed, by karidns-tls, after what was queued */
  say(c, (const uint8_t *)"abc", 3);
  CHECK(PUMP_UNTIL(tls_front_over(c) && c->why == TLS_WHY_ASKED, 5000));
  close(g_p.sock[c - g_p.conn]);
  g_p.sock[c - g_p.conn] = -1;
  tls_front_closed(&g_p.f, c);
  pump();
  close(fd);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000));
}

/* A dynamic update: new.<zone> A 192.0.2.9 */
static size_t update(uint8_t *q, uint16_t id, const char *zone) {
  static const uint8_t rr[] = { 3, 'n', 'e', 'w', 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9 };
  const size_t n = query(q, id, zone, 6, 0);
  q[2] = 5 << 3;
  q[9] = 1;
  memcpy(q + n, rr, sizeof(rr));
  return n + sizeof(rr);
}

/* The asynchronous threads do not run here: an update that may be done is told that it was not (SERVFAIL: the client tries again), and nothing is changed */
static void test_not_here(void) {
  uint8_t q[600], a[65535];
  int fd;
  tls_conn_t *const c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  const unsigned long long u0 = v64(&g_shm.updates_refused);
  static const char *const zone[] = { "ms.test", "park.test", "other.test" };      /* allow-update; without; not ours (RFC 2136 3.1.2: NOTAUTH) */
  static const int want[] = { 2, 5, 9 };
  for (int i = 0; i < 3; i++) {
    say(c, q, update(q, (uint16_t)(0x1100 + i), zone[i]));
    CHECK(hear(c, a, sizeof(a), 5000) >= 12 && id_of(a) == 0x1100 + i && rcode_of(a) == want[i]);
    if (rcode_of(a) != want[i]) printf("  %s: rcode %d\n", zone[i], rcode_of(a));
    CHECK(WAIT_FOR(v64(&g_shm.updates_refused) == u0 + 1, 5000));      /* (counted behind the answer) */
  }
  size_t n = query(q, 0x1110, "new.ms.test", 1, 0);
  say(c, q, n);
  CHECK(hear(c, a, sizeof(a), 5000) > 0 && rcode_of(a) == 3);
  leave(c, fd);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000));
}

/* Clients in the queue of a listener, whom nobody has accepted */
static int in_queue(int listener) {
  int n = -1;
  socklen_t l = sizeof(n);
  return getsockopt(g_tls_listen_fd[listener], SOL_SOCKET, SO_LISTENQLEN, &n, &l) == 0 ? n : -1;
}

/* ---- zone transfers ---- */

extern void (*g_tls_test_way_ends)(void);
static _Atomic bool g_hold;                /* transfer threads do not let go of their links */
static _Atomic int g_held;
static void hold_way(void) {
  atomic_fetch_add(&g_held, 1);
  while (atomic_load(&g_hold)) usleep(1000);
}

static void ask_zone(tls_conn_t *c, uint16_t id, const char *zone) {      /* (with an OPT: its answers say why) */
  uint8_t q[300];
  say(c, q, query(q, id, zone, 252, 4));
}

/* The next answer is a refusal of the transfer, padded because the query was, with this text (RFC 8914) */
static bool refusal(tls_conn_t *c, uint16_t id, int rcode, const char *says) {
  uint8_t a[1500];
  const size_t n = hear(c, a, sizeof(a), 5000);
  return n > 0 && n % 468 == 0 && id_of(a) == id && rcode_of(a) == rcode && answers_of(a) == 0 && memmem(a, n, says, strlen(says)) != NULL;
}

/* The messages of a transfer to the last record; the answer `other` comes in between, behind how many of them is in *at.  false: something else came, or nothing */
static bool hear_zone(tls_conn_t *c, uint16_t id, int records, uint16_t other, int *at) {
  static uint8_t a[65535];
  int got = 0;
  for (int k = 0; got < records;) {
    const size_t n = hear(c, a, sizeof(a), 10000);
    if (n > 12 && id_of(a) == other && rcode_of(a) == 0) {
      *at = k;
      continue;
    }
    if (n <= 12 || id_of(a) != id || rcode_of(a) != 0 || answers_of(a) == 0) return false;
    got += answers_of(a);
    k++;
  }
  return got == records;
}
#define XL_RECORDS (XL + 5)                /* SOA, NS, two A, ... and the SOA again */
#define NONE_RUNS(ms) (PUMP_UNTIL(atomic_load(&g_tls_transfers) == 0 && atomic_load(&g_xfers_running) == 0, ms) && atomic_load(&g_xfr_out_active) == 0)

static void test_transfers(void) {
  uint8_t q[600], a[65535];
  int fd, fd2, at = -1;
  _Atomic uint64_t *const total = g_xfr_out_total[1];
  tls_conn_t *c = client(&fd), *d = client(&fd2);
  CHECK(c && d);
  if (!c || !d) return;
  /* the whole zone, and a query of the same connection that does not wait for it; a second one on the same connection, and one on another, at the same time */
  ask_zone(c, 0x7001, "xl.test");
  say(c, q, query(q, 0x7002, "www.ms.test", 1, 0));
  CHECK(hear_zone(c, 0x7001, XL_RECORDS, 0x7002, &at) && at >= 0 && at <= 3);
  CHECK(NONE_RUNS(5000) && atomic_load(&total[XFR_OUT_DONE]) == 1);
  ask_zone(c, 0x7003, "xl.test");
  ask_zone(d, 0x7004, "xl.test");
  CHECK(hear_zone(d, 0x7004, XL_RECORDS, 0, &at) && hear_zone(c, 0x7003, XL_RECORDS, 0, &at) && NONE_RUNS(5000) && atomic_load(&total[XFR_OUT_DONE]) == 3);
  /* (the threads were woken by their bells: without them each wait for room would last until the net of a second, more than ten times here) */
  CHECK(atomic_load(&g_shm.late_wakes) < 10);

  /* what is not given: over TLS 1.2, without ALPN (RFC 9103 7.2, 7.1); a zone without allow-transfer is refused for that, whatever the connection is.  Other queries are answered there */
  static const struct { uint16_t version; uint8_t flags; const char *zone, *says; } no[] = {
    { 0x0303, TLS_READY_ALPN_DOT, "xl.test", "Zone transfers over TLS need TLS 1.3" }, { 0x0304, 0, "xl.test", "Zone transfers over TLS need ALPN dot" },
    { 0x0303, 0, "ms.test", "Query refused due to access control" },
  };
  for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++) {
    const int f = dial();
    tls_conn_t *const e = taken_as(no[i].version, no[i].flags);
    CHECK(e != NULL);
    if (!e) return;
    ask_zone(e, 0x7010, no[i].zone);
    CHECK(refusal(e, 0x7010, 5, no[i].says));
    say(e, q, query(q, 0x7011, "www.ms.test", 1, 0));
    CHECK(hear(e, a, sizeof(a), 5000) > 0 && id_of(a) == 0x7011 && answers_of(a) == 1);
    leave(e, f);
  }
  CHECK(atomic_load(&total[XFR_OUT_REJECTED]) == 3 && atomic_load(&g_tls_transfers) == 0);

  /* `transport tls { any; }`: with a client certificate that counts under the configuration in force, asked for each request; the connections have certificate set 1 */
  server_config_t *const cur = atomic_load(&g_config_db.active), *step[4];
  for (uint32_t i = 0; i < 4; i++) {       /* (each is as it is before the thread sees it) */
    step[i] = load("transfers-out 0;");
    step[i]->database.enabled = true;
    step[i]->tls_listen[0].ca_since = i < 3 ? i : 0;
  }
  g_tls_listen_addr[0] = cur->tls_listen[0].a;
  step[3]->tls_listen[0].a.port++;         /* (the listener is not in this one) */
  const int fc = dial();
  tls_conn_t *const with = taken_as(0x0304, TLS_READY_ALPN_DOT | TLS_READY_CLIENT_CERT);
  CHECK(with != NULL);
  if (!with) return;
  for (uint32_t since = 0; since < 4; since++) {
    CHECK(turn_over());
    atomic_store(&g_config_db.active, step[since]);
    ask_zone(with, (uint16_t)(0x7018 + since), "xc.test");
    if (since < 2) CHECK(hear(with, a, sizeof(a), 5000) > 0 && id_of(a) == 0x7018 + since && (a[3] & 15) == 0 && answers_of(a) > 100);
    else CHECK(refusal(with, (uint16_t)(0x7018 + since), 5, "Query refused due to access control"));
    CHECK(NONE_RUNS(5000));
    ask_zone(c, (uint16_t)(0x7028 + since), "xc.test");
    CHECK(refusal(c, (uint16_t)(0x7028 + since), 5, "Query refused due to access control"));
  }
  CHECK(turn_over());
  atomic_store(&g_config_db.active, cur);
  leave(with, fc);

  /* over transfers-out: SERVFAIL, and the channel that was looked out for it is free again (below all 32 are used) */
  server_config_t *const was = atomic_load(&g_config_db.active), *const one = load("transfers-out 1;");
  one->database.enabled = true;
  CHECK(turn_over());
  atomic_store(&g_config_db.active, one);
  ask_zone(c, 0x7020, "xl.test");
  CHECK(PUMP_UNTIL(atomic_load(&g_tls_transfers) == 1, 5000));
  for (int i = 0; i < 3; i++) {
    ask_zone(d, (uint16_t)(0x7021 + i), "xl.test");
    CHECK(refusal(d, (uint16_t)(0x7021 + i), 2, "Too many zone transfers in progress"));
  }
  CHECK(WAIT_FOR(atomic_load(&g_tls_transfers) == 1, 5000));
  CHECK(turn_over());
  atomic_store(&g_config_db.active, was);
  CHECK(hear_zone(c, 0x7020, XL_RECORDS, 0, &at) && NONE_RUNS(5000));

  /* 32 for a client that reads none of them, and no more (transfers-out 0: no other limit); the other client is answered.  When the first one leaves, all threads end */
  for (int i = 0; i < 32; i++) ask_zone(c, (uint16_t)(0x7100 + i), "xl.test");
  CHECK(PUMP_UNTIL(atomic_load(&g_tls_transfers) == 32, 5000));
  ask_zone(d, 0x7030, "xl.test");
  CHECK(refusal(d, 0x7030, 2, "Too many zone transfers in progress"));
  say(d, q, query(q, 0x7031, "www.ms.test", 1, 0));
  CHECK(hear(d, a, sizeof(a), 5000) > 0 && id_of(a) == 0x7031);
  const uint64_t cut = atomic_load(&total[XFR_OUT_ABORTED]);
  leave(c, fd);
  CHECK(NONE_RUNS(10000) && atomic_load(&total[XFR_OUT_ABORTED]) == cut + 32);
  ask_zone(d, 0x7032, "xl.test");
  CHECK(hear_zone(d, 0x7032, XL_RECORDS, 0, &at) && NONE_RUNS(5000));

  /* a message that is none, beside a transfer: its connection is closed, and the transfer is over */
  ask_zone(d, 0x7040, "xl.test");
  CHECK(PUMP_UNTIL(atomic_load(&g_tls_transfers) == 1, 5000));
  say(d, (const uint8_t *)"abc", 3);
  CHECK(NONE_RUNS(10000));
  leave(d, fd2);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000) && atomic_load(&g_shm.link_broken) == 0);
}

/* karidns-tls ends while transfers run, again and again, and their threads do not let go of the links: each lives until its last thread has.  Beside 5 such links another one is not taken */
static void test_old_links(void) {
  tls_req_msg_t r;
  uint8_t q[300], a[65535];
  int fd, at;
  uint32_t epoch = 20;                     /* (a number is never used again, as the manager does it) */
  proxy_end(true);
  const int before = g_base_fds;
  CHECK(WAIT_FOR(atomic_load(&g_shm.active) == 0 && open_fds() == before, 5000));
  g_tls_test_way_ends = hold_way;
  atomic_store(&g_hold, true);
  atomic_store(&g_held, 0);
  for (int i = 0; i < 5; i++) {
    proxy_start(++epoch);
    tls_conn_t *const c = client(&fd);
    CHECK(c != NULL);
    if (!c) return;
    ask_zone(c, 0x7201, "xl.test");
    CHECK(PUMP_UNTIL(atomic_load(&g_tls_transfers) == i + 1, 5000));
    say(c, q, query(q, 0x7202, "www.ms.test", 1, 0));      /* (the older threads disturb nobody) */
    CHECK(hear(c, a, sizeof(a), 5000) > 0);
    proxy_end(true);
    close(fd);
    CHECK(WAIT_FOR(atomic_load(&g_held) == i + 1, 5000));
  }
  CHECK(WAIT_FOR(open_fds() == before + 5 * (TLS_LINK_FDS - 1), 5000));
  while (read(g_req, &r, sizeof(r)) > 0) {
  }
  proxy_start(++epoch);
  CHECK(WAIT_FOR(read(g_req, &r, sizeof(r)) == sizeof(r), 5000) && r.type == TLS_REQ_BAD && r.a == 0 && r.b == TLS_LINK_LOST);
  CHECK(logged("(tls.link.lost) the link to karidns-tls is not taken: zone transfers over 4 older ones") == 1 && refused(dial()));
  atomic_store(&g_hold, false);
  CHECK(WAIT_FOR(atomic_load(&g_tls_transfers) == 0 && atomic_load(&g_xfers_running) == 0, 5000) && atomic_load(&g_xfr_out_active) == 0);
  g_tls_test_way_ends = NULL;
  proxy_end(true);
  CHECK(WAIT_FOR(open_fds() == before, 5000));
  while (read(g_req, &r, sizeof(r)) > 0) {
  }

  /* a karidns-tls that writes into the words of a channel what cannot be: the thread sees it, and the link is given up */
  proxy_start(++epoch);
  tls_conn_t *c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  const unsigned long long b0 = v64(&g_shm.link_broken);
  ask_zone(c, 0x7210, "xl.test");
  CHECK(PUMP_UNTIL(atomic_load(&g_tls_transfers) == 1 && atomic_load(&g_p.mem->x[0].wait.v) != 0, 5000));      /* (it waits for room) */
  atomic_store(&g_p.mem->x[0].head.v, 0x40000000u);
  tls_bell(&g_p.mem->x[0].wait.v, TLS_WANT_ROOM, &g_p.mem->t_rings, g_p.xbell[0]);
  CHECK(WAIT_FOR(v64(&g_shm.link_broken) == b0 + 1, 5000) && WAIT_FOR(read(g_req, &r, sizeof(r)) == sizeof(r), 5000) && r.type == TLS_REQ_BAD && r.a == epoch && r.b == TLS_BAD_POSITION);
  CHECK(WAIT_FOR(atomic_load(&g_tls_transfers) == 0, 5000));
  proxy_end(true);
  close(fd);
  /* one that says that the connection has ended and keeps the channel: the thread is told to stop all the same.  (How long the channel may be kept is in test_tls_link.c) */
  proxy_start(++epoch);
  c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  ask_zone(c, 0x7215, "xl.test");
  CHECK(PUMP_UNTIL(atomic_load(&g_tls_transfers) == 1 && atomic_load(&g_p.mem->x[0].wait.v) != 0, 5000));
  g_p.f.x[0].use = 0;                      /* (karidns-tls has forgotten it) */
  g_p.f.nx = 0;
  c->nx = 0;
  leave(c, fd);
  CHECK(PUMP_UNTIL(atomic_load(&g_tls_transfers) == 0, 5000) && atomic_load(&g_p.mem->x[0].rel.v) == 0);
  proxy_end(true);
  /* the next one is as good as any */
  proxy_start(++epoch);
  c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  ask_zone(c, 0x7220, "xl.test");
  CHECK(hear_zone(c, 0x7220, XL_RECORDS, 0, &at) && NONE_RUNS(5000));
  proxy_end(true);
  close(fd);
  CHECK(WAIT_FOR(atomic_load(&g_shm.active) == 0 && open_fds() == before, 5000));
  while (read(g_req, &r, sizeof(r)) > 0) {
  }
  proxy_start(30);
}

/* tls-clients, blackhole, a channel that is full */
static void test_intake(void) {
  int fd[CLIENTS];
  tls_conn_t *c[CLIENTS];
  const unsigned long long r0 = v64(&g_shm.refused), a0 = v64(&g_shm.accepted);
  int ok = 0;
  for (unsigned i = 0; i < CLIENTS; i++) ok += (c[i] = client(&fd[i])) != NULL;
  CHECK(ok == (int)CLIENTS && PUMP_UNTIL(atomic_load(&g_shm.active) == CLIENTS, 5000));
  ok = 0;
  for (int i = 0; i < 5; i++) ok += refused(dial());
  CHECK(ok == 5 && WAIT_FOR(v64(&g_shm.refused) == r0 + 5, 5000) && v64(&g_shm.accepted) == a0 + CLIENTS + 5);      /* (counted after the close) */
  for (unsigned i = 0; i < CLIENTS; i++)
    if (c[i]) leave(c[i], fd[i]);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000));

  /* a crowd at the first listener, and one client at the second behind it, all there before the thread looks: he does not wait until the crowd is served */
  enum { CROWD = 36 };
  tls_conn_t *t[CROWD + 1];
  int place = -1, td[CROWD + 1];
  CHECK(turn_over() && pthread_suspend_np(g_th) == 0);
  for (int i = 0; i < CROWD; i++) td[i] = dial();
  td[CROWD] = dial_port(g_port2);
  /* (a client is connected before the server's side is: the last ACK is still on its way, and on a busy host it can come after the crowd has been served) */
  CHECK(WAIT_FOR(in_queue(0) == CROWD && in_queue(1) == 1, 10000));
  CHECK(pthread_resume_np(g_th) == 0);
  for (int i = 0; i <= CROWD; i++) {
    t[i] = taken();
    if (t[i] && t[i]->listener == 1) place = i;
  }
  CHECK(place >= 0 && place <= 16);          /* (16 are taken in a turn) */
  for (int i = 0; i <= CROWD; i++)
    if (t[i]) leave(t[i], td[i]);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000));

  /* blackhole: closed without a word */
  server_config_t *const was = atomic_load(&g_config_db.active), *const bh = load("blackhole { 127.0.0.0/8; };");
  bh->database.enabled = true;
  atomic_store(&g_config_db.active, bh);
  CHECK(refused(dial()));
  atomic_store(&g_config_db.active, was);
  tls_conn_t *const k = client(&fd[0]);
  CHECK(k != NULL);
  if (k) leave(k, fd[0]);

  /* a flood (how many the kernel lets through is its own affair: the queue of the listener is short): when it is over, all is as before */
  CHECK(turn_over() && PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000));      /* (the turn that took the last client counts it, and could take some of these by the old configuration) */
  atomic_store(&g_config_db.active, bh);
  const unsigned long long f0 = v64(&g_shm.accepted), f1 = v64(&g_shm.refused);
  static int many[900];
  for (int i = 0; i < 900; i++) {
    many[i] = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    const struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(g_port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    /* (close() is to reset them.  With a FIN those for whom the queue of the listener had no room come back when it is sent again, up to half a second after the flood: seen on arm64, in 2 of 6 runs) */
    (void)setsockopt(many[i], SOL_SOCKET, SO_LINGER, &(struct linger){ 1, 0 }, sizeof(struct linger));
    (void)connect(many[i], (const struct sockaddr *)&to, sizeof(to));
  }
  CHECK(WAIT_FOR(v64(&g_shm.accepted) >= f0 + 100, 10000));
  for (int i = 0; i < 900; i++) close(many[i]);
  unsigned long long seen = 0;
  /* (nobody waits in the queue of the listener, and nobody comes any more) */
  CHECK(WAIT_FOR(({ const unsigned long long v = v64(&g_shm.accepted); usleep(100000); const bool same = v == seen && in_queue(0) == 0;
                    seen = v; same; }), 20000) && turn_over());
  CHECK(v64(&g_shm.accepted) - f0 == v64(&g_shm.refused) - f1 && atomic_load(&g_shm.active) == 0);
  atomic_store(&g_config_db.active, was);
  tls_conn_t *const e = client(&fd[0]);
  CHECK(e != NULL);
  if (e) leave(e, fd[0]);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000));
}

/* The server gives up a query that has waited 700 ms for its zone, and counts it: a test in which such queries wait while it does other things is not met when the host is slower than that.  It is
 * done again with new clients then, and only then: f says whether all was as it should be, and leaves nothing behind.  (After the
 * first WANT() that is not met the others are not looked at) */
static char g_unmet[300];
#define WANT(c) do { if (ok && !(c)) { ok = false; snprintf(g_unmet, sizeof(g_unmet), "%s:%d: %s", __func__, __LINE__, #c); } } while (0)
static void in_time(bool (*f)(void)) {
  for (int i = 0; i < 5; i++) {
    const uint64_t t0 = park_cnt_get(PARK_CNT_ZONE_TIMEOUT);
    g_checks++;
    if (f()) return;
    const uint64_t up = park_cnt_get(PARK_CNT_ZONE_TIMEOUT) - t0;
    printf("  %s (%llu queries waited longer than 700 ms)\n", g_unmet, (unsigned long long)up);
    if (up == 0) break;
  }
  g_fails++;
  printf("  [FAIL] %s\n", g_unmet);
}

/* A zone that is out of memory: its query waits, and nobody else does */
static bool parked_and_answered(void) {
  uint8_t q[2000], a[65535];
  int fd, fd2;
  park_fetch_req_t rq;
  bool ok = true;
  tls_conn_t *const c = client(&fd), *const d = client(&fd2);
  WANT(c && d);
  if (!ok) return false;
  while (park_fetch_pop(park_fetch_ring(0), &rq)) {
  }
  atomic_store(&g_el->entry, NULL);
  atomic_store(&g_el->state, ZDIR_ST_ABSENT);
  size_t n = query(q, 0x3001, "www.park.test", 1, 0);
  say(c, q, n);
  WANT(PUMP_UNTIL(park_fetch_pop(park_fetch_ring(0), &rq), 5000) && strcmp(rq.zone, "park.test.") == 0);
  n = query(q, 0x3002, "www.park.test", 1, 900);      /* (one of the large places) */
  say(d, q, n);
  /* the same connection goes on meanwhile: its answers come in the order in which they are ready */
  n = query(q, 0x3003, "www.ms.test", 1, 0);
  say(c, q, n);
  WANT(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x3003);
  WANT(hear(d, a, sizeof(a), 50) == 0);
  /* the zone is there: both are answered */
  atomic_store(&g_el->entry, g_entry);
  park_wake_broadcast("default", "park.test.", false);
  WANT(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x3001 && rcode_of(a) == 0 && answers_of(a) == 1);
  WANT(hear(d, a, sizeof(a), 5000) > 0 && id_of(a) == 0x3002 && rcode_of(a) == 0 && answers_of(a) == 1);
  leave(c, fd);
  leave(d, fd2);
  const bool gone = PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000);
  WANT(gone);
  return ok;
}

/* Two large messages of a connection can wait, the third is dropped and counted: one client cannot take the 8 places.  Those of clients that leave are free at once, not when the zone comes */
static bool places_taken(void) {
  uint8_t q[2000], a[65535];
  int fd, fd2;
  size_t n;
  bool ok = true;
  tls_conn_t *const c = client(&fd), *const d = client(&fd2);
  WANT(c && d);
  if (!ok) return false;
  tls_conn_t *e[4];
  int efd[4];
  atomic_store(&g_el->entry, NULL);
  uint64_t r0 = park_cnt_get(PARK_CNT_ZONE_ROOM);
  for (int round = 0; round < 2; round++) {
    for (int k = 0; k < 4; k++) {
      e[k] = client(&efd[k]);
      WANT(e[k] != NULL);
      if (!e[k]) return false;
      for (int i = 0; i < 3; i++) {
        n = query(q, (uint16_t)(0x3180 + 16 * k + i), "www.park.test", 1, 900);
        say(e[k], q, n);
      }
      WANT(PUMP_UNTIL(park_cnt_get(PARK_CNT_ZONE_ROOM) == r0 + 1, 5000) && PUMP_UNTIL(e[k]->nopen == 2, 5000));
      r0++;
    }
    if (round == 1) break;
    for (int k = 0; k < 4; k++) leave(e[k], efd[k]);
    WANT(PUMP_UNTIL(atomic_load(&g_shm.active) == 2, 5000));
  }
  /* the 8 are taken: the large one of somebody else is dropped, the small ones still wait */
  n = query(q, 0x3200, "www.park.test", 1, 900);
  say(d, q, n);
  n = query(q, 0x3300, "www.park.test", 1, 0);
  say(c, q, n);
  WANT(PUMP_UNTIL(park_cnt_get(PARK_CNT_ZONE_ROOM) == r0 + 1, 5000) && PUMP_UNTIL(d->nopen == 0, 5000));
  atomic_store(&g_el->entry, g_entry);
  park_wake_broadcast("default", "park.test.", false);
  for (int k = 0; k < 4; k++) {
    for (int i = 0; i < 2; i++) WANT(hear(e[k], a, sizeof(a), 5000) > 0 && (id_of(a) & 0xfffe) == 0x3180 + 16 * k && answers_of(a) == 1);
    leave(e[k], efd[k]);
  }
  WANT(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x3300);
  leave(c, fd);
  leave(d, fd2);
  const bool gone = PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000);
  WANT(gone);
  return ok;
}

static void test_parked(void) {
  uint8_t q[2000], a[65535];
  int fd, fd2;
  size_t n;
  in_time(parked_and_answered);
  tls_conn_t *c = client(&fd), *const d = client(&fd2);
  CHECK(c && d);
  if (!c || !d) return;
  /* its time is up (park-timeout 700 ms): no answer, and the query is over (0.7: overload is never answered) */
  atomic_store(&g_el->entry, NULL);
  const uint64_t t0 = park_cnt_get(PARK_CNT_ZONE_TIMEOUT);
  n = query(q, 0x3004, "www.park.test", 1, 0);
  say(c, q, n);
  CHECK(PUMP_UNTIL(park_cnt_get(PARK_CNT_ZONE_TIMEOUT) == t0 + 1, 5000) && PUMP_UNTIL(c->nopen == 0, 5000) && hear(c, a, sizeof(a), 0) == 0);
  /* a client that leaves takes its waiting queries with it: the wake-up answers nobody, and the place is free */
  for (int i = 0; i < 10; i++) {
    n = query(q, (uint16_t)(0x3100 + i), "www.park.test", 1, i == 0 ? 900 : 0);
    say(c, q, n);
  }
  CHECK(all_taken());
  leave(c, fd);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 1, 5000));
  atomic_store(&g_el->entry, g_entry);
  park_wake_broadcast("default", "park.test.", false);
  CHECK(hear(d, a, sizeof(a), 100) == 0);
  c = client(&fd);                           /* (gets the slot of the one that left, and none of its answers) */
  CHECK(c && hear(c, a, sizeof(a), 100) == 0);
  leave(c, fd);
  leave(d, fd2);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000));
  in_time(places_taken);
}

/* The next task for an asynchronous thread, which this test is */
static bool task_take(async_io_task_t *t) {
  bool got = false;
  pthread_mutex_lock(&g_async_io_pool.lock);
  if (g_async_io_pool.count > 0) {
    *t = g_async_io_pool.queue[g_async_io_pool.head];
    g_async_io_pool.head = (g_async_io_pool.head + 1) % ASYNC_IO_QUEUE_CAPACITY;
    g_async_io_pool.count--;
    got = true;
  }
  pthread_mutex_unlock(&g_async_io_pool.lock);
  return got;
}
static void task_end(async_io_task_t *t, const uint8_t *m, size_t n) {
  free(t->req_buf);
  release_zone_snapshot(t->snap);
  tls_late_give(t->tls, m, n);
}

/* Answers that find no room in the ring wait there, in their order, and the thread goes on: karidns-tls stands still for a moment.  So do two that waited for a zone */
static bool ring_full(void) {
  uint8_t q[600], a[65535], m[12] = { 0x40, 0, 0x84 };
  int fd;
  size_t n;
  async_io_task_t t[3];
  bool ok = true;
  tls_conn_t *const c = client(&fd);
  WANT(c != NULL);
  if (!ok) return false;
  for (int asked = 0; asked < 3; asked++) {
    n = query(q, (uint16_t)(0x4040 + asked), "www.fw.test", 1, 0);
    say(c, q, n);
    WANT(PUMP_UNTIL(task_take(&t[asked]), 5000));
  }
  /* (the ring is filled by the answers to other connections, which are read by nobody meanwhile) */
  static uint8_t large[65535];
  int fds[20];
  tls_conn_t *cc[20];
  async_io_task_t tt[20];
  for (int i = 0; i < 20; i++) {
    cc[i] = client(&fds[i]);
    n = query(q, (uint16_t)(0x4100 + i), "www.fw.test", 1, 0);
    if (cc[i]) say(cc[i], q, n);
    WANT(cc[i] && PUMP_UNTIL(task_take(&tt[i]), 5000));
  }
  if (!ok) return false;                     /* (the tasks are not all there) */
  /* two that wait for a zone, which comes back while the ring is full (asked now, because their time runs) */
  atomic_store(&g_el->entry, NULL);
  for (int i = 0; i < 2; i++) {
    n = query(q, (uint16_t)(0x4050 + i), "www.park.test", 1, 0);
    say(c, q, n);
  }
  WANT(PUMP_UNTIL(c->nopen == 5, 5000));
#define LARGE(i) ((i) == 15 ? (size_t)65000 : sizeof(large))      /* (15 of the largest and this one leave no room for anything) */
  for (int i = 0; i < 20; i++) {
    large[0] = 0x41;
    large[1] = (uint8_t)i;
    task_end(&tt[i], large, LARGE(i));
  }
  for (int i = 0; i < 3; i++) {
    m[1] = (uint8_t)(0x40 + i);
    task_end(&t[i], m, sizeof(m));
  }
  atomic_store(&g_el->entry, g_entry);
  park_wake_broadcast("default", "park.test.", false);
  WANT(WAIT_FOR(atomic_load(&g_p.mem->b_wait.v) & TLS_WANT_ROOM, 5000));      /* (the ring is full) */
  usleep(100000);                            /* (the zone and the last answers find it full: nothing shows when they have) */
  int good = 0;
  for (int i = 0; i < 20; i++) good += cc[i] && hear(cc[i], a, sizeof(a), 5000) == LARGE(i) && id_of(a) == 0x4100 + i;
  WANT(good == 20);
  int late = 0, woken = 0;
  for (int i = 0; i < 5; i++) {
    const size_t k = hear(c, a, sizeof(a), 5000);
    if (k == 12 && id_of(a) == 0x4040 + late) late++;
    else if (k > 12 && (id_of(a) & 0xfffe) == 0x4050 && answers_of(a) == 1) woken++;
  }
  WANT(late == 3 && woken == 2);
  for (int i = 0; i < 20; i++)
    if (cc[i]) leave(cc[i], fds[i]);
  leave(c, fd);
  const bool gone = PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000);
  WANT(gone && v64(&g_shm.unanswered) == 0);
  return ok;
}

static void test_late(void) {
  uint8_t q[600], a[65535];
  int fd;
  async_io_task_t t[3];
  tls_conn_t *c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  /* the asynchronous threads take nothing (stopped, or their queue is full): no answer, and the query is over */
  size_t n = query(q, 0x4001, "www.fw.test", 1, 0);
  pthread_mutex_lock(&g_async_io_pool.lock);
  g_async_io_pool.running = false;
  pthread_mutex_unlock(&g_async_io_pool.lock);
  say(c, q, n);
  CHECK(PUMP_UNTIL(c->nopen == 0, 5000) && hear(c, a, sizeof(a), 0) == 0);
  /* answered in another order than they were asked, and one not at all */
  pthread_mutex_lock(&g_async_io_pool.lock);
  g_async_io_pool.running = true;
  pthread_mutex_unlock(&g_async_io_pool.lock);
  for (int i = 0; i < 3; i++) {
    n = query(q, (uint16_t)(0x4010 + i), "www.fw.test", 1, 0);
    say(c, q, n);
    CHECK(PUMP_UNTIL(task_take(&t[i]), 5000) && t[i].is_tls && t[i].is_tcp && id_of(t[i].req_buf) == 0x4010 + i);
  }
  n = query(q, 0x4020, "www.ms.test", 1, 0);
  say(c, q, n);
  CHECK(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x4020);
  uint8_t m[12] = { 0x40, 0x12, 0x84 };
  task_end(&t[2], m, sizeof(m));
  CHECK(hear(c, a, sizeof(a), 5000) == 12 && id_of(a) == 0x4012);
  task_end(&t[1], NULL, 0);
  CHECK(PUMP_UNTIL(c->nopen == 1, 5000) && hear(c, a, sizeof(a), 0) == 0);
  m[1] = 0x10;
  task_end(&t[0], m, sizeof(m));
  CHECK(hear(c, a, sizeof(a), 5000) == 12 && id_of(a) == 0x4010);
  /* three that come at once: the oldest first.  (The thread waits for the lock of the queue meanwhile, with a query for it) */
  for (int i = 0; i < 3; i++) {
    n = query(q, (uint16_t)(0x4024 + i), "www.fw.test", 1, 0);
    say(c, q, n);
    CHECK(PUMP_UNTIL(task_take(&t[i]), 5000));
  }
  pthread_mutex_lock(&g_async_io_pool.lock);
  n = query(q, 0x4028, "www.fw.test", 1, 0);
  say(c, q, n);
  CHECK(WAIT_FOR(atomic_load(&g_p.mem->q_head.v) == atomic_load(&g_p.mem->q_tail.v), 5000));
  for (int i = 0; i < 3; i++) {
    m[1] = (uint8_t)(0x24 + i);
    task_end(&t[i], m, sizeof(m));
  }
  pthread_mutex_unlock(&g_async_io_pool.lock);
  for (int i = 0; i < 3; i++) CHECK(hear(c, a, sizeof(a), 5000) == 12 && id_of(a) == 0x4024 + i);
  CHECK(PUMP_UNTIL(task_take(&t[0]), 5000));
  task_end(&t[0], NULL, 0);
  CHECK(PUMP_UNTIL(c->nopen == 0, 5000));
  m[1] = 0x10;
  /* one whose client has gone: dropped and counted, also when somebody else has the slot */
  n = query(q, 0x4030, "www.fw.test", 1, 0);
  say(c, q, n);
  CHECK(PUMP_UNTIL(task_take(&t[0]), 5000));
  leave(c, fd);
  c = client(&fd);
  const unsigned long long l0 = v64(&g_shm.late_answers);
  task_end(&t[0], m, sizeof(m));
  CHECK(PUMP_UNTIL(v64(&g_shm.late_answers) == l0 + 1, 5000) && c && hear(c, a, sizeof(a), 50) == 0);
  if (c) leave(c, fd);
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 0, 5000) && v64(&g_shm.unanswered) == 0);
  in_time(ring_full);
}

/* Updates wait for their turn: one at a time over all connections, in the order in which they came */
extern _Atomic int64_t g_tls_test_update_wait_ms;
static uint16_t task_id(const async_io_task_t *t) { return id_of(t->req_buf); }
static void done(async_io_task_t *t, uint8_t rcode) {
  const uint8_t m[12] = { t->req_buf[0], t->req_buf[1], 0xa8, rcode };
  task_end(t, m, sizeof(m));
}

/* An update starts (called by kd-tls): the tick of the Backend, and that from which its 120 count */
extern void (*g_tls_test_update_starts)(const tls_back_t *b, const tls_query_t *q);
static _Atomic uint32_t g_start_tick, g_start_since;
static void update_starts(const tls_back_t *b, const tls_query_t *q) {
  const tls_slot_t *const s = &b->slot[q->slot];
  uint32_t since = UINT32_MAX;
  for (uint8_t k = 0; k < s->nopen; k++)
    if (s->qid[k] == q->qid) since = s->since[k];
  atomic_store(&g_start_since, since);
  atomic_store(&g_start_tick, b->tick);
}

static void test_updates(void) {
  uint8_t q[600], a[65535];
  int fd[18];
  tls_conn_t *c[18];
  async_io_task_t t, none;
  int ok = 0;
  for (int i = 0; i < 18; i++) ok += (c[i] = client(&fd[i])) != NULL;
  CHECK(ok == 18);
  if (ok != 18) return;
  const unsigned long long u0 = v64(&g_shm.updates_refused);
  /* the first runs, the others wait, also that of another connection; queries go on */
  say(c[0], q, update(q, 1, "ms.test"));
  say(c[0], q, update(q, 2, "ms.test"));
  say(c[1], q, update(q, 3, "ms.test"));
  say(c[0], q, query(q, 4, "www.ms.test", 1, 0));
  CHECK(hear(c[0], a, sizeof(a), 5000) > 0 && id_of(a) == 4);
  CHECK(PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == 1 && t.is_tls && t.is_tcp && t.update_at > 0 && t.snap == NULL && t.deadline_ms == 0);
  CHECK(!PUMP_UNTIL(task_take(&none), 100));
  done(&t, 0);
  CHECK(hear(c[0], a, sizeof(a), 5000) == 12 && id_of(a) == 1 && rcode_of(a) == 0);
  CHECK(PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == 2 && !PUMP_UNTIL(task_take(&none), 50));
  done(&t, 7);
  CHECK(hear(c[0], a, sizeof(a), 5000) == 12 && id_of(a) == 2 && rcode_of(a) == 7);
  CHECK(PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == 3);
  /* four of a connection, the running one among them; the fifth is told at once that it was not done, and one without the right is refused as ever */
  for (int i = 0; i < 4; i++) say(c[1], q, update(q, (uint16_t)(10 + i), "ms.test"));
  CHECK(hear(c[1], a, sizeof(a), 5000) > 12 && id_of(a) == 13 && rcode_of(a) == 2 && v64(&g_shm.updates_refused) == u0 + 1);
  say(c[1], q, update(q, 14, "park.test"));
  CHECK(hear(c[1], a, sizeof(a), 5000) > 12 && id_of(a) == 14 && rcode_of(a) == 5 && v64(&g_shm.updates_refused) == u0 + 1);
  /* the time of one that waited begins with its work: 120 ticks for that, and not for the turn before it as well */
  done(&t, 0);
  CHECK(hear(c[1], a, sizeof(a), 5000) == 12 && id_of(a) == 3 && PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == 10);
  const uint32_t tick = atomic_load(&g_start_tick);
  CHECK(!PUMP_UNTIL(task_take(&none), 4500));
  done(&t, 0);
  CHECK(hear(c[1], a, sizeof(a), 5000) == 12 && id_of(a) == 10 && PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == 11);
  CHECK(atomic_load(&g_start_tick) > tick && atomic_load(&g_start_since) == atomic_load(&g_start_tick));
  for (int i = 0; i < 2; i++) say(c[1], q, update(q, (uint16_t)(15 + i), "ms.test"));      /* (four are there again) */
  /* 64 in all: 4 are there, 15 connections with 4 each make it full */
  for (int k = 2; k < 17; k++)
    for (int i = 0; i < 4; i++) say(c[k], q, update(q, (uint16_t)(100 * k + i), "ms.test"));
  CHECK(PUMP_UNTIL(c[16]->nopen == 4, 5000));
  say(c[17], q, update(q, 9000, "ms.test"));
  CHECK(hear(c[17], a, sizeof(a), 5000) > 12 && id_of(a) == 9000 && rcode_of(a) == 2 && v64(&g_shm.updates_refused) == u0 + 2);
  say(c[17], q, update(q, 9001, "park.test"));
  CHECK(hear(c[17], a, sizeof(a), 5000) > 12 && id_of(a) == 9001 && rcode_of(a) == 5);
  /* a place that is free again is taken again.  Clients that leave take theirs with them, but not the one that runs: its answer is dropped, and the next one starts */
  done(&t, 0);
  CHECK(hear(c[1], a, sizeof(a), 5000) == 12 && id_of(a) == 11 && PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == 12);
  say(c[17], q, update(q, 9002, "ms.test"));
  const unsigned long long l0 = v64(&g_shm.late_answers);
  for (int k = 15; k > 0; k--) leave(c[k], fd[k]);      /* (the slot that was given back last is taken first) */
  CHECK(PUMP_UNTIL(atomic_load(&g_shm.active) == 3, 5000) && !PUMP_UNTIL(task_take(&none), 50));
  c[1] = client(&fd[1]);                     /* (the slot of the one whose update runs) */
  CHECK(c[1] != NULL);
  if (!c[1]) return;
  for (int i = 0; i < 4; i++) say(c[1], q, update(q, (uint16_t)(20 + i), "ms.test"));
  CHECK(PUMP_UNTIL(c[1]->nopen == 4, 5000) && hear(c[1], a, sizeof(a), 50) == 0);
  done(&t, 0);
  CHECK(PUMP_UNTIL(v64(&g_shm.late_answers) == l0 + 1, 5000));
  say(c[1], q, update(q, 24, "ms.test"));    /* (the end of the other one's gives this client no fifth place) */
  CHECK(hear(c[1], a, sizeof(a), 5000) > 12 && id_of(a) == 24 && rcode_of(a) == 2);
  static const uint16_t order[] = { 1600, 1601, 1602, 1603, 9002, 20 };
  for (size_t i = 0; i < sizeof(order) / sizeof(order[0]); i++) {
    CHECK(PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == order[i]);
    if (order[i] != 20) done(&t, 0);
  }
  for (int i = 0; i < 4; i++) CHECK(hear(c[16], a, sizeof(a), 5000) == 12);
  CHECK(hear(c[17], a, sizeof(a), 5000) == 12 && id_of(a) == 9002);
  /* those that wait too long are told that they were not done; the one that runs has its own time */
  atomic_store(&g_tls_test_update_wait_ms, 300);
  say(c[0], q, update(q, 30, "ms.test"));    /* (and this wakes the thread, which looks at the times) */
  for (int i = 1; i < 4; i++) CHECK(hear(c[1], a, sizeof(a), 5000) > 12 && id_of(a) == 20 + i && rcode_of(a) == 2);
  CHECK(hear(c[0], a, sizeof(a), 5000) > 12 && id_of(a) == 30 && rcode_of(a) == 2 && WAIT_FOR(v64(&g_shm.updates_refused) == u0 + 7, 5000));      /* (counted behind the answer) */
  CHECK(!PUMP_UNTIL(task_take(&none), 50));
  atomic_store(&g_tls_test_update_wait_ms, 120000);
  done(&t, 0);
  CHECK(hear(c[1], a, sizeof(a), 5000) == 12 && id_of(a) == 20);
  /* the link goes while one runs and one waits: nothing of them reaches the next link, and updates go on there */
  say(c[0], q, update(q, 40, "ms.test"));
  say(c[0], q, update(q, 41, "ms.test"));
  CHECK(PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == 40);
  proxy_end(true);
  for (int i = 0; i < 18; i++)
    if (i < 2 || i > 15) close(fd[i]);
  CHECK(WAIT_FOR(atomic_load(&g_shm.active) == 0, 5000));
  proxy_start(10);
  c[0] = client(&fd[0]);
  CHECK(c[0] != NULL);
  if (!c[0]) return;
  say(c[0], q, update(q, 50, "ms.test"));
  CHECK(PUMP_UNTIL(c[0]->nopen == 1, 5000) && !PUMP_UNTIL(task_take(&none), 100));
  done(&t, 0);
  CHECK(PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == 50);
  done(&t, 0);
  CHECK(hear(c[0], a, sizeof(a), 5000) == 12 && id_of(a) == 50);
  for (uint16_t i = 51; i < 60; i++) {       /* (one after the other there is no limit) */
    say(c[0], q, update(q, i, "ms.test"));
    CHECK(PUMP_UNTIL(task_take(&t), 5000) && task_id(&t) == i);
    if (task_id(&t) != i) return;
    done(&t, 0);
    CHECK(hear(c[0], a, sizeof(a), 5000) == 12 && id_of(a) == i && rcode_of(a) == 0);
  }
  proxy_end(true);
  close(fd[0]);
  CHECK(WAIT_FOR(atomic_load(&g_shm.active) == 0, 5000) && v64(&g_shm.unanswered) == 0);
  proxy_start(11);
}

/* karidns-tls breaks the rules, dies, and comes back */
static void test_links(void) {
  uint8_t q[600], a[65535];
  int fd;
  tls_req_msg_t r;
  async_io_task_t t;
  tls_conn_t *c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  CHECK(read(g_req, &r, sizeof(r)) == -1);
  /* a query that waits for its zone, and one at an asynchronous thread, when the link goes */
  atomic_store(&g_el->entry, NULL);
  size_t n = query(q, 0x5001, "www.park.test", 1, 0);
  say(c, q, n);
  n = query(q, 0x5002, "www.fw.test", 1, 0);
  say(c, q, n);
  CHECK(PUMP_UNTIL(task_take(&t), 5000));
  /* a position that cannot be: the manager is asked to kill it, once a second until it says that it is gone; clients are closed at once meanwhile */
  const unsigned long long b0 = v64(&g_shm.link_broken);
  const int said0 = logged("(tls.link.broken)");
  const int64_t t0 = ms_now();
  atomic_store(&g_p.mem->q_tail.v, 0x7fffffffu);
  const uint64_t one = 1;
  (void)!write(g_p.bell_b, &one, sizeof(one));
  CHECK(WAIT_FOR(read(g_req, &r, sizeof(r)) == sizeof(r), 5000) && r.type == TLS_REQ_BAD && r.a == 11 && r.b == TLS_BAD_POSITION);
  CHECK(v64(&g_shm.link_broken) == b0 + 1 && logged("(tls.link.broken)") == said0 + 1 && WAIT_FOR(atomic_load(&g_shm.active) == 0, 5000));
  CHECK(refused(dial()));
  for (int i = 0; i < 2; i++) CHECK(WAIT_FOR(read(g_req, &r, sizeof(r)) == sizeof(r), 5000) && r.type == TLS_REQ_BAD && r.a == 11);
  CHECK(ms_now() - t0 >= 1000);              /* (a second between those two; how late this thread reads them does not matter) */
  proxy_end(true);
  close(fd);
  while (read(g_req, &r, sizeof(r)) > 0) {
  }
  CHECK(!WAIT_FOR(read(g_req, &r, sizeof(r)) > 0, 1300));      /* (no more) */
  /* the next one: nothing of the first link reaches it */
  proxy_start(2);
  c = client(&fd);
  CHECK(c != NULL);
  if (!c) return;
  atomic_store(&g_el->entry, g_entry);
  park_wake_broadcast("default", "park.test.", false);
  const uint8_t m[12] = { 0x50, 0x02, 0x84 };
  const unsigned long long l0 = v64(&g_shm.late_answers);
  task_end(&t, m, sizeof(m));
  CHECK(PUMP_UNTIL(v64(&g_shm.late_answers) == l0 + 1, 5000) && hear(c, a, sizeof(a), 100) == 0);
  n = query(q, 0x5003, "www.ms.test", 1, 0);
  say(c, q, n);
  CHECK(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x5003);
  const int fds = open_fds();
  /* a new link without the word that the last one is over (it was lost) */
  proxy_end(false);
  close(fd);
  proxy_start(3);
  c = client(&fd);
  n = query(q, 0x5004, "www.ms.test", 1, 0);
  CHECK(c != NULL);
  if (!c) return;
  say(c, q, n);
  CHECK(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x5004);
  CHECK(open_fds() == fds);                  /* (nothing of the old one is left) */
  /* the late word about an old one changes nothing */
  const tls_ctl_msg_t old = { TLS_CTL_MAGIC, TLS_CTL_DOWN, 2, 0 };
  CHECK(child_send_fds(g_ctl, &old, sizeof(old), NULL, 0) && heard());
  n = query(q, 0x5005, "www.ms.test", 1, 0);
  say(c, q, n);
  CHECK(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x5005 && v64(&g_shm.link_broken) == b0 + 1);
  /* karidns-tls ends with a connection open */
  proxy_end(true);
  close(fd);
  CHECK(WAIT_FOR(atomic_load(&g_shm.active) == 0, 5000) && refused(dial()));
  /* a link that the Backend cannot take: no descriptor is left, its memory cannot be mapped, a message that is none.  It is said in the log, and the manager is asked for another karidns-tls until
   * it says that this one is gone; the next link works */
  uint32_t epoch = 100;
  for (int how = LINK_NO_ROOM; how <= LINK_NONE; how++) {
    while (read(g_req, &r, sizeof(r)) > 0) {
    }
    const int said = logged("(tls.link.lost)");
    proxy_start_as(++epoch, how);
    CHECK(WAIT_FOR(read(g_req, &r, sizeof(r)) == sizeof(r), 5000) && r.type == TLS_REQ_BAD && r.a == 0 && r.b == TLS_LINK_LOST);
    CHECK(logged("(tls.link.lost)") == said + 1 && refused(dial()));
    CHECK(WAIT_FOR(read(g_req, &r, sizeof(r)) == sizeof(r), 5000) && r.type == TLS_REQ_BAD && r.a == 0 && r.b == TLS_LINK_LOST);
    proxy_end(true);
    while (read(g_req, &r, sizeof(r)) > 0) {
    }
    CHECK(!WAIT_FOR(read(g_req, &r, sizeof(r)) > 0, 1200));
    proxy_start(++epoch);
    c = client(&fd);
    CHECK(c != NULL);
    if (!c) return;
    n = query(q, 0x5010, "www.ms.test", 1, 0);
    say(c, q, n);
    CHECK(hear(c, a, sizeof(a), 5000) > 0 && id_of(a) == 0x5010);
    proxy_end(true);
    close(fd);
    CHECK(WAIT_FOR(atomic_load(&g_shm.active) == 0, 5000));
  }
}

/* A kqueue that fails for good: the thread says so and ends, the listener is closed (clients go elsewhere), and the rest of the server goes on */
static void test_lost(void) {
  int fd;
  proxy_start(4);
  CHECK(client(&fd) != NULL);
  pthread_mutex_lock(&g_log_mu);
  g_lines = 0;
  pthread_mutex_unlock(&g_log_mu);
  if (dup2(g_tls_srv.req_fd, g_kq) != g_kq) DIE();      /* (a descriptor that is no kqueue) */
  void *r;
  const int c = dial_if(g_port);           /* (refused when the thread has given up already: it can wake by itself, and its ten tries take 10 ms) */
  tls_bell(&g_p.mem->b_wait.v, TLS_WANT_DATA, &g_p.mem->t_rings, g_p.bell_b);
  CHECK(pthread_join(g_th, &r) == 0 && logged("2 [Backend] (proc.thread-lost) the thread for DNS over TLS gave up after 10 failures") == 1 && g_tls_listen_fd[0] == -1);
  if (c >= 0) close(c);
  close(fd);
  proxy_end(false);
}

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  const char *const dir = getenv("TMPDIR");
  snprintf(g_dir, sizeof(g_dir), "%s/karidns-test-tlsm.XXXXXX", dir && *dir ? dir : "/tmp");
  if (!mkdtemp(g_dir)) return 1;
  aml_init_interfaces();
  dns_diag_set_silent(true);
  klog_set_hook(hook);
  g_tls_test_update_starts = update_starts;
  no_thread();
  printf("[TEST] only connections to primaries\n");
  cli_alone();
  server_start();
  static const struct { const char *name; void (*f)(void); } part[] = {
    { "without karidns-tls", test_no_link }, { "the links of the two processes", test_two_links }, { "queries", test_queries }, { "updates that cannot be done", test_not_here }, { "zone transfers", test_transfers }, { "... and links that end meanwhile", test_old_links }, { "connections: limits and blackhole", test_intake }, { "a listener that comes later", test_listener_later },
    { "zones that are not in memory", test_parked },
    { "forward and program zones", test_late }, { "updates", test_updates }, { "links that break and come back", test_links }, { "a kqueue that fails", test_lost },
  };
  for (size_t i = 0; i < sizeof(part) / sizeof(part[0]); i++) {
    printf("[TEST] %s\n", part[i].name);
    fflush(stdout);
    part[i].f();
  }
  char cmd[300];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
  if (system(cmd) != 0) g_fails++;
  printf("test_tls_msg: %d checks, %d failed\n", g_checks, g_fails);
  return g_fails ? 1 : 0;
}
