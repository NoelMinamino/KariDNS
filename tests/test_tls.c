/*
 * test_tls.c - DNS over TLS (0.8 A3): the certificates of karidns-tls (src/tls/tls_ctx.c, tls_msg.c), the manager's side of it (dns_tls_sup.c), the reload the Backend asks for
 * (dns_tls_link.c) and the padding of the answers (dns_edns_resp.c, dns_query_engine.c).
 *
 * karidns-tls is played by this binary itself, started with karidns-tls's arguments: it loads the certificates it is sent with tls_ctx.c and answers in the counters, says what comes
 * over its link, and does nothing else.  The real one: test_tls_proxy.c.  How programs are started, limited and stopped is test_child_sup.c.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "dns_diag.h"
#include "dns_edns_resp.h"
#include "dns_log.h"
#include "dns_msg_serve.h"
#include "dns_parent_watch.h"
#include "dns_query_engine.h"
#include "dns_server_internal.h"
#include "dns_tls_link.h"
#include "dns_tls_sup.h"
#include "linger_sock.h"
#include "test_fork.h"
#include "tls_ctx.h"
#include "tls_msg.h"
#include "tls_sysca.h"
#include "tls_test_certs.h"

static int g_checks, g_fails;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fails++; printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #c); } } while (0)

static int64_t ms_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---- tls_ctx.c ---- */

static tls_ctx_msg_t ctx_msg(uint32_t listeners) {
  tls_ctx_msg_t m;
  memset(&m, 0, sizeof(m));
  m.magic = TLS_MSG_MAGIC;
  m.type = TLS_MSG_CTX;
  m.listeners = listeners;
  m.session_tickets = 1;
  snprintf(m.name, sizeof(m.name), "t");
  return m;
}

static tls_bad_t g_bad;
static const char *build(const tls_ctx_msg_t *m, const char *crt, const char *key, const char *ca, char *info) {
  static char err[400];
  const tls_pem_t p = { crt, key, ca, crt ? strlen(crt) : 0, key ? strlen(key) : 0, ca ? strlen(ca) : 0 };
  err[0] = '\0';
  SSL_CTX *c = tls_ctx_build(m, &p, info, 400, &g_bad, err, sizeof(err));
  CHECK((c != NULL) == (err[0] == '\0') && (c != NULL) == (g_bad == TLS_BAD_NONE));
  CHECK(ERR_peek_error() == 0);              /* nothing is left for the next connection to stumble over */
  SSL_CTX_free(c);
  return err;
}

static void test_ctx(void) {
  char info[400], chain[9000];
  tls_ctx_msg_t m = ctx_msg(1);
  CHECK(build(&m, g_a.crt, g_a.key, NULL, info)[0] == '\0' && strstr(info, "CN=a.example.test") && strstr(info, "valid until") && !strstr(info, "EXPIRED"));
  CHECK(build(&m, g_old.crt, g_old.key, NULL, info)[0] == '\0' && strstr(info, "EXPIRED"));
  CHECK(strstr(build(&m, g_a.crt, g_b.key, NULL, info), "does not belong to the certificate") && g_bad == TLS_BAD_MATCH);
  CHECK(strstr(build(&m, g_a.crt, g_enc, NULL, info), "key-file is encrypted") && g_bad == TLS_BAD_KEY);
  CHECK(strstr(build(&m, "junk\n", g_a.key, NULL, info), "cert-file has no usable certificate"));
  CHECK(strstr(build(&m, "", g_a.key, NULL, info), "cert-file has no usable certificate"));
  CHECK(strstr(build(&m, g_a.crt, "junk\n", NULL, info), "key-file has no usable private key"));
  CHECK(strstr(build(&m, g_a.crt, g_a.crt, NULL, info), "key-file has no usable private key"));
  snprintf(chain, sizeof(chain), "%s%s", g_leaf.crt, g_ca.crt);
  CHECK(build(&m, chain, g_leaf.key, NULL, info)[0] == '\0');
  snprintf(chain, sizeof(chain), "%s-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", g_leaf.crt);
  CHECK(strstr(build(&m, chain, g_leaf.key, NULL, info), "damaged certificate behind the first") && g_bad == TLS_BAD_CERT);
  CHECK(build(&m, g_a.crt, g_a.key, g_ca.crt, info)[0] == '\0');
  CHECK(strstr(build(&m, g_a.crt, g_a.key, "junk\n", info), "ca-file has no usable certificate"));
  CHECK(strstr(build(&m, g_a.crt, g_a.key, "", info), "ca-file is empty") && g_bad == TLS_BAD_CA);
  snprintf(chain, sizeof(chain), "%s-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", g_ca.crt);
  CHECK(strstr(build(&m, g_a.crt, g_a.key, chain, info), "or a damaged one") && g_bad == TLS_BAD_CA);
  CHECK(build(&m, NULL, NULL, NULL, info)[0] == '\0' && strstr(build(&m, NULL, NULL, "junk\n", info), "ca-file has no usable"));      /* (karicheck: a tls statement for a client) */
  m.protocols = TLS_MSG_PROTO_1_3;
  m.prefer_server_ciphers = 1;
  m.session_tickets = 0;
  snprintf(m.ciphers, sizeof(m.ciphers), "ECDHE-ECDSA-AES128-GCM-SHA256");
  snprintf(m.cipher_suites, sizeof(m.cipher_suites), "TLS_AES_128_GCM_SHA256");
  CHECK(build(&m, g_a.crt, g_a.key, NULL, info)[0] == '\0');
  snprintf(m.ciphers, sizeof(m.ciphers), "NO-SUCH-CIPHER");
  CHECK(strstr(build(&m, g_a.crt, g_a.key, NULL, info), "'ciphers' is not a valid cipher list string") && g_bad == TLS_BAD_CIPHERS);
  m.ciphers[0] = '\0';
  snprintf(m.cipher_suites, sizeof(m.cipher_suites), "NO_SUCH_SUITE");
  CHECK(strstr(build(&m, g_a.crt, g_a.key, NULL, info), "'cipher-suites' is not a valid cipher suites string") && g_bad == TLS_BAD_SUITES);
  char buf[80];
  CHECK(strcmp(tls_err_text(buf, sizeof(buf), "nothing"), "nothing") == 0);
}

/* A handshake in memory with the context of a listener: a client that offers "dot", one that offers nothing (RFC 7858 3.2), one that offers something else (RFC 7301 3.2:
 * no_application_protocol), and one with "dot" behind another protocol */
static void test_alpn(void) {
  static const struct { const char *offer; const char *got; } t[] = { { "\3dot", "dot" }, { NULL, "" }, { "\2h2", NULL }, { "\2h2\3dot", "dot" } };
  const tls_ctx_msg_t m = ctx_msg(1);
  const tls_pem_t pem = { g_a.crt, g_a.key, NULL, strlen(g_a.crt), strlen(g_a.key), 0 };
  char info[400], err[400];
  tls_bad_t bad;
  SSL_CTX *sc = tls_ctx_build(&m, &pem, info, sizeof(info), &bad, err, sizeof(err)), *cc = SSL_CTX_new(TLS_client_method());
  CHECK(sc && cc);
  for (size_t i = 0; sc && cc && i < sizeof(t) / sizeof(t[0]); i++) {
    SSL *s = SSL_new(sc), *c = SSL_new(cc);
    BIO *a = NULL, *b = NULL;
    int rs = 0, rc = 0, alert = 0;
    CHECK(s && c && BIO_new_bio_pair(&a, 0, &b, 0) == 1);
    SSL_set_bio(s, a, a);
    SSL_set_bio(c, b, b);
    SSL_set_accept_state(s);
    SSL_set_connect_state(c);
    if (t[i].offer) CHECK(SSL_set_alpn_protos(c, (const unsigned char *)t[i].offer, (unsigned)strlen(t[i].offer)) == 0);
    for (int k = 0; k < 20 && (rs != 1 || rc != 1); k++) {
      rc = SSL_do_handshake(c);
      if (rc != 1 && SSL_get_error(c, rc) == SSL_ERROR_SSL) alert = ERR_GET_REASON(ERR_peek_last_error());
      ERR_clear_error();
      rs = SSL_do_handshake(s);
      ERR_clear_error();
    }
    const unsigned char *p = NULL;
    unsigned n = 0;
    SSL_get0_alpn_selected(c, &p, &n);
    if (t[i].got) CHECK(rs == 1 && rc == 1 && n == strlen(t[i].got) && (n == 0 || memcmp(p, t[i].got, n) == 0));
    else CHECK(rs != 1 && rc != 1 && alert == SSL_R_TLSV1_ALERT_NO_APPLICATION_PROTOCOL);
    SSL_free(s);
    SSL_free(c);
  }
  SSL_CTX_free(sc);
  SSL_CTX_free(cc);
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
  const int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  struct sockaddr_in a;
  socklen_t sl = sizeof(a);
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(fd, (struct sockaddr *)&a, sl) != 0 || listen(fd, 64) != 0 || getsockname(fd, (struct sockaddr *)&a, &sl) != 0) abort();
  *port = ntohs(a.sin_port);
  return fd;
}

/* ---- dns_tls_link.c ---- */

static void test_reload_wait(void) {
  static tls_shm_t shm;
  int req[2];
  tls_req_msg_t q = { 0, 0, 0 };
  CHECK(tls_reload_wait(1000) == 0 && tls_reload_request() == 0);      /* no TLS listener */
  tls_reload_again();
  if (pipe2(req, O_CLOEXEC | O_NONBLOCK) != 0) abort();
  g_tls_srv.shm = &shm;
  g_tls_srv.req_fd = req[1];
  const uint32_t no = tls_reload_request();
  CHECK(read(req[0], &q, sizeof(q)) == sizeof(q) && q.type == TLS_REQ_RELOAD && q.a == no && no != 0 && q.b == 0);
  /* the same number again until there is an answer to it, or to a later one */
  tls_reload_again();
  tls_reload_again();
  CHECK(read(req[0], &q, sizeof(q)) == sizeof(q) && q.type == TLS_REQ_RELOAD && q.a == no && read(req[0], &q, sizeof(q)) == sizeof(q) && q.a == no);
  CHECK(tls_reload_wait(1000) == -2);        /* karidns-tls does not run */
  atomic_store(&shm.pid, 1);
  CHECK(tls_reload_wait(30) == -1);
  atomic_store(&shm.set_refused, 2);
  atomic_store(&shm.set_seq, q.a);
  CHECK(tls_reload_wait(1000) == 2);
  tls_reload_again();
  CHECK(read(req[0], &q, sizeof(q)) == -1 && errno == EAGAIN && tls_reload_request() == no + 1);
  tls_reload_again();
  CHECK(read(req[0], &q, sizeof(q)) == sizeof(q) && read(req[0], &q, sizeof(q)) == sizeof(q) && q.a == no + 1);
  atomic_store(&shm.set_seq, q.a);
  atomic_store(&shm.set_refused, 0);
  CHECK(tls_reload_wait(0) == 0);
  /* the counters, each under its own name, and none lost in the buffer of the server's answer (dns_control.c) */
  char st[1024];
  memset(&shm, 0, sizeof(shm));
  _Atomic uint64_t *const c[] = { &shm.accepted, &shm.refused, &shm.handshakes, &shm.handshake_errors, &shm.memory_closes, &shm.reloads, &shm.reload_errors, &shm.starts, &shm.late_wakes,
                                  &shm.unanswered, &shm.late_answers, &shm.link_broken, &shm.channel_full, &shm.updates_refused };
  for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) atomic_store(c[i], UINT64_MAX - i);
  atomic_store(&shm.pid, 5);
  atomic_store(&shm.active, UINT32_MAX);
  atomic_store(&shm.listeners_down, 5);
  atomic_store(&shm.down_why, UINT32_MAX - 1);
  atomic_store(&shm.down_detail, UINT32_MAX - 2);
  atomic_store(&shm.handshakes_delayed, UINT64_MAX - 15);
  atomic_store(&shm.handshake_cpu_us, UINT64_MAX);
  atomic_store(&g_tls_transfers, 31);
  const size_t sn = tls_format_stats(st, sizeof(st), UINT64_MAX - 14);
  CHECK(sn == strlen(st) && sn < sizeof(st) - 1);
#define U(n) "18446744073709551" #n "\n"
  CHECK(strcmp(st, "tls.enabled=1\ntls.running=1\ntls.active=4294967295\ntls.accepted=" U(615) "tls.refused=" U(614) "tls.handshakes=" U(613) "tls.handshake_errors=" U(612)
                   "tls.memory_closes=" U(611) "tls.reloads=" U(610) "tls.reload_errors=" U(609) "tls.starts=" U(608) "tls.listeners_down=2\ntls.listeners_closed=0\ntls.late_wakes=" U(607)
                   "tls.unanswered=" U(606) "tls.late_answers=" U(605) "tls.link_broken=" U(604) "tls.channel_full=" U(603) "tls.updates_refused=" U(602)
                   "tls.queries=" U(601) "tls.down_why=4294967294\ntls.down_detail=4294967293\ntls.handshakes_delayed=" U(600) "tls.handshake_cpu_ms=18446744073709551\ntls.transfers=31\n") == 0);
#undef U
  atomic_store(&g_tls_transfers, 0);
  close(req[0]);
  close(req[1]);
  g_tls_srv.req_fd = -1;
  g_tls_srv.shm = NULL;
}

/* What the manager sends and what it might send: the link with the rights that the Backend needs and no more, or nothing of it stays open */
static int open_fds(void) {
  int n = 0;
  for (int fd = 0; fd < 400; fd++) n += fcntl(fd, F_GETFD) >= 0;
  return n;
}

static void link_parts(int fd[TLS_LINK_FDS], int chan[2]) {
  fd[TLS_LINK_MEM] = memfd_create("test link", MFD_CLOEXEC);
  if (fd[TLS_LINK_MEM] < 0 || ftruncate(fd[TLS_LINK_MEM], (off_t)sizeof(tls_link_mem_t)) != 0) abort();
  fd[TLS_LINK_BELL] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  fd[TLS_LINK_PEER_BELL] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  dgram_pair(chan);
  fd[TLS_LINK_CHAN] = chan[0];
  for (int i = TLS_LINK_XBELL; i < TLS_LINK_FDS; i++) fd[i] = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
}

static bool only_right(int fd, const cap_rights_t *want) {
  cap_rights_t have;
  return cap_rights_get(fd, &have) == 0 && cap_rights_contains(&have, want) && cap_rights_contains(want, &have);
}

static void test_link_recv(void) {
  int ctl[2], fd[TLS_LINK_FDS], chan[2];
  tls_link_t *l = NULL;
  uint32_t epoch = 0;
  cap_rights_t r;
  dgram_pair(ctl);
  g_tls_srv.ctl_fd = ctl[1];
  CHECK(tls_link_recv(&g_tls_srv, &l, &epoch) == -1);
  const int before = open_fds();

  link_parts(fd, chan);
  tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_LINK, 7, 0 };
  CHECK(child_send_fds(ctl[0], &m, sizeof(m), fd, TLS_LINK_FDS) && tls_link_recv(&g_tls_srv, &l, &epoch) == TLS_CTL_LINK && l != NULL);
  if (!l) return;
  tls_link_mem_t *const mine = mmap(NULL, sizeof(*mine), PROT_READ | PROT_WRITE, MAP_SHARED, fd[TLS_LINK_MEM], 0);
  atomic_store(&l->mem->b_wait.v, 5);
  CHECK(l->epoch == 7 && l->fd[TLS_LINK_MEM] == -1 && atomic_load(&mine->b_wait.v) == 5);
  CHECK(only_right(l->fd[TLS_LINK_BELL], cap_rights_init(&r, CAP_EVENT)) && only_right(l->fd[TLS_LINK_PEER_BELL], cap_rights_init(&r, CAP_WRITE)) &&
        only_right(l->fd[TLS_LINK_CHAN], cap_rights_init(&r, CAP_SEND)));
  for (int i = TLS_LINK_XBELL; i < TLS_LINK_FDS; i++) CHECK(only_right(l->fd[i], cap_rights_init(&r, CAP_EVENT)));
  /* a client's socket goes over the channel */
  const tls_open_msg_t o = { TLS_OPEN_MAGIC, 3, 1, 0, 99 };
  tls_open_msg_t got;
  int s = -1;
  CHECK(tls_pass_socket(l->fd[TLS_LINK_CHAN], &o, sizeof(o), ctl[0]) && tls_recv_fds(chan[1], &got, sizeof(got), &s, 1) == 1 && memcmp(&got, &o, sizeof(o)) == 0);
  close(s);
  int n = 0;
  while (n < 100000 && tls_pass_socket(l->fd[TLS_LINK_CHAN], &o, sizeof(o), ctl[0])) n++;
  CHECK(n > 100 && n < 100000 && (errno == ENOBUFS || errno == EAGAIN));      /* (full: said at once) */
  /* the memory and the descriptors stay until the last user has let go */
  const int bell = l->fd[TLS_LINK_BELL];
  CHECK(tls_link_get(l) == l);
  tls_link_put(l);
  CHECK(fcntl(bell, F_GETFD) >= 0 && atomic_load(&l->mem->b_wait.v) == 5);
  tls_link_put(l);
  CHECK(fcntl(bell, F_GETFD) == -1);
  tls_link_put(NULL);
  munmap(mine, sizeof(*mine));
  close(chan[1]);
  for (int i = 0; i < TLS_LINK_FDS; i++) close(fd[i]);
  CHECK(open_fds() == before);

  /* a server that has room for 4 transfer channels only: as many bells come, no more and no fewer */
  g_tls_srv.n = 4;
  for (int k = 3; k <= 5; k++) {
    link_parts(fd, chan);
    l = NULL;
    CHECK(child_send_fds(ctl[0], &m, sizeof(m), fd, TLS_LINK_XBELL + k) && tls_link_recv(&g_tls_srv, &l, &epoch) == (k == 4 ? TLS_CTL_LINK : 0) && (l != NULL) == (k == 4));
    if (l) CHECK(only_right(l->fd[TLS_LINK_XBELL + 3], cap_rights_init(&r, CAP_EVENT)) && l->fd[TLS_LINK_XBELL + 4] == -1 && l->fd[TLS_LINK_FDS - 1] == -1);
    tls_link_put(l);
    close(chan[1]);
    for (int i = 0; i < TLS_LINK_FDS; i++) close(fd[i]);
    CHECK(open_fds() == before);
  }
  g_tls_srv.n = TLS_XFER_CHANNELS;

  /* the end of a link */
  m.type = TLS_CTL_DOWN;
  CHECK(child_send_fds(ctl[0], &m, sizeof(m), NULL, 0) && tls_link_recv(&g_tls_srv, &l, &epoch) == TLS_CTL_DOWN && epoch == 7);

  /* what is none: another magic, another type, the number 0, a descriptor too few, descriptors with the end, one that is short; and descriptors in another order or with too few rights */
  static const struct { uint32_t magic, type, epoch; int nfd; } bad[] = {
    { 1, TLS_CTL_LINK, 8, TLS_LINK_FDS }, { TLS_CTL_MAGIC, 9, 8, TLS_LINK_FDS }, { TLS_CTL_MAGIC, TLS_CTL_LINK, 0, TLS_LINK_FDS }, { TLS_CTL_MAGIC, TLS_CTL_LINK, 8, TLS_LINK_FDS - 1 },
    { TLS_CTL_MAGIC, TLS_CTL_LINK, 8, 0 }, { TLS_CTL_MAGIC, TLS_CTL_DOWN, 8, 1 },
  };
  l = NULL;
  epoch = 0;
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]) + 4; i++) {
    const bool shape = i < sizeof(bad) / sizeof(bad[0]);
    link_parts(fd, chan);
    m = (tls_ctl_msg_t){ TLS_CTL_MAGIC, TLS_CTL_LINK, 8, 0 };
    int k = TLS_LINK_FDS;
    if (shape) {
      m = (tls_ctl_msg_t){ bad[i].magic, bad[i].type, bad[i].epoch, 0 };
      k = bad[i].nfd;
    } else if (i == sizeof(bad) / sizeof(bad[0])) {
      cap_rights_init(&r, CAP_WRITE);        /* the bell that wakes the Backend, without CAP_EVENT */
      CHECK(cap_rights_limit(fd[TLS_LINK_BELL], &r) == 0);
    } else if (i == sizeof(bad) / sizeof(bad[0]) + 3) {
      cap_rights_init(&r, CAP_WRITE);        /* the last one of those of the transfer threads */
      CHECK(cap_rights_limit(fd[TLS_LINK_FDS - 1], &r) == 0);
    } else if (i == sizeof(bad) / sizeof(bad[0]) + 1) {
      cap_rights_init(&r, CAP_MMAP_R);
      CHECK(cap_rights_limit(fd[TLS_LINK_MEM], &r) == 0);
    } else {
      const int t = fd[TLS_LINK_MEM];        /* (a bell cannot be mapped) */
      fd[TLS_LINK_MEM] = fd[TLS_LINK_BELL];
      fd[TLS_LINK_BELL] = t;
    }
    CHECK(child_send_fds(ctl[0], &m, sizeof(m), fd, k) && tls_link_recv(&g_tls_srv, &l, &epoch) == 0 && l == NULL && epoch == 0);
    close(chan[1]);
    for (int j = 0; j < TLS_LINK_FDS; j++) close(fd[j]);
    if (open_fds() != before) printf("  case %zu: %d descriptors, not %d\n", i, open_fds(), before);
    CHECK(open_fds() == before);
  }
  CHECK(send(ctl[0], &m, sizeof(m) - 1, 0) > 0 && tls_link_recv(&g_tls_srv, &l, &epoch) == 0 && tls_link_recv(&g_tls_srv, &l, &epoch) == -1);
  /* the present one and TLS_OLD_LINKS that transfer threads still hold: another one is not taken, and nothing of it stays; it is when one of them has gone */
  tls_link_t *held[TLS_OLD_LINKS + 1] = { NULL };
  for (int i = 0; i < TLS_OLD_LINKS + 3; i++) {
    const bool full = i == TLS_OLD_LINKS + 1;
    if (i == TLS_OLD_LINKS + 2) {
      tls_link_put(held[2]);
      held[2] = NULL;
    }
    const int there = open_fds();
    link_parts(fd, chan);
    m = (tls_ctl_msg_t){ TLS_CTL_MAGIC, TLS_CTL_LINK, 20 + (uint32_t)i, 0 };
    l = NULL;
    CHECK(child_send_fds(ctl[0], &m, sizeof(m), fd, TLS_LINK_FDS) && tls_link_recv(&g_tls_srv, &l, &epoch) == (full ? 0 : TLS_CTL_LINK) && (l == NULL) == full);
    close(chan[1]);
    for (int j = 0; j < TLS_LINK_FDS; j++) close(fd[j]);
    CHECK(open_fds() == there + (full ? 0 : TLS_LINK_FDS - 1));      /* (TLS_BACKEND_FDS counts with that) */
    if (l) held[i <= TLS_OLD_LINKS ? i : 2] = l;
  }
  for (int i = 0; i <= TLS_OLD_LINKS; i++) tls_link_put(held[i]);
  l = NULL;
  CHECK(open_fds() == before);
  /* no descriptor is left: the kernel throws the message away, and that is not "there is none" */
  struct rlimit lim, none;
  if (getrlimit(RLIMIT_NOFILE, &lim) != 0) abort();
  link_parts(fd, chan);
  m = (tls_ctl_msg_t){ TLS_CTL_MAGIC, TLS_CTL_LINK, 9, 0 };
  CHECK(child_send_fds(ctl[0], &m, sizeof(m), fd, TLS_LINK_FDS));
  none = lim;
  none.rlim_cur = 3;
  CHECK(setrlimit(RLIMIT_NOFILE, &none) == 0);
  CHECK(tls_link_recv(&g_tls_srv, &l, &epoch) == 0 && tls_link_recv(&g_tls_srv, &l, &epoch) == -1);
  CHECK(setrlimit(RLIMIT_NOFILE, &lim) == 0 && l == NULL);
  close(chan[1]);
  for (int j = 0; j < TLS_LINK_FDS; j++) close(fd[j]);
  CHECK(open_fds() == before);
  close(ctl[0]);
  close(ctl[1]);
  g_tls_srv.ctl_fd = -1;

  /* the request to kill karidns-tls; without a pipe nothing happens */
  int req[2];
  tls_req_msg_t q[2];
  tls_link_bad(&g_tls_srv, 3, TLS_BAD_SLOT);
  if (pipe2(req, O_CLOEXEC | O_NONBLOCK) != 0) abort();
  g_tls_srv.req_fd = req[1];
  tls_link_bad(&g_tls_srv, 3, TLS_BAD_SLOT);
  CHECK(read(req[0], q, sizeof(q)) == sizeof(q[0]) && q[0].type == TLS_REQ_BAD && q[0].a == 3 && q[0].b == TLS_BAD_SLOT);
  close(req[0]);
  close(req[1]);
  g_tls_srv.req_fd = -1;
}

/* RFC 8945 5.2.3 compares the time of a signature with the time the message came.  An update waits for its turn (dns_tls_msg.c), and is not BADTIME for that */
static void test_tsig_received(void) {
  static const uint8_t q[] = { 1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 'x', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 };
  uint8_t p[300], mac[64];
  size_t n = sizeof(q), mlen = 0;
  tsig_verify_info_t info;
  tsig_key_t key;
  memcpy(p, q, sizeof(q));
  memset(&key, 0, sizeof(key));
  key.name = (char *)"key.test";
  key.algorithm = (char *)"hmac-sha256";
  key.secret_decoded_len = 16;
  const time_t now = time(NULL);
  key.fuzztime = now - 400;                  /* (signed then; the fudge is 300 s) */
  CHECK(tsig_sign_packet(p, &n, sizeof(p), &key, 0, NULL, NULL, NULL, 0, false) == 0);
  key.fuzztime = 0;
  CHECK(tsig_verify_packet_ex(p, n, &key, NULL, 0, NULL, 0, false, mac, &mlen, &info) == 18);
  tsig_received_at(now - 390);
  CHECK(tsig_verify_packet_ex(p, n, &key, NULL, 0, NULL, 0, false, mac, &mlen, &info) == 0);
  tsig_received_at(now - 1000);
  CHECK(tsig_verify_packet_ex(p, n, &key, NULL, 0, NULL, 0, false, mac, &mlen, &info) == 18);
  p[n - 20] ^= 1;
  tsig_received_at(now - 390);
  CHECK(tsig_verify_packet_ex(p, n, &key, NULL, 0, NULL, 0, false, mac, &mlen, &info) != 0);
  p[n - 20] ^= 1;
  tsig_received_at(0);
  CHECK(tsig_verify_packet_ex(p, n, &key, NULL, 0, NULL, 0, false, mac, &mlen, &info) == 18);
}

/* A client is accepted with its address; its socket neither blocks nor lives through an exec */
static void test_accept(void) {
  uint16_t port;
  const int l = listen_tcp(&port), c = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_storage peer;
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }, me;
  socklen_t len = 0, ml = sizeof(me);
  CHECK(tls_accept(l, &peer, &len) == -1 && errno == EAGAIN);
  CHECK(connect(c, (struct sockaddr *)&a, sizeof(a)) == 0 && getsockname(c, (struct sockaddr *)&me, &ml) == 0);
  int s = -1;
  for (const int64_t end = ms_now() + 5000; s < 0 && ms_now() < end; usleep(1000)) s = tls_accept(l, &peer, &len);
  CHECK(s >= 0 && len == sizeof(me) && ((struct sockaddr_in *)&peer)->sin_port == me.sin_port);
  CHECK((fcntl(s, F_GETFL) & O_NONBLOCK) && (fcntl(s, F_GETFD) & FD_CLOEXEC));
  close(s);
  close(c);
  close(l);
}

/* ---- a configuration ---- */

static server_config_t *load(const char *text) {
  server_config_t *c = calloc(1, sizeof(*c));
  if (parse_named_conf_ext(text, NULL, c) == 0) return c;
  free_server_config_fields(c);
  free(c);
  return NULL;
}
static void drop(server_config_t *c) {
  if (!c) return;
  free_server_config_fields(c);
  free(c);
}

/* ==== karidns-tls, as far as the manager sees it ==== */

static void kid_say(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void kid_say(const char *fmt, ...) {
  char b[900];
  va_list ap;
  va_start(ap, fmt);
  const int n = vsnprintf(b, sizeof(b), fmt, ap);
  va_end(ap);
  (void)!write(2, b, (size_t)n < sizeof(b) ? (size_t)n : sizeof(b) - 1);
}

static size_t kid_read(int fd, char *b, size_t cap) {
  size_t n = 0;
  ssize_t r;
  while (n < cap - 1 && (r = read(fd, b + n, cap - 1 - n)) > 0) n += (size_t)r;
  b[n] = '\0';
  close(fd);
  return n;
}

/* the descriptor has these rights and no other */
static bool kid_rights(int fd, const cap_rights_t *want) {
  cap_rights_t have;
  return cap_rights_get(fd, &have) == 0 && cap_rights_contains(&have, want) && cap_rights_contains(want, &have);
}

/* A client's socket came over the channel: what it may do, and an answer in the memory of the link and with the bell */
static void kid_client(tls_link_mem_t *mem) {
  tls_open_msg_t o;
  int s = -1;
  while (tls_recv_fds(6, &o, sizeof(o), &s, 1) == 1) {
    cap_rights_t have, no1, no2;
    cap_rights_init(&no1, CAP_SETSOCKOPT);
    cap_rights_init(&no2, CAP_FCNTL);
    const struct linger lg = { 1, 1000 };
    const bool held = cap_rights_get(s, &have) == 0 && !cap_rights_contains(&have, &no1) && !cap_rights_contains(&have, &no2) &&
                      setsockopt(s, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg)) != 0 && fcntl(s, F_SETFL, 0) != 0;
    kid_say("<6>[TLS] a client: slot %u, listener %u, its socket can make nobody wait: %d, writes: %d\n", o.slot, o.listener, held, write(s, "hello", 5) == 5);
    close(s);
    const uint64_t one = 1;
    atomic_store(&mem->b_wait.v, (uint32_t)o.gen);
    (void)!write(9 + 7, &one, sizeof(one));      /* (the transfer channels 7 and 31) */
    (void)!write(9 + 31, &one, sizeof(one));
    (void)!write(8, &one, sizeof(one));
  }
}

/* --role check: as karidns-tls does it (tls_proxy_check()), with a line that says who asks.  A statement named "slow" takes its time */
static int kid_check(void) {
  static char pem[3][20000];
  tls_ctx_msg_t m;
  int fds[3], n, rc = 0;
  cap_rights_t in, out;
  struct rlimit core;
  getrlimit(RLIMIT_CORE, &core);
  kid_say("<6>[TLS] check, rights %d %d, more: %d, core %d, as root: %d\n", kid_rights(3, cap_rights_init(&in, CAP_READ)), kid_rights(2, cap_rights_init(&out, CAP_WRITE)), fcntl(4, F_GETFD) >= 0,
          (int)core.rlim_cur, geteuid() == 0);
  while ((n = tls_recv_fds(3, &m, sizeof(m), fds, 3)) >= 0) {
    if (m.type == TLS_MSG_COMMIT) return rc;
    size_t len[3] = { 0, 0, 0 };
    char info[400], err[400] = "";
    tls_bad_t bad;
    if (strcmp(m.name, "slow") == 0) sleep(60);
    if (strcmp(m.name, "dies") == 0) abort();
    for (int i = 0; i < n; i++) len[i] = kid_read(fds[i], pem[i], sizeof(pem[i]));
    const tls_pem_t p = { n ? pem[0] : NULL, n ? pem[1] : NULL, n == 3 ? pem[2] : NULL, len[0], len[1], len[2] };
    SSL_CTX *c = tls_ctx_build(&m, &p, info, sizeof(info), &bad, err, sizeof(err));
    if (!c) kid_say("<3>[TLS] (tls.cert.refused) tls '%s': %s\n", m.name, err);
    if (!c) rc = TLS_EXIT_CERT;
    SSL_CTX_free(c);
  }
  return 1;
}

/* --role client: says what it got.  A profile whose name begins with "bad" cannot be used, and neither can one with a file missing */
static int kid_peers(int argc, char **argv) {
  tls_shm_t *const shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE, MAP_SHARED, 4, 0);
  tls_peer_mem_t *const mem = mmap(NULL, sizeof(*mem), PROT_READ | PROT_WRITE, MAP_SHARED, 5, 0);
  const int kq = kqueue();
  struct kevent ev[2];
  if (argc != 9 || strcmp(argv[5], "--places") != 0 || strcmp(argv[7], "--manager-pid") != 0) return TLS_EXIT_USAGE;
  EV_SET(&ev[0], 3, EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&ev[1], SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
  if (shm == MAP_FAILED || mem == MAP_FAILED || kq < 0 || kevent(kq, ev, 2, NULL, 0, NULL) != 0) return 1;
  signal(SIGTERM, SIG_IGN);
  if (!dns_parent_watch(kq, atoi(argv[8]), NULL)) return 1;
  cap_rights_t out;
  struct rlimit nf;
  bool bells = true;
  const uint64_t one = 1;
  cap_rights_init(&out, CAP_WRITE);
  for (int i = 0; i < atoi(argv[6]); i++) bells = bells && kid_rights(9 + i, &out) && write(9 + i, &one, sizeof(one)) == sizeof(one);
  getrlimit(RLIMIT_NOFILE, &nf);
  kid_say("<6>[TLS] client up, places %s, nofile %d, bells %d\n", argv[6], (int)nf.rlim_cur, bells);
  atomic_store(&mem->place[TLS_PEER_PLACES - 1].moved.v, 4711);
  uint32_t down = 0, refused = 0;
  while (kevent(kq, NULL, 0, ev, 1, NULL) == 1 && ev[0].filter == EVFILT_READ) {
    tls_ctx_msg_t m;
    int fds[3], n;
    while ((n = tls_recv_fds(3, &m, sizeof(m), fds, 3)) != -1) {
      for (int i = 0; i < n; i++) close(fds[i]);
      if (n == 0 && m.type == TLS_MSG_COMMIT) {
        atomic_store(&shm->listeners_down, down);
        atomic_store(&shm->set_refused, m.refused + refused);
        kid_say("<6>[TLS] all peers: %x\n", m.listeners);
        atomic_fetch_add(&shm->reloads, 1);
        atomic_store(&shm->set_seq, m.seq);
        refused = 0;
        continue;
      }
      const bool bad = m.missing || strncmp(m.name, "bad", 3) == 0;
      down = bad ? down | m.listeners : down & ~m.listeners;
      refused += bad;
      kid_say("<6>[TLS] peer '%s': bit %x, %d files for %u, check %u, host '%s', ca %d, missing %u\n", m.name, m.listeners, n, m.files, m.check, m.host, m.ca_path != 0, m.missing);
    }
  }
  return 0;
}

static int kid_main(int argc, char **argv) {
  static char pem[3][20000];
  if (argc > 4 && (unsigned)atoi(argv[2]) == TLS_LAYOUT && strcmp(argv[3], "--role") == 0 && strcmp(argv[4], "client") == 0) return kid_peers(argc, argv);
  if (argc == 7 && (unsigned)atoi(argv[2]) == TLS_LAYOUT && strcmp(argv[3], "--role") == 0 && strcmp(argv[4], "check") == 0 && strcmp(argv[5], "--manager-pid") == 0) return kid_check();
  static const char *const k[] = { "--link", "--role", "--listeners", "--max-clients", "--channels", "--manager-pid" };
  if (argc != 13 || (unsigned)atoi(argv[2]) != TLS_LAYOUT || strcmp(argv[4], "server") != 0) return TLS_EXIT_USAGE;
  for (int i = 0; i < 6; i++)
    if (strcmp(argv[2 * i + 1], k[i]) != 0) return TLS_EXIT_USAGE;
  tls_shm_t *const shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE, MAP_SHARED, 4, 0);
  tls_link_mem_t *const mem = mmap(NULL, sizeof(*mem), PROT_READ | PROT_WRITE, MAP_SHARED, 5, 0);
  const int kq = kqueue();
  struct kevent ev[3];
  if (shm == MAP_FAILED || mem == MAP_FAILED || kq < 0) return 1;
  EV_SET(&ev[0], 3, EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&ev[1], SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
  EV_SET(&ev[2], 6, EVFILT_READ, EV_ADD, 0, 0, NULL);
  if (kevent(kq, ev, 3, NULL, 0, NULL) != 0) return 1;
  signal(SIGTERM, SIG_IGN);
  if (!dns_parent_watch(kq, atoi(argv[12]), NULL)) return 1;
  struct rlimit nf;
  getrlimit(RLIMIT_NOFILE, &nf);
  kid_say("<6>[TLS] up, listeners %s, max-clients %s, channels %s, nofile %d\n", argv[6], argv[8], argv[10], (int)nf.rlim_cur);
  cap_rights_t in, map, out, event;
  cap_rights_init(&in, CAP_READ, CAP_EVENT);
  cap_rights_init(&map, CAP_MMAP_RW);
  cap_rights_init(&out, CAP_WRITE);
  cap_rights_init(&event, CAP_EVENT);
  bool xbells = true;                      /* 9 to 40: a bell for the thread of each transfer channel */
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) xbells = xbells && kid_rights(9 + (int)i, &out);
  kid_say("<6>[TLS] rights %d %d %d %d %d %d %d, more: %d\n", kid_rights(2, &out), kid_rights(3, &in), kid_rights(4, &map), kid_rights(5, &map), kid_rights(6, &in), kid_rights(7, &event),
          kid_rights(8, &out) && xbells, fcntl(41, F_GETFD) >= 0 && fcntl(41, F_GETFD) != FD_CLOEXEC && kq != 41);
  struct stat sb;
  kid_say("<6>[TLS] the memory of the link: %d\n", fstat(5, &sb) != 0 && ftruncate(5, 4096) != 0);
  uint32_t have = 0, refused = 0;
  while (kevent(kq, NULL, 0, ev, 1, NULL) == 1 && ev[0].filter == EVFILT_READ) {
    tls_ctx_msg_t m;
    int fds[3], n;
    if (ev[0].ident == 6) {
      kid_client(mem);
      continue;
    }
    while ((n = tls_recv_fds(3, &m, sizeof(m), fds, 3)) != -1) {
      if (n >= 0 && m.magic == TLS_MSG_MAGIC && m.type == TLS_MSG_CTX && n == __builtin_popcount(m.files)) {
        size_t len[3] = { 0, 0, 0 };
        char info[400], err[400];
        tls_bad_t bad;
        cap_rights_t r;
        if (cap_rights_get(fds[1], &r) == 0 && (cap_rights_is_set(&r, CAP_WRITE) || cap_rights_is_set(&r, CAP_FSTAT))) kid_say("<3>[TLS] the key file is more than readable\n");
        for (int i = 0; i < n; i++) len[i] = kid_read(fds[i], pem[i], sizeof(pem[i]));
        kid_say("<6>[TLS] got '%s': protocols %u, tickets %d, prefer %d, ca %d octets\n", m.name, (unsigned)m.protocols, m.session_tickets, m.prefer_server_ciphers, n == 3 ? (int)len[2] : -1);
        if (m.name[0] == 'h' && m.name[1] >= '0' && m.name[1] <= '9') {      /* one that sends descriptors to everybody, and is gone */
          const int port = atoi(m.name + 1);
          const bool a = linger_send(3, linger_sock(6, port)), b = linger_send(2, linger_sock(6, port)), d = linger_send(4, linger_sock(6, port));
          kid_say("<6>[TLS] descriptors sent %d %d %d\n", a, b, d);
          return 0;
        }
        if (m.name[0] == 'x' && m.name[1] >= '0' && m.name[1] <= '9') return atoi(m.name + 1);
        const tls_pem_t p = { pem[0], pem[1], n == 3 ? pem[2] : NULL, len[0], len[1], len[2] };
        SSL_CTX *c = tls_ctx_build(&m, &p, info, sizeof(info), &bad, err, sizeof(err));
        kid_say("<6>[TLS] tls '%s' for %x, set %u: %s\n", m.name, m.listeners, m.seq, c ? info : err);
        if (c) have |= m.listeners;
        else refused++;
        atomic_fetch_add(c ? &shm->reloads : &shm->reload_errors, 1);
        SSL_CTX_free(c);
      } else if (n == 0 && m.magic == TLS_MSG_MAGIC && m.type == TLS_MSG_COMMIT) {
        kid_say("<6>[TLS] the set is complete, idle %u ms, first %u ms, handshake %u ms, share %u\n", m.idle_ms, m.initial_ms, m.handshake_ms, m.handshake_share);
        atomic_store(&shm->listeners_down, ~have & 1u);
        atomic_store(&shm->set_refused, m.refused + refused);
        atomic_store(&shm->set_seq, m.seq);
        refused = 0;
      }
    }
  }
  return 0;
}

/* ---- dns_tls_sup.c ---- */

static char g_dir[200], g_self[PATH_MAX];
static const char *put_file(const char *name, const char *text) {
  static char path[4][300];
  static int n;
  char *p = path[n++ % 4];
  snprintf(p, 300, "%s/%s", g_dir, name);
  FILE *f = fopen(p, "w");
  if (!f) abort();
  fputs(text, f);
  fclose(f);
  return p;
}

static unsigned long long v64(_Atomic uint64_t *c) { return (unsigned long long)atomic_load(c); }

/* what was logged: counted, the newest lines kept */
static char g_line[400][300];
static int g_lines;
static void hook(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
  char msg[KLOG_MSG_MAX];
  (void)cat;
  klog_vformat(msg, sizeof(msg), fmt, ap, saved_errno);
  snprintf(g_line[g_lines++ % 400], sizeof(g_line[0]), "%d %s", prio, msg);
}
static int logged(const char *what) {
  int n = 0;
  for (int i = 0; i < 400 && i < g_lines; i++) n += strstr(g_line[i], what) != NULL;
  return n;
}

/* the manager's loop, until cond */
#define SUP_UNTIL(cond, ms) ({ const int64_t end_ = ms_now() + (ms); bool ok_; int st_; pid_t w_; \
  while (!(ok_ = (cond)) && ms_now() < end_) { while ((w_ = waitpid(-1, &st_, WNOHANG)) > 0) child_sup_exited(w_, st_); child_sup_tick_all(); usleep(2000); } ok_; })
/* asks for a reload as the Backend does, and runs the manager's loop until it is done */
#define RELOAD() ({ const uint32_t old_ = atomic_load(&g_tls_srv.shm->set_seq); tls_reload_request(); SUP_UNTIL(atomic_load(&g_tls_srv.shm->set_seq) != old_, 10000); })

/* (0 would be this process and all of its group) */
static void kid_kill(const tls_sup_t *s) {
  CHECK(s->g.p[0].pid > 0);
  if (s->g.p[0].pid > 0) kill(s->g.p[0].pid, SIGKILL);
}

/* Fills a socket pair as large as the one of the certificates with messages that nobody reads, so that a message without a descriptor still finds room there, and one with two does not: what a karidns-tls
 * that reads slowly can look like.  n messages of full size and one of *rest octets do that; -1: this kernel does not count descriptors */
static int almost_full(size_t *rest) {
  static tls_ctx_msg_t m;
  uint8_t in[sizeof(m)];
  int p[2], n = 0;
  const int fds[2] = { 0, 1 };
  if (!child_dgram_pair(p, (int)(sizeof(tls_ctx_msg_t) + 512) * (KARIDNS_TLS_PROFILES_MAX + 1) * 2)) abort();
  while (child_send_fds(p[0], &m, sizeof(m), NULL, 0)) n++;
  int found = -1;
  for (*rest = 1; found < 0 && *rest <= sizeof(m); ++*rest) {
    while (recv(p[1], in, sizeof(in), MSG_DONTWAIT) >= 0) {
    }
    for (int i = 0; i < n - 1; i++) CHECK(child_send_fds(p[0], &m, sizeof(m), NULL, 0));
    if (child_send_fds(p[0], &m, *rest, NULL, 0) && !child_send_fds(p[0], &m, sizeof(m), fds, 2) && child_send_fds(p[0], &m, sizeof(m), NULL, 0)) found = n - 1;
  }
  --*rest;
  close(p[0]);
  close(p[1]);
  return found;
}

static bool g_restarted;
static bool sup_init(tls_sup_t *s, const server_config_t *c, const char *path, char *err, size_t errlen) {
  static run_identity_t id;                /* (not privileged: the test's own user) */
  const child_env_t env = { c, path, &id, NULL, g_restarted };
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  tls_sup_setup(s, &g_tls_srv);
  err[0] = '\0';
  CHECK(child_sup_register(&s->g));
  return child_sup_init_all(&env, err, errlen);
}

static void test_sup(void) {
  static tls_sup_t s;
  char err[KARIDNS_DB_PATH_MAX + 400], conf[3000], cpath[300], st[1024];
#define DOWN_IS(why, detail) (atomic_load(&g_tls_srv.shm->down_why) == (why) && atomic_load(&g_tls_srv.shm->down_detail) == (uint32_t)(detail))
  uint16_t port, used;
  close(listen_tcp(&port));
  put_file("a.crt", g_a.crt);
  put_file("a.key", g_a.key);
  klog_set_hook(hook);
  static const char *const fmt = "tls t { cert-file \"%s/a.crt\"; key-file \"%s/%s\"; };\n"
    "options { listen-on port 5399 { 127.0.0.1; }; listen-on-v6 { none; }; listen-on port %d tls t { 127.0.0.1; }; tls-proxy-path \"%s\"; tls-clients 7; tls-idle-timeout 50; tls-handshake-share 33%%; tcp-initial-timeout 40; tcp-send-buffer 61440; tcp-receive-buffer 45056; };\n";
#define CONF(key, prt, prog) (snprintf(conf, sizeof(conf), fmt, g_dir, g_dir, key, prt, prog), snprintf(cpath, sizeof(cpath), "%s", put_file("t.conf", conf)), load(conf))

  /* without a listener: nothing at all */
  server_config_t *c = load("options { listen-on port 5399 { 127.0.0.1; }; };");
  CHECK(c && sup_init(&s, c, "x", err, sizeof(err)) && !s.g.enabled && child_sup_open_all(err, sizeof(err)));
  child_sup_after_fork_manager();
  child_sup_start_all();
  CHECK(!child_sup_tick_all() && child_sup_wait_ms() == -1 && !child_sup_exited(1, 0) && g_tls_listen_fd[0] == -1 && g_tls_srv.req_fd == -1 && !g_tls_srv.shm);
  tls_format_stats(st, sizeof(st), 0);
  CHECK(strcmp(st, "tls.enabled=0\n") == 0);
  tls_reload_request();
  drop(c);
  /* a refused start says why */
  c = CONF("a.key", port, "/nonexistent/karidns-tls");
  CHECK(c && !sup_init(&s, c, cpath, err, sizeof(err)) && strstr(err, "/nonexistent/karidns-tls"));
  drop(c);
  c = CONF("none.key", port, g_self);
  CHECK(c && !sup_init(&s, c, cpath, err, sizeof(err)) && strstr(err, "tls 't': key-file") && strstr(err, "No such file"));
  drop(c);
  c = CONF("", port, g_self);                                /* (a directory) */
  CHECK(c && !sup_init(&s, c, cpath, err, sizeof(err)) && strstr(err, "not a regular file"));
  drop(c);
  const int busy = listen_tcp(&used);
  c = CONF("a.key", used, g_self);
  CHECK(c && !sup_init(&s, c, cpath, err, sizeof(err)) && strstr(err, "for DNS over TLS: Address already in use") && g_tls_listen_fd[0] == -1);
  /* ... and one that was free at the check and is not when the sockets are made */
  close(busy);
  CHECK(sup_init(&s, c, cpath, err, sizeof(err)));
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(used), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  const int again = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(bind(again, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(again, 1) == 0);
  CHECK(!child_sup_open_all(err, sizeof(err)) && strstr(err, "Address already in use"));
  close(again);
  tls_sup_free(&s);
  drop(c);

  /* the start: the listeners for the Backend, the certificate for karidns-tls */
  c = CONF("a.key", port, g_self);
  CHECK(c && sup_init(&s, c, cpath, err, sizeof(err)) && s.g.enabled && g_tls_listen_fd[0] == -1);
  CHECK(child_sup_open_all(err, sizeof(err)) && g_tls_listen_fd[0] >= 0 && g_tls_listen_fd[1] == -1);
  int nd = 0, ac = 0;
  socklen_t ndl = sizeof(nd), acl = sizeof(ac);
  CHECK(getsockopt(g_tls_listen_fd[0], IPPROTO_TCP, TCP_NODELAY, &nd, &ndl) == 0 && nd != 0);       /* (nobody can set it on an accepted socket) */
  CHECK(getsockopt(g_tls_listen_fd[0], SOL_SOCKET, SO_ACCEPTCONN, &ac, &acl) == 0 && ac != 0);
  struct linger cut = { 0, 77 };
  socklen_t cutl = sizeof(cut);
  CHECK(getsockopt(g_tls_listen_fd[0], SOL_SOCKET, SO_LINGER, &cut, &cutl) == 0 && cut.l_onoff != 0 && cut.l_linger == 0);      /* (a client that is cut leaves nothing in the kernel) */
  int far;
  const int peer = linger_peer(&far);
  CHECK(!linger_send(g_tls_srv.req_fd, linger_sock(6, far)));    /* (a pipe: a Backend that has been taken over sends the manager numbers, and no descriptor) */
  CHECK(!linger_send(g_tls_srv.ctl_fd, linger_sock(6, far)));    /* (one way, from the manager) */
  close(peer);
  const int req = dup(g_tls_srv.req_fd);
  const int ctl = dup(g_tls_srv.ctl_fd), lst = dup(g_tls_listen_fd[0]);
  CHECK(g_tls_max_clients == 7);
  child_sup_after_fork_manager();                            /* closes the Backend's ends: this test has copies of them */
  CHECK(g_tls_listen_fd[0] == -1 && g_tls_srv.req_fd == -1 && g_tls_srv.ctl_fd == -1);
  g_tls_srv.req_fd = req;
  g_tls_srv.ctl_fd = ctl;
  /* (the rights that the Backend's listener gets: a client's socket takes them over) */
  cap_rights_t lr;
  cap_rights_init(&lr, CAP_ACCEPT, CAP_EVENT, CAP_READ, CAP_WRITE, CAP_SHUTDOWN, CAP_GETPEERNAME, CAP_GETSOCKNAME, CAP_GETSOCKOPT);
  CHECK(cap_rights_limit(lst, &lr) == 0);
  CHECK(child_sup_wait_ms() == 1000);
  child_sup_start_all();
  CHECK(s.g.p[0].pid > 0 && (pid_t)atomic_load(&g_tls_srv.shm->pid) == s.g.p[0].pid && s.ctl_theirs == -1);
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) == 1 && logged("CN=a.example.test") && logged("the set is complete, idle 5000 ms, first 4000 ms, handshake 4000 ms, share 33"), 10000));
  CHECK(logged("[TLS] rights 1 1 1 1 1 1 1, more: 0") == 1 && logged("the memory of the link: 1") == 1);
  CHECK(logged("up, listeners 1, max-clients 7, channels 32, nofile 103") == 1 && logged("more than readable") == 0 && logged("tls 't' for 1, set 0:") == 1);
  /* its link: the Backend's part came, and both have the same memory, channel and bell; nothing of it stays in the manager */
  tls_link_t *link = NULL;
  uint32_t epoch = 0;
  CHECK(s.link.mem == -1 && s.link.bell_b == -1 && s.link.bell_t == -1 && s.link.chan[0] == -1 && s.link.chan[1] == -1);
  for (uint32_t i = 0; i < TLS_XFER_CHANNELS; i++) CHECK(s.link.xbell[i] == -1);
  CHECK(tls_link_recv(&g_tls_srv, &link, &epoch) == TLS_CTL_LINK && link && link->epoch == 1);
  if (link) {
    const int cli = socket(AF_INET, SOCK_STREAM, 0), kq = kqueue();
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_storage from;
    socklen_t fl;
    struct kevent ev;
    const struct timespec wait = { 10, 0 };
    char hello[6] = "";
    CHECK(connect(cli, (struct sockaddr *)&to, sizeof(to)) == 0);
    int in = -1;
    CHECK(SUP_UNTIL((in = tls_accept(lst, &from, &fl)) >= 0, 5000));
    /* (tcp-send-buffer, tcp-receive-buffer of the listener; the kernel rounds up to whole segments) */
    int snd = 0, rcv = 0;
    socklen_t ol = sizeof(int);
    CHECK(getsockopt(in, SOL_SOCKET, SO_SNDBUF, &snd, &ol) == 0 && getsockopt(in, SOL_SOCKET, SO_RCVBUF, &rcv, &ol) == 0 && snd >= 61440 && snd < 61440 + 20000 && rcv >= 45056 && rcv < 45056 + 20000);
    if (snd < 61440 || rcv < 45056) printf("  buffers: %d %d\n", snd, rcv);
    EV_SET(&ev, link->fd[TLS_LINK_BELL], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
    CHECK(kevent(kq, &ev, 1, NULL, 0, NULL) == 0);
    const int xkq = kqueue();
    for (int i = 0; i < (int)TLS_XFER_CHANNELS; i++) {
      EV_SET(&ev, link->fd[TLS_LINK_XBELL + i], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, (void *)(uintptr_t)(i + 1));
      CHECK(kevent(xkq, &ev, 1, NULL, 0, NULL) == 0);
    }
    CHECK(tls_pass_socket(link->fd[TLS_LINK_CHAN], &(tls_open_msg_t){ TLS_OPEN_MAGIC, 4, 0, 0, 1234 }, sizeof(tls_open_msg_t), in));
    close(in);
    CHECK(kevent(kq, NULL, 0, &ev, 1, &wait) == 1 && atomic_load(&link->mem->b_wait.v) == 1234);
    struct kevent xe[4];
    CHECK(kevent(xkq, NULL, 0, xe, 4, &wait) == 2 && (uintptr_t)xe[0].udata + (uintptr_t)xe[1].udata == 8 + 32 && ((uintptr_t)xe[0].udata == 8 || (uintptr_t)xe[1].udata == 8));
    close(xkq);
    CHECK(recv(cli, hello, 5, MSG_WAITALL) == 5 && strcmp(hello, "hello") == 0);
    CHECK(SUP_UNTIL(logged("a client: slot 4, listener 0, its socket can make nobody wait: 1, writes: 1") == 1, 5000));
    close(kq);
    close(cli);
  }
  close(lst);
  /* what is limited, and that a forgotten limit cannot slip in: test_child_sup.c; here, that these are the ones of karidns-tls */
  CHECK(s.prog.lim.nproc.v == 0 && s.prog.lim.core.v == 0 && s.prog.lim.as.v == 512u << 20 && s.prog.lim.no_new_privs == CHILD_NNP_ON && !s.prog.lim.sbsize.set);
  CHECK(getpriority(PRIO_PROCESS, s.g.p[0].pid) == getpriority(PRIO_PROCESS, 0) + 10);
  CHECK(s.prog.log_nonblock);              /* (karidns-tls cannot do it itself: test_child_sup.c) */

  /* a reload that the Backend asks for */
  put_file("a.crt", g_b.crt);
  put_file("a.key", g_b.key);
  tls_reload_request();
  tls_reload_request();
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) == 2 && logged("CN=b.example.test"), 10000));
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000));
  /* the number of the set: that of the reload whose configuration it is from, not the one of the answer.  A reload that cannot be read is answered, and what goes on being used,
   * after a new start as well, is not a set of that number */
  CHECK(s.prof[0].m.seq == s.reread.loaded && s.prof[0].m.seq > 0);
  char set[60];
  /* a missing file, a key of another certificate, a configuration that does not parse, one that is gone, one without the listener */
  char kp[300];
  snprintf(kp, sizeof(kp), "%s/a.key", g_dir);
  unlink(kp);
  CHECK(RELOAD() && v64(&g_tls_srv.shm->reload_errors) == 1 && tls_reload_wait(0) == 1);
  put_file("a.key", g_a.key);
  CHECK(RELOAD() && v64(&g_tls_srv.shm->reload_errors) == 2 && tls_reload_wait(0) == 1);
  put_file("a.key", g_b.key);
  put_file("t.conf", "options { nonsense");
  CHECK(RELOAD() && v64(&g_tls_srv.shm->reloads) == 2 && tls_reload_wait(0) == 1);
  unlink(cpath);
  CHECK(RELOAD() && v64(&g_tls_srv.shm->reloads) == 2 && tls_reload_wait(0) == 1);
  CHECK(s.prof[0].m.seq < s.reread.loaded);
  put_file("t.conf", "options { listen-on port 5399 { 127.0.0.1; }; };");
  CHECK(RELOAD() && v64(&g_tls_srv.shm->reloads) == 2 && tls_reload_wait(0) == 0);
  put_file("t.conf", conf);
  CHECK(RELOAD() && v64(&g_tls_srv.shm->reloads) == 3);
  tls_format_stats(st, sizeof(st), 0);
  CHECK(strstr(st, "tls.enabled=1\ntls.running=1\n") && strstr(st, "tls.reloads=3\n") && strstr(st, "tls.starts=1\n"));

  /* a configuration that does not parse, then a new karidns-tls */
  const uint32_t last = s.prof[0].m.seq;
  CHECK(last == s.reread.loaded);
  put_file("t.conf", "options { nonsense");
  CHECK(RELOAD() && s.reread.loaded > last && s.prof[0].m.seq == last);
  /* killed: started again after 1 s, with the certificates */
  g_lines = 0;
  const pid_t was = s.g.p[0].pid;
  kid_kill(&s);
  CHECK(SUP_UNTIL(!s.g.up, 10000) && s.g.restart_pending && atomic_load(&g_tls_srv.shm->pid) == 0 && s.ctl_fd == -1);
  CHECK(tls_link_recv(&g_tls_srv, &(tls_link_t *){ NULL }, &epoch) == TLS_CTL_DOWN && epoch == 1);      /* (the Backend lets its connections go) */
  tls_link_put(link);
  tls_format_stats(st, sizeof(st), 0);
  CHECK(strstr(st, "tls.running=0\n") && strstr(st, "tls.down_why=2\ntls.down_detail=9\n") && KARIDNS_TLS_DOWN_SIGNAL == 2);
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) == 4, 10000) && s.g.p[0].pid != was && v64(&g_tls_srv.shm->starts) == 2);
  snprintf(set, sizeof(set), "tls 't' for 1, set %u: ", last);
  CHECK(SUP_UNTIL(logged(set) == 1, 10000) && logged(", set ") == 1);
  /* a new link for the new process.  The Backend says that it broke the rules: killed, with the reason in the log; a word about another link does nothing, and one with nonsense neither */
  link = NULL;
  CHECK(tls_link_recv(&g_tls_srv, &link, &epoch) == TLS_CTL_LINK && link && link->epoch == 2 && atomic_load(&link->mem->b_wait.v) == 0);
  tls_link_put(link);
  g_lines = 0;
  tls_link_bad(&g_tls_srv, 1, TLS_BAD_SLOT);
  const tls_req_msg_t odd = { 77, 2, 1 };
  CHECK(write(g_tls_srv.req_fd, &odd, sizeof(odd)) == sizeof(odd));
  CHECK(!SUP_UNTIL(!s.g.up, 300));
  tls_link_bad(&g_tls_srv, 2, TLS_BAD_SLOT);
  tls_link_bad(&g_tls_srv, 2, TLS_BAD_SLOT);
  CHECK(SUP_UNTIL(!s.g.up, 10000) && logged("it broke the rules of its link to the server (") == 1 && logged(tls_broken_text(TLS_BAD_SLOT)) == 1 && DOWN_IS(KARIDNS_TLS_DOWN_BROKEN, TLS_BAD_SLOT));
  tls_link_bad(&g_tls_srv, 2, (tls_broken_t)99999);      /* (it is gone) */
  s.g.restart_at_ms = 0;
  unsigned long long r1 = v64(&g_tls_srv.shm->reloads);
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) > r1, 10000));
  /* the Backend could not take the link, and does not know its number: the present one is meant.  Nobody broke a rule, and the log does not say so */
  g_lines = 0;
  tls_link_bad(&g_tls_srv, 0, TLS_LINK_LOST);
  CHECK(SUP_UNTIL(!s.g.up, 10000) && logged("karidns-tls is stopped: the server could not take its end of the link") == 1 && logged("broke the rules") == 0 && DOWN_IS(KARIDNS_TLS_DOWN_LOST, TLS_LINK_LOST));
  tls_link_bad(&g_tls_srv, 0, TLS_LINK_LOST);
  s.g.restart_at_ms = 0;
  r1 = v64(&g_tls_srv.shm->reloads);
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) > r1, 10000) && s.epoch == 4);
  /* it stood still, or (TLS_BAD_SILENT) it lived and did not do what it must; then it ended by itself; then it cannot even be started.  A new start does not forget the reason */
  static const tls_broken_t slow[] = { TLS_BAD_STILL, TLS_BAD_STUCK, TLS_BAD_SILENT };
  for (size_t i = 0; i < 3; i++) {
    tls_link_bad(&g_tls_srv, 0, slow[i]);
    const uint32_t down = slow[i] == TLS_BAD_SILENT ? KARIDNS_TLS_DOWN_BROKEN : KARIDNS_TLS_DOWN_STILL;
    CHECK(SUP_UNTIL(!s.g.up, 10000) && DOWN_IS(down, slow[i]));
    s.g.restart_at_ms = 0;
    r1 = v64(&g_tls_srv.shm->reloads);
    CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) > r1, 10000) && DOWN_IS(down, slow[i]));
  }
  kill(s.g.p[0].pid, SIGTERM);
  CHECK(SUP_UNTIL(!s.g.up, 10000) && DOWN_IS(KARIDNS_TLS_DOWN_EXIT, 0));
  char prog[PATH_MAX];
  snprintf(prog, sizeof(prog), "%s", s.g.path[0]);
  snprintf(s.g.path[0], sizeof(s.g.path[0]), "%s/none", g_dir);
  s.g.restart_at_ms = 0;
  CHECK(SUP_UNTIL(DOWN_IS(KARIDNS_TLS_DOWN_CANNOT_START, 0), 10000) && s.g.restart_pending);
  g_lines = 0;
  snprintf(s.g.path[0], sizeof(s.g.path[0]), "%s", prog);
  s.g.restart_at_ms = 0;
  r1 = v64(&g_tls_srv.shm->reloads);
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) > r1, 10000) && !s.g.no_start && s.epoch == 8);
  /* its end is owed until the socket to the Backend has room: nothing is lost, and the manager does not wait */
  uint32_t last_link = 0;
  while (tls_link_recv(&g_tls_srv, &link, &epoch) > 0) last_link = epoch;
  CHECK(last_link == 7);
  const tls_ctl_msg_t junk = { 0, 0, 0, 0 };
  while (child_send_fds(s.be_fd, &junk, sizeof(junk), NULL, 0)) {
  }
  kid_kill(&s);
  CHECK(SUP_UNTIL(!s.g.up, 10000) && s.down_owed == 8);
  while (tls_link_recv(&g_tls_srv, &link, &epoch) == 0) {
  }
  epoch = 0;
  CHECK(SUP_UNTIL(s.down_owed == 0, 5000) && tls_link_recv(&g_tls_srv, &link, &epoch) == TLS_CTL_DOWN && epoch == 8);
  s.g.restart_at_ms = 0;
  const unsigned long long r2 = v64(&g_tls_srv.shm->reloads);
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) > r2, 10000));
  put_file("t.conf", conf);
  /* karidns-tls is started again while a reload waits for its second: it gets the files of the configuration before, and that is not the answer to the reload */
  CHECK(RELOAD());
  tls_reload_request();
  kid_kill(&s);
  CHECK(SUP_UNTIL((s.reread.read_ms = dns_mono_ms(), !s.g.up), 10000));
  s.g.restart_at_ms = 0;
  const unsigned long long l0 = v64(&g_tls_srv.shm->reloads);
  while (tls_link_recv(&g_tls_srv, &link, &epoch) != -1) {
  }
  CHECK(SUP_UNTIL((s.reread.read_ms = dns_mono_ms(), v64(&g_tls_srv.shm->reloads) > l0), 10000) && !SUP_UNTIL((s.reread.read_ms = dns_mono_ms(), false), 200));
  CHECK(s.reread.wanted && tls_reload_wait(0) == -1);
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000) && !s.reread.wanted && v64(&g_tls_srv.shm->reloads) > l0 + 1);
  /* a Backend that asks without end (a taken-over one): the manager reads its file once a second */
  unsigned long long n0 = v64(&g_tls_srv.shm->reloads);
  const int64_t f0 = ms_now();
  CHECK(!SUP_UNTIL((tls_reload_request(), false), 2500));
  const unsigned long long done = v64(&g_tls_srv.shm->reloads) - n0;
  CHECK(done >= 1 && done <= 1 + (unsigned long long)(ms_now() - f0) / 1000);
  CHECK(SUP_UNTIL(!s.reread.wanted && tls_reload_wait(0) == 0, 10000));
  /* a request that is lost on its way: the Backend says it again.  One that was read is not read again, however often it is said while karidns-tls has not answered (it does not run) */
  tls_req_msg_t lost[64];
  tls_reload_request();
  CHECK(read(s.req_fd, lost, sizeof(lost)) == sizeof(lost[0]) && !SUP_UNTIL(tls_reload_wait(0) != -1, 1500));
  tls_reload_again();
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000));
  kid_kill(&s);
  CHECK(SUP_UNTIL(!s.g.up, 10000));
  s.g.restart_at_ms = INT64_MAX;
  const uint32_t asked = tls_reload_request();
  CHECK(SUP_UNTIL(s.reread.loaded == asked, 10000));
  const int64_t read_at = s.reread.read_ms;
  CHECK(!SUP_UNTIL((tls_reload_again(), s.reread.read_ms != read_at), 2500) && !s.reread.wanted);
  s.g.restart_at_ms = 0;
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000) && s.prof[0].m.seq == asked && s.reread.read_ms == read_at);
  /* karidns-tls takes nothing for a while: the set waits here, is sent again, and the file (which is no good by then) is not read again */
  tls_ctx_msg_t none;
  memset(&none, 0, sizeof(none));
  const pid_t slow_kid = s.g.p[0].pid;
  g_lines = 0;
  CHECK(test_stop(slow_kid));
  while (child_send_fds(s.ctl_fd, &none, sizeof(none), NULL, 0)) {
  }
  const uint32_t late = tls_reload_request();
  CHECK(SUP_UNTIL(s.again, 10000) && s.reread.loaded == late);
  put_file("t.conf", "options { nonsense");
  CHECK(!SUP_UNTIL(!s.again, 2300) && logged("cannot be handed to karidns-tls") == 1 && tls_reload_wait(0) == -1);
  kill(slow_kid, SIGCONT);
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000) && !s.again && s.prof[0].m.seq == late && s.g.p[0].pid == slow_kid);
  put_file("t.conf", conf);
  /* ... it takes a message without descriptors, but not the certificate before that: this is not the end of the set, or the reload would be answered and nobody would send the certificate again */
  size_t rest = 0;
  const int full = almost_full(&rest);
  CHECK(full > 0);
  CHECK(test_stop(slow_kid));
  for (int i = 0; i < full; i++) CHECK(child_send_fds(s.ctl_fd, &none, sizeof(none), NULL, 0));
  CHECK(child_send_fds(s.ctl_fd, &none, rest, NULL, 0));
  const uint32_t part = tls_reload_request();
  CHECK(SUP_UNTIL(s.reread.loaded == part, 10000) && s.again);
  kill(slow_kid, SIGCONT);
  snprintf(set, sizeof(set), "for 1, set %u: ", part);
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000) && SUP_UNTIL(logged(set) == 1, 5000) && !s.again && s.g.p[0].pid == slow_kid);
  /* ... and a second reload comes that cannot be read: what waits is still sent (new contents under the old names), and a file that is not there is said once and not at each try */
  put_file("a.crt", g_a.crt);
  put_file("a.key", g_a.key);
  g_lines = 0;
  CHECK(test_stop(slow_kid));
  while (child_send_fds(s.ctl_fd, &none, sizeof(none), NULL, 0)) {
  }
  const uint32_t first = tls_reload_request();
  CHECK(SUP_UNTIL(s.again && s.reread.loaded == first, 10000));
  put_file("t.conf", "options { nonsense");
  const uint32_t second = tls_reload_request();
  CHECK(SUP_UNTIL(s.reread.loaded == second, 10000) && s.again);
  kill(slow_kid, SIGCONT);
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 1, 10000) && SUP_UNTIL(logged("CN=a.example.test") == 1, 5000) && !s.again);
  put_file("t.conf", conf);
  unlink(kp);
  g_lines = 0;
  const unsigned long long miss = v64(&g_tls_srv.shm->reload_errors);
  CHECK(test_stop(slow_kid));
  while (child_send_fds(s.ctl_fd, &none, sizeof(none), NULL, 0)) {
  }
  tls_reload_request();
  CHECK(SUP_UNTIL(s.again, 10000) && !SUP_UNTIL(false, 3300) && s.again && logged("a.key': No such file") == 1 && v64(&g_tls_srv.shm->reload_errors) == miss + 1);
  kill(slow_kid, SIGCONT);
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 1, 10000) && !s.again);
  put_file("a.crt", g_b.crt);
  put_file("a.key", g_b.key);
  /* ... and when it is killed meanwhile, the next one gets them by its start */
  CHECK(test_stop(slow_kid));
  while (child_send_fds(s.ctl_fd, &none, sizeof(none), NULL, 0)) {
  }
  tls_reload_request();
  CHECK(SUP_UNTIL(s.again, 10000));
  kid_kill(&s);
  CHECK(SUP_UNTIL(!s.g.up, 10000) && !s.again);
  s.g.restart_at_ms = 0;
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000));
  while (tls_link_recv(&g_tls_srv, &link, &epoch) != -1) {
  }
  /* karidns-tls ends while the files are no good: TLS is down, and comes back by itself when they are repaired */
  s.retry_every_ms = 1500;
  put_file("a.key", g_a.key);
  kid_kill(&s);
  CHECK(SUP_UNTIL(!s.g.up, 10000));
  s.g.restart_at_ms = 0;
  CHECK(SUP_UNTIL(s.down == 1, 10000) && logged("has no usable certificate") == 1 && atomic_load(&g_tls_srv.shm->listeners_down) == 1);
  tls_format_stats(st, sizeof(st), 0);
  CHECK(strstr(st, "tls.listeners_down=1\n"));
  const unsigned long long e0 = v64(&g_tls_srv.shm->reload_errors);
  const int64_t e1 = ms_now();
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reload_errors) > e0, 10000) && v64(&g_tls_srv.shm->reload_errors) <= e0 + 1 + (unsigned long long)(ms_now() - e1) / 1500);      /* (tried again, not in a loop) */
  put_file("a.key", g_b.key);
  CHECK(SUP_UNTIL(s.down == 0, 10000) && logged("has a certificate again") == 1);

  /* a process that is not the manager keeps nothing; the Backend its own ends */
  fflush(stdout);
  for (int role = CHILD_ROLE_BACKEND; role <= CHILD_ROLE_BROKER; role++) {
    const pid_t p = test_fork();
    if (p == 0) {
      child_sup_close_in_child((child_role_t)role);
      cap_rights_t w, have;
      if (role == CHILD_ROLE_BACKEND && (cap_rights_get(g_tls_srv.req_fd, &have) != 0 || !cap_rights_contains(cap_rights_init(&w, CAP_WRITE), &have))) _exit(2);
      if (role == CHILD_ROLE_BACKEND && (cap_rights_get(g_tls_srv.ctl_fd, &have) != 0 || !cap_rights_contains(cap_rights_init(&w, CAP_RECV, CAP_EVENT), &have))) _exit(3);
      const bool mine = s.shm_fd == -1 && s.req_fd == -1 && s.ctl_fd == -1 && s.be_fd == -1 && s.g.p[0].log_fd == -1;
      _exit(mine && (role == CHILD_ROLE_BACKEND ? fcntl(g_tls_srv.req_fd, F_GETFD) >= 0 : g_tls_srv.req_fd == -1 && g_tls_srv.ctl_fd == -1) ? 0 : 1);
    }
    int w = -1;
    CHECK(waitpid(p, &w, 0) == p && w == 0);
  }
  /* the Backend closes its end: the manager does too, and does not read an end of file in every turn */
  const int64_t c0 = ms_now();
  close(g_tls_srv.req_fd);
  close(g_tls_srv.ctl_fd);
  g_tls_srv.req_fd = g_tls_srv.ctl_fd = -1;
  CHECK(SUP_UNTIL(s.req_fd == -1, 10000) && ms_now() - c0 < 5000 && child_group_running(&s.g));
  /* the start that finds no program: another wait; nothing of it stays open */
  child_group_kill(&s.g, NULL);
  CHECK(SUP_UNTIL(!s.g.up, 10000));
  snprintf(s.g.path[0], sizeof(s.g.path[0]), "/nonexistent/karidns-tls");
  s.g.restart_at_ms = 0;
  child_sup_tick_all();
  CHECK(!s.g.up && s.g.restart_pending && s.ctl_fd == -1 && s.ctl_theirs == -1 && logged("karidns-tls is not started: ") == 1);
  CHECK(logged("3 [Manager] (tls.proxy.unusable) karidns-tls is not started: ") == 1 && logged("3 [Manager] (tls.proxy.stopped) karidns-tls (pid ") >= 1 && logged("2 [TLS] (tls.cert.none) ") == 1);
  child_sup_signal_all(SIGTERM);
  CHECK(child_sup_all_gone());
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  tls_sup_free(&s);
  CHECK(!g_tls_srv.shm && g_tls_srv.req_fd == -1);
  drop(c);
  klog_set_hook(NULL);
}

/* setsockopt() as listener_open() calls it: the option is the default of the system already, so its value says nothing.  (Not in a sanitizer build: its runtime has one itself) */
#if !defined(SANITIZER_BUILD)
#define HOOK_V6ONLY 1
#include <dlfcn.h>
static int g_v6only;
int setsockopt(int fd, int level, int name, const void *v, socklen_t n) {
  static int (*real)(int, int, int, const void *, socklen_t);
  if (!real) real = (int (*)(int, int, int, const void *, socklen_t))dlsym(RTLD_NEXT, "setsockopt");
  if (level == IPPROTO_IPV6 && name == IPV6_V6ONLY && n == sizeof(int) && *(const int *)v == 1) g_v6only++;
  return real(fd, level, name, v, n);
}
#endif

/* The manager after the fork of a Backend that takes nothing: its end of the pair is open */
static void fork_done(void) {
  static int backend = -1;
  if (backend >= 0) close(backend);
  backend = dup(g_tls_srv.ctl_fd);
  child_sup_after_fork_manager();
}

/* Before the first start karidns-tls says whether the certificates can be used, as BIND refuses to start with one that cannot; a server that crashed and starts again comes up with any */
static void test_sup_check(void) {
  static tls_sup_t s;
  static const struct { const char *conf, *want; } t[] = {
    { "tls t { cert-file \"%1$s/a.crt\"; key-file \"%1$s/a.key\"; }; options { listen-on port %2$d tls t { 127.0.0.1; }; listen-on { none; }; tls-proxy-path \"%3$s\"; };", NULL },
    { "tls t { cert-file \"%1$s/a.crt\"; key-file \"%1$s/b.key\"; }; options { listen-on port %2$d tls t { 127.0.0.1; }; tls-proxy-path \"%3$s\"; };", "tls 't': the private key does not belong" },
    { "tls t { cert-file \"%1$s/junk\"; key-file \"%1$s/b.key\"; }; options { listen-on port %2$d tls t { 127.0.0.1; }; tls-proxy-path \"%3$s\"; };", "tls 't': cert-file has no usable certificate" },
    { "tls t { cert-file \"%1$s/a.crt\"; key-file \"%1$s/a.key\"; ca-file \"%1$s/junk\"; }; options { listen-on port %2$d tls t { 127.0.0.1; }; tls-proxy-path \"%3$s\"; };", "tls 't': ca-file" },
    { "tls t { cert-file \"%1$s/a.crt\"; key-file \"%1$s/a.key\"; ciphers \"NOSUCH\"; }; options { listen-on port %2$d tls t { 127.0.0.1; }; tls-proxy-path \"%3$s\"; };", "tls 't': 'ciphers' is not" },
    /* statements that no listener uses: their ciphers count, their files do not; with and without a listener for another one */
    { "tls t { cert-file \"%1$s/a.crt\"; key-file \"%1$s/a.key\"; }; tls u { cipher-suites \"NOSUCH\"; }; options { listen-on port %2$d tls t { 127.0.0.1; }; tls-proxy-path \"%3$s\"; };", "tls 'u': 'cipher-suites'" },
    { "tls u { ciphers \"NOSUCH\"; }; options { listen-on { 127.0.0.1; }; tls-proxy-path \"%3$s\"; };", "tls 'u': 'ciphers' is not" },
    { "tls u { cert-file \"%1$s/junk\"; key-file \"%1$s/none\"; ciphers \"HIGH\"; }; options { listen-on { 127.0.0.1; }; tls-proxy-path \"%3$s\"; };", NULL },
    { "tls u { ciphers \"NOSUCH\"; }; options { listen-on { 127.0.0.1; }; tls-proxy-path \"/nonexistent/karidns-tls\"; };", NULL },
    { "tls t { cert-file \"%1$s/a.crt\"; key-file \"%1$s/a.key\"; }; options { listen-on port %2$d tls t { 127.0.0.1; }; tls-proxy-path \"/nonexistent/karidns-tls\"; };", "/nonexistent/karidns-tls" },
    { "tls dies { cert-file \"%1$s/a.crt\"; key-file \"%1$s/a.key\"; }; options { listen-on port %2$d tls dies { 127.0.0.1; }; tls-proxy-path \"%3$s\"; };", "cannot check the certificates: it was killed by signal 6" },
  };
  char err[KARIDNS_DB_PATH_MAX + 400], conf[3000], cpath[300];
  uint16_t port;
  close(listen_tcp(&port));
  put_file("a.crt", g_a.crt);
  put_file("a.key", g_a.key);
  put_file("b.key", g_b.key);
  put_file("junk", "no PEM\n");
  klog_set_hook(hook);
  const int before = open_fds();
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wformat-nonliteral"
    snprintf(conf, sizeof(conf), t[i].conf, g_dir, (int)port, g_self);
#pragma clang diagnostic pop
    snprintf(cpath, sizeof(cpath), "%s", put_file("k.conf", conf));
    for (int again = 0; again < 2; again++) {      /* the first start, and one after a crash */
      server_config_t *const c = load(conf);
      g_restarted = again;
      const bool ok = c && sup_init(&s, c, cpath, err, sizeof(err)), want = again || !t[i].want;
      CHECK(ok == want && (ok || strstr(err, t[i].want)));
      if (ok != want || (!ok && !strstr(err, t[i].want))) printf("  case %zu (%d): %d, %s\n", i, again, ok, err);
      tls_sup_free(&s);
      drop(c);
    }
    g_restarted = false;
  }
  CHECK(open_fds() == before && waitpid(-1, NULL, WNOHANG) == -1);
  klog_set_hook(NULL);
}

/* A server that restart-on-crash starts again: UDP and TCP do not wait for DNS over TLS.  A listener that cannot be opened is tried again and comes to the Backend; without the memory or the pipe for
 * the Backend there is no DNS over TLS until the next start.  A first start is refused for each of these (test_sup()), and so is a server that has no plain listener */
static void test_sup_restarted(void) {
  static tls_sup_t s;
  char err[KARIDNS_DB_PATH_MAX + 400], conf[3000], cpath[300], st[1024];
  uint16_t p1, p2;
  const int busy = listen_tcp(&p1), l2 = listen_tcp(&p2);
  close(l2);
  put_file("a.crt", g_a.crt);
  put_file("a.key", g_a.key);
  klog_set_hook(hook);
  g_restarted = true;
  static const char *const fmt = "tls t { cert-file \"%s/a.crt\"; key-file \"%s/a.key\"; };\noptions { listen-on port 5399 { %s; }; listen-on-v6 { none; }; listen-on port %d tls t { 127.0.0.1; };%s"
                                 " tls-proxy-path \"%s\"; tcp-send-buffer 61440; tcp-receive-buffer 45056; };\n";
  char second[100];
  snprintf(second, sizeof(second), " listen-on port %d tls t { 127.0.0.1; };", (int)p2);
  snprintf(conf, sizeof(conf), fmt, g_dir, g_dir, "127.0.0.1", (int)p1, second, g_self);
  snprintf(cpath, sizeof(cpath), "%s", put_file("r.conf", conf));
  const int before = open_fds();
  server_config_t *c = load(conf);
  g_lines = 0;
  CHECK(c && sup_init(&s, c, cpath, err, sizeof(err)) && s.g.enabled && child_sup_open_all(err, sizeof(err)));
  if (!s.g.enabled || s.nlisten != 2) {
    printf("  %s\n", err);
    g_restarted = false;
    return;
  }
  CHECK(g_tls_listen_fd[0] == -1 && g_tls_listen_fd[1] >= 0 && s.closed == 1 && g_tls_srv.may_miss && !g_tls_srv.off);
  CHECK(logged("2 [TLS] (tls.listener.closed) the server is back after the crash, but the listener 127.0.0.1#") == 1 && logged("Address already in use") == 1);
  tls_format_stats(st, sizeof(st), 0);
  CHECK(strstr(st, "tls.enabled=1\n") && strstr(st, "tls.listeners_closed=1\n"));
  /* (this process is both: the Backend keeps its copies of what the manager closes) */
  const int req = dup(g_tls_srv.req_fd), ctl = dup(g_tls_srv.ctl_fd), lst = dup(g_tls_listen_fd[1]);
  child_sup_after_fork_manager();
  g_tls_srv.req_fd = req;
  g_tls_srv.ctl_fd = ctl;
  g_tls_listen_fd[1] = lst;
  s.closed_every_ms = 100;
  child_sup_start_all();
  tls_link_t *link = NULL;
  uint32_t epoch = 9;
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) == 1, 10000) && tls_link_recv(&g_tls_srv, &link, &epoch) == TLS_CTL_LINK);
  if (link) tls_link_put(link);
  int r = -1;
  CHECK(!SUP_UNTIL((r = tls_link_recv(&g_tls_srv, &link, &epoch)) != -1, 400) && s.closed == 1);      /* (the other program is still there) */
  close(busy);
  CHECK(SUP_UNTIL((r = tls_link_recv(&g_tls_srv, &link, &epoch)) != -1, 10000) && r == TLS_CTL_LISTENER && epoch == 0 && g_tls_listen_fd[0] >= 0);
  CHECK(SUP_UNTIL(s.closed == 0, 10000) && logged("5 [TLS] the listener 127.0.0.1#") == 1 && logged("is open again") == 1);
  tls_format_stats(st, sizeof(st), 0);
  CHECK(strstr(st, "tls.listeners_closed=0\n"));
  /* it is one like the others: its buffers, its rights, and clients */
  if (g_tls_listen_fd[0] >= 0) {
    int snd = 0, rcv = 0;
    socklen_t sl = sizeof(int);
    cap_rights_t have, w;
    CHECK(getsockopt(g_tls_listen_fd[0], SOL_SOCKET, SO_SNDBUF, &snd, &sl) == 0 && getsockopt(g_tls_listen_fd[0], SOL_SOCKET, SO_RCVBUF, &rcv, &sl) == 0 && snd >= 61440 && rcv >= 45056);
    CHECK(cap_rights_get(g_tls_listen_fd[0], &have) == 0 && cap_rights_contains(&have, cap_rights_init(&w, CAP_ACCEPT, CAP_EVENT)) && !cap_rights_contains(&have, cap_rights_init(&w, CAP_SETSOCKOPT)) &&
          !cap_rights_contains(&have, cap_rights_init(&w, CAP_FCNTL)));
    const int cl = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    const struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(p1), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_storage from;
    socklen_t fl;
    int in = -1;
    CHECK(connect(cl, (const struct sockaddr *)&to, sizeof(to)) == 0 && SUP_UNTIL((in = tls_accept(g_tls_listen_fd[0], &from, &fl)) >= 0, 5000));
    close(in);
    close(cl);
  }
  CHECK(!SUP_UNTIL(tls_link_recv(&g_tls_srv, &link, &epoch) != -1, 300));      /* (once) */
  /* a second one for a place that is taken, and one for a place that there is not, are messages that cannot be used */
  const int have0 = g_tls_listen_fd[0];
  for (uint32_t place = 0; place <= KARIDNS_TLS_LISTEN_MAX; place += KARIDNS_TLS_LISTEN_MAX) {
    const tls_ctl_msg_t m = { TLS_CTL_MAGIC, TLS_CTL_LISTENER, place, 0 };
    const int n0 = open_fds();
    CHECK(child_send_fds(s.be_fd, &m, sizeof(m), &lst, 1) && tls_link_recv(&g_tls_srv, &link, &epoch) == 0 && g_tls_listen_fd[0] == have0 && open_fds() == n0);
  }
  /* nobody serves them in the Backend: none is opened any more */
  s.closed = 2;
  g_lines = 0;
  tls_off(&g_tls_srv, "the test wants it");
  CHECK(SUP_UNTIL(s.closed == 0, 10000) && g_tls_srv.off && g_tls_listen_fd[0] == -1 && g_tls_listen_fd[1] == -1 && logged("2 [TLS] (tls.off) the server runs without DNS over TLS after the crash: the test wants it.") == 1);
  tls_format_stats(st, sizeof(st), 0);
  CHECK(strcmp(st, "tls.enabled=0\ntls.off=1\n") == 0);
  child_sup_signal_all(SIGKILL);
  int ws;
  pid_t w;
  while ((w = waitpid(-1, &ws, 0)) > 0) child_sup_collected(w);
  tls_sup_free(&s);
  drop(c);
  CHECK(open_fds() == before - 1);         /* (busy) */

  /* no descriptor for the counters */
  for (int plain = 1; plain >= 0; plain--) {
    snprintf(conf, sizeof(conf), fmt, g_dir, g_dir, plain ? "127.0.0.1" : "none", (int)p1, "", g_self);
    c = load(conf);
    g_lines = 0;
    CHECK(c && sup_init(&s, c, cpath, err, sizeof(err)) && s.g.enabled);
    const int n0 = open_fds();
    struct rlimit lim, few;
    CHECK(getrlimit(RLIMIT_NOFILE, &lim) == 0);
    few = lim;
    const int next = fcntl(0, F_DUPFD_CLOEXEC, 0);
    close(next);
    few.rlim_cur = (rlim_t)next + 1;       /* (one more: the listener) */
    CHECK(setrlimit(RLIMIT_NOFILE, &few) == 0);
    const bool ok = child_sup_open_all(err, sizeof(err));
    CHECK(setrlimit(RLIMIT_NOFILE, &lim) == 0);
    CHECK(ok == (plain == 1) && g_tls_srv.off == ok && logged("(tls.off)") == ok);
    if (ok) {
      CHECK(logged("cannot make the counters of karidns-tls: Too many open files") == 1);
      CHECK(!s.g.enabled && !g_tls_srv.shm && g_tls_srv.req_fd == -1 && g_tls_srv.ctl_fd == -1 && g_tls_listen_fd[0] == -1 && open_fds() == n0);
      child_sup_after_fork_manager();
      child_sup_start_all();
      CHECK(!child_sup_tick_all() && child_sup_wait_ms() == -1);
    }
    tls_sup_free(&s);
    drop(c);
  }
  g_restarted = false;
  /* (and the next start knows nothing of it) */
  snprintf(conf, sizeof(conf), fmt, g_dir, g_dir, "127.0.0.1", (int)p1, "", g_self);
  c = load(conf);
  CHECK(c && sup_init(&s, c, cpath, err, sizeof(err)) && !g_tls_srv.off && !g_tls_srv.may_miss);
  tls_sup_free(&s);
  drop(c);
  klog_set_hook(NULL);
}

/* The CAs of the system from their directory: files and links with the names that OpenSSL looks for, the certificates alone, and nothing that stops or floods the manager */
extern const char *g_tls_test_ca[2];
static char g_ca_dir[300];
static void test_system_cas(void) {
  char p[400], cert[300], text[4200];
  const char *why;
  size_t n = 0;
  snprintf(cert, sizeof(cert), "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
  CHECK(!tls_sysca_read("/nonexistent", &n, &why) && strcmp(why, "No such file or directory") == 0);
  snprintf(g_ca_dir, sizeof(g_ca_dir), "%s/cas", g_dir);
  CHECK(mkdir(g_ca_dir, 0755) == 0 && !tls_sysca_read(g_ca_dir, &n, &why) && strcmp(why, "there is no certificate in it") == 0);
  put_file("cas/README", cert);            /* other names */
  put_file("cas/0123456.0", cert);
  put_file("cas/01234567.r0", cert);
  put_file("cas/01234567.", cert);
  put_file("cas/ABCDEF01.0", cert);
  put_file("cas/0123456789.0", cert);
  put_file("cas/11111111.0", "no certificate\n");
  put_file("cas/22222222.0", "-----BEGIN CERTIFICATE-----\nAAAA\n");
  snprintf(p, sizeof(p), "%s/33333333.0", g_ca_dir);
  CHECK(mkfifo(p, 0600) == 0);
  snprintf(p, sizeof(p), "%s/44444444.0", g_ca_dir);
  CHECK(symlink("/nonexistent", p) == 0);
  snprintf(p, sizeof(p), "%s/55555555.0", g_ca_dir);
  CHECK(mkdir(p, 0755) == 0);
  CHECK(!tls_sysca_read(g_ca_dir, &n, &why));
  snprintf(text, sizeof(text), "Certificate:\n  what is written before it\n%s", cert);
  put_file("cas/0a1b2c3d.0", text);
  snprintf(p, sizeof(p), "%s/0a1b2c3d.17", g_ca_dir);
  CHECK(symlink("../cas/README", p) == 0);
  char *t = tls_sysca_read(g_ca_dir, &n, &why);
  snprintf(text, sizeof(text), "%s%s", cert, cert);
  CHECK(t && n == strlen(text) && strcmp(t, text) == 0);
  free(t);
  /* too much: one file, all of them, their number */
  char *const big = malloc(70001);
  memset(big, 'A', 70000);
  big[70000] = '\0';
  memcpy(big, "-----BEGIN CERTIFICATE-----\n", 28);
  memcpy(big + 70000 - 26, "\n-----END CERTIFICATE-----", 26);
  put_file("cas/66666666.0", big);
  CHECK((t = tls_sysca_read(g_ca_dir, &n, &why)) != NULL && n == strlen(text));
  free(t);
  memcpy(big + 60000 - 26, "\n-----END CERTIFICATE-----", 27);
  for (int i = 0; i < 18; i++) {
    snprintf(p, sizeof(p), "cas/66666666.%d", i);
    put_file(p, big);
  }
  CHECK(!tls_sysca_read(g_ca_dir, &n, &why) && strcmp(why, "its certificates are more than 1 MB") == 0);
  free(big);
  for (int i = 0; i < 1000; i++) {
    snprintf(p, sizeof(p), "cas/66666666.%d", i);
    put_file(p, "");
  }
  CHECK(!tls_sysca_read(g_ca_dir, &n, &why) && strcmp(why, "there are more than 1000 files in it") == 0);
  for (int i = 0; i < 1000; i++) {
    snprintf(p, sizeof(p), "%s/66666666.%d", g_ca_dir, i);
    unlink(p);
  }
}

/* karidns-tls --role client: which statements it gets, with which files and with what is to be checked; it is no reason to refuse a start, and it has its own link, counters and end */
static void test_sup_client(void) {
  static tls_sup_t s, srv;
  static run_identity_t id;
  char err[KARIDNS_DB_PATH_MAX + 400], conf[3000], cpath[300], ca2[300];
  g_tls_test_ca[0] = "/nonexistent/cert.pem";
  g_tls_test_ca[1] = "/nonexistent/certs";
  put_file("a.crt", g_a.crt);
  put_file("a.key", g_a.key);
  put_file("ca.crt", g_ca.crt);
  snprintf(ca2, sizeof(ca2), "%s/later.crt", g_dir);
  klog_set_hook(hook);
  g_lines = 0;
  g_restarted = false;
  snprintf(conf, sizeof(conf), "tls name { ca-file \"%s/ca.crt\"; remote-hostname \"p.example.test\"; };\ntls unused { ca-file \"/nonexistent\"; };\ntls addr { ca-file \"%s/ca.crt\"; };\n"
           "tls sys { remote-hostname \"p.example.test\"; };\ntls mtls { cert-file \"%s/a.crt\"; key-file \"%s/a.key\"; ca-file \"%s/ca.crt\"; remote-hostname \"p.example.test\"; };\n"
           "tls open { cert-file \"%s/a.crt\"; key-file \"%s/a.key\"; };\ntls later { ca-file \"%s\"; };\ntls bad { ca-file \"%s/ca.crt\"; };\n"
           "options { listen-on port 5399 { 127.0.0.1; }; also-notify { 192.0.2.1; 192.0.2.2; 192.0.2.3; 192.0.2.4; }; tls-proxy-path \"%s\"; };\n"
           "zone \"a.test\" { type primary; file \"a\"; also-notify { 192.0.2.5; }; };\nview \"v\" { also-notify { 192.0.2.6; }; };\nzone \"b.test\" { type secondary; file \"b\"; primaries { 192.0.2.7; 192.0.2.8; 192.0.2.9; }; };\n",
           g_dir, g_dir, g_dir, g_dir, g_dir, g_dir, g_dir, ca2, g_dir, g_self);
  /* (zones outside of a view beside a view are an error: the view is left out) */
  char *const v = strstr(conf, "view \"v\""), *const e = strstr(conf, "zone \"b.test\"");
  if (!v || !e) abort();
  memmove(v, e, strlen(e) + 1);
  snprintf(cpath, sizeof(cpath), "%s", put_file("c.conf", conf));
  server_config_t *c = load(conf);
  CHECK(c != NULL);
  if (!c) return;
  const child_env_t env = { c, cpath, &id, NULL, false };
  bool any = true;
  CHECK(tls_peer_profiles(c, &any) == 0 && !any);
  /* without a `tls` at a peer: nothing */
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  tls_sup_setup(&s, &g_tls_cli);
  CHECK(child_sup_register(&s.g) && child_sup_init_all(&env, err, sizeof(err)) && !s.g.enabled);
  /* (the parser does not take the word yet) */
#define VIA(t, n) ((t).via.way = PEER_TLS, snprintf((t).via.tls, sizeof((t).via.tls), "%s", (n)))
  VIA(c->also_notify[0], "NAME");            /* (the names of BIND's statements do not know upper case) */
  CHECK(tls_peer_profiles(c, &any) == 1 && any);
  VIA(c->also_notify[0], "ephemeral");
  CHECK(tls_peer_profiles(c, &any) == 0 && any);
  VIA(c->also_notify[1], "name");
  VIA(c->also_notify[2], "addr");
  VIA(c->also_notify[3], "sys");
  const view_config_t *vw;
  zone_config_t *z;
  int zones = 0;
  CONFIG_FOR_EACH_ZONE(c, vw, z) {
    if (zext(z)->also_notify_count == 1) zones += VIA(((zone_ext_t *)(uintptr_t)zext(z))->also_notify[0], "mtls") > 0;
    for (int i = 0; i < zext(z)->masters_count; i++) zones += VIA(((zone_ext_t *)(uintptr_t)zext(z))->masters[i], i == 0 ? "open" : i == 1 ? "later" : "bad") > 0;
  }
  CHECK(zones == 4 && tls_peer_profiles(c, &any) == 0xfd);
  if (c->views && !c->views->also_notify) {  /* one of a view */
    c->views->also_notify = calloc(1, sizeof(notify_target_t));
    c->views->also_notify_count = 1;
    VIA(c->views->also_notify[0], "unused");
    CHECK(tls_peer_profiles(c, &any) == 0xff);
    free(c->views->also_notify);
    c->views->also_notify = NULL;
    c->views->also_notify_count = 0;
  }

  /* both processes: that of the listeners is registered too, and is not wanted */
  const int before = open_fds();
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  tls_sup_setup(&srv, &g_tls_srv);
  tls_sup_setup(&s, &g_tls_cli);
  CHECK(child_sup_register(&srv.g) && child_sup_register(&s.g) && child_sup_init_all(&env, err, sizeof(err)) && s.g.enabled && !srv.g.enabled && child_sup_open_all(err, sizeof(err)));
  CHECK(g_tls_cli.wanted && g_tls_cli.shm && g_tls_cli.ctl_fd >= 0 && !g_tls_srv.wanted && !g_tls_srv.shm && g_tls_srv.ctl_fd == -1);
  const int req = dup(g_tls_cli.req_fd), ctl = dup(g_tls_cli.ctl_fd);
  g_tls_listen_fd[3] = dup(0);               /* (a listener of the other one: not this one's to close) */
  child_sup_after_fork_manager();
  CHECK(g_tls_cli.req_fd == -1 && g_tls_cli.ctl_fd == -1);
  g_tls_cli.req_fd = req;
  g_tls_cli.ctl_fd = ctl;
  child_sup_start_all();
  CHECK(SUP_UNTIL(v64(&g_tls_cli.shm->reloads) == 1 && logged("peer 'bad'") == 1 && logged("client up"), 10000));
  CHECK(logged("client up, places 48, nofile 160, bells 1") == 1);
  CHECK(logged("peer 'name': bit 1, 1 files for 4, check 2, host 'p.example.test', ca 1, missing 0") == 1);
  CHECK(logged("peer 'addr': bit 4, 1 files for 4, check 3, host '', ca 1, missing 0") == 1);
  CHECK(logged("peer 'sys': bit 8, 0 files for 4, check 4, host 'p.example.test', ca 0, missing 1") == 1);
  CHECK(logged("the CAs of the system '/nonexistent/cert.pem' does not exist, and '/nonexistent/certs': No such file or directory (write a ca-file, or see certctl(8))") == 1);
  CHECK(logged("peer 'mtls': bit 10, 3 files for 7, check 2, host 'p.example.test', ca 1, missing 0") == 1);
  CHECK(logged("peer 'open': bit 20, 2 files for 3, check 1, host '', ca 0, missing 0") == 1);
  CHECK(logged("peer 'later': bit 40, 0 files for 4, check 3, host '', ca 1, missing 1") == 1 && logged("peer 'unused'") == 0 && logged("all peers: fd") == 1);
  CHECK(logged("3 [TLS] (tls.cert.refused) tls 'later': ca-file '") == 1 && logged("what was loaded before from the same place") == 2);
  /* the two that cannot be used: said once, and tried again */
  CHECK(SUP_UNTIL(logged("3 [TLS] (tls.cert.none) tls 'later' cannot be used") == 1 && logged("(tls.cert.none) tls 'bad' cannot be used") == 1, 10000) && atomic_load(&g_tls_cli.shm->listeners_down) == 0xc8u);
  put_file("later.crt", g_ca.crt);
  g_tls_test_ca[1] = g_ca_dir;             /* a system without the bundle, and with the directory */
  s.retry_every_ms = 100;
  CHECK(SUP_UNTIL(logged("5 [TLS] tls 'later' can be used again") == 1, 10000) && logged("peer 'later': bit 40, 1 files for 4, check 3, host '', ca 1, missing 0") >= 1);
  CHECK(SUP_UNTIL(logged("5 [TLS] tls 'sys' can be used again") == 1, 10000) && logged("peer 'sys': bit 8, 1 files for 4, check 4, host 'p.example.test', ca 0, missing 0") >= 1);
  CHECK(logged("peer 'name'") == 1 && logged("(tls.cert.none) tls 'later'") == 1 && logged("all peers: fd") == logged("all peers:"));      /* (only those that need it are sent again, and nobody is forgotten) */
  s.retry_every_ms = 60000;

  /* the link: its memory, all bells */
  tls_link_t *l = NULL;
  uint32_t epoch = 0;
  CHECK(tls_link_recv(&g_tls_cli, &l, &epoch) == TLS_CTL_LINK && l && l->epoch == 1 && l->size == sizeof(tls_peer_mem_t));
  if (l) {
    CHECK(SUP_UNTIL(atomic_load(&l->peer->place[TLS_PEER_PLACES - 1].moved.v) == 4711, 5000));
    const int kq = kqueue();
    int rung = 0;
    for (int i = 0; i < (int)TLS_PEER_PLACES; i++) {
      struct kevent ev;
      const struct timespec now = { 0, 0 };
      EV_SET(&ev, l->fd[TLS_LINK_XBELL + i], EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
      rung += kevent(kq, &ev, 1, &ev, 1, &now) == 1 && ev.filter == EVFILT_READ;
    }
    close(kq);
    CHECK(rung == (int)TLS_PEER_PLACES);
    CHECK(!tls_link_try(l) && atomic_load(&l->users) == 1);      /* (not before kd-tls watches its bells: tls_peers_link()) */
    atomic_store(&l->gone, false);
    CHECK(tls_link_try(l) && atomic_load(&l->users) == 2);
    tls_link_put(l);
    tls_link_put(l);
  }
  /* it broke a rule: killed, and the next one has a new link and the same statements.  A request about listeners means nothing here */
  const tls_req_msg_t odd[2] = { { TLS_REQ_LISTENER, 0, 0 }, { TLS_REQ_OFF, 0, 0 } };
  CHECK(write(g_tls_cli.req_fd, odd, sizeof(odd)) == sizeof(odd));
  tls_link_bad(&g_tls_cli, 1, TLS_BAD_SILENT);
  CHECK(SUP_UNTIL(!s.g.up, 10000) && atomic_load(&g_tls_cli.shm->down_why) == KARIDNS_TLS_DOWN_BROKEN && tls_link_recv(&g_tls_cli, &l, &epoch) == TLS_CTL_DOWN && epoch == 1);
  s.g.restart_at_ms = 0;
  CHECK(SUP_UNTIL(v64(&g_tls_cli.shm->starts) == 2 && logged("client up") == 2 && logged("peer 'name'") == 2, 10000));

  /* a reload: the number is that of both processes, and its answer is waited for */
  const uint32_t no = tls_reload_request();
  CHECK(no != 0 && tls_reload_wait(0) == -1);
  CHECK(SUP_UNTIL(atomic_load(&g_tls_cli.shm->set_seq) == no, 10000) && tls_reload_wait(0) == 0);      /* (no peer of the file has a `tls` yet) */
  child_sup_signal_all(SIGTERM);
  int ws;
  pid_t w;
  while ((w = waitpid(-1, &ws, 0)) > 0) child_sup_collected(w);
  tls_sup_free(&s);
  tls_sup_free(&srv);
  CHECK(!g_tls_cli.wanted && !g_tls_cli.shm && g_tls_listen_fd[3] == -1);      /* (that of the listeners closes it) */
  CHECK(open_fds() == before);

  /* no program: a first start is refused; after a crash the server runs without it */
  snprintf(c->tls_proxy_path, strlen(c->tls_proxy_path) + 1, "/nonexist");
  for (int again = 0; again < 2; again++) {
    const child_env_t e2 = { c, cpath, &id, NULL, again };
    g_lines = 0;
    child_sup_close_in_child(CHILD_ROLE_BACKEND);
    tls_sup_setup(&s, &g_tls_cli);
    CHECK(child_sup_register(&s.g) && child_sup_init_all(&e2, err, sizeof(err)) == again && g_tls_cli.may_miss == again && s.g.enabled == again);
    tls_sup_free(&s);
  }
  /* ... also when there is no descriptor for it */
  const child_env_t e3 = { c, cpath, &id, NULL, true };
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  tls_sup_setup(&s, &g_tls_cli);
  CHECK(child_sup_register(&s.g) && child_sup_init_all(&e3, err, sizeof(err)));
  struct rlimit lim, few;
  CHECK(getrlimit(RLIMIT_NOFILE, &lim) == 0);
  few = lim;
  const int next = fcntl(0, F_DUPFD_CLOEXEC, 0);
  close(next);
  few.rlim_cur = (rlim_t)next;
  CHECK(setrlimit(RLIMIT_NOFILE, &few) == 0);
  const bool ok = child_sup_open_all(err, sizeof(err));
  CHECK(setrlimit(RLIMIT_NOFILE, &lim) == 0);
  CHECK(ok && g_tls_cli.off && !g_tls_cli.wanted && logged("2 [TLS] (tls.off) the server runs without TLS towards primaries and NOTIFY targets after the crash: cannot make the counters") == 1);
  tls_sup_free(&s);
  atomic_store(&g_tls_cli.off, false);
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  drop(c);
  klog_set_hook(NULL);
}

/* what the statement says is what karidns-tls gets; files that would stop the manager; a karidns-tls that sends descriptors */
static void test_sup_settings(void) {
  static tls_sup_t s;
  char err[KARIDNS_DB_PATH_MAX + 400], conf[3000], cpath[300], want[300], fifo[300];
  uint16_t p1, p2;
  const int l1 = listen_tcp(&p1), l2 = listen_tcp(&p2);
  close(l1);
  close(l2);
  put_file("a.crt", g_a.crt);
  put_file("a.key", g_a.key);
  put_file("ca.crt", g_ca.crt);
  klog_set_hook(hook);
  g_lines = 0;
#define PEMS "cert-file \"%s/a.crt\"; key-file \"%s/a.key\"; "
  snprintf(conf, sizeof(conf), "tls all { " PEMS "ca-file \"%s/ca.crt\"; protocols { TLSv1.3; }; session-tickets no; prefer-server-ciphers yes; };\ntls plain { " PEMS "};\n"
           "options { listen-on port 5399 { 127.0.0.1; }; listen-on port %d tls all { 127.0.0.1; }; listen-on-v6 port %d tls plain { ::1; }; tls-proxy-path \"%s\"; };\n",
           g_dir, g_dir, g_dir, g_dir, g_dir, p1, p2, g_self);
  snprintf(cpath, sizeof(cpath), "%s", put_file("s.conf", conf));
  server_config_t *c = load(conf);
  CHECK(c && sup_init(&s, c, cpath, err, sizeof(err)) && child_sup_open_all(err, sizeof(err)));
  if (!s.g.enabled) {
    printf("  %s\n", err);
    drop(c);
    return;
  }
  CHECK(s.nlisten == 2 && g_tls_listen_fd[1] >= 0);
#ifdef HOOK_V6ONLY
  CHECK(g_v6only == 2);                    /* (the try, and the real one) */
#endif
  fork_done();
  child_sup_start_all();
  CHECK(SUP_UNTIL(v64(&g_tls_srv.shm->reloads) == 2 && logged("the set is complete"), 10000));
  snprintf(want, sizeof(want), "got 'all': protocols %u, tickets 0, prefer 1, ca %zu octets", (unsigned)TLS_MSG_PROTO_1_3, strlen(g_ca.crt));
  CHECK(logged(want) == 1);
  snprintf(want, sizeof(want), "got 'plain': protocols 0, tickets 1, prefer 0, ca -1 octets");         /* (0: those of OpenSSL) */
  CHECK(logged(want) == 1);
  if (logged(want) != 1) for (int i = 0; i < g_lines && i < 20; i++) printf("    | %s\n", g_line[i]);
  child_sup_signal_all(SIGKILL);
  int st;
  pid_t w;
  while ((w = waitpid(-1, &st, 0)) > 0) child_sup_collected(w);
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  tls_sup_free(&s);
  drop(c);

  /* a FIFO in the place of a file: refused at once, nobody waits for a writer */
  snprintf(fifo, sizeof(fifo), "%s/fifo", g_dir);
  CHECK(mkfifo(fifo, 0600) == 0);
  snprintf(conf, sizeof(conf), "tls t { cert-file \"%s/a.crt\"; key-file \"%s\"; };\noptions { listen-on port %d tls t { 127.0.0.1; }; tls-proxy-path \"%s\"; };\n", g_dir, fifo, p1, g_self);
  c = load(conf);
  alarm(20);
  CHECK(c && !sup_init(&s, c, cpath, err, sizeof(err)) && strstr(err, "key-file") && strstr(err, "not a regular file"));
  alarm(0);
  unlink(fifo);
  drop(c);

  /* no descriptor comes back from karidns-tls, whatever it sends: the manager's loop goes on, also when it collects the process */
  int port;
  const int peer = linger_peer(&port);
  snprintf(conf, sizeof(conf), "tls h%d { " PEMS "};\noptions { listen-on port %d tls h%d { 127.0.0.1; }; tls-proxy-path \"%s\"; };\n", port, g_dir, g_dir, p1, port, g_self);
#undef PEMS
  c = load(conf);
  g_lines = 0;
  CHECK(c && sup_init(&s, c, cpath, err, sizeof(err)) && child_sup_open_all(err, sizeof(err)));
  fork_done();
  child_sup_start_all();
  int64_t most = 0;
  const int64_t end = ms_now() + 10000;
  while (ms_now() < end && !s.g.restart_pending) {
    const int64_t t0 = ms_now();
    while ((w = waitpid(-1, &st, WNOHANG)) > 0) child_sup_exited(w, st);
    child_sup_tick_all();
    if (ms_now() - t0 > most) most = ms_now() - t0;
    usleep(1000);
  }
  CHECK(s.g.restart_pending && logged("[TLS] descriptors sent 0 0 0") == 1 && s.ctl_fd == -1);
  CHECK(most < 3000);                        /* (a descriptor that had come would hold it up for the 6 s of its SO_LINGER; a busy host makes gaps too) */
  printf("  the longest turn with a karidns-tls that sends descriptors: %lld ms\n", (long long)most);
  child_sup_signal_all(SIGTERM);
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  tls_sup_free(&s);
  drop(c);
  close(peer);

  /* what the end of karidns-tls means for the administrator */
  static const struct { int code; const char *text; } ends[] = {
    { TLS_EXIT_USAGE, "(status=2: it does not know the arguments of this server" }, { TLS_EXIT_LAYOUT, "(status=3: it was built for another version of this server: restart the server)" },
    { TLS_EXIT_LINK, "(status=4: the server broke the rules of the link to it)" }, { 1, "exited (status=1)" },
  };
  for (size_t i = 0; i < sizeof(ends) / sizeof(ends[0]); i++) {
    snprintf(conf, sizeof(conf), "tls x%d { cert-file \"%s/a.crt\"; key-file \"%s/a.key\"; };\noptions { listen-on port %d tls x%d { 127.0.0.1; }; tls-proxy-path \"%s\"; };\n", ends[i].code, g_dir, g_dir,
             p1, ends[i].code, g_self);
    c = load(conf);
    g_lines = 0;
    CHECK(c && sup_init(&s, c, cpath, err, sizeof(err)) && child_sup_open_all(err, sizeof(err)));
    fork_done();
    child_sup_start_all();
    CHECK(SUP_UNTIL(s.g.restart_pending, 10000) && logged(ends[i].text) == 1 && logged("3 [Manager] (tls.proxy.stopped) karidns-tls (pid ") == 1);
    child_sup_signal_all(SIGTERM);
    child_sup_close_in_child(CHILD_ROLE_BACKEND);
    tls_sup_free(&s);
    drop(c);
  }
  klog_set_hook(NULL);
}

/* what does not have the shape of a message is dropped with its descriptors, and is not taken for the end */
static void test_msg(void) {
  int p[2], fds[4], got[4];
  char m[8] = "1234567", b[8];
  dgram_pair(p);
  for (int i = 0; i < 4; i++) fds[i] = open("/dev/null", O_RDONLY | O_CLOEXEC);
  const int next = dup(fds[0]);
  close(next);                               /* (the number the next descriptor will get) */
  CHECK(tls_recv_fds(p[1], b, 8, got, 3) == -1 && errno == EAGAIN);
  CHECK(child_send_fds(p[0], m, 8, fds, 3) && tls_recv_fds(p[1], b, 8, got, 3) == 3 && memcmp(b, m, 8) == 0 && fcntl(got[2], F_GETFD) == FD_CLOEXEC);
  for (int i = 0; i < 3; i++) close(got[i]);
  CHECK(child_send_fds(p[0], m, 8, NULL, 0) && tls_recv_fds(p[1], b, 8, got, 3) == 0);
  CHECK(child_send_fds(p[0], m, 8, fds, 4) && tls_recv_fds(p[1], b, 8, got, 3) == -2);          /* one too many */
  CHECK(child_send_fds(p[0], m, 7, fds, 2) && tls_recv_fds(p[1], b, 8, got, 3) == -2);          /* short */
  CHECK(child_send_fds(p[0], m, 8, fds, 1) && tls_recv_fds(p[1], b, 4, got, 3) == -2);          /* long */
  CHECK(send(p[0], m, 0, 0) == 0 && tls_recv_fds(p[1], b, 8, got, 3) == -2);                    /* empty */
  const int now = dup(fds[0]);
  CHECK(now == next);
  close(now);
  close(p[0]);
  CHECK(tls_recv_fds(p[1], b, 8, got, 3) == -1 && errno != EAGAIN);
  close(p[1]);
  for (int i = 0; i < 4; i++) close(fds[i]);
}

/* ---- the padding ---- */

/* A response: one question, `txt` octets of a TXT record (0: no answer record), and an OPT with extra option octets (-1: no OPT) */
static size_t make_resp(uint8_t *b, size_t txt, int opt) {
  static const uint8_t q[] = { 1, 'x', 4, 't', 'e', 's', 't', 0, 0, 16, 0, 1 };
  memset(b, 0, 12);
  b[2] = 0x84;
  b[5] = 1;
  size_t n = 12;
  memcpy(b + n, q, sizeof(q));
  n += sizeof(q);
  if (txt) {
    b[7] = 1;
    const uint8_t rr[] = { 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 5, (uint8_t)(txt >> 8), (uint8_t)txt };
    memcpy(b + n, rr, sizeof(rr));
    n += sizeof(rr);
    memset(b + n, 1, txt);
    n += txt;
  }
  if (opt >= 0) {
    b[11] = 1;
    const uint8_t o[] = { 0, 0, 41, 4, 208, 0, 0, 0, 0, (uint8_t)(opt >> 8), (uint8_t)opt };
    memcpy(b + n, o, sizeof(o));
    n += sizeof(o);
    memset(b + n, 0, (size_t)opt);
    if (opt >= 4) {
      b[n + 1] = 10;
      b[n + 2] = (uint8_t)((opt - 4) >> 8);
      b[n + 3] = (uint8_t)(opt - 4);
    }
    n += (size_t)opt;
  }
  return n;
}

static void test_padding(void) {
  static uint8_t b[70000], ref[70000];
  edns_resp_transport(true, true);
  for (size_t txt = 0; txt < 1000; txt++) {
    for (size_t tsig = 0; tsig <= 75; tsig += 75) {
      const size_t n = make_resp(b, txt, 0);
      memcpy(ref, b, n);
      const size_t m = edns_resp_pad(b, n, 65535, tsig);
      const size_t pad = m - n - 4;
      if ((m + tsig) % 468 != 0 || m < n + 4 || pad >= 468) {
        CHECK(!"a multiple of 468, with the smallest padding");
        break;
      }
      edns_info_t e;
      /* the message before is untouched but for the RDLENGTH of the OPT, which now holds one Padding option of zeros */
      if (memcmp(b, ref, n - 2) != 0 || b[n] != 0 || b[n + 1] != 12 || (size_t)(b[n + 2] << 8 | b[n + 3]) != pad || (size_t)(b[n - 2] << 8 | b[n - 1]) != pad + 4 ||
          (pad && (b[n + 4] || memcmp(b + n + 4, b + n + 5, pad - 1) != 0)) || parse_edns_opt(b, m, 1, txt ? 1 : 0, 0, 1, &e) != 0 || !e.has_padding || e.has_opt_overrun) {
        CHECK(!"one Padding option at the end of the OPT");
        break;
      }
    }
  }
  g_checks++;
  size_t n = make_resp(b, 100, 20);                       /* behind another option */
  size_t m = edns_resp_pad(b, n, 65535, 0);
  CHECK(m == 468 && b[n + 1] == 12);
  /* near the largest message: up to the limit, and nothing when not even an empty option fits */
  n = make_resp(b, 65400, 0);
  CHECK(n < 65520 && edns_resp_pad(b, n, 65535, 0) == 65520);
  n = make_resp(b, 65480, 0);
  CHECK(n > 65516 && n <= 65531 && edns_resp_pad(b, n, 65535, 0) == (n + 4 <= 65520 ? 65520u : 65535u));
  n = make_resp(b, 65488, 0);
  CHECK(n == 65535 && edns_resp_pad(b, n, 65535, 0) == n);
  n = make_resp(b, 100, 0);
  CHECK(edns_resp_pad(b, n, n + 3, 0) == n && edns_resp_pad(b, n, n + 10, 0) == n + 10 && b[n + 3] == 6);
  /* no OPT, an OPT that is not the last RR, a message that does not parse: left alone */
  n = make_resp(b, 100, -1);
  CHECK(edns_resp_pad(b, n, 65535, 0) == n);
  n = make_resp(b, 100, 0);
  b[11] = 2;
  CHECK(edns_resp_pad(b, n, 65535, 0) == n);
  b[11] = 1;
  CHECK(edns_resp_pad(b, n - 1, 65535, 0) == n - 1 && edns_resp_pad(b, 20, 65535, 0) == 20 && edns_resp_pad(b, 5, 65535, 0) == 5);
  b[5] = 200;
  CHECK(edns_resp_pad(b, n, 65535, 0) == n);
  /* not asked for, not TLS (RFC 7830 4, 6) */
  n = make_resp(b, 100, 0);
  edns_resp_transport(true, false);
  CHECK(edns_resp_pad(b, n, 65535, 0) == n);
  edns_resp_transport(false, true);
  CHECK(edns_resp_pad(b, n, 65535, 0) == n && edns_resp_pad_signed(b, n, 65535, NULL) == n);

  /* with the TSIG RR that follows: every algorithm, and the errors with and without a MAC */
  static const char *const alg[] = { "hmac-md5.sig-alg.reg.int", "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512" };
  edns_resp_transport(true, true);
  for (size_t i = 0; i < sizeof(alg) / sizeof(alg[0]); i++) {
    static const uint16_t errs[] = { 0, 16, 17, 18 };
    for (size_t k = 0; k < 4; k++) {
      tsig_key_t key;
      tsig_request_t t;
      memset(&key, 0, sizeof(key));
      memset(&t, 0, sizeof(t));
      key.name = (char *)"key.test";
      key.algorithm = (char *)(uintptr_t)alg[i];
      key.secret_decoded_len = 16;
      memset(key.secret_decoded, 7, 16);
      t.status = errs[k] ? TSIG_REQ_ERROR : TSIG_REQ_VALID;
      t.error = errs[k];
      t.key = &key;
      t.time_signed = 1;
      snprintf(t.key_name, sizeof(t.key_name), "key.test");
      snprintf(t.alg_name, sizeof(t.alg_name), "%s", alg[i]);
      n = make_resp(b, 200, 0);
      m = edns_resp_pad_signed(b, n, 65535, &t);
      const int s = tsig_finish_response(b, m, 65535, &t);
      CHECK(s == 468);
      /* and with a limit that the next multiple is over: signed, not cut to a TC answer */
      n = make_resp(b, 200, 0);
      m = edns_resp_pad_signed(b, n, 440, &t);
      CHECK(tsig_finish_response(b, m, 440, &t) > 300 && !(b[2] & 2));
    }
  }
  CHECK(edns_resp_pad_signed(b, 100, 20, &(tsig_request_t){ .status = TSIG_REQ_NONE }) == 100);
  edns_resp_transport(false, false);

  /* edns-tcp-keepalive over TLS: the idle time of this session (RFC 7828 3.3.2), whatever tcp-connection-reuse says */
  server_config_t *c = load("options { tls-idle-timeout 450; tcp-idle-timeout 100; };");
  edns_info_t e;
  uint16_t off = 0, ar = 0;
  edns_info_reset(&e);
  e.present = e.has_keepalive_query = true;
  CHECK(c && edns_opt_reserve_len(&e, true, c) == 11);
  edns_resp_transport(true, false);
  CHECK(edns_opt_reserve_len(&e, true, c) == 17);
  assemble_edns_opt(b, 512, &off, &ar, &e, 0, true, c);
  CHECK(off == 17 && b[12] == 11 && (b[15] << 8 | b[16]) == 450);
  drop(c);
  /* the same rules as for the time itself; tcp-advertised-timeout is what is told, as over TCP, unless TLS has a time of its own */
  static const struct { const char *text; int tls; } told[] = {
    { "", 300 }, { "tcp-idle-timeout 100;", 100 }, { "tcp-idle-timeout 100; tcp-advertised-timeout 7;", 7 }, { "tcp-advertised-timeout 0;", 0 }, { "tls-idle-timeout 450; tcp-advertised-timeout 7;", 450 },
  };
  for (size_t i = 0; i < sizeof(told) / sizeof(told[0]); i++) {
    char text[200];
    snprintf(text, sizeof(text), "options { %s };", told[i].text);
    c = load(text);
    off = ar = 0;
    assemble_edns_opt(b, 512, &off, &ar, &e, 0, true, c);
    CHECK(c && off == 17 && b[12] == 11 && (b[15] << 8 | b[16]) == told[i].tls);
    drop(c);
  }
  edns_resp_transport(false, false);
}

/* The same through the query engine: the answer to a request with the Padding option is padded over TLS, and never one that leaves as a UDP datagram, whatever the thread
 * served before */
static void test_padding_engine(void) {
  static const uint8_t q[] = { 0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 'x', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 12, 0, 0 };
  static zone_db_snapshot_t snap;
  static compress_ctx_t cc;
  uint8_t r[4096];
  server_config_t *c = load("options { };"), *const was = atomic_load(&g_config_db.active);
  CHECK(c != NULL);
  atomic_store(&g_config_db.active, c);
  int len[4];
  for (int i = 0; i < 4; i++) {                /* UDP and TCP, first for a thread that serves TLS, then for one that does not */
    compress_ctx_init(&cc);
    edns_resp_transport(i < 2, i < 2);
    len[i] = process_dns_query(q, sizeof(q), r, sizeof(r), "x.test", 1, "192.0.2.1", &cc, i & 1, NULL, &snap);
  }
  edns_resp_transport(false, false);
  CHECK(len[1] == EDNS_PAD_BLOCK);
  CHECK(len[0] >= 12 && len[0] < 100 && len[0] == len[2] && len[3] == len[2]);
  if (len[1] != EDNS_PAD_BLOCK || len[0] != len[2]) printf("  lengths: %d %d %d %d\n", len[0], len[1], len[2], len[3]);
  atomic_store(&g_config_db.active, was);
  drop(c);
}

/* ==== one message of a TLS connection (msg_serve() with MSG_TLS, dns_msg_serve.h), beside the same message over plain TCP ==== */

static uint8_t g_ms_buf[2][65535];
static async_io_task_t g_ms_task;
static msg_out_t ms_run(bool tls, const msg_env_t *env, const msg_peer_t *peer, msg_state_t *st, uint8_t *m, size_t n, bool resumed, int *len) {
  *len = 0;
  return tls ? msg_serve(env, peer, st, m, (uint16_t)n, resumed, len, &g_ms_task, MSG_TLS) : msg_serve(env, peer, st, m, (uint16_t)n, resumed, len, &g_ms_task, MSG_TCP);
}

/* a request for `name`: opcode QUERY, with an OPT that has these options (olen < 0: no OPT) */
static size_t ms_query(uint8_t *b, const char *name, uint16_t type, const uint8_t *opt, int olen) {
  static const uint8_t head[12] = { 0x12, 0x34, 1, 0, 0, 1 };
  memcpy(b, head, 12);
  size_t o = 12;
  while (*name) {
    const size_t l = strcspn(name, ".");
    b[o++] = (uint8_t)l;
    memcpy(b + o, name, l);
    o += l;
    name += l + (name[l] == '.');
  }
  b[o++] = 0;
  b[o++] = (uint8_t)(type >> 8); b[o++] = (uint8_t)type; b[o++] = 0; b[o++] = 1;
  if (olen < 0) return o;
  b[11] = 1;
  const uint8_t rr[] = { 0, 0, 41, 4, 208, 0, 0, 0, 0, (uint8_t)(olen >> 8), (uint8_t)olen };
  memcpy(b + o, rr, sizeof(rr));
  o += sizeof(rr);
  if (olen) memcpy(b + o, opt, (size_t)olen);
  return o + (size_t)olen;
}

/* the INFO-CODE of the EDE of an answer that has a question and an OPT and nothing else, -1: none */
static int ms_ede(const uint8_t *m, int len) {
  int o = 12;
  while (o < len && m[o]) o += 1 + m[o];
  o += 5;
  if (o + 11 > len || m[o + 2] != 41) return -1;
  for (o += 11; o + 6 <= len; o += 4 + (m[o + 2] << 8 | m[o + 3]))
    if ((m[o] << 8 | m[o + 1]) == 15) return m[o + 4] << 8 | m[o + 5];
  return -1;
}

/* the way of a transfer over TLS (dns_tls_msg.c has the real one): keeps the first two messages */
static struct {
  bool none;                               /* no channel is free */
  int given, n, complete;
  int64_t idle_ms, until;
  uint8_t msg[2][4096];
  size_t len[2];
  _Atomic int gone;
} g_way;
static void fw_limits(void *ch, int64_t idle_ms, int64_t until) {
  CHECK(ch == &g_way);
  g_way.idle_ms = idle_ms;
  g_way.until = until;
}
static const char *fw_room(void *ch, size_t len) {
  CHECK(ch == &g_way && len >= 12);
  return NULL;
}
static const char *fw_send(void *ch, const uint8_t *m, size_t len) {
  if (ch != &g_way || len > sizeof(g_way.msg[0])) abort();
  if (g_way.n < 2) {
    memcpy(g_way.msg[g_way.n], m, len);
    g_way.len[g_way.n] = len;
  }
  g_way.n++;
  return NULL;
}
static void fw_complete(void *ch) {
  (void)ch;
  g_way.complete++;
}
static void fw_gone(void *ch) {
  (void)ch;
  atomic_store(&g_way.gone, 1);
}
static bool fw_channel(void *arg, xfr_out_t *out) {
  static const xfr_out_ops_t ops = { fw_limits, fw_room, fw_send, fw_complete, fw_gone };
  if (g_way.none) return false;
  g_way.given++;
  out->ops = &ops;
  out->ch = arg;
  return true;
}

static void test_msg_serve(void) {
  static const uint8_t pad[] = { 0, 12, 0, 0 }, alive[] = { 0, 11, 0, 0 };
  char text[2 * PATH_MAX], zf[PATH_MAX];
  snprintf(zf, sizeof(zf), "%s/ms.zone", g_dir);
  FILE *f = fopen(zf, "w");
  CHECK(f != NULL);
  if (!f) return;
  fputs("$TTL 300\n@ IN SOA ns h 1 7200 3600 1209600 300\n@ IN NS ns\nns IN A 192.0.2.1\nwww IN A 192.0.2.80\n", f);
  fclose(f);
  snprintf(text, sizeof(text), "options { tls-idle-timeout 450; send-extended-errors yes; allow-transfer { any; }; tcp-connection-reuse no; };\n"
           "view \"default\" { match-clients { any; };\n zone \"ms.test\" { type master; file \"%s\"; zone-tcp-mss 600; };\n"
           " zone \"fw.test\" { type forward; forwarders { 192.0.2.53; }; };\n};\n", zf);
  server_config_t *const c = load(text), *const was = atomic_load(&g_config_db.active);
  CHECK(c != NULL);
  if (!c) return;
  atomic_store(&g_config_db.active, c);
  rebuild_zone_db_from_config(c, false);

  static worker_ctx_t wctx;
  static compress_ctx_t cc;
  static dnstap_event_t tap[16];
  park_table_t park;
  CHECK(park_init(&park, 8));
  park_register_worker(0, -1);
  wctx.dnstap_ring.events = tap;
  wctx.dnstap_ring.size = 16;
  wctx.dnstap_ring.mask = 15;
  CHECK(tcp_pool_init());
  tcp_stream_ctx_t *const conn = tcp_ctx_alloc();
  int sv[2];
  CHECK(conn != NULL && socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  if (!conn) return;
  conn->fd = sv[0];
  CHECK(conn->st.slot_gen == conn->gen && conn->st.slot < MAX_TCP_CLIENTS);
  struct sockaddr_in *const sin = (struct sockaddr_in *)&conn->peer.client_addr;
  sin->sin_family = AF_INET;
  sin->sin_len = sizeof(*sin);
  sin->sin_port = htons(4711);
  sin->sin_addr.s_addr = htonl(0xC0000207);
  conn->peer.client_len = sizeof(*sin);
  snprintf(conn->peer.client_ip, sizeof(conn->peer.client_ip), "192.0.2.7");
  const msg_peer_t peer = conn->peer;
  msg_state_t st[2];                     /* of the TLS queries: each has one of its own */
  memset(st, 0, sizeof(st));
  st[0].slot = 7; st[0].slot_gen = 70;
  st[1].slot = 9; st[1].slot_gen = 90;
  msg_env_t env[2];
  for (int k = 0; k < 2; k++)
    env[k] = (msg_env_t){ .ctx = &wctx, .park = &park, .park_timeout_ms = 500, .res_buf = g_ms_buf[k], .cc = &cc, .kq = -1, .tcp = k ? NULL : conn,     /* (TLS has neither: a use would crash) */
                          .tls_version = 0x0304, .tls_dot = true, .xfr_channel = k ? fw_channel : NULL, .xfr_arg = &g_way };
  uint8_t q[600];
  int len[2];
  msg_out_t out[2];
#define BOTH(n) do { const size_t n_ = (n); for (int k_ = 0; k_ < 2; k_++) out[k_] = ms_run(k_ == 1, &env[k_], &peer, k_ ? &st[0] : &conn->st, q, n_, false, &len[k_]); } while (0)

  /* the same answer.  tcp-connection-reuse no is about plain TCP: a TLS connection stays (RFC 7858 3.4) */
  dnstap_set_message_types(true, true);
  atomic_store(&g_dnstap_connected, true);
  BOTH(ms_query(q, "www.ms.test", 1, NULL, 0));
  atomic_store(&g_dnstap_connected, false);
  CHECK(out[0] == MSG_ANSWER_CLOSE && out[1] == MSG_ANSWER && len[0] == len[1] && len[0] > 40 && memcmp(g_ms_buf[0], g_ms_buf[1], (size_t)len[0]) == 0 && g_ms_buf[1][7] == 1);
  CHECK(atomic_load(&wctx.query_count) == 2 && atomic_load(&wctx.dnstap_ring.head) == 4);
  CHECK(tap[0].meta.protocol == IPPROTO_TCP && tap[1].meta.protocol == IPPROTO_TCP && tap[2].meta.protocol == DNSTAP_PROTO_DOT && tap[3].meta.protocol == DNSTAP_PROTO_DOT);
  /* zone-tcp-mss is set on the socket of plain TCP, and nothing on a TLS connection, whose socket is not here */
  CHECK(conn->applied_mss != 0);

  /* options { blackhole } that came after the connection: it is closed, and nothing is counted; a query that waited for its zone is answered still.  Another client is served */
  for (int k = 0; k < 2; k++) {
    server_config_t *const b = load(k ? "options { blackhole { 198.51.100.0/24; }; };" : "options { blackhole { 192.0.2.0/24; }; };");
    CHECK(b != NULL && b->blackhole != NULL);
    if (!b) break;
    const uint64_t counted = atomic_load(&wctx.query_count);
    const size_t n = ms_query(q, "www.ms.test", 1, NULL, 0);
    c->blackhole = b->blackhole;
    env[0].blackhole_on = env[1].blackhole_on = true;
    BOTH(n);
    CHECK(k ? out[0] == MSG_ANSWER_CLOSE && out[1] == MSG_ANSWER : out[0] == MSG_CLOSE && out[1] == MSG_CLOSE && len[0] == 0 && len[1] == 0 && atomic_load(&wctx.query_count) == counted);
    CHECK(ms_run(true, &env[1], &peer, &st[0], q, n, true, &len[1]) == MSG_ANSWER);
    c->blackhole = NULL;
    env[0].blackhole_on = env[1].blackhole_on = false;
    drop(b);
  }

  /* padding and edns-tcp-keepalive are TLS's, and this thread is as before afterwards */
  BOTH(ms_query(q, "www.ms.test", 1, pad, sizeof(pad)));
  CHECK(out[1] == MSG_ANSWER && len[1] == EDNS_PAD_BLOCK && len[0] < 100);
  BOTH(ms_query(q, "www.ms.test", 1, NULL, 0));
  CHECK(len[0] == len[1] && len[1] < 100);
  BOTH(ms_query(q, "www.ms.test", 1, alive, sizeof(alive)));
  CHECK(len[1] == len[0] + 6 && g_ms_buf[1][len[1] - 5] == 11 && (g_ms_buf[1][len[1] - 2] << 8 | g_ms_buf[1][len[1] - 1]) == 450);

  /* malformed: shorter than a header, a response */
  BOTH(11);
  CHECK(out[0] == MSG_CLOSE && out[1] == MSG_CLOSE);
  ms_query(q, "www.ms.test", 1, NULL, 0);
  q[2] |= 0x80;
  BOTH(28);
  CHECK(out[0] == MSG_CLOSE && out[1] == MSG_CLOSE);

  /* a transfer over TLS: refused over TLS 1.2 and without ALPN (RFC 9103 7.2, 7.1: EDE 21); SERVFAIL (EDE 0) without a free channel, and over transfers-out: then the caller has the channel back,
   * nobody uses it.  Padded when asked for; nothing is started */
  static const struct { uint16_t version; bool dot, none; int active, given, rcode, ede; } no[] = {
    { 0x0303, true, false, 0, 0, 5, 21 }, { 0x0304, false, false, 0, 0, 5, 21 }, { 0x0304, true, true, 0, 0, 2, 0 }, { 0x0304, true, false, 10, 1, 2, 0 },
  };
  for (int k = 0; k < 2 * (int)(sizeof(no) / sizeof(no[0])); k++) {
    const size_t n = ms_query(q, "ms.test", 252, pad, k & 1 ? sizeof(pad) : 0);
    msg_env_t e = env[1];
    e.tls_version = no[k / 2].version;
    e.tls_dot = no[k / 2].dot;
    memset(&g_way, 0, sizeof(g_way));
    g_way.none = no[k / 2].none;
    atomic_store(&g_xfr_out_active, no[k / 2].active);
    out[1] = ms_run(true, &e, &peer, &st[0], q, n, false, &len[1]);
    CHECK(out[1] == MSG_ANSWER_CLOSE && (g_ms_buf[1][3] & 15) == no[k / 2].rcode && ms_ede(g_ms_buf[1], len[1]) == no[k / 2].ede && (len[1] == EDNS_PAD_BLOCK) == ((k & 1) == 1));
    CHECK(g_way.given == no[k / 2].given && g_way.n == 0 && !atomic_load(&g_way.gone) && atomic_load(&g_xfr_out_active) == no[k / 2].active);
  }
  atomic_store(&g_xfr_out_active, 0);
  /* one that runs: its messages go through the channel, which is told when it was the last one, with the limits of the configuration (BIND's: 60 and 120 minutes).  edns-tcp-keepalive tells
   * tls-idle-timeout (RFC 9103 6.3.4), the DO bit is copied; zone data is not padded */
  static const uint8_t both[] = { 0, 12, 0, 0, 0, 11, 0, 0 };
  memset(&g_way, 0, sizeof(g_way));
  const size_t xn = ms_query(q, "ms.test", 252, both, sizeof(both));
  q[xn - sizeof(both) - 4] = 0x80;
  const int64_t t0 = dns_mono_ms();
  CHECK(ms_run(true, &env[1], &peer, &st[0], q, xn, false, &len[1]) == MSG_XFER);
  for (int i = 0; i < 5000 && !(atomic_load(&g_way.gone) && atomic_load(&g_xfers_running) == 0); i++) usleep(1000);
  CHECK(atomic_load(&g_xfers_running) == 0 && atomic_load(&g_xfr_out_active) == 0);
  CHECK(atomic_load(&g_way.gone) && g_way.given == 1 && g_way.n == 1 && g_way.complete == 1 && g_way.idle_ms == 3600000 && g_way.until >= t0 + 7200000 && g_way.until <= dns_mono_ms() + 7200000);
  const uint8_t *const w = g_way.msg[0], *const o = w + g_way.len[0] - 17;      /* the OPT: 11 octets, and one option of 6 */
  CHECK(g_way.len[0] > 60 && (w[3] & 15) == 0 && w[7] == 5 && w[11] == 1 && o[1] == 0 && o[2] == 41 && o[7] == 0x80 && o[10] == 6 && o[12] == 11 && (o[15] << 8 | o[16]) == 450);
  BOTH(ms_query(q, "no.test", 252, NULL, 0));
  CHECK(out[0] == MSG_ANSWER_CLOSE && out[1] == MSG_ANSWER_CLOSE && len[0] == len[1] && memcmp(g_ms_buf[0], g_ms_buf[1], (size_t)len[0]) == 0 && ms_ede(g_ms_buf[1], len[1]) == 20);

  /* a forward zone: the task is filled in, for the caller to queue */
  for (int k = 0; k < 2; k++) {
    const size_t n = ms_query(q, "a.fw.test", 1, pad, sizeof(pad));
    memset(&g_ms_task, 0xFF, sizeof(g_ms_task));
    CHECK(ms_run(k == 1, &env[k], &peer, k ? &st[0] : &conn->st, q, n, false, &len[k]) == MSG_TAKEN);
    CHECK(g_ms_task.is_tcp && g_ms_task.is_tls == (k == 1) && g_ms_task.pad == (k == 1) && g_ms_task.req_len == n && memcmp(g_ms_task.req_buf, q, n) == 0 && g_ms_task.client_port == 4711 &&
          strcmp(g_ms_task.client_ip, "192.0.2.7") == 0 && (k == 0 || (g_ms_task.client_fd == -1 && g_ms_task.tcp_w == -1)) && strcmp(g_ms_task.qname, "a.fw.test.") == 0 && g_ms_task.has_edns && g_ms_task.rw == -1 && g_ms_task.deadline_ms > 0);
    free(g_ms_task.req_buf);
    release_zone_snapshot(g_ms_task.snap);
  }

  /* a zone that is not in memory: two TLS queries and the TCP connection wait, each under its own name; when the zone is there each is answered */
  zone_db_snapshot_t *const snap = acquire_retained_zone_snapshot();
  zdir_elem_t *const el = zdir_find_exact(snapshot_find_view(snap, "default"), "ms.test.");
  release_zone_snapshot(snap);
  CHECK(el != NULL);
  if (el) {
    zone_db_entry_t *const entry = zdir_entry(el);
    atomic_store(&el->entry, NULL);
    atomic_store(&el->state, ZDIR_ST_ABSENT);
    const size_t n = ms_query(q, "www.ms.test", 1, pad, sizeof(pad));
    CHECK(ms_run(true, &env[1], &peer, &st[0], q, n, false, &len[1]) == MSG_PARKED && st[0].parked && st[0].resume_len == n);
    CHECK(ms_run(true, &env[1], &peer, &st[1], q, n, false, &len[1]) == MSG_PARKED && ms_run(false, &env[0], &peer, &conn->st, q, n, false, &len[0]) == MSG_PARKED && park.nwait == 3);
    const uint64_t counted = atomic_load(&wctx.query_count);
    /* one of them goes away: only its own entry */
    CHECK(!park_cancel_msg(&park, st[1].park_idx, st[1].park_gen + 1) && park_cancel_msg(&park, st[1].park_idx, st[1].park_gen) && park.nwait == 2);
    CHECK(!park_collect(&park, 0, 500));
    atomic_store(&el->entry, entry);
    CHECK(park_wake_push(park_wake_ring(0), "default", "ms.test.", false) && park_collect(&park, 0, 500));
    int seen = 0;
    for (park_entry_t *e; (e = park_next_done(&park));) {
      const bool tls = e->kind == PARK_TLS;
      msg_state_t *const s = tls ? &st[0] : &conn->st;
      CHECK(e->state == PARK_READY && e->ctx_idx == s->slot && e->ctx_gen == s->slot_gen && (tls ? e->ctx_idx == 7 && e->ctx_gen == 70 : e->kind == PARK_TCP));
      park_release(&park, e);
      s->parked = false;
      s->resume_len = 0;
      CHECK(ms_run(tls, &env[tls], &peer, s, q, n, true, &len[tls]) == (tls ? MSG_ANSWER : MSG_ANSWER_CLOSE) && g_ms_buf[tls][7] == 1 && s->park_deadline_ms == 0);
      seen |= 1 << tls;
    }
    CHECK(seen == 3 && len[1] == EDNS_PAD_BLOCK && len[0] < 100 && park.nwait == 0 && park.nready == 0 && atomic_load(&wctx.query_count) == counted);      /* (counted once) */
    /* what it waited for was dropped: nothing is said */
    st[0].drop_now = true;
    CHECK(ms_run(true, &env[1], &peer, &st[0], q, n, true, &len[1]) == MSG_DROPPED && len[1] == 0);
    /* and nothing of it is left: the next query waits its own time again (a deadline or drop_now that stayed would drop it too) */
    st[0].expired = 1;
    st[0].not_ready_now = true;
    st[0].park_deadline_ms = 1;
    msg_state_reset(&st[0]);
    atomic_store(&el->entry, NULL);
    atomic_store(&el->state, ZDIR_ST_ABSENT);
    CHECK(st[0].slot == 7 && ms_run(true, &env[1], &peer, &st[0], q, n, false, &len[1]) == MSG_PARKED && park_cancel_msg(&park, st[0].park_idx, st[0].park_gen));
    atomic_store(&el->entry, entry);
  }

  park_unregister_worker(0);
  park_free(&park);
  tcp_ctx_free(conn);
  close(sv[0]);
  close(sv[1]);
  atomic_store(&g_config_db.active, was);
#undef BOTH
}

int main(int argc, char **argv) {
  if (argc > 1 && strcmp(argv[1], "--link") == 0) return kid_main(argc, argv);
  signal(SIGPIPE, SIG_IGN);
  signal(SIGIO, SIG_IGN);
  const char *const dir = getenv("TMPDIR");
  snprintf(g_dir, sizeof(g_dir), "%s/karidns-test-tls.XXXXXX", dir && *dir ? dir : "/tmp");
  if (!mkdtemp(g_dir) || !realpath(argv[0], g_self)) return 1;
  if (geteuid() == 0) {                    /* a program that is not root's is not started as root: a copy, which is */
    char cp[PATH_MAX + 300];
    snprintf(cp, sizeof(cp), "cp '%s' '%s/self' && chmod 755 '%s/self'", g_self, g_dir, g_dir);
    if (system(cp) != 0) return 1;
    snprintf(g_self, sizeof(g_self), "%s/self", g_dir);
  }
  make_certs();
  aml_init_interfaces();
  dns_diag_set_silent(true);
  static const struct { const char *name; void (*f)(void); } part[] = {
    { "certificates (tls_ctx.c)", test_ctx }, { "ALPN (RFC 7301)", test_alpn }, { "the outcome of a reload (dns_tls_link.c)", test_reload_wait },
    { "the link that the manager hands over (dns_tls_link.c)", test_link_recv }, { "a client (dns_tls_link.c)", test_accept }, { "a signed request that waited (RFC 8945 5.2.3)", test_tsig_received },
    { "padding (RFC 7830, RFC 8467)", test_padding },
    { "padding by the query engine", test_padding_engine }, { "a message over TLS and over plain TCP (dns_msg_serve.h)", test_msg_serve },
    { "messages with descriptors (tls_msg.c)", test_msg }, { "the certificates before the first start (dns_tls_sup.c)", test_sup_check },
    { "a server that starts again after a crash", test_sup_restarted },
    { "the CAs of the system", test_system_cas }, { "the process for primaries and NOTIFY targets", test_sup_client },
    { "start, reload and restart (dns_tls_sup.c)", test_sup },
    { "what karidns-tls is given, and what it cannot give back (dns_tls_sup.c)", test_sup_settings },
  };
  for (size_t i = 0; i < sizeof(part) / sizeof(part[0]); i++) {
    printf("[TEST] %s\n", part[i].name);
    fflush(stdout);
    part[i].f();
  }
  char cmd[300];
  snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
  if (system(cmd) != 0) g_fails++;
  printf("test_tls: %d checks, %d failed\n", g_checks, g_fails);
  return g_fails ? 1 : 0;
}
