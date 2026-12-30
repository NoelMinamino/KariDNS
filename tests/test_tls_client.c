/*
 * test_tls_client.c - karidns-tls in the client role (0.8 A3 PR 3, src/tls/tls_client.c) with real TLS servers: the thread of a transfer is this program with the real code of the Backend
 * (dns_tls_peer.c), the primaries are threads with OpenSSL, and the manager's messages are written here.
 *
 * What is looked at in each case is what the Backend hears (a reason, never a text) and what the primary has got: no request reaches one that was not checked as the tls statement says, and where the
 * settings of the two sides differ it does not get one octet.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "dns_tls_link.h"
#include "dns_tls_peer.h"
#include "dns_utils.h"
#include "test_fork.h"
#include "tls_client.h"
#include "tls_ctx.h"

static _Atomic long g_checks, g_failed;
#define CHECK(cond) do { atomic_fetch_add(&g_checks, 1); if (!(cond)) { if (atomic_fetch_add(&g_failed, 1) < 30) printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #cond); } } while (0)
#define WAIT_FOR(cond, ms) ({ const int64_t end_ = dns_mono_ms() + (ms); bool ok_; while (!(ok_ = (cond)) && dns_mono_ms() < end_) usleep(500); ok_; })

void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }

#include "tls_peer_rig.h"

extern _Atomic int64_t g_tls_test_later_ms;
extern _Atomic unsigned g_tls_test_call_reads;
extern _Atomic(void (*)(int)) g_tls_test_turn;

static int open_fds(void) {
  int n = 0;
  for (int fd = 0; fd < 400; fd++) n += fcntl(fd, F_GETFD) >= 0;
  return n;
}

/* ==== certificates ==== */

typedef struct { EVP_PKEY *k; X509 *x; char crt[8192], key[2048]; } id_t_;
#define DAY 86400L

static void pem_of(id_t_ *d) {
  BIO *b = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(b, d->x);
  int n = BIO_read(b, d->crt, sizeof(d->crt) - 1);
  d->crt[n > 0 ? n : 0] = '\0';
  BIO_free(b);
  b = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(b, d->k, NULL, NULL, 0, NULL, NULL);
  n = BIO_read(b, d->key, sizeof(d->key) - 1);
  d->key[n > 0 ? n : 0] = '\0';
  BIO_free(b);
}

static void ext(X509 *x, X509 *issuer, int nid, const char *v) {
  X509V3_CTX c;
  X509V3_set_ctx(&c, issuer, x, NULL, NULL, 0);
  X509_EXTENSION *const e = X509V3_EXT_conf_nid(NULL, &c, nid, v);
  if (!e || X509_add_ext(x, e, -1) != 1) abort();
  X509_EXTENSION_free(e);
}

/* by NULL: signed by itself.  san NULL: none.  eku NULL: none */
static void cert(id_t_ *d, const char *cn, const char *san, const id_t_ *by, bool ca, long from, long until, const char *eku) {
  static long serial = 1;
  d->k = EVP_EC_gen("P-256");
  d->x = X509_new();
  X509_set_version(d->x, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(d->x), serial++);
  X509_gmtime_adj(X509_getm_notBefore(d->x), from);
  X509_gmtime_adj(X509_getm_notAfter(d->x), until);
  X509_set_pubkey(d->x, d->k);
  X509_NAME *const n = X509_get_subject_name(d->x);
  X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
  X509_set_issuer_name(d->x, by ? X509_get_subject_name(by->x) : n);
  X509 *const is = by ? by->x : d->x;
  ext(d->x, is, NID_basic_constraints, ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
  if (san) ext(d->x, is, NID_subject_alt_name, san);
  if (eku) ext(d->x, is, NID_ext_key_usage, eku);
  if (X509_sign(d->x, by ? by->k : d->k, EVP_sha256()) == 0) abort();
  pem_of(d);
}

#define HOST "primary.example.test"
static id_t_ g_ca, g_foreign, g_mid, g_good, g_wild, g_cn, g_other, g_expired, g_early, g_stranger, g_self, g_leaf, g_client_only, g_old_mid, g_old_leaf, g_v6, g_me, g_not_me;

static void certs(void) {
  cert(&g_ca, "ca.example.test", NULL, NULL, true, -DAY, 10 * DAY, NULL);
  cert(&g_foreign, "foreign-ca.example.test", NULL, NULL, true, -DAY, 10 * DAY, NULL);
  cert(&g_good, "x", "DNS:" HOST ",IP:127.0.0.1", &g_ca, false, -DAY, DAY, NULL);
  cert(&g_wild, "x", "DNS:*.example.test", &g_ca, false, -DAY, DAY, "serverAuth");
  cert(&g_cn, HOST, NULL, &g_ca, false, -DAY, DAY, NULL);
  cert(&g_other, HOST, "DNS:other.example.test,IP:192.0.2.1", &g_ca, false, -DAY, DAY, NULL);
  cert(&g_expired, "x", "DNS:" HOST ",IP:127.0.0.1", &g_ca, false, -3 * DAY, -DAY, NULL);
  cert(&g_early, "x", "DNS:" HOST ",IP:127.0.0.1", &g_ca, false, DAY, 3 * DAY, NULL);
  cert(&g_stranger, "x", "DNS:" HOST ",IP:127.0.0.1", &g_foreign, false, -DAY, DAY, NULL);
  cert(&g_self, "x", "DNS:" HOST ",IP:127.0.0.1", NULL, false, -DAY, DAY, NULL);
  cert(&g_mid, "mid.example.test", NULL, &g_ca, true, -DAY, 10 * DAY, NULL);
  cert(&g_leaf, "x", "DNS:" HOST, &g_mid, false, -DAY, DAY, NULL);
  cert(&g_client_only, "x", "DNS:" HOST, &g_ca, false, -DAY, DAY, "clientAuth");
  cert(&g_old_mid, "old-mid.example.test", NULL, &g_ca, true, -3 * DAY, -DAY, NULL);
  cert(&g_old_leaf, "x", "DNS:" HOST, &g_old_mid, false, -DAY, DAY, NULL);
  cert(&g_v6, "x", "IP:2001:db8::1", &g_ca, false, -DAY, DAY, NULL);
  cert(&g_me, "secondary.example.test", "DNS:secondary.example.test", &g_ca, false, -DAY, DAY, NULL);
  cert(&g_not_me, "nobody.example.test", NULL, &g_foreign, false, -DAY, DAY, NULL);
}

/* ==== primaries ==== */

enum { ALPN_DOT = 0, ALPN_NONE, ALPN_REFUSE };
enum { S_ANSWER = 0,                       /* n messages of size octets, and then it waits for the end of the client */
       S_NOTIFY_END, S_FIN, S_RESET,       /* the same, and then a close_notify, a FIN without one, a reset */
       S_HALF, S_SHORT, S_KEYS, S_DROPS,   /* half a message and a FIN; a message of 5 octets; 200 key updates before each message; an octet every 10 ms */
       S_FLOOD,                            /* key updates, and nothing else, for as long as somebody takes them */
       S_END, S_END_KEEP,                  /* as the first, and after the close_notify of the client: does it wait for ours?  One that ends the connection then, and one that does not */
       S_SILENT, S_PLAIN_CLOSE, S_PLAIN_TEXT };      /* no TLS: says nothing, ends the connection, sends something else */
typedef struct {
  /* what it is */
  const id_t_ *id, *mid;                   /* mid: sent with it */
  const id_t_ *asks;                       /* wants a client certificate of this CA */
  int max;                                 /* 0: TLS 1.3 */
  int alpn, does;
  unsigned n, size;
  /* what it has seen */
  _Atomic unsigned conns, up, requests, octets;      /* octets: of the TCP connections, the TLS records included */
  _Atomic unsigned rlen;
  _Atomic unsigned waited, kept;           /* S_END: clients that had not ended the TCP connection before we did; S_END_KEEP: the sockets */
  int fd[64];
  char sni[256];
  char peer[256];                          /* the CN of the client's certificate */
  uint8_t req[600];
  /* its own */
  int lfd;
  uint16_t port;
  pthread_t th;
  SSL_CTX *ctx;
  _Atomic bool stop;
} prim_t;

static uint8_t octet(unsigned msg, size_t at) { return (uint8_t)(msg * 31 + at * 7 + at / 253); }

static int alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen, const unsigned char *in, unsigned inlen, void *arg) {
  static const unsigned char dot[] = { 3, 'd', 'o', 't' };
  (void)ssl;
  if (((const prim_t *)arg)->alpn == ALPN_REFUSE) return SSL_TLSEXT_ERR_ALERT_FATAL;
  if (((const prim_t *)arg)->alpn == ALPN_NONE) return SSL_TLSEXT_ERR_NOACK;
  unsigned char *sel = NULL;
  if (SSL_select_next_proto(&sel, outlen, dot, sizeof(dot), in, inlen) != OPENSSL_NPN_NEGOTIATED) return SSL_TLSEXT_ERR_ALERT_FATAL;
  *out = sel;
  return SSL_TLSEXT_ERR_OK;
}

static pthread_mutex_t g_prim_mu = PTHREAD_MUTEX_INITIALIZER;      /* what a server has seen last: several threads of one server write it (test_many()) */
static int sni_cb(SSL *ssl, int *al, void *arg) {
  (void)al;
  const char *const n = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
  pthread_mutex_lock(&g_prim_mu);
  snprintf(((prim_t *)arg)->sni, 256, "%s", n ? n : "-");
  pthread_mutex_unlock(&g_prim_mu);
  return SSL_TLSEXT_ERR_OK;
}

static bool write_all(SSL *s, const uint8_t *b, size_t n) {
  size_t done = 0;
  while (n > 0) {
    if (SSL_write_ex(s, b, n, &done) != 1) return false;
    b += done;
    n -= done;
  }
  return true;
}

static void answers(prim_t *p, SSL *s) {
  uint8_t *const m = malloc(70000);
  bool ok = m != NULL;
  for (unsigned i = 0; ok && i < p->n; i++) {
    m[0] = (uint8_t)(p->size >> 8);
    m[1] = (uint8_t)p->size;
    for (size_t k = 0; k < p->size; k++) m[2 + k] = octet(i, k);
    if (p->does == S_KEYS)
      for (int k = 0; ok && k < 200; k++) ok = SSL_key_update(s, SSL_KEY_UPDATE_NOT_REQUESTED) == 1 && SSL_do_handshake(s) == 1;
    if (p->does == S_DROPS) {
      for (size_t k = 0; ok && k < 2 + p->size; k++) {
        ok = write_all(s, m + k, 1);
        usleep(10000);
      }
    } else {
      ok = ok && write_all(s, m, 2 + p->size);
    }
  }
  while (p->does == S_FLOOD && !atomic_load(&p->stop) && SSL_key_update(s, SSL_KEY_UPDATE_NOT_REQUESTED) == 1 && SSL_do_handshake(s) == 1) {}
  if (p->does == S_HALF) (void)write_all(s, m, 2 + p->size / 2);
  if (p->does == S_SHORT) (void)write_all(s, (const uint8_t *)"\0\5hello", 7);
  free(m);
}

static void *prim_thread(void *arg) {
  prim_t *const p = arg;
  while (!atomic_load(&p->stop)) {
    struct pollfd pf = { p->lfd, POLLIN, 0 };
    if (poll(&pf, 1, 20) != 1) continue;
    const int fd = accept4(p->lfd, NULL, NULL, SOCK_CLOEXEC);      /* (blocks, as the listener does not: that one has O_NONBLOCK, for another thread of the same one may have been faster) */
    if (fd < 0) continue;
    /* (a client that has gone answers what we still send with a reset, if its host has one left in this second (prim_start()); without one a write waits for good, and with it this thread) */
    const struct timeval gone = { 3, 0 };
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &gone, sizeof(gone)) != 0) abort();
    atomic_fetch_add(&p->conns, 1);
    char b[600];
    ssize_t r;
    if (p->does >= S_SILENT) {
      if (p->does == S_PLAIN_CLOSE) {
        close(fd);
        continue;
      }
      if (p->does == S_PLAIN_TEXT) (void)!write(fd, "\0\14no TLS here, only DNS", 24);
      while ((r = read(fd, b, sizeof(b))) > 0) atomic_fetch_add(&p->octets, (unsigned)r);
      close(fd);
      continue;
    }
    SSL *const s = SSL_new(p->ctx);
    SSL_set_fd(s, fd);
    if (SSL_accept(s) == 1) {
      atomic_fetch_add(&p->up, 1);
      X509 *const x = SSL_get0_peer_certificate(s);
      pthread_mutex_lock(&g_prim_mu);
      if (x) X509_NAME_get_text_by_NID(X509_get_subject_name(x), NID_commonName, p->peer, sizeof(p->peer));
      pthread_mutex_unlock(&g_prim_mu);
      size_t n = 0, got = 0;
      while (got < sizeof(b) && (got < 2 || got < 2 + (size_t)((uint8_t)b[0] << 8 | (uint8_t)b[1])) && SSL_read_ex(s, b + got, sizeof(b) - got, &n) == 1) got += n;
      if (got > 2) {
        pthread_mutex_lock(&g_prim_mu);
        memcpy(p->req, b + 2, got - 2);
        pthread_mutex_unlock(&g_prim_mu);
        atomic_store(&p->rlen, (unsigned)got - 2);
        atomic_fetch_add(&p->requests, 1);
        answers(p, s);
      }
      if (p->does == S_NOTIFY_END) SSL_shutdown(s);
      if (p->does == S_RESET) {
        const struct linger lg = { 1, 0 };
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
      }
      if (p->does == S_ANSWER || p->does == S_KEYS || p->does == S_DROPS || p->does == S_END || p->does == S_END_KEEP)
        while (SSL_read_ex(s, b, sizeof(b), &n) == 1) {}
      if (p->does == S_END) {
        struct pollfd e = { fd, POLLIN, 0 };
        if (poll(&e, 1, 200) == 0) atomic_fetch_add(&p->waited, 1);
        SSL_shutdown(s);
        shutdown(fd, SHUT_WR);
        if (poll(&e, 1, 10000) == 1 && read(fd, b, sizeof(b)) == 0) atomic_fetch_add(&p->waited, 1);      /* (and then it does, without a reset) */
      }
      if (p->does == S_END_KEEP && atomic_load(&p->kept) < 64) {
        p->fd[atomic_load(&p->kept)] = dup(fd);
        atomic_fetch_add(&p->kept, 1);
      }
    }
    atomic_fetch_add(&p->octets, (unsigned)BIO_number_read(SSL_get_rbio(s)));
    ERR_clear_error();
    SSL_free(s);
    close(fd);
  }
  return NULL;
}

/* p has the settings; the rest is made here */
static void prim_start(prim_t *p) {
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  socklen_t sl = sizeof(a);
  if (p->id) {
    p->ctx = SSL_CTX_new(TLS_server_method());
    if (SSL_CTX_use_certificate(p->ctx, p->id->x) != 1 || SSL_CTX_use_PrivateKey(p->ctx, p->id->k) != 1 || (p->mid && SSL_CTX_add1_chain_cert(p->ctx, p->mid->x) != 1)) abort();
    if (p->max) SSL_CTX_set_max_proto_version(p->ctx, p->max);
    /* A reset is for certain only when everything before it is acknowledged: one with another number is answered with an ACK (RFC 5961 3.2), and the second reset, which that one asks for, is among the some 200 a
     * second that a FreeBSD host sends (net.inet.icmp.icmplim): beside other tests it does not come, and the client is told nothing.  With the request everything but the tickets is acknowledged: none */
    if (p->does == S_RESET && SSL_CTX_set_num_tickets(p->ctx, 0) != 1) abort();
    SSL_CTX_set_alpn_select_cb(p->ctx, alpn_cb, p);
    SSL_CTX_set_tlsext_servername_callback(p->ctx, sni_cb);
    SSL_CTX_set_tlsext_servername_arg(p->ctx, p);
    if (p->asks) {
      X509_STORE_add_cert(SSL_CTX_get_cert_store(p->ctx), p->asks->x);
      SSL_CTX_set_verify(p->ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    }
  }
  p->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
  if (bind(p->lfd, (struct sockaddr *)&a, sl) != 0 || listen(p->lfd, 128) != 0 || getsockname(p->lfd, (struct sockaddr *)&a, &sl) != 0) abort();
  p->port = ntohs(a.sin_port);
  if (pthread_create(&p->th, NULL, prim_thread, p) != 0) abort();
}

static void prim_stop(prim_t *p) {
  atomic_store(&p->stop, true);
  pthread_join(p->th, NULL);
  close(p->lfd);
  SSL_CTX_free(p->ctx);
}

/* ==== karidns-tls ==== */

typedef struct {
  link_rig_t k;
  tls_link_t *l;
  tls_shm_t *shm;
  int cert[2];
  tls_client_t *p;
  pthread_t th;
  _Atomic int rc;
} cli_t;

static void *cli_thread(void *arg) {
  cli_t *const c = arg;
  atomic_store(&c->rc, tls_client_run(c->p));
  return NULL;
}

static void cli_start(cli_t *c) {
  memset(c, 0, sizeof(*c));
  c->l = link_start(&c->k);
  if (!c->l) abort();
  dgram_pair(c->cert, 200000);
  c->shm = calloc(1, sizeof(tls_shm_t));
  atomic_store(&c->rc, -1);
  tls_client_cfg_t f = { .cert_fd = c->cert[1], .chan_fd = c->k.chan, .bell_fd = c->k.bell, .places = g_tls_cli.n, .mem = c->k.mem, .shm = c->shm };
  for (uint32_t i = 0; i < f.places; i++) f.xbell_fd[i] = c->k.xbell[i];
  c->p = tls_client_new(&f);
  if (!c->p || pthread_create(&c->th, NULL, cli_thread, c) != 0) abort();
  tls_peers_link(c->l);
}

static void cli_stop(cli_t *c, int rc) {
  tls_client_stop(c->p);
  pthread_join(c->th, NULL);
  CHECK(atomic_load(&c->rc) == rc);
  tls_client_free(c->p);
  if (!atomic_load(&c->l->gone)) tls_peers_down(c->l);
  tls_link_put(c->l);
  link_rig_free(&c->k);
  close(c->cert[0]);
  close(c->cert[1]);
  free(c->shm);
}

static int text_fd(const char *s) {
  const int fd = memfd_create("pem", MFD_CLOEXEC);
  if (fd < 0 || write(fd, s, strlen(s)) != (ssize_t)strlen(s) || lseek(fd, 0, SEEK_SET) != 0) abort();
  return fd;
}

typedef struct { const char *name; uint32_t bit; uint8_t check; const char *host; uint32_t path; const char *crt, *key, *ca; } stmt_t;
static void profile(const cli_t *c, const stmt_t *s, uint32_t seq, bool missing) {
  tls_ctx_msg_t m;
  int fds[3], n = 0;
  memset(&m, 0, sizeof(m));
  m.magic = TLS_MSG_MAGIC;
  m.type = TLS_MSG_CTX;
  m.listeners = s->bit;
  m.check = s->check;
  m.ca_path = s->path;
  m.seq = seq;
  m.missing = missing;
  snprintf(m.name, sizeof(m.name), "%s", s->name);
  snprintf(m.host, sizeof(m.host), "%s", s->host ? s->host : "");
  const char *const t[3] = { s->crt, s->key, s->ca };
  for (int i = 0; i < 3; i++) {
    if (!t[i]) continue;
    m.files |= (uint8_t)(1u << i);
    if (!missing) fds[n++] = text_fd(t[i]);
  }
  send_fds(c->cert[0], &m, sizeof(m), fds, n);
  while (n > 0) close(fds[--n]);
}

static void commit(cli_t *c, uint32_t seq, uint32_t all) {
  tls_ctx_msg_t m;
  memset(&m, 0, sizeof(m));
  m.magic = TLS_MSG_MAGIC;
  m.type = TLS_MSG_COMMIT;
  m.seq = seq;
  m.listeners = all;
  send_fds(c->cert[0], &m, sizeof(m), NULL, 0);
  CHECK(WAIT_FOR(atomic_load(&c->shm->set_seq) == seq, 10000));
}

enum { N_NAME = 0, N_ADDR, N_SYS, N_OPEN, N_MTLS, N_ALIEN, N_IPHOST, N_SYSIP, N_MID, N_ALL };
static stmt_t g_stmt[N_ALL];
static void profiles(cli_t *c, uint32_t seq) {
  g_stmt[N_NAME] = (stmt_t){ "name", 1, TLS_CHECK_CA_NAME, HOST, 11, NULL, NULL, g_ca.crt };
  g_stmt[N_ADDR] = (stmt_t){ "addr", 2, TLS_CHECK_CA_ADDR, NULL, 11, NULL, NULL, g_ca.crt };
  g_stmt[N_SYS] = (stmt_t){ "sys", 4, TLS_CHECK_SYSTEM_NAME, HOST, 0, NULL, NULL, g_ca.crt };
  g_stmt[N_OPEN] = (stmt_t){ "open", 8, TLS_CHECK_NONE, NULL, 0, NULL, NULL, NULL };
  g_stmt[N_MTLS] = (stmt_t){ "mtls", 16, TLS_CHECK_CA_NAME, HOST, 11, g_me.crt, g_me.key, g_ca.crt };
  g_stmt[N_ALIEN] = (stmt_t){ "alien", 32, TLS_CHECK_NONE, NULL, 0, g_not_me.crt, g_not_me.key, NULL };
  g_stmt[N_IPHOST] = (stmt_t){ "iphost", 64, TLS_CHECK_CA_NAME, "127.0.0.1", 11, NULL, NULL, g_ca.crt };
  g_stmt[N_SYSIP] = (stmt_t){ "sysip", 128, TLS_CHECK_SYSTEM_NAME, "2001:DB8:0::1", 0, NULL, NULL, g_ca.crt };
  g_stmt[N_MID] = (stmt_t){ "mid", 256, TLS_CHECK_CA_NAME, HOST, 12, NULL, NULL, g_mid.crt };
  for (int i = 0; i < N_ALL; i++) profile(c, &g_stmt[i], seq, false);
  commit(c, seq, 0x1ff);
}

static tls_dial_msg_t want(const stmt_t *s) {
  tls_dial_msg_t w;
  memset(&w, 0, sizeof(w));
  w.check = s->check;
  w.ca_path = s->path;
  memcpy(w.addr, "\x7f\0\0\1", 4);
  snprintf(w.profile, sizeof(w.profile), "%s", s->name);
  snprintf(w.host, sizeof(w.host), "%s", s->host ? s->host : "");
  return w;
}

/* A connected socket as the Backend hands it over: not blocking, and without the rights to change its options */
static int connected(uint16_t port) {
  const int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
  const struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  if (fd < 0 || connect(fd, (const struct sockaddr *)&a, sizeof(a)) != 0) abort();
  setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  if (fcntl(fd, F_SETFL, O_NONBLOCK) != 0) abort();
  cap_rights_t r;
  cap_rights_init(&r, CAP_READ, CAP_WRITE, CAP_EVENT, CAP_SHUTDOWN, CAP_GETPEERNAME, CAP_GETSOCKOPT);
  if (cap_rights_limit(fd, &r) != 0 && errno != ENOSYS) abort();
  return fd;
}

static tls_peer_t *dial(const tls_dial_msg_t *w, uint16_t port) {
  int why;
  tls_peer_t *p = NULL;
  CHECK(WAIT_FOR((p = tls_peer_take(false, false, &why)) != NULL, 10000));
  if (!p) abort();
  const int fd = connected(port);
  CHECK(tls_peer_dial(p, w, fd));
  close(fd);
  return p;
}

static const uint8_t k_req[40] = { 0x12, 0x34, 0, 0, 0, 1 };

/* One transfer.  The number of whole messages, each looked at, and *why it ended; -1: no UP */
static int transfer(const tls_dial_msg_t *w, const prim_t *s, int *why, uint64_t *note, tls_up_msg_t *up) {
  static uint8_t buf[TLS_FRAME_MAX];
  tls_up_msg_t u;
  tls_peer_t *const p = dial(w, s->port);
  int n = -1;
  if (tls_peer_up(p, up ? up : &u, INT64_MAX)) {
    CHECK(tls_peer_send(p, k_req, sizeof(k_req)));
    uint32_t len;
    for (n = 0; (len = tls_peer_read(p, buf, 20000, dns_mono_ms() + 60000)) > 0; n++) {
      bool ok = len == s->size;
      for (uint32_t k = 0; ok && k < len; k++) ok = buf[k] == octet((unsigned)n, k);
      CHECK(ok);
      if ((unsigned)n + 1 == s->n && s->does != S_NOTIFY_END && s->does != S_FIN && s->does != S_RESET && s->does != S_HALF && s->does != S_SHORT) {      /* it does not end by itself */
        n++;
        break;
      }
    }
  }
  *why = p->why;
  if (note) *note = p->note;
  tls_peer_give(p);
  return n;
}

/* ==== the tests ==== */

/* Every way to check a peer against every kind of certificate */
static void test_certificates(cli_t *c) {
  const struct { const char *what; const id_t_ *id, *mid; int stmt; int why; } t[] = {
    { "name", &g_good, NULL, N_NAME, 0 }, { "a wildcard", &g_wild, NULL, N_NAME, 0 }, { "address", &g_good, NULL, N_ADDR, 0 }, { "a CA of the system", &g_good, NULL, N_SYS, 0 },
    { "an address as the name", &g_good, NULL, N_IPHOST, 0 }, { "an IPv6 address as the name", &g_v6, NULL, N_SYSIP, 0 }, { "a chain", &g_leaf, &g_mid, N_NAME, 0 },
    { "nothing, good", &g_good, NULL, N_OPEN, 0 }, { "nothing, expired", &g_expired, NULL, N_OPEN, 0 }, { "nothing, foreign", &g_stranger, NULL, N_OPEN, 0 }, { "nothing, self-signed", &g_self, NULL, N_OPEN, 0 },
    { "only a CN", &g_cn, NULL, N_NAME, TLS_E_NAME }, { "another name", &g_other, NULL, N_NAME, TLS_E_NAME }, { "another address", &g_other, NULL, N_ADDR, TLS_E_NAME },
    { "a name, but no address", &g_wild, NULL, N_ADDR, TLS_E_NAME }, { "another name (system)", &g_other, NULL, N_SYS, TLS_E_NAME }, { "another address as the name", &g_other, NULL, N_IPHOST, TLS_E_NAME },
    { "expired", &g_expired, NULL, N_NAME, TLS_E_EXPIRED }, { "expired (address)", &g_expired, NULL, N_ADDR, TLS_E_EXPIRED }, { "expired (system)", &g_expired, NULL, N_SYS, TLS_E_EXPIRED },
    { "not valid yet", &g_early, NULL, N_NAME, TLS_E_NOT_YET }, { "a foreign CA", &g_stranger, NULL, N_NAME, TLS_E_CHAIN }, { "a foreign CA (address)", &g_stranger, NULL, N_ADDR, TLS_E_CHAIN },
    { "a foreign CA (system)", &g_stranger, NULL, N_SYS, TLS_E_CHAIN }, { "a foreign CA, sent with it", &g_stranger, &g_foreign, N_NAME, TLS_E_CHAIN }, { "self-signed", &g_self, NULL, N_NAME, TLS_E_CHAIN },
    { "a chain without its middle", &g_leaf, NULL, N_NAME, TLS_E_CHAIN }, { "an expired middle", &g_old_leaf, &g_old_mid, N_NAME, TLS_E_EXPIRED },
    { "a CA that is itself not the root", &g_leaf, NULL, N_MID, TLS_E_CHAIN }, { "for clients only", &g_client_only, NULL, N_NAME, TLS_E_CERT },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    prim_t s = { .id = t[i].id, .mid = t[i].mid, .n = 2, .size = 700 };
    prim_start(&s);
    const stmt_t *const st = &g_stmt[t[i].stmt];
    const tls_dial_msg_t w = want(st);
    int why = 0;
    uint64_t note = 0;
    tls_up_msg_t u;
    memset(&u, 0, sizeof(u));
    const unsigned long long e0 = atomic_load(&c->shm->handshake_errors), h0 = atomic_load(&c->shm->handshakes);
    const int n = transfer(&w, &s, &why, &note, &u);
    prim_stop(&s);
    const bool ok = t[i].why == 0 ? n == 2 : n == -1 && why == t[i].why;
    if (!ok) printf("  %s: %d messages, %d (%s)\n", t[i].what, n, why, tls_peer_why_text(why));
    CHECK(ok);
    CHECK(atomic_load(&s.requests) == (t[i].why == 0));      /* (never one to somebody who has failed the check) */
    if (t[i].why == 0) {
      CHECK(s.rlen == sizeof(k_req) && memcmp(s.req, k_req, sizeof(k_req)) == 0);
      CHECK(u.version == 0x0304 && u.dot == 1 && u.check == st->check && u.group != 0 && u.set == 1);
      if (st->check == TLS_CHECK_CA_ADDR) CHECK(!u.v6 && memcmp(u.addr, "\x7f\0\0\1", 4) == 0 && !u.host[0]);
      else CHECK(strcmp(u.host, st->host ? st->host : "") == 0);
      CHECK(strcmp(s.sni, t[i].stmt == N_NAME || t[i].stmt == N_SYS ? HOST : "-") == 0);      /* (RFC 6066 3: names, no addresses) */
      CHECK(atomic_load(&c->shm->handshakes) == h0 + 1);
    } else {
      CHECK(WAIT_FOR(atomic_load(&c->shm->handshake_errors) == e0 + 1, 5000));
    }
    const time_t now = time(NULL);
    if (why == TLS_E_EXPIRED) CHECK((time_t)note > now - DAY - 600 && (time_t)note <= now - DAY);
    if (why == TLS_E_NOT_YET) CHECK((time_t)note > now + DAY - 600 && (time_t)note <= now + DAY);
  }
}

/* The settings of the two sides differ, or the statement cannot be used: the primary does not get an octet */
static void test_settings(cli_t *c) {
  prim_t s = { .id = &g_good, .n = 1, .size = 100 };
  prim_start(&s);
  int why;
  const struct { const char *what; int stmt, what_differs, why; } t[] = {
    { "another name", N_NAME, 1, TLS_E_SETTINGS }, { "no name", N_NAME, 2, TLS_E_SETTINGS }, { "another ca-file", N_NAME, 3, TLS_E_SETTINGS }, { "nothing is to be checked", N_NAME, 4, TLS_E_SETTINGS },
    { "nothing is checked", N_OPEN, 5, TLS_E_SETTINGS }, { "the address instead of the name", N_NAME, 6, TLS_E_SETTINGS }, { "the CA of a file instead of the system's", N_SYS, 7, TLS_E_SETTINGS },
    { "a statement that is not there", N_NAME, 8, TLS_E_PROFILE }, { "no way at all", N_OPEN, 9, TLS_E_SETTINGS }, { "a name without its end", N_NAME, 10, TLS_E_SETTINGS },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    tls_dial_msg_t w = want(&g_stmt[t[i].stmt]);
    switch (t[i].what_differs) {
      case 1: w.host[0] = 'q'; break;
      case 2: w.host[0] = '\0'; break;
      case 3: w.ca_path++; break;
      case 4: w.check = TLS_CHECK_NONE; break;
      case 5: w.check = TLS_CHECK_CA_NAME; break;
      case 6: w.check = TLS_CHECK_CA_ADDR; break;
      case 7: w.check = TLS_CHECK_CA_NAME; break;
      case 8: snprintf(w.profile, sizeof(w.profile), "names"); break;
      case 9: w.check = TLS_CHECK_UNSET; break;
      default: memset(w.host, 'a', sizeof(w.host)); break;
    }
    const int n = transfer(&w, &s, &why, NULL, NULL);
    if (n != -1 || why != t[i].why) printf("  %s: %d, %s\n", t[i].what, n, tls_peer_why_text(why));
    CHECK(n == -1 && why == t[i].why);
  }
  CHECK(WAIT_FOR(atomic_load(&s.conns) == sizeof(t) / sizeof(t[0]), 5000) && atomic_load(&s.octets) == 0 && atomic_load(&s.requests) == 0);
  /* the name of a statement is the same in any case, as in the configuration; and `ephemeral` needs none */
  tls_dial_msg_t w = want(&g_stmt[N_NAME]);
  snprintf(w.profile, sizeof(w.profile), "NAME");
  CHECK(transfer(&w, &s, &why, NULL, NULL) == 1);
  w = want(&(stmt_t){ .name = "ephemeral", .check = TLS_CHECK_NONE });
  CHECK(transfer(&w, &s, &why, NULL, NULL) == 1);
  /* what the Backend wants by mistake for `ephemeral` */
  w.check = TLS_CHECK_CA_NAME;
  snprintf(w.host, sizeof(w.host), HOST);
  CHECK(transfer(&w, &s, &why, NULL, NULL) == -1 && why == TLS_E_SETTINGS);
  prim_stop(&s);
  (void)c;
}

/* What the peer can do instead of TLS 1.3 with "dot", and instead of an answer */
static void test_peers(cli_t *c) {
  const struct { const char *what; prim_t s; int stmt, n, why, note; } t[] = {
    { "TLS 1.2", { .id = &g_good, .max = TLS1_2_VERSION, .n = 1, .size = 20 }, N_NAME, -1, TLS_E_VERSION, 70 },
    { "no ALPN", { .id = &g_good, .alpn = ALPN_NONE, .n = 1, .size = 20 }, N_NAME, -1, TLS_E_ALPN, 0 },
    { "no ALPN, nothing checked", { .id = &g_good, .alpn = ALPN_NONE, .n = 1, .size = 20 }, N_OPEN, -1, TLS_E_ALPN, 0 },
    { "ALPN refused", { .id = &g_good, .alpn = ALPN_REFUSE, .n = 1, .size = 20 }, N_NAME, -1, TLS_E_ALPN, 120 },
    { "it ends the connection", { .does = S_PLAIN_CLOSE }, N_NAME, -1, TLS_E_NO_TLS, 0 },
    { "it answers something else", { .does = S_PLAIN_TEXT }, N_OPEN, -1, TLS_E_NO_TLS, 0 },
    { "our certificate", { .id = &g_good, .asks = &g_ca, .n = 3, .size = 30 }, N_MTLS, 3, 0, 0 },
    { "it wants a certificate", { .id = &g_good, .asks = &g_ca, .n = 3, .size = 30 }, N_NAME, 0, TLS_E_REFUSED, 116 },
    { "it refuses ours", { .id = &g_good, .asks = &g_ca, .n = 3, .size = 30 }, N_ALIEN, 0, TLS_E_REFUSED, 48 },
    { "a close_notify", { .id = &g_good, .does = S_NOTIFY_END, .n = 5, .size = 12 }, N_NAME, 5, TLS_E_CLOSED, 0 },
    { "a FIN", { .id = &g_good, .does = S_FIN, .n = 5, .size = 65535 }, N_NAME, 5, TLS_E_CLOSED, 0 },
    { "a reset", { .id = &g_good, .does = S_RESET, .n = 0, .size = 12 }, N_NAME, 0, TLS_E_LOST, 0 },
    { "half a message", { .id = &g_good, .does = S_HALF, .n = 2, .size = 30000 }, N_NAME, 2, TLS_E_CLOSED, 0 },
    { "a message without a header", { .id = &g_good, .does = S_SHORT, .n = 2, .size = 300 }, N_NAME, 2, TLS_E_MESSAGE, 5 },
    { "200 key updates before each message", { .id = &g_good, .does = S_KEYS, .n = 5, .size = 300 }, N_NAME, 5, 0, 0 },
    { "an octet at a time", { .id = &g_good, .does = S_DROPS, .n = 1, .size = 60 }, N_NAME, 1, 0, 0 },
    { "6 MB", { .id = &g_good, .does = S_NOTIFY_END, .n = 100, .size = 60000 }, N_NAME, 100, TLS_E_CLOSED, 0 },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    prim_t s = t[i].s;
    prim_start(&s);
    const tls_dial_msg_t w = want(&g_stmt[t[i].stmt]);
    int why = 0;
    uint64_t note = 0;
    const int n = transfer(&w, &s, &why, &note, NULL);
    prim_stop(&s);
    /* (a peer that refuses our certificate says so behind our handshake: the UP was there.  Its alert and the end of the connection can cross our request) */
    const bool late = t[i].why == TLS_E_REFUSED && n == 0 && why == TLS_E_LOST;
    if (late) printf("  %s: only the end of the connection was seen\n", t[i].what);
    if (!late && (n != t[i].n || why != t[i].why)) printf("  %s: %d messages, %d (%s), %llu\n", t[i].what, n, why, tls_peer_why_text(why), (unsigned long long)note);
    CHECK(late || (n == t[i].n && why == t[i].why && note == (uint64_t)t[i].note));
    CHECK(atomic_load(&s.requests) == (n >= 0 && t[i].why != TLS_E_REFUSED));
    if (t[i].stmt == N_MTLS) CHECK(strcmp(s.peer, "secondary.example.test") == 0);
  }
  /* one that says nothing: 10 s, and then it is told apart from the others */
  prim_t s = { .does = S_SILENT };
  prim_start(&s);
  const tls_dial_msg_t w = want(&g_stmt[N_NAME]);
  tls_peer_t *const p = dial(&w, s.port);
  tls_up_msg_t u;
  CHECK(WAIT_FOR(atomic_load(&c->shm->active) == 1, 5000));
  atomic_fetch_add(&g_tls_test_later_ms, 11000);
  const int64_t t0 = dns_mono_ms();
  CHECK(!tls_peer_up(p, &u, INT64_MAX) && p->why == TLS_E_TIME && dns_mono_ms() - t0 < 5000);
  tls_peer_give(p);
  CHECK(WAIT_FOR(atomic_load(&c->shm->active) == 0, 5000));
  CHECK(WAIT_FOR(atomic_load(&s.octets) > 100, 10000));      /* a ClientHello */
  prim_stop(&s);
}

/* A peer that keeps karidns-tls busy without saying anything does not hold up the others, and one that sends a long message slowly does not run into the idle limit */
static void test_slow_peers(cli_t *c) {
  static uint8_t buf[TLS_FRAME_MAX];
  tls_up_msg_t u;
  const tls_dial_msg_t w = want(&g_stmt[N_NAME]);
  prim_t flood = { .id = &g_good, .does = S_FLOOD }, s = { .id = &g_good, .n = 20, .size = 50000 }, drops = { .id = &g_good, .does = S_DROPS, .n = 1, .size = 98 };
  prim_start(&flood);
  prim_start(&s);
  prim_start(&drops);
  tls_peer_t *const p = dial(&w, flood.port);
  CHECK(tls_peer_up(p, &u, INT64_MAX) && tls_peer_send(p, k_req, sizeof(k_req)) && WAIT_FOR(atomic_load(&flood.requests) == 1, 5000));
  usleep(50000);
  int why;
  const int64_t t0 = dns_mono_ms();
  CHECK(transfer(&w, &s, &why, NULL, NULL) == 20 && dns_mono_ms() - t0 < 10000);
  CHECK(tls_peer_read(p, buf, 200, 0) == 0 && p->why == TLS_E_IDLE);      /* (what carries nothing is nothing) */
  tls_peer_give(p);
  tls_peer_t *const q = dial(&w, drops.port);      /* 100 octets, more than a second */
  CHECK(tls_peer_up(q, &u, INT64_MAX) && tls_peer_send(q, k_req, sizeof(k_req)) && tls_peer_read(q, buf, 600, 0) == 98);
  tls_peer_give(q);
  /* ... also when many such records lie in the socket at once: karidns-tls stops reading while the ring is full, and 200 of them come before each message */
  prim_t keys = { .id = &g_good, .does = S_KEYS, .n = 12, .size = 60000 };
  prim_start(&keys);
  tls_peer_t *const y = dial(&w, keys.port);
  CHECK(tls_peer_up(y, &u, INT64_MAX) && tls_peer_send(y, k_req, sizeof(k_req)));
  usleep(400000);
  for (unsigned i = 0; i < 12; i++) CHECK(tls_peer_read(y, buf, 10000, 0) == 60000 && buf[9] == octet(i, 9));
  tls_peer_give(y);
  prim_stop(&keys);
  CHECK(atomic_load(&g_tls_test_call_reads) > 32 && atomic_load(&g_tls_test_call_reads) <= 64);
  CHECK(WAIT_FOR(atomic_load(&c->shm->active) == 0, 5000));
  prim_stop(&flood);
  prim_stop(&s);
  prim_stop(&drops);
}

/* A thread that hands over its socket and leaves, all between two looks of karidns-tls: the socket lies in the channel, and the place says already that it was left */
static int g_quick_fd;
static _Atomic uint32_t g_quick_use, g_quick_place;
static cli_t *g_quick;
static void quick_leave(int after) {
  int why;
  if (after) {                             /* the place may have come back by now, but only together with its socket: the next one who takes it would else meet that message */
    CHECK(atomic_load(&g_quick->k.mem->place[atomic_load(&g_quick_place)].rel.v) != atomic_load(&g_quick_use) || poll(&(struct pollfd){ g_quick->k.chan, POLLIN, 0 }, 1, 0) == 0);
    atomic_store(&g_tls_test_turn, NULL);
    return;
  }
  const tls_dial_msg_t w = want(&g_stmt[N_NAME]);
  tls_peer_t *const p = tls_peer_take(false, false, &why);
  if (!p) abort();
  CHECK(tls_peer_dial(p, &w, g_quick_fd));
  atomic_store(&g_quick_place, p->i);
  atomic_store(&g_quick_use, p->use);
  tls_peer_give(p);
}

/* The thread leaves at any moment: the socket is closed, and the place comes back */
static void test_leave(cli_t *c) {
  static uint8_t buf[TLS_FRAME_MAX];
  tls_up_msg_t u;
  const tls_dial_msg_t w = want(&g_stmt[N_NAME]);
  prim_t s = { .id = &g_good, .n = 1000, .size = 60000 }, silent = { .does = S_SILENT };
  prim_start(&s);
  prim_start(&silent);
  for (int k = 0; k < 4; k++) {
    tls_peer_t *const p = dial(&w, k == 0 ? silent.port : s.port);
    if (k == 1) CHECK(tls_peer_up(p, &u, INT64_MAX));
    if (k == 2) CHECK(tls_peer_up(p, &u, INT64_MAX) && tls_peer_send(p, k_req, sizeof(k_req)) && tls_peer_read(p, buf, 10000, 0) == 60000);
    if (k == 3) {                          /* ... that has not read for a while: the ring is full, and karidns-tls waits for room */
      CHECK(tls_peer_up(p, &u, INT64_MAX) && tls_peer_send(p, k_req, sizeof(k_req)));
      usleep(200000);
      const uint32_t moved = atomic_load(&p->m->moved.v);
      usleep(200000);
      CHECK(atomic_load(&p->m->moved.v) == moved && moved > 0);      /* (it does not read on without end) */
      for (unsigned i = 0; i < 100; i++) CHECK(tls_peer_read(p, buf, 10000, 0) == 60000 && buf[7] == octet(i, 7));
    }
    const uint32_t i = p->i, use = p->use;
    tls_peer_give(p);
    CHECK(WAIT_FOR(atomic_load(&c->k.mem->place[i].rel.v) == use, 5000) && WAIT_FOR(atomic_load(&c->shm->active) == 0, 5000));
  }
  /* a socket that was lost on the way: nobody opens the place, and it comes back all the same */
  int why;
  tls_peer_t *const p = tls_peer_take(false, false, &why);
  if (!p) abort();
  const uint32_t i = p->i, use = p->use;
  p->dialed = true;
  tls_peer_give(p);
  CHECK(WAIT_FOR(atomic_load(&c->k.mem->place[i].rel.v) == use, 5000));
  /* ... and one that is left while its socket still lies in the channel is not taken for one of those */
  for (int k = 0; k < 3000; k++) {
    tls_peer_t *q;
    CHECK(WAIT_FOR((q = tls_peer_take(false, false, &why)) != NULL, 10000));
    if (!q) break;
    const int fd = dup(silent.lfd);
    CHECK(tls_peer_dial(q, &w, fd));
    close(fd);
    tls_peer_give(q);
  }
  CHECK(atomic_load(&c->rc) == -1 && WAIT_FOR(atomic_load(&c->shm->active) == 0, 5000));
  g_quick = c;
  g_quick_fd = connected(silent.port);
  atomic_store(&g_tls_test_turn, quick_leave);
  /* (rung until it has been heard: a bell for a thread that is awake is none, and one that finds no work then sleeps for good) */
  CHECK(WAIT_FOR((tls_bell(&c->k.mem->t_wait.v, TLS_WANT_DATA, &c->k.mem->place[0].rings, c->l->fd[TLS_LINK_PEER_BELL]), atomic_load(&g_quick_use) != 0), 5000) &&
        WAIT_FOR(atomic_load(&c->k.mem->place[atomic_load(&g_quick_place)].rel.v) == atomic_load(&g_quick_use), 5000));
  CHECK(!WAIT_FOR(atomic_load(&c->rc) != -1, 200));
  close(g_quick_fd);
  prim_stop(&s);
  prim_stop(&silent);
}

/* A connection that we have ended keeps its socket until the peer has ended it too, so that its last octets are not answered with a reset: not its place, not for longer than 2 s, and not more than 32 */
static unsigned ended(const prim_t *s, unsigned from, unsigned to) {
  unsigned n = 0;
  for (unsigned i = from; i < to; i++) {
    struct pollfd e = { s->fd[i], POLLIN, 0 };
    char b;
    n += poll(&e, 1, 0) == 1 && recv(s->fd[i], &b, 1, MSG_PEEK | MSG_DONTWAIT) <= 0;
  }
  return n;
}
static void test_ends(cli_t *c) {
  const tls_dial_msg_t w = want(&g_stmt[N_NAME]);
  int why;
  prim_t s = { .id = &g_good, .does = S_END, .n = 2, .size = 100 }, k = { .id = &g_good, .does = S_END_KEEP, .n = 1, .size = 100 }, big = { .id = &g_good, .does = S_ANSWER, .n = 3, .size = 60000 };
  prim_start(&s);
  for (int i = 0; i < 3; i++) CHECK(transfer(&w, &s, &why, NULL, NULL) == 2);
  CHECK(WAIT_FOR(atomic_load(&s.waited) == 6, 15000));
  if (atomic_load(&s.waited) != 6) printf("  %u of 6\n", atomic_load(&s.waited));
  prim_stop(&s);
  prim_start(&k);
  const int64_t t0 = dns_mono_ms();
  for (int i = 0; i < 40; i++) CHECK(transfer(&w, &k, &why, NULL, NULL) == 1);
  CHECK(WAIT_FOR(atomic_load(&k.kept) == 40, 5000) && WAIT_FOR(ended(&k, 0, 8) == 8, 1000));      /* the oldest ones gave way */
  const unsigned others = ended(&k, 8, 40);
  CHECK(others == 0 || dns_mono_ms() - t0 >= 2000);
  CHECK(WAIT_FOR(atomic_load(&c->shm->active) == 0, 1500));      /* (its thread counts a moment after we have given the place back; before the 2 s of the sockets are over) */
  CHECK(WAIT_FOR(ended(&k, 0, 40) == 40, 15000));      /* the time of the others is over after 2 s, and nothing else happens meanwhile */
  prim_stop(&k);
  for (unsigned i = 0; i < atomic_load(&k.kept); i++) close(k.fd[i]);
  prim_start(&big);                        /* one that goes on sending is not listened to without end */
  tls_up_msg_t u;
  tls_peer_t *const p = dial(&w, big.port);
  CHECK(tls_peer_up(p, &u, INT64_MAX) && tls_peer_send(p, k_req, sizeof(k_req)));
  tls_peer_give(p);
  prim_stop(&big);
  CHECK(WAIT_FOR(atomic_load(&c->shm->active) == 0, 5000));
}

/* All places at the same time, beside one that is silent */
static prim_t g_many;
static void *many_thread(void *arg) {
  const tls_dial_msg_t w = want(&g_stmt[(uintptr_t)arg % 2 ? N_NAME : N_ADDR]);
  uint8_t *const buf = malloc(TLS_FRAME_MAX);
  for (int k = 0; k < 5; k++) {
    tls_up_msg_t u;
    tls_peer_t *const p = dial(&w, g_many.port);
    unsigned n = 0;
    if (tls_peer_up(p, &u, INT64_MAX) && tls_peer_send(p, k_req, sizeof(k_req)))
      while (n < g_many.n && tls_peer_read(p, buf, 30000, 0) == g_many.size && buf[g_many.size - 1] == octet(n, g_many.size - 1)) n++;
    CHECK(n == g_many.n);
    if (n != g_many.n) printf("  %u messages, %s\n", n, tls_peer_why_text(p->why));
    tls_peer_give(p);
  }
  free(buf);
  return NULL;
}

static void test_many(cli_t *c) {
  pthread_t t[31];
  g_many = (prim_t){ .id = &g_good, .n = 20, .size = 40000 };
  prim_t silent = { .does = S_SILENT };
  prim_start(&g_many);
  prim_start(&silent);
  pthread_t more[8];                       /* (the primary serves one connection for each of its threads) */
  for (int i = 0; i < 8; i++)
    if (pthread_create(&more[i], NULL, prim_thread, &g_many) != 0) abort();
  const tls_dial_msg_t w = want(&g_stmt[N_NAME]);
  tls_peer_t *const p = dial(&w, silent.port);
  for (uintptr_t i = 0; i < 31; i++)
    if (pthread_create(&t[i], NULL, many_thread, (void *)i) != 0) abort();
  for (int i = 0; i < 31; i++) pthread_join(t[i], NULL);
  tls_peer_give(p);
  prim_stop(&g_many);
  for (int i = 0; i < 8; i++) pthread_join(more[i], NULL);
  prim_stop(&silent);
  CHECK(atomic_load(&g_many.requests) == 31 * 5 && WAIT_FOR(atomic_load(&c->shm->active) == 0, 5000));
  CHECK(tls_peers_tick(c->l, 1) == TLS_OK && atomic_load(&c->rc) == -1);
}

/* Files that change, that cannot be used, and that cannot be read */
static void test_reload(cli_t *c) {
  prim_t s = { .id = &g_stranger, .n = 1, .size = 100 }, good = { .id = &g_good, .n = 1, .size = 100 };
  int why;
  prim_start(&s);
  prim_start(&good);
  stmt_t n = g_stmt[N_NAME];
  tls_dial_msg_t w = want(&n);
  uint32_t seq = 20;
#define GETS(sv, y) (transfer(&w, &(sv), &why, NULL, NULL) == 1 ? (y) == 0 : why == (y))
  CHECK(GETS(s, TLS_E_CHAIN) && GETS(good, 0));
  /* the ca-file has other contents: the next connection, and with the number of the set */
  n.ca = g_foreign.crt;
  profile(c, &n, ++seq, false);
  commit(c, seq, 0x1ff);
  tls_up_msg_t u;
  CHECK(GETS(good, TLS_E_CHAIN) && transfer(&w, &s, &why, NULL, &u) == 1 && u.set == seq);
  /* the same file cannot be read now, or has nothing in it: what was loaded stays */
  const unsigned long long e0 = atomic_load(&c->shm->reload_errors);
  profile(c, &n, ++seq, true);
  commit(c, seq, 0x1ff);
  CHECK(GETS(s, 0) && atomic_load(&c->shm->set_refused) == 1 && atomic_load(&c->shm->listeners_down) == 0 && atomic_load(&c->shm->reload_errors) == e0);      /* (the manager has counted it) */
  static const char *const bad[] = { "", "no PEM", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" };
  for (int i = 0; i < 3; i++) {
    n.ca = bad[i];
    profile(c, &n, ++seq, false);
    commit(c, seq, 0x1ff);
    CHECK(GETS(s, 0) && atomic_load(&c->shm->set_refused) == 1 && atomic_load(&c->shm->reload_errors) == e0 + 1 + (unsigned)i);
  }
  /* what OpenSSL's own loader takes, and so named: a CA that is there twice, and one as "TRUSTED CERTIFICATE" */
  {
    static char twice[3 * 4096];
    BIO *const b = BIO_new(BIO_s_mem());
    if (PEM_write_bio_X509_AUX(b, g_foreign.x) != 1) abort();
    char *t;
    const long tl = BIO_get_mem_data(b, &t);
    snprintf(twice, sizeof(twice), "%s%s%.*s", g_ca.crt, g_ca.crt, (int)tl, t);
    CHECK(strstr(twice, "BEGIN TRUSTED CERTIFICATE") != NULL);
    n.ca = twice;
    profile(c, &n, ++seq, false);
    commit(c, seq, 0x1ff);
    CHECK(GETS(s, 0) && GETS(good, 0) && atomic_load(&c->shm->set_refused) == 0);
    BIO_free(b);
    n.ca = g_foreign.crt;                  /* (as before) */
    profile(c, &n, ++seq, false);
    commit(c, seq, 0x1ff);
    CHECK(GETS(good, TLS_E_CHAIN));
  }
  /* another ca-file that cannot be read: nobody is asked with the one before, and with what was wanted before nobody either */
  n.path = 99;
  profile(c, &n, ++seq, true);
  commit(c, seq, 0x1ff);
  CHECK(GETS(s, TLS_E_SETTINGS) && atomic_load(&c->shm->listeners_down) == 1);
  w = want(&n);
  CHECK(GETS(s, TLS_E_FILES) && GETS(good, TLS_E_FILES));
  /* it is there now */
  n.ca = g_ca.crt;
  profile(c, &n, ++seq, false);
  commit(c, seq, 0x1ff);
  CHECK(GETS(good, 0) && GETS(s, TLS_E_CHAIN) && atomic_load(&c->shm->listeners_down) == 0 && atomic_load(&c->shm->set_refused) == 0);
  /* another name, the same ca-file, which cannot be read: the new name counts */
  n.host = "other.example.test";
  profile(c, &n, ++seq, true);
  commit(c, seq, 0x1ff);
  CHECK(GETS(good, TLS_E_SETTINGS));
  w = want(&n);
  CHECK(GETS(good, TLS_E_NAME));
  /* it was verified, and is not any more; and back: without its file it does not go on unverified */
  n = (stmt_t){ .name = "name", .bit = 1, .check = TLS_CHECK_NONE };
  profile(c, &n, ++seq, false);
  commit(c, seq, 0x1ff);
  CHECK(GETS(s, TLS_E_SETTINGS));
  w = want(&n);
  CHECK(GETS(s, 0));
  n = g_stmt[N_NAME];
  profile(c, &n, ++seq, true);
  commit(c, seq, 0x1ff);
  CHECK(GETS(s, TLS_E_SETTINGS));
  w = want(&n);
  CHECK(GETS(s, TLS_E_FILES) && atomic_load(&s.requests) == 7);
  /* files that do not fit the message, and a statement that is no good by itself */
  static const struct { int what; } odd[] = { { 0 }, { 1 }, { 2 }, { 3 }, { 4 } };
  for (size_t i = 0; i < sizeof(odd) / sizeof(odd[0]); i++) {
    tls_ctx_msg_t m;
    int fd = text_fd(g_ca.crt);
    memset(&m, 0, sizeof(m));
    m.magic = TLS_MSG_MAGIC, m.type = TLS_MSG_CTX, m.listeners = 1, m.check = TLS_CHECK_CA_NAME, m.files = TLS_FILE_CA, m.ca_path = n.path, m.seq = seq;
    snprintf(m.name, sizeof(m.name), "name");
    snprintf(m.host, sizeof(m.host), HOST);
    if (odd[i].what == 0) m.files |= TLS_FILE_CERT;      /* (one of two was lost) */
    if (odd[i].what == 1) m.files = 0;                   /* (nobody says what it is: never "no ca-file") */
    if (odd[i].what == 2) m.check = TLS_CHECK_UNSET;
    if (odd[i].what == 3) m.protocols = TLS_MSG_PROTO_1_2;
    if (odd[i].what == 4) snprintf(m.cipher_suites, sizeof(m.cipher_suites), "TLS_NONSENSE");
    send_fds(c->cert[0], &m, sizeof(m), &fd, odd[i].what != 1);
    close(fd);
    commit(c, ++seq, 0x1ff);
    w = want(&n);
    w.check = m.check;
    CHECK(GETS(good, TLS_E_FILES) && atomic_load(&c->shm->listeners_down) == 1);
  }
  /* from "nothing" to the CAs of the system, which cannot be read: both have no ca-file, and the context of before verifies nobody */
  n = (stmt_t){ .name = "name", .bit = 1, .check = TLS_CHECK_NONE };
  profile(c, &n, ++seq, false);
  commit(c, seq, 0x1ff);
  n = (stmt_t){ "name", 1, TLS_CHECK_SYSTEM_NAME, HOST, 0, NULL, NULL, g_ca.crt };
  profile(c, &n, ++seq, true);
  commit(c, seq, 0x1ff);
  w = want(&n);
  CHECK(GETS(good, TLS_E_FILES));
  /* messages that are none; a set with one of them is not complete */
  char junk[7] = { 0 };
  const int jf = text_fd("x");
  send_fds(c->cert[0], junk, sizeof(junk), &jf, 1);
  close(jf);
  profile(c, &g_stmt[N_NAME], ++seq, false);
  commit(c, seq, 0x1ff);
  w = want(&g_stmt[N_NAME]);
  CHECK(GETS(good, 0) && atomic_load(&c->shm->set_refused) == 1);
  /* the statements have other places now (their bits), and one is gone */
  stmt_t a = g_stmt[N_ADDR];
  a.bit = 1;
  n = g_stmt[N_NAME];
  n.bit = 2;
  n.ca = "no PEM";
  n.path = 100;
  profile(c, &a, ++seq, false);
  profile(c, &n, seq, false);
  commit(c, seq, 3);
  CHECK(atomic_load(&c->shm->listeners_down) == 2);
  w = want(&g_stmt[N_OPEN]);
  CHECK(GETS(good, TLS_E_PROFILE));
  w = want(&g_stmt[N_ADDR]);
  CHECK(GETS(good, 0));
  /* a statement that is gone, and whose place another one has now */
  a.bit = 2;
  profile(c, &a, ++seq, false);
  commit(c, seq, 2);
  w = want(&n);
  CHECK(GETS(good, TLS_E_PROFILE));
  w = want(&a);
  CHECK(GETS(good, 0));
  /* a name is to be compared, and there is none on either side */
  a = (stmt_t){ "noname", 2, TLS_CHECK_CA_NAME, "", 11, NULL, NULL, g_ca.crt };
  profile(c, &a, ++seq, false);
  commit(c, seq, 3);
  w = want(&a);
  CHECK(GETS(good, TLS_E_SETTINGS));
  a = g_stmt[N_ADDR];
  /* as many as there can be, and a set in which all of them have other names: the new ones come before the old ones go */
  char names[2][16][8];
  stmt_t many[2][16];
  for (int set = 0; set < 2; set++) {
    seq++;
    for (int i = 0; i < 16; i++) {
      snprintf(names[set][i], sizeof(names[set][i]), "%c%d", "pq"[set], i);
      many[set][i] = (stmt_t){ names[set][i], 1u << i, TLS_CHECK_CA_NAME, HOST, 11, NULL, NULL, g_ca.crt };
      profile(c, &many[set][i], seq, false);
    }
    commit(c, seq, 0xffff);
    CHECK(atomic_load(&c->shm->set_refused) == 0 && atomic_load(&c->shm->listeners_down) == 0);
    for (int i = 0; i < 16; i += 5) {
      w = want(&many[set][i]);
      CHECK(GETS(good, 0));
    }
  }
  w = want(&many[0][0]);
  CHECK(GETS(good, TLS_E_PROFILE));
  /* a set of which the message about q3 was lost, and another one has its bit now: what was loaded for it stays, as the log says.  The next set is complete, and has no q3 */
  seq++;
  const int lost = text_fd("x");
  send_fds(c->cert[0], junk, sizeof(junk), &lost, 1);
  close(lost);
  many[1][4].bit = 8;
  profile(c, &many[1][4], seq, false);
  commit(c, seq, 8);
  w = want(&many[1][3]);
  CHECK(GETS(good, 0) && atomic_load(&c->shm->set_refused) == 1 && atomic_load(&c->shm->listeners_down) == 0);
  profile(c, &many[1][4], ++seq, false);
  commit(c, seq, 8);
  CHECK(GETS(good, TLS_E_PROFILE));
  w = want(&many[1][4]);
  CHECK(GETS(good, 0));
  /* one that cannot be: the reserved name */
  a.name = "ephemeral";
  profile(c, &a, ++seq, false);
  commit(c, seq, 3);
  CHECK(atomic_load(&c->shm->set_refused) == 1);
  w = want(&(stmt_t){ .name = "ephemeral", .check = TLS_CHECK_NONE });
  CHECK(GETS(s, 0));
  prim_stop(&s);
  prim_stop(&good);
}

/* Before the first set is complete no socket is taken: it waits; and a Backend that breaks the rules is the end */
static void test_begin_and_end(void) {
  cli_t c;
  prim_t s = { .id = &g_good, .n = 1, .size = 100 };
  prim_start(&s);
  for (int k = 0; k < 3; k++) {
    cli_start(&c);
    g_stmt[N_NAME] = (stmt_t){ "name", 1, TLS_CHECK_CA_NAME, HOST, 11, NULL, NULL, g_ca.crt };
    const tls_dial_msg_t w = want(&g_stmt[N_NAME]);
    tls_peer_t *const p = dial(&w, s.port);
    tls_up_msg_t u;
    usleep(100000);
    CHECK(atomic_load(&c.shm->active) == 0 && !tls_ring_any(&p->in));
    profile(&c, &g_stmt[N_NAME], 1, false);
    commit(&c, 1, 1);
    CHECK(tls_peer_up(p, &u, INT64_MAX));
    if (k == 0) {
      tls_peer_give(p);
      cli_stop(&c, 0);
      continue;
    }
    if (k == 1) {                          /* a request of another use */
      p->use++;
      CHECK(tls_peer_send(p, k_req, sizeof(k_req)));
      p->use--;
    } else {                               /* a bye of another use */
      atomic_store(&p->m->bye.v, p->use + 1);
      tls_bell(&c.k.mem->t_wait.v, TLS_WANT_DATA, &p->m->rings, c.l->fd[TLS_LINK_PEER_BELL]);
    }
    CHECK(WAIT_FOR(atomic_load(&c.rc) == TLS_EXIT_LINK, 5000));
    tls_peers_down(c.l);
    tls_peer_give(p);
    cli_stop(&c, TLS_EXIT_LINK);
  }
  prim_stop(&s);

  /* with a connection at every stage: the end of the process closes them, and frees everything */
  prim_t silent = { .does = S_SILENT };
  prim_start(&silent);
  cli_start(&c);
  profiles(&c, 1);
  const tls_dial_msg_t w = want(&g_stmt[N_NAME]);
  tls_peer_t *const p = dial(&w, silent.port);
  CHECK(WAIT_FOR(atomic_load(&c.shm->active) == 1, 5000));
  tls_client_stop(c.p);
  tls_up_msg_t u;
  CHECK(!tls_peer_up(p, &u, INT64_MAX) && p->why == TLS_E_LOST);
  tls_peer_give(p);
  cli_stop(&c, 0);
  prim_stop(&silent);

  /* the manager's end and its signals: SIGTERM ends it; a manager that is not the parent is found out */
  fflush(stdout);
  link_rig_t k;
  tls_link_t *const l = link_start(&k);
  int cert[2];
  dgram_pair(cert, 200000);
  tls_client_cfg_t f = { .cert_fd = cert[1], .chan_fd = k.chan, .bell_fd = k.bell, .places = 3, .mem = k.mem, .shm = &g_shm };
  for (int how = 0; how < 3; how++) {
    int st = -1;
    const pid_t me = getpid(), pid = test_fork();
    if (pid == 0) {
      f.manager = how == 2 ? 1 : me;
      tls_client_t *const q = tls_client_new(&f);
      if (!q) _exit(errno == ESRCH || errno == EPERM || errno == EACCES ? 40 : 41);
      if (how == 0) kill(getpid(), SIGTERM);
      if (how == 1) kill(getpid(), SIGINT);
      const int rc = tls_client_run(q);
      tls_client_free(q);
      _exit(rc);
    }
    CHECK(pid > 0 && waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == (how == 2 ? 40 : 0));
  }
  f.manager = 0;
  f.bell_fd = -1;
  CHECK(tls_client_new(&f) == NULL);
  tls_client_free(NULL);
  link_down(l);
  link_rig_free(&k);
  close(cert[0]);
  close(cert[1]);
}

int main(void) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  signal(SIGPIPE, SIG_IGN);
  backend_start();
  certs();
  const int fds = open_fds();
  cli_t c;
  cli_start(&c);
  profiles(&c, 1);
  CHECK(atomic_load(&c.shm->set_refused) == 0 && atomic_load(&c.shm->reloads) == N_ALL && atomic_load(&c.shm->listeners_down) == 0);
  static const struct { const char *name; void (*f)(cli_t *c); } part[] = {
    { "certificates", test_certificates }, { "settings that differ", test_settings }, { "peers", test_peers }, { "slow peers", test_slow_peers }, { "threads that leave", test_leave }, { "connections that we end", test_ends }, { "all places at once", test_many }, { "a reload", test_reload },
  };
  for (size_t i = 0; i < sizeof(part) / sizeof(part[0]); i++) {
    printf("[TEST] %s\n", part[i].name);
    part[i].f(&c);
  }
  cli_stop(&c, 0);
  printf("[TEST] the beginning and the end\n");
  test_begin_and_end();
  CHECK(open_fds() == fds);
  printf("test_tls_client: %ld checks, %ld failed\n", atomic_load(&g_checks), atomic_load(&g_failed));
  return atomic_load(&g_failed) ? 1 : 0;
}
