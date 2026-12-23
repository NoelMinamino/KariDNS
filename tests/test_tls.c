/*
 * test_tls.c - DNS over TLS (0.8 A3): the certificates of karidns-tls (src/tls/tls_ctx.c, tls_msg.c), the manager's side of it (dns_tls_sup.c), the reload the Backend asks for
 * (dns_tls_link.c) and the padding of the answers (dns_edns_resp.c, dns_query_engine.c).
 *
 * karidns-tls is played by this binary itself, started with karidns-tls's arguments: it loads the certificates it is sent with tls_ctx.c and answers in the counters, and does
 * nothing else.  How programs are started, limited and stopped is test_child_sup.c.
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
#include "tls_ctx.h"
#include "tls_msg.h"

static int g_checks, g_fails;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fails++; printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #c); } } while (0)

static int64_t ms_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* ---- certificates made here ---- */

typedef struct { char crt[4096], key[4096]; } pem_pair_t;
static pem_pair_t g_a, g_b, g_ca, g_leaf, g_old;
static char g_enc[4096];

static void bio_text(BIO *b, char *out, size_t cap) {
  const int n = BIO_read(b, out, (int)cap - 1);
  out[n > 0 ? n : 0] = '\0';
  BIO_free(b);
}

static X509 *make_cert(EVP_PKEY *k, const char *cn, X509 *issuer, EVP_PKEY *ik, long from, long until) {
  X509 *x = X509_new();
  X509_set_version(x, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
  X509_gmtime_adj(X509_getm_notBefore(x), from);
  X509_gmtime_adj(X509_getm_notAfter(x), until);
  X509_set_pubkey(x, k);
  X509_NAME *n = X509_get_subject_name(x);
  X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
  X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : n);
  if (!issuer) {
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");
    X509_add_ext(x, e, -1);
    X509_EXTENSION_free(e);
  }
  X509_sign(x, ik ? ik : k, EVP_sha256());
  return x;
}

static void to_pem(pem_pair_t *p, X509 *x, EVP_PKEY *k) {
  BIO *b = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(b, x);
  bio_text(b, p->crt, sizeof(p->crt));
  b = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL);
  bio_text(b, p->key, sizeof(p->key));
}

static void make_certs(void) {
  static const struct { pem_pair_t *p; const char *cn; long from, until; } self[] = {
    { &g_a, "a.example.test", -60, 86400 }, { &g_b, "b.example.test", -60, 86400 }, { &g_old, "old.example.test", -86400, -3600 },
  };
  for (size_t i = 0; i < sizeof(self) / sizeof(self[0]); i++) {
    EVP_PKEY *k = EVP_EC_gen("P-256");
    X509 *x = make_cert(k, self[i].cn, NULL, NULL, self[i].from, self[i].until);
    to_pem(self[i].p, x, k);
    if (i == 0) {
      BIO *b = BIO_new(BIO_s_mem());
      PEM_write_bio_PrivateKey(b, k, EVP_aes_128_cbc(), (const unsigned char *)"pw", 2, NULL, NULL);
      bio_text(b, g_enc, sizeof(g_enc));
    }
    X509_free(x);
    EVP_PKEY_free(k);
  }
  EVP_PKEY *ck = EVP_EC_gen("P-256"), *lk = EVP_EC_gen("P-256");
  X509 *cx = make_cert(ck, "ca.example.test", NULL, NULL, -60, 86400), *lx = make_cert(lk, "leaf.example.test", cx, ck, -60, 86400);
  to_pem(&g_ca, cx, ck);
  to_pem(&g_leaf, lx, lk);
  X509_free(cx);
  X509_free(lx);
  EVP_PKEY_free(ck);
  EVP_PKEY_free(lk);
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

/* ---- dns_tls_link.c ---- */

static void test_reload_wait(void) {
  static tls_shm_t shm;
  int req[2];
  uint32_t seq = 0;
  CHECK(tls_reload_wait(1000) == 0);         /* no TLS listener */
  if (pipe2(req, O_CLOEXEC | O_NONBLOCK) != 0) abort();
  g_tls_shm = &shm;
  g_tls_req_fd = req[1];
  tls_reload_request();
  CHECK(read(req[0], &seq, sizeof(seq)) == sizeof(seq) && seq != 0);
  CHECK(tls_reload_wait(1000) == -2);        /* karidns-tls does not run */
  atomic_store(&shm.pid, 1);
  CHECK(tls_reload_wait(30) == -1);
  atomic_store(&shm.set_refused, 2);
  atomic_store(&shm.set_seq, seq);
  CHECK(tls_reload_wait(1000) == 2);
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
  const size_t sn = tls_format_stats(st, sizeof(st));
  CHECK(sn == strlen(st) && sn < sizeof(st) - 1);
#define U(n) "18446744073709551" #n "\n"
  CHECK(strcmp(st, "tls.enabled=1\ntls.running=1\ntls.active=4294967295\ntls.accepted=" U(615) "tls.refused=" U(614) "tls.handshakes=" U(613) "tls.handshake_errors=" U(612)
                   "tls.memory_closes=" U(611) "tls.reloads=" U(610) "tls.reload_errors=" U(609) "tls.starts=" U(608) "tls.listeners_down=2\ntls.late_wakes=" U(607)
                   "tls.unanswered=" U(606) "tls.late_answers=" U(605) "tls.link_broken=" U(604) "tls.channel_full=" U(603) "tls.updates_refused=" U(602)) == 0);
#undef U
  close(req[0]);
  close(req[1]);
  g_tls_req_fd = -1;
  g_tls_shm = NULL;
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

static int kid_main(int argc, char **argv) {
  static char pem[3][20000];
  if (argc != 7 || strcmp(argv[2], "server") != 0 || strcmp(argv[3], "--max-clients") != 0 || strcmp(argv[5], "--manager-pid") != 0) return 2;
  tls_shm_t *const shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE, MAP_SHARED, 4, 0);
  const int kq = kqueue();
  struct kevent ev[2];
  if (shm == MAP_FAILED || kq < 0) return 1;
  EV_SET(&ev[0], 3, EVFILT_READ, EV_ADD, 0, 0, NULL);
  EV_SET(&ev[1], SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
  if (kevent(kq, ev, 2, NULL, 0, NULL) != 0) return 1;
  signal(SIGTERM, SIG_IGN);
  if (!dns_parent_watch(kq, atoi(argv[6]), NULL)) return 1;
  struct rlimit nf;
  getrlimit(RLIMIT_NOFILE, &nf);
  kid_say("<6>[TLS] up, max-clients %s, nofile %d\n", argv[4], (int)nf.rlim_cur);
  cap_rights_t in, map, out;
  kid_say("<6>[TLS] rights %d %d %d\n", kid_rights(2, cap_rights_init(&out, CAP_WRITE)), kid_rights(3, cap_rights_init(&in, CAP_READ, CAP_EVENT)), kid_rights(4, cap_rights_init(&map, CAP_MMAP_RW)));
  uint32_t have = 0, refused = 0;
  while (kevent(kq, NULL, 0, ev, 1, NULL) == 1 && ev[0].filter == EVFILT_READ) {
    tls_ctx_msg_t m;
    int fds[3], n;
    while ((n = tls_recv_fds(3, &m, sizeof(m), fds, 3)) != -1) {
      if (n >= 0 && m.magic == TLS_MSG_MAGIC && m.type == TLS_MSG_CTX && n == (m.has_ca ? 3 : 2)) {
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
        const tls_pem_t p = { pem[0], pem[1], n == 3 ? pem[2] : NULL, len[0], len[1], len[2] };
        SSL_CTX *c = tls_ctx_build(&m, &p, info, sizeof(info), &bad, err, sizeof(err));
        kid_say("<6>[TLS] tls '%s' for %x, set %u: %s\n", m.name, m.listeners, m.seq, c ? info : err);
        if (c) have |= m.listeners;
        else refused++;
        atomic_fetch_add(c ? &shm->reloads : &shm->reload_errors, 1);
        SSL_CTX_free(c);
      } else if (n == 0 && m.magic == TLS_MSG_MAGIC && m.type == TLS_MSG_COMMIT) {
        kid_say("<6>[TLS] the set is complete, idle %u ms\n", m.idle_ms);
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
#define RELOAD() ({ const uint32_t old_ = atomic_load(&g_tls_shm->set_seq); tls_reload_request(); SUP_UNTIL(atomic_load(&g_tls_shm->set_seq) != old_, 10000); })

/* (0 would be this process and all of its group) */
static void kid_kill(const tls_sup_t *s) {
  CHECK(s->g.p[0].pid > 0);
  if (s->g.p[0].pid > 0) kill(s->g.p[0].pid, SIGKILL);
}

static bool sup_init(tls_sup_t *s, const server_config_t *c, const char *path, char *err, size_t errlen) {
  static run_identity_t id;                /* (not privileged: the test's own user) */
  const child_env_t env = { c, path, &id, NULL };
  child_sup_close_in_child(CHILD_ROLE_BACKEND);
  tls_sup_setup(s);
  err[0] = '\0';
  CHECK(child_sup_register(&s->g));
  return child_sup_init_all(&env, err, errlen);
}

static void test_sup(void) {
  static tls_sup_t s;
  char err[KARIDNS_DB_PATH_MAX + 400], conf[3000], cpath[300], st[600];
  uint16_t port, used;
  close(listen_tcp(&port));
  put_file("a.crt", g_a.crt);
  put_file("a.key", g_a.key);
  klog_set_hook(hook);
  static const char *const fmt = "tls t { cert-file \"%s/a.crt\"; key-file \"%s/%s\"; };\n"
    "options { listen-on port 5399 { 127.0.0.1; }; listen-on-v6 { none; }; listen-on port %d tls t { 127.0.0.1; }; tls-proxy-path \"%s\"; tls-clients 7; tls-idle-timeout 50; };\n";
#define CONF(key, prt, prog) (snprintf(conf, sizeof(conf), fmt, g_dir, g_dir, key, prt, prog), snprintf(cpath, sizeof(cpath), "%s", put_file("t.conf", conf)), load(conf))

  /* without a listener: nothing at all */
  server_config_t *c = load("options { listen-on port 5399 { 127.0.0.1; }; };");
  CHECK(c && sup_init(&s, c, "x", err, sizeof(err)) && !s.g.enabled && child_sup_open_all(err, sizeof(err)));
  child_sup_after_fork_manager();
  child_sup_start_all();
  CHECK(!child_sup_tick_all() && child_sup_wait_ms() == -1 && !child_sup_exited(1, 0) && g_tls_listen_fd[0] == -1 && g_tls_req_fd == -1 && !g_tls_shm);
  tls_format_stats(st, sizeof(st));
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
  int far;
  const int peer = linger_peer(&far);
  CHECK(!linger_send(g_tls_req_fd, linger_sock(6, far)));    /* (a pipe: a Backend that has been taken over sends the manager numbers, and no descriptor) */
  close(peer);
  const int req = dup(g_tls_req_fd);
  child_sup_after_fork_manager();                            /* closes the Backend's ends: this test has a copy of one */
  CHECK(g_tls_listen_fd[0] == -1 && g_tls_req_fd == -1);
  g_tls_req_fd = req;
  CHECK(child_sup_wait_ms() == 1000);
  child_sup_start_all();
  CHECK(s.g.p[0].pid > 0 && (pid_t)atomic_load(&g_tls_shm->pid) == s.g.p[0].pid && s.ctl_theirs == -1);
  CHECK(SUP_UNTIL(v64(&g_tls_shm->reloads) == 1 && logged("CN=a.example.test") && logged("the set is complete, idle 5000 ms"), 10000));
  CHECK(logged("[TLS] rights 1 1 1") == 1);
  CHECK(logged("up, max-clients 7, nofile 71") == 1 && logged("more than readable") == 0 && logged("tls 't' for 1, set 0:") == 1);
  /* what is limited, and that a forgotten limit cannot slip in: test_child_sup.c; here, that these are the ones of karidns-tls */
  CHECK(s.prog.lim.nproc.v == 0 && s.prog.lim.core.v == 0 && s.prog.lim.as.v == 512u << 20 && s.prog.lim.no_new_privs == CHILD_NNP_ON);
  CHECK(s.prog.log_nonblock);              /* (karidns-tls cannot do it itself: test_child_sup.c) */

  /* a reload that the Backend asks for */
  put_file("a.crt", g_b.crt);
  put_file("a.key", g_b.key);
  tls_reload_request();
  tls_reload_request();
  CHECK(SUP_UNTIL(v64(&g_tls_shm->reloads) == 2 && logged("CN=b.example.test"), 10000));
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000));
  /* the number of the set: that of the reload whose configuration it is from, not the one of the answer.  A reload that cannot be read is answered, and what goes on being used,
   * after a new start as well, is not a set of that number */
  CHECK(s.prof[0].m.seq == s.reread.loaded && s.prof[0].m.seq > 0);
  char set[60];
  /* a missing file, a key of another certificate, a configuration that does not parse, one that is gone, one without the listener */
  char kp[300];
  snprintf(kp, sizeof(kp), "%s/a.key", g_dir);
  unlink(kp);
  CHECK(RELOAD() && v64(&g_tls_shm->reload_errors) == 1 && tls_reload_wait(0) == 1);
  put_file("a.key", g_a.key);
  CHECK(RELOAD() && v64(&g_tls_shm->reload_errors) == 2 && tls_reload_wait(0) == 1);
  put_file("a.key", g_b.key);
  put_file("t.conf", "options { nonsense");
  CHECK(RELOAD() && v64(&g_tls_shm->reloads) == 2 && tls_reload_wait(0) == 1);
  unlink(cpath);
  CHECK(RELOAD() && v64(&g_tls_shm->reloads) == 2 && tls_reload_wait(0) == 1);
  CHECK(s.prof[0].m.seq < s.reread.loaded);
  put_file("t.conf", "options { listen-on port 5399 { 127.0.0.1; }; };");
  CHECK(RELOAD() && v64(&g_tls_shm->reloads) == 2 && tls_reload_wait(0) == 0);
  put_file("t.conf", conf);
  CHECK(RELOAD() && v64(&g_tls_shm->reloads) == 3);
  tls_format_stats(st, sizeof(st));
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
  CHECK(SUP_UNTIL(!s.g.up, 10000) && s.g.restart_pending && atomic_load(&g_tls_shm->pid) == 0 && s.ctl_fd == -1);
  tls_format_stats(st, sizeof(st));
  CHECK(strstr(st, "tls.running=0\n"));
  CHECK(SUP_UNTIL(v64(&g_tls_shm->reloads) == 4, 10000) && s.g.p[0].pid != was && v64(&g_tls_shm->starts) == 2);
  snprintf(set, sizeof(set), "tls 't' for 1, set %u: ", last);
  CHECK(SUP_UNTIL(logged(set) == 1, 10000) && logged(", set ") == 1);
  put_file("t.conf", conf);
  /* karidns-tls is started again while a reload waits for its second: it gets the files of the configuration before, and that is not the answer to the reload */
  CHECK(RELOAD());
  tls_reload_request();
  kid_kill(&s);
  CHECK(SUP_UNTIL((s.reread.read_ms = dns_mono_ms(), !s.g.up), 10000));
  s.g.restart_at_ms = 0;
  const unsigned long long l0 = v64(&g_tls_shm->reloads);
  CHECK(SUP_UNTIL((s.reread.read_ms = dns_mono_ms(), v64(&g_tls_shm->reloads) > l0), 10000) && !SUP_UNTIL((s.reread.read_ms = dns_mono_ms(), false), 200));
  CHECK(s.reread.wanted && tls_reload_wait(0) == -1);
  CHECK(SUP_UNTIL(tls_reload_wait(0) == 0, 10000) && !s.reread.wanted && v64(&g_tls_shm->reloads) > l0 + 1);
  /* a Backend that asks without end (a taken-over one): the manager reads its file once a second */
  unsigned long long n0 = v64(&g_tls_shm->reloads);
  const int64_t f0 = ms_now();
  CHECK(!SUP_UNTIL((tls_reload_request(), false), 2500));
  const unsigned long long done = v64(&g_tls_shm->reloads) - n0;
  CHECK(done >= 1 && done <= 1 + (unsigned long long)(ms_now() - f0) / 1000);
  CHECK(SUP_UNTIL(!s.reread.wanted && tls_reload_wait(0) == 0, 10000));
  /* karidns-tls ends while the files are no good: TLS is down, and comes back by itself when they are repaired */
  s.retry_every_ms = 1500;
  put_file("a.key", g_a.key);
  kid_kill(&s);
  CHECK(SUP_UNTIL(!s.g.up, 10000));
  s.g.restart_at_ms = 0;
  CHECK(SUP_UNTIL(s.down == 1, 10000) && logged("has no usable certificate") == 1 && atomic_load(&g_tls_shm->listeners_down) == 1);
  tls_format_stats(st, sizeof(st));
  CHECK(strstr(st, "tls.listeners_down=1\n"));
  const unsigned long long e0 = v64(&g_tls_shm->reload_errors);
  const int64_t e1 = ms_now();
  CHECK(SUP_UNTIL(v64(&g_tls_shm->reload_errors) > e0, 10000) && v64(&g_tls_shm->reload_errors) <= e0 + 1 + (unsigned long long)(ms_now() - e1) / 1500);      /* (tried again, not in a loop) */
  put_file("a.key", g_b.key);
  CHECK(SUP_UNTIL(s.down == 0, 10000) && logged("has a certificate again") == 1);

  /* a process that is not the manager keeps nothing; the Backend its own ends */
  fflush(stdout);
  for (int role = CHILD_ROLE_BACKEND; role <= CHILD_ROLE_BROKER; role++) {
    const pid_t p = fork();
    if (p == 0) {
      child_sup_close_in_child((child_role_t)role);
      cap_rights_t w, have;
      if (role == CHILD_ROLE_BACKEND && (cap_rights_get(g_tls_req_fd, &have) != 0 || !cap_rights_contains(cap_rights_init(&w, CAP_WRITE), &have))) _exit(2);
      const bool mine = s.shm_fd == -1 && s.req_fd == -1 && s.ctl_fd == -1 && s.g.p[0].log_fd == -1;
      _exit(mine && (role == CHILD_ROLE_BACKEND ? fcntl(g_tls_req_fd, F_GETFD) >= 0 : g_tls_req_fd == -1) ? 0 : 1);
    }
    int w = -1;
    CHECK(waitpid(p, &w, 0) == p && w == 0);
  }
  /* the Backend closes its end: the manager does too, and does not read an end of file in every turn */
  const int64_t c0 = ms_now();
  close(g_tls_req_fd);
  g_tls_req_fd = -1;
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
  CHECK(!g_tls_shm && g_tls_req_fd == -1);
  drop(c);
  klog_set_hook(NULL);
}

static void dgram_pair(int p[2]) {
  const int sz = 200000;
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, p) != 0) abort();
  for (int i = 0; i < 2; i++) {
    setsockopt(p[i], SOL_SOCKET, SO_SNDBUF, &sz, sizeof(sz));
    setsockopt(p[i], SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
  }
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
  child_sup_after_fork_manager();
  child_sup_start_all();
  CHECK(SUP_UNTIL(v64(&g_tls_shm->reloads) == 2 && logged("the set is complete"), 10000));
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
  child_sup_after_fork_manager();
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
  edns_resp_transport(false, false);
  drop(c);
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
    env[k] = (msg_env_t){ .ctx = &wctx, .park = &park, .park_timeout_ms = 500, .res_buf = g_ms_buf[k], .cc = &cc, .kq = -1, .tcp = k ? NULL : conn };     /* (TLS has neither: a use would crash) */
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

  /* a transfer over TLS is refused with EDE 21, padded when asked for, and nothing is started; one that is refused anyway is refused alike */
  for (int k = 0; k < 2; k++) {
    const size_t n = ms_query(q, "ms.test", 252, pad, k ? sizeof(pad) : 0);
    out[1] = ms_run(true, &env[1], &peer, &st[0], q, n, false, &len[1]);
    CHECK(out[1] == MSG_ANSWER_CLOSE && (g_ms_buf[1][3] & 15) == 5 && ms_ede(g_ms_buf[1], len[1]) == 21 && (len[1] == EDNS_PAD_BLOCK) == (k == 1) && atomic_load(&g_xfr_out_active) == 0);
  }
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
  if (argc > 1 && strcmp(argv[1], "--role") == 0) return kid_main(argc, argv);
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
    { "certificates (tls_ctx.c)", test_ctx }, { "ALPN (RFC 7301)", test_alpn }, { "the outcome of a reload (dns_tls_link.c)", test_reload_wait }, { "padding (RFC 7830, RFC 8467)", test_padding },
    { "padding by the query engine", test_padding_engine }, { "a message over TLS and over plain TCP (dns_msg_serve.h)", test_msg_serve },
    { "messages with descriptors (tls_msg.c)", test_msg }, { "start, reload and restart (dns_tls_sup.c)", test_sup },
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
