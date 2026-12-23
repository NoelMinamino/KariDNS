/*
 * test_tls.c - DNS over TLS (0.8 A3): the certificates of karidns-tls (src/tls/tls_ctx.c), the reload the Backend asks for (dns_tls_link.c) and the padding of the answers
 * (dns_edns_resp.c, dns_query_engine.c).
 */
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dns_edns_resp.h"
#include "dns_query_engine.h"
#include "dns_server_internal.h"
#include "dns_tls_link.h"
#include "tls_ctx.h"
#include "tls_msg.h"

static int g_checks, g_fails;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fails++; printf("  [FAIL] %s:%d: %s\n", __func__, __LINE__, #c); } } while (0)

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

int main(void) {
  signal(SIGPIPE, SIG_IGN);
  make_certs();
  aml_init_interfaces();
  static const struct { const char *name; void (*f)(void); } part[] = {
    { "certificates (tls_ctx.c)", test_ctx }, { "ALPN (RFC 7301)", test_alpn }, { "the outcome of a reload (dns_tls_link.c)", test_reload_wait }, { "padding (RFC 7830, RFC 8467)", test_padding },
    { "padding by the query engine", test_padding_engine },
  };
  for (size_t i = 0; i < sizeof(part) / sizeof(part[0]); i++) {
    printf("[TEST] %s\n", part[i].name);
    fflush(stdout);
    part[i].f();
  }
  printf("test_tls: %d checks, %d failed\n", g_checks, g_fails);
  return g_fails ? 1 : 0;
}
