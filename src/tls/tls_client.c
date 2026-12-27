/* tls_client.c - see tls_client.h */
#include "tls_client.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include "dns_parent_watch.h"
#include "tls_ctx.h"
#include "tls_peer.h"
#include "tls_proxy.h"

#define RECORD 16384                       /* one TLS record of plain text */
#define ROUNDS 16                          /* reads of one connection before the others get their turn */
#define SOCKET_READS 64                    /* the same for the reads from its socket: OpenSSL goes on inside one call as long as records come that give nothing to us (tls_proxy.c) */
#define ENDS 32                            /* connections that we have ended and whose peer has not yet (end_t): so many, */
#define END_MS 2000                        /* for so long, */
#define END_OCTETS 65536                   /* and so much is read of what still comes */
#define EVENTS 128
#define PROFILES 33                        /* "ephemeral", KARIDNS_TLS_PROFILES_MAX, and as many again: those of a new set come before the ones that it does not have any more go (end_of_set()) */

enum { ID_STOP = 1 };
#ifdef KARIDNS_UNIT_TEST
_Atomic unsigned g_tls_test_call_reads;    /* the most reads from one peer's socket in one turn so far */
_Atomic(void (*)(int)) g_tls_test_turn;    /* called before (0) and after (1) a turn looks for places that were lost */
#define TEST_TURN(n) do { void (*const f_)(int) = atomic_load(&g_tls_test_turn); if (f_) f_(n); } while (0)
#else
#define TEST_TURN(n) do { } while (0)
#endif

typedef struct {
  char name[64];                           /* "": free */
  uint32_t bit;                            /* tls_ctx_msg_t.listeners; 0: no statement of the configuration that is in force has it any more */
  uint8_t check;                           /* TLS_CHECK_*, */
  char host[TLS_HOST_MAX + 1];             /* the name (or address, as text), */
  uint32_t ca_path;                        /* and the ca-file of the newest message, whether or not its files could be used */
  uint32_t set;                            /* the reload that ctx is from */
  SSL_CTX *ctx;                            /* NULL: it cannot be used */
  bool sys;                                /* its CAs are those of the system */
  uint32_t ctx_path;                       /* the ca_path of ctx */
} profile_t;

enum { C_FREE = 0, C_SHAKE, C_UP, C_OVER };      /* C_OVER: the socket is closed, and the Backend has not left the place yet */
typedef struct {
  int state;
  SSL *ssl;
  int fd;
  bool readable, writable;                 /* there may be something, as far as the events say */
  bool more;                               /* the reads of this turn were used up */
  bool heard;                              /* the peer has sent something */
  bool sys;                                /* profile_t.sys */
  uint8_t reads;                           /* left in this turn */
#ifdef KARIDNS_UNIT_TEST
  unsigned test_reads;                     /* done in it */
#endif
  int64_t deadline;                        /* of the handshake */
  tls_dial_msg_t want;
  bool host_is_ip;
  int bad;                                 /* X509_V_ERR_* of the certificate that was refused first, */
  int64_t bad_time;                        /* and its notAfter or notBefore */
  uint32_t set;
  size_t nreq;                             /* the request with its length in front: 0 it has not come */
  bool sent;
  uint8_t req[2 + TLS_R_MAX];
  size_t have;                             /* octets in buf: the rest of what was read, from the beginning of a message on */
  uint8_t *buf;                            /* BUF octets, while the connection is there */
} call_t;
#define BUF (2 + TLS_FRAME_MAX + RECORD)

/* The socket of a connection after our close_notify, without its place: until the peer has ended the connection too (RFC 8446 6.1).  Closed at once it would answer the close_notify and the FIN of the peer
 * with resets, and a host sends no more than some 200 of them a second (FreeBSD net.inet.icmp.icmplim): the peer then keeps connections that are over for seconds, up to its limit of clients */
typedef struct {
  int fd;                                  /* -1: free */
  bool readable;
  int64_t until;
  size_t left;
} end_t;

struct tls_client {
  tls_client_cfg_t c;
  int kq;
  bool committed;                          /* the first set of profiles is complete: from then on sockets are taken */
  tls_pfront_t f;
  call_t call[TLS_PEER_PLACES];
  end_t end[ENDS];
  profile_t prof[PROFILES];                /* [0]: "ephemeral" */
  bool set_lost;                           /* a message of the set was lost */
  uint32_t set_refused;
  tls_sleeper_t sleeper;
};

static void count(_Atomic uint64_t *c) { atomic_fetch_add_explicit(c, 1, memory_order_relaxed); }

static bool watch(const tls_client_t *p, uintptr_t id, short filter, unsigned short flags, void *ud) {
  struct kevent ev;
  EV_SET(&ev, id, filter, flags, 0, 0, ud);
  return kevent(p->kq, &ev, 1, NULL, 0, NULL) == 0;
}

/* ---- the profiles ---- */

static profile_t *profile_find(tls_client_t *p, const char *name) {
  for (int i = 0; i < PROFILES; i++)
    if (p->prof[i].name[0] && strcasecmp(p->prof[i].name, name) == 0) return &p->prof[i];
  return NULL;
}

/* The place for a statement: its own, or a free one.  A bit that it has now is nobody else's any more */
static profile_t *profile_for(tls_client_t *p, const tls_ctx_msg_t *m) {
  profile_t *q = profile_find(p, m->name);
  for (int i = 1; i < PROFILES && !q; i++)
    if (!p->prof[i].name[0]) q = &p->prof[i];
  for (int i = 1; i < PROFILES && q; i++)
    if (&p->prof[i] != q && p->prof[i].bit == m->listeners) p->prof[i].bit = 0;
  return q;
}

static void profile_drop(profile_t *q) {
  SSL_CTX_free(q->ctx);                    /* (the connections hold references of their own) */
  memset(q, 0, sizeof(*q));
}

/* A tls statement with its files.  The way, the name and the path are taken over whatever becomes of the files: with the new ones no peer is accepted that they do not fit.  The context of before stays only
 * when it does the same thing with the same ca-file, and that file cannot be read just now */
static void profile_load(tls_client_t *p, const tls_ctx_msg_t *m, const int *fds, int nfd) {
  char err[400] = "", info[400];
  tls_files_t t;
  profile_t *const q = profile_for(p, m);
  SSL_CTX *ctx = NULL;
  if (!q || !m->name[0] || strcasecmp(m->name, p->prof[0].name) == 0) {
    p->set_refused++;                      /* (cannot be: the parser takes no more, and not this name) */
    return;
  }
  memset(&t, 0, sizeof(t));
  if (!m->missing && tls_files_read(&t, m, fds, nfd, err)) {
    const tls_pem_t pem = { t.txt[0], t.txt[1], t.txt[2], t.len[0], t.len[1], t.len[2] };
    tls_bad_t bad;
    ctx = tls_ctx_build_client(m, &pem, info, sizeof(info), &bad, err, sizeof(err));
  }
  tls_files_free(&t);
  const bool same = q->ctx && q->check == m->check && q->ctx_path == m->ca_path;
  snprintf(q->name, sizeof(q->name), "%s", m->name);
  q->bit = m->listeners;
  q->check = m->check;
  q->ca_path = m->ca_path;
  snprintf(q->host, sizeof(q->host), "%s", m->host);
  if (!ctx) {
    if (!m->missing) count(&p->c.shm->reload_errors);      /* (else the manager has counted it, and has said it) */
    p->set_refused++;
    if (!m->missing) tls_log(LOG_ERR, "(tls.cert.refused) tls '%s': %s; %s", m->name, err, same ? "what was loaded before stays in use" : "it cannot be used until a reload loads good files");
    if (same) return;
  }
  SSL_CTX_free(q->ctx);
  q->ctx = ctx;
  q->ctx_path = m->ca_path;
  q->sys = m->check == TLS_CHECK_SYSTEM_NAME;
  q->set = m->seq;
  if (!ctx) return;
  count(&p->c.shm->reloads);
  tls_log(LOG_NOTICE, "tls '%s' for primaries and NOTIFY targets: %s", m->name, info);
}

/* The end of a set */
static void end_of_set(tls_client_t *p, const tls_ctx_msg_t *m) {
  uint32_t down = 0;
  for (int i = 1; i < PROFILES; i++) {
    profile_t *const q = &p->prof[i];
    if (!q->name[0]) continue;
    /* (a set that lost a message drops nothing: the statement of that one is still here, and its bit may be another one's now) */
    if (!(q->bit & m->listeners) && !p->set_lost) profile_drop(q);
    else if (!q->ctx) down |= q->bit & m->listeners;
  }
  p->set_lost = false;
  atomic_store_explicit(&p->c.shm->listeners_down, down, memory_order_relaxed);
  atomic_store_explicit(&p->c.shm->set_refused, m->refused + p->set_refused, memory_order_relaxed);
  atomic_store_explicit(&p->c.shm->set_seq, m->seq, memory_order_release);
  p->set_refused = 0;
  if (p->committed) return;
  p->committed = p->f.open = true;                     /* (sockets may have come already: they waited in the channel, and the new watch says so) */
  if (!watch(p, (uintptr_t)p->c.chan_fd, EVFILT_READ, EV_ADD, NULL)) tls_log(LOG_ERR, "the server's connections cannot be watched: %s", strerror(errno));
  tls_log(LOG_INFO, "ready for at most %u connections to primaries and NOTIFY targets", p->c.places);
}

static void cert_messages(tls_client_t *p) {
  tls_ctx_msg_t m;
  int fds[3], n;
  while ((n = tls_recv_fds(p->c.cert_fd, &m, sizeof(m), fds, 3)) != -1 || tls_thrown_away()) {
    if (n < 0) {                           /* (which one it was is lost with it: the set is not complete, whatever its end says) */
      p->set_refused++;
      p->set_lost = true;
      count(&p->c.shm->reload_errors);
      tls_log(LOG_ERR, "(tls.cert.refused) the files of a tls statement did not come: %s; what was loaded before stays in use", n == -1 ? strerror(errno) : "not a message of this version");
      continue;
    }
    tls_ctx_msg_texts(&m);
    if (m.magic == TLS_MSG_MAGIC && m.type == TLS_MSG_CTX) profile_load(p, &m, fds, n);
    else if (m.magic == TLS_MSG_MAGIC && m.type == TLS_MSG_COMMIT) end_of_set(p, &m);
    while (n > 0) close(fds[--n]);
  }
}

/* ---- a connection ---- */

static uint32_t place_of(const tls_client_t *p, const call_t *k) { return (uint32_t)(k - p->call); }

/* ---- the ends ---- */

static void end_close(end_t *e) {
  close(e->fd);
  e->fd = -1;
}

/* The socket of a connection that we have ended is kept; when there are too many, the oldest one is closed */
static bool end_keep(tls_client_t *p, int fd) {
  end_t *e = &p->end[0];
  for (int i = 1; i < ENDS && e->fd >= 0; i++)
    if (p->end[i].fd < 0 || p->end[i].until < e->until) e = &p->end[i];
  if (!watch(p, (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_CLEAR, e)) return false;      /* (the events are those of e from here on) */
  (void)watch(p, (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, NULL);
  if (e->fd >= 0) end_close(e);
  *e = (end_t){ .fd = fd, .readable = true, .until = tls_now_ms() + END_MS, .left = END_OCTETS };
  return true;
}

/* What still comes is read and thrown away.  How long the next one has, -1: there is none */
static int64_t ends(tls_client_t *p, int64_t now) {
  static uint8_t junk[8192];
  int64_t ms = -1;
  for (int i = 0; i < ENDS; i++) {
    end_t *const e = &p->end[i];
    while (e->fd >= 0 && e->readable) {
      const ssize_t n = read(e->fd, junk, sizeof(junk));
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && errno == EAGAIN) e->readable = false;
      else if (n <= 0 || (size_t)n >= e->left) end_close(e);
      else e->left -= (size_t)n;
    }
    if (e->fd >= 0 && now >= e->until) end_close(e);
    if (e->fd >= 0 && (ms < 0 || e->until - now < ms)) ms = e->until - now;
  }
  return ms;
}

/* The socket is closed; whatever is said, the Backend has to leave the place before it is given back */
static void call_over(tls_client_t *p, call_t *k, tls_end_why_t why, uint64_t note) {
  char ip[INET6_ADDRSTRLEN] = "?";
  if (k->state == C_SHAKE) {
    count(&p->c.shm->handshake_errors);
    (void)inet_ntop(k->want.v6 ? AF_INET6 : AF_INET, k->want.addr, ip, sizeof(ip));
    char detail[160];
    tls_err_text(detail, sizeof(detail), "");
    /* (the server says the reason in words; here is what OpenSSL knows beside it) */
    if (detail[0] || k->bad) tls_log(LOG_INFO, "tls '%s': no connection to %s: %s%s%s", k->want.profile, ip, detail, detail[0] && k->bad ? ": " : "", k->bad ? X509_verify_cert_error_string(k->bad) : "");
  }
  ERR_clear_error();
  tls_pf_end(&p->f, place_of(p, k), why, note);
  if (k->ssl) {
    /* (a close_notify, if it can go now.  0: the peer has not sent one yet) */
    if (k->state == C_UP && SSL_shutdown(k->ssl) == 0 && why == TLS_E_CLOSED && end_keep(p, k->fd)) k->fd = -1;
    ERR_clear_error();
    SSL_free(k->ssl);
    atomic_fetch_sub_explicit(&p->c.shm->active, 1, memory_order_relaxed);
  }
  if (k->fd >= 0) close(k->fd);
  free(k->buf);
  k->ssl = NULL;
  k->fd = -1;
  k->buf = NULL;
  k->state = C_OVER;
}

/* Asked by OpenSSL before each read from a socket: is there one left in this turn? */
static long on_socket(BIO *b, int oper, const char *data, size_t len, int argi, long argl, int ret, size_t *done) {
  (void)data, (void)len, (void)argi, (void)argl;
  call_t *const k = (call_t *)(void *)BIO_get_callback_arg(b);
  if (oper == (BIO_CB_READ | BIO_CB_RETURN) && ret > 0 && done && *done > 0) k->heard = true;
  if (oper != BIO_CB_READ) return ret;
  if (k->reads > 0) {
#ifdef KARIDNS_UNIT_TEST
    if (++k->test_reads > atomic_load(&g_tls_test_call_reads)) atomic_store(&g_tls_test_call_reads, k->test_reads);
#endif
    k->reads--;
    return ret;
  }
  k->more = true;
  BIO_set_retry_read(b);
  return -1;
}

static int g_ex_call = -1;                 /* of an SSL: its call_t */

/* What was wrong first, with the dates of that certificate: it can be one of the chain */
static int on_verify(int ok, X509_STORE_CTX *s) {
  const SSL *const ssl = X509_STORE_CTX_get_ex_data(s, SSL_get_ex_data_X509_STORE_CTX_idx());
  call_t *const k = ssl ? SSL_get_ex_data(ssl, g_ex_call) : NULL;
  if (ok || !k || k->bad) return ok;
  k->bad = X509_STORE_CTX_get_error(s);
  const X509 *const x = X509_STORE_CTX_get_current_cert(s);
  struct tm tm;
  if (x && (k->bad == X509_V_ERR_CERT_HAS_EXPIRED || k->bad == X509_V_ERR_CERT_NOT_YET_VALID) &&
      ASN1_TIME_to_tm(k->bad == X509_V_ERR_CERT_HAS_EXPIRED ? X509_get0_notAfter(x) : X509_get0_notBefore(x), &tm) == 1) k->bad_time = (int64_t)timegm(&tm);
  return ok;
}

/* What is compared with the certificate of the peer.  false: it is not possible, and then there is no connection */
static bool set_wanted(call_t *k) {
  X509_VERIFY_PARAM *const vp = SSL_get0_param(k->ssl);
  const tls_dial_msg_t *const w = &k->want;
  uint8_t ip[16];
  if (w->check == TLS_CHECK_NONE) return true;
  /* RFC 8310 8.1, RFC 6125 6.4.4: the subjectAltName alone; without this OpenSSL looks at the CN of a certificate that has none */
  X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
  if (w->check == TLS_CHECK_CA_ADDR) return X509_VERIFY_PARAM_set1_ip(vp, w->addr, w->v6 ? 16 : 4) == 1;
  k->host_is_ip = inet_pton(AF_INET, w->host, ip) == 1 || inet_pton(AF_INET6, w->host, ip) == 1;
  if (k->host_is_ip) return X509_VERIFY_PARAM_set1_ip_asc(vp, w->host) == 1;
  return X509_VERIFY_PARAM_set1_host(vp, w->host, 0) == 1 && SSL_set_tlsext_host_name(k->ssl, w->host) == 1;      /* (RFC 6066 3: no address as a server name) */
}

/* The same address, whatever the text looks like */
static bool same_ip(const char *a, const char *b) {
  uint8_t x[16], y[16];
  return (inet_pton(AF_INET, a, x) == 1 && inet_pton(AF_INET, b, y) == 1 && memcmp(x, y, 4) == 0) || (inet_pton(AF_INET6, a, x) == 1 && inet_pton(AF_INET6, b, y) == 1 && memcmp(x, y, 16) == 0);
}

/* What OpenSSL has checked, read from the connection: TLS_CHECK_UNSET when it is nothing that we know */
static void read_checked(const call_t *k, tls_up_msg_t *u) {
  X509_VERIFY_PARAM *const vp = SSL_get0_param(k->ssl);
  if (!(SSL_get_verify_mode(k->ssl) & SSL_VERIFY_PEER)) {
    u->check = TLS_CHECK_NONE;
    return;
  }
  if (SSL_get_verify_result(k->ssl) != X509_V_OK || !SSL_get0_peer_certificate(k->ssl)) return;
  const char *const host = X509_VERIFY_PARAM_get0_host(vp, 0);
  char *const ip = X509_VERIFY_PARAM_get1_ip_asc(vp);
  if (host && host[0] && !ip) {
    u->check = k->sys ? TLS_CHECK_SYSTEM_NAME : TLS_CHECK_CA_NAME;
    snprintf(u->host, sizeof(u->host), "%s", host);
  } else if (ip && !host && k->host_is_ip) {      /* a remote-hostname that is an address */
    u->check = k->sys ? TLS_CHECK_SYSTEM_NAME : TLS_CHECK_CA_NAME;
    snprintf(u->host, sizeof(u->host), "%s", same_ip(ip, k->want.host) ? k->want.host : ip);
  } else if (ip && !host && !k->sys) {
    u->check = TLS_CHECK_CA_ADDR;
    u->v6 = inet_pton(AF_INET6, ip, u->addr) == 1;
    if (!u->v6) (void)inet_pton(AF_INET, ip, u->addr);
  }
  OPENSSL_free(ip);
}

/* The number of the alert that the peer has sent, when that is the newest error; -1: it is not */
static int peer_alert(void) {
  const unsigned long e = ERR_peek_last_error();
  const int r = ERR_GET_LIB(e) == ERR_LIB_SSL ? ERR_GET_REASON(e) : 0;
  return r >= SSL_AD_REASON_OFFSET && r < SSL_AD_REASON_OFFSET + 256 ? r - SSL_AD_REASON_OFFSET : -1;
}

static tls_end_why_t alert_means(int a) {
  switch (a) {
    case SSL_AD_PROTOCOL_VERSION: return TLS_E_VERSION;
    case SSL_AD_NO_APPLICATION_PROTOCOL: return TLS_E_ALPN;
    case SSL_AD_BAD_CERTIFICATE: case SSL_AD_UNSUPPORTED_CERTIFICATE: case SSL_AD_CERTIFICATE_REVOKED: case SSL_AD_CERTIFICATE_EXPIRED: case SSL_AD_CERTIFICATE_UNKNOWN: case SSL_AD_UNKNOWN_CA:
    case SSL_AD_ACCESS_DENIED: case SSL_AD_CERTIFICATE_REQUIRED: return TLS_E_REFUSED;
    default: return TLS_E_ALERT;
  }
}

static tls_end_why_t cert_means(int err) {
  switch (err) {
    case X509_V_ERR_CERT_HAS_EXPIRED: return TLS_E_EXPIRED;
    case X509_V_ERR_CERT_NOT_YET_VALID: return TLS_E_NOT_YET;
    case X509_V_ERR_HOSTNAME_MISMATCH: case X509_V_ERR_IP_ADDRESS_MISMATCH: return TLS_E_NAME;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT: case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY: case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT: case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
    case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE: case X509_V_ERR_CERT_SIGNATURE_FAILURE: return TLS_E_CHAIN;
    default: return TLS_E_CERT;
  }
}

/* An error of OpenSSL that ends the connection */
static void call_failed(tls_client_t *p, call_t *k, int e) {
  const int alert = peer_alert(), r = ERR_GET_REASON(ERR_peek_last_error());
  tls_end_why_t why = TLS_E_LOST;
  uint64_t note = 0;
  if (k->bad) {
    why = cert_means(k->bad);
    note = k->bad_time ? (uint64_t)k->bad_time : (uint64_t)k->bad;
  } else if (alert >= 0) {
    why = alert_means(alert);
    note = (uint64_t)alert;
  } else if (k->state == C_SHAKE && (!k->heard || r == SSL_R_WRONG_VERSION_NUMBER || r == SSL_R_BAD_RECORD_TYPE || r == SSL_R_PACKET_LENGTH_TOO_LONG || r == SSL_R_HTTP_REQUEST)) {
    why = TLS_E_NO_TLS;                    /* (one that ends the connection without a word, or answers something else) */
  } else if (k->state == C_SHAKE && r == SSL_R_UNSUPPORTED_PROTOCOL) {
    why = TLS_E_VERSION;
  } else if (e == SSL_ERROR_ZERO_RETURN) {
    why = TLS_E_CLOSED;
  }
  call_over(p, k, why, note);
}

/* 1: go on, 0: it waits for the socket, -1: it is over */
static int ssl_waits(tls_client_t *p, call_t *k, int r) {
  const int e = SSL_get_error(k->ssl, r);
  if (e == SSL_ERROR_WANT_READ) {
    if (!k->more) k->readable = false;
    return 0;
  }
  if (e == SSL_ERROR_WANT_WRITE) {
    k->writable = false;
    return 0;
  }
  call_failed(p, k, e);
  return -1;
}

static void shake(tls_client_t *p, call_t *k) {
  ERR_clear_error();
  const int r = SSL_do_handshake(k->ssl);
  if (r != 1) {
    (void)ssl_waits(p, k, r);
    return;
  }
  const unsigned char *alpn = NULL;
  unsigned alpn_len = 0;
  SSL_get0_alpn_selected(k->ssl, &alpn, &alpn_len);
  if (alpn_len != 3 || memcmp(alpn, "dot", 3) != 0) {      /* RFC 9103 7.1: the peer must have chosen it, silence is not enough */
    call_over(p, k, TLS_E_ALPN, 0);
    return;
  }
  tls_up_msg_t u;
  memset(&u, 0, sizeof(u));
  u.version = (uint16_t)SSL_version(k->ssl);
  u.group = (uint16_t)SSL_get_negotiated_group(k->ssl);
  u.dot = 1;
  u.set = k->set;
  read_checked(k, &u);
  count(&p->c.shm->handshakes);
  k->state = C_UP;
  (void)tls_pf_up(&p->f, place_of(p, k), &u);      /* (the first frame of a place: there is room) */
}

/* The whole messages in buf go to the Backend.  1: they are all there, 0: no room, -1: it is over */
static int deliver(tls_client_t *p, call_t *k) {
  size_t at = 0;
  int r = 1;
  while (r > 0 && k->have - at >= 2) {
    const uint32_t len = (uint32_t)(k->buf[at] << 8 | k->buf[at + 1]);
    if (len < 12) {
      call_over(p, k, TLS_E_MESSAGE, len);
      return -1;
    }
    if (k->have - at < 2 + (size_t)len) break;
    r = tls_pf_data(&p->f, place_of(p, k), k->buf + at + 2, len);
    if (r > 0) at += 2 + (size_t)len;
  }
  if (at > 0) memmove(k->buf, k->buf + at, k->have - at);
  k->have -= at;
  return r;
}

static void ask(tls_client_t *p, call_t *k) {
  if (k->nreq == 0) {
    const int n = tls_pf_request(&p->f, place_of(p, k), k->req + 2);
    if (n <= 0) return;
    k->req[0] = (uint8_t)(n >> 8);
    k->req[1] = (uint8_t)n;
    k->nreq = 2 + (size_t)n;
  }
  size_t done = 0;
  ERR_clear_error();
  const int r = SSL_write_ex(k->ssl, k->req, k->nreq, &done);      /* (whole, or once more with the same octets) */
  if (r == 1) k->sent = true;
  else (void)ssl_waits(p, k, r);
}

/* What the peer sends.  Read from the start, also before the request: a peer that refuses our certificate says so behind the handshake (TLS 1.3) */
static void hear(tls_client_t *p, call_t *k) {
  for (int i = 0; k->state == C_UP; i++) {
    if (deliver(p, k) <= 0) return;
    if (!k->readable || !k->writable) return;      /* (writable: a read can want to write, for a key update) */
    if (i == ROUNDS || k->more) {
      k->more = true;
      return;
    }
    size_t n = 0;
    ERR_clear_error();
    const int r = SSL_read_ex(k->ssl, k->buf + k->have, BUF - k->have, &n);
    if (r == 1) {
      k->have += n;
      tls_pf_moved(&p->f, place_of(p, k));
    } else if (ssl_waits(p, k, r) == 0 && !k->more) {
      return;
    }
  }
}

/* A turn of one connection.  true: there is more to do for it at once */
static bool serve(tls_client_t *p, call_t *k, int64_t now) {
  const uint32_t i = place_of(p, k);
  if (k->state == C_FREE) return false;
  const int left = tls_pf_left(&p->f, i);
  if (left != 0) {
    if (left < 0) return false;
    if (k->state != C_OVER) call_over(p, k, TLS_E_CLOSED, 0);
    tls_pf_close(&p->f, i);
    k->state = C_FREE;
    return false;
  }
  k->more = false;
  k->reads = SOCKET_READS;
#ifdef KARIDNS_UNIT_TEST
  k->test_reads = 0;
#endif
  if (k->state == C_SHAKE && k->readable && k->writable) shake(p, k);
  if (k->state == C_SHAKE && now >= k->deadline) call_over(p, k, TLS_E_TIME, 0);
  if (k->state == C_UP && !k->sent && k->writable) ask(p, k);
  if (k->state == C_UP) hear(p, k);
  return k->state != C_OVER && k->more;
}

/* A socket for a peer.  What the Backend wants has to be what the profile says: compared before anything is sent */
static void open_one(tls_client_t *p, const tls_dial_msg_t *m, int fd, int64_t now) {
  const int i = tls_pf_open(&p->f, m);
  if (i < 0) {
    close(fd);
    return;
  }
  call_t *const k = &p->call[i];
  *k = (call_t){ .state = C_SHAKE, .fd = fd, .readable = true, .writable = true, .deadline = now + TLS_HANDSHAKE_MS, .want = *m };
  k->want.profile[sizeof(k->want.profile) - 1] = k->want.host[sizeof(k->want.host) - 1] = '\0';
  const profile_t *const q = profile_find(p, k->want.profile);
  const bool named = k->want.check == TLS_CHECK_CA_NAME || k->want.check == TLS_CHECK_SYSTEM_NAME;
  tls_end_why_t why = TLS_E_RUNS;
  if (!q) why = TLS_E_PROFILE;
  else if (q->check != k->want.check || q->ca_path != k->want.ca_path || strcmp(q->host, k->want.host) != 0) why = TLS_E_SETTINGS;
  else if (named && !k->want.host[0]) why = TLS_E_SETTINGS;      /* (X509_VERIFY_PARAM_set1_host() takes an empty name, and then compares nothing) */
  else if (!q->ctx) why = TLS_E_FILES;
  if (why == TLS_E_RUNS) {
    k->set = q->set;
    k->sys = q->sys;
    k->buf = malloc(BUF);
    k->ssl = k->buf ? SSL_new(q->ctx) : NULL;
    if (k->ssl) atomic_fetch_add_explicit(&p->c.shm->active, 1, memory_order_relaxed);
    if (!k->ssl || SSL_set_fd(k->ssl, fd) != 1 || SSL_set_ex_data(k->ssl, g_ex_call, k) != 1 || !set_wanted(k) || !watch(p, (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_CLEAR, k) ||
        !watch(p, (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_CLEAR, k)) why = TLS_E_OWN;
  }
  if (why != TLS_E_RUNS) {
    call_over(p, k, why, 0);
    return;
  }
  if (k->want.check != TLS_CHECK_NONE) SSL_set_verify(k->ssl, SSL_VERIFY_PEER, on_verify);
  BIO_set_callback_ex(SSL_get_rbio(k->ssl), on_socket);
  BIO_set_callback_arg(SSL_get_rbio(k->ssl), (char *)k);
  SSL_set_connect_state(k->ssl);
}

/* As many as there are places at most */
static void open_some(tls_client_t *p, int64_t now) {
  tls_dial_msg_t m;
  int fd, n;
  while (p->f.broken == TLS_OK && ((n = tls_recv_fds(p->c.chan_fd, &m, sizeof(m), &fd, 1)) != -1 || tls_thrown_away())) {
    if (n == 1) open_one(p, &m, fd, now);
    /* (else the socket was lost with the message.  Its thread leaves the place when the time for the handshake is over: lost_places()) */
  }
}

/* Places whose sockets never came here come back too */
static void lost_places(tls_client_t *p, int64_t now) {
  for (uint32_t i = 0; p->committed && i < p->f.n; i++) {
    if (!tls_pf_lost(&p->f, i)) continue;
    open_some(p, now);
    if (tls_pf_lost(&p->f, i)) tls_pf_give_lost(&p->f, i);
  }
}

/* ---- the loop ---- */

/* false: the end */
static bool events(tls_client_t *p, const struct kevent *ev, int n, int64_t now) {
  bool sockets = false;
  for (int i = 0; i < n; i++) {
    call_t *const k = ev[i].udata;
    end_t *const e = ev[i].udata;
    if (ev[i].filter == EVFILT_SIGNAL || ev[i].filter == EVFILT_PROC || (ev[i].filter == EVFILT_USER && ev[i].ident == ID_STOP)) return false;
    if (!k && ev[i].ident == (uintptr_t)p->c.cert_fd) cert_messages(p);      /* (before the sockets: a connection of the same turn gets the new files) */
    else if (!k && ev[i].ident == (uintptr_t)p->c.chan_fd) sockets = true;
    else if (k && e >= p->end && e < p->end + ENDS) e->readable = true;      /* (one that is somebody else's by now: a read for nothing) */
    else if (k && ev[i].filter == EVFILT_READ) k->readable = true;
    else if (k) k->writable = true;
  }
  if (sockets && p->committed) open_some(p, now);
  return true;
}

/* One turn.  How long it may sleep then: -1 no limit, 0 there is more to do */
static int64_t turn(tls_client_t *p, int64_t now) {
  int64_t ms = -1;
  TEST_TURN(0);
  lost_places(p, now);
  TEST_TURN(1);
  for (uint32_t i = 0; i < p->f.n; i++) {
    call_t *const k = &p->call[i];
    if (serve(p, k, now)) ms = 0;
    if (k->state == C_SHAKE && (ms < 0 || k->deadline - now < ms)) ms = k->deadline > now ? k->deadline - now : 0;
  }
  const int64_t end = ends(p, now);
  if (end >= 0 && (ms < 0 || end < ms)) ms = end;
  const uint64_t which = tls_pf_rings(&p->f);
  for (uint32_t i = 0; i < p->f.n; i++)
    if (which >> i & 1) tls_bell(&p->c.mem->place[i].wait.v, TLS_WANT_DATA, &p->c.mem->t_rings, p->c.xbell_fd[i]);
  return ms;
}

static void leave_all(tls_client_t *p) {
  for (uint32_t i = 0; i < p->f.n; i++)
    if (p->call[i].state == C_SHAKE || p->call[i].state == C_UP) call_over(p, &p->call[i], TLS_E_LOST, 0);
  for (int i = 0; i < ENDS; i++)
    if (p->end[i].fd >= 0) end_close(&p->end[i]);
}

int tls_client_run(tls_client_t *p) {
  static const struct timespec zero = { 0, 0 };
  struct kevent ev[EVENTS];
  int fails = 0, n = 0;
  while (events(p, ev, n, tls_now_ms())) {
    const int64_t ms = turn(p, tls_now_ms());
    if (p->f.broken) {
      tls_log(LOG_ERR, "the server broke the rules of the link: %s", tls_broken_text(p->f.broken));
      leave_all(p);
      return TLS_EXIT_LINK;
    }
    n = ms == 0 ? kevent(p->kq, NULL, 0, ev, EVENTS, &zero) : tls_sleep(&p->sleeper, tls_pf_wants(&p->f), tls_pf_work, &p->f, ms, p->f.used > 0, ev, EVENTS);
    if (n >= 0) {
      fails = 0;
      continue;
    }
    n = 0;
    if (errno != EINTR && ++fails > 10) {
      tls_log(LOG_ERR, "kevent failed: %s", strerror(errno));
      return 1;
    }
  }
  leave_all(p);
  return 0;
}

void tls_client_stop(tls_client_t *p) {
  struct kevent ev;
  EV_SET(&ev, ID_STOP, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  (void)kevent(p->kq, &ev, 1, NULL, 0, NULL);
}

void tls_client_free(tls_client_t *p) {
  if (!p) return;
  for (uint32_t i = 0; i < p->f.n; i++) {
    SSL_free(p->call[i].ssl);
    if (p->call[i].state != C_FREE && p->call[i].fd >= 0) close(p->call[i].fd);
    free(p->call[i].buf);
  }
  for (int i = 0; i < ENDS; i++)
    if (p->end[i].fd >= 0) end_close(&p->end[i]);
  for (int i = 0; i < PROFILES; i++) SSL_CTX_free(p->prof[i].ctx);
  if (p->kq >= 0) close(p->kq);
  free(p);
}

/* `tls ephemeral` (BIND 9.20): encrypted, and nothing is checked.  It is in no message of the manager */
static bool ephemeral(tls_client_t *p) {
  tls_ctx_msg_t m;
  const tls_pem_t none = { 0 };
  char info[100], err[200];
  tls_bad_t bad;
  memset(&m, 0, sizeof(m));
  m.check = TLS_CHECK_NONE;
  profile_t *const q = &p->prof[0];
  snprintf(q->name, sizeof(q->name), "ephemeral");
  q->check = TLS_CHECK_NONE;
  q->ctx = tls_ctx_build_client(&m, &none, info, sizeof(info), &bad, err, sizeof(err));
  return q->ctx != NULL;
}

static bool limit(int fd, const cap_rights_t *r) { return cap_rights_limit(fd, r) == 0 || errno == ENOSYS; }

tls_client_t *tls_client_new(const tls_client_cfg_t *cfg) {
  tls_client_t *const p = calloc(1, sizeof(*p));
  if (!p) return NULL;
  p->c = *cfg;
  for (int i = 0; i < ENDS; i++) p->end[i].fd = -1;
  p->kq = kqueue();
  if (g_ex_call < 0) g_ex_call = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
  tls_pf_init(&p->f, cfg->mem, cfg->places);
  tls_sleeper_init(&p->sleeper, p->kq, cfg->bell_fd, &cfg->mem->t_wait.v, &cfg->shm->late_wakes);
  cap_rights_t rk;
  cap_rights_init(&rk, CAP_KQUEUE);
  bool ok = p->kq >= 0 && g_ex_call >= 0 && ephemeral(p) && limit(p->kq, &rk) && watch(p, (uintptr_t)cfg->cert_fd, EVFILT_READ, EV_ADD, NULL) &&
            watch(p, (uintptr_t)cfg->bell_fd, EVFILT_READ, EV_ADD | EV_CLEAR, NULL) && watch(p, ID_STOP, EVFILT_USER, EV_ADD | EV_CLEAR, NULL);
  if (ok && cfg->manager > 0) {
    ok = watch(p, SIGTERM, EVFILT_SIGNAL, EV_ADD, NULL) && watch(p, SIGINT, EVFILT_SIGNAL, EV_ADD, NULL);
    if (ok) {                              /* (EVFILT_SIGNAL sees an ignored signal; before this one ends the process) */
      signal(SIGTERM, SIG_IGN);
      signal(SIGINT, SIG_IGN);
      ok = dns_parent_watch(p->kq, cfg->manager, NULL);
    }
  }
  if (ok) return p;
  const int e = errno;
  tls_client_free(p);
  errno = e;
  return NULL;
}
