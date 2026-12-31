/* dns_notify.c - outbound NOTIFY (RFC 1996): the send, the answer, the retransmission, NOTIFY over TCP and the table of the pending messages.
 * Moved out of dns_dynamic_update.c (0.8 R4-1); the code is the same.  The control thread owns the table (see dns_notify.h). */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include "dns_notify.h"
#include "dns_peer.h"
#include "dns_server_internal.h"
#include "dns_wire.h"
#include "dns_query_engine.h"
#include "dns_utils.h"
#include "dns_zone_image.h"
#include "dns_axfr_ixfr.h"
#include "dns_snapshot_rcu.h"
#include "dns_tsig_acl.h"
#include "dns_config_parser.h"
#include "dns_priv_sandbox.h"
#include "dns_tls_peer.h"
#include <openssl/crypto.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include "dns_thread_name.h"
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/socket.h>
#include "dns_log.h"
#include "dns_said_once.h"
#include <time.h>
#include <unistd.h>

/* NOTIFY is not sent per UPDATE: the zone is marked (zone_notify_request()) and the control thread, woken here, sends one NOTIFY round for all
 * the marks at its next tick (one-second tick), so several UPDATEs inside a tick give one NOTIFY (BIND waits a little before it notifies, too). */
void notify_wake(void) {
  int kq = atomic_load_explicit(&g_control_kq, memory_order_acquire);
  if (kq != -1) {
    struct kevent ev;
    EV_SET(&ev, CTL_NOTIFY_EVENT, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
    /* the wake-up is only a hint: the mark is picked up at the next one-second tick anyway */
    if (kevent(kq, &ev, 1, NULL, 0, NULL) < 0) syslog(LOG_WARNING, "[Notify] cannot wake the control thread: %m (the NOTIFY follows at the next tick)");
  }
}
void notify_request_send(zone_db_entry_t *entry) {
  zone_notify_request(entry);
  notify_wake();
}
void notify_request_soon(zone_db_entry_t *entry) {
  atomic_store_explicit(&entry->notify_now, true, memory_order_release);
  atomic_store_explicit(&g_zone_notify_delayed, true, memory_order_release);
}
/* The same for a zone of the database that a new version was installed in, on the threads that do that (never on a worker: a lock is taken): the request goes into the table of the NOTIFYs that wait, where the
 * control thread finds it without a walk of every zone in memory (thousands of changes a second made it walk without end).  No place there: a mark, as above */
void notify_request_db(zone_db_entry_t *entry) {
  if (!dbreg_notify_later(entry, zone_vname(entry), entry->domain)) {
    atomic_store_explicit(&entry->notify_now, true, memory_order_release);
    atomic_store_explicit(&g_zone_notify_delayed, true, memory_order_release);
  }
  notify_wake();
}

/* 送信して応答を待っている NOTIFY (RFC 1996 §3.6)。制御スレッドだけが読み書きするので
 * 排他は要らない。鍵は設定の入れ替えに影響されないよう値で持つ。 */
#define NOTIFY_PENDING_MAX 256
#define NOTIFY_PKT_MAX 1024
typedef struct {
  bool used;
  uint16_t id;
  struct sockaddr_storage dest;
  socklen_t dest_len;
  peer_via_t via;
  bool lost;             /* karidns-tls has ended once while the answer was waited for: not put back a second time (it could be this peer that ends it) */
  char domain[DNS_NAME_TEXT_SIZE];
  char view[64];
  bool has_src;          /* notify-source(-v6) / the `source` of the also-notify list: the local address the NOTIFY leaves from (the family of dest) */
  uint8_t src[16];
  uint8_t pkt[NOTIFY_PKT_MAX];
  size_t pkt_len;
  size_t unsigned_len; /* TSIG を付ける前の長さ (再送のたびに署名し直す) */
  bool is_signed;
  char key_name[256];
  char key_alg[64];
  uint8_t key_secret[256];
  size_t key_secret_len;
  uint8_t req_mac[64];   /* 最後に送ったメッセージの MAC */
  size_t req_mac_len;
  uint8_t prev_mac[64];  /* その前の送信の MAC (遅れて届いた前回への応答も検証できるように) */
  size_t prev_mac_len;
  uint64_t gen;       /* gen_of() the configuration and the settings of the zone that said all of this */
  int tcp_timeout_ms; /* notify-tcp-timeout: the time one TCP attempt (connection and answer together) may take */
  int sends;          /* 送信した回数 (最初の1回を含む) */
  int max_sends;      /* 1 + notify-retries */
  int interval;       /* 次の再送までの秒数 */
  bool exponential;
  time_t next_time;   /* 次の再送、最後の送信の後は諦める時刻 */
} notify_pending_t;

/* The number of the configuration and of the settings of the zone: when one of them is another one, a target can have a `tls`, or another key, or be gone.  A reload gives the first, and whoever makes the
 * settings of a database zone (db_settings_intern()) or of a secondary with those of its primary (zone_config_with_received()) the second.  So nobody who swaps them has to say so */
static uint64_t gen_of(const server_config_t *cfg, const zone_config_t *z) { return (cfg ? cfg->generation << 32 : 0) | (z ? zext(z)->num : 0); }
static uint64_t gen_now(const char *view, const char *zone) {
  zref_t zr;
  zone_config_t el;
  const zone_config_t *z = NULL;
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  zone_db_snapshot_t *const snap = acquire_retained_zone_snapshot();
  const view_snapshot_t *const v = snap ? snapshot_find_view(snap, view) : NULL;
  if (v && zref_find_exact(v, zone, &zr)) {
    if (zr.entry) {
      z = zone_entry_config(cfg, zr.entry);
    } else {                                             /* (not in memory: its directory entry or the store knows its settings) */
      zone_ext_shared_t *const sh = zref_settings(&zr, NULL);
      memset(&el, 0, sizeof(el));
      el.ext = sh ? &sh->ext : NULL;
      z = &el;
    }
  }
  const uint64_t gen = gen_of(cfg, z);
  if (snap) release_zone_snapshot(snap);
  if (cfg) release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return gen;
}

static notify_pending_t g_notify_pending[NOTIFY_PENDING_MAX];
_Atomic int g_notify_pending_count = 0;   /* (R2-9) the slots of g_notify_pending with used set (dns_notify.h) */
/* notify-rate (the control thread only): the budget of first NOTIFY messages in this second, and the rate of the configuration last used */
static xfr_rl_t g_notify_rl;
static uint32_t g_notify_rate = XFR_RATE_DEFAULT;

/* A NOTIFY over UDP, given to a router: it does not pass peer_open(), so it looks itself whether clear text is what the configuration says */
static void send_single_notify(const notify_pending_t *p) {
  if (p->via.way != PEER_PLAIN) {
    syslog(LOG_ERR, "[Notify] (notify.failed) zone '%s': a NOTIFY is not sent over UDP: %s", p->domain, peer_why_text(p->via.way == PEER_TLS ? PEER_NO_TLS : PEER_NO_WAY));
    return;
  }
  const uint8_t *const req = p->pkt, *const src = p->src;
  const size_t req_len = p->pkt_len;
  const struct sockaddr *const dest_addr = (const struct sockaddr *)&p->dest;
  const socklen_t addr_len = p->dest_len;
  const bool has_src = p->has_src;
  udp_ipc_t msg;
  memset(&msg, 0, sizeof(msg));
  msg.sock_fd_idx = -1; // -1 = NOTIFY / Dynamic UDP
  size_t copy_len = addr_len <= sizeof(msg.client_addr) ? addr_len : sizeof(msg.client_addr);
  memcpy(&msg.client_addr, dest_addr, copy_len);
  msg.addr_len = (uint16_t)addr_len;
  msg.payload_len = (uint16_t)req_len;

  /* the Router sends from a socket bound to this address (pre-bound at start-up from the same configuration) */
  int family = dest_addr->sa_family;
  if (has_src) {
    if (family == AF_INET) {
      memcpy(&msg.source_addr.sin.sin_addr, src, sizeof(msg.source_addr.sin.sin_addr));
      msg.source_addr.ss_family = AF_INET;
      msg.has_source_addr = true;
    } else if (family == AF_INET6) {
      memcpy(&msg.source_addr.sin6.sin6_addr, src, sizeof(msg.source_addr.sin6.sin6_addr));
      msg.source_addr.ss_family = AF_INET6;
      msg.has_source_addr = true;
    }
  }

  uint8_t buf[2048];
  /* Defense in depth: all current callers build a small, internally-generated
   * NOTIFY packet (well under this limit), but nothing here enforced that.
   * Without this check, any future caller (or refactor) passing a larger
   * req_len would silently overflow this stack buffer. */
  if (sizeof(msg) + req_len > sizeof(buf)) {
    syslog(LOG_ERR, "[Notify] NOTIFY payload too large (%zu bytes), dropping", req_len);
    return;
  }
  memcpy(buf, &msg, sizeof(msg));
  memcpy(buf + sizeof(msg), req, req_len);
  /* [H-1] send 戻り値を検査してエラーをログに記録する */
  if (send(g_notify_ipc[1], buf, sizeof(msg) + req_len, 0) < 0) {
    if (errno != EAGAIN && errno != EWOULDBLOCK) {
      syslog(LOG_WARNING, "[Notify] send to notify IPC failed: %m");
    } else {
      /* the IPC socket is full: dropped by design (a NOTIFY from a primary is repeated); counted, and logged for the first and every 1000th */
      static _Atomic uint64_t dropped;
      uint64_t n = atomic_fetch_add_explicit(&dropped, 1, memory_order_relaxed) + 1;
      if (n == 1 || n % 1000 == 0) syslog(LOG_WARNING, "[Notify] the notify IPC socket is full: %llu incoming NOTIFY message(s) dropped so far", (unsigned long long)n);
    }
  }
}

static bool sockaddr_equal(const struct sockaddr_storage *a, const struct sockaddr *b) {
  if (a->ss_family != b->sa_family) return false;
  if (b->sa_family == AF_INET) {
    const struct sockaddr_in *x = (const struct sockaddr_in *)a, *y = (const struct sockaddr_in *)b;
    return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
  }
  if (b->sa_family == AF_INET6) {
    const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a, *y = (const struct sockaddr_in6 *)b;
    return x->sin6_port == y->sin6_port && memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(struct in6_addr)) == 0 &&
           (!IN6_IS_ADDR_LINKLOCAL(&x->sin6_addr) || x->sin6_scope_id == y->sin6_scope_id);   /* fe80::/10 means a different host on each link */
  }
  return false;
}

static void sockaddr_to_text(const struct sockaddr_storage *ss, char *buf, size_t len) {
  char ip[INET6_ADDRSTRLEN] = "?";
  unsigned port = 0;
  if (ss->ss_family == AF_INET) {
    inet_ntop(AF_INET, &((const struct sockaddr_in *)ss)->sin_addr, ip, sizeof(ip));
    port = ntohs(((const struct sockaddr_in *)ss)->sin_port);
  } else if (ss->ss_family == AF_INET6) {
    inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)ss)->sin6_addr, ip, sizeof(ip));
    port = ntohs(((const struct sockaddr_in6 *)ss)->sin6_port);
  }
  snprintf(buf, len, "%s port %u", ip, port);
}

/* A slot that is free again does not keep the TSIG secret */
/* (R2-9) one used slot fewer; never below 0, so a count that went wrong cannot make udp_one() drop every NOTIFY answer for good */
static void notify_count_dec(void) {
  int c = atomic_load_explicit(&g_notify_pending_count, memory_order_relaxed);
  while (c > 0 && !atomic_compare_exchange_weak_explicit(&g_notify_pending_count, &c, c - 1, memory_order_release, memory_order_relaxed)) {
  }
}

static void notify_slot_release(notify_pending_t *p) {
  if (p->used) notify_count_dec();
  p->used = false;
  OPENSSL_cleanse(p->key_secret, sizeof(p->key_secret));
}

static void notify_pending_tsig_key(const notify_pending_t *p, tsig_key_t *k) {
  memset(k, 0, sizeof(*k));
  k->name = (char *)p->key_name;
  k->algorithm = (char *)p->key_alg;
  memcpy(k->secret_decoded, p->key_secret, p->key_secret_len);
  k->secret_decoded_len = p->key_secret_len;
}

/* p->pkt の先頭 unsigned_len バイト (ARCOUNT 0 の NOTIFY) に今の時刻で TSIG を付ける (RFC 8945 §5.1)。
 * 再送でも署名し直すので、間隔が Fudge (300 秒) を超えても BADTIME にならない。 */
static bool notify_sign(notify_pending_t *p) {
  tsig_key_t key;
  notify_pending_tsig_key(p, &key);
  size_t len = p->unsigned_len;
  bool ok = true;
  p->pkt[10] = 0;
  p->pkt[11] = 0;
  memcpy(p->prev_mac, p->req_mac, p->req_mac_len);
  p->prev_mac_len = p->req_mac_len;
  size_t mac_len = 0;
  if (tsig_sign_packet(p->pkt, &len, NOTIFY_PKT_MAX, &key, 0, p->req_mac, &mac_len, NULL, 0, false) != 0) {
    syslog(LOG_ERR, "[Notify] (notify.failed) zone '%s': failed to TSIG-sign NOTIFY with key '%s'", p->domain, p->key_name);
    ok = false;
  } else {
    p->req_mac_len = mac_len;
    p->pkt_len = len;
  }
  OPENSSL_cleanse(key.secret_decoded, sizeof(key.secret_decoded));   /* the copy on this stack */
  return ok;
}

/* The header and the question of an answer to a NOTIFY (RFC 1996 §3.6): QR set, opcode NOTIFY, a question.  The caller compares the ID
 * and the QNAME with the NOTIFY it sent (and, over UDP, the address and port it came from).  false = not an answer to a NOTIFY. */
static bool notify_parse_answer(const uint8_t *msg, size_t len, uint16_t *id, char *qname, size_t qsz, unsigned *rcode) {
  if (len < DNS_HEADER_SIZE || (msg[2] & 0x80) == 0 || ((msg[2] >> 3) & 0x0F) != 4) return false;
  uint16_t qdcount = (uint16_t)((msg[4] << 8) | msg[5]);
  size_t q_end;
  if (qdcount < 1 || expand_wire_name_to_buffer(msg, len, DNS_HEADER_SIZE, &q_end, qname, qsz) < 0) return false;
  /* the question is the one sent: type SOA, class IN (RFC 1996 §3.6 repeats the NOTIFY's question) */
  if (q_end + 4 > len || (((uint16_t)msg[q_end] << 8) | msg[q_end + 1]) != 6 || (((uint16_t)msg[q_end + 2] << 8) | msg[q_end + 3]) != 1) return false;
  *id = (uint16_t)((msg[0] << 8) | msg[1]);
  *rcode = msg[3] & 0x0F;
  return true;
}

/* RFC 8945 §5.4: the answer to a signed NOTIFY counts only when its TSIG verifies, against the MAC of the message last sent or (a late
 * answer to the one before) the previous one.  0 = verified; else the tsig_verify_packet() result (-1 unsigned, 16 BADSIG, 17 BADKEY,
 * 18 BADTIME, other: malformed). */
static int notify_answer_tsig(const notify_pending_t *p, const uint8_t *msg, size_t len) {
  tsig_key_t key;
  notify_pending_tsig_key(p, &key);
  uint8_t mac[64];
  size_t mac_len = 0;
  int tv = tsig_verify_packet(msg, len, &key, p->req_mac, p->req_mac_len, NULL, 0, false, mac, &mac_len);
  if (tv != 0 && p->prev_mac_len > 0) {
    int tv_prev = tsig_verify_packet(msg, len, &key, p->prev_mac, p->prev_mac_len, NULL, 0, false, mac, &mac_len);
    if (tv_prev == 0) tv = 0;
  }
  OPENSSL_cleanse(key.secret_decoded, sizeof(key.secret_decoded));
  return tv;
}

static const char *notify_tsig_why(int tv) {
  if (tv == -1) return "unsigned";
  const char *n = tv > 0 ? dns_tsig_error_name((uint16_t)tv) : NULL;   /* tsig_verify_packet() returns 16, 17 or 18 here */
  return n ? n : "malformed TSIG";
}

/* A NOTIFY was acknowledged: counted at the zone, as notify_sent (`karictl stats`).  A zone that is not in memory has no counters.  The control thread, or the thread of the TCP exchange;
 * one time for each NOTIFY: its place in the table is given back, or the exchange ends, with the answer */
static void notify_count_ack(const notify_pending_t *p) {
  zref_t zr;
  rcu_aux_read_lock();
  zone_db_snapshot_t *snap = acquire_retained_zone_snapshot();
  const view_snapshot_t *v = snap ? snapshot_find_view(snap, p->view) : NULL;
  zone_x_t *x = v && zref_find_exact(v, p->domain, &zr) && zr.entry ? zone_x_need(zr.entry) : NULL;
  if (x) atomic_fetch_add_explicit(&x->obs.notify_ack, 1, memory_order_relaxed);
  if (snap) release_zone_snapshot(snap);
  rcu_aux_read_unlock();
}

/* An answer that was accepted: log it (the same words over UDP and TCP) */
static void notify_log_answer(const notify_pending_t *p, const char *a, unsigned rcode, const char *via) {
  if (rcode == 0) notify_count_ack(p);
  if (rcode != 0) syslog(LOG_WARNING, "[Notify] (notify.failed) zone '%s': %s answered NOTIFY%s with rcode %u", p->domain, a, via, rcode);
  else syslog(LOG_INFO, "[Notify] zone '%s': NOTIFY acknowledged by %s%s", p->domain, a, via);
}

/* ---- NOTIFY over TCP ----
 * BIND 9.20 (lib/dns/zone.c notify_send_toaddr() and notify_done(), lib/dns/request.c):
 *  - the `tcp-only yes` option of the `server` statement that covers the target (bin/named/server.c configure_peer() dns_peer_setforcetcp(),
 *    read by dns_peer_getforcetcp(); the option bit is DNS_REQUESTOPT_TCP) sends the NOTIFY over TCP from the start;
 *  - otherwise the NOTIFY goes out over UDP (udptimeout 5 s, udpretries 2: dns_request_create() sends three datagrams, at 0, 5 and 10 s, and
 *    req_response() gives up at 15 s), and a request that fails (no answer, an answer that cannot be parsed or whose TSIG does not verify) is
 *    made once more over TCP (DNS_NOTIFY_TCP, "notify to %s failed: %s: retrying over TCP"); the UDP attempts here are notify-retries /
 *    notify-retry-interval / notify-retry-backoff (the defaults 2 and 5 s, fixed, are BIND's schedule: dns_config_parser.h), and the TCP attempt
 *    follows the last;
 *  - a TCP request has a timeout of 15 s for the connection and the answer together (notify-tcp-timeout, default 15), one message each way
 *    (RFC 1035 §4.2.2: two octets of length first), signed like the UDP one (RFC 8945 §5.1) with the answer verified against the request MAC (§5.3);
 *  - with tcp-only the DNS_NOTIFY_TCP flag is not set, so notify_done() finds a failed TCP request "not yet retried over TCP" and makes it a
 *    second time: two TCP attempts in all (a BIND quirk, kept so that the two servers retry alike);
 *  - the retry goes through the notify rate limiter again (notify-rate); here the first TCP attempt takes a token like a first UDP message
 *    and the second TCP attempt of tcp-only follows at once.
 * The local address is the same as the UDP message's (notify-source(-v6), the `source` of the list, the server statement's: the connect broker
 * binds it before connect(), config_xfr_source_allowed()).  The Backend may not connect() itself (Capsicum): the connection comes from the
 * broker (broker_connect_opts()) like the SOA check and the transfers of a secondary, and the exchange runs in a detached thread of its own
 * (as the refresh of a secondary does, axfr_bg_thread_func()) because it waits up to notify-tcp-timeout (15 s) for a peer that is not under our control: the
 * thread works on a copy of the NOTIFY and logs the outcome, nothing else is shared with the control thread except the counter of
 * the threads in flight (g_notify_tcp_active), the state of its place (g_tcp_place) and g_tcp_wanted, all atomic, so no lock is needed. */
#define NOTIFY_TCP_MAX 64         /* threads in flight; what finds no free place waits in the list of its target (tcp_target_t) */
#define NOTIFY_TCP_RESP_MAX 4096  /* an answer to a NOTIFY is a header, the question and perhaps a TSIG: a longer one is not an answer */
static _Atomic int g_notify_tcp_active;

typedef struct {
  notify_pending_t p;
  int tries;
  int place;          /* g_tcp_place */
  bool known;         /* its target has answered before */
  uint64_t order;     /* tcp_wait_t: for one that goes back to its list */
  int64_t at_ms;
} notify_tcp_job_t;

/* The exchanges in flight: the thread of one only ends BUSY, everything else belongs to the control thread */
typedef struct tcp_target_s tcp_target_t;
enum { TCP_PLACE_FREE = 0, TCP_PLACE_BUSY, TCP_PLACE_NOT_ASKED, TCP_PLACE_FAILED, TCP_PLACE_ANSWERED /* these three: over, and notify_tcp_ends() has not seen it yet */ };
static struct {
  _Atomic int state;
  tcp_target_t *target;
  uint32_t question;                 /* tcp_target_t.question when it is one of those, else 0 */
  int64_t start_ms, before_ms;       /* when it began; tcp_target_t.question_ms before it */
  notify_tcp_job_t *back;            /* the NOTIFY goes back to the list (else NULL).  NOT_ASKED: nothing was sent (`tls`: karidns-tls could not be asked for a connection) */
} g_tcp_place[NOTIFY_TCP_MAX];
static _Atomic bool g_tcp_wanted; /* a NOTIFY waits for a place: the end of an exchange wakes the control thread */

int notify_tcp_in_flight(void) { return atomic_load_explicit(&g_notify_tcp_active, memory_order_acquire); }


/* One TCP attempt for the NOTIFY of p (a private copy): a new ID and signature, a connection from the source address of p (over TLS when p->via says so), the exchange, the
 * checks of the answer.  true = answered (rcode set); false = failed, why says how, and later: nothing was tried, or karidns-tls has ended before the answer. */
static bool notify_tcp_attempt(notify_pending_t *p, bool known, unsigned *rcode, char *why, size_t whysz, bool *later, peer_fail_t *no, char *over, size_t oversz) {
  memset(no, 0, sizeof(*no));
  *later = false;
  p->id = (uint16_t)(arc4random() & 0xFFFF);
  p->pkt[0] = (uint8_t)(p->id >> 8);
  p->pkt[1] = (uint8_t)(p->id & 0xFF);
  p->pkt_len = p->unsigned_len;
  if (p->is_signed && !notify_sign(p)) {
    snprintf(why, whysz, "cannot sign the message");
    return false;
  }
  tcp_sockopts_t o;
  memset(&o, 0, sizeof(o));
  o.connect_timeout_ms = p->tcp_timeout_ms;
  if (p->has_src) {
    o.has_src = 1;
    memcpy(o.src, p->src, sizeof(o.src));
  }
  int64_t deadline = dns_mono_ms() + p->tcp_timeout_ms;
  peer_conn_t *const conn = peer_open(&p->via, &p->dest, &o, known ? PEER_FOR_NOTIFY_KNOWN : PEER_FOR_NOTIFY, no);
  *later = !conn && no->why == PEER_LATER;
  if (!conn) {
    snprintf(why, whysz, "%s%s", no->text, no->why == PEER_UNREACHABLE && p->has_src ? " (from the configured notify source address)" : "");
    return false;
  }
  if (deadline <= dns_mono_ms()) {                       /* (nothing is sent whose answer nobody waits for) */
    peer_close(conn);
    snprintf(why, whysz, "timed out");
    return false;
  }
  uint8_t resp[NOTIFY_TCP_RESP_MAX];
  size_t rlen = 0;
  int64_t left = deadline - dns_mono_ms();
  int rc = peer_exchange(conn, p->pkt, p->pkt_len, resp, sizeof(resp), &rlen, left > 0 ? (int)left : 1);
  const char *const tls = peer_end_text(conn);           /* (a peer that wants a certificate says so behind the handshake) */
  if (rc != NOTIFY_TCP_OK && peer_lost_link(conn) && !p->lost) *later = p->lost = true;
  if (peer_over(conn, NULL)[0]) snprintf(over, oversz, "%s", peer_over(conn, NULL));
  peer_close(conn);
  if (rc != NOTIFY_TCP_OK && tls) *no = (peer_fail_t){ .why = PEER_NO_TLS, .text = tls };
  if (rc != NOTIFY_TCP_OK) {
    snprintf(why, whysz, "%s", tls ? tls : rc == NOTIFY_TCP_TIMEOUT ? "timed out" : rc == NOTIFY_TCP_CLOSED ? "the connection was closed before the answer"
                              : rc == NOTIFY_TCP_BAD_LENGTH ? "the answer has an impossible length" : "connection error");
    return false;
  }
  uint16_t rid = 0;
  char qname[DNS_NAME_TEXT_SIZE];
  /* RFC 1996 §3.6: the ID and the QNAME of the NOTIFY (the connection itself fixes the address and port) */
  if (!notify_parse_answer(resp, rlen, &rid, qname, sizeof(qname), rcode) || rid != p->id || !domain_names_match_ci(p->domain, qname)) {
    snprintf(why, whysz, "the reply is not an answer to this NOTIFY");
    return false;
  }
  if (p->is_signed) {
    int tv = notify_answer_tsig(p, resp, rlen);
    if (tv != 0) {
      snprintf(why, whysz, "the answer fails TSIG verification with key '%s' (%s, rcode %u)", p->key_name, notify_tsig_why(tv), *rcode);
      return false;
    }
  }
  return true;
}

static void notify_job_free(notify_tcp_job_t *job) {
  OPENSSL_cleanse(job, sizeof(*job));   /* (job->p holds the TSIG secret, as every other holder of a notify_pending_t wipes it) */
  free(job);
}

static void *notify_tcp_thread(void *arg) {
  dns_thread_name("kd-notify");
  notify_tcp_job_t *job = arg;
  notify_pending_t *p = &job->p;
  char a[INET6_ADDRSTRLEN + 16];
  sockaddr_to_text(&p->dest, a, sizeof(a));
  const int place = job->place;
  int end = TCP_PLACE_FAILED;
  bool back = false;                       /* the NOTIFY is not done with: it goes back to its list */
  char over[PEER_OVER_MAX] = " over TCP";
  if (p->via.way == PEER_TLS) snprintf(over, sizeof(over), " over TLS (tls '%s')", p->via.tls);
  for (int attempt = 1; attempt <= job->tries; attempt++) {
    char why[192];
    unsigned rcode = 0;
    bool later;
    if (p->gen != gen_now(p->view, p->domain)) {         /* (a reload since, or other settings of the zone: the target may have a `tls` now, or another key.  Also between the two attempts of tcp-only: then the
                                                          * first one has failed, and that counts: else reloads that come as often as the attempts end would never show that a target is quiet) */
      end = attempt > 1 ? TCP_PLACE_FAILED : TCP_PLACE_NOT_ASKED;
      back = true;
      break;
    }
    peer_fail_t no;
    if (notify_tcp_attempt(p, job->known, &rcode, why, sizeof(why), &later, &no, over, sizeof(over))) {
      notify_log_answer(p, a, rcode, over);
      end = TCP_PLACE_ANSWERED;
      break;
    }
    if (later) {
      logev_post(LOGC_NOTIFY, 1, NULL, 0, "[Notify] zone '%s': NOTIFY to %s%s is sent later: %s", p->domain, a, over, why);
      end = TCP_PLACE_NOT_ASKED;
      break;
    }
    if (no.why == PEER_NO_TLS) {                         /* (one line a minute for all zones) */
      peer_tls_refused(false, p->domain, a, p->via.tls, &no);
      break;
    }
    if (attempt < job->tries) syslog(LOG_NOTICE, "[Notify] zone '%s': NOTIFY to %s%s failed: %s: retrying over TCP", p->domain, a, over, why);
    else syslog(LOG_WARNING, "[Notify] (notify.failed) zone '%s': NOTIFY to %s%s failed: %s", p->domain, a, over, why);
  }
  if (back || end == TCP_PLACE_NOT_ASKED) g_tcp_place[place].back = job;      /* (notify_tcp_ends() has it from the store of the state on) */
  else notify_job_free(job);
  const bool wanted = atomic_load_explicit(&g_tcp_wanted, memory_order_relaxed);      /* (one that is missed waits for the next tick) */
  atomic_store_explicit(&g_tcp_place[place].state, end, memory_order_release);
  atomic_fetch_sub_explicit(&g_notify_tcp_active, 1, memory_order_acq_rel);
  if (wanted) notify_wake();
  return NULL;
}

/* ---- the NOTIFYs that wait for TCP, and all those over TLS: a list for each target (address, port, and with `tls` the name of that statement), the control thread only ----
 * One target that does not answer holds each thread for notify-tcp-timeout, up to two times.  So that it takes neither the threads nor the time of the others:
 *  - a target has few places until it has answered (PROBE), then SHARE, and more when no other target waits.  Some of the 64 stay free for targets that have answered;
 *  - a target is late when it has answered nothing for STALL since a request was sent to it, or since ASKS exchanges have failed.  What waits for it holds back no other then (notify_room()), and it is asked: up to ASKS
 *    exchanges more than its places, for those in progress can all be with zones that it does not answer for;
 *  - it is quiet when ASKS exchanges that were begun while it was late have failed or are open for notify-tcp-timeout (5 s at least) without an answer to anything.  It has one exchange at a time then.  Only when a quiet
 *    target has a full list is something not sent to it, and only what has waited for a quiet one for KEEP is given up.
 * Only the time of what was sent counts, never the wait in the list.  So a target that answers gets every NOTIFY, however slow it is and also when it leaves some without an answer.
 * With `tls` an exchange can end without anything being tried: karidns-tls does not run, has no place or not yet the settings of the last reload.  That says nothing about the target: the NOTIFY goes back to
 * its place in the list, and is tried again after LATER.  When that goes on for so long as LATER_MAX, the target counts as quiet, so that a karidns-tls that is away does not hold back the zones of the others.
 * karidns-tls has TLS_PEER_NOTIFIES places (tls_peer_notify_places()): TLS_SHARE at most for one target, and a quarter only for targets that have answered. */
#define NOTIFY_TCP_PROBE 4
#define NOTIFY_TCP_SHARE 12
#define NOTIFY_TCP_KNOWN 16         /* places that only targets which have answered may have */
#define NOTIFY_TCP_ASKS 3
#define NOTIFY_TCP_STALL_MS 3000
#define NOTIFY_TCP_QUIET_MS 5000
#define NOTIFY_TCP_KEEP_MS (10 * 60 * 1000)
#define NOTIFY_TCP_IDLE_MS (60 * 1000)
#define NOTIFY_TCP_LATER_MS 1000
#define NOTIFY_TCP_LATER_MAX_MS (60 * 1000)
#define NOTIFY_TLS_SHARE 12
#define NOTIFY_TCP_LIST 1024        /* for one target (some 200 octets each) */
#define NOTIFY_TCP_LISTS 4096       /* for all */

typedef struct tcp_wait_s {
  struct tcp_wait_s *next;
  uint64_t order;
  int64_t at_ms;
  size_t size;                      /* of the allocation: it holds a TSIG secret, and is wiped */
  uint32_t hash;                    /* dns_name_hash_ci() of the zone */
  uint64_t gen;                     /* of the configuration that it was made from.  Another one is in force: it is made again before it goes out (tcp_wait_again()) */
  int64_t after_ms;                 /* in the list off: until then */
  int tries, timeout_ms;            /* tries: 2 for tcp-only, 1 after UDP (BIND notify_done(), see above) and with `tls` */
  bool has_src, is_signed, lost;
  uint8_t src[16];
  uint16_t pkt_len, secret_len;
  uint8_t b[];                      /* the unsigned message, the secret, then with a NUL each: zone, view, key name, algorithm */
} tcp_wait_t;

struct tcp_target_s {
  tcp_target_t *next;
  struct sockaddr_storage dest;
  socklen_t dest_len;
  peer_via_t via;
  tcp_wait_t *first, **last;
  tcp_wait_t *old;                  /* notify_tcp_reload(): the list of before */
  tcp_wait_t *off;                  /* those whose zone cannot be looked at now: aside for a second, so that nobody waits for them (LATER) */
  int waiting, busy;                /* in the list (without off), in flight */
  int noff;
  int fails;                        /* since the last answer, up to ASKS */
  int asked, lost;                  /* the questions to a late target since the last answer, and those of them that failed */
  uint32_t question;                /* one more with each answer: a question of before says nothing any more (never 0) */
  int64_t question_ms;              /* when the last one began */
  bool answered;
  int timeout_ms;
  int64_t asked_ms;                 /* it has been asked since then and has not answered (0: nothing is open) */
  int64_t quiet_ms;                 /* when it was first seen to be quiet, 0: it is not */
  int64_t later_ms, away_ms;        /* `tls`: not tried again before later_ms; karidns-tls could not be asked since away_ms (0: it could) */
  int64_t used_ms;                  /* when something waited or was in flight last */
  unsigned not_sent;                /* since the last line about it */
  int64_t said_ms;
};
static tcp_target_t *g_tcp_targets;
static int g_tcp_waiting;           /* in all lists, and aside */

#ifdef KARIDNS_UNIT_TEST
int64_t g_notify_test_ahead_ms;                          /* tests: the clock of the lists is so much ahead */
int64_t g_notify_test_stands_ms;                         /* tests: not 0: the clock of the lists stands here, only g_notify_test_ahead_ms moves it */
static int64_t tcp_now(void) { return (g_notify_test_stands_ms ? g_notify_test_stands_ms : dns_mono_ms()) + g_notify_test_ahead_ms; }
#else
static int64_t tcp_now(void) { return dns_mono_ms(); }
#endif

static bool tcp_open_for(const tcp_target_t *t, int64_t ms) { return t->asked_ms != 0 && tcp_now() - t->asked_ms >= ms; }
static bool tcp_late(const tcp_target_t *t) { return t->fails >= NOTIFY_TCP_ASKS || tcp_open_for(t, NOTIFY_TCP_STALL_MS) || t->asked >= NOTIFY_TCP_ASKS; }
static bool tcp_quiet(const tcp_target_t *t) {
  if (t->away_ms != 0 && tcp_now() - t->away_ms >= NOTIFY_TCP_LATER_MAX_MS) return true;
  return t->asked >= NOTIFY_TCP_ASKS && (t->lost >= NOTIFY_TCP_ASKS || tcp_now() - t->question_ms >= (t->timeout_ms > NOTIFY_TCP_QUIET_MS ? t->timeout_ms : NOTIFY_TCP_QUIET_MS));
}
/* What waits for t can go now, as far as there is a place.  Else it waits for something that is no fault of the target, and must not hold up the zones of anybody (notify_room()) */
static bool tcp_can_go(const tcp_target_t *t) { return t->first && tcp_now() >= t->later_ms; }
/* It has answered */
static void tcp_judge_anew(tcp_target_t *t) {
  t->fails = t->asked = t->lost = 0;
  if (++t->question == 0) t->question = 1;
  t->asked_ms = t->busy > 0 ? tcp_now() : 0;
  t->quiet_ms = 0;
}

/* The first of the list of t leaves it.  The caller frees it with tcp_wait_free() */
static tcp_wait_t *tcp_wait_pop(tcp_target_t *t) {
  tcp_wait_t *const w = t->first;
  t->first = w->next;
  if (!t->first) t->last = &t->first;
  t->waiting--;
  g_tcp_waiting--;
  return w;
}
static void tcp_wait_free(tcp_wait_t *w) {
  OPENSSL_cleanse(w, w->size);
  free(w);
}

/* So many NOTIFYs are not sent to t.  A line at the first, without a number for more follow at once; then one with the number, once a minute, and when the target is forgotten (end) */
static void tcp_not_sent(tcp_target_t *t, unsigned n, bool end) {
  t->not_sent += n;
  if (t->not_sent == 0 || (!end && t->said_ms != 0 && tcp_now() - t->said_ms < 60000)) return;
  char a[INET6_ADDRSTRLEN + 16];
  sockaddr_to_text(&t->dest, a, sizeof(a));
  char number[16] = "more";
  if (t->said_ms != 0) snprintf(number, sizeof(number), "%u", t->not_sent);
  syslog(LOG_WARNING, "[Notify] (notify.failed) %s %s: %d NOTIFYs over %s wait for it, and %s were not sent (the number is said once a minute); it finds those changes at its next refresh", a,
         t->away_ms != 0 ? "cannot be asked, karidns-tls does not run or has no place" : "does not answer", t->waiting, t->via.way == PEER_TLS ? "TLS" : "TCP", number);
  if (t->said_ms != 0) t->not_sent = 0;
  t->said_ms = tcp_now();
}

static tcp_target_t *tcp_longest_quiet(void) {
  tcp_target_t *q = NULL;
  for (tcp_target_t *t = g_tcp_targets; t; t = t->next)
    if (t->waiting > (q ? q->waiting : 0) && tcp_quiet(t)) q = t;
  return q;
}

static tcp_target_t *tcp_target_of(const notify_pending_t *p) {
  tcp_target_t *t = g_tcp_targets;
  while (t && !(sockaddr_equal(&t->dest, (const struct sockaddr *)&p->dest) && t->via.way == p->via.way && strcasecmp(t->via.tls, p->via.tls) == 0)) t = t->next;
  if (!t && (t = calloc(1, sizeof(*t))) != NULL) {
    t->dest = p->dest;
    t->dest_len = p->dest_len;
    t->via = p->via;
    t->last = &t->first;
    t->used_ms = tcp_now();
    t->question = 1;
    t->next = g_tcp_targets;
    g_tcp_targets = t;
  }
  if (t && p->tcp_timeout_ms > t->timeout_ms) t->timeout_ms = p->tcp_timeout_ms;
  return t;
}

static const char *tcp_wait_zone(const tcp_wait_t *w) { return (const char *)w->b + w->pkt_len + w->secret_len; }
static const char *tcp_wait_view(const tcp_wait_t *w) { return tcp_wait_zone(w) + strlen(tcp_wait_zone(w)) + 1; }
static void tcp_wait_push(tcp_target_t *t, tcp_wait_t *w) {
  w->next = NULL;
  *t->last = w;
  t->last = &w->next;
  t->waiting++;
  g_tcp_waiting++;
}

/* What the list keeps of p.  NULL: no memory (logged) */
static tcp_wait_t *tcp_wait_new(const notify_pending_t *p, int tries, uint64_t order, int64_t at_ms) {
  const char *const text[] = { p->domain, p->view, p->key_name, p->key_alg };
  size_t size = sizeof(tcp_wait_t) + p->unsigned_len + p->key_secret_len;
  for (int i = 0; i < 4; i++) size += strlen(text[i]) + 1;
  tcp_wait_t *const w = calloc(1, size);
  if (!w) {
    syslog(LOG_ERR, "[Notify] (notify.failed) zone '%s': out of memory; NOTIFY over TCP not sent", p->domain);
    return NULL;
  }
  w->order = order;
  w->at_ms = at_ms;
  w->size = size;
  w->hash = dns_name_hash_ci(p->domain);
  w->gen = p->gen;
  w->tries = tries;
  w->timeout_ms = p->tcp_timeout_ms;
  w->has_src = p->has_src;
  w->is_signed = p->is_signed;
  w->lost = p->lost;
  memcpy(w->src, p->src, sizeof(w->src));
  w->pkt_len = (uint16_t)p->unsigned_len;
  w->secret_len = (uint16_t)p->key_secret_len;
  memcpy(w->b, p->pkt, p->unsigned_len);
  memcpy(w->b + p->unsigned_len, p->key_secret, p->key_secret_len);
  char *b = (char *)w->b + p->unsigned_len + p->key_secret_len;
  for (int i = 0; i < 4; i++) {
    const size_t n = strlen(text[i]) + 1;
    memcpy(b, text[i], n);
    b += n;
  }
  return w;
}

static bool tcp_wait_is(const tcp_wait_t *w, uint32_t hash, const notify_pending_t *p) { return w->hash == hash && domain_names_match_ci(tcp_wait_zone(w), p->domain) && strcmp(tcp_wait_view(w), p->view) == 0; }

/* w goes to its place in the list */
static void tcp_wait_back(tcp_target_t *t, tcp_wait_t *w) {
  tcp_wait_t **at = &t->first;
  while (*at && (*at)->order < w->order) at = &(*at)->next;
  if (!(w->next = *at)) t->last = &w->next;
  *at = w;
  t->waiting++;
  g_tcp_waiting++;
}

/* Those that are aside come back: all whose time is over, or (p) the one of this zone */
static void tcp_wait_return(tcp_target_t *t, uint32_t hash, const notify_pending_t *p) {
  for (tcp_wait_t **at = &t->off; *at;) {
    tcp_wait_t *const w = *at;
    if (p ? !tcp_wait_is(w, hash, p) : tcp_now() < w->after_ms) {
      at = &w->next;
      continue;
    }
    *at = w->next;
    t->noff--;
    g_tcp_waiting--;
    tcp_wait_back(t, w);
  }
}

/* Where the zone of p waits in the list of t: the link that names it, or the last one, which is NULL */
static tcp_wait_t **tcp_wait_same(tcp_target_t *t, const notify_pending_t *p) {
  const uint32_t hash = dns_name_hash_ci(p->domain);
  tcp_wait_return(t, hash, p);
  tcp_wait_t **same = &t->first;
  while (*same && !tcp_wait_is(*same, hash, p)) same = &(*same)->next;
  return same;
}

/* The NOTIFY in p joins the list of its target; one of the same zone that waits there gives it its place (key and source can be others now).  false: it is not sent (logged) */
static bool notify_tcp_add(const notify_pending_t *p, int tries, time_t now) {
  static uint64_t order;
  tcp_target_t *const t = tcp_target_of(p);
  if (!t) {
    syslog(LOG_ERR, "[Notify] (notify.failed) zone '%s': out of memory; NOTIFY over TCP not sent", p->domain);
    return false;
  }
  tcp_wait_t **const same = tcp_wait_same(t, p);
  if (!*same) {
    if (tcp_quiet(t) && (t->waiting + t->noff >= NOTIFY_TCP_LIST || g_tcp_waiting >= NOTIFY_TCP_LISTS)) {
      (void)xfr_rl_take(&g_notify_rl, g_notify_rate, now);      /* (what is not sent goes no faster than what is: notify_room()) */
      tcp_not_sent(t, 1, false);
      return false;
    }
    tcp_target_t *const q = g_tcp_waiting >= NOTIFY_TCP_LISTS ? tcp_longest_quiet() : NULL;
    if (q) {
      tcp_wait_free(tcp_wait_pop(q));
      tcp_not_sent(q, 1, false);
    }
  }
  tcp_wait_t *const w = tcp_wait_new(p, tries, *same ? (*same)->order : ++order, tcp_now());
  if (!w) return false;
  if (!*same) {
    tcp_wait_push(t, w);
    return true;
  }
  tcp_wait_t *const old = *same;
  w->next = old->next;
  *same = w;
  if (t->last == &old->next) t->last = &w->next;
  tcp_wait_free(old);
  return true;
}

/* The NOTIFY of place k goes back to where it was in the list, unless a newer one of its zone waits already */
static void notify_tcp_back(tcp_target_t *t, int k) {
  notify_tcp_job_t *const job = g_tcp_place[k].back;
  g_tcp_place[k].back = NULL;
  if (!job) return;
  tcp_wait_t *const w = *tcp_wait_same(t, &job->p) ? NULL : tcp_wait_new(&job->p, job->tries, job->order, job->at_ms);
  if (w) tcp_wait_back(t, w);
  notify_job_free(job);
}

/* Place k has ended without anything being tried: what was noted at its start is taken back */
static void notify_tcp_not_asked(tcp_target_t *t, int k) {
  if (g_tcp_place[k].question == t->question) {
    t->asked--;
    if (t->question_ms == g_tcp_place[k].start_ms) t->question_ms = g_tcp_place[k].before_ms;
  }
  if (t->busy == 0 || t->asked_ms == g_tcp_place[k].start_ms) {      /* it was the first that was open (or the last): now it is the oldest of the others */
    t->asked_ms = 0;
    for (int i = 0; i < NOTIFY_TCP_MAX; i++)
      if (g_tcp_place[i].target == t && atomic_load_explicit(&g_tcp_place[i].state, memory_order_relaxed) == TCP_PLACE_BUSY && (t->asked_ms == 0 || g_tcp_place[i].start_ms < t->asked_ms))
        t->asked_ms = g_tcp_place[i].start_ms;
  }
  const notify_pending_t *const bp = &g_tcp_place[k].back->p;
  if (bp->gen == gen_now(bp->view, bp->domain)) {   /* (else that is the reason, and nothing about karidns-tls) */
    t->later_ms = tcp_now() + NOTIFY_TCP_LATER_MS;
    if (t->away_ms == 0) t->away_ms = tcp_now();
  }
}

/* The exchanges that have ended since the last call; first the failed ones: an answer beside them counts more.  false: none has ended */
static bool notify_tcp_ends(void) {
  bool any = false;
  for (int end = TCP_PLACE_NOT_ASKED; end <= TCP_PLACE_ANSWERED; end++)
    for (int k = 0; k < NOTIFY_TCP_MAX; k++) {
      if (atomic_load_explicit(&g_tcp_place[k].state, memory_order_acquire) != end) continue;
      atomic_store_explicit(&g_tcp_place[k].state, TCP_PLACE_FREE, memory_order_relaxed);
      any = true;
      tcp_target_t *const t = g_tcp_place[k].target;
      t->busy--;
      if (end == TCP_PLACE_NOT_ASKED) notify_tcp_not_asked(t, k);
      notify_tcp_back(t, k);
      if (end == TCP_PLACE_NOT_ASKED) continue;
      t->away_ms = 0;
      if (end == TCP_PLACE_ANSWERED) {
        t->answered = true;
        tcp_judge_anew(t);
        continue;
      }
      if (t->fails < NOTIFY_TCP_ASKS) t->fails++;
      t->lost += g_tcp_place[k].question == t->question;
      if (t->busy == 0) t->asked_ms = 0;
    }
  return any;
}

/* Once a second: those that were aside come back; what has waited too long for a quiet target, and the targets that nothing was sent to for IDLE (until then it is known how they answer) */
static void notify_tcp_sweep(void) {
  const int64_t now = tcp_now();
  for (tcp_target_t **pp = &g_tcp_targets; *pp;) {
    tcp_target_t *const t = *pp;
    if (!tcp_quiet(t)) t->quiet_ms = 0;
    else if (t->quiet_ms == 0) t->quiet_ms = now;
    unsigned old = 0;
    const bool give_up = t->quiet_ms != 0 && now - t->quiet_ms >= NOTIFY_TCP_KEEP_MS;
    tcp_wait_return(t, 0, NULL);
    while (give_up && t->first && now - t->first->at_ms >= NOTIFY_TCP_KEEP_MS) {
      tcp_wait_free(tcp_wait_pop(t));
      old++;
    }
    if (t->waiting > 0 || t->noff > 0 || t->busy > 0) t->used_ms = now;
    const bool gone = now - t->used_ms >= NOTIFY_TCP_IDLE_MS;
    tcp_not_sent(t, old, gone);
    if (!gone) {
      pp = &t->next;
      continue;
    }
    *pp = t->next;
    free(t);
  }
}

/* Start the exchange for w with t; place k is free.  false: it could not be started (logged) */
static bool notify_tcp_start(tcp_target_t *t, const tcp_wait_t *w, int k) {
  const char *const zone = tcp_wait_zone(w), *const view = tcp_wait_view(w), *const key = view + strlen(view) + 1, *const alg = key + strlen(key) + 1;
  notify_tcp_job_t *job = calloc(1, sizeof(*job));
  if (!job) {
    syslog(LOG_ERR, "[Notify] (notify.failed) zone '%s': out of memory; NOTIFY over TCP not sent", zone);
    return false;
  }
  notify_pending_t *const p = &job->p;
  p->dest = t->dest;
  p->dest_len = t->dest_len;
  p->via = t->via;
  p->has_src = w->has_src;
  memcpy(p->src, w->src, sizeof(p->src));
  memcpy(p->pkt, w->b, w->pkt_len);
  p->pkt_len = p->unsigned_len = w->pkt_len;
  p->is_signed = w->is_signed;
  p->lost = w->lost;
  p->gen = w->gen;
  memcpy(p->key_secret, w->b + w->pkt_len, w->secret_len);
  p->key_secret_len = w->secret_len;
  (void)strlcpy(p->domain, zone, sizeof(p->domain));
  (void)strlcpy(p->view, view, sizeof(p->view));
  (void)strlcpy(p->key_name, key, sizeof(p->key_name));
  (void)strlcpy(p->key_alg, alg, sizeof(p->key_alg));
  p->tcp_timeout_ms = w->timeout_ms;
  job->tries = w->tries;
  job->place = k;
  job->known = t->answered;
  job->order = w->order;
  job->at_ms = w->at_ms;
  g_tcp_place[k].target = t;
  atomic_store_explicit(&g_tcp_place[k].state, TCP_PLACE_BUSY, memory_order_relaxed);
  atomic_fetch_add_explicit(&g_notify_tcp_active, 1, memory_order_acq_rel);
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&attr, 256 * 1024);
  pthread_t tid;
  int rc = pthread_create(&tid, &attr, notify_tcp_thread, job);
  pthread_attr_destroy(&attr);
  if (rc != 0) {
    notify_job_free(job);
    atomic_store_explicit(&g_tcp_place[k].state, TCP_PLACE_FREE, memory_order_relaxed);
    atomic_fetch_sub_explicit(&g_notify_tcp_active, 1, memory_order_acq_rel);
    syslog(LOG_ERR, "[Notify] (notify.failed) zone '%s': cannot start a thread; NOTIFY over TCP not sent", zone);
    return false;
  }
  const bool question = tcp_late(t) && t->asked < NOTIFY_TCP_ASKS;
  const int64_t ms = tcp_now();
  g_tcp_place[k].question = question ? t->question : 0;
  g_tcp_place[k].start_ms = ms;
  g_tcp_place[k].before_ms = t->question_ms;
  if (question) {
    t->asked++;
    t->question_ms = ms;
  }
  t->busy++;
  if (t->asked_ms == 0) t->asked_ms = ms;
  return true;
}

/* The target whose turn it is: of those that may have one more place, the one whose first NOTIFY has waited longest.  NULL: none */
static tcp_target_t *tcp_next_target(void) {
  int busy = 0, unknown = 0, want = 0;      /* unknown: with those that have not answered, and with quiet ones; want: targets that wait for a place and are not quiet */
  unsigned tls = 0, tls_unknown = 0, tls_max, tls_unknown_max;      /* those of them that have a place of karidns-tls */
  tls_peer_notify_places(&tls_max, &tls_unknown_max);
  for (const tcp_target_t *t = g_tcp_targets; t; t = t->next) {
    const bool q = tcp_quiet(t), u = q || !t->answered;
    busy += t->busy;
    if (u) unknown += t->busy;
    want += tcp_can_go(t) && !q;
    if (t->via.way != PEER_TLS) continue;
    tls += (unsigned)t->busy;
    if (u) tls_unknown += (unsigned)t->busy;
  }
  tcp_target_t *best = NULL;
  for (tcp_target_t *t = g_tcp_targets; t; t = t->next) {
    if (!tcp_can_go(t) || busy >= NOTIFY_TCP_MAX || (best && best->first->order < t->first->order)) continue;
    const bool q = tcp_quiet(t), u = q || !t->answered;
    if (u && unknown >= NOTIFY_TCP_MAX - NOTIFY_TCP_KNOWN) continue;
    if (t->via.way == PEER_TLS && (tls >= tls_max || (u && tls_unknown >= tls_unknown_max))) continue;
    if (t->busy < (q ? 1 : !t->answered ? NOTIFY_TCP_PROBE : t->via.way == PEER_TLS ? NOTIFY_TLS_SHARE : want == 1 ? NOTIFY_TCP_MAX - NOTIFY_TCP_KNOWN : NOTIFY_TCP_SHARE) || (tcp_late(t) && t->asked < NOTIFY_TCP_ASKS)) best = t;
  }
  return best;
}

/* ---- after a reload, or a change of the settings of a zone ----
 * Key, source, `tls` and the targets themselves can be others.  What was made from an older configuration (gen) is made again before it goes out: again() looks for the zone and sends its NOTIFYs, and g_again
 * keeps them to one address.  So nothing goes in clear text to a target that has a `tls` now, whoever sends next, and in whatever order. */
static const struct tcp_again_s {
  const struct sockaddr_storage *dest;
  int tries;
  bool plain;                       /* it goes to it in clear text.  An NS host then, or one that also-notify says like that: the addresses of also-notify are in the settings, those of the NS hosts may not be known now */
  uint64_t gen;                     /* gen_now() before the zone was looked at.  What is made again has this number and not that of the sender: if the two ever differed for a zone, it would be made again for ever */
  peer_via_t *look;                 /* nothing is sent: only how it is reached now */
} *g_again;
static bool g_again_found;          /* the zone still has this target */
static bool (*g_again_fn)(const char *view, const char *zone);
typedef enum { AGAIN_LATER, AGAIN_DONE, AGAIN_GONE } again_t;

static again_t notify_again(const char *view, const char *zone, const struct sockaddr_storage *dest, peer_way_t way, int tries, uint64_t gen, peer_via_t *look) {
  const struct sockaddr_storage to = *dest;
  const struct tcp_again_s a = { &to, tries, way == PEER_PLAIN, gen, look };
  if (!g_again_fn) return AGAIN_GONE;      /* (cannot be: notify_again_by()) */
  g_again = &a;
  g_again_found = false;
  const bool seen = g_again_fn(view, zone);
  g_again = NULL;
  return !seen ? AGAIN_LATER : g_again_found ? AGAIN_DONE : AGAIN_GONE;
}

/* w, which is in no list, from the configuration in force; one whose zone or target is gone falls away */
static void tcp_wait_again(tcp_target_t *t, tcp_wait_t *w) {
  const uint64_t gen = gen_now(tcp_wait_view(w), tcp_wait_zone(w));
  if (notify_again(tcp_wait_view(w), tcp_wait_zone(w), &t->dest, t->via.way, w->tries, gen, NULL) != AGAIN_LATER) {
    tcp_wait_free(w);
    return;
  }
  w->after_ms = tcp_now() + NOTIFY_TCP_LATER_MS;
  w->next = t->off;
  t->off = w;
  t->noff++;
  g_tcp_waiting++;
}

/* One that waits for UDP (its first message or the next).  true: it goes on; false: nothing of it goes out now */
static bool notify_udp_still(notify_pending_t *p, time_t now) {
  const uint64_t gen = gen_now(p->view, p->domain);
  peer_via_t via = { .way = PEER_UNSET };
  if (p->gen == gen) return true;
  const again_t r = notify_again(p->view, p->domain, &p->dest, p->via.way, 0, gen, &via);
  if (r == AGAIN_LATER) {
    p->next_time = now + 1;
    return false;
  }
  if (r == AGAIN_DONE && via.way == p->via.way) {
    p->gen = gen;
    return true;
  }
  char zone[sizeof(p->domain)], view[sizeof(p->view)];   /* (its place in the table can be taken at once) */
  const struct sockaddr_storage to = p->dest;
  memcpy(zone, p->domain, sizeof(zone));
  memcpy(view, p->view, sizeof(view));
  notify_slot_release(p);
  if (r == AGAIN_DONE) (void)notify_again(view, zone, &to, via.way, 1, gen, NULL);
  return false;
}

/* The NOTIFYs that wait for TCP, as far as there are places for their targets and notify-rate allows */
static void notify_tcp_due(time_t now) {
  if (g_again) return;                                   /* (whoever makes one again goes on with the others himself) */
  (void)notify_tcp_ends();
  for (;;) {
    tcp_target_t *const t = tcp_next_target();
    int k = 0;
    while (k < NOTIFY_TCP_MAX && atomic_load_explicit(&g_tcp_place[k].state, memory_order_acquire) != TCP_PLACE_FREE) k++;
    if (!t || k == NOTIFY_TCP_MAX) break;
    if (t->first->gen != gen_now(tcp_wait_view(t->first), tcp_wait_zone(t->first))) {
      tcp_wait_again(t, tcp_wait_pop(t));
      continue;
    }
    if (t->via.way == PEER_TLS && peer_tls_waits(false)) {      /* (no try, which would take a place and a share of notify-rate from the others) */
      t->later_ms = tcp_now() + NOTIFY_TCP_LATER_MS;
      if (t->away_ms == 0) t->away_ms = tcp_now();
      continue;
    }
    if (!xfr_rl_take(&g_notify_rl, g_notify_rate, now)) break;
    tcp_wait_t *const w = tcp_wait_pop(t);
    (void)notify_tcp_start(t, w, k);
    tcp_wait_free(w);
  }
  atomic_store_explicit(&g_tcp_wanted, g_tcp_waiting > 0, memory_order_relaxed);
}

/* After a reload: key, source and the targets themselves can be others.  Each NOTIFY that waits is made again for its target from the new configuration (again() looks for the zone and sends its NOTIFYs; g_again keeps them to
 * this target), in its order; one whose zone or target is gone falls away.  again() says false when the zone cannot be looked at now: it stays as it was.  A target that is quiet stays so until it answers (it has one
 * exchange at a time, which shows whether the new configuration is right): else each reload would make the others wait for it once more */
void notify_again_by(bool (*again)(const char *view, const char *zone)) { g_again_fn = again; }
void notify_tcp_reload(void) {
  for (tcp_target_t *t = g_tcp_targets; t; t = t->next) {      /* all lists first: what is made again can go to another target */
    g_tcp_waiting -= t->waiting;
    t->waiting = 0;
    t->old = t->first;
    t->first = NULL;
    t->last = &t->first;
  }
  for (tcp_target_t *t = g_tcp_targets; t; t = t->next)
    for (tcp_wait_t *w; (w = t->old) != NULL;) {
      t->old = w->next;
      tcp_wait_again(t, w);
    }
  notify_tcp_due(time(NULL));
}

/* The NOTIFY of p goes out now.  The caller has taken the notify-rate token. */
static void notify_xmit(notify_pending_t *p) { send_single_notify(p); }

/* The UDP attempts did not get the NOTIFY answered (or the answer was no good): the message is made over TCP once (BIND notify_done()).  It leaves the table; the caller calls notify_tcp_due() */
static void notify_to_tcp(notify_pending_t *p, time_t now, bool bad_answer) {
  char a[INET6_ADDRSTRLEN + 16];
  sockaddr_to_text(&p->dest, a, sizeof(a));
  if (bad_answer) syslog(LOG_NOTICE, "[Notify] zone '%s': the answer from %s was no good; retrying over TCP", p->domain, a);
  else syslog(LOG_NOTICE, "[Notify] zone '%s': no answer from %s after %d NOTIFY message(s); retrying over TCP", p->domain, a, p->sends);
  (void)notify_tcp_add(p, 1, now);
  notify_slot_release(p);
}

#ifdef KARIDNS_UNIT_TEST
int g_notify_test_fail;                                  /* tests: the next this many notify_send_to() calls return false */
#endif
/* 1つの宛先へ NOTIFY を組み立てて送り、応答待ちに登録する。宛先ごとに ID を変え (RFC 1996 §3.6 の
 * 照合は ID、QNAME、送信元アドレスとポート)、鍵があれば署名する (RFC 8945 §5.1)。
 * 同じゾーンの同じ宛先への古い NOTIFY が待っていれば置き換える (新しい版の通知で足りる)。 */
static bool notify_send_to(const char *domain, const char *view_name, const struct sockaddr_storage *dest, const peer_via_t *via,
                           bool has_src, const uint8_t *src, const tsig_key_t *key, const notify_retry_config_t *nr, uint32_t rate,
                           int tcp_tries, uint64_t gen) {
#ifdef KARIDNS_UNIT_TEST
  if (g_notify_test_fail > 0) {                          /* tests: the NOTIFY cannot be made (a key that does not fit, no memory) */
    g_notify_test_fail--;
    return false;
  }
#endif
  if (via->way == PEER_TLS) tcp_tries = 1;               /* (BIND 9.20: one try, and never in clear text) */
  socklen_t dlen = dest->ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
  notify_pending_t *slot = NULL;
  for (int i = 0; i < NOTIFY_PENDING_MAX; i++) {
    notify_pending_t *p = &g_notify_pending[i];
    if (p->used && sockaddr_equal(&p->dest, (const struct sockaddr *)dest) && domain_names_match_ci(p->domain, domain) &&
        strcmp(p->view, view_name ? view_name : "") == 0) {
      if (tcp_tries > 0) {                               /* (it goes over TLS or TCP now, by the settings of a database zone say: nothing more over UDP) */
        notify_slot_release(p);
        break;
      }
      slot = p;
      break;
    }
    if (!p->used && !slot && tcp_tries == 0) slot = p;
  }
  notify_pending_t tmp;
  bool tracked = slot != NULL;
  if (!slot) slot = &tmp; /* 表が一杯: 1回だけ送る (tcp-only: it waits in the list of its target, not in the table) */
  /* (R2-9) a slot of the table that is made again is counted again when it is used; tmp is not in the table (and not set yet) */
  if (tracked && slot->used) notify_count_dec();
  memset(slot, 0, sizeof(*slot));
  slot->id = (uint16_t)(arc4random() & 0xFFFF);
  uint8_t *req = slot->pkt;
  memset(req, 0, DNS_HEADER_SIZE);
  req[0] = slot->id >> 8;
  req[1] = slot->id & 0xFF;
  req[2] = 0x24; // Opcode = NOTIFY (0x20) | AA = 1 (0x04) (RFC 1996 §3.4)
  req[5] = 1;
  size_t offset = DNS_HEADER_SIZE;
  long w = write_uncompressed_name(req, offset, NOTIFY_PKT_MAX, domain);
  if (w <= 0) return false;
  offset += (size_t)w;
  req[offset++] = 0;
  req[offset++] = 6;
  req[offset++] = 0;
  req[offset++] = 1;
  slot->pkt_len = slot->unsigned_len = offset;
  if (strlcpy(slot->domain, domain, sizeof(slot->domain)) >= sizeof(slot->domain)) return false;
  if (key) {
    if (key->secret_decoded_len > sizeof(slot->key_secret) || !key->name || !key->algorithm) return false;
    slot->is_signed = true;
    /* a name that does not fit would sign with another key (or fail at the receiver): no NOTIFY rather than a wrong one */
    if (strlcpy(slot->key_name, key->name, sizeof(slot->key_name)) >= sizeof(slot->key_name) ||
        strlcpy(slot->key_alg, key->algorithm, sizeof(slot->key_alg)) >= sizeof(slot->key_alg)) {
      syslog(LOG_ERR, "[Notify] zone '%s': the TSIG key name or algorithm is too long; no NOTIFY is sent with it", domain);
      return false;
    }
    memcpy(slot->key_secret, key->secret_decoded, key->secret_decoded_len);
    slot->key_secret_len = key->secret_decoded_len;
    if (!notify_sign(slot)) {
      OPENSSL_cleanse(slot->key_secret, sizeof(slot->key_secret));   /* also when slot is the stack copy of an untracked NOTIFY */
      return false;
    }
  }
  slot->dest = *dest;
  slot->dest_len = dlen;
  slot->via = *via;
  slot->gen = gen;
  if (strlcpy(slot->view, view_name ? view_name : "", sizeof(slot->view)) >= sizeof(slot->view)) {
    OPENSSL_cleanse(slot->key_secret, sizeof(slot->key_secret));
    return false;
  }
  slot->has_src = has_src;
  if (has_src && src) memcpy(slot->src, src, sizeof(slot->src));
  slot->max_sends = 1 + nr->retries;
  slot->interval = nr->interval;
  slot->exponential = nr->backoff == NOTIFY_BACKOFF_EXPONENTIAL;
  time_t now = time(NULL);
  slot->tcp_timeout_ms = (nr->tcp_timeout > 0 ? nr->tcp_timeout : NOTIFY_TCP_TIMEOUT_DEFAULT) * 1000;
  /* tcp-only (the `server` statement): the NOTIFY goes over TCP from the start, two attempts ("NOTIFY over TCP" above) */
  if (tcp_tries > 0) {
    const bool taken = notify_tcp_add(slot, tcp_tries, now);
    OPENSSL_cleanse(slot->key_secret, sizeof(slot->key_secret));
    notify_tcp_due(now);
    return taken;
  }
  /* notify-rate: at most that many NOTIFY messages a second.  One over the budget is sent by notify_retransmit_due() at a later tick, with
   * sends == 0 ("not sent yet"); when the table of pending NOTIFYs is full (not tracked) it cannot wait and goes now. */
  slot->used = tracked;
  if (tracked) atomic_fetch_add_explicit(&g_notify_pending_count, 1, memory_order_release);   /* (R2-9: before the message goes out, so a worker sees it when the answer comes) */
  const bool token = xfr_rl_take(&g_notify_rl, rate, now);       /* (one that cannot wait counts too: notify_room()) */
  if (!tracked || token) {
    slot->sends = 1;
    slot->next_time = now + slot->interval;
    notify_xmit(slot);
  } else {
    slot->sends = 0;
    slot->next_time = now + 1;
  }
  if (!tracked) {
    static _Atomic int64_t said;                           /* (a secondary that does not answer fills the table: a line for each NOTIFY would fill the log) */
    if (dns_said_once_per(&said, dns_mono_ms(), 60000)) {
      char a[INET6_ADDRSTRLEN + 16];
      sockaddr_to_text(dest, a, sizeof(a));
      syslog(LOG_WARNING, "[Notify] zone '%s': too many NOTIFYs awaiting an answer; NOTIFY to %s is not retransmitted (said once a minute)", domain, a);
    }
    OPENSSL_cleanse(slot->key_secret, sizeof(slot->key_secret));   /* slot is the stack copy: nothing keeps it */
  }
  return true;
}

/* May the NOTIFYs of one more zone go out now?  Not while NOTIFYs that were made wait for notify-rate in the table of pending ones: more would only push it over, and one that finds the table full goes out past the rate.
 * With the table full of NOTIFYs that await their answers (a secondary that is away) the others still go, as far as notify-rate allows.
 * The same for what waits for TCP, as long as its target answers: a slow one gets the NOTIFY of every zone, and the zones wait where there is room for them.  One that does not (tcp_late()) holds nobody up: up to
 * NOTIFY_TCP_LIST wait for it aside.  Nor do those that wait for something else than a place (tcp_can_go()): it could be this room that they need.  When that is not enough either, the zones wait until it is known (tcp_quiet()), and what is then not sent to it takes its share of notify-rate. */
#define NOTIFY_HELD_MAX 32
bool notify_room(time_t now) {
  int held = 0, nfree = 0;
  bool skips = false;
  if (notify_tcp_ends()) notify_tcp_due(now);      /* (those that wait go first: a zone more would wait behind them) */
  for (const tcp_target_t *t = g_tcp_targets; t; t = t->next) {
    if (!tcp_late(t) && t->away_ms == 0 && tcp_can_go(t)) held += t->waiting;
    if (t->waiting < NOTIFY_TCP_LIST) continue;
    if (!tcp_quiet(t)) return false;
    skips = true;
  }
  if (g_tcp_waiting >= NOTIFY_TCP_LISTS && !tcp_longest_quiet()) return false;
  if (skips && g_notify_rl.sec == now && g_notify_rl.used >= (g_notify_rate ? g_notify_rate : 1)) return false;
  for (int i = 0; i < NOTIFY_PENDING_MAX; i++) {
    if (!g_notify_pending[i].used) nfree++;
    else if (g_notify_pending[i].sends == 0) held++;
  }
  if (held >= NOTIFY_HELD_MAX) return false;
  return nfree > 0 || g_notify_rl.sec != now || g_notify_rl.used < (g_notify_rate ? g_notify_rate : 1);
}
uint32_t notify_rate_now(void) { return g_notify_rate; }

void notify_retransmit_due(time_t now) {
  for (int i = 0; i < NOTIFY_PENDING_MAX; i++) {
    notify_pending_t *p = &g_notify_pending[i];
    if (!p->used || now < p->next_time || !notify_udp_still(p, now)) continue;
    if (p->sends > 0 && p->sends >= p->max_sends) {
      /* BIND notify_done(): a NOTIFY that got no answer over UDP is made once more over TCP */
      notify_to_tcp(p, now, false);
      continue;
    }
    if (p->sends == 0) {
      /* held back by notify-rate: this is its first message */
      if (!xfr_rl_take(&g_notify_rl, g_notify_rate, now)) {
        p->next_time = now + 1;
        continue;
      }
      if (p->is_signed && !notify_sign(p)) {
        notify_slot_release(p);
        continue;
      }
      p->sends = 1;
      p->next_time = now + p->interval;
      notify_xmit(p);
      continue;
    }
    /* 同じ ID で送り直す (RFC 1996 §3.6 の照合は ID で行う)。署名は今の時刻で付け直す */
    if (p->is_signed && !notify_sign(p)) {
      notify_slot_release(p);
      continue;
    }
    send_single_notify(p);
    p->sends++;
    if (p->exponential && p->interval < NOTIFY_RETRY_INTERVAL_MAX) {
      p->interval = p->interval * 2 > NOTIFY_RETRY_INTERVAL_MAX ? NOTIFY_RETRY_INTERVAL_MAX : p->interval * 2;
    }
    p->next_time = now + p->interval;
  }
  notify_tcp_sweep();
  notify_tcp_due(now);
}

void notify_handle_response(const uint8_t *msg, size_t len, const struct sockaddr *from) {
  uint16_t id;
  unsigned rcode;
  char qname[DNS_NAME_TEXT_SIZE];
  /* RFC 1996 §3.6: ID、QNAME、送信元アドレスとポートの一致した応答だけを NOTIFY の応答とする */
  if (!notify_parse_answer(msg, len, &id, qname, sizeof(qname), &rcode)) return;
  for (int i = 0; i < NOTIFY_PENDING_MAX; i++) {
    notify_pending_t *p = &g_notify_pending[i];
    if (!p->used || p->id != id || !sockaddr_equal(&p->dest, from) || !domain_names_match_ci(p->domain, qname))
      continue;
    char a[INET6_ADDRSTRLEN + 16];
    sockaddr_to_text(&p->dest, a, sizeof(a));
    if (p->is_signed) {
      /* RFC 8945 §5.4: 署名した要求への応答は検証できたものだけを受け付ける。無署名、検証できない、
       * MAC の無いエラー (BADKEY/BADSIG) はログに出して捨てる。BIND (notify_done()) は応答が使えなかった要求を TCP でもう一度送る
       * ので、UDP の段階ならここから TCP に移る (再送の残りは待たない)。 */
      int tv = notify_answer_tsig(p, msg, len);
      if (tv != 0) {
        syslog(LOG_WARNING, "[Notify] zone '%s': ignoring NOTIFY answer from %s that fails TSIG verification "
               "with key '%s' (%s, rcode %u)", p->domain, a, p->key_name, notify_tsig_why(tv), rcode);
        notify_to_tcp(p, time(NULL), true);
        notify_tcp_due(time(NULL));
        return;
      }
    }
    notify_log_answer(p, a, rcode, "");
    notify_slot_release(p);
    return;
  }
}

/* One NOTIFY destination: the address, the key that signs the message (NULL = unsigned) and the also-notify element it came from (NULL for
 * an NS host of the zone), which carries the `source` of its list */
typedef struct {
  struct sockaddr_storage addr;
  peer_via_t via;
  const tsig_key_t *key;
  const notify_target_t *tpl;
} notify_dest_t;
/* An NS host of the zone: no statement stands behind it, so nothing can say `tls` */
static const peer_via_t k_ns_host = { .way = PEER_PLAIN };

/* set by notify_add_target() when the list was full and an address was left out; notify_send_zone() (the control thread only, like every caller
 * of notify_add_target()) clears it before it builds the list and logs it after */
static bool g_notify_dropped;

/* 宛先 d を一覧に重複なく加える */
static void notify_add_dest(notify_dest_t *targets, int *count, int max, const struct sockaddr_storage *d, const peer_via_t *via,
                            const tsig_key_t *tkey, const notify_target_t *tpl) {
  for (int i = 0; i < *count; i++) {
    if (sockaddr_equal(&targets[i].addr, (const struct sockaddr *)d)) return;
  }
  if (*count < max) {
    targets[(*count)++] = (notify_dest_t){ .addr = *d, .via = *via, .key = tkey, .tpl = tpl };      /* (the list lies on a stack: nothing of an earlier one stays) */
  } else {
    g_notify_dropped = true;
  }
}

/* 宛先の一覧に重複なく加える (アドレスはテキスト) */
static void notify_add_target(notify_dest_t *targets, int *count, int max, int family, const char *ip, uint16_t port, const peer_via_t *via,
                              const tsig_key_t *tkey, const notify_target_t *tpl) {
  struct sockaddr_storage d;
  memset(&d, 0, sizeof(d));
  if (family != AF_INET6 && inet_pton(AF_INET, ip, &((struct sockaddr_in *)&d)->sin_addr) == 1) {
    d.ss_family = AF_INET;
    ((struct sockaddr_in *)&d)->sin_port = htons(port);
  } else if (family != AF_INET && inet_pton(AF_INET6, ip, &((struct sockaddr_in6 *)&d)->sin6_addr) == 1) {
    d.ss_family = AF_INET6;
    ((struct sockaddr_in6 *)&d)->sin6_port = htons(port);
  } else {
    return;
  }
  notify_add_dest(targets, count, max, &d, via, tkey, tpl);
}

/* arena の中の name のアドレス (A/AAAA) を宛先に加える。見つかれば true */
static bool notify_add_glue(const zone_image_t *img, const char *name, notify_dest_t *targets, int *count, int max, const tsig_key_t *tkey, uint16_t port) {
  bool found = false;
  uint32_t id = zone_image_find_name(img, name);
  if (id == ZONE_IMAGE_NONE) return false;
  uint32_t end = zone_image_name_first_rr(img, id) + zone_image_name_rr_count(img, id);
  for (uint32_t k = zone_image_name_first_rr(img, id); k < end; k++) {
    uint16_t t = zone_image_rr_type(img, k);
    uint16_t len = zone_image_rr_rdlen(img, k);
    if ((t != 1 || len != 4) && (t != 28 || len != 16)) continue;
    struct sockaddr_storage d;   /* the binary address of the RR, no text round trip */
    memset(&d, 0, sizeof(d));
    if (t == 1) {
      d.ss_family = AF_INET;
      memcpy(&((struct sockaddr_in *)&d)->sin_addr, zone_image_rr_rdata(img, k), 4);
      ((struct sockaddr_in *)&d)->sin_port = htons(port);
    } else {
      d.ss_family = AF_INET6;
      memcpy(&((struct sockaddr_in6 *)&d)->sin6_addr, zone_image_rr_rdata(img, k), 16);
      ((struct sockaddr_in6 *)&d)->sin6_port = htons(port);
    }
    notify_add_dest(targets, count, max, &d, &k_ns_host, tkey, NULL);
    found = true;
  }
  return found;
}

/* A zone in memory whose NS host is in another zone of the view that is out of memory (a provider's zone): the address is not in any image.  When the host is also
 * one of the NS hosts of that zone and lies inside it, its address is in the glue of that zone's apex (D1a step 6), which is kept for a zone that notifies or
 * transfers; the apex of the version the directory has is used.  A host that is not an NS host of its own zone has no address here (the loader's addresses come with the
 * summary of the zone that has the NS record, not with the body).  pel: the zone that holds the host, as the caller's one lookup found it out of memory.
 * true if an address was added. */
static bool notify_add_sibling_apex(const zdir_elem_t *pel, const char *name, notify_dest_t *targets, int *count, int max, const tsig_key_t *tkey, uint16_t port) {
  const zdir_apex_t *ap = atomic_load_explicit(&pel->apex, memory_order_acquire);
  if (!ap || ap->glue_len == 0 || ap->serial != zdir_serial(pel)) return false;
  const uint8_t *ns = ap->data + ap->mname_len + ap->rname_len, *glue = ns + ap->ns_len;
  bool found = false;
  size_t off = 0;
  for (unsigned k = 0; k < ap->n_ns && off < ap->ns_len; k++) {
    size_t nl = 0;
    while (off + nl < ap->ns_len && ns[off + nl] != 0) nl += (size_t)ns[off + nl] + 1;
    nl++;
    char tg[DNS_NAME_TEXT_SIZE];
    size_t next;
    bool ok = off + nl <= ap->ns_len && extract_wire_name_to_buffer(ns + off, nl, 0, &next, tg, sizeof(tg)) >= 0;
    off += nl;
    if (!ok || !domain_names_match_ci(tg, name)) continue;
    for (size_t g = 0; g + 6 <= ap->glue_len;) {
      size_t al = glue[g + 1] == 1 ? 4 : 16;
      if (g + 6 + al > ap->glue_len) break;
      char ip[INET6_ADDRSTRLEN];
      if (glue[g] == k && inet_ntop(glue[g + 1] == 1 ? AF_INET : AF_INET6, glue + g + 6, ip, sizeof(ip))) {
        notify_add_target(targets, count, max, glue[g + 1] == 1 ? AF_INET : AF_INET6, ip, port, &k_ns_host, tkey, NULL);
        found = true;
      }
      g += 6 + al;
    }
  }
  return found;
}

/* The NS host `name` is in the zone sz of the view, which one lookup found with no data in memory.  The address is taken from the glue of that zone's apex
 * (notify_add_sibling_apex()) when it is there; else the zone is asked for in the background, as a query asks for a sibling whose glue it needs (D1a step 8; an attach
 * for a zone of the store with an image, a fetch otherwise), and true says that the caller's NOTIFY waits for it and is made again a little later (notify_wait_add()):
 * this thread, with a read section open, must not read or attach it itself (an attach retires what it replaces and may wait for the readers' grace period, this
 * thread among them), and a NOTIFY that did not wait was sent without the address and never again (0.7: the address of a host that is not an NS host of its own zone
 * was missed this way, unless the loader's addresses of the summary had it).  A zone that is on its way (LOADING) or whose store cell is being written (busy) is
 * waited for with no request; one whose read failed (ERROR), the caller's own zone (self) and no zone at all are not.  The control thread, read section held. */
static bool notify_sibling_out(const view_snapshot_t *view, const zref_t *sz, const zdir_elem_t *self, const char *name, notify_dest_t *targets, int *count, int max,
                               const tsig_key_t *tkey, uint16_t port) {
  if (sz->entry || !zref_present(sz) || (sz->el && sz->el == self)) return false;
  if (sz->el && notify_add_sibling_apex(sz->el, name, targets, count, max, tkey, port)) return false;
  if (sz->busy) return true;
  const uint8_t st = zref_state(sz);
  if (zdir_st_failed(st) || sz->refused) return false;
  if (st == ZDIR_ST_ABSENT && !g_again) {
    const char *hv = sz->hview ? sz->hview : view->name;
    if (!sz->el && sz->zstate == ZREF_ST_ABSENT) {
      if (g_query_bg_attach) g_query_bg_attach(hv, zref_name(sz));
    } else if (g_query_bg_fetch) {
      g_query_bg_fetch(hv, zref_name(sz));
    }
  }
  return true;
}

/* D1a step 7 (design 7): the NS hosts of a zone whose data is out of memory, from the apex block of its summary (zdir_apex_t), in the order send_notify_to_all() looks
 * for the addresses of a host of the zone in memory: the glue of the apex (hosts inside the zone), the address in a zone of the view that is in memory (a sibling),
 * and then the addresses the loader found in the database by name (hosts outside the zone, in a zone that may be out of memory too).  An apex made from the image of
 * the zone when it left memory has no addresses of the loader: a host outside the zone is then looked for in the zone of the view that holds it, as for a zone in
 * memory (notify_sibling_out(); *wait: the NOTIFY waits for that zone).  The apex must describe the version the directory has (a block of another version is not used:
 * its NS set may be another). */
static void notify_apex_targets(const zdir_elem_t *el, const zdir_apex_t *ap, view_snapshot_t *view, bool notify_to_soa, const tsig_key_t *key, uint16_t ns_port,
                                notify_dest_t *targets, int *count, int max, bool *wait) {
  if (ap->serial != zdir_serial(el) || ap->n_ns == 0) return;
  char mname[DNS_NAME_TEXT_SIZE];
  size_t next;
  const bool have_m = extract_wire_name_to_buffer(ap->data, ap->mname_len, 0, &next, mname, sizeof(mname)) >= 0;
  const uint8_t *ns = ap->data + ap->mname_len + ap->rname_len;
  const uint8_t *glue = ns + ap->ns_len, *na = glue + ap->glue_len;
  size_t off = 0;
  for (unsigned k = 0; k < ap->n_ns && off < ap->ns_len; k++) {
    size_t nl = 0;
    while (off + nl < ap->ns_len && ns[off + nl] != 0) nl += (size_t)ns[off + nl] + 1;
    nl++;
    char tg[DNS_NAME_TEXT_SIZE];
    bool ok = off + nl <= ap->ns_len && extract_wire_name_to_buffer(ns + off, nl, 0, &next, tg, sizeof(tg)) >= 0;
    off += nl;
    if (!ok || (have_m && !notify_to_soa && domain_names_match_ci(tg, mname))) continue;
    bool found = false;
    char ip[INET6_ADDRSTRLEN];
    for (size_t g = 0; g + 6 <= ap->glue_len;) {              /* A. the glue: records of ns index u8 | type u8 | ttl u32 | address */
      size_t al = glue[g + 1] == 1 ? 4 : 16;
      if (g + 6 + al > ap->glue_len) break;
      if (glue[g] == k && inet_ntop(glue[g + 1] == 1 ? AF_INET : AF_INET6, glue + g + 6, ip, sizeof(ip))) {
        notify_add_target(targets, count, max, glue[g + 1] == 1 ? AF_INET : AF_INET6, ip, ns_port, &k_ns_host, key, NULL);
        found = true;
      }
      g += 6 + al;
    }
    if (found) continue;
    zref_t sz;                                                 /* B. a sibling zone that is in memory (one lookup: it may come into memory or leave it at any moment) */
    zref_clear(&sz);
    zone_db_entry_t *sib = view ? find_zone_for_query_zref(view, NULL, tg, 0, &sz) : NULL;
    if (sib) {
      zone_version_t *sa = atomic_load_explicit(&sib->rcu.active, memory_order_acquire);
      if (sa && sa->image && notify_add_glue(sa->image, tg, targets, count, max, key, ns_port)) continue;
    }
    for (size_t g = 0; g + 2 <= ap->naddr_len;) {              /* C. the loader's addresses: records of ns index u8 | type u8 | address */
      size_t al = na[g + 1] == 1 ? 4 : 16;
      if (g + 2 + al > ap->naddr_len) break;
      if (na[g] == k && inet_ntop(na[g + 1] == 1 ? AF_INET : AF_INET6, na + g + 2, ip, sizeof(ip))) {
        notify_add_target(targets, count, max, na[g + 1] == 1 ? AF_INET : AF_INET6, ip, ns_port, &k_ns_host, key, NULL);
        found = true;
      }
      g += 2 + al;
    }
    /* D. an apex made from the image: the zone that holds the host, which is out of memory (its apex glue, else it is read and the NOTIFY waits) */
    if (!found && !sib && ap->from_image && view && notify_sibling_out(view, &sz, el, tg, targets, count, max, key, ns_port)) *wait = true;
  }
}

/* ---- the NOTIFYs that wait for a zone of the store (0.7 L3, L4): the control thread only ----
 * A NOTIFY whose name server lives in a zone of the store that is not in memory yet goes at once to the addresses it knows; the zone is asked for in the background and the NOTIFY is made again
 * a little later for the addresses that were missing.  The table remembers, for each such zone, the destinations that were done in this round (a second look must not send to them again) and how
 * many looks are left.  A fresh request for the zone (another change, karictl notify: nobody has popped it from the table) starts a round of its own: everybody is notified again.
 * The wait is bounded: NOTIFY_WAIT_FAST_TRIES looks NOTIFY_WAIT_MS apart (an attach is a few milliseconds on an idle host), then one a second up to NOTIFY_WAIT_TRIES in all (about 8 s: a store thread
 * that is behind a cold read, a host under load); after that the missing name servers are named in the log and find the change at their next refresh. */
#define NOTIFY_WAIT_MAX 32
#define NOTIFY_WAIT_TRIES 12
#define NOTIFY_WAIT_FAST_TRIES 5
#define NOTIFY_WAIT_MS 200
#define NOTIFY_WAIT_SLOW_MS 1000
#define NOTIFY_DEST_MAX 64                 /* the size of the destination list of a NOTIFY (notify_send_zone()) */
typedef struct {
  uint8_t fam;                       /* AF_INET / AF_INET6 */
  uint16_t port;                     /* network order */
  uint8_t addr[16];
} nwait_dest_t;
typedef struct {
  bool used, queued;                 /* queued: due at due_ms (else the NOTIFY is being made now) */
  bool rerun;                        /* notify_wait_pop() took it: the next look of the zone goes on with this round (else it is a fresh request) */
  uint8_t tries;
  uint8_t ndone;
  char view[KARIDNS_VIEW_NAME_MAX];
  char zone[256];
  int64_t due_ms;
  nwait_dest_t done[NOTIFY_DEST_MAX];
} notify_wait_t;
static notify_wait_t g_nwait[NOTIFY_WAIT_MAX];

static int nwait_find(const char *view, const char *zone) {
  for (int i = 0; i < NOTIFY_WAIT_MAX; i++)
    if (g_nwait[i].used && strcmp(g_nwait[i].view, view) == 0 && domain_names_match_ci(g_nwait[i].zone, zone)) return i;
  return -1;
}
/* the entry of the zone for a look that is made now; *cont: the look goes on with the round of the entry (a pop made it due), else the entry is a fresh round (the old round's destinations and tries are forgotten).
 * create: make an entry when there is none (-1: the table is full). */
static int nwait_enter(const char *view, const char *zone, bool create, bool *cont) {
  int i = nwait_find(view, zone);
  *cont = false;
  if (i < 0) {
    if (!create) return -1;
    for (int k = 0; k < NOTIFY_WAIT_MAX && i < 0; k++)
      if (!g_nwait[k].used) i = k;
    if (i < 0) return -1;
    memset(&g_nwait[i], 0, sizeof(g_nwait[i]));
    g_nwait[i].used = true;
    snprintf(g_nwait[i].view, sizeof(g_nwait[i].view), "%s", view);
    snprintf(g_nwait[i].zone, sizeof(g_nwait[i].zone), "%s", zone);
    return i;
  }
  *cont = g_nwait[i].rerun;
  g_nwait[i].rerun = false;
  g_nwait[i].queued = false;
  if (!*cont) {
    g_nwait[i].tries = 0;
    g_nwait[i].ndone = 0;
  }
  return i;
}
/* another look in a while: false when the tries are used up (the entry is gone) */
static bool nwait_resched(int i) {
  if (g_nwait[i].tries >= NOTIFY_WAIT_TRIES) {
    g_nwait[i].used = false;
    return false;
  }
  const int64_t ms = g_nwait[i].tries < NOTIFY_WAIT_FAST_TRIES ? NOTIFY_WAIT_MS : NOTIFY_WAIT_SLOW_MS;
  g_nwait[i].tries++;
  g_nwait[i].queued = true;
  g_nwait[i].rerun = false;
  g_nwait[i].due_ms = dns_mono_ms() + ms;
  return true;
}
static void nwait_dest_key(const struct sockaddr_storage *a, nwait_dest_t *k) {
  memset(k, 0, sizeof(*k));
  k->fam = (uint8_t)a->ss_family;
  if (a->ss_family == AF_INET) {
    k->port = ((const struct sockaddr_in *)a)->sin_port;
    memcpy(k->addr, &((const struct sockaddr_in *)a)->sin_addr, 4);
  } else {
    k->port = ((const struct sockaddr_in6 *)a)->sin6_port;
    memcpy(k->addr, &((const struct sockaddr_in6 *)a)->sin6_addr, 16);
  }
}
static bool nwait_is_done(int i, const struct sockaddr_storage *a) {
  nwait_dest_t k;
  nwait_dest_key(a, &k);
  for (int d = 0; d < g_nwait[i].ndone; d++)
    if (memcmp(&g_nwait[i].done[d], &k, sizeof(k)) == 0) return true;
  return false;
}
static void nwait_mark_done(int i, const struct sockaddr_storage *a) {
  if (g_nwait[i].ndone >= NOTIFY_DEST_MAX || nwait_is_done(i, a)) return;
  nwait_dest_key(a, &g_nwait[i].done[g_nwait[i].ndone++]);
}

/* The NOTIFY of the zone cannot be made yet (it needs a zone of the store that was asked for in the background): make it again a little later (NOTIFY_WAIT_MS, then NOTIFY_WAIT_SLOW_MS apart).  false: do not wait
 * (the table is full, or the tries are used up): the NOTIFY goes with what is known, and the zone's entry is gone from the table.  A call for a zone that nobody has popped is a fresh request: its round starts again. */
bool notify_wait_add(const char *view, const char *zone) {
  bool cont;
  int i = nwait_enter(view, zone, true, &cont);
  if (i < 0) return false;
  return nwait_resched(i);
}
/* Is there a place for the NOTIFY of another zone that must be brought into memory first?  (The NOTIFYs whose notify-delay is over ask before they are taken from their table; a few places stay free for the
 * changes of the moment.) */
bool notify_wait_room(void) {
  int n = 0;
  for (int i = 0; i < NOTIFY_WAIT_MAX; i++) n += !g_nwait[i].used;
  return n > NOTIFY_WAIT_MAX / 4;
}
/* the NOTIFY of the zone was made (or the zone is gone): forget its wait */
void notify_wait_drop(const char *view, const char *zone) {
  int i = nwait_find(view, zone);
  if (i >= 0) g_nwait[i].used = false;
}
/* the next NOTIFY whose time has come (it stays in the table, with its tries and the destinations it has done, until notify_wait_drop() or a notify_wait_add() that says no) */
bool notify_wait_pop(char *view, size_t vcap, char *zone, size_t zcap) {
  const int64_t now = dns_mono_ms();
  for (int i = 0; i < NOTIFY_WAIT_MAX; i++) {
    if (!g_nwait[i].used || !g_nwait[i].queued || g_nwait[i].due_ms > now) continue;
    g_nwait[i].queued = false;
    g_nwait[i].rerun = true;
    snprintf(view, vcap, "%s", g_nwait[i].view);
    snprintf(zone, zcap, "%s", g_nwait[i].zone);
    return true;
  }
  return false;
}
#ifdef KARIDNS_UNIT_TEST
/* tests: the waits in the table, and make them all due now */
int notify_wait_count(bool make_due) {
  int n = 0;
  for (int i = 0; i < NOTIFY_WAIT_MAX; i++)
    if (g_nwait[i].used) {
      n++;
      if (make_due) g_nwait[i].due_ms = 0;
    }
  return n;
}
/* tests: the destinations the round of the zone has done (-1: no entry) and the tries it has used */
int notify_wait_done(const char *view, const char *zone, int *tries) {
  int i = nwait_find(view, zone);
  if (i < 0) return -1;
  if (tries) *tries = g_nwait[i].tries;
  return g_nwait[i].ndone;
}
#endif

/* The NOTIFY messages of a zone: entry is the zone in memory, or NULL and el is its directory element (the data is out of memory: the NS hosts come from the apex
 * of its summary, the settings from the element).  The control thread only. */
static void notify_send_zone(zone_db_entry_t *entry, const zdir_elem_t *el, const char *view_name) {
  const char *domain = entry ? entry->domain : el->name;
  const char *wview = view_name ? view_name : "";      /* (the key of the zone in the wait table) */
  /* 制御スレッドだけが呼ぶ (応答待ちの表を持つため。他のスレッドは notify_request_send())。
   * 設定・スナップショット・arena を読むので、全体を読み取り区間に入れる (UDP の送信と TCP の交換を始めるだけで、待ちは無い)。*/
  rcu_aux_read_lock();
  server_config_t *active = acquire_config_snapshot();
  zone_db_snapshot_t *snap = acquire_zone_snapshot();
  if (snap) retain_zone_snapshot(snap);
  if (!active && !snap) {
    notify_wait_drop(wview, domain);
    rcu_aux_read_unlock();
    return;
  }

  /* DB のゾーンは dbcfg (DB のゾーンは active が無くても設定を持つ) */
  zone_config_t el_zc;                    /* a zone out of memory has its settings in the element (interned), as the query path reads them */
  const zone_config_t *zone;
  if (entry) {
    zone = zone_entry_config(active, entry);
  } else {
    memset(&el_zc, 0, sizeof(el_zc));
    el_zc.domain = (char *)el->name;
    zone_ext_shared_t *esh = zdir_settings(el, NULL);
    el_zc.ext = esh ? &esh->ext : NULL;
    zone = &el_zc;
  }
  /* notify (BIND 9.20 ARM): no = nothing is sent (also for `karictl notify`); primary-only = only for primary zones, so a secondary or
   * catalog member does not pass a transfer on; explicit = only the also-notify list, not the NS hosts of the zone */
  notify_mode_t mode = notify_mode_effective(active, zone, view_name);
  if (mode == NOTIFY_MODE_NO || (mode == NOTIFY_MODE_PRIMARY_ONLY && entry && zone_entry_ticks(entry))) {
    logev_post(LOGC_NOTIFY, 1, NULL, 0, "[Notify] zone '%s' (view '%s'): no NOTIFY is sent: %s", domain, view_name ? view_name : "",
               mode == NOTIFY_MODE_NO ? "notify no" : "notify primary-only and the zone is a secondary");
    notify_wait_drop(wview, domain);                  /* (a wait of this zone ends: nothing is sent) */
    if (snap) release_zone_snapshot(snap);
    if (active) release_config_snapshot(active);
    rcu_aux_read_unlock();
    return;
  }
  /* notify-source / notify-source-v6, notify-to-soa, notify-rate (BIND 9.20): zone, else view, else options */
  xfr_eff_t eff;
  xfr_opts_effective(active, zone, view_name, &eff);
  g_notify_rate = xfr_cfg_limit(active, XL_NOTIFY_RATE);
  notify_retry_config_t nr = notify_retry_effective(active, zone);
  /* D-09: ゾーンに tsig-key があれば NOTIFY に署名する */
  const tsig_key_t *key = NULL;
  if (zone && zext(zone)->tsig_key && zext(zone)->tsig_key[0]) {
    key = find_tsig_key_in_view(active, view_name, zext(zone)->tsig_key);
    if (!key) syslog(LOG_ERR, "[Notify] zone '%s': tsig-key '%s' is not defined; NOTIFY sent unsigned", domain,
                     zext(zone)->tsig_key);
  }

  notify_dest_t targets[64];
  int ntargets = 0;
  bool sib_wait = false;      /* a name server's address is in a zone that is not in memory yet (or the NS hosts are not known without this zone): the NOTIFY waits for it */
  g_notify_dropped = false;

  // 1. also-notify servers: the zone's list, else its view's, else options' (BIND 9.20 ARM).  An address with its own `key` is signed
  // with that key; the others with the zone's tsig-key (as the NS-derived targets below).
  const notify_target_t *an = NULL;
  int an_count = also_notify_effective(active, zone, view_name, &an);
  for (int i = 0; i < an_count; i++) {
    const tsig_key_t *tk = key;
    if (an[i].key) {
      tk = find_tsig_key_in_view(active, view_name, an[i].key);
      if (!tk) syslog(LOG_ERR, "[Notify] zone '%s': also-notify key '%s' is not defined; NOTIFY sent unsigned", domain, an[i].key);
    }
    notify_add_target(targets, &ntargets, 64, AF_UNSPEC, an[i].ip, (uint16_t)config_target_port(active, an[i].port, an[i].via.way), &an[i].via, tk, &an[i]);
  }

  // 2. Addresses of the apex NS hosts except the SOA MNAME host (RFC 1996 §3.2) -- unless notify-to-soa yes (BIND 9.20 ARM: "do not check the
  // name servers in the NS RRset against the SOA MNAME")
  // 同じゾーン名が別の view にもあり得るので、呼び出し元のエントリの view で引く (R-26)
  view_snapshot_t *view = snap ? snapshot_find_view(snap, view_name) : NULL;
  /* the NS hosts are sent to at options { port } (BIND zone.c notify_find_address(): dns_adb_createfind(..., view->dstport, ...)) */
  const uint16_t ns_port = (uint16_t)config_target_port(active, 0, k_ns_host.way);
  zone_version_t *arena = entry ? atomic_load_explicit(&entry->rcu.active, memory_order_acquire) : NULL;
  const zone_image_t *img = arena && mode != NOTIFY_MODE_EXPLICIT ? arena->image : NULL;
  uint32_t apex_id = img ? zone_image_find_name(img, domain) : ZONE_IMAGE_NONE;
  if (apex_id != ZONE_IMAGE_NONE) {
    char mname_buf[DNS_NAME_TEXT_SIZE];
    const char *mname = NULL;
    uint32_t apex_end = zone_image_name_first_rr(img, apex_id) + zone_image_name_rr_count(img, apex_id);
    uint32_t soa = zone_image_apex_soa(img); /* B8t-1: the reference SOA (the SOA RRs of a zone can differ in MNAME) */
    if (soa != ZONE_IMAGE_NONE && zone_image_soa(img, soa, mname_buf, sizeof(mname_buf), NULL, 0, NULL) == 0)
      mname = mname_buf;
    for (uint32_t i = zone_image_name_first_rr(img, apex_id); i < apex_end; i++) {
      if (zone_image_rr_type(img, i) != 2) continue;
      char ns_target[DNS_NAME_TEXT_SIZE];
      if (zone_image_rr_target(img, i, ns_target, sizeof(ns_target)) != 0) continue;
      if (mname && !eff.notify_to_soa && domain_names_match_ci(ns_target, mname)) continue;
      // A. in-zone glue, B. otherwise the address in a sibling zone of the same view
      if (notify_add_glue(img, ns_target, targets, &ntargets, 64, key, ns_port)) continue;
      zref_t sib_z;                                        /* (one lookup decides: the data of the zone may come into memory or leave it at any moment) */
      zref_clear(&sib_z);
      zone_db_entry_t *sib_entry = view ? find_zone_for_query_zref(view, NULL, ns_target, 0, &sib_z) : NULL;
      if (!sib_entry) {                                    /* (a zone of the view that is out of memory: the glue of its apex, else it is read and the NOTIFY waits for it) */
        if (view && notify_sibling_out(view, &sib_z, NULL, ns_target, targets, &ntargets, 64, key, ns_port)) sib_wait = true;
        continue;
      }
      if (sib_entry == entry) continue;
      zone_version_t *sib_arena = atomic_load_explicit(&sib_entry->rcu.active, memory_order_acquire);
      if (sib_arena && sib_arena->image)
        notify_add_glue(sib_arena->image, ns_target, targets, &ntargets, 64, key, ns_port);
    }
  }
  if (!entry && mode != NOTIFY_MODE_EXPLICIT) {
    const zdir_apex_t *ap = atomic_load_explicit(&((zdir_elem_t *)el)->apex, memory_order_acquire);
    if (ap && ap->serial == zdir_serial(el)) {
      notify_apex_targets(el, ap, view, eff.notify_to_soa, key, ns_port, targets, &ntargets, 64, &sib_wait);
    } else {
      /* no apex of this version (the loader could not give one, the image could not be described by one): the NS hosts are not known without the zone.  It is read as a
       * query reads it, and the NOTIFY waits for it (the next look finds it in memory and sends from it); the also-notify list goes now */
      const uint8_t st = atomic_load_explicit(&((zdir_elem_t *)el)->state, memory_order_acquire);
      if (st == ZDIR_ST_ABSENT && g_query_bg_fetch && !g_again) g_query_bg_fetch(wview, el->name);
      if (!zdir_st_failed(st)) sib_wait = true;
    }
  }

  /* a NOTIFY that is made again, and the NS hosts are not all known: it was for one of them, and still is */
  if (g_again && g_again->plain && sib_wait) notify_add_dest(targets, &ntargets, 64, g_again->dest, &k_ns_host, key, NULL);

  /* An address that is in a zone that is on its way into memory is not known yet: the NOTIFY goes now to the addresses that are, and again a little later (the control thread's wait table, notify_wait_pop()) to the
   * ones that were missing, a bounded number of times.  The wait table keeps the destinations that are done in this round, so that a later look sends to the others only.  A look of the zone that the wait
   * table did not make (wi's round is fresh: another change, karictl notify) notifies everybody again. */
  bool wcont = false;
  const int wi = g_again ? -1 : nwait_enter(wview, domain, sib_wait, &wcont);        /* (-1: no wait of the zone; with sib_wait: the table is full) */
  int ndup = 0;

  if (g_notify_dropped)
    syslog(LOG_WARNING, "[Notify] zone '%s': more than %d NOTIFY destinations (also-notify and the NS hosts); the others get no NOTIFY and find the "
                        "change at their next refresh", domain, (int)(sizeof(targets) / sizeof(targets[0])));

  logev_post(LOGC_NOTIFY, 1, NULL, 0, "[Notify] zone '%s' (view '%s'): %d destination(s): %d from also-notify%s, the others from the apex NS hosts%s; %s%s",
             domain, view_name ? view_name : "", ntargets, an_count, mode == NOTIFY_MODE_EXPLICIT ? " (notify explicit)" : "",
             eff.notify_to_soa ? " (notify-to-soa yes: the SOA MNAME host too)" : " (not the SOA MNAME host)",
             key ? "the zone's tsig-key is " : "no key for the whole zone (a key of also-notify or of a server statement may sign)", key && key->name ? key->name : "");
  int nsent = 0;
  for (int i = 0; i < ntargets; i++) {
    if (g_again && !sockaddr_equal(g_again->dest, (const struct sockaddr *)&targets[i].addr)) continue;
    g_again_found = true;
    if (g_again && g_again->look) {
      *g_again->look = targets[i].via;
      break;
    }
    if (wi >= 0 && wcont && nwait_is_done(wi, &targets[i].addr)) {   /* (an earlier look of this round sent to it: a second NOTIFY would only restart its retransmissions) */
      ndup++;
      continue;
    }
    /* the local address of this NOTIFY: the `source` of the also-notify list the address is written in, else notify-source(-v6).  Only an
     * address that was in the configuration at start-up has a pre-bound socket (config_xfr_source_allowed()); another one is ignored with a
     * warning (a restart-only change) and the system chooses the source. */
    int fam = targets[i].addr.ss_family;
    uint8_t src[16];
    /* the server statement that covers the address (batch 5; the view's, else the top-level ones): its notify-source(-v6) is above the
     * list's `source` (BIND notify_send_toaddr()), and its `keys` signs the NOTIFY unless the also-notify element has a key of its own
     * (BIND: notify->key, else dns_view_getpeertsig()); the zone's tsig-key comes after both (KariDNS) */
    const uint8_t *dst_bytes = fam == AF_INET ? (const uint8_t *)&((const struct sockaddr_in *)&targets[i].addr)->sin_addr
                                              : (const uint8_t *)&((const struct sockaddr_in6 *)&targets[i].addr)->sin6_addr;
    const server_stmt_t *srv = config_server_find(active, view_name, fam, dst_bytes);
    const tsig_key_t *tkey = targets[i].key;
    if (srv && (srv->set & SV_KEYS) && !(targets[i].tpl && targets[i].tpl->key)) {
      const tsig_key_t *sk = find_tsig_key_in_view(active, view_name, srv->key);
      if (sk) tkey = sk;
      else syslog(LOG_ERR, "[Notify] zone '%s': the key '%s' of the server statement for %s is not defined; NOTIFY sent with the zone's key or unsigned",
                  domain, srv->key, targets[i].tpl ? targets[i].tpl->ip : "an NS host");
    }
    xfr_eff_t peff;
    xfr_opts_effective_peer(active, zone, view_name, srv, &peff);
    bool has_src = xfr_source_for(&peff, targets[i].tpl, fam, false, src);
    if (has_src && !config_xfr_source_allowed(fam, src, false)) {
      char txt[INET6_ADDRSTRLEN];
      inet_ntop(fam, src, txt, sizeof(txt));
      syslog(LOG_WARNING, "[Notify] zone '%s': the NOTIFY source address %s was not in the configuration at start-up; it is used after a restart "
                          "(until then the system chooses the source address)", domain, txt);
      has_src = false;
    }
    /* tcp-only yes in that server statement: the NOTIFY goes over TCP (BIND notify_send_toaddr(): dns_peer_getforcetcp()) */
    bool tcp_only = srv && (srv->set & SV_B_TCP_ONLY) && (srv->bools & SV_B_TCP_ONLY);
    if (logev_wanted(LOGC_NOTIFY, 2)) {
      char dt[INET6_ADDRSTRLEN] = "?";
      inet_ntop(fam, dst_bytes, dt, sizeof(dt));
      logev_post(LOGC_NOTIFY, 2, NULL, 0, "[Notify] zone '%s': NOTIFY to %s over %s, %s%s%s", domain, dt, targets[i].via.way == PEER_TLS ? "TLS" : tcp_only ? "TCP (tcp-only of the server statement)" : "UDP",
                 has_src ? "notify-source set, " : "", tkey ? "TSIG key " : "unsigned", tkey && tkey->name ? tkey->name : "");
    }
    /* done only when the NOTIFY was made and queued (or sent): one that could not be built (a key that does not fit, no memory) is looked at again in the next look of the round */
    if (notify_send_to(domain, view_name, &targets[i].addr, &targets[i].via, has_src, src, tkey, &nr, g_notify_rate, tcp_only ? 2 : g_again ? g_again->tries : 0, g_again ? g_again->gen : gen_of(active, zone))) {
      nsent++;
      if (wi >= 0 && sib_wait) nwait_mark_done(wi, &targets[i].addr);
    }
  }

  if (g_again) {                      /* (notify_again(): no NOTIFY that is new) */
    if (snap) release_zone_snapshot(snap);
    if (active) release_config_snapshot(active);
    rcu_aux_read_unlock();
    return;
  }

  /* notify-delay: the next set of NOTIFYs of the zone waits for it (nothing sent: nothing to wait for).  A zone that is not in memory has no entry to keep the time in: dbreg_notify_sent() */
  const time_t nd_until = time(NULL) + (time_t)eff.notify_delay;
  if (!entry && nsent > 0 && eff.notify_delay > 0) dbreg_notify_sent(wview, domain, nd_until);
  if (entry && nsent > 0) {   /* the NOTIFYs sent or queued (a rate-held one goes at a later tick); not the ones that could not be built */
    zone_x_t *nx = zone_x_need(entry);       /* (NOTIFY is not the hot path: a zone that had no extension gets one) */
    if (nx) {
      atomic_store_explicit(&nx->notify_next, nd_until, memory_order_relaxed);
      atomic_fetch_add_explicit(&nx->obs.notify_sent, nsent, memory_order_relaxed);
      atomic_store_explicit(&nx->obs.last_notify_time, (uint64_t)time(NULL), memory_order_relaxed);
    }
  }
  if (!entry) syslog(LOG_INFO, "[Notify] zone '%s' (data out of memory): NOTIFY to %d address(es)", domain, ntargets - ndup);

  if (sib_wait) {
    if (wi >= 0 && nwait_resched(wi)) {
      logev_post(LOGC_NOTIFY, 2, NULL, 0, "[Notify] zone '%s' (view '%s'): %d NOTIFY(s) sent now, %d earlier in this round; the others wait for a zone that holds the address of a name server (look %d of %d)", domain, wview,
                 nsent, ndup, (int)g_nwait[wi].tries, NOTIFY_WAIT_TRIES);
    } else {
      /* the tries are used up (nwait_resched() ended the entry), or the table of waits is full: what was known has been sent; the name servers in the zone that did not come into memory get none */
      syslog(LOG_WARNING, "[Notify] zone '%s' (view '%s'): a zone that holds the address of a name server (or the NS hosts of this one) could not be brought into memory%s; that name server gets no NOTIFY "
                          "(it finds the change at its next refresh)", domain, wview, wi >= 0 ? " in time" : " (no room in the table of waiting NOTIFYs)");
    }
  } else if (wi >= 0) {
    g_nwait[wi].used = false;                                          /* (every address is known: the round is over) */
  }

  if (snap) release_zone_snapshot(snap);
  if (active) release_config_snapshot(active);
  rcu_aux_read_unlock();
}

void send_notify_to_all(zone_db_entry_t *entry) { notify_send_zone(entry, NULL, zone_vname(entry)); }

void notify_send_nonresident(const zdir_elem_t *el, const char *view_name) { notify_send_zone(NULL, el, view_name); }

#ifdef KARIDNS_UNIT_TEST
/* unit tests: did the last notify_send_zone() leave a NOTIFY destination out because the list (64) was full? */
bool notify_dropped_last_round(void) { return g_notify_dropped; }
#endif
