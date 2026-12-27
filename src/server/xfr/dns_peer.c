/* dns_peer.c - the connections to primaries and to the targets of a NOTIFY over TCP (dns_peer.h) */
#include "dns_peer.h"
#include "dns_priv_sandbox.h"
#include "dns_tls_link.h"
#include "dns_tls_peer.h"
#include "dns_zone_parser.h"

#include "dns_said_once.h"
#include "dns_utc_text.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define PEER_EXCHANGE_MAX 1024      /* the longest message of peer_exchange(): a signed NOTIFY */
#define PEER_DIFFER_MS 60000        /* so long karidns-tls may have other settings than the configuration (a reload has not reached it yet); from then on it is a failure, and the next primary is asked */

#ifdef KARIDNS_UNIT_TEST
int64_t g_peer_test_ahead_ms;              /* tests: the clock of the time limits that are longer than a connection is so much ahead */
static int64_t peer_now(void) { return dns_mono_ms() + g_peer_test_ahead_ms; }
#else
static int64_t peer_now(void) { return dns_mono_ms(); }
#endif

struct peer_conn_s {
  int fd;                                  /* -1: `tls` */
  tls_peer_t *tls;                         /* NULL: a socket, or the place was given back */
  int why;                                 /* tls_peer_t.why, kept when the place is given back */
  uint32_t secs;                           /* `tls`: peer_timeout() */
  uint8_t check;                           /* TLS_CHECK_*: what karidns-tls says that it checked */
  char over[PEER_OVER_MAX];                /* peer_over() */
};

const char *peer_why_text(peer_why_t why) {
  switch (why) {
    case PEER_OPENED: return "connected";
    case PEER_UNREACHABLE: return "cannot connect";
    case PEER_NO_RIGHTS: return "cannot limit the rights of the socket";
    case PEER_NO_MEMORY: return "out of memory";
    case PEER_NO_WAY: return "it is not known whether it is to be reached with TLS: a defect of this server, nothing was sent";
    case PEER_LATER: return "karidns-tls has no place for it at the moment";
    case PEER_NO_TLS: return "TLS is not possible";
  }
  return "?";
}

uint64_t peer_conf_gen(void) {
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  const uint64_t gen = cfg ? cfg->generation : 0;
  if (cfg) release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  return gen;
}

/* The connection of the broker, whoever uses it then */
static int open_socket(const struct sockaddr_storage *to, const tcp_sockopts_t *o) {
  struct sockaddr_storage a = *to;
  return broker_connect_opts(a.ss_family, SOCK_STREAM, (struct sockaddr *)&a, a.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6), o);
}

/* A socket, with nothing written on it yet: the one place where one is opened for clear text */
static peer_why_t open_plain(peer_conn_t *c, const struct sockaddr_storage *to, const tcp_sockopts_t *o) {
  c->fd = open_socket(to, o);
  if (c->fd < 0) return PEER_UNREACHABLE;
  if (limit_client_socket_rights(c->fd)) return PEER_OPENED;      /* (else logged: a socket with wide rights is not used) */
  close(c->fd);
  return PEER_NO_RIGHTS;
}

/* ---- tls ---- */

/* What the tls statement of this name says in the configuration in force: the one place that decides what is checked about a peer.  false: *no */
static bool wanted(const char *name, const struct sockaddr_storage *to, tls_dial_msg_t *w, peer_fail_t *no) {
  memset(w, 0, sizeof(*w));
  snprintf(w->profile, sizeof(w->profile), "%s", name);
  if (to->ss_family == AF_INET6) memcpy(w->addr, &((const struct sockaddr_in6 *)(const void *)to)->sin6_addr, 16);
  else memcpy(w->addr, &((const struct sockaddr_in *)(const void *)to)->sin_addr, 4);
  w->v6 = to->ss_family == AF_INET6;
  rcu_aux_read_lock();
  server_config_t *const cfg = acquire_config_snapshot();
  w->check = (uint32_t)tls_verify_of(cfg, name);      /* (the same numbers: dns_tls_sup.c) */
  for (int i = 0; cfg && i < cfg->tls_profile_count; i++) {
    const tls_profile_t *const t = &cfg->tls_profiles[i];
    if (strcasecmp(t->name, name) != 0) continue;
    snprintf(w->host, sizeof(w->host), "%s", t->remote_hostname ? t->remote_hostname : "");
    w->ca_path = t->ca_file ? calc_fnv1a_str(t->ca_file) : 0;
  }
  release_config_snapshot(cfg);
  rcu_aux_read_unlock();
  no->text = w->check == TLS_CHECK_UNSET ? "its tls statement is not in the configuration"
             : g_tls_cli.off             ? "karidns-tls could not be started after the crash of the server: a restart is needed"
             : !g_tls_cli.wanted         ? "karidns-tls is not started for it: the first `tls` of a primary or a NOTIFY target needs a restart of the server"
                                         : NULL;
  return no->text == NULL;
}

/* Has karidns-tls had other settings for the tls statement of this name for too long?  now 0: it has not.  Each statement has its own time: another one that works says nothing about it.  While it lasts the
 * peers are asked again every second, so a time that nobody has asked about for GAP is an old one */
#define DIFFER_N 32                         /* (more than there can be statements) */
#define DIFFER_GAP_MS 10000
static bool differs_for_long(const char *name, int64_t now) {
  static struct { _Atomic uint64_t key; _Atomic int64_t since, last; } d[DIFFER_N];
  char low[sizeof(((peer_via_t *)0)->tls)];
  size_t i = 0;
  for (; name[i] && i < sizeof(low) - 1; i++) low[i] = (char)(name[i] >= 'A' && name[i] <= 'Z' ? name[i] + 32 : name[i]);
  low[i] = '\0';
  const uint64_t key = (uint64_t)calc_fnv1a_str(low) | 1ull << 32;
  int at = -1;
  for (int k = 0; k < DIFFER_N && at < 0; k++)
    if (atomic_load_explicit(&d[k].key, memory_order_relaxed) == key) at = k;
  if (now == 0) {
    if (at >= 0) atomic_store_explicit(&d[at].since, 0, memory_order_relaxed);
    return false;
  }
  for (int k = 0; k < DIFFER_N && at < 0; k++) {
    uint64_t had = atomic_load_explicit(&d[k].key, memory_order_relaxed);
    if (had != 0 && now - atomic_load_explicit(&d[k].last, memory_order_relaxed) < DIFFER_GAP_MS) continue;
    if (atomic_compare_exchange_strong_explicit(&d[k].key, &had, key, memory_order_relaxed, memory_order_relaxed) || had == key) {
      atomic_store_explicit(&d[k].since, 0, memory_order_relaxed);
      at = k;
    }
  }
  if (at < 0) return true;                 /* (cannot be) */
  const int64_t last = atomic_exchange_explicit(&d[at].last, now, memory_order_relaxed);
  int64_t s = atomic_load_explicit(&d[at].since, memory_order_relaxed);
  if (s == 0 || now - last >= DIFFER_GAP_MS) atomic_store_explicit(&d[at].since, s = now, memory_order_relaxed);
  return now - s >= PEER_DIFFER_MS;
}

/* karidns-tls does not run for longer than a restart takes: nothing fails then, all of it waits, and nobody would see it.  Another why: it runs (whatever became of the peer) */
#define PEER_AWAY_MS 60000
static void away(int why) {
  static _Atomic int64_t since, said;
  static _Atomic uint32_t n;
  int64_t s = atomic_load_explicit(&since, memory_order_relaxed);
  if (why != TLS_E_LINK) {
    if (s != 0) atomic_store_explicit(&since, 0, memory_order_relaxed);
    return;
  }
  const int64_t now = peer_now();
  if (s == 0) {
    atomic_store_explicit(&since, s = now, memory_order_relaxed);
    atomic_store_explicit(&n, 0, memory_order_relaxed);
  }
  const uint32_t times = atomic_fetch_add_explicit(&n, 1, memory_order_relaxed) + 1;
  if (now - s < PEER_AWAY_MS || !dns_said_once_per(&said, now, 60000)) return;
  syslog(LOG_WARNING, "[TLS] (xfr.tls) karidns-tls has not run for %lld s: %u times a zone transfer or a NOTIFY for a peer with `tls` was put off; they go on when it runs again", (long long)((now - s) / 1000), times);
}

bool peer_tls_waits(bool transfer) {
  int why;
  if (g_tls_cli.off || !g_tls_cli.wanted) return false;
  const bool room = tls_peer_room(!transfer, true, &why);
  away(room ? 0 : why);
  if (room) return false;
  return transfer || why == TLS_E_LINK;      /* (the places of the NOTIFYs are counted by their lists) */
}

static peer_why_t tls_failed(const char *name, int why, uint64_t note, peer_fail_t *no) {
  away(why);
  no->tls = why;
  no->note = note;
  no->text = tls_peer_why_text(why);
  if (why == TLS_E_LINK || why == TLS_E_FULL || (why == TLS_E_SETTINGS && !differs_for_long(name, peer_now()))) return PEER_LATER;
  return PEER_NO_TLS;
}

/* A place, or (look) only whether there is one.  The use before this one is over, and karidns-tls still has to give the place back, which takes it a turn: so none is free for a moment whenever all are in
 * use and one ends.  Whoever took that for "full" would come back a second later, each time */
#define PEER_PLACE_MS 500
static bool place(peer_for_t who, tls_peer_t **p, int *why) {
  const bool notify = who != PEER_FOR_TRANSFER, known = who == PEER_FOR_NOTIFY_KNOWN;
  const int64_t end = dns_mono_ms() + PEER_PLACE_MS;
  for (;;) {
    if (p ? (*p = tls_peer_take(notify, known, why)) != NULL : tls_peer_room(notify, known, why)) return true;
    if (*why != TLS_E_FULL || dns_mono_ms() >= end) return false;
    (void)usleep(2000);
  }
}

/* The socket goes to karidns-tls with what is to be checked, and only when that says that it was, there is a connection.  Between the broker and karidns-tls this process holds a socket on which it could
 * write in clear: it is closed here on every way out, and nobody else sees it */
static peer_why_t open_tls(peer_conn_t *c, const char *name, const struct sockaddr_storage *to, const tcp_sockopts_t *o, peer_for_t who, peer_fail_t *no) {
  tls_dial_msg_t w;
  tls_up_msg_t up;
  int why;
  const int64_t up_until = who != PEER_FOR_TRANSFER && o->connect_timeout_ms > 0 ? dns_mono_ms() + o->connect_timeout_ms : INT64_MAX;
  if (!wanted(name, to, &w, no)) return PEER_NO_TLS;
  /* is there a place at all?  It is taken when the connection is there: a peer that does not answer must not hold one */
  if (!place(who, NULL, &why)) return tls_failed(name, why, 0, no);
  away(0);
  tcp_sockopts_t t = *o;
  t.for_tls = 1;
  const int fd = open_socket(to, &t);
  if (fd < 0) return PEER_UNREACHABLE;
  if (!limit_tls_socket_rights(fd)) {
    close(fd);
    return PEER_NO_RIGHTS;
  }
  tls_peer_t *p;
  const bool passed = place(who, &p, &why) && tls_peer_dial(p, &w, fd);
  close(fd);
  if (!p) return tls_failed(name, why, 0, no);
  if (passed && tls_peer_up(p, &up, up_until)) {
    (void)differs_for_long(name, 0);
    away(0);
    c->tls = p;
    c->check = up.check;
    char peer[TLS_HOST_MAX + 16] = "not verified";
    if (up.check != TLS_CHECK_NONE) {
      snprintf(peer, sizeof(peer), "verified: %s", up.host);
      if (up.check == TLS_CHECK_CA_ADDR) (void)inet_ntop(up.v6 ? AF_INET6 : AF_INET, up.addr, peer + 10, sizeof(peer) - 10);
    }
    snprintf(c->over, sizeof(c->over), " over TLS (tls '%s', %s)", name, peer);
    return PEER_OPENED;
  }
  const peer_why_t r = tls_failed(name, p->why, p->note, no);
  tls_peer_give(p);
  return r;
}

/* ---- both ---- */

peer_conn_t *peer_open(const peer_via_t *via, const struct sockaddr_storage *to, const tcp_sockopts_t *o, peer_for_t who, peer_fail_t *no) {
  peer_conn_t *const c = calloc(1, sizeof(*c));
  memset(no, 0, sizeof(*no));
  if (c) c->fd = -1;
  no->why = !c ? PEER_NO_MEMORY : via->way == PEER_PLAIN ? open_plain(c, to, o) : via->way == PEER_TLS ? open_tls(c, via->tls, to, o, who, no) : PEER_NO_WAY;
  if (no->why == PEER_OPENED) return c;
  if (!no->text) no->text = peer_why_text(no->why);
  free(c);
  return NULL;
}

void peer_done(peer_conn_t *c) {
  if (!c->tls) return;
  c->why = c->tls->why;
  tls_peer_give(c->tls);
  c->tls = NULL;
}

void peer_close(peer_conn_t *c) {
  peer_done(c);
  if (c->fd >= 0) close(c->fd);
  free(c);
}

const char *peer_end_text(const peer_conn_t *c) {
  const int why = c->tls ? c->tls->why : c->why;
  switch (why) {
    case TLS_E_RUNS: case TLS_E_CLOSED: case TLS_E_LOST: case TLS_E_IDLE: case TLS_E_UNTIL: return NULL;      /* (as over TCP) */
    default: return tls_peer_why_text(why);
  }
}

bool peer_lost_link(const peer_conn_t *c) { return (c->tls ? c->tls->why : c->why) == TLS_E_LINK; }

const char *peer_over(const peer_conn_t *c, uint8_t *check) {
  if (check) *check = c->check;
  return c->over;
}

const char *peer_check_text(uint8_t check) {
  switch (check) {
    case TLS_CHECK_NONE: return "not verified";
    case TLS_CHECK_CA_NAME: return "verified by ca-file and name";
    case TLS_CHECK_CA_ADDR: return "verified by ca-file and address";
    case TLS_CHECK_SYSTEM_NAME: return "verified by the CAs of the system and name";
    default: return "?";
  }
}

/* What was said about which peer.  An expired certificate of a primary with 10,000 zones is one event: a line a minute, with the number.  No lock: two threads that meet can count one too few */
#define REFUSED_N 64
#define REFUSED_PROBES 8
#define REFUSED_OLD_MS (10 * 60 * 1000)
static struct refused_s { _Atomic uint64_t key; _Atomic int64_t said; _Atomic uint32_t n; } g_refused[REFUSED_N];

static struct refused_s *refused_of(uint64_t key, int64_t now) {
  struct refused_s *r = NULL;
  for (int k = 0; k < REFUSED_PROBES; k++) {
    r = &g_refused[(key + (uint64_t)k) % REFUSED_N];
    uint64_t had = atomic_load_explicit(&r->key, memory_order_relaxed);
    if (had == key) return r;
    if (had != 0 && now - atomic_load_explicit(&r->said, memory_order_relaxed) < REFUSED_OLD_MS) continue;
    if (!atomic_compare_exchange_strong_explicit(&r->key, &had, key, memory_order_relaxed, memory_order_relaxed) && had != key) continue;
    if (had != key) {
      atomic_store_explicit(&r->said, 0, memory_order_relaxed);
      atomic_store_explicit(&r->n, 0, memory_order_relaxed);
    }
    return r;
  }
  return r;                                /* (more than there is room for: the last one is shared, and its line a minute) */
}

void peer_tls_refused(bool primary, const char *zone, const char *at, const char *profile, const peer_fail_t *no) {
  char id[600], when[64] = "", more[64] = "";
  const int64_t now = peer_now();
  snprintf(id, sizeof(id), "%d %s %s %s", primary, at, profile, no->text);
  struct refused_s *const r = refused_of(((uint64_t)calc_fnv1a_str(id) << 32 | calc_fnv1a_str(id + 1)) | 1, now);
  const uint32_t n = atomic_fetch_add_explicit(&r->n, 1, memory_order_relaxed) + 1;
  if (!dns_said_once_per(&r->said, now, 60000)) return;
  atomic_fetch_sub_explicit(&r->n, n, memory_order_relaxed);
  if (n > 1) snprintf(more, sizeof(more), " (%u times since the last line)", n);
  if ((no->tls == TLS_E_EXPIRED || no->tls == TLS_E_NOT_YET) && no->note <= 253402300799 /* the year 9999: it is a number of karidns-tls */) {
    char t[40];
    dns_utc_text((int64_t)no->note, t, sizeof(t));       /* (not gmtime_r(): that opens a file, which ends a process in capability mode) */
    snprintf(when, sizeof(when), " (valid %s %s)", no->tls == TLS_E_EXPIRED ? "until" : "from", t);
  }
  if (primary) syslog(LOG_WARNING, "[AXFR] (xfr.tls) zone %s: primary %s (tls '%s') is not used: %s%s%s", zone, at, profile, no->text, when, more);
  else syslog(LOG_WARNING, "[Notify] (xfr.tls) zone %s: %s (tls '%s') gets no NOTIFY: %s%s%s", zone, at, profile, no->text, when, more);
}

void peer_timeout(peer_conn_t *c, uint32_t secs, bool both) {
  c->secs = secs;
  if (c->fd < 0) return;
  const struct timeval tv = { .tv_sec = (time_t)secs };
  setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  if (both) setsockopt(c->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

bool peer_send(peer_conn_t *c, const uint8_t *msg, size_t len) {
  if (c->fd >= 0) return send(c->fd, msg, len, 0) == (ssize_t)len;
  return c->tls && len > 2 && tls_peer_send(c->tls, msg + 2, len - 2);
}

int peer_read(peer_conn_t *c, tcp_stream_ctx_t *ctx, uint8_t **msg, uint16_t *len) {
  if (!c->tls) return read_dns_tcp_message(c->fd, ctx, msg, len);
  _Static_assert(sizeof(ctx->buf) >= TLS_FRAME_MAX, "every message fits");
  int64_t until = 0;
  if (ctx->read_deadline) {                /* (a time of the clock on the wall) */
    const time_t left = ctx->read_deadline - time(NULL);
    until = dns_mono_ms() + (left > 0 ? (int64_t)left * 1000 : 1);
  }
  const uint32_t n = tls_peer_read(c->tls, ctx->buf, (int64_t)c->secs * 1000, until);
  if (n == 0) return c->tls->why == TLS_E_IDLE || c->tls->why == TLS_E_UNTIL ? 0 : -1;
  *msg = ctx->buf;
  *len = (uint16_t)n;
  return 1;
}

/* Wait until fd is ready for ev or deadline_ms (CLOCK_MONOTONIC) has passed */
static int notify_tcp_wait(int fd, short ev, int64_t deadline_ms) {
  for (;;) {
    int64_t left = deadline_ms - dns_mono_ms();
    if (left <= 0) return NOTIFY_TCP_TIMEOUT;
    struct pollfd pfd = {.fd = fd, .events = ev};
    int r = poll(&pfd, 1, left > 60000 ? 60000 : (int)left);
    if (r > 0) return NOTIFY_TCP_OK; /* ready, or HUP / ERR: the next send() / recv() says which */
    if (r < 0 && errno != EINTR) return NOTIFY_TCP_IO;
  }
}

/* send (wr) or receive exactly n octets; the whole transfer is held to deadline_ms (a peer that sends one octet a second does not hold the thread) */
static int notify_tcp_io(int fd, uint8_t *buf, size_t n, bool wr, int64_t deadline_ms) {
  size_t done = 0;
  while (done < n) {
    int w = notify_tcp_wait(fd, wr ? POLLOUT : POLLIN, deadline_ms);
    if (w != NOTIFY_TCP_OK) return w;
    ssize_t k = wr ? send(fd, buf + done, n - done, MSG_NOSIGNAL | MSG_DONTWAIT) : recv(fd, buf + done, n - done, MSG_DONTWAIT);
    if (k < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
      return NOTIFY_TCP_IO;
    }
    if (k == 0) return wr ? NOTIFY_TCP_IO : NOTIFY_TCP_CLOSED;
    done += (size_t)k;
  }
  return NOTIFY_TCP_OK;
}

/* Send one DNS message over the connected TCP socket fd (RFC 1035 §4.2.2: a two-octet length first) and read the one message that answers it.
 * The answer is the peer's: its length is checked against the header size and cap before anything is read into resp.  timeout_ms covers the
 * whole exchange. */
int notify_tcp_roundtrip(int fd, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms) {
  uint8_t frame[2 + PEER_EXCHANGE_MAX];
  if (len > PEER_EXCHANGE_MAX) return NOTIFY_TCP_IO;
  frame[0] = (uint8_t)(len >> 8);
  frame[1] = (uint8_t)(len & 0xFF);
  memcpy(frame + 2, msg, len);
  int64_t deadline = dns_mono_ms() + (timeout_ms > 0 ? timeout_ms : 1);
  int rc = notify_tcp_io(fd, frame, 2 + len, true, deadline);
  if (rc != NOTIFY_TCP_OK) return rc;
  uint8_t lp[2];
  if ((rc = notify_tcp_io(fd, lp, 2, false, deadline)) != NOTIFY_TCP_OK) return rc;
  size_t rl = ((size_t)lp[0] << 8) | lp[1];
  if (rl < DNS_HEADER_SIZE || rl > cap) return NOTIFY_TCP_BAD_LENGTH;
  if ((rc = notify_tcp_io(fd, resp, rl, false, deadline)) != NOTIFY_TCP_OK) return rc;
  *resp_len = rl;
  return NOTIFY_TCP_OK;
}

int peer_exchange(peer_conn_t *c, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms) {
  if (c->fd >= 0) return notify_tcp_roundtrip(c->fd, msg, len, resp, cap, resp_len, timeout_ms);
  if (!c->tls || !tls_peer_send(c->tls, msg, len)) return NOTIFY_TCP_IO;
  uint8_t *const b = malloc(TLS_FRAME_MAX);              /* (more than the stack of a NOTIFY thread should hold) */
  if (!b) return NOTIFY_TCP_IO;
  const uint32_t n = tls_peer_read(c->tls, b, 0, dns_mono_ms() + (timeout_ms > 0 ? timeout_ms : 1));
  int rc = NOTIFY_TCP_OK;
  if (n == 0) rc = c->tls->why == TLS_E_UNTIL ? NOTIFY_TCP_TIMEOUT : c->tls->why == TLS_E_CLOSED ? NOTIFY_TCP_CLOSED : NOTIFY_TCP_IO;
  else if (n < DNS_HEADER_SIZE || n > cap) rc = NOTIFY_TCP_BAD_LENGTH;
  else memcpy(resp, b, *resp_len = n);
  free(b);
  return rc;
}

#ifdef KARIDNS_UNIT_TEST
peer_conn_t *peer_test_fd(int fd) {
  static _Thread_local peer_conn_t c;
  memset(&c, 0, sizeof(c));
  c.fd = fd;
  return &c;
}
#endif
