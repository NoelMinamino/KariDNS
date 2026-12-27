/* tls_proxy.c - see tls_proxy.h */
#include "tls_proxy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/queue.h>
#include <sys/socket.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include "dns_parent_watch.h"
#include "tls_conn.h"
#include "tls_ctx.h"
#include "tls_share.h"

#define RECORD 16384                       /* one TLS record of plain text */
#define ROUNDS 8                           /* reads and writes of one connection before the others get their turn */
#define SOCKET_READS 64                    /* the same for the reads from its socket, two for a record: OpenSSL goes on inside one call as long as records come that give nothing to us (key updates
                                            * without a limit, a ClientHello in pieces of an octet, up to 32 empty records).  No SSL_CTX_set_read_ahead(): a read would bring 700 key
                                            * updates, and one client could hold up all others for 0.8 s */
#define HANDSHAKES 4                       /* steps of handshakes in a turn: one costs up to half a millisecond, and those who are served already wait for it */
#define OPENINGS 64
#define ANSWERS 256
#define EVENTS 128
#define PEM_MAX (1024 * 1024)
#define CA_DIGEST (32 + 4)                 /* SHA-256, and tls_ctx_msg_t.ca_path */
#define LOG_PER_S 5                        /* lines about failed handshakes a second: anybody can cause them */
#define TICK_MS 100                        /* the deadlines are looked at this often at most */
#define TAIL_RATE 500                      /* octets a second.  A client may stand still for TLS_STALL_MS, and each octet that he takes makes good 2 ms of that: while there is more to send, while the kernel still has
                                            * something for him, and for his idle time.  So a client that is slow gets everything, and one that takes an octet now and then, to keep our memory, is cut */
#define TAIL_SMALL 16384                   /* so much can be on its way without a look: most answers are smaller, and the end of the connection waits for them in any case */
#define LOOK_MS 5000                       /* how much he has taken is looked at this often */
#define UNKNOWN INT64_MIN
#define SHORT_MS 2000                      /* ... and this long when there is no answer on its way, only a close_notify or an alert: a client that is simply gone does not keep its place for that */
#define PATIENCE_MS 500                    /* a client that gives up after it has waited this long for its handshake shows that the wait is too long, and not that it changed its mind */
#define OLDEST_EVERY 4                     /* while the newest is next: of so many handshakes that are begun one is that of the oldest, or a client that has patience would wait for nothing behind those that have none */
#define STOP_MS 2000                       /* ... and this long at the end of this process, for all of them */
#define IDLE_MS 30000                      /* until the manager says it (tls_ctx_msg_t.idle_ms) */

enum { ID_STOP = 1 };

typedef struct client {                    /* by slot, beside its tls_conn_t */
  SSL *ssl;
  int fd;
  uint32_t set;                            /* the number of the certificate set of its handshake */
  uint32_t ca;                             /* ca_no of its listener then */
  uint16_t wlen;                           /* octets of a write that OpenSSL has begun: it wants the same ones again */
  bool shaking;                            /* on the list of handshakes that can go on */
  bool notified;                           /* a close_notify came (not only the end of the TCP connection) */
  bool lost;                               /* the TCP connection was reset */
  bool full;                               /* the socket takes no more: EVFILT_WRITE says when */
  int64_t unread;                          /* octets that may still be in the socket: so many were there at the last event, and what was read since is taken off.  0: nothing, until an event says so */
  bool more;                               /* the reads of this turn were used up: there may be more in the socket, and no event will say so */
  bool begun;                              /* the handshake: we have answered the ClientHello */
  bool delayed;                            /* ... and it has had to wait for its share of the CPU */
  bool notify;                             /* the connection is over: a close_notify is due */
  bool fin;                                /* ... and then the end of our octets, which is sent */
  bool empty;                              /* the client's kernel has all that we have sent */
  bool eof;                                /* the client sends no more */
  int64_t leave_ms;                        /* the connection is over and waits for these two, not longer than until then (0: it does not) */
  bool patient;                            /* ... which is put off while the client takes what is on its way */
  bool tail;                               /* EVFILT_EMPTY is to say when the client's kernel has the last answers */
  bool looking;                            /* the next EVFILT_WRITE says how much room there is, and not that there is some again */
  uint32_t sent;                           /* octets since all was taken, as far as we know */
  int64_t look_ms;                         /* when the room is looked at next (0: never) */
  int64_t room;                            /* what it was then; UNKNOWN: something was sent since */
  int64_t since_ms;                        /* on the list of handshakes since then */
  uint32_t own_us;                         /* what its handshake has cost so far */
  uint16_t source;                         /* its place in tls_sources_t */
  uint8_t reads;                           /* left in this turn */
#ifdef KARIDNS_UNIT_TEST
  unsigned test_reads;                     /* done in it */
#endif
  bool gone;                               /* on the list of those who have gone while they waited */
  TAILQ_ENTRY(client) in_shake, in_gone;
} client_t;

struct tls_proxy {
  tls_proxy_cfg_t c;
  int kq;
  int ask_kq;                              /* for a question that is answered at once: all_taken() */
  bool committed;                          /* the first set of certificates is complete: from then on connections are taken */
  bool openings;                           /* there may be more in the channel */
  SSL_CTX *ctx[TLS_MSG_LISTENERS_MAX];
  uint32_t ctx_set[TLS_MSG_LISTENERS_MAX]; /* the reload that named the files of each */
  uint8_t ca[TLS_MSG_LISTENERS_MAX][CA_DIGEST];      /* of the text of its ca-file, and of its name; all 0: it has none */
  uint32_t ca_no[TLS_MSG_LISTENERS_MAX];   /* goes up when that changes */
  uint32_t set_refused;                    /* certificates refused since the last TLS_MSG_COMMIT */
  tls_front_t f;
  tls_conn_t *conn;
  client_t *cl;
  tls_chunk_t *chunk;
  TAILQ_HEAD(, client) shake, gone;        /* in the order in which they came; those of them who have gone meanwhile */
  client_t *unmarked;                      /* on `shake`: from this one on they may not have been marked as delayed yet (NULL: all are).  In no turn all of them are looked at only because they wait */
  unsigned nshake;
  tls_share_t share;                       /* how much of the CPU they may have */
  tls_sources_t sources;
  int64_t newest_ms;                       /* until then the newest is next: clients have given up while they waited */
  unsigned newest_n;                       /* ... and how many have been begun since: every OLDEST_EVERY-th is the oldest all the same */
  unsigned nopen;                          /* clients' sockets here */
  unsigned nleave;                         /* ... and those of them whose connection is over */
  unsigned ntail;                          /* ... and those with a tail */
  tls_sleeper_t sleeper;
  int64_t tick_ms, deadline_ms;            /* the last look at the deadlines, and the next one of them (-1: none) */
  int64_t ticket_ms;                       /* when the ticket keys were made */
  time_t log_s;
  unsigned log_n;
  uint8_t buf[TLS_FRAME_MAX], rec[RECORD];
};

void tls_log(int prio, const char *fmt, ...) {
  char line[600];
  int n = snprintf(line, sizeof(line), "<%d>[TLS] ", prio);
  va_list ap;
  va_start(ap, fmt);
  int k = vsnprintf(line + n, sizeof(line) - (size_t)n - 1, fmt, ap);
  va_end(ap);
  if (k < 0) return;
  n += k < (int)sizeof(line) - n - 1 ? k : (int)sizeof(line) - n - 2;
  line[n++] = '\n';
  (void)!write(STDERR_FILENO, line, (size_t)n);
}

#ifdef KARIDNS_UNIT_TEST
_Atomic int64_t g_tls_test_later_ms;       /* so much later than it is (never less) */
_Atomic int64_t g_tls_test_clock_ms = -1;  /* it is this late, until the test says something else; -1: the real time */
_Atomic int g_tls_test_step_us = -1;       /* what each step of a handshake costs in which we send something; -1: the real cost */
_Atomic int g_tls_test_source = -1;        /* the source of the next clients; -1: that of their address */
_Atomic unsigned g_tls_test_reads;         /* the most reads from one client's socket in one turn so far */
_Atomic unsigned g_tls_test_all_reads;     /* all reads from clients' sockets */
_Atomic unsigned g_tls_test_looked;        /* clients that were looked at because they wait for their handshake */
#define LOOKED_AT() atomic_fetch_add(&g_tls_test_looked, 1)
#else
#define LOOKED_AT() do { } while (0)
#endif
int64_t tls_now_ms(void) {
  struct timespec ts;
#ifdef KARIDNS_UNIT_TEST
  if (atomic_load(&g_tls_test_clock_ms) >= 0) return atomic_load(&g_tls_test_clock_ms);
#endif
  clock_gettime(CLOCK_MONOTONIC, &ts);
#ifdef KARIDNS_UNIT_TEST
  ts.tv_sec += (time_t)(atomic_load(&g_tls_test_later_ms) / 1000);
#endif
  return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void count(_Atomic uint64_t *c) { atomic_fetch_add_explicit(c, 1, memory_order_relaxed); }

static bool watch(tls_proxy_t *p, uintptr_t id, short filter, unsigned short flags, void *ud) {
  struct kevent ev;
  EV_SET(&ev, id, filter, flags, 0, 0, ud);
  return kevent(p->kq, &ev, 1, NULL, 0, NULL) == 0;
}

static bool may_log(tls_proxy_t *p) {
  const time_t s = time(NULL);
  if (s != p->log_s) {
    p->log_s = s;
    p->log_n = 0;
  }
  return p->log_n++ < LOG_PER_S;
}

/* ---- clients ---- */

static client_t *client_of(const tls_proxy_t *p, const tls_conn_t *c) { return &p->cl[c - p->conn]; }
static tls_conn_t *conn_of(const tls_proxy_t *p, const client_t *k) { return &p->conn[k - p->cl]; }

/* Has k gone while it waited?  (A FIN: a client whose handshake we have begun can have sent the end of it before that, and it can still read.  Without a wait the handshake says itself what is wrong.)
 * To be asked again whenever one of these changes */
static bool has_gone(const client_t *k) { return k->lost || (k->eof && k->delayed && !k->begun); }
static void note_gone(tls_proxy_t *p, client_t *k) {
  if (!k->shaking || k->gone || !has_gone(k)) return;
  k->gone = true;
  TAILQ_INSERT_TAIL(&p->gone, k, in_gone);
}

static void not_gone(tls_proxy_t *p, client_t *k) {
  if (k->gone) TAILQ_REMOVE(&p->gone, k, in_gone);
  k->gone = false;
}

static void shake_later(tls_proxy_t *p, client_t *k, int64_t now) {
  if (!k->shaking) {
    k->shaking = true;
    k->since_ms = now;
    TAILQ_INSERT_TAIL(&p->shake, k, in_shake);
    if (!p->unmarked) p->unmarked = k;
    p->nshake++;
  }
  note_gone(p, k);
}

static void not_shaking(tls_proxy_t *p, client_t *k) {
  if (!k->shaking) return;
  not_gone(p, k);
  if (p->unmarked == k) p->unmarked = TAILQ_NEXT(k, in_shake);
  TAILQ_REMOVE(&p->shake, k, in_shake);
  p->nshake--;
  k->shaking = false;
}

static void addr_text(int fd, char *b, size_t n) {
  struct sockaddr_storage ss;
  socklen_t sl = sizeof(ss);
  snprintf(b, n, "a client");
  memset(&ss, 0, sizeof(ss));
  if (getpeername(fd, (struct sockaddr *)&ss, &sl) != 0) return;
  if (ss.ss_family == AF_INET) (void)inet_ntop(AF_INET, &((const struct sockaddr_in *)(const void *)&ss)->sin_addr, b, (socklen_t)n);
  else (void)inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)(const void *)&ss)->sin6_addr, b, (socklen_t)n);
}

static void shake_failed(tls_proxy_t *p, const client_t *k, const char *dflt) {
  char why[160], ip[INET6_ADDRSTRLEN];
  count(&p->c.shm->handshake_errors);
  tls_err_text(why, sizeof(why), dflt);
  if (!may_log(p)) return;
  addr_text(k->fd, ip, sizeof(ip));
  tls_log(LOG_INFO, "handshake with %s failed: %s", ip, why);
}

/* A client that waits for its turn has gone, or its time is over.  From now on the newest is next, for as long as a handshake may take: the wait is longer than clients have patience, and with the oldest
 * first the whole share would go to those who are about to give up: nobody would get through */
static void in_vain(tls_proxy_t *p, const client_t *k, int64_t now) {
  if (!k->shaking || !k->delayed || now - k->since_ms < PATIENCE_MS) return;
  if (now >= p->newest_ms) p->newest_n = 0;
  p->newest_ms = now + TLS_HANDSHAKE_MS;
}

/* Those who wait and have gone meanwhile: their handshakes are not done, and their places are free */
static void shake_gone(tls_proxy_t *p, int64_t now) {
  for (client_t *k; (k = TAILQ_FIRST(&p->gone)) != NULL;) {
    LOOKED_AT();
    if (!has_gone(k)) {                    /* (its handshake has begun since) */
      not_gone(p, k);
      continue;
    }
    in_vain(p, k, now);
    not_shaking(p, k);
    k->lost = true;
    ERR_clear_error();
    shake_failed(p, k, "the client closed the connection");
    tls_front_fail(&p->f, conn_of(p, k), TLS_WHY_HANDSHAKE);
  }
}

/* The sockets have SO_LINGER {1, 0} from their listener (dns_tls_sup.c): this resets the connection, and nothing of it stays in the kernel, however much the client did not take.  When both sides have
 * ended it before, there is nothing to reset */
static void client_gone(tls_proxy_t *p, tls_conn_t *c, client_t *k) {
  SSL_free(k->ssl);
  close(k->fd);                            /* (its events go with it) */
  p->nleave -= k->leave_ms != 0;
  p->ntail -= k->tail;
  *k = (client_t){ .fd = -1 };
  p->nopen--;
  tls_front_closed(&p->f, c);
}

/* How much of the socket's buffer is free?  (An event says it: the socket has no right to ioctl().)  A client that takes something makes room */
static void look(tls_proxy_t *p, client_t *k, int64_t now) {
  k->look_ms = now + LOOK_MS;
  if (k->full || (k->leave_ms == 0 && conn_of(p, k)->out.octets > 0)) return;      /* (there is more to send: its own limit holds) */
  struct kevent ev;
  EV_SET(&ev, (uintptr_t)k->fd, EVFILT_WRITE, EV_ADD | EV_ONESHOT, NOTE_LOWAT, 0, k);
  k->looking = kevent(p->kq, &ev, 1, NULL, 0, NULL) == 0;
}

static void looked(tls_proxy_t *p, client_t *k, int64_t room, int64_t now) {
  const int64_t ms = k->room != UNKNOWN && room > k->room ? (room - k->room) * 1000 / TAIL_RATE : 0;
  k->looking = false;
  k->room = room;
  if (k->leave_ms == 0) tls_front_taken(conn_of(p, k), ms, now);
  else if (k->patient) k->leave_ms = k->leave_ms + ms < now + TLS_STALL_MS ? k->leave_ms + ms : now + TLS_STALL_MS;
}

/* The last answer has gone to the kernel: the client is idle when his has it */
static void tail(tls_proxy_t *p, const tls_conn_t *c, client_t *k, int64_t now) {
  k->room = UNKNOWN;
  if (k->tail || k->sent <= TAIL_SMALL || c->out.octets > 0 || c->state != TLS_C_UP || !watch(p, (uintptr_t)k->fd, EVFILT_EMPTY, EV_ADD | EV_ONESHOT, k)) return;
  k->tail = true;
  k->look_ms = now + LOOK_MS;
  p->ntail++;
}

static void tail_over(tls_proxy_t *p, client_t *k) {
  p->ntail -= k->tail;
  k->tail = false;
  if (k->leave_ms == 0) k->look_ms = 0;
  k->sent = 0;
}

/* Has the client's kernel everything that ours was given? */
static bool all_taken(const tls_proxy_t *p, const client_t *k) {
  static const struct timespec zero = { 0, 0 };
  struct kevent ev;
  EV_SET(&ev, (uintptr_t)k->fd, EVFILT_EMPTY, EV_ADD | EV_ONESHOT, 0, 0, NULL);
  if (kevent(p->ask_kq, &ev, 1, &ev, 1, &zero) == 1) return !(ev.flags & EV_ERROR);
  EV_SET(&ev, (uintptr_t)k->fd, EVFILT_EMPTY, EV_DELETE, 0, 0, NULL);
  (void)kevent(p->ask_kq, &ev, 1, NULL, 0, NULL);
  return false;
}

/* Our end of a connection: close_notify (RFC 7858 3.4, RFC 8446 6.1), a FIN, and EVFILT_EMPTY says when the client's kernel has all of it.  false: the kernel cannot do that now */
static bool say_end(tls_proxy_t *p, client_t *k) {
  ERR_clear_error();
  if (k->tail) (void)watch(p, (uintptr_t)k->fd, EVFILT_EMPTY, EV_DELETE, k);      /* (it may have fired already, and what follows is not taken yet) */
  tail_over(p, k);
  k->empty = false;
  if (k->notify && SSL_shutdown(k->ssl) < 0 && SSL_get_error(k->ssl, -1) == SSL_ERROR_WANT_WRITE) return watch(p, (uintptr_t)k->fd, EVFILT_EMPTY, EV_ADD | EV_ONESHOT, k);      /* (no room: when it is empty) */
  k->notify = false;
  k->fin = k->fin || shutdown(k->fd, SHUT_WR) == 0;
  return k->fin && watch(p, (uintptr_t)k->fd, EVFILT_EMPTY, EV_ADD | EV_ONESHOT, k);
}

/* A connection that is over.  One that has ended well, or with an alert for the client, keeps its socket (and its place in tls-clients) until the client has everything and has ended it too: a reset
 * would take away what is on its way, and on some systems what lies in the client's kernel.  All others are cut: the client was too slow, or is gone */
static void client_close(tls_proxy_t *p, tls_conn_t *c, client_t *k, int64_t now) {
  if (k->leave_ms == 0) {
    in_vain(p, k, now);
    not_shaking(p, k);
    ERR_clear_error();
    if (c->why == TLS_WHY_HANDSHAKE_TIME) shake_failed(p, k, "it was not finished in time");
    k->notify = c->clean;
    /* (the last two without a reset: an error of TLS, and OpenSSL has sent an alert.  x_cut: the answers before a CLOSE that has cut a transfer) */
    const bool owed = c->clean || (c->why == TLS_WHY_ASKED && c->x_cut) || c->why == TLS_WHY_HANDSHAKE || c->why == TLS_WHY_LOST;
    const bool answers = c->clean && !k->lost && !all_taken(p, k);
    if (k->lost || !owed || !say_end(p, k)) {
      client_gone(p, c, k);
      return;
    }
    k->patient = answers && !c->awaited;
    k->leave_ms = now + (k->patient ? TLS_STALL_MS : answers ? TLS_LEAVE_MS : SHORT_MS);
    k->look_ms = k->patient ? now : 0;     /* (at the next look at the deadlines: most have taken everything by then) */
    k->room = UNKNOWN;
    p->nleave++;
  }
  /* (what the client still sends is of no use, but its FIN is behind it) */
  ssize_t n = 1;
  for (int i = 0; i < ROUNDS && !k->eof && (n = read(k->fd, p->rec, sizeof(p->rec))) > 0; i++) {
  }
  if (n == 0) k->eof = true;
  if (n > 0 && !k->eof) tls_front_again(&p->f, c);
  if (k->empty && !k->fin && !say_end(p, k)) k->lost = true;
  if (k->patient && c->awaited) {          /* (the rule: tls_ring.h) */
    k->patient = false;
    k->look_ms = 0;
    if (k->leave_ms > now + TLS_LEAVE_MS) k->leave_ms = now + TLS_LEAVE_MS;
  }
  if (k->patient && k->empty && k->fin) {
    k->patient = false;
    k->leave_ms = now + TLS_LEAVE_MS;
    k->look_ms = 0;
  }
  if (k->lost || (k->empty && k->fin && k->eof) || now >= k->leave_ms) client_gone(p, c, k);
}

/* The end of this process: the connections get their end as well, and what is on its way a moment */
static void leave_all(tls_proxy_t *p) {
  unsigned left = 0;
  struct timespec t0, t;
  clock_gettime(CLOCK_MONOTONIC, &t0);
  for (unsigned i = 0; i < p->c.max_clients; i++) {
    client_t *const k = &p->cl[i];
    const tls_conn_t *const c = conn_of(p, k);
    /* a client with a part of a zone must not take it for the whole (RFC 5936 2.3): nothing is said, and the end of the process resets the connection */
    if (c->nx > 0 || c->x_left > 0 || c->x_cut) k->lost = true;
    if (!k->ssl || k->lost) continue;
    k->notify = !k->fin && SSL_is_init_finished(k->ssl);
    k->lost = !say_end(p, k);
    left += !k->lost;
  }
  for (int64_t ms = STOP_MS; left > 0 && ms > 0;) {
    struct kevent ev[EVENTS];
    const struct timespec ts = { ms / 1000, ms % 1000 * 1000000 };
    const int n = kevent(p->kq, NULL, 0, ev, EVENTS, &ts);
    if (n < 0 && errno != EINTR) return;
    for (int i = 0; i < n; i++) {
      client_t *const k = ev[i].udata;
      if (!k || k < p->cl || k >= p->cl + p->c.max_clients || k->lost || (k->empty && k->fin)) continue;
      if (ev[i].filter == EVFILT_EMPTY) k->empty = true;
      if ((ev[i].flags & EV_EOF) && ev[i].fflags != 0) k->lost = true;
      if (k->empty && !k->fin && !k->lost) k->lost = !say_end(p, k);
      left -= k->lost || (k->empty && k->fin);
    }
    clock_gettime(CLOCK_MONOTONIC, &t);
    ms = STOP_MS - ((int64_t)(t.tv_sec - t0.tv_sec) * 1000 + (t.tv_nsec - t0.tv_nsec) / 1000000);
  }
}

/* The socket is full: go on when it is not.  A kernel without memory for that ends the connection */
static void when_writable(tls_proxy_t *p, tls_conn_t *c, client_t *k) {
  k->full = true;
  k->looking = false;
  if (!watch(p, (uintptr_t)k->fd, EVFILT_WRITE, EV_ADD | EV_ONESHOT, k)) tls_front_fail(&p->f, c, TLS_WHY_LOST);
}

/* Asked by OpenSSL before each read from a socket, and told what came of it.  Is there one left in this turn, and is there anything to read?  If not, OpenSSL hears that the socket is empty, and no call is
 * made for that.  OpenSSL itself is asked as often as ever: what lies in its own buffers needs no event and is not overlooked.  The event has said how much there was, and whatever comes later is a new
 * event (EV_CLEAR).  When the client's FIN is known it has to be read too, behind the last octet, and no event will say so again */
static long on_socket(BIO *b, int oper, const char *data, size_t len, int argi, long argl, int ret, size_t *done) {
  (void)data, (void)len, (void)argi, (void)argl;
  client_t *const k = (client_t *)(void *)BIO_get_callback_arg(b);
  if (oper == (BIO_CB_READ | BIO_CB_RETURN)) {
    if (ret > 0 && done) k->unread = k->unread > (int64_t)*done ? k->unread - (int64_t)*done : 0;
    else if (BIO_should_retry(b) && errno != EINTR) k->unread = 0;
    return ret;
  }
  if (oper != BIO_CB_READ) return ret;
  const bool any = k->unread > 0 || k->eof;
  if (any && k->reads > 0) {
#ifdef KARIDNS_UNIT_TEST
    if (++k->test_reads > atomic_load(&g_tls_test_reads)) atomic_store(&g_tls_test_reads, k->test_reads);
    atomic_fetch_add(&g_tls_test_all_reads, 1);
#endif
    k->reads--;
    return ret;
  }
  if (any) k->more = true;
  BIO_set_retry_read(b);
  return -1;
}

static void new_turn(client_t *k) {
  k->reads = SOCKET_READS;
#ifdef KARIDNS_UNIT_TEST
  k->test_reads = 0;
#endif
  k->more = false;
}

static void shake_step(tls_proxy_t *p, client_t *k, int64_t now) {
  tls_conn_t *const c = conn_of(p, k);
  if (c->state != TLS_C_HANDSHAKE) return;
  new_turn(k);
  ERR_clear_error();
  const int r = SSL_do_handshake(k->ssl);
  if (r != 1) {
    const int e = SSL_get_error(k->ssl, r);
    if (e == SSL_ERROR_WANT_READ) {
      if (k->more) shake_later(p, k, now);
      return;
    }
    if (e == SSL_ERROR_WANT_WRITE) {
      when_writable(p, c, k);
      return;
    }
    shake_failed(p, k, "the client closed the connection");
    tls_front_fail(&p->f, c, TLS_WHY_HANDSHAKE);
    return;
  }
  count(&p->c.shm->handshakes);
  const unsigned char *alpn = NULL;
  unsigned alpn_len = 0;
  SSL_get0_alpn_selected(k->ssl, &alpn, &alpn_len);
  /* (a listener without a ca-file asks for no certificate, and one with a ca-file has refused the handshake when it is not good) */
  const bool cert = (SSL_get_verify_mode(k->ssl) & SSL_VERIFY_PEER) && SSL_get0_peer_certificate(k->ssl) && SSL_get_verify_result(k->ssl) == X509_V_OK;
  const uint8_t flags = (uint8_t)((alpn_len ? TLS_READY_ALPN_DOT : 0) | (cert ? TLS_READY_CLIENT_CERT : 0));      /* (tls_ctx.c takes no protocol but "dot") */
  tls_front_ready(&p->f, c, (uint16_t)SSL_version(k->ssl), flags, k->set, now);
  if (k->ca != p->ca_no[c->listener]) tls_front_drain(&p->f, c);      /* (the ca-file has changed since the handshake began: the client has to come again.  The Backend never hears of a READY) */
  tls_front_again(&p->f, c);               /* (its first query may have come with the last octets of the handshake: no event says so) */
}

static int64_t cpu_us(void) {
  struct timespec ts;
  return clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0 ? (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000 : 0;
}

/* Who is next: by what his address has used lately, then the oldest (mostly the newest: in_vain()).  When they do not wait for each other it does not matter, and it is the one that came first */
static client_t *shake_next(const tls_proxy_t *p, int64_t now) {
  client_t *best = TAILQ_FIRST(&p->shake);
  if (p->share.percent == 0 || p->nshake == 1) return best;
  uint32_t low = UINT32_MAX;
  const bool newest = now < p->newest_ms && p->newest_n % OLDEST_EVERY != OLDEST_EVERY - 1;
  for (client_t *k = best; k; k = TAILQ_NEXT(k, in_shake)) {
    const uint32_t r = tls_source_rank(&p->sources, k->source, k->own_us, k->begun);
    if (r > low || (r == low && !newest)) continue;
    low = r;
    best = k;
  }
  return best;
}

/* The handshakes that can go on, as many as a turn and tls-handshake-share allow.  Resumption, tickets and the certificate of a client are a part of them and cost what they cost */
static void shake(tls_proxy_t *p, int64_t now) {
  bool may = tls_share_count(&p->share, now);
  tls_sources_count(&p->sources, now);
  if (may) shake_gone(p, now);
  for (int i = 0; i < HANDSHAKES && p->nshake > 0 && may; i++) {
    client_t *const k = shake_next(p, now);
    not_shaking(p, k);
    const uint64_t w0 = BIO_number_written(SSL_get_wbio(k->ssl));
    const int64_t c0 = cpu_us();
    shake_step(p, k, now);
    int64_t us = cpu_us() - c0;
    const bool wrote = BIO_number_written(SSL_get_wbio(k->ssl)) != w0;
#ifdef KARIDNS_UNIT_TEST
    if (atomic_load(&g_tls_test_step_us) >= 0) us = wrote ? atomic_load(&g_tls_test_step_us) : 0;
#endif
    if (wrote && !k->begun) p->newest_n++;      /* (not one that has sent no ClientHello: it costs nothing, and takes nobody's turn) */
    if (wrote) k->begun = true;
    tls_share_spend(&p->share, us);
    tls_source_spend(&p->sources, k->source, us);
    if (us > 0) k->own_us += (uint32_t)us;
    atomic_fetch_add_explicit(&p->c.shm->handshake_cpu_us, (uint64_t)us, memory_order_relaxed);
    may = tls_share_may(&p->share);
  }
  if (may || p->nshake == 0) return;
  const unsigned n = p->nshake;
  for (client_t *k = p->unmarked; k; k = TAILQ_NEXT(k, in_shake)) {
    LOOKED_AT();
    if (!k->delayed) count(&p->c.shm->handshakes_delayed);
    k->delayed = true;
    note_gone(p, k);
  }
  p->unmarked = NULL;
  shake_gone(p, now);
  if (tls_share_say(&p->share, now))
    tls_log(LOG_NOTICE, "new clients have to wait for their handshakes: these use all of tls-handshake-share, %u %% of a CPU; %u wait now (said once a minute at most)", p->share.percent, n);
}

/* What is queued for the client.  true: some of it went */
static bool serve_write(tls_proxy_t *p, tls_conn_t *c, client_t *k, int64_t now) {
  const size_t n = k->full ? 0 : tls_front_gather(&p->f, c, p->rec, k->wlen ? k->wlen : sizeof(p->rec));
  size_t done = 0;
  if (n == 0) return false;
  ERR_clear_error();
  const uint64_t w0 = BIO_number_written(SSL_get_wbio(k->ssl));
  const int r = SSL_write_ex(k->ssl, p->rec, n, &done);
  /* (a part of a record too: the kernel takes 2 KB at a time when the client has made room) */
  tls_front_taken(c, (int64_t)(BIO_number_written(SSL_get_wbio(k->ssl)) - w0) * 1000 / TAIL_RATE, now);
  if (r == 1) {
    k->wlen = 0;
    k->sent += (uint32_t)done;
    tls_front_sent(&p->f, c, done, now);
    tail(p, c, k, now);
    return true;
  }
  const int e = SSL_get_error(k->ssl, 0);
  k->wlen = (uint16_t)n;
  if (e == SSL_ERROR_WANT_WRITE) when_writable(p, c, k);
  else if (e != SSL_ERROR_WANT_READ) tls_front_fail(&p->f, c, TLS_WHY_LOST);
  return false;
}

static bool serve_read(tls_proxy_t *p, tls_conn_t *c, client_t *k, int64_t now) {
  size_t n = 0;
  if (!tls_front_reads(c)) return false;
  ERR_clear_error();
  if (SSL_read_ex(k->ssl, p->rec, sizeof(p->rec), &n) == 1) return tls_front_received(&p->f, c, p->rec, n, now);
  const int e = SSL_get_error(k->ssl, 0);
  /* RFC 5246 7.2.1: whoever gets a close_notify of TLS 1.2 discards what it has not written.  After that of TLS 1.3 (RFC 8446 6.1), and after a FIN alone, the client can still read */
  if (e == SSL_ERROR_ZERO_RETURN) tls_front_end(&p->f, c, k->notified && SSL_version(k->ssl) == TLS1_2_VERSION, now);
  else if (e == SSL_ERROR_WANT_WRITE) when_writable(p, c, k);
  else if (e != SSL_ERROR_WANT_READ) tls_front_fail(&p->f, c, TLS_WHY_LOST);
  return false;
}

/* A connection that has something to do.  Each direction goes on until it cannot, or the rounds are over */
static void serve(tls_proxy_t *p, tls_conn_t *c, int64_t now) {
  client_t *const k = client_of(p, c);
  if (!k->ssl) return;
  if (k->lost) tls_front_fail(&p->f, c, TLS_WHY_LOST);
  if (tls_front_over(c)) {
    client_close(p, c, k, now);
    return;
  }
  if (c->state == TLS_C_HANDSHAKE) return;
  new_turn(k);
  for (int i = 0; i < ROUNDS && !k->more; i++) {
    const bool wrote = serve_write(p, c, k, now), did_read = serve_read(p, c, k, now);
    if (!wrote && !did_read && !k->more) return;      /* (one that is over now is named again by that) */
  }
  tls_front_again(&p->f, c);
}

static void on_alert(const SSL *ssl, int where, int ret) {
  client_t *const k = SSL_get_app_data(ssl);
  if (k && (where & SSL_CB_READ_ALERT) == SSL_CB_READ_ALERT && (ret & 0xff) == SSL3_AD_CLOSE_NOTIFY) k->notified = true;
}

/* A datagram of the channel, with a client's socket (fd -1: it did not come, our table of descriptors is full).  false: the link is broken */
static bool open_one(tls_proxy_t *p, const tls_open_msg_t *m, int fd, int64_t now) {
  SSL *ssl = NULL;
  if (fd >= 0 && m->listener < (uint32_t)p->c.nlisten && p->ctx[m->listener]) ssl = SSL_new(p->ctx[m->listener]);
  if (ssl && SSL_set_fd(ssl, fd) != 1) {
    SSL_free(ssl);
    ssl = NULL;
  }
  tls_conn_t *const c = tls_front_open(&p->f, m, ssl != NULL, now);
  if (!c || !ssl) {
    ERR_clear_error();
    SSL_free(ssl);
    if (fd >= 0) close(fd);
    return c != NULL;                      /* (not taken: its CLOSED goes to the Backend) */
  }
  client_t *const k = client_of(p, c);
  struct sockaddr_storage from;
  socklen_t fl = sizeof(from);
  memset(&from, 0, sizeof(from));
  (void)getpeername(fd, (struct sockaddr *)&from, &fl);      /* (a client that is gone by now has none: all of those are one source) */
  *k = (client_t){ .ssl = ssl, .fd = fd, .set = p->ctx_set[m->listener], .ca = p->ca_no[m->listener], .source = (uint16_t)tls_source_of(&p->sources, &from) };
#ifdef KARIDNS_UNIT_TEST
  if (atomic_load(&g_tls_test_source) >= 0) k->source = (uint16_t)atomic_load(&g_tls_test_source);
#endif
  p->nopen++;
  BIO_set_callback_ex(SSL_get_rbio(ssl), on_socket);
  BIO_set_callback_arg(SSL_get_rbio(ssl), (char *)k);
  SSL_set_app_data(ssl, k);
  SSL_set_info_callback(ssl, on_alert);
  SSL_set_accept_state(ssl);
  /* (its ClientHello may be here already: the event says so) */
  if (watch(p, (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_CLEAR, k)) shake_later(p, k, now);
  else tls_front_fail(&p->f, c, TLS_WHY_NOT_TAKEN);
  return true;
}

/* (our table or the one of the host is full, no memory) */
bool tls_thrown_away(void) { return errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM; }

static void open_some(tls_proxy_t *p, int64_t now) {
  p->openings = false;
  for (int i = 0; i < OPENINGS; i++) {
    tls_open_msg_t m;
    int fd = -1;
    /* looked at first without its socket: the Backend has to hear the end of this connection also when the socket cannot be had */
    struct iovec v = { &m, sizeof(m) };
    struct msghdr h = { .msg_iov = &v, .msg_iovlen = 1 };
    const bool known = recvmsg(p->c.chan_fd, &h, MSG_PEEK | MSG_DONTWAIT) == (ssize_t)sizeof(m) && !(h.msg_flags & MSG_TRUNC);
    const tls_open_msg_t seen = m;
    const int n = tls_recv_fds(p->c.chan_fd, &m, sizeof(m), &fd, 1);
    if (n == -1 && !tls_thrown_away()) return;
    if (n < 0 && !known) continue;         /* (not a datagram of an honest Backend: it names no connection) */
    if (!open_one(p, n < 0 ? &seen : &m, n == 1 ? fd : -1, now)) return;
  }
  p->openings = true;
}

/* RFC 9325 3.4: ticket keys MUST be changed regularly.  A client with an older ticket does a full handshake */
static void new_ticket_keys(tls_proxy_t *p, int64_t now) {
  unsigned char k[256];
  p->ticket_ms = now;
  for (int l = 0; l < p->c.nlisten; l++) {
    const long n = p->ctx[l] ? SSL_CTX_set_tlsext_ticket_keys(p->ctx[l], NULL, 0) : 0;      /* (NULL: their length) */
    if (n <= 0 || n > (long)sizeof(k)) continue;
    if (RAND_priv_bytes(k, (int)n) != 1 || SSL_CTX_set_tlsext_ticket_keys(p->ctx[l], k, n) != 1) tls_log(LOG_ERR, "the session ticket keys cannot be replaced");
  }
  OPENSSL_cleanse(k, sizeof(k));
  ERR_clear_error();
}

/* ---- certificates ---- */

/* A whole file (at most PEM_MAX octets).  NULL: what is wrong with it */
static char *read_pem(int fd, size_t *n, const char **bad) {
  size_t cap = 16384, len = 0;
  char *b = malloc(cap);
  *bad = NULL;
  while (b) {
    const ssize_t r = read(fd, b + len, cap - len);
    if (r < 0 && errno == EINTR) continue;
    if (r < 0) *bad = strerror(errno);
    if (r <= 0) break;
    len += (size_t)r;
    if (len < cap) continue;
    if (cap >= PEM_MAX) {
      *bad = "the file is larger than 1 MB";
      break;
    }
    char *nb = malloc(cap * 2);            /* (not realloc(): the old block may hold a key) */
    if (nb) memcpy(nb, b, len);
    OPENSSL_cleanse(b, cap);
    free(b);
    b = nb;
    cap *= 2;
  }
  *n = len;
  if (b && !*bad) return b;
  if (b) {
    OPENSSL_cleanse(b, len);
    free(b);
  } else {
    *bad = "out of memory";
  }
  return NULL;
}

bool tls_files_read(tls_files_t *t, const tls_ctx_msg_t *m, const int *fds, int nfd, char err[400]) {
  static const char *const what[3] = { "cert-file", "key-file", "ca-file" };
  memset(t, 0, sizeof(*t));
  err[0] = '\0';
  /* a ca-file must never be left out because a descriptor was lost on the way */
  if (nfd != __builtin_popcount(m->files)) snprintf(err, 400, "%d files came for it, not %d", nfd, __builtin_popcount(m->files));
  for (int i = 0, n = 0; i < 3 && !err[0]; i++) {
    const char *bad;
    if (!(m->files & 1u << i)) continue;
    t->txt[i] = read_pem(fds[n++], &t->len[i], &bad);
    if (bad) snprintf(err, 400, "%s cannot be read: %s", what[i], bad);
  }
  return !err[0];
}

void tls_files_free(tls_files_t *t) {
  for (int i = 0; i < 3; i++) {
    if (!t->txt[i]) continue;
    OPENSSL_cleanse(t->txt[i], t->len[i]);
    free(t->txt[i]);
    t->txt[i] = NULL;
  }
}

/* The context of a tls statement from its files; NULL: err.  ca: the digest of its ca-file, all 0 when it has none */
static SSL_CTX *make_ctx(const tls_ctx_msg_t *m, const int *fds, int nfd, uint8_t ca[CA_DIGEST], char info[400], char err[400]) {
  tls_files_t t;
  SSL_CTX *ctx = NULL;
  info[0] = '\0';
  const bool got = tls_files_read(&t, m, fds, nfd, err);
  if (got && m->listeners != 0 && (m->files & (TLS_FILE_CERT | TLS_FILE_KEY)) != (TLS_FILE_CERT | TLS_FILE_KEY)) snprintf(err, 400, "a listener needs a certificate and a key");
  if (!err[0]) {
    const tls_pem_t pem = { t.txt[0], t.txt[1], t.txt[2], t.len[0], t.len[1], t.len[2] };
    tls_bad_t bad;
    ctx = tls_ctx_build(m, &pem, info, 400, &bad, err, 400);
    memset(ca, 0, CA_DIGEST);
    if (ctx && pem.ca && EVP_Digest(pem.ca, pem.ca_len, ca, NULL, EVP_sha256(), NULL) != 1) {
      snprintf(err, 400, "ca-file: no digest");
      SSL_CTX_free(ctx);
      ctx = NULL;
    }
    if (ctx && pem.ca) memcpy(ca + 32, &m->ca_path, sizeof(m->ca_path));
  }
  tls_files_free(&t);
  return ctx;
}

/* The clients of listener l were asked for another certificate than new ones are, or for none: they have to come again.  Their transfers and the queries that the Backend has are finished */
static void other_ca(tls_proxy_t *p, int l) {
  p->ca_no[l]++;                           /* (handshakes: shake_step() compares it) */
  for (unsigned i = 0; i < p->c.max_clients; i++)
    if (p->conn[i].listener == (uint32_t)l) tls_front_drain(&p->f, &p->conn[i]);
}

static void load_ctx(tls_proxy_t *p, const tls_ctx_msg_t *m, const int *fds, int nfd) {
  char err[400], info[400];
  uint8_t ca[CA_DIGEST];
  SSL_CTX *const ctx = make_ctx(m, fds, nfd, ca, info, err);
  if (!ctx) {
    bool have = true;
    for (int l = 0; l < p->c.nlisten; l++)
      if ((m->listeners & (1u << l)) && !p->ctx[l]) have = false;
    count(&p->c.shm->reload_errors);
    p->set_refused++;
    tls_log(LOG_ERR, "(tls.cert.refused) tls '%s': %s; %s", m->name, err, have ? "the certificate loaded before stays in use" : "its listeners close every connection until a reload loads a good one");
    return;
  }
  for (int l = 0; l < p->c.nlisten; l++) {
    if (!(m->listeners & (1u << l))) continue;
    if (memcmp(p->ca[l], ca, CA_DIGEST) != 0) other_ca(p, l);
    memcpy(p->ca[l], ca, CA_DIGEST);
    SSL_CTX_free(p->ctx[l]);               /* (the open connections hold references of their own) */
    SSL_CTX_up_ref(ctx);
    p->ctx[l] = ctx;
    p->ctx_set[l] = m->seq;
  }
  SSL_CTX_free(ctx);
  count(&p->c.shm->reloads);
  tls_log(LOG_NOTICE, "tls '%s': certificate loaded: %s", m->name, info);
}

/* The end of a set: what became of it, for the manager (listeners_down) and for the one who asked for the reload */
static void end_of_set(tls_proxy_t *p, const tls_ctx_msg_t *m) {
  uint32_t down = 0;
  for (int l = 0; l < p->c.nlisten; l++)
    if (!p->ctx[l]) down |= 1u << l;
  if (m->idle_ms) p->f.idle_ms = m->idle_ms;
  if (m->initial_ms) p->f.initial_ms = m->initial_ms;
  if (m->handshake_ms) p->f.handshake_ms = m->handshake_ms;
  if (m->handshake_share) tls_share_set(&p->share, m->handshake_share, tls_now_ms());
  atomic_store_explicit(&p->c.shm->listeners_down, down, memory_order_relaxed);
  atomic_store_explicit(&p->c.shm->set_refused, m->refused + p->set_refused, memory_order_relaxed);
  atomic_store_explicit(&p->c.shm->set_seq, m->seq, memory_order_release);
  p->set_refused = 0;
  if (p->committed) return;
  p->committed = true;                     /* (the Backend may have sent connections already: they waited in the channel, and the new watch says so) */
  if (!watch(p, (uintptr_t)p->c.chan_fd, EVFILT_READ, EV_ADD | EV_CLEAR, NULL)) tls_log(LOG_ERR, "the server's connections cannot be watched: %s", strerror(errno));
  tls_log(LOG_INFO, "serving %d listener(s), at most %u connections", p->c.nlisten, p->c.max_clients);
}

void tls_ctx_msg_texts(tls_ctx_msg_t *m) { m->host[sizeof(m->host) - 1] = m->name[sizeof(m->name) - 1] = m->ciphers[sizeof(m->ciphers) - 1] = m->cipher_suites[sizeof(m->cipher_suites) - 1] = '\0'; }

int tls_proxy_check(int cert_fd) {
  tls_ctx_msg_t m;
  int fds[3], n, rc = 0;
  while ((n = tls_recv_fds(cert_fd, &m, sizeof(m), fds, 3)) >= 0 && m.magic == TLS_MSG_MAGIC) {
    if (m.type == TLS_MSG_COMMIT) return rc;
    char err[400], info[400];
    uint8_t ca[CA_DIGEST];
    tls_ctx_msg_texts(&m);
    SSL_CTX *const ctx = make_ctx(&m, fds, n, ca, info, err);      /* (listeners 0: a statement that no listener uses; it has its ciphers only) */
    if (!ctx) {
      tls_log(LOG_ERR, "(tls.cert.refused) tls '%s': %s", m.name, err);
      rc = TLS_EXIT_CERT;
    }
    SSL_CTX_free(ctx);
    while (n > 0) close(fds[--n]);
  }
  tls_log(LOG_ERR, "the certificates did not come: %s", n == -1 ? strerror(errno) : "not a message of this version");
  return 1;
}

static void cert_messages(tls_proxy_t *p) {
  tls_ctx_msg_t m;
  int fds[3];
  int n;
  while ((n = tls_recv_fds(p->c.cert_fd, &m, sizeof(m), fds, 3)) != -1 || tls_thrown_away()) {
    if (n < 0) {                           /* (which one it was is lost with it: the set is not complete, whatever its end says) */
      p->set_refused++;
      count(&p->c.shm->reload_errors);
      tls_log(LOG_ERR, "(tls.cert.refused) a certificate did not come: %s; what was loaded before stays in use", n == -1 ? strerror(errno) : "not a message of this version");
      continue;
    }
    tls_ctx_msg_texts(&m);
    if (m.magic == TLS_MSG_MAGIC && m.type == TLS_MSG_CTX) load_ctx(p, &m, fds, n);
    else if (m.magic == TLS_MSG_MAGIC && m.type == TLS_MSG_COMMIT) end_of_set(p, &m);
    while (n > 0) close(fds[--n]);
  }
}

/* ---- the loop ---- */

/* false: the end.  Nothing is closed here, so that no event of this turn can belong to another client than it says */
static bool events(tls_proxy_t *p, const struct kevent *ev, int n) {
  const int64_t now = n > 0 ? tls_now_ms() : 0;
  for (int i = 0; i < n; i++) {
    client_t *const k = ev[i].udata;
    if (ev[i].filter == EVFILT_SIGNAL || ev[i].filter == EVFILT_PROC || (ev[i].filter == EVFILT_USER && ev[i].ident == ID_STOP)) return false;
    if (!k) {                              /* (the bell needs nothing: the ring is looked at in every turn) */
      if (ev[i].ident == (uintptr_t)p->c.cert_fd) cert_messages(p);      /* (before the openings: a connection of the same turn gets the new certificate) */
      else if (ev[i].ident == (uintptr_t)p->c.chan_fd) p->openings = true;
      continue;
    }
    if (ev[i].filter == EVFILT_WRITE && k->looking) looked(p, k, ev[i].data, now);
    else if (ev[i].filter == EVFILT_WRITE) k->full = false;
    if (ev[i].filter == EVFILT_EMPTY && k->tail) {
      tail_over(p, k);
      tls_front_taken(conn_of(p, k), INT64_MAX, now);
    } else if (ev[i].filter == EVFILT_EMPTY) {
      k->empty = true;
    }
    if (ev[i].filter == EVFILT_READ) k->unread = ev[i].data;
    if (ev[i].flags & EV_EOF && ev[i].filter == EVFILT_READ) k->eof = true;
    if ((ev[i].flags & EV_EOF) && ev[i].fflags != 0) k->lost = true;
    if (conn_of(p, k)->state == TLS_C_HANDSHAKE) shake_later(p, k, now);
    else tls_front_again(&p->f, conn_of(p, k));
  }
  return true;
}

/* The transfer threads whose channel has room again, or was given back */
static void ring_threads(tls_proxy_t *p) {
  uint32_t which = tls_front_rings(&p->f);
  for (uint32_t i = 0; which; i++, which >>= 1)
    if (which & 1) tls_bell(&p->c.mem->x[i].wait.v, TLS_WANT_ROOM, &p->c.mem->t_rings, p->c.xbell_fd[i]);
}

/* One turn.  true: there is more to do at once */
static bool turn(tls_proxy_t *p) {
  tls_front_t *const f = &p->f;
  const int64_t now = tls_now_ms();
  int got = 0, r;
  while ((r = tls_front_answers(f, ANSWERS, p->buf, now)) > 0) got += r;      /* the ring is always emptied: the Backend never waits for a client */
  if (got > 0) tls_bell(&p->c.mem->b_wait.v, TLS_WANT_ROOM, &p->c.mem->t_rings, p->c.peer_bell_fd);
  /* a message of each transfer whose last one has gone.  In every turn, whatever else there is: tls_front_work() names what is there as work, so what is not taken would keep this process awake */
  (void)tls_front_transfers(f, p->buf, now);
  ring_threads(p);                         /* (now: they go on while the clients get what was taken) */
  tls_conn_t *c;
  /* (about once each: one that is named again is behind the others.  One more than are open: a connection that was not taken is not among them, and its name must go too) */
  for (unsigned i = p->nopen + 1; i > 0 && (c = tls_front_next(f)) != NULL; i--) serve(p, c, now);
  if (p->nshake > 0) shake(p, now);
  if (p->openings && p->committed) open_some(p, now);
  if (now - p->tick_ms >= TICK_MS || (p->deadline_ms >= 0 && now >= p->deadline_ms)) {
    p->tick_ms = now;
    p->deadline_ms = tls_front_tick(f, now);
    if (now - p->ticket_ms >= p->c.ticket_key_ms) new_ticket_keys(p, now);
    for (unsigned i = 0; p->nleave + p->ntail > 0 && i < p->c.max_clients; i++) {
      client_t *const k = &p->cl[i];
      if (k->leave_ms != 0 && now >= k->leave_ms) client_gone(p, &p->conn[i], k);
      else if (k->look_ms != 0 && now >= k->look_ms) look(p, k, now);
    }
  }
  if (tls_front_queries(f) > 0) tls_bell(&p->c.mem->b_wait.v, TLS_WANT_DATA, &p->c.mem->t_rings, p->c.peer_bell_fd);
  ring_threads(p);                         /* (those whose connection has ended in this turn) */
  return f->serve.head || (p->nshake > 0 && tls_share_may(&p->share)) || (p->openings && p->committed);
}

int tls_proxy_run(tls_proxy_t *p) {
  static const struct timespec zero = { 0, 0 };
  struct kevent ev[EVENTS];
  int fails = 0, n = 0;
  while (events(p, ev, n)) {
    const bool more = turn(p);
    if (p->f.broken) {
      tls_log(LOG_ERR, "the server broke the rules of the link: %s", tls_broken_text(p->f.broken));
      leave_all(p);
      return TLS_EXIT_LINK;
    }
    if (more) {
      n = kevent(p->kq, NULL, 0, ev, EVENTS, &zero);
    } else {
      /* (a deadline that is newer than the last look at them is found by the net: with a connection no sleep is longer than a second) */
      const int64_t left = p->deadline_ms - tls_now_ms();
      int64_t ms = p->deadline_ms < 0 ? -1 : left > 0 ? left : 0;
      if (p->nshake > 0) {                 /* (they wait for their share) */
        const int64_t w = tls_share_wait_ms(&p->share);
        if (ms < 0 || w < ms) ms = w;
      }
      n = tls_sleep(&p->sleeper, tls_front_wants(&p->f), tls_front_work, &p->f, ms, p->nopen > 0, ev, EVENTS);
    }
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

void tls_proxy_stop(tls_proxy_t *p) {
  struct kevent ev;
  EV_SET(&ev, ID_STOP, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
  (void)kevent(p->kq, &ev, 1, NULL, 0, NULL);
}

void tls_proxy_free(tls_proxy_t *p) {
  if (!p) return;
  for (unsigned i = 0; p->conn && p->cl && i < p->c.max_clients; i++) {
    client_t *const k = &p->cl[i];
    if (!k->ssl) continue;
    SSL_free(k->ssl);
    close(k->fd);
  }
  for (int l = 0; l < TLS_MSG_LISTENERS_MAX; l++) SSL_CTX_free(p->ctx[l]);
  if (p->kq >= 0) close(p->kq);
  if (p->ask_kq >= 0) close(p->ask_kq);
  free(p->conn);
  free(p->cl);
  free(p->chunk);
  free(p);
}

static bool limit(int fd, const cap_rights_t *r) { return cap_rights_limit(fd, r) == 0 || errno == ENOSYS; }

tls_proxy_t *tls_proxy_new(const tls_proxy_cfg_t *cfg) {
  tls_proxy_t *p = calloc(1, sizeof(*p));
  if (!p) return NULL;
  p->c = *cfg;
  TAILQ_INIT(&p->shake);
  TAILQ_INIT(&p->gone);
  p->kq = kqueue();
  p->ask_kq = kqueue();
  p->conn = calloc(cfg->max_clients, sizeof(tls_conn_t));
  p->cl = calloc(cfg->max_clients, sizeof(client_t));
  p->chunk = malloc(TLS_POOL_CHUNKS * sizeof(tls_chunk_t));      /* (address space: a page is touched when octets wait there) */
  bool ok = p->kq >= 0 && p->ask_kq >= 0 && p->conn && p->cl && p->chunk;
  if (ok) {
    tls_front_init(&p->f, cfg->mem, p->conn, cfg->max_clients, (uint32_t)cfg->nlisten, p->chunk, TLS_POOL_CHUNKS, IDLE_MS, cfg->shm);
    p->f.nchan = cfg->channels;
    tls_sleeper_init(&p->sleeper, p->kq, cfg->bell_fd, &cfg->mem->t_wait.v, &cfg->shm->late_wakes);
    p->ticket_ms = tls_now_ms();
    p->deadline_ms = -1;
    tls_share_init(&p->share);
    p->sources.at_ms = p->ticket_ms;
    ok = RAND_bytes((unsigned char *)&p->sources.secret, sizeof(p->sources.secret)) == 1;
    cap_rights_t rk;
    cap_rights_init(&rk, CAP_KQUEUE);
    ok = ok && limit(p->kq, &rk) && limit(p->ask_kq, &rk) && watch(p, (uintptr_t)cfg->cert_fd, EVFILT_READ, EV_ADD, NULL) && watch(p, (uintptr_t)cfg->bell_fd, EVFILT_READ, EV_ADD | EV_CLEAR, NULL) &&
         watch(p, ID_STOP, EVFILT_USER, EV_ADD | EV_CLEAR, NULL);
  }
  if (ok && cfg->manager > 0) {
    ok = watch(p, SIGTERM, EVFILT_SIGNAL, EV_ADD, NULL) && watch(p, SIGINT, EVFILT_SIGNAL, EV_ADD, NULL);
    if (ok) {                              /* (EVFILT_SIGNAL sees an ignored signal; before this one ends the process) */
      signal(SIGTERM, SIG_IGN);
      signal(SIGINT, SIG_IGN);
      ok = dns_parent_watch(p->kq, cfg->manager, NULL);
    }
  }
  if (!ok) {
    const int e = errno;
    tls_proxy_free(p);
    errno = e;
    return NULL;
  }
  return p;
}
