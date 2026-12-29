#ifndef TLS_RING_H
#define TLS_RING_H

/*
 * tls_ring.h - the link between the Backend and karidns-tls (0.8 A3): two rings in shared memory and two bells.  Plain C without OpenSSL; both programs are built from it.
 *
 *   Q ring   karidns-tls -> Backend   READY, QUERY, CLOSED
 *   A ring   Backend -> karidns-tls   ANSWER, NONE, CLOSE, XFER
 *   32 channels, one for each zone transfer that runs: a ring that a thread of its own fills (kd-axfr), so that neither a slow client nor a page of the store that has to come from the
 *            disk holds up the answers.  XFER names the channel and the number of its use; at the end the thread says whether the transfer is complete, and karidns-tls gives the channel back
 *
 * --role client (connections to primaries and NOTIFY targets) has a memory of its own, tls_peer_mem_t: no ring for all, but 48 places.  A place is one connection with one request:
 *
 *   Backend (the thread of a transfer or a NOTIFY)                karidns-tls
 *   takes a place, all words 0, then use                          (dns_tls_peer.h, tls_peer.h)
 *   tls_dial_msg_t with the socket  ------ channel ---------->    use is the one of the message
 *                                   <----- p: UP ------------     after the handshake, with what was checked
 *   the request  ------------------------- r: DATA ---------->
 *                                   <----- p: DATA ... -------    whole DNS messages; moved: something came from the peer
 *                                   <----- end ---------------    behind the last octet: why it ended.  Without an UP before it: there was no connection
 *   bye: it looks at nothing any more ----------------------->    closes the socket
 *                                   <----- rel ---------------    the place is given back
 *
 * Neither side trusts the other: each may be run by an attacker, and may change every octet of the memory at any moment.  So
 *   - a side keeps its own position in private memory and only publishes it; what it reads of the other's is checked each time;
 *   - a header is read once, with atomic loads, into private memory, and only that copy is checked and used; a payload is copied into private memory before anybody looks at it;
 *   - what cannot come from an honest peer at any moment ends the link (tls_broken_t).  There is no repair.
 * One writer and one reader for each ring, each one thread (a channel: one thread for each use).  No lock, no allocation, no system call but kevent() and the write() of a bell.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/event.h>
#include <sys/uio.h>
#include "tls_msg.h"

/* ---- the memory: a change here needs a new TLS_LAYOUT (tls_msg.h) ---- */
/* layout: begin */
#define TLS_FRAME_MAGIC 0x4b544c32u        /* "KTL2" */
#define TLS_FRAME_HDR 32u
#define TLS_FRAME_MAX 65535u               /* octets of a payload: a DNS message without its two octets of length */
#define TLS_Q_CAP (256u * 1024)            /* powers of two: positions run freely modulo 2^32 */
#define TLS_A_CAP (1024u * 1024)
#define TLS_X_CAP (256u * 1024)

enum {
  TLS_F_READY = 1,                         /* the handshake is done.  aux: the TLS version (0x0303, 0x0304), flags: TLS_READY_*, qid: the number of the certificate set */
  TLS_F_QUERY,                             /* one DNS message; qid: chosen by karidns-tls, comes back unchanged */
  TLS_F_CLOSED,                            /* the last frame of a generation.  aux: tls_why_t */
  TLS_F_ANSWER,                            /* one DNS message: ends the query qid */
  TLS_F_NONE,                              /* no answer will come: ends the query qid */
  TLS_F_XFER,                              /* a zone transfer: ends the query qid.  aux: channel << 24 | use; its messages come through the channel */
  TLS_F_CLOSE,                             /* what is queued is sent, then the connection is closed: ends all queries of the generation, and is the Backend's last frame for it */
  TLS_F_DATA,                              /* only in a channel or a place: one DNS message.  slot: the channel or place, gen: its use */
  TLS_F_UP                                 /* only in a place, the first frame there: the handshake is done.  The payload is a tls_up_msg_t */
};
typedef enum {                           /* why karidns-tls closed a connection (TLS_F_CLOSED) */
  TLS_WHY_CLIENT = 1,                      /* the client has closed it in order, and has all its answers */
  TLS_WHY_IDLE,                            /* tls-idle-timeout */
  TLS_WHY_ASKED,                           /* the Backend asked for it (TLS_F_CLOSE) */
  TLS_WHY_HANDSHAKE,                       /* no handshake: refused by either side */
  TLS_WHY_HANDSHAKE_TIME,                  /* no handshake in time */
  TLS_WHY_LOST,                            /* reset, or not TLS any more */
  TLS_WHY_STALLED,                         /* the client took nothing for too long */
  TLS_WHY_MEMORY,                          /* too much waited for clients that do not read, most of all here */
  TLS_WHY_NOT_TAKEN,                       /* it never began: no descriptor, no memory, no certificate for the listener */
  TLS_WHY_CUT,                             /* a zone transfer was cut: the client must see the end of the connection (RFC 5936 2.3), without a close_notify */
  TLS_WHY_N
} tls_why_t;
#define TLS_READY_ALPN_DOT 1u
#define TLS_READY_CLIENT_CERT 2u

typedef struct {                           /* 32 octets without a gap: nothing of a process's memory goes out with it */
  uint32_t magic;
  uint16_t type, flags;
  uint32_t len, slot;
  uint64_t gen;
  uint32_t qid, aux;
} tls_frame_t;

#define TLS_OPEN_MAX 16u                   /* queries of one connection that wait for their end */

/* What karidns-tls promises, and the Backend counts on (TLS_END_TICKS): it gives up the link when an end that it waits for does not come.  It waits from the opening to READY or CLOSED, and from its CLOSE
 * to CLOSED.  THE RULE: from when the Backend waits, no client can lengthen this, whatever he takes or does not take: tls_conn_t.awaited */
#define TLS_HANDSHAKE_MS 10000             /* a connection without a handshake is over */
#define TLS_LAST_MS 10000                  /* after a CLOSE what is queued has this long to go out, absolute: progress does not extend it */
#define TLS_LEAVE_MS 10000                 /* after either of them, or after a CLOSE for a connection that is over already: for what is on its way to the client, and for his own end */

typedef struct { _Alignas(128) _Atomic uint32_t v; } tls_word_t;      /* alone on two cache lines: x86 fetches them in pairs */
typedef struct { _Alignas(128) _Atomic uint32_t taken, rung; } tls_rings_t;      /* of a waker, for a diagnosis: wishes it took away, bells it rang */
typedef struct { _Alignas(128) _Atomic uint64_t v; } tls_word64_t;
/* A channel.  All words are 0 when a use begins (the Backend, which starts a use only when the last one is given back).  A use has a number of 24 bits that is never 0 and counts up */
enum { TLS_X_RUNS = 0, TLS_X_COMPLETE, TLS_X_ABORTED };
typedef struct {
  tls_word_t tail, head;                   /* written by: kd-axfr, karidns-tls */
  tls_word_t wait;                         /* what the sleeping kd-axfr waits for: TLS_WANT_ROOM */
  tls_rings_t rings;                       /* of kd-axfr as a waker */
  tls_word_t moved;                        /* karidns-tls: goes up when the client has taken something */
  tls_word64_t end;                        /* kd-axfr, after its last octet: use << 40 | TLS_X_COMPLETE or _ABORTED << 32 | the last position */
  tls_word_t rel;                          /* karidns-tls: the use that is given back.  It touches nothing of the channel any more, but for a wish in `wait` */
  _Alignas(4096) uint8_t data[TLS_X_CAP];
} tls_xmem_t;
typedef struct {
  tls_word_t q_tail, q_head, a_tail, a_head;      /* written by: karidns-tls, Backend, Backend, karidns-tls */
  tls_word_t b_wait, t_wait;               /* what the sleeping Backend / karidns-tls waits for: TLS_WANT_* */
  tls_rings_t b_rings, t_rings;            /* of the Backend / of karidns-tls as wakers */
  tls_word_t t_beat;                       /* karidns-tls counts it up when it looks at its deadlines: once a second at least while it has a connection, and after a bell */
  _Alignas(4096) uint8_t q[TLS_Q_CAP];
  _Alignas(4096) uint8_t a[TLS_A_CAP];
  tls_xmem_t x[TLS_XFER_CHANNELS];
} tls_link_mem_t;
enum { TLS_WANT_DATA = 1, TLS_WANT_ROOM = 2 };

/* ---- --role client ---- */
#define TLS_P_CAP (256u * 1024)
#define TLS_R_CAP (8u * 1024)
#define TLS_R_MAX 4096u                    /* the longest request: a question, a SOA record, EDNS and a signature need less than 2 KB */
/* What was checked, read from the connection and not from the profile: check TLS_CHECK_NONE when OpenSSL was not told to verify, and the name or address that it really compared */
typedef struct {
  uint16_t version, group;                 /* TLS 1.3: 0x0304; the group of the key exchange */
  uint8_t check, v6, dot, zero;            /* TLS_CHECK_*; addr has 16 octets; ALPN chose "dot" */
  uint32_t set;                            /* the number of the certificate set */
  uint8_t addr[16];
  char host[TLS_HOST_MAX + 1];
} tls_up_msg_t;
/* Why a connection to a peer ended, or why there was none.  A number: no text of the peer, nor of karidns-tls, reaches the log of the server */
typedef enum {
  TLS_E_RUNS = 0,
  TLS_E_CLOSED,                            /* the peer has closed it (with or without a close_notify: the DNS message says whether anything is missing) */
  TLS_E_LOST,                              /* reset, or an error of TLS */
  TLS_E_MESSAGE,                           /* a DNS message shorter than its header */
  TLS_E_TIME,                              /* no handshake in time */
  TLS_E_NO_TLS,                            /* the peer does not speak TLS */
  TLS_E_VERSION,                           /* no TLS 1.3 (RFC 9103 7.2) */
  TLS_E_ALPN,                              /* it did not choose "dot" (RFC 9103 7.1) */
  TLS_E_CHAIN,                             /* its certificate is not from the CA that was wanted */
  TLS_E_NAME,                              /* the name or the address is not in the subjectAltName */
  TLS_E_EXPIRED, TLS_E_NOT_YET,            /* note: notAfter or notBefore, seconds since 1970 */
  TLS_E_CERT,                              /* something else is wrong with its certificate.  note: X509_V_ERR_* */
  TLS_E_REFUSED,                           /* the peer refuses our certificate, or wants one.  With TLS 1.3 that comes behind the UP.  note: the alert */
  TLS_E_ALERT,                             /* another alert of the peer.  note: the alert */
  TLS_E_PROFILE,                           /* karidns-tls does not know the tls statement */
  TLS_E_FILES,                             /* the files of the tls statement cannot be used */
  TLS_E_SETTINGS,                          /* its settings are not those that the Backend wants: a reload has reached only one of the two */
  TLS_E_OWN,                               /* no memory */
  TLS_E_N
} tls_end_why_t;

/* A place.  All words are 0 when a use begins, but for `use`, which is written last.  Its number has 24 bits, is never 0 and counts up */
typedef struct {
  tls_word_t use;                          /* Backend */
  tls_word_t p_tail, p_head;               /* what comes from the peer: karidns-tls, Backend */
  tls_word_t r_tail, r_head;               /* the request: Backend, karidns-tls */
  tls_word_t wait;                         /* what the sleeping thread of the Backend waits for: TLS_WANT_DATA */
  tls_rings_t rings;                       /* of that thread as a waker (for a diagnosis: a thread that leaves and the next one may both count here) */
  tls_word_t moved;                        /* karidns-tls: goes up with whatever comes from the peer in application data */
  tls_word64_t note;                       /* karidns-tls, before `end`: a number that belongs to the reason */
  tls_word64_t end;                        /* karidns-tls, behind its last octet: use << 40 | tls_end_why_t << 32 | the last position */
  tls_word_t bye;                          /* Backend: this use is over for it */
  tls_word_t rel;                          /* karidns-tls, only after bye: it has closed the socket, and touches nothing of the place any more */
  _Alignas(4096) uint8_t p[TLS_P_CAP];
  _Alignas(4096) uint8_t r[TLS_R_CAP];
} tls_pmem_t;
typedef struct {
  tls_word_t t_wait;                       /* what the sleeping karidns-tls waits for */
  tls_rings_t t_rings;                     /* of karidns-tls as a waker */
  _Alignas(4096) tls_pmem_t place[TLS_PEER_PLACES];
} tls_peer_mem_t;
/* layout: end */

_Static_assert(sizeof(tls_frame_t) == TLS_FRAME_HDR && offsetof(tls_frame_t, gen) == 16, "the header has no gaps");
_Static_assert(offsetof(tls_link_mem_t, q) == 4096 && offsetof(tls_link_mem_t, a) == 4096 + TLS_Q_CAP && offsetof(tls_link_mem_t, x) == 4096 + TLS_Q_CAP + TLS_A_CAP &&
               sizeof(tls_link_mem_t) == offsetof(tls_link_mem_t, x) + TLS_XFER_CHANNELS * sizeof(tls_xmem_t), "the page of positions, the two rings, the channels");
_Static_assert(offsetof(tls_xmem_t, data) == 4096 && sizeof(tls_xmem_t) == 4096 + TLS_X_CAP, "a page of words, and the ring");
_Static_assert(offsetof(tls_pmem_t, p) == 4096 && sizeof(tls_pmem_t) == 4096 + TLS_P_CAP + TLS_R_CAP && sizeof(tls_peer_mem_t) == 4096 + TLS_PEER_PLACES * sizeof(tls_pmem_t), "a page of words, and the two rings");
_Static_assert((TLS_P_CAP & (TLS_P_CAP - 1)) == 0 && (TLS_R_CAP & (TLS_R_CAP - 1)) == 0 && TLS_FRAME_HDR + TLS_R_MAX <= TLS_R_CAP && TLS_PEER_PLACES <= 64, "powers of two; every request fits; a mask of 64 bits");
_Static_assert((TLS_Q_CAP & (TLS_Q_CAP - 1)) == 0 && (TLS_A_CAP & (TLS_A_CAP - 1)) == 0 && (TLS_X_CAP & (TLS_X_CAP - 1)) == 0, "powers of two");
_Static_assert(TLS_XFER_CHANNELS <= 32, "a mask of 32 bits");

#define TLS_X_USE_MAX 0xffffffu
/* (a place: tls_end_why_t as the kind) */
static inline uint64_t tls_x_end(uint32_t use, uint32_t kind, uint32_t pos) { return (uint64_t)use << 40 | (uint64_t)kind << 32 | pos; }

/* An atomic that is a lock in the C library would be one lock in each process */
_Static_assert(ATOMIC_INT_LOCK_FREE == 2 && ATOMIC_LONG_LOCK_FREE == 2 && ATOMIC_LLONG_LOCK_FREE == 2, "atomics between processes");

/* Why a link is given up.  The numbers go over a pipe to the manager: new ones at the end */
typedef enum {
  TLS_OK = 0,
  TLS_BAD_POSITION,                        /* a position of the peer that cannot be */
  TLS_BAD_FRAME,                           /* magic, type or length; fields that the type does not have */
  TLS_BAD_SLOT,                            /* a slot that does not exist, or a generation that was never opened there */
  TLS_BAD_STATE,                           /* a frame that does not fit the state of its connection */
  TLS_BAD_QUERY,                           /* more queries open than allowed, the same number twice, an end of a query that is not open */
  TLS_BAD_SILENT,                          /* the Backend: a connection got no end from karidns-tls long after its time */
  TLS_BAD_STUCK,                           /* the Backend: karidns-tls does not take the answers */
  TLS_LINK_LOST,                           /* the Backend could not take its end of the link: nobody broke a rule */
  TLS_BAD_STILL,                           /* the Backend: karidns-tls gives no sign of life */
  TLS_BAD_CHANNEL,                         /* a transfer channel, or a place for a peer, is used against its rules */
  TLS_BAD_N
} tls_broken_t;
const char *tls_broken_text(tls_broken_t why);

/* ---- one end of a ring ---- */

typedef struct {
  _Atomic uint32_t *theirs;                /* the peer's position: tail for a reader, head for a writer */
  _Atomic uint32_t *ours;                  /* where pos is published */
  uint8_t *data;
  uint32_t cap;
  uint32_t max;                            /* a reader: the longest payload that it takes, TLS_FRAME_MAX when nobody says less */
  uint32_t pos;                            /* ours, the only copy that counts */
  uint32_t seen;                           /* the peer's when we looked last: it never goes back, so the room of a writer shrinks by its own frames only */
} tls_ring_t;

static inline uint32_t tls_frame_size(uint32_t len) { return TLS_FRAME_HDR + ((len + 7u) & ~7u); }

/* The four ends of a link.  Positions start at 0, as the memory (zero filled) says */
void tls_ring_q_writer(tls_ring_t *r, tls_link_mem_t *m);
void tls_ring_q_reader(tls_ring_t *r, tls_link_mem_t *m);
void tls_ring_a_writer(tls_ring_t *r, tls_link_mem_t *m);
void tls_ring_a_reader(tls_ring_t *r, tls_link_mem_t *m);
/* The two ends of a channel; its words are 0 */
void tls_ring_x_writer(tls_ring_t *r, tls_xmem_t *m, uint32_t cap);
void tls_ring_x_reader(tls_ring_t *r, tls_xmem_t *m, uint32_t cap);
/* The four ends of a place; its words are 0.  p: from the peer, r: the request */
void tls_ring_p_writer(tls_ring_t *r, tls_pmem_t *m);
void tls_ring_p_reader(tls_ring_t *r, tls_pmem_t *m);
void tls_ring_r_writer(tls_ring_t *r, tls_pmem_t *m);
void tls_ring_r_reader(tls_ring_t *r, tls_pmem_t *m);

/* Free octets for the writer; -1: the peer's position cannot be */
int64_t tls_ring_room(tls_ring_t *r);
/* One frame, published as a whole.  The payload is iov[0 .. n); f->len is its length, f->magic is filled in.  1: written, 0: no room, -1: the peer's position cannot be */
int tls_ring_put(tls_ring_t *r, tls_frame_t *f, const struct iovec *iov, int n);
/* The next frame: the header in *f, the payload in buf (r->max octets).  1: there is one, 0: none, -1: *why */
int tls_ring_get(tls_ring_t *r, tls_frame_t *f, uint8_t *buf, tls_broken_t *why);
/* Is there anything to read (or a position that cannot be: tls_ring_get() says so)? */
bool tls_ring_any(const tls_ring_t *r);

/* ---- bells and sleep ---- */

/* The waker: something was published for the peer that waits for `bit` in *wait.  One look when it does not sleep, one write() when it does */
void tls_bell(_Atomic uint32_t *wait, uint32_t bit, tls_rings_t *mine, int bell);

#define TLS_NET_MS 1000                    /* the longest sleep while there is a connection: a wake-up that was lost would cost this and not a connection */
#define TLS_NAP_AFTER 100                  /* wake-ups by the bell in a row that found no work, before the nap */
#define TLS_NAP_MS 10

typedef struct {
  int kq;                                  /* watches the bell of this side: EVFILT_READ, EV_CLEAR, never read() */
  int bell;
  _Atomic uint32_t *wait;                  /* our word */
  _Atomic uint64_t *late;                  /* tls_shm_t.late_wakes */
  uint32_t empty;                          /* the bells in a row without work */
  uint32_t naps;
  int net_ms;                              /* TLS_NET_MS (a test: less) */
} tls_sleeper_t;
void tls_sleeper_init(tls_sleeper_t *s, int kq, int bell, _Atomic uint32_t *wait, _Atomic uint64_t *late);
/* Sleeps until the peer rings, an event comes to kq, or ms have passed (-1: no limit; with `net` never longer than net_ms).  bits: TLS_WANT_*.  work(arg) says whether there is something to
 * do for these bits: asked once more after the wish is published, and after the sleep.  Returns the events in ev (the bell's too), 0: none, -1: errno.  Both programs and every thread that
 * sleeps on a bell use this one function: the peer decides how often it rings, and the nap is here */
int tls_sleep(tls_sleeper_t *s, uint32_t bits, bool (*work)(void *), void *arg, int64_t ms, bool net, struct kevent *ev, int nev);

#ifdef KARIDNS_UNIT_TEST
extern void (*g_tls_test_gap)(int where);  /* the waker between its look and its exchange (0), between the exchange and the bell (1) */
extern void (*g_tls_test_late)(tls_sleeper_t *s);      /* a sleep ended by the net with work there */
extern bool g_tls_test_old_rule;           /* the control: ring only for the bit that was asked for */
#endif

#endif /* TLS_RING_H */
