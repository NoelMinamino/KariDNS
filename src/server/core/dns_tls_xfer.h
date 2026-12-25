#ifndef DNS_TLS_XFER_H
#define DNS_TLS_XFER_H

/*
 * dns_tls_xfer.h - zone transfers over TLS (0.8 A3 PR 2, RFC 9103): the Backend's side of the 32 channels to karidns-tls (tls_ring.h).
 *
 * Two parties here.  kd-tls hands out the channels and says when karidns-tls has not given one back in time.  The transfer thread (kd-axfr) writes its messages into the channel, waits for room,
 * says at the end whether the transfer is complete, and waits until the channel is given back.
 *
 *   kd-tls                                                       kd-axfr
 *   tls_xfers_take()   words of the channel 0
 *   the thread is started ----------------------------------->   tls_x_limits(), tls_x_send() ... tls_x_send()
 *   tls_back_xfer(), tls_xfers_named()                           tls_x_finish()  the end mark, then the wait for the release
 *   tls_xfers_tick(), tls_xfers_closed(), tls_xfers_down() -->   tls_x_gone()    the last thing it does with the channel
 *
 * When has karidns-tls to give a channel back?  kd-tls decides that, from what it knows itself and from x_head.  From the moment when one of these holds the release is OWED, and stays so:
 *   - the connection of the transfer has ended (its CLOSED was read);
 *   - the thread has said "aborted", whatever still lies in the channel;
 *   - the thread has said that it was a single answer (TLS_X_ANSWER), and it was taken.
 * After "complete" karidns-tls has the time that the client needs to take the last octets, and only the thread's limits hold: it says "aborted" then.
 * While nothing is owed the thread runs, and its limits do too: so no channel is lost, and a client that does not read is never the reason for a broken link.  It is owed for a use on the
 * present link only: the memory of the next one is another.  A release before the end is no breach (the client has gone); the transfer is aborted then.
 *
 * karidns-tls may be run by an attacker: of the shared memory only x_head, x_moved, x_rel and x_wait are read, each once and checked.  With x_moved it can say that a client takes something which does
 * not, as with x_head: max-transfer-time-out ends that.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "tls_ring.h"

#define TLS_X_OWED_TICKS 35                /* a release that is owed: an honest karidns-tls needs two turns.  As long as for the end of a connection (dns_tls_conn.h) */

typedef struct {
  /* kd-tls alone */
  uint32_t use;                            /* the number of this use, or of the last one */
  uint32_t epoch, slot;                    /* the link and the connection of the transfer */
  uint64_t gen;
  bool named;                              /* XFER was sent: karidns-tls has to give the channel back */
  bool released, ended, owed;
  uint32_t owed_at;                        /* a tick */
  /* the two of them */
  uint32_t channel;
  tls_xmem_t *m;                           /* on the link that the transfer was started on */
  _Atomic bool runs;                       /* the thread has the channel */
  _Atomic bool stop;                       /* it is to end */
  _Atomic uint64_t said;                   /* what it wrote as its end mark, here where karidns-tls cannot write */
  _Atomic int bad;                         /* tls_broken_t: what it has seen of karidns-tls */
  /* the thread alone */
  tls_ring_t r;
  tls_sleeper_t sleeper;                   /* on the bell of this channel, and EVFILT_USER for the stop */
  _Atomic uint32_t *t_wait;                /* karidns-tls: its wish and its bell */
  int t_bell;
  uint32_t need;                           /* sleeps for that much room; 0: for the release */
  int64_t idle_ms, until;                  /* the limits (0: none): so long without a move of x_head or x_moved; the end of the transfer */
  uint32_t moved_to, moved;                /* x_head and x_moved when one of them moved last, */
  int64_t moved_at;                        /* and when that was seen */
  const char *why;                         /* it was aborted, or nothing goes out any more: a constant text for the log */
} tls_xout_t;

typedef struct {
  tls_xout_t x[TLS_XFER_CHANNELS];
  tls_xmem_t *mem;                         /* of the present link */
  uint32_t epoch;                          /* its number; 0: there is none */
  uint32_t cap;                            /* TLS_X_CAP (a test: less) */
  uint32_t n;                              /* TLS_XFER_CHANNELS; the caller may set less: only the first n are handed out */
} tls_xfers_t;

/* ---- kd-tls ---- */

void tls_xfers_init(tls_xfers_t *t);
/* A new link, and its end: its transfers are stopped, and nothing is owed for them any more */
void tls_xfers_link(tls_xfers_t *t, tls_link_mem_t *mem, uint32_t epoch);
void tls_xfers_down(tls_xfers_t *t);
/* The lowest free channel, -1: none (or no link).  Free: its thread has ended, and karidns-tls has given it back, if it ever heard of it on this link */
int tls_xfers_free(tls_xfers_t *t);
/* The channel begins its next use, for this connection; then the caller sets its sleeper and starts the thread */
tls_xout_t *tls_xfers_take(tls_xfers_t *t, int i, uint32_t slot, uint64_t gen);
/* What tls_back_xfer() returned was 1 (named), or the thread could not be started / its connection had gone: the thread is stopped if it runs, and the channel comes back when it has ended */
void tls_xfers_named(tls_xfers_t *t, int i);
void tls_xfers_unnamed(tls_xfers_t *t, int i, bool started);
/* CLOSED was read for this connection: its transfers are stopped */
void tls_xfers_closed(tls_xfers_t *t, uint32_t slot, uint64_t gen);
/* Once for each tick of the connections (tls_back_t.tick).  Not TLS_OK: karidns-tls has broken a rule (tls_back_break()) */
tls_broken_t tls_xfers_tick(tls_xfers_t *t, uint32_t tick);

/* ---- the transfer thread ---- */

/* From now on: so long without the client taking anything, and the end of the transfer.  0: no limit, as before the call */
void tls_x_limits(tls_xout_t *x, int64_t idle_ms, int64_t until, int64_t now);
/* A message (12 to TLS_FRAME_MAX octets) goes into the channel; waits for room.  false: the transfer is over, x->why says why; no more messages */
bool tls_x_send(tls_xout_t *x, const uint8_t *msg, size_t len);
/* Waits for the room alone: the next tls_x_send() of so many octets does not wait (nobody else writes into the channel) */
bool tls_x_room(tls_xout_t *x, size_t len);
/* The end: complete, or not.  Returns when karidns-tls has given the channel back, or at once when the transfer is not complete, or a limit has run out.  true: complete, and the client's kernel
 * has every octet.  After false x->why says why */
bool tls_x_finish(tls_xout_t *x, bool complete);
/* ... of a single message that is not worth a wait: an error, or the SOA for a client that is up to date */
void tls_x_answered(tls_xout_t *x);
/* The thread is done with x (after tls_x_finish(), or it was never started): somebody else may have it from here on */
void tls_x_gone(tls_xout_t *x);

/* The steps of the two, without a wait, a bell and a clock.  1: done, 0: it has to wait, -1: over (x->why) */
int tls_x_space(tls_xout_t *x, size_t len, int64_t now);
int tls_x_put(tls_xout_t *x, const uint8_t *msg, size_t len, int64_t now);
void tls_x_mark(tls_xout_t *x, uint32_t kind);      /* TLS_X_COMPLETE, TLS_X_ABORTED, TLS_X_ANSWER */
int tls_x_released(tls_xout_t *x, int64_t now);
bool tls_x_work(void *x);                  /* for tls_sleep(): is there what the thread waits for? */
int64_t tls_x_wait_ms(const tls_xout_t *x, int64_t now);      /* until its next limit, -1: there is none */

#endif /* DNS_TLS_XFER_H */
