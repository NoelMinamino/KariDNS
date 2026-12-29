#ifndef DNS_TLS_PEER_H
#define DNS_TLS_PEER_H

/*
 * dns_tls_peer.h - connections over TLS to primaries and NOTIFY targets (0.8 A3 PR 3, RFC 9103): the Backend's side of the places of karidns-tls --role client (tls_ring.h, tls_peer_mem_t).
 *
 * Two parties here.  The thread of a transfer or a NOTIFY takes a place by itself, hands over the socket that the connect broker has opened, waits for the UP, sends its one request and reads the
 * answer.  kd-tls takes the links of karidns-tls from the manager, tells the threads when one is over, and says when karidns-tls does not give a place back.
 *
 *   FREE --tls_peer_take()--> TAKEN --tls_peer_give()--> LEFT --(karidns-tls: rel)--> as FREE           (a place whose link is over is as FREE too)
 *                                    \--(the socket was not handed over)--> FREE
 *
 * No lock: a place is taken with one compare-and-swap on its state, which has the number of the use and that of the link in it, and a link gets a user only while it has one (tls_link_try()).
 * tests/tls_place_model.h goes through every order of these steps.
 *
 * karidns-tls may be run by an attacker: of the shared memory only p_tail, moved, note, end and rel are read, each once and checked, and every message is copied before it is looked at.  He can give a
 * wrong zone and say that a peer was verified: only TSIG protects from that.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "dns_tls_link.h"
#include "tls_msg.h"
#include "tls_ring.h"

#define TLS_PEER_OWED_TICKS 35             /* a place that is to be given back: an honest karidns-tls needs one turn.  As long as for a transfer channel (dns_tls_xfer.h) */
#ifdef KARIDNS_UNIT_TEST
extern int g_tls_test_peer_up_ms;
#define TLS_PEER_UP_MS g_tls_test_peer_up_ms
#else
#define TLS_PEER_UP_MS (TLS_HANDSHAKE_MS + 2000)      /* karidns-tls ends a handshake after 10 s by itself, and says so */
#endif

/* Why there is no connection (any more): a tls_end_why_t, or one of these */
enum {
  TLS_E_LINK = 64,                         /* karidns-tls does not run, or has ended */
  TLS_E_FULL,                              /* no place is free, or the channel is full: nothing was tried */
  TLS_E_CHECKED,                           /* the UP says that something else was checked than was wanted */
  TLS_E_IDLE, TLS_E_UNTIL,                 /* the limits of the caller */
  TLS_E_RULES                              /* karidns-tls broke the rules of the link, or our own request is too long */
};
const char *tls_peer_why_text(int why);

typedef struct {
  _Atomic uint64_t state;                  /* what it is << 56 | the use << 32 | the number of its link */
  int kq;                                  /* made at the start and kept: the bell of this place on every link that is there, and EVFILT_USER for the end of a link */
  uint32_t i;                              /* its number */
  /* the thread that has it */
  uint32_t use;
  tls_link_t *link;                        /* a user of it */
  tls_pmem_t *m;
  tls_ring_t in, out;
  tls_sleeper_t sleeper;
  tls_dial_msg_t want;
  bool dialed;                             /* karidns-tls has the socket: it has to give the place back */
  bool up;
  int why;                                 /* it is over */
  uint64_t note;                           /* what belongs to that: tls_end_why_t */
  /* kd-tls */
  uint64_t owed;                           /* the state (LEFT) whose release is waited for, */
  uint32_t owed_at;                        /* since this tick */
} tls_peer_t;

/* ---- kd-tls ---- */

/* The kqueue of place i, with EVFILT_USER 1 on it.  Before anybody takes a place */
void tls_peers_kq(uint32_t i, int kq);
int tls_peers_kq_of(uint32_t i);
/* A new link, whose bells are watched; and its end: whoever waits on it is woken, and nobody gets it any more.  kd-tls is a user of it from before the first to after the second */
void tls_peers_link(tls_link_t *l);
void tls_peers_down(tls_link_t *l);
/* Once a second at most.  Not TLS_OK: karidns-tls has broken a rule */
tls_broken_t tls_peers_tick(const tls_link_t *l, uint32_t tick);

/* ---- the thread ---- */

/* A place for a transfer, or for a NOTIFY.  known: this target has answered before; a quarter of the places for NOTIFYs is for those only.  NULL: *why is TLS_E_LINK or TLS_E_FULL */
tls_peer_t *tls_peer_take(bool notify, bool known, int *why);
/* Would there be one?  Nothing is taken.  false: *why */
bool tls_peer_room(bool notify, bool known, int *why);
/* How many places there are for NOTIFYs, and how many of them for targets that have not answered yet */
void tls_peer_notify_places(unsigned *all, unsigned *unknown);
/* The connected socket goes to karidns-tls; the caller closes its own.  want: everything but magic, place and use.  false: p->why; nothing was sent to the peer */
bool tls_peer_dial(tls_peer_t *p, const tls_dial_msg_t *want, int fd);
/* Waits for the end of the handshake, TLS_PEER_UP_MS at most, and not after until (dns_mono_ms(); INT64_MAX: no other limit).  true: it is done, and *up is what was wanted; now the request may be sent, and not before.  false: p->why, p->note */
bool tls_peer_up(tls_peer_t *p, tls_up_msg_t *up, int64_t until);
/* The request, 12 to TLS_R_MAX octets.  false: p->why */
bool tls_peer_send(tls_peer_t *p, const uint8_t *msg, size_t len);
/* The next DNS message, in buf (TLS_FRAME_MAX octets).  idle_ms (0: no limit): so long without anything from the peer, be it a part of a message; until (0: none): the end, dns_mono_ms().
 * Its length, or 0: p->why */
uint32_t tls_peer_read(tls_peer_t *p, uint8_t *buf, int64_t idle_ms, int64_t until);
/* The end, always: the socket is closed, whatever came.  p is somebody else's from here on */
void tls_peer_give(tls_peer_t *p);

/* A step of the reader without a wait.  1: a frame (the UP: sizeof(tls_up_msg_t) octets of buf are enough; or a DNS message of *len octets), 0: nothing yet, -1: over (p->why) */
int tls_peer_step(tls_peer_t *p, uint8_t *buf, uint32_t *len);

#endif /* DNS_TLS_PEER_H */
