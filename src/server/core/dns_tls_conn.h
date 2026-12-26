#ifndef DNS_TLS_CONN_H
#define DNS_TLS_CONN_H

/*
 * dns_tls_conn.h - the Backend's side of the connections of karidns-tls (0.8 A3): one slot for each, which queries are open, when something is closed, and when karidns-tls cannot be trusted
 * any more.  Everything that comes through the link passes here and is checked here; a DNS message that tls_back_next() gives lies in private memory.
 *
 *   FREE --tls_back_open()--> OPEN --READY--> UP --tls_back_close()--> CLOSING       any --CLOSED--> FREE
 *
 * One thread owns all of it (kd-tls).  No system call and no clock here: the caller sleeps with tls_sleep() on tls_back_work(), rings with tls_bell(), and says once in each of its turns
 * what time it is.  Time is counted in ticks, at most one a second and one a turn: a Backend that stood still for a minute has seen one tick, and karidns-tls is not blamed for it.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "tls_msg.h"
#include "tls_ring.h"

#define TLS_TICK_MS 1000
#define TLS_END_TICKS 30                   /* OPEN or CLOSING without an end: karidns-tls ends a handshake and a CLOSE after 10 s, and the client has 10 s more to end it too */
#define TLS_GRACE_TICKS 5                  /* and then, after the Q ring was read until it was empty, this much more */
#define TLS_STUCK_TICKS 30                 /* there are answers, and karidns-tls takes none */
#define TLS_BEAT_TICKS 10                  /* connections, and no sign of life: ring (it may sleep without a reason) ... */
#define TLS_STILL_TICKS 30                 /* ... and this much without one: it is stopped, or hangs.  One that the host gives no time to has as long here as above */
#define TLS_QUERY_TICKS 120                /* a query without an end: a defect of the Backend.  The longest time-out of a zone is KARIDNS_ZONE_WAIT_MAX_MS; an UPDATE has its own time (tls_back_renew()) */

typedef enum { TLS_S_FREE = 0, TLS_S_OPEN, TLS_S_UP, TLS_S_CLOSING } tls_sstate_t;

typedef struct {
  uint8_t state;                           /* tls_sstate_t */
  uint8_t flags;                           /* of READY: TLS_READY_* */
  uint8_t nopen;
  uint8_t late;                            /* OPEN, CLOSING: 0 in time, 1 the Q ring is to be read to its end first, 2 the last ticks run */
  bool close_wanted;                       /* CLOSING: the CLOSE found no room in the A ring */
  uint16_t version;                        /* of READY: 0x0303, 0x0304 */
  uint32_t set;                            /* of READY: the number of the certificate set */
  uint32_t listener;
  uint32_t next_free;                      /* FREE: index + 1 */
  uint32_t from;                           /* the tick of the opening, or of the CLOSE in the ring; late == 2: the first of the last ticks */
  uint32_t mark;                           /* late == 1: b->empties then */
  uint64_t gen;
  uint32_t qid[TLS_OPEN_MAX], since[TLS_OPEN_MAX];      /* the open queries, and the tick at which each was taken */
} tls_slot_t;

/* What a query is known by wherever it waits: all four are compared before anything is written for it */
typedef struct {
  uint64_t gen;
  uint32_t epoch, slot, qid;
} tls_query_t;

typedef struct {
  tls_ring_t q, a;
  tls_slot_t *slot;
  uint32_t nslot, free;                    /* free: index + 1 */
  uint32_t in_use;
  uint32_t epoch;                          /* the number of the link; 0: there is none */
  uint64_t gen;                            /* of the last opening: goes up for each one, never back, also over links */
  uint32_t reserve;                        /* a query is taken only while the A ring has room for this: the largest answer and one control frame */
  uint32_t nwanted;                        /* slots with close_wanted */
  uint32_t need;                           /* tls_back_wants(): the room that is waited for; 0: waits for frames */
  uint32_t tick;
  int64_t tick_at;
  uint32_t empties;                        /* how often the Q ring was seen empty */
  uint32_t stuck, stuck_at;                /* ticks without a move of the A ring's head, and where it was (1: the ring was empty) */
  _Atomic uint32_t *beat;                  /* tls_link_mem_t.t_beat */
  uint32_t still, beat_seen;               /* ticks with connections and without a sign of life, and the last one */
  bool wake;                               /* tls_back_tick(): the caller is to ring karidns-tls, whatever it waits for */
  tls_shm_t *stats;                        /* hints: karidns-tls can write there too */
  tls_broken_t broken;                     /* the link is not used any more: tls_back_down(), and a new one from the manager */
} tls_back_t;

/* slot[nslot]: the caller's memory */
void tls_back_init(tls_back_t *b, tls_slot_t *slot, uint32_t nslot, tls_shm_t *stats);
/* A new link: epoch is another number than that of every link before, not 0; mem is zero filled */
void tls_back_link(tls_back_t *b, tls_link_mem_t *mem, uint32_t epoch, int64_t now);
/* No link any more: all slots are free, and what comes for their queries is dropped.  Nothing touches the memory from here on */
void tls_back_down(tls_back_t *b);

/* A connection was accepted: its slot and *m, the datagram that goes to karidns-tls with the socket; -1: no slot is free, or there is no link */
int tls_back_open(tls_back_t *b, uint32_t listener, tls_open_msg_t *m);
/* The datagram could not be sent: karidns-tls never hears of this one */
void tls_back_unopen(tls_back_t *b, uint32_t slot);

typedef enum {
  TLS_B_BROKEN = -1,
  TLS_B_NONE = 0,                          /* nothing there */
  TLS_B_FULL,                              /* the A ring has no room for another answer: nothing is taken */
  TLS_B_QUERY,                             /* e->q, and e->len octets in buf.  It gets exactly one tls_back_end(), or a tls_back_close() of its connection */
  TLS_B_CLOSED,                            /* e->q.slot, .gen: the connection has ended, its slot is free; its queries need no end any more (one that comes is dropped) */
  TLS_B_OTHER                              /* a frame that needs nothing from the caller */
} tls_back_event_t;
typedef struct {
  tls_query_t q;
  uint32_t len;
  uint8_t why;                             /* TLS_B_CLOSED: tls_why_t */
} tls_back_got_t;
/* The next frame; buf: TLS_FRAME_MAX octets.  One frame for a call, so that the caller can limit its turn */
tls_back_event_t tls_back_next(tls_back_t *b, tls_back_got_t *e, uint8_t *buf);

/* There is room for any answer (or no link: what comes for it is dropped).  Asked before a query that waited is run again */
bool tls_back_room(tls_back_t *b);

/* The time of this query runs from now on: it has waited for its turn, and that was not the time of its work (TLS_QUERY_TICKS).  false: its connection is gone */
bool tls_back_renew(tls_back_t *b, const tls_query_t *q);

/* The one end of a query: its answer (12 to TLS_FRAME_MAX octets), or none (msg NULL).  false: no room, ask again when there is (never directly after tls_back_next() gave the query).
 * true: done, also when it was dropped because its connection is gone */
bool tls_back_end(tls_back_t *b, const tls_query_t *q, const uint8_t *msg, size_t len);
/* The other end of a query: the answer is a zone transfer, whose messages come through this channel (dns_tls_xfer.h) under this number.  1: said; 0: its connection is gone, and karidns-tls never
 * hears of the channel; -1: no room, as with false above */
int tls_back_xfer(tls_back_t *b, const tls_query_t *q, uint32_t channel, uint32_t use);
/* A rule that is looked after elsewhere (dns_tls_xfer.h) was broken: as if it had been found here */
void tls_back_break(tls_back_t *b, tls_broken_t why);
/* karidns-tls sends what is queued and closes: the end of all queries of the connection.  Only for one in UP */
void tls_back_close(tls_back_t *b, uint32_t slot, uint64_t gen);

/* Once in each turn, before the ring is read.  false: the link is broken.  b->wake says whether karidns-tls is to be rung */
bool tls_back_tick(tls_back_t *b, int64_t now);

/* For tls_sleep(): what is waited for (it depends on the room now), and whether it is there */
uint32_t tls_back_wants(tls_back_t *b);
bool tls_back_work(void *b);

#endif /* DNS_TLS_CONN_H */
