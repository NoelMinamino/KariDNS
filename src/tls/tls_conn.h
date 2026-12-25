#ifndef TLS_CONN_H
#define TLS_CONN_H

/*
 * tls_conn.h - the connections of karidns-tls, without their sockets and without TLS (0.8 A3): what is said to the Backend over the link and when, the octets that wait for the Backend and
 * for the clients, and every deadline.  The caller owns the sockets and the TLS state: it tells what came (tls_front_received(), _ready(), _end(), _fail()), takes what is to go out
 * (tls_front_out(), _sent()), and serves the connections that tls_front_next() names: writes, reads, or closes one that is over.  No system call and no clock here: every time is an argument, in milliseconds that never go back.
 *
 *   FREE --open--> HANDSHAKE (at most 10 s) --ready--> UP
 *   UP    --the client has ended its side--> DRAIN      messages that are here are still sent to the Backend, answers still go out
 *   UP    --the ca-file of its listener has changed--> DRAIN      what the Backend has not got yet is thrown away
 *   UP, DRAIN --CLOSE--> LAST                           no more queries; what is queued goes out, 10 s in all
 *   any   --over--> GONE --its socket is closed, CLOSED is in the ring--> FREE
 * A zone transfer (XFER) comes through a channel of its own, message by message: the next one is taken when the last one has gone to the client.  A connection with a transfer is not idle; how
 * long its client may keep it waiting the Backend decides, whose thread waits for room.  It is over when the client's kernel has the last octet of it (tls_front_on_way()): until then the client can
 * lose the end, and the log must not say that the zone was transferred.  Every channel that XFER has named is given back once, at the latest with the end of its connection.
 * Every opening gets exactly one CLOSED, whatever goes wrong; it waits for room in the ring, and the place is not given away before.
 *
 * What the Backend sends is hostile as well (an attacker there must not get the TLS keys): everything is checked, and tls_front_answers() says when the link is broken.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "tls_msg.h"
#include "tls_ring.h"

#define TLS_STALL_MS 30000                 /* octets wait for the client, and it takes none */
/* With a transfer the thread has the limits (max-transfer-idle-out: an hour), and its place in transfers-out bounds how many of them there are.  From its last message on it has no place there, and
 * a single answer (an error, "up to date") not even a thread: then a client that takes nothing has TLS_STALL_MS as for any other answer, and TLS_X_LAST_MS when the kernel has everything for him (as
 * much as the idle time and the end of a connection come to by default).  So nobody keeps channels for longer who takes nothing.  What runs on the same connection ends with it */
#define TLS_X_LAST_MS (2 * TLS_STALL_MS)
#define TLS_X_TURN (128u * 1024)           /* octets of transfers that one turn takes, for all connections together: the queries of the others wait so long at most.  Measured on loopback, 10,000 queries/s
                                            * asked beside 32 transfers: 128 KB 9,990/s (p99 2.4 ms), 512 KB 2,460/s (7.8 ms), 2 MB 650/s (28 ms); it costs CPU, 2.2 s for a GB and not 1.5 */

/* All octets that wait, in either direction, lie in chunks of one pool */
#define TLS_CHUNK 1024u
#define TLS_POOL_CHUNKS 16384u             /* 16 MB */
#define TLS_GATES (8u * 1024 * 1024)       /* the gates of all connections together */
#define TLS_GATE_MAX (64u * 1024)
#define TLS_GATE_MIN (4u * 1024)
typedef struct {
  uint32_t next;                           /* the chunk behind this one, index + 1; 0: none */
  uint16_t from, to;
  uint8_t data[TLS_CHUNK - 8];
} tls_chunk_t;
_Static_assert(sizeof(tls_chunk_t) == TLS_CHUNK, "a chunk");
typedef struct {
  tls_chunk_t *c;                          /* never cleared: a page is touched when its chunk is used first */
  uint32_t n, fresh, free, used;           /* the chunks; the first that was never used; the list of the others; taken now */
} tls_pool_t;
typedef struct { uint32_t head, tail, octets; } tls_queue_t;

typedef enum { TLS_C_FREE = 0, TLS_C_HANDSHAKE, TLS_C_UP, TLS_C_DRAIN, TLS_C_LAST, TLS_C_GONE } tls_cstate_t;

typedef struct tls_conn {
  uint8_t state;                           /* tls_cstate_t */
  uint8_t why;                             /* tls_why_t, from GONE on */
  bool clean;                              /* GONE: close_notify goes out before the close */
  bool awaited;                            /* GONE: the Backend waits for CLOSED and counts the time (tls_ring.h, the rule): it has asked for the end, or no READY has told it of the handshake */
  bool sock_closed;                        /* GONE: the caller has closed the socket: CLOSED may go */
  bool say_ready;                          /* READY is not in the ring yet */
  bool spoke;                              /* its first message has come: from then on idle_ms holds, not initial_ms */
  bool x_cut;                              /* LAST, and GONE behind it: it had a transfer that was not over: everything else goes out, and no close_notify */
  uint8_t nx;                              /* its transfers that run, */
  uint8_t nended;                          /* and those of them of which only the client's kernel does not have everything (as far as we know) */
  uint8_t x_last;                          /* the channel whose message was taken last: they take turns */
  uint8_t nopen;
  uint8_t version_minor, flags;            /* of READY */
  uint32_t set;
  uint32_t slot, listener;
  uint64_t gen;                            /* 0: none was ever opened here */
  uint32_t next_qid, open_qid[TLS_OPEN_MAX];
  tls_queue_t in, out;                     /* [length][message]... from the client, and for it */
  uint32_t in_need;                        /* octets of the message at the front of `in` with its length (0: its length is not here yet) */
  uint32_t x_front, x_left;                /* the one message of a transfer in `out`: the octets before it, and what is left of it (0: none is there).  It does not count for the gate */
  uint64_t went, taken;                    /* octets of `out` that went to the kernel, and how many of them the client's has at least */
  int64_t deadline;                        /* HANDSHAKE, LAST */
  int64_t idle_from;                       /* the last complete message, or the last octet of the last answer: when it went to the kernel, and then what tls_front_taken() says */
  int64_t progress;                        /* the client took something, or `out` was empty before */
  int64_t over_from;                       /* over its gate since; -1: it is not */
  int64_t last_from;                       /* a transfer of it has said its last word, and its channel is still here, since; -1: none has */
  /* (from here on kept when the place is used again) */
  bool in_send, in_serve;                  /* on f->send, f->serve */
  struct tls_conn *next_send, *next_serve;
} tls_conn_t;
typedef struct { tls_conn_t *head, *tail; } tls_list_t;
typedef struct {                           /* a transfer channel */
  tls_ring_t r;
  uint32_t use;                            /* 0: nothing runs here, and nothing of the channel is looked at */
  uint32_t slot;                           /* its connection */
  uint64_t end;                            /* where its last message ends in the octets of that (tls_conn_t.went) */
  bool ended;                              /* that was the last one */
} tls_xin_t;

typedef struct {
  tls_ring_t q, a;
  tls_conn_t *conn;
  uint32_t nconn;
  uint32_t nlisten;
  uint32_t up;                             /* connections in UP, DRAIN and LAST: they share the gates */
  uint64_t last_gen;
  _Atomic uint32_t *beat;                  /* the sign of life: tls_link_mem_t.t_beat */
  int64_t idle_ms, initial_ms, handshake_ms;      /* (the caller may change them at any time) */
  tls_pool_t pool;
  tls_list_t send;                         /* those that have something for the Backend, in turn */
  tls_list_t serve;                        /* those that the caller has to look at */
  uint32_t blocked;                        /* the first of them needs that many octets of room in the Q ring; 0: not known, tls_front_queries() has to look */
  tls_xmem_t *xmem;
  tls_xin_t x[TLS_XFER_CHANNELS];
  uint32_t nx;                             /* channels that run */
  uint32_t nchan;                          /* TLS_XFER_CHANNELS; the caller may set less: an XFER for another one breaks the link */
  uint32_t x_cap;                          /* TLS_X_CAP (a test: less) */
  uint32_t x_first;                        /* the channel that the next turn begins with */
  uint32_t x_rings;                        /* tls_front_rings() */
  tls_shm_t *stats;
  tls_broken_t broken;                     /* why the Backend's side of the link cannot be trusted any more */
} tls_front_t;

/* conn[nconn] zeroed, chunk[nchunk] untouched memory.  mem: the link.  idle_ms: until the first message too, and TLS_HANDSHAKE_MS for the handshake */
void tls_front_init(tls_front_t *f, tls_link_mem_t *mem, tls_conn_t *conn, uint32_t nconn, uint32_t nlisten, tls_chunk_t *chunk, uint32_t nchunk, uint32_t idle_ms, tls_shm_t *stats);

/* A datagram of the channel.  taken: its descriptor is here and the caller has what it needs for it.  The connection (GONE at once when it was not taken), or NULL: f->broken */
tls_conn_t *tls_front_open(tls_front_t *f, const tls_open_msg_t *m, bool taken, int64_t now);
/* The handshake is done.  version: 0x0303 or 0x0304 */
void tls_front_ready(tls_front_t *f, tls_conn_t *c, uint16_t version, uint8_t flags, uint32_t set, int64_t now);

/* May more be read from the client?  Not while a whole message waits: then the client waits as well, and TCP holds it back.  (Its end is seen when that message is gone) */
static inline bool tls_front_whole(const tls_conn_t *c) { return c->in_need != 0 && c->in.octets >= c->in_need; }
static inline bool tls_front_reads(const tls_conn_t *c) { return c->state == TLS_C_UP && !tls_front_whole(c); }
/* Octets of the client, decrypted (what one read gave).  false: the connection is over now, there was no memory */
bool tls_front_received(tls_front_t *f, tls_conn_t *c, const uint8_t *p, size_t n, int64_t now);
/* The client sends no more.  discard: RFC 5246 7.2.1 (a close_notify of TLS 1.2): what is queued is not sent.  Else (TLS 1.3, a FIN) the answers that are due still go out */
void tls_front_end(tls_front_t *f, tls_conn_t *c, bool discard, int64_t now);
/* The client has taken something: that much (ms) of the time that he may stand still, or be idle, has not passed; all of it, when there is no more */
void tls_front_taken(tls_conn_t *c, int64_t ms, int64_t now);
/* So many octets of what has gone (tls_front_sent()) can still be on their way to the client's kernel.  Transfers whose last octet is there are over.  The caller finds it out as long as
 * tls_front_awaits() says that there is one whose last octet has gone */
void tls_front_on_way(tls_front_t *f, tls_conn_t *c, uint64_t octets, int64_t now);
bool tls_front_awaits(const tls_front_t *f, const tls_conn_t *c);
/* No more from this client: what it has sent and the Backend has not got yet is thrown away.  What the Backend has is still answered, and then the connection ends well */
void tls_front_drain(tls_front_t *f, tls_conn_t *c);
/* Reset, a TLS error, no handshake: the connection is over */
void tls_front_fail(tls_front_t *f, tls_conn_t *c, tls_why_t why);

/* What is to go out next, in one piece (its length, 0: nothing), and how much of it went */
size_t tls_front_out(const tls_front_t *f, const tls_conn_t *c, const uint8_t **p);      /* (at most a chunk: several are worth one TLS record, see tls_front_gather()) */
size_t tls_front_gather(const tls_front_t *f, const tls_conn_t *c, uint8_t *buf, size_t cap);
void tls_front_sent(tls_front_t *f, tls_conn_t *c, size_t n, int64_t now);

/* The caller has to close this one's socket, after a close_notify when c->clean says so, and then says it */
static inline bool tls_front_over(const tls_conn_t *c) { return c->state == TLS_C_GONE && !c->sock_closed; }
void tls_front_closed(tls_front_t *f, tls_conn_t *c);

/* The next connection that has something to send, may read again, or is over: whatever call made it so, also one about another connection (memory ran out).  Each is named once until it is named
 * again; one that needs nothing any more can be among them.  NULL: no more */
tls_conn_t *tls_front_next(tls_front_t *f);
/* tls_front_next() names c (again): the caller has more to do for it */
void tls_front_again(tls_front_t *f, tls_conn_t *c);

/* Takes up to max frames from the A ring; buf: TLS_FRAME_MAX octets.  How many, or -1: f->broken */
int tls_front_answers(tls_front_t *f, int max, uint8_t *buf, int64_t now);
/* Takes messages from the channels, at most one for each connection and TLS_X_TURN octets in all, and gives back those that are at their end; buf: TLS_FRAME_MAX octets.  Once in each turn:
 * tls_front_work() says whether there is more.  How much was done, or -1: f->broken */
int tls_front_transfers(tls_front_t *f, uint8_t *buf, int64_t now);
/* The channels, a bit for each, in which something has happened since the last call: their writers are to be rung (tls_bell() with TLS_WANT_ROOM) */
uint32_t tls_front_rings(tls_front_t *f);
/* Puts what there is into the Q ring, one frame of each connection in turn.  How many frames, or -1: f->broken */
int tls_front_queries(tls_front_t *f);
/* Something to do for the link (tls_sleep()): answers are there, or room for what waits */
bool tls_front_work(void *f);
uint32_t tls_front_wants(const tls_front_t *f);      /* TLS_WANT_* */

/* The deadlines: connections that ran out of time are over.  The time of the next one, -1: none */
int64_t tls_front_tick(tls_front_t *f, int64_t now);

#ifdef KARIDNS_UNIT_TEST
extern void (*g_tls_test_x_gap)(void);     /* between the look at the end mark of a channel and the look at its position */
#endif

#endif /* TLS_CONN_H */
