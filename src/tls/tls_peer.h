#ifndef TLS_PEER_H
#define TLS_PEER_H

/*
 * tls_peer.h - the places of karidns-tls --role client (0.8 A3 PR 3), its side: which places have a connection, what goes into them and comes out, and when the Backend breaks the rules.  The sockets and
 * OpenSSL are not here (tls_client.c); the Backend's side is dns_tls_peer.h, the memory is in tls_ring.h.  Plain C, one thread, no system call and no clock.
 *
 *   tls_pf_open()    a tls_dial_msg_t came with a socket: the place is in use
 *   tls_pf_up()      the handshake is done
 *   tls_pf_request() the Backend's one request, for the peer
 *   tls_pf_data()    a DNS message of the peer; tls_pf_moved(): something came from it
 *   tls_pf_end()     nothing more comes: the peer, or an error.  The place stays in use until
 *   tls_pf_left()    the Backend is done.  It can say so at any moment; then the socket is closed, and
 *   tls_pf_close()   the place is given back.  It is not touched again before the next tls_pf_open()
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "tls_msg.h"
#include "tls_ring.h"

typedef struct {
  uint32_t use;                            /* 0: the place is not in use */
  tls_ring_t out, in;
  bool up, asked, ended;                   /* what was written, or read, in this use */
  uint32_t need;                           /* it waits for that much room in its ring; 0: it does not */
  tls_pmem_t *m;
} tls_pplace_t;

typedef struct {
  tls_pplace_t p[TLS_PEER_PLACES];
  uint32_t n;                              /* of them, there is a bell for each */
  uint32_t used;
  uint64_t rings;                          /* the threads of these places are to be rung */
  tls_broken_t broken;                     /* the Backend broke a rule: the end of this process */
  bool open;                               /* the caller takes sockets: a place whose socket was lost is work for it (tls_pf_lost()) */
} tls_pfront_t;

void tls_pf_init(tls_pfront_t *f, tls_peer_mem_t *mem, uint32_t n);
/* The place of the message, or -1: f->broken */
int tls_pf_open(tls_pfront_t *f, const tls_dial_msg_t *m);
/* 1: written, 0: there is no room now (tls_pf_work() says when there is), -1: f->broken */
int tls_pf_up(tls_pfront_t *f, uint32_t i, const tls_up_msg_t *up);
int tls_pf_data(tls_pfront_t *f, uint32_t i, const uint8_t *msg, uint32_t len);
void tls_pf_moved(tls_pfront_t *f, uint32_t i);
/* The request, in buf (TLS_R_MAX octets): its length, 0: it has not come yet, or was given before; -1: f->broken */
int tls_pf_request(tls_pfront_t *f, uint32_t i, uint8_t *buf);
/* Behind the last tls_pf_data(); the first one counts */
void tls_pf_end(tls_pfront_t *f, uint32_t i, tls_end_why_t why, uint64_t note);
/* 1: the Backend is done with this use, 0: not yet, -1: f->broken */
int tls_pf_left(tls_pfront_t *f, uint32_t i);
void tls_pf_close(tls_pfront_t *f, uint32_t i);
/* The Backend has left a place that is not in use here: its socket was lost on the way, or lies in the channel still.  The caller empties the channel; when the place is not in use after that,
 * tls_pf_give_lost() gives it back */
bool tls_pf_lost(const tls_pfront_t *f, uint32_t i);
void tls_pf_give_lost(tls_pfront_t *f, uint32_t i);
/* The bells that are owed (bits of places); they are taken as rung */
uint64_t tls_pf_rings(tls_pfront_t *f);
/* For tls_sleep(): TLS_WANT_*, and whether there is something to do: a request, a place that was left, or room that was waited for */
uint32_t tls_pf_wants(const tls_pfront_t *f);
bool tls_pf_work(void *f);

#endif /* TLS_PEER_H */
