#ifndef TLS_CLIENT_H
#define TLS_CLIENT_H

/*
 * tls_client.h - the work of karidns-tls in the client role (0.8 A3 PR 3, RFC 9103): it gets sockets that the connect broker of the server has connected to a primary or a NOTIFY target, does the
 * handshake, says what it has checked, and carries one request and the answers between the peer and a place of the link (tls_peer.h).  Of DNS it reads the two octets of length and nothing else.
 *
 * What is checked about a peer is written in the tls statement, and the Backend says it again with each socket: the way, the name, and which ca-file.  Where the two differ nothing is sent at all: a
 * reload has reached only one of us.  What is told to the Backend is read back from OpenSSL after the handshake (tls_up_msg_t).
 *
 * One thread, one kqueue, nothing opened: every descriptor comes from the start, or with a message of the Backend or the manager.
 */

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include "tls_msg.h"
#include "tls_ring.h"

typedef struct {
  int cert_fd;                             /* the manager's messages (tls_ctx_msg_t) */
  int chan_fd;                             /* the Backend's (tls_dial_msg_t, with a socket) */
  int bell_fd;                             /* wakes us */
  uint32_t places;                         /* at most TLS_PEER_PLACES */
  int xbell_fd[TLS_PEER_PLACES];           /* the first `places`: each wakes the Backend's thread of one */
  tls_peer_mem_t *mem;
  tls_shm_t *shm;
  pid_t manager;                           /* our parent: end when it does (0: a test, no parent and no signals) */
} tls_client_cfg_t;

typedef struct tls_client tls_client_t;

/* Everything that needs a new kernel object is made here, before the sandbox.  NULL: errno */
tls_client_t *tls_client_new(const tls_client_cfg_t *cfg);
/* Until SIGTERM / SIGINT, the end of the manager or tls_client_stop(): 0.  1: the kqueue failed.  TLS_EXIT_LINK: the Backend broke the rules of the link */
int tls_client_run(tls_client_t *p);
void tls_client_stop(tls_client_t *p);     /* from another thread (tests) */
void tls_client_free(tls_client_t *p);

#endif /* TLS_CLIENT_H */
