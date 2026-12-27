#ifndef TLS_MSG_H
#define TLS_MSG_H

/*
 * tls_msg.h - what the server and karidns-tls say to each other outside the rings of tls_ring.h (0.8 A3).  Plain C without OpenSSL: the server includes it too.
 *
 *   manager     -> karidns-tls   tls_ctx_msg_t with 2 or 3 descriptors (certificate, key, CA file; read only): one TLS profile, for the listeners in
 *                                `listeners`; at every start and at every reload.  A message of type TLS_MSG_COMMIT ends the set (`seq`, `refused`).
 *   Backend     -> karidns-tls   tls_open_msg_t with the socket of a client that was accepted.
 * Both are SOCK_DGRAM pairs (on FreeBSD 15 a recvmsg() on a SOCK_SEQPACKET socket returns octets of the next record too), one way.  What the Backend and the manager say to each other
 * about it is in dns_tls_link.h.
 * The counters are a page of shared memory made by the manager, which karidns-tls can write as a whole: they are hints, and nothing of the server depends on their values.
 */

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The number of everything the two programs exchange: the definitions between `layout: begin` and `layout: end` here, in tls_ring.h and in dns_tls_sup.c (the descriptors and arguments that
 * karidns-tls is started with).  The manager is to say it in the arguments of the link, and a karidns-tls that was built for another one to end at once: a package upgrade under a running server
 * would otherwise pair two layouts at the next restart of karidns-tls.  A change of any of them after a release needs a new number (tests/check_tls_layout.pl), and so does a
 * change of what one side takes for a violation of the other: that is nowhere in these definitions, and no lint sees it */
#define TLS_LAYOUT 1u

#define TLS_FDS_BESIDE 96                  /* open files of karidns-tls besides one for each client: 0 to 2, 6 for the start, the 32 bells of the transfer channels, its kqueue, up to 3 with a
                                            * message, and room.  karicheck counts with it too */

/* layout: begin */
#define TLS_MSG_MAGIC 0x4b544c31u          /* "KTL1" */
#define TLS_MSG_LISTENERS_MAX 32           /* the bits of `listeners`; KARIDNS_TLS_LISTEN_MAX */
#define TLS_XFER_CHANNELS 32u              /* the transfers over TLS that run at the same time (tls_ring.h).  Here: karicheck asks for it too, also where there is no sys/event.h */

enum { TLS_MSG_CTX = 1, TLS_MSG_COMMIT = 2 };
enum { TLS_MSG_PROTO_1_2 = 1, TLS_MSG_PROTO_1_3 = 2 };
typedef struct {
  uint32_t magic, type;
  uint32_t listeners;
  uint8_t protocols;                       /* TLS_MSG_PROTO_*; 0 = both */
  uint8_t prefer_server_ciphers, session_tickets, has_ca;
  char name[64];
  char ciphers[1024], cipher_suites[1024]; /* "" = OpenSSL's default */
  uint32_t seq;                            /* TLS_MSG_CTX: the reload whose configuration names these files (0: that of the start), the number of the certificate set.
                                            * TLS_MSG_COMMIT: the reload this set answers (0: none), whatever became of it */
  uint32_t refused;                        /* TLS_MSG_COMMIT: how many profiles of the set the manager could not even open */
  uint32_t idle_ms, initial_ms, handshake_ms;      /* TLS_MSG_COMMIT: the time limits of a connection (cfg_tls_idle_ms() ...); 0: as they are */
  uint32_t ca_path;                        /* TLS_MSG_CTX: a hash of the name of the ca-file: another name is another ca-file for the Backend (tls_ca_since()), whatever is in it, so it is for karidns-tls */
  uint32_t handshake_share;                /* TLS_MSG_COMMIT: tls-handshake-share, percent of a CPU, 100: no limit; 0: as it is */
} tls_ctx_msg_t;

/* How karidns-tls ends, when it is not a signal: 0 it was told to (--role check: everything can be used), 1 what its last line says */
enum { TLS_EXIT_USAGE = 2, TLS_EXIT_LAYOUT = 3, TLS_EXIT_LINK = 4, TLS_EXIT_CERT = 5 };      /* arguments it does not know; built for another TLS_LAYOUT; the Backend broke the rules of the link;
                                                                                            * --role check: a tls statement cannot be used, its last line says why */

/* Backend -> karidns-tls: a connection, with its socket as the one descriptor (SOCK_DGRAM, one way) */
#define TLS_OPEN_MAGIC 0x4b544f31u         /* "KTO1" */
typedef struct {
  uint32_t magic;
  uint32_t slot, listener;
  uint32_t zero;
  uint64_t gen;                            /* larger than every one before it, whatever the slot */
} tls_open_msg_t;

typedef struct {
  _Atomic uint32_t active;                 /* connections open now, handshakes included */
  _Atomic uint32_t pid;                    /* karidns-tls (0: not running); written by the manager */
  _Atomic uint64_t accepted, refused;      /* refused: closed at accept, tls-clients were open (or the listener had no certificate) */
  _Atomic uint64_t handshakes, handshake_errors;
  _Atomic uint64_t handshakes_delayed;     /* connections whose handshake had to wait for tls-handshake-share */
  _Atomic uint64_t handshake_cpu_us;       /* the CPU time of all handshakes */
  _Atomic uint64_t memory_closes;          /* connections closed because too many answers waited for clients that do not read */
  _Atomic uint64_t reloads, reload_errors; /* certificates loaded / refused, the ones of the start included */
  _Atomic uint64_t starts;                 /* of karidns-tls; written by the manager */
  _Atomic uint32_t listeners_down;         /* the listeners (bits) without a certificate: they close every connection */
  _Atomic uint32_t set_refused, set_seq;   /* the last set: profiles refused, and then the reload it answers */
  _Atomic uint32_t down_why, down_detail;  /* why karidns-tls ended last (karidns_tls_down_t), written by the manager; stays when it runs again */
  /* the link between karidns-tls and the Backend */
  _Atomic uint64_t late_wakes;             /* sleeps that ended by the time limit with work there: a busy host */
  _Atomic uint64_t unanswered;             /* queries without an end, whose connection was closed: a defect, always 0 */
  _Atomic uint64_t late_answers;           /* answers dropped: their connection was gone */
  _Atomic uint64_t link_broken;            /* links given up because the other side broke a rule or stood still */
  _Atomic uint64_t channel_full;           /* connections closed because karidns-tls did not take them in time */
  _Atomic uint64_t updates_refused;        /* dynamic updates answered with SERVFAIL: they had passed the checks, and 4 others of their connection waited */
} tls_shm_t;
/* layout: end */

/* Receives one datagram of exactly `len` octets with at most maxfd descriptors, without waiting.  >= 0: the number of descriptors in fds (close-on-exec);
 * -1: nothing there or the socket failed (errno); -2: a datagram of another shape (an empty one too), dropped with its descriptors */
int tls_recv_fds(int sock, void *msg, size_t len, int *fds, int maxfd);

#endif /* TLS_MSG_H */
