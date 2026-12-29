#ifndef TLS_MSG_H
#define TLS_MSG_H

/*
 * tls_msg.h - what the server and karidns-tls say to each other outside the rings of tls_ring.h (0.8 A3).  Plain C without OpenSSL: the server includes it too.
 *
 *   manager     -> karidns-tls   tls_ctx_msg_t with the files that `files` names as descriptors (read only): one TLS profile, for the listeners in `listeners`, or for the peers that name it; at every start and at every reload.  A message of type TLS_MSG_COMMIT ends the set (`seq`, `refused`).
 *   Backend     -> karidns-tls   tls_open_msg_t with the socket of a client that was accepted (--role server); tls_dial_msg_t with a socket that is connected to a primary or a NOTIFY target
 *                                (--role client).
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
#define TLS_LAYOUT 2u

#define TLS_FDS_BESIDE 96                  /* open files of karidns-tls besides one for each client: 0 to 2, 6 for the start, the 32 bells of the transfer channels, its kqueue, up to 3 with a
                                            * message, and room.  karicheck counts with it too */

#define TLS_SYSTEM_CA "/etc/ssl/cert.pem"  /* the CAs of the system, for a remote-hostname without a ca-file: what OpenSSL of FreeBSD looks at (X509_get_default_cert_file()).  Made by certctl(8) on 15; on 14
                                            * only the package ca_root_nss has it */
#define TLS_SYSTEM_CA_DIR "/etc/ssl/certs" /* ... and where they are when that file is not there (tls_sysca.h) */
#define TLS_FDS_CLIENT 160                 /* open files of --role client: 0 to 2, 6 for the start, a bell and a socket for each of its 48 places, 32 connections that end, its kqueue, up to 3 with a message,
                                            * and room */

/* layout: begin */
#define TLS_MSG_MAGIC 0x4b544c31u          /* "KTL1" */
#define TLS_MSG_LISTENERS_MAX 32           /* the bits of `listeners`; KARIDNS_TLS_LISTEN_MAX */
#define TLS_XFER_CHANNELS 32u              /* the transfers over TLS that run at the same time (tls_ring.h).  Here: karicheck asks for it too, also where there is no sys/event.h */
#define TLS_PEER_XFERS 32u                 /* --role client: the connections to primaries, and those to NOTIFY targets, that are open at the same time.  Neither can take the places of the other */
#define TLS_PEER_NOTIFIES 16u
#define TLS_PEER_PLACES (TLS_PEER_XFERS + TLS_PEER_NOTIFIES)
#define TLS_HOST_MAX 255                   /* the longest remote-hostname */

enum { TLS_MSG_CTX = 1, TLS_MSG_COMMIT = 2 };
enum { TLS_MSG_PROTO_1_2 = 1, TLS_MSG_PROTO_1_3 = 2 };
enum { TLS_FILE_CERT = 1, TLS_FILE_KEY = 2, TLS_FILE_CA = 4 };      /* tls_ctx_msg_t.files: which descriptors come, in this order.  Another number of them than bits: the message is refused */
/* What is checked about a peer (--role client), from the words of its tls statement (tls_verify_of()); the same numbers.  0 is refused: a value that got lost is never "nothing is checked" */
enum { TLS_CHECK_UNSET = 0, TLS_CHECK_NONE, TLS_CHECK_CA_NAME, TLS_CHECK_CA_ADDR, TLS_CHECK_SYSTEM_NAME };
typedef struct {
  uint32_t magic, type;
  uint32_t listeners;                      /* bits.  --role client: one bit, the place of the profile in the configuration, for tls_shm_t.listeners_down; TLS_MSG_COMMIT: those of all profiles that are
                                            * there now, sent with this set or not: the others are forgotten */
  uint8_t protocols;                       /* TLS_MSG_PROTO_*; 0 = both */
  uint8_t prefer_server_ciphers, session_tickets;
  uint8_t files;                           /* TLS_FILE_*: those that the statement names */
  uint8_t check;                           /* --role client: TLS_CHECK_* */
  uint8_t missing;                         /* --role client: a file could not be opened, and none comes */
  uint8_t zero[2];
  char name[64];
  char host[TLS_HOST_MAX + 1];             /* --role client: remote-hostname, "" = none */
  char ciphers[1024], cipher_suites[1024]; /* "" = OpenSSL's default */
  uint32_t seq;                            /* TLS_MSG_CTX: the reload whose configuration names these files (0: that of the start), the number of the certificate set.
                                            * TLS_MSG_COMMIT: the reload this set answers (0: none), whatever became of it */
  uint32_t refused;                        /* TLS_MSG_COMMIT: how many profiles of the set the manager could not even open */
  uint32_t idle_ms, initial_ms, handshake_ms;      /* TLS_MSG_COMMIT: the time limits of a connection (cfg_tls_idle_ms() ...); 0: as they are */
  uint32_t ca_path;                        /* TLS_MSG_CTX: a hash of the name of the ca-file: another name is another ca-file for the Backend (tls_ca_since()), whatever is in it, so it is for karidns-tls.  0: none is written */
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

/* Backend -> karidns-tls --role client: a socket that is connected to a peer, for this place (tls_pmem_t).  What was wanted goes with it, taken from the configuration in force: check, host and ca_path are
 * compared with the profile before anything is sent, so that a reload that has reached only one side cannot weaken a check */
#define TLS_DIAL_MAGIC 0x4b544431u         /* "KTD1" */
typedef struct {
  uint32_t magic;
  uint32_t place, use;
  uint32_t check;                          /* TLS_CHECK_* */
  uint32_t ca_path;
  uint8_t v6, zero[3];
  uint8_t addr[16];                        /* of the peer: 4 octets, or 16 with v6 */
  char profile[64];
  char host[TLS_HOST_MAX + 1];
} tls_dial_msg_t;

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
