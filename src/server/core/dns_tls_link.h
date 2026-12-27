#ifndef DNS_TLS_LINK_H
#define DNS_TLS_LINK_H

/*
 * dns_tls_link.h - the Backend's side of karidns-tls (0.8 A3) as far as descriptors go: the link that the manager hands over, the clients that are accepted and passed on, the reload of the
 * certificates, which the Backend asks the manager for, and the counters.  The thread that uses it is dns_tls_msg.c, the connections are in dns_tls_conn.h.
 *
 * There are two processes karidns-tls, which know nothing of each other: --role server for the clients of the listeners, and --role client for the connections of this server to primaries and NOTIFY targets
 * (dns_tls_peer.h).  Each has a tls_end_t here.
 *
 * Every descriptor comes from the manager: made before the fork (dns_tls_sup.c), or handed over later on a socket pair that was made then; and accept() on the listeners of the start.
 */

#include <stdatomic.h>
#include <stddef.h>
#include <sys/socket.h>
#include "dns_config_parser.h"
#include "tls_msg.h"
#include "tls_ring.h"

/* manager -> Backend, one way (SOCK_DGRAM).  LINK: karidns-tls runs, with the Backend's part of its link: TLS_LINK_XBELL + tls_end_t.n descriptors, in the order of tls_link_fd.  DOWN: it has ended.
 * LISTENER: one that could not be opened when restart-on-crash started the server, with its descriptor */
#define TLS_CTL_MAGIC 0x4b544331u          /* "KTC1" */
enum { TLS_CTL_LINK = 1, TLS_CTL_DOWN = 2, TLS_CTL_LISTENER = 3 };
typedef struct {
  uint32_t magic, type;
  uint32_t epoch;                          /* the number of the link: 1, 2, 3 ...; LISTENER: its place in g_tls_listen_fd */
  uint32_t zero;
} tls_ctl_msg_t;
/* the memory; the bell that wakes kd-tls (the client role never rings it); the one that wakes karidns-tls; the channel for the sockets; and for each transfer channel, or place, the bell that wakes its
 * thread */
enum tls_link_fd { TLS_LINK_MEM = 0, TLS_LINK_BELL, TLS_LINK_PEER_BELL, TLS_LINK_CHAN, TLS_LINK_XBELL, TLS_LINK_FDS = TLS_LINK_XBELL + (int)TLS_XFER_CHANNELS,
                   TLS_LINK_FDS_MAX = TLS_LINK_XBELL + (int)TLS_PEER_PLACES };
#define TLS_OLD_LINKS 4                    /* of a karidns-tls that has ended, and a transfer thread still lets go of them (it may wait for the disk).  Another link is not taken beside so many */
/* What all of this takes in the Backend at most, with n transfer channels or places: a kqueue for each of them, and the links without their memory, whose descriptor is closed at once */
#define TLS_BACKEND_FDS(n) ((int)(n) + (TLS_OLD_LINKS + 1) * (TLS_LINK_XBELL - 1 + (int)(n)))
/* How many channels or places there can be when so many descriptors are left (< 0: any number): most, or fewer */
uint32_t tls_channels_for(long long left, uint32_t most);

/* Backend -> manager, on a pipe (a socket could carry a descriptor there).  The manager does not trust it */
enum { TLS_REQ_RELOAD = 1, TLS_REQ_BAD = 2, TLS_REQ_LISTENER = 3, TLS_REQ_OFF = 4 };      /* a: the number of the request; the certificates are to be loaded again.  a: the link, b: tls_broken_t;
                                            * karidns-tls is to be killed.  a: this listener has come.  Nobody serves the listeners: none is to be opened */
typedef struct { uint32_t type, a, b; } tls_req_msg_t;

extern int g_tls_listen_fd[KARIDNS_TLS_LISTEN_MAX];   /* the DNS-over-TLS listeners, in the order of server_config_t.tls_listen at the start; -1: none */
extern listen_addr_t g_tls_listen_addr[KARIDNS_TLS_LISTEN_MAX];      /* their addresses; set by the manager before the fork */
extern uint32_t g_tls_max_clients;         /* tls-clients of the start: the slots of the Backend, and the places of karidns-tls */
extern _Atomic int g_tls_listen_closed;    /* listeners that could not be opened yet */
extern _Atomic int g_tls_transfers;        /* zone transfers over TLS that run now: those to our secondaries */

/* A link: its memory and its descriptors have one life.  Were a bell closed before the last user of the link has let go, its number could be another descriptor by the time he rings.  The users:
 * kd-tls while the link is the present one, and every transfer that was started on it.  The links lie in an array that is never freed, so that a thread that has nothing yet can look at `users`
 * (tls_link_try()) */
typedef struct {
  _Atomic unsigned users;                  /* 0: nobody can become one any more, or not yet */
  _Atomic bool used;                       /* false: kd-tls may put the next link here */
  _Atomic bool gone;                       /* karidns-tls has ended, or kd-tls does not trust it any more: nothing comes on this link */
  _Atomic int bad;                         /* g_tls_cli: tls_broken_t: what a thread has seen of karidns-tls */
  uint32_t epoch;
  union {
    void *map;
    tls_link_mem_t *mem;                   /* g_tls_srv */
    tls_peer_mem_t *peer;                  /* g_tls_cli */
  };
  size_t size;
  int fd[TLS_LINK_FDS_MAX];                /* enum tls_link_fd; that of the memory is closed as soon as it is mapped (-1), and those of channels that there are not are -1 */
} tls_link_t;

/* What the Backend has of one of the two processes.  The manager fills it before the fork */
typedef struct {
  const char *what;                        /* what does not work without it, for the log */
  bool wanted;                             /* it runs, or will */
  size_t size;                             /* of the memory of its link */
  uint32_t n;                              /* server: the zone transfers that can run at the same time, TLS_XFER_CHANNELS or fewer; client: the places, TLS_PEER_PLACES or fewer */
  int ctl_fd;                              /* from the manager: tls_ctl_msg_t; -1: there is none */
  int req_fd;                              /* to the manager: tls_req_msg_t, a non-blocking pipe; -1: the same */
  tls_shm_t *shm;                          /* its counters; NULL: the same, or `off` */
  /* restart-on-crash: UDP and TCP come back whatever becomes of TLS */
  bool may_miss;                           /* this is such a start: the server runs without it when it cannot be had (a first start is refused) */
  _Atomic bool off;                        /* so it is: until the next start */
  tls_link_t link[TLS_OLD_LINKS + 1];
} tls_end_t;
extern tls_end_t g_tls_srv, g_tls_cli;
/* It cannot be had: logged, the listeners are closed (clients go elsewhere), and what this start owes is done.  In the Backend, or before it is there */
void tls_off(tls_end_t *e, const char *why);
/* The thread of the two cannot run: tls_off() for each that is wanted.  false: one of them must not be missing, and nothing was done (or none is wanted) */
bool tls_off_all(const char *why);
/* The next message of the manager.  TLS_CTL_LINK: *l is the new link, with one user, the caller; TLS_CTL_DOWN: *epoch has ended; -1: there is no message.  0: a message was lost (no descriptor or
 * no memory is left, too many old links are, or it was none).  It may have been the link of the karidns-tls that runs, and none comes again before another one starts: the caller has to ask for that
 * (tls_link_bad()).  It is logged, and everything of it is closed */
int tls_link_recv(tls_end_t *e, tls_link_t **l, uint32_t *epoch);      /* (TLS_CTL_LISTENER: g_tls_listen_fd[*epoch] is there now, and the manager has been told) */
/* One user more, by one that is one already, and one less: the last one unmaps and closes */
tls_link_t *tls_link_get(tls_link_t *l);
/* One user more, by a thread that is none: only while there is one, and while the link is of use.  false: it is over */
bool tls_link_try(tls_link_t *l);
void tls_link_put(tls_link_t *l);
/* The manager is told that link epoch is of no use, and why: it kills karidns-tls and starts another one, with a new link.  0: whatever link there is now, its number was lost with it.  Again every
 * second until it says that the link is gone: a full pipe loses the message */
void tls_link_bad(const tls_end_t *e, uint32_t epoch, tls_broken_t why);

/* A client of listener fd, its socket not blocking and closed on exec, and its address.  -1: errno */
int tls_accept(int fd, struct sockaddr_storage *peer, socklen_t *len);
/* A socket goes to karidns-tls with its message (the caller closes its own descriptor): that of a client (tls_open_msg_t), or one to a peer (tls_dial_msg_t).  false: errno; the channel is full, or
 * karidns-tls is gone */
bool tls_pass_socket(int chan, const void *m, size_t len, int fd);

/* The control thread.  The manager is asked to read the configuration file and load the certificates again.  The number of the request: karidns-tls says it of each connection whose handshake began with
 * these files or later ones.  Taken before the new configuration is in force (tls_ca_since()).  It goes to both processes, those that there are.  0: there is none */
uint32_t tls_reload_request(void);
/* The same request once more, when it has no answer yet: it may have been lost.  Every second */
void tls_reload_again(void);
/* What came of the last request, waited for at most ms: how many tls statements were refused (0: none, or no karidns-tls is wanted), -1: no word yet, -2: one that is wanted does not run */
int tls_reload_wait(int ms);
/* "tls.<name>=<n>" lines for karictl; without a TLS listener only tls.enabled=0.  queries: qe_tls_queries() */
size_t tls_format_stats(char *buf, size_t cap, uint64_t queries);

#endif /* DNS_TLS_LINK_H */
