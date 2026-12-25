#ifndef DNS_TLS_LINK_H
#define DNS_TLS_LINK_H

/*
 * dns_tls_link.h - the Backend's side of karidns-tls (0.8 A3) as far as descriptors go: the link that the manager hands over, the clients that are accepted and passed on, the reload of the
 * certificates, which the Backend asks the manager for, and the counters.  The thread that uses it is dns_tls_msg.c, the connections are in dns_tls_conn.h.
 *
 * Every descriptor comes from the manager: made before the fork (dns_tls_sup.c), or handed over later on a socket pair that was made then; and accept() on the listeners of the start.
 */

#include <stdatomic.h>
#include <stddef.h>
#include <sys/socket.h>
#include "dns_config_parser.h"
#include "tls_msg.h"
#include "tls_ring.h"

/* manager -> Backend, one way (SOCK_DGRAM).  LINK: karidns-tls runs, with the Backend's part of its link: TLS_LINK_XBELL + g_tls_channels descriptors, in the order of tls_link_fd.  DOWN: it has ended.
 * LISTENER: one that could not be opened when restart-on-crash started the server, with its descriptor */
#define TLS_CTL_MAGIC 0x4b544331u          /* "KTC1" */
enum { TLS_CTL_LINK = 1, TLS_CTL_DOWN = 2, TLS_CTL_LISTENER = 3 };
typedef struct {
  uint32_t magic, type;
  uint32_t epoch;                          /* the number of the link: 1, 2, 3 ...; LISTENER: its place in g_tls_listen_fd */
  uint32_t zero;
} tls_ctl_msg_t;
/* the memory; the bell that wakes kd-tls; the one that wakes karidns-tls; the channel for the clients' sockets; and for each transfer channel the bell that wakes its thread */
enum tls_link_fd { TLS_LINK_MEM = 0, TLS_LINK_BELL, TLS_LINK_PEER_BELL, TLS_LINK_CHAN, TLS_LINK_XBELL, TLS_LINK_FDS = TLS_LINK_XBELL + (int)TLS_XFER_CHANNELS };
#define TLS_OLD_LINKS 4                    /* of a karidns-tls that has ended, and a transfer thread still lets go of them (it may wait for the disk).  Another link is not taken beside so many */
/* What all of this takes in the Backend at most, with n transfer channels: a kqueue for each channel, and the links without their memory, whose descriptor is closed at once */
#define TLS_BACKEND_FDS(n) ((int)(n) + (TLS_OLD_LINKS + 1) * (TLS_LINK_XBELL - 1 + (int)(n)))
/* How many channels there can be when so many descriptors are left (< 0: any number) */
uint32_t tls_channels_for(long long left);
extern uint32_t g_tls_channels;            /* the zone transfers that can run over TLS at the same time: TLS_XFER_CHANNELS, or fewer.  Set by the manager before the fork */

/* Backend -> manager, on a pipe (a socket could carry a descriptor there).  The manager does not trust it */
enum { TLS_REQ_RELOAD = 1, TLS_REQ_BAD = 2, TLS_REQ_LISTENER = 3, TLS_REQ_OFF = 4 };      /* a: the number of the request; the certificates are to be loaded again.  a: the link, b: tls_broken_t;
                                            * karidns-tls is to be killed.  a: this listener has come.  Nobody serves the listeners: none is to be opened */
typedef struct { uint32_t type, a, b; } tls_req_msg_t;

extern int g_tls_listen_fd[KARIDNS_TLS_LISTEN_MAX];   /* the DNS-over-TLS listeners, in the order of server_config_t.tls_listen at the start; -1: none */
extern listen_addr_t g_tls_listen_addr[KARIDNS_TLS_LISTEN_MAX];      /* their addresses; set by the manager before the fork */
extern int g_tls_ctl_fd;                   /* from the manager: tls_ctl_msg_t; -1: no TLS listener */
extern int g_tls_req_fd;                   /* to the manager: tls_req_msg_t, a non-blocking pipe; -1: no TLS listener */
extern uint32_t g_tls_max_clients;         /* tls-clients of the start: the slots of the Backend, and the places of karidns-tls */
extern tls_shm_t *g_tls_shm;               /* NULL: no TLS listener, or g_tls_off */

/* restart-on-crash: UDP and TCP come back whatever becomes of DNS over TLS.  Set by the manager before the fork */
extern bool g_tls_may_miss;                /* this is such a start: the server runs without DNS over TLS when that cannot be had (a first start is refused) */
extern _Atomic bool g_tls_off;             /* so it is: until the next start */
extern _Atomic int g_tls_listen_closed;    /* listeners that could not be opened yet */
extern _Atomic int g_tls_transfers;        /* zone transfers over TLS that run now */
/* It cannot be had: logged, the listeners are closed (clients go elsewhere), and what this start owes is done.  In the Backend */
void tls_off(const char *why);

/* A link: its memory and its descriptors have one life.  Were a bell closed before the last user of the link has let go, its number could be another descriptor by the time he rings.  The users:
 * kd-tls while the link is the present one, and every transfer that was started on it */
typedef struct {
  _Atomic unsigned users;
  uint32_t epoch;
  tls_link_mem_t *mem;
  int fd[TLS_LINK_FDS];                    /* enum tls_link_fd; that of the memory is closed as soon as it is mapped (-1), and those of channels that there are not are -1 */
} tls_link_t;
/* The next message of the manager.  TLS_CTL_LINK: *l is the new link, with one user, the caller; TLS_CTL_DOWN: *epoch has ended; -1: there is no message.  0: a message was lost (no descriptor or
 * no memory is left, too many old links are, or it was none).  It may have been the link of the karidns-tls that runs, and none comes again before another one starts: the caller has to ask for that
 * (tls_link_bad()).  It is logged, and everything of it is closed */
int tls_link_recv(tls_link_t **l, uint32_t *epoch);      /* (TLS_CTL_LISTENER: g_tls_listen_fd[*epoch] is there now, and the manager has been told) */
/* One user more, and one less: the last one unmaps and closes */
tls_link_t *tls_link_get(tls_link_t *l);
void tls_link_put(tls_link_t *l);
/* The manager is told that link epoch is of no use, and why: it kills karidns-tls and starts another one, with a new link.  0: whatever link there is now, its number was lost with it.  Again every
 * second until it says that the link is gone: a full pipe loses the message */
void tls_link_bad(uint32_t epoch, tls_broken_t why);

/* A client of listener fd, its socket not blocking and closed on exec, and its address.  -1: errno */
int tls_accept(int fd, struct sockaddr_storage *peer, socklen_t *len);
/* The client's socket goes to karidns-tls (the caller closes its own descriptor).  false: errno; the channel is full, or karidns-tls is gone */
bool tls_pass_socket(int chan, const tls_open_msg_t *m, int fd);

/* The control thread.  The manager is asked to read the configuration file and load the certificates again.  The number of the request: karidns-tls says it of each connection whose handshake began with
 * these files or later ones.  Taken before the new configuration is in force (tls_ca_since()).  0: no TLS listener */
uint32_t tls_reload_request(void);
/* The same request once more, when it has no answer yet: it may have been lost.  Every second */
void tls_reload_again(void);
/* What came of the last request, waited for at most ms: how many tls statements were refused (0: none, or no TLS listener), -1: no word yet, -2: karidns-tls does not run */
int tls_reload_wait(int ms);
/* "tls.<name>=<n>" lines for karictl; without a TLS listener only tls.enabled=0.  queries: qe_tls_queries() */
size_t tls_format_stats(char *buf, size_t cap, uint64_t queries);

#endif /* DNS_TLS_LINK_H */
