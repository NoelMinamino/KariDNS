#ifndef DNS_TLS_SUP_H
#define DNS_TLS_SUP_H

/*
 * dns_tls_sup.h - DNS over TLS in the server (0.8 A3): the manager's side of karidns-tls, a helper program of dns_child_sup.h.
 *
 * Every start gets a link of its own (tls_ring.h): shared memory, two bells and the channel for the clients' sockets.  All of it is made here, karidns-tls inherits its part, and the Backend's
 * comes over the pair that was made at the start of the server (dns_tls_link.h tls_ctl_msg_t).  One that breaks the rules of the link is killed when the Backend says so.
 *
 * The manager opens the listeners (`listen-on ... tls`) for the Backend, starts karidns-tls when there is one and only then, gives it the certificate and key files (opened
 * here, read there: no process of karidns reads a TLS key), and starts it again when it ends.  The Backend's side is dns_tls_link.h.  After a reload it asks for the
 * certificates to be loaded again, and the manager reads the configuration file itself, at most once a second whatever the Backend sends: a path never comes from the Backend.
 * While a listener has no certificate (karidns-tls was started and its files are no good) the manager hands over its files again every minute.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include "dns_child_sup.h"
#include "dns_config_parser.h"
#include "dns_tls_link.h"
#include "tls_msg.h"

typedef struct {
  tls_ctx_msg_t m;                         /* as it is sent; m.listeners: the listeners that use it */
  char file[3][KARIDNS_DB_PATH_MAX + 1];   /* cert-file, key-file, ca-file ("" = none) */
} tls_sup_profile_t;

typedef struct {
  child_group_t g;                         /* registered by the caller of tls_sup_setup() */
  child_prog_t prog;                       /* (not a constant: the limit on descriptors follows tls-clients) */
  int nlisten;
  const server_config_t *start_cfg;        /* that of the start, for listeners_open(): gone after ops->open() */
  int bufs[2];                             /* its tcp-receive-buffer and tcp-send-buffer, for a listener that is opened later */
  bool restarted;                          /* restart-on-crash: a listener that cannot be opened is no reason not to start */
  uint32_t closed;                         /* those (bits): tried again every closed_every_ms until the Backend has them */
  int64_t closed_ms;
  int closed_every_ms;                     /* TLS_SUP_CLOSED_MS (a test: less) */
  listen_addr_t addr[KARIDNS_TLS_LISTEN_MAX];
  int shm_fd;
  int req_fd;                              /* what the Backend asks for (tls_req_msg_t): a pipe; -1: it has closed it */
  int be_fd;                               /* to the Backend: the links (tls_ctl_msg_t) */
  uint32_t epoch;                          /* the number of the last link */
  uint32_t down_owed;                      /* the end of this link has not been said yet (0: nothing is owed) */
  struct {                                 /* the link of a start, until both sides have it */
    int mem, bell_b, bell_t;               /* bell_b wakes the Backend, bell_t karidns-tls */
    int chan[2];                           /* 0: the Backend's end */
    int xbell[TLS_XFER_CHANNELS];          /* each wakes the thread of a transfer channel */
  } link;
  int ctl_fd;                              /* to the running karidns-tls */
  int ctl_theirs;                          /* its end, until it has it */
  tls_sup_profile_t *prof;                 /* KARIDNS_TLS_PROFILES_MAX */
  int nprof;
  uint32_t idle_ms, initial_ms, handshake_ms;      /* the time limits of a connection (cfg_tls_idle_ms() ...) */
  uint32_t share;                          /* tls-handshake-share */
  uint32_t bad_why;                        /* tls_broken_t: the running karidns-tls was killed for this (0: it was not) */
  unsigned max_clients;
  char config_path[PATH_MAX];
  child_reread_t reread;                   /* the reloads the Backend asks for */
  uint32_t down;                           /* listeners without a certificate, as logged */
  int64_t down_ms;                         /* when that was looked at last */
  int64_t retry_ms;                        /* when files were handed over last */
  bool again;                              /* not all of them could be: once more, with these arguments of send_profiles() */
  uint32_t again_listeners, again_refused;
  int retry_every_ms;                      /* TLS_SUP_RETRY_MS (a test: less) */
} tls_sup_t;

/* Fills s; its group is then registered (child_sup_register(&s->g)) and everything else is called through it */
void tls_sup_setup(tls_sup_t *s);
/* After the group: what init() and open() made is freed */
void tls_sup_free(tls_sup_t *s);

#endif /* DNS_TLS_SUP_H */
