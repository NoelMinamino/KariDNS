#ifndef DNS_CTRL_SUP_H
#define DNS_CTRL_SUP_H

/*
 * dns_ctrl_sup.h - the manager's side of the remote control channel (0.8 B1, docs/kdctl1-spec.md 14): karidns-ctrl and karidns-ctrl-tx, a pair of dns_child_sup.h.
 *
 * The manager owns the UDP sockets (it keeps them while the two processes are down, so a scan does not see a restart), the admin socket for `karictl remote`, and what the
 * configuration says.  Each start gets new pipes: the records to the helper, its answers to FLUSH, one for the configuration sets to each of the two, and the six between
 * karidns-ctrl and the Backend, which gets its ends as soon as the programs run.  Neither program can send on a unix socket (the rule of dns_child_sup.h).  The Backend has nothing
 * else of this than what is in dns_ctrl_link.h.
 *
 * The servers whose feeds are taken (replicate) have a UDP socket each, which the manager connects.  karidns-ctrl gets them over a one-way socket pair, also while it runs: a reload that
 * adds one, and a host whose own address has changed, need no new karidns-ctrl.
 */

#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include "ctl_kca.h"
#include "ctl_txrec.h"
#include "dns_child_sup.h"
#include "dns_config_parser.h"

typedef struct {
  int fd;                                  /* the manager's end of the configuration pipe, -1: no program */
  uint8_t out[CTL_SET_MAX];                /* the set that is being written: the rest of it goes before the next one */
  size_t len, at;
  bool due;                                /* the present set is to be sent ... */
  int64_t due_ms;                          /* ... not before this */
} ctrl_feed_t;

typedef struct {
  listen_addr_t to;
  uint8_t from[16];                        /* the address of this host that the socket sends from */
  int fd;                                  /* -1: there is no way to it now; tried again */
  bool gone, due;                          /* no feed names it any more; karidns-ctrl has to hear of it */
} ctrl_up_t;
#define CTRL_UPS_MAX (2 * KARIDNS_UPSTREAM_ADDRS_MAX)      /* (a reload can change all of them before karidns-ctrl has heard of those that are gone) */

typedef struct {
  child_group_t g;                         /* registered by the caller of ctrl_sup_setup() */
  child_prog_t prog[2];                    /* karidns-ctrl, karidns-ctrl-tx */
  run_identity_t id;                       /* of karidns-ctrl; the other one changes its user itself */
  program_guard_who_t who[2];
  program_guard_live_t live;               /* who the server and the database loader run as */
  bool restarted, not_root;
  bool no_users;                           /* a server that was started again after a crash, and user or tx-user cannot be used: every start of the pair looks at them again */
  int nsock;
  listen_addr_t addr[KARIDNS_CTRL_LISTEN_MAX];
  int udp[KARIDNS_CTRL_LISTEN_MAX];        /* -1: it could not be bound yet (after a restart of the server) */
  int admin_fd;
  int req_fd;                              /* the Backend's word that it has a new configuration; -1: it has closed it */
  int link_fd;                             /* to the Backend: ctrl_link_msg_t, one way; -1: it could not be made (only after a restart of the server) */
  /* the pipes of a start: rec[0] and flushed[1] are for the helper, ask[0], answer[1], want[0], zones[1], got[0] and need[1] for the Backend; ups[1]: the socket on which karidns-ctrl gets those of up[] */
  struct { int set[2], rec[2], flushed[2], ask[2], answer[2], want[2], zones[2], got[2], need[2], ups[2]; } start;
  ctrl_up_t up[CTRL_UPS_MAX];
  int nup, up_fd;                          /* up_fd: the manager's end of ups, -1: no program */
  int64_t up_look_ms;                      /* when the host's way to them is looked at next */
  ctrl_feed_t feed[2];
  ctl_set_t set;                           /* what is in force */
  child_reread_t reread;
  char name[CTL_NAME_LEN];                 /* of this server, for the eyes of its peers */
  char state_dir[KARIDNS_DB_PATH_MAX + 1], admin_socket[104], config_path[PATH_MAX], users[520], fixed[2 * PATH_MAX + 700];      /* users and fixed: what takes a restart, as texts to compare */
} ctrl_sup_t;

/* Fills s; its group is then registered (child_sup_register(&s->g)) and everything else is called through it */
void ctrl_sup_setup(ctrl_sup_t *s);

#endif /* DNS_CTRL_SUP_H */
