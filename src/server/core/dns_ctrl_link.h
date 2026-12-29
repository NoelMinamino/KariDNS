#ifndef DNS_CTRL_LINK_H
#define DNS_CTRL_LINK_H

/*
 * dns_ctrl_link.h - what the Backend has of the remote control channel (0.8 B1), both made before the forks:
 *   - the end of a pipe, on which it says "I have taken a new configuration".  It says a number and no values: the manager reads the file itself (dns_ctrl_sup.c), so a Backend that
 *     has been taken over cannot widen allow-from;
 *   - the receiving end of a one-way socket pair, on which the manager hands over the six pipes to every karidns-ctrl that it starts: two for its requests (dns_ctrl_wire.c), two for
 *     the zones of the feeds (dns_repl_pub.c), two for the zones that come from other servers.
 */

#include <stdint.h>
#include <unistd.h>

extern int g_ctrl_reload_fd;               /* non-blocking, CAP_WRITE; -1: no remote-control block at the start */

/* manager -> Backend (SOCK_DGRAM): karidns-ctrl was started.  With CTRL_LINK_FDS descriptors, in the order of ctrl_link_fd_t, which replace the ones before */
#define CTRL_LINK_MAGIC 0x4b434c31u        /* "KCL1" */
typedef struct {
  uint32_t magic, start;                   /* start: 1, 2, 3 ... */
} ctrl_link_msg_t;
typedef enum { CTRL_LINK_IN = 0, CTRL_LINK_OUT, CTRL_LINK_FEED_IN, CTRL_LINK_FEED_OUT, CTRL_LINK_SUB_IN, CTRL_LINK_SUB_OUT, CTRL_LINK_FDS } ctrl_link_fd_t;      /* each pair: what karidns-ctrl says (CAP_READ, CAP_EVENT), what it hears (CAP_WRITE, CAP_EVENT) */
extern int g_ctrl_link_fd;                 /* CAP_READ, CAP_EVENT; -1: no remote-control block at the start */

static inline void ctrl_reload_say(void) {
  static uint32_t seq;
  if (g_ctrl_reload_fd < 0) return;
  seq++;
  (void)!write(g_ctrl_reload_fd, &seq, sizeof(seq));   /* (whole or not at all; a full pipe: requests wait there already, and all of them are one reload) */
}

#endif /* DNS_CTRL_LINK_H */
