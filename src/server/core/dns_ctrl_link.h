#ifndef DNS_CTRL_LINK_H
#define DNS_CTRL_LINK_H

/*
 * dns_ctrl_link.h - what the Backend has of the remote control channel (0.8 B1): the end of one pipe that was made before the forks, on which it says "I have taken a new
 * configuration".  It says a number and no values: the manager reads the file itself (dns_ctrl_sup.c), so a Backend that has been taken over cannot widen allow-from.
 */

#include <stdint.h>
#include <unistd.h>

extern int g_ctrl_reload_fd;               /* non-blocking, CAP_WRITE; -1: no remote-control block at the start */

static inline void ctrl_reload_say(void) {
  static uint32_t seq;
  if (g_ctrl_reload_fd < 0) return;
  seq++;
  (void)!write(g_ctrl_reload_fd, &seq, sizeof(seq));   /* (whole or not at all; a full pipe: requests wait there already, and all of them are one reload) */
}

#endif /* DNS_CTRL_LINK_H */
