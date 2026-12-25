#ifndef KARICTL_REMOTE_H
#define KARICTL_REMOTE_H

/*
 * karictl_remote.h - `karictl remote ...`: who may control this server from afar (0.8 B1, docs/kdctl1-spec.md 9 and 10).  It speaks with karidns-ctrl on the admin socket
 * (src/lib/dns_ctrl_admin.h), never with the Backend, and needs no secret: the socket lets root in and nobody else.
 */

#include <stdio.h>

void karictl_remote_usage(FILE *fp);
/* argv: what follows "remote".  The exit status: 0 done, 1 not done, 2 usage or no connection */
int karictl_remote(const char *socket_path, int timeout_s, int argc, char **argv);

#endif
