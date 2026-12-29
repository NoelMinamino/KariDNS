#ifndef CTRL_UP_H
#define CTRL_UP_H

/*
 * ctrl_up.h - the connections of `karidns-ctrl serve` to the servers that this one takes zones from (docs/kdctl1-spec.md 7.1, 10, 14.11).  One for each address and profile.
 *
 * What `karidns-ctrl call` does and waits for is done here in steps, because the same thread answers the peers of this server: nothing here waits, for the network, the lock of 7.1
 * or anything else.  The key and the profiles are those of `karidns-ctrl enroll`, in the state directory, and are read again for every handshake: a server can be enrolled, or its
 * key changed, while this process runs.
 *
 * A session is replaced by a new one before it is too old (6.4), or when the other side has become silent.  The old one goes on until the new one can be used.
 */

#include "ctrl_client.h"

typedef struct ctrl_up ctrl_up_t;

typedef struct {
    ctl_crypto_t *c;
    int dir, servers, seq;                       /* the state directory, and two that are in it (ctrl_client.h); -1: they cannot be used, and why: */
    char bad[200];
    uint64_t step;                               /* of the clock */
    /* The session of u ends now, whatever the reason, or another one takes its place: everything that is under way on ctrl_up_conn(u) has to be let go of */
    void (*ended)(void *arg, ctrl_up_t *u);
    void *arg;
} ctrl_ups_t;

/* Before the sandbox: opens the directories below the state directory `dir`, which are made if they are not there, and limits them to what is needed.  When that fails there is no
 * connection to any server, and ctrl_up_why() says why: what else this process does goes on */
void ctrl_ups_open(ctrl_ups_t *e, ctl_crypto_t *c, int dir);
void ctrl_ups_close(ctrl_ups_t *e);

/* NULL: no memory.  It has no socket yet.  e stays the caller's */
ctrl_up_t *ctrl_up_new(const ctrl_ups_t *e, const char *profile, const ctl_addr_t *addr);
/* The other side is told, if there is a session.  ended() is not called */
void ctrl_up_free(ctrl_up_t *u, uint64_t mono);
/* profile NULL: any */
bool ctrl_up_is(const ctrl_up_t *u, const char *profile, const ctl_addr_t *addr);

/* The socket that is connected to its address, -1: there is none (any more).  It belongs to the caller.  A session does not go over to another socket: the address of this host has changed */
void ctrl_up_socket(ctrl_up_t *u, int fd, uint64_t mono);
/* What has come on it.  Everything that is not for this connection is dropped */
void ctrl_up_datagram(ctrl_up_t *u, ctl_now_t now, const uint8_t *d, size_t len);
/* Once in a turn, before anything is done with ctrl_up_conn(): what time brings, and the next step of a handshake */
void ctrl_up_turn(ctrl_up_t *u, ctl_now_t now);
/* ... and after it: sends what waits.  When the next turn is due */
uint64_t ctrl_up_flush(ctrl_up_t *u, uint64_t mono);

/* The streams of the session; NULL: there is none that can be used */
ctl_conn_t *ctrl_up_conn(ctrl_up_t *u);
/* There is one, and the other side has not been silent for 10 s where it should have said something */
bool ctrl_up_alive(const ctrl_up_t *u, uint64_t mono);
/* Why there is no session, for the administrator: printable ASCII, at most 200 characters; "": there has been no trouble */
const char *ctrl_up_why(const ctrl_up_t *u);

#endif
