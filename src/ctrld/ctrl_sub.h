#ifndef CTRL_SUB_H
#define CTRL_SUB_H

/*
 * ctrl_sub.h - the zones that this server takes from the feeds of others, in `karidns-ctrl serve`: the end of KCA1 (docs/kdctl1-spec.md 14.11) that fetches what the server names, and the
 * peer of 13.5 that asks the upstreams for it.
 *
 * What comes from an upstream is hostile until its id was computed: a manifest and a bucket are given to the server when they have the id that was asked for, and the octets of a zone go to the
 * server with the id that the upstream gives for it, which the server computes itself.  What is held of an object is a chunk (a bucket is held whole, at most 1 MiB).  Nothing here deletes
 * anything, and nothing here knows what the server has.
 *
 * Nothing here takes long: one turn of the loop unpacks and hashes about 1 MiB at most.  No kqueue here, and nothing is logged: ctrl_serve.c does both.
 */

#include <stdbool.h>
#include <stdint.h>

#include "ctl_hs.h"
#include "ctl_kca.h"

typedef struct ctrl_subs ctrl_subs_t;

/* Before the sandbox: opens servers/ and seq/ below the state directory `dir`, which are made if they are not there.  in, out: the pipes, ups: the socket pair on which the manager hands over
 * the sockets.  watch: a socket has come, and ctrl_subs_dgram() wants to hear when it can be read.  NULL: no memory */
ctrl_subs_t *ctrl_subs_open(ctl_crypto_t *c, int dir, int in, int out, int ups, void (*watch)(void *arg, int fd), void *arg);
/* Every session ends, and the upstreams are told */
void ctrl_subs_free(ctrl_subs_t *s);
/* the pipe has something */
void ctrl_subs_read(ctrl_subs_t *s);
/* ... and so has the socket pair.  false: the manager has gone, or what it says cannot be understood */
bool ctrl_subs_sockets(ctrl_subs_t *s, ctl_now_t now);
/* A descriptor can be read.  false: it is none of the sockets to the upstreams */
bool ctrl_subs_dgram(ctrl_subs_t *s, int fd, ctl_now_t now);
/* Once in a turn: goes on with what is under way.  When the next call is due */
uint64_t ctrl_subs_turn(ctrl_subs_t *s, ctl_now_t now);
/* a part of a frame waits: a turn is wanted when the pipe has room */
bool ctrl_subs_waiting(const ctrl_subs_t *s);
/* The connection has ended, and does not come back; *why: how the server broke the rules, or NULL */
bool ctrl_subs_over(const ctrl_subs_t *s, const char **why);
/* ... without a HELLO: this server takes no zones from others, and that is no reason for this process to end (14.11) */
bool ctrl_subs_unused(const ctrl_subs_t *s);

#endif
