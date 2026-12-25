/* dnsswarm: which sockets are ready: kqueue (FreeBSD, macOS), epoll (Linux), poll / WSAPoll (elsewhere, and with -DSW_LOOP_POLL) */
#ifndef DNSSWARM_LOOP_H
#define DNSSWARM_LOOP_H

#include "dq_plat.h"

typedef struct sw_loop sw_loop_t;
typedef struct { uint32_t id; } sw_ev_t;   /* what sw_loop_add() was given; the socket can be read, or written, or has failed: a call on it says which */

extern const char *const sw_loop_name;
sw_loop_t *sw_loop_new(void);              /* NULL = failed */
void sw_loop_free(sw_loop_t *l);
/* waits for the socket to be readable (write false) or writable.  The low 16 bits of the id are the caller's slot, the rest is its
 * own: no two sockets of the set have the same slot.  0 = ok */
int sw_loop_add(sw_loop_t *l, dq_sock_t s, bool write, uint32_t id);
int sw_loop_to_read(sw_loop_t *l, dq_sock_t s, uint32_t id);    /* a socket added for writing: wait for it to be readable from now on */
void sw_loop_close(sw_loop_t *l, dq_sock_t s, uint32_t id);     /* out of the set, and closed */
/* up to max events within wait_us (0: only look); the count, 0 also after a signal */
int sw_loop_wait(sw_loop_t *l, sw_ev_t *ev, int max, uint64_t wait_us);

#endif
