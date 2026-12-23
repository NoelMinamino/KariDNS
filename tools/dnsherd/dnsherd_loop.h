/* dnsherd: which sockets are ready: kqueue (FreeBSD, macOS), epoll (Linux), poll / WSAPoll (elsewhere, and with -DHD_LOOP_POLL) */
#ifndef DNSHERD_LOOP_H
#define DNSHERD_LOOP_H

#include "dq_plat.h"

typedef struct hd_loop hd_loop_t;
typedef struct { uint32_t id; } hd_ev_t;   /* what hd_loop_add() was given; the socket can be read, or written, or has failed: a call on it says which */

extern const char *const hd_loop_name;
hd_loop_t *hd_loop_new(void);              /* NULL = failed */
void hd_loop_free(hd_loop_t *l);
/* waits for the socket to be readable (write false) or writable.  The low 16 bits of the id are the caller's slot, the rest is its
 * own: no two sockets of the set have the same slot.  0 = ok */
int hd_loop_add(hd_loop_t *l, dq_sock_t s, bool write, uint32_t id);
int hd_loop_to_read(hd_loop_t *l, dq_sock_t s, uint32_t id);    /* a socket added for writing: wait for it to be readable from now on */
void hd_loop_close(hd_loop_t *l, dq_sock_t s, uint32_t id);     /* out of the set, and closed */
/* up to max events within wait_us (0: only look); the count, 0 also after a signal */
int hd_loop_wait(hd_loop_t *l, hd_ev_t *ev, int max, uint64_t wait_us);

#endif
