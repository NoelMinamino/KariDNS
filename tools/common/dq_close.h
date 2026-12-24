/* the end of a TLS connection that this side ends, for the client tools (dnsqps, dag).
 * Our close_notify is answered by the server with its own (RFC 8446 6.1).  If the socket is closed by then, the kernel answers that data with a reset, one for every connection;
 * and FreeBSD sends about 200 resets a second at most, for the whole host (net.inet.icmp.icmplim).  Without its reset the server's end stays in LAST_ACK, and a new connection
 * that gets the same source port hangs for 1 s, 3 s or longer: the old end answers its SYN.  So only our direction is closed (a FIN, as from close()), and the socket is kept until
 * many others have ended, or the end of the program: the kernel takes the close_notify and the FIN of the server, nothing has to be read or waited for in between.
 * A dq_closing_t belongs to one thread. */
#ifndef DQ_CLOSE_H
#define DQ_CLOSE_H

#include "dq_plat.h"

typedef struct {
    dq_sock_t *s;               /* a ring of room sockets, the oldest at head */
    unsigned room, keep;        /* keep: with so many of them (room at most) the oldest is closed before one is added */
    unsigned head, n;
} dq_closing_t;

void dq_closing_init(dq_closing_t *c, dq_sock_t *mem, unsigned room);   /* mem: room sockets, the caller's */
void dq_closing_add(dq_closing_t *c, dq_sock_t s);                      /* the close_notify is out: closes our direction and keeps the socket (without room it is closed) */
/* waits until the server has closed every kept connection, at most until the time until_ns (dq_now_ns(); 0 = no wait), then closes them all.  A server that never closes, or never
 * stops sending, costs that time once, not for each connection */
void dq_closing_end(dq_closing_t *c, uint64_t until_ns);

#endif
