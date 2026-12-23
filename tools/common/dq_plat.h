/* the platform glue of the client tools: the clock, a sleep, the CPUs, the descriptor limit, sockets on POSIX and Winsock */
#ifndef DQ_PLAT_H
#define DQ_PLAT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET dq_sock_t;
#define DQ_BADSOCK INVALID_SOCKET
#else
#include <sys/socket.h>
#include <netinet/in.h>
typedef int dq_sock_t;
#define DQ_BADSOCK (-1)
#endif

int dq_net_init(void);                   /* Windows: WSAStartup(), for a program that does not call it itself; nothing else here needs it */
uint64_t dq_now_ns(void);                /* a clock that only goes forward */
void dq_sleep_us(unsigned us);
unsigned dq_ncpus(void);
/* how many file descriptors the process may open (the soft limit, raised to the hard one when it can be): 1 << 20 at most; Windows: a fixed 16384 */
unsigned dq_fd_limit(void);
int dq_pin_thread(unsigned nth);   /* the nth CPU of the allowed set; 0 = pinned, -1 = not possible here */

int dq_sock_nonblock(dq_sock_t s);       /* 0 = the socket no longer blocks */
void dq_sock_close(dq_sock_t s);
/* what the last failed socket call of this thread said */
bool dq_sock_would_block(void);          /* nothing to do now: wait and call again */
bool dq_sock_in_progress(void);          /* connect(): on its way */
int dq_sock_errno(void);                 /* its code: errno, or WSAGetLastError() on Windows, where a socket call does not set errno */
bool dq_sock_local_trouble(int e);         /* such a code of a socket(), bind(), connect() or send(): this host's trouble (ports, buffers, a filter), not the server's */
/* the source ports of new connections to one address and port: how many the kernel hands out, and for how long a connection that this side has closed keeps its own (TIME_WAIT);
 * false = not known here, or there is no such wait (FreeBSD 14 to its own addresses) */
bool dq_port_room(const struct sockaddr_storage *dst, unsigned *ports, double *wait_s);
const char *dq_sock_strerror(int e, char *buf, size_t n);   /* the text of such a code; buf may be used for it */

#endif
