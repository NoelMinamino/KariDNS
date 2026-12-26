#ifndef DAG_SEND_H
#define DAG_SEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <openssl/ssl.h>

/* Writing to a TCP or TLS connection, and the addresses of a host name: shared by dag_transport.c and dag_replay.c (which includes no dag_internal.h: both wrap the Winsock calls). */
bool tcp_send_all(int sock, const void *buf, size_t len);   /* every byte of buf, or false */
bool dag_send_joined(int sock, SSL *ssl, const void *head, size_t head_len, const void *body, size_t body_len);   /* both in one write (ssl NULL: plain TCP), or false */
void dag_tcp_nodelay(int sock);

/* Time limits that hold however the octets come.  `end` is a time of dag_now_ms() (a clock that does not step). */
int64_t dag_now_ms(void);
/* Is there something to read (to_write: room to write), or an error that the call will name, before `end`?  If not, the socket error is that of a receive that timed out */
bool dag_sock_ready_before(int sock, bool to_write, int64_t end);
/* One SSL_connect(), SSL_read() or SSL_write() (buf and n of the last two) that ends by `end`: what the call returns; <= 0 when it failed or the time ran out, and SSL_get_error()
 * and the socket error then say which (a timeout: SSL_ERROR_WANT_READ or _WRITE).  The socket is non-blocking for the call only: on a blocking one SSL_read() waits inside for a
 * whole TLS record, and SO_RCVTIMEO starts again with every part of it that comes */
typedef enum { DAG_TLS_CONNECT, DAG_TLS_READ, DAG_TLS_WRITE } dag_tls_op_t;
int dag_tls_io(SSL *ssl, dag_tls_op_t op, void *buf, int n, int64_t end);
/* dag_send_joined() with a time limit for the writes of TLS (end 0: none, as dag_send_joined()) */
bool dag_send_joined_until(int sock, SSL *ssl, const void *head, size_t head_len, const void *body, size_t body_len, int64_t end);

struct addrinfo;
/* getaddrinfo() for a host name with the hints of dig (isc_getaddresses()): one family when -4 or -6 is given (family) or the host can use only one, else AI_ADDRCONFIG, so that a host
 * without an IPv6 address does not ask for AAAA, and does not wait for a resolver that is silent once more for it.  Every name that dag looks up itself goes through it. */
int dag_host_addresses(const char *name, const char *port, int family, struct addrinfo **res);

#endif
