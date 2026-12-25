#ifndef DAG_SEND_H
#define DAG_SEND_H

#include <stdbool.h>
#include <stddef.h>
#include <openssl/ssl.h>

/* Writing to a TCP or TLS connection, and the addresses of a host name: shared by dag_transport.c and dag_replay.c (which includes no dag_internal.h: both wrap the Winsock calls). */
bool tcp_send_all(int sock, const void *buf, size_t len);   /* every byte of buf, or false */
bool dag_send_joined(int sock, SSL *ssl, const void *head, size_t head_len, const void *body, size_t body_len);   /* both in one write (ssl NULL: plain TCP), or false */
void dag_tcp_nodelay(int sock);

struct addrinfo;
/* getaddrinfo() for a host name with the hints of dig (isc_getaddresses()): one family when -4 or -6 is given (family) or the host can use only one, else AI_ADDRCONFIG, so that a host
 * without an IPv6 address does not ask for AAAA, and does not wait for a resolver that is silent once more for it.  Every name that dag looks up itself goes through it. */
int dag_host_addresses(const char *name, const char *port, int family, struct addrinfo **res);

#endif
