#ifndef DAG_SEND_H
#define DAG_SEND_H

#include <stdbool.h>
#include <stddef.h>
#include <openssl/ssl.h>

/* Writing to a TCP or TLS connection: shared by dag_transport.c and dag_replay.c (which includes no dag_internal.h: both wrap the Winsock calls). */
bool tcp_send_all(int sock, const void *buf, size_t len);   /* every byte of buf, or false */
bool dag_send_joined(int sock, SSL *ssl, const void *head, size_t head_len, const void *body, size_t body_len);   /* both in one write (ssl NULL: plain TCP), or false */
void dag_tcp_nodelay(int sock);

#endif
