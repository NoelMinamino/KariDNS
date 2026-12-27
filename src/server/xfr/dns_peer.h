#ifndef DNS_PEER_H
#define DNS_PEER_H

/*
 * dns_peer.h - the connections that this server opens to other name servers: to the primaries of its secondary zones, and to the targets of a NOTIFY over TCP (0.8 A3).
 *
 * peer_open() is the only function that opens one (tests/check_peer_open.pl).  How the peer is reached is a value that comes from the configuration with its address (peer_via_t): a copy that forgot it is PEER_UNSET,
 * and that is refused.  So clear text goes only where the configuration says so, never because something is missing.
 * Behind the connection may be a socket, or (`tls`) a channel to karidns-tls: only dns_peer.c knows.
 */

#include "dns_server_internal.h"

typedef struct peer_conn_s peer_conn_t;
typedef enum {
  PEER_OPENED = 0,
  PEER_UNREACHABLE,        /* no connection: refused, no answer, or its source address cannot be used */
  PEER_NO_RIGHTS,          /* the rights of the socket cannot be limited (logged) */
  PEER_NO_MEMORY,
  PEER_NO_WAY,             /* PEER_UNSET: a defect of the server */
  PEER_NO_TLS              /* `tls`: not possible in this version */
} peer_why_t;
const char *peer_why_text(peer_why_t why);

/* NULL: why says it.  Blocks for o->connect_timeout_ms at most (0: BROKER_CONNECT_TIMEOUT_MS) */
peer_conn_t *peer_open(const peer_via_t *via, const struct sockaddr_storage *to, const tcp_sockopts_t *o, peer_why_t *why);
void peer_close(peer_conn_t *c);
/* The longest wait of peer_read() for the next octets, and of peer_send() when both is true */
void peer_timeout(peer_conn_t *c, uint32_t secs, bool both);
/* msg: with its two octets of length in front (RFC 1035 4.2.2) */
bool peer_send(peer_conn_t *c, const uint8_t *msg, size_t len);
/* As read_dns_tcp_message() */
int peer_read(peer_conn_t *c, tcp_stream_ctx_t *ctx, uint8_t **msg, uint16_t *len);
enum { NOTIFY_TCP_OK = 0, NOTIFY_TCP_TIMEOUT, NOTIFY_TCP_IO, NOTIFY_TCP_CLOSED, NOTIFY_TCP_BAD_LENGTH };
int notify_tcp_roundtrip(int fd, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms);
/* As notify_tcp_roundtrip(): one message out and one back, in timeout_ms */
int peer_exchange(peer_conn_t *c, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms);
#ifdef KARIDNS_UNIT_TEST
peer_conn_t *peer_test_fd(int fd);         /* a connection of the calling thread on this socket (not closed by it) */
#endif

#endif /* DNS_PEER_H */
