#ifndef DNS_PEER_H
#define DNS_PEER_H

/*
 * dns_peer.h - the connections that this server opens to other name servers: to the primaries of its secondary zones, and to the targets of a NOTIFY over TCP (0.8 A3).
 *
 * peer_open() is the only function that opens one (tests/check_peer_open.pl).  How the peer is reached is a value that comes from the configuration with its address (peer_via_t): a copy that forgot it is PEER_UNSET,
 * and that is refused.  So clear text goes only where the configuration says so, never because something is missing.
 * Behind the connection may be a socket, or (`tls`) a place of karidns-tls (dns_tls_peer.h): only dns_peer.c knows.
 *
 * With `tls` the value names a tls statement and nothing else.  What is checked about the peer comes from that statement in the configuration in force when the connection is made, so no copy of an older
 * one can weaken it, and a name that is gone is refused.  When karidns-tls does not run, or cannot do what the statement says, there is no connection; never one in clear text.
 */

#include "dns_server_internal.h"

typedef struct peer_conn_s peer_conn_t;
typedef enum {
  PEER_OPENED = 0,
  PEER_UNREACHABLE,        /* no connection: refused, no answer, or its source address cannot be used */
  PEER_NO_RIGHTS,          /* the rights of the socket cannot be limited (logged) */
  PEER_NO_MEMORY,
  PEER_NO_WAY,             /* PEER_UNSET: a defect of the server */
  PEER_LATER,              /* `tls`: karidns-tls does not run at the moment, or all of its places are in use: nothing was tried, ask again soon */
  PEER_NO_TLS              /* `tls`: the peer was refused, or there is no way to it with TLS.  text says why */
} peer_why_t;
const char *peer_why_text(peer_why_t why);
typedef struct {
  peer_why_t why;
  const char *text;        /* a constant */
  int tls;                 /* PEER_NO_TLS: a tls_end_why_t or one beside it (dns_tls_peer.h); 0: the reason is in this server */
  uint64_t note;           /* the number that belongs to it */
} peer_fail_t;
/* For whom: the places of karidns-tls are shared out by that */
typedef enum { PEER_FOR_TRANSFER = 0, PEER_FOR_NOTIFY, PEER_FOR_NOTIFY_KNOWN } peer_for_t;

/* The number of the configuration in force.  What was copied from an older one (address, `tls`, key) is not used for a new connection or a NOTIFY any more: the peer may have got a `tls` meanwhile */
uint64_t peer_conf_gen(void);
/* Can a transfer over TLS (else: a NOTIFY) not even begin now, because karidns-tls does not run, or (transfers) has no place?  Whoever has something else to do does that first: a try would take its share of
 * serial-query-rate or notify-rate for nothing.  Without a karidns-tls for peers at all: false, the try fails at once and says why */
bool peer_tls_waits(bool transfer);
/* NULL: *no says why.  Blocks for o->connect_timeout_ms at most (0: BROKER_CONNECT_TIMEOUT_MS), and with `tls` for the handshake too: TLS_PEER_UP_MS at most, and for a NOTIFY both together
 * for no longer than connect_timeout_ms (notify-tcp-timeout is the time of the whole attempt.  named 9.20.31 gives up a target that says nothing to its ClientHello after 30 s) */
peer_conn_t *peer_open(const peer_via_t *via, const struct sockaddr_storage *to, const tcp_sockopts_t *o, peer_for_t who, peer_fail_t *no);
/* Nothing more is read or sent: with `tls` the place is free again (somebody may wait for it), and peer_close() still has to come.  Once or not at all */
void peer_done(peer_conn_t *c);
void peer_close(peer_conn_t *c);
/* Why peer_read() or peer_send() gave nothing, when that is a matter of TLS: a constant text; NULL: it is not (closed, reset, a time limit).  Until peer_close() */
const char *peer_end_text(const peer_conn_t *c);
/* ... it was karidns-tls that has ended: no fault of the peer */
bool peer_lost_link(const peer_conn_t *c);
/* How the peer was reached, for a line of the log: "" (clear text), or " over TLS (tls 'x', verified: primary.example.test)", "(tls 'x', verified: 192.0.2.1)", "(tls 'x', not verified)".  It is what
 * karidns-tls says that it checked, not what the configuration wants.  Until peer_close().  *check (or NULL): TLS_CHECK_*, 0 for clear text */
#define PEER_OVER_MAX 400
const char *peer_over(const peer_conn_t *c, uint8_t *check);
/* TLS_CHECK_* in words */
const char *peer_check_text(uint8_t check);
/* A primary (else: a NOTIFY target) that TLS has refused, or that refuses us: (xfr.tls), one line a minute for each peer, tls statement and reason, with the number of times.  at: "192.0.2.1 port 853";
 * no: the reason (tls, note: 0 when there is only a text) */
void peer_tls_refused(bool primary, const char *zone, const char *at, const char *profile, const peer_fail_t *no);
/* The longest wait of peer_read() for the next octets, and of peer_send() when both is true */
void peer_timeout(peer_conn_t *c, uint32_t secs, bool both);
/* msg: with its two octets of length in front (RFC 1035 4.2.2) */
bool peer_send(peer_conn_t *c, const uint8_t *msg, size_t len);
/* As read_dns_tcp_message(): 1, 0: the time is up, -1 */
int peer_read(peer_conn_t *c, tcp_stream_ctx_t *ctx, uint8_t **msg, uint16_t *len);
enum { NOTIFY_TCP_OK = 0, NOTIFY_TCP_TIMEOUT, NOTIFY_TCP_IO, NOTIFY_TCP_CLOSED, NOTIFY_TCP_BAD_LENGTH };
int notify_tcp_roundtrip(int fd, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms);
/* As notify_tcp_roundtrip(): one message out and one back, in timeout_ms.  When peer_end_text() has something to say then, that is the reason */
int peer_exchange(peer_conn_t *c, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms);
#ifdef KARIDNS_UNIT_TEST
peer_conn_t *peer_test_fd(int fd);         /* a connection of the calling thread on this socket (not closed by it) */
#endif

#endif /* DNS_PEER_H */
