/* the bytes of a DNS TCP stream cut into messages (RFC 1035 4.2.2: a message is a two-octet length and that many octets).  Feed what recv() gave (space / commit),
 * take the complete messages (next).  A message shorter than a DNS header (12 octets, 0 included) is returned as it is: the caller counts it malformed and
 * goes on, the framing is not lost.  The buffer never holds more than one message and a read: at most 2 + 65535 + DQ_TCP_READ octets. */
#ifndef DQ_TCP_RX_H
#define DQ_TCP_RX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DQ_TCP_READ 4096
typedef struct { uint8_t *buf; size_t len, cap, pos; } dq_tcp_rx_t;
void dq_tcp_rx_init(dq_tcp_rx_t *r);
void dq_tcp_rx_free(dq_tcp_rx_t *r);
uint8_t *dq_tcp_rx_space(dq_tcp_rx_t *r, size_t *avail);   /* where the next read goes (at least DQ_TCP_READ octets), NULL when out of memory; makes the message returned by the last next() invalid */
void dq_tcp_rx_commit(dq_tcp_rx_t *r, size_t n);
int dq_tcp_rx_next(dq_tcp_rx_t *r, const uint8_t **msg, size_t *mlen);   /* 1 = a message (valid until space()), 0 = not complete yet */
bool dq_tcp_rx_partial(const dq_tcp_rx_t *r);              /* octets of an unfinished message are held */

#endif
