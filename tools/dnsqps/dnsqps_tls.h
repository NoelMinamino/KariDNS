/* dnsqps: the TLS of DNS over TLS (RFC 7858), under the connections of dnsqps_tcp.c.  No OpenSSL type is seen outside dnsqps_tls.c, and nothing here blocks:
 * a call that cannot go on says what it waits for, and the caller polls the socket.
 * A dq_tls_t (the settings, the trust anchors and the saved sessions) belongs to one worker and is used by its thread only: no lock, and no session of one
 * worker is seen by another. */
#ifndef DNSQPS_TLS_H
#define DNSQPS_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include "dq_plat.h"
#include "dnsqps.h"

typedef struct dq_tls dq_tls_t;     /* of a worker */
typedef struct dq_tlsc dq_tlsc_t;   /* of a connection */

enum {
    DQ_TLS_CLOSED = 0,       /* the peer closed (close_notify, or a bare FIN: the length of a DNS message shows a cut one) */
    DQ_TLS_WANT_READ = -1,
    DQ_TLS_WANT_WRITE = -2,
    DQ_TLS_RESET = -3,       /* the socket failed (RST) */
    DQ_TLS_ERR = -4          /* a TLS error: an alert, a bad record, a certificate that is refused */
};

/* nchan: the connections of the worker (how many TLS 1.3 tickets are kept follows from it); NULL and err when an option cannot be used (--tls-ca) */
dq_tls_t *dq_tls_new(const dq_cfg_t *c, unsigned nchan, char *err, size_t errlen);
void dq_tls_free(dq_tls_t *t);
const char *dq_tls_errstr(const dq_tls_t *t);   /* why the last handshake, read or write failed ("" = none has) */

/* a TLS client on the connected non-blocking socket s (which stays the caller's), with a saved session when there is one and resumption is on; NULL = it cannot be set up (out of memory) */
dq_tlsc_t *dq_tls_start(dq_tls_t *t, dq_sock_t s);
int dq_tls_handshake(dq_tlsc_t *c);                        /* one step: 1 = finished, else one of the values above (CLOSED: the peer went away in it) */
bool dq_tls_resumed(const dq_tlsc_t *c);
int dq_tls_read(dq_tlsc_t *c, void *buf, size_t n);        /* octets (> 0), or one of the values above.  WANT_READ may come with octets left in the socket: a call reads it a few times at most */
int dq_tls_write(dq_tlsc_t *c, const void *buf, size_t n); /* after a WANT_* the same octets are given again (the buffer may have moved, more may follow) */
bool dq_tls_pending(const dq_tlsc_t *c);                   /* octets were taken from the socket and not read yet: poll() does not know of them */
void dq_tls_describe(const dq_tlsc_t *c, char *buf, size_t n);   /* version, cipher suite, key exchange, ALPN, what was verified */
bool dq_tls_end(dq_tlsc_t *c);                             /* close_notify when the connection was sound, then freed (NULL: nothing); true = it was sent, and the peer will send its own */

#endif
