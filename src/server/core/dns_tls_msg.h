#ifndef DNS_TLS_MSG_H
#define DNS_TLS_MSG_H

/*
 * dns_tls_msg.h - DNS over TLS in the Backend (0.8 A3): one thread, kd-tls, accepts the clients of the `listen-on ... tls` listeners, hands their sockets to karidns-tls, and answers the DNS
 * messages that come back over the link (dns_tls_conn.h), with the same function as plain TCP (dns_msg_serve.h).  Without a TLS listener it does not exist.
 *
 * Nobody waits here for one client or one zone.  A query for a zone that is not in memory is put aside, with a copy of its message, until the zone is there or its time is up; one for a
 * forward or program zone goes to the asynchronous threads, whose answer comes back over tls_late_give().  Meanwhile the other queries go on, also those of the same connection: each is
 * answered when it is ready (RFC 7858 3.3, RFC 7766 7).
 */

#include <stddef.h>
#include <stdint.h>
#include "dns_server_internal.h"
#include "dns_tls_conn.h"

/* The thread; arg: its worker_ctx_t, which is the one behind those of the workers.  At its start it adds one to g_bound_workers, and to g_worker_start_failures when it cannot run */
void *tls_thread_func(void *arg);

/* A query that an asynchronous thread answers: made when it is queued, so that its end needs no memory */
typedef struct tls_late {
  struct tls_late *next;
  tls_query_t q;
  uint8_t *msg;                            /* the answer (malloc()), NULL: there is none */
  size_t len;
} tls_late_t;
/* From the asynchronous thread, once for every query it was given: the answer is copied, late belongs to kd-tls again.  msg NULL: nothing is answered (no memory for the copy is the same) */
void tls_late_give(tls_late_t *late, const uint8_t *msg, size_t len);

#endif /* DNS_TLS_MSG_H */
