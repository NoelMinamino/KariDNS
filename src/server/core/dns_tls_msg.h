#ifndef DNS_TLS_MSG_H
#define DNS_TLS_MSG_H

/*
 * dns_tls_msg.h - DNS over TLS in the Backend (0.8 A3): one thread, kd-tls, accepts the clients of the `listen-on ... tls` listeners, hands their sockets to karidns-tls, and answers the DNS
 * messages that come back over the link (dns_tls_conn.h), with the same function as plain TCP (dns_msg_serve.h).  Without a TLS listener it does not exist.
 *
 * Nobody waits here for one client or one zone.  A query for a zone that is not in memory is put aside, with a copy of its message, until the zone is there or its time is up; one for a
 * forward or program zone goes to the asynchronous threads, whose answer comes back over tls_late_give().  Meanwhile the other queries go on, also those of the same connection: each is
 * answered when it is ready (RFC 7858 3.3, RFC 7766 7).
 *
 * A dynamic update builds the whole next version of its zone, so an asynchronous thread does it as well.  This thread looks first whether the client may (TSIG, zone, allow-query, allow-update or
 * update-policy): nobody else gets a place.  Then they wait for their turn, UPDATES_MAX in all and UPDATES_CONN of a connection: one runs at a time over all connections, in the order in which
 * they came.  All of it is checked again when it runs, with the configuration in force then, but the time of the signature is compared with the time it came.  One that waits longer than
 * UPDATE_WAIT_MS, or that finds no place, is answered SERVFAIL and not done.  A query behind an update on the same connection can be answered before it, and from the zone as it was: so does BIND
 * (RFC 7766 7; RFC 2136 5 leaves the order to the client, who waits for the answer).
 *
 * A zone transfer (RFC 9103) has a thread of its own, as over plain TCP (axfr_worker_thread()), and its messages go to karidns-tls through a channel of their own (dns_tls_xfer.h): neither a large
 * zone, nor a page of it that has to come from the disk, nor a client that reads slowly holds up anything else, on the same connection or on another.  TLS_XFER_CHANNELS run at the same time, or fewer when the
 * limit on open files leaves no room (g_tls_channels).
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
  bool update;                             /* the update that was running */
} tls_late_t;
/* From the asynchronous thread, once for every query it was given: the answer is copied, late belongs to kd-tls again.  msg NULL: nothing is answered (no memory for the copy is the same) */
void tls_late_give(tls_late_t *late, const uint8_t *msg, size_t len);

#endif /* DNS_TLS_MSG_H */
