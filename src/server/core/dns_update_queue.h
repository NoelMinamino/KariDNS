#ifndef DNS_UPDATE_QUEUE_H
#define DNS_UPDATE_QUEUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include "dns_server_internal.h"

/* 0.8: dynamic updates out of the threads that answer queries.  An UPDATE builds the whole next version of its zone (a second for some hundred thousand records), and nobody may wait for that but
 * its own client.  The thread that read it runs every check (update_who(), dns_dynamic_update.h); one that may be done gets a place here, and a thread of this queue (kd-upd) checks it
 * again with the configuration in force, does it, and gives the answer back.
 * - The updates of a zone are done in the order they came, one at a time; those of different zones beside each other, one on each thread.
 * - Fixed places, nothing is allocated for an update over UDP and TCP (hard rule 1); over TLS a tls_late_t for each, and the message when it is longer than a datagram (4 of a connection at most, UPDATES_CONN).  options { update-quota } says how many updates may wait or run; one more is dropped, counted and logged, as by BIND 9.20.  0 is
 *   no limit there, and here the number of places, as any larger number is.
 * - One that has waited UPDATE_QUEUE_WAIT_MS for its turn is not done (SERVFAIL): its client gave up long ago. */
#define UPDATE_PLACES 1000                 /* (5 MB of address space; memory is touched as far as places were in use) */
#define UPDATE_OWN_MAX BUFFER_SIZE         /* the longest datagram that is read */
#define UPDATE_QUEUE_WAIT_MS 120000

typedef struct update_place update_place_t;
struct update_place {
  update_place_t *next;                    /* the free places, or those that wait, oldest first */
  uint32_t zone;                           /* the hash of the zone's name: two zones with one hash (or one name in two views) take turns, which does no harm */
  int64_t since_ms;                        /* dns_mono_ms() and time() when it came: the wait, and the clock its signature is held against */
  time_t at;
  int64_t aside_until;                     /* dns_mono_ms(): a reload had the zone, it is not tried again before */
  /* set by the thread that read the message; msg and peer stay valid until the answer */
  const uint8_t *msg;
  size_t len;
  const msg_peer_t *peer;
  bool has_edns, dnssec_ok;                /* (for the response log) */
  /* Called on the queue's thread, once for each update, outside of any read section.  The answer is behind sizeof(udp_ipc_t) octets of full.  len <= 0: none (as process_dns_query() returns it).
   * keep: the connection stays open */
  void (*answer)(update_place_t *p, uint8_t *full, int len, bool keep);
  /* plain TCP (dns_server_core.c) */
  tcp_stream_ctx_t *tcp;
  int tcp_w;                               /* the worker the connection goes back to */
  uint32_t tcp_limit_ms;                   /* tcp-idle-timeout of its worker */
  /* UDP (dns_server_core.c): the answer is a frame on the queue udp_fd of worker udp_w to router udp_f */
  bool udp;
  int udp_fd, udp_f, udp_w;
  size_t udp_frame;                        /* its length, set by the queue's thread; 0: nothing is sent (the rate limit) */
  udp_ipc_t udp_ipc;                       /* the header of the request */
  /* DNS over TLS (dns_tls_msg.c): the answer goes back over tls_late_give() */
  struct tls_late *tls;
  bool pad;                                /* the request had the padding option */
  uint8_t *large;                          /* the message, when it is longer than own_msg (malloc(): 4 of a connection at most) */
  /* UDP and TLS: copies, since nothing of the request stays where it was read */
  msg_peer_t own_peer;
  uint8_t own_msg[UPDATE_OWN_MAX];         /* (the last one: not cleared for each update) */
};

/* n threads (1 to UPDATE_THREADS_MAX), once, at the start of the Backend.  false: no memory or no thread */
bool update_queue_start(int n);
/* A place for an UPDATE of the zone qname that has passed the checks, to be filled in and queued by the same thread, which is in a read section.  NULL: the quota is used up, the update is dropped
 * (counted and logged) */
update_place_t *update_place(const char *qname, const char *client_ip, int client_port);
/* The place, and what it points to, is not the caller's any more */
void update_queue(update_place_t *p);
/* It is not used after all */
void update_place_back(update_place_t *p);

typedef struct {
  uint32_t waiting, running;
  uint64_t done, dropped, expired;         /* since the start: done (whatever the RCODE), dropped past the quota, answered SERVFAIL because it waited too long */
} update_queue_stats_t;
void update_queue_stats(update_queue_stats_t *s);

#ifdef KARIDNS_UNIT_TEST
void update_queue_stop(void);              /* what waits is done first; the threads are gone and the queue is as before its start */
#endif

#endif /* DNS_UPDATE_QUEUE_H */
