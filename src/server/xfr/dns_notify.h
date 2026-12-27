#ifndef DNS_NOTIFY_H
#define DNS_NOTIFY_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <time.h>
#include "dns_server_internal.h"

/* 送信する NOTIFY (RFC 1996)。send_notify_to_all() / notify_retransmit_due() / notify_handle_response() は
 * 応答待ちの表を持つ制御スレッドだけが呼ぶ。他のスレッドは notify_request_send() で制御スレッドに頼む。 */
void send_notify_to_all(zone_db_entry_t *entry);
void notify_request_send(zone_db_entry_t *entry);
/* the same within a second, for thousands of zones that change at a time: the control thread looks for the marks once a second, and not after each */
void notify_request_soon(zone_db_entry_t *entry);
void notify_request_db(zone_db_entry_t *entry);      /* a new version from the database was installed (the ingest thread and its builders) */
/* D1a step 7: the NOTIFY messages of a zone whose data is out of memory (el: its directory element; view_name: the view of the directory).  Control thread only. */
void notify_send_nonresident(const zdir_elem_t *el, const char *view_name);
/* 0.7 L3, L4: a NOTIFY that needs a zone of the store that is not in memory yet (a name server's address is in it, or the zone itself was detached after its NOTIFY was queued) is sent at once to the addresses
 * that are known, the zone is asked for in the background, and the NOTIFY is made again a little later for the addresses that were missing: the control thread only, in a small table that keeps, for each
 * such zone, the destinations done in this round and the tries used (200 ms apart five times, then a second apart, 12 tries in all).  notify_wait_add(): false = do not wait (no room, or the tries are used
 * up: the NOTIFY goes with what is known); notify_wait_pop(): the next one that is due (it stays in the table until notify_wait_drop(), or a notify_wait_add() that refuses; the next look of the zone goes
 * on with its round); notify_wait_drop(): done with it.  A look of a zone that was not popped (another change, karictl notify) starts a round of its own. */
bool notify_wait_add(const char *view, const char *zone);
bool notify_wait_room(void);                 /* there are places left for zones that must be brought into memory first */
void notify_wait_drop(const char *view, const char *zone);
bool notify_wait_pop(char *view, size_t vcap, char *zone, size_t zcap);
#ifdef KARIDNS_UNIT_TEST
int notify_wait_count(bool make_due);
int notify_wait_done(const char *view, const char *zone, int *tries);       /* the destinations done in the zone's round (-1: no wait) and the tries used */
#endif
void notify_retransmit_due(time_t now);
void notify_tcp_reload(bool (*again)(const char *view, const char *zone));      /* the control thread, after a reload: what waits for TCP is made again; again(): sends the NOTIFYs of the zone, false: it cannot be looked at now */
bool notify_room(time_t now);                /* the NOTIFYs of one more zone may go out now (notify-rate, the table of pending ones) */
uint32_t notify_rate_now(void);              /* the notify-rate of the last NOTIFY */
void notify_handle_response(const uint8_t *msg, size_t len, const struct sockaddr *from);
/* Review of 2026-12-11, R2-9: the NOTIFY messages in the table of pending ones (sent, or held by notify-rate, and not answered or given up yet).  Written by the
 * control thread only; a UDP worker reads it (one atomic load) and drops an answer to a NOTIFY (QR=1, opcode 4) while it is 0 instead of handing it to the
 * control thread: nothing could match it (notify_handle_response() matches the ID, the QNAME and the source against the table, RFC 1996 §3.6). */
extern _Atomic int g_notify_pending_count;

/* NOTIFY over TCP (`tcp-only yes` in a `server` statement, and the retry after the UDP attempts; BIND 9.20 notify_send_toaddr() /
 * notify_done()): the exchange runs in a thread of its own over a connection of the connect broker.  notify_tcp_roundtrip() is the exchange on
 * a connected socket (RFC 1035 §4.2.2: a two-octet length before each message): it sends msg and reads the one message that answers it into
 * resp (at least a DNS header, at most cap octets) within timeout_ms.  notify_tcp_in_flight() is the number of threads running. */
enum { NOTIFY_TCP_OK = 0, NOTIFY_TCP_TIMEOUT, NOTIFY_TCP_IO, NOTIFY_TCP_CLOSED, NOTIFY_TCP_BAD_LENGTH };
int notify_tcp_roundtrip(int fd, const uint8_t *msg, size_t len, uint8_t *resp, size_t cap, size_t *resp_len, int timeout_ms);
int notify_tcp_in_flight(void);

#endif /* DNS_NOTIFY_H */
