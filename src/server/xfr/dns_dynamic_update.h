#ifndef DNS_DYNAMIC_UPDATE_H
#define DNS_DYNAMIC_UPDATE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>
#include <time.h>
#include "dns_server_internal.h"
#include "dns_update_apply.h"

uint32_t bump_soa_serial_in_arena(zone_arena_t *arena, const char *zone_name);
/* The serial an UPDATE gives a zone (serial-update-method, BIND dns_update_soaserial()); method is SUM_* (dns_config_parser.h), now the clock */
uint32_t update_next_serial(uint32_t serial, int method, time_t now);
uint32_t bump_soa_serial_method(zone_arena_t *arena, const char *zone_name, int method, time_t now);
/* every apex SOA RR of the zone gets this serial (karictl rollback); false: no SOA, or out of memory */
bool set_soa_serial_in_arena(zone_arena_t *arena, const char *zone_name, uint32_t serial);
int handle_dynamic_update(const uint8_t *req, size_t req_len,
                          zone_db_entry_t *entry,
                          const char *client_ip,
                          const char *matched_key_name);

/* 0.8: who does an UPDATE that has passed every check (TSIG, zone, allow-query, allow-update or update-policy).  It builds the whole next version of its zone, and the threads that answer queries
 * have others who wait for them; another thread does it then, and checks it all again.  A setting of the calling thread:
 * UPDATE_HERE         this thread (the threads of dns_update_queue.h, and every thread that does not say otherwise)
 * UPDATE_HANDED_OVER  the workers and the thread of DNS over TLS: process_dns_query*() returns DNS_UPDATE_PASSED, nothing is written
 * UPDATE_REFUSED      it is answered SERVFAIL, and update_passed() says so once: an update that has waited too long for its turn, and one over TLS whose connection has too many that wait (dns_tls_msg.c) */
typedef enum { UPDATE_HERE = 0, UPDATE_HANDED_OVER, UPDATE_REFUSED } update_who_t;
void update_who(update_who_t who);
#define DNS_UPDATE_PASSED (-4)             /* (beside DNS_NR_DROP, dns_query_engine.h) */
#define DNS_UPDATE_NO_ZONE (-5)            /* process_dns_update_again() */

/* update_policy_prescan() (dns_update_apply.h) with the version of the zone that is served; in a read section.  And the line of the log about an UPDATE that is refused */
int update_prescan(const uint8_t *req, size_t req_len, zone_db_entry_t *entry, const update_policy_t *pol, const char *signer, update_result_t *res);
void update_log_failure(const zone_db_entry_t *entry, const char *client_ip, int rcode, const update_result_t *res);
bool update_is_not_here(void);             /* not UPDATE_HERE */
bool update_is_handed_over(void);
bool update_passed(void);
/* 0.8: the configuration by which this thread judges the update it does next.  update_again() says, once, that it was not done: another text is in force by the time the zone is free (UPDATE_AGAIN: it is
 * judged anew), or a reload has the zone (UPDATE_ASIDE: later) */
typedef enum { UPDATE_DONE = 0, UPDATE_AGAIN, UPDATE_ASIDE } update_again_t;
void update_judged_by(const server_config_t *cfg);
update_again_t update_again(void);
bool update_zone_is_held(const zone_db_entry_t *entry);
#define DNS_UPDATE_HELD (-6)               /* process_dns_update_again(): UPDATE_ASIDE */

#endif /* DNS_DYNAMIC_UPDATE_H */
