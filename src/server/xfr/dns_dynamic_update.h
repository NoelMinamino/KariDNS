#ifndef DNS_DYNAMIC_UPDATE_H
#define DNS_DYNAMIC_UPDATE_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <sys/socket.h>
#include <time.h>
#include "dns_server_internal.h"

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

/* The calling thread changes no zone: an UPDATE that has passed every check is answered SERVFAIL and counted in *refused.  For the thread of DNS over TLS (dns_tls_msg.c), which every
 * connection waits for: an UPDATE builds the whole next version of its zone */
void update_never_here(_Atomic uint64_t *refused);

#endif /* DNS_DYNAMIC_UPDATE_H */
