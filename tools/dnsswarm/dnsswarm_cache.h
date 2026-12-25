/* dnsswarm: the cache of one forwarder.  It keeps what a forwarder must know to answer or not to ask, not the records: names, types and times.  No I/O; the
 * time is the caller's. */
#ifndef DNSSWARM_CACHE_H
#define DNSSWARM_CACHE_H

#include "dnsswarm_msg.h"

typedef struct sw_cache sw_cache_t;
enum { SW_MISS = 0, SW_HIT, SW_HIT_NXDOMAIN, SW_HIT_NODATA };

/* at most max entries (one per RRset, alias or negative answer); the least recently used one goes first.  NULL = out of memory */
sw_cache_t *sw_cache_new(unsigned max);
void sw_cache_free(sw_cache_t *c);
/* the name is any case; a chain of aliases is followed */
int sw_cache_get(sw_cache_t *c, uint64_t now_ns, const uint8_t *name, size_t nlen, uint16_t qtype, bool dobit);
/* keeps an answer (sw_resp_answer): the TTLs from now on; a TTL of 0 is not kept.  When memory runs out the entry is not kept */
void sw_cache_put(sw_cache_t *c, uint64_t now_ns, const sw_ans_t *a, uint16_t qtype, bool dobit);
unsigned sw_cache_count(const sw_cache_t *c);

#endif
