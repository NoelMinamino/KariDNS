/* dnsherd: the cache of one forwarder.  It keeps what a forwarder must know to answer or not to ask, not the records: names, types and times.  No I/O; the
 * time is the caller's. */
#ifndef DNSHERD_CACHE_H
#define DNSHERD_CACHE_H

#include "dnsherd_msg.h"

typedef struct hd_cache hd_cache_t;
enum { HD_MISS = 0, HD_HIT, HD_HIT_NXDOMAIN, HD_HIT_NODATA };

/* at most max entries (one per RRset, alias or negative answer); the least recently used one goes first.  NULL = out of memory */
hd_cache_t *hd_cache_new(unsigned max);
void hd_cache_free(hd_cache_t *c);
/* the name is any case; a chain of aliases is followed */
int hd_cache_get(hd_cache_t *c, uint64_t now_ns, const uint8_t *name, size_t nlen, uint16_t qtype, bool dobit);
/* keeps an answer (hd_resp_answer): the TTLs from now on; a TTL of 0 is not kept.  When memory runs out the entry is not kept */
void hd_cache_put(hd_cache_t *c, uint64_t now_ns, const hd_ans_t *a, uint16_t qtype, bool dobit);
unsigned hd_cache_count(const hd_cache_t *c);

#endif
