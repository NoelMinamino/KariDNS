/* the latency histogram of the client tools (dnsqps, dnsswarm): 16 steps per power of two, values from 0 ns up; the buckets are the same everywhere, so
 * the histograms of several threads or hosts add up exactly */
#ifndef DQ_HIST_H
#define DQ_HIST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DQ_HBUCKETS  976

typedef struct {
    uint64_t b[DQ_HBUCKETS];
    uint64_t count, sum_ns, min_ns, max_ns;
} dq_hist_t;

void dq_hist_init(dq_hist_t *h);
void dq_hist_add(dq_hist_t *h, uint64_t ns);
void dq_hist_merge(dq_hist_t *d, const dq_hist_t *s);
/* a + b, UINT64_MAX when it does not fit: the sums of ns and octets of several senders (tools#1) */
uint64_t dq_sat_add(uint64_t a, uint64_t b);
uint64_t dq_hist_pct(const dq_hist_t *h, double p);   /* the upper edge of the bucket the percentile falls in */
size_t dq_hist_bucket(uint64_t ns);
uint64_t dq_hist_bucket_hi(size_t idx);
/* the buckets as "i:n,i:n" (the length, (size_t)-1 when cap is too small) and back; decode needs a dq_hist_init()ed histogram and sets b[] and count (sum and extremes are the caller's) */
size_t dq_hist_encode(const dq_hist_t *h, char *out, size_t cap);
bool dq_hist_decode(dq_hist_t *h, const char *s);

#endif
