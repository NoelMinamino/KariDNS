/* the latency histogram of the client tools: 16 steps per power of two, about 6 % wide (dq_hist.h) */
#include "dq_hist.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

void dq_hist_init(dq_hist_t *h) {
    memset(h, 0, sizeof *h);
    h->min_ns = UINT64_MAX;
}

size_t dq_hist_bucket(uint64_t ns) {
    if (ns < 16) return (size_t)ns;
    unsigned msb = 63u - (unsigned)__builtin_clzll(ns);
    return (size_t)(msb - 3) * 16 + (size_t)((ns >> (msb - 4)) & 15);
}

uint64_t dq_hist_bucket_hi(size_t idx) {
    if (idx < 16) return idx;
    unsigned msb = (unsigned)(idx / 16) + 3, sub = (unsigned)(idx % 16);
    uint64_t lo = (uint64_t)(16 + sub) << (msb - 4);
    return lo + ((uint64_t)1 << (msb - 4)) - 1;
}

void dq_hist_add(dq_hist_t *h, uint64_t ns) {
    h->b[dq_hist_bucket(ns)]++;
    h->count++;
    h->sum_ns += ns;
    if (ns < h->min_ns) h->min_ns = ns;
    if (ns > h->max_ns) h->max_ns = ns;
}

uint64_t dq_sat_add(uint64_t a, uint64_t b) { return a > UINT64_MAX - b ? UINT64_MAX : a + b; }

void dq_hist_merge(dq_hist_t *d, const dq_hist_t *s) {
    for (size_t i = 0; i < DQ_HBUCKETS; i++) d->b[i] += s->b[i];
    d->count += s->count;
    d->sum_ns = dq_sat_add(d->sum_ns, s->sum_ns);
    if (s->min_ns < d->min_ns) d->min_ns = s->min_ns;
    if (s->max_ns > d->max_ns) d->max_ns = s->max_ns;
}

uint64_t dq_hist_pct(const dq_hist_t *h, double p) {
    if (h->count == 0) return 0;
    double want = (double)h->count * p / 100.0;
    uint64_t target = (uint64_t)want;
    if ((double)target < want) target++;
    if (target < 1) target = 1;
    uint64_t cum = 0;
    for (size_t i = 0; i < DQ_HBUCKETS; i++) {
        cum += h->b[i];
        if (cum >= target) {
            uint64_t hi = dq_hist_bucket_hi(i);
            if (hi > h->max_ns) hi = h->max_ns;
            if (hi < h->min_ns) hi = h->min_ns;
            return hi;
        }
    }
    return h->max_ns;
}

/* ---------------------------------------------------------------- the histogram as text (the result of an agent) */
size_t dq_hist_encode(const dq_hist_t *h, char *out, size_t cap) {
    size_t n = 0;
    if (cap) out[0] = 0;
    for (size_t i = 0; i < DQ_HBUCKETS; i++) {
        if (!h->b[i]) continue;
        int w = snprintf(out + n, cap - n, "%s%zu:%" PRIu64, n ? "," : "", i, h->b[i]);
        if (w < 0 || (size_t)w >= cap - n) return (size_t)-1;
        n += (size_t)w;
    }
    return n;
}

static const char *num_u64(const char *s, uint64_t *v) {   /* decimal digits only; NULL on a bad number or an overflow */
    if (*s < '0' || *s > '9') return NULL;
    uint64_t x = 0;
    for (; *s >= '0' && *s <= '9'; s++) {
        if (x > (UINT64_MAX - (uint64_t)(*s - '0')) / 10) return NULL;
        x = x * 10 + (uint64_t)(*s - '0');
    }
    *v = x;
    return s;
}

/* the inverse; false on anything but "i:n,i:n" with i < DQ_HBUCKETS in rising order, or when the counts add up to more than a count of 2^62 */
bool dq_hist_decode(dq_hist_t *h, const char *s) {
    uint64_t total = 0;
    long last = -1;
    while (*s) {
        uint64_t i, n;
        s = num_u64(s, &i);
        if (!s || *s != ':' || i >= DQ_HBUCKETS || (long)i <= last) return false;
        s = num_u64(s + 1, &n);
        if (!s || n == 0 || n > ((uint64_t)1 << 62) || total + n > ((uint64_t)1 << 62)) return false;
        h->b[i] = n;
        total += n;
        last = (long)i;
        if (*s == ',') { s++; if (!*s) return false; }
        else if (*s) return false;
    }
    h->count = total;
    return true;
}
