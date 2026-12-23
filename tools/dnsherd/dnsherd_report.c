/* dnsherd: the counters of a run: added up, printed, sent and received */
#include "dnsherd.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* the counters by name: the message of an agent and the JSON report use the same ones */
static const struct { const char *name; size_t off; } FIELDS[] = {
#define X(n) { #n, offsetof(hd_counts_t, n) },
    HD_COUNTS(X)
#undef X
};
#define NFIELDS (sizeof FIELDS / sizeof FIELDS[0])
static uint64_t *field(hd_counts_t *c, size_t i) { return (uint64_t *)(void *)((char *)c + FIELDS[i].off); }
static uint64_t value(const hd_counts_t *c, size_t i) { return *(const uint64_t *)(const void *)((const char *)c + FIELDS[i].off); }

void hd_counts_add(hd_counts_t *d, const hd_counts_t *s) {
    for (size_t i = 0; i < NFIELDS; i++) *field(d, i) = dq_sat_add(*field(d, i), value(s, i));
    for (unsigned k = 0; k < HD_MAXSRV; k++) {
        d->srv[k].queries += s->srv[k].queries;
        d->srv[k].answers += s->srv[k].answers;
        d->srv[k].timeouts += s->srv[k].timeouts;
        d->srv[k].rtt_ns = dq_sat_add(d->srv[k].rtt_ns, s->srv[k].rtt_ns);
    }
}

void hd_report_merge(hd_report_t *d, const hd_report_t *s) {
    hd_counts_add(&d->c, &s->c);
    dq_hist_merge(&d->h, &s->h);
    if (s->run_s > d->run_s) d->run_s = s->run_s;
    d->clients += s->clients;
    d->forwarders += s->forwarders;
    d->threads += s->threads;
    d->senders += s->senders;
}

static double ratio(uint64_t a, uint64_t b) { return b ? (double)a / (double)b : 0.0; }
static double ms(uint64_t ns) { return (double)ns / 1e6; }

void hd_print_text(FILE *f, const hd_report_t *r) {
    const hd_counts_t *c = &r->c;
    const dq_hist_t *h = &r->h;
    uint64_t wire = c->udp + c->tcp, miss = c->ok + c->failed + c->abandoned, good = c->ok + c->hit + c->neg_hit;
#define P(label, ...) do { fprintf(f, "  %-24s", label); fprintf(f, __VA_ARGS__); fputc('\n', f); } while (0)
    fprintf(f, "dnsherd: %u clients (%u stubs, %u forwarders)", r->clients, r->clients - r->forwarders, r->forwarders);
    fprintf(f, r->senders > 1 ? ", %u threads on %u senders\n\n" : ", %u threads\n\n", r->threads, r->senders);
    P("Amplification:", "%.3f queries per lookup (%" PRIu64 " queries, %" PRIu64 " lookups)", ratio(wire, c->lookups), wire, c->lookups);
    if (r->forwarders) P("  without cache hits:", "%.3f", ratio(wire, miss));
    P("Lookups that succeeded:", "%" PRIu64 " (%.2f%%)", good, 100 * ratio(good, c->lookups));
    P("Lookups that failed:", "%" PRIu64 " (%.2f%%)", c->failed, 100 * ratio(c->failed, c->lookups));
    if (c->abandoned) P("Lookups cut off:", "%" PRIu64 " (the run was stopped)", c->abandoned);
    if (c->overrun) P("Lookups not started:", "%" PRIu64 " (--max-outstanding reached: this host fell behind)", c->overrun);
    P("Run time:", "%.3f s, %.1f lookups/s, %.1f queries/s", r->run_s, r->run_s > 0 ? (double)c->lookups / r->run_s : 0, r->run_s > 0 ? (double)wire / r->run_s : 0);
    if (h->count)
        P("Lookup latency (ms):", "avg %.3f, min %.3f, p50 %.3f, p90 %.3f, p99 %.3f, p99.9 %.3f, max %.3f", ms(h->sum_ns / h->count), ms(h->min_ns), ms(dq_hist_pct(h, 50)),
          ms(dq_hist_pct(h, 90)), ms(dq_hist_pct(h, 99)), ms(dq_hist_pct(h, 99.9)), ms(h->max_ns));
    if (r->forwarders) P("Cache:", "%" PRIu64 " hits, %" PRIu64 " negative hits, %" PRIu64 " misses", c->hit, c->neg_hit, miss);
    fprintf(f, "\n");
    P("Queries:", "%" PRIu64 " UDP, %" PRIu64 " TCP", c->udp, c->tcp);
    P("Answers:", "%" PRIu64 " (NOERROR %" PRIu64 ", NXDOMAIN %" PRIu64 ", SERVFAIL %" PRIu64 ", REFUSED %" PRIu64 ", other %" PRIu64 ")", c->answers, c->noerror, c->nxdomain,
      c->servfail, c->refused, c->other_rcode);
    P("Timeouts:", "%" PRIu64, c->timeouts);
    P("Retries:", "%" PRIu64, c->retries);
    P("Truncated, then TCP:", "%" PRIu64, c->truncated);
    P("EDNS fallbacks:", "%" PRIu64, c->edns_fallbacks);
    P("BADCOOKIE, redone:", "%" PRIu64, c->badcookies);
    if (c->net_errors) P("Refused or unreachable:", "%" PRIu64, c->net_errors);
    if (c->local_errors) P("Errors of this host:", "%" PRIu64 " (sockets, ports or buffers ran out: these say nothing about the server)", c->local_errors);
    if (c->stray) P("Stray answers:", "%" PRIu64 " (not to the query sent, or without the right cookie)", c->stray);
    if (c->malformed) P("Malformed answers:", "%" PRIu64, c->malformed);
    if (c->dead_marks) P("Servers given up:", "%" PRIu64 " times", c->dead_marks);
#undef P
    fprintf(f, "\n");
    uint64_t all = wire ? wire : 1;
    for (unsigned k = 0; k < r->nserver; k++)
        fprintf(f, "  Server %s: %" PRIu64 " queries (%.1f%%), %" PRIu64 " answers, %" PRIu64 " timeouts, avg %.3f ms\n", r->server[k], c->srv[k].queries,
                100 * ratio(c->srv[k].queries, all), c->srv[k].answers, c->srv[k].timeouts, c->srv[k].answers ? ms(c->srv[k].rtt_ns / c->srv[k].answers) : 0.0);
}

static void json_str(FILE *f, const char *s) {
    fputc('"', f);
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') fprintf(f, "\\%c", *s);
        else if ((unsigned char)*s < 0x20) fprintf(f, "\\u%04x", (unsigned)(unsigned char)*s);
        else fputc(*s, f);
    }
    fputc('"', f);
}

void hd_print_json(FILE *f, const hd_report_t *r) {
    const hd_counts_t *c = &r->c;
    const dq_hist_t *h = &r->h;
    uint64_t wire = c->udp + c->tcp, miss = c->ok + c->failed + c->abandoned, good = c->ok + c->hit + c->neg_hit;
    fprintf(f, "{\"tool\":\"dnsherd\",\"clients\":%u,\"forwarders\":%u,\"threads\":%u,\"senders\":%u,\"run_s\":%.6f", r->clients, r->forwarders, r->threads, r->senders, r->run_s);
    fprintf(f, ",\"amplification\":%.6f,\"amplification_misses\":%.6f,\"success_ratio\":%.6f", ratio(wire, c->lookups), ratio(wire, miss), ratio(good, c->lookups));
    fprintf(f, ",\"queries\":%" PRIu64 ",\"cache_misses\":%" PRIu64, wire, r->forwarders ? miss : 0);
    for (size_t i = 0; i < NFIELDS; i++) fprintf(f, ",\"%s\":%" PRIu64, FIELDS[i].name, value(c, i));
    fprintf(f, ",\"latency_s\":{");
    if (h->count)
        fprintf(f, "\"avg\":%.9f,\"min\":%.9f,\"p50\":%.9f,\"p90\":%.9f,\"p99\":%.9f,\"p999\":%.9f,\"max\":%.9f", (double)h->sum_ns / (double)h->count / 1e9, (double)h->min_ns / 1e9,
                (double)dq_hist_pct(h, 50) / 1e9, (double)dq_hist_pct(h, 90) / 1e9, (double)dq_hist_pct(h, 99) / 1e9, (double)dq_hist_pct(h, 99.9) / 1e9, (double)h->max_ns / 1e9);
    fprintf(f, "},\"servers\":[");
    for (unsigned k = 0; k < r->nserver; k++) {
        fprintf(f, "%s{\"server\":", k ? "," : "");
        json_str(f, r->server[k]);
        fprintf(f, ",\"queries\":%" PRIu64 ",\"answers\":%" PRIu64 ",\"timeouts\":%" PRIu64 ",\"rtt_avg_s\":%.9f}", c->srv[k].queries, c->srv[k].answers, c->srv[k].timeouts,
                c->srv[k].answers ? (double)c->srv[k].rtt_ns / (double)c->srv[k].answers / 1e9 : 0.0);
    }
    fprintf(f, "]}\n");
}

void hd_print_interval(FILE *f, double t, double dt, const dq_livesum_t *now, const dq_livesum_t *last) {
    dq_hist_t d;   /* the lookups of this interval alone */
    dq_hist_init(&d);
    d.min_ns = 0;
    d.max_ns = UINT64_MAX;
    for (size_t i = 0; i < DQ_HBUCKETS; i++) {
        d.b[i] = now->hist->b[i] > last->hist->b[i] ? now->hist->b[i] - last->hist->b[i] : 0;
        d.count += d.b[i];
    }
    uint64_t lk = now->sent - last->sent, w = now->wire - last->wire;
    fprintf(f, "[Interval] t=%.1fs lookups=%" PRIu64 " ok=%" PRIu64 " failed=%" PRIu64 " queries=%" PRIu64 " amplification=%.3f lookups/s=%.1f p50=%.3fms p90=%.3fms p99=%.3fms\n", t,
            lk, now->done - last->done, now->lost - last->lost, w, ratio(w, lk), dt > 0 ? (double)lk / dt : 0.0, ms(dq_hist_pct(&d, 50)), ms(dq_hist_pct(&d, 90)), ms(dq_hist_pct(&d, 99)));
    fflush(f);
}

/* ---------------------------------------------------------------- as a message */
int hd_result_put(dq_msgb_t *b, const hd_report_t *r) {
    char k[32];
    for (size_t i = 0; i < NFIELDS; i++) dq_msgb_u64(b, FIELDS[i].name, value(&r->c, i));
    for (unsigned i = 0; i < r->nserver; i++) {
        snprintf(k, sizeof k, "s%u_queries", i); dq_msgb_u64(b, k, r->c.srv[i].queries);
        snprintf(k, sizeof k, "s%u_answers", i); dq_msgb_u64(b, k, r->c.srv[i].answers);
        snprintf(k, sizeof k, "s%u_timeouts", i); dq_msgb_u64(b, k, r->c.srv[i].timeouts);
        snprintf(k, sizeof k, "s%u_rtt", i); dq_msgb_u64(b, k, r->c.srv[i].rtt_ns);
    }
    dq_msgb_u64(b, "run_ns", (uint64_t)(r->run_s * 1e9));
    dq_msgb_u64(b, "clients", r->clients);
    dq_msgb_u64(b, "forwarders", r->forwarders);
    dq_msgb_u64(b, "threads", r->threads);
    dq_msgb_u64(b, "hsum", r->h.sum_ns);
    dq_msgb_u64(b, "hmin", r->h.count ? r->h.min_ns : 0);
    dq_msgb_u64(b, "hmax", r->h.max_ns);
    dq_msgb_hist(b, "hb", &r->h);
    return b->ovf ? -1 : 0;
}

static bool msg_u32_max1m(const dq_msg_t *m, const char *k, unsigned *out) {
    uint64_t v;
    if (!dq_msg_u64(m, k, &v) || v > 1000000) return false;
    *out = (unsigned)v;
    return true;
}

int hd_result_get(const dq_msg_t *m, unsigned nserver, hd_report_t *r, char *err, size_t errlen) {
    char k[32];
    uint64_t run_ns, hsum, hmin, hmax;
    memset(r, 0, sizeof *r);
    dq_hist_init(&r->h);
    bool ok = true;
    for (size_t i = 0; i < NFIELDS; i++) ok = ok && dq_msg_u64(m, FIELDS[i].name, field(&r->c, i));
    for (unsigned i = 0; i < nserver; i++) {
        snprintf(k, sizeof k, "s%u_queries", i); ok = ok && dq_msg_u64(m, k, &r->c.srv[i].queries);
        snprintf(k, sizeof k, "s%u_answers", i); ok = ok && dq_msg_u64(m, k, &r->c.srv[i].answers);
        snprintf(k, sizeof k, "s%u_timeouts", i); ok = ok && dq_msg_u64(m, k, &r->c.srv[i].timeouts);
        snprintf(k, sizeof k, "s%u_rtt", i); ok = ok && dq_msg_sum(m, k, &r->c.srv[i].rtt_ns);
    }
    const char *hb = dq_msg_get(m, "hb");
    ok = ok && dq_msg_u64(m, "run_ns", &run_ns) && msg_u32_max1m(m, "clients", &r->clients) && msg_u32_max1m(m, "forwarders", &r->forwarders) && msg_u32_max1m(m, "threads", &r->threads) &&
         dq_msg_sum(m, "hsum", &hsum) && dq_msg_sum(m, "hmin", &hmin) && dq_msg_sum(m, "hmax", &hmax) && hb;
    if (!ok) { snprintf(err, errlen, "a result field is missing or not a number"); return -1; }
    if (!dq_hist_decode(&r->h, hb)) { snprintf(err, errlen, "bad histogram"); return -1; }
    const hd_counts_t *c = &r->c;
    if (c->ok + c->failed + c->abandoned + c->hit + c->neg_hit != c->lookups || r->h.count != c->ok || c->answers > c->udp + c->tcp || r->forwarders > r->clients || hmin > hmax) {
        snprintf(err, errlen, "the counts of a result do not add up");
        return -1;
    }
    r->h.sum_ns = hsum;
    r->h.min_ns = r->h.count ? hmin : UINT64_MAX;
    r->h.max_ns = hmax;
    r->run_s = (double)run_ns / 1e9;
    r->nserver = nserver;
    r->senders = 1;
    return 0;
}
