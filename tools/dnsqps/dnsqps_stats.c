/* dnsqps: the counters, the latency histogram (16 steps per power of two, about 6 % wide), the text and JSON reports. */
#include "dnsqps.h"
#include "dns_json.h"
#include <string.h>
#include <inttypes.h>

uint64_t dq_chan_room(dq_chan_t *ch, uint64_t want) {
    if (ch->inflight > ch->mask) return 0;
    /* A lost query holds its slot for the whole timeout (5 s by default).  The IDs used to be handed out in strict order, so one lost answer stopped the sender as soon as
     * the IDs came round to it: at 90000 queries per second on a single socket that is 0.7 s, and the run sent nothing for the rest of the 5 s (and lost the same
     * on every further loss).  Skipping the busy slots needs a free one: inflight < DQ_SLOTS. */
    while (ch->sent_ns[ch->next & ch->mask] != 0) ch->next++;
    uint64_t run = 0;
    while (run < want && ch->sent_ns[(ch->next + run) & ch->mask] == 0) run++;
    return run;
}

void dq_chan_mark(dq_chan_t *ch, unsigned from, unsigned to, uint64_t ts) {
    for (unsigned i = from; i < to; i++) ch->sent_ns[(ch->next + i) & ch->mask] = ts;
}

bool dq_chan_take(dq_chan_t *ch, uint32_t id, uint64_t *sent_ns) {
    if (id > ch->mask) return false;
    uint64_t st = ch->sent_ns[id];
    if (st == 0) return false;
    ch->sent_ns[id] = 0;
    ch->inflight--;
    *sent_ns = st;
    return true;
}

unsigned dq_chan_drop(dq_chan_t *ch) {
    unsigned n = 0;
    for (uint32_t i = 0; i <= ch->mask && ch->inflight; i++) {
        if (!ch->sent_ns[i]) continue;
        ch->sent_ns[i] = 0;
        ch->inflight--;
        n++;
    }
    return n;
}

uint32_t dq_chan_slots(unsigned nchan) {
    /* 4 Mi slots (32 MiB) for the worker at most, but each channel keeps 1024 (8 KiB: 60000 channels are about 470 MiB) */
    uint32_t s = DQ_SLOTS;
    while (s > 1024 && (uint64_t)nchan * s > ((uint64_t)4 << 20)) s >>= 1;
    return s;
}

unsigned dq_chan_reap(dq_chan_t *ch, uint64_t now, uint64_t timeout_ns) {
    unsigned lost = 0;
    while (ch->tail != ch->next) {
        uint64_t st = ch->sent_ns[ch->tail & ch->mask];
        if (st == 0) {
            ch->tail++;
        } else if (now > st && now - st > timeout_ns) {
            ch->sent_ns[ch->tail & ch->mask] = 0;
            ch->inflight--;
            lost++;
            ch->tail++;
        } else {
            break;
        }
    }
    /* The IDs skip the busy slots (dq_chan_room), so the slot at tail can hold a query sent after the ones behind it (its old one was answered and
     * the IDs came round to it again) while a lost query of an earlier lap sits among them: the slots are not in the order of their stamps.  The
     * loop above stops at that young slot, so look on past it and free what is older than the timeout.  The window (tail to next) is about the
     * queries in flight, a pass over it is cheap, but not for every loop: an eighth of the timeout apart.  tail stays: it moves on over the free
     * slots the next time. */
    if (ch->tail != ch->next && ch->inflight > 0 && (ch->sweep_ns == 0 || now - ch->sweep_ns >= timeout_ns / 8)) {
        ch->sweep_ns = now;
        uint32_t span = ch->next - ch->tail;
        if (span > ch->mask) span = ch->mask + 1;                       /* (next may have come round to tail: the ring has mask + 1 slots) */
        for (uint32_t k = 1; k < span; k++) {
            uint32_t slot = (ch->tail + k) & ch->mask;
            uint64_t st = ch->sent_ns[slot];
            if (st != 0 && now > st && now - st > timeout_ns) {
                ch->sent_ns[slot] = 0;
                ch->inflight--;
                lost++;
            }
        }
    }
    return lost;
}

void dq_counts_add(dq_counts_t *d, const dq_counts_t *s) {
    d->sent += s->sent;
    d->connects += s->connects;
    d->connect_fails += s->connect_fails;
    d->resets += s->resets;
    d->server_closes += s->server_closes;
    d->short_reads += s->short_reads;
    d->conn_sum_ns = dq_sat_add(d->conn_sum_ns, s->conn_sum_ns);
    d->conn_cnt += s->conn_cnt;
    if (s->conn_max_ns > d->conn_max_ns) d->conn_max_ns = s->conn_max_ns;
    d->tls_handshakes += s->tls_handshakes;
    d->tls_resumed += s->tls_resumed;
    d->tls_errors += s->tls_errors;
    d->tls_full_sum_ns = dq_sat_add(d->tls_full_sum_ns, s->tls_full_sum_ns);
    d->tls_res_sum_ns = dq_sat_add(d->tls_res_sum_ns, s->tls_res_sum_ns);
    if (s->tls_max_ns > d->tls_max_ns) d->tls_max_ns = s->tls_max_ns;
    d->gave_up += s->gave_up;
    d->local_errors += s->local_errors;
    d->ports_short += s->ports_short;
    d->completed += s->completed;
    d->lost += s->lost;
    d->malformed += s->malformed;
    d->truncated += s->truncated;
    d->unmatched += s->unmatched;
    d->foreign += s->foreign;
    d->send_errs += s->send_errs;
    d->recv_errs += s->recv_errs;
    d->sent_bytes = dq_sat_add(d->sent_bytes, s->sent_bytes);
    d->recv_bytes = dq_sat_add(d->recv_bytes, s->recv_bytes);
    for (int i = 0; i < DQ_NRCODE; i++) d->rcode[i] += s->rcode[i];
}

static const char *rcode_label(int i, char *buf, size_t n) {
    if (i == 16) return "EXTENDED";
    if (i <= 10) return dns_rcode_name((unsigned)i);
    snprintf(buf, n, "RCODE%d", i);
    return buf;
}

/* the average of n times that add up to sum nanoseconds, in seconds */
static double avg_s(uint64_t sum, uint64_t n) { return n ? (double)sum / (double)n / 1e9 : 0.0; }

static double pct_of(uint64_t a, uint64_t b) { return b ? 100.0 * (double)a / (double)b : 0.0; }

void dq_print_text(FILE *f, const dq_report_t *r) {
    const dq_counts_t *c = &r->c;
    char lb[16];
    fprintf(f, "\nStatistics:\n\n");
    fprintf(f, "  Queries sent:         %" PRIu64 "\n", c->sent);
    if (r->sink) {
        fprintf(f, "  Queries completed:    n/a (null target: sink)\n");
    } else {
        fprintf(f, "  Queries completed:    %" PRIu64 " (%.2f%%)\n", c->completed, pct_of(c->completed, c->sent));
        fprintf(f, "  Queries lost:         %" PRIu64 " (%.2f%%)\n", c->lost, pct_of(c->lost, c->sent));
    }
    fprintf(f, "\n");
    if (c->completed) {
        fprintf(f, "  Response codes:      ");
        const char *sep = " ";
        for (int i = 0; i < DQ_NRCODE; i++) {
            if (!c->rcode[i]) continue;
            fprintf(f, "%s%s %" PRIu64 " (%.2f%%)", sep, rcode_label(i, lb, sizeof lb), c->rcode[i], pct_of(c->rcode[i], c->completed));
            sep = ", ";
        }
        fprintf(f, "\n");
        if (c->truncated) fprintf(f, "  Truncated (TC=1):     %" PRIu64 " (%.2f%%)\n", c->truncated, pct_of(c->truncated, c->completed));
    }
    if (c->malformed || c->unmatched || c->foreign || c->send_errs || c->recv_errs)
        fprintf(f, "  Malformed answers:    %" PRIu64 ", unmatched (late or duplicate): %" PRIu64 ", not ours: %" PRIu64 ", send errors: %" PRIu64
                   ", receive errors: %" PRIu64 "\n", c->malformed, c->unmatched, c->foreign, c->send_errs, c->recv_errs);
    if (r->tcp) {
        fprintf(f, "  TCP:                  %s; connections made %" PRIu64 ", failed %" PRIu64 ", reset %" PRIu64 ", closed by the server %" PRIu64 ", closed in an answer %" PRIu64 "\n",
                r->keepopen ? "connections kept open" : "one query per connection", c->connects, c->connect_fails, c->resets, c->server_closes, c->short_reads);
        if (c->conn_cnt) fprintf(f, "  Connect time (s):     avg %.6f, max %.6f (not in the latency below: a latency is from the send to the answer)\n", (double)c->conn_sum_ns / (double)c->conn_cnt / 1e9, (double)c->conn_max_ns / 1e9);
        if (c->local_errors) fprintf(f, "  Errors of this host:  %" PRIu64 " connection(s) could not be started here (no free source port, descriptor or buffer, or a packet filter of this host): not the server's fault\n", c->local_errors);
        if (c->ports_short) fprintf(f, "  Source ports:         running short on %" PRIu64 " of %u thread(s); about %" PRIu64 " new connections a second to one server can be kept up (TIME_WAIT)\n", c->ports_short, r->threads, r->port_rate);
        if (c->gave_up) fprintf(f, "  Stopped early:        %" PRIu64 " of %u thread(s) gave up, without a connection to the server for a whole timeout (-t): the run is not complete\n", c->gave_up, r->threads);
        if (r->keepopen) fprintf(f, "  Pipeline:             up to %u queries outstanding per connection\n", r->pipeline);
    }
    if (r->tls) {
        uint64_t full = c->tls_handshakes - c->tls_resumed;
        fprintf(f, "  TLS:                  resumption %s; handshakes %" PRIu64 " (full %" PRIu64 ", resumed %" PRIu64 "), errors %" PRIu64 "\n", r->tls_resume ? "on" : "off", c->tls_handshakes, full, c->tls_resumed, c->tls_errors);
        if (c->tls_handshakes) {   /* (after the connect, which has its own line) */
            fprintf(f, "  Handshake time (s):  ");
            if (full) fprintf(f, " full avg %.6f,", avg_s(c->tls_full_sum_ns, full));
            if (c->tls_resumed) fprintf(f, " resumed avg %.6f,", avg_s(c->tls_res_sum_ns, c->tls_resumed));
            fprintf(f, " max %.6f (after the connect; not in the latency below)\n", (double)c->tls_max_ns / 1e9);
        }
    }
    fprintf(f, "  Average packet size:  request %" PRIu64 ", response %" PRIu64 "\n", c->sent ? c->sent_bytes / c->sent : 0,
            c->completed ? c->recv_bytes / c->completed : 0);
    fprintf(f, "  Run time (s):         %.3f\n", r->run_s);
    fprintf(f, "  Queries per second:   %.1f (sent %.1f)\n", r->run_s > 0 ? (double)c->completed / r->run_s : 0.0,
            r->run_s > 0 ? (double)c->sent / r->run_s : 0.0);
    if (r->h.count) {
        const dq_hist_t *h = &r->h;
        fprintf(f, "\n  Average Latency (s):  %.6f (min %.6f, max %.6f)\n", (double)h->sum_ns / (double)h->count / 1e9, (double)h->min_ns / 1e9,
                (double)h->max_ns / 1e9);
        fprintf(f, "  Latency percentiles (s): p50 %.6f, p90 %.6f, p99 %.6f, p99.9 %.6f\n", (double)dq_hist_pct(h, 50) / 1e9,
                (double)dq_hist_pct(h, 90) / 1e9, (double)dq_hist_pct(h, 99) / 1e9, (double)dq_hist_pct(h, 99.9) / 1e9);
    }
    fprintf(f, "\n  I/O path: %s, %u thread(s) x %u socket(s), server %s\n", r->io_name, r->threads, r->sockets, r->server);
}

void dq_print_json(FILE *f, const dq_report_t *r) {
    const dq_counts_t *c = &r->c;
    const dq_hist_t *h = &r->h;
    char lb[16];
    fprintf(f, "{\"tool\":\"dnsqps\",\"io\":");
    dns_json_fput(f, r->io_name);
    fprintf(f, ",\"server\":");
    dns_json_fput(f, r->server);
    fprintf(f, ",\"threads\":%u,\"sockets\":%u,\"null_sink\":%s", r->threads, r->sockets, r->sink ? "true" : "false");
    fprintf(f, ",\"run_s\":%.6f,\"sent\":%" PRIu64 ",\"completed\":%" PRIu64 ",\"lost\":%" PRIu64, r->run_s, c->sent, c->completed, c->lost);
    fprintf(f, ",\"qps\":%.3f,\"sent_qps\":%.3f", r->run_s > 0 ? (double)c->completed / r->run_s : 0.0, r->run_s > 0 ? (double)c->sent / r->run_s : 0.0);
    fprintf(f, ",\"malformed\":%" PRIu64 ",\"unmatched\":%" PRIu64 ",\"foreign\":%" PRIu64 ",\"send_errors\":%" PRIu64 ",\"recv_errors\":%" PRIu64,
            c->malformed, c->unmatched, c->foreign, c->send_errs, c->recv_errs);
    fprintf(f, ",\"truncated\":%" PRIu64, c->truncated);
    if (r->tcp) {
        fprintf(f, ",\"tcp\":{\"keepopen\":%s,\"pipeline\":%u,\"connects\":%" PRIu64 ",\"connect_failures\":%" PRIu64 ",\"resets\":%" PRIu64 ",\"server_closes\":%" PRIu64 ",\"short_reads\":%" PRIu64 ",\"gave_up\":%" PRIu64 ",\"local_errors\":%" PRIu64 ",\"ports_short\":%" PRIu64, r->keepopen ? "true" : "false", r->pipeline, c->connects, c->connect_fails, c->resets, c->server_closes, c->short_reads, c->gave_up, c->local_errors, c->ports_short);
        if (r->port_rate) fprintf(f, ",\"port_rate\":%" PRIu64, r->port_rate);
        if (c->conn_cnt) fprintf(f, ",\"connect_s\":{\"avg\":%.9f,\"max\":%.9f}", (double)c->conn_sum_ns / (double)c->conn_cnt / 1e9, (double)c->conn_max_ns / 1e9);
        fprintf(f, "}");
    }
    if (r->tls) {
        uint64_t full = c->tls_handshakes - c->tls_resumed;
        fprintf(f, ",\"tls\":{\"resumption\":%s,\"tls_handshakes\":%" PRIu64 ",\"tls_resumed\":%" PRIu64 ",\"tls_errors\":%" PRIu64, r->tls_resume ? "true" : "false", c->tls_handshakes, c->tls_resumed, c->tls_errors);
        if (c->tls_handshakes) {
            fprintf(f, ",\"handshake_s\":{");
            if (full) fprintf(f, "\"full_avg\":%.9f,", avg_s(c->tls_full_sum_ns, full));
            if (c->tls_resumed) fprintf(f, "\"resumed_avg\":%.9f,", avg_s(c->tls_res_sum_ns, c->tls_resumed));
            fprintf(f, "\"max\":%.9f}", (double)c->tls_max_ns / 1e9);
        }
        fprintf(f, "}");
    }
    fprintf(f, ",\"sent_bytes\":%" PRIu64 ",\"recv_bytes\":%" PRIu64, c->sent_bytes, c->recv_bytes);
    fprintf(f, ",\"latency_s\":{");
    if (h->count)
        fprintf(f, "\"avg\":%.9f,\"min\":%.9f,\"p50\":%.9f,\"p90\":%.9f,\"p99\":%.9f,\"p999\":%.9f,\"max\":%.9f", (double)h->sum_ns / (double)h->count / 1e9,
                (double)h->min_ns / 1e9, (double)dq_hist_pct(h, 50) / 1e9, (double)dq_hist_pct(h, 90) / 1e9, (double)dq_hist_pct(h, 99) / 1e9,
                (double)dq_hist_pct(h, 99.9) / 1e9, (double)h->max_ns / 1e9);
    fprintf(f, "},\"rcodes\":{");
    const char *sep = "";
    for (int i = 0; i < DQ_NRCODE; i++) {
        if (!c->rcode[i]) continue;
        fprintf(f, "%s\"%s\":%" PRIu64, sep, rcode_label(i, lb, sizeof lb), c->rcode[i]);
        sep = ",";
    }
    fprintf(f, "}}\n");
}

void dq_print_interval(FILE *f, double t, double dt, uint64_t sent, uint64_t done, uint64_t lost, uint64_t lat_sum, uint64_t lat_cnt) {
    fprintf(f, "[Interval] t=%.1fs sent=%" PRIu64 " completed=%" PRIu64 " lost=%" PRIu64 " qps=%.0f avg_latency=%.6fs\n", t, sent, done, lost,
            dt > 0 ? (double)done / dt : 0.0, lat_cnt ? (double)lat_sum / (double)lat_cnt / 1e9 : 0.0);
    fflush(f);
}
