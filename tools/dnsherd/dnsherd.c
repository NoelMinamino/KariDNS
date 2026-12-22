/* dnsherd: many DNS clients that behave as real ones do (docs/dnsherd.md): main and the run */
#include "dnsherd.h"
#include "dnsherd_loop.h"
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef KARIDNS_VERSION
#define KARIDNS_VERSION "unknown"
#endif

static atomic_bool g_stop, g_quit;   /* stop the run; leave (an agent stops a run when its controller goes, and stays) */
static FILE *g_st;                   /* the status and interval lines */

static void on_signal(int s) { (void)s; atomic_store(&g_quit, true); atomic_store(&g_stop, true); }

static int die(const char *msg) { fprintf(stderr, "dnsherd: %s\n", msg); return 2; }

static void usage(FILE *f) {
    fputs("usage: dnsherd -s SERVER[:PORT][,...] {-d FILE | -n NAME} [options]\n"
          "       dnsherd --agent ADDR:PORT [--agent-key FILE | --agent-no-key] [source options] [-T N]\n"
          "       dnsherd --agents HOST:PORT[,...] [--no-local] -s SERVER ... [options]\n"
          "Many DNS clients that retry, fall back and cache as real ones do.  Send it only at servers you run or have permission to test.\n\n"
          "What is asked\n"
          "  -s, --server A[:P],...  the servers of every client (at most 16; also @A); required\n"
          "  -p, --port N            the port of a server given without one (53)\n"
          "  -d, --file FILE         the names, one \"name [type]\" per line, the most popular first\n"
          "  -n, --name NAME         a name (may be given again)\n"
          "  -q, --qtypes A:70,MX:30 the types and weights for names without one (A)\n"
          "      --zipf S            the popularity: name k has the weight 1/k^S; 0: all alike (1)\n"
          "      --miss F            the share of lookups for a random name below the one drawn (0)\n"
          "      --do F, --cd F      the share of lookups with the DO / the CD bit (0)\n"
          "      --no-rd             do not set RD\n"
          "Who asks, and when\n"
          "  -c, --clients N         clients (100)\n"
          "      --forwarders F      the share of them that have a cache (0: all are stubs)\n"
          "      --cache-size N      entries of a cache (1000)\n"
          "  -Q, --rate N            lookups per second of all clients, Poisson arrivals (100)\n"
          "      --burst ON:OFF      arrivals only in ON of every ON + OFF seconds, the same average\n"
          "      --flash AT:LEN:X    a flash crowd: from second AT on, for LEN seconds, X times the rate; the extra lookups are for the first name\n"
          "      --sync SEC          every SEC seconds every client asks for the first name at once\n"
          "  -l, --time SEC          how long lookups are started (10, without -N)\n"
          "  -N, --count N           how many lookups are started\n"
          "      --seed N            the same names, clients and times again\n"
          "How a client behaves\n"
          "  -t, --timeout SEC       the wait of the first try (1); --backoff X (2) and --max-timeout SEC (10) for the next ones\n"
          "      --tries N           tries per lookup, over all servers (3)\n"
          "      --select HOW        rtt (the fastest, the default), rr (in turn), random\n"
          "      --dead-after N      timeouts in a row before a server is left alone (5); --reprobe SEC: for how long (30)\n"
          "      --bufsize N         the EDNS size of the first step: N, then 512, then no EDNS (1232); --no-edns\n"
          "      --edns-timeouts N   timeouts in a row that go one step down (2); --edns-hold SEC: how long that is remembered (300)\n"
          "      --no-cookie         no DNS Cookies (RFC 7873)\n"
          "      --tcp               TCP only\n"
          "Where it is sent from\n"
          "      --bind-addr A       a source address of this host (may be given again); --bind-addrs A,B,...\n"
          "      --bind-iface IF     all addresses of an interface (aliases)\n"
          "  -b, --bind-prefix A/LEN any address of a range that is routed here (FreeBSD: root; see the manual); --allow-any-source\n"
          "  -T, --threads N         threads (1); --max-outstanding N: lookups under way at a time (10000; at most 60000 a thread)\n"
          "Report\n"
          "  -S, --interval SEC      a line every SEC seconds;  -j, --json: the report as JSON\n"
          "Several senders\n"
          "      --agent A:P         wait for a controller;  --agents H:P,...: be the controller;  --no-local: only the agents send\n"
          "      --agent-key FILE    the shared key;  --agent-no-key;  --agent-timeout SEC (60)\n"
          "  -h, --help  -V, --version\n", f);
}

/* ---------------------------------------------------------------- the run */
static void live_sum(hd_worker_t *const *w, unsigned n, dq_livesum_t *s) {
    dq_hist_t *h = s->hist;
    dq_hist_init(h);
    memset(s, 0, sizeof *s);
    s->hist = h;
    for (unsigned i = 0; i < n; i++) {
        const hd_live_t *l = hd_worker_live(w[i]);
        s->sent += atomic_load_explicit(&l->lookups, memory_order_relaxed);
        s->done += atomic_load_explicit(&l->done, memory_order_relaxed);
        s->lost += atomic_load_explicit(&l->failed, memory_order_relaxed);
        s->wire += atomic_load_explicit(&l->wire, memory_order_relaxed);
        for (size_t b = 0; b < DQ_HBUCKETS; b++) h->b[b] += atomic_load_explicit(&l->b[b], memory_order_relaxed);
    }
}

static bool all_done(hd_worker_t *const *w, unsigned n) {
    for (unsigned i = 0; i < n; i++)
        if (!hd_worker_done(w[i])) return false;
    return true;
}

static int run_load(const hd_cfg_t *c, const dq_run_hooks_t *hk, hd_report_t *rep, char *err, size_t errlen) {
    int rc = -1;
    hd_names_t names;
    hd_run_t r;
    pthread_t th[HD_MAXTHREADS];
    hd_worker_t *w[HD_MAXTHREADS] = { NULL };
    unsigned started = 0, n4 = 0, n6 = 0;
    memset(&names, 0, sizeof names);
    memset(&r, 0, sizeof r);
    memset(rep, 0, sizeof *rep);
    dq_hist_init(&rep->h);
    hd_addr_t *src = malloc(2 * HD_MAXSRC * sizeof *src);   /* the IPv4 addresses, then the IPv6 ones */
    if (!src) { snprintf(err, errlen, "out of memory"); goto out; }
    for (unsigned i = 0; i < c->nname; i++)
        if (hd_names_add(&names, c->name[i], NULL, err, errlen) < 0) goto out;
    if (c->file[0] && hd_names_file(&names, c->file, err, errlen) < 0) goto out;
    if (hd_names_ready(&names, c->zipf, c->qtypes, c->miss, err, errlen) < 0) goto out;
    for (unsigned i = 0; i < c->nsrc; i++) {
        if (c->src[i].v6) src[HD_MAXSRC + n6++] = c->src[i];
        else src[n4++] = c->src[i];
    }
    r.cfg = c;
    r.names = &names;
    r.src4 = src;
    r.src6 = src + HD_MAXSRC;
    r.nsrc4 = n4;
    r.nsrc6 = n6;
    r.stop = &g_stop;
    r.nthreads = c->threads;
    for (unsigned i = 0; i < c->nserver; i++)
        if (hd_resolve(c->server[i], c->port, &r.dst[i], &r.dlen[i], err, errlen) < 0) goto out;
    if (hd_src_test(&r, err, errlen) < 0) goto out;
    unsigned lim = dq_fd_limit(), want = c->outstanding;
    if (lim < want + 64) {
        want = lim > 128 ? lim - 64 : 64;
        fprintf(g_st, "[Status] the open-file limit allows %u lookups under way, not %u\n", want, c->outstanding);
    }
    r.slots = want / r.nthreads ? want / r.nthreads : 1;
    if (r.slots > HD_SLOTS_MAX) {
        r.slots = HD_SLOTS_MAX;
        fprintf(stderr, "dnsherd: --max-outstanding: at most %u a thread: %u lookups under way, not %u\n", HD_SLOTS_MAX, HD_SLOTS_MAX * r.nthreads, want);
    }
    for (unsigned i = 0; i < r.nthreads; i++)
        if (!(w[i] = hd_worker_new(&r, i, err, errlen))) goto out;
    if (hk && hk->ready && hk->ready(hk->ctx) < 0) { snprintf(err, errlen, "the run was dropped before the start"); goto out; }
    for (; started < r.nthreads; started++)
        if (pthread_create(&th[started], NULL, hd_worker_main, w[started])) break;
    if (started < r.nthreads) {
        atomic_store(&g_stop, true);
        snprintf(err, errlen, "cannot start the threads");
        goto out;
    }
    fprintf(g_st, "[Status] %u clients, %s, %u servers, %.6g lookups/s\n", c->clients, hd_loop_name, c->nserver, c->rate);
    fflush(g_st);
    r.t0 = dq_now_ns();
    atomic_store(&r.go, true);

    static dq_hist_t h[2];   /* now, and at the last interval line */
    dq_livesum_t now = { .hist = &h[0] }, last = { .hist = &h[1] };
    dq_hist_init(&h[1]);
    uint64_t tl = r.t0, next = r.t0 + (uint64_t)(c->interval * 1e9);
    while (!all_done(w, r.nthreads)) {
        dq_sleep_us(10000);
        if (!hk && !(c->interval > 0)) continue;
        live_sum(w, r.nthreads, &now);
        if (hk && hk->tick && hk->tick(hk->ctx, &now)) atomic_store(&g_stop, true);   /* the totals of the other senders are added here */
        uint64_t t = dq_now_ns();
        if (!(c->interval > 0) || t < next) continue;
        hd_print_interval(g_st, (double)(t - r.t0) / 1e9, (double)(t - tl) / 1e9, &now, &last);
        h[1] = h[0];
        last = now;
        last.hist = &h[1];
        tl = t;
        next += (uint64_t)(c->interval * 1e9);
    }
    rc = 0;
out:
    for (unsigned i = 0; i < started; i++) pthread_join(th[i], NULL);
    if (rc == 0) {
        for (unsigned i = 0; i < r.nthreads; i++) hd_worker_result(w[i], rep);
        rep->clients = c->clients;
        rep->forwarders = (unsigned)(c->clients * c->forwarders + 1e-9);
        rep->threads = r.nthreads;
        rep->senders = 1;
        rep->nserver = c->nserver;
        memcpy(rep->server, c->server, sizeof rep->server);
    }
    for (unsigned i = 0; i < HD_MAXTHREADS; i++) hd_worker_free(w[i]);
    hd_names_free(&names);
    free(src);
    return rc;
}

int hd_finish(const hd_cfg_t *c, const hd_report_t *r) {
    if (c->json) hd_print_json(stdout, r); else hd_print_text(stdout, r);
    fflush(stdout);
    if (r->c.ok + r->c.hit + r->c.neg_hit || !r->c.lookups) return 0;
    fprintf(stderr, "dnsherd: no lookup succeeded (are the servers up?)\n");
    return 1;
}

int main(int argc, char **argv) {
    static hd_cfg_t c;
    static hd_report_t rep;
    char err[320] = "";
    if (dq_net_init() < 0) return die("cannot start the network stack");
    hd_cfg_default(&c);
    if (argc < 2) { usage(stderr); return 2; }
    if (hd_parse_args(&c, argc - 1, argv + 1, err, sizeof err) < 0) return die(err);
    if (c.help) { usage(stdout); return 0; }
    if (c.version) { printf("dnsherd %s (%s)\n", KARIDNS_VERSION, hd_loop_name); return 0; }
    if (hd_cfg_check(&c, err, sizeof err) < 0) return die(err);
    if (c.seed == 0) c.seed = dq_now_ns() ^ ((uint64_t)time(NULL) << 20);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
#ifndef _WIN32
    signal(SIGPIPE, SIG_IGN);
#endif
    g_st = c.json || c.agent[0] ? stderr : stdout;
    if (c.agent[0]) return hd_agent_serve(&c, run_load, &g_quit, &g_stop);
    if (c.agents[0]) return hd_controller(&c, argc - 1, argv + 1, run_load, &g_stop, g_st);
    if (run_load(&c, NULL, &rep, err, sizeof err) < 0) return die(err);
    return hd_finish(&c, &rep);
}
