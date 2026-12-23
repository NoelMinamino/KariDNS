/* dnsherd: many DNS clients that behave as real ones do (docs/dnsherd.md).  Shared declarations of its modules:
 *   dnsherd.c         main, the run (threads, interval lines), the one-process report
 *   dnsherd_opts.c    the command line
 *   dnsherd_client.c  the state machine of a client: servers, retries, TC, EDNS, cookies (no I/O)
 *   dnsherd_cache.c   the cache of a forwarder (no I/O)
 *   dnsherd_msg.c     DNS messages: the query, the parser of an answer (untrusted input)
 *   dnsherd_load.c    the names and the arrivals
 *   dnsherd_loop.c    kqueue / epoll / poll
 *   dnsherd_io.c      the sockets, the source addresses, the worker thread
 *   dnsherd_report.c  the counters: merged, as text, as JSON, as a message
 *   dnsherd_agent.c   the agent and the controller
 * Shared with dnsqps, in tools/common/: dq_plat, dq_text, dq_resp, dq_hist, dq_tcp_rx, dq_agent. */
#ifndef DNSHERD_H
#define DNSHERD_H

#include <stdatomic.h>
#include <stdio.h>
#include "dnsherd_cache.h"
#include "dnsherd_client.h"
#include "dnsherd_load.h"
#include "dq_agent.h"
#include "dq_hist.h"
#include "dq_plat.h"
#include "dq_text.h"

#define HD_MAXSRC  1024
#define HD_MAXNAMEOPT 64
#define HD_MAXTHREADS 64
#define HD_SLOTS_MAX 60000u    /* lookups outstanding per thread (a slot number is 16 bits) */

typedef struct { bool v6; uint8_t ip[16]; } hd_addr_t;

/* ---------------------------------------------------------------- configuration */
typedef struct {
    char server[HD_MAXSRV][256];   /* as given, HOST or HOST:PORT */
    unsigned nserver;
    int port;
    char file[512], name[HD_MAXNAMEOPT][256], qtypes[128];
    unsigned nname;
    double zipf, miss, duration, rate, forwarders, dobit, cd, interval;
    uint64_t count, seed;
    unsigned clients, cache_size, threads, outstanding;
    double burst_on, burst_off, flash_at, flash_len, flash_factor, sync;
    double timeout, max_timeout, reprobe, edns_hold;
    hd_ccfg_t cc;                  /* the times of it are filled in by hd_cfg_check() */
    hd_addr_t src[HD_MAXSRC];
    unsigned nsrc;
    char iface[64];
    dq_srcpfx_t pfx;               /* -b ADDR/LEN */
    bool allow_any_source;
    char agent[128], agents[512], agent_key[512];
    double agent_timeout;
    bool no_local, agent_no_key, json, help, version;
    const char *load_opt;          /* the first option given that describes the load (not for --agent), NULL = none */
} hd_cfg_t;

void hd_cfg_default(hd_cfg_t *c);
/* argv without the program name; 0 = ok, -1 = error (err) */
int hd_parse_args(hd_cfg_t *c, int argc, char **argv, char *err, size_t errlen);
/* the checks that need the whole command line; the addresses of --bind-iface */
int hd_cfg_check(hd_cfg_t *c, char *err, size_t errlen);
/* the options an agent takes from a controller: the load, nothing of the agent's host (its source addresses, its threads) and no listener */
int hd_agent_check_tokens(int argc, char **argv, char *err, size_t errlen);
/* the options for sender i of k: the controller's own that describe the load, with this sender's share of the rate, the clients and the count, and a seed */
int hd_ctl_args(const hd_cfg_t *c, int argc, char **argv, unsigned k, unsigned i, dq_args_t *a, char *err, size_t errlen);

/* ---------------------------------------------------------------- the report */
typedef struct {
    hd_counts_t c;
    dq_hist_t h;                   /* of the lookups a server answered (ok), from the arrival to the answer that was taken */
    double run_s;
    unsigned nserver, clients, forwarders, threads, senders;
    char server[HD_MAXSRV][256];
} hd_report_t;

void hd_counts_add(hd_counts_t *d, const hd_counts_t *s);
void hd_report_merge(hd_report_t *d, const hd_report_t *s);
void hd_print_text(FILE *f, const hd_report_t *r);
void hd_print_json(FILE *f, const hd_report_t *r);
/* one interval: the totals now and at the last line (h: the latencies so far) */
void hd_print_interval(FILE *f, double t, double dt, const dq_livesum_t *now, const dq_livesum_t *last);
/* a result between an agent and its controller; what is read is checked field by field (the agent is not trusted) */
int hd_result_put(dq_msgb_t *b, const hd_report_t *r);
int hd_result_get(const dq_msg_t *m, unsigned nserver, hd_report_t *r, char *err, size_t errlen);

/* ---------------------------------------------------------------- the engine */
typedef struct {   /* what a worker publishes while it runs; dq_livesum_t adds them up */
    _Atomic uint64_t lookups, done, failed, wire, b[DQ_HBUCKETS];
} hd_live_t;

typedef struct {   /* what the workers of a run share; read only but for the flags */
    const hd_cfg_t *cfg;
    const hd_names_t *names;
    struct sockaddr_storage dst[HD_MAXSRV];
    socklen_t dlen[HD_MAXSRV];
    const hd_addr_t *src4, *src6;
    unsigned nsrc4, nsrc6, slots, nthreads;
    uint64_t t0;                   /* the start of the arrivals (set before go) */
    atomic_bool go, *stop;
} hd_run_t;

typedef struct hd_worker hd_worker_t;
hd_worker_t *hd_worker_new(hd_run_t *r, unsigned idx, char *err, size_t errlen);
void *hd_worker_main(void *w);     /* a pthread start routine */
bool hd_worker_done(const hd_worker_t *w);
const hd_live_t *hd_worker_live(const hd_worker_t *w);
void hd_worker_result(const hd_worker_t *w, hd_report_t *rep);   /* adds it (after the join) */
void hd_worker_free(hd_worker_t *w);

/* the addresses of an interface that a socket can be bound to, added to c->src */
int hd_src_iface(hd_cfg_t *c, char *err, size_t errlen);
/* can this host send from each source address (a bind with port 0)?  -1 = no, which and why in err */
int hd_src_test(const hd_run_t *r, char *err, size_t errlen);
int hd_resolve(const char *s, int port, struct sockaddr_storage *ss, socklen_t *len, char *err, size_t errlen);

typedef int (*hd_run_fn)(const hd_cfg_t *cfg, const dq_run_hooks_t *hooks, hd_report_t *rep, char *err, size_t errlen);
int hd_agent_serve(const hd_cfg_t *c, hd_run_fn run, const atomic_bool *quit, atomic_bool *stop);
int hd_controller(const hd_cfg_t *c, int argc, char **argv, hd_run_fn run, atomic_bool *stop, FILE *st);
/* prints a report and gives the exit status: 1 when no lookup succeeded */
int hd_finish(const hd_cfg_t *c, const hd_report_t *r);

#endif
