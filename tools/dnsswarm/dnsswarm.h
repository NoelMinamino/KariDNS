/* dnsswarm: many DNS clients that behave as real ones do (docs/dnsswarm.md).  Shared declarations of its modules:
 *   dnsswarm.c         main, the run (threads, interval lines), the one-process report
 *   dnsswarm_opts.c    the command line
 *   dnsswarm_client.c  the state machine of a client: servers, retries, TC, EDNS, cookies (no I/O)
 *   dnsswarm_cache.c   the cache of a forwarder (no I/O)
 *   dnsswarm_msg.c     DNS messages: the query, the parser of an answer (untrusted input)
 *   dnsswarm_load.c    the names and the arrivals
 *   dnsswarm_loop.c    kqueue / epoll / poll
 *   dnsswarm_io.c      the sockets, the source addresses, the worker thread
 *   dnsswarm_report.c  the counters: merged, as text, as JSON, as a message
 *   dnsswarm_agent.c   the agent and the controller
 * Shared with dnsqps, in tools/common/: dq_plat, dq_text, dq_resp, dq_hist, dq_tcp_rx, dq_agent. */
#ifndef DNSSWARM_H
#define DNSSWARM_H

#include <stdatomic.h>
#include <stdio.h>
#include "dnsswarm_cache.h"
#include "dnsswarm_client.h"
#include "dnsswarm_load.h"
#include "dq_agent.h"
#include "dq_hist.h"
#include "dq_plat.h"
#include "dq_text.h"

#define SW_MAXSRC  1024
#define SW_MAXNAMEOPT 64
#define SW_MAXTHREADS 64
#define SW_SLOTS_MAX 60000u    /* lookups outstanding per thread (a slot number is 16 bits) */

typedef struct { bool v6; uint8_t ip[16]; } sw_addr_t;

/* ---------------------------------------------------------------- configuration */
typedef struct {
    char server[SW_MAXSRV][256];   /* as given, HOST or HOST:PORT */
    unsigned nserver;
    int port;
    char file[512], name[SW_MAXNAMEOPT][256], qtypes[128];
    unsigned nname;
    double zipf, miss, duration, rate, forwarders, dobit, cd, interval;
    uint64_t count, seed;
    unsigned clients, cache_size, threads, outstanding;
    double burst_on, burst_off, flash_at, flash_len, flash_factor, sync;
    double timeout, max_timeout, reprobe, edns_hold;
    sw_ccfg_t cc;                  /* the times of it are filled in by sw_cfg_check() */
    sw_addr_t src[SW_MAXSRC];
    unsigned nsrc;
    char iface[64];
    dq_srcpfx_t pfx;               /* -b ADDR/LEN */
    bool allow_any_source;
    char agent[128], agents[512], agent_key[512];
    double agent_timeout;
    bool no_local, agent_no_key, json, help, version;
    const char *load_opt;          /* the first option given that describes the load (not for --agent), NULL = none */
} sw_cfg_t;

void sw_cfg_default(sw_cfg_t *c);
/* argv without the program name; 0 = ok, -1 = error (err) */
int sw_parse_args(sw_cfg_t *c, int argc, char **argv, char *err, size_t errlen);
/* the checks that need the whole command line; the addresses of --bind-iface */
int sw_cfg_check(sw_cfg_t *c, char *err, size_t errlen);
/* the options an agent takes from a controller: the load, nothing of the agent's host (its source addresses, its threads) and no listener */
int sw_agent_check_tokens(int argc, char **argv, char *err, size_t errlen);
/* the options for sender i of k: the controller's own that describe the load, with this sender's share of the rate, the clients and the count, and a seed */
int sw_ctl_args(const sw_cfg_t *c, int argc, char **argv, unsigned k, unsigned i, dq_args_t *a, char *err, size_t errlen);

/* ---------------------------------------------------------------- the report */
typedef struct {
    sw_counts_t c;
    dq_hist_t h;                   /* of the lookups a server answered (ok), from the arrival to the answer that was taken */
    double run_s;
    unsigned nserver, clients, forwarders, threads, senders;
    char server[SW_MAXSRV][256];
} sw_report_t;

void sw_counts_add(sw_counts_t *d, const sw_counts_t *s);
void sw_report_merge(sw_report_t *d, const sw_report_t *s);
void sw_print_text(FILE *f, const sw_report_t *r);
void sw_print_json(FILE *f, const sw_report_t *r);
/* one interval: the totals now and at the last line (h: the latencies so far) */
void sw_print_interval(FILE *f, double t, double dt, const dq_livesum_t *now, const dq_livesum_t *last);
/* a result between an agent and its controller; what is read is checked field by field (the agent is not trusted) */
int sw_result_put(dq_msgb_t *b, const sw_report_t *r);
int sw_result_get(const dq_msg_t *m, unsigned nserver, sw_report_t *r, char *err, size_t errlen);

/* ---------------------------------------------------------------- the engine */
typedef struct {   /* what a worker publishes while it runs; dq_livesum_t adds them up */
    _Atomic uint64_t lookups, done, failed, wire, b[DQ_HBUCKETS];
} sw_live_t;

typedef struct {   /* what the workers of a run share; read only but for the flags */
    const sw_cfg_t *cfg;
    const sw_names_t *names;
    struct sockaddr_storage dst[SW_MAXSRV];
    socklen_t dlen[SW_MAXSRV];
    const sw_addr_t *src4, *src6;
    unsigned nsrc4, nsrc6, slots, nthreads;
    uint64_t t0;                   /* the start of the arrivals (set before go) */
    atomic_bool go, *stop;
} sw_run_t;

typedef struct sw_worker sw_worker_t;
sw_worker_t *sw_worker_new(sw_run_t *r, unsigned idx, char *err, size_t errlen);
void *sw_worker_main(void *w);     /* a pthread start routine */
bool sw_worker_done(const sw_worker_t *w);
const sw_live_t *sw_worker_live(const sw_worker_t *w);
void sw_worker_result(const sw_worker_t *w, sw_report_t *rep);   /* adds it (after the join) */
void sw_worker_free(sw_worker_t *w);

/* the addresses of an interface that a socket can be bound to, added to c->src */
int sw_src_iface(sw_cfg_t *c, char *err, size_t errlen);
/* can this host send from each source address (a bind with port 0)?  -1 = no, which and why in err */
int sw_src_test(const sw_run_t *r, char *err, size_t errlen);
int sw_resolve(const char *s, int port, struct sockaddr_storage *ss, socklen_t *len, char *err, size_t errlen);

typedef int (*sw_run_fn)(const sw_cfg_t *cfg, const dq_run_hooks_t *hooks, sw_report_t *rep, char *err, size_t errlen);
int sw_agent_serve(const sw_cfg_t *c, sw_run_fn run, const atomic_bool *quit, atomic_bool *stop);
int sw_controller(const sw_cfg_t *c, int argc, char **argv, sw_run_fn run, atomic_bool *stop, FILE *st);
/* prints a report and gives the exit status: 1 when no lookup succeeded */
int sw_finish(const sw_cfg_t *c, const sw_report_t *r);

#endif
