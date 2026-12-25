/* dnsswarm: its agent and its controller (docs/dnsswarm.md "SEVERAL SENDERS"); the protocol is tools/common/dq_agent.c.  The options an agent takes from a
 * controller are the load; its source addresses and its threads are its own, so a controller cannot make it send from an address its operator did not name. */
#include "dnsswarm.h"
#include <stdlib.h>
#include <string.h>

#define TOOL "dnsswarm"
#define TAG  "dnsswarm-agent-v1"

typedef struct { const sw_cfg_t *host; sw_run_fn run; } agent_app_t;

/* the configuration a run of an agent starts from: the defaults, and what its operator said of this host (the HOST options, and -S for its own lines) */
static void host_cfg(sw_cfg_t *c, const sw_cfg_t *host) {
    sw_cfg_default(c);
    c->threads = host->threads;
    c->outstanding = host->outstanding;
    memcpy(c->src, host->src, sizeof c->src);   /* (the addresses of --bind-iface are in it) */
    c->nsrc = host->nsrc;
    c->pfx = host->pfx;
    c->allow_any_source = host->allow_any_source;
    c->interval = host->interval;
}

static int agent_one(void *app, char **toks, int nt, dq_sock_t ctl, const dq_run_hooks_t *hk, dq_msgb_t *res, char *err, size_t errlen) {
    const agent_app_t *a = app;
    (void)ctl;
    int rc = -1;
    sw_cfg_t *c = malloc(sizeof *c);
    sw_report_t *rep = malloc(sizeof *rep);
    if (!c || !rep) { snprintf(err, errlen, "out of memory"); goto out; }
    host_cfg(c, a->host);
    if (sw_agent_check_tokens(nt, toks, err, errlen) < 0 || sw_parse_args(c, nt, toks, err, errlen) < 0 || sw_cfg_check(c, err, errlen) < 0) goto out;
    if (a->run(c, hk, rep, err, errlen) < 0) goto out;
    sw_result_put(res, rep);
    rc = 0;
out:
    free(c);
    free(rep);
    return rc;
}

int sw_agent_serve(const sw_cfg_t *c, sw_run_fn run, const atomic_bool *quit, atomic_bool *stop) {
    agent_app_t a = { c, run };
    dq_srv_t v = { .tool = TOOL, .tag = TAG, .say_tool = true, .addr = c->agent, .keyfile = c->agent_key, .timeout = c->agent_timeout, .run = agent_one, .app = &a };
    return dq_srv_loop(&v, quit, stop);
}

typedef struct {
    const sw_cfg_t *c;
    int argc;
    char **argv;
    unsigned k, first;     /* the senders, and the number of the first agent among them */
    sw_report_t *rep;      /* by agent, then the local one and the sum */
} ctl_app_t;

static int app_args(void *app, unsigned i, dq_args_t *a, char *err, size_t errlen) {
    const ctl_app_t *p = app;
    return sw_ctl_args(p->c, p->argc, p->argv, p->k, p->first + i, a, err, errlen);
}

static int app_result(void *app, unsigned i, const dq_msg_t *m, char *err, size_t errlen) {
    const ctl_app_t *p = app;
    return sw_result_get(m, p->c->nserver, &p->rep[i], err, errlen);
}

/* no load from this host: only the interval lines, until every agent sent its result */
static void watch(dq_ctl_t *x, const sw_cfg_t *c, FILE *st) {
    static dq_hist_t h[2];
    dq_livesum_t last = { .hist = &h[1] };
    dq_hist_init(&h[1]);
    uint64_t t0 = dq_now_ns(), tl = t0, next = t0 + (uint64_t)(c->interval * 1e9);
    while (!dq_ctl_complete(x) && !x->fail[0] && !atomic_load(x->stop)) {
        dq_livesum_t s = { .hist = &h[0] };
        dq_hist_init(&h[0]);
        dq_ctl_tick(x, &s);
        uint64_t now = dq_now_ns();
        if (c->interval > 0 && now >= next) {
            sw_print_interval(st, (double)(now - t0) / 1e9, (double)(now - tl) / 1e9, &s, &last);
            h[1] = h[0];
            last = s;
            last.hist = &h[1];
            tl = now;
            next += (uint64_t)(c->interval * 1e9);
        }
        dq_ctl_poll(x, 10);
    }
}

int sw_controller(const sw_cfg_t *c, int argc, char **argv, sw_run_fn run, atomic_bool *stop, FILE *st) {
    char err[300];
    int rc = 2;
    ctl_app_t app = { .c = c, .argc = argc, .argv = argv };
    dq_ctl_t x = { .tool = TOOL, .tag = TAG, .say_tool = true, .timeout = c->agent_timeout, .args = app_args, .result = app_result, .app = &app, .stop = stop };
    sw_cfg_t *lc = malloc(sizeof *lc);
    app.rep = calloc(DQ_MAXAGENTS + 2, sizeof *app.rep);
    if (!lc || !app.rep || dq_ctl_init(&x, c->agents) < 0) { fprintf(stderr, TOOL ": out of memory\n"); free(lc); free(app.rep); return 2; }
    sw_report_t *local = &app.rep[DQ_MAXAGENTS], *sum = local + 1;
    app.first = c->no_local ? 0 : 1;
    app.k = x.n + app.first;
    *lc = *c;
    if (app.first) {   /* this host's share, by the same rule as the agents' */
        dq_args_t a;
        int bad = sw_ctl_args(c, argc, argv, app.k, 0, &a, err, sizeof err);
        if (bad == 0) {
            lc->nserver = lc->nname = 0;   /* (they are lists: the options add to them) */
            bad = sw_parse_args(lc, a.n, a.t, err, sizeof err);
            dq_args_free(&a);
        }
        lc->agents[0] = lc->agent_key[0] = '\0';
        if (bad < 0 || sw_cfg_check(lc, err, sizeof err) < 0) { fprintf(stderr, TOOL ": %s\n", err); goto done; }
    }
    if (dq_ctl_start(&x, c->agent_key) < 0) goto done;
    if (app.first) {
        dq_run_hooks_t hk = { dq_ctl_ready, dq_ctl_tick, &x };
        if (run(lc, &hk, local, err, sizeof err) < 0) {
            if (!x.fail[0]) fprintf(stderr, TOOL ": %s\n", err);
            goto abort_all;
        }
    } else {
        if (dq_ctl_ready(&x) < 0) goto abort_all;
        watch(&x, c, st);
    }
    /* the agents finish about when this host does; a lookup may take its last tries after that */
    if (dq_ctl_wait(&x, c->max_timeout * c->cc.tries + 30) < 0) goto abort_all;
    dq_hist_init(&sum->h);
    if (app.first) *sum = *local;
    for (unsigned i = 0; i < x.n; i++) {
        sw_report_merge(sum, &app.rep[i]);
        fprintf(st, "[Agent %s] %llu lookups, %llu failed, %llu queries\n", x.ag[i].name, (unsigned long long)app.rep[i].c.lookups, (unsigned long long)app.rep[i].c.failed,
                (unsigned long long)(app.rep[i].c.udp + app.rep[i].c.tcp));
    }
    fflush(st);
    sum->nserver = c->nserver;
    memcpy(sum->server, c->server, sizeof sum->server);
    rc = sw_finish(c, sum);
    goto done;
abort_all:
    atomic_store(stop, true);
    rc = dq_ctl_abort(&x);
done:
    dq_ctl_free(&x);
    free(app.rep);
    free(lc);
    return rc;
}
