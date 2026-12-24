/* dnsqps: what its agent and its controller send each other (docs/dnsqps.md "Several client hosts"): the options of a run and the result.  The protocol
 * itself is tools/common/dq_agent.c.  A result is untrusted: every number, the I/O path name, the histogram, and the counts against each other (a result
 * that does not add up is refused).  An agent takes the same options as the command line, except those that start another listener, controller or help
 * run; none of the options writes a file or runs a command. */
#include "dnsqps.h"
#include "dns_wire.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#ifdef __FreeBSD__
#include <ifaddrs.h>
#include <net/if.h>
#endif

static void mset(char *err, size_t n, const char *s) { if (err && n) snprintf(err, n, "%s", s); }

/* ---------------------------------------------------------------- the result of one sender */
int dq_result_put(dq_msgb_t *b, const dq_report_t *r) {
    const dq_counts_t *c = &r->c;
    const dq_hist_t *h = &r->h;
    dq_msgb_u64(b, "sent", c->sent); dq_msgb_u64(b, "completed", c->completed); dq_msgb_u64(b, "lost", c->lost);
    dq_msgb_u64(b, "malformed", c->malformed); dq_msgb_u64(b, "unmatched", c->unmatched); dq_msgb_u64(b, "foreign", c->foreign);
    dq_msgb_u64(b, "send_errs", c->send_errs); dq_msgb_u64(b, "recv_errs", c->recv_errs);
    dq_msgb_u64(b, "sent_bytes", c->sent_bytes); dq_msgb_u64(b, "recv_bytes", c->recv_bytes);
    dq_msgb_u64(b, "truncated", c->truncated);
    if (r->tcp) {   /* (only a TCP run: an agent without TCP sends none, a controller without TCP ignores them) */
        dq_msgb_u64(b, "tcp", 1);
        dq_msgb_u64(b, "keepopen", r->keepopen);
        dq_msgb_u64(b, "pipeline", r->pipeline);
        dq_msgb_u64(b, "t_connects", c->connects); dq_msgb_u64(b, "t_connect_fails", c->connect_fails); dq_msgb_u64(b, "t_resets", c->resets);
        dq_msgb_u64(b, "t_server_closes", c->server_closes); dq_msgb_u64(b, "t_short_reads", c->short_reads);
        dq_msgb_u64(b, "t_conn_sum", c->conn_sum_ns); dq_msgb_u64(b, "t_conn_cnt", c->conn_cnt); dq_msgb_u64(b, "t_conn_max", c->conn_max_ns);
        dq_msgb_u64(b, "t_gave_up", c->gave_up); dq_msgb_u64(b, "t_local_errors", c->local_errors); dq_msgb_u64(b, "t_ports_short", c->ports_short);
        dq_msgb_u64(b, "t_port_rate", r->port_rate);
    }
    if (r->tls) {   /* (only a TLS run, in the same way; an agent without TLS refuses the option --tls) */
        dq_msgb_u64(b, "tls", 1);
        dq_msgb_u64(b, "tls_resume", r->tls_resume);
        dq_msgb_u64(b, "tls_handshakes", c->tls_handshakes); dq_msgb_u64(b, "tls_resumed", c->tls_resumed); dq_msgb_u64(b, "tls_errors", c->tls_errors);
        dq_msgb_u64(b, "tls_full_sum", c->tls_full_sum_ns); dq_msgb_u64(b, "tls_res_sum", c->tls_res_sum_ns); dq_msgb_u64(b, "tls_max", c->tls_max_ns);
    }
    char rc[DQ_NRCODE * 21];
    size_t n = 0;
    for (int i = 0; i < DQ_NRCODE; i++) n += (size_t)snprintf(rc + n, sizeof rc - n, "%s%" PRIu64, i ? "," : "", c->rcode[i]);
    dq_msgb_kv(b, "rc", rc);
    dq_msgb_u64(b, "run_ns", (uint64_t)(r->run_s * 1e9));
    dq_msgb_u64(b, "threads", r->threads);
    dq_msgb_u64(b, "sockets", r->sockets);
    dq_msgb_kv(b, "io", r->io_name ? r->io_name : "");
    dq_msgb_u64(b, "hcount", h->count);
    dq_msgb_u64(b, "hsum", h->sum_ns);
    dq_msgb_u64(b, "hmin", h->count ? h->min_ns : 0);
    dq_msgb_u64(b, "hmax", h->max_ns);
    dq_msgb_hist(b, "hb", h);
    return b->ovf ? -1 : 0;
}

int dq_result_get(const dq_msg_t *m, dq_report_t *r, char *err, size_t errlen) {
    memset(r, 0, sizeof *r);
    dq_hist_init(&r->h);
    dq_counts_t *c = &r->c;
    uint64_t run_ns, thr, sock, hmin, hmax;
    if (!dq_msg_u64(m, "sent", &c->sent) || !dq_msg_u64(m, "completed", &c->completed) || !dq_msg_u64(m, "lost", &c->lost) ||
        !dq_msg_u64(m, "malformed", &c->malformed) || !dq_msg_u64(m, "unmatched", &c->unmatched) || !dq_msg_u64(m, "foreign", &c->foreign) ||
        !dq_msg_u64(m, "send_errs", &c->send_errs) || !dq_msg_u64(m, "recv_errs", &c->recv_errs) || !dq_msg_sum(m, "sent_bytes", &c->sent_bytes) ||
        !dq_msg_sum(m, "recv_bytes", &c->recv_bytes) || !dq_msg_u64(m, "run_ns", &run_ns) || !dq_msg_u64(m, "threads", &thr) ||
        !dq_msg_u64(m, "sockets", &sock) || !dq_msg_u64(m, "hcount", &r->h.count) || !dq_msg_sum(m, "hsum", &r->h.sum_ns) ||
        !dq_msg_u64(m, "hmin", &hmin) || !dq_msg_u64(m, "hmax", &hmax)) {
        mset(err, errlen, "a result field is missing or not a number");
        return -1;
    }
    const char *rc = dq_msg_get(m, "rc"), *io = dq_msg_get(m, "io"), *hb = dq_msg_get(m, "hb");
    if (!rc || !io || !hb || strlen(io) >= sizeof r->io_buf) { mset(err, errlen, "a result field is missing"); return -1; }
    if (!*io) { mset(err, errlen, "bad I/O path name"); return -1; }   /* (an empty one would print an empty name in the [Agent] line) */
    for (const char *p = io; *p; p++)   /* tools#2: a path name (sendto, mmsg, tcp, tls, netmap, xdp) is printed: nothing else is taken */
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) { mset(err, errlen, "bad I/O path name"); return -1; }
    uint64_t rsum = 0;
    for (int i = 0; i < DQ_NRCODE; i++) {
        if (!*rc) { mset(err, errlen, "bad rcode list"); return -1; }
        char t[24];
        size_t l = strcspn(rc, ",");
        if (l == 0 || l >= sizeof t) { mset(err, errlen, "bad rcode list"); return -1; }
        memcpy(t, rc, l);
        t[l] = '\0';
        if (!dns_parse_uint(t, DQ_NUM_LIM, &c->rcode[i])) { mset(err, errlen, "bad rcode list"); return -1; }
        rsum += c->rcode[i];
        rc += l;
        if (i < DQ_NRCODE - 1) { if (*rc != ',') { mset(err, errlen, "bad rcode list"); return -1; } rc++; }
    }
    if (*rc) { mset(err, errlen, "bad rcode list"); return -1; }
    uint64_t hcount = r->h.count;
    if (!dq_hist_decode(&r->h, hb) || r->h.count != hcount) { mset(err, errlen, "bad histogram"); return -1; }
    r->h.sum_ns = 0;
    dq_msg_sum(m, "hsum", &r->h.sum_ns);
    /* "truncated" is newer than the other fields: an agent built before it does not send it (0); one that does must send a number */
    if (dq_msg_get(m, "truncated") && !dq_msg_u64(m, "truncated", &c->truncated)) { mset(err, errlen, "a result field is not a number"); return -1; }
    {   /* the TCP fields: each present one must be a number (the agent is not trusted); they are counts, nothing to add up with the rest */
        uint64_t tv = 0, kv = 0, pv = 0;
        if (dq_msg_get(m, "tcp")) {
            if (!dq_msg_u64(m, "tcp", &tv) || (dq_msg_get(m, "keepopen") && !dq_msg_u64(m, "keepopen", &kv)) || (dq_msg_get(m, "pipeline") && !dq_msg_u64(m, "pipeline", &pv)) ||
                (dq_msg_get(m, "t_connects") && !dq_msg_u64(m, "t_connects", &c->connects)) || (dq_msg_get(m, "t_connect_fails") && !dq_msg_u64(m, "t_connect_fails", &c->connect_fails)) ||
                (dq_msg_get(m, "t_resets") && !dq_msg_u64(m, "t_resets", &c->resets)) || (dq_msg_get(m, "t_server_closes") && !dq_msg_u64(m, "t_server_closes", &c->server_closes)) ||
                (dq_msg_get(m, "t_short_reads") && !dq_msg_u64(m, "t_short_reads", &c->short_reads)) || (dq_msg_get(m, "t_conn_sum") && !dq_msg_sum(m, "t_conn_sum", &c->conn_sum_ns)) ||
                (dq_msg_get(m, "t_conn_cnt") && !dq_msg_u64(m, "t_conn_cnt", &c->conn_cnt)) || (dq_msg_get(m, "t_conn_max") && !dq_msg_u64(m, "t_conn_max", &c->conn_max_ns)) ||
                (dq_msg_get(m, "t_gave_up") && !dq_msg_u64(m, "t_gave_up", &c->gave_up)) ||
                (dq_msg_get(m, "t_local_errors") && !dq_msg_u64(m, "t_local_errors", &c->local_errors)) || (dq_msg_get(m, "t_ports_short") && !dq_msg_u64(m, "t_ports_short", &c->ports_short)) ||
                (dq_msg_get(m, "t_port_rate") && !dq_msg_u64(m, "t_port_rate", &r->port_rate))) {
                mset(err, errlen, "a result field is not a number");
                return -1;
            }
            r->tcp = tv != 0;
            r->keepopen = kv != 0;
            r->pipeline = (unsigned)(pv > 65535 ? 65535 : pv);
        }
    }
    if (dq_msg_get(m, "tls")) {   /* the TLS fields: all of them come with "tls" */
        uint64_t tv = 0, rv = 0;
        if (!dq_msg_u64(m, "tls", &tv) || !dq_msg_u64(m, "tls_resume", &rv) || !dq_msg_u64(m, "tls_handshakes", &c->tls_handshakes) || !dq_msg_u64(m, "tls_resumed", &c->tls_resumed) ||
            !dq_msg_u64(m, "tls_errors", &c->tls_errors) || !dq_msg_sum(m, "tls_full_sum", &c->tls_full_sum_ns) || !dq_msg_sum(m, "tls_res_sum", &c->tls_res_sum_ns) || !dq_msg_u64(m, "tls_max", &c->tls_max_ns)) {
            mset(err, errlen, "a TLS field of a result is missing or not a number");
            return -1;
        }
        r->tls = tv != 0;
        r->tls_resume = rv != 0;
    }
    if (c->completed > c->sent || c->tls_resumed > c->tls_handshakes || c->lost > c->sent || rsum != c->completed || c->truncated > c->completed || hcount > c->completed || c->gave_up > thr || c->ports_short > thr || c->local_errors > c->connect_fails || (hcount && hmin > hmax)) {
        mset(err, errlen, "the counts of a result do not add up");
        return -1;
    }
    r->h.min_ns = hcount ? hmin : UINT64_MAX;
    r->h.max_ns = hmax;
    r->run_s = (double)run_ns / 1e9;
    r->threads = (unsigned)(thr > 65536 ? 65536 : thr);
    r->sockets = (unsigned)(sock > 65536 ? 65536 : sock);
    strcpy(r->io_buf, io);
    r->io_name = r->io_buf;
    return 0;
}

/* ---------------------------------------------------------------- the options of an agent and of a controller */
int dq_agent_check_tokens(char **t, int n, char *err, size_t errlen) {
    static const char *const banned[] = { "--agent", "--agents", "--agent-key", "--agent-no-key", "--no-local", "--reflect", "--help", "--version" };
    for (int i = 0; i < n; i++) {
        for (size_t k = 0; k < sizeof banned / sizeof banned[0]; k++)
            if (dq_tok_is(t[i], banned[k])) { snprintf(err, errlen, "the option %.40s is not taken from a controller", t[i]); return -1; }
        if (!strcmp(t[i], "-h") || !strcmp(t[i], "-V")) { snprintf(err, errlen, "the option %.40s is not taken from a controller", t[i]); return -1; }
    }
    return 0;
}

#ifdef __FreeBSD__
bool dq_ctl_over_netmap(const dq_cfg_t *c, dq_sock_t s) {
    if (!c->iface[0] || !(c->io == DQ_IO_NETMAP || c->io == DQ_IO_AUTO)) return false;   /* auto with --iface is netmap on FreeBSD */
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    struct ifaddrs *ifa;
    if (getsockname(s, (struct sockaddr *)&ss, &sl) < 0 || getifaddrs(&ifa) < 0) return false;
    bool on = false;
    for (const struct ifaddrs *p = ifa; p && !on; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != ss.ss_family || strcmp(p->ifa_name, c->iface)) continue;
        if (ss.ss_family == AF_INET)
            on = ((const struct sockaddr_in *)(const void *)p->ifa_addr)->sin_addr.s_addr == ((const struct sockaddr_in *)(const void *)&ss)->sin_addr.s_addr;
        else if (ss.ss_family == AF_INET6)
            on = !memcmp(&((const struct sockaddr_in6 *)(const void *)p->ifa_addr)->sin6_addr, &((const struct sockaddr_in6 *)(const void *)&ss)->sin6_addr, 16);
    }
    freeifaddrs(ifa);
    return on;
}
#else
bool dq_ctl_over_netmap(const dq_cfg_t *c, dq_sock_t s) { (void)c; (void)s; return false; }
#endif

static void netmap_why(const dq_cfg_t *c, char *err, size_t errlen) {
    snprintf(err, errlen, "netmap on %.40s takes that interface from the host stack while it runs, and the control connection runs over it: "
             "connect the controller and the agent over another interface, or send with --io sendto or mmsg on this host", c->iface);
}

/* the controller-only options are not sent: --agents V, --agent-key V, --agent-timeout V, --no-local, -j / --json, -S V / --interval V; -r is harmless */
int dq_ctl_args(const dq_cfg_t *c, int argc, char **argv, unsigned k, unsigned i, dq_args_t *a, char *err, size_t errlen) {
    memset(a, 0, sizeof *a);
    for (int j = 0; j < argc; j++) {
        const char *t = argv[j];
        bool skip_val = false;
        if (dq_tok_is(t, "--agents") || dq_tok_is(t, "--agent-key") || dq_tok_is(t, "--agent-timeout") || dq_tok_is(t, "--interval")) skip_val = !strchr(t, '=');
        else if (!strcmp(t, "--no-local") || !strcmp(t, "--json") || !strcmp(t, "-j")) skip_val = false;
        else if (!strcmp(t, "-S")) skip_val = true;
        else if (t[0] == '-' && t[1] == 'S' && t[2]) skip_val = false;   /* -S1 */
        else { if (dq_args_add(a, t, err, errlen) < 0) { dq_args_free(a); return -1; } continue; }
        if (skip_val) j++;
    }
    char v[160];
    if (c->rate) { snprintf(v, sizeof v, "%" PRIu64, dq_share(c->rate, k, i)); if (dq_args_add(a, "-Q", err, errlen) < 0 || dq_args_add(a, v, err, errlen) < 0) goto fail; }
    if (c->count) {
        uint64_t s = dq_share(c->count, k, i);
        if (s == 0) { mset(err, errlen, "-N: fewer queries than senders"); goto fail; }
        snprintf(v, sizeof v, "%" PRIu64, s);
        if (dq_args_add(a, "-N", err, errlen) < 0 || dq_args_add(a, v, err, errlen) < 0) goto fail;
    }
    if (c->inflight) {
        uint64_t s = dq_share(c->inflight, k, i);
        snprintf(v, sizeof v, "%" PRIu64, s ? s : 1);
        if (dq_args_add(a, "-q", err, errlen) < 0 || dq_args_add(a, v, err, errlen) < 0) goto fail;
    }
    if (c->srcpfx.on) {
        dq_srcpfx_t sl;
        if (!dq_prefix_slice(&c->srcpfx, k, i, &sl)) { mset(err, errlen, "-b: the prefix is too short to be shared by the senders"); goto fail; }
        dq_prefix_format(&sl, v, sizeof v);
        if (dq_args_add(a, "-b", err, errlen) < 0 || dq_args_add(a, v, err, errlen) < 0) goto fail;
    }
    snprintf(v, sizeof v, "%" PRIu64, (uint64_t)(c->seed + (uint64_t)i * 0x9E3779B97F4A7C15ull));
    if (dq_args_add(a, "--seed", err, errlen) < 0 || dq_args_add(a, v, err, errlen) < 0) goto fail;
    return 0;
fail:
    dq_args_free(a);
    return -1;
}

/* ---------------------------------------------------------------- the agent */
typedef struct { const dq_cfg_t *ac; dq_run_fn run; } agent_app_t;

static int agent_one(void *app, char **toks, int nt, dq_sock_t ctl, const dq_run_hooks_t *hk, dq_msgb_t *res, char *err, size_t errlen) {
    const agent_app_t *a = app;
    dq_cfg_t cfg;
    dq_cfg_default(&cfg);
    if (dq_agent_check_tokens(toks, nt, err, errlen) < 0 || dq_parse_args(&cfg, nt, toks, err, errlen) < 0) return -1;
    dq_cfg_take_host(&cfg, a->ac);   /* this host's sending path, from the agent's own command line */
    if (dq_cfg_check(&cfg, err, errlen) < 0) return -1;
    if (dq_ctl_over_netmap(&cfg, ctl)) { netmap_why(&cfg, err, errlen); return -1; }
    cfg.json = false;
    cfg.interval = 0;
    static dq_report_t rep;
    if (a->run(&cfg, hk, &rep, err, errlen) < 0) return -1;
    dq_result_put(res, &rep);
    return 0;
}

int dq_agent_serve(const dq_cfg_t *c, dq_run_fn run, const atomic_bool *quit, atomic_bool *stop) {
    agent_app_t a = { c, run };
    dq_srv_t v = { .tool = "dnsqps", .addr = c->agent, .keyfile = c->agent_key, .timeout = c->agent_timeout, .run = agent_one, .app = &a };
    return dq_srv_loop(&v, quit, stop);
}

/* ---------------------------------------------------------------- the controller */
typedef struct {
    const dq_cfg_t *c;
    int argc;
    char **argv;
    unsigned k, first;   /* the senders, and the number of the first agent among them */
    dq_report_t *rep;    /* by agent */
} ctl_app_t;

static int ctl_app_args(void *app, unsigned i, dq_args_t *a, char *err, size_t errlen) {
    const ctl_app_t *p = app;
    return dq_ctl_args(p->c, p->argc, p->argv, p->k, p->first + i, a, err, errlen);
}

static int ctl_app_check(void *app, dq_sock_t s, char *err, size_t errlen) {
    const ctl_app_t *p = app;
    if (p->c->no_local || !dq_ctl_over_netmap(p->c, s)) return 0;
    netmap_why(p->c, err, errlen);
    return -1;
}

static int ctl_app_result(void *app, unsigned i, const dq_msg_t *m, char *err, size_t errlen) {
    const ctl_app_t *p = app;
    return dq_result_get(m, &p->rep[i], err, errlen);
}

/* what one sender did.  One that gave up says so in its own log only, which is on another host: a merged report of fewer queries than asked must not pass for a whole run */
static void sender_line(FILE *st, const char *who, const char *name, const dq_report_t *r, double timeout) {
    fprintf(st, "[%s%s] sent %" PRIu64 ", completed %" PRIu64 ", lost %" PRIu64 ", %.1f qps, I/O path %s\n", who, name, r->c.sent, r->c.completed, r->c.lost,
            r->run_s > 0 ? (double)r->c.completed / r->run_s : 0.0, r->io_name ? r->io_name : "");
    if (r->c.gave_up) fprintf(st, "[%s%s] stopped early: %" PRIu64 " of %u thread(s) gave up, no connection to the server for %.1f s\n", who, name, r->c.gave_up, r->threads, timeout);
    if (r->c.local_errors || r->c.ports_short)
        fprintf(st, "[%s%s] trouble of that host: %" PRIu64 " connection(s) could not be started (source ports, descriptors, buffers, a packet filter), %" PRIu64 " of %u thread(s) used up half of their ports\n", who, name, r->c.local_errors, r->c.ports_short, r->threads);
}

int dq_controller(dq_cfg_t *c, int argc, char **argv, dq_run_fn run, atomic_bool *stop, FILE *st) {
    char err[300];
    ctl_app_t app = { .c = c, .argc = argc, .argv = argv };
    dq_ctl_t x = { .tool = "dnsqps", .timeout = c->agent_timeout, .args = ctl_app_args, .check = ctl_app_check, .result = ctl_app_result, .app = &app, .stop = stop };
    if (dq_ctl_init(&x, c->agents) < 0) return 2;
    int rcx = 2;
    const unsigned k = x.n + (c->no_local ? 0 : 1);
    app.k = k;
    app.first = c->no_local ? 0 : 1;
    app.rep = calloc(DQ_MAXAGENTS, sizeof *app.rep);
    if (!app.rep) { fprintf(stderr, "dnsqps: out of memory\n"); goto done; }
    if (dq_ctl_start(&x, c->agent_key) < 0) goto done;

    /* this host's share, and the run: the hooks wait for every agent's READY, send GO and add the agents' progress */
    dq_report_t local;
    memset(&local, 0, sizeof local);
    dq_hist_init(&local.h);
    local.io_name = "";
    int lrc = 0;
    if (!c->no_local) {
        dq_cfg_t lc = *c;
        dq_args_t la;
        if (dq_ctl_args(c, argc, argv, k, 0, &la, err, sizeof err) < 0) { fprintf(stderr, "dnsqps: %s\n", err); goto done; }
        /* the same shares the agents get, applied to this process's configuration */
        if (c->rate) lc.rate = dq_share(c->rate, k, 0);
        if (c->count) lc.count = dq_share(c->count, k, 0);
        if (c->inflight) lc.inflight = dq_share(c->inflight, k, 0) ? dq_share(c->inflight, k, 0) : 1;
        if (c->srcpfx.on) dq_prefix_slice(&c->srcpfx, k, 0, &lc.srcpfx);
        dq_args_free(&la);
        lc.agents[0] = '\0';
        dq_run_hooks_t hk = { dq_ctl_ready, dq_ctl_tick, &x };
        lrc = run(&lc, &hk, &local, err, sizeof err);
        if (lrc < 0) {
            if (!x.fail[0]) fprintf(stderr, "dnsqps: %s\n", err);
            goto abort_all;
        }
    } else {
        if (dq_ctl_ready(&x) < 0) goto abort_all;
        uint64_t p_sent = 0, p_done = 0, p_lost = 0, p_ls = 0, p_lc = 0, t0 = dq_now_ns(), last = t0, next = t0 + (uint64_t)(c->interval * 1e9);
        for (;;) {
            if (dq_ctl_complete(&x) || x.fail[0] || atomic_load(stop)) break;
            dq_livesum_t s = { 0 };
            dq_ctl_tick(&x, &s);
            if (c->interval > 0 && dq_now_ns() >= next) {
                uint64_t now = dq_now_ns();
                dq_print_interval(st, (double)(now - t0) / 1e9, (double)(now - last) / 1e9, s.sent - p_sent, s.done - p_done, s.lost - p_lost, s.lat_sum - p_ls, s.lat_cnt - p_lc);
                p_sent = s.sent; p_done = s.done; p_lost = s.lost; p_ls = s.lat_sum; p_lc = s.lat_cnt;
                last = now;
                next += (uint64_t)(c->interval * 1e9);
            }
            dq_ctl_poll(&x, 10);
        }
    }

    /* the results of the agents: they finish about when this host does; the bound is the query timeout and then some */
    if (dq_ctl_wait(&x, c->timeout + 30.0) < 0) goto abort_all;

    /* the merged report: sums of the counters, the histograms added (the buckets are the same everywhere: exact), the longest run time */
    {
        static dq_report_t rep;
        memset(&rep, 0, sizeof rep);
        dq_hist_init(&rep.h);
        char iob[24] = "";
        bool same_io = true;
        unsigned nsend = 0;
        if (!c->no_local) {
            dq_counts_add(&rep.c, &local.c);
            dq_hist_merge(&rep.h, &local.h);
            rep.run_s = local.run_s;
            rep.threads = local.threads;
            snprintf(iob, sizeof iob, "%s", local.io_name ? local.io_name : "");
            rep.port_rate = local.port_rate;
            nsend++;
        }
        for (unsigned i = 0; i < x.n; i++) {
            const dq_report_t *r = &app.rep[i];
            dq_counts_add(&rep.c, &r->c);
            dq_hist_merge(&rep.h, &r->h);
            if (r->run_s > rep.run_s) rep.run_s = r->run_s;
            rep.threads += r->threads;
            rep.port_rate += r->port_rate;
            if (!iob[0]) snprintf(iob, sizeof iob, "%s", r->io_name);
            else if (strcmp(iob, r->io_name)) same_io = false;
            nsend++;
        }
        snprintf(rep.io_buf, sizeof rep.io_buf, "%s", same_io ? iob : "mixed");
        rep.io_name = rep.io_buf;
        rep.sockets = c->sockets;
        rep.tcp = c->qo.tcp;   /* (the senders ran the controller's options: the report says what they did) */
        rep.keepopen = c->qo.keepopen;
        rep.pipeline = c->pipeline;
        rep.tls = c->qo.tls;
        rep.tls_resume = !c->tls_no_resume;
        snprintf(rep.server, sizeof rep.server, "%.200s:%d, %u senders", c->server, c->port, nsend);
        for (unsigned i = 0; i < x.n; i++) sender_line(st, "Agent ", x.ag[i].name, &app.rep[i], c->timeout);
        if (!c->no_local) sender_line(st, "Local", "", &local, c->timeout);
        fflush(st);
        if (c->json) dq_print_json(stdout, &rep);
        else dq_print_text(stdout, &rep);
        fflush(stdout);
        rcx = ((rep.c.sent > 0 || rep.c.connect_fails > 0 || rep.c.tls_errors > 0) && rep.c.completed == 0) ? 1 : 0;
        if (rcx) fprintf(stderr, "dnsqps: no answer at all (is the server up at %s:%d?)\n", c->server, c->port);
        goto done;
    }
abort_all:
    atomic_store(stop, true);
    rcx = dq_ctl_abort(&x);
done:
    dq_ctl_free(&x);
    free(app.rep);
    return rcx;
}
