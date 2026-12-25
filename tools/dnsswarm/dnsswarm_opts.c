/* dnsswarm: the command line.  Every value is checked: on an agent the options come from the network. */
#include "dnsswarm.h"
#include "dns_wire.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

enum { OPT_SERVER = 1, OPT_PORT, OPT_FILE, OPT_NAME, OPT_QTYPES, OPT_ZIPF, OPT_MISS, OPT_TIME, OPT_COUNT, OPT_RATE, OPT_CLIENTS, OPT_FORWARDERS, OPT_CACHE, OPT_BURST, OPT_FLASH, OPT_SYNC,
       OPT_TIMEOUT, OPT_BACKOFF, OPT_MAXTIMEOUT, OPT_TRIES, OPT_SELECT, OPT_DEAD, OPT_REPROBE, OPT_EDNSTO, OPT_EDNSHOLD, OPT_BUFSIZE, OPT_NOEDNS, OPT_NOCOOKIE, OPT_DO, OPT_CD, OPT_NORD,
       OPT_TCP, OPT_INTERVAL, OPT_JSON, OPT_SEED, OPT_THREADS, OPT_OUTST, OPT_BINDADDR, OPT_BINDADDRS, OPT_BINDIFACE, OPT_PREFIX, OPT_ANYSRC, OPT_AGENT, OPT_AGENTS, OPT_AGENTKEY,
       OPT_AGENTTO, OPT_NOLOCAL, OPT_AGENTNOKEY, OPT_HELP, OPT_VERSION };
/* who an option is for: LOAD goes from a controller to its agents, SHARE too but each gets its part; HOST describes one sender; SELF is this process's */
enum { LOAD, SHARE, HOST, SELF };
typedef struct { const char *name; char sname; bool arg; uint8_t cls; int id; } opt_t;
static const opt_t OPTS[] = {
    {"server", 's', true, LOAD, OPT_SERVER}, {"port", 'p', true, LOAD, OPT_PORT}, {"file", 'd', true, LOAD, OPT_FILE}, {"name", 'n', true, LOAD, OPT_NAME},
    {"qtypes", 'q', true, LOAD, OPT_QTYPES}, {"zipf", 0, true, LOAD, OPT_ZIPF}, {"miss", 0, true, LOAD, OPT_MISS}, {"time", 'l', true, LOAD, OPT_TIME},
    {"count", 'N', true, SHARE, OPT_COUNT}, {"rate", 'Q', true, SHARE, OPT_RATE}, {"clients", 'c', true, SHARE, OPT_CLIENTS},
    {"forwarders", 0, true, LOAD, OPT_FORWARDERS}, {"cache-size", 0, true, LOAD, OPT_CACHE}, {"burst", 0, true, LOAD, OPT_BURST}, {"flash", 0, true, LOAD, OPT_FLASH},
    {"sync", 0, true, LOAD, OPT_SYNC}, {"timeout", 't', true, LOAD, OPT_TIMEOUT}, {"backoff", 0, true, LOAD, OPT_BACKOFF},
    {"max-timeout", 0, true, LOAD, OPT_MAXTIMEOUT}, {"tries", 0, true, LOAD, OPT_TRIES}, {"select", 0, true, LOAD, OPT_SELECT},
    {"dead-after", 0, true, LOAD, OPT_DEAD}, {"reprobe", 0, true, LOAD, OPT_REPROBE}, {"edns-timeouts", 0, true, LOAD, OPT_EDNSTO},
    {"edns-hold", 0, true, LOAD, OPT_EDNSHOLD}, {"bufsize", 0, true, LOAD, OPT_BUFSIZE}, {"no-edns", 0, false, LOAD, OPT_NOEDNS},
    {"no-cookie", 0, false, LOAD, OPT_NOCOOKIE}, {"do", 0, true, LOAD, OPT_DO}, {"cd", 0, true, LOAD, OPT_CD}, {"no-rd", 0, false, LOAD, OPT_NORD},
    {"tcp", 0, false, LOAD, OPT_TCP}, {"interval", 'S', true, SELF, OPT_INTERVAL}, {"json", 'j', false, SELF, OPT_JSON}, {"seed", 0, true, SHARE, OPT_SEED},
    {"threads", 'T', true, HOST, OPT_THREADS}, {"max-outstanding", 0, true, HOST, OPT_OUTST}, {"bind-addr", 0, true, HOST, OPT_BINDADDR},
    {"bind-addrs", 0, true, HOST, OPT_BINDADDRS}, {"bind-iface", 0, true, HOST, OPT_BINDIFACE}, {"bind-prefix", 'b', true, HOST, OPT_PREFIX},
    {"allow-any-source", 0, false, HOST, OPT_ANYSRC}, {"agent", 0, true, SELF, OPT_AGENT}, {"agents", 0, true, SELF, OPT_AGENTS},
    {"agent-key", 0, true, SELF, OPT_AGENTKEY}, {"agent-timeout", 0, true, SELF, OPT_AGENTTO}, {"no-local", 0, false, SELF, OPT_NOLOCAL},
    {"agent-no-key", 0, false, SELF, OPT_AGENTNOKEY}, {"help", 'h', false, SELF, OPT_HELP}, {"version", 'V', false, SELF, OPT_VERSION},
};
#define NOPTS (sizeof OPTS / sizeof OPTS[0])

void sw_cfg_default(sw_cfg_t *c) {
    memset(c, 0, sizeof *c);
    c->port = 53;
    strcpy(c->qtypes, "A");
    c->zipf = 1;
    c->rate = 100;
    c->clients = 100;
    c->cache_size = 1000;
    c->threads = 1;
    c->outstanding = 10000;
    c->timeout = 1;
    c->max_timeout = 10;
    c->reprobe = 30;
    c->edns_hold = 300;
    c->agent_timeout = 60;
    c->cc = (sw_ccfg_t){ .select = SW_SEL_RTT, .backoff = 2, .tries = 3, .dead_after = 5, .edns = true, .cookies = true, .rd = true, .bufsize = 1232, .edns_timeouts = 2 };
}

/* the option at argv[*j] and its value ("--name=V", "--name V", "-xV", "-x V", "@SERVER"); *j moves on to the last word of it.  NULL = error */
static const opt_t *opt_next(int argc, char **argv, int *j, const char **val, char *err, size_t errlen) {
    const char *t = argv[*j];
    const opt_t *o = NULL;
    *val = NULL;
    if (t[0] == '@') { *val = t + 1; return &OPTS[0]; }
    if (t[0] == '-' && t[1] == '-') {
        size_t l = strcspn(t + 2, "=");
        for (size_t i = 0; i < NOPTS && !o; i++)
            if (strlen(OPTS[i].name) == l && !strncmp(OPTS[i].name, t + 2, l)) o = &OPTS[i];
        if (o && t[2 + l]) *val = t + 3 + l;
    } else if (t[0] == '-' && t[1]) {
        for (size_t i = 0; i < NOPTS && !o; i++)
            if (OPTS[i].sname == t[1]) o = &OPTS[i];
        if (o && t[2]) *val = t + 2;
    }
    if (!o) { snprintf(err, errlen, "unknown option '%.60s' (--help lists them)", t); return NULL; }
    if (!o->arg && *val) { snprintf(err, errlen, "--%s takes no value", o->name); return NULL; }
    if (o->arg && !*val) {
        if (*j + 1 >= argc) { snprintf(err, errlen, "--%s needs a value", o->name); return NULL; }
        *val = argv[++*j];
    }
    return o;
}

static bool cpy(char *d, size_t n, const char *s) {
    size_t l = strlen(s);
    if (!l || l >= n) return false;
    memcpy(d, s, l + 1);
    return true;
}

/* n numbers with ':' between them */
static bool nums(const char *s, double *out, unsigned n, double min, double max) {
    char b[80];
    if (!cpy(b, sizeof b, s)) return false;
    char *p = b;
    for (unsigned i = 0; i < n; i++) {
        char *c = strchr(p, ':');
        if ((c != NULL) != (i + 1 < n)) return false;
        if (c) *c = '\0';
        if (!dq_parse_dbl(p, &out[i], min, max)) return false;
        if (c) p = c + 1;
    }
    return true;
}

static bool add_list(const char *s, bool (*add)(sw_cfg_t *c, const char *one), sw_cfg_t *c) {
    char b[4096];
    if (!cpy(b, sizeof b, s)) return false;
    for (char *p = b; p; ) {
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';
        if (!add(c, p)) return false;
        p = comma ? comma + 1 : NULL;
    }
    return true;
}

static bool add_server(sw_cfg_t *c, const char *s) {
    char h[256];
    int port;
    return c->nserver < SW_MAXSRV && dq_split_hostport(s, h, sizeof h, &port) && cpy(c->server[c->nserver++], sizeof c->server[0], s);
}

static bool add_src(sw_cfg_t *c, const char *s) {
    int fam;
    if (c->nsrc >= SW_MAXSRC || !dq_parse_ip(s, c->src[c->nsrc].ip, &fam)) return false;
    c->src[c->nsrc++].v6 = fam == 2;
    return true;
}

static bool uint_in(const char *v, unsigned *out, unsigned min, unsigned max) {
    uint64_t u;
    if (!dq_parse_u64(v, &u, max) || u < min) return false;
    *out = (unsigned)u;
    return true;
}

static bool set_one(sw_cfg_t *c, int id, const char *v) {
    unsigned u;
    double d[3];
    switch (id) {
    case OPT_SERVER: return add_list(v, add_server, c);
    case OPT_PORT: return uint_in(v, &u, 1, 65535) && (c->port = (int)u);
    case OPT_FILE: return cpy(c->file, sizeof c->file, v);
    case OPT_NAME: return c->nname < SW_MAXNAMEOPT && cpy(c->name[c->nname++], sizeof c->name[0], v);
    case OPT_QTYPES: return cpy(c->qtypes, sizeof c->qtypes, v);
    case OPT_ZIPF: return dq_parse_dbl(v, &c->zipf, 0, 10);
    case OPT_MISS: return dq_parse_dbl(v, &c->miss, 0, 1);
    case OPT_TIME: return dq_parse_dbl(v, &c->duration, 0.001, 1e7);
    case OPT_COUNT: return dq_parse_u64(v, &c->count, (uint64_t)1 << 50) && c->count;
    case OPT_RATE: return dq_parse_dbl(v, &c->rate, 0, 1e7);
    case OPT_CLIENTS: return uint_in(v, &c->clients, 1, 1000000);
    case OPT_FORWARDERS: return dq_parse_dbl(v, &c->forwarders, 0, 1);
    case OPT_CACHE: return uint_in(v, &c->cache_size, 1, 10000000);
    case OPT_BURST: if (!nums(v, d, 2, 0.001, 86400)) return false; c->burst_on = d[0]; c->burst_off = d[1]; return true;
    case OPT_FLASH: if (!nums(v, d, 3, 0, 1e6) || d[1] <= 0 || d[2] <= 1) return false; c->flash_at = d[0]; c->flash_len = d[1]; c->flash_factor = d[2]; return true;
    case OPT_SYNC: return dq_parse_dbl(v, &c->sync, 0.01, 1e6);
    case OPT_TIMEOUT: return dq_parse_dbl(v, &c->timeout, 0.001, 3600);
    case OPT_BACKOFF: return dq_parse_dbl(v, &c->cc.backoff, 1, 10);
    case OPT_MAXTIMEOUT: return dq_parse_dbl(v, &c->max_timeout, 0.001, 3600);
    case OPT_TRIES: return uint_in(v, &c->cc.tries, 1, 50);
    case OPT_SELECT:
        for (int i = 0; i < 3; i++)
            if (!strcmp(v, (const char *const[]){ "rtt", "rr", "random" }[i])) { c->cc.select = i; return true; }
        return false;
    case OPT_DEAD: return uint_in(v, &c->cc.dead_after, 1, 255);
    case OPT_REPROBE: return dq_parse_dbl(v, &c->reprobe, 0.001, 300);   /* RFC 2308 7.2: five minutes at most */
    case OPT_EDNSTO: return uint_in(v, &c->cc.edns_timeouts, 1, 255);
    case OPT_EDNSHOLD: return dq_parse_dbl(v, &c->edns_hold, 0.001, 86400);
    case OPT_BUFSIZE: if (!uint_in(v, &u, 512, 65535)) return false; c->cc.bufsize = (uint16_t)u; return true;
    case OPT_NOEDNS: c->cc.edns = false; return true;
    case OPT_NOCOOKIE: c->cc.cookies = false; return true;
    case OPT_DO: return dq_parse_dbl(v, &c->dobit, 0, 1);
    case OPT_CD: return dq_parse_dbl(v, &c->cd, 0, 1);
    case OPT_NORD: c->cc.rd = false; return true;
    case OPT_TCP: c->cc.tcp_only = true; return true;
    case OPT_INTERVAL: return dq_parse_dbl(v, &c->interval, 0.1, 86400);
    case OPT_JSON: c->json = true; return true;
    case OPT_SEED: return dns_parse_uint(v, UINT64_MAX, &c->seed);
    case OPT_THREADS: return uint_in(v, &c->threads, 1, SW_MAXTHREADS);
    case OPT_OUTST: return uint_in(v, &c->outstanding, 1, SW_SLOTS_MAX * SW_MAXTHREADS);
    case OPT_BINDADDR: return add_src(c, v);
    case OPT_BINDADDRS: return add_list(v, add_src, c);
    case OPT_BINDIFACE: return cpy(c->iface, sizeof c->iface, v);
    case OPT_PREFIX: return dq_parse_prefix(v, &c->pfx);
    case OPT_ANYSRC: c->allow_any_source = true; return true;
    case OPT_AGENT: return cpy(c->agent, sizeof c->agent, v);
    case OPT_AGENTS: return cpy(c->agents, sizeof c->agents, v);
    case OPT_AGENTKEY: return cpy(c->agent_key, sizeof c->agent_key, v);
    case OPT_AGENTTO: return dq_parse_dbl(v, &c->agent_timeout, 0.1, 3600);
    case OPT_NOLOCAL: c->no_local = true; return true;
    case OPT_AGENTNOKEY: c->agent_no_key = true; return true;
    case OPT_HELP: c->help = true; return true;
    default: c->version = true; return true;
    }
}

int sw_parse_args(sw_cfg_t *c, int argc, char **argv, char *err, size_t errlen) {
    for (int j = 0; j < argc; j++) {
        const char *v;
        const opt_t *o = opt_next(argc, argv, &j, &v, err, errlen);
        if (!o) return -1;
        if (!set_one(c, o->id, v)) { snprintf(err, errlen, "bad value '%.60s' for --%s", v ? v : "", o->name); return -1; }
        if (!c->load_opt && (o->cls == LOAD || o->cls == SHARE)) c->load_opt = o->name;
    }
    return 0;
}

static int check_agent(const sw_cfg_t *c, char *err, size_t errlen) {
    char h[256];
    int port;
    if (c->agent[0]) {
        if (c->agents[0] || c->no_local || !dq_hostport_strict(c->agent, h, sizeof h, &port)) {
            snprintf(err, errlen, "--agent needs ADDR:PORT, and no --agents or --no-local with it");
            return -1;
        }
        if (c->load_opt) { snprintf(err, errlen, "--agent takes its load from the controller: no --%s with it", c->load_opt); return -1; }
        if (!strcmp(h, "0.0.0.0") || !strcmp(h, "::") || !strcmp(h, "*")) { snprintf(err, errlen, "--agent: bind to one address of this host, not a wildcard"); return -1; }
        /* a controller can make an agent send a load anywhere and read the files the agent can read: off loopback a key is the default */
        if (!c->agent_key[0] && !c->agent_no_key && strncmp(h, "127.", 4) && strcmp(h, "::1")) {
            snprintf(err, errlen, "--agent on %.100s needs --agent-key FILE (or --agent-no-key, on a private network where every host may control this one)", h);
            return -1;
        }
        return 0;
    }
    if (c->agent_no_key) { snprintf(err, errlen, "--agent-no-key belongs to --agent"); return -1; }
    if (!c->agents[0]) {
        if (!c->no_local && !c->agent_key[0]) return 0;
        snprintf(err, errlen, "%s", c->no_local ? "--no-local needs --agents" : "--agent-key needs --agent or --agents");
        return -1;
    }
    char b[sizeof c->agents];
    strcpy(b, c->agents);
    unsigned n = 0;
    for (char *p = b; p; n++) {
        char *comma = strchr(p, ',');
        if (comma) *comma = '\0';
        if (!dq_hostport_strict(p, h, sizeof h, &port)) { snprintf(err, errlen, "--agents: '%.60s' is not HOST:PORT", p); return -1; }
        p = comma ? comma + 1 : NULL;
    }
    if (n > DQ_MAXAGENTS) { snprintf(err, errlen, "--agents: more than %d agents", DQ_MAXAGENTS); return -1; }
    return 0;
}

static uint64_t ns_of(double s) { return (uint64_t)(s * 1e9); }

int sw_cfg_check(sw_cfg_t *c, char *err, size_t errlen) {
    if (check_agent(c, err, errlen) < 0) return -1;
    if (c->pfx.on && (c->nsrc || c->iface[0])) { snprintf(err, errlen, "-b ADDR/LEN cannot be combined with --bind-addr, --bind-addrs or --bind-iface"); return -1; }
    if (c->pfx.on && !c->allow_any_source && !dq_prefix_reserved(&c->pfx) && (c->pfx.v6 || c->pfx.base[0] != 127 || c->pfx.len < 8)) {
        snprintf(err, errlen, "-b: only ranges for tests are taken (198.18.0.0/15, 240.0.0.0/4, 127.0.0.0/8, 2001:db8::/32); --allow-any-source if the range is yours");
        return -1;
    }
    if (c->iface[0] && sw_src_iface(c, err, errlen) < 0) return -1;
    c->iface[0] = '\0';   /* (its addresses are in src now: a second check does not add them again) */
    if (c->agent[0]) return 0;
    if (!c->nserver) { snprintf(err, errlen, "no server: name the server to test with -s (there is no default)"); return -1; }
    if (!c->file[0] && !c->nname) { snprintf(err, errlen, "no names: give -d FILE or -n NAME"); return -1; }
    if (!c->rate && !c->sync) { snprintf(err, errlen, "a rate of 0 needs --sync"); return -1; }
    if (c->flash_factor && !c->rate) { snprintf(err, errlen, "--flash multiplies the rate: it must not be 0"); return -1; }
    if (c->threads > c->clients) c->threads = c->clients;
    if (!c->duration && !c->count) c->duration = 10;
    if (c->max_timeout < c->timeout) c->max_timeout = c->timeout;
    c->cc.nsrv = c->nserver;
    c->cc.timeout_ns = ns_of(c->timeout);
    c->cc.max_timeout_ns = ns_of(c->max_timeout);
    c->cc.reprobe_ns = ns_of(c->reprobe);
    c->cc.edns_hold_ns = ns_of(c->edns_hold);
    return 0;
}

int sw_agent_check_tokens(int argc, char **argv, char *err, size_t errlen) {
    for (int j = 0; j < argc; j++) {
        const char *v;
        const opt_t *o = opt_next(argc, argv, &j, &v, err, errlen);
        if (!o) return -1;
        if (o->cls == HOST || o->cls == SELF) { snprintf(err, errlen, "the option --%s is not taken from a controller", o->name); return -1; }
    }
    return 0;
}

int sw_ctl_args(const sw_cfg_t *c, int argc, char **argv, unsigned k, unsigned i, dq_args_t *a, char *err, size_t errlen) {
    char b[1100];
    a->n = 0;
    for (int j = 0; j < argc; j++) {
        const char *v;
        const opt_t *o = opt_next(argc, argv, &j, &v, err, errlen);
        if (!o) goto fail;
        if (o->cls != LOAD) continue;
        if (snprintf(b, sizeof b, "--%s%s%s", o->name, v ? "=" : "", v ? v : "") >= (int)sizeof b) { snprintf(err, errlen, "the value of --%s is too long to send", o->name); goto fail; }
        if (dq_args_add(a, b, err, errlen) < 0) goto fail;
    }
    uint64_t cl = dq_share(c->clients, k, i), n = dq_share(c->count, k, i);
    if (!cl || (c->count && !n)) { snprintf(err, errlen, "fewer %s than senders", cl ? "lookups (-N)" : "clients (-c)"); goto fail; }
    snprintf(b, sizeof b, "--clients=%" PRIu64, cl);
    if (dq_args_add(a, b, err, errlen) < 0) goto fail;
    snprintf(b, sizeof b, "--rate=%.9f", c->rate * (double)cl / c->clients);
    if (dq_args_add(a, b, err, errlen) < 0) goto fail;
    snprintf(b, sizeof b, "--count=%" PRIu64, n);
    if (n && dq_args_add(a, b, err, errlen) < 0) goto fail;
    snprintf(b, sizeof b, "--seed=%" PRIu64, (uint64_t)(c->seed + i * 0x9E3779B97F4A7C15ull));
    if (dq_args_add(a, b, err, errlen) < 0) goto fail;
    return 0;
fail:
    dq_args_free(a);
    return -1;
}
