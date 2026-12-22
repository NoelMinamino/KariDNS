/* dnsherd: the command line.  Every value is checked: on an agent the options come from the network. */
#include "dnsherd.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

enum { O_SERVER = 1, O_PORT, O_FILE, O_NAME, O_QTYPES, O_ZIPF, O_MISS, O_TIME, O_COUNT, O_RATE, O_CLIENTS, O_FORWARDERS, O_CACHE, O_BURST, O_FLASH, O_SYNC,
       O_TIMEOUT, O_BACKOFF, O_MAXTIMEOUT, O_TRIES, O_SELECT, O_DEAD, O_REPROBE, O_EDNSTO, O_EDNSHOLD, O_BUFSIZE, O_NOEDNS, O_NOCOOKIE, O_DO, O_CD, O_NORD,
       O_TCP, O_INTERVAL, O_JSON, O_SEED, O_THREADS, O_OUTST, O_BINDADDR, O_BINDADDRS, O_BINDIFACE, O_PREFIX, O_ANYSRC, O_AGENT, O_AGENTS, O_AGENTKEY,
       O_AGENTTO, O_NOLOCAL, O_AGENTNOKEY, O_HELP, O_VERSION };
/* who an option is for: LOAD goes from a controller to its agents, SHARE too but each gets its part; HOST describes one sender; SELF is this process's */
enum { LOAD, SHARE, HOST, SELF };
typedef struct { const char *name; char sname; bool arg; uint8_t cls; int id; } opt_t;
static const opt_t OPTS[] = {
    {"server", 's', true, LOAD, O_SERVER}, {"port", 'p', true, LOAD, O_PORT}, {"file", 'd', true, LOAD, O_FILE}, {"name", 'n', true, LOAD, O_NAME},
    {"qtypes", 'q', true, LOAD, O_QTYPES}, {"zipf", 0, true, LOAD, O_ZIPF}, {"miss", 0, true, LOAD, O_MISS}, {"time", 'l', true, LOAD, O_TIME},
    {"count", 'N', true, SHARE, O_COUNT}, {"rate", 'Q', true, SHARE, O_RATE}, {"clients", 'c', true, SHARE, O_CLIENTS},
    {"forwarders", 0, true, LOAD, O_FORWARDERS}, {"cache-size", 0, true, LOAD, O_CACHE}, {"burst", 0, true, LOAD, O_BURST}, {"flash", 0, true, LOAD, O_FLASH},
    {"sync", 0, true, LOAD, O_SYNC}, {"timeout", 't', true, LOAD, O_TIMEOUT}, {"backoff", 0, true, LOAD, O_BACKOFF},
    {"max-timeout", 0, true, LOAD, O_MAXTIMEOUT}, {"tries", 0, true, LOAD, O_TRIES}, {"select", 0, true, LOAD, O_SELECT},
    {"dead-after", 0, true, LOAD, O_DEAD}, {"reprobe", 0, true, LOAD, O_REPROBE}, {"edns-timeouts", 0, true, LOAD, O_EDNSTO},
    {"edns-hold", 0, true, LOAD, O_EDNSHOLD}, {"bufsize", 0, true, LOAD, O_BUFSIZE}, {"no-edns", 0, false, LOAD, O_NOEDNS},
    {"no-cookie", 0, false, LOAD, O_NOCOOKIE}, {"do", 0, true, LOAD, O_DO}, {"cd", 0, true, LOAD, O_CD}, {"no-rd", 0, false, LOAD, O_NORD},
    {"tcp", 0, false, LOAD, O_TCP}, {"interval", 'S', true, SELF, O_INTERVAL}, {"json", 'j', false, SELF, O_JSON}, {"seed", 0, true, SHARE, O_SEED},
    {"threads", 'T', true, HOST, O_THREADS}, {"max-outstanding", 0, true, HOST, O_OUTST}, {"bind-addr", 0, true, HOST, O_BINDADDR},
    {"bind-addrs", 0, true, HOST, O_BINDADDRS}, {"bind-iface", 0, true, HOST, O_BINDIFACE}, {"bind-prefix", 'b', true, HOST, O_PREFIX},
    {"allow-any-source", 0, false, HOST, O_ANYSRC}, {"agent", 0, true, SELF, O_AGENT}, {"agents", 0, true, SELF, O_AGENTS},
    {"agent-key", 0, true, SELF, O_AGENTKEY}, {"agent-timeout", 0, true, SELF, O_AGENTTO}, {"no-local", 0, false, SELF, O_NOLOCAL},
    {"agent-no-key", 0, false, SELF, O_AGENTNOKEY}, {"help", 'h', false, SELF, O_HELP}, {"version", 'V', false, SELF, O_VERSION},
};
#define NOPTS (sizeof OPTS / sizeof OPTS[0])

void hd_cfg_default(hd_cfg_t *c) {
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
    c->cc = (hd_ccfg_t){ .select = HD_SEL_RTT, .backoff = 2, .tries = 3, .dead_after = 5, .edns = true, .cookies = true, .rd = true, .bufsize = 1232, .edns_timeouts = 2 };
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

static bool add_list(const char *s, bool (*add)(hd_cfg_t *c, const char *one), hd_cfg_t *c) {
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

static bool add_server(hd_cfg_t *c, const char *s) {
    char h[256];
    int port;
    return c->nserver < HD_MAXSRV && dq_split_hostport(s, h, sizeof h, &port) && cpy(c->server[c->nserver++], sizeof c->server[0], s);
}

static bool add_src(hd_cfg_t *c, const char *s) {
    int fam;
    if (c->nsrc >= HD_MAXSRC || !dq_parse_ip(s, c->src[c->nsrc].ip, &fam)) return false;
    c->src[c->nsrc++].v6 = fam == 2;
    return true;
}

static bool uint_in(const char *v, unsigned *out, unsigned min, unsigned max) {
    uint64_t u;
    if (!dq_parse_u64(v, &u, max) || u < min) return false;
    *out = (unsigned)u;
    return true;
}

static bool set_one(hd_cfg_t *c, int id, const char *v) {
    unsigned u;
    double d[3];
    switch (id) {
    case O_SERVER: return add_list(v, add_server, c);
    case O_PORT: return uint_in(v, &u, 1, 65535) && (c->port = (int)u);
    case O_FILE: return cpy(c->file, sizeof c->file, v);
    case O_NAME: return c->nname < HD_MAXNAMEOPT && cpy(c->name[c->nname++], sizeof c->name[0], v);
    case O_QTYPES: return cpy(c->qtypes, sizeof c->qtypes, v);
    case O_ZIPF: return dq_parse_dbl(v, &c->zipf, 0, 10);
    case O_MISS: return dq_parse_dbl(v, &c->miss, 0, 1);
    case O_TIME: return dq_parse_dbl(v, &c->duration, 0.001, 1e7);
    case O_COUNT: return dq_parse_u64(v, &c->count, (uint64_t)1 << 50) && c->count;
    case O_RATE: return dq_parse_dbl(v, &c->rate, 0, 1e7);
    case O_CLIENTS: return uint_in(v, &c->clients, 1, 1000000);
    case O_FORWARDERS: return dq_parse_dbl(v, &c->forwarders, 0, 1);
    case O_CACHE: return uint_in(v, &c->cache_size, 1, 10000000);
    case O_BURST: if (!nums(v, d, 2, 0.001, 86400)) return false; c->burst_on = d[0]; c->burst_off = d[1]; return true;
    case O_FLASH: if (!nums(v, d, 3, 0, 1e6) || d[1] <= 0 || d[2] <= 1) return false; c->flash_at = d[0]; c->flash_len = d[1]; c->flash_factor = d[2]; return true;
    case O_SYNC: return dq_parse_dbl(v, &c->sync, 0.01, 1e6);
    case O_TIMEOUT: return dq_parse_dbl(v, &c->timeout, 0.001, 3600);
    case O_BACKOFF: return dq_parse_dbl(v, &c->cc.backoff, 1, 10);
    case O_MAXTIMEOUT: return dq_parse_dbl(v, &c->max_timeout, 0.001, 3600);
    case O_TRIES: return uint_in(v, &c->cc.tries, 1, 50);
    case O_SELECT:
        for (int i = 0; i < 3; i++)
            if (!strcmp(v, (const char *const[]){ "rtt", "rr", "random" }[i])) { c->cc.select = i; return true; }
        return false;
    case O_DEAD: return uint_in(v, &c->cc.dead_after, 1, 255);
    case O_REPROBE: return dq_parse_dbl(v, &c->reprobe, 0.001, 300);   /* RFC 2308 7.2: five minutes at most */
    case O_EDNSTO: return uint_in(v, &c->cc.edns_timeouts, 1, 255);
    case O_EDNSHOLD: return dq_parse_dbl(v, &c->edns_hold, 0.001, 86400);
    case O_BUFSIZE: if (!uint_in(v, &u, 512, 65535)) return false; c->cc.bufsize = (uint16_t)u; return true;
    case O_NOEDNS: c->cc.edns = false; return true;
    case O_NOCOOKIE: c->cc.cookies = false; return true;
    case O_DO: return dq_parse_dbl(v, &c->dobit, 0, 1);
    case O_CD: return dq_parse_dbl(v, &c->cd, 0, 1);
    case O_NORD: c->cc.rd = false; return true;
    case O_TCP: c->cc.tcp_only = true; return true;
    case O_INTERVAL: return dq_parse_dbl(v, &c->interval, 0.1, 86400);
    case O_JSON: c->json = true; return true;
    case O_SEED: return dq_str_u64(v, UINT64_MAX, &c->seed);
    case O_THREADS: return uint_in(v, &c->threads, 1, HD_MAXTHREADS);
    case O_OUTST: return uint_in(v, &c->outstanding, 1, HD_SLOTS_MAX * HD_MAXTHREADS);
    case O_BINDADDR: return add_src(c, v);
    case O_BINDADDRS: return add_list(v, add_src, c);
    case O_BINDIFACE: return cpy(c->iface, sizeof c->iface, v);
    case O_PREFIX: return dq_parse_prefix(v, &c->pfx);
    case O_ANYSRC: c->allow_any_source = true; return true;
    case O_AGENT: return cpy(c->agent, sizeof c->agent, v);
    case O_AGENTS: return cpy(c->agents, sizeof c->agents, v);
    case O_AGENTKEY: return cpy(c->agent_key, sizeof c->agent_key, v);
    case O_AGENTTO: return dq_parse_dbl(v, &c->agent_timeout, 0.1, 3600);
    case O_NOLOCAL: c->no_local = true; return true;
    case O_AGENTNOKEY: c->agent_no_key = true; return true;
    case O_HELP: c->help = true; return true;
    default: c->version = true; return true;
    }
}

int hd_parse_args(hd_cfg_t *c, int argc, char **argv, char *err, size_t errlen) {
    for (int j = 0; j < argc; j++) {
        const char *v;
        const opt_t *o = opt_next(argc, argv, &j, &v, err, errlen);
        if (!o) return -1;
        if (!set_one(c, o->id, v)) { snprintf(err, errlen, "bad value '%.60s' for --%s", v ? v : "", o->name); return -1; }
    }
    return 0;
}

static int check_agent(const hd_cfg_t *c, char *err, size_t errlen) {
    char h[256];
    int port;
    if (c->agent[0]) {
        if (c->agents[0] || c->no_local || c->nserver || !dq_hostport_strict(c->agent, h, sizeof h, &port)) {
            snprintf(err, errlen, "--agent needs ADDR:PORT and takes its load from the controller: no --server, --agents or --no-local with it");
            return -1;
        }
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

int hd_cfg_check(hd_cfg_t *c, char *err, size_t errlen) {
    if (check_agent(c, err, errlen) < 0) return -1;
    if (c->pfx.on && (c->nsrc || c->iface[0])) { snprintf(err, errlen, "-b ADDR/LEN cannot be combined with --bind-addr, --bind-addrs or --bind-iface"); return -1; }
    if (c->pfx.on && !c->allow_any_source && !dq_prefix_reserved(&c->pfx) && (c->pfx.v6 || c->pfx.base[0] != 127 || c->pfx.len < 8)) {
        snprintf(err, errlen, "-b: only ranges for tests are taken (198.18.0.0/15, 240.0.0.0/4, 127.0.0.0/8, 2001:db8::/32); --allow-any-source if the range is yours");
        return -1;
    }
    if (c->iface[0] && hd_src_iface(c, err, errlen) < 0) return -1;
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

int hd_agent_check_tokens(int argc, char **argv, char *err, size_t errlen) {
    for (int j = 0; j < argc; j++) {
        const char *v;
        const opt_t *o = opt_next(argc, argv, &j, &v, err, errlen);
        if (!o) return -1;
        if (o->cls == HOST || o->cls == SELF) { snprintf(err, errlen, "the option --%s is not taken from a controller", o->name); return -1; }
    }
    return 0;
}

int hd_ctl_args(const hd_cfg_t *c, int argc, char **argv, unsigned k, unsigned i, dq_args_t *a, char *err, size_t errlen) {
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
