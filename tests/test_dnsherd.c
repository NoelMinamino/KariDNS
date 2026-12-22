/* Unit tests of dnsherd (tools/dnsherd/dnsherd_*.c): the client's state machine and the forwarder's cache on a virtual clock (no sockets, no waiting), the parser of
 * an answer, the names and the arrivals, the options, the report and the messages between agent and controller, the readiness loop, and one run of a worker
 * against a socket of this test.  Portable (Linux, FreeBSD, macOS).  Built with the sources of the modules; tools/dnsherd/dnsherd.c, the program, has its tests in
 * run_dnsherd_test.sh. */
#include "../tools/dnsherd/dnsherd.h"
#include "../tools/dnsherd/dnsherd_loop.h"
#include <arpa/inet.h>
#include <math.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_fail, g_checks;
#define CHECK(c) do { g_checks++; if (!(c)) { g_fail++; fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define MS 1000000ull
#define SEC 1000000000ull

/* referenced by dnsherd_agent.c; the program's own is in dnsherd.c */
int hd_finish(const hd_cfg_t *c, const hd_report_t *r) { (void)c; return r->c.lookups ? 0 : 1; }

/* ---------------------------------------------------------------- answers */
typedef struct { uint8_t b[2048]; size_t n; } pkt_t;
static void p8(pkt_t *p, unsigned v) { p->b[p->n++] = (uint8_t)v; }
static void p16(pkt_t *p, unsigned v) { p8(p, v >> 8); p8(p, v & 255); }
static void p32(pkt_t *p, uint32_t v) { p16(p, v >> 16); p16(p, v & 0xFFFF); }
static void pname(pkt_t *p, const char *s) { p->n += dq_name_to_wire(s, p->b + p->n, 255); }

enum { F_TC = 0x200 };
static void head(pkt_t *p, unsigned id, unsigned flags, unsigned rcode, const char *q, unsigned qtype) {
    p->n = 0;
    p16(p, id);
    p16(p, 0x8000 | flags | (rcode & 15));
    p16(p, q ? 1 : 0);
    p16(p, 0); p16(p, 0); p16(p, 0);
    if (q) { pname(p, q); p16(p, qtype); p16(p, 1); }
}
static void count(pkt_t *p, unsigned sec) { p->b[7 + 2 * sec]++; }   /* 0 answer, 1 authority, 2 additional */
static void rr_a(pkt_t *p, const char *o, uint32_t ttl) { count(p, 0); pname(p, o); p16(p, 1); p16(p, 1); p32(p, ttl); p16(p, 4); p32(p, 0xC0000201); }
static void rr_cname(pkt_t *p, const char *o, uint32_t ttl, const char *t) {
    count(p, 0); pname(p, o); p16(p, 5); p16(p, 1); p32(p, ttl);
    size_t at = p->n;
    p16(p, 0); pname(p, t);
    p->b[at + 1] = (uint8_t)(p->n - at - 2);
}
static void rr_soa(pkt_t *p, const char *o, uint32_t ttl, uint32_t min) {
    count(p, 1); pname(p, o); p16(p, 6); p16(p, 1); p32(p, ttl);
    size_t at = p->n;
    p16(p, 0); pname(p, "ns.example.test"); pname(p, ".");
    for (int i = 0; i < 4; i++) p32(p, 1);
    p32(p, min);
    p->b[at + 1] = (uint8_t)(p->n - at - 2);
}
static void rr_opt(pkt_t *p, unsigned xrcode, const uint8_t *cc, const uint8_t *sc, unsigned scl) {
    count(p, 2); p8(p, 0); p16(p, 41); p16(p, 1232); p8(p, xrcode); p8(p, 0); p16(p, 0);
    p16(p, cc ? 4 + 8 + scl : 0);
    if (cc) p->n += ckc_option_put(p->b + p->n, 64, cc, sc, scl);
}

static void test_cookie_wire(void) {
    uint8_t b[64], cc[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, sc[33] = { 9 };
    ckc_seen_t s = { 0 };
    CHECK(ckc_option_put(b, sizeof b, cc, NULL, 0) == 12 && b[1] == 10 && b[3] == 8);
    CHECK(ckc_option_parse(b, 12, cc, &s) && s.kind == CKC_CLIENT);
    CHECK(ckc_option_put(b, sizeof b, cc, sc, 32) == 44 && ckc_option_parse(b, 44, cc, &s) && s.kind == CKC_SERVER && s.sc_len == 32 && s.sc[0] == 9);
    CHECK(ckc_option_put(b, 43, cc, sc, 32) == 0 && ckc_option_put(b, 64, cc, sc, 7) == 0 && ckc_option_put(b, 64, cc, sc, 33) == 0 && ckc_option_put(b, 64, cc, NULL, 8) == 0);
    CHECK(ckc_option_put(b, 64, NULL, NULL, 0) == 0);
    CHECK(ckc_option_parse(b, 0, cc, &s) && !ckc_option_parse(b, 3, cc, &s) && !ckc_option_parse(b, 43, cc, &s));
    ckc_option_put(b, sizeof b, cc, NULL, 0);
    ckc_option_put(b + 12, sizeof b - 12, cc, NULL, 0);
    CHECK(!ckc_option_parse(b, 24, cc, &s));   /* two of them */
    b[4] ^= 1;
    CHECK(!ckc_option_parse(b, 12, cc, &s));   /* not our cookie */
    b[3] = 7;
    CHECK(!ckc_option_parse(b, 11, cc, &s));   /* an illegal length */
}

static pkt_t p;
static hd_ans_t a_;
static int ans(const uint8_t *w, size_t wl, unsigned t) {
    hd_resp_t r;
    CHECK(hd_resp_parse(p.b, p.n, &r) == 0 && !r.bad);
    hd_resp_answer(p.b, p.n, &r, w, wl, (uint16_t)t, &a_);
    return a_.kind;
}

static void test_msg(void) {
    hd_resp_t r;
    uint8_t w[255], q[HD_QMAX];
    size_t wl = dq_name_to_wire("WWW.example.test", w, sizeof w);
    hd_query_t hq = { .id = 0x1234, .qtype = 28, .bufsize = 1232, .name = w, .nlen = wl, .rd = true, .cd = true, .edns = true, .dobit = true, .opt = w, .optlen = 4 };
    size_t n = hd_query_build(q, sizeof q, &hq);
    CHECK(n == 12 + wl + 4 + 15 && q[0] == 0x12 && q[2] == 1 && q[3] == 0x10 && q[11] == 1 && q[12 + wl + 1] == 28 && q[12 + wl + 4 + 7] == 0x80 && q[n - 5] == 4);
    CHECK(hd_query_build(q, n - 1, &hq) == 0);
    hq.edns = hq.rd = hq.cd = false;
    CHECK(hd_query_build(q, sizeof q, &hq) == 16 + wl && q[2] == 0 && q[11] == 0);

    head(&p, 7, 0, 0, "www.EXAMPLE.test", 1);
    rr_a(&p, "www.example.test", 300); rr_a(&p, "www.example.test", 200); rr_opt(&p, 0, NULL, NULL, 0);
    CHECK(ans(w, wl, 1) == HD_ANS_DATA && a_.ttl == 200 && a_.n == 0);
    hd_resp_parse(p.b, p.n, &r);
    CHECK(r.opt && r.id == 7 && hd_resp_is_for(p.b, p.n, &r, w, wl, 1) && !hd_resp_is_for(p.b, p.n, &r, w, wl, 28) && !hd_resp_is_for(p.b, p.n, &r, w + 4, wl - 4, 1));
    CHECK(ans(w, wl, 28) == HD_ANS_NONE && ans(w, wl, 255) == HD_ANS_NONE);   /* no such type and no SOA; ANY */
    for (size_t k = 0; k < p.n; k++) {   /* cut anywhere: bad or refused, never past the end */
        int rc = hd_resp_parse(p.b, k, &r);
        CHECK(k < 12 ? rc == -1 : rc == 0 && r.bad);
    }
    p.b[2] = 0;
    CHECK(hd_resp_parse(p.b, p.n, &r) == -1);

    /* a chain, its records in the wrong order; then with a target that is not there, NXDOMAIN and NODATA at the end of it */
    head(&p, 1, 0, 0, "www.example.test", 1);
    rr_a(&p, "c.example.test", 50); rr_cname(&p, "b.example.test", 60, "C.example.test"); rr_cname(&p, "www.example.test", 70, "b.example.test");
    CHECK(ans(w, wl, 1) == HD_ANS_DATA && a_.n == 2 && a_.cttl[0] == 70 && a_.cttl[1] == 60 && a_.ttl == 50 && a_.name[2][1] == 'c');
    CHECK(ans(w, wl, 5) == HD_ANS_DATA && a_.n == 0 && a_.ttl == 70);
    head(&p, 1, 0, 0, "www.example.test", 1);
    rr_cname(&p, "www.example.test", 70, "other.test");
    CHECK(ans(w, wl, 1) == HD_ANS_ALIAS && a_.n == 1);
    rr_soa(&p, "test", 900, 30);
    CHECK(ans(w, wl, 1) == HD_ANS_NODATA && a_.ttl == 30 && a_.n == 1);
    p.b[3] |= 3;
    CHECK(ans(w, wl, 1) == HD_ANS_NXDOMAIN && a_.ttl == 30);
    head(&p, 1, 0, 3, "www.example.test", 1);
    CHECK(ans(w, wl, 1) == HD_ANS_NXDOMAIN && a_.ttl == 0);   /* no SOA: not to be cached (RFC 2308 5) */
    rr_soa(&p, "test", 20, 0x80000000u);
    CHECK(ans(w, wl, 1) == HD_ANS_NXDOMAIN && a_.ttl == 20);
    head(&p, 1, 0, 0, "www.example.test", 1);
    rr_a(&p, "www.example.test", 0xFFFFFFFFu);
    CHECK(ans(w, wl, 1) == HD_ANS_DATA && a_.ttl == 604800);   /* RFC 8767 4 */
    head(&p, 1, 0, 0, "www.example.test", 1);
    rr_cname(&p, "www.example.test", 9, "www.example.test");
    CHECK(ans(w, wl, 1) == HD_ANS_NONE);   /* a loop */
    head(&p, 1, 0, 0, "www.example.test", 1);
    rr_soa(&p, "test", 20, 20);
    p.b[p.n - 21] = 0x40;   /* the second name of the SOA is broken */
    CHECK(ans(w, wl, 1) == HD_ANS_NONE);

    /* two OPT records; an OPT record with a name; an error answer without its question; an extended RCODE */
    head(&p, 1, 0, 0, "www.example.test", 1);
    rr_opt(&p, 0, NULL, NULL, 0); rr_opt(&p, 0, NULL, NULL, 0);
    CHECK(hd_resp_parse(p.b, p.n, &r) == 0 && r.bad && !r.opt);
    head(&p, 1, 0, 0, "www.example.test", 1);
    count(&p, 2); pname(&p, "x"); p16(&p, 41); p16(&p, 512); p32(&p, 0); p16(&p, 0);
    CHECK(hd_resp_parse(p.b, p.n, &r) == 0 && r.bad);
    head(&p, 1, 0, 1, NULL, 0);
    CHECK(hd_resp_parse(p.b, p.n, &r) == 0 && hd_resp_is_for(p.b, p.n, &r, w, wl, 1));
    head(&p, 1, 0, 0, NULL, 0);
    CHECK(hd_resp_parse(p.b, p.n, &r) == 0 && !hd_resp_is_for(p.b, p.n, &r, w, wl, 1));
    head(&p, 1, 0, 7, "www.example.test", 1);
    rr_opt(&p, 1, NULL, NULL, 0);
    CHECK(hd_resp_parse(p.b, p.n, &r) == 0 && r.rcode == 23);

    /* names: pointers go backwards only */
    static const uint8_t m[] = { 1, 'A', 0, 1, 'b', 0xC0, 0, 0xC0, 7, 0xC0, 9, 0x40, 0xC0 };
    uint8_t o[255];
    size_t nx = 0;
    CHECK(hd_name_read(m, sizeof m, 3, o, &nx) == 5 && nx == 7 && o[3] == 'a');
    CHECK(hd_name_read(m, sizeof m, 7, o, NULL) == 0 && hd_name_read(m, sizeof m, 11, o, NULL) == 0 && hd_name_read(m, sizeof m, 12, o, NULL) == 0 && hd_name_read(m, sizeof m, 99, o, NULL) == 0);
}

/* ---------------------------------------------------------------- the client */
typedef struct { hd_ccfg_t cfg; hd_counts_t ct; hd_mach_t m; hd_srv_t srv[HD_MAXSRV]; hd_client_t c; hd_lookup_t l; uint64_t now; } sim_t;

static void sim_init(sim_t *s, unsigned nsrv) {
    memset(s, 0, sizeof *s);
    s->cfg = (hd_ccfg_t){ .nsrv = nsrv, .select = HD_SEL_RR, .timeout_ns = SEC, .max_timeout_ns = 3 * SEC, .backoff = 2, .tries = 3, .dead_after = 5, .reprobe_ns = 30 * SEC, .edns = true,
                          .cookies = false, .rd = true, .bufsize = 1232, .edns_timeouts = 2, .edns_hold_ns = 300 * SEC };
    s->m = (hd_mach_t){ &s->cfg, &s->ct, 42 };
    s->now = 1000 * SEC;
    hd_client_init(&s->m, &s->c, s->srv);
    s->c.rr = 0;
}
static int start(sim_t *s) {
    memset(&s->l, 0, sizeof s->l);
    s->l.nlen = (uint8_t)dq_name_to_wire("www.example.test", s->l.name, 255);
    s->l.qtype = 1;
    return hd_lookup_start(&s->m, &s->c, &s->l, s->now);
}
static uint8_t g_q[HD_QMAX];
static size_t g_optlen;   /* the options of the last query */
/* the query goes out: its EDNS size, 0 without EDNS */
static unsigned sent(sim_t *s) {
    size_t n = hd_lookup_query(&s->m, &s->c, &s->l, g_q, sizeof g_q), base = 12u + s->l.nlen + 4;
    CHECK(n > 0);
    hd_lookup_sent(&s->m, &s->l, n);
    g_optlen = g_q[11] ? n - base - 11 : 0;
    return g_q[11] ? (unsigned)(g_q[base + 3] << 8 | g_q[base + 4]) : 0;
}
static int timeout(sim_t *s) { s->now = s->l.deadline; return hd_lookup_timeout(&s->m, &s->c, &s->l, s->now); }
static int give(sim_t *s, uint64_t after) { s->now += after; return hd_lookup_answer(&s->m, &s->c, &s->l, s->now, p.b, p.n); }
static int reply(sim_t *s, unsigned rcode, unsigned flags, bool opt, uint64_t after) {
    head(&p, s->l.id, flags, rcode, "www.example.test", 1);
    if (opt) rr_opt(&p, rcode >> 4, NULL, NULL, 0);
    return give(s, after);
}

static void test_client(void) {
    sim_t s;
    /* timeouts: 1, 2, then 3 (the cap) seconds, each at the next server, then the lookup fails */
    sim_init(&s, 3);
    CHECK(start(&s) == HD_SEND && s.l.srv == 0 && s.l.deadline - s.now == SEC && sent(&s) == 1232);
    uint16_t id = s.l.id;
    CHECK(timeout(&s) == HD_SEND && s.l.srv == 1 && s.l.deadline - s.now == 2 * SEC && s.l.id != id);
    sent(&s);
    CHECK(timeout(&s) == HD_SEND && s.l.srv == 2 && s.l.deadline - s.now == 3 * SEC);
    sent(&s);
    CHECK(timeout(&s) == HD_FAIL && s.ct.timeouts == 3 && s.ct.retries == 2 && s.ct.udp == 3 && s.ct.srv[1].timeouts == 1);

    /* an answer to another query is not taken; SERVFAIL and REFUSED go on at once */
    CHECK(start(&s) == HD_SEND && s.l.srv == 0);
    head(&p, s.l.id ^ 1u, 0, 0, "www.example.test", 1);
    CHECK(give(&s, MS) == HD_WAIT);
    head(&p, s.l.id, 0, 0, "www.example.test", 28);
    CHECK(give(&s, MS) == HD_WAIT && s.ct.stray == 2);
    CHECK(reply(&s, 2, 0, true, MS) == HD_SEND && s.l.srv == 1 && s.ct.servfail == 1);
    CHECK(reply(&s, 5, 0, true, MS) == HD_SEND && s.l.srv == 2 && s.ct.refused == 1);
    CHECK(reply(&s, 9, 0, true, MS) == HD_FAIL && s.ct.other_rcode == 1);
    start(&s);
    CHECK(reply(&s, 0, 0, true, 5 * MS) == HD_OK && s.srv[0].srtt_ns > 0 && s.ct.noerror == 1);
    start(&s);
    CHECK(reply(&s, 3, 0, false, 5 * MS) == HD_OK && s.ct.nxdomain == 1);
    start(&s);
    CHECK(hd_lookup_neterr(&s.m, &s.c, &s.l, s.now) == HD_SEND && s.ct.net_errors == 1);

    /* a truncated answer: the same server over TCP, no try used; an answer cut short, or truncated over TCP, is malformed */
    sim_init(&s, 2);
    start(&s);
    sent(&s);
    CHECK(reply(&s, 0, F_TC, true, MS) == HD_SEND && s.l.tcp && s.l.srv == 0 && s.l.tries == 0 && s.ct.truncated == 1);
    sent(&s);
    CHECK(s.ct.tcp == 1 && reply(&s, 0, 0, true, MS) == HD_OK);
    start(&s);
    reply(&s, 0, F_TC, true, MS);
    CHECK(reply(&s, 0, F_TC, true, MS) == HD_SEND && !s.l.tcp && s.ct.malformed == 1);
    head(&p, s.l.id, 0, 0, "www.example.test", 1);
    rr_a(&p, "www.example.test", 1);
    p.n -= 2;
    CHECK(give(&s, MS) == HD_SEND && s.ct.malformed == 2);
    s.cfg.tcp_only = true;
    CHECK(start(&s) == HD_SEND && s.l.tcp);
}

static void test_edns(void) {
    sim_t s;
    /* FORMERR and NOTIMP without OPT: 1232, 512, none; remembered for edns_hold_ns, then from the top */
    sim_init(&s, 2);
    start(&s);
    CHECK(sent(&s) == 1232 && reply(&s, 1, 0, false, MS) == HD_SEND && s.l.srv == 0 && sent(&s) == 512);
    CHECK(reply(&s, 4, 0, false, MS) == HD_SEND && s.l.srv == 0 && sent(&s) == 0 && s.l.tries == 0 && s.ct.edns_fallbacks == 2);
    CHECK(reply(&s, 0, 0, false, MS) == HD_OK);
    start(&s);
    CHECK(s.l.srv == 1 && sent(&s) == 1232);   /* the other server is as it was */
    reply(&s, 0, 0, true, MS);
    start(&s);
    CHECK(s.l.srv == 0 && sent(&s) == 0);
    CHECK(reply(&s, 1, 0, false, MS) == HD_SEND && s.l.srv == 1 && s.ct.other_rcode == 1);   /* a FORMERR to a query without EDNS is an error */
    s.now += 300 * SEC;
    s.c.rr = 0;
    start(&s);
    CHECK(s.l.srv == 0 && sent(&s) == 1232);
    CHECK(reply(&s, 1, 0, true, MS) == HD_SEND && s.l.srv == 1);   /* a FORMERR with OPT: the server knows EDNS */
    CHECK(reply(&s, 16, 0, true, MS) == HD_SEND && s.l.srv == 1 && sent(&s) == 0);   /* BADVERS */

    /* timeouts: two in a row at a step */
    sim_init(&s, 1);
    s.cfg.tries = 5;
    s.cfg.dead_after = 10;
    start(&s);
    static const unsigned want[5] = { 1232, 1232, 512, 512, 0 };
    for (int i = 0; i < 5; i++) {
        CHECK(sent(&s) == want[i]);
        if (i < 4) CHECK(timeout(&s) == HD_SEND);
    }
    CHECK(reply(&s, 0, 0, false, MS) == HD_OK && s.srv[0].step == 2 && s.srv[0].fails == 0);

    /* no EDNS at all; a first size of 512 has no second step */
    s.cfg.edns = false;
    start(&s);
    CHECK(sent(&s) == 0);
    sim_init(&s, 1);
    s.cfg.bufsize = 512;
    start(&s);
    CHECK(sent(&s) == 512 && reply(&s, 1, 0, false, MS) == HD_SEND && sent(&s) == 0);
    /* a server that never stops sending the client round uses up its tries */
    sim_init(&s, 1);
    s.cfg.edns_hold_ns = 1;
    int a = start(&s), n = 0;
    for (; a == HD_SEND && n < 100; n++) a = reply(&s, 1, 0, false, MS);
    CHECK(a == HD_FAIL && n < 20);
}

static void test_dead(void) {
    sim_t s;
    /* five timeouts in a row: the server is left alone for 30 s, then one lookup asks it; the others do not */
    sim_init(&s, 2);
    for (int i = 0; i < 5; i++) {
        s.c.rr = 0;
        start(&s);
        CHECK(s.l.srv == 0 && timeout(&s) == HD_SEND && s.l.srv == 1 && reply(&s, 0, 0, true, MS) == HD_OK);
    }
    CHECK(s.srv[0].dead_until && s.ct.dead_marks == 1 && s.srv[0].step == 0);
    for (int i = 0; i < 4; i++) { start(&s); CHECK(s.l.srv == 1 && reply(&s, 0, 0, true, MS) == HD_OK); }
    s.now += 30 * SEC;
    start(&s);
    CHECK(s.l.srv == 0);
    hd_lookup_t probe = s.l;
    start(&s);
    CHECK(s.l.srv == 1);
    s.l = probe;
    CHECK(timeout(&s) == HD_SEND && s.l.srv == 1 && s.srv[0].dead_until > s.now);   /* still dead */
    s.now += 30 * SEC;
    start(&s);
    CHECK(s.l.srv == 0 && reply(&s, 0, 0, true, MS) == HD_OK && !s.srv[0].dead_until && s.srv[0].fails == 0);
    /* all dead: the one that is due first, then the other one */
    s.srv[0].dead_until = s.now + 20 * SEC;
    s.srv[1].dead_until = s.now + 10 * SEC;
    start(&s);
    CHECK(s.l.srv == 1 && hd_lookup_neterr(&s.m, &s.c, &s.l, s.now) == HD_SEND && s.l.srv == 0);
    CHECK(hd_lookup_neterr(&s.m, &s.c, &s.l, s.now) == HD_SEND && s.l.srv == 1);

    /* rtt: every server once, then the fastest most of the time, the others now and then; random: all alike */
    for (int sel = HD_SEL_RTT; sel <= HD_SEL_RANDOM; sel++) {
        sim_init(&s, 3);
        s.cfg.select = sel;
        unsigned got[3] = { 0, 0, 0 };
        for (int i = 0; i < 3000; i++) { start(&s); got[s.l.srv]++; reply(&s, 0, 0, true, (s.l.srv == 2 ? 2 : 20) * MS); }
        if (sel == HD_SEL_RTT) CHECK(got[2] > 2500 && got[0] > 5 && got[1] > 5);
        else CHECK(got[0] > 850 && got[1] > 850 && got[2] > 850);
        CHECK(s.ct.srv[0].answers == got[0]);
    }
    s.srv[0].srtt_ns = 9 * SEC;
    s.l.srv = 0;
    hd_lookup_neterr(&s.m, &s.c, &s.l, s.now);
    CHECK(s.srv[0].srtt_ns == 10 * SEC);
}

static void cookie_reply(const sim_t *s, unsigned rcode, const uint8_t *cc, const uint8_t *sc) {
    head(&p, s->l.id, 0, rcode, "www.example.test", 1);
    rr_opt(&p, rcode >> 4, cc, sc, sc ? 16 : 0);
}

static void test_cookies(void) {
    sim_t s;
    static const uint8_t sc1[16] = { 1 }, sc2[16] = { 2 };
    uint8_t cc[8];
    sim_init(&s, 1);
    s.cfg.cookies = true;
    start(&s);
    sent(&s);
    CHECK(g_optlen == 12);
    memcpy(cc, s.l.cc, 8);
    /* BADCOOKIE with a server cookie: again over UDP with it, then over TCP */
    cookie_reply(&s, 23, cc, sc1);
    CHECK(give(&s, MS) == HD_SEND && !s.l.tcp && s.l.tries == 0 && s.ct.badcookies == 1);
    sent(&s);
    CHECK(g_optlen == 28 && !memcmp(g_q + 12 + s.l.nlen + 4 + 11 + 12, sc1, 16));
    cookie_reply(&s, 23, cc, sc2);
    CHECK(give(&s, MS) == HD_SEND && s.l.tcp && !memcmp(s.srv[0].sc, sc2, 16));
    cookie_reply(&s, 23, cc, sc2);
    CHECK(give(&s, MS) == HD_SEND && !s.l.tcp && s.l.tries == 1);
    /* the server is known to send cookies: an answer without one, or with another's, is not taken */
    head(&p, s.l.id, 0, 0, "www.example.test", 1);
    CHECK(give(&s, MS) == HD_WAIT);
    cookie_reply(&s, 0, cc, NULL);
    CHECK(give(&s, MS) == HD_WAIT);
    cc[0] ^= 1;
    cookie_reply(&s, 0, cc, sc1);
    CHECK(give(&s, MS) == HD_WAIT && s.ct.stray == 3);
    cc[0] ^= 1;
    cookie_reply(&s, 0, cc, sc1);
    CHECK(give(&s, MS) == HD_OK && !memcmp(s.srv[0].sc, sc1, 16));
    /* a day later: a new client cookie, without the old server cookie; the answer to a query sent before is still good */
    start(&s);
    hd_lookup_t old = s.l;
    s.now += 86400 * SEC;
    start(&s);
    sent(&s);
    CHECK(g_optlen == 12 && memcmp(s.l.cc, cc, 8));
    s.l = old;
    cookie_reply(&s, 0, cc, sc2);
    CHECK(give(&s, MS) == HD_OK && s.srv[0].sc_len == 0);
    /* BADCOOKIE without a server cookie: TCP at once */
    s.srv[0].capable = false;
    start(&s);
    cookie_reply(&s, 23, s.l.cc, NULL);
    CHECK(give(&s, MS) == HD_SEND && s.l.tcp);
}

/* ---------------------------------------------------------------- the cache */
static int get(hd_cache_t *c, uint64_t now, const char *name, unsigned t, bool d) {
    uint8_t w[255];
    size_t n = dq_name_to_wire(name, w, sizeof w);
    return hd_cache_get(c, now, w, n, (uint16_t)t, d);
}
static void keep(hd_cache_t *c, uint64_t now, const char *name, unsigned t) {   /* the answer in p */
    uint8_t w[255];
    size_t n = dq_name_to_wire(name, w, sizeof w);
    ans(w, n, t);
    hd_cache_put(c, now, &a_, (uint16_t)t, false);
}

static void test_cache(void) {
    hd_cache_t *c = hd_cache_new(100);
    CHECK(c && get(c, 0, "a.test", 1, false) == HD_MISS);
    head(&p, 1, 0, 0, "a.test", 1); rr_a(&p, "a.test", 10);
    keep(c, 5 * SEC, "a.test", 1);
    CHECK(get(c, 5 * SEC, "A.TEST", 1, false) == HD_HIT && get(c, 15 * SEC - 1, "a.test", 1, false) == HD_HIT);
    CHECK(get(c, 6 * SEC, "a.test", 28, false) == HD_MISS && get(c, 6 * SEC, "a.test", 1, true) == HD_MISS && get(c, 6 * SEC, "b.test", 1, false) == HD_MISS);
    CHECK(get(c, 15 * SEC, "a.test", 1, false) == HD_MISS && hd_cache_count(c) == 0);
    head(&p, 1, 0, 0, "a.test", 1); rr_a(&p, "a.test", 0);
    keep(c, 0, "a.test", 1);
    CHECK(hd_cache_count(c) == 0);   /* TTL 0 */
    /* NXDOMAIN: every type of the name; NODATA: this type; at most three hours; nothing without SOA */
    head(&p, 1, 0, 3, "no.test", 1); rr_soa(&p, "test", 100000, 90000);
    keep(c, 0, "no.test", 1);
    CHECK(get(c, 1, "no.test", 28, false) == HD_HIT_NXDOMAIN && get(c, 10800 * SEC, "no.test", 1, false) == HD_MISS);
    head(&p, 1, 0, 0, "a.test", 28); rr_soa(&p, "test", 50, 60);
    keep(c, 0, "a.test", 28);
    CHECK(get(c, 1, "a.test", 28, false) == HD_HIT_NODATA && get(c, 1, "a.test", 1, false) == HD_MISS && get(c, 50 * SEC, "a.test", 28, false) == HD_MISS);
    head(&p, 1, 0, 3, "n2.test", 1);
    keep(c, 0, "n2.test", 1);
    CHECK(get(c, 1, "n2.test", 1, false) == HD_MISS);
    /* CNAME: each link has its own time; another type follows the same alias */
    head(&p, 1, 0, 0, "w.test", 1); rr_cname(&p, "w.test", 100, "x.test"); rr_cname(&p, "x.test", 50, "y.test"); rr_a(&p, "y.test", 20);
    keep(c, 0, "w.test", 1);
    CHECK(get(c, 1, "w.test", 1, false) == HD_HIT && get(c, 1, "y.test", 1, false) == HD_HIT && get(c, 1, "w.test", 28, false) == HD_MISS);
    CHECK(get(c, 20 * SEC, "w.test", 1, false) == HD_MISS);
    head(&p, 1, 0, 3, "v.test", 1); rr_cname(&p, "v.test", 100, "z.test"); rr_soa(&p, "test", 9, 9);
    keep(c, 0, "v.test", 1);
    CHECK(get(c, 1, "v.test", 1, false) == HD_HIT_NXDOMAIN && get(c, 1, "z.test", 1, false) == HD_HIT_NXDOMAIN);
    /* an answer that ends at an alias is a whole answer; a loop in the cache ends */
    head(&p, 1, 0, 0, "o.test", 1); rr_cname(&p, "o.test", 100, "far.example");
    keep(c, 0, "o.test", 1);
    CHECK(get(c, 1, "o.test", 1, false) == HD_HIT);
    head(&p, 1, 0, 0, "l1.test", 1); rr_cname(&p, "l1.test", 100, "l2.test");
    keep(c, 0, "l1.test", 1);
    head(&p, 1, 0, 0, "l2.test", 1); rr_cname(&p, "l2.test", 100, "l1.test");
    keep(c, 0, "l2.test", 1);
    CHECK(get(c, 1, "l1.test", 1, false) == HD_MISS);
    hd_cache_free(c);

    /* bounded: the least recently used one goes */
    c = hd_cache_new(50);
    char n[40];
    for (int i = 0; i < 1000; i++) {
        snprintf(n, sizeof n, "n%d.test", i);
        head(&p, 1, 0, 0, n, 1); rr_a(&p, n, 1000);
        keep(c, 0, n, 1);
        CHECK(get(c, 1, "n0.test", 1, false) == HD_HIT && hd_cache_count(c) <= 50);
    }
    CHECK(get(c, 1, "n999.test", 1, false) == HD_HIT && get(c, 1, "n951.test", 1, false) == HD_HIT && get(c, 1, "n950.test", 1, false) == HD_MISS);
    keep(c, 2, n, 1);
    CHECK(hd_cache_count(c) == 50);   /* the same one again */
    hd_cache_free(c);
    hd_cache_free(NULL);
}

/* ---------------------------------------------------------------- names, arrivals */
static void test_load(void) {
    hd_names_t t;
    char err[300];
    memset(&t, 0, sizeof t);
    static const char txt[] = "# names\nhot.test A\r\n\n  b.test\tMX extra\n; c\nc.test\nd.test";
    CHECK(hd_names_text(&t, txt, sizeof txt - 1, err, sizeof err) == 0 && t.count == 4 && t.n[1].qtype == 15 && t.n[2].qtype == 0);
    CHECK(hd_names_text(&t, "a..b", 4, err, sizeof err) < 0 && strstr(err, "line 1"));
    CHECK(hd_names_text(&t, "\na NOTYPE", 9, err, sizeof err) < 0 && strstr(err, "line 2"));
    CHECK(hd_names_text(&t, "a\0b", 3, err, sizeof err) < 0);
    CHECK(hd_names_file(&t, "/nonexistent/names", err, sizeof err) < 0);
    CHECK(hd_names_ready(&t, 1, "A:1,NOTYPE:2", 0, err, sizeof err) < 0);
    CHECK(hd_names_ready(&t, 1, "A:3,AAAA:1", 0.25, err, sizeof err) == 0);
    uint64_t rng = 7;
    unsigned hot = 0, miss = 0, aaaa = 0, typed = 0;
    for (int i = 0; i < 40000; i++) {
        uint8_t w[255];
        uint16_t qt;
        size_t n = hd_names_draw(&t, &rng, false, w, &qt);
        bool m = w[0] == 14 && w[1] == 'n';
        const uint8_t *b = m ? w + 15 : w;
        CHECK(n == (size_t)(b - w) + (b[0] == 3 ? 10 : 8));
        miss += m;
        if (b[0] == 3) hot++;
        else if (b[1] != 'b') { typed++; aaaa += qt == 28; }
    }
    CHECK(hot > 18600 && hot < 19800);   /* 1 / (1 + 1/2 + 1/3 + 1/4) = 48 % */
    CHECK(miss > 9400 && miss < 10600 && aaaa * 4 > typed * 0.9 && aaaa * 4 < typed * 1.1);
    uint8_t w[255];
    uint16_t qt;
    CHECK(hd_names_draw(&t, &rng, true, w, &qt) == 10 && qt == 1 && w[1] == 'h');
    hd_names_free(&t);
    CHECK(hd_names_ready(&t, 1, "A", 0, err, sizeof err) < 0);

    hd_arrcfg_t c = { .rate = 1000, .nclients = 10 };
    hd_arr_t a;
    unsigned cl, n = 0, kind[4] = { 0 };
    int k;
    hd_arr_init(&a, &c, 3);
    uint64_t last = 0, at;
    double sq = 0, sum = 0;
    while ((at = hd_arr_peek(&a, &k)) < 20 * SEC) {
        CHECK(at >= last && hd_arr_take(&a, &cl) == HD_ARR_BASE && cl < 10);
        double g = (double)(at - last) / 1e6;
        sum += g; sq += g * g; last = at; n++;
    }
    double mean = sum / n, var = sq / n - mean * mean;
    CHECK(n > 19400 && n < 20600 && fabs(sqrt(var) / mean - 1) < 0.05);   /* exponential gaps: the deviation is the mean */
    /* bursts: the same average, all of it in the first half second of every two; a flash crowd for a second; everybody every five seconds */
    c = (hd_arrcfg_t){ .rate = 1000, .on_ns = SEC / 2, .off_ns = 3 * SEC / 2, .flash_at = 4 * SEC, .flash_len = SEC, .flash_factor = 5, .sync_ns = 5 * SEC, .nclients = 10 };
    hd_arr_init(&a, &c, 0);
    unsigned seen = 0;
    while ((at = hd_arr_peek(&a, &k)) < 20 * SEC) {
        CHECK(hd_arr_take(&a, &cl) == k);
        kind[k]++;
        if (k == HD_ARR_BASE) CHECK(at % (2 * SEC) <= SEC / 2);
        if (k == HD_ARR_FLASH) CHECK(at >= 4 * SEC && at < 5 * SEC);
        if (k == HD_ARR_SYNC) { CHECK(at % (5 * SEC) == 0 && cl == seen % 10); seen++; }
    }
    CHECK(kind[HD_ARR_BASE] > 19000 && kind[HD_ARR_BASE] < 21000 && kind[HD_ARR_FLASH] > 3600 && kind[HD_ARR_FLASH] < 4400 && kind[HD_ARR_SYNC] == 30);
    c = (hd_arrcfg_t){ .nclients = 1 };
    hd_arr_init(&a, &c, 1);
    CHECK(hd_arr_peek(&a, &k) == UINT64_MAX && k == HD_ARR_NONE && hd_arr_take(&a, &cl) == HD_ARR_NONE);
}

/* ---------------------------------------------------------------- options */
static hd_cfg_t c;
static char err[300];
static int parse(int n, const char *const *v) {
    hd_cfg_default(&c);
    err[0] = '\0';
    if (hd_parse_args(&c, n, (char **)(uintptr_t)v, err, sizeof err) < 0) return -1;
    return hd_cfg_check(&c, err, sizeof err);
}
#define PARSE(...) parse((int)(sizeof (const char *[]){ __VA_ARGS__ } / sizeof (char *)), (const char *const[]){ __VA_ARGS__ })
#define BASE "-s", "192.0.2.1", "-n", "a.test"

static void test_opts(void) {
    CHECK(PARSE(BASE, "--rate=2k") < 0);   /* a rate is a number with a fraction, no suffix */
    CHECK(PARSE("-s", "192.0.2.1,[2001:db8::1]:5353", "@192.0.2.2", "-n", "a.test", "-p5300", "--rate=2.5", "-c", "7", "-T4", "--select=random", "--burst", "0.5:2", "--flash", "3:1:10",
                "--sync", "60", "--no-cookie", "--no-edns", "--no-rd", "--tcp", "-j", "-S", "1", "--seed", "18446744073709551615", "--do", "0.5", "--cd=1", "--bufsize", "4096",
                "--bind-addrs", "192.0.2.7,2001:db8::7", "--bind-addr", "192.0.2.8", "--max-timeout", "0.5", "-q", "A:1,MX:2", "--zipf", "0", "--miss", "0.1", "-l", "3", "-N", "1k",
                "--forwarders", "0.5", "--cache-size", "10", "-t", "2", "--backoff", "1.5", "--tries", "4", "--dead-after", "2", "--reprobe", "5", "--edns-timeouts", "3", "--edns-hold", "7",
                "--max-outstanding", "99", "-d", "x") == 0);
    CHECK(c.nserver == 3 && c.port == 5300 && c.threads == 4 && c.cc.select == HD_SEL_RANDOM && c.flash_factor == 10 && c.nsrc == 3 && c.src[1].v6 && c.count == 1000);
    CHECK(c.cc.max_timeout_ns == 2 * SEC && c.cc.nsrv == 3 && !c.cc.edns && c.cc.bufsize == 4096 && c.seed == UINT64_MAX && c.cc.edns_hold_ns == 7 * SEC);
    CHECK(PARSE(BASE, "-T", "8", "-c", "2") == 0 && c.threads == 2 && c.duration == 10);
    CHECK(PARSE("-n", "a.test") < 0 && strstr(err, "no server"));
    CHECK(PARSE("-s", "192.0.2.1") < 0 && strstr(err, "no names"));
    CHECK(PARSE(BASE, "-Q", "0") < 0 && PARSE(BASE, "-Q", "0", "--sync", "1") == 0 && PARSE(BASE, "-Q", "0", "--sync", "1", "--flash", "0:1:2") < 0);
    static const char *const bad[][2] = { { "--bogus", "1" }, { "-Z", "1" }, { "x", "1" }, { "-s", "" }, { "-s", "a,,b" }, { "-p", "0" }, { "-p", "70000" }, { "-c", "0" }, { "--select", "best" },
        { "--burst", "1" }, { "--burst", "1:2:3" }, { "--burst", "0:1" }, { "--flash", "1:0:2" }, { "--flash", "1:1:1" }, { "--miss", "2" }, { "--bufsize", "100" }, { "--bind-addr", "host" },
        { "--bind-addrs", "192.0.2.1,x" }, { "-b", "192.0.2.1" }, { "--reprobe", "301" }, { "--seed", "x" }, { "-N", "0" }, { "-l", "0" }, { "--json=1", "-j" }, { "--interval", "0" }, { "--tries", "0" } };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        bool refused = parse(2, bad[i]) < 0 && err[0] && !strstr(err, "no server");
        CHECK(refused);
        if (!refused) fprintf(stderr, "  %s %s: %s\n", bad[i][0], bad[i][1], err);
    }
    CHECK(PARSE("-n") < 0 && strstr(err, "needs a value"));
    CHECK(PARSE("-n", "b", "-s", "a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a") == 0 && PARSE("-n", "b", "-s", "a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a,a") < 0);
    CHECK(PARSE("-h") < 0 && c.help && PARSE("-V") < 0 && c.version);
    /* sources */
    CHECK(PARSE(BASE, "-b", "198.18.0.0/16") == 0 && PARSE(BASE, "-b", "127.0.0.1/32") == 0);
    CHECK(PARSE(BASE, "-b", "203.0.113.0/24") < 0 && PARSE(BASE, "-b", "203.0.113.0/24", "--allow-any-source") == 0);
    CHECK(PARSE(BASE, "-b", "198.18.0.0/16", "--bind-addr", "127.0.0.1") < 0);
    CHECK(PARSE(BASE, "--bind-iface", "nosuchif0") < 0 && strstr(err, "nosuchif0"));
#ifdef __linux__
    CHECK(PARSE(BASE, "--bind-iface", "lo") == 0 && c.nsrc >= 1);
#else
    CHECK(PARSE(BASE, "--bind-iface", "lo0") == 0 && c.nsrc >= 1);
#endif
    unsigned ns = c.nsrc;
    CHECK(hd_cfg_check(&c, err, sizeof err) == 0 && c.nsrc == ns);
    /* agents */
    CHECK(PARSE("--agent", "127.0.0.1:5000") == 0 && PARSE("--agent", "[::1]:5000", "--bind-addr", "127.0.0.1") == 0);
    CHECK(PARSE("--agent", "127.0.0.1") < 0 && PARSE("--agent", "0.0.0.0:5000") < 0 && PARSE("--agent", "127.0.0.1:5000", "-s", "192.0.2.1") < 0);
    CHECK(PARSE("--agent", "192.0.2.9:5000") < 0 && strstr(err, "--agent-key") && PARSE("--agent", "192.0.2.9:5000", "--agent-no-key") == 0 && PARSE("--agent", "192.0.2.9:5000", "--agent-key", "k") == 0);
    CHECK(PARSE(BASE, "--agent-no-key") < 0 && PARSE(BASE, "--agent-key", "k") < 0 && PARSE(BASE, "--no-local") < 0);
    CHECK(PARSE(BASE, "--agents", "h1:1,h2:2", "--no-local") == 0 && PARSE(BASE, "--agents", "h1") < 0);
    CHECK(PARSE(BASE, "--agents", "h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1,h:1") < 0);

    /* what a controller sends: the load, this sender's share; nothing of its own host */
    static const char *const v[] = { "-s", "192.0.2.1", "-nb.test", "-c", "10", "-Q", "100", "-N", "11", "-T", "3", "--bind-addr", "127.0.0.1", "-j", "--agents", "h:1", "--agent-key=k", "--no-edns", "--seed", "5", "-S1" };
    int nv = (int)(sizeof v / sizeof v[0]);
    CHECK(parse(nv, v) == 0);
    dq_args_t a;
    double rate = 0;
    unsigned clients = 0;
    uint64_t lookups = 0;
    for (unsigned i = 0; i < 3; i++) {
        static hd_cfg_t g;
        CHECK(hd_ctl_args(&c, nv, (char **)(uintptr_t)v, 3, i, &a, err, sizeof err) == 0);
        CHECK(hd_agent_check_tokens(a.n, a.t, err, sizeof err) == 0);
        hd_cfg_default(&g);
        CHECK(hd_parse_args(&g, a.n, a.t, err, sizeof err) == 0 && hd_cfg_check(&g, err, sizeof err) == 0);
        CHECK(g.nserver == 1 && g.nname == 1 && !g.cc.edns && g.threads == 1 && !g.nsrc && !g.json && !g.agents[0] && (i == 0) == (g.seed == 5));
        rate += g.rate; clients += g.clients; lookups += g.count;
        dq_args_free(&a);
    }
    CHECK(clients == 10 && lookups == 11 && fabs(rate - 100) < 1e-6);
    CHECK(hd_ctl_args(&c, nv, (char **)(uintptr_t)v, 11, 0, &a, err, sizeof err) == 0);
    dq_args_free(&a);
    CHECK(hd_ctl_args(&c, nv, (char **)(uintptr_t)v, 11, 10, &a, err, sizeof err) < 0 && strstr(err, "clients"));
    static const char *const refused[][2] = { { "--bind-addr", "127.0.0.1" }, { "-b198.18.0.0/16", "--tcp" }, { "-T", "4" }, { "--agent", "127.0.0.1:1" }, { "--agents=h:1", "--tcp" }, { "-h", "--tcp" }, { "--zz", "1" } };
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) CHECK(hd_agent_check_tokens(2, (char **)(uintptr_t)refused[i], err, sizeof err) < 0);
}

/* ---------------------------------------------------------------- the report */
static char *slurp(FILE *f) {
    static char b[8192];
    rewind(f);
    size_t n = fread(b, 1, sizeof b - 1, f);
    b[n] = '\0';
    fclose(f);
    return b;
}

static void test_report(void) {
    static hd_report_t r, g, s;
    memset(&r, 0, sizeof r);
    dq_hist_init(&r.h);
    r.nserver = 2; r.clients = 10; r.forwarders = 5; r.threads = 2; r.senders = 1; r.run_s = 2;
    strcpy(r.server[0], "192.0.2.1"); strcpy(r.server[1], "a\"\\\n");
    r.c.lookups = 100; r.c.ok = 40; r.c.failed = 5; r.c.abandoned = 1; r.c.hit = 50; r.c.neg_hit = 4; r.c.udp = 60; r.c.tcp = 9; r.c.answers = 55;
    r.c.overrun = r.c.net_errors = r.c.local_errors = r.c.stray = r.c.malformed = r.c.dead_marks = 1;
    r.c.srv[0].queries = 46; r.c.srv[0].answers = 40; r.c.srv[0].rtt_ns = 40 * MS; r.c.srv[1].queries = 23;
    for (int i = 0; i < 40; i++) dq_hist_add(&r.h, (uint64_t)(i + 1) * MS);
    FILE *f = tmpfile();
    hd_print_text(f, &r);
    char *t = slurp(f);
    CHECK(strstr(t, "0.690 queries per lookup (69 queries, 100 lookups)") && strstr(t, " 1.500\n") && strstr(t, "94 (94.00%)") && strstr(t, "50 hits, 4 negative hits, 46 misses"));
    CHECK(strstr(t, "Server 192.0.2.1: 46 queries (66.7%), 40 answers, 0 timeouts, avg 1.000 ms"));
    f = tmpfile();
    hd_print_json(f, &r);
    t = slurp(f);
    CHECK(strstr(t, "\"amplification\":0.690000,\"amplification_misses\":1.500000,\"success_ratio\":0.940000") && strstr(t, "\"server\":\"a\\\"\\\\\\u000a\"") && strstr(t, "\"cache_misses\":46"));

    dq_msgb_t b;
    dq_msg_t m;
    CHECK(dq_msgb_init(&b, "RESULT") && hd_result_put(&b, &r) == 0);
    size_t len = b.len - 4;
    char *copy = malloc(len + 1);
    memcpy(copy, b.p + 4, len);
    CHECK(dq_msg_parse(copy, len, &m, err, sizeof err) == 0 && hd_result_get(&m, 2, &g, err, sizeof err) == 0);
    CHECK(!memcmp(&g.c, &r.c, sizeof r.c) && !memcmp(&g.h, &r.h, sizeof r.h) && g.clients == 10 && g.run_s == 2 && g.senders == 1);
    CHECK(hd_result_get(&m, 3, &g, err, sizeof err) < 0);   /* a server is missing */
    /* every field: gone, no number, or a wrong sum */
    for (unsigned i = 0; i < m.n; i++) {
        char *k = m.k[i], *v = m.v[i];
        m.k[i] = (char *)(uintptr_t)"zz";
        CHECK(hd_result_get(&m, 2, &g, err, sizeof err) < 0);
        m.k[i] = k;
        m.v[i] = (char *)(uintptr_t)"-1";
        CHECK(hd_result_get(&m, 2, &g, err, sizeof err) < 0);
        if (!strcmp(k, "ok") || !strcmp(k, "hmin") || !strcmp(k, "forwarders") || !strcmp(k, "clients") || !strcmp(k, "answers")) {
            m.v[i] = (char *)(uintptr_t)(k[0] == 'c' ? "1000001" : k[0] == 'h' ? "99999999999" : "999999");
            CHECK(hd_result_get(&m, 2, &g, err, sizeof err) < 0);
        }
        m.v[i] = v;
    }
    free(copy);
    dq_msgb_free(&b);
    s = r;
    hd_report_merge(&s, &r);
    CHECK(s.c.lookups == 200 && s.h.count == 80 && s.clients == 20 && s.senders == 2 && s.run_s == 2 && s.c.srv[0].rtt_ns == 80 * MS);
    f = tmpfile();
    hd_print_text(f, &s);
    CHECK(strstr(slurp(f), "4 threads on 2 senders"));

    static dq_hist_t h0, h1;
    dq_hist_init(&h0);
    dq_hist_init(&h1);
    dq_hist_add(&h1, SEC);
    dq_hist_add(&h0, SEC);
    for (int i = 0; i < 99; i++) dq_hist_add(&h1, MS);
    dq_livesum_t last = { .sent = 10, .done = 5, .wire = 20, .hist = &h0 }, now = { .sent = 110, .done = 104, .lost = 1, .wire = 170, .hist = &h1 };
    f = tmpfile();
    hd_print_interval(f, 2, 1, &now, &last);
    t = slurp(f);
    CHECK(strstr(t, "lookups=100 ok=99 failed=1 queries=150 amplification=1.500 lookups/s=100.0 p50=1.0") && strstr(t, "p99=1.0"));   /* the second of the first interval is not in it */
}

/* ---------------------------------------------------------------- the loop, a worker */
static void test_loop(void) {
    dq_sock_t sv[2];
    hd_ev_t ev[4];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
    hd_loop_t *l = hd_loop_new();
    CHECK(l && hd_loop_name[0]);
    CHECK(hd_loop_wait(l, ev, 4, 1000) == 0);
    CHECK(hd_loop_add(l, sv[0], true, 7) == 0 && hd_loop_wait(l, ev, 4, 1000000) == 1 && ev[0].id == 7);
    CHECK(hd_loop_to_read(l, sv[0], 7) == 0 && hd_loop_wait(l, ev, 4, 1000) == 0);
    CHECK(write(sv[1], "x", 1) == 1 && hd_loop_wait(l, ev, 4, 1000000) == 1 && ev[0].id == 7);
    CHECK(hd_loop_to_read(l, -1, 9) < 0);
    hd_loop_close(l, sv[0], 7);
    close(sv[1]);
    hd_loop_free(l);
    hd_loop_free(NULL);
}

/* answers every query twice: first with a wrong ID, then with QR set */
typedef struct { dq_sock_t s; atomic_bool stop; } echo_t;
static void *echo_main(void *arg) {
    echo_t *e = arg;
    while (!atomic_load(&e->stop)) {
        uint8_t b[600];
        struct sockaddr_storage a;
        socklen_t al = sizeof a;
        ssize_t n = recvfrom(e->s, b, sizeof b, 0, (struct sockaddr *)&a, &al);
        if (n < 12) { dq_sleep_us(200); continue; }
        b[2] |= 0x80;
        for (int i = 0; i < 2; i++) {
            b[0] ^= 1;
            if (sendto(e->s, b, (size_t)n, 0, (struct sockaddr *)&a, al) < 0) continue;
        }
    }
    return NULL;
}

static void test_worker(void) {
    char srv[40];
    echo_t e;
    struct sockaddr_in in;
    socklen_t il = sizeof in;
    memset(&in, 0, sizeof in);
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    e.s = socket(AF_INET, SOCK_DGRAM, 0);
    atomic_init(&e.stop, false);
    CHECK(bind(e.s, (struct sockaddr *)&in, sizeof in) == 0 && getsockname(e.s, (struct sockaddr *)&in, &il) == 0 && dq_sock_nonblock(e.s) == 0);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, echo_main, &e) == 0);
    snprintf(srv, sizeof srv, "127.0.0.1:%d", ntohs(in.sin_port));
    CHECK(PARSE("-s", srv, "-n", "a.test", "-N", "300", "-Q", "3000", "-c", "20", "--forwarders", "0.5", "--bind-addr", "127.0.0.1", "--do", "0.5", "--cd", "0.5", "--seed", "9") == 0);
    hd_names_t names;
    memset(&names, 0, sizeof names);
    hd_run_t r;
    memset(&r, 0, sizeof r);
    atomic_bool stop;
    atomic_init(&stop, false);
    CHECK(hd_names_add(&names, "a.test", NULL, err, sizeof err) == 0 && hd_names_ready(&names, 1, "A", 0, err, sizeof err) == 0);
    r.cfg = &c; r.names = &names; r.src4 = c.src; r.nsrc4 = 1; r.slots = 200; r.nthreads = 1; r.stop = &stop;
    CHECK(hd_resolve(srv, 53, &r.dst[0], &r.dlen[0], err, sizeof err) == 0 && hd_src_test(&r, err, sizeof err) == 0);
    hd_worker_t *w = hd_worker_new(&r, 0, err, sizeof err);
    CHECK(w != NULL);
    r.t0 = dq_now_ns();
    atomic_store(&r.go, true);
    hd_worker_main(w);
    static hd_report_t rep;
    memset(&rep, 0, sizeof rep);
    dq_hist_init(&rep.h);
    hd_worker_result(w, &rep);
    CHECK(hd_worker_done(w) && atomic_load(&hd_worker_live(w)->lookups) == 300);
    /* (an empty answer without SOA is not cached, so the forwarders ask each time) */
    CHECK(rep.c.lookups == 300 && rep.c.ok == 300 && rep.c.stray == 300 && rep.c.udp == 300 && rep.h.count == 300 && rep.run_s > 0.05);
    hd_worker_free(w);
    hd_worker_free(NULL);
    /* stopped before it began: nothing is asked */
    atomic_store(&stop, true);
    w = hd_worker_new(&r, 0, err, sizeof err);
    hd_worker_main(w);
    hd_worker_free(w);
    /* addresses */
    struct sockaddr_storage ss;
    socklen_t sl;
    CHECK(hd_resolve("[::1]:99", 53, &ss, &sl, err, sizeof err) == 0 && ((struct sockaddr_in6 *)&ss)->sin6_port == htons(99));
    CHECK(hd_resolve("127.0.0.1", 5353, &ss, &sl, err, sizeof err) == 0 && ((struct sockaddr_in *)&ss)->sin_port == htons(5353));
    CHECK(hd_resolve("no such host", 53, &ss, &sl, err, sizeof err) < 0 && hd_resolve("[x", 53, &ss, &sl, err, sizeof err) < 0);
    hd_addr_t far = { false, { 192, 0, 2, 77 } }, six = { true, { 0x20, 1, 0x0d, 0xb8 } };
    r.src4 = &far;
    CHECK(hd_src_test(&r, err, sizeof err) < 0 && strstr(err, "192.0.2.77"));
    r.nsrc4 = 0; r.src6 = &six; r.nsrc6 = 1;
    CHECK(hd_src_test(&r, err, sizeof err) < 0 && strstr(err, "family"));
    atomic_store(&e.stop, true);
    pthread_join(th, NULL);
    close(e.s);
    hd_names_free(&names);
}

int main(void) {
    dq_net_init();
    test_cookie_wire();
    test_msg();
    test_client();
    test_edns();
    test_dead();
    test_cookies();
    test_cache();
    test_load();
    test_opts();
    test_report();
    test_loop();
    test_worker();
    if (g_fail) {
        fprintf(stderr, "dnsherd unit tests: %d of %d checks failed\n", g_fail, g_checks);
        return 1;
    }
    printf("dnsherd unit tests: all %d checks passed\n", g_checks);
    return 0;
}
