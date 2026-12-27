#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#include "dns_wire.h"
#include "dns_utils.h"
#include "dns_rrl.h"
#include "dns_siphash.h"
#include "dns_cidr.h"
#include "dns_config_parser.h"
#include "dns_tsig_acl.h"

#include <fcntl.h>

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

/* an exempt-clients list of one prefix */
static aml_t *list_of(const char *prefix, bool neg) {
    aml_t *l = aml_new();
    aml_elem_t e = { .kind = AML_E_NET, .neg = neg };
    assert(l && cidr_entry_parse(&e.u.net, prefix) && aml_push(l, &e));
    return l;
}

static void test_siphash_and_init(void) {
    printf("[TEST] RRL: SipHash-2-4 & rrl_init...\n");
    rrl_init();

    uint64_t key[2] = { 0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL };
    uint8_t in[15] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };

    uint64_t h1 = dns_siphash24(in, sizeof(in), key);
    uint64_t h2 = dns_siphash24(in, sizeof(in), key);
    assert(h1 == h2); // deterministic

    uint64_t h3 = dns_siphash24(in, sizeof(in) - 1, key);
    assert(h1 != h3);

    printf("  -> siphash24 passed.\n");
}

static void test_get_rrl_class(void) {
    printf("[TEST] RRL: get_rrl_class response classification...\n");
    uint8_t pkt[64] = {0};

    // 1. Short packet (< 12 bytes)
    assert(get_rrl_class(pkt, 10) == RRL_RESP_ERROR);

    // 2. NOERROR with ANCOUNT=1 -> RRL_RESP_NOERROR
    pkt[3] = 0x00; // RCODE=0
    pkt[6] = 0x00; pkt[7] = 0x01; // ANCOUNT=1
    assert(get_rrl_class(pkt, 12) == RRL_RESP_NOERROR);

    // 3. NOERROR with ANCOUNT=0 -> RRL_RESP_NODATA
    pkt[6] = 0x00; pkt[7] = 0x00; // ANCOUNT=0
    assert(get_rrl_class(pkt, 12) == RRL_RESP_NODATA);

    // 4. NXDOMAIN (RCODE=3) -> RRL_RESP_NXDOMAIN
    pkt[3] = 0x03;
    assert(get_rrl_class(pkt, 12) == RRL_RESP_NXDOMAIN);

    // an Answer section (a CNAME or DNAME): RRL_RESP_NOERROR wherever the chain ends, NXDOMAIN, SERVFAIL (a loop), YXDOMAIN; REFUSED is an error all the same
    pkt[7] = 1;
    for (int rc = 0; rc < 16; rc++) {
        pkt[3] = (uint8_t)rc;
        assert(get_rrl_class(pkt, 12) == (rc == 0 || rc == 2 || rc == 3 || rc == 6 ? RRL_RESP_NOERROR : RRL_RESP_ERROR));
    }
    pkt[7] = 0;
    pkt[3] = 6;
    assert(get_rrl_class(pkt, 12) == RRL_RESP_ERROR);

    // 5. SERVFAIL (RCODE=2) -> RRL_RESP_ERROR
    pkt[3] = 0x02;
    assert(get_rrl_class(pkt, 12) == RRL_RESP_ERROR);

    // 6. REFUSED (RCODE=5) -> RRL_RESP_ERROR
    pkt[3] = 0x05;
    assert(get_rrl_class(pkt, 12) == RRL_RESP_ERROR);

    printf("  -> get_rrl_class passed.\n");
}

static void test_rrl_rate_limiting_and_slip(void) {
    printf("[TEST] RRL: Token bucket rate limiting, /24 aggregation & SLIP...\n");
    rate_limit_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.configured = true;
    cfg.responses_per_second = 5;
    cfg.nodata_per_second = 5;
    cfg.nxdomains_per_second = 2;
    cfg.errors_per_second = 2;
    cfg.window_seconds = 1;
    cfg.slip = 2; // Every 2nd dropped packet gets SLIP (TC=1)

    struct sockaddr_in cli1, cli2;
    memset(&cli1, 0, sizeof(cli1));
    cli1.sin_family = AF_INET;
    cli1.sin_port = htons(12345);
    inet_pton(AF_INET, "192.0.2.10", &cli1.sin_addr);

    memset(&cli2, 0, sizeof(cli2));
    cli2.sin_family = AF_INET;
    cli2.sin_port = htons(54321);
    inet_pton(AF_INET, "192.0.2.99", &cli2.sin_addr); // Same /24 subnet!

    bool slip = false;

    // First 5 queries from cli1 should be allowed (burst limit = 5 * 1 = 5)
    for (int i = 0; i < 5; i++) {
        bool allow = rrl_check(&cli1, RRL_RESP_NOERROR, &cfg, &slip);
        assert(allow == true);
        assert(slip == false);
    }

    // 6th query from cli2 (same /24 subnet) should be rate limited!
    bool allow = rrl_check(&cli2, RRL_RESP_NOERROR, &cfg, &slip);
    assert(allow == false);
    // 1st dropped -> slip false (slip=2)
    assert(slip == false);

    // 7th query -> 2nd dropped -> slip true!
    allow = rrl_check(&cli1, RRL_RESP_NOERROR, &cfg, &slip);
    assert(allow == false);
    assert(slip == true);

    // Test IPv6 /56 subnet aggregation
    struct sockaddr_in6 cli6_a, cli6_b;
    memset(&cli6_a, 0, sizeof(cli6_a));
    cli6_a.sin6_family = AF_INET6;
    cli6_a.sin6_port = htons(1111);
    inet_pton(AF_INET6, "2001:db8:abcd:1200::1", &cli6_a.sin6_addr);

    memset(&cli6_b, 0, sizeof(cli6_b));
    cli6_b.sin6_family = AF_INET6;
    cli6_b.sin6_port = htons(2222);
    inet_pton(AF_INET6, "2001:db8:abcd:12ff::99", &cli6_b.sin6_addr); // Same /56

    for (int i = 0; i < 2; i++) {
        allow = rrl_check(&cli6_a, RRL_RESP_NXDOMAIN, &cfg, &slip);
        assert(allow == true);
    }
    // 3rd should be blocked (rate = 2)
    allow = rrl_check(&cli6_b, RRL_RESP_NXDOMAIN, &cfg, &slip);
    assert(allow == false);

    // Test exempt clients
    for (int i = 0; i < 6; i++) allow = rrl_check(&cli1, RRL_RESP_NOERROR, &cfg, &slip);
    assert(allow == false);
    cfg.exempt_clients = list_of("192.0.2.0/24", false);
    allow = rrl_check(&cli1, RRL_RESP_NOERROR, &cfg, &slip);
    assert(allow == true); // Exempt!
    assert(rrl_check(&cli6_b, RRL_RESP_NXDOMAIN, &cfg, &slip) == false); // not in the list

    // a negated element that matches first: not exempt, whatever follows
    aml_unref(cfg.exempt_clients);
    cfg.exempt_clients = list_of("192.0.2.0/24", true);
    aml_elem_t any = { .kind = AML_E_ANY };
    assert(aml_push(cfg.exempt_clients, &any));
    allow = rrl_check(&cli1, RRL_RESP_NOERROR, &cfg, &slip);
    assert(allow == false);
    assert(rrl_check(&cli6_b, RRL_RESP_NXDOMAIN, &cfg, &slip) == true); // any

    // Test log_only mode
    aml_unref(cfg.exempt_clients);
    cfg.exempt_clients = NULL;
    cfg.log_only = true;
    cfg.responses_per_second = 1;
    uint64_t dropped_before = atomic_load(&g_rrl_dropped_total), slipped_before = atomic_load(&g_rrl_slip_total);
    cfg.slip = 2;
    rrl_check(&cli1, RRL_RESP_NOERROR, &cfg, &slip);
    // In log_only mode, rate exceeded should still return true!
    for (int i = 0; i < 6; i++) {
        allow = rrl_check(&cli1, RRL_RESP_NOERROR, &cfg, &slip);
        assert(allow == true && slip == false);
    }
    // ... and nothing was dropped or slipped, so nothing is counted (low batch L3, dns_rrl.c [9])
    assert(atomic_load(&g_rrl_dropped_total) == dropped_before && atomic_load(&g_rrl_slip_total) == slipped_before);

    // without log-only the same exhausted key is counted: a drop, or a slip
    cfg.log_only = false;
    for (int i = 0; i < 6; i++) rrl_check(&cli1, RRL_RESP_NOERROR, &cfg, &slip);
    assert(atomic_load(&g_rrl_dropped_total) + atomic_load(&g_rrl_slip_total) >= dropped_before + slipped_before + 4);

    // Test NODATA and ERROR rate classes
    cfg.nodata_per_second = 1;
    cfg.errors_per_second = 1;
    cfg.window_seconds = 5000; // Trigger > 3600 clamp
    allow = rrl_check(&cli1, RRL_RESP_NODATA, &cfg, &slip);
    assert(allow == true);
    allow = rrl_check(&cli1, RRL_RESP_ERROR, &cfg, &slip);
    assert(allow == true);

    // NULL and unconfigured checks
    assert(rrl_check(NULL, RRL_RESP_NOERROR, &cfg, &slip) == true);
    assert(rrl_check(&cli1, RRL_RESP_NOERROR, NULL, &slip) == true);

    printf("  -> rate limiting & slip passed.\n");
}

static void test_rrl_client_exhaustion_and_shutdown(void) {
    printf("[TEST] RRL: rrl_is_client_exhausted & rrl_shutdown...\n");

    rate_limit_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.configured = true;
    cfg.responses_per_second = 2;
    cfg.window_seconds = 1;

    struct sockaddr_in cli;
    memset(&cli, 0, sizeof(cli));
    cli.sin_family = AF_INET;
    cli.sin_port = htons(12345);
    inet_pton(AF_INET, "198.51.100.22", &cli.sin_addr);

    // Initial state: not exhausted
    assert(rrl_is_client_exhausted(&cli, &cfg) == false);

    bool slip = false;
    rrl_check(&cli, RRL_RESP_NOERROR, &cfg, &slip);
    rrl_check(&cli, RRL_RESP_NOERROR, &cfg, &slip);
    rrl_check(&cli, RRL_RESP_NOERROR, &cfg, &slip); // Now dropped

    assert(rrl_is_client_exhausted(&cli, &cfg) == true);
    assert(rrl_is_client_exhausted(NULL, &cfg) == false);

    // Test exempt client in rrl_is_client_exhausted
    cfg.exempt_clients = list_of("198.51.100.0/24", false);
    assert(rrl_is_client_exhausted(&cli, &cfg) == false);
    aml_unref(cfg.exempt_clients);
    cfg.exempt_clients = list_of("198.51.100.0/24", true);
    assert(rrl_is_client_exhausted(&cli, &cfg) == true);
    aml_unref(cfg.exempt_clients);

    rate_limit_config_t uncfg;
    memset(&uncfg, 0, sizeof(uncfg));
    assert(rrl_is_client_exhausted(&cli, &uncfg) == false);

    // Test shutdown
    rrl_shutdown();

    printf("  -> rrl_is_client_exhausted & rrl_shutdown passed.\n");
}

/* ---------------------------------------------------------------------------
 * D-05: BIND-compatible keys (lib/dns/rrl.c make_key()) and prefix lengths.
 * Every case uses names of its own so that buckets of earlier cases do not interfere.
 * ------------------------------------------------------------------------- */
static size_t put_name(uint8_t *p, const char *name) {
    size_t n = 0;
    while (*name) {
        const char *dot = strchr(name, '.');
        size_t l = dot ? (size_t)(dot - name) : strlen(name);
        p[n++] = (uint8_t)l;
        memcpy(p + n, name, l);
        n += l;
        name += l;
        if (*name == '.') name++;
    }
    p[n++] = 0;
    return n;
}

/* response: question qname/A/IN; for a referral one NS RR owned by `ns_owner` in Authority */
static size_t mk_resp(uint8_t *b, uint8_t rcode, bool aa, uint16_t ancount, const char *qname, const char *ns_owner) {
    memset(b, 0, 512);
    b[2] = 0x80 | (aa ? 0x04 : 0);
    b[3] = rcode;
    b[5] = 1;
    b[7] = (uint8_t)ancount;
    size_t off = 12 + put_name(b + 12, qname);
    b[off + 1] = 1; b[off + 3] = 1;  /* A IN */
    off += 4;
    if (ns_owner) {
        b[9] = 1;                     /* NSCOUNT */
        off += put_name(b + off, ns_owner);
        b[off + 1] = 2; b[off + 3] = 1; /* NS IN */
        b[off + 7] = 60;               /* TTL */
        b[off + 9] = 2;                /* RDLENGTH */
        b[off + 10] = 0xC0; b[off + 11] = 12;
        off += 12;
    }
    return off;
}

static bool rrl_ok(const struct sockaddr *cli, const uint8_t *res, size_t len, const char *qname, uint16_t qtype,
                   const char *zone, bool wildcard, const rate_limit_config_t *cfg) {
    rrl_key_t key;
    char nb[DNS_NAME_TEXT_SIZE];
    rrl_make_key(&key, res, len, qname, qtype, 1, zone, wildcard, nb, sizeof(nb));
    bool slip;
    return rrl_check_key(cli, &key, cfg, &slip);
}

static void test_rrl_bind_keys(void) {
    printf("[TEST] RRL: BIND-compatible keys, prefix lengths, referrals / all-per-second (D-05)...\n");
    rate_limit_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.configured = true;
    cfg.responses_per_second = 1;   /* window 1 s -> one token per bucket */
    cfg.nodata_per_second = 1;
    cfg.nxdomains_per_second = 1;
    cfg.referrals_per_second = 1;
    cfg.errors_per_second = 1;
    cfg.window_seconds = 1;
    cfg.slip = 0;

    struct sockaddr_in a, b;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    b = a;
    inet_pton(AF_INET, "192.0.2.1", &a.sin_addr);
    inet_pton(AF_INET, "192.0.2.200", &b.sin_addr);
    const struct sockaddr *A = (const struct sockaddr *)&a, *B = (const struct sockaddr *)&b;
    uint8_t r[512];
    size_t n;

    /* NOERROR: the key is client /24 + QNAME + QTYPE */
    n = mk_resp(r, 0, true, 1, "k1.example.test", NULL);
    assert(rrl_ok(A, r, n, "k1.example.test", 1, "example.test", false, &cfg));
    assert(!rrl_ok(B, r, n, "k1.example.test", 1, "example.test", false, &cfg));   /* same /24 */
    n = mk_resp(r, 0, true, 1, "k2.example.test", NULL);
    assert(rrl_ok(A, r, n, "k2.example.test", 1, "example.test", false, &cfg));    /* other name */
    assert(rrl_ok(A, r, n, "k2.example.test", 28, "example.test", false, &cfg));   /* other type */
    assert(!rrl_ok(A, r, n, "K2.Example.TEST", 1, "example.test", false, &cfg));  /* names ignore case */

    /* ipv4-prefix-length 32: the two hosts are counted apart */
    cfg.ipv4_prefix_length = 32;
    cfg.ipv4_prefix_length_set = true;
    n = mk_resp(r, 0, true, 1, "k3.example.test", NULL);
    assert(rrl_ok(A, r, n, "k3.example.test", 1, "example.test", false, &cfg));
    assert(rrl_ok(B, r, n, "k3.example.test", 1, "example.test", false, &cfg));
    cfg.ipv4_prefix_length_set = false;

    /* NODATA: QNAME without QTYPE */
    n = mk_resp(r, 0, true, 0, "k4.example.test", NULL);
    assert(rrl_ok(A, r, n, "k4.example.test", 1, "example.test", false, &cfg));
    assert(!rrl_ok(A, r, n, "k4.example.test", 28, "example.test", false, &cfg));

    /* NXDOMAIN: the zone name, so random subdomains share one bucket */
    n = mk_resp(r, 3, true, 0, "rnd1.nx.example.test", NULL);
    assert(rrl_ok(A, r, n, "rnd1.nx.example.test", 1, "nx.example.test", false, &cfg));
    n = mk_resp(r, 3, true, 0, "rnd2.nx.example.test", NULL);
    assert(!rrl_ok(A, r, n, "rnd2.nx.example.test", 1, "nx.example.test", false, &cfg));

    /* wildcard answers: one "*.<zone>" bucket */
    n = mk_resp(r, 0, true, 1, "w1.wc.example.test", NULL);
    assert(rrl_ok(A, r, n, "w1.wc.example.test", 1, "wc.example.test", true, &cfg));
    n = mk_resp(r, 0, true, 1, "w2.wc.example.test", NULL);
    assert(!rrl_ok(A, r, n, "w2.wc.example.test", 1, "wc.example.test", true, &cfg));

    /* referral (AA=0, NS in Authority): the delegation point */
    n = mk_resp(r, 0, false, 0, "h1.child.example.test", "child.example.test");
    rrl_key_t key;
    char nb[DNS_NAME_TEXT_SIZE];
    rrl_make_key(&key, r, n, "h1.child.example.test", 1, 1, "example.test", false, nb, sizeof(nb));
    assert(key.cls == RRL_RESP_REFERRAL && key.name && strcmp(key.name, "child.example.test") == 0);
    assert(rrl_ok(A, r, n, "h1.child.example.test", 1, "example.test", false, &cfg));
    n = mk_resp(r, 0, false, 0, "h2.child.example.test", "child.example.test");
    assert(!rrl_ok(A, r, n, "h2.child.example.test", 1, "example.test", false, &cfg));

    /* a chain that ends in a referral is an answer for the QNAME, as in BIND, whatever its AA bit (RFC 1035 4.1.1: AA=1) */
    for (int aa = 0; aa < 2; aa++) {
        n = mk_resp(r, 0, aa, 1, "alias.example.test", "child.example.test");
        rrl_make_key(&key, r, n, "alias.example.test", 1, 1, "example.test", false, nb, sizeof(nb));
        assert(key.cls == RRL_RESP_NOERROR && key.name && strcmp(key.name, "alias.example.test") == 0);
    }

    /* a CNAME loop: SERVFAIL with the RRs of the loop, counted for its name as in BIND */
    n = mk_resp(r, 2, true, 1, "loop.example.test", NULL);
    rrl_make_key(&key, r, n, "loop.example.test", 1, 1, "example.test", false, nb, sizeof(nb));
    assert(key.cls == RRL_RESP_NOERROR && key.name && strcmp(key.name, "loop.example.test") == 0);

    /* an answer that begins with a DNAME: the owner of the DNAME, whatever the RCODE and the wildcard flag; its letters do not count */
    static const uint8_t rcodes[] = { 0, 2, 3, 6 };
    for (size_t i = 0; i < sizeof(rcodes); i++) {
        for (int k = 0; k < 2; k++) {
            char q[64], o[64];
            snprintf(q, sizeof(q), "x%d.dn%zu.example.test", k, i);
            snprintf(o, sizeof(o), k ? "DN%zu.example.TEST" : "dn%zu.example.test", i);
            n = mk_resp(r, rcodes[i], true, 1, q, o);          /* (the RR behind the question; NSCOUNT and TYPE are put right here) */
            r[9] = 0;
            size_t at = 12;
            while (r[at]) at += r[at] + 1u;
            at += 5;
            while (r[at]) at += r[at] + 1u;
            r[at + 2] = 39;
            rrl_make_key(&key, r, n, q, 1, 1, "example.test", k, nb, sizeof(nb));
            assert(key.cls == RRL_RESP_NOERROR && key.name == nb && !key.wildcard && strncasecmp(nb, o, strlen(o)) == 0);
            assert(rrl_ok(A, r, n, q, 1, "example.test", k, &cfg) == (k == 0));       /* one account */
            /* cut off inside the RR, or another type there: the QNAME */
            rrl_make_key(&key, r, at + 5, q, 1, 1, "example.test", false, nb, sizeof(nb));
            assert(key.name == q);
            r[at + 2] = 5;
            rrl_make_key(&key, r, n, q, 1, 1, "example.test", false, nb, sizeof(nb));
            assert(key.name == q);
        }
    }

    /* errors: the client prefix only */
    struct sockaddr_in e;
    memset(&e, 0, sizeof(e));
    e.sin_family = AF_INET;
    inet_pton(AF_INET, "198.51.100.77", &e.sin_addr);
    n = mk_resp(r, 2, false, 0, "e1.example.test", NULL);
    assert(rrl_ok((struct sockaddr *)&e, r, n, "e1.example.test", 1, "example.test", false, &cfg));
    n = mk_resp(r, 5, false, 0, "e2.other.test", NULL);
    assert(!rrl_ok((struct sockaddr *)&e, r, n, "e2.other.test", 1, NULL, false, &cfg));

    /* all-per-second: every response of the client prefix, whatever the name */
    rate_limit_config_t all;
    memset(&all, 0, sizeof(all));
    all.configured = true;
    all.all_per_second = 2;
    all.window_seconds = 1;
    struct sockaddr_in c;
    memset(&c, 0, sizeof(c));
    c.sin_family = AF_INET;
    inet_pton(AF_INET, "203.0.113.9", &c.sin_addr);
    const struct sockaddr *C = (const struct sockaddr *)&c;
    n = mk_resp(r, 0, true, 1, "a1.example.test", NULL);
    assert(rrl_ok(C, r, n, "a1.example.test", 1, "example.test", false, &all));
    n = mk_resp(r, 0, true, 1, "a2.example.test", NULL);
    assert(rrl_ok(C, r, n, "a2.example.test", 1, "example.test", false, &all));
    n = mk_resp(r, 0, true, 1, "a3.example.test", NULL);
    assert(!rrl_ok(C, r, n, "a3.example.test", 1, "example.test", false, &all));
    rrl_key_t any = { .cls = RRL_RESP_NOERROR, .name = "a9.example.test", .qtype = 1, .qclass = 1 };
    assert(rrl_key_exhausted(C, &any, &all));   /* early-drop sees the empty all-per-second bucket */

    /* IPv6: /56 by default, ipv6-prefix-length 64 splits these two */
    struct sockaddr_in6 x, y;
    memset(&x, 0, sizeof(x));
    x.sin6_family = AF_INET6;
    y = x;
    inet_pton(AF_INET6, "2001:db8:0:1::1", &x.sin6_addr);
    inet_pton(AF_INET6, "2001:db8:0:ff::1", &y.sin6_addr);
    n = mk_resp(r, 0, true, 1, "v6a.example.test", NULL);
    assert(rrl_ok((struct sockaddr *)&x, r, n, "v6a.example.test", 1, "example.test", false, &cfg));
    assert(!rrl_ok((struct sockaddr *)&y, r, n, "v6a.example.test", 1, "example.test", false, &cfg));
    cfg.ipv6_prefix_length = 64;
    cfg.ipv6_prefix_length_set = true;
    n = mk_resp(r, 0, true, 1, "v6b.example.test", NULL);
    assert(rrl_ok((struct sockaddr *)&x, r, n, "v6b.example.test", 1, "example.test", false, &cfg));
    assert(rrl_ok((struct sockaddr *)&y, r, n, "v6b.example.test", 1, "example.test", false, &cfg));

    /* the referral class is detected from the header */
    n = mk_resp(r, 0, false, 0, "z.example.test", "example.test");
    assert(get_rrl_class(r, n) == RRL_RESP_REFERRAL);
    n = mk_resp(r, 0, true, 0, "z.example.test", "example.test");
    assert(get_rrl_class(r, n) == RRL_RESP_NODATA);   /* AA=1: NODATA with SOA */

    printf("  -> BIND-compatible keys passed.\n");
}

/* ---------------------------------------------------------------------------
 * Review rrl [1][2][8]: BIND 9 lib/dns/rrl.c debit_rrl_entry(): a new key starts at `rate` and the balance is capped at
 * `rate`; every response is debited (also a limited one) down to -window*rate; the balance is credited by rate per
 * second of age; a key older than the window starts again at `rate`.  With all probe slots taken by other keys the
 * least recently used one is taken (no fail-open).  Times are passed in, so no sleeping.
 * ------------------------------------------------------------------------- */
int rrl_debit(uint64_t hash, uint32_t rate, uint32_t window_sec, uint32_t slip, int64_t now_ms, bool *out_slip);

static int burst(uint64_t h, uint32_t rate, uint32_t window, int64_t now, int n) {
    int ok = 0;
    bool slip;
    for (int i = 0; i < n; i++) ok += rrl_debit(h, rate, window, 0, now, &slip);
    return ok;
}

static void test_rrl_bind_balance(void) {
    printf("[TEST] RRL: BIND balance model (start/cap at rate, debit to -window*rate), LRU eviction, early-drop refill...\n");
    const uint64_t T = 1000000;   /* table size is 131072: hashes T + k * 131072 share one probe range */
    int64_t t0 = 10000000;

    /* rate 5, window 15: the first burst gets 5 (BIND), not 5 * 15 */
    uint64_t h = T + 1;
    assert(burst(h, 5, 15, t0, 100) == 5);
    /* 95 debits past zero: the balance is clamped at -75; 1 s later +5 = -70: still limited */
    assert(burst(h, 5, 15, t0 + 1000, 1) == 0);
    /* 14 s after the burst: -71 + 13*5 < 0: still limited (a client that keeps sending stays limited) */
    assert(burst(h, 5, 15, t0 + 14000, 1) == 0);
    /* more than the window without a response: a new start at rate */
    assert(burst(h, 5, 15, t0 + 14000 + 15001, 10) == 5);

    /* the cap is rate: a long pause inside the window does not give more than one second's worth */
    h = T + 2;
    assert(burst(h, 4, 15, t0, 1) == 1);
    assert(burst(h, 4, 15, t0 + 10000, 10) == 4);
    /* refill: 375 ms at 4/s = 1 response and 125 ms that are kept: 125 ms later another one */
    h = T + 3;
    assert(burst(h, 4, 15, t0, 4) == 4);
    assert(burst(h, 4, 15, t0 + 375, 1) == 1);
    assert(burst(h, 4, 15, t0 + 500, 1) == 1);

    /* eviction: four keys fill the probe range of base T + 16; a fifth key takes the least recently used slot */
    uint64_t base = T + 16, k[5];
    for (int i = 0; i < 5; i++) k[i] = base + (uint64_t)i * 131072u;
    for (int i = 0; i < 4; i++) assert(burst(k[i], 1, 15, t0 + i, 2) == 1);   /* each key: 1 allowed, 1 limited */
    assert(burst(k[4], 1, 15, t0 + 10, 2) == 1);   /* the fifth key is counted (old: always allowed) */
    assert(burst(k[4], 1, 15, t0 + 10, 1) == 0);
    /* k[0] was the oldest: it was taken, so it starts again (and takes k[1]'s slot, now the oldest);
     * k[2] keeps its limited state */
    assert(burst(k[0], 1, 15, t0 + 20, 1) == 1);
    assert(burst(k[2], 1, 15, t0 + 20, 1) == 0);

    /* "least recently used" is the last response counted, not the last refill: a key that keeps sending while its
     * balance is negative (no refill yet) is not taken, so it cannot win a fresh start by being evicted */
    base = T + 64;
    for (int i = 0; i < 5; i++) k[i] = base + (uint64_t)i * 131072u;
    assert(burst(k[0], 1, 15, t0, 2) == 1);                 /* balance -1, last refill t0 */
    for (int i = 1; i < 4; i++) assert(burst(k[i], 1, 15, t0 + 100 * i, 1) == 1);
    assert(burst(k[0], 1, 15, t0 + 500, 1) == 0);           /* used at t0 + 500, no refill (500 ms at 1/s) */
    assert(burst(k[4], 1, 15, t0 + 600, 1) == 1);           /* takes k[1] (used at t0 + 100) */
    assert(burst(k[0], 1, 15, t0 + 700, 1) == 0);           /* k[0] is still limited */

    /* early-drop (rrl_key_exhausted) sees the refill: a key that ran out is not dropped forever */
    rate_limit_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.configured = true;
    cfg.responses_per_second = 20;
    cfg.window_seconds = 1;
    struct sockaddr_in c;
    memset(&c, 0, sizeof(c));
    c.sin_family = AF_INET;
    inet_pton(AF_INET, "192.0.2.77", &c.sin_addr);
    rrl_key_t key = { .cls = RRL_RESP_NOERROR, .name = "ed.example.test", .qtype = 1, .qclass = 1 };
    bool slip;
    for (int i = 0; i < 21; i++) (void)rrl_check_key(&c, &key, &cfg, &slip);   /* balance -1 */
    assert(rrl_key_exhausted(&c, &key, &cfg));
    struct timespec ts = { 0, 300 * 1000 * 1000 };   /* 300 ms at 20/s = +6 */
    nanosleep(&ts, NULL);
    assert(!rrl_key_exhausted(&c, &key, &cfg));   /* old: tokens <= 0 forever, as the dropped query debits nothing */
    assert(rrl_check_key(&c, &key, &cfg, &slip));

    printf("  -> BIND balance model, LRU eviction and early-drop refill passed.\n");
}

/* What the kind of the answer decides (docs/karidns.md "rate-limit"): only_all (a valid server cookie) leaves all-per-second alone; an error is dropped and never slipped, but for a program zone */
static void test_rrl_only_all_and_errors(void) {
    printf("[TEST] RRL: the rates that a valid cookie lifts, errors are not slipped...\n");
    rate_limit_config_t cfg = { .configured = true, .responses_per_second = 1, .errors_per_second = 1, .window_seconds = 60, .slip = 1 };
    struct sockaddr_in c = { .sin_family = AF_INET };
    assert(inet_pton(AF_INET, "198.18.77.1", &c.sin_addr) == 1);
    rrl_key_t k = { .cls = RRL_RESP_NOERROR, .name = "only-all.example", .qtype = 1, .qclass = 1, .only_all = true };
    bool slip, all;
    for (int i = 0; i < 50; i++) assert(rrl_check_key_ex(&c, &k, &cfg, &slip, &all) && !slip && !all);
    k.only_all = false;                                      /* (nothing was counted for the name) */
    assert(rrl_check_key_ex(&c, &k, &cfg, &slip, &all));
    int limited = 0;
    for (int i = 0; i < 5; i++) limited += !rrl_check_key_ex(&c, &k, &cfg, &slip, &all) && slip && !all;
    assert(limited >= 4);
    cfg.all_per_second = 1;
    k.only_all = true;
    limited = 0;
    for (int i = 0; i < 6; i++) limited += !rrl_check_key_ex(&c, &k, &cfg, &slip, &all) && slip && all;
    assert(limited >= 4);
    cfg.all_per_second = 0;
    rrl_key_t e = { .cls = RRL_RESP_ERROR };
    limited = 0;
    for (int i = 0; i < 6; i++) limited += !rrl_check_key_ex(&c, &e, &cfg, &slip, &all) && !slip;
    assert(limited >= 4);
    e.plugin = true;
    limited = 0;
    for (int i = 0; i < 6; i++) limited += !rrl_check_key_ex(&c, &e, &cfg, &slip, &all) && slip;
    assert(limited >= 5);
}

/* ---------------------------------------------------------------------------
 * rate-limit of a view: each view counts apart (BIND has one table per view), with its own limits
 * ------------------------------------------------------------------------- */
static bool scope_ok(const char *ip, uint64_t scope, const char *name, const rate_limit_config_t *cfg) {
    struct sockaddr_in c = { .sin_family = AF_INET };
    assert(inet_pton(AF_INET, ip, &c.sin_addr) == 1);
    rrl_key_t k = { .cls = RRL_RESP_NOERROR, .name = name, .qtype = 1, .qclass = 1, .scope = scope };
    bool slip;
    return rrl_check_key(&c, &k, cfg, &slip);
}

static int scope_burst(const char *ip, uint64_t scope, const char *name, const rate_limit_config_t *cfg, int n) {
    int ok = 0;
    for (int i = 0; i < n; i++) ok += scope_ok(ip, scope, name, cfg);
    return ok;
}

/* OK answers passed since T0 (dns_mono_ms(), the clock rrl_check_key() reads) from accounts that had WANT left: exactly WANT, and only when the host held this process
 * up may what came back in that time (RATE a second) have passed too */
static bool passed(int ok, int want, uint32_t rate, int64_t t0) {
    const int64_t back = (dns_mono_ms() - t0) * (int64_t)rate / 1000;
    if (ok >= want && ok <= want + back) return true;
    printf("  %d answers passed, want %d (and at most %lld that came back)\n", ok, want, (long long)back);
    return false;
}

static void test_rrl_view_scope(void) {
    printf("[TEST] RRL: every view counts apart...\n");
    /* the scope: of the name, as config_find_view() compares it; so a reload that moves or adds views keeps the accounts */
    const uint64_t a = rrl_view_scope("inside"), b = rrl_view_scope("outside");
    assert(a && b && a != b && a == rrl_view_scope("INSIDE") && a != rrl_view_scope("inside2"));
    assert(rrl_view_scope(NULL) == 0 && rrl_view_scope("") == 0 && rrl_view_scope("__default__") == 0);

    rate_limit_config_t five = { .configured = true, .responses_per_second = 5, .window_seconds = 600 };
    rate_limit_config_t two = five, off = { .configured = true, .window_seconds = 15 };
    two.responses_per_second = 2;
    const char *ip = "198.51.100.9", *q = "scope.example.test";
    /* a flood in one view leaves the same client, name and type of the other view, and of no view, untouched */
    int64_t t0 = dns_mono_ms();
    assert(passed(scope_burst(ip, a, q, &five, 200), 5, 5, t0));
    assert(scope_burst(ip, a, q, &five, 10) == 0);            /* (195 below zero: for 39 s) */
    t0 = dns_mono_ms();
    assert(passed(scope_burst(ip, b, q, &two, 100), 2, 2, t0));      /* with this view's own limits */
    t0 = dns_mono_ms();
    assert(passed(scope_burst(ip, 0, q, &five, 100), 5, 5, t0));
    assert(scope_burst(ip, a, q, &off, 100) == 100);          /* rate-limit { } without a number: no limit */
    /* a new configuration for the view (a reload): the account goes on under the new limits, the name has it, not the position */
    assert(scope_burst(ip, rrl_view_scope("Inside"), q, &two, 10) == 0);

    /* all-per-second and the early-drop look at the account of the view too */
    rate_limit_config_t all = { .configured = true, .all_per_second = 3, .window_seconds = 600 };
    ip = "198.51.101.9";
    int ok = 0;
    char name[32];
    t0 = dns_mono_ms();
    for (int i = 0; i < 200; i++) { snprintf(name, sizeof(name), "n%d.all.test", i); ok += scope_ok(ip, a, name, &all); }      /* (197 below zero: for 65 s) */
    assert(passed(ok, 3, 3, t0));
    struct sockaddr_in c = { .sin_family = AF_INET };
    assert(inet_pton(AF_INET, ip, &c.sin_addr) == 1);
    rrl_key_t ka = { .cls = RRL_RESP_NOERROR, .name = "x.all.test", .qtype = 1, .qclass = 1, .scope = a }, kb = ka;
    kb.scope = b;
    assert(rrl_key_exhausted(&c, &ka, &all) && !rrl_key_exhausted(&c, &kb, &all));
    assert(scope_ok(ip, b, "x.all.test", &all));

    /* a full table: a flood of one view (more keys than buckets) may evict the accounts of another (one fixed table: no memory is asked for), and a key that
     * was evicted starts again; both views still limit afterwards */
    ip = "198.51.102.9";
    t0 = dns_mono_ms();
    assert(passed(scope_burst(ip, b, "keep.test", &two, 200), 2, 2, t0));
    for (int i = 0; i < 400000; i++) { snprintf(name, sizeof(name), "f%d.test", i); (void)scope_ok(ip, a, name, &five); }
    t0 = dns_mono_ms();
    ok = scope_burst(ip, b, "keep.test", &two, 200);          /* the account is still there, or was evicted and starts again */
    assert(ok == 0 || passed(ok, 2, 2, t0));
    assert(scope_burst(ip, b, "keep.test", &two, 10) == 0);
    t0 = dns_mono_ms();
    ok = scope_ok(ip, a, "last.test", &five);
    assert(passed(ok + scope_burst(ip, a, "last.test", &five, 20), 5, 5, t0));
    printf("  -> per-view accounts passed.\n");
}

int main(void) {
    printf("=== Starting RRL Engine Unit Tests ===\n");
    test_siphash_and_init();
    test_get_rrl_class();
    test_rrl_rate_limiting_and_slip();
    test_rrl_client_exhaustion_and_shutdown();
    test_rrl_bind_keys();
    test_rrl_bind_balance();
    test_rrl_only_all_and_errors();
    test_rrl_view_scope();
    printf("=== All RRL Engine Unit Tests PASSED ===\n");
    return 0;
}

