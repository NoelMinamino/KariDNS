#include "../dns_cidr.h"
#include "../dns_config_parser.h"
#include "../dns_tsig_acl.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <fcntl.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

// Stub for open_via_dir_cache when running unit tests outside full server
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

static int g_tests_run = 0;
static int g_tests_passed = 0;

#define TEST_ASSERT(cond, msg, ...) do { \
    g_tests_run++; \
    if (cond) { \
        g_tests_passed++; \
    } else { \
        fprintf(stderr, "[FAIL] Line %d: " msg "\n", __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void test_acl_parity(char **acl_list, int count, const char *client_ip) {
    bool legacy_res = check_acl(client_ip, acl_list, count);
    acl_entry_t *parsed = acl_list_parse(acl_list, count);
    bool new_res = check_acl_bin(client_ip, parsed, count);
    if (parsed) free(parsed);
    TEST_ASSERT(legacy_res == new_res,
        "ACL mismatch for client '%s': legacy=%d, new=%d",
        client_ip, legacy_res, new_res);
}

static void test_parity(const char *cidr_str, const char *client_ip) {
    bool legacy_res = match_cidr(client_ip, cidr_str);

    cidr_entry_t entry;
    bool parsed = cidr_entry_parse(&entry, cidr_str);
    bool new_res = false;
    if (parsed) {
        new_res = cidr_entry_match_str(&entry, client_ip);
    }

    TEST_ASSERT(legacy_res == new_res,
        "Mismatch for CIDR '%s' vs Client IP '%s': legacy=%d, new=%d (parsed=%d)",
        cidr_str, client_ip, legacy_res, new_res, parsed);
}

static void test_sockaddr_match(void) {
    cidr_entry_t entry_v4, entry_v6;
    TEST_ASSERT(cidr_entry_parse(&entry_v4, "192.168.1.0/24") == true, "parse 192.168.1.0/24");
    TEST_ASSERT(cidr_entry_parse(&entry_v6, "2001:db8::/32") == true, "parse 2001:db8::/32");

    struct sockaddr_storage sa4;
    memset(&sa4, 0, sizeof(sa4));
    struct sockaddr_in *sin = (struct sockaddr_in *)&sa4;
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, "192.168.1.100", &sin->sin_addr);

    TEST_ASSERT(cidr_entry_match_sockaddr(&entry_v4, &sa4) == true, "sockaddr_storage IPv4 in /24");
    TEST_ASSERT(cidr_entry_match_sockaddr(&entry_v6, &sa4) == false, "sockaddr_storage IPv4 in IPv6 /32");

    inet_pton(AF_INET, "192.168.2.1", &sin->sin_addr);
    TEST_ASSERT(cidr_entry_match_sockaddr(&entry_v4, &sa4) == false, "sockaddr_storage IPv4 out of /24");

    struct sockaddr_storage sa6;
    memset(&sa6, 0, sizeof(sa6));
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&sa6;
    sin6->sin6_family = AF_INET6;
    inet_pton(AF_INET6, "2001:db8:1234::1", &sin6->sin6_addr);

    TEST_ASSERT(cidr_entry_match_sockaddr(&entry_v6, &sa6) == true, "sockaddr_storage IPv6 in /32");
    TEST_ASSERT(cidr_entry_match_sockaddr(&entry_v4, &sa6) == false, "sockaddr_storage IPv6 in IPv4 /24");

    inet_pton(AF_INET6, "2001:db9::1", &sin6->sin6_addr);
    TEST_ASSERT(cidr_entry_match_sockaddr(&entry_v6, &sa6) == false, "sockaddr_storage IPv6 out of /32");
}

static void test_ecs_family_mapping(void) {
    /*
     * RFC 7871 ECS Address Family:
     * 1 = IPv4, 2 = IPv6.
     * Host OS address family: AF_INET, AF_INET6.
     * Test mapping conversion: (ecs_family == 1) ? AF_INET : ((ecs_family == 2) ? AF_INET6 : -1)
     */
    cidr_entry_t entry4, entry6;
    TEST_ASSERT(cidr_entry_parse(&entry4, "10.20.30.0/24") == true, "parse 10.20.30.0/24");
    TEST_ASSERT(cidr_entry_parse(&entry6, "2001:db8:85a3::/48") == true, "parse 2001:db8:85a3::/48");

    /* Host OS constants verification */
    TEST_ASSERT(entry4.family == AF_INET, "entry4 family is AF_INET");
    TEST_ASSERT(entry6.family == AF_INET6, "entry6 family is AF_INET6");

    struct in_addr a4;
    inet_pton(AF_INET, "10.20.30.45", &a4);
    uint16_t ecs_family_v4 = 1; /* IANA Address Family 1 = IPv4 */
    int os_family_v4 = (ecs_family_v4 == 1) ? AF_INET : AF_INET6;
    TEST_ASSERT(cidr_entry_match(&entry4, os_family_v4, (const uint8_t *)&a4.s_addr) == true,
        "ECS family 1 -> AF_INET match");

    struct in6_addr a6;
    inet_pton(AF_INET6, "2001:db8:85a3::1", &a6);
    uint16_t ecs_family_v6 = 2; /* IANA Address Family 2 = IPv6 */
    int os_family_v6 = (ecs_family_v6 == 1) ? AF_INET : AF_INET6;
    TEST_ASSERT(cidr_entry_match(&entry6, os_family_v6, (const uint8_t *)&a6.s6_addr) == true,
        "ECS family 2 -> AF_INET6 match");

    /* Negative mismatch */
    inet_pton(AF_INET, "10.20.31.1", &a4);
    TEST_ASSERT(cidr_entry_match(&entry4, os_family_v4, (const uint8_t *)&a4.s_addr) == false,
        "ECS family 1 -> AF_INET mismatch");
}

/* ---- audit L19: ip_text() is inet_ntop() byte for byte; ip_text_parse() is inet_pton(AF_INET) then inet_pton(AF_INET6) ---- */
static uint64_t g_rng = 0x9e3779b97f4a7c15ull;
static uint64_t rng_next(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return g_rng;
}

static int g_text_mismatch = 0;
/* one address: ip_text() against inet_ntop(), and the text back through inet_pton() and ip_text_parse() (cold, then from the thread's
 * client after client_ip_text() of a sockaddr) */
static void ip_text_check(int af, const uint8_t *a) {
    char mine[IP_TEXT_SIZE], ref[INET6_ADDRSTRLEN];
    const size_t n = ip_text(af, a, mine);
    const char *r = inet_ntop(af, a, ref, sizeof(ref));
    const size_t alen = af == AF_INET ? 4 : 16;
    bool ok = r && strcmp(mine, ref) == 0 && n == strlen(ref);
    uint8_t back[16], hot[16];
    int fam_cold = ip_text_parse(mine, back);                      /* (the thread's client is another address here: inet_pton) */
    ok = ok && fam_cold == af && memcmp(back, a, alen) == 0;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = (sa_family_t)af;
    if (af == AF_INET) memcpy(&((struct sockaddr_in *)&ss)->sin_addr, a, 4);
    else memcpy(&((struct sockaddr_in6 *)&ss)->sin6_addr, a, 16);
    char viaclient[IP_TEXT_SIZE];
    ok = ok && client_ip_text(&ss, viaclient) == n && strcmp(viaclient, mine) == 0;
    int fam_hot = ip_text_parse(mine, hot);                        /* (from the thread's client) */
    ok = ok && fam_hot == fam_cold && memcmp(hot, back, alen) == 0;
    /* the other family's client must not answer for this text: prime with a different address and parse again */
    uint8_t other[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77 };
    struct sockaddr_in6 s6;
    memset(&s6, 0, sizeof(s6));
    s6.sin6_family = AF_INET6;
    memcpy(&s6.sin6_addr, other, 16);
    ok = ok && client_ip_note(&s6);
    if (!(af == AF_INET6 && memcmp(a, other, 16) == 0)) {
        int fam_again = ip_text_parse(mine, hot);
        ok = ok && fam_again == af && memcmp(hot, a, alen) == 0;
    }
    if (!ok && g_text_mismatch++ < 10) {
        char hex[40];
        for (size_t i = 0; i < alen; i++) snprintf(hex + 2 * i, 3, "%02x", a[i]);
        fprintf(stderr, "[FAIL] ip_text af=%d %s: mine '%s' inet_ntop '%s' cold=%d hot=%d\n", af, hex, mine, r ? r : "(null)", fam_cold, fam_hot);
    }
    TEST_ASSERT(ok, "ip_text / ip_text_parse agree with inet_ntop / inet_pton");
}

static void test_ip_text(void) {
    printf("[*] ip_text() against inet_ntop(): edge cases and 1,000,000 random addresses of each family\n");
    static const char *const v6[] = {
        "::", "::1", "::2", "1::", "1::1", "::ffff:0:0", "::ffff:192.0.2.1", "::ffff:0.0.0.0", "::192.0.2.1", "::0.0.0.2", "::0.1.0.0",
        "::1:0:0", "::ffff:1:0", "0:0:0:0:0:fffe:c000:201", "::1:ffff:c000:201", "64:ff9b::192.0.2.1", "fe80::1", "fe80::1:2:3:4",
        "2001:db8::", "2001:db8::1", "2001:db8:0:1::1", "2001:db8:0:0:1::1", "2001:db8::1:0:0:1", "2001:db8:0:0:1:0:0:1",
        "2001:0:0:1::1", "1:0:0:2::3", "1:0:2:0:0:3:0:4", "1:0:0:2:0:0:3:4", "0:1:0:0:0:0:0:0", "0:0:1:0:0:0:0:0", "1:0:1:0:1:0:1:0",
        "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "a:b:c:d:e:f:1:2", "abcd:ef01:2345:6789:abcd:ef01:2345:6789", "1:22:333:4444:0:1:0:1",
        "::ffff:ffff:ffff", "0:0:0:0:0:0:ffff:1", "1::ffff:192.0.2.1", "::fffe:192.0.2.1", "0:0:0:0:1:ffff:c000:201",
    };
    for (size_t i = 0; i < sizeof(v6) / sizeof(v6[0]); i++) {
        uint8_t a[16];
        TEST_ASSERT(inet_pton(AF_INET6, v6[i], a) == 1, "corpus address %s parses", v6[i]);
        ip_text_check(AF_INET6, a);
    }
    static const char *const v4[] = { "0.0.0.0", "255.255.255.255", "127.0.0.1", "10.0.0.1", "192.0.2.4", "198.51.100.99", "203.0.113.1",
                                      "1.2.3.4", "9.10.99.100", "100.64.0.1", "0.0.0.255", "255.0.0.0" };
    for (size_t i = 0; i < sizeof(v4) / sizeof(v4[0]); i++) {
        uint8_t a[4];
        TEST_ASSERT(inet_pton(AF_INET, v4[i], a) == 1, "corpus address %s parses", v4[i]);
        ip_text_check(AF_INET, a);
    }
    /* every pattern of zero groups (2^8) with random non-zero groups, and the two embedded-IPv4 prefixes with random tails */
    for (unsigned mask = 0; mask < 256; mask++) {
        for (int rep = 0; rep < 8; rep++) {
            uint8_t a[16];
            for (int w = 0; w < 8; w++) {
                unsigned v = (mask >> w) & 1 ? 0 : (unsigned)(rng_next() % 0xffff) + 1;
                a[2 * w] = (uint8_t)(v >> 8);
                a[2 * w + 1] = (uint8_t)v;
            }
            ip_text_check(AF_INET6, a);
        }
    }
    for (int i = 0; i < 1000000; i++) {
        uint8_t a[16];
        const uint64_t r = rng_next();
        for (int w = 0; w < 8; w++) {
            const unsigned kind = (unsigned)(rng_next() & 7);   /* zero half the time; else 1 to 4 hex digits */
            unsigned v = kind < 4 ? 0 : (unsigned)(rng_next() % (1u << (4 * (kind - 3))));   /* (kind 4..7: up to 1..4 hex digits) */
            if (kind >= 4 && v == 0) v = 1;
            a[2 * w] = (uint8_t)(v >> 8);
            a[2 * w + 1] = (uint8_t)v;
        }
        if ((r & 15) == 0) {                         /* ::ffff:a.b.c.d */
            memset(a, 0, 10);
            a[10] = a[11] = 0xff;
        } else if ((r & 15) == 1) {                  /* ::a.b.c.d */
            memset(a, 0, 12);
        } else if ((r & 15) == 2) {                  /* fully random */
            for (int k = 0; k < 16; k++) a[k] = (uint8_t)rng_next();
        }
        ip_text_check(AF_INET6, a);
        uint8_t b4[4];
        const uint64_t q = rng_next();
        memcpy(b4, &q, 4);
        ip_text_check(AF_INET, b4);
    }
    char o[IP_TEXT_SIZE] = "x";
    uint8_t z[16] = { 0 };
    TEST_ASSERT(ip_text(AF_UNIX, z, o) == 0 && o[0] == '\0', "another family: empty text");
    TEST_ASSERT(client_ip_text(NULL, o) == 0 && o[0] == '\0' && !client_ip_note(NULL), "no address: empty text, nothing remembered");
    TEST_ASSERT(ip_text_parse(NULL, z) == 0 && ip_text_parse("", z) == 0 && ip_text_parse("192.0.2.1x", z) == 0 && ip_text_parse("::g", z) == 0,
                "texts that are no address");
}

/* check_acl_bin() decides the same with the client's text answered from the thread's client and with inet_pton(), and as the string
 * list check_acl() does */
static void acl_hot_cold(char **acl, int n, const struct sockaddr_storage *ss) {
    char ip[IP_TEXT_SIZE];
    (void)client_ip_text(ss, ip);
    acl_entry_t *parsed = acl_list_parse(acl, n);
    const bool hot = check_acl_bin(ip, parsed, n);
    struct sockaddr_in o;                                          /* another client: the text is parsed with inet_pton() */
    memset(&o, 0, sizeof(o));
    o.sin_family = AF_INET;
    o.sin_addr.s_addr = htonl(0xc6336401);
    (void)client_ip_note(&o);
    const bool cold = check_acl_bin(ip, parsed, n);
    const bool legacy = check_acl(ip, acl, n);
    /* the oracle, independent of ip_text_parse(): the text through inet_pton() as the code did before audit L19, then the first match */
    uint8_t a[16];
    int fam = 0;
    if (inet_pton(AF_INET, ip, a) == 1) fam = AF_INET;
    else if (inet_pton(AF_INET6, ip, a) == 1) fam = AF_INET6;
    bool oracle = false;
    for (int i = 0; fam && parsed && i < n; i++) {
        if (!parsed[i].cidr.valid) continue;
        if (cidr_entry_match(&parsed[i].cidr, fam, a)) {
            oracle = !parsed[i].is_deny;
            break;
        }
    }
    free(parsed);
    TEST_ASSERT(hot == oracle && cold == oracle && legacy == oracle, "check_acl_bin hot %d cold %d check_acl %d, inet_pton oracle %d for %s", hot, cold,
                legacy, oracle, ip);
}

static void test_acl_hot_cold(void) {
    printf("[*] ACL decisions: the client's text from the thread's client against inet_pton() and the string lists\n");
    char *l1[] = { "!192.0.2.50", "192.0.2.0/24", "!2001:db8::1", "2001:db8::/32", "10.0.0.0/8" };
    char *l2[] = { "any" };
    char *l3[] = { "!any" };
    char *l4[] = { "::ffff:192.0.2.0/120", "192.0.2.0/24" };
    char *l5[] = { "!::ffff:0:0/96", "::/0" };
    char *l6[] = { "bogus", "!2001:db8::/48", "any" };
    char **lists[] = { l1, l2, l3, l4, l5, l6 };
    const int counts[] = { 5, 1, 1, 2, 2, 3 };
    static const char *const addrs[] = { "192.0.2.50", "192.0.2.51", "10.1.2.3", "172.16.1.1", "2001:db8::1", "2001:db8::2", "2001:db8:1::1",
                                         "::ffff:192.0.2.50", "::ffff:198.51.100.1", "::192.0.2.1", "::1", "::", "fe80::1", "2001:db9::1" };
    for (size_t a = 0; a < sizeof(addrs) / sizeof(addrs[0]); a++) {
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        if (inet_pton(AF_INET, addrs[a], &((struct sockaddr_in *)&ss)->sin_addr) == 1) ss.ss_family = AF_INET;
        else if (inet_pton(AF_INET6, addrs[a], &((struct sockaddr_in6 *)&ss)->sin6_addr) == 1) ss.ss_family = AF_INET6;
        TEST_ASSERT(ss.ss_family != 0, "corpus address %s", addrs[a]);
        for (size_t l = 0; l < sizeof(lists) / sizeof(lists[0]); l++) acl_hot_cold(lists[l], counts[l], &ss);
    }
}

int main(void) {
    printf("[*] Starting CIDR binary optimization test suite...\n");

    /* 1. "any" and "any;" */
    test_parity("any", "192.0.2.4");
    test_parity("any", "2001:db8::1");
    test_parity("any;", "192.0.2.4");
    test_parity("any;", "::1");

    /* 2. IPv4 Exact and Subnets */
    test_parity("192.168.1.0/24", "192.168.1.1");
    test_parity("192.168.1.0/24", "192.168.1.254");
    test_parity("192.168.1.0/24", "192.168.2.1");
    test_parity("10.0.0.0/8", "10.255.255.255");
    test_parity("10.0.0.0/8", "11.0.0.1");
    test_parity("0.0.0.0/0", "192.0.2.4");
    test_parity("0.0.0.0/0", "255.255.255.255");
    test_parity("192.0.2.1/32", "192.0.2.1");
    test_parity("192.0.2.1/32", "192.0.2.2");
    test_parity("192.0.2.1", "192.0.2.1");     /* Implicit /32 */
    test_parity("192.0.2.1", "192.0.2.2");
    test_parity("172.16.0.0/12", "172.31.255.255");
    test_parity("172.16.0.0/12", "172.32.0.1");
    test_parity("192.168.1.128/25", "192.168.1.130");
    test_parity("192.168.1.128/25", "192.168.1.50");

    /* 3. IPv6 Exact and Subnets */
    test_parity("2001:db8::/32", "2001:db8:1::1");
    test_parity("2001:db8::/32", "2001:db9::1");
    test_parity("2001:db8:abcd:0012::/64", "2001:db8:abcd:12::1");
    test_parity("2001:db8:abcd:0012::/64", "2001:db8:abcd:13::1");
    test_parity("::1/128", "::1");
    test_parity("::1/128", "::2");
    test_parity("::1", "::1");                 /* Implicit /128 */
    test_parity("::1", "::2");
    test_parity("::/0", "2001:db8::1");
    test_parity("::/0", "::1");
    test_parity("2001:db8::/35", "2001:db8:1800::1");
    test_parity("2001:db8::/35", "2001:db8:2000::1");

    /* 4. Cross family & Invalid */
    test_parity("192.168.1.0/24", "2001:db8::1");
    test_parity("2001:db8::/32", "192.168.1.1");
    test_parity("192.168.1.0/33", "192.168.1.1");
    test_parity("192.168.1.0/-1", "192.168.1.1");
    test_parity("192.168.1.0/abc", "192.168.1.1");
    test_parity("2001:db8::/129", "2001:db8::1");
    test_parity("invalid_ip/24", "192.168.1.1");

    /* 5. Sockaddr matching */
    test_sockaddr_match();

    /* 6. RFC 7871 ECS Address Family mapping */
    test_ecs_family_mapping();

    /* 7. ACL List with Allow / Deny rules */
    char *acl_sample1[] = { "!192.168.1.50", "192.168.1.0/24", "!2001:db8::1", "2001:db8::/32", "10.0.0.0/8" };
    test_acl_parity(acl_sample1, 5, "192.168.1.50"); /* Explicitly denied -> false */
    test_acl_parity(acl_sample1, 5, "192.168.1.51"); /* Allowed by /24 -> true */
    test_acl_parity(acl_sample1, 5, "2001:db8::1");   /* Explicitly denied -> false */
    test_acl_parity(acl_sample1, 5, "2001:db8::2");   /* Allowed by /32 -> true */
    test_acl_parity(acl_sample1, 5, "10.1.2.3");      /* Allowed by /8 -> true */
    test_acl_parity(acl_sample1, 5, "172.16.1.1");    /* Not in ACL -> false */

    /* 7b. audit L19: the address text and the ACL decisions of the client's text */
    test_ip_text();
    test_acl_hot_cold();

    /* 8. TSIG Key lookup by name */
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    tsig_key_t k1, k2;
    memset(&k1, 0, sizeof(k1));
    memset(&k2, 0, sizeof(k2));
    k1.name = "admin-key";
    k2.name = "transfer-key";
    k1.next = &k2;
    cfg.keys = &k1;

    TEST_ASSERT(find_tsig_key_by_name(&cfg, "admin-key") == &k1, "find admin-key exact");
    TEST_ASSERT(find_tsig_key_by_name(&cfg, "ADMIN-KEY") == &k1, "find admin-key case-insensitive");
    TEST_ASSERT(find_tsig_key_by_name(&cfg, "transfer-key") == &k2, "find transfer-key");
    TEST_ASSERT(find_tsig_key_by_name(&cfg, "nonexistent") == NULL, "find nonexistent");
    TEST_ASSERT(find_tsig_key_by_name(NULL, "admin-key") == NULL, "find NULL cfg");
    TEST_ASSERT(find_tsig_key_by_name(&cfg, NULL) == NULL, "find NULL key");
    TEST_ASSERT(find_tsig_key_by_name(&cfg, "") == NULL, "find empty key");

    /* 9. the prefix length is digits only (strtol alone would take leading space, '+' and '-'), in both parsers */
    {
        cidr_entry_t pe;
        TEST_ASSERT(cidr_entry_parse(&pe, "192.0.2.0/24") && pe.prefix == 24, "prefix 24");
        TEST_ASSERT(cidr_entry_parse(&pe, "192.0.2.0/024") && pe.prefix == 24, "leading zeros are digits");
        TEST_ASSERT(!cidr_entry_parse(&pe, "192.0.2.0/ 24"), "prefix with a leading space is refused");
        TEST_ASSERT(!cidr_entry_parse(&pe, "192.0.2.0/+24"), "prefix with a plus sign is refused");
        TEST_ASSERT(!cidr_entry_parse(&pe, "192.0.2.0/-1"), "negative prefix is refused");
        TEST_ASSERT(!cidr_entry_parse(&pe, "192.0.2.0/"), "empty prefix is refused");
        TEST_ASSERT(!cidr_entry_parse(&pe, "192.0.2.0/33"), "IPv4 prefix above 32 is refused");
        TEST_ASSERT(cidr_entry_parse(&pe, "2001:db8::/128") && pe.prefix == 128, "IPv6 /128");
        TEST_ASSERT(!cidr_entry_parse(&pe, "2001:db8::/129"), "IPv6 prefix above 128 is refused");
        TEST_ASSERT(!match_cidr("192.0.2.1", "192.0.2.0/ 24"), "match_cidr: prefix with a leading space matches nothing");
        TEST_ASSERT(!match_cidr("192.0.2.1", "192.0.2.0/+24"), "match_cidr: prefix with a plus sign matches nothing");
        TEST_ASSERT(match_cidr("192.0.2.1", "192.0.2.0/24"), "match_cidr: plain prefix still matches");
    }

    /* 10. a BADKEY / BADSIG answer reserves room for the TSIG RR it carries (the key name and algorithm of the request), though no key was found */
    {
        tsig_request_t tr;
        memset(&tr, 0, sizeof(tr));
        tr.status = TSIG_REQ_ERROR;
        tr.error = 17;
        snprintf(tr.key_name, sizeof(tr.key_name), "nokey.example.");
        snprintf(tr.alg_name, sizeof(tr.alg_name), "hmac-sha256.");
        size_t want = tsig_rr_wire_size("nokey.example.", "hmac-sha256.", 17);
        TEST_ASSERT(want > 0 && tsig_response_reserve(&tr) == want, "BADKEY without a key reserves the TSIG RR");
        tr.error = 16;
        want = tsig_rr_wire_size("nokey.example.", "hmac-sha256.", 16);
        TEST_ASSERT(tsig_response_reserve(&tr) == want, "BADSIG reserves from the request's names");
        tr.status = TSIG_REQ_NONE;
        TEST_ASSERT(tsig_response_reserve(&tr) == 0, "no TSIG: nothing reserved");
        tr.status = TSIG_REQ_VALID;
        TEST_ASSERT(tsig_response_reserve(&tr) == 0, "valid but no key object: nothing reserved");
    }

    /* 11. RFC 8945 section 5.3: a response whose TSIG does not fit becomes question + TSIG, TC=1, RCODE 0 -- also an error response (BADTIME, RCODE 9) */
    {
        static tsig_key_t tk;
        memset(&tk, 0, sizeof(tk));
        tk.name = "k.test.";
        tk.algorithm = "hmac-sha256";
        memset(tk.secret_decoded, 0x42, 32);
        tk.secret_decoded_len = 32;
        tsig_request_t tr;
        memset(&tr, 0, sizeof(tr));
        tr.status = TSIG_REQ_ERROR;
        tr.error = 18;                       /* BADTIME: signed with the request's key */
        tr.key = &tk;
        tr.time_signed = 1700000000;
        tr.fudge = 300;
        memset(tr.mac, 0x11, 32);   /* the verified MAC of the request (BADTIME keeps it) */
        tr.mac_len = 32;
        snprintf(tr.key_name, sizeof(tr.key_name), "k.test.");
        snprintf(tr.alg_name, sizeof(tr.alg_name), "hmac-sha256.");
        uint8_t res[512];
        memset(res, 0xAB, sizeof(res));
        memset(res, 0, 12);
        res[3] = 0x09;                       /* NOTAUTH */
        res[5] = 1;                          /* one question: a.test. A IN */
        res[7] = 1;                          /* and an answer that is long enough to push the TSIG out */
        static const uint8_t q[] = { 1, 'a', 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1 };
        memcpy(res + 12, q, sizeof(q));
        size_t q_end = 12 + sizeof(q);
        int n = tsig_finish_response(res, 300, 200, &tr);
        TEST_ASSERT(n > (int)q_end && n <= 200, "TSIG that does not fit: a response is still made (n=%d)", n);
        TEST_ASSERT(n > 0 && (res[2] & 0x02) != 0, "TC=1");
        TEST_ASSERT(n > 0 && (res[3] & 0x0F) == 0, "RCODE 0 (NOERROR) in the TC response (RFC 8945 5.3)");
        TEST_ASSERT(n > 0 && res[6] == 0 && res[7] == 0 && res[9] == 0 && res[11] == 1, "no answer, the TSIG RR in the additional section");
    }

    printf("[*] Results: %d / %d tests passed.\n", g_tests_passed, g_tests_run);
    if (g_tests_passed == g_tests_run) {
        printf("[OK] All CIDR tests passed successfully!\n");
        return 0;
    } else {
        printf("[FAIL] Some tests failed!\n");
        return 1;
    }
}
