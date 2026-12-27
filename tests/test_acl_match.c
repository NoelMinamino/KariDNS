/*
 * test_acl_match.c - BIND address match lists (BIND 9.20 ARM "Address Match Lists", "acl Block Definition and Usage"):
 * parsing of allow-query / allow-query-on / allow-transfer / allow-update / allow-notify and acl blocks, first-match evaluation
 * (negation, key, nested lists, named acls, localhost / localnets), inheritance zone > view > options, and the ACL decisions of
 * dns_tsig_acl.c that use them.
 *
 * Expectations come from the ARM text ("a non-negated match allows access and a negated match denies access. If there is no match,
 * access is denied", "Order of insertion is significant") and from BIND's lib/dns/acl.c (a negative match inside a nested list is
 * "no match" for the element that holds the list), worked out by hand for each case -- not from running the code and pasting its
 * answers.  Addresses are documentation addresses (RFC 5737, RFC 3849).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "dns_config_parser.h"
#include "dns_tsig_acl.h"

/* dns_config_parser.c calls this through the privileged-directory cache in the real server. */
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

static int g_checks = 0;
static int g_failed = 0;

#define CHECK(cond) do { \
    g_checks++; \
    if (!(cond)) { g_failed++; printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } \
} while (0)

#define KEYS \
    "key \"k1\" { algorithm hmac-sha256; secret \"c2VjcmV0LW9uZS1mb3ItdGVzdA==\"; };" \
    "key \"k2\" { algorithm hmac-sha256; secret \"c2VjcmV0LXR3by1mb3ItdGVzdA==\"; };"

static bool parse_cfg(const char *text, server_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    return parse_named_conf(text, cfg) == 0;
}

/* a parse that must fail (the partially built configuration has been freed by the parser) */
static bool rejects(const char *text) {
    server_config_t cfg;
    if (parse_cfg(text, &cfg)) {
        free_server_config_fields(&cfg);
        return false;
    }
    return true;
}

/* evaluate the list of "options { allow-query { LIST }; }" for (ip, key): > 0 allowed, < 0 negated match, 0 nothing matched */
static int qmatch(const char *prelude, const char *list, const char *ip, const char *key) {
    char txt[2048];
    server_config_t cfg;
    snprintf(txt, sizeof(txt), KEYS "%s options { allow-query { %s }; };", prelude, list);
    if (!parse_cfg(txt, &cfg)) {
        printf("  [FAIL] does not parse: %s\n", txt);
        g_failed++;
        g_checks++;
        return 99;
    }
    const aml_t *l = config_acl_for(&cfg, NULL, NULL, AML_ACL_QUERY);
    aml_subject_t s;
    uint8_t b[16];
    int r = 99;
    if (l && aml_subject_from_ip(&s, b, ip, key)) r = aml_match(l, &s);
    free_server_config_fields(&cfg);
    return r;
}

#define M(prelude, list, ip, key, want) do { \
    int got_ = qmatch(prelude, list, ip, key); \
    g_checks++; \
    if (got_ != (want)) { g_failed++; printf("  [FAIL] %s:%d: { %s } for %s key %s: got %d want %d\n", __FILE__, __LINE__, list, ip, \
                                              (key) ? (key) : "-", got_, (want)); } \
} while (0)

static void test_first_match(void) {
    printf("[TEST] first match, negation, any / none\n");
    M("", "192.0.2.0/24;", "192.0.2.5", NULL, 1);
    M("", "192.0.2.0/24;", "198.51.100.1", NULL, 0);
    M("", "192.0.2.0/24;", "2001:db8::1", NULL, 0);
    M("", "!192.0.2.5; 192.0.2.0/24;", "192.0.2.5", NULL, -1);      /* the negated host comes first */
    M("", "!192.0.2.5; 192.0.2.0/24;", "192.0.2.6", NULL, 1);
    M("", "192.0.2.0/24; !192.0.2.5;", "192.0.2.5", NULL, 1);       /* "Order of insertion is significant" */
    M("", "! 192.0.2.5; any;", "192.0.2.5", NULL, -1);              /* "!" as a word of its own */
    M("", "!192.0.2.5; any;", "203.0.113.9", NULL, 1);
    M("", "any;", "203.0.113.9", NULL, 1);
    /* `none` is `!any` and `!none` is `any` (BIND 9.20 lib/isccfg/aclconf.c): nothing behind it counts.  In a nested or named list that is no match of that list, and what follows it is looked at */
    M("", "none;", "203.0.113.9", NULL, -1);
    M("", "none; 203.0.113.9; any;", "203.0.113.9", NULL, -1);
    M("", "none; key k1;", "203.0.113.9", "k1", -1);
    M("", "NONE; any;", "203.0.113.9", NULL, -1);
    M("", "203.0.113.9; none; any;", "203.0.113.9", NULL, 1);
    M("", "!none;", "203.0.113.9", NULL, 1);
    M("", "{ none; }; any;", "203.0.113.9", NULL, 1);
    M("", "{ none; 203.0.113.9; };", "203.0.113.9", NULL, 0);
    M("", "!{ none; 203.0.113.9; }; any;", "203.0.113.9", NULL, 1);
    M("", "!{ !none; }; any;", "203.0.113.9", NULL, -1);
    M("acl nobody { none; }; acl one { 203.0.113.9; nobody; none; any; };", "nobody; !nobody; one;", "203.0.113.9", NULL, 1);
    M("acl nobody { none; }; acl one { 203.0.113.9; nobody; none; any; };", "nobody; !nobody; one;", "203.0.113.8", NULL, 0);
    M("", "", "203.0.113.9", NULL, 0);                              /* an empty list matches nobody */
    M("", "!any;", "203.0.113.9", NULL, -1);
    M("", "ANY;", "203.0.113.9", NULL, 1);                          /* the built-in names are not case sensitive */
    M("", "2001:db8::/32;", "2001:db8:ffff::1", NULL, 1);
    M("", "2001:db8::/32;", "2001:db9::1", NULL, 0);
    M("", "192.0.2.1;", "192.0.2.1", NULL, 1);                      /* a host: /32 */
    M("", "192.0.2.1;", "192.0.2.2", NULL, 0);
    M("", "0.0.0.0/0;", "198.51.100.1", NULL, 1);
    M("", "0.0.0.0/0;", "2001:db8::1", NULL, 0);                    /* a v4 prefix never matches a v6 client */
}

static void test_keys(void) {
    printf("[TEST] key elements\n");
    M("", "key k1;", "203.0.113.9", "k1", 1);                       /* signed with k1, from anywhere */
    M("", "key k1;", "203.0.113.9", NULL, 0);
    M("", "key k1;", "203.0.113.9", "k2", 0);
    M("", "key \"k1\";", "203.0.113.9", "K1.", 1);                  /* key names are DNS names (RFC 4343): case and the final dot do not matter */
    M("", "!key k1; any;", "203.0.113.9", "k1", -1);
    M("", "!key k1; any;", "203.0.113.9", "k2", 1);
    M("", "!key k1; any;", "203.0.113.9", NULL, 1);
    M("", "192.0.2.1; key k1;", "192.0.2.1", NULL, 1);              /* address OR key */
    M("", "192.0.2.1; key k1;", "198.51.100.1", "k1", 1);
    M("", "192.0.2.1; key k1;", "198.51.100.1", NULL, 0);
    M("", "key k1; !192.0.2.1; any;", "192.0.2.1", "k1", 1);        /* the key comes first */
    M("", "!192.0.2.1; key k1; any;", "192.0.2.1", "k1", -1);       /* the address comes first */
}

static void test_nested_and_named(void) {
    printf("[TEST] nested lists, acl blocks\n");
    M("", "{ 10.0.0.0/8; 192.0.2.0/24; };", "192.0.2.7", NULL, 1);
    M("", "{ 10.0.0.0/8; 192.0.2.0/24; };", "172.16.0.1", NULL, 0);
    M("", "!{ 192.0.2.5; }; any;", "192.0.2.5", NULL, -1);
    M("", "!{ 192.0.2.5; }; any;", "192.0.2.6", NULL, 1);
    /* the idiom for "this address AND this key": !{ !A; any; }; key K; */
    M("", "!{ !192.0.2.1; any; }; key k1;", "192.0.2.1", "k1", 1);
    M("", "!{ !192.0.2.1; any; }; key k1;", "192.0.2.1", NULL, 0);
    M("", "!{ !192.0.2.1; any; }; key k1;", "192.0.2.2", "k1", -1);
    M("", "!{ !192.0.2.1; any; }; key k1;", "192.0.2.2", NULL, -1);
    /* a negative match inside a nested list is "no match" for the element that holds it: the next element is tried */
    M("", "{ !192.0.2.5; 192.0.2.0/24; }; 198.51.100.0/24;", "192.0.2.5", NULL, 0);
    M("", "{ !192.0.2.5; 192.0.2.0/24; }; any;", "192.0.2.5", NULL, 1);
    /* acl blocks, also used before they are written */
    M("acl internal { 10.0.0.0/8; trusted; };" "acl trusted { 192.0.2.0/24; };", "internal;", "192.0.2.9", NULL, 1);
    M("acl internal { 10.0.0.0/8; trusted; };" "acl trusted { 192.0.2.0/24; };", "internal;", "10.1.1.1", NULL, 1);
    M("acl internal { 10.0.0.0/8; trusted; };" "acl trusted { 192.0.2.0/24; };", "internal;", "198.51.100.1", NULL, 0);
    M("acl x { !10.0.0.5; 10.0.0.0/8; };", "!x; any;", "10.0.0.6", NULL, -1);   /* x matches positively: "!x" denies */
    M("acl x { !10.0.0.5; 10.0.0.0/8; };", "!x; any;", "10.0.0.5", NULL, 1);    /* x matches negatively = no match, so "any" decides */
    M("acl x { key k1; };", "x;", "203.0.113.9", "k1", 1);                         /* a key inside an acl block */
    M("acl Mixed { 192.0.2.1; };", "mixed;", "192.0.2.1", NULL, 1);                /* acl names are not case sensitive */
}

static void test_localhost_localnets(void) {
    printf("[TEST] localhost, localnets\n");
    aml_iface_t v[5];
    memset(v, 0, sizeof(v));
    v[0].family = AF_INET;  inet_pton(AF_INET, "192.0.2.10", v[0].addr);       inet_pton(AF_INET, "255.255.255.0", v[0].mask);
    v[1].family = AF_INET;  inet_pton(AF_INET, "10.1.2.3", v[1].addr);         inet_pton(AF_INET, "255.0.0.0", v[1].mask);
    v[2].family = AF_INET6; inet_pton(AF_INET6, "::1", v[2].addr);             memset(v[2].mask, 0xff, 16);
    v[3].family = AF_INET6; inet_pton(AF_INET6, "2001:db8:1::5", v[3].addr);   inet_pton(AF_INET6, "ffff:ffff:ffff:ffff::", v[3].mask);
    v[4].family = AF_INET;  inet_pton(AF_INET, "127.0.0.1", v[4].addr);        inet_pton(AF_INET, "255.0.0.0", v[4].mask);
    aml_set_interfaces(v, 5);
    M("", "localhost;", "192.0.2.10", NULL, 1);
    M("", "localhost;", "192.0.2.11", NULL, 0);                      /* localhost = the addresses of the interfaces, not their networks */
    M("", "localhost;", "10.1.2.3", NULL, 1);
    M("", "localhost;", "::1", NULL, 1);
    M("", "localhost;", "2001:db8:1::5", NULL, 1);
    M("", "localhost;", "2001:db8:1::6", NULL, 0);
    M("", "localhost;", "127.0.0.1", NULL, 1);
    M("", "localnets;", "192.0.2.99", NULL, 1);                      /* localnets = any host on a network the system has an interface on */
    M("", "localnets;", "192.0.3.1", NULL, 0);
    M("", "localnets;", "10.200.0.1", NULL, 1);
    M("", "localnets;", "2001:db8:1::99", NULL, 1);
    M("", "localnets;", "2001:db8:2::1", NULL, 0);
    M("", "localnets;", "198.51.100.1", NULL, 0);
    M("", "!localhost; localnets;", "192.0.2.10", NULL, -1);
    M("", "!localhost; localnets;", "192.0.2.11", NULL, 1);
    M("acl lan { localnets; };", "lan;", "10.9.9.9", NULL, 1);       /* inside an acl block */
    M("", "LocalHost;", "192.0.2.10", NULL, 1);
    /* the flat lists (the settings text sent to secondaries, match-clients, ecs-trusted-resolvers) get the addresses and networks */
    {
        server_config_t cfg;
        CHECK(parse_cfg("view \"v\" { match-clients { localnets; }; zone \"a.test\" { type master; file \"z\"; allow-transfer { localhost; }; }; };", &cfg));
        zone_config_t *z = view_find_zone_config(cfg.views, "a.test");
        CHECK(z && zext(z)->allow_transfer_count == 5);
        CHECK(z && zext(z)->allow_transfer_count == 5 && strcmp(zext(z)->allow_transfer[0], "192.0.2.10/32") == 0);
        CHECK(z && zext(z)->allow_transfer_count == 5 && strcmp(zext(z)->allow_transfer[3], "2001:db8:1::5/128") == 0);
        CHECK(cfg.views->match_clients_count == 5);
        CHECK(cfg.views->match_clients_count == 5 && strcmp(cfg.views->match_clients[0], "192.0.2.10/24") == 0);
        CHECK(cfg.views->match_clients_count == 5 && strcmp(cfg.views->match_clients[3], "2001:db8:1::5/64") == 0);
        free_server_config_fields(&cfg);
    }
    /* an address the server does not know (allow-query-on without the local address): only `any` matches */
    {
        aml_subject_t s = { 0, NULL, NULL };
        server_config_t cfg;
        CHECK(parse_cfg("options { allow-query-on { 192.0.2.10; localhost; }; };", &cfg));
        CHECK(aml_match(config_acl_for(&cfg, NULL, NULL, AML_ACL_QUERY_ON), &s) == 0);
        free_server_config_fields(&cfg);
        CHECK(parse_cfg("options { allow-query-on { any; }; };", &cfg));
        CHECK(aml_match(config_acl_for(&cfg, NULL, NULL, AML_ACL_QUERY_ON), &s) == 1);
        free_server_config_fields(&cfg);
    }
    /* low batch L3, dns_tsig_acl.c [4]: aml_init_interfaces() keeps every address getifaddrs() reports (its buffer held 256 and stopped there;
     * a host with more addresses than that cannot be built here, so this compares the table with an unbounded collection) */
    {
        size_t cap = 65536;
        aml_iface_t *all = malloc(cap * sizeof(*all));
        CHECK(all != NULL);
        size_t total = aml_collect_interfaces(all, cap);
        aml_init_interfaces();
        const aml_iface_t *got;
        CHECK(aml_get_interfaces(&got) == total);
        free(all);
    }
    aml_set_interfaces(NULL, 0);
}

static void test_errors(void) {
    printf("[TEST] errors\n");
    CHECK(rejects("options { allow-query { nosuchacl; }; };"));
    CHECK(rejects("options { allow-query { key nokey; }; };"));
    CHECK(rejects("options { allow-query { 192.0.2.300; }; };"));
    CHECK(rejects("options { allow-query { 192.0.2.1 }; };"));            /* no ';' */
    CHECK(rejects("options { allow-query { 192.0.2.0/33; }; };"));
    CHECK(rejects("options { allow-query { key; }; };"));
    CHECK(rejects("options { allow-query { !; }; };"));
    CHECK(rejects("options { allow-query 192.0.2.1; };"));                 /* no braces */
    CHECK(rejects("options { allow-query { any; }; allow-query { none; }; };"));   /* written twice in the same block */

    CHECK(rejects("acl a { b; }; acl b { a; }; options { allow-query { a; }; };"));
    CHECK(rejects("acl a { a; }; options { allow-query { a; }; };"));
    CHECK(rejects("acl localnets { 192.0.2.1; };"));
    CHECK(rejects("acl a { key nokey; }; options { allow-query { a; }; };"));
    CHECK(rejects(KEYS "zone \"a.test\" { type master; file \"z\"; allow-query { 192.0.2.4; allow-update { any; }; };"));
    CHECK(rejects(KEYS "zone \"a.test\" { type master; file \"z\"; allow-transfer { !key k1; any; }; transfer-acl-match all; };"));
    CHECK(rejects(KEYS "zone \"a.test\" { type master; file \"z\"; allow-update { !key k1; any; }; update-acl-match any; };"));
    {   /* ... but the same lists are fine in BIND's own (first match) mode */
        server_config_t cfg;
        CHECK(parse_cfg(KEYS "zone \"a.test\" { type master; file \"z\"; allow-transfer { !key k1; any; }; };", &cfg));
        free_server_config_fields(&cfg);
    }
    /* nested more than the parser allows */
    CHECK(rejects("options { allow-query { { { { { { { { { { any; }; }; }; }; }; }; }; }; }; }; };"));
    /* a nested list that is acceptable */
    {
        server_config_t cfg;
        CHECK(parse_cfg("options { allow-query { { { { any; }; }; }; }; };", &cfg));
        free_server_config_fields(&cfg);
    }
    /* match-clients: the same grammar.  A list with a key element is chosen by the TSIG key of the request (batch 10, BIND get_matching_view_sync()):
     * it keeps the list as written (has_key) and no flat address list; a list without one keeps the flat list as before */
    {
        server_config_t cfg;
        CHECK(parse_cfg(KEYS "view \"v\" { match-clients { key k1; }; };", &cfg));
        const view_config_t *v = cfg.views;
        CHECK(v && v->acl.match && v->acl.match->has_key && v->match_clients_count == 0 && v->match_clients == NULL && v->match_clients_parsed == NULL);
        free_server_config_fields(&cfg);
        CHECK(parse_cfg(KEYS "view \"v\" { match-clients { 192.0.2.1; { key k1; }; }; };", &cfg));
        v = cfg.views;
        CHECK(v && v->acl.match && v->acl.match->has_key && v->match_clients_count == 0);
        free_server_config_fields(&cfg);
        CHECK(parse_cfg(KEYS "acl s { !key k2; 192.0.2.0/24; }; view \"v\" { match-clients { s; }; };", &cfg));   /* a key inside a named acl, negated */
        v = cfg.views;
        CHECK(v && v->acl.match && v->acl.match->has_key && v->acl.match->has_neg_key && v->match_clients_count == 0);
        free_server_config_fields(&cfg);
        CHECK(parse_cfg(KEYS "view \"v\" { match-clients { 192.0.2.1; }; };", &cfg));
        v = cfg.views;
        CHECK(v && v->acl.match && !v->acl.match->has_key && v->match_clients_count == 1 && v->match_clients_parsed != NULL);
        free_server_config_fields(&cfg);
        /* a view's own key counts as defined for its match-clients; another view's does not */
        CHECK(parse_cfg("view \"v\" { key \"vk\" { algorithm hmac-sha256; secret \"c2VjcmV0LW9uZS1mb3ItdGVzdA==\"; }; match-clients { key vk; }; };", &cfg));
        free_server_config_fields(&cfg);
        CHECK(rejects("view \"a\" { key \"vk\" { algorithm hmac-sha256; secret \"c2VjcmV0LW9uZS1mb3ItdGVzdA==\"; }; };"
                      "view \"b\" { match-clients { key vk; }; };"));
    }
    CHECK(rejects("view \"v\" { match-clients { key nokey; }; };"));                    /* an undefined key is an error */
    CHECK(rejects("view \"v\" { match-clients { nosuch; }; };"));
    CHECK(rejects("view \"v\" { match-clients { any; }; match-clients { none; }; };"));
    {
        server_config_t cfg;
        CHECK(parse_cfg("acl lan { 10.0.0.0/8; }; view \"v\" { match-clients { !192.0.2.5; { 192.0.2.0/24; lan; }; !{ 198.51.100.0/24; }; }; };", &cfg));
        CHECK(cfg.views->match_clients_count == 4 && strcmp(cfg.views->match_clients[0], "!192.0.2.5") == 0 &&
              strcmp(cfg.views->match_clients[1], "192.0.2.0/24") == 0 && strcmp(cfg.views->match_clients[2], "10.0.0.0/8") == 0 &&
              strcmp(cfg.views->match_clients[3], "!198.51.100.0/24") == 0);
        CHECK(check_acl("192.0.2.9", cfg.views->match_clients, cfg.views->match_clients_count));
        CHECK(!check_acl("192.0.2.5", cfg.views->match_clients, cfg.views->match_clients_count));
        free_server_config_fields(&cfg);
    }
}

static bool tr_allowed(const server_config_t *cfg, const char *zone, const char *view, const char *ip, const char *key) {
    const zone_config_t *z = config_find_zone_any_view(cfg, zone);
    static const xfr_via_t tcp = { .transport = XFR_OVER_TCP, .port = 53 };
    return z && zone_transfer_acl_allows_in_view(cfg, z, view, ip, key, &tcp);
}
static bool up_allowed(const server_config_t *cfg, const char *zone, const char *view, const char *ip, const char *key) {
    const zone_config_t *z = config_find_zone_any_view(cfg, zone);
    return z && zone_update_acl_allows_in_view(cfg, z, view, ip, key);
}

/* A zone of the database takes allow-transfer and allow-update from its settings only (docs/karidns.md): the lists of options and the view are no default for it, whether it has other settings or none at all.
 * What its settings are is not known for one that has only been named: then acl-ceiling decides */
static void test_database_zones(void) {
    static const xfr_via_t tcp = { .transport = XFR_OVER_TCP, .port = 53 };
    printf("[TEST] zones of the database: no default from options and the view\n");
    server_config_t cfg;
    char txt[2048];
    static const char fmt[] = KEYS
        "options { allow-transfer { any; }; allow-update { any; }; allow-query { 192.0.2.7; }; allow-notify { 192.0.2.8; }; database { driver sqlite3; database-file \"/x.db\"; %s }; };"
        "view \"v1\" { match-clients { 127.0.0.0/8; }; allow-transfer { 192.0.2.0/24; }; allow-update { 192.0.2.0/24; }; };"
        "view \"v2\" { match-clients { any; }; in-view-settings view; zone \"f.test\" { type master; file \"z\"; }; };";
    snprintf(txt, sizeof(txt), fmt, "acl-ceiling { 192.0.2.1; key k1; };");
    CHECK(parse_cfg(txt, &cfg));
    zone_ext_t other;                        /* settings without a list */
    memset(&other, 0, sizeof(other));
    other.db_acl_ceiling = true;
    const zone_config_t none = { .domain = "d.test.", .type = "master", .db = ZONE_DB_YES }, some = { .domain = "d.test.", .type = "master", .db = ZONE_DB_YES, .ext = &other },
                        unseen = { .domain = "d.test.", .db = ZONE_DB_UNSEEN }, file = { .domain = "d.test.", .type = "master" };
    static const char *const views[] = { "v1", "v2", NULL };
    for (size_t v = 0; v < 3; v++) {
        for (int k = 0; k < 2; k++) {
            const char *const key = k ? "k1" : NULL;
            CHECK(!zone_transfer_acl_allows_in_view(&cfg, &none, views[v], "192.0.2.1", key, &tcp) && !zone_update_acl_allows_in_view(&cfg, &none, views[v], "192.0.2.1", key));
            CHECK(!zone_transfer_acl_allows_in_view(&cfg, &some, views[v], "192.0.2.1", key, &tcp) && !zone_update_acl_allows_in_view(&cfg, &some, views[v], "192.0.2.1", key));
        }
        CHECK(!config_acl_for(&cfg, &none, views[v], AML_ACL_TRANSFER) && !config_acl_for(&cfg, &none, views[v], AML_ACL_UPDATE));
        CHECK(config_acl_for(&cfg, &none, views[v], AML_ACL_QUERY) == cfg.acl.query && config_acl_for(&cfg, &none, views[v], AML_ACL_NOTIFY) == cfg.acl.notify);      /* (these are) */
        /* not known yet: within the ceiling it is worth reading the zone, and nobody else */
        CHECK(zone_transfer_acl_allows_in_view(&cfg, &unseen, views[v], "192.0.2.1", NULL, &tcp) && zone_update_acl_allows_in_view(&cfg, &unseen, views[v], "192.0.2.1", NULL));
        CHECK(zone_transfer_acl_allows_in_view(&cfg, &unseen, views[v], "198.51.100.1", "k1", &tcp) && !zone_transfer_acl_allows_in_view(&cfg, &unseen, views[v], "192.0.2.2", NULL, &tcp));
        CHECK(!zone_update_acl_allows_in_view(&cfg, &unseen, views[v], "192.0.2.2", "k2"));
    }
    /* a zone of the file as before */
    CHECK(zone_transfer_acl_allows_in_view(&cfg, &file, "v1", "192.0.2.2", NULL, &tcp) && zone_transfer_acl_allows_in_view(&cfg, &file, "v2", "198.51.100.1", NULL, &tcp) &&
          zone_update_acl_allows_in_view(&cfg, &file, "v1", "192.0.2.2", NULL));
    /* what a secondary of the database has received from its primary is on top of the same zone */
    zone_config_t *const rx = zone_config_with_received_in_view("d.test.", "v1", &none, &other, &cfg, NULL, 0);
    CHECK(rx && rx->db == ZONE_DB_YES && !zone_transfer_acl_allows_in_view(&cfg, rx, "v1", "192.0.2.1", NULL, &tcp));
    free_zone_config(rx);
    free_server_config_fields(&cfg);
    /* no ceiling: nobody, known or not */
    snprintf(txt, sizeof(txt), fmt, "");
    CHECK(parse_cfg(txt, &cfg));
    CHECK(!zone_transfer_acl_allows_in_view(&cfg, &none, "v1", "192.0.2.1", NULL, &tcp) && !zone_transfer_acl_allows_in_view(&cfg, &unseen, "v1", "192.0.2.1", "k1", &tcp) &&
          !zone_update_acl_allows_in_view(&cfg, &unseen, "v1", "192.0.2.1", "k1"));
    free_server_config_fields(&cfg);
}

static void test_inheritance(void) {
    printf("[TEST] zone > view > options\n");
    server_config_t cfg;
    CHECK(parse_cfg(KEYS
        "options { allow-query { 192.0.2.1; }; allow-query-on { 192.0.2.53; }; allow-transfer { 192.0.2.2; }; allow-update { 192.0.2.3; }; allow-notify { 192.0.2.4; }; };"
        "view \"v1\" { match-clients { 127.0.0.0/8; }; allow-query { 192.0.2.11; }; allow-transfer { 192.0.2.12; };"
        "  zone \"a.test\" { type master; file \"z\"; };"
        "  zone \"b.test\" { type master; file \"z\"; allow-query { none; }; allow-transfer { }; allow-update { key k1; }; };"
        "};"
        "view \"v2\" { match-clients { any; };"
        "  zone \"c.test\" { type slave; file \"z\"; masters { 192.0.2.99; }; };"
        "  zone \"d.test\" { type slave; file \"z\"; masters { 192.0.2.99; }; allow-notify { 192.0.2.44; }; };"
        "};", &cfg));
    const view_config_t *v1 = cfg.views, *v2 = cfg.views->next;
    CHECK(strcmp(v1->name, "v1") == 0 && v2);
    const zone_config_t *a = view_find_zone_config(v1, "a.test"), *b = view_find_zone_config(v1, "b.test");
    const zone_config_t *c = view_find_zone_config(v2, "c.test"), *d = view_find_zone_config(v2, "d.test");
    CHECK(a && b && c && d);
    CHECK(config_acl_for(&cfg, a, "v1", AML_ACL_QUERY) == v1->acl.query);          /* the view's */
    CHECK(config_acl_for(&cfg, b, "v1", AML_ACL_QUERY) == zext(b)->acl.query);     /* the zone's */
    CHECK(config_acl_for(&cfg, c, "v2", AML_ACL_QUERY) == cfg.acl.query);          /* options' */
    CHECK(config_acl_for(&cfg, a, "v1", AML_ACL_QUERY_ON) == cfg.acl.query_on);
    CHECK(config_acl_for(&cfg, c, "v2", AML_ACL_NOTIFY) == cfg.acl.notify);
    CHECK(config_acl_for(&cfg, d, "v2", AML_ACL_NOTIFY) == zext(d)->acl.notify);
    CHECK(config_acl_for(&cfg, a, "nope", AML_ACL_QUERY) == cfg.acl.query);        /* an unknown view name: options' */
    CHECK(config_acl_for(&cfg, a, NULL, AML_ACL_QUERY) == cfg.acl.query);
    CHECK(cfg.acl_query_active);

    /* allow-query + allow-query-on (both must allow), key, local address */
    struct sockaddr_in local;
    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    inet_pton(AF_INET, "192.0.2.53", &local.sin_addr);
    CHECK(query_acl_permits(&cfg, c, "v2", "192.0.2.1", NULL, &local));
    CHECK(!query_acl_permits(&cfg, c, "v2", "192.0.2.2", NULL, &local));           /* allow-query refuses */
    CHECK(!query_acl_permits(&cfg, c, "v2", "192.0.2.1", NULL, NULL));             /* local address unknown: allow-query-on refuses */
    inet_pton(AF_INET, "192.0.2.54", &local.sin_addr);
    CHECK(!query_acl_permits(&cfg, c, "v2", "192.0.2.1", NULL, &local));           /* allow-query-on refuses */
    /* a.test: the view's allow-query (192.0.2.11), options' allow-query-on (192.0.2.53, which the view does not override) */
    inet_pton(AF_INET, "192.0.2.53", &local.sin_addr);
    CHECK(query_acl_permits(&cfg, a, "v1", "192.0.2.11", NULL, &local));
    CHECK(!query_acl_permits(&cfg, a, "v1", "192.0.2.1", NULL, &local));            /* the view's list replaces options' */
    CHECK(!query_acl_permits(&cfg, a, "v1", "192.0.2.11", NULL, NULL));
    free_server_config_fields(&cfg);

    /* options' allow-query-on applies to a view that does not write one; with no local address it refuses */
    CHECK(parse_cfg("options { allow-query-on { 192.0.2.53; }; }; view \"v\" { match-clients { any; }; allow-query { any; };"
                    " zone \"a.test\" { type master; file \"z\"; }; };", &cfg));
    {
        const zone_config_t *z = view_find_zone_config(cfg.views, "a.test");
        CHECK(!query_acl_permits(&cfg, z, "v", "192.0.2.1", NULL, NULL));
    }
    free_server_config_fields(&cfg);

    /* transfers */
    CHECK(parse_cfg(KEYS
        "options { allow-transfer { 192.0.2.2; }; allow-update { 192.0.2.3; }; };"
        "view \"v1\" { match-clients { 127.0.0.0/8; }; allow-transfer { 192.0.2.12; };"
        "  zone \"a.test\" { type master; file \"z\"; };"
        "  zone \"b.test\" { type master; file \"z\"; allow-transfer { }; allow-update { key k1; }; };"
        "  zone \"e.test\" { type master; file \"z\"; allow-transfer { key k1; 192.0.2.5; }; };"
        "};"
        "view \"v2\" { match-clients { any; };"
        "  zone \"c.test\" { type master; file \"z\"; };"
        "  zone \"f.test\" { type master; file \"z\"; tsig-key k2; };"
        "  zone \"g.test\" { type master; file \"z\"; tsig-key k2; allow-transfer { 192.0.2.7; }; };"
        "  zone \"m.test\" { type master; file \"z\"; tsig-key k2; allow-transfer { key k1; }; };"
        "  zone \"h.test\" { type master; file \"z\"; allow-transfer { 192.0.2.7; key k1; }; transfer-acl-match any; };"
        "  zone \"i.test\" { type master; file \"z\"; allow-transfer { 192.0.2.7; key k1; }; transfer-acl-match all; };"
        "  zone \"j.test\" { type master; file \"z\"; allow-transfer { 192.0.2.7; key k1; }; };"
        "  zone \"k.test\" { type master; file \"z\"; allow-transfer { !{ !192.0.2.7; any; }; key k1; }; };"
        "  zone \"l.test\" { type master; file \"z\"; allow-transfer { 192.0.2.7; !key k1; any; }; };"
        "};", &cfg));
    CHECK(tr_allowed(&cfg, "a.test", "v1", "192.0.2.12", NULL));                   /* the view's list */
    CHECK(!tr_allowed(&cfg, "a.test", "v1", "192.0.2.2", NULL));                   /* not options' */
    CHECK(!tr_allowed(&cfg, "b.test", "v1", "192.0.2.12", NULL));                  /* `{ }` of the zone overrides: nobody */
    CHECK(tr_allowed(&cfg, "c.test", "v2", "192.0.2.2", NULL));                    /* options' list */
    CHECK(!tr_allowed(&cfg, "c.test", "v2", "192.0.2.12", NULL));
    CHECK(!tr_allowed(&cfg, "c.test", "v2", "not an address", NULL));
    CHECK(tr_allowed(&cfg, "e.test", "v1", "198.51.100.1", "k1"));                 /* key first: signed from anywhere */
    CHECK(tr_allowed(&cfg, "e.test", "v1", "192.0.2.5", NULL));
    CHECK(!tr_allowed(&cfg, "e.test", "v1", "198.51.100.1", NULL));
    CHECK(!tr_allowed(&cfg, "e.test", "v1", "198.51.100.1", "k2"));
    /* the zone's tsig-key with a list of addresses: still address AND a request signed with the key (unchanged by the first-match order) */
    CHECK(tr_allowed(&cfg, "f.test", "v2", "192.0.2.2", "k2"));                    /* options' list + the tsig-key */
    CHECK(!tr_allowed(&cfg, "f.test", "v2", "192.0.2.2", NULL));
    CHECK(!tr_allowed(&cfg, "f.test", "v2", "198.51.100.1", "k2"));
    CHECK(!tr_allowed(&cfg, "f.test", "v2", "192.0.2.2", "k1"));                   /* signed, but not with the tsig-key */
    CHECK(tr_allowed(&cfg, "g.test", "v2", "192.0.2.7", "k2"));
    CHECK(!tr_allowed(&cfg, "g.test", "v2", "192.0.2.7", NULL));
    CHECK(!tr_allowed(&cfg, "g.test", "v2", "198.51.100.1", "k2"));
    /* a list of keys only: the tsig-key is one more way in */
    CHECK(tr_allowed(&cfg, "m.test", "v2", "198.51.100.1", "k2") && tr_allowed(&cfg, "m.test", "v2", "198.51.100.1", "k1"));
    CHECK(!tr_allowed(&cfg, "m.test", "v2", "192.0.2.7", NULL));
    /* transfer-acl-match: the flat meaning */
    CHECK(tr_allowed(&cfg, "h.test", "v2", "192.0.2.7", NULL) && tr_allowed(&cfg, "h.test", "v2", "198.51.100.1", "k1"));
    CHECK(!tr_allowed(&cfg, "h.test", "v2", "198.51.100.1", NULL));
    CHECK(!tr_allowed(&cfg, "i.test", "v2", "192.0.2.7", NULL) && !tr_allowed(&cfg, "i.test", "v2", "198.51.100.1", "k1"));
    CHECK(tr_allowed(&cfg, "i.test", "v2", "192.0.2.7", "k1"));
    /* nothing written: first match (address OR key) */
    CHECK(tr_allowed(&cfg, "j.test", "v2", "192.0.2.7", NULL) && tr_allowed(&cfg, "j.test", "v2", "198.51.100.1", "k1"));
    CHECK(!tr_allowed(&cfg, "j.test", "v2", "198.51.100.1", NULL));
    /* BIND's AND idiom */
    CHECK(tr_allowed(&cfg, "k.test", "v2", "192.0.2.7", "k1"));
    CHECK(!tr_allowed(&cfg, "k.test", "v2", "192.0.2.7", NULL) && !tr_allowed(&cfg, "k.test", "v2", "198.51.100.1", "k1"));
    /* a negated key (only in first-match mode) */
    CHECK(tr_allowed(&cfg, "l.test", "v2", "192.0.2.7", "k1"));                    /* the address is first */
    CHECK(!tr_allowed(&cfg, "l.test", "v2", "198.51.100.1", "k1"));                /* !key k1 */
    CHECK(tr_allowed(&cfg, "l.test", "v2", "198.51.100.1", "k2"));                 /* any */
    CHECK(zext(view_find_zone_config(cfg.views->next, "l.test"))->acl.transfer->has_neg_key);

    /* updates: options' allow-update is the default of the zones; first match; `key` */
    CHECK(up_allowed(&cfg, "a.test", "v1", "192.0.2.3", NULL));
    CHECK(!up_allowed(&cfg, "a.test", "v1", "192.0.2.4", NULL));
    CHECK(up_allowed(&cfg, "b.test", "v1", "198.51.100.1", "k1"));                 /* the zone's own list */
    CHECK(!up_allowed(&cfg, "b.test", "v1", "192.0.2.3", NULL));
    CHECK(!up_allowed(&cfg, "b.test", "v1", "192.0.2.3", "k2"));
    free_server_config_fields(&cfg);

    /* update-acl-match any (the meaning allow-update always had) against the first-match default */
    CHECK(parse_cfg(KEYS
        "zone \"a.test\" { type master; file \"z\"; allow-update { !192.0.2.9; 192.0.2.0/24; key k1; }; };"
        "zone \"b.test\" { type master; file \"z\"; allow-update { !192.0.2.9; 192.0.2.0/24; key k1; }; update-acl-match any; };"
        "zone \"c.test\" { type master; file \"z\"; allow-update { 192.0.2.0/24; key k1; }; update-acl-match all; };"
        "zone \"d.test\" { type master; file \"z\"; allow-update { k1; }; };"
        "zone \"e.test\" { type master; file \"z\"; allow-update { }; };", &cfg));
    CHECK(up_allowed(&cfg, "a.test", NULL, "192.0.2.1", NULL));
    CHECK(!up_allowed(&cfg, "a.test", NULL, "192.0.2.9", "k1"));                   /* the negated host is first: not even its key */
    CHECK(up_allowed(&cfg, "a.test", NULL, "198.51.100.1", "k1"));
    CHECK(up_allowed(&cfg, "b.test", NULL, "192.0.2.9", "k1"));                    /* any: a listed key is enough */
    CHECK(!up_allowed(&cfg, "b.test", NULL, "192.0.2.9", NULL));
    CHECK(up_allowed(&cfg, "c.test", NULL, "192.0.2.1", "k1"));
    CHECK(!up_allowed(&cfg, "c.test", NULL, "192.0.2.1", NULL) && !up_allowed(&cfg, "c.test", NULL, "198.51.100.1", "k1"));
    CHECK(up_allowed(&cfg, "d.test", NULL, "198.51.100.1", "k1"));                 /* a bare key name = key k1 (allow-update has always accepted it) */
    CHECK(!up_allowed(&cfg, "e.test", NULL, "192.0.2.1", "k1"));
    /* the flat lists are still there for the settings text and the tools */
    CHECK(zext(view_find_zone_config(cfg.views, "a.test"))->allow_update_count == 3);
    CHECK(zext(view_find_zone_config(cfg.views, "d.test"))->allow_update_count == 1);
    free_server_config_fields(&cfg);

    /* allow-notify: secondary zones only; a `key` element is the TSIG key of the NOTIFY */
    CHECK(parse_cfg(KEYS
        "options { allow-notify { 192.0.2.4; key k1; }; };"
        "zone \"a.test\" { type slave; file \"z\"; masters { 192.0.2.99; }; };"
        "zone \"b.test\" { type slave; file \"z\"; masters { 192.0.2.99; }; allow-notify { none; }; };", &cfg));
    {
        const zone_config_t *za = view_find_zone_config(cfg.views, "a.test"), *zb = view_find_zone_config(cfg.views, "b.test");
        CHECK(zone_notify_acl_allows(&cfg, za, "__default__", "192.0.2.4", NULL));
        CHECK(zone_notify_acl_allows(&cfg, za, "__default__", "198.51.100.1", "k1"));
        CHECK(!zone_notify_acl_allows(&cfg, za, "__default__", "198.51.100.1", NULL));
        CHECK(!zone_notify_acl_allows(&cfg, zb, "__default__", "192.0.2.4", NULL));
    }
    free_server_config_fields(&cfg);
}

/* `none` in the flat lists (ecs-trusted-resolvers, acl-ceiling, the settings of database zones and received ones): `!any`, too */
static void test_flat_none(void) {
    printf("[TEST] none in the flat lists\n");
    static const struct { const char *l[3]; int n; bool want; } c[] = {
        { { "none" }, 1, false }, { { "none", "any" }, 2, false }, { { "none", "192.0.2.1" }, 2, false }, { { "192.0.2.1", "none" }, 2, true }, { { "!none" }, 1, true }, { { "!192.0.2.1", "!none" }, 2, false },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        acl_entry_t *p = acl_list_parse((char **)c[i].l, c[i].n);
        CHECK(p && check_acl("192.0.2.1", (char **)c[i].l, c[i].n) == c[i].want && check_acl_bin("192.0.2.1", p, c[i].n) == c[i].want);
        free(p);
    }
    server_config_t cfg;
    CHECK(parse_cfg("acl nobody { none; }; acl one { 192.0.2.1; none; any; }; options { ecs-trusted-resolvers { !nobody; nobody; one; 192.0.2.3; }; };", &cfg));
    CHECK(check_acl("192.0.2.1", cfg.ecs_trusted_resolvers, cfg.ecs_trusted_resolvers_count) && !check_acl("192.0.2.2", cfg.ecs_trusted_resolvers, cfg.ecs_trusted_resolvers_count) &&
          check_acl("192.0.2.3", cfg.ecs_trusted_resolvers, cfg.ecs_trusted_resolvers_count));
    free_server_config_fields(&cfg);
}

/* The flat lists look for keys without regard to the order, so nothing behind an outermost `none` or `!any` may be in them: the settings of a database zone and acl-ceiling; a zone of the file with
 * transfer-acl-match / update-acl-match, which splits its list the same way.  In a nested list the two end that list only */
static void test_none_ends_the_list(void) {
    static const xfr_via_t tcp = { .transport = XFR_OVER_TCP, .port = 53 };
    printf("[TEST] none and !any before a key: database zones, acl-ceiling, *-acl-match\n");
    static const struct { const char *l; bool key, addr; } c[] = {        /* let in: signed with k1 from anywhere, 192.0.2.1 unsigned */
        { "none; key k1; 192.0.2.1;", false, false }, { "!any; key k1; 192.0.2.1;", false, false }, { "! any; key k1;", false, false }, { "key k1;", true, false }, { "192.0.2.1; none; key k1;", false, true },
        { "{ none; key k1; }; 192.0.2.1;", false, true }, { "{ none; }; key k1;", true, false }, { "!{ none; }; key k1;", true, false }, { "{ 192.0.2.1; !any; key k1; };", false, true },
    };
    static const char *const match[] = { "", "any", "all" };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        char txt[2048], err[200];
        server_config_t cfg;
        for (int m = 0; m < 3; m++) {
            for (int file = 0; file < 2; file++) {
                char set[512];
                int o = snprintf(set, sizeof(set), "allow-transfer { %s }; allow-update { %s };", c[i].l, c[i].l);
                if (m) snprintf(set + o, sizeof(set) - (size_t)o, " transfer-acl-match %s; update-acl-match %s;", match[m], match[m]);
                snprintf(txt, sizeof(txt), KEYS "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { any; }; }; }; zone \"f.test\" { type master; file \"z\"; %s };", file ? set : "");
                CHECK(parse_cfg(txt, &cfg));
                zone_ext_shared_t *sh = file ? NULL : db_settings_parse(set, strlen(set), err, sizeof(err));
                const zone_config_t db = { .domain = "d.test.", .type = "master", .db = ZONE_DB_YES, .ext = sh ? &sh->ext : NULL };
                const zone_config_t *const z = file ? view_find_zone_config(cfg.views, "f.test") : &db;
                CHECK(file || sh);
                const bool k[2] = { zone_transfer_acl_allows_in_view(&cfg, z, NULL, "198.51.100.1", "k1", &tcp), zone_update_acl_allows_in_view(&cfg, z, NULL, "198.51.100.1", "k1") };
                const bool a[2] = { zone_transfer_acl_allows_in_view(&cfg, z, NULL, "192.0.2.1", NULL, &tcp), zone_update_acl_allows_in_view(&cfg, z, NULL, "192.0.2.1", NULL) };
                for (int u = 0; u < 2 && !(file && m == 2 && strstr(c[i].l, "}; key")); u++) {        /* (a zone of the file with `all` asks for both kinds; a nested list with nothing but `none` is one of addresses) */
                    g_checks++;
                    if (k[u] == c[i].key && a[u] == c[i].addr) continue;
                    g_failed++;
                    printf("  [FAIL] %s { %s } match '%s', %s zone: key %d, address %d\n", u ? "allow-update" : "allow-transfer", c[i].l, match[m], file ? "file" : "database", k[u], a[u]);
                }
                zone_ext_shared_unref(sh);
                free_server_config_fields(&cfg);
            }
        }
        /* the ceiling, over a zone that lets both in */
        snprintf(txt, sizeof(txt), KEYS "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { %s }; }; };", c[i].l);
        CHECK(parse_cfg(txt, &cfg));
        static const char all[] = "allow-transfer { any; };";
        zone_ext_shared_t *sh = db_settings_parse(all, sizeof(all) - 1, err, sizeof(err));
        CHECK(sh != NULL);
        const zone_config_t db = { .domain = "d.test.", .type = "master", .db = ZONE_DB_YES, .ext = sh ? &sh->ext : NULL };
        CHECK(zone_transfer_acl_allows_in_view(&cfg, &db, NULL, "198.51.100.1", "k1", &tcp) == c[i].key && zone_transfer_acl_allows_in_view(&cfg, &db, NULL, "192.0.2.1", NULL, &tcp) == c[i].addr);
        zone_ext_shared_unref(sh);
        free_server_config_fields(&cfg);
    }
}

static void test_flat_and_refs(void) {
    printf("[TEST] flat lists, reference counting, received settings\n");
    server_config_t cfg;
    CHECK(parse_cfg(KEYS
        "acl net { 192.0.2.0/24; !{ 192.0.2.5; }; };"
        "zone \"a.test\" { type master; file \"z\"; allow-transfer { net; key k1; 198.51.100.1; }; allow-query { net; }; };", &cfg));
    zone_config_t *z = view_find_zone_config(cfg.views, "a.test");
    const zone_ext_t *x = zext(z);
    /* the flat lists are what the old parser built: `!{ x; }` negates each element, the key goes to tsig_keys */
    CHECK(x->allow_transfer_count == 3 && x->tsig_keys_count == 1 && strcmp(x->tsig_keys[0], "k1") == 0);
    CHECK(x->allow_transfer_count == 3 && strcmp(x->allow_transfer[0], "192.0.2.0/24") == 0 && strcmp(x->allow_transfer[1], "!192.0.2.5") == 0 &&
          strcmp(x->allow_transfer[2], "198.51.100.1") == 0);
    CHECK(x->acl.transfer && x->acl.query);
    /* a clone (the zone configuration of a secondary with received settings) shares the lists by reference */
    zone_ext_shared_t *rx = db_settings_parse("additional-from-auth no;", 24, NULL, 0);
    CHECK(rx != NULL);
    if (rx) {
        char note[160];
        zone_config_t *c = zone_config_with_received("a.test.", z, &rx->ext, &cfg, note, sizeof(note));
        CHECK(c && zext(c)->acl.transfer == x->acl.transfer && zext(c)->acl.query == x->acl.query);
        free_zone_config(c);
        zone_ext_shared_unref(rx);
    }
    CHECK(tr_allowed(&cfg, "a.test", "__default__", "192.0.2.7", NULL));           /* net matches */
    CHECK(tr_allowed(&cfg, "a.test", "__default__", "198.51.100.1", NULL));
    CHECK(tr_allowed(&cfg, "a.test", "__default__", "203.0.113.1", "k1"));
    CHECK(tr_allowed(&cfg, "a.test", "__default__", "192.0.2.5", NULL));          /* 192.0.2.0/24 comes first in the acl block, so 192.0.2.5 is let in (first match) */
    free_server_config_fields(&cfg);
}

/* audit L19: the decisions of a list for a client's text are the same whether the text is parsed with inet_pton() (the path before the
 * change, written out here), answered from the thread's client (client_ip_text(), the query path), parsed cold (another client on the
 * thread), or taken from the binary sockaddr (aml_subject_from_sockaddr()); aml_allows_ip()'s `any` first included */
static int pton_match(const aml_t *l, const char *ip, const char *key) {
    aml_subject_t s;
    uint8_t b[16];
    s.key = key;
    s.addr = NULL;
    s.family = 0;
    if (inet_pton(AF_INET, ip, b) == 1) s.family = AF_INET;
    else if (inet_pton(AF_INET6, ip, b) == 1) s.family = AF_INET6;
    if (s.family) s.addr = b;
    return aml_match(l, &s);
}

static void test_text_paths_agree(void) {
    printf("[TEST] audit L19: inet_pton, the thread's client, cold parse and sockaddr give the same decisions\n");
    static const char *const lists[] = {
        "any;", "!any;", "none;", "none; any;", "any; !192.0.2.5;", "!192.0.2.5; any;", "192.0.2.0/24;", "!192.0.2.0/25; 192.0.2.0/24;",
        "2001:db8::/32;", "!2001:db8::1; 2001:db8::/32;", "::ffff:192.0.2.0/120;", "!::ffff:0:0/96; any;", "::/0;", "0.0.0.0/0;",
        "key k1;", "!key k1; any;", "key k1; 192.0.2.0/24;", "{ !192.0.2.5; any; };", "!{ 192.0.2.0/24; }; any;", "{ key k1; 2001:db8::/32; };",
        "localhost;", "localnets;", "!localhost; any;", "x;", "!x; any;", "{ x; !2001:db8:1::/48; }; 2001:db8::/32;",
    };
    static const char *const addrs[] = { "192.0.2.5", "192.0.2.6", "192.0.2.200", "198.51.100.1", "10.1.2.3", "127.0.0.1", "2001:db8::1",
                                         "2001:db8::2", "2001:db8:1::5", "2001:db8:1::99", "2001:db9::1", "::ffff:192.0.2.5", "::ffff:198.51.100.1",
                                         "::192.0.2.5", "::1", "::", "fe80::1" };
    static const char *const keys[] = { NULL, "k1", "k2" };
    for (size_t li = 0; li < sizeof(lists) / sizeof(lists[0]); li++) {
        char txt[2048];
        server_config_t cfg;
        snprintf(txt, sizeof(txt), KEYS "acl x { 192.0.2.0/26; !2001:db8::2; key k2; }; options { allow-query { %s }; };", lists[li]);
        if (!parse_cfg(txt, &cfg)) {
            CHECK(!"the list parses");
            printf("  (%s)\n", lists[li]);
            continue;
        }
        const aml_t *l = config_acl_for(&cfg, NULL, NULL, AML_ACL_QUERY);
        CHECK(l != NULL);
        for (size_t ai = 0; l && ai < sizeof(addrs) / sizeof(addrs[0]); ai++) {
            struct sockaddr_storage ss;
            memset(&ss, 0, sizeof(ss));
            if (inet_pton(AF_INET, addrs[ai], &((struct sockaddr_in *)&ss)->sin_addr) == 1) ss.ss_family = AF_INET;
            else if (inet_pton(AF_INET6, addrs[ai], &((struct sockaddr_in6 *)&ss)->sin6_addr) == 1) ss.ss_family = AF_INET6;
            CHECK(ss.ss_family != 0);
            for (size_t ki = 0; ki < sizeof(keys) / sizeof(keys[0]); ki++) {
                const char *key = keys[ki];
                char ip[IP_TEXT_SIZE];
                (void)client_ip_text(&ss, ip);
                const int want = pton_match(l, ip, key);
                const bool hot = aml_allows_ip(l, ip, key);
                aml_subject_t sb;
                aml_subject_from_sockaddr(&sb, &ss, key);
                const int bin = aml_match(l, &sb);
                struct sockaddr_in o;
                memset(&o, 0, sizeof(o));
                o.sin_family = AF_INET;
                o.sin_addr.s_addr = htonl(0xcb007101);
                (void)client_ip_note(&o);
                const bool cold = aml_allows_ip(l, ip, key);
                uint8_t b[16];
                aml_subject_t sc;
                const bool parsed = aml_subject_from_ip(&sc, b, ip, key);
                const int coldm = parsed ? aml_match(l, &sc) : 99;
                const bool ok = hot == (want > 0) && cold == (want > 0) && bin == want && coldm == want;
                g_checks++;
                if (!ok) {
                    g_failed++;
                    printf("  [FAIL] { %s } %s key %s: inet_pton %d, client %d, cold %d, sockaddr %d, subject %d\n", lists[li], ip, key ? key : "-",
                           want, hot, cold, bin, coldm);
                }
            }
        }
        free_server_config_fields(&cfg);
    }
}

/* audit L19: aml_allows_ip() with no address (NULL, or a text that is no address): the `any`-first shortcut and the walk must agree with a
 * subject that has no address (only `any` and key elements can match) */
static void test_no_address_text(void) {
    printf("[TEST] audit L19: aml_allows_ip() without an address\n");
    static const char *const lists[] = { "any;", "!any;", "none;", "none; any;", "192.0.2.0/24; any;", "!192.0.2.0/24; any;", "key k1;",
                                         "!key k1; any;", "{ any; };", "!{ any; }; any;", "localhost; any;" };
    static const char *const texts[] = { NULL, "", "not-an-address", "192.0.2.1x", "::g" };
    static const char *const keys[] = { NULL, "k1" };
    for (size_t li = 0; li < sizeof(lists) / sizeof(lists[0]); li++) {
        char txt[1024];
        server_config_t cfg;
        snprintf(txt, sizeof(txt), KEYS "options { allow-query { %s }; };", lists[li]);
        if (!parse_cfg(txt, &cfg)) {
            CHECK(!"the list parses");
            continue;
        }
        const aml_t *l = config_acl_for(&cfg, NULL, NULL, AML_ACL_QUERY);
        CHECK(l != NULL);
        for (size_t ti = 0; l && ti < sizeof(texts) / sizeof(texts[0]); ti++) {
            for (size_t ki = 0; ki < sizeof(keys) / sizeof(keys[0]); ki++) {
                aml_subject_t s = { 0 };
                s.key = keys[ki];
                const bool want = aml_match(l, &s) > 0;
                const bool got = aml_allows_ip(l, texts[ti], keys[ki]);
                g_checks++;
                if (got != want) {
                    g_failed++;
                    printf("  [FAIL] { %s } text %s key %s: aml_allows_ip %d, no-address subject %d\n", lists[li], texts[ti] ? texts[ti] : "(null)",
                           keys[ki] ? keys[ki] : "-", got, want);
                }
            }
        }
        free_server_config_fields(&cfg);
    }
}

/* ---- allow-transfer [ port n ] [ transport tcp|tls ] ----
 * How a request comes: */
enum { T53 = 0, T54, S853, S854, S853C, U53, U0, NVIA };      /* TCP to port 53 / 54, TLS to 853 / 854, TLS to 853 with a client certificate, UDP to 53, UDP to a port that is not known */
static const xfr_via_t k_via[NVIA] = {
    [T53] = { XFR_OVER_TCP, 53, false }, [T54] = { XFR_OVER_TCP, 54, false }, [S853] = { XFR_OVER_TLS, 853, false }, [S854] = { XFR_OVER_TLS, 854, false },
    [S853C] = { XFR_OVER_TLS, 853, true }, [U53] = { XFR_OVER_UDP, 53, false }, [U0] = { XFR_OVER_UDP, 0, false },
};
static const char *const k_via_name[NVIA] = { "TCP 53", "TCP 54", "TLS 853", "TLS 854", "TLS 853 + certificate", "UDP 53", "UDP ?" };

/* What is written in front of the list, and for each way whether BIND 9.20 lets a request pass to the list (lib/dns/acl.c dns_acl_match_port_transport()) */
static const struct { const char *front; bool fits[NVIA]; bool tls; } k_front[] = {
    { "",                            { true,  true,  true,  true,  true,  true,  true  }, false },
    { "port 0",                      { true,  true,  true,  true,  true,  true,  true  }, false },
    { "port 53",                     { true,  false, false, false, false, true,  false }, false },
    { "port 853",                    { false, false, true,  false, true,  false, false }, false },
    { "transport tcp",               { true,  true,  false, false, false, false, false }, false },
    { "transport TLS",               { false, false, true,  true,  true,  false, false }, true  },
    { "port 853 transport tls",      { false, false, true,  false, true,  false, false }, true  },
    { "port 54 transport tcp",       { false, true,  false, false, false, false, false }, false },
};

/* The lists, and who may transfer with each: IN and OUT are an address of the list and another one, each unsigned, signed with k1 (a key of the list) and with k2 */
#define IN "192.0.2.7"
#define OUT "198.51.100.7"
static const struct { const char *list, *more; bool in, in_k1, in_k2, out, out_k1, out_k2; bool names; } k_lists[] = {
    { "key k1; ",                               "", false, true,  false, false, true,  false, true  },
    { "192.0.2.0/24; key k1; ",                 "", true,  true,  true,  false, true,  false, true  },
    { "!{ !192.0.2.0/24; any; }; key k1; ",     "", false, true,  false, false, false, false, true  },      /* address and key: docs/karidns.md "tsig-key" */
    { "any; ",             "tsig-key k1;",          false, true,  false, false, true,  false, true  },      /* a zone's tsig-key with addresses: address and key */
    { "192.0.2.0/24; key k1; ", "transfer-acl-match all;", false, true, false, false, false, false, true },
    { "192.0.2.0/24; key k1; ", "transfer-acl-match any;", true, true, true, false, true, false, true },
    { "192.0.2.0/24; ",                         "", true,  true,  true,  false, false, false, false },      /* (needs a ca-file with transport tls) */
    { "!key k2; any; ",                         "", true,  true,  false, true,  true,  false, false },
    { "192.0.2.0/24; ", "transfer-acl-match any; tsig-key k1;", true, true, true, false, true, false, true },      /* the only key named is the zone's tsig-key */
    /* nobody: an empty list, also beside a tsig-key, and `none` in front of everything */
    { "",                                       "", false, false, false, false, false, false, false },
    { "",                  "tsig-key k1;",          false, false, false, false, false, false, false },
    { "none; ",            "tsig-key k1;",          false, false, false, false, false, false, false },
    { "none; key k1; 192.0.2.0/24; ",           "", false, false, false, false, false, false, false },
    { "none; key k1; 192.0.2.0/24; ", "transfer-acl-match any;", false, false, false, false, false, false, false },
    /* a key behind `none` is not named: with transport tls it proves nothing either */
    { "any; none; key k1; ",                    "", true,  true,  true,  true,  true,  true,  false },
    { "192.0.2.0/24; none; key k1; ", "transfer-acl-match any;", true, true, true, false, false, false, false },
    /* `none` in a nested list ends that one only */
    { "{ none; key k2; }; key k1; ",            "", false, true,  false, false, true,  false, true  },
    { "!{ none; key k1; }; 192.0.2.0/24; key k1; ", "", true, true, true, false, true, false, true },
};

/* also: k1 has to have signed beside an address of the list (the tsig-key of the zone behind an in-view one), and is then a proof over TLS */
static void via_check_with(const server_config_t *cfg, const zone_config_t *z, const char *view, const char *path, size_t f, size_t l, bool flat, bool also) {
    const struct { const char *ip, *key; bool list; } who[] = {
        { IN, NULL, k_lists[l].in }, { IN, "k1", k_lists[l].in_k1 }, { IN, "k2", k_lists[l].in_k2 },
        { OUT, NULL, k_lists[l].out }, { OUT, "k1", k_lists[l].out_k1 }, { OUT, "k2", k_lists[l].out_k2 },
    };
    for (size_t w = 0; w < sizeof(who) / sizeof(who[0]); w++) {
        for (int v = 0; v < NVIA; v++) {
            /* over a list with transport tls everybody has a certificate or has signed with a key that the list or the zone names (RFC 9103 7.5); another key of the configuration, k2, is none */
            const bool proved = !k_front[f].tls || k_via[v].client_cert || (who[w].key && (k_lists[l].names || also) && strcmp(who[w].key, "k1") == 0);
            const bool want = k_front[f].fits[v] && who[w].list && proved && (!also || (who[w].key && strcmp(who[w].key, "k1") == 0));
            const bool got = flat ? zone_transfer_acl_allows(cfg, z, who[w].ip, who[w].key, &k_via[v]) : zone_transfer_acl_allows_in_view(cfg, z, view, who[w].ip, who[w].key, &k_via[v]);
            g_checks++;
            if (got == want) continue;
            g_failed++;
            printf("  [FAIL] %s: allow-transfer %s { %s} %s: %s, %s, %s: %s\n", path, k_front[f].front, k_lists[l].list, k_lists[l].more, who[w].ip, who[w].key ? who[w].key : "unsigned",
                   k_via_name[v], got ? "allowed" : "refused");
        }
    }
}

static void via_check(const server_config_t *cfg, const zone_config_t *z, const char *view, const char *path, size_t f, size_t l, bool flat) { via_check_with(cfg, z, view, path, f, l, flat, false); }

#define LISTEN "tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; }; options { listen-on { any; }; listen-on tls t { any; }; listen-on port 854 tls t { any; }; "

/* Every path to a decision with every statement in front of the list: a path that forgets it gives a zone away over plain TCP */
static void test_transfer_port_transport(void) {
    printf("[TEST] allow-transfer port and transport\n");
    static char txt[8192], out[4096];
    server_config_t cfg;
    for (size_t f = 0; f < sizeof(k_front) / sizeof(k_front[0]); f++) {
        for (size_t l = 0; l < sizeof(k_lists) / sizeof(k_lists[0]); l++) {
            char st[256];
            snprintf(st, sizeof(st), "allow-transfer %s { %s};", k_front[f].front, k_lists[l].list);
            const char *const more = k_lists[l].more;
            /* the zone's own; the view's; options'; the list of a stub in another view */
            snprintf(txt, sizeof(txt), KEYS LISTEN "};"
                     "view \"v1\" { match-clients { 127.0.0.1; }; zone \"z.test\" { type master; file \"z\"; %s %s }; };"
                     "view \"v2\" { match-clients { any; }; %s zone \"v.test\" { type master; file \"z\"; %s }; zone \"n.test\" { type master; file \"z\"; allow-transfer { none; }; }; };"
                     "view \"v3\" { match-clients { any; }; in-view-settings view; zone \"n.test\" { in-view \"v2\"; %s }; };", st, more, st, more, st);
            const bool parsed = parse_cfg(txt, &cfg);
            CHECK(parsed);
            if (!parsed) continue;
            const zone_config_t *const z = config_find_zone_any_view(&cfg, "z.test"), *const v = config_find_zone_any_view(&cfg, "v.test"), *const n = config_find_zone_any_view(&cfg, "n.test");
            via_check(&cfg, z, "v1", "zone", f, l, false);
            via_check(&cfg, v, "v2", "view", f, l, false);
            if (more[0] == '\0') via_check(&cfg, n, "v3", "in-view", f, l, false);
            CHECK(!zone_transfer_acl_allows_in_view(&cfg, n, "v2", IN, "k1", &k_via[T53]) && !zone_transfer_acl_allows_in_view(&cfg, n, "v2", IN, "k1", &k_via[S853C]));

            /* what the zone's KariDNS secondaries are told, read as they read it, and merged into a zone without a list of its own: the flat lists.  (A negated key is told as "nobody", and the form with a
             * negated list cannot be said with transfer-acl-match's flat lists either) */
            const size_t len = zone_settings_render(&cfg, z, false, out, sizeof(out));
            char err[200] = "", note[160] = "", front[64];
            CHECK(len > 0 && len < sizeof(out));
            if (!strstr(k_lists[l].list, "!")) CHECK(strstr(out, xfr_only_text(&z->ext->acl.transfer_only, front, sizeof(front))) != NULL);
            zone_ext_shared_t *const rx = db_settings_parse(out, len, err, sizeof(err));
            CHECK(rx != NULL);
            zone_config_t bare = { .domain = (char *)"z.test", .type = (char *)"slave" };
            zone_config_t *const m = rx ? zone_config_with_received("z.test", &bare, &rx->ext, &cfg, note, sizeof(note)) : NULL;
            CHECK(m != NULL);
            if (m && strcmp(more, "transfer-acl-match any;") == 0) via_check(&cfg, m, "v1", "received", f, l, false);
            if (m && strcmp(more, "transfer-acl-match all;") == 0) via_check(&cfg, m, "v1", "received", f, l, true);
            for (int w = 0; m && w < NVIA; w++) {      /* never more than the primary allows */
                for (int k = 0; k < 6; k++) {
                    const char *const ip = k < 3 ? IN : OUT, *const key = k % 3 == 0 ? NULL : k % 3 == 1 ? "k1" : "k2";
                    CHECK(!zone_transfer_acl_allows_in_view(&cfg, m, "v1", ip, key, &k_via[w]) || zone_transfer_acl_allows_in_view(&cfg, z, "v1", ip, key, &k_via[w]));
                }
            }
            free_zone_config(m);
            /* a zone with a statement of its own keeps it, whole, in the merged settings */
            zone_config_t *const own = rx ? zone_config_with_received("z.test", z, &rx->ext, &cfg, note, sizeof(note)) : NULL;
            CHECK(own != NULL);
            if (own) via_check(&cfg, own, "v1", "own, merged", f, l, false);
            free_zone_config(own);
            if (rx) zone_ext_shared_unref(rx);
            free_server_config_fields(&cfg);

            snprintf(txt, sizeof(txt), KEYS LISTEN "%s }; zone \"o.test\" { type master; file \"z\"; %s };", st, more);
            if (parse_cfg(txt, &cfg)) {
                via_check(&cfg, config_find_zone_any_view(&cfg, "o.test"), "_default", "options", f, l, false);
                free_server_config_fields(&cfg);
            } else {
                CHECK(!"options parse");
            }
        }
        /* a zone of the database: its own flat lists, and acl-ceiling behind them */
        snprintf(txt, sizeof(txt), KEYS LISTEN "database { driver \"postgresql\"; conninfo-file \"/x\"; loader-user \"l\"; acl-ceiling { 192.0.2.0/24; key k1; }; }; };");
        char set[256], err[200] = "";
        snprintf(set, sizeof(set), "allow-transfer { any; }; allow-transfer %s { 192.0.2.0/24; key \"k1\"; }; transfer-acl-match any;", k_front[f].front);
        zone_ext_shared_t *const sh = db_settings_parse(set, strlen(set), err, sizeof(err));
        CHECK(sh != NULL && parse_cfg(txt, &cfg));
        if (!sh) continue;
        zone_config_t dz = { .domain = (char *)"d.test", .type = (char *)"master", .ext = &sh->ext };
        via_check(&cfg, &dz, NULL, "database", f, 5, false);
        zone_ext_shared_unref(sh);
        free_server_config_fields(&cfg);
        /* the later statement replaces the front of the earlier one too */
        snprintf(set, sizeof(set), "allow-transfer %s { any; }; allow-transfer { any; };", k_front[f].front);
        zone_ext_shared_t *const later = db_settings_parse(set, strlen(set), err, sizeof(err));
        CHECK(later && later->ext.allow_transfer_only.port == 0 && later->ext.allow_transfer_only.transport == XFR_OVER_ANY);
        if (later) zone_ext_shared_unref(later);
    }
}

/* A key that the list refuses is not a key of the list: the first element about it decides, and a negative match inside a nested list is no match */
static void test_refused_key_is_not_listed(void) {
    printf("[TEST] keys that the list takes, refuses and does not know\n");
    static const struct { const char *l; bool listed; } c[] = {
        { "key k1;", true }, { "192.0.2.0/24; key k1;", true }, { "any; key k1;", true }, { "!{ !192.0.2.0/24; any; }; key k1;", true }, { "key k1; !key k1;", true }, { "{ !key k1; }; key k1;", true },
        { "{ { key k1; }; none; };", true }, { "!{ none; }; key k1;", true }, { "!key k2; key k1;", true },
        { "!key k1; key k1;", false }, { "!key k1; { key k1; };", false }, { "!{ key k1; }; key k1;", false }, { "!{ !key k1; };", false }, { "!{ !{ key k1; }; };", false }, { "!{ !key k1; }; any;", false },
        { "{ !key k1; key k1; };", false }, { "none; key k1;", false }, { "{ none; key k1; };", false }, { "key k2;", false }, { "any;", false },
        /* the list never comes to the key: what stands in front of it refuses everybody, or everybody without another key */
        { "!{ any; }; key k1;", false }, { "192.0.2.0/24; !{ any; }; key k1;", false }, { "192.0.2.0/24; !{ !key k2; any; }; key k1;", false }, { "192.0.2.0/24; !0.0.0.0/0; !::/0; key k1;", false }, { "192.0.2.0/24; { !{ any; }; }; key k1;", true },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        char txt[2048];
        server_config_t cfg;
        /* the list allows 192.0.2.7 unsigned; over TLS that is not enough, and a key that it refuses or does not name proves nothing */
        snprintf(txt, sizeof(txt), KEYS LISTEN "}; zone \"z.test\" { type master; file \"z\"; allow-transfer { %s }; }; zone \"t.test\" { type master; file \"z\"; allow-transfer transport tls { %s 192.0.2.0/24; }; };", c[i].l, c[i].l);
        CHECK(parse_cfg(txt, &cfg));
        const zone_config_t *const z = config_find_zone_any_view(&cfg, "z.test"), *const t = config_find_zone_any_view(&cfg, "t.test");
        const bool listed = aml_takes_key(z->ext->acl.transfer, "k1"), any = aml_lists_key(z->ext->acl.transfer);
        const bool over_tls = zone_transfer_acl_allows_in_view(&cfg, t, NULL, IN, "k1", &k_via[S853]);
        g_checks++;
        if (listed != c[i].listed || any != (c[i].listed || strstr(c[i].l, "key k2") == c[i].l) || over_tls != c[i].listed) {
            g_failed++;
            printf("  [FAIL] { %s }: listed %d, some key %d, over TLS %d\n", c[i].l, listed, any, over_tls);
        }
        free_server_config_fields(&cfg);
    }
    /* the same with transfer-acl-match and update-acl-match, and beside another tsig-key of the zone */
    static const char *const more[] = { "transfer-acl-match any; update-acl-match any;", "transfer-acl-match all; update-acl-match all;", "tsig-key k2;" };
    for (size_t m = 0; m < 3; m++) {
        static const char *const l[] = { "!{ any; }; key k1;", "!{ any; }; 192.0.2.0/24; key k1;" };
        for (size_t i = 0; i < 2; i++) {
            char txt[2048];
            server_config_t cfg;
            snprintf(txt, sizeof(txt), KEYS "zone \"z.test\" { type master; file \"z\"; allow-transfer { %s }; allow-update { %s }; %s };", l[i], l[i], more[m]);
            CHECK(parse_cfg(txt, &cfg));
            const zone_config_t *const z = config_find_zone_any_view(&cfg, "z.test");
            CHECK(!zone_transfer_acl_allows_in_view(&cfg, z, NULL, OUT, "k1", &k_via[T53]) && !zone_update_acl_allows_in_view(&cfg, z, NULL, OUT, "k1"));
            free_server_config_fields(&cfg);
        }
    }
    CHECK(!aml_takes_key(NULL, "k1") && !aml_lists_key(NULL));
}

/* "This address and this key" as BIND writes it, both ways round, nested and by name: the key is asked for, though one of them has it in a negated element only.  So it is right beside another tsig-key of the zone, it is a proof over
 * TLS, and karicheck and the configuration take the list for one with a key */
static void test_address_and_key(void) {
    printf("[TEST] address and key in one list, beside a tsig-key and over TLS\n");
    static const struct { const char *l; bool in, in_k1, k1, unsigned_too; } c[] = {      /* from IN unsigned / signed with k1 in a plain list; is k1 a key of the list; does it let IN in unsigned */
        { "!{ !key k1; any; }; 192.0.2.0/24;", false, true, true, false }, { "!{ !192.0.2.0/24; any; }; key k1;", false, true, true, false }, { "{ !{ !key k1; any; }; 192.0.2.0/24; };", false, true, true, false },
        { "both;", false, true, true, false }, { "!notk1; 192.0.2.0/24;", false, true, true, false }, { "!{ !{ key k1; }; any; }; { 192.0.2.7; };", false, true, true, false },
        { "192.0.2.7; !key k1; key k1;", true, true, false, true }, { "!key k1; 192.0.2.0/24;", true, false, false, true }, { "!{ !key k1; }; 192.0.2.0/24;", true, true, false, true }, { "!{ key k1; any; }; 192.0.2.0/24;", false, false, false, false },
    };
    for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
        char txt[4096], where[200];
        server_config_t cfg;
        /* in options and in a view: the list of a zone cannot name an acl with a negated key */
        snprintf(txt, sizeof(txt), KEYS "acl both { !{ !key k1; any; }; 192.0.2.0/24; }; acl notk1 { !key k1; any; }; tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; }; options { listen-on { any; }; listen-on tls t { any; }; allow-transfer { %s }; };"
                 "view \"v1\" { match-clients { none; }; zone \"p.test\" { type master; file \"z\"; }; zone \"k.test\" { type master; file \"z\"; tsig-key k2; }; };"
                 "view \"v2\" { match-clients { none; }; in-view-settings view; allow-transfer transport tls { %s }; zone \"t.test\" { type master; file \"z\"; }; zone \"k.test\" { in-view \"v1\"; allow-transfer { %s }; }; };", c[i].l, c[i].l, c[i].l);
        const bool parsed = parse_cfg(txt, &cfg);
        CHECK(parsed);
        if (!parsed) continue;
        const zone_config_t *const p = config_find_zone_any_view(&cfg, "p.test"), *const k = config_find_zone_any_view(&cfg, "k.test"), *const t = config_find_zone_any_view(&cfg, "t.test");
        const bool got[] = {
            zone_transfer_acl_allows_in_view(&cfg, p, "v1", IN, NULL, &k_via[T53]) == c[i].in, zone_transfer_acl_allows_in_view(&cfg, p, "v1", IN, "k1", &k_via[T53]) == c[i].in_k1,
            !zone_transfer_acl_allows_in_view(&cfg, p, "v1", OUT, "k1", &k_via[T53]),
            /* the zone has another tsig-key: its own list there and the list of an in-view zone */
            !zone_transfer_acl_allows_in_view(&cfg, k, "v1", IN, NULL, &k_via[T53]), zone_transfer_acl_allows_in_view(&cfg, k, "v1", IN, "k1", &k_via[T53]) == c[i].k1,
            !zone_transfer_acl_allows_in_view(&cfg, k, "v2", IN, NULL, &k_via[T53]), zone_transfer_acl_allows_in_view(&cfg, k, "v2", IN, "k1", &k_via[T53]) == c[i].k1,
            /* over TLS */
            !zone_transfer_acl_allows_in_view(&cfg, t, "v2", IN, NULL, &k_via[S853]), zone_transfer_acl_allows_in_view(&cfg, t, "v2", IN, "k1", &k_via[S853]) == c[i].k1,
            zone_transfer_acl_allows_in_view(&cfg, t, "v2", IN, NULL, &k_via[S853C]) == c[i].in, !zone_transfer_acl_allows_in_view(&cfg, t, "v2", OUT, "k1", &k_via[S853]),
            aml_takes_key(cfg.acl.transfer, "k1") == c[i].k1, aml_lists_key(cfg.acl.transfer) == c[i].k1, aml_admits_unsigned(cfg.acl.transfer) == c[i].unsigned_too, !aml_takes_key(cfg.acl.transfer, "k2"),
            config_tsig_key_used(&cfg, "k1", where, sizeof(where)),
        };
        for (size_t g = 0; g < sizeof(got) / sizeof(got[0]); g++) {
            g_checks++;
            if (got[g]) continue;
            g_failed++;
            printf("  [FAIL] { %s }: check %zu\n", c[i].l, g);
        }
        free_server_config_fields(&cfg);
    }
}

/* in-view-settings view, a list of the stub's own: over a database zone it decides alone.  Over a zone of the file the zone's tsig-key is no way in by itself, but what a request that comes by an address of the list has to be signed
 * with, as in 0.7 (or a key of the list).  A stub without a list leaves the zone's list and key as they are */
static void test_stub_list(void) {
    printf("[TEST] the allow-transfer of an in-view zone and the tsig-key of the zone it shares\n");
    static const char *const owner[] = {      /* the zone in v1; the last three come at run time (the settings of a primary, a zone of the database, the settings of a primary of 0.7) */
        "type master; file \"z\"; tsig-key k1;", "type master; file \"z\"; tsig-key k1; allow-transfer { 192.0.2.0/24; };", "type slave; masters { 198.51.100.9; }; tsig-key k1;",
        "type slave; masters { 198.51.100.9; }; tsig-key k1;", "", "type slave; masters { 198.51.100.9; }; tsig-key k1;",
    };
    for (size_t o = 0; o < sizeof(owner) / sizeof(owner[0]); o++) {
        const bool rx = o == 3 || o == 5, db = o == 4;
        for (size_t f = 0; f < sizeof(k_front) / sizeof(k_front[0]); f++) {
            for (size_t l = 0; l < sizeof(k_lists) / sizeof(k_lists[0]); l++) {
                if (k_lists[l].more[0] != '\0') continue;
                char txt[2048], own[200] = "", out[2048], err[200] = "", front[64];
                if (!db) snprintf(own, sizeof(own), "zone \"n.test\" { %s };", owner[o]);
                snprintf(txt, sizeof(txt), KEYS LISTEN "%s };"
                         "view \"v1\" { match-clients { 127.0.0.1; }; %s };"
                         "view \"v2\" { match-clients { any; }; in-view-settings view; zone \"n.test\" { in-view \"v1\"; allow-transfer %s { %s}; }; };"
                         "view \"v3\" { match-clients { any; }; in-view-settings view; zone \"n.test\" { in-view \"v1\"; }; };",
                         db ? "database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { any; key k1; key k2; }; };" : "", own, k_front[f].front, k_lists[l].list);
                server_config_t cfg;
                const bool parsed = parse_cfg(txt, &cfg);
                CHECK(parsed);
                if (!parsed) continue;
                const zone_config_t *z = db ? NULL : config_find_zone_any_view(&cfg, "n.test");
                zone_ext_shared_t *sh = NULL;
                zone_config_t *merged = NULL, dz = { .domain = (char *)"n.test.", .type = (char *)"slave", .db = ZONE_DB_YES };
                if (rx || db) {      /* what a primary has sent; the metadata of a secondary of the database */
                    const char *const set = o == 3 ? "allow-transfer { 192.0.2.0/24; };\n" KARIDNS_SETTINGS_WHOLE : rx ? "allow-transfer { 192.0.2.0/24; };\n" : "masters { 198.51.100.9; }; tsig-key \"k1\"; allow-transfer { 192.0.2.0/24; };";
                    sh = db_settings_parse(set, strlen(set), err, sizeof(err));
                    CHECK(sh != NULL);
                    if (!sh) { free_server_config_fields(&cfg); continue; }
                    if (rx) merged = zone_config_with_received("n.test.", z, &sh->ext, &cfg, err, sizeof(err));
                    else dz.ext = &sh->ext;
                    z = rx ? merged : &dz;
                }
                CHECK(z && zext(z)->tsig_key);
                const bool cond = !db && (k_lists[l].list[0] == 0 || strpbrk(k_lists[l].list, ".") || strstr(k_lists[l].list, "any") || strstr(k_lists[l].list, "none"));
                via_check_with(&cfg, z, "v2", db ? "a stub over a database zone" : rx ? "a stub over received settings" : "a stub over a zone of the file", f, l, false, cond);
                /* the secondaries behind this view are told the same */
                const size_t len = zone_settings_render_in_view(&cfg, z, "v2", false, out, sizeof(out));
                CHECK(len > 0 && len < sizeof(out) && strstr(out, "allow-transfer"));
                if (!strstr(k_lists[l].list, "k1")) CHECK((strstr(out, "k1") != NULL) == (cond && k_lists[l].in && !strstr(k_lists[l].list, "!")));
                if (k_lists[l].in && !strstr(k_lists[l].list, "!")) CHECK(strstr(out, xfr_only_text(&(xfr_only_t){ 0, XFR_OVER_ANY }, front, sizeof(front))) != NULL);
                /* through the owner's view, and one whose stub has no list: the key counts where it always did */
                for (int v = 0; v < 2; v++) {
                    const char *const view = v ? "v3" : "v1";
                    const bool in = zone_transfer_acl_allows_in_view(&cfg, z, view, IN, NULL, &k_via[T53]), in_k1 = zone_transfer_acl_allows_in_view(&cfg, z, view, IN, "k1", &k_via[T53]),
                               out_k1 = zone_transfer_acl_allows_in_view(&cfg, z, view, OUT, "k1", &k_via[T53]);
                    CHECK(in == (o == 3 || db) && in_k1 && out_k1 == (o == 0 || o == 2));
                }
                free_zone_config(merged);
                zone_ext_shared_unref(sh);
                free_server_config_fields(&cfg);
            }
        }
    }
    /* transfer-acl-match and update-acl-match of the zone go with the list of the stub, but `any` not with one that has a negated key: the key that it refuses is refused.  (`all` finds no key that it takes) */
    for (int m = 0; m < 3; m++) {
        static const char *const match[] = { "", "transfer-acl-match any; update-acl-match any;", "transfer-acl-match all; update-acl-match all;" };
        char txt[2048];
        server_config_t cfg;
        snprintf(txt, sizeof(txt), KEYS "view \"v1\" { match-clients { none; }; zone \"n.test\" { type master; file \"z\"; allow-transfer { none; }; allow-update { none; }; %s }; zone \"o.test\" { type master; file \"z\"; %s }; };"
                 "view \"v2\" { match-clients { any; }; in-view-settings view; zone \"n.test\" { in-view \"v1\"; allow-transfer { !key k1; 192.0.2.0/24; }; allow-update { !key k1; 192.0.2.0/24; }; };"
                 " zone \"o.test\" { in-view \"v1\"; allow-transfer { 192.0.2.0/24; key k1; }; allow-update { 192.0.2.0/24; key k1; }; }; };", match[m], match[m]);
        CHECK(parse_cfg(txt, &cfg));
        for (int u = 0; u < 2; u++) {
            const zone_config_t *const z = config_find_zone_any_view(&cfg, u ? "o.test" : "n.test");
            static const char *const key[] = { NULL, "k1", "k2" };
            for (int k = 0; k < 6; k++) {
                const char *const ip = k < 3 ? IN : OUT;
                const bool in = k < 3, k1 = k % 3 == 1, want = !u ? m < 2 && in && !k1 : m == 2 ? in && k1 : in || k1;
                CHECK(zone_transfer_acl_allows_in_view(&cfg, z, "v2", ip, key[k % 3], &k_via[T53]) == want && zone_update_acl_allows_in_view(&cfg, z, "v2", ip, key[k % 3]) == want);
            }
        }
        free_server_config_fields(&cfg);
    }
    /* a key that the stub refuses is not let in as the tsig-key of the zone, whatever its transfer-acl-match */
    for (int m = 0; m < 3; m++) {
        static const char *const match[] = { "", "transfer-acl-match any;", "transfer-acl-match all;" };
        char txt[2048];
        server_config_t cfg;
        snprintf(txt, sizeof(txt), KEYS "view \"v1\" { match-clients { none; }; zone \"n.test\" { type master; file \"z\"; tsig-key k1; %s }; };"
                 "view \"v2\" { match-clients { any; }; in-view-settings view; zone \"n.test\" { in-view \"v1\"; allow-transfer { !key k1; 192.0.2.0/24; }; }; };", match[m]);
        CHECK(parse_cfg(txt, &cfg));
        const zone_config_t *const z = config_find_zone_any_view(&cfg, "n.test");
        CHECK(!zone_transfer_acl_allows_in_view(&cfg, z, "v2", IN, "k1", &k_via[T53]) && zone_transfer_acl_allows_in_view(&cfg, z, "v2", IN, NULL, &k_via[T53]) == (m == 1));
        free_server_config_fields(&cfg);
    }
    /* `any` of a zone of the database is for the list in its settings, not for that of the stub, and is not sent for it */
    {
        char out[1024], err[200] = "";
        server_config_t cfg;
        CHECK(parse_cfg(KEYS "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { any; }; }; }; view \"v1\" { match-clients { none; }; };"
                        "view \"v2\" { match-clients { any; }; in-view-settings view; zone \"n.test\" { in-view \"v1\"; allow-transfer { !192.0.2.7; 192.0.2.0/24; key k1; }; allow-update { !192.0.2.7; 192.0.2.0/24; key k1; }; }; };", &cfg));
        static const char set[] = "allow-transfer { none; }; transfer-acl-match any; update-acl-match any;";
        zone_ext_shared_t *const sh = db_settings_parse(set, sizeof(set) - 1, err, sizeof(err));
        CHECK(sh != NULL);
        const zone_config_t dz = { .domain = (char *)"n.test.", .type = (char *)"master", .db = ZONE_DB_YES, .ext = sh ? &sh->ext : NULL };
        CHECK(!zone_transfer_acl_allows_in_view(&cfg, &dz, "v2", IN, "k1", &k_via[T53]) && zone_transfer_acl_allows_in_view(&cfg, &dz, "v2", OUT, "k1", &k_via[T53]) && zone_transfer_acl_allows_in_view(&cfg, &dz, "v2", "192.0.2.8", NULL, &k_via[T53]));
        CHECK(!zone_update_acl_allows_in_view(&cfg, &dz, "v2", IN, "k1") && zone_update_acl_allows_in_view(&cfg, &dz, "v2", OUT, "k1") && zone_update_acl_allows_in_view(&cfg, &dz, "v2", "192.0.2.8", NULL));
        CHECK(zone_settings_render_in_view(&cfg, &dz, "v2", false, out, sizeof(out)) > 0 && !strstr(out, "-match any"));
        zone_ext_shared_unref(sh);
        free_server_config_fields(&cfg);
    }
    /* `any` of the zone takes the condition away, and the key is not named then; one that came from the primary goes with its list only */
    for (int m = 0; m < 4; m++) {
        static const char *const own[] = { "", "transfer-acl-match any;", "transfer-acl-match all;", "" };
        char txt[2048], out[1024], err[200] = "";
        server_config_t cfg;
        snprintf(txt, sizeof(txt), KEYS "view \"v1\" { match-clients { none; }; zone \"n.test\" { type slave; masters { 198.51.100.9; }; tsig-key k1; %s }; };"
                 "view \"v2\" { match-clients { any; }; in-view-settings view; zone \"n.test\" { in-view \"v1\"; allow-transfer { 192.0.2.0/24; }; }; };", own[m]);
        CHECK(parse_cfg(txt, &cfg));
        const zone_config_t *z = config_find_zone_any_view(&cfg, "n.test");
        static const char set[] = "allow-transfer { 10.0.0.0/8; key \"k2\"; };\ntransfer-acl-match any;\n" KARIDNS_SETTINGS_WHOLE;
        zone_ext_shared_t *const sh = m == 3 ? db_settings_parse(set, sizeof(set) - 1, err, sizeof(err)) : NULL;
        zone_config_t *const merged = sh ? zone_config_with_received("n.test.", z, &sh->ext, &cfg, err, sizeof(err)) : NULL;
        CHECK(m != 3 || merged);
        if (merged) z = merged;
        CHECK(zone_transfer_acl_allows_in_view(&cfg, z, "v2", IN, NULL, &k_via[T53]) == (m == 1) && zone_transfer_acl_allows_in_view(&cfg, z, "v2", IN, "k1", &k_via[T53]) &&
              zone_transfer_acl_allows_in_view(&cfg, z, "v2", IN, "k2", &k_via[T53]) == (m == 1) && !zone_transfer_acl_allows_in_view(&cfg, z, "v2", OUT, "k1", &k_via[T53]));
        CHECK(m != 3 || zone_transfer_acl_allows_in_view(&cfg, z, "v1", OUT, "k2", &k_via[T53]));
        CHECK(zone_settings_render_in_view(&cfg, z, "v2", false, out, sizeof(out)) > 0 && (strstr(out, "k1") != NULL) == (m != 1) && (strstr(out, "-match any") != NULL) == (m == 1));
        free_zone_config(merged);
        zone_ext_shared_unref(sh);
        free_server_config_fields(&cfg);
    }
    /* a stub over TLS needs a key or a ca-file; the zone's tsig-key is one where it is asked for */
    for (int m = 0; m < 3; m++) {
        static const char *const own[] = { "", "tsig-key k1; transfer-acl-match any;", "tsig-key k1;" };
        char txt[2048];
        snprintf(txt, sizeof(txt), KEYS "tls t { cert-file \"c\"; key-file \"k\"; }; options { listen-on tls t { any; }; }; view \"v1\" { match-clients { none; }; zone \"n.test\" { type master; file \"z\"; %s }; };"
                 "view \"v2\" { match-clients { any; }; in-view-settings view; zone \"n.test\" { in-view \"v1\"; allow-transfer transport tls { any; }; }; };", own[m]);
        CHECK(rejects(txt) == (m < 2));
    }
}

/* A client certificate counts by the configuration in force: the listener that the connection came by, its ca-file, and the reload that this ca-file is from */
#define T(name, ca) "tls " name " { cert-file \"c\"; key-file \"k\"; " ca " }; "
#define L(port, name) "listen-on port " port " tls " name " { any; }; "
static void test_client_cert(void) {
    printf("[TEST] client certificates: which one counts after which reloads\n");
    /* the listeners: 853, 854; a reload each; and what ca_since is then for both (-1: no such listener) */
    static const struct { const char *text; int64_t since[2]; } step[] = {
        { T("a", "ca-file \"x\";") T("b", "") "options { " L("853", "a") L("854", "b") "};", { 0, 0 } },
        { T("a", "ca-file \"x\";") T("b", "") "options { " L("854", "b") L("853", "a") "};", { 0, 0 } },      /* 1: nothing new */
        { T("a", "ca-file \"x\";") T("b", "") "options { " L("853", "a") L("854", "a") "};", { 0, 2 } },      /* 2: 854 has one now */
        { T("c", "ca-file \"x\";") T("b", "") "options { " L("853", "c") L("854", "c") "};", { 0, 2 } },      /* 3: another statement with the same file */
        { T("a", "ca-file \"x\";") T("b", "ca-file \"y\";") "options { " L("853", "b") L("854", "a") "};", { 4, 2 } },      /* 4: another file */
        { T("a", "ca-file \"x\";") T("b", "") "options { " L("853", "b") "};", { 0, -1 } },                /* 5: none any more; no listener any more */
        { T("a", "ca-file \"x\";") T("b", "ca-file \"y\";") "options { " L("853", "b") L("854", "a") "};", { 6, 6 } },      /* 6: as in 4, and yet new */
    };
    static const bool has_ca[][2] = { { true, false }, { true, false }, { true, true }, { true, true }, { true, true }, { false, false }, { true, true } };
    const listen_addr_t at[2] = { { .family = AF_INET, .port = 853 }, { .family = AF_INET, .port = 854 } }, other = { .family = AF_INET6, .port = 853 };
    server_config_t cfg[2];
    for (uint32_t n = 0; n < sizeof(step) / sizeof(step[0]); n++) {
        server_config_t *const c = &cfg[n % 2], *const was = n ? &cfg[(n + 1) % 2] : NULL;
        if (!parse_cfg(step[n].text, c)) {
            CHECK(!"the step parses");
            return;
        }
        if (n > 0) tls_ca_since(c, was, n);
        for (int l = 0; l < 2; l++) {
            int64_t since = -1;
            for (int i = 0; i < c->tls_listen_count; i++)
                if (listen_addr_same(&c->tls_listen[i].a, &at[l])) since = c->tls_listen[i].ca_since;
            if (since != step[n].since[l]) printf("  reload %u, listener %d: %lld\n", n, l, (long long)since);
            CHECK(since == step[n].since[l]);
            for (uint32_t set = 0; set < 9; set++) {
                const bool counts = has_ca[n][l] && (int64_t)set >= step[n].since[l];
                CHECK(xfr_cert_counts(c, &(xfr_cert_t){ true, set, &at[l] }) == counts && !xfr_cert_counts(c, &(xfr_cert_t){ false, set, &at[l] }));
            }
        }
        CHECK(!xfr_cert_counts(c, &(xfr_cert_t){ true, 9, &other }) && !xfr_cert_counts(c, &(xfr_cert_t){ true, 9, NULL }) && !xfr_cert_counts(NULL, &(xfr_cert_t){ true, 9, &at[0] }));
        if (was) free_server_config_fields(was);
    }
    /* the number goes on behind 2^32 */
    server_config_t *const c = &cfg[(sizeof(step) / sizeof(step[0]) - 1) % 2];
    for (int i = 0; i < c->tls_listen_count; i++) c->tls_listen[i].ca_since = 0xfffffffeu;
    CHECK(xfr_cert_counts(c, &(xfr_cert_t){ true, 1, &at[0] }) && !xfr_cert_counts(c, &(xfr_cert_t){ true, 0xfffffffdu, &at[0] }));
    free_server_config_fields(c);
}
#undef T
#undef L

#define ZONE(st) "zone \"z.test\" { type master; file \"z\"; " st " };"
static void test_transfer_front_errors(void) {
    printf("[TEST] allow-transfer port and transport: errors, listeners\n");
    static const char *const bad[] = {
        ZONE("allow-transfer port { any; };"), ZONE("allow-transfer port x { any; };"), ZONE("allow-transfer port 53x { any; };"), ZONE("allow-transfer port -1 { any; };"), ZONE("allow-transfer port +1 { any; };"), ZONE("allow-transfer port \"\" { any; };"),
        ZONE("allow-transfer port 65536 { any; };"), ZONE("allow-transfer port ; { any; };"),
        ZONE("allow-transfer transport { any; };"), ZONE("allow-transfer transport udp { any; };"), ZONE("allow-transfer transport t { any; };"),
        ZONE("allow-transfer transport tcp port 53 { any; };"), ZONE("allow-transfer port 53 port 54 { any; };"), ZONE("allow-transfer transport tcp transport tls { any; };"),
        ZONE("allow-transfer port 53;"), ZONE("allow-transfer transport tcp any;"),
        ZONE("allow-update port 53 { any; };"), ZONE("allow-query transport tcp { any; };"), "options { allow-notify port 53 { any; }; };", "acl a port 53 { any; };",
        "options { blackhole port 53 { any; }; };", "options { rate-limit { exempt-clients transport tcp { any; }; }; };",
        /* transport tls and nothing that shows who the client is (RFC 9103 7.5) */
        ZONE("allow-transfer transport tls { any; };"), ZONE("allow-transfer port 853 transport tls { 192.0.2.1; };"), ZONE("allow-transfer transport tls { !192.0.2.0/24; !10.0.0.0/8; 0.0.0.0/0; };"),
        KEYS ZONE("allow-transfer transport tls { !key k1; any; };"),
        "options { allow-transfer transport tls { any; }; }; zone \"z.test\" { type master; file \"z\"; };",
        "view \"v\" { match-clients { any; }; allow-transfer transport tls { any; }; zone \"z.test\" { type slave; file \"z\"; masters { 192.0.2.1; }; }; };",
        "view \"a\" { match-clients { none; }; zone \"z.test\" { type master; file \"z\"; }; }; view \"b\" { match-clients { any; }; in-view-settings view; zone \"z.test\" { in-view \"a\"; allow-transfer transport tls { any; }; }; };",
        /* ... a ca-file, but of a listener on another port */
        LISTEN "};" ZONE("allow-transfer port 855 transport tls { any; };"),
        "tls t { cert-file \"c\"; key-file \"k\"; }; options { listen-on tls t { 127.0.0.1; }; };" ZONE("allow-transfer transport tls { any; };"),
        /* ... or one that listens nowhere */
        "tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; }; options { listen-on-v6 tls t { none; }; };" ZONE("allow-transfer transport tls { any; };"),
        "tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; }; options { listen-on tls t { !10.0.0.0/8; }; listen-on tls t { }; };" ZONE("allow-transfer transport tls { any; };"),
        /* written twice in one zone: an error as in options, in a view and in BIND ("'allow-transfer' redefined"); the later one replaced the earlier one without a word */
        ZONE("allow-transfer { none; }; allow-transfer { any; };"), ZONE("allow-transfer { any; }; allow-transfer { any; };"), ZONE("allow-transfer { }; allow-transfer port 53 { any; };"),
        ZONE("allow-transfer transport tls { none; }; notify no; allow-transfer { 192.0.2.1; };"), ZONE("allow-update { none; }; allow-update { 192.0.2.1; };"), ZONE("allow-update { }; allow-update { };"),
        "view \"a\" { match-clients { none; }; zone \"z.test\" { type master; file \"z\"; }; }; view \"b\" { match-clients { any; }; in-view-settings view; zone \"z.test\" { in-view \"a\"; allow-transfer { none; }; allow-transfer { any; }; }; };",
        "options { allow-transfer { none; }; allow-transfer { any; }; };", "view \"v\" { match-clients { any; }; allow-transfer { none; }; allow-transfer { any; }; };",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        const bool r = rejects(bad[i]);
        g_checks++;
        if (!r) g_failed++, printf("  [FAIL] accepted: %s\n", bad[i]);
    }
    static const char *const good[] = {
        KEYS ZONE("allow-transfer transport tls { key k1; };"), KEYS ZONE("allow-transfer transport tls { any; key k1; };"), KEYS ZONE("allow-transfer transport tls { any; }; tsig-key k1;"),
        ZONE("allow-transfer transport tls { none; };"), ZONE("allow-transfer transport tls { };"), ZONE("allow-transfer port 853 { any; };"),
        LISTEN "};" ZONE("allow-transfer transport tls { any; };"), LISTEN "};" ZONE("allow-transfer port 854 transport tls { any; };"),
        "options { allow-transfer transport tls { any; }; }; zone \"z.test\" { type master; file \"z\"; allow-transfer { any; }; };",      /* no zone uses it */
        /* the address of the listener is of no interface of this host: another host, or an interface that comes later */
        "tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; }; options { listen-on tls t { 192.0.2.53; }; };" ZONE("allow-transfer transport tls { any; };"),
        ZONE("allow-transfer { any; }; allow-update { none; };"), "options { allow-transfer { any; }; allow-update { any; }; };" ZONE("allow-transfer { none; }; allow-update { none; };"),
    };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        server_config_t cfg;
        const bool ok = parse_cfg(good[i], &cfg);
        g_checks++;
        if (ok) free_server_config_fields(&cfg);
        else g_failed++, printf("  [FAIL] refused: %s\n", good[i]);
    }

    server_config_t cfg;
    if (parse_cfg("tls a { cert-file \"c\"; key-file \"k\"; protocols { TLSv1.2; }; }; tls b { cert-file \"c\"; key-file \"k\"; ca-file \"x\"; protocols { TLSv1.3; }; };"
                  "options { listen-on port 5353 { any; }; listen-on tls a { any; }; listen-on port 854 tls b { any; }; listen-on-v6 { none; }; listen-on-v6 port 855 tls b { none; }; listen-on port 855 tls b { !any; }; listen-on port 856 tls b { 192.0.2.53; }; };", &cfg)) {
        const struct { xfr_only_t only; int n, ca, t13; } w[] = {
            { { 0, XFR_OVER_ANY }, 4, 2, 2 }, { { 0, XFR_OVER_TCP }, 1, 0, 0 }, { { 0, XFR_OVER_TLS }, 3, 2, 2 }, { { 853, XFR_OVER_TLS }, 1, 0, 0 }, { { 854, XFR_OVER_ANY }, 1, 1, 1 },
            { { 5353, XFR_OVER_TLS }, 0, 0, 0 }, { { 5353, XFR_OVER_TCP }, 1, 0, 0 }, { { 855, XFR_OVER_TLS }, 0, 0, 0 }, { { 856, XFR_OVER_TLS }, 1, 1, 1 },
        };
        for (size_t i = 0; i < sizeof(w) / sizeof(w[0]); i++) {
            const xfr_only_listeners_t n = xfr_only_listeners(&cfg, &w[i].only);
            CHECK(n.listeners == w[i].n && n.with_ca == w[i].ca && n.with_tls13 == w[i].t13);
        }
        /* the local port: of the address; over UDP it can be missing, and then it is that of the listeners if they have one only */
        struct sockaddr_in s4 = { .sin_family = AF_INET, .sin_port = htons(54) };
        struct sockaddr_in6 s6 = { .sin6_family = AF_INET6, .sin6_port = htons(55) };
        CHECK(xfr_local_port(&cfg, &s4, false) == 54 && xfr_local_port(&cfg, &s6, true) == 55 && xfr_local_port(&cfg, NULL, false) == 0);
        s4.sin_port = 0;
        CHECK(xfr_local_port(&cfg, &s4, false) == 0 && xfr_local_port(&cfg, &s4, true) == 5353 && xfr_local_port(&cfg, NULL, true) == 5353 && xfr_local_port(NULL, &s4, true) == 0);
        free_server_config_fields(&cfg);
    } else {
        CHECK(!"listeners parse");
    }
    if (parse_cfg("options { port 54; listen-on port 53 { any; }; bind-address { 192.0.2.53; }; listen-on-v6 { none; }; };", &cfg)) {
        CHECK(xfr_local_port(&cfg, NULL, true) == 0);
        free_server_config_fields(&cfg);
    }
}

int main(void) {
    printf("=== BIND address match list tests ===\n");
    test_first_match();
    test_keys();
    test_nested_and_named();
    test_localhost_localnets();
    test_errors();
    test_inheritance();
    test_database_zones();
    test_flat_none();
    test_none_ends_the_list();
    test_flat_and_refs();
    test_text_paths_agree();
    test_no_address_text();
    test_transfer_port_transport();
    test_refused_key_is_not_listed();
    test_address_and_key();
    test_stub_list();
    test_client_cert();
    test_transfer_front_errors();
    printf("[*] %d checks, %d failed\n", g_checks, g_failed);
    if (g_failed) {
        printf("=== BIND address match list tests FAILED ===\n");
        return 1;
    }
    printf("=== All BIND address match list tests PASSED ===\n");
    return 0;
}
