/*
 * test_config_directives.c - table-driven tests for named.conf directive parsing.
 *
 * Coverage gap this closes (dns_config_parser.c): the options{} / zone{} / key{} / control-channel{} /
 * logging{} / dnstap{} directive handlers, the ecs-tags / location-tags blocks, ACL negation, and the
 * post-parse semantic validation had almost no direct tests; only the paths the integration
 * scripts happened to touch were executed.
 *
 * Expectations come from the documented semantics of each directive (BIND 9 named.conf syntax where
 * one exists, README.md for the KariDNS extensions) and from independent computations (e.g. the
 * base64 secret is decoded with Python, not with KariDNS), never from running the parser and pasting
 * its output. Every rejection case is a genuinely malformed input.
 *
 * A failing parse frees the partially built configuration itself (parse_named_conf_ext), so
 * expect_reject() must not free again; parse_ok() configs are released with
 * free_server_config_fields().
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <syslog.h>
#include <grp.h>
#include <stdatomic.h>

#include "dns_config_parser.h"
#include "test_zext.h"
#include "dns_utils.h"
#include "dns_log.h"
#undef syslog
#include "dns_tsig_acl.h"
#include "dns_update_apply.h"
#include "dns_zone_parser.h"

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

#define CHECK_MSG(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { g_failed++; printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

#define CHECK_STR(actual, expected) do { \
    g_checks++; \
    const char *a_ = (actual); const char *e_ = (expected); \
    if (!a_ || strcmp(a_, e_) != 0) { \
        g_failed++; \
        printf("  [FAIL] %s:%d: %s == \"%s\" (got \"%s\")\n", __FILE__, __LINE__, #actual, e_, a_ ? a_ : "(null)"); \
    } \
} while (0)

/* The parser reports errors on stderr; keep the test output readable. */
static int parse_quiet(const char *txt, server_config_t *cfg) {
    fflush(stderr);
    int saved = dup(2);
    int nul = open("/dev/null", O_WRONLY);
    if (nul >= 0) { dup2(nul, 2); close(nul); }
    int rc = parse_named_conf(txt, cfg);
    fflush(stderr);
    if (saved >= 0) { dup2(saved, 2); close(saved); }
    return rc;
}

static bool parse_ok(const char *txt, server_config_t *cfg) {
    int rc = parse_quiet(txt, cfg);
    CHECK(rc == 0);
    if (rc != 0) printf("         (config was: %s)\n", txt);
    return rc == 0;
}

/* May the client transfer over plain TCP, port 53?  (the other transports: test_acl_match.c) */
static const xfr_via_t k_tcp = { .transport = XFR_OVER_TCP, .port = 53 };
static bool xfr_tcp(const server_config_t *cfg, const zone_config_t *z, const char *ip, const char *key) { return zone_transfer_acl_allows(cfg, z, ip, key, &k_tcp); }
static bool xfr_tcp_in_view(const server_config_t *cfg, const zone_config_t *z, const char *view, const char *ip, const char *key) {
    return zone_transfer_acl_allows_in_view(cfg, z, view, ip, key, &k_tcp);
}

static void expect_reject(const char *label, const char *txt) {
    server_config_t cfg;
    int rc = parse_quiet(txt, &cfg);
    g_checks++;
    if (rc != -1) {
        g_failed++;
        printf("  [FAIL] should be rejected but parsed (rc=%d): %s\n         %s\n", rc, label, txt);
        if (rc == 0) free_server_config_fields(&cfg);
    }
}
static void expect_debug(const char *label, const char *txt, const char *want);
static void expect_silent(const char *label, const char *txt, server_config_t *cfg);
static bool ok_with(const char *label, const char *txt, const char *want, server_config_t *cfg);

static int parse_capture(const char *txt, server_config_t *cfg, char *msg, size_t msglen);
static void expect_an_error(const char *label, const char *txt, const char *want); /* defined below, with parse_capture() */
static const zone_config_t *zone_in_view(const server_config_t *cfg, const char *view, const char *domain); /* defined below */

static const zone_config_t *first_zone(const server_config_t *cfg) {
    return (cfg->views && cfg->views->zones) ? cfg->views->zones : NULL;
}

#define SECRET_OK "k7e8vW8f0W4v9B+5Y8f0W4v9B+5Y8f0W4v9B+5Y8f0U="  /* decodes to 32 bytes */
#define ZONE_MIN "zone \"example.com\" { type master; file \"example.com.zone\"; };"

/* ------------------------------------------------------------------------ */
static void test_defaults(void) {
    printf("[TEST] defaults of an empty options block...\n");
    server_config_t cfg;
    if (!parse_ok("options { };", &cfg)) return;
    CHECK(cfg.port == 53);
    CHECK(cfg.serve_stale == true);
    CHECK(cfg.send_extended_errors == true);
    CHECK(cfg.tcp_connection_reuse == false);
    CHECK(cfg.tcp_idle_timeout == 10000);
    CHECK(cfg.minimal_responses == false);
    CHECK(cfg.minimal_any == MINIMAL_ANY_HINFO);   /* 0.7: yes (hinfo), as BIND's default yes */
    CHECK(cfg.answer_rrsig_queries == false);
    CHECK(cfg.nocookie_udp_size == 0 && config_nocookie_udp_size(&cfg, NULL) == 4096);
    CHECK(cfg.minimal_any_ttl == 86400);
    CHECK(cfg.query_log_max_qps == 5000);
    CHECK(cfg.query_log_buffer_size == 32768);
    CHECK(cfg.max_mqtypes == 4);
    CHECK(cfg.rfc10029_mqtype_enable == false);
    CHECK(cfg.ecs_enable == false);
    CHECK(cfg.allow_program_zones == false);
    CHECK(cfg.additional_from_auth == ADDITIONAL_AUTH_YES);
    CHECK(cfg.udp_recvbuf_size == 4 * 1024 * 1024);
    CHECK(!cfg.udp_recvbuf_set && !cfg.udp_sndbuf_set);     /* (0.7: the default: a size the kernel does not give is a NOTICE) */
    CHECK(cfg.udp_sndbuf_size == 4 * 1024 * 1024);
    CHECK(cfg.tcp_mss == 0);                /* 0 = leave the OS default alone */
    CHECK(cfg.tcp_window == 0);
    CHECK(cfg.udp_bufsize == 0);            /* 0 = the built-in 1232 */
    CHECK(cfg.any_zone_tcp_opts == false);
    CHECK(cfg.cookie_secret_count == 0);
    CHECK(cfg.dnstap.enabled == false);
    CHECK(cfg.control.enabled == false);
    free_server_config_fields(&cfg);
}

/* ------------------------------------------------------------------------ */
static void test_boolean_directives(void) {
    printf("[TEST] boolean options directives (yes/true/no/false)...\n");
    static const struct { const char *name; size_t off; bool dflt; } dirs[] = {
        { "ecs-enable",           offsetof(server_config_t, ecs_enable),             false },
        { "send-extended-errors", offsetof(server_config_t, send_extended_errors),   true  },
        { "serve-stale",          offsetof(server_config_t, serve_stale),            true  },
        { "rfc10029-mqtype",      offsetof(server_config_t, rfc10029_mqtype_enable), false },
        { "tcp-connection-reuse", offsetof(server_config_t, tcp_connection_reuse),   false },
        { "allow-program-zones",  offsetof(server_config_t, allow_program_zones),    false },
        { "minimal-responses",    offsetof(server_config_t, minimal_responses),      false },
        { "minimal-any",          offsetof(server_config_t, minimal_any),            true  },   /* (0.7: yes, as BIND) */
        { "answer-rrsig-queries", offsetof(server_config_t, answer_rrsig_queries),   false },
    };
    /* D-02: BIND と同じく yes/true/1 と no/false/0、大文字小文字は区別しない */
    static const struct { const char *word; bool value; } words[] = {
        { "yes", true }, { "true", true }, { "no", false }, { "false", false },
        { "YES", true }, { "True", true }, { "1", true }, { "No", false }, { "FALSE", false }, { "0", false },
    };
    char txt[256];
    for (size_t d = 0; d < sizeof(dirs) / sizeof(dirs[0]); d++) {
        for (size_t w = 0; w < sizeof(words) / sizeof(words[0]); w++) {
            snprintf(txt, sizeof(txt), "options { %s %s; };", dirs[d].name, words[w].word);
            server_config_t cfg;
            if (!parse_ok(txt, &cfg)) continue;
            bool got = *(const bool *)((const char *)&cfg + dirs[d].off);
            CHECK(got == words[w].value);
            free_server_config_fields(&cfg);
        }
        /* D-02: any other value is a configuration error (it used to be ignored silently) */
        snprintf(txt, sizeof(txt), "options { %s maybe; };", dirs[d].name);
        expect_reject("boolean option with value 'maybe'", txt);
        snprintf(txt, sizeof(txt), "options { %s 2; };", dirs[d].name);
        expect_reject("boolean option with value '2'", txt);
        /* an unrelated directive must leave the default untouched */
        server_config_t cfg;
        if (parse_ok("options { port 5353; };", &cfg)) {
            CHECK(*(const bool *)((const char *)&cfg + dirs[d].off) == dirs[d].dflt);
            free_server_config_fields(&cfg);
        }
    }
    server_config_t cfg;
    if (parse_ok("options { minimal-responses yes; minimal-any yes; };", &cfg)) {
        CHECK(cfg.minimal_responses == true);
        CHECK(cfg.minimal_any == MINIMAL_ANY_HINFO);
        free_server_config_fields(&cfg);
    }
    /* 0.7: minimal-any yes|no|hinfo|rrset (yes = hinfo); another word is an error */
    static const struct { const char *word; uint8_t style; } styles[] = {
        { "hinfo", MINIMAL_ANY_HINFO }, { "HINFO", MINIMAL_ANY_HINFO }, { "rrset", MINIMAL_ANY_RRSET }, { "RRset", MINIMAL_ANY_RRSET },
        { "yes", MINIMAL_ANY_HINFO }, { "no", MINIMAL_ANY_NO }, { "false", MINIMAL_ANY_NO },
    };
    for (size_t i = 0; i < sizeof(styles) / sizeof(styles[0]); i++) {
        char t[96];
        snprintf(t, sizeof(t), "options { minimal-any %s; };", styles[i].word);
        if (parse_ok(t, &cfg)) {
            CHECK(cfg.minimal_any == styles[i].style);
            free_server_config_fields(&cfg);
        }
    }
    expect_reject("minimal-any with value 'single'", "options { minimal-any single; };");
    expect_reject("minimal-any without a value", "options { minimal-any; };");
    expect_reject("minimal-any without ';'", "options { minimal-any rrset };");
}

/* ------------------------------------------------------------------------ */
static void test_numeric_directives(void) {
    printf("[TEST] numeric options directives: valid values and boundaries...\n");
    server_config_t cfg;

    /* nocookie-udp-size (0.7, BIND 9.20): options and view; below 128 raised to 128, above 4096 kept as 4096; not a number, negative or above
     * INT_MAX: an error */
    if (parse_ok("options { nocookie-udp-size 300; };\n"
                 "view \"a\" { match-clients { 192.0.2.0/24; }; nocookie-udp-size 1000; };\n"
                 "view \"b\" { match-clients { any; }; };", &cfg)) {
        CHECK(cfg.nocookie_udp_size == 300 && cfg.any_view_nocookie);
        CHECK(config_nocookie_udp_size(&cfg, "a") == 1000 && config_nocookie_udp_size(&cfg, "b") == 300 && config_nocookie_udp_size(&cfg, NULL) == 300);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { nocookie-udp-size 10; };", &cfg)) { CHECK(cfg.nocookie_udp_size == 128); free_server_config_fields(&cfg); }
    if (parse_ok("options { nocookie-udp-size 65535; };", &cfg)) { CHECK(cfg.nocookie_udp_size == 4096); free_server_config_fields(&cfg); }
    expect_reject("nocookie-udp-size not a number", "options { nocookie-udp-size big; };");
    expect_reject("nocookie-udp-size negative", "options { nocookie-udp-size -5; };");
    expect_reject("nocookie-udp-size above INT_MAX", "options { nocookie-udp-size 2147483648; };");
    CHECK(config_nocookie_udp_size(NULL, NULL) == 4096);

    if (parse_ok("options { tcp-initial-timeout 1500ms; tcp-idle-timeout 4294967295ms; };", &cfg)) {
        CHECK(cfg.tcp_initial_timeout == 1500);
        CHECK(cfg.tcp_idle_timeout == 4294967295u);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { port 5353; tcp-idle-timeout 0ms; query-log-max-qps 250; "
                 "minimal-any-ttl 300; wire-cache-max-records 12345; };", &cfg)) {
        CHECK(cfg.port == 5353);
        CHECK(cfg.tcp_idle_timeout == 0);
        CHECK(cfg.tcp_initial_timeout == 10000);   /* D-06: default */
        CHECK(cfg.query_log_max_qps == 250);
        CHECK(cfg.minimal_any_ttl == 300);
        CHECK(cfg.wire_cache_max_records == 12345);
        free_server_config_fields(&cfg);
    }

    /* query-log-buffer-size: power of two in [1024, 1048576] */
    static const uint32_t good_sizes[] = { 1024, 2048, 65536, 1048576 };
    for (size_t i = 0; i < sizeof(good_sizes) / sizeof(good_sizes[0]); i++) {
        char txt[128];
        snprintf(txt, sizeof(txt), "options { query-log-buffer-size %u; };", good_sizes[i]);
        if (parse_ok(txt, &cfg)) { CHECK(cfg.query_log_buffer_size == good_sizes[i]); free_server_config_fields(&cfg); }
    }
    static const char *bad_sizes[] = { "1000", "512", "0", "1025", "2097152", "abc", "4096x" };
    for (size_t i = 0; i < sizeof(bad_sizes) / sizeof(bad_sizes[0]); i++) {
        char txt[128];
        snprintf(txt, sizeof(txt), "options { query-log-buffer-size %s; };", bad_sizes[i]);
        expect_reject(bad_sizes[i], txt);
    }

    /* max-mqtypes: above 16 is cut to 16; a negative value or garbage is an error (0.6.2, audit: it was ignored silently) */
    static const struct { const char *in; int expect; } mq[] = {
        { "0", 0 }, { "7", 7 }, { "16", 16 }, { "99", 16 }, { "4294967295", 16 },
    };
    for (size_t i = 0; i < sizeof(mq) / sizeof(mq[0]); i++) {
        char txt[128];
        snprintf(txt, sizeof(txt), "options { max-mqtypes %s; };", mq[i].in);
        if (parse_ok(txt, &cfg)) { CHECK(cfg.max_mqtypes == mq[i].expect); free_server_config_fields(&cfg); }
    }
    expect_reject("max-mqtypes negative", "options { max-mqtypes -3; };");
    expect_reject("max-mqtypes garbage", "options { max-mqtypes abc; };");
    expect_reject("max-mqtypes trailing garbage", "options { max-mqtypes 4x; };");
}

static void test_numeric_directives_invalid(void) {
    printf("[TEST] numeric options directives: malformed values are rejected...\n");
    static const char *cases[] = {
        "options { tcp-idle-timeout -1; };",
        "options { tcp-idle-timeout abc; };",
        "options { tcp-idle-timeout 10s; };",
        "options { tcp-initial-timeout -1; };",
        "options { tcp-initial-timeout 2.5; };",
        "options { tcp-idle-timeout 4294967296; };",
        "options { query-log-max-qps abc; };",
        "options { minimal-any-ttl -1; };",
        "options { minimal-any-ttl 1.5; };",
        "options { wire-cache-max-records -1; };",
        "options { wire-cache-max-records lots; };",
        /* 0.6.2 (audit): values that do not fit in 32 bits were cut; a sign was read as a huge value */
        "options { query-log-max-qps -1; };",
        "options { query-log-max-qps 4294967296; };",
        "options { query-log-buffer-size -1024; };",
        "options { wire-cache-max-records 4294967296; };",
        "options { dnstap { socket \"/var/run/dnstap.sock\"; queue-size 3000000000; }; };",
        "options { dnstap { socket \"/var/run/dnstap.sock\"; queue-size 1048577; }; };",
        "options { dnstap { socket \"/var/run/dnstap.sock\"; queue-size big; }; };",
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) expect_reject(cases[i], cases[i]);
}

static void test_buffer_sizes(void) {
    printf("[TEST] udp-recvbuf-size / udp-sndbuf-size unit suffixes and invalid values...\n");
    static const struct { const char *in; int expect; } t[] = {
        { "65536",  65536 },
        { "512k",   512 * 1024 },
        { "512K",   512 * 1024 },
        { "2m",     2 * 1024 * 1024 },
        { "2M",     2 * 1024 * 1024 },
        { "1g",     1024 * 1024 * 1024 },
        { "2047M",  2047 * 1024 * 1024 },
        { "0",      4 * 1024 * 1024 },      /* 0 is the system's size in BIND: KariDNS keeps its own default */
        { "1000",   4096 },                 /* a non-zero size is held to at least 4096 (BIND CAP_IF_NOT_ZERO), as under udp-receive-buffer */
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        char txt[128];
        server_config_t cfg;
        snprintf(txt, sizeof(txt), "options { udp-recvbuf-size %s; udp-sndbuf-size %s; };", t[i].in, t[i].in);
        if (parse_ok(txt, &cfg)) {
            CHECK(cfg.udp_recvbuf_size == t[i].expect);
            CHECK(cfg.udp_sndbuf_size == t[i].expect);
            free_server_config_fields(&cfg);
        }
    }
    /* a value that is not a size is an error with the place (it used to be ignored and the default kept); the size is an int (SO_RCVBUF) */
    static const char *const bad[] = { "4G", "2048M", "-8k", "junk", "1x", "2147483648", "k" };
    static const char *const names[] = { "udp-recvbuf-size", "udp-sndbuf-size", "udp-receive-buffer", "udp-send-buffer" };
    for (size_t n = 0; n < sizeof(names) / sizeof(names[0]); n++)
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            char txt[160], label[96];
            snprintf(txt, sizeof(txt), "\noptions { %s %s; };", names[n], bad[i]);
            snprintf(label, sizeof(label), "%s %s", names[n], bad[i]);
            expect_an_error(label, txt, "line 2|Invalid");
        }
}

static void test_transport_params(void) {
    printf("[TEST] tcp-mss / tcp-window / udp-bufsize and their zone-* overrides...\n");
    server_config_t cfg;

    /* options{}: plain integers, K/M suffixes on the window only */
    if (parse_ok("options { tcp-mss 1220; tcp-window 256k; udp-bufsize 1400; };", &cfg)) {
        CHECK(cfg.tcp_mss == 1220);
        CHECK(cfg.tcp_window == 256 * 1024);
        CHECK(cfg.udp_bufsize == 1400);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { tcp-window 4M; };", &cfg)) {
        CHECK(cfg.tcp_window == 4 * 1024 * 1024);
        free_server_config_fields(&cfg);
    }
    /* range boundaries are inclusive */
    if (parse_ok("options { tcp-mss 536; tcp-window 4096; udp-bufsize 512; };", &cfg)) {
        CHECK(cfg.tcp_mss == 536);
        CHECK(cfg.tcp_window == 4096);
        CHECK(cfg.udp_bufsize == 512);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { tcp-mss 65495; tcp-window 64M; udp-bufsize 4096; };", &cfg)) {
        CHECK(cfg.tcp_mss == 65495);
        CHECK(cfg.tcp_window == 64 * 1024 * 1024);
        CHECK(cfg.udp_bufsize == 4096);
        free_server_config_fields(&cfg);
    }

    /* zone{} overrides; the global flag tracks whether any zone uses zone-tcp-* */
    if (parse_ok("zone \"a.example\" { type master; file \"a.zone\"; zone-tcp-mss 1200; zone-tcp-window 128k;"
                 " zone-tcp-sndbuf 2M; zone-udp-bufsize 1400; };"
                 "zone \"b.example\" { type master; file \"b.zone\"; };", &cfg)) {
        const zone_config_t *a = first_zone(&cfg);
        const zone_config_t *b = a ? a->next : NULL;
        CHECK(a && zext(a)->zone_tcp_mss == 1200);
        CHECK(a && zext(a)->zone_tcp_window == 128 * 1024);
        CHECK(a && zext(a)->zone_tcp_sndbuf == 2 * 1024 * 1024);
        CHECK(a && zext(a)->zone_udp_bufsize == 1400);
        CHECK(b && zext(b)->zone_tcp_mss == 0 && zext(b)->zone_tcp_window == 0 && zext(b)->zone_tcp_sndbuf == 0);
        CHECK(b && zext(b)->zone_udp_bufsize == 0);
        CHECK(cfg.any_zone_tcp_opts == true);
        free_server_config_fields(&cfg);
    }
    /* zone-udp-bufsize alone does not touch the TCP path */
    if (parse_ok("zone \"a.example\" { type master; file \"a.zone\"; zone-udp-bufsize 1232; };", &cfg)) {
        CHECK(cfg.any_zone_tcp_opts == false);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"a.example\" { type master; file \"a.zone\"; zone-tcp-sndbuf 1m; };", &cfg)) {
        CHECK(cfg.any_zone_tcp_opts == true);
        free_server_config_fields(&cfg);
    }

    /* out-of-range and malformed values are rejected, never silently clamped */
    expect_reject("tcp-mss below RFC 1122 default", "options { tcp-mss 535; };");
    expect_reject("tcp-mss above 65535-40", "options { tcp-mss 65496; };");
    expect_reject("tcp-mss with suffix", "options { tcp-mss 1k; };");
    expect_reject("tcp-mss negative", "options { tcp-mss -1220; };");
    expect_reject("tcp-mss trailing junk", "options { tcp-mss 1220x; };");
    expect_reject("tcp-window below 4K", "options { tcp-window 4095; };");
    expect_reject("tcp-window above 64M", "options { tcp-window 65M; };");
    expect_reject("tcp-window G suffix", "options { tcp-window 1G; };");
    expect_reject("tcp-window junk", "options { tcp-window big; };");
    expect_reject("tcp-window huge overflow", "options { tcp-window 99999999999999999999M; };");
    expect_reject("udp-bufsize below 512", "options { udp-bufsize 511; };");
    expect_reject("udp-bufsize above 4096", "options { udp-bufsize 4097; };");
    expect_reject("tcp-mss missing semicolon", "options { tcp-mss 1220 };");
    expect_reject("zone-tcp-mss out of range",
                  "zone \"a.example\" { type master; file \"a.zone\"; zone-tcp-mss 100; };");
    expect_reject("zone-tcp-window out of range",
                  "zone \"a.example\" { type master; file \"a.zone\"; zone-tcp-window 1k; };");
    expect_reject("zone-tcp-sndbuf junk",
                  "zone \"a.example\" { type master; file \"a.zone\"; zone-tcp-sndbuf 2MB; };");
    expect_reject("zone-udp-bufsize out of range",
                  "zone \"a.example\" { type master; file \"a.zone\"; zone-udp-bufsize 8192; };");
}

static void test_additional_from_auth(void) {
    printf("[TEST] additional-from-auth at options and zone level...\n");
    static const struct { const char *word; additional_from_auth_t expect; } t[] = {
        { "yes", ADDITIONAL_AUTH_YES },        { "true", ADDITIONAL_AUTH_YES },
        { "in-domain", ADDITIONAL_AUTH_IN_DOMAIN }, { "in-zone", ADDITIONAL_AUTH_IN_DOMAIN },
        { "no", ADDITIONAL_AUTH_NO },          { "false", ADDITIONAL_AUTH_NO },
        { "YES", ADDITIONAL_AUTH_YES },        { "0", ADDITIONAL_AUTH_NO },
        { "In-Domain", ADDITIONAL_AUTH_IN_DOMAIN },
    };
    /* D-02: an unknown value is a configuration error (it used to fall back to yes with a warning) */
    expect_reject("options additional-from-auth bogus", "options { additional-from-auth bogus; };");
    expect_reject("zone additional-from-auth bogus",
                  "zone \"example.com\" { type master; file \"z\"; additional-from-auth bogus; };");
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        char txt[256];
        server_config_t cfg;
        snprintf(txt, sizeof(txt), "options { additional-from-auth %s; };", t[i].word);
        if (parse_ok(txt, &cfg)) { CHECK(cfg.additional_from_auth == t[i].expect); free_server_config_fields(&cfg); }

        snprintf(txt, sizeof(txt),
                 "zone \"example.com\" { type master; file \"z\"; additional-from-auth %s; };", t[i].word);
        if (parse_ok(txt, &cfg)) {
            const zone_config_t *z = first_zone(&cfg);
            CHECK(z != NULL);
            if (z) {
                CHECK(zext(z)->additional_from_auth_specified == true);
                CHECK(zext(z)->additional_from_auth == t[i].expect);
            }
            free_server_config_fields(&cfg);
        }
    }
    server_config_t cfg;
    if (parse_ok("zone \"example.com\" { type master; file \"z\"; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->additional_from_auth_specified == false);
        free_server_config_fields(&cfg);
    }
}

/* 0.7: options { router-threads; worker-threads; }: 1..8 and 1..128, unset = 0 (automatic), a second statement replaces the first */
static void test_thread_options(void) {
    printf("[TEST] options router-threads / worker-threads...\n");
    server_config_t cfg;
    if (parse_ok("options { };", &cfg)) {
        CHECK(cfg.router_threads == 0 && cfg.worker_threads == 0);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { router-threads 3; worker-threads 17; };", &cfg)) {
        CHECK(cfg.router_threads == 3 && cfg.worker_threads == 17);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { router-threads 1; worker-threads 128; };", &cfg)) {
        CHECK(cfg.router_threads == 1 && cfg.worker_threads == 128);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { router-threads 8; };", &cfg)) {   /* each is read on its own; 8 is the most (B3 phase 1: it was 4) */
        CHECK(cfg.router_threads == 8 && cfg.worker_threads == 0);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { worker-threads 5; worker-threads 6; router-threads 2; router-threads 1; };", &cfg)) {   /* the last one wins */
        CHECK(cfg.router_threads == 1 && cfg.worker_threads == 6);
        free_server_config_fields(&cfg);
    }
    static const char *const bad[] = { "0", "129", "-1", "junk", "2x", "4294967297", "1.5" };
    static const char *const names[] = { "router-threads", "worker-threads" };
    for (size_t n = 0; n < 2; n++)
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            char txt[160], label[96];
            snprintf(txt, sizeof(txt), "\noptions { %s %s; };", names[n], bad[i]);
            snprintf(label, sizeof(label), "%s %s", names[n], bad[i]);
            expect_an_error(label, txt, "line 2|Invalid");
        }
    expect_reject("router-threads without a value", "options { router-threads; };");
    expect_reject("worker-threads without a semicolon", "options { worker-threads 2 };");
    expect_an_error("router-threads 9 names the range", "options { router-threads 9; };", "expected 1..8");
    expect_an_error("worker-threads 129 names the range", "options { worker-threads 129; };", "expected 1..128");

    /* 0.7 B3 phase 2: udp-receive backend | frontend (restart-only); not written = backend; any letter case; the last statement wins */
    if (parse_ok("options { };", &cfg)) {
        CHECK(cfg.udp_receive == UDP_RECEIVE_BACKEND);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { udp-receive frontend; };", &cfg)) {
        CHECK(cfg.udp_receive == UDP_RECEIVE_FRONTEND);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { udp-receive frontend; udp-receive Backend; router-threads 2; };", &cfg)) {
        CHECK(cfg.udp_receive == UDP_RECEIVE_BACKEND && cfg.router_threads == 2);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { udp-receive FRONTEND; };", &cfg)) {
        CHECK(cfg.udp_receive == UDP_RECEIVE_FRONTEND);
        free_server_config_fields(&cfg);
    }
    expect_an_error("udp-receive with another word", "\noptions { udp-receive routers; };", "line 2|udp-receive: invalid value 'routers'|backend or frontend");
    expect_an_error("udp-receive without a value", "options { udp-receive; };", "udp-receive: a value is required");
    expect_an_error("udp-receive without a semicolon", "options { udp-receive backend };", "udp-receive: missing ';'");
    expect_an_error("udp-receive with a number", "options { udp-receive 1; };", "udp-receive: invalid value '1'");

    /* 0.8 A4: restart-on-crash (restart-only); not written = no; the last statement wins */
    if (parse_ok("options { };", &cfg)) {
        CHECK(!cfg.restart_on_crash);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { restart-on-crash yes; };", &cfg)) {
        CHECK(cfg.restart_on_crash);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { restart-on-crash yes; restart-on-crash no; };", &cfg)) {
        CHECK(!cfg.restart_on_crash);
        free_server_config_fields(&cfg);
    }
    expect_an_error("restart-on-crash with another word", "options { restart-on-crash always; };", "restart-on-crash|always|yes or no");
    expect_an_error("restart-on-crash without a value", "options { restart-on-crash; };", "restart-on-crash");
    expect_an_error("restart-on-crash without a semicolon", "options { restart-on-crash yes };", "restart-on-crash");

    /* 0.7 W6: not-ready-answer drop | servfail (reloadable); not written = drop; any letter case; the last statement wins */
    if (parse_ok("options { };", &cfg)) {
        CHECK(cfg.not_ready_answer == NOT_READY_DROP);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { not-ready-answer servfail; };", &cfg)) {
        CHECK(cfg.not_ready_answer == NOT_READY_SERVFAIL);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { not-ready-answer SERVFAIL; not-ready-answer Drop; };", &cfg)) {
        CHECK(cfg.not_ready_answer == NOT_READY_DROP);
        free_server_config_fields(&cfg);
    }
    expect_an_error("not-ready-answer with another word", "\n\noptions { not-ready-answer refused; };", "line 3|not-ready-answer: invalid value 'refused'|drop or servfail");
    expect_an_error("not-ready-answer without a value", "options { not-ready-answer; };", "not-ready-answer: a value is required");
    expect_an_error("not-ready-answer without a semicolon", "options { not-ready-answer drop };", "not-ready-answer: missing ';'");
}

static void test_options_syntax_errors(void) {
    printf("[TEST] options directives: missing value / missing semicolon are rejected...\n");
    static const char *names[] = {
        "ecs-enable", "send-extended-errors", "serve-stale", "rfc10029-mqtype", "tcp-connection-reuse",
        "allow-program-zones", "max-mqtypes", "tcp-idle-timeout", "query-log-max-qps",
        "query-log-buffer-size", "minimal-any-ttl", "wire-cache-max-records", "udp-recvbuf-size",
        "udp-sndbuf-size", "additional-from-auth",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        char txt[160];
        /* value present, terminating ';' missing */
        snprintf(txt, sizeof(txt), "options { %s 1024 };", names[i]);
        expect_reject(txt, txt);
        /* value missing entirely */
        snprintf(txt, sizeof(txt), "options { %s; };", names[i]);
        expect_reject(txt, txt);
    }
}

/* ------------------------------------------------------------------------ */
static void test_ecs_and_location_tags(void) {
    printf("[TEST] ecs-tags / location-tags at options and zone level...\n");
    static const char *tags =
        "{ tag \"eu-tier\" { 198.51.100.0/24; 2001:db8::/32; }; tag \"us-tier\" { 203.0.113.0/24; }; "
        "tag \"empty\" { }; };";
    char txt[1024];
    server_config_t cfg;

    snprintf(txt, sizeof(txt), "options { ecs-enable yes; ecs-tags %s location-tags %s };", tags, tags);
    if (parse_ok(txt, &cfg)) {
        CHECK(cfg.ecs_enable == true);
        CHECK(cfg.ecs_tag_count == 3);
        CHECK(cfg.location_tag_count == 3);
        if (cfg.ecs_tag_count == 3) {
            CHECK_STR(cfg.ecs_tags[0].tag, "eu-tier");
            CHECK(cfg.ecs_tags[0].cidr_count == 2);
            if (cfg.ecs_tags[0].cidr_count == 2) {
                CHECK_STR(cfg.ecs_tags[0].cidrs[0].cidr, "198.51.100.0/24");
                CHECK_STR(cfg.ecs_tags[0].cidrs[1].cidr, "2001:db8::/32");
            }
            CHECK_STR(cfg.ecs_tags[1].tag, "us-tier");
            CHECK(cfg.ecs_tags[1].cidr_count == 1);
            CHECK_STR(cfg.ecs_tags[2].tag, "empty");
            CHECK(cfg.ecs_tags[2].cidr_count == 0);
        }
        if (cfg.location_tag_count == 3) CHECK_STR(cfg.location_tags[1].tag, "us-tier");
        free_server_config_fields(&cfg);
    }

    snprintf(txt, sizeof(txt),
             "zone \"example.com\" { type master; file \"z\"; ecs-tags %s location-tags %s };", tags, tags);
    if (parse_ok(txt, &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z != NULL);
        if (z) {
            CHECK(zext(z)->ecs_tag_count == 3);
            CHECK(zext(z)->location_tag_count == 3);
            if (zext(z)->ecs_tag_count == 3) CHECK_STR(zext(z)->ecs_tags[0].tag, "eu-tier");
            if (zext(z)->location_tag_count == 3) CHECK(zext(z)->location_tags[0].cidr_count == 2);
        }
        free_server_config_fields(&cfg);
    }

    /* malformed blocks, both scopes */
    static const char *bad_blocks[] = {
        "ecs-tags \"x\";",                                   /* '{' expected              */
        "ecs-tags { foo \"x\" { }; };",                      /* only 'tag' is allowed     */
        "ecs-tags { tag { }; };",                            /* tag name missing          */
        "ecs-tags { tag \"x\" 10.0.0.0/8; };",               /* '{' expected after name   */
        "ecs-tags { tag \"x\" { 10.0.0.0/8 }; };",           /* ';' after CIDR missing    */
        "ecs-tags { tag \"x\" { { }; }; };",                 /* CIDR must be a string     */
        "ecs-tags { tag \"x\" { 10.0.0.0/8; } };",           /* ';' after tag block       */
        "ecs-tags { tag \"x\" { 10.0.0.0/8; }; }",           /* ';' after ecs-tags block  */
        "location-tags \"x\";",
        "location-tags { tag \"x\" { 10.0.0.0/8; } };",
    };
    for (size_t i = 0; i < sizeof(bad_blocks) / sizeof(bad_blocks[0]); i++) {
        snprintf(txt, sizeof(txt), "options { %s };", bad_blocks[i]);
        expect_reject(txt, txt);
        snprintf(txt, sizeof(txt), "zone \"example.com\" { type master; file \"z\"; %s };", bad_blocks[i]);
        expect_reject(txt, txt);
    }
}

static void test_ecs_trusted_resolvers(void) {
    printf("[TEST] ecs-trusted-resolvers at options and zone level...\n");
    server_config_t cfg;
    if (parse_ok("options { ecs-trusted-resolvers { 192.0.2.53; 2001:db8::53; }; };", &cfg)) {
        CHECK(cfg.ecs_trusted_resolvers_count == 2);
        CHECK(cfg.ecs_trusted_resolvers_parsed != NULL);
        if (cfg.ecs_trusted_resolvers_count == 2) {
            CHECK_STR(cfg.ecs_trusted_resolvers[0], "192.0.2.53");
            CHECK_STR(cfg.ecs_trusted_resolvers[1], "2001:db8::53");
        }
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"example.com\" { type master; file \"z\"; ecs-trusted-resolvers { 10.0.0.0/8; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->ecs_trusted_resolvers_count == 1);
        CHECK(z && zext(z)->ecs_trusted_resolvers_parsed != NULL);
        free_server_config_fields(&cfg);
    }
    expect_reject("options: '{' missing", "options { ecs-trusted-resolvers 192.0.2.1; };");
    expect_reject("options: list unterminated", "options { ecs-trusted-resolvers { 192.0.2.1; ");
    expect_reject("zone: '{' missing",
                  "zone \"example.com\" { type master; file \"z\"; ecs-trusted-resolvers 192.0.2.1; };");
}

/* ------------------------------------------------------------------------ */
/* options { database { } } and the view database options (beta design 7.1, B4a) */
static void test_database_block(void) {
    printf("[TEST] database block and view database options...\n");
    server_config_t cfg;
    if (parse_ok("options { };" ZONE_MIN, &cfg)) {
        CHECK(cfg.database.enabled == false);
        free_server_config_fields(&cfg);
    }

    /* every option with a non-default value */
    static const char *full =
        "options { database { driver sqlite3; database-file \"/var/db/z.sqlite3\"; loader-user \"karidns-db\"; "
        "loader-group \"karidns-db\"; loader-path \"/usr/local/libexec/karidns-dbloader\"; "
        "acl-ceiling { 192.0.2.0/24; }; auto-reload yes; poll-interval 5; coalesce 250; default-ttl 600; "
        "bulk-threshold 40; max-zone-records 5000; max-zone-bytes 64M; db-reload-timeout 45; ingest-threads 4; "
        "loader-threads 8; park-max 2048; park-timeout 800; memory-limit 3g; fetch-rate 500; fetch-concurrency 40; transfer-fetch-timeout 2500; server-id \"ns1\"; alias-resolver { 192.0.2.53; 2001:db8::53; }; }; };";
    if (parse_ok(full, &cfg)) {
        const database_config_t *d = &cfg.database;
        CHECK(d->enabled);
        CHECK_STR(d->driver, "sqlite3");
        CHECK_STR(d->database_file, "/var/db/z.sqlite3");
        CHECK_STR(d->loader_user, "karidns-db");
        CHECK_STR(d->loader_group, "karidns-db");
        CHECK_STR(db_loader_path(&cfg), "/usr/local/libexec/karidns-dbloader");
        CHECK(d->acl_ceiling_count == 1 && d->acl_ceiling_parsed != NULL);
        CHECK(d->auto_reload && d->poll_interval == 5 && d->coalesce_ms == 250 && d->default_ttl == 600);
        CHECK(d->bulk_threshold == 40 && d->max_zone_records == 5000 && d->max_zone_bytes == 64ull << 20);
        CHECK(d->db_reload_timeout == 45 && d->ingest_threads == 4 && d->loader_threads == 8);
        CHECK(d->park_max == 2048 && d->park_timeout_ms == 800);                      /* D1a milestone 2 */
        CHECK(d->memory_limit == 3ull << 30);                                         /* D1a step 5 */
        CHECK(d->fetch_rate == 500);                                                  /* D1a: fetch-rate */
        CHECK(d->fetch_concurrency == 40);                                            /* D1a: fetch-concurrency */
        CHECK(d->transfer_fetch_timeout_ms == 2500);                                  /* D1a step 7: transfer-fetch-timeout */
        CHECK_STR(d->server_id, "ns1");
        CHECK(d->alias_resolver_count == 2);
        free_server_config_fields(&cfg);
    }
    /* 0.7 fix 8: store-hot-list */
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; store-hot-list no; store-threads 32; }; };", &cfg)) {
        CHECK(!cfg.database.store_hot_list && cfg.database.store_threads == 32);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; store-hot-list yes; }; };", &cfg)) {
        CHECK(cfg.database.store_hot_list);
        free_server_config_fields(&cfg);
    }
    expect_reject("store-hot-list maybe", "options { database { driver sqlite3; database-file \"/x.db\"; store-hot-list maybe; }; };");
    /* 0.7 attach-align: store-align */
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; store-align no; }; };", &cfg)) {
        CHECK(!cfg.database.store_align);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; store-align yes; }; };", &cfg)) {
        CHECK(cfg.database.store_align);
        free_server_config_fields(&cfg);
    }
    expect_reject("store-align maybe", "options { database { driver sqlite3; database-file \"/x.db\"; store-align maybe; }; };");
    expect_reject("store-threads 33", "options { database { driver sqlite3; database-file \"/x.db\"; store-threads 33; }; };");
    /* defaults */
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; }; };", &cfg)) {
        const database_config_t *d = &cfg.database;
        CHECK(!d->auto_reload && d->poll_interval == 2 && d->coalesce_ms == 1000 && d->default_ttl == 3600);
        CHECK(d->signer_wait);                                                        /* 0.6.0 item C: signer-wait defaults to yes */
        CHECK(d->bulk_threshold == 25 && d->max_zone_records == 10000000ull && d->max_zone_bytes == 1ull << 30);
        CHECK(d->db_reload_timeout == 30 && d->ingest_threads == 1 && d->loader_threads == 1);
        CHECK(d->park_max == 0 && d->park_timeout_ms == 0);                          /* (0: the worker's defaults, 16384 and 800 ms) */
        CHECK(d->store_hot_list && d->store_threads == 0);                           /* 0.7: hot.list is on by default; 0: the default number of store threads (8) */
        CHECK(d->store_align);                                                        /* (0.7 attach-align: on by default) */
        CHECK(KARIDNS_DB_STORE_THREADS_DEFAULT == 8 && KARIDNS_DB_STORE_THREADS_MAX == 32);
        CHECK(d->memory_limit == 0 && !d->memory_limit_unlimited);                    /* (0.7.x: not written = the default from the RAM, db_ingest_memory_limit()) */
        CHECK(d->fetch_rate == 0);                                                    /* (0.7 P-A: 0 is the default, unlimited) */
        CHECK(d->transfer_fetch_timeout_ms == 0);                                     /* (0: the default, 10 seconds) */
        CHECK_STR(db_loader_path(&cfg), KARIDNS_DB_DEFAULT_LOADER_PATH);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; signer-wait no; }; };", &cfg)) {
        CHECK(!cfg.database.signer_wait);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; signer-wait yes; }; };", &cfg)) {
        CHECK(cfg.database.signer_wait);
        free_server_config_fields(&cfg);
    }
#define DBP "options { database { driver sqlite3; database-file \"/x\"; "
    expect_reject("signer-wait maybe", DBP "signer-wait maybe; }; };");
    /* ranges */
    expect_reject("poll-interval 0", DBP "poll-interval 0; }; };");
    expect_reject("poll-interval 61", DBP "poll-interval 61; }; };");
    expect_reject("coalesce 10001", DBP "coalesce 10001; }; };");
    expect_reject("default-ttl 0", DBP "default-ttl 0; }; };");
    expect_reject("bulk-threshold 101", DBP "bulk-threshold 101; }; };");
    expect_reject("ingest-threads 17", DBP "ingest-threads 17; }; };");
    expect_reject("loader-threads 0", DBP "loader-threads 0; }; };");
    expect_reject("park-max 0", DBP "park-max 0; }; };");
    expect_reject("park-max 65537", DBP "park-max 65537; }; };");
    expect_reject("park-timeout 9", DBP "park-timeout 9; }; };");
    expect_reject("park-timeout 60001", DBP "park-timeout 60001; }; };");
    expect_reject("memory-limit 0", DBP "memory-limit 0; }; };");
    expect_reject("memory-limit 512k", DBP "memory-limit 512k; }; };");
    expect_reject("memory-limit 2t", DBP "memory-limit 2t; }; };");
    expect_reject("memory-limit abc", DBP "memory-limit abc; }; };");
    /* 0.7.x: `unlimited` keeps every zone in memory (what an unset memory-limit was before); a later number replaces it */
    if (parse_ok(DBP "memory-limit unlimited; }; };", &cfg)) {
        CHECK(cfg.database.memory_limit == 0 && cfg.database.memory_limit_unlimited);
        free_server_config_fields(&cfg);
    }
    if (parse_ok(DBP "memory-limit UNLIMITED; memory-limit 64m; }; };", &cfg)) {
        CHECK(cfg.database.memory_limit == 64ull << 20 && !cfg.database.memory_limit_unlimited);
        free_server_config_fields(&cfg);
    }
    expect_reject("memory-limit unlimit", DBP "memory-limit unlimit; }; };");
    /* 0.7.x: `auto` (the default formula, written) and `<N>%` of the RAM (1..100); the last memory-limit wins, whatever its form */
    if (parse_ok(DBP "memory-limit auto; }; };", &cfg)) {
        CHECK(cfg.database.memory_limit_auto && cfg.database.memory_limit == 0 && !cfg.database.memory_limit_unlimited && cfg.database.memory_limit_pct == 0);
        free_server_config_fields(&cfg);
    }
    if (parse_ok(DBP "memory-limit AUTO; memory-limit 25%; }; };", &cfg)) {
        CHECK(cfg.database.memory_limit_pct == 25 && !cfg.database.memory_limit_auto && cfg.database.memory_limit == 0);
        free_server_config_fields(&cfg);
    }
    if (parse_ok(DBP "memory-limit 1%; memory-limit 100%; }; };", &cfg)) {
        CHECK(cfg.database.memory_limit_pct == 100);
        free_server_config_fields(&cfg);
    }
    if (parse_ok(DBP "memory-limit 40%; memory-limit 512m; }; };", &cfg)) {
        CHECK(cfg.database.memory_limit == 512ull << 20 && cfg.database.memory_limit_pct == 0);
        free_server_config_fields(&cfg);
    }
    if (parse_ok(DBP "memory-limit 40%; memory-limit unlimited; }; };", &cfg)) {
        CHECK(cfg.database.memory_limit_unlimited && cfg.database.memory_limit_pct == 0);
        free_server_config_fields(&cfg);
    }
    expect_reject("memory-limit 0%", DBP "memory-limit 0%; }; };");
    expect_reject("memory-limit 101%", DBP "memory-limit 101%; }; };");
    expect_reject("memory-limit 1000%", DBP "memory-limit 1000%; }; };");
    expect_reject("memory-limit %", DBP "memory-limit %; }; };");
    expect_reject("memory-limit 25%%", DBP "memory-limit 25%%; }; };");
    expect_reject("memory-limit 2.5%", DBP "memory-limit 2.5%; }; };");
    expect_reject("memory-limit -5%", DBP "memory-limit -5%; }; };");
    expect_reject("memory-limit 25 %", DBP "memory-limit 25 %; }; };");
    expect_reject("memory-limit autox", DBP "memory-limit autox; }; };");
    expect_reject("memory-limit auto (no ;)", DBP "memory-limit auto }; };");
    expect_reject("transfer-fetch-timeout 99", DBP "transfer-fetch-timeout 99; }; };");
    expect_reject("transfer-fetch-timeout 600001", DBP "transfer-fetch-timeout 600001; }; };");
    expect_reject("transfer-fetch-timeout abc", DBP "transfer-fetch-timeout abc; }; };");
    expect_reject("fetch-rate 100001", DBP "fetch-rate 100001; }; };");
    expect_reject("fetch-rate abc", DBP "fetch-rate abc; }; };");
    expect_reject("fetch-concurrency 1", DBP "fetch-concurrency 1; }; };");
    expect_reject("fetch-concurrency 257", DBP "fetch-concurrency 257; }; };");
    expect_reject("fetch-concurrency abc", DBP "fetch-concurrency abc; }; };");
    /* 0.7 P-A: fetch-rate unlimited (the default) or 0: no limit; a number is the rate */
    {
        static const struct { const char *text; uint32_t rate; } fr[] = {
            { "fetch-rate unlimited;", 0 }, { "fetch-rate UNLIMITED;", 0 }, { "fetch-rate 0;", 0 }, { "fetch-rate 1;", 1 }, { "fetch-rate 100000;", 100000 },
            { "fetch-rate 50; fetch-rate unlimited;", 0 }, { "fetch-rate unlimited; fetch-rate 50;", 50 },
        };
        for (size_t i = 0; i < sizeof(fr) / sizeof(fr[0]); i++) {
            char conf[256];
            snprintf(conf, sizeof(conf), DBP "%s }; };", fr[i].text);
            if (parse_ok(conf, &cfg)) {
                CHECK(cfg.database.fetch_rate == fr[i].rate);
                free_server_config_fields(&cfg);
            }
        }
    }
    expect_reject("fetch-rate unlimited without a semicolon", DBP "fetch-rate unlimited }; };");
    expect_reject("fetch-rate unlimited2", DBP "fetch-rate unlimited2; }; };");
    /* 0.7: over-limit (refuse | wait) was removed before it was released: above the hard line a query always waits for room */
    expect_reject("over-limit wait (removed)", DBP "over-limit wait; }; };");
    expect_reject("max-zone-records 1", DBP "max-zone-records 1; }; };");
    expect_reject("max-zone-bytes 100", DBP "max-zone-bytes 100; }; };");
    expect_reject("max-zone-bytes junk", DBP "max-zone-bytes 1X; }; };");
    expect_reject("db-reload-timeout 0", DBP "db-reload-timeout 0; }; };");
    expect_reject("unknown option", DBP "bogus 1; }; };");
    expect_reject("unknown driver", "options { database { driver mysql; }; };");
    expect_reject("no driver", "options { database { database-file \"/x\"; }; };");
    expect_reject("sqlite3 without database-file", "options { database { driver sqlite3; }; };");
    expect_reject("alias-resolver not an address", DBP "alias-resolver { example.test; }; }; };");
    expect_reject("acl-ceiling undefined key", DBP "acl-ceiling { key \"nokey\"; }; }; };");
    /* a flat list cannot say "not this key" or "everything but": a key inside !{ } would have become an allowed key, an any inside
     * it was dropped (and "acl x { !key k; any; }" came out as "any") */
#define CEIL_KEY "key \"untrusted\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };"
    expect_reject("acl-ceiling: a key inside a negated list", CEIL_KEY DBP "acl-ceiling { !{ key \"untrusted\"; }; 192.0.2.0/24; }; }; };");
    expect_reject("acl-ceiling: an any inside a negated list", DBP "acl-ceiling { !{ any; }; 192.0.2.0/24; }; }; };");
    expect_reject("acl-ceiling: an acl with a negated key and an any",
                  CEIL_KEY "acl x { !key \"untrusted\"; any; };" DBP "acl-ceiling { x; }; }; };");
    expect_reject("acl-ceiling: an acl with an any inside a negated list",
                  "acl x { !{ 10.0.0.0/8; any; }; 192.0.2.0/24; };" DBP "acl-ceiling { x; }; }; };");
    expect_reject("ecs-trusted-resolvers: an acl with a negated key",
                  CEIL_KEY "acl x { !key \"untrusted\"; any; }; options { ecs-trusted-resolvers { x; }; };");
    /* a negative match inside a nested list is no match (lib/dns/acl.c; dns_tsig_acl.c aml_match_depth()), so "!{ !X; }" is not X */
    expect_reject("acl-ceiling: !{ !X; } is not X", DBP "acl-ceiling { !{ !10.0.0.0/8; }; 192.0.2.0/24; }; }; };");
    expect_reject("acl-ceiling: !{ ! X; } with a separate bang", DBP "acl-ceiling { !{ ! 10.0.0.0/8; }; 192.0.2.0/24; }; }; };");
    expect_reject("acl-ceiling: an acl with !{ !X; }", "acl x { !{ !10.0.0.0/8; }; 192.0.2.0/24; };" DBP "acl-ceiling { x; }; }; };");
    expect_reject("acl-ceiling: a negated reference to an acl with a negation",
                  "acl y { !10.0.0.0/8; 192.0.2.0/24; }; acl x { !y; };" DBP "acl-ceiling { x; }; }; };");
    {   /* what stays: a negated list of addresses, a negated reference to an acl of plain entries, and an acl of plain entries */
        server_config_t okc;
        if (parse_ok("acl y { 10.0.0.0/8; }; acl x { !y; 192.0.2.0/24; };" DBP "acl-ceiling { x; }; }; };", &okc)) free_server_config_fields(&okc);
        if (parse_ok(DBP "acl-ceiling { !{ 10.0.0.0/8; }; 192.0.2.0/24; }; }; };", &okc)) free_server_config_fields(&okc);
        if (parse_ok(DBP "acl-ceiling { !{ !any; }; !{ none; }; 192.0.2.0/24; }; }; };", &okc)) free_server_config_fields(&okc);      /* (no match of that list) */
        if (parse_ok("acl x { 192.0.2.0/24; !10.0.0.0/8; };" DBP "acl-ceiling { x; }; }; };", &okc)) free_server_config_fields(&okc);
    }
    expect_reject("block twice", DBP "}; database { driver sqlite3; database-file \"/x\"; }; };");

    /* driver / option consistency (7.1) */
    expect_reject("postgresql with database-file",
                  "options { database { driver postgresql; conninfo-file \"/c\"; database-file \"/x\"; }; };");
    expect_reject("postgresql without conninfo-file", "options { database { driver postgresql; }; };");
    expect_reject("sqlite3 with schema", DBP "schema \"s\"; }; };");
    expect_reject("sqlite3 with conninfo-file", DBP "conninfo-file \"/c\"; }; };");
    expect_reject("view database-schema with sqlite3",
                  DBP "}; }; view \"v\" { database-schema \"s\"; " ZONE_MIN " };");
    expect_reject("view database-file with postgresql",
                  "options { database { driver postgresql; conninfo-file \"/c\"; }; }; view \"v\" { database-file \"/y\"; " ZONE_MIN " };");
    expect_reject("view database option without a block", "view \"v\" { database-file \"/y\"; " ZONE_MIN " };");
    expect_reject("view database none and file",
                  DBP "}; }; view \"v\" { database none; database-file \"/y\"; " ZONE_MIN " };");
    expect_reject("view database junk", DBP "}; }; view \"v\" { database maybe; " ZONE_MIN " };");
    if (parse_ok("options { database { driver sqlite3; }; }; view \"a\" { database-file \"/a.db\"; " ZONE_MIN
                 " }; view \"b\" { database none; };", &cfg)) {
        CHECK_STR(cfg.views->database_file, "/a.db");
        CHECK(cfg.views->next && cfg.views->next->database_none);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { database { driver postgresql; conninfo-file \"/c\"; }; }; view \"a\" { "
                 "database-schema \"pdns_a\"; " ZONE_MIN " };", &cfg)) {
        CHECK_STR(cfg.views->database_schema, "pdns_a");
        free_server_config_fields(&cfg);
    }

    /* paths: UTF-8 passes the lexer byte for byte (no %XX decoding), bad UTF-8 and control characters are errors */
    if (parse_ok("options { database { driver sqlite3; database-file \"/var/db/\xe3\x82\xbe\xe3\x83\xbc\xe3\x83\xb3%41.db\"; }; };", &cfg)) {
        CHECK_STR(cfg.database.database_file, "/var/db/\xe3\x82\xbe\xe3\x83\xbc\xe3\x83\xb3%41.db");
        free_server_config_fields(&cfg);
    }
    expect_reject("invalid UTF-8 (lone continuation byte)", "options { database { driver sqlite3; database-file \"/x\x80.db\"; }; };");
    expect_reject("overlong UTF-8", "options { database { driver sqlite3; database-file \"/x\xc0\xaf.db\"; }; };");
    expect_reject("UTF-8 surrogate", "options { database { driver sqlite3; database-file \"/x\xed\xa0\x80.db\"; }; };");
    expect_reject("control character", "options { database { driver sqlite3; database-file \"/x\ty.db\"; }; };");
    expect_reject("C1 control character", "options { database { driver sqlite3; database-file \"/x\xc2\x85y.db\"; }; };");
    expect_reject("empty path", "options { database { driver sqlite3; database-file \"\"; }; };");
#undef DBP
}

static void test_dnstap_block(void) {
    printf("[TEST] dnstap block (options-level and top-level)...\n");
    server_config_t cfg;
    static const char *body =
        "{ socket \"/var/run/dnstap.sock\"; identity \"ns1\"; version \"KariDNS test\"; queue-size 8192; "
        "auth-query yes; auth-response true; require-connect 1; };";
    char txt[512];

    snprintf(txt, sizeof(txt), "options { dnstap %s };", body);
    if (parse_ok(txt, &cfg)) {
        CHECK(cfg.dnstap.enabled == true);
        CHECK_STR(cfg.dnstap.socket_path, "/var/run/dnstap.sock");
        CHECK_STR(cfg.dnstap.identity, "ns1");
        CHECK_STR(cfg.dnstap.version, "KariDNS test");
        CHECK(cfg.dnstap.queue_size == 8192);
        CHECK(cfg.dnstap.log_auth_query == true);
        CHECK(cfg.dnstap.log_auth_response == true);
        CHECK(cfg.dnstap.require_connect == true);
        free_server_config_fields(&cfg);
    }
    snprintf(txt, sizeof(txt), "dnstap %s", body);
    if (parse_ok(txt, &cfg)) {
        CHECK(cfg.dnstap.enabled == true);
        CHECK_STR(cfg.dnstap.identity, "ns1");
        CHECK(cfg.dnstap.queue_size == 8192);
        free_server_config_fields(&cfg);
    }
    /* alias spellings and the "off" values */
    if (parse_ok("dnstap { socket-path \"/s\"; queue_size 128; log-queries no; log-responses false; "
                 "require-connect no; };", &cfg)) {
        CHECK_STR(cfg.dnstap.socket_path, "/s");
        CHECK(cfg.dnstap.queue_size == 128);
        CHECK(cfg.dnstap.log_auth_query == false);
        CHECK(cfg.dnstap.log_auth_response == false);
        CHECK(cfg.dnstap.require_connect == false);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("dnstap { socket \"/s\"; log-queries true; log-responses 1; };", &cfg)) {
        CHECK(cfg.dnstap.log_auth_query == true);
        CHECK(cfg.dnstap.log_auth_response == true);
        free_server_config_fields(&cfg);
    }
    /* a block with a socket only enables dnstap with the documented default queue size (an empty one is refused since R3 PR 3, config#3) */
    if (parse_ok("dnstap { socket \"/s\"; };", &cfg)) {
        CHECK(cfg.dnstap.enabled == true);
        CHECK(cfg.dnstap.queue_size == 4096);
        CHECK_STR(cfg.dnstap.socket_path, "/s");
        /* neither message type given: both queries and responses are logged */
        CHECK(cfg.dnstap.log_auth_query == true);
        CHECK(cfg.dnstap.log_auth_response == true);
        free_server_config_fields(&cfg);
    }
    /* only one type given: the other one is off */
    if (parse_ok("dnstap { socket \"/s\"; log-queries yes; };", &cfg)) {
        CHECK(cfg.dnstap.log_auth_query == true);
        CHECK(cfg.dnstap.log_auth_response == false);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("dnstap { socket \"/s\"; auth-response yes; };", &cfg)) {
        CHECK(cfg.dnstap.log_auth_query == false);
        CHECK(cfg.dnstap.log_auth_response == true);
        free_server_config_fields(&cfg);
    }
    /* a repeated property replaces (and frees) the earlier value */
    if (parse_ok("dnstap { identity \"a\"; identity \"b\"; socket \"/x\"; socket \"/y\"; version \"1\"; version \"2\"; };", &cfg)) {
        CHECK_STR(cfg.dnstap.identity, "b");
        CHECK_STR(cfg.dnstap.socket_path, "/y");
        CHECK_STR(cfg.dnstap.version, "2");
        free_server_config_fields(&cfg);
    }

    expect_reject("no '{'", "dnstap \"x\";");
    expect_reject("value is not a string", "dnstap { socket; };");
    expect_reject("';' after value missing", "dnstap { socket \"x\" };");
    expect_reject("';' after block missing (top level)", "dnstap { socket \"x\"; }");
    expect_reject("';' after block missing (options)", "options { dnstap { socket \"x\"; } };");
    expect_reject("property is not a string", "dnstap { { }; };");
}

/* ------------------------------------------------------------------------ */
static void test_zone_types_and_files(void) {
    printf("[TEST] zone type / file-format / tsig-key / catalog-zone / masters...\n");
    server_config_t cfg;

    static const struct { const char *in; const char *stored; } types[] = {
        { "master", "master" }, { "primary", "master" }, { "PRIMARY", "master" },
        { "slave", "slave" },   { "secondary", "slave" }, { "forward", "forward" },
        { "program", "program" },
    };
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        char txt[256];
        snprintf(txt, sizeof(txt), "zone \"example.com\" { type %s; file \"z\"; };", types[i].in);
        if (parse_ok(txt, &cfg)) {
            const zone_config_t *z = first_zone(&cfg);
            CHECK(z != NULL);
            if (z) {
                CHECK_STR(z->type, types[i].stored);
                CHECK_STR(z->domain, "example.com.");        /* trailing dot is normalised */
            }
            free_server_config_fields(&cfg);
        }
    }
    expect_reject("unknown zone type", "zone \"example.com\" { type hint_; file \"z\"; };");   /* hint itself is skipped with a warning (test_bind_compat_paths) */
    expect_reject("type value missing", "zone \"example.com\" { type; };");
    expect_reject("';' missing after type", "zone \"example.com\" { type master };");
    expect_reject("zone name is not a string", "zone { type master; };");
    expect_reject("'{' missing after zone name", "zone \"example.com\" type master;");
    expect_reject("non-string directive inside zone", "zone \"example.com\" { ; };");

    /* file-format */
    if (parse_ok("zone \"a.test\" { type master; file \"z\"; file-format bind; };", &cfg)) {
        CHECK_STR(zext(first_zone(&cfg))->file_format, "bind"); free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"a.test\" { type master; file \"z\"; file-format TinyDNS; };", &cfg)) {
        CHECK_STR(zext(first_zone(&cfg))->file_format, "TinyDNS"); free_server_config_fields(&cfg);
    }
    expect_reject("file-format yaml", "zone \"a.test\" { type master; file \"z\"; file-format yaml; };");

    /* catalog-zone, notify-source, file */
    if (parse_ok("zone \"cat.test\" { type master; file \"cat.zone\"; catalog-zone yes; notify-source 192.0.2.10; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && z->is_catalog == true);
        if (z) { CHECK_STR(zext(z)->notify_source, "192.0.2.10"); CHECK_STR(z->file, "cat.zone"); }
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"cat.test\" { type master; file \"cat.zone\"; catalog-zone no; };", &cfg)) {
        CHECK(first_zone(&cfg)->is_catalog == false); free_server_config_fields(&cfg);
    }

    /* masters / also-notify with optional ports */
    if (parse_ok("zone \"s.test\" { type slave; file \"s.zone\"; masters { 192.0.2.1 port 5353; 198.51.100.1; }; "
                 "also-notify { 192.0.2.99 port 5354; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->masters_count == 2 && zext(z)->masters_parsed != NULL);
        if (z && zext(z)->masters_count == 2) {
            CHECK_STR(zext(z)->masters[0].ip, "192.0.2.1"); CHECK(zext(z)->masters[0].port == 5353);
            CHECK_STR(zext(z)->masters[1].ip, "198.51.100.1"); CHECK(zext(z)->masters[1].port == 53);
        }
        CHECK(z && zext(z)->also_notify_count == 1 && zext(z)->also_notify[0].port == 5354);
        free_server_config_fields(&cfg);
    }
    expect_reject("port 0", "zone \"s.test\" { type slave; masters { 192.0.2.1 port 0; }; };");
    expect_reject("port > 65535", "zone \"s.test\" { type slave; masters { 192.0.2.1 port 70000; }; };");
    expect_reject("port not numeric", "zone \"s.test\" { type slave; masters { 192.0.2.1 port dns; }; };");
    expect_reject("port value missing", "zone \"s.test\" { type slave; masters { 192.0.2.1 port; }; };");
    expect_reject("';' missing after address", "zone \"s.test\" { type slave; masters { 192.0.2.1 }; };");
    expect_reject("masters without braces", "zone \"s.test\" { type slave; masters 192.0.2.1; };");
    expect_reject("masters list not closed with ';'", "zone \"s.test\" { type slave; masters { 192.0.2.1; } };");
    expect_reject("non-string in address list", "zone \"s.test\" { type slave; masters { { }; }; };");

    /* tsig-key must refer to a defined key */
    char txt[512];
    snprintf(txt, sizeof(txt), "key \"k1\" { algorithm hmac-sha256; secret \"%s\"; };"
             "zone \"x.test\" { type slave; file \"z\"; masters { 192.0.2.1; }; tsig-key k1; };", SECRET_OK);
    if (parse_ok(txt, &cfg)) { CHECK_STR(zext(first_zone(&cfg))->tsig_key, "k1"); free_server_config_fields(&cfg); }
    expect_reject("undefined tsig-key", "zone \"x.test\" { type slave; file \"z\"; tsig-key nokey; };");
}


/* 0.8 A2: the one verdict of program-zone-mode guarded (program_zone_guard_check()), with a table of accounts instead of the host's: every rule, its order, and what it leaves alone */
static const struct { const char *name; uid_t uid; gid_t gid; } g_guard_users[] = {
    { "run", 100, 100 }, { "loader", 101, 101 }, { "p1", 200, 200 }, { "p2", 201, 201 }, { "p1alias", 200, 250 },   /* same uid as p1 under another name */
    { "rungroup", 300, 100 },                                                                                           /* the primary group of "run" */
    { "p3", 202, 500 }, { "p4", 203, 600 }, { "p5", 204, 101 },                                                         /* the group of options { group }; of loader-group; the primary group of "loader" */
    { "gid0", 301, 0 }, { "uid0", 0, 5 },
};
static const struct { const char *name; gid_t gid; } g_guard_groups[] = { { "svcgrp", 500 }, { "ldgrp", 600 } };
static bool guard_group_lookup(const char *group, gid_t *gid, void *arg) {
    (void)arg;
    for (size_t i = 0; i < sizeof(g_guard_groups) / sizeof(g_guard_groups[0]); i++)
        if (strcmp(group, g_guard_groups[i].name) == 0) {
            *gid = g_guard_groups[i].gid;
            return true;
        }
    return false;
}
static bool guard_lookup(const char *user, uid_t *uid, gid_t *gid, void *arg) {
    (*(int *)arg)++;
    for (size_t i = 0; i < sizeof(g_guard_users) / sizeof(g_guard_users[0]); i++)
        if (strcmp(user, g_guard_users[i].name) == 0) {
            *uid = g_guard_users[i].uid;
            *gid = g_guard_users[i].gid;
            return true;
        }
    return false;
}

static void guard_set_user(const zone_config_t *z, const char *u) {
    zone_ext_t *x = zone_ext_mut((zone_config_t *)z);
    free(x->program_user);
    x->program_user = strdup(u);
}

static void test_program_zone_guard(void) {
    printf("[TEST] program-zone-mode guarded: the rules for the user of a plugin (program_zone_guard_check)...\n");
    server_config_t cfg;
    char why[400];
    int lookups = 0;
    const char *base = "options { user \"run\"; allow-program-zones yes; };";
    char txt[1200];
    #define GUARD_CASE(extra, zonebody, want, wanttext) do { \
        snprintf(txt, sizeof(txt), "%s%s zone \"a.test\" { type program; program \"/bin/true\"; %s };", base, (extra), (zonebody)); \
        if (parse_ok(txt, &cfg)) { \
            const zone_config_t *gz = first_zone(&cfg); \
            program_guard_live_t live; \
            program_guard_live_from_cfg(&cfg, guard_lookup, guard_group_lookup, &lookups, &live); \
            program_guard_t gv = gz ? program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, &live, why, sizeof(why)) : PROGRAM_GUARD_ROOT; \
            CHECK(gv == (want)); \
            if (gv != (want)) printf("         (%s: verdict %d: %s)\n", (zonebody), (int)gv, why); \
            if ((wanttext)[0]) CHECK(strstr(why, (wanttext)) != NULL); \
            else CHECK(why[0] == '\0'); \
            free_server_config_fields(&cfg); \
        } } while (0)
    GUARD_CASE("", "program-user \"p1\";", PROGRAM_GUARD_OK, "");
    GUARD_CASE("", "", PROGRAM_GUARD_NO_USER, "program-zone-mode free");                     /* options { user } is NOT taken in its place */
    GUARD_CASE("", "program-user \"nobody-here\";", PROGRAM_GUARD_UNKNOWN, "not found");
    GUARD_CASE("", "program-user \"uid0\";", PROGRAM_GUARD_ROOT, "uid 0");
    GUARD_CASE("", "program-user \"gid0\";", PROGRAM_GUARD_ROOT, "group 0");
    GUARD_CASE("", "program-user \"run\";", PROGRAM_GUARD_SAME_UID, "options { user }");
    GUARD_CASE("", "program-user \"rungroup\";", PROGRAM_GUARD_SAME_GID, "primary group");   /* another uid, the run user's primary group */
    /* H-1: the group karidns keeps is options { group } when it is set, not the primary group of the user: a plugin in that group is refused, one in the primary group
     * (the group the server no longer has) is not */
    #define GUARD_CASE_GROUP(zonebody, want, wanttext) do { \
        snprintf(txt, sizeof(txt), "options { user \"run\"; group \"svcgrp\"; allow-program-zones yes; }; zone \"a.test\" { type program; program \"/bin/true\"; %s };", (zonebody)); \
        if (parse_ok(txt, &cfg)) { \
            program_guard_live_t live; \
            program_guard_live_from_cfg(&cfg, guard_lookup, guard_group_lookup, &lookups, &live); \
            program_guard_t gv = program_zone_guard_check(&cfg, first_zone(&cfg), true, guard_lookup, &lookups, &live, why, sizeof(why)); \
            CHECK(gv == (want)); \
            if ((wanttext)[0]) CHECK(strstr(why, (wanttext)) != NULL); \
            free_server_config_fields(&cfg); \
        } } while (0)
    GUARD_CASE_GROUP("program-user \"p3\";", PROGRAM_GUARD_SAME_GID, "options { group }");
    GUARD_CASE_GROUP("program-user \"rungroup\";", PROGRAM_GUARD_OK, "");
    GUARD_CASE_GROUP("program-user \"run\";", PROGRAM_GUARD_SAME_UID, "options { user }");
    #undef GUARD_CASE_GROUP
    /* a server user that cannot be looked up here (karicheck on another host) is present but not known, and not compared; without `live` there is nobody to compare with */
    snprintf(txt, sizeof(txt), "options { user \"ghost\"; group \"nogrp\"; allow-program-zones yes; }; zone \"a.test\" { type program; program \"/bin/true\"; program-user \"p1\"; };");
    if (parse_ok(txt, &cfg)) {
        program_guard_live_t live;
        program_guard_live_from_cfg(&cfg, guard_lookup, guard_group_lookup, &lookups, &live);
        CHECK(live.server.present && !live.server.uid_known && !live.server.gid_known);
        CHECK(program_zone_guard_check(&cfg, first_zone(&cfg), true, guard_lookup, &lookups, &live, why, sizeof(why)) == PROGRAM_GUARD_OK);
        free_server_config_fields(&cfg);
    }
    snprintf(txt, sizeof(txt), "%s zone \"a.test\" { type program; program \"/bin/true\"; program-user \"run\"; };", base);
    if (parse_ok(txt, &cfg)) {
        CHECK(program_zone_guard_check(&cfg, first_zone(&cfg), true, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_OK);   /* (live NULL: only the other program zones count) */
        free_server_config_fields(&cfg);
    }
    /* the database loader: its user, its group (database { loader-group }) and the primary group of its user, only when the database block is on */
    snprintf(txt, sizeof(txt), "%s zone \"a.test\" { type program; program \"/bin/true\"; program-user \"loader\"; };", base);
    if (parse_ok(txt, &cfg)) {
        const zone_config_t *gz = first_zone(&cfg);
        program_guard_live_t live;
        cfg.database.loader_user = strdup("loader");
        program_guard_live_from_cfg(&cfg, guard_lookup, guard_group_lookup, &lookups, &live);
        CHECK(!live.loader.present);
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, &live, why, sizeof(why)) == PROGRAM_GUARD_OK);   /* (no database block: the loader runs nowhere) */
        cfg.database.enabled = true;
        program_guard_live_from_cfg(&cfg, guard_lookup, guard_group_lookup, &lookups, &live);
        CHECK(live.loader.present && live.loader.uid == 101 && live.loader.gid == 101);
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, &live, why, sizeof(why)) == PROGRAM_GUARD_SAME_UID && strstr(why, "loader"));
        guard_set_user(gz, "p5");   /* the primary group of loader-user */
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, &live, why, sizeof(why)) == PROGRAM_GUARD_SAME_GID && strstr(why, "database loader"));
        cfg.database.loader_group = strdup("ldgrp");   /* H-1: with loader-group the loader keeps that group, not the primary group of its user */
        program_guard_live_from_cfg(&cfg, guard_lookup, guard_group_lookup, &lookups, &live);
        CHECK(live.loader.gid == 600);
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, &live, why, sizeof(why)) == PROGRAM_GUARD_OK);
        guard_set_user(gz, "p4");
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, &live, why, sizeof(why)) == PROGRAM_GUARD_SAME_GID && strstr(why, "loader-group"));
        free_server_config_fields(&cfg);
    }
    /* one uid per plugin: by name, by uid under another name, and the same program in two views; a zone without a plugin to run is not counted */
    snprintf(txt, sizeof(txt), "%s zone \"a.test\" { type program; program \"/bin/true\"; program-user \"p1\"; };"
             "zone \"b.test\" { type program; program \"/bin/true\"; program-user \"p1\"; };", base);
    if (parse_ok(txt, &cfg)) {
        const zone_config_t *gz = first_zone(&cfg);
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_SAME_UID && strstr(why, "b.test"));
        CHECK(program_zone_guard_check(&cfg, gz->next, true, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_SAME_UID && strstr(why, "a.test"));
        guard_set_user(gz->next, "p2");   /* another user */
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_OK);
        guard_set_user(gz->next, "p1alias");
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_SAME_UID);   /* the uid, not the name */
        free(zone_ext_mut((zone_config_t *)gz->next)->program_path);
        zone_ext_mut((zone_config_t *)gz->next)->program_path = NULL;
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_OK);   /* b.test runs nothing */
        CHECK(program_zone_guard_check(&cfg, gz->next, true, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_OK && why[0] == '\0');   /* and has no verdict of its own */
        free_server_config_fields(&cfg);
    }
    /* views: the same program and user in two views is refused too */
    snprintf(txt, sizeof(txt), "%s view \"v1\" { match-clients { any; }; zone \"a.test\" { type program; program \"/bin/true\"; program-user \"p1\"; }; };"
             "view \"v2\" { match-clients { any; }; zone \"a.test\" { type program; program \"/bin/true\"; program-user \"p1\"; }; };", base);
    if (parse_ok(txt, &cfg)) {
        CHECK(cfg.views && program_zone_guard_check(&cfg, cfg.views->zones, true, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_SAME_UID);
        free_server_config_fields(&cfg);
    }
    /* karidns not started by root: refused first, before anything about the user is looked at */
    snprintf(txt, sizeof(txt), "%s zone \"a.test\" { type program; program \"/bin/true\"; program-user \"p1\"; };", base);
    if (parse_ok(txt, &cfg)) {
        const zone_config_t *gz = first_zone(&cfg);
        lookups = 0;
        CHECK(program_zone_guard_check(&cfg, gz, false, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_NOT_ROOT && strstr(why, "program-zone-mode free;") && lookups == 0);
        CHECK(program_zone_guard_check(&cfg, gz, true, guard_lookup, &lookups, NULL, NULL, 0) == PROGRAM_GUARD_OK);   /* (no text asked for) */
        zone_ext_mut((zone_config_t *)gz)->program_path = NULL;
        CHECK(program_zone_guard_check(&cfg, gz, false, guard_lookup, &lookups, NULL, why, sizeof(why)) == PROGRAM_GUARD_OK);   /* no plugin to run: nothing to refuse */
        free_server_config_fields(&cfg);
    }
    #undef GUARD_CASE
}

/* 0.8 B1: options { remote-control { } } (docs/kdctl1-spec.md 14.9), and the rules for its two users */
#define RC(body) "options { remote-control { " body " }; };"
#define RC_MIN "listen-on { 192.0.2.1; }; user \"p3\"; tx-user \"p4\"; "
#define FEED_ZONES "zone \"b.test\" { type master; file \"/x\"; }; zone \"A.test\" { type master; file \"/x\"; }; zone \"s.test\" { type slave; masters { 192.0.2.9; }; }; "
static void test_publish_feed(void) {
    printf("[TEST] publish-feed \"name\" { peers { }; zones { }; }...\n");
    server_config_t cfg;
    if (parse_ok(RC(RC_MIN) FEED_ZONES "publish-feed \"all\" { peers { \"r2\"; \"r1\"; }; }; publish-feed two { zones { \"b.test.\"; \"a.TEST\"; }; peers { x; }; };", &cfg)) {
        const publish_feed_t *const f = cfg.views->feeds;                  /* outside every view: of the implicit one */
        CHECK(!cfg.top_feeds && f && f->next && !f->next->next);
        CHECK_STR(f->name, "all");
        CHECK(f->npeers == 2 && !f->zones && f->nzones == 0);
        CHECK_STR(f->peers[0], "r1");
        CHECK_STR(f->peers[1], "r2");
        CHECK(f->next->nzones == 2 && f->next->npeers == 1);
        CHECK_STR(f->next->zones[0], "a.test.");
        CHECK_STR(f->next->zones[1], "b.test.");
        free_server_config_fields(&cfg);
    }
    if (parse_ok(RC(RC_MIN) "view \"one\" { " FEED_ZONES "publish-feed \"f1\" { peers { r; }; }; }; view \"two\" { zone \".\" { type master; file \"/x\"; }; publish-feed \"f2\" { peers { r; }; zones { \"\"; }; }; };", &cfg)) {
        CHECK_STR(cfg.views->feeds->name, "f1");
        CHECK_STR(cfg.views->next->feeds->name, "f2");
        CHECK_STR(cfg.views->next->feeds->zones[0], ".");
        free_server_config_fields(&cfg);
    }
    /* secondaries, all or by name, and members of a catalog zone, which nobody knows yet; and a relay */
#define REPLICATE_C "replicate \"C\" { upstreams { \"ns1\" 192.0.2.1; }; }; "
    if (parse_ok(RC(RC_MIN) FEED_ZONES "publish-feed a { peers { r; }; secondaries yes; }; publish-feed b { peers { r; }; zones { \"s.test\"; \"a.test\"; }; secondaries no; }; publish-feed c { replicated c; peers { r; }; }; " REPLICATE_C, &cfg)) {
        const publish_feed_t *const f = cfg.views->feeds;
        CHECK(f->secondaries && !f->zones && !f->replicated && !f->next->secondaries && f->next->nzones == 2 && !f->next->next->secondaries && !f->next->next->zones);
        CHECK_STR(f->next->next->replicated, "c");
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { catalog-zones { zone \"s.test\"; }; remote-control { " RC_MIN " }; };" FEED_ZONES "publish-feed f { peers { r; }; zones { \"some.member\"; }; };", &cfg)) {
        CHECK_STR(cfg.views->feeds->zones[0], "some.member.");
        free_server_config_fields(&cfg);
    }
    /* a zone that is not in the file can be one of the database, when the view takes zones from there */
#define FEED_DB "options { database { driver sqlite3; database-file \"/x\"; loader-user \"l\"; }; remote-control { " RC_MIN " }; };"
    if (parse_ok(FEED_DB "publish-feed \"f\" { peers { r; }; zones { \"not.here\"; }; };", &cfg)) {
        CHECK_STR(cfg.views->feeds->zones[0], "not.here.");
        free_server_config_fields(&cfg);
    }
    static const char *const bad[][2] = {
        { "a feed without remote-control", FEED_ZONES "publish-feed f { peers { r; }; };" }, { "a feed without a name", RC(RC_MIN) "publish-feed { peers { r; }; };" },
        { "a feed with a name that is none", RC(RC_MIN) "publish-feed \"a b\" { peers { r; }; };" }, { "no peers", RC(RC_MIN) "publish-feed f { };" }, { "empty peers", RC(RC_MIN) "publish-feed f { peers { }; };" },
        { "empty zones", RC(RC_MIN) "publish-feed f { peers { r; }; zones { }; };" }, { "peers twice", RC(RC_MIN) "publish-feed f { peers { r; }; peers { s; }; };" }, { "a peer twice", RC(RC_MIN) "publish-feed f { peers { r; r; }; };" },
        { "a peer that is no name", RC(RC_MIN) "publish-feed f { peers { \"r/1\"; }; };" }, { "a list in the peers", RC(RC_MIN) "publish-feed f { peers { { r; }; }; };" }, { "an unknown word", RC(RC_MIN) "publish-feed f { peer { r; }; };" },
        { "peers without a brace", RC(RC_MIN) "publish-feed f { peers r; };" }, { "a peer without ;", RC(RC_MIN) "publish-feed f { peers { r }; };" }, { "a feed without ;", RC(RC_MIN) "publish-feed f { peers { r; }; }" },
        { "a feed without a brace", RC(RC_MIN) "publish-feed f;" },
        { "a feed twice", RC(RC_MIN) "publish-feed f { peers { r; }; }; publish-feed f { peers { r; }; };" },
        { "a feed twice, in two views", RC(RC_MIN) "view a { publish-feed f { peers { r; }; }; }; view b { publish-feed f { peers { r; }; }; };" },
        { "a feed outside the views", RC(RC_MIN) "view a { }; publish-feed f { peers { r; }; };" }, { "a bad feed in a view", RC(RC_MIN) "view a { publish-feed f { }; };" },
        { "a zone that is not there", RC(RC_MIN) FEED_ZONES "publish-feed f { peers { r; }; zones { \"c.test\"; }; };" }, { "a forward zone", RC(RC_MIN) "zone \"f.test\" { type forward; forwarders { 192.0.2.9; }; }; publish-feed f { peers { r; }; zones { \"f.test\"; }; };" },
        { "a relay without its replicate", RC(RC_MIN) "publish-feed f { peers { r; }; replicated c; };" }, { "a relay of another view", RC(RC_MIN) "view a { " REPLICATE_C "}; view b { publish-feed f { peers { r; }; replicated C; }; };" },
        { "a relay with zones", RC(RC_MIN) FEED_ZONES REPLICATE_C "publish-feed f { peers { r; }; replicated C; zones { \"a.test\"; }; };" }, { "a relay with secondaries", RC(RC_MIN) REPLICATE_C "publish-feed f { peers { r; }; secondaries no; replicated C; };" },
        { "a relay twice", RC(RC_MIN) REPLICATE_C "publish-feed f { peers { r; }; replicated C; replicated C; };" }, { "a relay without a name", RC(RC_MIN) REPLICATE_C "publish-feed f { peers { r; }; replicated; };" },
        { "a relay without ;", RC(RC_MIN) REPLICATE_C "publish-feed f { peers { r; }; replicated C };" }, { "a relay of a name that is none", RC(RC_MIN) REPLICATE_C "publish-feed f { peers { r; }; replicated \"a b\"; };" },
        { "secondaries twice", RC(RC_MIN) "publish-feed f { peers { r; }; secondaries yes; secondaries yes; };" }, { "secondaries maybe", RC(RC_MIN) "publish-feed f { peers { r; }; secondaries maybe; };" },
        { "zones and all secondaries", RC(RC_MIN) FEED_ZONES "publish-feed f { peers { r; }; zones { \"a.test\"; }; secondaries yes; };" },
        { "a zone twice", RC(RC_MIN) FEED_ZONES "publish-feed f { peers { r; }; zones { \"a.test\"; \"A.TEST.\"; }; };" }, { "a zone that is no name", RC(RC_MIN) "publish-feed f { peers { r; }; zones { \"a..test\"; }; };" },
        { "the zone of another view", RC(RC_MIN) "view a { " FEED_ZONES " }; view b { zone \"a.test\" { in-view a; }; publish-feed f { peers { r; }; zones { \"a.test\"; }; }; };" },
        { "a zone that is not there, in a view without the database", FEED_DB "view a { database none; publish-feed f { peers { r; }; zones { \"not.here\"; }; }; };" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) expect_reject(bad[i][0], bad[i][1]);
    char big[4000];
    for (int feeds = 0; feeds < 2; feeds++)
        for (int over = 0; over < 2; over++) {
            size_t o = (size_t)snprintf(big, sizeof(big), "%s", RC(RC_MIN));
            if (!feeds) o += (size_t)snprintf(big + o, sizeof(big) - o, "publish-feed f { peers { ");
            for (int i = 0; i < (feeds ? 16 : 64) + over; i++) o += (size_t)snprintf(big + o, sizeof(big) - o, feeds ? "publish-feed f%d { peers { r; }; };" : "p%d; ", i);
            if (!feeds) snprintf(big + o, sizeof(big) - o, "}; };");
            if (over) expect_reject(feeds ? "17 feeds" : "65 peers", big);
            else if (parse_ok(big, &cfg)) free_server_config_fields(&cfg);
        }
}

static void test_replicate(void) {
    printf("[TEST] replicate \"name\" { upstreams { }; allow-transfer { }; }...\n");
    server_config_t cfg;
    if (parse_ok(RC(RC_MIN) "key \"k\" { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0c2VjcmV0\"; }; replicate \"all\" { upstreams { \"ns1\" 192.0.2.1; ns2 2001:DB8::2 port 1954; }; };"
                 "replicate two { allow-transfer { 192.0.2.9; key k; }; upstreams { x 192.0.2.1 port 954; }; };", &cfg)) {
        const replicate_t *const r = cfg.views->replicates;                /* outside every view: of the implicit one */
        CHECK(!cfg.top_replicates && r && r->next && !r->next->next && r->nup == 2 && r->next->nup == 1);
        CHECK_STR(r->name, "all");
        CHECK_STR(r->up[0].name, "ns1");
        CHECK_STR(r->up[0].addr.text, "192.0.2.1");
        CHECK(r->up[0].addr.family == AF_INET && r->up[0].addr.port == 954 && r->up[1].addr.family == AF_INET6 && r->up[1].addr.port == 1954);
        CHECK_STR(r->up[1].addr.text, "2001:db8::2");
        CHECK_STR(r->zone->type, "slave");
        CHECK(!r->zone->ext->acl.transfer && r->zone->ext->allow_transfer_count == 0 && r->next->zone->ext->acl.transfer && r->next->zone->ext->tsig_keys_count == 1);
        /* what a zone of the feed has here: the received list, or in its place the one that is written */
        char err[200], note[200];
        zone_ext_shared_t *const rx = db_settings_parse("allow-transfer { 198.51.100.1; };\nzone-udp-bufsize 1400;", 56, err, sizeof(err));
        CHECK(rx != NULL);
        for (const replicate_t *t = r; rx && t; t = t->next) {
            zone_config_t *const z = zone_config_with_received("a.test.", t->zone, &rx->ext, &cfg, note, sizeof(note));
            CHECK(z != NULL && z->ext->zone_udp_bufsize == 1400 && z->ext->allow_transfer_count == 1);
            if (z) CHECK_STR(z->ext->allow_transfer[0], t == r ? "198.51.100.1" : "192.0.2.9");
            if (z) CHECK_STR(z->domain, "a.test.");
            if (z) free_zone_config(z);
        }
        if (rx) zone_ext_shared_unref(rx);
        free_server_config_fields(&cfg);
    }
    if (parse_ok(RC(RC_MIN) "acl lan { 192.0.2.0/24; }; view \"one\" { replicate a { upstreams { u 192.0.2.1; }; allow-transfer { lan; }; }; publish-feed a { peers { r; }; }; }; view \"two\" { replicate b { upstreams { u 192.0.2.1; }; }; };", &cfg)) {
        CHECK_STR(cfg.views->replicates->name, "a");
        CHECK_STR(cfg.views->next->replicates->name, "b");
        free_server_config_fields(&cfg);
    }
#define UP "upstreams { u 192.0.2.1; };"
    static const char *const bad[][2] = {
        { "replicate without remote-control", "replicate f { " UP " };" }, { "without a name", RC(RC_MIN) "replicate { " UP " };" }, { "a name that is none", RC(RC_MIN) "replicate \"a b\" { " UP " };" },
        { "no upstreams", RC(RC_MIN) "replicate f { };" }, { "empty upstreams", RC(RC_MIN) "replicate f { upstreams { }; };" }, { "upstreams twice", RC(RC_MIN) "replicate f { " UP " " UP " };" },
        { "a server without an address", RC(RC_MIN) "replicate f { upstreams { u; }; };" }, { "a server with a host name", RC(RC_MIN) "replicate f { upstreams { u ns.test; }; };" },
        { "a wildcard", RC(RC_MIN) "replicate f { upstreams { u 0.0.0.0; }; };" }, { "a multicast address", RC(RC_MIN) "replicate f { upstreams { u ff02::1; }; };" }, { "a server that is no name", RC(RC_MIN) "replicate f { upstreams { \"u/1\" 192.0.2.1; }; };" },
        { "a list in the upstreams", RC(RC_MIN) "replicate f { upstreams { { }; }; };" },
        { "a port that is none", RC(RC_MIN) "replicate f { upstreams { u 192.0.2.1 port 0; }; };" }, { "a word behind the address", RC(RC_MIN) "replicate f { upstreams { u 192.0.2.1 key k; }; };" },
        { "a server twice", RC(RC_MIN) "replicate f { upstreams { u 192.0.2.1; u 192.0.2.2; }; };" }, { "an address twice", RC(RC_MIN) "replicate f { upstreams { u 192.0.2.1; v 192.0.2.1 port 954; }; };" },
        { "5 upstreams", RC(RC_MIN) "replicate f { upstreams { a 192.0.2.1; b 192.0.2.2; c 192.0.2.3; d 192.0.2.4; e 192.0.2.5; }; };" },
        { "an unknown word", RC(RC_MIN) "replicate f { " UP " allow-query { any; }; };" }, { "allow-transfer twice", RC(RC_MIN) "replicate f { " UP " allow-transfer { any; }; allow-transfer { none; }; };" },
        { "an acl that is not there", RC(RC_MIN) "replicate f { " UP " allow-transfer { nolist; }; };" }, { "no ; behind it", RC(RC_MIN) "replicate f { " UP " }" }, { "no ; behind upstreams", RC(RC_MIN) "replicate f { upstreams { u 192.0.2.1; } };" },
        { "no brace", RC(RC_MIN) "replicate f;" }, { "upstreams without a brace", RC(RC_MIN) "replicate f { upstreams u 192.0.2.1; };" }, { "twice", RC(RC_MIN) "replicate f { " UP " }; replicate f { " UP " };" }, { "twice, in capitals too", RC(RC_MIN) "replicate feed { " UP " }; replicate Feed { " UP " };" },
        { "twice, in two views", RC(RC_MIN) "view a { replicate f { " UP " }; }; view b { replicate f { " UP " }; };" }, { "outside the views", RC(RC_MIN) "view a { }; replicate f { " UP " };" },
        { "a bad one in a view", RC(RC_MIN) "view a { replicate f { }; };" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) expect_reject(bad[i][0], bad[i][1]);
    char big[4000];
    for (int addrs = 0; addrs < 2; addrs++)
        for (int over = 0; over < 2; over++) {
            size_t o = (size_t)snprintf(big, sizeof(big), "%s", RC(RC_MIN));
            for (int i = 0; i < (addrs ? 8 : 16) + over; i++)
                o += (size_t)snprintf(big + o, sizeof(big) - o, addrs ? "replicate f%d { upstreams { u 192.0.2.%d; v 198.51.100.%d; }; };" : "replicate f%d { upstreams { u 192.0.2.1; }; };", i, i + 1, i + 1);
            if (over) expect_reject(addrs ? "18 addresses" : "17 of them", big);
            else if (parse_ok(big, &cfg)) free_server_config_fields(&cfg);
        }
}

static void test_remote_control(void) {
    printf("[TEST] options { remote-control { } }...\n");
    server_config_t cfg;
    if (parse_ok("options { };", &cfg)) {
        CHECK(!cfg.remote.present);
        free_server_config_fields(&cfg);
    }
    if (parse_ok(RC(RC_MIN), &cfg)) {
        const remote_control_config_t *r = &cfg.remote;
        CHECK(r->present && r->listen_count == 1 && r->listen[0].port == 954 && r->listen[0].family == AF_INET);
        CHECK_STR(r->listen[0].text, "192.0.2.1");
        CHECK(!r->allow_set && r->ceiling == CTRL_CEIL_READ && r->bulk_rate == 100000000);
        CHECK_STR(r->user, "p3");
        CHECK_STR(r->tx_user, "p4");
        CHECK_STR(cfg_ctrl_state_dir(&cfg), "/var/db/karidns/ctrl");
        CHECK_STR(cfg_ctrl_socket(&cfg), "/var/run/karidns/ctrl-admin.sock");
        CHECK(strstr(cfg_ctrl_path(&cfg), "/bin/karidns-ctrl") && strstr(cfg_ctrl_tx_path(&cfg), "/karidns-ctrl-tx"));
        free_server_config_fields(&cfg);
        CHECK(!cfg.remote.present && !cfg.remote.user);
    }
    if (parse_ok(RC("listen-on port 8530 { 192.0.2.1; 2001:db8::1; }; listen-on { 192.0.2.1; }; allow-from { 198.51.100.0/24; 203.0.113.7; 2001:db8:1::/48; ::/0; };"
                    "permissions-ceiling { read; reload; reload-zone; reconfig; notify; retransfer; rollback; bulk-get; }; user \"p3\"; tx-user \"p4\"; state-dir \"/s\"; admin-socket \"/run/a.sock\";"
                    "bulk-rate-limit 1500K; ctrl-path \"/c\"; tx-path \"/t\";"), &cfg)) {
        const remote_control_config_t *r = &cfg.remote;
        CHECK(r->listen_count == 3 && r->listen[0].port == 8530 && r->listen[1].family == AF_INET6 && r->listen[2].port == 954);
        CHECK(r->allow_set && r->allow_count == 4 && r->allow[0].prefix == 24 && r->allow[1].prefix == 32 && r->allow[2].prefix == 48 && r->allow[2].family == AF_INET6 && r->allow[3].prefix == 0);
        CHECK(r->ceiling == 0xff && r->bulk_rate == 1500000);
        CHECK_STR(cfg_ctrl_state_dir(&cfg), "/s");
        CHECK_STR(cfg_ctrl_socket(&cfg), "/run/a.sock");
        CHECK_STR(cfg_ctrl_path(&cfg), "/c");
        CHECK_STR(cfg_ctrl_tx_path(&cfg), "/t");
        free_server_config_fields(&cfg);
    }
    static const struct { const char *text; uint64_t bits; } rate[] = { { "1M", 1000000 }, { "1000000", 1000000 }, { "10G", 10000000000ull }, { "10000000000", 10000000000ull }, { "250m", 250000000 }, { "10000000k", 10000000000ull } };
    for (size_t i = 0; i < sizeof(rate) / sizeof(rate[0]); i++) {
        char txt[300];
        snprintf(txt, sizeof(txt), RC(RC_MIN "bulk-rate-limit %s;"), rate[i].text);
        if (parse_ok(txt, &cfg)) { CHECK(cfg.remote.bulk_rate == rate[i].bits); free_server_config_fields(&cfg); }
    }
    if (parse_ok(RC(RC_MIN "allow-from { };"), &cfg)) { CHECK(cfg.remote.allow_set && cfg.remote.allow_count == 0); free_server_config_fields(&cfg); }      /* nobody, which is not "not written" */
    if (parse_ok(RC(RC_MIN "permissions-ceiling { };"), &cfg)) { CHECK(cfg.remote.ceiling == 0); free_server_config_fields(&cfg); }
    static const char *const bad[][2] = {
        { "without listen-on", RC("user \"a\"; tx-user \"b\";") }, { "without user", RC("listen-on { 192.0.2.1; }; tx-user \"b\";") }, { "without tx-user", RC("listen-on { 192.0.2.1; }; user \"a\";") },
        { "one user for both", RC("listen-on { 192.0.2.1; }; user \"a\"; tx-user \"a\";") }, { "the block twice", "options { remote-control { " RC_MIN " }; remote-control { " RC_MIN " }; };" },
        { "at the top level", "remote-control { " RC_MIN " };" }, { "an unknown word", RC(RC_MIN "alow-from { 192.0.2.1; };") }, { "no ';' at the end", "options { remote-control { " RC_MIN " } };" },
        { "any", RC("listen-on { any; }; user \"a\"; tx-user \"b\";") }, { "a wildcard", RC("listen-on { 0.0.0.0; }; user \"a\"; tx-user \"b\";") }, { "the IPv6 wildcard", RC("listen-on { ::; }; user \"a\"; tx-user \"b\";") },
        { "multicast", RC("listen-on { 224.0.0.1; }; user \"a\"; tx-user \"b\";") }, { "IPv6 multicast", RC("listen-on { ff02::1; }; user \"a\"; tx-user \"b\";") }, { "link-local", RC("listen-on { fe80::1; }; user \"a\"; tx-user \"b\";") },
        { "IPv4-mapped", RC("listen-on { ::ffff:192.0.2.1; }; user \"a\"; tx-user \"b\";") }, { "a prefix to listen on", RC("listen-on { 192.0.2.0/24; }; user \"a\"; tx-user \"b\";") }, { "no address", RC("listen-on { }; user \"a\"; tx-user \"b\";") },
        { "port 0", RC("listen-on port 0 { 192.0.2.1; }; user \"a\"; tx-user \"b\";") }, { "a word that is not port", RC("listen-on tls x { 192.0.2.1; }; user \"a\"; tx-user \"b\";") }, { "an address twice", RC(RC_MIN "listen-on { 192.0.2.1; };") },
        { "nine addresses", RC("listen-on { 192.0.2.1; 192.0.2.2; 192.0.2.3; 192.0.2.4; 192.0.2.5; 192.0.2.6; 192.0.2.7; 192.0.2.8; 192.0.2.9; }; user \"a\"; tx-user \"b\";") },
        { "allow-from any", RC(RC_MIN "allow-from { any; };") }, { "allow-from !", RC(RC_MIN "allow-from { !192.0.2.1; };") }, { "allow-from an acl", "acl x { 192.0.2.1; };" RC(RC_MIN "allow-from { x; };") },
        { "allow-from with bits behind the prefix", RC(RC_MIN "allow-from { 192.0.2.1/24; };") }, { "allow-from /33", RC(RC_MIN "allow-from { 192.0.2.0/33; };") }, { "allow-from /", RC(RC_MIN "allow-from { 192.0.2.0/; };") },
        { "allow-from twice", RC(RC_MIN "allow-from { 192.0.2.1; }; allow-from { 192.0.2.2; };") }, { "allow-from without braces", RC(RC_MIN "allow-from 192.0.2.1;") },
        { "an unknown right", RC(RC_MIN "permissions-ceiling { read; stop; };") }, { "the ceiling twice", RC(RC_MIN "permissions-ceiling { read; }; permissions-ceiling { read; };") }, { "ceiling without ;", RC(RC_MIN "permissions-ceiling { read };") },
        { "a rate below 1M", RC(RC_MIN "bulk-rate-limit 999K;") }, { "a rate above 10G", RC(RC_MIN "bulk-rate-limit 11G;") }, { "a rate of T", RC(RC_MIN "bulk-rate-limit 1T;") }, { "a rate with two suffixes", RC(RC_MIN "bulk-rate-limit 1MM;") },
        { "a rate that overflows", RC(RC_MIN "bulk-rate-limit 99999999999999999999999G;") }, { "no rate", RC(RC_MIN "bulk-rate-limit;") }, { "a negative rate", RC(RC_MIN "bulk-rate-limit -5M;") },
        { "user twice", RC(RC_MIN "user \"c\";") }, { "a relative path", RC(RC_MIN "state-dir \"ctrl\";") }, { "a relative program", RC(RC_MIN "ctrl-path \"karidns-ctrl\";") }, { "tx-path twice", RC(RC_MIN "tx-path \"/a\"; tx-path \"/b\";") },
        { "a socket path that is too long", RC(RC_MIN "admin-socket \"/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\";") },
        { "a word where an option is", RC(RC_MIN "{ };") }, { "the address of DNS", "options { port 954; listen-on { 127.0.0.1; }; remote-control { listen-on { 127.0.0.1; }; user \"a\"; tx-user \"b\"; }; };" },
        { "the address of DNS as a wildcard", "options { port 954; bind-address 0.0.0.0; remote-control { " RC_MIN " }; };" },
    };
    aml_iface_t lo = { .family = AF_INET, .addr = { 127, 0, 0, 1 }, .mask = { 255 } };
    aml_set_interfaces(&lo, 1);
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) expect_reject(bad[i][0], bad[i][1]);
    aml_set_interfaces(NULL, 0);
    char big[8000];
    for (int n = 128; n <= 129; n++) {
        size_t o = (size_t)snprintf(big, sizeof(big), "options { remote-control { " RC_MIN " allow-from { ");
        for (int i = 0; i < n; i++) o += (size_t)snprintf(big + o, sizeof(big) - o, "192.0.2.%d; ", i);
        snprintf(big + o, sizeof(big) - o, "}; }; };");
        if (n == 129) expect_reject("129 prefixes", big);
        else if (parse_ok(big, &cfg)) { CHECK(cfg.remote.allow_count == 128); free_server_config_fields(&cfg); }
    }
    /* the users: each case names one that is not possible */
    static const struct { const char *user, *tx, *more, *why; } U[] = {
        { "p3", "p4", "", NULL }, { "nobody-here", "p4", "", "user 'nobody-here' does not exist" }, { "p3", "nobody-here", "", "tx-user 'nobody-here' does not exist" }, { "uid0", "p4", "", "is root" }, { "p3", "gid0", "", "group of root" },
        { "p1", "p1alias", "", "of 'user' of remote-control" }, { "run", "p4", "", "karidns runs as" }, { "p3", "run", "", "karidns runs as" }, { "p3", "loader", "database { driver sqlite3; database-file \"/x\"; loader-user \"loader\"; };", "database loader" },
        { "p3", "p1alias", "", "of a plugin" }, { "p2", "p4", "", NULL },
    };
    int lookups = 0;
    for (size_t i = 0; i < sizeof(U) / sizeof(U[0]); i++) {
        char txt[900], err[300] = "";
        program_guard_live_t live;
        program_guard_who_t who[2];
        snprintf(txt, sizeof(txt), "options { user \"run\"; allow-program-zones yes; %s remote-control { listen-on { 192.0.2.1; }; user \"%s\"; tx-user \"%s\"; }; };"
                 "zone \"a.test\" { type program; program \"/bin/true\"; program-user \"%s\"; };", U[i].more, U[i].user, U[i].tx, strcmp(U[i].user, "p1") == 0 ? "p2" : "p1");
        if (!parse_ok(txt, &cfg)) continue;
        program_guard_live_from_cfg(&cfg, guard_lookup, guard_group_lookup, &lookups, &live);
        const bool ok = remote_control_users_check(&cfg, &live, guard_lookup, &lookups, who, err, sizeof(err));
        CHECK_MSG(ok == (U[i].why == NULL) && (ok || strstr(err, U[i].why)), "%s / %s: %d %s", U[i].user, U[i].tx, ok, err);
        if (ok && i == 0) {
            CHECK(who[0].uid == 202 && who[0].gid == 500 && who[1].uid == 203);
            /* and the other way round: a plugin that is configured later with one of these users */
            CHECK(live.ctrl[0].present && live.ctrl[0].uid == 202 && live.ctrl[1].uid == 203);
            guard_set_user(first_zone(&cfg), "p4");
            CHECK(program_zone_guard_check(&cfg, first_zone(&cfg), true, guard_lookup, &lookups, &live, err, sizeof(err)) == PROGRAM_GUARD_SAME_UID && strstr(err, "remote control channel"));
        }
        free_server_config_fields(&cfg);
    }
}

static void test_zone_program_and_forward(void) {
    printf("[TEST] program zones (program-*), forward zones, program-user inheritance...\n");
    server_config_t cfg;
    if (parse_ok("options { user \"nobody\"; allow-program-zones yes; program-zone-mode free; };"
                 "zone \"dyn.example\" { type program; program \"/usr/local/bin/backend\"; "
                 "program-args { \"--verbose\"; \"zone=dyn\"; }; program-user \"svc\"; "
                 "program-timeout 750; program-max-failures 3; program-reload-line yes; };"
                 "zone \"dyn2.example\" { type program; program \"/bin/true\"; };", &cfg)) {
        CHECK(cfg.allow_program_zones == true);
        CHECK_STR(cfg.user, "nobody");
        const zone_config_t *z1 = first_zone(&cfg);
        CHECK(z1 != NULL);
        if (z1) {
            CHECK_STR(zext(z1)->program_path, "/usr/local/bin/backend");
            CHECK(zext(z1)->program_args_count == 2);
            if (zext(z1)->program_args_count == 2) {
                CHECK_STR(zext(z1)->program_args[0], "--verbose");
                CHECK_STR(zext(z1)->program_args[1], "zone=dyn");
            }
            CHECK_STR(zext(z1)->program_user, "svc");
            CHECK(zext(z1)->program_timeout_ms == 750);
            CHECK(zext(z1)->program_max_failures == 3);
            CHECK(zext(z1)->program_reload_line == true);
            const zone_config_t *z2 = z1->next;
            CHECK(z2 != NULL);
            if (z2) {
                CHECK_STR(zext(z2)->program_path, "/bin/true");
                CHECK_STR(zext(z2)->program_user, "nobody");   /* inherited from options { user } (program-zone-mode free: the 0.7 behaviour) */
                CHECK(cfg.program_zone_mode == PROGRAM_ZONE_FREE);
                CHECK(zext(z2)->program_max_waiting == 0 && program_max_waiting_of(zext(z2)) == KARIDNS_PROGRAM_MAX_WAITING_DEFAULT);
                CHECK(zext(z2)->program_reload_line == false); /* 0.6.2: the RELOAD line is opt-in */
            }
        }
        free_server_config_fields(&cfg);
    }
    /* 0.8 A2: guarded (the default) does not take options { user } in the place of a missing program-user; program-zone-mode and program-max-waiting */
    if (parse_ok("options { user \"nobody\"; allow-program-zones yes; };"
                 "zone \"g1.example\" { type program; program \"/bin/true\"; program-max-waiting 16; };"
                 "zone \"g2.example\" { type program; program \"/bin/true\"; program-user \"svc\"; program-max-waiting 1; };", &cfg)) {
        CHECK(cfg.program_zone_mode == PROGRAM_ZONE_GUARDED);
        const zone_config_t *g1 = first_zone(&cfg);
        CHECK(g1 && zext(g1)->program_user == NULL);   /* no copy of options { user } */
        CHECK(g1 && zext(g1)->program_max_waiting == 16 && program_max_waiting_of(zext(g1)) == 16);
        CHECK(g1 && g1->next && zext(g1->next)->program_max_waiting == 1);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { program-zone-mode GUARDED; program-zone-mode Free; program-zone-mode guarded; };", &cfg)) {   /* (a later statement replaces: case does not matter) */
        CHECK(cfg.program_zone_mode == PROGRAM_ZONE_GUARDED);
        free_server_config_fields(&cfg);
    }
    expect_reject("program-zone-mode value missing", "options { program-zone-mode; };");
    expect_reject("program-zone-mode ';' missing", "options { program-zone-mode free };");
    expect_reject("program-zone-mode unknown value", "options { program-zone-mode jailed; };");
    expect_reject("program-max-waiting 0", "zone \"d.test\" { type program; program-max-waiting 0; };");
    expect_reject("program-max-waiting above the async threads", "zone \"d.test\" { type program; program-max-waiting 17; };");
    expect_reject("program-max-waiting not a number", "zone \"d.test\" { type program; program-max-waiting many; };");
    expect_reject("program-max-waiting value missing", "zone \"d.test\" { type program; program-max-waiting; };");
    expect_reject("program path missing", "zone \"d.test\" { type program; program; };");
    expect_reject("program ';' missing", "zone \"d.test\" { type program; program \"/bin/x\" };");
    expect_reject("program-args without braces", "zone \"d.test\" { type program; program-args foo; };");
    expect_reject("program-user missing", "zone \"d.test\" { type program; program-user; };");
    expect_reject("program-user ';' missing", "zone \"d.test\" { type program; program-user x };");
    expect_reject("program-timeout value missing", "zone \"d.test\" { type program; program-timeout; };");
    expect_reject("program-timeout ';' missing", "zone \"d.test\" { type program; program-timeout 5 };");
    expect_reject("program-max-failures value missing", "zone \"d.test\" { type program; program-max-failures; };");
    expect_reject("program-max-failures ';' missing", "zone \"d.test\" { type program; program-max-failures 5 };");
    /* 0.6.2 (audit): a value that is not a number, has garbage after it, or does not fit is an error (it was ignored or cut to 32 bits) */
    expect_reject("program-timeout not a number", "zone \"d.test\" { type program; program-timeout abc; };");
    expect_reject("program-timeout trailing garbage", "zone \"d.test\" { type program; program-timeout 750ms; };");
    expect_reject("program-timeout negative", "zone \"d.test\" { type program; program-timeout -1; };");
    expect_reject("program-timeout above 2^31-1", "zone \"d.test\" { type program; program-timeout 4294968296; };");
    expect_reject("program-timeout 0 (D-L8: 1..30000)", "zone \"d.test\" { type program; program-timeout 0; };");
    expect_reject("program-timeout above 30000 (D-L8)", "zone \"d.test\" { type program; program-timeout 30001; };");
    expect_reject("program-max-failures not a number", "zone \"d.test\" { type program; program-max-failures x; };");
    expect_reject("program-reload-line not a boolean", "zone \"d.test\" { type program; program-reload-line maybe; };");
    expect_reject("program-reload-line ';' missing", "zone \"d.test\" { type program; program-reload-line yes };");
    /* 0.6.2: at most KARIDNS_PROGRAM_ZONES_MAX (256) program zones */
    {
        size_t cap = 300 * 96;
        char *many = malloc(cap);
        CHECK(many != NULL);
        if (many) {
            for (int total = 256; total <= 257; total++) {
                size_t len = (size_t)snprintf(many, cap, "options { allow-program-zones yes; };");
                for (int i = 0; i < total; i++)
                    len += (size_t)snprintf(many + len, cap - len, "zone \"p%d.test\" { type program; program \"/bin/cat\"; };", i);
                if (total == 256) {
                    if (parse_ok(many, &cfg)) free_server_config_fields(&cfg);
                } else {
                    expect_reject("257 program zones", many);
                }
            }
            free(many);
        }
    }
    expect_reject("forward-timeout above 2^31-1", "zone \"f.test\" { type forward; forwarders { 192.0.2.53; }; forward-timeout 99999999999; };");
    expect_reject("forward-timeout 0 (D-L8: 1..30000)", "zone \"f.test\" { type forward; forwarders { 192.0.2.53; }; forward-timeout 0; };");
    expect_reject("forward-timeout above 30000 (D-L8)", "zone \"f.test\" { type forward; forwarders { 192.0.2.53; }; forward-timeout 30001; };");
    if (parse_ok("zone \"d.test\" { type program; program \"/bin/cat\"; program-timeout 30000; };\n"
                 "zone \"f.test\" { type forward; forwarders { 192.0.2.53; }; forward-timeout 30000; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);   /* (the upper bound itself is accepted) */
        CHECK(z && zext(z)->program_timeout_ms == 30000);
        free_server_config_fields(&cfg);
    }

    if (parse_ok("zone \"f.example\" { type forward; forwarders { 192.0.2.53; 198.51.100.53 port 5353; }; "
                 "forward-timeout 1500; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->forwarders_count == 2);
        if (z && zext(z)->forwarders_count == 2) {
            CHECK_STR(zext(z)->forwarders[0].ip, "192.0.2.53"); CHECK(zext(z)->forwarders[0].port == 53);
            CHECK(zext(z)->forwarders[1].port == 5353);
        }
        CHECK(z && zext(z)->forward_timeout_ms == 1500);
        free_server_config_fields(&cfg);
    }
    /* BIND 9.20 bin/named/server.c configure_forward(): an address without a port takes the `port` of its list, else options { port } (written
     * before or after the zone), else 53; an address with its own port keeps it */
    if (parse_ok("zone \"f.example\" { type forward; forwarders { 192.0.2.53; 198.51.100.53 port 5353; }; };\noptions { port 5300; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->forwarders_count == 2 && zext(z)->forwarders[0].port == 5300 && zext(z)->forwarders[1].port == 5353);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { port 5300; };\nview \"v\" { zone \"f.example\" { type forward; forwarders { 192.0.2.53; }; }; };", &cfg)) {
        const zone_config_t *z = zone_in_view(&cfg, "v", "f.example");
        CHECK(z && zext(z)->forwarders_count == 1 && zext(z)->forwarders[0].port == 5300);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { port 5300; };\nzone \"f.example\" { type forward; forwarders port 5400 { 192.0.2.53; 198.51.100.53 port 5401; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->forwarders_count == 2 && zext(z)->forwarders[0].port == 5400 && zext(z)->forwarders[1].port == 5401);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"f.example\" { type forward; forwarders { 192.0.2.53; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->forwarders_count == 1 && zext(z)->forwarders[0].port == 53);
        free_server_config_fields(&cfg);
    }
    expect_reject("forwarders list port 0", "zone \"f.test\" { type forward; forwarders port 0 { 192.0.2.53; }; };");
    expect_reject("forwarders list port without braces", "zone \"f.test\" { type forward; forwarders port 5400 192.0.2.53; };");
    expect_reject("forwarders without braces", "zone \"f.test\" { type forward; forwarders 192.0.2.53; };");
    expect_reject("forward-timeout value missing", "zone \"f.test\" { type forward; forward-timeout; };");
    expect_reject("forward-timeout ';' missing", "zone \"f.test\" { type forward; forward-timeout 5 };");
}

/* 0.6.1: alerts { } in options and in a zone */
static void test_alerts_block(void) {
    printf("[TEST] alerts block (options and zone)...\n");
    server_config_t cfg;
    if (parse_ok("options { alerts { interval 30; qps-above 200000; servfail-ratio-above 2.5; rrl-drops-above 1000; "
                 "transfer-failures-above 0; reload-failures-above 0; }; }; "
                 "zone \"a.test\" { type master; file \"a\"; alerts { qps-above 5; transfer-failures-above 3; }; }; "
                 "zone \"b.test\" { type master; file \"b\"; };", &cfg)) {
        CHECK(cfg.alerts.configured && cfg.alerts.interval == 30);
        CHECK(cfg.alerts.set[ALERT_QPS_ABOVE] && cfg.alerts.limit[ALERT_QPS_ABOVE] == 200000.0);
        CHECK(cfg.alerts.set[ALERT_SERVFAIL_RATIO_ABOVE] && cfg.alerts.limit[ALERT_SERVFAIL_RATIO_ABOVE] == 2.5);
        CHECK(cfg.alerts.set[ALERT_RRL_DROPS_ABOVE] && cfg.alerts.limit[ALERT_RRL_DROPS_ABOVE] == 1000.0);
        CHECK(cfg.alerts.set[ALERT_TRANSFER_FAILURES_ABOVE] && cfg.alerts.limit[ALERT_TRANSFER_FAILURES_ABOVE] == 0.0);
        CHECK(cfg.alerts.set[ALERT_RELOAD_FAILURES_ABOVE]);
        const zone_config_t *za = cfg.views ? cfg.views->zones : NULL;
        const zone_config_t *zb = za ? za->next : NULL;
        if (za && zb) {   /* (the list order is not the file order: find them by name) */
            if (strncmp(za->domain, "a.test", 6) != 0) { const zone_config_t *t = za; za = zb; zb = t; }
            CHECK(strncmp(za->domain, "a.test", 6) == 0);   /* (names are kept with the root label) */
            CHECK(zext(za)->alerts.configured && zext(za)->alerts.set[ALERT_QPS_ABOVE] && zext(za)->alerts.limit[ALERT_QPS_ABOVE] == 5.0);
            CHECK(!zext(za)->alerts.set[ALERT_SERVFAIL_RATIO_ABOVE]);
            CHECK(!zext(zb)->alerts.configured);
        } else {
            CHECK(false);
        }
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { alerts { qps-above 1; }; alerts { rrl-drops-above 2; }; };", &cfg)) {   /* a second block replaces the first */
        CHECK(!cfg.alerts.set[ALERT_QPS_ABOVE] && cfg.alerts.set[ALERT_RRL_DROPS_ABOVE] && cfg.alerts.interval == 0);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { alerts { }; };", &cfg)) {   /* an empty block is a warning, not an error */
        CHECK(cfg.alerts.configured);
        free_server_config_fields(&cfg);
    }
    /* limits, as the effective set of a zone: the zone's name wins, the options value fills the rest, reload-failures stays server-only */
    {
        alerts_config_t o, z;
        memset(&o, 0, sizeof(o));
        memset(&z, 0, sizeof(z));
        o.configured = true;
        o.set[ALERT_QPS_ABOVE] = true; o.limit[ALERT_QPS_ABOVE] = 100;
        o.set[ALERT_RELOAD_FAILURES_ABOVE] = true; o.limit[ALERT_RELOAD_FAILURES_ABOVE] = 0;
        o.set[ALERT_RRL_DROPS_ABOVE] = true; o.limit[ALERT_RRL_DROPS_ABOVE] = 9;
        z.configured = true;
        z.set[ALERT_QPS_ABOVE] = true; z.limit[ALERT_QPS_ABOVE] = 7;
        alert_limits_t l;
        alert_limits_for_zone(&o, &z, &l);
        CHECK(l.set[ALERT_QPS_ABOVE] && l.limit[ALERT_QPS_ABOVE] == 7);
        CHECK(l.set[ALERT_RRL_DROPS_ABOVE] && l.limit[ALERT_RRL_DROPS_ABOVE] == 9);
        CHECK(!l.set[ALERT_RELOAD_FAILURES_ABOVE] && !l.set[ALERT_SERVFAIL_RATIO_ABOVE]);
        alert_limits_for_server(&o, &l);
        CHECK(l.set[ALERT_QPS_ABOVE] && l.limit[ALERT_QPS_ABOVE] == 100 && l.set[ALERT_RELOAD_FAILURES_ABOVE]);
        alert_limits_for_zone(NULL, NULL, &l);
        CHECK(!l.set[ALERT_QPS_ABOVE]);
        alert_limits_for_server(NULL, &l);
        CHECK(!l.set[ALERT_QPS_ABOVE]);
        CHECK_STR(alert_kind_name(ALERT_SERVFAIL_RATIO_ABOVE), "servfail-ratio-above");
        CHECK_STR(alert_kind_name((alert_kind_t)99), "?");
        CHECK(alert_kind_in_zone(ALERT_QPS_ABOVE) && !alert_kind_in_zone(ALERT_RELOAD_FAILURES_ABOVE) && !alert_kind_in_zone((alert_kind_t)99));
    }
    expect_an_error("an unknown statement", "options { alerts { qps-over 5; }; };", "unknown statement 'qps-over'");
    expect_an_error("interval too small", "options { alerts { interval 9; }; };", "interval 9 is outside 10..3600");
    expect_an_error("interval too large", "options { alerts { interval 3601; }; };", "interval 3601 is outside 10..3600");
    expect_an_error("interval not whole", "options { alerts { interval 10.5; }; };", "interval 10.5 is outside");
    expect_an_error("ratio above 100", "options { alerts { servfail-ratio-above 101; }; };", "outside 0..100");
    expect_an_error("negative limit", "options { alerts { qps-above -1; }; };", "outside 0 and above");
    expect_an_error("not a number", "options { alerts { rrl-drops-above lots; }; };", "'lots' is not a number");
    expect_an_error("not finite", "options { alerts { qps-above nan; }; };", "is not a number");
    expect_an_error("missing semicolon", "options { alerts { qps-above 5 }; };", "missing ';' after 'qps-above'");
    expect_an_error("value missing", "options { alerts { qps-above }; };", "needs a number");
    expect_an_error("no brace", "options { alerts qps-above 5; };", "expected '{'");
    expect_an_error("block not closed with ;", "options { alerts { qps-above 5; } };", "missing ';' after '}'");
    expect_an_error("statement name expected", "options { alerts { ; }; };", "expected a statement name or '}'");
    expect_an_error("interval in a zone", "zone \"a.test\" { type master; file \"a\"; alerts { interval 20; }; };", "options { alerts { } } only");
    expect_an_error("reload-failures in a zone", "zone \"a.test\" { type master; file \"a\"; alerts { reload-failures-above 1; }; };", "options { alerts { } } only");
    expect_an_error("a zone block with an unknown statement", "zone \"a.test\" { type master; file \"a\"; alerts { frob 1; }; };", "unknown statement 'frob'");
    /* a database zone's settings text is hostile input: alerts is not one of its statements */
    {
        char err[256] = "";
        zone_ext_shared_t *s = db_settings_parse("alerts { qps-above 1; };", strlen("alerts { qps-above 1; };"), err, sizeof(err));
        CHECK(s == NULL);
        CHECK(strstr(err, "not allowed in the settings of a database zone") != NULL);
        if (s) zone_ext_shared_unref(s);
    }
}

static void test_zone_rate_limit(void) {
    printf("[TEST] rate-limit block (per zone)...\n");
    server_config_t cfg;
    if (parse_ok("zone \"r.test\" { type master; file \"z\"; rate-limit { responses-per-second 20; "
                 "nxdomains-per-second 5; errors-per-second 7; window 30; slip 4; log-only yes; early-drop true; "
                 "exempt-clients { 192.0.2.0/24; 10.0.0.1 port 5300; }; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z != NULL);
        if (z) {
            const rate_limit_config_t *r = &zext(z)->rrl;
            CHECK(r->configured == true);
            CHECK(r->responses_per_second == 20);
            CHECK(r->nodata_per_second == 20);            /* not set explicitly: follows responses-per-second */
            CHECK(r->nodata_per_second_set == false);
            CHECK(r->nxdomains_per_second == 5);
            CHECK(r->errors_per_second == 7);
            CHECK(r->window_seconds == 30);
            CHECK(r->slip == 4);
            CHECK(r->log_only == true);
            CHECK(r->early_drop == true);
            CHECK(r->exempt_clients && r->exempt_clients->count == 2);      /* `port` after an address: accepted as up to 0.7.0, no effect */
        }
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { rate-limit { responses-per-second 50; nodata-per-second 9; log-only no; "
                 "early-drop 1; }; };", &cfg)) {
        CHECK(cfg.rrl.responses_per_second == 50);
        CHECK(cfg.rrl.nodata_per_second == 9);
        CHECK(cfg.rrl.nodata_per_second_set == true);
        CHECK(cfg.rrl.log_only == false);
        CHECK(cfg.rrl.early_drop == true);
        free_server_config_fields(&cfg);
    }
    /* F-1 (review 2026-11-22): an invalid number is a configuration error, as for every other numeric option (it was a warning and the
     * default stayed); an unknown option is still a warning only */
    expect_reject("rate-limit window 0", "options { rate-limit { window 0; }; };");
    expect_reject("rate-limit slip -1", "options { rate-limit { slip -1; }; };");
    expect_reject("rate-limit nodata-per-second x", "options { rate-limit { nodata-per-second x; }; };");
    expect_reject("rate-limit responses-per-second -5", "options { rate-limit { responses-per-second -5; }; };");
    expect_reject("rate-limit responses-per-second > INT_MAX", "options { rate-limit { responses-per-second 2147483648; }; };");
    expect_reject("rate-limit window > INT_MAX", "options { rate-limit { window 4294967297; }; };");
    expect_reject("rate-limit ipv4-prefix-length 33", "options { rate-limit { ipv4-prefix-length 33; }; };");
    expect_reject("rate-limit ipv6-prefix-length 129", "options { rate-limit { ipv6-prefix-length 129; }; };");
    expect_reject("rate-limit in a zone", "zone \"r.test\" { type master; file \"z\"; rate-limit { errors-per-second 1x; }; };");
    expect_an_error("rate-limit: the message names the option and the range", "options { rate-limit { window 0; }; };",
                    "rate-limit: invalid value '0' for 'window' (an integer 1-2147483647)");
    if (parse_ok("options { rate-limit { window 7; slip 0; }; };", &cfg)) {
        CHECK(cfg.rrl.window_seconds == 7);
        CHECK(cfg.rrl.slip == 0);
        free_server_config_fields(&cfg);
    }
    /* H6-2 (R3 PR 3): an option that is not one of the BIND rate-limit options is an error; a misspelt limit used to stay 0 = no limit */
    expect_an_error("rate-limit: an unknown option", "options { rate-limit { responses-per-second 5; some-future-knob 1; }; };",
                    "rate-limit: unknown option 'some-future-knob'");
    expect_an_error("rate-limit: a misspelt limit", "zone \"r.test\" { type master; file \"z\"; rate-limit { response-per-second 5; }; };",
                    "rate-limit: unknown option 'response-per-second'");
    /* D-05: BIND options: prefix lengths, referrals-per-second (defaults to responses-per-second),
     * all-per-second; qps-scale / min-table-size / max-table-size are accepted but have no effect */
    if (parse_ok("options { rate-limit { responses-per-second 8; all-per-second 30; ipv4-prefix-length 32; "
                 "ipv6-prefix-length 64; qps-scale 250; min-table-size 500; max-table-size 20000; }; };", &cfg)) {
        CHECK(cfg.rrl.referrals_per_second == 8);
        CHECK(cfg.rrl.referrals_per_second_set == false);
        CHECK(cfg.rrl.all_per_second == 30);
        CHECK(cfg.rrl.ipv4_prefix_length == 32 && cfg.rrl.ipv4_prefix_length_set);
        CHECK(cfg.rrl.ipv6_prefix_length == 64 && cfg.rrl.ipv6_prefix_length_set);
        free_server_config_fields(&cfg);
    }
    /* the table sizes are named at debug 1 only (0.7.1), qps-scale would change the limits: a warning */
    expect_debug("rate-limit table sizes", "options { rate-limit { responses-per-second 8;\n min-table-size 500; max-table-size 20000; }; };",
                 "line 2: rate-limit: 'min-table-size' has no effect|rate-limit: 'max-table-size' has no effect");
    if (ok_with("rate-limit qps-scale", "options { rate-limit { responses-per-second 8; qps-scale 250; }; };", "'qps-scale' is accepted for BIND compatibility but has no effect", &cfg))
        free_server_config_fields(&cfg);
    if (parse_ok("options { rate-limit { responses-per-second 8; referrals-per-second 3; ipv4-prefix-length 0; "
                 "ipv6-prefix-length 128; }; };", &cfg)) {
        CHECK(cfg.rrl.referrals_per_second == 3 && cfg.rrl.referrals_per_second_set);
        CHECK(cfg.rrl.ipv4_prefix_length == 0 && cfg.rrl.ipv4_prefix_length_set);   /* the ends of the ranges */
        CHECK(cfg.rrl.ipv6_prefix_length == 128 && cfg.rrl.ipv6_prefix_length_set);
        free_server_config_fields(&cfg);
    }
    expect_reject("rate-limit without braces", "options { rate-limit yes; };");
    expect_reject("rate-limit value missing", "options { rate-limit { window; }; };");
    expect_reject("rate-limit ';' missing after value", "options { rate-limit { window 5 }; };");
    expect_reject("rate-limit ';' missing after block", "options { rate-limit { window 5; } };");
    expect_reject("rate-limit non-string key", "options { rate-limit { { }; }; };");
    expect_reject("exempt-clients without braces", "options { rate-limit { exempt-clients 192.0.2.4; }; };");
}

/* ------------------------------------------------------------------------ */
static void test_acl_lists(void) {
    printf("[TEST] allow-transfer / allow-update ACL lists incl. negation...\n");
    server_config_t cfg;
    char txt[1024];
    static const char *keydef_tmpl = "key \"k1\" { algorithm hmac-sha256; secret \"%s\"; };";
    char keydef[256];
    snprintf(keydef, sizeof(keydef), keydef_tmpl, SECRET_OK);

    /* allow-transfer: addresses stay in the ACL, `key` entries go to the zone's TSIG key list */
    snprintf(txt, sizeof(txt), "%s zone \"a.test\" { type master; file \"z\"; "
             "allow-transfer { 192.0.2.1; key k1; 198.51.100.0/24; }; };", keydef);
    if (parse_ok(txt, &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->allow_transfer_count == 2);
        if (z && zext(z)->allow_transfer_count == 2) {
            CHECK_STR(zext(z)->allow_transfer[0], "192.0.2.1");
            CHECK_STR(zext(z)->allow_transfer[1], "198.51.100.0/24");
        }
        CHECK(z && zext(z)->tsig_keys_count == 1);
        if (z && zext(z)->tsig_keys_count == 1) CHECK_STR(zext(z)->tsig_keys[0], "k1");
        CHECK(z && zext(z)->allow_transfer_parsed != NULL);
        free_server_config_fields(&cfg);
    }
    /* allow-update: a key is kept in the list itself */
    snprintf(txt, sizeof(txt), "%s zone \"a.test\" { type master; file \"z\"; "
             "allow-update { 192.0.2.0/24; key k1; }; };", keydef);
    if (parse_ok(txt, &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->allow_update_count == 2);
        if (z && zext(z)->allow_update_count == 2) { CHECK_STR(zext(z)->allow_update[0], "192.0.2.0/24"); CHECK_STR(zext(z)->allow_update[1], "k1"); }
        free_server_config_fields(&cfg);
    }
    /* single negated entry */
    if (parse_ok("zone \"a.test\" { type master; file \"z\"; allow-transfer { ! 192.0.2.9; 192.0.2.0/24; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->allow_transfer_count == 2);
        if (z && zext(z)->allow_transfer_count == 2) { CHECK_STR(zext(z)->allow_transfer[0], "!192.0.2.9"); CHECK_STR(zext(z)->allow_transfer[1], "192.0.2.0/24"); }
        free_server_config_fields(&cfg);
    }
    /* negated block: every member is negated, `any` disappears (BIND: !{ x; any; } == !x) */
    if (parse_ok("zone \"a.test\" { type master; file \"z\"; allow-transfer { ! { 10.0.0.0/8; any; }; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->allow_transfer_count == 1);
        if (z && zext(z)->allow_transfer_count == 1) CHECK_STR(zext(z)->allow_transfer[0], "!10.0.0.0/8");
        free_server_config_fields(&cfg);
    }
    /* double negation inside a negated block cancels: !{ !x; } == x */
    if (parse_ok("zone \"a.test\" { type master; file \"z\"; allow-transfer { ! { !192.0.2.1; }; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->allow_transfer_count == 1);
        if (z && zext(z)->allow_transfer_count == 1) CHECK_STR(zext(z)->allow_transfer[0], "192.0.2.1");
        free_server_config_fields(&cfg);
    }
    /* `any` at top level is an ordinary entry */
    if (parse_ok("zone \"a.test\" { type master; file \"z\"; allow-update { any; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->allow_update_count == 1 && strcmp(zext(z)->allow_update[0], "any") == 0);
        free_server_config_fields(&cfg);
    }

    expect_reject("allow-transfer without braces", "zone \"a.test\" { type master; allow-transfer any; };");
    expect_reject("allow-transfer unterminated", "zone \"a.test\" { type master; allow-transfer { 192.0.2.4; ");
    expect_reject("key without name", "zone \"a.test\" { type master; allow-transfer { key ; }; };");
    expect_reject("negated block without ';'", "zone \"a.test\" { type master; allow-transfer { ! { 10.0.0.0/8; } }; };");
    expect_reject("'!' at end of list", "zone \"a.test\" { type master; allow-transfer { ! }; };");
    expect_reject("undefined allow-transfer key", "zone \"a.test\" { type master; allow-transfer { key nokey; }; };");
}

/* ------------------------------------------------------------------------ */
static void test_tsig_key_blocks(void) {
    printf("[TEST] key { } blocks: algorithms, secrets, structure errors, duplicates...\n");
    server_config_t cfg;
    char txt[1024];

    static const char *algs[] = {
        "hmac-md5", "hmac-md5.sig-alg.reg.int", "hmac-sha1", "hmac-sha224",
        "hmac-sha256", "hmac-sha384", "hmac-sha512",
    };
    for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        snprintf(txt, sizeof(txt), "key \"k\" { algorithm %s; secret \"%s\"; };", algs[i], SECRET_OK);
        if (parse_ok(txt, &cfg)) {
            CHECK(cfg.keys != NULL);
            if (cfg.keys) {
                CHECK_STR(cfg.keys->name, "k");
                CHECK_STR(cfg.keys->algorithm, algs[i]);
                CHECK_STR(cfg.keys->secret, SECRET_OK);
            }
            free_server_config_fields(&cfg);
        }
    }

    /* The secret decodes to 32 bytes; expected bytes computed independently with Python base64. */
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; secret \"%s\"; };", SECRET_OK);
    if (parse_ok(txt, &cfg)) {
        static const uint8_t first8[8] = { 0x93, 0xb7, 0xbc, 0xbd, 0x6f, 0x1f, 0xd1, 0x6e };
        CHECK(cfg.keys && cfg.keys->secret_decoded_len == 32);
        if (cfg.keys) {
            CHECK(memcmp(cfg.keys->secret_decoded, first8, 8) == 0);
            CHECK(cfg.keys->secret_decoded[31] == 0x45);
        }
        free_server_config_fields(&cfg);
    }

    /* two keys are kept in definition order */
    snprintf(txt, sizeof(txt), "key \"a\" { algorithm hmac-sha256; secret \"%s\"; };"
             "key \"b\" { algorithm hmac-sha512; secret \"%s\"; };", SECRET_OK, SECRET_OK);
    if (parse_ok(txt, &cfg)) {
        CHECK(cfg.keys && cfg.keys->next);
        if (cfg.keys && cfg.keys->next) { CHECK_STR(cfg.keys->name, "a"); CHECK_STR(cfg.keys->next->name, "b"); }
        free_server_config_fields(&cfg);
    }

    /* an unknown property inside key{} is a configuration error (it used to be skipped; see test_strict_options_and_key) */
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; comment { x; }; secret \"%s\"; };", SECRET_OK);
    expect_reject("unknown property inside key", txt);

    /* rejections */
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha3; secret \"%s\"; };", SECRET_OK);
    expect_reject("unsupported algorithm", txt);
    expect_reject("empty secret", "key \"k\" { algorithm hmac-sha256; secret \"\"; };");
    {
        char longsecret[512];
        memset(longsecret, 'A', 400);          /* 400 base64 chars > 256 decoded bytes */
        longsecret[400] = '\0';
        snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; secret \"%s\"; };", longsecret);
        expect_reject("secret too long", txt);
    }
    snprintf(txt, sizeof(txt), "key \"Dup\" { algorithm hmac-sha256; secret \"%s\"; };"
             "key \"dup\" { algorithm hmac-sha256; secret \"%s\"; };", SECRET_OK, SECRET_OK);
    expect_reject("duplicate key (case-insensitive)", txt);

    expect_reject("key name missing", "key { algorithm hmac-sha256; };");
    expect_reject("'{' missing", "key \"k\" \"x\";");
    expect_reject("property is not a string", "key \"k\" { ; };");
    expect_reject("algorithm value missing", "key \"k\" { algorithm; };");
    expect_reject("algorithm ';' missing", "key \"k\" { algorithm hmac-sha256 };");
    expect_reject("secret ';' missing", "key \"k\" { secret \"QUJD\" };");
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; secret \"%s\"; }", SECRET_OK);
    expect_reject("final ';' missing", txt);
}

/* external audit 2026-12 (F-27, F-64): a secret of white space or '=' decodes to no key at all, the sample placeholder is refused wherever a key is
 * used (also with white space round it, and as the tsig-key of a zone), and an alerts interval outside uint32_t is an error (not a cast of it) */
static void test_audit_gemini_config(void) {
    printf("[TEST] audit: blank key secrets, placeholder as a zone tsig-key, alerts interval range...\n");
    char txt[768];
    expect_reject("key secret of blanks", "key \"k\" { algorithm hmac-sha256; secret \"   \"; };");
    expect_reject("control-channel secret of blanks", "control-channel { secret \"   \"; };");
    snprintf(txt, sizeof(txt), "key \"k1\" { algorithm hmac-sha256; secret \"%s\"; };"
             "zone \"x.test\" { type slave; file \"z\"; masters { 192.0.2.1; }; tsig-key k1; };", KARIDNS_SAMPLE_SECRET_PLACEHOLDER);
    expect_reject("sample placeholder as the tsig-key of a zone", txt);
    snprintf(txt, sizeof(txt), "key \"k1\" { algorithm hmac-sha256; secret \"  %s \"; };"
             "zone \"x.test\" { type slave; file \"z\"; masters { 192.0.2.1; }; tsig-key k1; };", KARIDNS_SAMPLE_SECRET_PLACEHOLDER);
    expect_reject("sample placeholder with blanks round it as the tsig-key of a zone", txt);
    snprintf(txt, sizeof(txt), "control-channel { secret \" %s\"; };", KARIDNS_SAMPLE_SECRET_PLACEHOLDER);
    expect_reject("control-channel placeholder with a blank before it", txt);
    server_config_t cfg;
    snprintf(txt, sizeof(txt), "key \"k1\" { algorithm hmac-sha256; secret \"%s\"; };"
             "zone \"x.test\" { type slave; file \"z\"; masters { 192.0.2.1; }; tsig-key k1; };", SECRET_OK);
    if (parse_ok(txt, &cfg)) free_server_config_fields(&cfg);   /* (a real secret still goes) */
    expect_reject("alerts interval below zero", "options { alerts { interval -1; }; };");
    expect_reject("alerts interval above uint32_t", "options { alerts { interval 1e20; }; };");
    expect_reject("alerts interval of 2^32", "options { alerts { interval 4294967296; }; };");
}

/* control-channel { allow-group }: a number, a name that exists, the unknown ones, and the capability-mode rule for a reload */
extern _Atomic bool g_capsicum_enabled;
static void test_control_allow_group(void) {
    printf("[TEST] control-channel allow-group...\n");
    server_config_t cfg;
    char txt[512];
    if (parse_ok("control-channel { allow-group 4242; };", &cfg)) {
        CHECK(cfg.control.has_allow_gid && cfg.control.allow_gid == 4242);
        CHECK_STR(cfg.control.allow_group, "4242");
        free_server_config_fields(&cfg);
    }
    if (parse_ok("control-channel { allow-group \"0\"; };", &cfg)) { CHECK(cfg.control.has_allow_gid && cfg.control.allow_gid == 0); free_server_config_fields(&cfg); }
    if (parse_ok("control-channel { };", &cfg)) { CHECK(!cfg.control.has_allow_gid && cfg.control.allow_group == NULL); free_server_config_fields(&cfg); }
    struct group *g = getgrgid(0);          /* the group of gid 0 exists on every host, whatever its name (wheel, root) */
    if (g) {
        snprintf(txt, sizeof(txt), "control-channel { allow-group \"%s\"; allow-group \"%s\"; };", g->gr_name, g->gr_name);
        if (parse_ok(txt, &cfg)) {   /* written twice: the last one replaces the first */
            CHECK(cfg.control.has_allow_gid && cfg.control.allow_gid == 0);
            CHECK_STR(cfg.control.allow_group, g->gr_name);
            free_server_config_fields(&cfg);
        }
        /* a reload runs in capability mode: the name that start-up resolved still works, a new one is refused with the reason */
        char known[256];
        snprintf(known, sizeof(known), "%s", g->gr_name);
        g_capsicum_enabled = true;
        snprintf(txt, sizeof(txt), "control-channel { allow-group \"%s\"; };", known);
        if (parse_ok(txt, &cfg)) { CHECK(cfg.control.allow_gid == 0); free_server_config_fields(&cfg); }
        expect_an_error("a name not resolved at start-up cannot be looked up in capability mode", "control-channel { allow-group \"never_looked_up_grp\"; };",
                        "allow-group|never_looked_up_grp|cannot be looked up now");
        if (parse_ok("control-channel { allow-group 77; };", &cfg)) { CHECK(cfg.control.allow_gid == 77); free_server_config_fields(&cfg); }   /* a number needs no lookup */
        g_capsicum_enabled = false;
    }
    expect_an_error("unknown group", "control-channel { allow-group \"no_such_group_here\"; };", "line 1|control-channel: allow-group: group 'no_such_group_here' not found");
    expect_an_error("bad number", "control-channel { allow-group \"12x\"; };", "allow-group: '12x' is not a valid group id");
    expect_an_error("too large a number", "control-channel { allow-group 4294967295; };", "is not a valid group id");
    expect_an_error("empty", "control-channel { allow-group \"\"; };", "allow-group: the group is empty");
    expect_an_error("value missing", "control-channel { allow-group; };", "");
    expect_an_error("the unknown-option message names allow-group", "control-channel { frobnicate yes; };", "algorithm, allow-group, keys");
}

/* control-channel { keys { } }: restricted control keys (KariDNS 0.6.0) */
#define SECRET_B "c2VjcmV0MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3OA=="   /* "secret123456789012345678901234567 8" (34 octets) */
#define SECRET_C "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="                /* "ABCDEFGHIJKLMNOPQRSTUVWXYZ" */
#define CK_KEYS "key \"admin\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };\n" \
                "key \"web\" { algorithm hmac-sha512; secret \"" SECRET_B "\"; };\n" \
                "key \"ro\" { algorithm hmac-sha1; secret \"" SECRET_C "\"; };\n"

static void test_control_keys(void) {
    printf("[TEST] control-channel keys { }...\n");
    server_config_t cfg;
    char txt[2048];

    /* the forms: full power, read-only, read-only with allow-commands (both orders), read-only no; the key statements may come after */
    snprintf(txt, sizeof(txt),
             "control-channel { socket \"/s\"; secret \"QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\"; keys { \"admin\"; \"web\" read-only yes "
             "allow-commands { reload-zone; rollback; }; ro read-only yes; }; };\n" CK_KEYS);
    if (parse_ok(txt, &cfg)) {
        CHECK(cfg.control.nkeys == 3);
        CHECK_STR(cfg.control.keys[0].name, "admin");
        CHECK(cfg.control.keys[0].perm == CTLP_FULL);
        CHECK_STR(cfg.control.keys[0].algorithm, "hmac-sha256");
        CHECK(cfg.control.keys[0].secret_decoded_len == 32 && memcmp(cfg.control.keys[0].secret_decoded, cfg.keys->secret_decoded, 32) == 0);
        CHECK_STR(cfg.control.keys[1].name, "web");
        CHECK(cfg.control.keys[1].perm == (CTLP_READ | CTLP_RELOAD_ZONE | CTLP_ROLLBACK));
        CHECK_STR(cfg.control.keys[1].algorithm, "hmac-sha512");
        CHECK(cfg.control.keys[1].secret_decoded_len == 34);
        CHECK(memcmp(cfg.control.keys[1].secret_decoded, "secret123456789012345678901234567", 33) == 0);
        CHECK_STR(cfg.control.keys[2].name, "ro");
        CHECK(cfg.control.keys[2].perm == CTLP_READ);
        CHECK(strstr(cfg.control.keys[1].loc, "line ") == cfg.control.keys[1].loc);
        CHECK(cfg.control.secret_decoded_len == 32);       /* the unnamed secret is still there, and is not one of the keys */
        free_server_config_fields(&cfg);
    }
    snprintf(txt, sizeof(txt),
             CK_KEYS "control-channel { keys { Web allow-commands { notify; retransfer; reload; reconfig; stop; } read-only yes; "
             "\"ADMIN.\" read-only no; }; };");
    if (parse_ok(txt, &cfg)) {      /* key names are DNS names: case and the final dot do not matter; the order of the two clauses is free */
        CHECK(cfg.control.nkeys == 2);
        CHECK(cfg.control.keys[0].perm == (CTLP_READ | CTLP_NOTIFY | CTLP_RETRANSFER | CTLP_RELOAD | CTLP_RECONFIG | CTLP_STOP));
        CHECK(cfg.control.keys[1].perm == CTLP_FULL);
        CHECK_STR(cfg.control.keys[0].algorithm, "hmac-sha512");
        free_server_config_fields(&cfg);
    }
    /* 0.7: allow-commands { trace; } (trace and notrace); a key without allow-commands: a full key has it, a read-only key does not */
    snprintf(txt, sizeof(txt), CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands { trace; }; \"admin\"; }; };");
    if (parse_ok(txt, &cfg)) {
        CHECK(cfg.control.nkeys == 2 && cfg.control.keys[0].perm == (CTLP_READ | CTLP_TRACE));
        CHECK((cfg.control.keys[1].perm & CTLP_TRACE) != 0);
        free_server_config_fields(&cfg);
    }
    snprintf(txt, sizeof(txt), CK_KEYS "control-channel { keys { }; };");
    if (parse_ok(txt, &cfg)) { CHECK(cfg.control.enabled && cfg.control.nkeys == 0 && cfg.control.keys == NULL); free_server_config_fields(&cfg); }
    snprintf(txt, sizeof(txt), CK_KEYS "control-channel { keys { \"admin\"; }; keys { \"web\" read-only yes; }; };");
    if (parse_ok(txt, &cfg)) { CHECK(cfg.control.nkeys == 2); free_server_config_fields(&cfg); }   /* two keys statements add up */
    /* a key used for the control channel is a key like any other: the statement is still the TSIG key */
    snprintf(txt, sizeof(txt), CK_KEYS "control-channel { keys { \"admin\"; }; }; zone \"example.com\" { type master; file \"z\"; allow-transfer { key admin; }; };");
    if (parse_ok(txt, &cfg)) { CHECK(cfg.control.nkeys == 1); free_server_config_fields(&cfg); }

    /* the errors, each with the place and the reason */
    expect_an_error("unknown key", CK_KEYS "control-channel { keys { \"nokey\"; }; };", "line |control-channel keys|unknown key 'nokey'");
    expect_an_error("key defined only in a view", "view \"v\" { match-clients { any; }; key \"vk\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; }; };\n"
                    "control-channel { keys { \"vk\"; }; };", "unknown key 'vk'|top-level key");
    expect_an_error("key listed twice", CK_KEYS "control-channel { keys { \"web\"; \"admin\"; \"WEB\" read-only yes; }; };",
                    "key 'WEB' is listed twice|first at line");
    expect_an_error("two keys with one secret", "key \"a\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };\n"
                    "key \"b\" { algorithm hmac-sha512; secret \"" SECRET_OK "\"; };\ncontrol-channel { keys { \"a\"; \"b\"; }; };",
                    "key 'b' has the same secret as key 'a'");
    expect_an_error("a key with the secret of the unnamed one", CK_KEYS "control-channel { secret \"" SECRET_OK "\"; keys { \"admin\"; }; };",
                    "key 'admin' has the same secret as the control-channel secret");
    expect_an_error("allow-commands without read-only", CK_KEYS "control-channel { keys { \"web\" allow-commands { reload-zone; }; }; };",
                    "key 'web'|allow-commands needs 'read-only yes'|line ");
    expect_an_error("allow-commands with read-only no", CK_KEYS "control-channel { keys { \"web\" read-only no allow-commands { stop; }; }; };",
                    "allow-commands needs 'read-only yes'");
    expect_an_error("unknown command", CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands { restart; }; }; };",
                    "allow-commands: 'restart' is not a command that can be allowed|retransfer, rollback, trace;");
    expect_an_error("notrace is not a name (trace allows both)", CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands { notrace; }; }; };",
                    "'notrace' is not a command that can be allowed");
    expect_an_error("test-only command", CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands { evict; }; }; };",
                    "'evict' is not a command that can be allowed");
    expect_an_error("read-only command in allow-commands", CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands { status; }; }; };",
                    "'status' is not a command that can be allowed|always allowed for a read-only key");
    expect_an_error("read-only twice", CK_KEYS "control-channel { keys { \"web\" read-only yes read-only no; }; };", "'read-only' is given twice");
    expect_an_error("allow-commands twice", CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands { stop; } allow-commands { stop; }; }; };",
                    "'allow-commands' is given twice");
    expect_an_error("read-only value", CK_KEYS "control-channel { keys { \"web\" read-only maybe; }; };", "read-only: invalid value 'maybe'");
    expect_an_error("unknown clause", CK_KEYS "control-channel { keys { \"web\" write yes; }; };", "expected 'read-only', 'allow-commands' or ';' but found 'write'");
    expect_an_error("'{' missing", CK_KEYS "control-channel { keys \"web\"; };", "expected '{'");
    expect_an_error("'{' after allow-commands missing", CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands reload; }; };",
                    "expected '{' after allow-commands");
    expect_an_error("name expected", CK_KEYS "control-channel { keys { { }; }; };", "expected a key name or '}'");
    expect_an_error("command name expected", CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands { { }; }; }; };",
                    "expected a command name or '}'");
    expect_an_error("';' after a command missing", CK_KEYS "control-channel { keys { \"web\" read-only yes allow-commands { stop reload; }; }; };",
                    "expected ';' after the command name");
    expect_an_error("';' after keys missing", CK_KEYS "control-channel { keys { \"web\"; } };", "expected ';'");
    expect_an_error("the unknown-option message lists keys", "control-channel { frobnicate yes; };", "supported: socket, secret, algorithm, allow-group, keys");

    /* the permission of each command; reload with a zone and without are different commands */
    CHECK(control_command_perm("reload", false) == CTLP_RELOAD);
    CHECK(control_command_perm("reload", true) == CTLP_RELOAD_ZONE);
    CHECK(control_command_perm("reconfig", false) == CTLP_RECONFIG);
    CHECK(control_command_perm("stop", false) == CTLP_STOP);
    CHECK(control_command_perm("notify", true) == CTLP_NOTIFY);
    CHECK(control_command_perm("retransfer", true) == CTLP_RETRANSFER);
    CHECK(control_command_perm("rollback", true) == CTLP_ROLLBACK);
    CHECK(control_command_perm("status", false) == CTLP_READ && control_command_perm("zonestatus", true) == CTLP_READ);
    CHECK(control_command_perm("observatory", false) == CTLP_READ && control_command_perm("dbstatus", false) == CTLP_READ);
    CHECK(control_command_perm("stats", false) == CTLP_READ && control_command_perm("obspage", true) == CTLP_READ);   /* karictl stats (0.6.1) */
    CHECK(control_command_perm("plugins", false) == CTLP_READ && control_command_perm("plugins", true) == CTLP_READ && control_command_perm("ipcstats", false) == CTLP_READ && control_command_perm("replstatus", false) == CTLP_READ && control_command_perm("replstatus", true) == CTLP_READ);   /* 0.8 A2: karictl plugins is read-only */
    CHECK(control_command_perm("evict", true) == CTLP_OTHER && control_command_perm("xfr-fail", true) == CTLP_OTHER);
    CHECK(control_command_perm("", false) == CTLP_OTHER && control_command_perm("bogus", true) == CTLP_OTHER && control_command_perm(NULL, false) == CTLP_OTHER);
    CHECK(control_command_perm("RELOAD", false) == CTLP_OTHER);          /* the server compares the command case-sensitively: so does the permission */
    CHECK(control_command_perm("trace", false) == CTLP_TRACE && control_command_perm("trace", true) == CTLP_TRACE);   /* 0.7 */
    CHECK(control_command_perm("notrace", false) == CTLP_TRACE && control_command_perm("TRACE", true) == CTLP_OTHER);
    CHECK((CTLP_FULL & CTLP_TRACE) != 0 && (CTLP_FULL & CTLP_OTHER) != 0 && (CTLP_READ & CTLP_TRACE) == 0);
    /* a full key reaches every class, a read-only key only the read-only commands and what allow-commands added */
    const char *cmds[] = { "reload", "reconfig", "stop", "notify", "retransfer", "rollback", "status", "zonestatus", "evict", "bogus", "trace", "notrace" };
    for (size_t i = 0; i < sizeof(cmds) / sizeof(cmds[0]); i++) {
        CHECK((CTLP_FULL & control_command_perm(cmds[i], true)) != 0);
        CHECK((CTLP_FULL & control_command_perm(cmds[i], false)) != 0);
        bool ro_ok = control_command_perm(cmds[i], true) == CTLP_READ;
        CHECK(((CTLP_READ & control_command_perm(cmds[i], true)) != 0) == ro_ok);
    }
    CHECK(control_perm_from_name("reload") == CTLP_RELOAD && control_perm_from_name("reload-zone") == CTLP_RELOAD_ZONE);
    CHECK(control_perm_from_name("reconfig") == CTLP_RECONFIG && control_perm_from_name("stop") == CTLP_STOP);
    CHECK(control_perm_from_name("notify") == CTLP_NOTIFY && control_perm_from_name("retransfer") == CTLP_RETRANSFER);
    CHECK(control_perm_from_name("rollback") == CTLP_ROLLBACK && control_perm_from_name("trace") == CTLP_TRACE && control_perm_from_name("notrace") == 0);
    CHECK(control_perm_from_name("status") == 0 && control_perm_from_name("evict") == 0 && control_perm_from_name("") == 0 && control_perm_from_name(NULL) == 0);
}

/* config_tsig_key_used(): every place that names a key as a TSIG key is found, a key that is only a control-channel key is not */
static void test_tsig_key_used(void) {
    printf("[TEST] config_tsig_key_used...\n");
    static const struct { const char *label, *conf, *where; } t[] = {
        { "zone allow-transfer", "zone \"a.test\" { type master; file \"z\"; allow-transfer { key admin; }; };", "zone 'a.test.' allow-transfer" },
        { "zone allow-update", "zone \"a.test\" { type master; file \"z\"; allow-update { key admin; }; };", "zone 'a.test.' allow-update" },
        { "zone allow-notify", "zone \"a.test\" { type secondary; file \"z\"; primaries { 192.0.2.1; }; allow-notify { key admin; }; };", "allow-notify" },
        { "zone allow-query", "zone \"a.test\" { type master; file \"z\"; allow-query { key admin; }; };", "allow-query" },
        { "zone tsig-key", "zone \"a.test\" { type secondary; file \"z\"; primaries { 192.0.2.1; }; tsig-key admin; };", "tsig-key" },
        { "primaries key", "zone \"a.test\" { type secondary; file \"z\"; primaries { 192.0.2.1 key admin; }; };", "primaries" },
        { "zone also-notify key", "zone \"a.test\" { type master; file \"z\"; also-notify { 192.0.2.7 key admin; }; };", "also-notify" },
        { "options also-notify key", "options { also-notify { 192.0.2.7 key admin; }; };", "options also-notify" },
        { "named list entry", "primaries l { 192.0.2.8 key admin; };", "list 'l'" },
        { "server keys", "server 192.0.2.9 { keys admin; };", "server statement at" },
        { "update-policy", "zone \"a.test\" { type master; file \"z\"; update-policy { grant admin zonesub ANY; }; };", "update-policy" },
        { "options allow-query", "options { allow-query { key admin; }; };", "options allow-query" },
        { "acl block", "acl trusted { key admin; };", "acl 'trusted'" },
        { "view allow-transfer", "view \"v\" { match-clients { any; }; allow-transfer { key admin; }; };", "view 'v' allow-transfer" },
        { "view match-clients", "view \"v\" { match-clients { key admin; }; };", "view 'v' match-clients" },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        char txt[1536], where[300];
        server_config_t cfg;
        snprintf(txt, sizeof(txt), CK_KEYS "%s\ncontrol-channel { keys { \"admin\"; }; };", t[i].conf);
        if (!parse_ok(txt, &cfg)) { printf("         (%s)\n", t[i].label); continue; }
        bool used = config_tsig_key_used(&cfg, "admin", where, sizeof(where));
        CHECK_MSG(used, "%s: not found", t[i].label);
        CHECK_MSG(used && strstr(where, t[i].where) != NULL, "%s: where is '%s'", t[i].label, where);
        CHECK_MSG(!config_tsig_key_used(&cfg, "ro", where, sizeof(where)), "%s: 'ro' is not used", t[i].label);
        CHECK(config_tsig_key_used(&cfg, "ADMIN.", where, sizeof(where)) == used);       /* a DNS name: case and the final dot do not matter */
        free_server_config_fields(&cfg);
    }
    server_config_t cfg;
    char where[64] = "x";
    if (parse_ok(CK_KEYS "control-channel { keys { \"admin\"; }; };", &cfg)) {      /* listed in control-channel only: not a TSIG use */
        CHECK(!config_tsig_key_used(&cfg, "admin", where, sizeof(where)) && where[0] == '\0');
        CHECK(!config_tsig_key_used(NULL, "admin", where, sizeof(where)) && !config_tsig_key_used(&cfg, NULL, where, sizeof(where)));
        CHECK(!config_tsig_key_used(&cfg, "admin", where, 0));
        free_server_config_fields(&cfg);
    }
}

static void test_control_channel(void) {
    printf("[TEST] control-channel block...\n");
    server_config_t cfg;
    char txt[1024];
    snprintf(txt, sizeof(txt),
             "control-channel { algorithm hmac-sha256; secret \"%s\"; socket \"/var/run/karidns.sock\"; };", SECRET_OK);
    if (parse_ok(txt, &cfg)) {
        CHECK(cfg.control.enabled == true);
        CHECK_STR(cfg.control.algorithm, "hmac-sha256");
        CHECK_STR(cfg.control.socket_path, "/var/run/karidns.sock");
        CHECK(cfg.control.secret_decoded_len == 32);
        free_server_config_fields(&cfg);
    }
    snprintf(txt, sizeof(txt), "control-channel { socket-path \"/a\"; socket-path \"/b\"; secret \"%s\"; secret \"%s\"; "
             "algorithm hmac-sha1; algorithm hmac-sha512; };", SECRET_OK, SECRET_OK);
    if (parse_ok(txt, &cfg)) {    /* repeated properties replace the earlier value */
        CHECK_STR(cfg.control.socket_path, "/b");
        CHECK_STR(cfg.control.algorithm, "hmac-sha512");
        free_server_config_fields(&cfg);
    }
    if (parse_ok("control-channel { };", &cfg)) { CHECK(cfg.control.enabled == true); free_server_config_fields(&cfg); }
    /* an unknown key is a configuration error (a misspelt "secret" must not leave the channel open or on the default socket) */
    expect_reject("unknown key with a block", "control-channel { future-option { a; }; };");
    expect_reject("unknown key 'port'", "control-channel { port 953; };");
    expect_reject("unknown key 'bind-address'", "control-channel { bind-address 127.0.0.1; };");
    expect_reject("unknown key 'enabled'", "control-channel { enabled yes; };");
    snprintf(txt, sizeof(txt), "control-channel { socket \"/x\"; secrt \"%s\"; };", SECRET_OK);
    expect_reject("misspelt secret", txt);

    expect_reject("unsupported algorithm", "control-channel { algorithm hmac-sha3; };");
    /* D17-3: control-channel is a top-level statement; inside options { } it used to be skipped silently */
    snprintf(txt, sizeof(txt), "options { port 5353; control-channel { algorithm hmac-sha256; secret \"%s\"; }; };", SECRET_OK);
    expect_reject("control-channel inside options", txt);
    snprintf(txt, sizeof(txt), "options { port 5353; }; control-channel { algorithm hmac-sha256; secret \"%s\"; };", SECRET_OK);
    if (parse_ok(txt, &cfg)) { CHECK(cfg.control.enabled == true); CHECK(cfg.port == 5353); free_server_config_fields(&cfg); }
    expect_reject("empty secret", "control-channel { secret \"\"; };");
    {
        char longsecret[512];
        memset(longsecret, 'A', 400);
        longsecret[400] = '\0';
        snprintf(txt, sizeof(txt), "control-channel { secret \"%s\"; };", longsecret);
        expect_reject("secret too long", txt);
    }
    expect_reject("'{' missing", "control-channel \"x\";");
    expect_reject("property is not a string", "control-channel { ; };");
    expect_reject("value missing", "control-channel { socket; };");
    expect_reject("value ';' missing", "control-channel { socket \"/x\" };");
    expect_reject("final ';' missing", "control-channel { socket \"/x\"; }");
}

/* ------------------------------------------------------------------------ */
static const log_channel_t *find_channel(const server_config_t *cfg, const char *name) {
    for (const log_channel_t *c = cfg->logging.channels; c; c = c->next)
        if (c->name && strcmp(c->name, name) == 0) return c;
    return NULL;
}

static void test_logging_channels(void) {
    printf("[TEST] logging { channel / category } incl. size suffixes...\n");
    server_config_t cfg;
    if (parse_ok("options { query-log-max-qps 300; };"
                 "logging {"
                 "  channel \"q\" { file \"/var/log/q.log\" versions 5 size 10m suffix timestamp; "
                 "                 print-time yes; print-category yes; print-severity no; max-qps 100; };"
                 "  channel \"r\" { file \"/var/log/r.log\" size 512k; print-severity yes; };"
                 "  channel \"g\" { file \"/var/log/g.log\" size 2G; };"
                 "  channel \"b\" { file \"/var/log/b.log\" size 3MB; };"
                 "  channel \"n\" { file \"/var/log/n.log\" size 4096; };"
                 "  category queries { q; }; category responses { r; }; category default { q; };"
                 "};", &cfg)) {
        const log_channel_t *q = find_channel(&cfg, "q"), *r = find_channel(&cfg, "r");
        const log_channel_t *g = find_channel(&cfg, "g"), *b = find_channel(&cfg, "b"), *n = find_channel(&cfg, "n");
        CHECK(q && r && g && b && n);
        if (q) {
            CHECK_STR(q->file_path, "/var/log/q.log");
            CHECK(q->versions == 5);
            CHECK(q->size_limit == 10ULL * 1024 * 1024);
            CHECK(q->suffix_timestamp == true);
            CHECK(q->time_fmt == LOGTIME_LOCAL && q->print_category == true && q->print_severity == false);
            CHECK(q->max_qps == 100 && q->max_qps_specified == true);
        }
        if (r) {
            CHECK(r->size_limit == 512ULL * 1024);
            CHECK(r->print_severity == true && r->time_fmt == LOGTIME_NONE);
            CHECK(r->max_qps_specified == false);
            CHECK(r->max_qps == 300);                 /* inherits options { query-log-max-qps } */
        }
        if (g) CHECK(g->size_limit == 2ULL * 1024 * 1024 * 1024);
        if (b) CHECK(b->size_limit == 3ULL * 1024 * 1024);   /* trailing 'B' is accepted after a unit */
        if (n) CHECK(n->size_limit == 4096);
        CHECK(cfg.logging.cat[LOGC_QUERIES].n == 1 && strcmp(cfg.logging.cat[LOGC_QUERIES].name[0], "q") == 0);
        CHECK(cfg.logging.cat[LOGC_RESPONSES].n == 1 && strcmp(cfg.logging.cat[LOGC_RESPONSES].name[0], "r") == 0);
        free_server_config_fields(&cfg);
    }
    /* invalid size / versions / max-qps values are errors (they used to be reported and ignored); so are unknown statements and a channel
     * with two destinations (BIND: "exactly one of file, syslog, null, and stderr must be present") */
    expect_reject("negative size", "logging { channel \"x\" { file \"/x\" size -5; }; };");
    expect_reject("size is text", "logging { channel \"y\" { file \"/y\" size abc; }; };");
    expect_reject("size is a unit only", "logging { channel \"z\" { file \"/z\" size k; }; };");
    expect_reject("negative versions", "logging { channel \"z\" { file \"/z\" versions -2; }; };");
    expect_reject("max-qps is text", "logging { channel \"m\" { file \"/m\"; max-qps abc; }; };");
    expect_reject("unknown statement in logging", "logging { severity dynamic; channel \"c\" { file \"/c\"; }; };");
    expect_reject("two destinations", "logging { channel \"c\" { syslog daemon; file \"/c\"; }; };");

    expect_reject("queries category -> undefined channel",
                  "logging { channel \"a\" { file \"/a\"; }; category queries { nope; }; };");
    expect_reject("responses category -> undefined channel",
                  "logging { channel \"a\" { file \"/a\"; }; category responses { nope; }; };");
    expect_reject("logging without braces", "logging \"x\";");
    expect_reject("channel name missing", "logging { channel { file \"/a\"; }; };");
    expect_reject("channel '{' missing", "logging { channel \"a\" file \"/a\"; };");
    expect_reject("channel option is not a string", "logging { channel \"a\" { ; }; };");
    expect_reject("channel file path missing", "logging { channel \"a\" { file; }; };");
    expect_reject("category name missing", "logging { category { a; }; };");
    expect_reject("directive is not a string", "logging { ; };");
    expect_reject("logging final ';' missing", "logging { channel \"a\" { file \"/a\"; }; }");
}

/* ------------------------------------------------------------------------ */
static void test_structure_and_validation(void) {
    printf("[TEST] top-level structure and post-parse validation...\n");
    server_config_t cfg;

    expect_reject("top-level zone mixed with view", "zone \"a.test\" { type master; file \"z\"; };"
                  "view \"v\" { match-clients { any; }; zone \"b.test\" { type master; file \"z\"; }; };");
    expect_reject("view first, then top-level zone", "view \"v\" { match-clients { any; }; };"
                  "zone \"b.test\" { type master; file \"z\"; };");
    /* match-clients takes key elements since batch 10 (the view is chosen by the TSIG key; tests/test_acl_match.c, test_snapshot_rebuild.c):
     * the key has to be defined */
    if (parse_ok("key \"k1\" { algorithm hmac-sha256; secret \"c2VjcmV0\"; };"
                 "view \"v\" { match-clients { key \"k1\"; }; zone \"b.test\" { type master; file \"z\"; }; };", &cfg)) {
        CHECK(cfg.views && cfg.views->acl.match && cfg.views->acl.match->has_key);
        free_server_config_fields(&cfg);
    }
    expect_reject("undefined key after an address in match-clients", "view \"v\" { match-clients { 192.0.2.0/24; key k1; }; };");

    if (parse_ok("acl \"trusted\" { 192.0.2.0/24; }; statistics-channels { inet 127.0.0.1; };"
                 "options { port 5300; }; " ZONE_MIN, &cfg)) {
        CHECK(cfg.port == 5300);
        CHECK(first_zone(&cfg) != NULL);
        CHECK(cfg.views && strcmp(cfg.views->name, "__default__") == 0);
        CHECK(cfg.zones == NULL && cfg.views->zones != NULL); /* S6a: ゾーン構造体の複製のフラットリストは無い */
        free_server_config_fields(&cfg);
    }
    if (parse_ok("view \"internal\" { match-clients { 10.0.0.0/8; }; " ZONE_MIN " };"
                 "view \"external\" { match-clients { any; }; " ZONE_MIN " };", &cfg)) {
        CHECK(cfg.views && cfg.views->next);
        if (cfg.views && cfg.views->next) {
            CHECK_STR(cfg.views->name, "internal");
            CHECK(cfg.views->match_clients_count == 1);
            CHECK_STR(cfg.views->next->name, "external");
        }
        free_server_config_fields(&cfg);
    }
    if (parse_ok("# comment\n// c++ comment\n/* block\n comment */ options { port 5301; };\n", &cfg)) {
        CHECK(cfg.port == 5301);
        free_server_config_fields(&cfg);
    }
    expect_reject("options without braces", "options 53;");
    expect_reject("unterminated options", "options { port 53; ");
    expect_reject("view name missing", "view { };");

    /* zone_db_entry_t keeps the view name in KARIDNS_VIEW_NAME_MAX bytes: a longer name would be cut and the view's
     * zones would lose their settings, so it is rejected; the longest name that fits is accepted */
    {
        char name[KARIDNS_VIEW_NAME_MAX + 1], txt[512];
        memset(name, 'v', KARIDNS_VIEW_NAME_MAX - 1);
        name[KARIDNS_VIEW_NAME_MAX - 1] = '\0';
        snprintf(txt, sizeof(txt), "view \"%s\" { match-clients { any; }; " ZONE_MIN " };", name);
        if (parse_ok(txt, &cfg)) {
            CHECK(cfg.views && strlen(cfg.views->name) == KARIDNS_VIEW_NAME_MAX - 1);
            free_server_config_fields(&cfg);
        }
        name[KARIDNS_VIEW_NAME_MAX - 1] = 'v';
        name[KARIDNS_VIEW_NAME_MAX] = '\0';
        snprintf(txt, sizeof(txt), "view \"%s\" { match-clients { any; }; " ZONE_MIN " };", name);
        expect_reject("view name longer than KARIDNS_VIEW_NAME_MAX - 1", txt);
    }
}

/* ------------------------------------------------------------------------ */
static void test_config_cidr_matching(void) {
    printf("[TEST] config parser: match_cidr helper coverage (IPv4/IPv6, boundary masks, invalid prefixes)...\n");

    /* 1. NULL and keyword checks */
    CHECK(match_cidr(NULL, "192.0.2.0/24") == false);
    CHECK(match_cidr("192.0.2.1", NULL) == false);
    CHECK(match_cidr("192.0.2.1", "any") == true);
    CHECK(match_cidr("2001:db8::1", "any;") == true);

    /* 2. IPv4 matching and prefix edge cases */
    CHECK(match_cidr("192.0.2.1", "192.0.2.0/24") == true);
    CHECK(match_cidr("192.0.3.1", "192.0.2.0/24") == false);
    CHECK(match_cidr("192.0.2.1", "192.0.2.1/32") == true);
    CHECK(match_cidr("192.0.2.2", "192.0.2.1/32") == false);
    CHECK(match_cidr("10.0.0.1", "0.0.0.0/0") == true);
    CHECK(match_cidr("192.0.2.1", "192.0.2.1") == true); /* implicit /32 */

    /* 3. IPv4 invalid prefixes */
    CHECK(match_cidr("192.0.2.1", "192.0.2.0/33") == false);
    CHECK(match_cidr("192.0.2.1", "192.0.2.0/-1") == false);
    CHECK(match_cidr("192.0.2.1", "192.0.2.0/abc") == false);
    CHECK(match_cidr("192.0.2.1", "192.0.2.0/") == false);

    /* 4. IPv6 matching and prefix edge cases */
    CHECK(match_cidr("2001:db8::1", "2001:db8::/32") == true);
    CHECK(match_cidr("2001:db9::1", "2001:db8::/32") == false);
    CHECK(match_cidr("2001:db8::1", "2001:db8::1/128") == true);
    CHECK(match_cidr("2001:db8::2", "2001:db8::1/128") == false);
    CHECK(match_cidr("2001:db8::1", "::/0") == true);
    CHECK(match_cidr("2001:db8::1", "2001:db8::1") == true); /* implicit /128 */
    CHECK(match_cidr("2001:db8::1", "2001:db8::/121") == true);
    CHECK(match_cidr("2001:db8::80", "2001:db8::/121") == false);
    CHECK(match_cidr("2001:db8::80", "2001:db8::80/121") == true);
    CHECK(match_cidr("2001:db8::81", "2001:db8::80/121") == true);

    /* 5. IPv6 invalid prefixes */
    CHECK(match_cidr("2001:db8::1", "2001:db8::/129") == false);
    CHECK(match_cidr("2001:db8::1", "2001:db8::/-5") == false);
    CHECK(match_cidr("2001:db8::1", "2001:db8::/xyz") == false);

    /* 6. Address family mismatches */
    CHECK(match_cidr("192.0.2.1", "2001:db8::/32") == false);
    CHECK(match_cidr("2001:db8::1", "192.0.2.0/24") == false);
    CHECK(match_cidr("invalid_ip", "192.0.2.0/24") == false);

    printf("  -> match_cidr helper coverage verified.\n");
}

/* ------------------------------------------------------------------------ */
static void test_config_negative_patterns(void) {
    printf("[TEST] config parser: comprehensive error & warning branch coverage...\n");

    /* 1. Unmatched braces and unexpected tokens */
    expect_reject("unmatched open brace at EOF", "options { port 53; ");
    expect_reject("unmatched closing brace (extra token)", "options { port 53; }; };");
    expect_reject("zone with unmatched brace", "zone \"example.com\" { type master; file \"z\"; ");
    expect_reject("options with unexpected nested brace", "options { { }; };");

    /* 2. Missing required parameters and semicolons */
    expect_reject("options missing value for port", "options { port; };");
    expect_reject("options missing semicolon after port", "options { port 53 };");
    expect_reject("view missing name", "view { zone \"a.test\" { type master; file \"z\"; }; };");

    /* 3. Zone type, file-format, and auto-tc-flag errors */
    expect_reject("unknown zone type", "zone \"example.com\" { type bogus_type; file \"z\"; };");
    expect_reject("invalid file-format", "zone \"example.com\" { type master; file \"z\"; file-format yaml; };");
    expect_reject("invalid disable-auto-tc-flag", "zone \"example.com\" { type master; file \"z\"; disable-auto-tc-flag bogus; };");

    /* 4. Cookie secrets & algorithm validation */
    expect_reject("cookie-secret not 32 hex digits (short)", "options { cookie-secret \"0123456789abcdef\"; };");
    expect_reject("cookie-secret not hex digits (invalid chars)", "options { cookie-secret \"0123456789abcdef0123456789abcdeg\"; };");
    expect_reject("too many cookie secrets (> 4)",
                  "options { "
                  "cookie-secret \"0123456789abcdef0123456789abcdef\"; "
                  "cookie-secret \"0123456789abcdef0123456789abcde0\"; "
                  "cookie-secret \"0123456789abcdef0123456789abcde1\"; "
                  "cookie-secret \"0123456789abcdef0123456789abcde2\"; "
                  "cookie-secret \"0123456789abcdef0123456789abcde3\"; };");
    expect_reject("unsupported cookie algorithm", "options { cookie-algorithm sha256; };");

    /* 5. Query log & cache buffer size validation */
    expect_reject("query-log-buffer-size non power-of-2", "options { query-log-buffer-size 3000; };");
    expect_reject("query-log-buffer-size too small (< 1024)", "options { query-log-buffer-size 512; };");
    expect_reject("query-log-buffer-size too large (> 1048576)", "options { query-log-buffer-size 2097152; };");
    expect_reject("query-log-buffer-size invalid string", "options { query-log-buffer-size abc; };");
    expect_reject("query-log-max-qps invalid string", "options { query-log-max-qps abc; };");
    expect_reject("wire-cache-max-records invalid string", "options { wire-cache-max-records non_numeric; };");

    /* 6. Unsupported TSIG algorithms and invalid secrets */
    expect_reject("key with unsupported TSIG algorithm",
                  "key \"k1\" { algorithm bogus-algo; secret \"c2VjcmV0MTIz\"; };");
    expect_reject("control-channel with unsupported algorithm",
                  "control-channel { algorithm invalid-algo; secret \"c2VjcmV0MTIz\"; };");
    expect_reject("key with empty secret",
                  "key \"k1\" { algorithm hmac-sha256; secret \"\"; };");

    /* 7. Undefined TSIG keys in zone references */
    expect_reject("zone references undefined tsig-key",
                  "zone \"example.com\" { type master; file \"z\"; tsig-key \"non_existent_key\"; };");
    expect_reject("zone allow-transfer references undefined tsig-key",
                  "zone \"example.com\" { type master; file \"z\"; allow-transfer { key non_existent_key; }; };");

    /* 8. Duplicate definitions */
    expect_reject("duplicate zone in flat config",
                  "zone \"example.com\" { type master; file \"z1\"; }; "
                  "zone \"example.com\" { type master; file \"z2\"; };");
    expect_reject("duplicate zone in same view",
                  "view \"v1\" { "
                  "zone \"example.com\" { type master; file \"z1\"; }; "
                  "zone \"example.com\" { type master; file \"z2\"; }; };");
    expect_reject("duplicate view name",
                  "view \"v1\" { zone \"a.test\" { type master; file \"z1\"; }; }; "
                  "view \"v1\" { zone \"b.test\" { type master; file \"z2\"; }; };");
    expect_reject("duplicate key name",
                  "key \"k1\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; }; "
                  "key \"k1\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };");

    /* 9. Undefined logging channel reference */
    expect_reject("logging queries references undefined channel",
                  "logging { category queries { non_existent_channel; }; };");
    expect_reject("logging responses references undefined channel",
                  "logging { category responses { non_existent_channel; }; };");

    /* 10. Mixing flat zones and views */
    expect_reject("mixing flat zone and view blocks",
                  "zone \"flat.test\" { type master; file \"z\"; }; "
                  "view \"v1\" { zone \"v.test\" { type master; file \"z\"; }; };");

    /* 11. Valid warning path configurations (should parse successfully and hit warning branches) */
    server_config_t cfg;
    /* Deprecated MD5/SHA1 TSIG keys */
    if (parse_ok("key \"k_md5\" { algorithm hmac-md5; secret \"c2VjcmV0MTIz\"; }; "
                 "control-channel { algorithm hmac-sha1; secret \"c2VjcmV0MTIz\"; };", &cfg)) {
        free_server_config_fields(&cfg);
    }
    /* Program & forward zone with superfluous file and masters */
    if (parse_ok("zone \"p.test\" { type program; program \"/bin/echo\"; file \"z\"; masters { 192.0.2.4; }; }; "
                 "zone \"f.test\" { type forward; forwarders { 192.0.2.4; }; file \"z\"; masters { 192.0.2.4; }; };", &cfg)) {
        free_server_config_fields(&cfg);
    }

    printf("  -> config parser error & warning branches verified.\n");
}

/* notify-retries / notify-retry-interval / notify-retry-backoff / notify-tcp-timeout (RFC 1996 §3.6: operator parameters; the defaults are
 * BIND 9.20's: 2 retransmissions 5 s apart, a TCP attempt of 15 s). docs/karidns.md: options and zone, zone overrides options. */
static void test_notify_retry(void) {
    printf("[TEST] notify-retries / notify-retry-interval / notify-retry-backoff / notify-tcp-timeout...\n");
    server_config_t cfg;
    if (parse_ok("options { };", &cfg)) {
        notify_retry_config_t r = notify_retry_effective(&cfg, NULL);
        CHECK(r.retries == 2 && r.interval == 5 && r.backoff == NOTIFY_BACKOFF_FIXED && r.tcp_timeout == 15);
        free_server_config_fields(&cfg);
    }
    /* no configuration at all: the built-in defaults */
    notify_retry_config_t d = notify_retry_effective(NULL, NULL);
    CHECK(d.retries == 2 && d.interval == 5 && d.backoff == NOTIFY_BACKOFF_FIXED && d.tcp_timeout == 15);
    CHECK(NOTIFY_RETRIES_DEFAULT == 2 && NOTIFY_RETRY_INTERVAL_DEFAULT == 5 && NOTIFY_TCP_TIMEOUT_DEFAULT == 15);

    if (parse_ok("options { notify-retries 3; notify-retry-interval 3; notify-retry-backoff exponential; };"
                 "zone \"a.example\" { type master; file \"a.zone\"; notify-retry-interval 10; };"
                 "zone \"b.example\" { type master; file \"b.zone\"; notify-retries 0; notify-retry-backoff FIXED; };"
                 "zone \"c.example\" { type master; file \"c.zone\"; };", &cfg)) {
        const zone_config_t *a = first_zone(&cfg);
        const zone_config_t *b = a ? a->next : NULL;
        const zone_config_t *c = b ? b->next : NULL;
        CHECK(cfg.notify_retry.retries == 3 && cfg.notify_retry.interval == 3);
        CHECK(cfg.notify_retry.backoff == NOTIFY_BACKOFF_EXPONENTIAL);
        notify_retry_config_t ra = notify_retry_effective(&cfg, a);
        CHECK(ra.retries == 3 && ra.interval == 10 && ra.backoff == NOTIFY_BACKOFF_EXPONENTIAL);
        notify_retry_config_t rb = notify_retry_effective(&cfg, b);
        CHECK(rb.retries == 0 && rb.interval == 3 && rb.backoff == NOTIFY_BACKOFF_FIXED);
        notify_retry_config_t rc = notify_retry_effective(&cfg, c);
        CHECK(rc.retries == 3 && rc.interval == 3 && rc.backoff == NOTIFY_BACKOFF_EXPONENTIAL);
        CHECK(c && !zext(c)->notify_retry.retries_set && !zext(c)->notify_retry.interval_set && !zext(c)->notify_retry.backoff_set);
        free_server_config_fields(&cfg);
    }
    /* range boundaries are inclusive */
    if (parse_ok("options { notify-retries 10; notify-retry-interval 3600; };", &cfg)) {
        CHECK(cfg.notify_retry.retries == 10 && cfg.notify_retry.interval == 3600);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { notify-retries 0; notify-retry-interval 1; };", &cfg)) {
        CHECK(cfg.notify_retry.retries == 0 && cfg.notify_retry.interval == 1);
        free_server_config_fields(&cfg);
    }
    expect_reject("notify-retries above 10", "options { notify-retries 11; };");
    expect_reject("notify-retries negative", "options { notify-retries -1; };");
    expect_reject("notify-retry-interval 0", "options { notify-retry-interval 0; };");
    expect_reject("notify-retry-interval above 3600", "options { notify-retry-interval 3601; };");
    expect_reject("notify-retry-interval junk", "options { notify-retry-interval 60s; };");
    expect_reject("notify-retry-backoff unknown", "options { notify-retry-backoff linear; };");
    expect_reject("notify-retry-backoff missing semicolon", "options { notify-retry-backoff fixed };");
    expect_reject("zone notify-retries out of range",
                  "zone \"a.example\" { type master; file \"a.zone\"; notify-retries 99; };");
    expect_reject("zone notify-retry-backoff unknown",
                  "zone \"a.example\" { type master; file \"a.zone\"; notify-retry-backoff 2; };");

    /* notify-tcp-timeout (KariDNS own; BIND 9.20 has a fixed 15 s): 1..300, options and zone, the zone overrides options */
    if (parse_ok("options { notify-tcp-timeout 40; };"
                 "zone \"a.example\" { type master; file \"a.zone\"; notify-tcp-timeout 7; };"
                 "zone \"b.example\" { type master; file \"b.zone\"; notify-retries 1; };", &cfg)) {
        const zone_config_t *a = first_zone(&cfg);
        const zone_config_t *b = a ? a->next : NULL;
        CHECK(cfg.notify_retry.tcp_timeout == 40);
        CHECK(a && zext(a)->notify_retry.tcp_timeout_set && notify_retry_effective(&cfg, a).tcp_timeout == 7);
        CHECK(b && !zext(b)->notify_retry.tcp_timeout_set && notify_retry_effective(&cfg, b).tcp_timeout == 40);
        CHECK(b && notify_retry_effective(&cfg, b).retries == 1 && notify_retry_effective(&cfg, b).interval == 5);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { notify-tcp-timeout 1; };", &cfg)) {
        CHECK(cfg.notify_retry.tcp_timeout == 1);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { notify-tcp-timeout 300; };", &cfg)) {
        CHECK(cfg.notify_retry.tcp_timeout == 300);
        free_server_config_fields(&cfg);
    }
    expect_an_error("notify-tcp-timeout 0", "options { notify-tcp-timeout 0; };", "line 1: Invalid notify-tcp-timeout value '0'|expected 1..300");
    expect_an_error("notify-tcp-timeout above 300", "options { notify-tcp-timeout 301; };", "line 1: Invalid notify-tcp-timeout value '301'|expected 1..300");
    expect_an_error("notify-tcp-timeout negative", "options { notify-tcp-timeout -5; };", "Invalid notify-tcp-timeout value '-5'");
    expect_an_error("zone notify-tcp-timeout above 300", "zone \"a.example\" { type master; file \"a.zone\"; notify-tcp-timeout 9999; };",
                    "line 1: zone 'a.example.': invalid notify-tcp-timeout value '9999'|expected 1..300");
    expect_reject("notify-tcp-timeout junk", "options { notify-tcp-timeout 15s; };");
    expect_reject("notify-tcp-timeout missing semicolon", "options { notify-tcp-timeout 15 };");
    expect_reject("zone notify-tcp-timeout missing semicolon", "zone \"a.example\" { type master; file \"a.zone\"; notify-tcp-timeout 15 };");
}

/* ixfr-history <n>: how many past versions are kept as IXFR diffs (RFC 1995 §4), 0..32, default 4; options and
 * zone, a zone overrides options (S5 B-3). */
static void test_ixfr_history_option(void) {
    printf("[TEST] ixfr-history option (options and zone, range 0..32, default 4)...\n");
    server_config_t cfg;
    if (parse_ok("options { };", &cfg)) {
        CHECK(cfg.ixfr_history == IXFR_HISTORY_DEFAULT && IXFR_HISTORY_DEFAULT == 4);
        CHECK(ixfr_history_effective(&cfg, NULL) == 4);
        free_server_config_fields(&cfg);
    }
    CHECK(ixfr_history_effective(NULL, NULL) == 4);   /* no configuration at all: the built-in default */

    if (parse_ok("options { ixfr-history 2; };"
                 "zone \"a.example\" { type master; file \"a.zone\"; ixfr-history 0; };"
                 "zone \"b.example\" { type master; file \"b.zone\"; ixfr-history 32; };"
                 "zone \"c.example\" { type master; file \"c.zone\"; };", &cfg)) {
        const zone_config_t *a = first_zone(&cfg);
        const zone_config_t *b = a ? a->next : NULL;
        const zone_config_t *c = b ? b->next : NULL;
        CHECK(cfg.ixfr_history == 2);
        CHECK(a && zext(a)->ixfr_history_set && zext(a)->ixfr_history == 0 && ixfr_history_effective(&cfg, a) == 0);
        CHECK(b && zext(b)->ixfr_history_set && zext(b)->ixfr_history == 32 && ixfr_history_effective(&cfg, b) == 32);
        CHECK(c && !zext(c)->ixfr_history_set && ixfr_history_effective(&cfg, c) == 2);   /* the zone inherits options */
        free_server_config_fields(&cfg);
    }
    /* a zone without the option, no options value: the default */
    if (parse_ok("zone \"a.example\" { type master; file \"a.zone\"; };", &cfg)) {
        CHECK(ixfr_history_effective(&cfg, first_zone(&cfg)) == IXFR_HISTORY_DEFAULT);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { ixfr-history 0; };", &cfg)) {
        CHECK(cfg.ixfr_history == 0);
        free_server_config_fields(&cfg);
    }
    expect_reject("ixfr-history above 32", "options { ixfr-history 33; };");
    expect_reject("ixfr-history negative", "options { ixfr-history -1; };");
    expect_reject("ixfr-history junk", "options { ixfr-history 4x; };");
    expect_reject("ixfr-history word", "options { ixfr-history many; };");
    expect_reject("ixfr-history missing value", "options { ixfr-history; };");
    expect_reject("ixfr-history missing semicolon", "options { ixfr-history 4 };");
    expect_reject("zone ixfr-history above 32",
                  "zone \"a.example\" { type master; file \"a.zone\"; ixfr-history 99; };");
    expect_reject("zone ixfr-history negative",
                  "zone \"a.example\" { type master; file \"a.zone\"; ixfr-history -2; };");
    expect_reject("zone ixfr-history empty",
                  "zone \"a.example\" { type master; file \"a.zone\"; ixfr-history ; };");
}

/* ------------------------------------------------------------------------ */
/* Phase 12: D-02 (the other boolean statements), D-01 (category lists), D-23 (type case), D-22 (acl) */
static void test_boolean_statements_everywhere(void) {
    printf("[TEST] D-02: one boolean rule in zone, rate-limit, dnstap and logging statements...\n");
    server_config_t cfg;
    if (parse_ok("zone \"cat.test\" { type master; file \"c\"; catalog-zone TRUE; disable-auto-tc-flag 1; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && z->is_catalog == true && zext(z)->disable_auto_tc_flag == true);
        free_server_config_fields(&cfg);
    }
    expect_reject("catalog-zone maybe", "zone \"cat.test\" { type master; file \"c\"; catalog-zone maybe; };");
    expect_reject("disable-auto-tc-flag maybe", "zone \"cat.test\" { type master; file \"c\"; disable-auto-tc-flag maybe; };");
    if (parse_ok("options { rate-limit { responses-per-second 5; log-only Yes; early-drop 0; }; };", &cfg)) {
        CHECK(cfg.rrl.log_only == true && cfg.rrl.early_drop == false);
        free_server_config_fields(&cfg);
    }
    expect_reject("rate-limit log-only maybe", "options { rate-limit { log-only maybe; }; };");
    expect_reject("rate-limit early-drop maybe", "options { rate-limit { early-drop maybe; }; };");
    if (parse_ok("dnstap { socket \"/tmp/x.sock\"; log-queries TRUE; log-responses No; require-connect 1; };", &cfg)) {
        CHECK(cfg.dnstap.log_auth_query == true && cfg.dnstap.log_auth_response == false);
        CHECK(cfg.dnstap.require_connect == true);
        free_server_config_fields(&cfg);
    }
    expect_reject("dnstap log-queries maybe", "dnstap { socket \"/tmp/x.sock\"; log-queries maybe; };");
    expect_reject("dnstap require-connect maybe", "dnstap { socket \"/tmp/x.sock\"; require-connect maybe; };");
    /* print-time true used to be read as "no" (only the word yes was accepted) */
    if (parse_ok("logging { channel q { file \"/tmp/q.log\"; print-time true; print-category 1; print-severity YES; }; };", &cfg)) {
        const log_channel_t *c = cfg.logging.channels;
        CHECK(c && c->time_fmt == LOGTIME_LOCAL && c->print_category == true && c->print_severity == true);
        free_server_config_fields(&cfg);
    }
    expect_reject("print-time maybe", "logging { channel q { file \"/tmp/q.log\"; print-time maybe; }; };");
}

static void test_logging_category_lists(void) {
    printf("[TEST] category with several channels (BIND writes to all of them)...\n");
    server_config_t cfg;
    if (parse_ok("logging { channel a { file \"/tmp/a.log\"; }; channel b { file \"/tmp/b.log\"; };"
                 "  category queries { a; b; }; category responses { b; a; }; };", &cfg)) {
        CHECK_STR(cfg.logging.cat[LOGC_QUERIES].name[0], "a");
        CHECK(find_channel(&cfg, "a") != NULL);
        CHECK_STR(cfg.logging.cat[LOGC_RESPONSES].name[0], "b");
        CHECK(cfg.logging.cat[LOGC_QUERIES].n == 2 && strcmp(cfg.logging.cat[LOGC_QUERIES].name[1], "b") == 0);
        CHECK(cfg.logging.queries_enabled && cfg.logging.responses_enabled);
        free_server_config_fields(&cfg);
    }
    /* a second statement for a category adds channels (isc_log_usechannel() appends); an empty list adds none */
    if (parse_ok("logging { channel a { file \"/tmp/a.log\"; }; channel b { file \"/tmp/b.log\"; };"
                 "category queries { a; }; category queries { b; }; category queries { }; };", &cfg)) {
        CHECK(cfg.logging.cat[LOGC_QUERIES].n == 2);
        CHECK_STR(cfg.logging.cat[LOGC_QUERIES].name[0], "a");
        free_server_config_fields(&cfg);
    }
    /* only an empty list: the category is not configured, the query log stays off */
    if (parse_ok("logging { category queries { }; };", &cfg)) {
        CHECK(cfg.logging.cat[LOGC_QUERIES].n == 0);
        CHECK(!cfg.logging.queries_enabled);
        free_server_config_fields(&cfg);
    }
    expect_reject("a channel that is not defined", "logging { channel a { file \"/tmp/a.log\"; }; category queries { a; undefined_b; }; };");
    expect_reject("category list without ';'", "logging { channel a { file \"/tmp/a.log\"; }; category queries { a b; }; };");
    expect_reject("category without braces", "logging { channel a { file \"/tmp/a.log\"; }; category queries a; };");
    expect_reject("unterminated channel (no leak of the channel)", "logging { channel a { file \"/tmp/a.log\"; print-time maybe; ");
}

static void test_zone_type_case(void) {
    printf("[TEST] D-23: zone type names are stored in lower case...\n");
    static const struct { const char *word; const char *stored; } t[] = {
        { "Master", "master" }, { "PRIMARY", "master" }, { "Slave", "slave" }, { "Secondary", "slave" },
        { "FORWARD", "forward" },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        char txt[256];
        server_config_t cfg;
        snprintf(txt, sizeof(txt), "zone \"example.com\" { type %s; file \"z\"; masters { 192.0.2.1; }; "
                 "forwarders { 192.0.2.1; }; };", t[i].word);
        if (parse_ok(txt, &cfg)) {
            const zone_config_t *z = first_zone(&cfg);
            CHECK(z != NULL);
            if (z) CHECK_STR(z->type, t[i].stored);
            free_server_config_fields(&cfg);
        }
    }
    server_config_t cfg;
    /* a second type statement replaces the first (no leak under ASan) */
    if (parse_ok("zone \"example.com\" { type master; type Secondary; file \"z\"; masters { 192.0.2.1; }; };", &cfg)) {
        CHECK_STR(first_zone(&cfg)->type, "slave");
        free_server_config_fields(&cfg);
    }
}

static bool acl_has(char **list, int count, const char *entry) {
    for (int i = 0; i < count; i++)
        if (list[i] && strcmp(list[i], entry) == 0) return true;
    return false;
}

static void test_named_acls(void) {
    printf("[TEST] D-22: acl statements, references and invalid entries...\n");
    server_config_t cfg;
    /* used before it is defined, nested, negated, with a key */
    if (parse_ok("key \"k1\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };"
                 "zone \"example.com\" { type master; file \"z\";"
                 "  allow-transfer { xfr; }; allow-update { !blocked; upd; }; };"
                 "acl \"inner\" { 192.0.2.0/24; };"
                 "acl xfr { inner; 2001:db8::/32; key k1; };"
                 "acl blocked { 192.0.2.66; };"
                 "acl \"upd\" { 198.51.100.7; key \"k1\"; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z != NULL);
        if (z) {
            CHECK(zext(z)->allow_transfer_count == 2);
            CHECK(acl_has(zext(z)->allow_transfer, zext(z)->allow_transfer_count, "192.0.2.0/24"));
            CHECK(acl_has(zext(z)->allow_transfer, zext(z)->allow_transfer_count, "2001:db8::/32"));
            CHECK(zext(z)->tsig_keys_count == 1 && zext(z)->tsig_keys && strcmp(zext(z)->tsig_keys[0], "k1") == 0);
            /* allow-update: !192.0.2.66 first, then the address and the key name */
            CHECK(zext(z)->allow_update_count == 3);
            CHECK(zext(z)->allow_update_count == 3 && strcmp(zext(z)->allow_update[0], "!192.0.2.66") == 0);
            CHECK(acl_has(zext(z)->allow_update, zext(z)->allow_update_count, "198.51.100.7"));
            CHECK(acl_has(zext(z)->allow_update, zext(z)->allow_update_count, "k1"));
            CHECK(check_acl_bin("192.0.2.5", zext(z)->allow_transfer_parsed, zext(z)->allow_transfer_count));
            CHECK(!check_acl_bin("203.0.113.5", zext(z)->allow_transfer_parsed, zext(z)->allow_transfer_count));
            CHECK(!check_acl_bin("192.0.2.66", zext(z)->allow_update_parsed, zext(z)->allow_update_count));
            CHECK(check_acl_bin("198.51.100.7", zext(z)->allow_update_parsed, zext(z)->allow_update_count));
        }
        free_server_config_fields(&cfg);
    }
    /* (0.7 review R2 config#2) !lan where lan has a negated element (!192.0.2.9) is flat_inexact: match-clients keeps the AML tree
     * (evaluated via aml_allows_ip()) instead of lossy flat expansion, so !lan alone denies 192.0.2.9 while !lan; any; allows it. */
    if (parse_ok("acl lan { !192.0.2.9; 192.0.2.0/24; };"
                 "options { ecs-trusted-resolvers { lan; }; };"
                 "view \"v\" { match-clients { !lan; any; }; zone \"example.com\" { type master; file \"z\"; }; };"
                 "view \"v2\" { match-clients { !lan; }; zone \"example.org\" { type master; file \"z\"; }; };", &cfg)) {
        const view_config_t *v = cfg.views;
        const view_config_t *v2 = v ? v->next : NULL;
        CHECK(v && v->acl.match && v->acl.match->flat_inexact && v->match_clients_count == 0);
        if (v && v->acl.match) {
            CHECK(!aml_allows_ip(v->acl.match, "192.0.2.1", NULL));
            CHECK(aml_allows_ip(v->acl.match, "192.0.2.9", NULL));
            CHECK(aml_allows_ip(v->acl.match, "203.0.113.1", NULL));
        }
        CHECK(v2 && v2->acl.match && v2->acl.match->flat_inexact && v2->match_clients_count == 0);
        if (v2 && v2->acl.match) {
            CHECK(!aml_allows_ip(v2->acl.match, "192.0.2.9", NULL));
            CHECK(!aml_allows_ip(v2->acl.match, "192.0.2.1", NULL));
        }
        CHECK(cfg.ecs_trusted_resolvers_count == 2);
        free_server_config_fields(&cfg);
    }
    /* none is accepted and never matches; a bare defined key name stays valid in allow-update */
    if (parse_ok("key \"k1\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };"
                 "zone \"example.com\" { type master; file \"z\"; allow-transfer { none; }; allow-update { k1; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->allow_transfer_count == 1 && !check_acl_bin("192.0.2.1", zext(z)->allow_transfer_parsed, 1));
        CHECK(z && zext(z)->allow_update_count == 1 && strcmp(zext(z)->allow_update[0], "k1") == 0);
        free_server_config_fields(&cfg);
    }
    /* invalid entries are configuration errors (they used to never match, silently) */
    expect_reject("allow-transfer with a bad address",
                  "zone \"example.com\" { type master; file \"z\"; allow-transfer { 192.0.2.300; }; };");
    expect_reject("allow-transfer with a bad prefix",
                  "zone \"example.com\" { type master; file \"z\"; allow-transfer { 192.0.2.0/33; }; };");
    expect_reject("allow-transfer with an undefined acl name",
                  "zone \"example.com\" { type master; file \"z\"; allow-transfer { secondaries; }; };");
    expect_reject("allow-update with an undefined name (neither acl nor key)",
                  "zone \"example.com\" { type master; file \"z\"; allow-update { typo_key; }; };");
    expect_reject("match-clients with an undefined acl",
                  "view \"v\" { match-clients { nowhere; }; zone \"example.com\" { type master; file \"z\"; }; };");
    expect_reject("ecs-trusted-resolvers with a bad entry", "options { ecs-trusted-resolvers { resolver1; }; };");
    /* localhost and localnets are built-in names now (tests/test_acl_match.c); an acl block cannot be named like them */
    expect_reject("acl named localhost", "acl localhost { 192.0.2.1; };");
    expect_reject("acl with a bad entry",
                  "acl bad { 999.1.1.1; }; zone \"example.com\" { type master; file \"z\"; allow-transfer { bad; }; };");
    expect_reject("duplicate acl (case-insensitive)", "acl a { any; }; acl A { none; };");
    expect_reject("acl named like a built-in", "acl any { 192.0.2.1; };");
    expect_reject("acl loop", "acl a { b; }; acl b { a; };"
                  "zone \"example.com\" { type master; file \"z\"; allow-transfer { a; }; };");
    {
        /* an acl with a key used in match-clients selects the view by key (batch 10) */
        server_config_t kcfg;
        if (parse_ok("key \"k1\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; }; acl k { key k1; };"
                     "view \"v\" { match-clients { k; }; zone \"example.com\" { type master; file \"z\"; }; };", &kcfg)) {
            CHECK(kcfg.views && kcfg.views->acl.match && kcfg.views->acl.match->has_key && kcfg.views->match_clients_count == 0);
            free_server_config_fields(&kcfg);
        }
    }
    expect_reject("acl with an undefined key",
                  "acl k { key nokey; }; zone \"example.com\" { type master; file \"z\"; allow-transfer { k; }; };");
    expect_reject("negated key through an acl",
                  "key \"k1\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; }; acl k { key k1; };"
                  "zone \"example.com\" { type master; file \"z\"; allow-transfer { !k; }; };");
    expect_reject("acl without a body", "acl a;");
}

/* ------------------------------------------------------------------------ */
/* Zone config index (view_find_zone_config): same names as domain_names_match_ci(), built while
 * parsing, also used for the duplicate check. */
static void test_zone_config_index(void) {
    printf("[TEST] zone config index...\n");
    server_config_t cfg;
    if (parse_ok("view \"a\" { match-clients { 192.0.2.0/24; };"
                 "  zone \"one.test\" { type master; file \"a1\"; };"
                 "  zone \"Sub.Example.TEST.\" { type master; file \"a2\"; }; };"
                 "view \"b\" { match-clients { any; };"
                 "  zone \"one.test\" { type master; file \"b1\"; }; };", &cfg)) {
        const view_config_t *va = cfg.views, *vb = va ? va->next : NULL;
        CHECK(va && vb && va->zone_index.slots && vb->zone_index.slots);
        if (va && vb) {
            const zone_config_t *z = view_find_zone_config(va, "ONE.test.");
            CHECK(z && strcmp(z->file, "a1") == 0);
            z = view_find_zone_config(vb, "one.test");
            CHECK(z && strcmp(z->file, "b1") == 0);
            z = view_find_zone_config(va, "sub.example.test");
            CHECK(z && strcmp(z->file, "a2") == 0);
            CHECK(view_find_zone_config(va, "example.test") == NULL);
            CHECK(view_find_zone_config(va, "one.test..") == NULL);
            CHECK(view_find_zone_config(vb, "sub.example.test.") == NULL);
        }
        free_server_config_fields(&cfg);
    }

    /* top-level zones: the index moves to the default view */
    if (parse_ok("zone \"x.test\" { type master; file \"x\"; }; zone \"y.test\" { type master; file \"y\"; };", &cfg)) {
        CHECK(cfg.views && cfg.views->zone_index.slots && cfg.views->zone_index.count == 2);
        CHECK(cfg.top_zone_index.slots == NULL);
        const zone_config_t *z = cfg.views ? view_find_zone_config(cfg.views, "Y.TEST.") : NULL;
        CHECK(z && strcmp(z->file, "y") == 0);
        free_server_config_fields(&cfg);
    }

    /* duplicates use the lookup rule: trailing dot and case do not make a different zone */
    expect_reject("dup in view (trailing dot)",
                  "view \"a\" { zone \"dup.test\" { type master; file \"1\"; };"
                  " zone \"dup.test.\" { type master; file \"2\"; }; };");
    expect_reject("dup top-level (case)",
                  "zone \"dup.test\" { type master; file \"1\"; }; zone \"DUP.test\" { type master; file \"2\"; };");

    /* many zones: growth and probing */
    enum { N = 3000 };
    size_t cap = (size_t)N * 64 + 64;
    char *txt = malloc(cap);
    if (txt) {
        size_t off = 0;
        for (int i = 0; i < N; i++)
            off += (size_t)snprintf(txt + off, cap - off, "zone \"z%05d.test\" { type master; file \"f\"; };", i);
        if (parse_ok(txt, &cfg)) {
            CHECK(cfg.views && cfg.views->zone_index.count == N);
            int found = 0;
            char name[32];
            for (int i = 0; i < N; i++) {
                snprintf(name, sizeof(name), "Z%05d.TEST.", i);
                if (cfg.views && view_find_zone_config(cfg.views, name)) found++;
            }
            CHECK(found == N);
            CHECK(view_find_zone_config(cfg.views, "z99999.test") == NULL);
            free_server_config_fields(&cfg);
        }
        free(txt);
    }

    /* a view built by hand (no index) falls back to the linear search */
    zone_config_t hz = {0};
    hz.domain = "hand.test";
    view_config_t hv = {0};
    hv.zones = &hz;
    CHECK(view_find_zone_config(&hv, "HAND.test.") == &hz);
    CHECK(view_find_zone_config(&hv, "other.test") == NULL);
}

/* S6a: zone_config_t keeps only domain/file/type/is_catalog/ext/next; the rarely set options live in zone_ext_t, which
 * a zone gets only when it sets at least one of them (ext == NULL means every option is at its default). */
static void test_zone_ext_layout(void) {
    printf("[TEST] zone_config_t core / zone_ext_t override block (S6a)...\n");
    CHECK(sizeof(zone_config_t) <= 48);
    server_config_t cfg;
    if (parse_ok("options { notify-retries 3; notify-retry-interval 7; ixfr-history 9; additional-from-auth in-domain; };"
                 "zone \"plain.example\" { type master; file \"plain.zone\"; };"
                 "zone \"empty-type.example\" { file \"x.zone\"; };"
                 "zone \"one.example\" { type master; file \"one.zone\"; notify-retries 1; };"
                 "zone \"acl.example\" { type master; file \"acl.zone\"; allow-transfer { 192.0.2.1; }; };"
                 "zone \"cat.example\" { type master; file \"cat.zone\"; catalog-zone yes; };", &cfg)) {
        const zone_config_t *plain = first_zone(&cfg);
        const zone_config_t *def = plain ? plain->next : NULL;
        const zone_config_t *one = def ? def->next : NULL;
        const zone_config_t *acl = one ? one->next : NULL;
        const zone_config_t *cat = acl ? acl->next : NULL;
        CHECK(plain && def && one && acl && cat && cat->next == NULL);
        /* nothing set: no override block, every accessor value is the default */
        CHECK(plain && plain->ext == NULL && zext(plain) == &zone_ext_default);
        CHECK(def && def->ext == NULL && def->type && strcmp(def->type, "master") == 0);
        CHECK(plain && zext(plain)->masters_count == 0 && zext(plain)->allow_transfer == NULL &&
              !zext(plain)->additional_from_auth_specified && zext(plain)->zone_udp_bufsize == 0);
        /* catalog-zone is a core flag, not an option */
        CHECK(cat && cat->is_catalog && cat->ext == NULL);
        /* one option set: a block, and the other options still come from options{} */
        CHECK(one && one->ext != NULL && zext(one)->notify_retry.retries_set && zext(one)->notify_retry.retries == 1);
        notify_retry_config_t r = notify_retry_effective(&cfg, one);
        CHECK(r.retries == 1 && r.interval == 7 && r.backoff == NOTIFY_BACKOFF_FIXED);
        CHECK(!zext(one)->notify_retry.interval_set && !zext(one)->ixfr_history_set);
        CHECK(ixfr_history_effective(&cfg, one) == 9);
        CHECK(ixfr_history_effective(&cfg, plain) == 9);
        CHECK(acl && acl->ext != NULL && zext(acl)->allow_transfer_count == 1 && zext(acl)->allow_transfer_parsed != NULL);
        CHECK(cfg.additional_from_auth == ADDITIONAL_AUTH_IN_DOMAIN && !zext(acl)->additional_from_auth_specified);
        free_server_config_fields(&cfg);
    }
    /* an option block holding only zero values is dropped too; explicit zeros that carry meaning are kept */
    if (parse_ok("zone \"z.example\" { type master; file \"z.zone\"; notify-retries 0; ixfr-history 0; };"
                 "zone \"y.example\" { type master; file \"y.zone\"; masters { }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && z->ext && zext(z)->notify_retry.retries_set && zext(z)->notify_retry.retries == 0);
        CHECK(z && zext(z)->ixfr_history_set && zext(z)->ixfr_history == 0);
        free_server_config_fields(&cfg);
    }
}

/* S6a: no complete copy of the zone list is made: the parsed configuration has no top-level list, every view's
 * list is the one list, and the "all zones" helpers see the zones in view order. */
static void test_zone_flat_list_removed(void) {
    printf("[TEST] no flat zone copy; config_find_zone_any_view / CONFIG_FOR_EACH_ZONE order (S6a)...\n");
    server_config_t cfg;
    if (parse_ok("view \"v1\" { match-clients { 192.0.2.0/24; };"
                 "  zone \"a.example\" { type master; file \"a.zone\"; masters { 192.0.2.9; }; };"
                 "  zone \"b.example\" { type master; file \"b.zone\"; }; };"
                 "view \"v2\" { match-clients { any; };"
                 "  zone \"c.example\" { type master; file \"c.zone\"; };"
                 "  zone \"a.example\" { type master; file \"a2.zone\"; }; };", &cfg)) {
        CHECK(cfg.zones == NULL);
        const char *want[] = {"a.example.", "b.example.", "c.example.", "a.example."};
        const char *want_file[] = {"a.zone", "b.zone", "c.zone", "a2.zone"};
        int n = 0;
        const view_config_t *v;
        zone_config_t *z;
        CONFIG_FOR_EACH_ZONE(&cfg, v, z) {
            CHECK(n < 4 && strcmp(z->domain, want[n]) == 0 && strcmp(z->file, want_file[n]) == 0);
            /* the very zone object of the view (no copy): the view's index finds this same pointer */
            CHECK(view_find_zone_config(v, z->domain) == z);
            n++;
        }
        CHECK(n == 4);
        /* first match in view order; the options of the view-1 zone are the ones the shared object carries */
        zone_config_t *any = config_find_zone_any_view(&cfg, "A.EXAMPLE");
        CHECK(any && strcmp(any->file, "a.zone") == 0 && zext(any)->masters_count == 1);
        CHECK(any == view_find_zone_config(cfg.views, "a.example"));
        CHECK(config_find_zone_any_view(&cfg, "c.example") == cfg.views->next->zones);
        CHECK(config_find_zone_any_view(&cfg, "nope.example") == NULL);
        free_server_config_fields(&cfg);
    }
    /* top-level zones move into the default view; the config keeps no list of its own */
    if (parse_ok(ZONE_MIN, &cfg)) {
        CHECK(cfg.zones == NULL && cfg.views && cfg.views->zones && config_find_zone_any_view(&cfg, "example.com") == cfg.views->zones);
        free_server_config_fields(&cfg);
    }
}

/* ------------------------------------------------------------------------ */
/* B7a (beta design D14, 1.3, 3.5): transfer-acl-match / update-acl-match, the restricted parse of the settings text of DB
 * zones, and the ACL evaluation with acl-ceiling (dns_tsig_acl.c).  The expectations follow the definitions in
 * docs/karidns.md: file zones keep "address AND key" for transfers and "address OR key" for updates unless the option says
 * otherwise; a DB ACL needs the ceiling too. */
static zone_ext_shared_t *db_parse_quiet(const char *text, char *err, size_t errlen) {
    fflush(stderr);
    int saved = dup(2);
    int nul = open("/dev/null", O_WRONLY);
    if (nul >= 0) { dup2(nul, 2); close(nul); }
    zone_ext_shared_t *sh = db_settings_parse(text, strlen(text), err, errlen);
    fflush(stderr);
    if (saved >= 0) { dup2(saved, 2); close(saved); }
    return sh;
}

static void expect_db_reject(const char *text, const char *want_in_error) {
    char err[200];
    zone_ext_shared_t *sh = db_parse_quiet(text, err, sizeof(err));
    g_checks++;
    if (sh) {
        g_failed++;
        printf("  [FAIL] settings text should be refused: %s\n", text);
        zone_ext_shared_unref(sh);
        return;
    }
    g_checks++;
    if (!err[0] || (want_in_error && !strstr(err, want_in_error))) {
        g_failed++;
        printf("  [FAIL] refusal of '%s' says '%s', want it to contain '%s'\n", text, err, want_in_error ? want_in_error : "(anything)");
    }
}

static zone_config_t *db_zone_from(const char *text) {
    char err[200];
    zone_ext_shared_t *sh = db_parse_quiet(text, err, sizeof(err));
    CHECK(sh != NULL);
    if (!sh) return NULL;
    zone_config_t *z = calloc(1, sizeof(*z));
    z->domain = strdup("db.test.");
    z->type = strdup("master");
    z->ext = &sh->ext;                      /* takes the reference db_settings_parse() returned */
    z->ext_shared = true;
    return z;
}

/* B8: ecs-trusted-resolvers in the settings text of a DB zone */
static void test_db_ecs_trusted(void) {
    char err[200];
    zone_ext_shared_t *sh = db_parse_quiet("ecs-trusted-resolvers { 127.0.0.2; !192.0.2.0/25; 192.0.2.0/24; 2001:db8::/32; };", err, sizeof(err));
    CHECK(sh != NULL);
    if (sh) {
        CHECK(sh->ext.ecs_trusted_resolvers_count == 4 && sh->ext.ecs_trusted_resolvers_parsed && sh->ext.db_acl_ceiling);
        CHECK(sh->ext.ecs_trusted_resolvers_parsed[1].is_deny);
        zone_ext_shared_unref(sh);
    }
    /* a later statement replaces the earlier one (profile text first, zone text after it) */
    sh = db_parse_quiet("ecs-trusted-resolvers { 192.0.2.1; 192.0.2.2; }; ecs-trusted-resolvers { 198.51.100.1; };", err, sizeof(err));
    CHECK(sh != NULL && sh->ext.ecs_trusted_resolvers_count == 1 && strcmp(sh->ext.ecs_trusted_resolvers[0], "198.51.100.1") == 0);
    if (sh) zone_ext_shared_unref(sh);
    expect_db_reject("ecs-trusted-resolvers { resolver.example; };", "ecs-trusted-resolvers");
    expect_db_reject("ecs-trusted-resolvers { 192.0.2.1 };", NULL);
    expect_db_reject("ecs-tags { };", "not allowed");
}

static void test_db_settings_and_acl_match(void) {
    printf("[TEST] transfer-acl-match / update-acl-match, DB zone settings (restricted parse), acl-ceiling...\n");
    server_config_t cfg;
    char txt[2048];

    /* the options exist in karidns.conf zones; defaults are 0 (the old meaning), other words are errors */
    if (parse_ok("zone \"a.test\" { type master; file \"a\"; transfer-acl-match any; update-acl-match all; };"
                 "zone \"b.test\" { type master; file \"b\"; transfer-acl-match ALL; update-acl-match Any; };"
                 "zone \"c.test\" { type master; file \"c\"; allow-transfer { 192.0.2.1; }; };", &cfg)) {
        const zone_config_t *a = first_zone(&cfg), *b = a ? a->next : NULL, *c = b ? b->next : NULL;
        CHECK(a && zext(a)->transfer_acl_match == ACL_MATCH_ANY && zext(a)->update_acl_match == ACL_MATCH_ALL);
        CHECK(b && zext(b)->transfer_acl_match == ACL_MATCH_ALL && zext(b)->update_acl_match == ACL_MATCH_ANY);
        CHECK(c && zext(c)->transfer_acl_match == ACL_MATCH_DEFAULT && zext(c)->update_acl_match == ACL_MATCH_DEFAULT);
        CHECK(a && !zext(a)->db_acl_ceiling && !a->ext_shared);
        free_server_config_fields(&cfg);
    }
    /* a string statement written twice: the later value counts and the earlier one is freed (it leaked before B7a) */
    if (parse_ok("key \"k2\" { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=\"; };"
                 "zone \"d.test\" { type slave; file \"d1\"; file \"d2\"; tsig-key \"k1\"; tsig-key \"k2\"; "
                 "file-format bind; file-format tinydns; notify-source \"192.0.2.1\"; notify-source \"192.0.2.2\"; "
                 "masters { 192.0.2.9; }; };", &cfg)) {
        const zone_config_t *d = first_zone(&cfg);
        CHECK(d && d->file && strcmp(d->file, "d2") == 0);
        CHECK(d && zext(d)->tsig_key && strcmp(zext(d)->tsig_key, "k2") == 0);
        CHECK(d && zext(d)->file_format && strcmp(zext(d)->file_format, "tinydns") == 0);
        CHECK(d && zext(d)->notify_source && strcmp(zext(d)->notify_source, "192.0.2.2") == 0);
        free_server_config_fields(&cfg);
    }
    expect_reject("transfer-acl-match both","zone \"a.test\" { type master; file \"a\"; transfer-acl-match both; };");
    expect_reject("update-acl-match missing value", "zone \"a.test\" { type master; file \"a\"; update-acl-match; };");
    expect_reject("transfer-acl-match no semicolon", "zone \"a.test\" { type master; file \"a\"; transfer-acl-match any };");
    expect_reject("transfer-acl-match in options", "options { transfer-acl-match any; }; zone \"a.test\" { type master; file \"a\"; transfer-acl-match x; };");

    /* the restricted parse accepts everything the loader can write */
    {
        char err[200];
        zone_ext_shared_t *sh = db_parse_quiet(
            "allow-transfer { 192.0.2.1; 2001:db8::/32; !198.51.100.0/24; key \"xfr\"; }; also-notify { 192.0.2.53 port 5300; 2001:db8::53; }; "
            "allow-update { 192.0.2.9; key \"upd\"; }; tsig-key \"m\"; notify-retries 3; notify-retry-interval 30; "
            "notify-retry-backoff exponential; notify-tcp-timeout 25; ixfr-history 8; additional-from-auth in-domain; disable-auto-tc-flag yes; "
            "zone-udp-bufsize 1232; zone-tcp-mss 1400; zone-tcp-window 64k; zone-tcp-sndbuf 65536; transfer-acl-match any; "
            "update-acl-match all; # trailing comment", err, sizeof(err));
        CHECK(sh != NULL);
        if (sh) {
            const zone_ext_t *x = &sh->ext;
            CHECK(x->allow_transfer_count == 3 && x->tsig_keys_count == 1 && strcmp(x->tsig_keys[0], "xfr") == 0);
            CHECK(x->allow_transfer_parsed != NULL && x->allow_update_parsed != NULL && x->allow_update_count == 2);
            CHECK(x->also_notify_count == 2 && x->also_notify[0].port == 5300 && x->also_notify[1].port == 0);   /* a database zone: no port is left to config_target_port() */
            CHECK(x->tsig_key && strcmp(x->tsig_key, "m") == 0 && x->ixfr_history_set && x->ixfr_history == 8);
            CHECK(x->notify_retry.retries == 3 && x->notify_retry.interval == 30 && x->notify_retry.backoff == NOTIFY_BACKOFF_EXPONENTIAL &&
                  x->notify_retry.tcp_timeout_set && x->notify_retry.tcp_timeout == 25);
            CHECK(x->disable_auto_tc_flag && x->additional_from_auth_specified && x->additional_from_auth == ADDITIONAL_AUTH_IN_DOMAIN);
            CHECK(x->zone_udp_bufsize == 1232 && x->zone_tcp_mss == 1400 && x->zone_tcp_window == 65536 && x->zone_tcp_sndbuf == 65536);
            CHECK(x->transfer_acl_match == ACL_MATCH_ANY && x->update_acl_match == ACL_MATCH_ALL && x->db_acl_ceiling);
            CHECK(atomic_load(&sh->refs) == 1);
            zone_ext_shared_unref(sh);
        }
        /* an empty text (a zone whose metadata give nothing, a profile with no statements) is settings with nothing set */
        sh = db_parse_quiet("", err, sizeof(err));
        CHECK(sh != NULL && sh->ext.allow_transfer_count == 0 && sh->ext.db_acl_ceiling);
        zone_ext_shared_unref(sh);
        sh = db_parse_quiet("  # only a comment", err, sizeof(err));
        CHECK(sh != NULL);
        zone_ext_shared_unref(sh);
        /* a profile text followed by the zone's text: the later statement replaces the earlier one (statement level) */
        sh = db_parse_quiet("allow-transfer { 192.0.2.1; }; ixfr-history 3; also-notify { 192.0.2.7; };\n"
                            "allow-transfer { 192.0.2.2; key \"k\"; }; also-notify { 192.0.2.8; 192.0.2.9; };", err, sizeof(err));
        CHECK(sh != NULL);
        if (sh) {
            CHECK(sh->ext.allow_transfer_count == 1 && strcmp(sh->ext.allow_transfer[0], "192.0.2.2") == 0);
            CHECK(sh->ext.tsig_keys_count == 1 && sh->ext.ixfr_history == 3 && sh->ext.also_notify_count == 2);
            zone_ext_shared_unref(sh);
        }
        sh = db_parse_quiet("allow-transfer { key \"a\"; }; allow-transfer { 192.0.2.2; };", err, sizeof(err));
        CHECK(sh != NULL && sh->ext.tsig_keys_count == 0 && sh->ext.allow_transfer_count == 1);   /* the key of the replaced statement is gone */
        zone_ext_shared_unref(sh);
        sh = db_parse_quiet("tsig-key \"a\"; tsig-key \"b\";", err, sizeof(err));
        CHECK(sh != NULL && strcmp(sh->ext.tsig_key, "b") == 0);
        zone_ext_shared_unref(sh);
    }
    /* ... and refuses everything else */
    expect_db_reject("file \"/etc/passwd\";", "not allowed");
    expect_db_reject("type slave;", "not allowed");
    /* (masters and primaries are accepted since B7b: test_acl_ceiling_match_and_masters) */
    expect_db_reject("program \"/bin/sh\";", "not allowed");
    expect_db_reject("program-args { \"-c\"; };", "not allowed");
    expect_db_reject("program-user \"root\";", "not allowed");
    expect_db_reject("forwarders { 192.0.2.1; };", "not allowed");
    expect_db_reject("rate-limit { responses-per-second 1; };", "not allowed");
    expect_db_reject("ecs-tags { };", "not allowed");
    expect_db_reject("catalog-zone yes;", "not allowed");
    expect_db_reject("file-format tinydns;", "not allowed");
    expect_db_reject("notify-source 192.0.2.1;", "not allowed");
    expect_db_reject("allow-query { any; };", "not allowed");              /* a BIND option: refused, not skipped */
    expect_db_reject("no-such-statement 1;", "not allowed");
    expect_db_reject("include \"/etc/passwd\";", "include");
    expect_db_reject("zone \"x.test\" { };", "not allowed");
    expect_db_reject("allow-transfer { corp-net; };", "not an address");     /* named ACLs of karidns.conf are not reachable */
    expect_db_reject("allow-transfer { localnets; };", "not an address");
    expect_db_reject("allow-transfer { 300.1.1.1; };", "not an address");
    expect_db_reject("allow-update { !key \"k\"; };", NULL);
    expect_db_reject("also-notify { example.test; };", "not an IP");
    expect_db_reject("ixfr-history 99;", NULL);
    expect_db_reject("zone-udp-bufsize 100;", NULL);
    expect_db_reject("notify-retry-backoff sometimes;", NULL);
    expect_db_reject("notify-tcp-timeout 0;", NULL);
    expect_db_reject("notify-tcp-timeout 301;", NULL);
    expect_db_reject("transfer-acl-match maybe;", NULL);
    expect_db_reject("allow-transfer { 192.0.2.1; }", NULL);                /* no semicolon */
    expect_db_reject("allow-transfer { 192.0.2.1; ", NULL);                 /* unbalanced */
    expect_db_reject("allow-transfer { 192.0.2.1; }; };", "brace");          /* a stray } would end the block early */
    expect_db_reject("ixfr-history 3; }; allow-transfer { any; };", NULL);
    expect_db_reject("/* open comment", NULL);                               /* the closing brace added by the parser is inside it */
    expect_db_reject("tsig-key", NULL);

    /* RFC 9103 7.5: a list for TLS that rests on addresses alone, and no listener that asks for a certificate: in the settings of a database zone, and in the list that the members of a catalog zone take
     * from their view or from options (a zone of the configuration with such a list is an error) */
    {
        static const char k_tls[] = "tls c { cert-file \"/c\"; key-file \"/k\"; %s };\noptions { listen-on port 53 { 127.0.0.1; }; listen-on port 853 tls c { %s; }; database { driver sqlite3; database-file \"/x.db\"; }; };";
        static const struct { const char *text; bool open; } st[] = {
            { "allow-transfer transport tls { 192.0.2.1; };", true }, { "allow-transfer transport tls { !192.0.2.1; any; };", true }, { "allow-transfer transport tls { none; };", false },
            { "allow-transfer transport tls { !192.0.2.1; };", false }, { "allow-transfer transport tls { 192.0.2.1; key \"k\"; };", false }, { "allow-transfer transport tls { any; }; tsig-key \"k\";", true },      /* (the key of its primaries: it lets nobody transfer) */
            { "allow-transfer transport tcp { any; };", false }, { "allow-transfer { any; };", false }, { "ixfr-history 3;", false },
        };
        for (int ca = 0; ca < 3; ca++) {      /* 0: no ca-file; 1: one; 2: one, of a listener that listens nowhere */
            server_config_t lc;
            snprintf(txt, sizeof(txt), k_tls, ca ? "ca-file \"/a\";" : "", ca == 2 ? "none" : "127.0.0.1");
            if (!parse_ok(txt, &lc)) continue;
            for (size_t i = 0; i < sizeof(st) / sizeof(st[0]); i++) {
                char err[200];
                zone_ext_shared_t *const sh = db_parse_quiet(st[i].text, err, sizeof(err));
                CHECK(sh && db_settings_transfer_open(&sh->ext, &lc) == (st[i].open && ca != 1));
                zone_ext_shared_unref(sh);
            }
            CHECK(!db_settings_transfer_open(NULL, &lc));
            free_server_config_fields(&lc);
        }
        static const char k_cat[] = "zone \"c.test\" { type slave; masters { 192.0.2.1; }; file \"c\"; allow-transfer { none; }; };";
        static const char k_says[] = "the allow-transfer transport tls that holds for the members of its catalog zones names no key";
        static const struct { const char *text; int says; } cat[] = {
            { "options { allow-transfer transport tls { any; }; catalog-zones { zone \"c.test\"; }; };\n%s", 1 },
            { "options { allow-transfer transport tls { any; }; };\n%s", 0 },                                                  /* (no catalog zone) */
            { "options { allow-transfer transport tcp { any; }; catalog-zones { zone \"c.test\"; }; };\n%s", 0 },
            { "options { allow-transfer transport tls { none; }; catalog-zones { zone \"c.test\"; }; };\n%s", 0 },
            { "options { allow-transfer transport tls { any; }; };\nview \"a\" { match-clients { 192.0.2.0/24; }; allow-transfer { any; }; catalog-zones { zone \"c.test\"; }; %s };\nview \"b\" { };", 0 },
            { "options { allow-transfer { any; }; };\nview \"a\" { allow-transfer transport tls { 192.0.2.7; }; catalog-zones { zone \"c.test\"; }; %s };", 1 },
        };
        for (size_t i = 0; i < sizeof(cat) / sizeof(cat[0]); i++) {
            server_config_t cc;
            char text[1000], msg[4096];
            snprintf(text, sizeof(text), cat[i].text, k_cat);
            const int rc = parse_capture(text, &cc, msg, sizeof(msg));
            CHECK(rc == 0 && (strstr(msg, k_says) != NULL) == (cat[i].says == 1));
            if (rc != 0 || (strstr(msg, k_says) != NULL) != (cat[i].says == 1)) printf("  case %zu: %d %s\n", i, rc, msg);
            if (rc == 0) free_server_config_fields(&cc);
        }
        expect_an_error("allow-transfer port in quotes", "options { allow-transfer port \"853\" { any; }; };", "expected a port number after 'port'");
    }

    /* key names: db_settings_missing_key() against the keys of the configuration */
    snprintf(txt, sizeof(txt), "key \"xfr\" { algorithm hmac-sha256; secret \"%s\"; }; key \"upd\" { algorithm hmac-sha256; secret \"%s\"; };"
             "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { 192.0.2.0/24; key \"xfr\"; }; }; };",
             SECRET_OK, SECRET_OK);
    server_config_t kc;
    if (parse_ok(txt, &kc)) {
        char err[200];
        zone_ext_shared_t *sh = db_parse_quiet("allow-transfer { key \"xfr\"; key \"XFR.\"; }; allow-update { key \"upd\"; 192.0.2.1; none; };", err, sizeof(err));
        CHECK(sh && db_settings_missing_key(&sh->ext, &kc) == NULL);        /* names are DNS names: case and the final dot do not matter */
        zone_ext_shared_unref(sh);
        sh = db_parse_quiet("allow-transfer { key \"xfr\"; key \"nope\"; };", err, sizeof(err));
        CHECK(sh && db_settings_missing_key(&sh->ext, &kc) && strcmp(db_settings_missing_key(&sh->ext, &kc), "nope") == 0);
        zone_ext_shared_unref(sh);
        sh = db_parse_quiet("allow-update { key \"ghost\"; };", err, sizeof(err));
        CHECK(sh && db_settings_missing_key(&sh->ext, &kc) && strcmp(db_settings_missing_key(&sh->ext, &kc), "ghost") == 0);
        zone_ext_shared_unref(sh);
        sh = db_parse_quiet("tsig-key \"ghost\";", err, sizeof(err));
        CHECK(sh && db_settings_missing_key(&sh->ext, &kc) != NULL);
        zone_ext_shared_unref(sh);
        CHECK(db_acl_ceiling_configured(&kc));
        free_server_config_fields(&kc);
    }
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; }; };", &kc)) {
        CHECK(!db_acl_ceiling_configured(&kc));
        free_server_config_fields(&kc);
    }

    /* ACL evaluation.  Ceiling: 192.0.2.0/24 or a request signed with "xfr". */
    server_config_t cc, nc;
    snprintf(txt, sizeof(txt), "key \"xfr\" { algorithm hmac-sha256; secret \"%s\"; }; key \"upd\" { algorithm hmac-sha256; secret \"%s\"; };"
             "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { 192.0.2.0/24; key \"xfr\"; }; }; };",
             SECRET_OK, SECRET_OK);
    bool have_cc = parse_ok(txt, &cc);
    snprintf(txt, sizeof(txt), "key \"xfr\" { algorithm hmac-sha256; secret \"%s\"; };"
             "options { database { driver sqlite3; database-file \"/x.db\"; }; };", SECRET_OK);
    bool have_nc = parse_ok(txt, &nc);
    if (have_cc && have_nc) {
        zone_config_t *z;
        /* DB ACL with addresses only: the ceiling must also let the client in */
        z = db_zone_from("allow-transfer { 192.0.2.0/24; };");
        CHECK(z && xfr_tcp(&cc, z, "192.0.2.9", NULL));
        CHECK(z && !xfr_tcp(&cc, z, "198.51.100.1", NULL));                   /* not in the DB ACL */
        CHECK(z && !xfr_tcp(&nc, z, "192.0.2.9", NULL));                      /* no ceiling: refused */
        CHECK(z && !zone_update_acl_allows(&cc, z, "192.0.2.9", NULL));                        /* no allow-update at all */
        free_zone_config(z);
        z = db_zone_from("allow-transfer { 198.51.100.0/24; };");
        CHECK(z && !xfr_tcp(&cc, z, "198.51.100.7", NULL));                   /* DB allows, the ceiling does not */
        CHECK(z && xfr_tcp(&cc, z, "198.51.100.7", "xfr"));                   /* inside the ceiling by its key */
        CHECK(z && !xfr_tcp(&cc, z, "198.51.100.7", "upd"));                  /* a key the ceiling does not list */
        free_zone_config(z);
        z = db_zone_from("allow-transfer { any; };");                                          /* a hostile loader: bounded by the ceiling */
        CHECK(z && xfr_tcp(&cc, z, "192.0.2.77", NULL) && !xfr_tcp(&cc, z, "203.0.113.5", NULL));
        CHECK(z && !xfr_tcp(&nc, z, "192.0.2.77", NULL));
        free_zone_config(z);
        /* address + key: default = both, transfer-acl-match any = either (PowerDNS) */
        z = db_zone_from("allow-transfer { 192.0.2.0/24; key \"xfr\"; };");
        CHECK(z && !xfr_tcp(&cc, z, "192.0.2.1", NULL) && xfr_tcp(&cc, z, "192.0.2.1", "xfr"));
        CHECK(z && !xfr_tcp(&cc, z, "198.51.100.1", "xfr"));
        free_zone_config(z);
        z = db_zone_from("allow-transfer { 192.0.2.0/24; key \"xfr\"; }; transfer-acl-match any;");
        CHECK(z && xfr_tcp(&cc, z, "192.0.2.1", NULL) && xfr_tcp(&cc, z, "192.0.2.1", "xfr"));
        CHECK(z && xfr_tcp(&cc, z, "198.51.100.1", "xfr") && !xfr_tcp(&cc, z, "198.51.100.1", NULL));
        CHECK(z && !xfr_tcp(&cc, z, "198.51.100.1", "upd"));
        CHECK(z && !xfr_tcp(&nc, z, "192.0.2.1", "xfr"));
        free_zone_config(z);
        /* a key the configuration does not define closes the whole transfer ACL */
        z = db_zone_from("allow-transfer { 192.0.2.0/24; key \"gone\"; }; transfer-acl-match any;");
        CHECK(z && !xfr_tcp(&cc, z, "192.0.2.1", NULL) && !xfr_tcp(&cc, z, "192.0.2.1", "xfr"));
        free_zone_config(z);
        /* the zone's tsig-key (AXFR-MASTER-TSIG) is the key of its primary, not a key that may transfer */
        z = db_zone_from("tsig-key \"xfr\";");
        CHECK(z && !xfr_tcp(&cc, z, "192.0.2.1", "xfr"));
        free_zone_config(z);
        z = db_zone_from("tsig-key \"xfr\"; allow-transfer { 192.0.2.1; };");
        CHECK(z && xfr_tcp(&cc, z, "192.0.2.1", NULL) && !xfr_tcp(&cc, z, "192.0.2.2", "xfr"));
        free_zone_config(z);
        /* update: default = the address matches or the key is named; update-acl-match all = every kind that is written */
        z = db_zone_from("allow-update { 192.0.2.0/24; key \"xfr\"; };");
        CHECK(z && zone_update_acl_allows(&cc, z, "192.0.2.1", NULL) && zone_update_acl_allows(&cc, z, "198.51.100.1", "xfr"));
        CHECK(z && !zone_update_acl_allows(&cc, z, "198.51.100.1", NULL) && !zone_update_acl_allows(&cc, z, "198.51.100.1", "upd"));
        free_zone_config(z);
        z = db_zone_from("allow-update { 192.0.2.0/24; key \"xfr\"; }; update-acl-match all;");
        CHECK(z && !zone_update_acl_allows(&cc, z, "192.0.2.1", NULL) && zone_update_acl_allows(&cc, z, "192.0.2.1", "xfr"));
        CHECK(z && !zone_update_acl_allows(&cc, z, "198.51.100.1", "xfr") && !zone_update_acl_allows(&cc, z, "192.0.2.1", "upd"));
        CHECK(z && !zone_update_acl_allows(&nc, z, "192.0.2.1", "xfr"));
        free_zone_config(z);
        z = db_zone_from("allow-update { 192.0.2.0/24; }; update-acl-match all;");           /* one kind: the mode does not matter */
        CHECK(z && zone_update_acl_allows(&cc, z, "192.0.2.5", NULL) && zone_update_acl_allows(&cc, z, "192.0.2.5", "upd"));
        free_zone_config(z);
        z = db_zone_from("allow-update { key \"upd\"; }; update-acl-match all;");            /* a key the ceiling does not list */
        CHECK(z && !zone_update_acl_allows(&cc, z, "198.51.100.5", "upd"));
        free_zone_config(z);
        z = db_zone_from("allow-update { key \"ghost\"; 192.0.2.0/24; };");
        CHECK(z && !zone_update_acl_allows(&cc, z, "192.0.2.5", NULL));                       /* undefined key: closed */
        free_zone_config(z);
        z = db_zone_from("allow-update { none; };");
        CHECK(z && !zone_update_acl_allows(&cc, z, "192.0.2.5", NULL) && !zone_update_acl_allows(&cc, z, "192.0.2.5", "xfr"));
        free_zone_config(z);
        /* zone_settings_render() (what a primary sends a secondary): of a database zone's allow-transfer only what lies inside the
         * ceiling is written; a key counts when the ceiling lists it (ceiling_has_key); nothing left, or no ceiling, gives none */
        {
            char out[2048];
            z = db_zone_from("allow-transfer { 192.0.2.0/24; 198.51.100.0/24; key \"xfr\"; key \"upd\"; };");
            size_t rn = z ? zone_settings_render(&cc, z, false, out, sizeof(out)) : 0;
            CHECK(rn > 0 && rn == strlen(out));
            CHECK(strstr(out, "allow-transfer { 192.0.2.0/24; 198.51.100.0/24; key \"xfr\"; };\n") != NULL);   /* key "upd" is cut; an address and the key are needed, and the key alone is inside */
            rn = z ? zone_settings_render(&nc, z, false, out, sizeof(out)) : 0;
            CHECK(rn > 0 && strstr(out, "allow-transfer { none; };\n") != NULL);
            free_zone_config(z);
            z = db_zone_from("allow-transfer { key \"upd\"; };");
            rn = z ? zone_settings_render(&cc, z, false, out, sizeof(out)) : 0;
            CHECK(rn > 0 && strstr(out, "allow-transfer { 192.0.2.0/24; key \"upd\"; };\ntransfer-acl-match all;\n") != NULL);   /* the ceiling asks for one of its addresses then */
            free_zone_config(z);
        }

        /* file zones keep their meaning, and the ceiling does not apply to them */
        snprintf(txt, sizeof(txt), "key \"k1\" { algorithm hmac-sha256; secret \"%s\"; };"
                 "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { 10.0.0.0/8; }; }; };"
                 "zone \"t1.test\" { type master; file \"t1\"; allow-transfer { 192.0.2.1; key k1; }; allow-update { 192.0.2.1; key k1; }; };"
                 "zone \"t2.test\" { type master; file \"t2\"; allow-transfer { 192.0.2.1; key k1; }; transfer-acl-match any; "
                 "allow-update { 192.0.2.1; key k1; }; update-acl-match all; };"
                 "zone \"t3.test\" { type master; file \"t3\"; tsig-key k1; };", SECRET_OK);
        server_config_t fc;
        if (parse_ok(txt, &fc)) {
            const zone_config_t *t1 = first_zone(&fc), *t2 = t1 ? t1->next : NULL, *t3 = t2 ? t2->next : NULL;
            CHECK(t1 && t2 && t3);
            if (t1 && t2 && t3) {
                CHECK(xfr_tcp(&fc, t1, "192.0.2.1", "k1") && !xfr_tcp(&fc, t1, "192.0.2.1", NULL));
                CHECK(!xfr_tcp(&fc, t1, "198.51.100.1", "k1"));
                CHECK(zone_update_acl_allows(&fc, t1, "192.0.2.1", NULL) && zone_update_acl_allows(&fc, t1, "198.51.100.1", "k1"));
                CHECK(!zone_update_acl_allows(&fc, t1, "198.51.100.1", NULL));
                CHECK(xfr_tcp(&fc, t2, "192.0.2.1", NULL) && xfr_tcp(&fc, t2, "198.51.100.1", "k1"));
                CHECK(!xfr_tcp(&fc, t2, "198.51.100.1", NULL));
                CHECK(!zone_update_acl_allows(&fc, t2, "192.0.2.1", NULL) && zone_update_acl_allows(&fc, t2, "192.0.2.1", "k1"));
                CHECK(!zone_update_acl_allows(&fc, t2, "198.51.100.1", "k1"));
                CHECK(xfr_tcp(&fc, t3, "198.51.100.1", "k1") && !xfr_tcp(&fc, t3, "198.51.100.1", NULL));
            }
            free_server_config_fields(&fc);
        }
    }
    if (have_cc) free_server_config_fields(&cc);
    if (have_nc) free_server_config_fields(&nc);

    /* interned objects are reference counted: the last reference frees it, a zone config holds one */
    {
        char err[200];
        zone_ext_shared_t *sh = db_parse_quiet("allow-transfer { 192.0.2.1; };", err, sizeof(err));
        CHECK(sh != NULL);
        zone_config_t *z = calloc(1, sizeof(*z));
        z->domain = strdup("r.test.");
        z->type = strdup("master");
        z->ext = &zone_ext_shared_ref(sh)->ext;
        z->ext_shared = true;
        CHECK(atomic_load(&sh->refs) == 2);
        zone_ext_shared_unref(sh);
        CHECK(atomic_load(&sh->refs) == 1 && z->ext->allow_transfer_count == 1);
        free_zone_config(z);                                  /* the last reference: ASan/LSan would see a leak or a use after free */
    }
}

/* ------------------------------------------------------------------------ */
/* B7b: acl-ceiling-match (any = address OR key, all = address AND key; one kind of entry: that kind decides), and
 * masters / primaries in the settings of a database zone (a SLAVE / CONSUMER) and in zone { } of karidns.conf */
static void test_acl_ceiling_match_and_masters(void) {
    printf("[TEST] acl-ceiling-match, masters / primaries in DB settings and in zones...\n");
    char txt[2048];
    server_config_t cfg;
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; }; };", &cfg)) {
        CHECK(cfg.database.acl_ceiling_match == ACL_MATCH_DEFAULT);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling-match all; }; };", &cfg)) {
        CHECK(cfg.database.acl_ceiling_match == ACL_MATCH_ALL);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling-match ANY; }; };", &cfg)) {
        CHECK(cfg.database.acl_ceiling_match == ACL_MATCH_ANY);
        free_server_config_fields(&cfg);
    }
    expect_reject("acl-ceiling-match both", "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling-match both; }; };");
    expect_reject("acl-ceiling-match no value", "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling-match; }; };");

    /* evaluation: ceiling { 192.0.2.0/24; key xfr; } with any / all, and ceilings with one kind of entry */
    static const char *const ceil_any = "acl-ceiling { 192.0.2.0/24; key \"xfr\"; };";
    struct { const char *ceiling_stmt; const char *mode; } v[] = {
        { ceil_any, "" }, { ceil_any, "acl-ceiling-match any;" }, { ceil_any, "acl-ceiling-match all;" },
        { "acl-ceiling { 192.0.2.0/24; };", "acl-ceiling-match all;" }, { "acl-ceiling { key \"xfr\"; };", "acl-ceiling-match all;" },
        { "acl-ceiling { 192.0.2.0/24; };", "" }, { "acl-ceiling { key \"xfr\"; };", "" },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        snprintf(txt, sizeof(txt), "key \"xfr\" { algorithm hmac-sha256; secret \"%s\"; }; key \"oth\" { algorithm hmac-sha256; secret \"%s\"; };"
                 "options { database { driver sqlite3; database-file \"/x.db\"; %s %s }; };", SECRET_OK, SECRET_OK, v[i].ceiling_stmt, v[i].mode);
        server_config_t c;
        if (!parse_ok(txt, &c)) continue;
        zone_config_t *z = db_zone_from("allow-transfer { any; };");        /* the zone's own ACL lets everybody in: the ceiling decides */
        bool all = strstr(v[i].mode, "all") != NULL;
        bool both = strstr(v[i].ceiling_stmt, "192.0.2") && strstr(v[i].ceiling_stmt, "key");
        bool has_addr = strstr(v[i].ceiling_stmt, "192.0.2") != NULL, has_key = strstr(v[i].ceiling_stmt, "key") != NULL;
        bool in_addr_only = z && xfr_tcp(&c, z, "192.0.2.9", NULL);                 /* address inside, no key */
        bool in_key_only = z && xfr_tcp(&c, z, "198.51.100.9", "xfr");              /* address outside, ceiling key */
        bool in_both = z && xfr_tcp(&c, z, "192.0.2.9", "xfr");
        bool in_neither = z && xfr_tcp(&c, z, "198.51.100.9", NULL);
        bool in_other_key = z && xfr_tcp(&c, z, "198.51.100.9", "oth");
        bool in_addr_other_key = z && xfr_tcp(&c, z, "192.0.2.9", "oth");
        bool and_mode = all && both;
        CHECK_MSG(in_both, "variant %zu: inside by both", i);
        CHECK_MSG(!in_neither && !in_other_key, "variant %zu: outside", i);
        CHECK_MSG(in_addr_only == (has_addr && !and_mode), "variant %zu: address only -> %d", i, (int)in_addr_only);
        CHECK_MSG(in_key_only == (has_key && !and_mode), "variant %zu: key only -> %d", i, (int)in_key_only);
        CHECK_MSG(in_addr_other_key == (has_addr && !and_mode), "variant %zu: address and a key the ceiling does not list -> %d", i, (int)in_addr_other_key);
        free_zone_config(z);
        /* the same for updates, and a zone ACL narrower than the ceiling stays narrower */
        z = db_zone_from("allow-update { 192.0.2.0/24; };");
        CHECK_MSG(z && zone_update_acl_allows(&c, z, "192.0.2.9", "xfr"), "variant %zu: update by both", i);
        CHECK_MSG(z && zone_update_acl_allows(&c, z, "192.0.2.9", NULL) == (has_addr && !and_mode), "variant %zu: update by address", i);
        free_zone_config(z);
        z = db_zone_from("allow-transfer { 203.0.113.0/24; };");
        CHECK_MSG(z && !xfr_tcp(&c, z, "192.0.2.9", "xfr"), "variant %zu: the zone's ACL does not list it", i);
        CHECK_MSG(z && xfr_tcp(&c, z, "203.0.113.9", "xfr") == (has_key && !and_mode ? true : and_mode ? false : false),
                  "variant %zu: ACL address outside the address part of the ceiling", i);
        free_zone_config(z);
        free_server_config_fields(&c);
    }

    /* masters and primaries in the restricted settings text */
    char err[200];
    zone_ext_shared_t *sh = db_parse_quiet("masters { 192.0.2.1 port 5300; 2001:db8::1; }; tsig-key \"k\";", err, sizeof(err));
    CHECK(sh && sh->ext.masters_count == 2 && sh->ext.masters[0].port == 5300 && sh->ext.masters[1].port == 0 && sh->ext.masters_parsed);   /* no port: 0, options { port } where it is used */
    if (sh) zone_ext_shared_unref(sh);
    sh = db_parse_quiet("primaries { 192.0.2.7; };", err, sizeof(err));
    CHECK(sh && sh->ext.masters_count == 1 && strcmp(sh->ext.masters[0].ip, "192.0.2.7") == 0);
    if (sh) zone_ext_shared_unref(sh);
    /* a later statement replaces an earlier one (a profile first, the zone after it), masters and primaries are one statement */
    sh = db_parse_quiet("masters { 192.0.2.1; 192.0.2.2; }; primaries { 192.0.2.9 port 54; };", err, sizeof(err));
    CHECK(sh && sh->ext.masters_count == 1 && strcmp(sh->ext.masters[0].ip, "192.0.2.9") == 0 && sh->ext.masters[0].port == 54);
    if (sh) zone_ext_shared_unref(sh);
    expect_db_reject("masters { ns1.example.net; };", "not an IP address");
    expect_db_reject("masters { 192.0.2.1 port 0; };", NULL);
    expect_db_reject("masters { 192.0.2.1 port 99999; };", NULL);
    expect_db_reject("masters { 192.0.2.1 }; ", NULL);
    expect_db_reject("masters { 192.0.2.1; ", NULL);
    expect_db_reject("masters 192.0.2.1;", NULL);
    {
        char many[1200] = "masters {";
        for (int i = 1; i <= 33; i++) {
            char one[24];
            snprintf(one, sizeof(one), " 192.0.2.%d;", i);
            strcat(many, one);
        }
        strcat(many, " };");
        expect_db_reject(many, "more than 32");
        sh = db_parse_quiet(many + 0, err, sizeof(err));
        CHECK(sh == NULL);
        strcpy(strstr(many, " 192.0.2.33;"), " };");
        sh = db_parse_quiet(many, err, sizeof(err));
        CHECK(sh && sh->ext.masters_count == 32);
        if (sh) zone_ext_shared_unref(sh);
    }
    expect_db_reject("type slave; masters { 192.0.2.1; };", "statement 'type' is not allowed");
    expect_db_reject("masters { 192.0.2.1; }; file \"/etc/passwd\";", "statement 'file' is not allowed");

    /* karidns.conf: primaries is the BIND 9.16+ name of masters */
    if (parse_ok("zone \"s.test\" { type secondary; primaries { 192.0.2.1 port 5353; }; };"
                 "zone \"t.test\" { type slave; masters { 192.0.2.2; }; };", &cfg)) {
        const zone_config_t *s = first_zone(&cfg), *t = s ? s->next : NULL;
        CHECK(s && zext(s)->masters_count == 1 && zext(s)->masters[0].port == 5353 && strcmp(zext(s)->masters[0].ip, "192.0.2.1") == 0);
        CHECK(t && zext(t)->masters_count == 1 && strcmp(zext(t)->masters[0].ip, "192.0.2.2") == 0);
        free_server_config_fields(&cfg);
    }
}

/* B9a: alias-resolver { <ip> [port <n>]; ... }; in options, in a zone, and in the settings text of a database zone */
static void test_alias_resolver_option(void) {
    printf("[TEST] alias-resolver in options, zones and database settings (B9a)...\n");
    server_config_t cfg;
    if (parse_ok("options { alias-resolver { 192.0.2.53; 2001:db8::53 port 5353; }; };", &cfg)) {
        CHECK(cfg.alias_resolvers_count == 2);
        CHECK_STR(cfg.alias_resolvers[0].ip, "192.0.2.53");
        CHECK(cfg.alias_resolvers[0].port == 53 && cfg.alias_resolvers[1].port == 5353);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { alias-resolver { 192.0.2.1; }; alias-resolver { 192.0.2.2; }; };", &cfg)) {   /* a later statement replaces */
        CHECK(cfg.alias_resolvers_count == 1 && strcmp(cfg.alias_resolvers[0].ip, "192.0.2.2") == 0);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"z.test.\" { type primary; file \"z.zone\"; alias-resolver { 192.0.2.7 port 5300; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->alias_resolvers_count == 1 && zext(z)->alias_resolvers[0].port == 5300);
        free_server_config_fields(&cfg);
    }
    expect_reject("alias-resolver with a host name", "options { alias-resolver { ns.example.test; }; };");
    expect_reject("alias-resolver with a bad port", "options { alias-resolver { 192.0.2.1 port 0; }; };");
    expect_reject("alias-resolver without braces", "options { alias-resolver 192.0.2.1; };");
    expect_reject("zone alias-resolver with a host name", "zone \"z.test.\" { type primary; file \"z\"; alias-resolver { example.test; }; };");
    expect_reject("alias-resolver with nine entries",
                  "options { alias-resolver { 192.0.2.1; 192.0.2.2; 192.0.2.3; 192.0.2.4; 192.0.2.5; 192.0.2.6; 192.0.2.7; 192.0.2.8; 192.0.2.9; }; };");
    /* the settings text of a database zone (the loader and karidns_profiles write this statement): the later statement replaces */
    char err[200];
    zone_ext_shared_t *sh = db_parse_quiet("alias-resolver { 192.0.2.1; }; alias-resolver { 192.0.2.9 port 54; };", err, sizeof(err));
    CHECK(sh != NULL);
    if (sh) {
        CHECK(sh->ext.alias_resolvers_count == 1 && strcmp(sh->ext.alias_resolvers[0].ip, "192.0.2.9") == 0 && sh->ext.alias_resolvers[0].port == 54);
        zone_ext_shared_unref(sh);
    }
    expect_db_reject("alias-resolver { example.test; };", NULL);
    {   /* the value in the settings text is hostile input: it is in neither the returned error nor the diagnostics of stderr (report_bad_value()) */
        char path[] = "/tmp/cfgd_stderr_XXXXXX";
        int tfd = mkstemp(path);
        CHECK(tfd >= 0);
        fflush(stderr);
        int saved = dup(2);
        if (tfd >= 0) dup2(tfd, 2);
        const char *evil = "alias-resolver { \"evil-value-x\"; };";
        zone_ext_shared_t *bad = db_settings_parse(evil, strlen(evil), err, sizeof(err));
        fflush(stderr);
        if (saved >= 0) { dup2(saved, 2); close(saved); }
        char seen[2048] = "";
        if (tfd >= 0) {
            lseek(tfd, 0, SEEK_SET);
            ssize_t got = read(tfd, seen, sizeof(seen) - 1);
            if (got > 0) seen[got] = '\0';
            close(tfd);
            unlink(path);
        }
        CHECK(bad == NULL);
        CHECK(strstr(err, "evil-value-x") == NULL && strstr(seen, "evil-value-x") == NULL);
        if (bad) zone_ext_shared_unref(bad);
    }
}

/* the settings text of a database zone has the cap of the file zones on also-notify (KARIDNS_ALSO_NOTIFY_MAX), and rate-limit exempt-clients
 * entries that are nothing a match list can have are an error */
static void test_db_also_notify_cap_and_exempt_clients(void) {
    printf("[TEST] also-notify cap in database settings, rate-limit exempt-clients entries...\n");
    char err[200];
    static char text[KARIDNS_ALSO_NOTIFY_MAX * 24 + 64];
    for (int n = KARIDNS_ALSO_NOTIFY_MAX; n <= KARIDNS_ALSO_NOTIFY_MAX + 1; n++) {
        size_t len = (size_t)snprintf(text, sizeof(text), "also-notify { ");
        for (int i = 0; i < n; i++) len += (size_t)snprintf(text + len, sizeof(text) - len, "10.%d.%d.1; ", i / 250, i % 250);
        snprintf(text + len, sizeof(text) - len, "};");
        if (n == KARIDNS_ALSO_NOTIFY_MAX) {
            zone_ext_shared_t *sh = db_parse_quiet(text, err, sizeof(err));
            CHECK(sh != NULL && sh->ext.also_notify_count == KARIDNS_ALSO_NOTIFY_MAX);
            if (sh) zone_ext_shared_unref(sh);
        } else {
            expect_db_reject(text, "also-notify has more than");
        }
    }
    expect_reject("exempt-clients: a prefix length over 32", "options { rate-limit { responses-per-second 5; exempt-clients { 192.0.2.0/33; }; }; };");
    expect_reject("exempt-clients: a word that is no address", "options { rate-limit { responses-per-second 5; exempt-clients { exmaple; }; }; };");
    server_config_t cfg;
    if (parse_ok("options { rate-limit { responses-per-second 5; exempt-clients { 192.0.2.0/24; 2001:db8::/32; 198.51.100.7; }; }; };", &cfg))
        free_server_config_fields(&cfg);
}

/* 0.7.1: rate-limit { exempt-clients } is an address match list, as in BIND 9.20 (lib/dns/rrl.c dns_rrl(): dns_acl_match() with the address and no signer) */
static bool exempts(const rate_limit_config_t *r, const char *ip) {
    aml_subject_t s;
    uint8_t b[16];
    CHECK(aml_subject_from_ip(&s, b, ip, NULL));
    return r->exempt_clients && aml_allows(r->exempt_clients, &s);
}

static void test_exempt_clients_match_list(void) {
    printf("[TEST] rate-limit exempt-clients as an address match list...\n");
    server_config_t cfg;
    char txt[2048];
    aml_iface_t ifs[2] = { { .family = AF_INET, .addr = { 198, 51, 100, 5 }, .mask = { 255, 255, 255, 0 } }, { .family = AF_INET6, .addr = { 0x20, 0x01, 0x0d, 0xb8, 9 }, .mask = { 0xff, 0xff, 0xff, 0xff, 0xff } } };
    aml_set_interfaces(ifs, 2);
    static const struct { const char *list, *yes, *no; } t[] = {
        { "192.0.2.0/24; 2001:db8::/32; 10.0.0.1;", "192.0.2.7 2001:db8::1 10.0.0.1", "192.0.3.1 2001:db9::1 10.0.0.2" },
        { "any;", "192.0.2.7 2001:db8::1", "" },
        { "none;", "", "192.0.2.7 2001:db8::1" },
        { "", "", "192.0.2.7" },
        { "trusted;", "203.0.113.9 2001:db8:7::1", "203.0.113.66 192.0.2.7" },                        /* the acl is written after options */
        { "!192.0.2.7; 192.0.2.0/24;", "192.0.2.8", "192.0.2.7 198.51.100.1" },                       /* the first element that matches decides */
        { "192.0.2.0/24; !192.0.2.7;", "192.0.2.7 192.0.2.8", "198.51.100.1" },
        { "!trusted; any;", "192.0.2.7 203.0.113.66", "203.0.113.9" },
        { "{ !192.0.2.7; 192.0.2.0/24; }; 192.0.2.7;", "192.0.2.7 192.0.2.8", "198.51.100.1" },       /* a negated match in a nested list is no match */
        { "localhost;", "198.51.100.5 2001:db8:900::", "198.51.100.6" },
        { "localnets;", "198.51.100.5 198.51.100.77 2001:db8:9ff::1", "198.51.101.1" },
        { "key k;", "", "192.0.2.7" },                                                                /* accepted, never matches: no signer is given */
        { "!key k; key k; 192.0.2.7;", "192.0.2.7", "192.0.2.8" },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        for (int zone = 0; zone < 2; zone++) {
            snprintf(txt, sizeof(txt), "%s rate-limit { responses-per-second 5; exempt-clients { %s }; }; %s\nacl trusted { !203.0.113.66; 203.0.113.0/24; 2001:db8:7::/48; };\n"
                     "key k { algorithm hmac-sha256; secret \"%s\"; };", zone ? "zone \"z.test\" { type master; file \"z\";" : "options {", t[i].list, "};", SECRET_OK);
            expect_silent(t[i].list, txt, &cfg);
            const rate_limit_config_t *r = zone ? (first_zone(&cfg) ? &zext(first_zone(&cfg))->rrl : NULL) : &cfg.rrl;
            CHECK(r && r->configured);
            for (int want = 0; r && want < 2; want++) {
                char ips[200], *save = NULL;
                snprintf(ips, sizeof(ips), "%s", want ? t[i].yes : t[i].no);
                for (char *ip = strtok_r(ips, " ", &save); ip; ip = strtok_r(NULL, " ", &save)) {
                    g_checks++;
                    if (exempts(r, ip) != (want == 1)) { g_failed++; printf("  [FAIL] exempt-clients { %s } (%s): %s is %sexempt\n", t[i].list, zone ? "zone" : "options", ip, want ? "not " : ""); }
                }
            }
            free_server_config_fields(&cfg);
        }
    aml_set_interfaces(NULL, 0);

    /* as up to 0.7.0: a second statement of the block adds to the first, and `port` after an address has no effect (both are errors in BIND) */
    if (parse_ok("options { rate-limit { exempt-clients { 192.0.2.1 port 53; }; exempt-clients { 192.0.2.2; }; }; };", &cfg)) {
        CHECK(exempts(&cfg.rrl, "192.0.2.1") && exempts(&cfg.rrl, "192.0.2.2") && !exempts(&cfg.rrl, "192.0.2.3"));
        free_server_config_fields(&cfg);
    }
    /* the names of a zone of a view are those of the view; the copy of a zone's configuration (settings received from a primary) shares the list */
    snprintf(txt, sizeof(txt), "view \"v\" { key vk { algorithm hmac-sha256; secret \"%s\"; };\n zone \"c.test\" { type slave; masters { 192.0.2.1; };\n"
             "  rate-limit { exempt-clients { key vk; a; }; }; }; };\nacl a { 192.0.2.9; };", SECRET_OK);
    if (parse_ok(txt, &cfg)) {
        char note[200];
        zone_config_t *base = view_find_zone_config(cfg.views, "c.test");
        zone_config_t *copy = base ? zone_config_with_received("c.test.", base, NULL, &cfg, note, sizeof(note)) : NULL;
        CHECK(copy && zext(copy)->rrl.exempt_clients == zext(base)->rrl.exempt_clients);
        free_server_config_fields(&cfg);
        CHECK(copy && exempts(&zext(copy)->rrl, "192.0.2.9") && !exempts(&zext(copy)->rrl, "192.0.2.8"));   /* (the copy outlives the configuration) */
        if (copy) free_zone_config(copy);
    }

    expect_an_error("exempt-clients: an undefined acl", "options {\n rate-limit { exempt-clients { 192.0.2.1; nosuch; }; };\n};", "line 2: options rate-limit exempt-clients: entry 'nosuch' is not");
    expect_an_error("exempt-clients: in a zone", "zone \"z.test\" { type master; file \"z\";\n rate-limit { exempt-clients { nosuch; }; }; };", "line 2: zone 'z.test.' rate-limit exempt-clients: entry 'nosuch'");
    expect_an_error("exempt-clients: an undefined key", "options { rate-limit { exempt-clients { key nokey; }; }; };", "key 'nokey' is not defined");
    expect_an_error("exempt-clients: a port that is none", "options { rate-limit { exempt-clients { 192.0.2.1 port 0; }; }; };", "1-65535");
    expect_an_error("exempt-clients: a port after a name", "acl a { any; }; options { rate-limit { exempt-clients { a port 53; }; }; };", "expected ';' after the element");
    expect_an_error("a port in another list", "options { allow-query { 192.0.2.1 port 53; }; rate-limit { exempt-clients { any; }; }; };", "expected ';' after the element");
}

/* 0.7: alias-max-refresh-time <duration>; in options, in a zone, in options { database { } } and in the settings text of a database zone */
static void test_alias_max_refresh_option(void) {
    printf("[TEST] alias-max-refresh-time in options, zones, the database block and database settings (0.7)...\n");
    server_config_t cfg;
    if (parse_ok("options { alias-max-refresh-time 30m; database { driver sqlite3; database-file \"/x.db\"; alias-max-refresh-time 1h; }; };\n"
                 "zone \"z.test.\" { type primary; file \"z.zone\"; alias-max-refresh-time 5; };\n"
                 "zone \"y.test.\" { type primary; file \"y.zone\"; };", &cfg)) {
        CHECK(cfg.alias_max_refresh == 1800 && cfg.database.alias_max_refresh == 3600);
        const zone_config_t *z = cfg.views ? view_find_zone_config(cfg.views, "z.test.") : NULL;
        const zone_config_t *y = cfg.views ? view_find_zone_config(cfg.views, "y.test.") : NULL;
        CHECK(z && zext(z)->alias_max_refresh == 5);                                /* the order zone > options > database is tested with dns_alias.c (test_query_engine_expanded) */
        CHECK(y && zext(y)->alias_max_refresh == 0);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { alias-max-refresh-time 86400; };", &cfg)) {           /* the bounds themselves */
        CHECK(cfg.alias_max_refresh == 86400);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { alias-max-refresh-time 1d; };", &cfg)) {
        CHECK(cfg.alias_max_refresh == 86400);
        free_server_config_fields(&cfg);
    }
    expect_reject("alias-max-refresh-time 4 (below 5)", "options { alias-max-refresh-time 4; };");
    expect_reject("alias-max-refresh-time 0", "options { alias-max-refresh-time 0; };");
    expect_reject("alias-max-refresh-time 86401", "options { alias-max-refresh-time 86401; };");
    expect_reject("alias-max-refresh-time 2d", "options { alias-max-refresh-time 2d; };");
    expect_reject("alias-max-refresh-time junk", "options { alias-max-refresh-time soon; };");
    expect_reject("alias-max-refresh-time without a value", "options { alias-max-refresh-time; };");
    expect_reject("alias-max-refresh-time without ';'", "options { alias-max-refresh-time 60 };");
    expect_reject("zone alias-max-refresh-time 90000", "zone \"z.test.\" { type primary; file \"z\"; alias-max-refresh-time 90000; };");
    expect_reject("database alias-max-refresh-time 3", "options { database { driver sqlite3; database-file \"/x\"; alias-max-refresh-time 3; }; };");
    expect_an_error("the message names the range", "options { alias-max-refresh-time 3; };", "invalid alias-max-refresh-time value '3'|5..86400");
    char err[200];
    zone_ext_shared_t *sh = db_parse_quiet("alias-max-refresh-time 2m;", err, sizeof(err));
    CHECK(sh != NULL);
    if (sh) {
        CHECK(sh->ext.alias_max_refresh == 120);
        zone_ext_shared_unref(sh);
    }
    expect_db_reject("alias-max-refresh-time 1;", NULL);
}

/* refusals that free what was built so far, values that are ignored with a warning, the size limit of a settings text */
static void test_refusals_and_limits(void) {
    printf("[TEST] config: refusals, ignored values, settings text limit...\n");
    server_config_t cfg;
    expect_reject("zone name with an empty label", "zone \"a..b\" { type master; file \"z\"; };");
    expect_reject("zone name with a bad escape", "zone \"a\\999.test\" { type master; file \"z\"; };");
    /* F-1: rate-limit values that are not numbers are configuration errors (each option; the zone and what was built are freed) */
    static const char *const rl_keys[] = { "nodata-per-second", "nxdomains-per-second", "errors-per-second", "referrals-per-second",
                                           "all-per-second", "slip" };
    for (size_t k = 0; k < sizeof(rl_keys) / sizeof(rl_keys[0]); k++) {
        char txt[256];
        snprintf(txt, sizeof(txt), "zone \"r.test\" { type master; file \"z\"; rate-limit { responses-per-second 20; %s abc; }; };", rl_keys[k]);
        expect_reject(rl_keys[k], txt);
    }
    if (parse_ok("zone \"r.test\" { type master; file \"z\"; rate-limit { responses-per-second 20; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z != NULL);
        if (z) {
            const rate_limit_config_t *r = &zext(z)->rrl;
            CHECK(r->configured && r->responses_per_second == 20);
            CHECK(!r->nodata_per_second_set && !r->referrals_per_second_set);
            CHECK(r->nodata_per_second == 20);
        }
        free_server_config_fields(&cfg);
    }
    /* a negated block with separate "!" tokens inside */
    if (parse_ok("zone \"n.test\" { type master; file \"z\"; allow-transfer { !{ ! 192.0.2.1; ! any; 198.51.100.0/24; }; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z != NULL);
        if (z) CHECK_MSG(zext(z)->allow_transfer_count == 1, "%d entries", zext(z)->allow_transfer_count);
        free_server_config_fields(&cfg);
    }
    /* the text of a database zone: at most 262144 bytes, no empty key name */
    char err[200];
    size_t big = 262144 + 1;
    char *txt = malloc(big + 1);
    memset(txt, ' ', big);
    txt[big] = '\0';
    zone_ext_shared_t *sh = db_settings_parse(txt, big, err, sizeof(err));
    CHECK(sh == NULL);
    CHECK_STR(err, "settings text is too long");
    free(txt);
    expect_db_reject("allow-transfer { 192.0.2.1; key \"\"; };", "empty key name");
    expect_db_reject("tsig-key \"\";", "tsig-key");
}

/* a statement is closed by a semicolon (named.conf syntax): none of these may be taken without it, and a value of the wrong kind is refused
 * too; the parser frees what it built so far on each of these paths (run under ASan to see that) */
static void test_statements_need_a_semicolon(void) {
    printf("[TEST] config: a statement without its semicolon, a value of the wrong kind...\n");
    static const char *const bad[] = {
        "options { port 5300 };",
        "options { udp-bufsize 1232 };",
        "options { tcp-idle-timeout 10 };",
        "options { min-table-size 10 };",
        "options { max-table-size 100 };",
        "options { response-cache-size 1000 };",
        "options { nsid \"x\" };",
        "options { pid-file \"/tmp/x.pid\" };",
        "options { user \"x\" };",
        "options { group \"x\" };",
        "options { minimal-any yes };",
        "options { minimal-responses yes };",
        "options { ecs-enable yes };",
        "options { send-extended-errors yes };",
        "options { serve-stale yes };",
        "options { tcp-connection-reuse yes };",
        "options { notify-retries 3 };",
        "options { notify-retry-interval 10 };",
        "options { notify-tcp-timeout 10 };",
        "options { notify-source 192.0.2.1 };",
        "options { query-log-buffer-size 1000 };",
        "options { query-log-max-qps 5 };",
        "options { ixfr-history 5 };",
        "options { cookie-secret \"x\" };",
        "options { cookie-algorithm siphash24 };",
        "options { qps-scale 4 };",
        "options { wire-cache-max-records 5 };",
        "options { max-mqtypes 3 };",
        "options { rfc10029-mqtype yes };",
        "options { allow-program-zones yes };",
        "options { tcp-mss 1200 };",
        "options { tcp-window 5000 };",
        "options { tcp-initial-timeout 5 };",
        "options { udp-recvbuf-size 1000 };",
        "options { udp-sndbuf-size 1000 };",
        "options { bind-address { 192.0.2.1 } };",
        "options { additional-from-auth yes };",
        "options { database { driver sqlite3 } };",
        "options { database { database-file \"x\" } };",
        "options { database { poll-interval 5 } };",
        "options { database { auto-reload yes } };",
        "options { database { coalesce 5 } };",
        "options { database { loader-threads 2 } };",
        "options { database { ingest-threads 2 } };",
        "options { database { db-reload-timeout 5 } };",
        "options { database { bulk-threshold 5 } };",
        "options { database { max-zone-records 5 } };",
        "options { database { max-zone-bytes 100000 } };",
        "options { database { default-ttl 5 } };",
        "options { database { server-id \"x\" } };",
        "options { database { loader-user \"x\" } };",
        "options { database { loader-path \"x\" } };",
        "options { database { schema \"x\" } };",
        "options { database { conninfo-file \"x\" } };",
        "zone \"z.test\" { type master; file \"z\" };",
        "zone \"z.test\" { type master; file \"z\"; also-notify { 192.0.2.1 } };",
        "zone \"z.test\" { type master; file \"z\"; notify-source 192.0.2.1 };",
        "zone \"z.test\" { type master; file \"z\"; forward-timeout 5 };",
        "zone \"z.test\" { type master; file \"z\"; additional-from-auth yes };",
        "zone \"z.test\" { type master; file \"z\"; additional-from-auth maybe; };",
        "zone \"z.test\" { type master; file \"z\"; disable-auto-tc-flag yes };",
        "zone \"z.test\" { type master; file \"z\"; disable-auto-tc-flag maybe; };",
        "zone \"z.test\" { type master; file \"z\"; primary-settings yes };",
        "zone \"z.test\" { type master; file \"z\"; primary-settings maybe; };",
        "zone \"z.test\" { type master; file \"z\"; minimal-any yes };",
        "zone \"z.test\" { type master; file \"z\"; ecs-enable yes };",
        "zone \"z.test\" { type master; file \"z\"; send-extended-errors yes };",
        "zone \"z.test\" { type master; file \"z\"; serve-stale yes };",
        "zone \"z.test\" { type master; file \"z\"; ixfr-history 5 };",
        "zone \"z.test\" { type master; file \"z\"; notify-retries 3 };",
        "zone \"z.test\" { type master; file \"z\"; notify-retry-interval 10 };",
        "zone \"z.test\" { type master; file \"z\"; notify-tcp-timeout 10 };",
        "zone \"z.test\" { type master; file \"z\"; masters { 192.0.2.1 } };",
        "zone \"z.test\" { type master; file \"z\"; allow-update { 192.0.2.1 } };",
        "zone \"z.test\" { type master; file \"z\"; allow-transfer { 192.0.2.1 } };",
        "zone \"z.test\" { type master; file \"z\"; ecs-trusted-resolvers { 192.0.2.1 } };",
        "zone \"z.test\" { type master; file \"z\"; rate-limit { slip 5 } };",
        "zone \"z.test\" { type master; file \"z\"; rate-limit { slip 5; }; extra };",
        "zone \"z.test\" { type master; file \"z\"; zone-tcp-mss 1200 };",
        "zone \"z.test\" { type master; file \"z\"; zone-tcp-window 1200 };",
        "zone \"z.test\" { type master; file \"z\"; zone-udp-bufsize 1200 };",
        "zone \"z.test\" { type master; file \"z\"; zone-tcp-sndbuf 1200 };",
        "zone \"z.test\" { type master; file \"z\"; transfer-acl-match all };",
        "zone \"z.test\" { type master; file \"z\"; update-acl-match all };",
        "zone \"z.test\" { type master; file \"z\"; file-format \"tinydns\" };",
        "zone \"z.test\" { type master; file \"z\"; catalog-zone yes };",
        "zone \"z.test\" { type program; program \"x\" };",
        "zone \"z.test\" { type program; program \"x\"; program-user \"x\" };",
        "zone \"z.test\" { type program; program \"x\"; program-timeout 5 };",
        "zone \"z.test\" { type program; program \"x\"; program-max-failures 5 };",
        "zone \"z.test\" { type program; program \"x\"; program-args { \"a\" } };",
        "zone \"z.test\" { type forward; forwarders { 192.0.2.1 } };",
        "zone \"z.test\" { type forward; forwarders { 192.0.2.1; }; forward-timeout 5 };",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) expect_reject("missing semicolon or bad value", bad[i]);
}

/* I2: max-zone-records / max-zone-bytes in options and in a zone: the limits of one inbound AXFR/IXFR of a secondary zone */
static void test_xfr_limits_option(void) {
    printf("[TEST] max-zone-records / max-zone-bytes (options and zone, ranges as in the database block, defaults 10000000 / 1 GiB)...\n");
    server_config_t cfg;
    uint64_t r, b;
    xfr_zone_limits(NULL, NULL, &r, &b);
    CHECK(r == 10000000ull && b == (1ull << 30));
    if (parse_ok("options { };", &cfg)) {
        CHECK(cfg.max_zone_records == 10000000ull && cfg.max_zone_bytes == (1ull << 30));
        xfr_zone_limits(&cfg, NULL, &r, &b);
        CHECK(r == 10000000ull && b == (1ull << 30));
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { max-zone-records 500; max-zone-bytes 2m; };"
                 "zone \"a.example\" { type master; file \"a.zone\"; max-zone-records 20; max-zone-bytes 70000; };"
                 "zone \"b.example\" { type master; file \"b.zone\"; max-zone-records 4294967295; };"
                 "zone \"c.example\" { type master; file \"c.zone\"; };", &cfg)) {
        const zone_config_t *a = first_zone(&cfg);
        const zone_config_t *bz = a ? a->next : NULL;
        const zone_config_t *c = bz ? bz->next : NULL;
        CHECK(cfg.max_zone_records == 500 && cfg.max_zone_bytes == (2ull << 20));
        xfr_zone_limits(&cfg, a, &r, &b);
        CHECK(r == 20 && b == 70000);
        xfr_zone_limits(&cfg, bz, &r, &b);
        CHECK(r == 4294967295ull && b == (2ull << 20));           /* a zone value replaces the options one, per limit */
        xfr_zone_limits(&cfg, c, &r, &b);
        CHECK(r == 500 && b == (2ull << 20));                     /* the zone inherits options */
        free_server_config_fields(&cfg);
    }
    expect_reject("options max-zone-records 1", "options { max-zone-records 1; };");
    expect_reject("options max-zone-records above 4294967295", "options { max-zone-records 4294967296; };");
    expect_reject("options max-zone-records suffix", "options { max-zone-records 10k; };");
    expect_reject("options max-zone-records junk", "options { max-zone-records many; };");
    expect_reject("options max-zone-records missing value", "options { max-zone-records; };");
    expect_reject("options max-zone-bytes below 65535", "options { max-zone-bytes 1000; };");
    expect_reject("options max-zone-bytes above 64g", "options { max-zone-bytes 65g; };");
    expect_reject("options max-zone-bytes missing semicolon", "options { max-zone-bytes 1g };");
    expect_reject("zone max-zone-records 0", "zone \"a.example\" { type master; file \"a.zone\"; max-zone-records 0; };");
    expect_reject("zone max-zone-bytes junk", "zone \"a.example\" { type master; file \"a.zone\"; max-zone-bytes lots; };");
    expect_reject("zone max-zone-records empty", "zone \"a.example\" { type master; file \"a.zone\"; max-zone-records ; };");
}

/* ------------------------------------------------------------------------ */
/* also-notify, BIND 9.20 ARM ("also-notify", "remote-servers"): options / view / zone, `port` before the list, per-element
 * port and key, list names, the zone > view > options precedence, and errors that say where they are.  The expectations are the
 * ARM grammar  [ port <integer> ] { ( <remote-servers> | <ipv4> [ port <integer> ] | <ipv6> [ port <integer> ] ) [ key <string> ]; ... };
 * and "a zone also-notify overrides the global one". */
static int parse_capture(const char *txt, server_config_t *cfg, char *msg, size_t msglen) {
    char path[] = "/tmp/an_err_XXXXXX";
    int tmp = mkstemp(path);
    msg[0] = '\0';
    fflush(stderr);
    int saved = dup(2);
    if (tmp >= 0) dup2(tmp, 2);
    int rc = parse_named_conf(txt, cfg);
    fflush(stderr);
    if (saved >= 0) { dup2(saved, 2); close(saved); }
    if (tmp >= 0) {
        ssize_t n = pread(tmp, msg, msglen - 1, 0);
        msg[n > 0 ? n : 0] = '\0';
        close(tmp);
        unlink(path);
    }
    return rc;
}

/* the text must be refused and the message must contain every fragment of `want` (separated by '|') */
static void expect_an_error(const char *label, const char *txt, const char *want) {
    server_config_t cfg;
    char msg[2048];
    int rc = parse_capture(txt, &cfg, msg, sizeof(msg));
    g_checks++;
    if (rc != -1) {
        g_failed++;
        printf("  [FAIL] should be rejected but parsed (rc=%d): %s\n         %s\n", rc, label, txt);
        if (rc == 0) free_server_config_fields(&cfg);
        return;
    }
    char frag[256];
    const char *p = want;
    while (p && *p) {
        const char *bar = strchr(p, '|');
        size_t n = bar ? (size_t)(bar - p) : strlen(p);
        snprintf(frag, sizeof(frag), "%.*s", (int)n, p);
        g_checks++;
        if (!strstr(msg, frag)) {
            g_failed++;
            printf("  [FAIL] %s: message lacks '%s'; it is: %s\n", label, frag, msg);
        }
        p = bar ? bar + 1 : NULL;
    }
}

static const zone_config_t *zone_in_view(const server_config_t *cfg, const char *view, const char *domain) {
    for (const view_config_t *v = cfg->views; v; v = v->next)
        if (strcmp(v->name, view) == 0) return view_find_zone_config(v, domain);
    return NULL;
}

#define AN_KEY "key \"k1\" { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2\"; };\n"

static void test_also_notify_bind(void) {
    printf("[*] also-notify (BIND 9.20)...\n");
    server_config_t cfg;
    const notify_target_t *t = NULL;
    int n;

    /* options-level: every zone without its own statement (also a zone without zone {}: zone == NULL) */
    if (parse_ok("options { also-notify { 192.0.2.1; 2001:db8::1 port 5301; }; };\n"
                 "zone \"a.test\" { type master; file \"a\"; };", &cfg)) {
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "__default__", "a.test"), "__default__", &t);
        CHECK(n == 2 && t && t[0].port == 53 && t[1].port == 5301);
        if (n == 2) { CHECK_STR(t[0].ip, "192.0.2.1"); CHECK_STR(t[1].ip, "2001:db8::1"); CHECK(t[0].key == NULL && t[0].list == NULL); }
        CHECK(also_notify_effective(&cfg, NULL, "__default__", &t) == 2);
        CHECK(also_notify_effective(NULL, NULL, NULL, &t) == 0);
        free_server_config_fields(&cfg);
    }
    /* zone replaces options; an empty zone statement switches the inherited list off; a later statement replaces an earlier one */
    if (parse_ok("options { also-notify { 192.0.2.1; }; };\n"
                 "zone \"a.test\" { type master; file \"a\"; also-notify { 192.0.2.2 port 5302; }; };\n"
                 "zone \"b.test\" { type master; file \"b\"; also-notify { }; };\n"
                 "zone \"c.test\" { type master; file \"c\"; also-notify { 192.0.2.7; }; also-notify { 192.0.2.8; 192.0.2.9; }; };\n"
                 "zone \"d.test\" { type master; file \"d\"; };", &cfg)) {
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "__default__", "a.test"), "__default__", &t);
        CHECK(n == 1 && t && t[0].port == 5302);
        CHECK(also_notify_effective(&cfg, zone_in_view(&cfg, "__default__", "b.test"), "__default__", &t) == 0);
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "__default__", "c.test"), "__default__", &t);
        CHECK(n == 2 && t && strcmp(t[0].ip, "192.0.2.8") == 0);
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "__default__", "d.test"), "__default__", &t);
        CHECK(n == 1 && t && strcmp(t[0].ip, "192.0.2.1") == 0);
        free_server_config_fields(&cfg);
    }
    /* view-level: overrides options for its zones; a zone still overrides the view; another view keeps options' */
    if (parse_ok("options { also-notify { 192.0.2.1; }; };\n"
                 "view \"in\" { match-clients { 10.0.0.0/8; }; also-notify { 192.0.2.50; 192.0.2.51; };\n"
                 "  zone \"a.test\" { type master; file \"a\"; };\n"
                 "  zone \"b.test\" { type master; file \"b\"; also-notify { 192.0.2.52; }; }; };\n"
                 "view \"out\" { match-clients { any; }; zone \"a.test\" { type master; file \"a\"; }; };", &cfg)) {
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "in", "a.test"), "in", &t);
        CHECK(n == 2 && t && strcmp(t[0].ip, "192.0.2.50") == 0);
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "in", "b.test"), "in", &t);
        CHECK(n == 1 && t && strcmp(t[0].ip, "192.0.2.52") == 0);
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "out", "a.test"), "out", &t);
        CHECK(n == 1 && t && strcmp(t[0].ip, "192.0.2.1") == 0);
        CHECK(also_notify_effective(&cfg, NULL, "in", &t) == 2);   /* a catalog member has no zone { } */
        free_server_config_fields(&cfg);
    }
    /* port before the list is the default port of the elements without their own */
    if (parse_ok("zone \"a.test\" { type master; file \"a\"; also-notify port 5353 { 192.0.2.1; 192.0.2.2 port 5454; 2001:db8::1; }; };", &cfg)) {
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "__default__", "a.test"), "__default__", &t);
        CHECK(n == 3 && t && t[0].port == 5353 && t[1].port == 5454 && t[2].port == 5353);
        free_server_config_fields(&cfg);
    }
    /* key on an element */
    if (parse_ok(AN_KEY "options { also-notify { 192.0.2.1 key \"k1\"; 192.0.2.2 port 5302 key k1; 192.0.2.3; }; };", &cfg)) {
        n = also_notify_effective(&cfg, NULL, NULL, &t);
        CHECK(n == 3 && t && t[0].key && strcmp(t[0].key, "k1") == 0 && t[1].key && t[1].port == 5302 && t[2].key == NULL);
        free_server_config_fields(&cfg);
    }
    /* list names: remote-servers / primaries / masters, written after their use, with a port and keys, nested; a key on a name
     * is the key of the addresses of the list that have none */
    if (parse_ok(AN_KEY
                 "options { also-notify { sec; 192.0.2.99; sec2 key k1; }; };\n"
                 "zone \"a.test\" { type master; file \"a\"; also-notify port 5300 { inner; }; };\n"
                 "remote-servers sec port 5301 { 192.0.2.10; 192.0.2.11 port 5311 key \"k1\"; };\n"
                 "primaries sec2 { 192.0.2.20; sec3; };\n"
                 "masters sec3 { 2001:db8::30; };\n"
                 "remote-servers inner { 192.0.2.40; };", &cfg)) {
        n = also_notify_effective(&cfg, NULL, NULL, &t);
        CHECK(n == 5);
        if (n == 5) {
            CHECK(strcmp(t[0].ip, "192.0.2.10") == 0 && t[0].port == 5301 && t[0].key == NULL);
            CHECK(strcmp(t[1].ip, "192.0.2.11") == 0 && t[1].port == 5311 && t[1].key && strcmp(t[1].key, "k1") == 0);
            CHECK(strcmp(t[2].ip, "192.0.2.99") == 0 && t[2].port == 53);
            CHECK(strcmp(t[3].ip, "192.0.2.20") == 0 && t[3].port == 53 && t[3].key && strcmp(t[3].key, "k1") == 0);
            CHECK(strcmp(t[4].ip, "2001:db8::30") == 0 && t[4].key && strcmp(t[4].key, "k1") == 0);
            CHECK(t[0].list == NULL && t[0].where == NULL && t[1].where == NULL);
        }
        /* the port of the enclosing statement is the default of the elements of a nested list that has no port (BIND named_config_getipandkeylist(); batch 5) */
        n = also_notify_effective(&cfg, zone_in_view(&cfg, "__default__", "a.test"), "__default__", &t);
        CHECK(n == 1 && t && t[0].port == 5300);
        free_server_config_fields(&cfg);
    }
    /* settings text of a database zone: addresses and ports only */
    {
        char err[200];
        zone_ext_shared_t *sh = db_parse_quiet("also-notify port 5353 { 192.0.2.1; 192.0.2.2 port 5301; };", err, sizeof(err));
        CHECK(sh != NULL);
        if (sh) {
            CHECK(sh->ext.also_notify_set && sh->ext.also_notify_count == 2 && sh->ext.also_notify[0].port == 5353 &&
                  sh->ext.also_notify[1].port == 5301);
            zone_ext_shared_unref(sh);
        }
        expect_db_reject("also-notify { 192.0.2.1 key k; };", "key");
        expect_db_reject("also-notify { somelist; };", "not an IP");
        expect_db_reject("also-notify { 192.0.2.1 tls none; };", "also-notify");
        expect_db_reject("also-notify { 192.0.2.1 tls t; };\nalso-notify { 192.0.2.2; };", "would be replaced by that of the zone itself");
        expect_db_reject("also-notify { 192.0.2.1 };", "also-notify");
    }

    /* errors say what and where (the line of the element / of the token that was wrong) */
    expect_an_error("unknown list name", "options { };\nzone \"z.test\" { type master; file \"z\";\n  also-notify { nolist; }; };",
                    "line 3|zone 'z.test.' also-notify|'nolist'|remote-servers");
    expect_an_error("unknown list in options", "options {\n also-notify { 192.0.2.1;\n  nolist; };\n};", "line 3|options also-notify|'nolist'");
    expect_an_error("unknown list in view", "view \"v\" { match-clients { any; };\n also-notify { nolist; }; };", "line 2|view 'v' also-notify|'nolist'");
    expect_an_error("hostname is not an address", "options { also-notify { ns1.example.test; }; };", "'ns1.example.test'");
    expect_an_error("ip:port is not the port syntax", "zone \"s.test\" { type slave; file \"s\";\n  masters { 192.0.2.254:53; }; };",
                    "line 2|'192.0.2.254:53'|write the port as '<address> port <n>'");
    expect_an_error("undefined key", "options {\n also-notify { 192.0.2.1 key nokey; }; };", "line 2|key 'nokey' is not defined");
    expect_an_error("undefined key on a list", "remote-servers l {\n 192.0.2.1 key nokey; };\noptions { };", "line 2|remote-servers 'l'|key 'nokey'");
    expect_an_error("undefined key on a list name", AN_KEY "remote-servers l { 192.0.2.1; };\noptions { also-notify { l key nokey; }; };",
                    "line 3|key 'nokey' is not defined");
    expect_an_error("missing semicolon", "options { };\nzone \"z.test\" { type master; file \"z\";\n  also-notify { 192.0.2.1 }; };",
                    "line 3|zone 'z.test.' also-notify|expected ';' after '192.0.2.1'");
    expect_an_error("missing semicolon after }", "options {\n also-notify { 192.0.2.1; }\n};", "options also-notify|expected ';' after '}'");
    expect_an_error("no braces", "options { also-notify 192.0.2.1; };", "expected '{'");
    expect_an_error("eof in the list", "options { also-notify { 192.0.2.1;", "missing '}'");
    expect_an_error("bad port", "options { also-notify { 192.0.2.1 port 70000; }; };", "invalid port '70000'");
    expect_an_error("bad default port", "options { also-notify port 0 { 192.0.2.1; }; };", "invalid port '0'");
    expect_an_error("port missing", "options { also-notify { 192.0.2.1 port; }; };", "expected a port number");
    expect_an_error("two ports", "options { also-notify { 192.0.2.1 port 1 port 2; }; };", "two ports");
    expect_an_error("port on a list name", "options { also-notify { l port 5300; }; }; remote-servers l { 192.0.2.1; };", "takes no port");
    expect_an_error("two keys", AN_KEY "options { also-notify { 192.0.2.1 key k1 key k1; }; };", "two keys");
    expect_an_error("key without name", "options { also-notify { 192.0.2.1 key; }; };", "expected a key name");
    expect_an_error("tls", "options { also-notify { 192.0.2.1 tls t; }; };", "tls 't' is not defined");
    expect_an_error("tls none", "options { also-notify { 192.0.2.1 tls none; }; };", "'tls none' is not possible here");
    expect_an_error("tls twice", "options { also-notify { 192.0.2.1 tls ephemeral tls ephemeral; }; };", "has two 'tls'");
    expect_an_error("tls without a name", "options { also-notify { 192.0.2.1 tls; }; };", "expected the name of a tls statement");
    expect_an_error("tls without a list", "remote-servers r { 192.0.2.1; }; options { also-notify { r tls t; }; };", "tls 't' is not defined");
    expect_an_error("tls in a list that nobody names", "remote-servers r { 192.0.2.1 tls t; };", "tls 't' is not defined");
    expect_an_error("tls with TLSv1.2 only", "tls t { protocols { TLSv1.2; }; }; options { also-notify { 192.0.2.1 tls t; }; };", "allows TLSv1.2 only");
    expect_an_error("source then junk", "options { also-notify source 192.0.2.5 foo { 192.0.2.1; }; };", "expected '{'");
    expect_an_error("source of the wrong family", "options { also-notify source 2001:db8::5 { 192.0.2.1; }; };", "not an IPv4 address");
    expect_an_error("junk after element", "options { also-notify { 192.0.2.1 foo; }; };", "unexpected 'foo'");
    expect_an_error("list includes itself", "options { also-notify { l; }; };\nremote-servers l { 192.0.2.1; l; };", "nested more than");
    expect_an_error("list defined twice", "remote-servers l { 192.0.2.1; };\nprimaries L { 192.0.2.2; };", "line 2|list 'L' is defined twice");
    expect_an_error("list without name", "remote-servers { 192.0.2.1; };", "expected a list name");
    expect_an_error("masters syntax error", "zone \"z.test\" { type slave; masters {\n 192.0.2.1 port x; }; };", "line 2|masters|invalid port 'x'");
    expect_an_error("forwarders syntax error", "zone \"z.test\" { type forward; forwarders { 192.0.2.1 ; 192.0.2.2 192.0.2.3; }; };", "forwarders|expected ';' after '192.0.2.2'");
    {
        /* more than KARIDNS_ALSO_NOTIFY_MAX addresses after expanding: a list that includes a list that includes ... 3 times */
        char big[8192], *w = big;
        w += snprintf(w, 64, "remote-servers a { ");
        for (int i = 0; i < 20; i++) w += snprintf(w, 40, "192.0.2.%d; ", i + 1);
        w += snprintf(w, 16, "};\n");
        w += snprintf(w, 128, "remote-servers b { a; a; a; a; a; a; a; a; a; a; a; a; a; a; };\n");
        w += snprintf(w, 64, "options { also-notify { b; }; };");
        expect_an_error("too many after expansion", big, "more than 256 addresses");
    }
}

/* primaries / masters in a zone (BIND 9.20 ARM "primaries": [ port <integer> ] { ( <remote-servers> | <ipv4> [ port <integer> ] | <ipv6> [ port <integer> ] )
 * [ key <string> ]; ... };) and notify <yes|no|explicit|primary-only|master-only> in options, view and zone. */
static void test_primaries_and_notify_mode(void) {
    printf("[*] primaries / masters lists and notify modes (BIND 9.20)...\n");
    server_config_t cfg;

    /* list names, ports, keys; the zone's tsig-key is the fallback of an address without a key */
    if (parse_ok(AN_KEY "key \"k2\" { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2\"; };\n"
                 "zone \"s.test\" { type slave; tsig-key \"k2\"; primaries { ps; 2001:db8::5 port 5400; }; };\n"
                 "zone \"t.test\" { type slave; masters port 5353 { 192.0.2.30; ps2; }; };\n"
                 "remote-servers ps port 5300 { 192.0.2.1; 192.0.2.2 port 5301 key k1; };\n"
                 "masters ps2 { 192.0.2.40 port 5360; };", &cfg)) {
        const zone_config_t *z = zone_in_view(&cfg, "__default__", "s.test");
        const zone_ext_t *x = zext(z);
        CHECK(x->masters_count == 3 && x->masters_parsed != NULL);
        if (x->masters_count == 3) {
            CHECK(strcmp(x->masters[0].ip, "192.0.2.1") == 0 && x->masters[0].port == 5300 && x->masters[0].list == NULL);
            CHECK(x->masters[1].port == 5301 && x->masters[1].key && strcmp(x->masters[1].key, "k1") == 0);
            CHECK(strcmp(x->masters[2].ip, "2001:db8::5") == 0 && x->masters[2].port == 5400);
            CHECK_STR(peer_key_name(x->masters[0].key, NULL, x->tsig_key), "k2");   /* no key of its own: the zone's tsig-key */
            CHECK_STR(peer_key_name(x->masters[1].key, NULL, x->tsig_key), "k1");   /* its own key wins */
        }
        x = zext(zone_in_view(&cfg, "__default__", "t.test"));
        CHECK(x->masters_count == 2 && x->masters[0].port == 5353 && x->masters[1].port == 5360 && peer_key_name(x->masters[0].key, NULL, x->tsig_key) == NULL);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"s.test\" { type slave; masters { 192.0.2.1; }; primaries { 192.0.2.2 port 5353; 192.0.2.3; }; };", &cfg)) {
        const zone_ext_t *x = zext(zone_in_view(&cfg, "__default__", "s.test"));
        CHECK(x->masters_count == 2 && strcmp(x->masters[0].ip, "192.0.2.2") == 0 && x->masters[0].port == 5353);   /* a later statement replaces */
        free_server_config_fields(&cfg);
    }
    /* a prefix is accepted in masters (it is only used to decide who may send NOTIFY) and is not read as a list name */
    if (parse_ok("zone \"s.test\" { type slave; masters { 192.0.2.100; 10.0.0.0/8; }; };", &cfg)) {
        const zone_ext_t *x = zext(zone_in_view(&cfg, "__default__", "s.test"));
        CHECK(x->masters_count == 2 && x->masters[1].ip && strcmp(x->masters[1].ip, "10.0.0.0/8") == 0 && x->masters_parsed != NULL);
        free_server_config_fields(&cfg);
    }
    expect_an_error("prefix in also-notify is not an address", "options { also-notify { 10.0.0.0/8; }; };", "'10.0.0.0/8'");
    expect_an_error("unknown primaries list", "zone \"s.test\" { type slave;\n primaries { nolist; }; };", "line 2|zone 's.test.' primaries|'nolist'");
    expect_an_error("primaries key undefined", "zone \"s.test\" { type slave;\n masters { 192.0.2.1 key nokey; }; };", "line 2|key 'nokey' is not defined");
    expect_an_error("primaries tls", "zone \"s.test\" { type slave; primaries { 192.0.2.1 tls t; }; };", "tls 't' is not defined");
    expect_an_error("primaries source-v6 with an IPv4 address", "zone \"s.test\" { type slave; primaries source-v6 192.0.2.9 { 192.0.2.1; }; };", "not an IPv6 address");
    expect_an_error("primaries syntax", "zone \"s.test\" { type slave;\n primaries { 192.0.2.1 }; };", "line 2|zone 's.test.' primaries|expected ';'");
    expect_an_error("primaries port on a name", "zone \"s.test\" { type slave; primaries { l port 5; }; }; remote-servers l { 192.0.2.1; };", "takes no port");
    {
        char err[200];
        zone_ext_shared_t *sh = db_parse_quiet("masters port 5353 { 192.0.2.1; 192.0.2.2 port 5301; };", err, sizeof(err));
        CHECK(sh != NULL);
        if (sh) {
            CHECK(sh->ext.masters_count == 2 && sh->ext.masters[0].port == 5353 && sh->ext.masters[1].port == 5301 && sh->ext.masters_parsed != NULL);
            zone_ext_shared_unref(sh);
        }
        expect_db_reject("masters { 192.0.2.1 key k; };", "key");
        expect_db_reject("primaries { somelist; };", "not an IP");
        expect_db_reject("masters { 192.0.2.1 tls none; };", "masters");
        expect_db_reject("primaries { 192.0.2.1 tls t; };\nmasters { 192.0.2.1; };", "which comes from domains.master and cannot say 'tls'");
        {   /* the name of a tls statement is looked up when the settings are used */
            char terr[200];
            static const char *const text[] = { "primaries { 192.0.2.1 tls T; };", "also-notify { 192.0.2.1 tls old; };", "also-notify { 192.0.2.1 tls gone; };", "also-notify { 192.0.2.1 tls ephemeral; };", "also-notify { 192.0.2.1; };" };
            tls_profile_t tp[2];
            memset(tp, 0, sizeof(tp));
            snprintf(tp[0].name, sizeof(tp[0].name), "t");
            snprintf(tp[1].name, sizeof(tp[1].name), "old");
            tp[1].protocols = TLS_PROTO_1_2;
            server_config_t none, two;
            memset(&none, 0, sizeof(none));
            memset(&two, 0, sizeof(two));
            two.tls_profiles = tp;
            two.tls_profile_count = 2;
            static const char *const with_none[] = { "T", "old", "gone", "ephemeral", NULL }, *const with_two[] = { NULL, "old", "gone", NULL, NULL };
            for (int i = 0; i < 5; i++) {
                zone_ext_shared_t *ts = db_parse_quiet(text[i], terr, sizeof(terr));
                CHECK(ts != NULL);
                if (!ts) continue;
                const char *const a = db_settings_missing_tls(&ts->ext, &none), *const b = db_settings_missing_tls(&ts->ext, &two);
                CHECK(a == with_none[i] || (a && with_none[i] && strcmp(a, with_none[i]) == 0));
                CHECK(b == with_two[i] || (b && with_two[i] && strcmp(b, with_two[i]) == 0));
                zone_ext_shared_unref(ts);
            }
            CHECK(db_settings_missing_tls(NULL, &none) == NULL);
        }
    }

    /* notify */
    if (parse_ok("options { notify no; };\n"
                 "view \"v\" { match-clients { any; }; notify explicit;\n"
                 "  zone \"a.test\" { type master; file \"a\"; };\n"
                 "  zone \"b.test\" { type master; file \"b\"; notify master-only; };\n"
                 "  zone \"c.test\" { type master; file \"c\"; notify yes; }; };\n"
                 "view \"w\" { match-clients { 10.0.0.0/8; }; zone \"a.test\" { type master; file \"a\"; }; zone \"d.test\" { type master; file \"d\"; notify primary-only; }; };", &cfg)) {
        CHECK(notify_mode_effective(&cfg, zone_in_view(&cfg, "v", "a.test"), "v") == NOTIFY_MODE_EXPLICIT);
        CHECK(notify_mode_effective(&cfg, zone_in_view(&cfg, "v", "b.test"), "v") == NOTIFY_MODE_PRIMARY_ONLY);
        CHECK(notify_mode_effective(&cfg, zone_in_view(&cfg, "v", "c.test"), "v") == NOTIFY_MODE_YES);
        CHECK(notify_mode_effective(&cfg, zone_in_view(&cfg, "w", "a.test"), "w") == NOTIFY_MODE_NO);   /* options' */
        CHECK(notify_mode_effective(&cfg, zone_in_view(&cfg, "w", "d.test"), "w") == NOTIFY_MODE_PRIMARY_ONLY);
        CHECK(notify_mode_effective(&cfg, NULL, "v") == NOTIFY_MODE_EXPLICIT);                         /* a catalog member */
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"a.test\" { type master; file \"a\"; };", &cfg)) {
        CHECK(notify_mode_effective(&cfg, zone_in_view(&cfg, "__default__", "a.test"), "__default__") == NOTIFY_MODE_YES);   /* the default */
        free_server_config_fields(&cfg);
    }
    CHECK(notify_mode_effective(NULL, NULL, NULL) == NOTIFY_MODE_YES);
    {
        const char *vals[] = { "yes", "true", "1", "YES" };
        for (int i = 0; i < 4; i++) {
            char t[128];
            snprintf(t, sizeof(t), "options { notify %s; };", vals[i]);
            if (parse_ok(t, &cfg)) { CHECK(notify_mode_effective(&cfg, NULL, NULL) == NOTIFY_MODE_YES); free_server_config_fields(&cfg); }
        }
        const char *nos[] = { "no", "false", "0" };
        for (int i = 0; i < 3; i++) {
            char t[128];
            snprintf(t, sizeof(t), "options { notify %s; };", nos[i]);
            if (parse_ok(t, &cfg)) { CHECK(notify_mode_effective(&cfg, NULL, NULL) == NOTIFY_MODE_NO); free_server_config_fields(&cfg); }
        }
    }
    expect_an_error("notify bad value", "options {\n notify maybe; };", "line 2|options notify|invalid value 'maybe'");
    expect_an_error("notify in zone bad value", "zone \"a.test\" { type master; notify sometimes; };", "zone 'a.test.' notify|invalid value");
    expect_an_error("notify in view bad value", "view \"v\" { notify x; };", "view 'v' notify");
    expect_an_error("notify missing semicolon", "options { notify no };", "options notify|expected ';'");
    expect_an_error("notify missing value", "options { notify; };", "expected yes, no, explicit or primary-only");
    expect_db_reject("notify no;", "notify");
}

/* Strict options { } and key { } (decided 2026-10-28): an unknown statement is a configuration error with file:line, a BIND
 * option KariDNS does not implement is skipped with a warning, and every statement KariDNS implements is accepted without
 * either message. */
static void test_strict_options_and_key(void) {
    printf("[TEST] strict options { } and key { }...\n");
    server_config_t cfg;
    char msg[2048], txt[1024];

    /* every implemented options statement: parses, and neither warns nor errors about being unknown */
    static const struct { const char *name, *sample; } impl[] = {
        {"port", "port 5353;"}, {"directory", "directory \"/var/db\";"}, {"user", "user \"nobody\";"}, {"group", "group \"nobody\";"},
        {"pid-file", "pid-file \"/var/run/x.pid\";"}, {"bind-address", "bind-address { 192.0.2.1; };"},
        {"rate-limit", "rate-limit { responses-per-second 5; };"}, {"ecs-enable", "ecs-enable yes;"},
        {"ecs-trusted-resolvers", "ecs-trusted-resolvers { 192.0.2.53; };"},
        {"ecs-tags", "ecs-tags { tag \"a\" { 192.0.2.0/24; }; };"},
        {"location-tags", "location-tags { tag \"a\" { 192.0.2.0/24; }; };"},
        {"send-extended-errors", "send-extended-errors yes;"}, {"serve-stale", "serve-stale yes;"},
        {"rfc10029-mqtype", "rfc10029-mqtype yes;"}, {"tcp-connection-reuse", "tcp-connection-reuse yes;"},
        {"tcp-idle-timeout", "tcp-idle-timeout 5000ms;"}, {"tcp-initial-timeout", "tcp-initial-timeout 5000ms;"},
        {"cookie-secret", "cookie-secret \"00112233445566778899aabbccddeeff\";"},
        {"cookie-algorithm", "cookie-algorithm siphash24;"}, {"nsid", "nsid \"ns1.example\";"},
        {"minimal-responses", "minimal-responses yes;"}, {"minimal-any", "minimal-any yes;"},
        {"additional-from-auth", "additional-from-auth yes;"}, {"query-log-max-qps", "query-log-max-qps 10;"},
        {"query-log-buffer-size", "query-log-buffer-size 4096;"}, {"allow-program-zones", "allow-program-zones yes;"},
        {"max-mqtypes", "max-mqtypes 3;"}, {"querylog", "querylog yes;"}, {"minimal-any-ttl", "minimal-any-ttl 300;"},
        {"wire-cache-max-records", "wire-cache-max-records 100;"}, {"alias-resolver", "alias-resolver { 192.0.2.53; };"}, {"alias-max-refresh-time", "alias-max-refresh-time 10m;"},
        {"ixfr-history", "ixfr-history 10;"}, {"max-zone-records", "max-zone-records 100000;"},
        {"max-zone-bytes", "max-zone-bytes 1m;"}, {"tcp-mss", "tcp-mss 1220;"}, {"tcp-window", "tcp-window 65536;"},
        {"udp-bufsize", "udp-bufsize 1232;"}, {"udp-recvbuf-size", "udp-recvbuf-size 1m;"},
        {"response-cache-size", "response-cache-size 1m;"}, {"udp-sndbuf-size", "udp-sndbuf-size 1m;"},
        {"dnstap", "dnstap { socket \"/x.sock\"; };"},
        {"database", "database { driver sqlite3; database-file \"/x.db\"; };"}, {"notify", "notify yes;"},
        {"also-notify", "also-notify { 192.0.2.1; };"}, {"notify-retries", "notify-retries 3;"},
        {"allow-query", "allow-query { any; };"}, {"allow-query-on", "allow-query-on { any; };"},
        {"allow-transfer", "allow-transfer { none; };"}, {"allow-update", "allow-update { none; };"},
        {"allow-notify", "allow-notify { 192.0.2.1; };"},
        {"listen-on", "listen-on port 5353 { 127.0.0.1; };"}, {"listen-on-v6", "listen-on-v6 { none; };"},
        {"blackhole", "blackhole { 192.0.2.0/24; };"}, {"notify-retry-interval", "notify-retry-interval 5;"}, {"notify-retry-backoff", "notify-retry-backoff fixed;"}, {"notify-tcp-timeout", "notify-tcp-timeout 30;"},
    };
    for (size_t i = 0; i < sizeof(impl) / sizeof(impl[0]); i++) {
        snprintf(txt, sizeof(txt), "options { %s };", impl[i].sample);
        int rc = parse_capture(txt, &cfg, msg, sizeof(msg));
        g_checks++;
        if (rc != 0) {
            g_failed++;
            printf("  [FAIL] implemented option '%s' rejected: %s\n         %s\n", impl[i].name, txt, msg);
            continue;
        }
        free_server_config_fields(&cfg);
        g_checks++;
        if (strstr(msg, "does not implement") || strstr(msg, "unknown option")) {
            g_failed++;
            printf("  [FAIL] implemented option '%s' reported as unknown/unimplemented: %s\n", impl[i].name, msg);
        }
    }

    /* a BIND option KariDNS does not implement: warning, skipped, the rest of options { } still applies */
    static const char *const bind_only[] = {
        "recursion yes;" /* asks for something this server does not do */, "dnssec-policy default;", "key-directory \"k\";",
        "zero-no-soa-ttl yes;", "allow-new-zones yes;", "dnssec-enable yes;" /* BIND 9.16 and older */,
        "allow-proxy { any; };" /* BIND 9.20 only */, "use-alt-transfer-source no;" /* BIND 9.18 only */,
        /* what changes answers, safety or what the operator gets */
        "answer-cookie no;", "rrset-order { order cyclic; };", "sortlist { localnets; };", "no-case-compress { any; };", "dns64 64:ff9b::/96 { clients { any; }; };",
        "response-policy { zone \"r\"; };", "allow-update-forwarding { any; };", "ixfr-from-differences yes;", "response-padding { any; } block-size 128;",
        /* what BIND 9.20 itself warns about (deprecated, obsolete, experimental) */
        "heartbeat-interval 60;", "keep-response-order { any; };", "sig-validity-interval 30;", "nxdomain-redirect \"x\";", "avoid-v4-udp-ports { 5353; };",
        "avoid-v6-udp-ports { 5353; };", "use-v4-udp-ports { range 1024 65535; };", "use-v6-udp-ports { range 1024 65535; };", "tkey-domain \"d\";",
        "tkey-gssapi-credential \"c\";", "sig0checks-quota 1;", "sig0checks-quota-exempt { any; };",
        /* what it no longer takes */
        "tkey-dhkey \"k\" 1;", "lock-file none;", "files 1000;", "datasize 1m;", "stacksize 1m;", "coresize 1m;", "reserved-sockets 10;", "glue-cache yes;",
        "resolver-nonbackoff-tries 3;", "resolver-retry-interval 800;", "suppress-initial-notify yes;",
    };
    for (size_t i = 0; i < sizeof(bind_only) / sizeof(bind_only[0]); i++) {
        snprintf(txt, sizeof(txt), "options {\n %s\n port 5300;\n};", bind_only[i]);
        int rc = parse_capture(txt, &cfg, msg, sizeof(msg));
        g_checks += 3;
        if (rc != 0) { g_failed++; printf("  [FAIL] BIND option rejected: %s\n         %s\n", bind_only[i], msg); continue; }
        if (cfg.port != 5300) { g_failed++; printf("  [FAIL] statement after '%s' lost\n", bind_only[i]); }
        free_server_config_fields(&cfg);
        /* the location is "line 2" for a configuration given as a string */
        if (!strstr(msg, "[WARNING]") || !strstr(msg, "is a BIND option that KariDNS does not implement") || !strstr(msg, "line 2")) {
            g_failed++;
            printf("  [FAIL] no warning with a line for '%s': %s\n", bind_only[i], msg);
        }
    }

    /* 0.7.1: an option of an ordinary configuration that an operator loses nothing by says nothing, but at debug 1 */
    static const char *const quiet[][2] = {
        { "recursion", "no" }, { "recursion", "0" }, { "allow-recursion", "{ any; }" }, { "allow-query-cache", "{ localhost; }" }, { "dnssec-validation", "auto" },
        { "max-cache-size", "100m" }, { "empty-zones-enable", "no" }, { "auth-nxdomain", "no" }, { "managed-keys-directory", "\"d\"" }, { "session-keyfile", "\"s\"" },
        { "dump-file", "\"d.db\"" }, { "statistics-file", "\"n.stats\"" }, { "query-source", "address 192.0.2.1 port 5353" }, { "fetches-per-server", "10 fail" },
        { "deny-answer-addresses", "{ 192.0.2.0/24; } except-from { \"example.test\"; }" },
        { "tcp-clients", "150" }, { "tcp-listen-queue", "10" }, { "transfer-format", "many-answers" }, { "transfer-message-size", "20480" }, { "interface-interval", "60" },
        { "automatic-interface-scan", "yes" }, { "masterfile-style", "full" }, { "max-journal-size", "10m" }, { "max-ixfr-ratio", "100%" }, { "message-compression", "yes" },
        { "reuseport", "yes" }, { "zone-statistics", "full" }, { "http-port", "80" }, { "https-port", "443" },
        { "http-listener-clients", "300" }, { "http-streams-per-connection", "100" }, { "lmdb-mapsize", "32M" }, { "new-zones-directory", "\"d\"" },
        { "tkey-gssapi-keytab", "\"k\"" }, { "preferred-glue", "A" }, { "resolver-query-timeout", "10" },
        { "resolver-use-dns64", "no" }, { "min-transfer-rate-in", "10240 5" }, { "sig-signing-nodes", "100" }, { "sig-signing-signatures", "10" },
        { "sig-signing-type", "65534" }, { "parental-source", "192.0.2.1" }, { "parental-source-v6", "*" }, { "nsec3-test-zone", "no" }, { "forward", "first" },
        { "forwarders", "{ 192.0.2.53; 192.0.2.54 port 5353; }" }, { "answer-cookie", "yes" }, { "geoip-directory", "\"/g\"" },
    };
    expect_debug("in a zone", "zone \"z.test\" { type primary; file \"z\"; journal \"z.jnl\"; parental-agents { 192.0.2.1; }; max-journal-size 1m; max-ixfr-ratio unlimited; zone-statistics yes; };",
                 "'journal' is a|'parental-agents' is a|'max-journal-size' is a|'max-ixfr-ratio' is a|'zone-statistics' is a");
    expect_debug("forwarders in a view", "view \"v\" { match-clients { any; }; forward only; forwarders { 192.0.2.53; }; };", "view 'v': 'forward' is a|view 'v': 'forwarders' is a");
    {   /* a relay zone is not a resolver: `forward first` there still warns */
        int rc = parse_capture("zone \"f.test\" { type forward; forward first; forwarders { 192.0.2.53; }; };", &cfg, msg, sizeof(msg));
        CHECK(rc == 0 && strstr(msg, "option 'forward' is a BIND option that KariDNS does not implement") != NULL);
        if (rc == 0) free_server_config_fields(&cfg);
    }
    for (size_t i = 0; i < sizeof(quiet) / sizeof(quiet[0]); i++) {
        char want[200];
        snprintf(txt, sizeof(txt), "options {\n %s %s;\n port 5300;\n};", quiet[i][0], quiet[i][1]);
        snprintf(want, sizeof(want), "line 2: options: '%s' is a BIND option without an effect", quiet[i][0]);
        expect_debug(quiet[i][0], txt, want);
        if (parse_ok(txt, &cfg)) { CHECK(cfg.port == 5300); free_server_config_fields(&cfg); }
    }
    expect_debug("in a view", "view \"v\" {\n match-clients { any; };\n recursion no;\n zone \"x\" { type primary; file \"x.db\"; };\n};", "line 3: view 'v': 'recursion'");
    expect_debug("server statement options of a resolver", "server 192.0.2.1 { bogus yes; padding 128; send-cookie no; query-source 192.0.2.9; };",
                 "server '192.0.2.1': bogus has|padding has no effect|send-cookie has no effect|query-source has no effect");
    expect_debug("trust anchors", "trust-anchors { . initial-key 257 3 8 \"AwEAAQ==\"; };\n", "line 1: 'trust-anchors' is for a resolver");
    expect_debug("edns-udp-size", "options { edns-udp-size 1232; };", "options edns-udp-size: no effect");
    expect_debug("edns-udp-size in a view", "view \"v\" { match-clients { any; }; edns-udp-size 1232; };", "view 'v': 'edns-udp-size' is a BIND option without an effect");

    /* anything else is an error with the line */
    expect_an_error("misspelt bind-address", "options {\n port 53;\n bind-adress { 192.0.2.1; };\n};",
                    "line 3|options|unknown option 'bind-adress'");
    expect_an_error("misspelt user", "options { usr \"nobody\"; };", "unknown option 'usr'");
    expect_an_error("misspelt pid-file", "options { pidfile \"/x\"; };", "unknown option 'pidfile'");
    expect_an_error("misspelt allow-transfer is not a BIND option either", "options { allow-tranfer { any; }; };",
                    "unknown option 'allow-tranfer'");
    expect_an_error("unknown block", "options { frobnicate { a; b; }; };", "unknown option 'frobnicate'");
    expect_an_error("karidns option in the wrong block", "options { tcp-idle-timeouts 5; };", "unknown option");
    expect_an_error("statement after the typo is not reached", "options { qps-scale 4; port 5300; };", "unknown option 'qps-scale'");

    /* key { }: algorithm and secret; BIND documents nothing else, so any other statement is an error */
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; secret \"%s\"; };", SECRET_OK);
    if (parse_ok(txt, &cfg)) { CHECK(cfg.keys && cfg.keys->secret_decoded_len == 32); free_server_config_fields(&cfg); }
    snprintf(txt, sizeof(txt), "key \"k\" {\n algorithm hmac-sha256;\n scret \"%s\";\n};", SECRET_OK);
    expect_an_error("misspelt secret", txt, "line 3|key 'k'|unknown option 'scret'");
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; secret \"%s\"; comment { x; }; };", SECRET_OK);
    expect_an_error("unknown block in key", txt, "unknown option 'comment'");
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; algo hmac-sha256; secret \"%s\"; };", SECRET_OK);
    expect_an_error("misspelt algorithm", txt, "unknown option 'algo'");
    /* a key that cannot sign must not exist */
    expect_an_error("key without secret", "key \"k\" { algorithm hmac-sha256; };", "key 'k'|'secret' is missing");
    snprintf(txt, sizeof(txt), "key \"k\" { secret \"%s\"; };", SECRET_OK);
    expect_an_error("key without algorithm", txt, "key 'k'|'algorithm' is missing");
    expect_an_error("empty key", "key \"k\" { };", "is missing");
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; algorithm hmac-sha512; secret \"%s\"; };", SECRET_OK);
    expect_an_error("algorithm twice", txt, "'algorithm' is given twice");
    snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; secret \"%s\"; secret \"%s\"; };", SECRET_OK, SECRET_OK);
    expect_an_error("secret twice", txt, "'secret' is given twice");

    /* logging { } is strict since batch 6; unknown top-level statements still skip unknowns (out of scope) */
    expect_an_error("unknown statement in logging", "logging {\n frobnicate yes;\n};", "line 2|logging|unknown statement 'frobnicate'");
    if (parse_ok("frobnicate-block { a; };", &cfg)) free_server_config_fields(&cfg);
}

/* ---- BIND compatibility, batch 1: directory, class after zone / view names, zone types that are not loaded, port errors ----
 * Expectations from the BIND 9.20 ARM: `directory` "sets the working directory of the server" and "all relative paths use this directory as
 * a base" (named.conf sample, 3.1.1); `zone <string> [ <class> ] {`, `view <string> [ <class> ] {`; zone types "primary (or master), secondary
 * (or slave), mirror, hint, stub, static-stub, forward, or redirect". */
#define N_ELEM(a) (sizeof(a) / sizeof((a)[0]))
static void write_file_t(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    if (!f) { printf("  [FAIL] cannot write %s\n", path); g_failed++; return; }
    fputs(text, f);
    fclose(f);
}

static bool parse_file_capture(const char *path, server_config_t *cfg, char *msg, size_t msglen) {
    char *text = read_entire_file(path, NULL, NULL);
    if (!text) { msg[0] = '\0'; return false; }
    char errpath[] = "/tmp/bcp_err_XXXXXX";
    int tmp = mkstemp(errpath);
    fflush(stderr);
    int saved = dup(2);
    if (tmp >= 0) dup2(tmp, 2);
    int rc = parse_named_conf_ext(text, path, cfg);
    fflush(stderr);
    if (saved >= 0) { dup2(saved, 2); close(saved); }
    msg[0] = '\0';
    if (tmp >= 0) {
        ssize_t n = pread(tmp, msg, msglen - 1, 0);
        msg[n > 0 ? n : 0] = '\0';
        close(tmp);
        unlink(errpath);
    }
    free(text);
    return rc == 0;
}

static void test_bind_compat_paths(void) {
    printf("[TEST] BIND compatibility batch 1: directory, class, skipped zone types, port...\n");
    server_config_t cfg;
    char msg[2048];

    /* directory: every relative path of the configuration is relative to it (also when the statement comes last) */
    if (parse_ok("options { pid-file \"run/k.pid\"; directory \"/var/named\"; };\n"
                 "logging { channel q { file \"log/q.log\"; }; channel a { file \"/abs/a.log\"; }; };\n"
                 "control-channel { socket \"ctl.sock\"; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2\"; algorithm hmac-sha256; };\n"
                 "zone \"example\" { type primary; file \"db.example\"; };\n"
                 "zone \"abs.example\" { type primary; file \"/srv/abs.db\"; };\n"
                 "zone \"sub.example\" { type primary; file \"zones/sub.db\"; };\n", &cfg)) {
        CHECK_STR(cfg.directory, "/var/named");
        CHECK_STR(cfg.pid_file, "/var/named/run/k.pid");
        CHECK(!cfg.directory_changed);
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z != NULL);
        if (z) CHECK_STR(z->file, "/var/named/db.example");
        const view_config_t *v = cfg.views;
        CHECK(v && v->zones && v->zones->next && v->zones->next->next);
        if (v && v->zones && v->zones->next && v->zones->next->next) {
            CHECK_STR(v->zones->next->file, "/srv/abs.db");
            CHECK_STR(v->zones->next->next->file, "/var/named/zones/sub.db");
        }
        const log_channel_t *qc = find_channel(&cfg, "q");
        CHECK(qc && qc->file_path && strcmp(qc->file_path, "/var/named/log/q.log") == 0);
        const log_channel_t *ac = find_channel(&cfg, "a");
        CHECK(ac && ac->file_path && strcmp(ac->file_path, "/abs/a.log") == 0);
        CHECK_STR(cfg.control.socket_path, "ctl.sock");   /* sockets are not prefixed: sun_path is short; the server chdir()s to directory */
        CHECK_STR(cfg.logging.debug_file, "/var/named/karidns.run");   /* 0.7: the file of the built-in default_debug */
        free_server_config_fields(&cfg);
    }
    /* "none" for pid-file is not a path */
    if (parse_ok("options { directory \"/var/named\"; pid-file \"none\"; };", &cfg)) {
        CHECK_STR(cfg.pid_file, "none");
        free_server_config_fields(&cfg);
    }
    /* no directory: paths are untouched (relative to the directory the server is started in) */
    if (parse_ok("options { pid-file \"run/k.pid\"; };\nzone \"example\" { type primary; file \"db.example\"; };", &cfg)) {
        CHECK(cfg.directory == NULL);
        CHECK_STR(cfg.pid_file, "run/k.pid");
        CHECK(cfg.logging.debug_file == NULL);              /* no directory: no karidns.run */
        const zone_config_t *z = first_zone(&cfg);
        if (z) CHECK_STR(z->file, "db.example");
        free_server_config_fields(&cfg);
    }
    /* a relative directory is kept as written (relative to the startup directory) */
    if (parse_ok("options { directory \"named\"; };\nzone \"example\" { type primary; file \"db.example\"; };", &cfg)) {
        CHECK_STR(cfg.directory, "named");
        CHECK_STR(cfg.logging.debug_file, "named/karidns.run");
        const zone_config_t *z = first_zone(&cfg);
        if (z) CHECK_STR(z->file, "named/db.example");
        free_server_config_fields(&cfg);
    }
    expect_an_error("empty directory", "options { directory \"\"; };", "line 1|options|directory");

    /* the directory of the running server (config_pin_directory) wins on a reload; another one is reported */
    config_pin_directory("/pinned");
    if (parse_ok("options { directory \"/other\"; };\nzone \"example\" { type primary; file \"db.example\"; };", &cfg)) {
        CHECK_STR(cfg.directory, "/pinned");
        CHECK(cfg.directory_changed);
        const zone_config_t *z = first_zone(&cfg);
        if (z) CHECK_STR(z->file, "/pinned/db.example");
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { directory \"/pinned\"; };\nzone \"example\" { type primary; file \"db.example\"; };", &cfg)) {
        CHECK_STR(cfg.directory, "/pinned");
        CHECK(!cfg.directory_changed);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"example\" { type primary; file \"db.example\"; };", &cfg)) {     /* the file no longer has it */
        CHECK_STR(cfg.directory, "/pinned");
        CHECK(cfg.directory_changed);
        free_server_config_fields(&cfg);
    }
    config_pin_directory(NULL);                                                          /* started without a directory */
    if (parse_ok("options { directory \"/new\"; };\nzone \"example\" { type primary; file \"db.example\"; };", &cfg)) {
        CHECK(cfg.directory == NULL);
        CHECK(cfg.directory_changed);
        const zone_config_t *z = first_zone(&cfg);
        if (z) CHECK_STR(z->file, "db.example");
        free_server_config_fields(&cfg);
    }
    config_unpin_directory();

    /* include: relative to directory when it is set, else to the including file */
    char root[] = "/tmp/bcp_dir_XXXXXX";
    if (!mkdtemp(root)) { printf("  [FAIL] mkdtemp\n"); g_failed++; return; }
    char p[PATH_MAX], q[PATH_MAX];
    snprintf(p, sizeof(p), "%s/etc", root);   mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/base", root);  mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/other", root); mkdir(p, 0755);
    snprintf(p, sizeof(p), "%s/base/keys.conf", root);
    write_file_t(p, "key \"kb\" { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2\"; };\n");
    snprintf(p, sizeof(p), "%s/etc/keys.conf", root);
    write_file_t(p, "key \"ke\" { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2\"; };\n");
    snprintf(p, sizeof(p), "%s/etc/main.conf", root);
    snprintf(q, sizeof(q), "options { directory \"%s/base\"; };\ninclude \"keys.conf\";\n", root);
    write_file_t(p, q);
    if (parse_file_capture(p, &cfg, msg, sizeof(msg))) {
        CHECK(cfg.keys && strcmp(cfg.keys->name, "kb") == 0);      /* base/keys.conf, not etc/keys.conf */
        free_server_config_fields(&cfg);
    } else { g_failed++; printf("  [FAIL] include relative to directory: %s\n", msg); }
    /* the same file with directory after the include (BIND applies it to all of them) */
    snprintf(q, sizeof(q), "include \"keys.conf\";\noptions { directory \"%s/base\"; };\n", root);
    write_file_t(p, q);
    if (parse_file_capture(p, &cfg, msg, sizeof(msg))) {
        CHECK(cfg.keys && strcmp(cfg.keys->name, "kb") == 0);
        free_server_config_fields(&cfg);
    } else { g_failed++; printf("  [FAIL] include before directory: %s\n", msg); }
    /* no directory: relative to the including file */
    write_file_t(p, "include \"keys.conf\";\n");
    if (parse_file_capture(p, &cfg, msg, sizeof(msg))) {
        CHECK(cfg.keys && strcmp(cfg.keys->name, "ke") == 0);
        free_server_config_fields(&cfg);
    } else { g_failed++; printf("  [FAIL] include without directory: %s\n", msg); }
    /* an absolute include is untouched by directory */
    snprintf(q, sizeof(q), "options { directory \"%s/other\"; };\ninclude \"%s/etc/keys.conf\";\n", root, root);
    write_file_t(p, q);
    if (parse_file_capture(p, &cfg, msg, sizeof(msg))) {
        CHECK(cfg.keys && strcmp(cfg.keys->name, "ke") == 0);
        free_server_config_fields(&cfg);
    } else { g_failed++; printf("  [FAIL] absolute include: %s\n", msg); }
    /* directory written in an included file after a relative include was read: cannot be applied to it, so it is refused */
    snprintf(q, sizeof(q), "%s/etc/dir.conf", root);
    snprintf(p, sizeof(p), "%s/other", root);
    {
        char body[PATH_MAX + 64];
        snprintf(body, sizeof(body), "options { directory \"%s\"; };\n", p);
        write_file_t(q, body);
    }
    snprintf(p, sizeof(p), "%s/etc/main.conf", root);
    write_file_t(p, "include \"keys.conf\";\ninclude \"dir.conf\";\n");
    CHECK(!parse_file_capture(p, &cfg, msg, sizeof(msg)));
    CHECK(strstr(msg, "main configuration file") != NULL);
    /* ... but directory only in an included file, with no relative include before it, is fine */
    write_file_t(p, "include \"dir.conf\";\n");
    if (parse_file_capture(p, &cfg, msg, sizeof(msg))) {
        char want[PATH_MAX];
        snprintf(want, sizeof(want), "%s/other", root);
        CHECK_STR(cfg.directory, want);
        free_server_config_fields(&cfg);
    } else { g_failed++; printf("  [FAIL] directory in an included file: %s\n", msg); }
    {
        char cmd[PATH_MAX + 16];
        snprintf(cmd, sizeof(cmd), "rm -rf %s", root);
        if (system(cmd) != 0) printf("  [WARN] cleanup of %s failed\n", root);
    }

    /* a class after the zone / view name: IN (any case) is accepted and ignored */
    static const char *const in_ok[] = {
        "zone \"example\" IN { type primary; file \"a.db\"; };",
        "zone \"example\" in { type primary; file \"a.db\"; };",
        "zone \"example\" In { type primary; file \"a.db\"; };",
        "view \"v\" IN { match-clients { any; }; zone \"example\" IN { type primary; file \"a.db\"; }; };",
        "view \"v\" in { zone \"example\" { type primary; file \"a.db\"; }; };",
    };
    for (size_t i = 0; i < N_ELEM(in_ok); i++) {
        if (parse_ok(in_ok[i], &cfg)) {
            const zone_config_t *z = first_zone(&cfg);
            CHECK(z != NULL);
            if (z) CHECK_STR(z->file, "a.db");
            free_server_config_fields(&cfg);
        }
    }
    /* any other class is an error with file:line and the name of the zone / view */
    expect_an_error("zone CH", "options { };\nzone \"example\" CH { type primary; file \"a.db\"; };", "line 2|zone 'example.'|class 'CH' is not supported (only IN)");
    expect_an_error("zone hs", "zone \"example\" hs { type primary; };", "line 1|class 'hs'");
    expect_an_error("zone CHAOS", "zone \"example\" CHAOS { type primary; };", "class 'CHAOS'");
    expect_an_error("zone CLASS3", "zone \"example\" CLASS3 { type primary; };", "class 'CLASS3'");
    expect_an_error("view CH", "\n\nview \"v\" CH { match-clients { any; }; };", "line 3|view 'v'|class 'CH' is not supported");
    expect_an_error("zone junk", "zone \"example\" frobnicate { type primary; };", "line 1|zone 'example.'|expected '{'");
    expect_an_error("zone no brace", "zone \"example\" IN type primary;", "line 1|expected '{'");
    expect_an_error("quoted class", "zone \"example\" \"IN\" { type primary; };", "expected '{'");

    /* zone types of resolvers: the zone is not loaded and the configuration is accepted (a stock BIND named.conf) */
    static const char *const skipped[] = { "hint", "stub", "static-stub", "mirror", "redirect", "delegation-only", "HINT", "Stub" };
    for (size_t i = 0; i < N_ELEM(skipped); i++) {
        char txt[512];
        snprintf(txt, sizeof(txt),
                 "zone \".\" IN { type %s; file \"named.root\"; masters { 192.0.2.1; }; forwarders { 192.0.2.2 port 5353; }; "
                 "server-addresses { 2001:db8::1; }; };\nzone \"example\" { type primary; file \"a.db\"; };", skipped[i]);
        int rc = parse_capture(txt, &cfg, msg, sizeof(msg));
        CHECK_MSG(rc == 0, "type %s: %s", skipped[i], msg);
        if (rc == 0) {
            /* (0.7.1: a hint zone is in every stock named.conf: nothing, and one line at debug 1) */
            if (strcasecmp(skipped[i], "hint") == 0) CHECK_MSG(msg[0] == '\0', "%s", msg);
            else CHECK(strstr(msg, "line 1") != NULL && strstr(msg, "is not loaded") != NULL);
            CHECK(view_find_zone_config(cfg.views, ".") == NULL);
            const zone_config_t *z = first_zone(&cfg);
            CHECK(z != NULL && strcmp(z->domain, "example.") == 0);
            CHECK(cfg.views && cfg.views->zones && !cfg.views->zones->next);
            free_server_config_fields(&cfg);
        }
    }
    expect_debug("a hint zone", "zone \".\" { type hint; file \"named.root\"; };", "line 1: zone '.': type 'hint' is for a resolver");
    /* only skipped zones: an empty configuration, still valid; a skipped top-level zone does not forbid views */
    if (parse_ok("zone \".\" { type hint; file \"named.root\"; };", &cfg)) {
        CHECK(cfg.views && !cfg.views->zones);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \".\" { type hint; file \"named.root\"; };\nview \"v\" { match-clients { any; }; zone \"x\" { type primary; file \"x.db\"; }; };", &cfg)) {
        CHECK(cfg.views && strcmp(cfg.views->name, "v") == 0 && cfg.views->zones);
        free_server_config_fields(&cfg);
    }
    /* inside a view */
    if (parse_ok("view \"v\" { match-clients { any; }; zone \".\" { type hint; file \"r\"; }; zone \"x\" { type primary; file \"x.db\"; }; };", &cfg)) {
        CHECK(view_find_zone_config(cfg.views, ".") == NULL && view_find_zone_config(cfg.views, "x") != NULL);
        free_server_config_fields(&cfg);
    }
    /* the rest of a skipped block is skipped as a whole, braces and all; an unterminated one is an error */
    expect_an_error("unterminated skipped zone", "zone \".\" { type hint; file \"r\"; ", "");
    expect_reject("skipped zone without ';'", "zone \".\" { type hint; } zone \"x\" { type primary; };");
    /* forward keeps its KariDNS meaning; in-view is a zone of an earlier view (batch 8: test_in_view()), and an error where there is none */
    if (parse_ok("zone \"f.example\" { type forward; forwarders { 192.0.2.53; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && z->type && strcmp(z->type, "forward") == 0);
        free_server_config_fields(&cfg);
    }
    expect_an_error("in-view of a missing view", "view \"b\" { zone \"x\" { in-view \"a\"; }; };",
                    "zone 'x.'|'in-view' zone 'x.' does not exist in view 'a', or view 'a' is not yet defined");
    expect_an_error("unknown type", "zone \"x\" { type frobnicate; };", "Unknown zone type 'frobnicate'");

    /* options { port }: only 1..65535 digits */
    static const char *const bad_ports[] = { "abc", "0", "65536", "53x", "-1", "99999999999", "0x35", "" };
    for (size_t i = 0; i < N_ELEM(bad_ports); i++) {
        char txt[128];
        snprintf(txt, sizeof(txt), "\noptions { port \"%s\"; };", bad_ports[i]);
        expect_an_error(bad_ports[i], txt, "line 2|options|port|1-65535");
    }
    if (parse_ok("options { port 65535; };", &cfg)) { CHECK(cfg.port == 65535); free_server_config_fields(&cfg); }
    if (parse_ok("options { port 1; };", &cfg)) { CHECK(cfg.port == 1); free_server_config_fields(&cfg); }
    /* the port of the other statements that take one */
    expect_an_error("forwarders port", "zone \"f\" { type forward; forwarders { 192.0.2.1 port 0; }; };", "port|1-65535");
    expect_an_error("forwarders port text", "zone \"f\" { type forward; forwarders { 192.0.2.1 port x; }; };", "port|1-65535");
    expect_an_error("also-notify port", "options { also-notify { 192.0.2.1 port 70000; }; };", "port|1-65535");
    expect_an_error("masters list port", "primaries p port 0 { 192.0.2.1; };", "port|1-65535");
    expect_an_error("masters port", "zone \"s\" { type secondary; primaries { 192.0.2.1 port 65536; }; };", "port|1-65535");
}

/* ---- BIND compatibility, batch 6: logging { }, querylog, controls { }, statistics-channels ----
 * Expectations from the BIND 9.20.4 source: lib/isccfg/namedconf.c (channel_clauses, logfile_fields / parse_logfile(), parse_logseverity() with
 * loglevel_enums, printtime_enums, logsuffix_enums, logversions_enums, size_enums, cfg_type_controls / inetcontrol_fields /
 * controls_sockaddr_flags), lib/isccfg/check.c (check_logging(): one destination, "undefined category", "undefined channel"; check_controls():
 * "unknown key", "already defined", "unix control ... not supported"), bin/named/logconf.c (channel_fromconf(): defaults, facility, print flags,
 * debug N as the level, versions / size / suffix), lib/isc/syslog.c (the facility names). */

/* parse; `want` fragments (separated by '|') must all be in the messages of a parse that worked */
static bool ok_with(const char *label, const char *txt, const char *want, server_config_t *cfg) {
    char msg[4096];
    int rc = parse_capture(txt, cfg, msg, sizeof(msg));
    g_checks++;
    if (rc != 0) {
        g_failed++;
        printf("  [FAIL] %s: rejected: %s\n         %s\n", label, txt, msg);
        return false;
    }
    char frag[256];
    const char *p = want;
    while (p && *p) {
        const char *bar = strchr(p, '|');
        size_t n = bar ? (size_t)(bar - p) : strlen(p);
        snprintf(frag, sizeof(frag), "%.*s", (int)n, p);
        g_checks++;
        if (!strstr(msg, frag)) {
            g_failed++;
            printf("  [FAIL] %s: message lacks '%s'; it is: %s\n", label, frag, msg);
        }
        p = bar ? bar + 1 : NULL;
    }
    return true;
}

/* 0.7.1: what the server logs at debug 1 (category config) about something ordinary.  The text must parse with nothing on standard error (karicheck is
 * silent), and the debug lines must hold every fragment of `want` ("": there must be none).  Without a reader of debug lines none is made. */
static char g_dbg_lines[8192];
static void dbg_hook(int cat, int prio, const char *fmt, va_list ap, int saved_errno) {
    (void)cat;
    if ((prio & LOG_PRIMASK) != LOG_DEBUG) return;
    size_t n = strlen(g_dbg_lines);
    n += klog_vformat(g_dbg_lines + n, sizeof(g_dbg_lines) - n - 1, fmt, ap, saved_errno);
    if (n < sizeof(g_dbg_lines) - 1) memcpy(g_dbg_lines + n, "\n", 2);
}

static void expect_debug(const char *label, const char *txt, const char *want) {
    char msg[4096];
    server_config_t cfg;
    g_dbg_lines[0] = '\0';
    klog_set_hook(dbg_hook);
    int rc = parse_capture(txt, &cfg, msg, sizeof(msg));
    klog_set_hook(NULL);
    g_checks += 3;
    if (rc != 0) { g_failed++; printf("  [FAIL] %s: rejected: %s\n", label, msg); return; }
    free_server_config_fields(&cfg);
    if (msg[0]) { g_failed++; printf("  [FAIL] %s: not silent: %s\n", label, msg); }
    if (!*want && g_dbg_lines[0]) { g_failed++; printf("  [FAIL] %s: debug lines: %s\n", label, g_dbg_lines); }
    char frag[256];
    for (const char *p = want; p && *p;) {
        const char *bar = strchr(p, '|');
        snprintf(frag, sizeof(frag), "%.*s", (int)(bar ? (size_t)(bar - p) : strlen(p)), p);
        g_checks++;
        const char *at = strstr(g_dbg_lines, frag);
        if (!at || strstr(at + 1, frag)) { g_failed++; printf("  [FAIL] %s: '%s' is not there once; the debug lines are: %s\n", label, frag, g_dbg_lines); }
        p = bar ? bar + 1 : NULL;
    }
}

static void expect_silent(const char *label, const char *txt, server_config_t *cfg) {
    char msg[4096];
    int rc = parse_capture(txt, cfg, msg, sizeof(msg));
    g_checks += 2;
    if (rc != 0) { g_failed++; printf("  [FAIL] %s: rejected: %s\n", label, msg); return; }
    if (msg[0]) { g_failed++; printf("  [FAIL] %s: not silent: %s\n", label, msg); }
}

/* A secondary that takes its primary's settings (primary-settings yes, the default) over a transfer without TSIG is named at debug 1, once (0.7.1;
 * a warning in 0.7.0); a key of the zone, of the entry or of a remote-servers list, and primary-settings no, are silent (docs/karidns.md, Extended
 * AXFR version 3) */
static void test_primary_settings_unsigned(void) {
    printf("[*] primary-settings over an unsigned transfer (audit M3)...\n");
    char txt[1024];
    const char *key = "key \"k\" { algorithm hmac-sha256; secret \"dGVzdC1vbmx5LWR1bW15LWtleS1kby1ub3QtdXNl\"; };\n";
    expect_debug("no key", "zone \"z.test\" {\n type slave;\n masters { 192.0.2.1; 192.0.2.2; };\n};",
                "zone 'z.test.' (view '__default__')|primary 192.0.2.1 has no TSIG key");
    snprintf(txt, sizeof(txt), "%sview \"v\" { zone \"z.test\" { type secondary; primaries { 192.0.2.1 key \"k\"; 192.0.2.2; }; }; };", key);
    expect_debug("in a view, one of two unsigned", txt, "zone 'z.test.' (view 'v')|primary 192.0.2.2 has no TSIG key");
    snprintf(txt, sizeof(txt), "%szone \"z.test\" { type slave; masters { 192.0.2.1; }; tsig-key \"k\"; };", key);
    expect_debug("the zone's tsig-key", txt, "");
    snprintf(txt, sizeof(txt), "%szone \"z.test\" { type slave; masters { 192.0.2.1 key \"k\"; }; };", key);
    expect_debug("the entry's key", txt, "");
    snprintf(txt, sizeof(txt), "%sremote-servers \"p\" { 192.0.2.1 key \"k\"; };\nzone \"z.test\" { type slave; masters { p; }; };", key);
    expect_debug("the key of a remote-servers list", txt, "");
    expect_debug("primary-settings no", "zone \"z.test\" { type slave; masters { 192.0.2.1; }; primary-settings no; };", "");
    /* the `keys` of the server statement that covers the primary sign the transfer as well (peer_key_name(), xfr_primary_setup()): the
     * message takes the key the transfer takes, view by view */
    snprintf(txt, sizeof(txt), "%sserver 192.0.2.1 { keys k; };\nzone \"z.test\" { type secondary; primaries { 192.0.2.1; }; };", key);
    expect_debug("the keys of a top-level server statement", txt, "");
    snprintf(txt, sizeof(txt), "%sserver 192.0.2.0/24 { keys k; };\nzone \"z.test\" { type secondary; primaries { 192.0.2.1; 192.0.2.9; }; };", key);
    expect_debug("the keys of a server statement for a prefix", txt, "");
    snprintf(txt, sizeof(txt), "%sserver 192.0.2.0/24 { keys k; };\nzone \"z.test\" { type secondary; primaries { 192.0.2.1; 198.51.100.1; }; };", key);
    expect_debug("a primary outside the server statement's prefix", txt, "primary 198.51.100.1 has no TSIG key");
    snprintf(txt, sizeof(txt), "%sview \"v\" { server 192.0.2.1 { keys k; }; zone \"z.test\" { type secondary; primaries { 192.0.2.1; }; }; };", key);
    expect_debug("the keys of a view's own server statement", txt, "");
    /* a view's own server statements replace the top-level ones as a whole (config_server_find()): the top-level key does not reach it */
    snprintf(txt, sizeof(txt), "%sserver 192.0.2.1 { keys k; };\nview \"v\" { server 192.0.2.7 { keys k; }; zone \"z.test\" { type secondary; primaries { 192.0.2.1; }; }; };", key);
    expect_debug("a view with server statements of its own", txt, "zone 'z.test.' (view 'v')|primary 192.0.2.1 has no TSIG key");
    snprintf(txt, sizeof(txt), "%sserver 192.0.2.1 { keys k; };\nview \"v\" { zone \"z.test\" { type secondary; primaries { 192.0.2.1; }; }; };", key);
    expect_debug("a view without server statements takes the top-level ones", txt, "");
    snprintf(txt, sizeof(txt), "%sserver 192.0.2.1 { transfers 2; };\nzone \"z.test\" { type secondary; primaries { 192.0.2.1; }; };", key);
    expect_debug("a server statement without keys", txt, "primary 192.0.2.1 has no TSIG key");
    /* a key that is not defined: the configuration is refused (servers_check_keys()) before the warning is looked at */
    expect_an_error("a server statement with an undefined key", "server 192.0.2.1 { keys nokey; };\nzone \"z.test\" { type secondary; primaries { 192.0.2.1; }; };",
                    "server '192.0.2.1': unknown key 'nokey'");
}

static void test_bind_logging(void) {
    printf("[*] logging { } (BIND 9.20), querylog, controls { }...\n");
    server_config_t cfg;

    /* a configuration that uses every clause, in the shapes the ARM shows */
    if (ok_with("full logging statement",
                "logging {\n"
                "  channel simple_log { file \"/var/log/named/some_file\" versions 3 size 20m; severity warning; print-time yes; print-severity yes; print-category yes; };\n"
                "  channel audit_log { file \"/var/log/named/audit.log\" size 5m suffix timestamp versions unlimited; severity info; print-time iso8601-utc; };\n"
                "  channel syslog_ch { syslog LOCAL5; severity notice; };\n"
                "  channel err { stderr; severity debug 3; print-time local; buffered no; };\n"
                "  channel off { null; };\n"
                "  channel dbg { stderr; severity debug; };\n"
                "  channel dyn { stderr; severity dynamic; print-time iso8601; };\n"
                "  channel crit { syslog; severity critical; };\n"
                "  category default { simple_log; default_syslog; };\n"
                "  category xfer-in { audit_log; };\n"
                "  category queries { err; off; };\n"
                "  category security { syslog_ch; default_stderr; default_debug; null; };\n"
                "};\n", "", &cfg)) {
        const log_channel_t *s = find_channel(&cfg, "simple_log"), *a = find_channel(&cfg, "audit_log");
        const log_channel_t *y = find_channel(&cfg, "syslog_ch"), *e = find_channel(&cfg, "err"), *o = find_channel(&cfg, "off");
        const log_channel_t *d = find_channel(&cfg, "dbg"), *dy = find_channel(&cfg, "dyn"), *cr = find_channel(&cfg, "crit");
        CHECK(s && s->dest == LOGDEST_FILE && s->versions == 3 && s->size_limit == 20ULL * 1024 * 1024 && !s->suffix_timestamp);
        CHECK(s && s->level == LOG_LVL_WARNING && s->time_fmt == LOGTIME_LOCAL && s->print_severity && s->print_category);
        CHECK(a && a->versions == LOG_VERSIONS_UNLIMITED && a->suffix_timestamp && a->time_fmt == LOGTIME_ISO8601_UTC);
        CHECK(a && a->level == LOG_LVL_INFO && !a->print_category && !a->print_severity);
        CHECK(y && y->dest == LOGDEST_SYSLOG && y->syslog_facility == LOG_LOCAL5 && y->level == LOG_LVL_NOTICE && y->time_fmt == LOGTIME_NONE);
        CHECK(e && e->dest == LOGDEST_STDERR && e->level == 3 && e->time_fmt == LOGTIME_LOCAL && !e->buffered);
        CHECK(o && o->dest == LOGDEST_NULL && o->level == LOG_LVL_INFO);            /* BIND: info when severity is not written */
        CHECK(d && d->level == 1);                                                  /* `debug` alone is debug 1 */
        CHECK(dy && dy->level == LOG_LVL_DYNAMIC && dy->time_fmt == LOGTIME_ISO8601);
        CHECK(cr && cr->dest == LOGDEST_SYSLOG && cr->syslog_facility == LOG_DAEMON && cr->level == LOG_LVL_CRITICAL);
        CHECK(cfg.logging.cat[LOGC_DEFAULT].n == 2 && strcmp(cfg.logging.cat[LOGC_DEFAULT].name[1], "default_syslog") == 0);
        CHECK(cfg.logging.cat[LOGC_XFER_IN].n == 1 && cfg.logging.cat[LOGC_SECURITY].n == 4);
        CHECK(cfg.logging.queries_enabled && !cfg.logging.responses_enabled);
        free_server_config_fields(&cfg);
    }
    /* the defaults of a channel: a file with nothing else (ROLLNEVER, no size), info, no prefixes */
    if (ok_with("channel defaults", "logging { channel c { file \"/tmp/c.log\"; }; };", "", &cfg)) {
        const log_channel_t *c = find_channel(&cfg, "c");
        CHECK(c && c->versions == LOG_VERSIONS_UNSET && c->size_limit == 0 && !c->suffix_timestamp && c->level == LOG_LVL_INFO);
        CHECK(c && c->time_fmt == LOGTIME_NONE && !c->print_category && !c->print_severity && !c->buffered);
        free_server_config_fields(&cfg);
    }

    /* every severity word, in any case; debug with and without a level; debug 0 is dynamic */
    static const struct { const char *text; int level; } sev[] = {
        { "critical", LOG_LVL_CRITICAL }, { "ERROR", LOG_LVL_ERROR }, { "Warning", LOG_LVL_WARNING }, { "notice", LOG_LVL_NOTICE },
        { "info", LOG_LVL_INFO }, { "dynamic", LOG_LVL_DYNAMIC }, { "debug", 1 }, { "debug 1", 1 }, { "debug 99", 99 }, { "debug 0", 0 },
    };
    for (size_t i = 0; i < sizeof(sev) / sizeof(sev[0]); i++) {
        char txt[200];
        snprintf(txt, sizeof(txt), "logging { channel c { null; severity %s; }; };", sev[i].text);
        if (ok_with(sev[i].text, txt, "", &cfg)) {
            const log_channel_t *c = find_channel(&cfg, "c");
            CHECK_MSG(c && c->level == sev[i].level, "severity %s", sev[i].text);
            free_server_config_fields(&cfg);
        }
    }
    expect_an_error("severity word", "logging { channel c { null; severity loud; }; };", "line 1|severity: invalid severity 'loud'");
    expect_an_error("debug level", "logging { channel c { null; severity debug x; }; };", "invalid debug level");
    expect_an_error("negative debug level", "logging { channel c { null; severity debug -1; }; };", "invalid debug level");

    /* print-time: booleans in every spelling, local, iso8601, iso8601-utc */
    static const struct { const char *text; log_time_t fmt; } pt[] = {
        { "yes", LOGTIME_LOCAL }, { "true", LOGTIME_LOCAL }, { "1", LOGTIME_LOCAL }, { "no", LOGTIME_NONE }, { "false", LOGTIME_NONE },
        { "0", LOGTIME_NONE }, { "local", LOGTIME_LOCAL }, { "iso8601", LOGTIME_ISO8601 }, { "iso8601-utc", LOGTIME_ISO8601_UTC },
        { "ISO8601-UTC", LOGTIME_ISO8601_UTC },
    };
    for (size_t i = 0; i < sizeof(pt) / sizeof(pt[0]); i++) {
        char txt[200];
        snprintf(txt, sizeof(txt), "logging { channel c { null; print-time %s; }; };", pt[i].text);
        if (ok_with(pt[i].text, txt, "", &cfg)) {
            const log_channel_t *c = find_channel(&cfg, "c");
            CHECK_MSG(c && c->time_fmt == pt[i].fmt, "print-time %s", pt[i].text);
            free_server_config_fields(&cfg);
        }
    }
    expect_an_error("print-time value", "logging {\n channel c {\n  null;\n  print-time utc;\n };\n};", "line 4|print-time: invalid value 'utc'");

    /* syslog facilities: all names of lib/isc/syslog.c, case-insensitive; an unknown one is BIND's daemon, with a warning here */
    static const struct { const char *name; int fac; } facs[] = {
        { "kern", LOG_KERN }, { "user", LOG_USER }, { "mail", LOG_MAIL }, { "daemon", LOG_DAEMON }, { "auth", LOG_AUTH }, { "syslog", LOG_SYSLOG },
        { "lpr", LOG_LPR }, { "news", LOG_NEWS }, { "uucp", LOG_UUCP }, { "cron", LOG_CRON }, { "authpriv", LOG_AUTHPRIV }, { "ftp", LOG_FTP },
        { "local0", LOG_LOCAL0 }, { "local1", LOG_LOCAL1 }, { "local2", LOG_LOCAL2 }, { "local3", LOG_LOCAL3 }, { "local4", LOG_LOCAL4 },
        { "LOCAL5", LOG_LOCAL5 }, { "local6", LOG_LOCAL6 }, { "local7", LOG_LOCAL7 },
    };
    for (size_t i = 0; i < sizeof(facs) / sizeof(facs[0]); i++) {
        char txt[200];
        snprintf(txt, sizeof(txt), "logging { channel c { syslog %s; }; };", facs[i].name);
        if (ok_with(facs[i].name, txt, "", &cfg)) {
            const log_channel_t *c = find_channel(&cfg, "c");
            CHECK_MSG(c && c->syslog_facility == facs[i].fac, "facility %s", facs[i].name);
            free_server_config_fields(&cfg);
        }
    }
    if (ok_with("unknown facility", "logging {\n channel c { syslog nosuch; };\n};", "[WARNING]|line 2|unknown facility 'nosuch'; daemon is used", &cfg)) {
        const log_channel_t *c = find_channel(&cfg, "c");
        CHECK(c && c->syslog_facility == LOG_DAEMON);
        free_server_config_fields(&cfg);
    }

    /* file clauses: any order, "unlimited" / "default" sizes, the old "MB" spelling, versions 0 */
    if (ok_with("file clause order", "logging { channel c { file \"/tmp/c\" suffix increment size 1g versions 0; }; };", "", &cfg)) {
        const log_channel_t *c = find_channel(&cfg, "c");
        CHECK(c && c->versions == 0 && c->size_limit == 1024ULL * 1024 * 1024 && !c->suffix_timestamp);
        free_server_config_fields(&cfg);
    }
    if (ok_with("size unlimited", "logging { channel c { file \"/tmp/c\" size unlimited; }; channel d { file \"/tmp/d\" size default; }; };", "", &cfg)) {
        const log_channel_t *c = find_channel(&cfg, "c"), *d = find_channel(&cfg, "d");
        CHECK(c && c->size_limit == 0 && d && d->size_limit == 0);
        free_server_config_fields(&cfg);
    }
    /* a size BIND does not take */
    expect_an_error("size 0x10", "logging { channel c { file \"/tmp/c\" size 0x10; }; };", "invalid size value '0x10'");
    expect_an_error("size 1t", "logging { channel c { file \"/tmp/c\" size 1t; }; };", "invalid size value '1t'");
    expect_an_error("size B only", "logging { channel c { file \"/tmp/c\" size 10B; }; };", "invalid size value '10B'");
    expect_an_error("size too big", "logging { channel c { file \"/tmp/c\" size 99999999999999999999; }; };", "invalid size value");
    expect_an_error("versions text", "logging { channel c { file \"/tmp/c\" versions many; }; };", "invalid versions value 'many'");
    expect_an_error("suffix text", "logging { channel c { file \"/tmp/c\" suffix serial; }; };", "invalid suffix 'serial'");
    expect_an_error("file option twice", "logging { channel c { file \"/tmp/c\" size 1m size 2m; }; };", "'size' is given twice");
    expect_an_error("file option unknown", "logging { channel c { file \"/tmp/c\" rotate 3; }; };", "file: unknown option 'rotate'");
    expect_an_error("file path missing", "logging { channel c { file; }; };", "expected a file name");
    expect_an_error("file path empty", "logging { channel c { file \"\"; }; };", "the file name is empty");
    expect_an_error("file ';' missing", "logging { channel c { file \"/tmp/c\" versions 3 }; };", "file: expected versions, size, suffix or ';'");

    /* the shape of a channel */
    expect_an_error("no destination", "logging {\n channel c { severity info; };\n};", "line 2|channel 'c'|exactly one of file, syslog, null, and stderr must be present");
    expect_an_error("file and null", "logging { channel c { file \"/tmp/c\"; null; }; };", "exactly one of file, syslog, null, and stderr must be present");
    expect_an_error("stderr and stderr", "logging { channel c { stderr; stderr; }; };", "exactly one of");
    expect_an_error("clause twice", "logging { channel c { null; severity info; severity error; }; };", "'severity' is given twice");
    expect_an_error("print-time twice", "logging { channel c { null; print-time yes; print-time no; }; };", "'print-time' is given twice");
    expect_an_error("print-severity twice", "logging { channel c { null; print-severity yes; print-severity no; }; };", "'print-severity' is given twice");
    expect_an_error("print-category twice", "logging { channel c { null; print-category yes; print-category no; }; };", "'print-category' is given twice");
    expect_an_error("buffered twice", "logging { channel c { null; buffered yes; buffered no; }; };", "'buffered' is given twice");
    expect_an_error("print-severity value", "logging { channel c { null; print-severity maybe; }; };", "print-severity: invalid value 'maybe'");
    expect_an_error("unknown channel option", "logging {\n channel c {\n null;\n rotate yes;\n };\n};", "line 4|channel 'c'|unknown option 'rotate'");
    expect_an_error("channel without name", "logging { channel { null; }; };", "expected a channel name");
    expect_an_error("channel without '{'", "logging { channel c null; };", "expected '{' but found 'null'");
    expect_an_error("channel ';' missing", "logging { channel c { null; } };", "expected ';' after '}' but found '}'");
    expect_an_error("clause ';' missing", "logging { channel c { null } };", "expected ';' after null but found '}'");
    expect_an_error("channel end of file", "logging { channel c { null; ", "expected a channel option or '}' but found end of file");
    expect_an_error("severity ';' missing", "logging { channel c { null; severity info }; };", "expected ';' after the severity");
    expect_an_error("statement is a number", "logging { 1 };", "unknown statement '1'");
    expect_an_error("statement is a block", "logging { { }; };", "expected 'channel', 'category' or '}' but found '{'");
    expect_an_error("logging ';' missing", "logging { }", "expected ';' after '}' but found end of file");
    expect_an_error("logging without '{'", "logging;", "logging: expected '{' but found ';'");
    expect_an_error("max-qps negative", "logging { channel c { null; max-qps -1; }; };", "max-qps: invalid value '-1'");

    /* categories: the names of BIND 9.20.4, nothing else; channels must exist (built-in ones included) */
    {
        static const char *const cats[] = {
            "default", "general", "sslkeylog", "notify", "database", "security", "dnssec", "resolver", "xfer-in", "xfer-out", "dispatch",
            "lame-servers", "edns-disabled", "rpz", "rate-limit", "cname", "spill", "dnstap", "zoneload", "nsid", "rpz-passthru", "client",
            "network", "update", "queries", "update-security", "query-errors", "trust-anchor-telemetry", "serve-stale", "responses", "config",
            "unmatched",
        };
        CHECK(sizeof(cats) / sizeof(cats[0]) == LOGC_COUNT);
        for (size_t i = 0; i < sizeof(cats) / sizeof(cats[0]); i++) {
            char txt[200];
            snprintf(txt, sizeof(txt), "logging { category %s { null; }; };", cats[i]);
            if (ok_with(cats[i], txt, "", &cfg)) {
                int c = log_category_from_name(cats[i]);
                CHECK_MSG(c >= 0 && strcmp(log_category_names[c], cats[i]) == 0 && cfg.logging.cat[c].n == 1, "category %s", cats[i]);
                free_server_config_fields(&cfg);
            }
        }
    }
    CHECK(log_category_from_name("_placeholder") < 0 && log_category_from_name("Queries") < 0 && log_category_from_name(NULL) < 0);
    expect_an_error("undefined category", "logging {\n category delegation-only { null; };\n};", "line 2|undefined category: 'delegation-only'");
    expect_an_error("undefined channel", "logging {\n channel a { null; };\n category queries {\n a;\n nosuch;\n };\n};", "line 5|undefined channel: 'nosuch'");
    expect_an_error("undefined channel in an empty logging statement", "logging { category default { default_syslog; nosuch_one; }; };", "undefined channel: 'nosuch_one'");
    expect_an_error("category name missing", "logging { category { null; }; };", "expected a category name");
    expect_an_error("category without '{'", "logging { category queries null; };", "expected '{' but found 'null'");
    expect_an_error("category channel ';' missing", "logging { category queries { null }; };", "expected ';' after the channel name but found '}'");
    expect_an_error("category end ';' missing", "logging { category queries { null; } };", "expected ';' after '}' but found '}'");
    expect_an_error("category list is a block", "logging { category queries { { }; }; };", "expected a channel name or '}' but found '{'");
    {
        /* LOG_ROUTE_MAX channels are the most a category can write to */
        char txt[1024] = "logging { ";
        for (int i = 0; i < LOG_ROUTE_MAX + 1; i++) {
            char one[64];
            snprintf(one, sizeof(one), "channel n%d { null; }; ", i);
            strcat(txt, one);
        }
        strcat(txt, "category default { ");
        for (int i = 0; i < LOG_ROUTE_MAX; i++) {
            char one[32];
            snprintf(one, sizeof(one), "n%d; ", i);
            strcat(txt, one);
        }
        strcat(txt, "}; };");
        if (ok_with("the most channels", txt, "", &cfg)) {
            CHECK(cfg.logging.cat[LOGC_DEFAULT].n == LOG_ROUTE_MAX);
            free_server_config_fields(&cfg);
        }
        txt[strlen(txt) - 5] = '\0';
        strcat(txt, "n8; }; };");
        expect_an_error("one channel too many", txt, "more than 8 channels");
    }

    /* warnings: accepted, with the place */
    if (ok_with("buffered yes", "logging {\n channel c { null; buffered yes; };\n};", "[WARNING]|line 2|buffered is accepted but has no effect", &cfg))
        free_server_config_fields(&cfg);
    if (ok_with("size without versions", "logging {\n channel c { file \"/tmp/c\" size 1m; };\n};",
                "[WARNING]|line 2|channel 'c'|size without versions: when the file is full no more lines are written", &cfg))
        free_server_config_fields(&cfg);
    expect_silent("size with versions", "logging { channel c { file \"/tmp/c\" size 1m versions 2; }; };", &cfg);
    free_server_config_fields(&cfg);
    expect_silent("size with a timestamp suffix", "logging { channel c { file \"/tmp/c\" size 1m suffix timestamp; }; };", &cfg);
    free_server_config_fields(&cfg);
    if (ok_with("channel defined twice", "logging {\n channel c { null; };\n channel c { stderr; };\n category default { c; };\n};",
                "[WARNING]|line 3|the channel is defined twice; the later definition is used", &cfg)) {
        CHECK(find_channel(&cfg, "c") && find_channel(&cfg, "c")->dest == LOGDEST_STDERR);   /* the newest is found first (BIND prepends) */
        free_server_config_fields(&cfg);
    }
    if (ok_with("built-in channel replaced", "logging {\n channel default_syslog { syslog local3; };\n};", "[WARNING]|line 2|replaces the built-in channel", &cfg))
        free_server_config_fields(&cfg);
    if (ok_with("second logging statement", "logging { channel a { null; }; };\nlogging { channel b { null; }; category default { a; b; }; };",
                "[WARNING]|line 2|a second logging statement", &cfg)) {
        CHECK(find_channel(&cfg, "a") && find_channel(&cfg, "b") && cfg.logging.cat[LOGC_DEFAULT].n == 2);
        free_server_config_fields(&cfg);
    }
    if (ok_with("channel listed twice", "logging { channel a { null; }; category default { a; a; }; };", "[WARNING]|channel 'a' is listed twice", &cfg)) {
        CHECK(cfg.logging.cat[LOGC_DEFAULT].n == 1);
        free_server_config_fields(&cfg);
    }
    expect_silent("empty logging", "logging { };", &cfg);
    free_server_config_fields(&cfg);

    /* querylog and the switches the query path reads */
    expect_silent("querylog yes", "options { querylog yes; };", &cfg);
    CHECK(cfg.querylog_set && cfg.querylog && cfg.logging.queries_enabled && !cfg.logging.responses_enabled);
    free_server_config_fields(&cfg);
    expect_silent("querylog no with a category", "options { querylog no; }; logging { channel q { file \"/tmp/q\"; }; category queries { q; }; };", &cfg);
    CHECK(cfg.querylog_set && !cfg.querylog && !cfg.logging.queries_enabled && cfg.logging.cat[LOGC_QUERIES].n == 1);   /* querylog decides on / off only */
    free_server_config_fields(&cfg);
    expect_silent("category queries alone", "logging { channel q { file \"/tmp/q\"; }; category queries { q; }; };", &cfg);
    CHECK(!cfg.querylog_set && cfg.logging.queries_enabled);                        /* as KariDNS always did */
    free_server_config_fields(&cfg);
    expect_silent("a built-in channel for queries", "options { querylog yes; }; logging { category queries { default_stderr; }; };", &cfg);
    CHECK(cfg.logging.queries_enabled && find_channel(&cfg, "default_stderr") == NULL && cfg.logging.cat[LOGC_QUERIES].n == 1 &&
          strcmp(cfg.logging.cat[LOGC_QUERIES].name[0], "default_stderr") == 0);
    free_server_config_fields(&cfg);
    expect_silent("nothing", "options { };", &cfg);
    CHECK(!cfg.querylog_set && !cfg.logging.queries_enabled && !cfg.logging.responses_enabled);
    free_server_config_fields(&cfg);
    expect_silent("a reload into the same struct forgets the querylog", "options { querylog yes; };", &cfg);
    free_server_config_fields(&cfg);
    expect_silent("second parse", "options { };", &cfg);
    CHECK(!cfg.querylog_set && !cfg.logging.queries_enabled);
    free_server_config_fields(&cfg);
    expect_an_error("querylog value", "options { querylog maybe; };", "querylog");

    /* controls { }: BIND's rndc channel.  Checked, then ignored with a warning (karictl has control-channel) */
    expect_silent("empty controls", "controls { };", &cfg);
    CHECK(cfg.controls_count == 0);
    free_server_config_fields(&cfg);
    if (ok_with("the controls BIND ships",
                "key \"rndc-key\" { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2\"; };\n"
                "controls {\n inet 127.0.0.1 allow { localhost; } keys { rndc-key; };\n};\n",
                "[WARNING]|line 3|inet 127.0.0.1 port 953: rndc is not supported|has no effect", &cfg)) {
        CHECK(cfg.controls_count == 1 && cfg.controls[0].nkeys == 1 && strcmp(cfg.controls[0].keys[0], "rndc-key") == 0 && cfg.controls[0].port == 0);
        free_server_config_fields(&cfg);
    }
    if (ok_with("all the options of an entry",
                "key k { algorithm hmac-sha256; secret \"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTIzNDU2\"; };\nacl trusted { 192.0.2.0/24; };\n"
                "controls { inet * port 9953 allow { trusted; !192.0.2.9; 2001:db8::/32; } keys { k; K; } read-only yes;\n"
                "           inet ::1 port * allow { none; } read-only no;\n"
                "           inet 192.0.2.1 allow { any; } keys { }; };\n"
                "controls { inet 192.0.2.2 port 953 allow { any; }; };",
                "[WARNING]|inet 0.0.0.0 port 9953|inet ::1 port 953|inet 192.0.2.2 port 953", &cfg)) {
        CHECK(cfg.controls_count == 4 && cfg.controls[0].port == 9953 && cfg.controls[0].nkeys == 2 && strcmp(cfg.controls[0].addr, "0.0.0.0") == 0);
        CHECK(cfg.controls[1].port == 0 && strcmp(cfg.controls[1].addr, "::1") == 0 && cfg.controls[2].nkeys == 0);
        free_server_config_fields(&cfg);
    }
    expect_an_error("unix control", "controls {\n unix \"/var/run/named.sock\" perm 0600 owner 0 group 0;\n};", "line 2|controls|unix control '/var/run/named.sock': not supported");
    expect_an_error("controls address", "controls { inet nosuchhost allow { any; }; };", "inet: 'nosuchhost' is not an IPv4 or IPv6 address");
    expect_an_error("controls allow missing", "controls { inet 127.0.0.1; };", "inet 127.0.0.1: expected 'allow' but found ';'");
    expect_an_error("controls port", "controls { inet 127.0.0.1 port 70000 allow { any; }; };", "invalid port '70000'");
    expect_an_error("controls port text", "controls { inet 127.0.0.1 port ssh allow { any; }; };", "invalid port 'ssh'");
    expect_an_error("controls allow list", "controls { inet 127.0.0.1 allow any; };", "expected '{' after allow but found 'any'");
    expect_an_error("controls allow acl", "controls {\n inet 127.0.0.1 allow { nosuchacl; };\n};", "line 2|nosuchacl");
    expect_an_error("controls keys order", "controls { inet 127.0.0.1 allow { any; } read-only yes keys { k; }; };", "inet 127.0.0.1: expected ';' but found 'keys'");
    expect_an_error("controls keys twice", "controls { inet 127.0.0.1 allow { any; } keys { } keys { }; };", "inet 127.0.0.1: expected 'read-only' or ';' but found 'keys'");
    expect_an_error("controls read-only value", "controls { inet 127.0.0.1 allow { any; } read-only perhaps; };", "read-only: invalid value 'perhaps'");
    expect_an_error("controls keys block", "controls { inet 127.0.0.1 allow { any; } keys k; };", "expected '{' after keys but found 'k'");
    expect_an_error("controls key ';' missing", "controls { inet 127.0.0.1 allow { any; } keys { k }; };", "expected ';' after the key name");
    expect_an_error("controls unknown key", "controls {\n inet 127.0.0.1 allow { any; } keys {\n  nosuchkey;\n };\n};", "line 3|controls|unknown key 'nosuchkey'");
    expect_an_error("controls duplicate", "controls {\n inet 127.0.0.1 allow { any; };\n inet 127.0.0.1 port 953 allow { none; };\n};", "line 3|inet control socket '127.0.0.1#953': already defined, previous definition: line 2");
    expect_an_error("controls statement", "controls { snail 1; };", "unknown statement 'snail' (expected inet or unix)");
    expect_an_error("controls list is a block", "controls { { }; };", "expected 'inet' or '}' but found '{'");
    expect_an_error("controls without '{'", "controls;", "controls: expected '{' but found ';'");
    expect_an_error("controls ';' missing", "controls { }", "expected ';' after '}'");
    expect_an_error("controls entry ';' missing", "controls { inet 127.0.0.1 allow { any; } }", "inet 127.0.0.1: expected 'keys', 'read-only' or ';' but found '}'");

    /* statistics-channels: not implemented, accepted with a warning, whatever it holds */
    if (ok_with("statistics-channels", "statistics-channels {\n inet 127.0.0.1 port 8053 allow { 127.0.0.1; };\n};\noptions { port 5300; };",
                "[WARNING]|line 1|statistics-channels|no statistics channel", &cfg)) {
        CHECK(cfg.port == 5300);
        free_server_config_fields(&cfg);
    }
}

/* ---- BIND compatibility, batch 7: option values.  Expectations from the BIND 9.20.4 source (bin/named/server.c, lib/isccfg/namedconf.c,
 * lib/isccfg/check.c, bin/named/zoneconf.c) as quoted at each block; the decisions on KariDNS's own units are in the docs. ---- */
static void test_bind_option_values_tcp(void) {
    server_config_t cfg;
    /* bin/named/server.c: tcp-initial-timeout / tcp-idle-timeout / tcp-keepalive-timeout / tcp-advertised-timeout are in units of 100 ms */
    if (ok_with("bare units", "options { tcp-initial-timeout 100; tcp-idle-timeout 300; };", "", &cfg)) {
        CHECK(cfg.tcp_initial_timeout == 10000 && cfg.tcp_idle_timeout == 30000);
        free_server_config_fields(&cfg);
    }
    /* the KariDNS spelling in milliseconds, unchanged; 0ms is "the default" (the server uses 10000) */
    if (ok_with("ms suffix", "options { tcp-initial-timeout 1500ms; tcp-idle-timeout 2MS; };", "", &cfg)) {
        CHECK(cfg.tcp_initial_timeout == 1500 && cfg.tcp_idle_timeout == 2);
        free_server_config_fields(&cfg);
    }
    if (ok_with("0ms", "options { tcp-idle-timeout 0ms; };", "", &cfg)) {
        CHECK(cfg.tcp_idle_timeout == 0);
        free_server_config_fields(&cfg);
    }
    /* the largest bare value BIND takes (MAX_*_TIMEOUT 120000 ms) */
    if (ok_with("max", "options { tcp-initial-timeout 1200; tcp-idle-timeout 1200; };", "", &cfg)) {
        CHECK(cfg.tcp_initial_timeout == 120000 && cfg.tcp_idle_timeout == 120000);
        free_server_config_fields(&cfg);
    }
    /* BIND raises a value below the minimum (MIN_INITIAL_TIMEOUT 2500 ms, MIN_IDLE_TIMEOUT 100 ms) with a warning */
    if (ok_with("raised", "options { tcp-initial-timeout 10; tcp-idle-timeout 0; };",
                "line 1|tcp-initial-timeout: value is out of range: raising to 25|tcp-idle-timeout: value is out of range: raising to 1", &cfg)) {
        CHECK(cfg.tcp_initial_timeout == 2500 && cfg.tcp_idle_timeout == 100);
        free_server_config_fields(&cfg);
    }
    /* a bare value above 1200 is an old millisecond value: an error that names the suffix (decision plan A) */
    expect_an_error("idle 10000", "options { tcp-idle-timeout 10000; };", "line 1|tcp-idle-timeout|10000 is more than the maximum of 1200|write 10000ms");
    expect_an_error("initial 1201", "options {\n tcp-initial-timeout 1201;\n};", "line 2|tcp-initial-timeout|write 1201ms");
    expect_an_error("not a number", "options { tcp-idle-timeout 12x; };", "invalid value '12x'");
    expect_an_error("negative", "options { tcp-idle-timeout -1; };", "invalid value '-1'");
    expect_an_error("too big", "options { tcp-idle-timeout 4294967296ms; };", "invalid value");
    expect_an_error("empty ms", "options { tcp-idle-timeout ms; };", "invalid value 'ms'");
    expect_an_error("no semicolon", "options { tcp-idle-timeout 5 };", "");
    /* tcp-advertised-timeout: no minimum; above 65535 BIND lowers it; tcp-keepalive-timeout is accepted with a note */
    if (ok_with("advertised", "options { tcp-advertised-timeout 300; };", "", &cfg)) {
        CHECK(cfg.tcp_advertised_set && cfg.tcp_advertised_units == 300);
        free_server_config_fields(&cfg);
    }
    if (ok_with("advertised 0", "options { tcp-advertised-timeout 0; };", "", &cfg)) {
        CHECK(cfg.tcp_advertised_set && cfg.tcp_advertised_units == 0);
        free_server_config_fields(&cfg);
    }
    if (ok_with("advertised max", "options { tcp-advertised-timeout 70000; tcp-keepalive-timeout 0; };",
                "tcp-advertised-timeout: value is out of range: lowering to 65535|tcp-keepalive-timeout: value is out of range: raising to 1|"
                "tcp-keepalive-timeout: accepted, no effect", &cfg)) {
        CHECK(cfg.tcp_advertised_units == 65535);
        free_server_config_fields(&cfg);
    }
    if (ok_with("advertised ms", "options { tcp-advertised-timeout 5000ms; };", "", &cfg)) {
        CHECK(cfg.tcp_advertised_units == 50);
        free_server_config_fields(&cfg);
    }
    if (ok_with("advertised ms big", "options { tcp-advertised-timeout 4294967295ms; };", "", &cfg)) {
        CHECK(cfg.tcp_advertised_units == 65535);
        free_server_config_fields(&cfg);
    }
    expect_an_error("keepalive junk", "options { tcp-keepalive-timeout x; };", "invalid value 'x'");
}

/* minimal-responses (namedconf.c: ( no-auth | no-auth-recursive | <boolean> )), version / hostname / server-id (qstringornone, serverid) */
static void test_bind_option_values_minimal_chaos(void) {
    server_config_t cfg;
    static const struct { const char *text; int mode; } mr[] = {
        { "yes", MINIMAL_YES }, { "no", MINIMAL_NO }, { "true", MINIMAL_YES }, { "false", MINIMAL_NO }, { "1", MINIMAL_YES }, { "0", MINIMAL_NO },
        { "no-auth", MINIMAL_NO_AUTH }, { "NO-AUTH", MINIMAL_NO_AUTH }, { "no-auth-recursive", MINIMAL_NO_AUTH_RECURSIVE },
        { "No-Auth-Recursive", MINIMAL_NO_AUTH_RECURSIVE },
    };
    for (size_t i = 0; i < sizeof(mr) / sizeof(mr[0]); i++) {
        char txt[128];
        snprintf(txt, sizeof(txt), "options { minimal-responses %s; };", mr[i].text);
        if (ok_with(mr[i].text, txt, "", &cfg)) {
            CHECK_MSG(cfg.minimal_responses == mr[i].mode, "minimal-responses %s", mr[i].text);
            free_server_config_fields(&cfg);
        }
    }
    expect_an_error("minimal-responses word", "options { minimal-responses auth; };", "line 1|minimal-responses: invalid value 'auth'|no-auth-recursive");
    expect_an_error("minimal-responses semicolon", "options { minimal-responses no-auth };", "");

    /* version / hostname / server-id */
    if (ok_with("chaos texts", "options { version \"v1\"; hostname \"h1\"; server-id \"s1\"; };", "", &cfg)) {
        CHECK(cfg.chaos.version_set && !cfg.chaos.version_none && strcmp(cfg.chaos.r_version, "v1") == 0 && cfg.chaos.has_version);
        CHECK(cfg.chaos.hostname_set && strcmp(cfg.chaos.r_hostname, "h1") == 0 && cfg.chaos.has_hostname);
        CHECK(cfg.chaos.server_id_set && !cfg.chaos.server_id_hostname && strcmp(cfg.chaos.r_id, "s1") == 0 && cfg.chaos.has_id);
        CHECK(cfg.nsid_string && strcmp(cfg.nsid_string, "s1") == 0);
        free_server_config_fields(&cfg);
    }
    if (ok_with("chaos none", "options { version none; hostname none; server-id none; };", "", &cfg)) {
        CHECK(cfg.chaos.version_none && !cfg.chaos.has_version && cfg.chaos.hostname_none && !cfg.chaos.has_hostname);
        CHECK(cfg.chaos.server_id_none && !cfg.chaos.has_id && cfg.nsid_string == NULL);
        free_server_config_fields(&cfg);
    }
    /* a quoted "none" / "hostname" is the text, not the keyword (the BIND lexer returns a quoted string as a different token) */
    if (ok_with("quoted keywords", "options { version \"none\"; server-id \"hostname\"; };", "", &cfg)) {
        CHECK(!cfg.chaos.version_none && strcmp(cfg.chaos.r_version, "none") == 0);
        CHECK(!cfg.chaos.server_id_hostname && strcmp(cfg.chaos.r_id, "hostname") == 0);
        free_server_config_fields(&cfg);
    }
    /* the same text for nsid and server-id is fine; a different one is a mistake (server-id is the NSID) */
    if (ok_with("nsid and server-id agree", "options { nsid \"n\"; server-id \"n\"; };", "", &cfg)) free_server_config_fields(&cfg);
    expect_an_error("nsid differs", "options { server-id \"a\"; nsid \"b\"; };", "server-id 'a'|nsid says 'b'");
    expect_an_error("hostname needs a value", "options { version; };", "");
    expect_an_error("server-id semicolon", "options { server-id hostname };", "");
    expect_an_error("version semicolon", "options { version none };", "");
}

/* max-records, max-records-per-type, max-types-per-name, max-zone-ttl, serial-update-method, masterfile-format, check-*: grammar from BIND 9.20.4
 * lib/isccfg/namedconf.c (cfg_type_uint32, cfg_type_maxduration, cfg_type_updatemethod, masterformat_enums, checkmode_enums, warn_enums,
 * checknames_fields); the zone > view > options precedence of named_config_get() maps; defaults of bin/named/config.c. */
static void test_bind_option_values_zone(void) {
    server_config_t cfg;
    zone_veff_t v;
    zone_limits_t lim;
    /* nothing written: no limits, increment, every check CHK_DEFAULT */
    if (ok_with("none", "options { }; zone \"z.test\" { type master; file \"z\"; };", "", &cfg)) {
        zone_vopts_effective(&cfg, first_zone(&cfg), "__default__", &v);
        CHECK(v.max_records == 0 && v.max_per_type == 0 && v.max_types_per_name == 0 && v.max_zone_ttl == 0 && v.serial_method == SUM_INCREMENT);
        for (int i = 0; i < ZC_N; i++) CHECK(v.chk[i] == CHK_DEFAULT);
        CHECK(v.check_names == CHK_DEFAULT);
        free_server_config_fields(&cfg);
    }
    /* options < view < zone, statement by statement */
    if (ok_with("levels",
                "options { max-records 100; max-records-per-type 10; max-types-per-name 20; max-zone-ttl 1d; serial-update-method date; };\n"
                "view v1 { match-clients { any; }; max-records 50; max-zone-ttl unlimited; serial-update-method unixtime;\n"
                "  zone \"a.test\" { type master; file \"a\"; max-records 7; max-records-per-type 3; };\n"
                "  zone \"b.test\" { type master; file \"b\"; }; };", "", &cfg)) {
        const view_config_t *vw = cfg.views;
        zone_config_t *za = view_find_zone_config(vw, "a.test"), *zb = view_find_zone_config(vw, "b.test");
        CHECK(za && zb);
        zone_vopts_effective(&cfg, za, "v1", &v);
        CHECK(v.max_records == 7 && v.max_per_type == 3 && v.max_types_per_name == 20 && v.max_zone_ttl == 0 && v.serial_method == SUM_UNIXTIME);
        zone_vopts_effective(&cfg, zb, "v1", &v);
        CHECK(v.max_records == 50 && v.max_per_type == 10 && v.max_zone_ttl == 0);
        zone_vopts_effective(&cfg, zb, "other", &v);   /* a view that does not exist: options only */
        CHECK(v.max_records == 100 && v.max_zone_ttl == 86400 && v.serial_method == SUM_DATE);
        zone_limits_effective(&cfg, za, "v1", &lim);
        CHECK(lim.max_records == 7 && lim.max_per_type == 3 && lim.max_types_per_name == 20 && lim.max_zone_ttl == 0);
        zone_limits_effective(&cfg, NULL, NULL, &lim);
        CHECK(lim.max_records == 100 && lim.max_zone_ttl == 86400);
        free_server_config_fields(&cfg);
    }
    /* max-zone-ttl is a primary zone's option: a secondary zone is not held to it */
    if (ok_with("ttl by type", "options { max-zone-ttl 3600; }; zone \"s.test\" { type secondary; primaries { 192.0.2.1; }; };", "", &cfg)) {
        zone_limits_effective(&cfg, first_zone(&cfg), "__default__", &lim);
        CHECK(lim.max_zone_ttl == 0);
        free_server_config_fields(&cfg);
    }
    /* max-zone-ttl values: seconds, units, unlimited; ISO 8601 and junk are refused with the reason */
    static const struct { const char *text; uint32_t secs; } ttls[] = { {"0", 0}, {"3600", 3600}, {"1h", 3600}, {"1w", 604800}, {"1h30m", 5400}, {"unlimited", 0}, {"UNLIMITED", 0} };
    for (size_t i = 0; i < sizeof(ttls) / sizeof(ttls[0]); i++) {
        char txt[128];
        snprintf(txt, sizeof(txt), "options { max-zone-ttl %s; };", ttls[i].text);
        if (ok_with(ttls[i].text, txt, "", &cfg)) {
            CHECK_MSG(cfg.zv.max_zone_ttl == ttls[i].secs && (cfg.zv.set & ZV_MAX_ZONE_TTL), "max-zone-ttl %s", ttls[i].text);
            free_server_config_fields(&cfg);
        }
    }
    expect_an_error("iso8601", "options { max-zone-ttl P1D; };", "line 1|max-zone-ttl: ISO 8601 durations|not supported");
    expect_an_error("ttl junk", "options { max-zone-ttl 1x; };", "max-zone-ttl: invalid value '1x'");
    /* the counts: 0 .. 4294967295 */
    if (ok_with("counts max", "options { max-records 4294967295; max-records-per-type 0; max-types-per-name 1; };", "", &cfg)) {
        CHECK(cfg.zv.max_records == 4294967295u && cfg.zv.max_per_type == 0 && cfg.zv.max_types_per_name == 1);
        CHECK((cfg.zv.set & (ZV_MAX_RECORDS | ZV_MAX_PER_TYPE | ZV_MAX_TYPES_PER_NAME)) == (ZV_MAX_RECORDS | ZV_MAX_PER_TYPE | ZV_MAX_TYPES_PER_NAME));
        free_server_config_fields(&cfg);
    }
    expect_an_error("count too big", "options { max-records 4294967296; };", "max-records: invalid value");
    expect_an_error("count negative", "options { max-records-per-type -1; };", "max-records-per-type: invalid value");
    expect_an_error("count text", "options { max-types-per-name many; };", "max-types-per-name: invalid value");
    expect_an_error("zone count", "zone \"z.test\" { type master; file \"z\"; max-records x; };", "zone 'z.test.'|max-records: invalid value");
    expect_an_error("view count", "view v { match-clients { any; }; max-records x; };", "view 'v'|max-records: invalid value");
    /* serial-update-method */
    static const struct { const char *text; int m; } sums[] = { {"increment", SUM_INCREMENT}, {"unixtime", SUM_UNIXTIME}, {"date", SUM_DATE}, {"DATE", SUM_DATE} };
    for (size_t i = 0; i < sizeof(sums) / sizeof(sums[0]); i++) {
        char txt[128];
        snprintf(txt, sizeof(txt), "options { serial-update-method %s; };", sums[i].text);
        if (ok_with(sums[i].text, txt, "", &cfg)) {
            CHECK_MSG(cfg.zv.serial_method == sums[i].m, "serial-update-method %s", sums[i].text);
            free_server_config_fields(&cfg);
        }
    }
    expect_an_error("serial method", "zone \"z.test\" { type master; file \"z\"; serial-update-method epoch; };", "serial-update-method: invalid value 'epoch'|increment, unixtime or date");
    /* rollback-window (KariDNS): the default is 1h, 0 = keep none, seconds or a time with units; zone > view > options */
    if (ok_with("rollback default", "options { }; zone \"z.test\" { type master; file \"z\"; };", "", &cfg)) {
        zone_vopts_effective(&cfg, first_zone(&cfg), "__default__", &v);
        CHECK(v.rollback_window == 3600 && ROLLBACK_WINDOW_DEFAULT == 3600);
        free_server_config_fields(&cfg);
    }
    if (ok_with("rollback levels",
                "options { rollback-window 2h; };\n"
                "view v1 { match-clients { any; }; rollback-window 90;\n"
                "  zone \"a.test\" { type master; file \"a\"; rollback-window 0; };\n"
                "  zone \"b.test\" { type master; file \"b\"; };\n"
                "  zone \"c.test\" { type master; file \"c\"; rollback-window 1d; }; };\n"
                "view v2 { match-clients { any; };\n"
                "  zone \"d.test\" { type master; file \"d\"; }; };", "", &cfg)) {
        zone_config_t *za = view_find_zone_config(cfg.views, "a.test"), *zb = view_find_zone_config(cfg.views, "b.test"),
                      *zc = view_find_zone_config(cfg.views, "c.test"), *zd = view_find_zone_config(cfg.views->next, "d.test");
        CHECK(za && zb && zc && zd);
        zone_vopts_effective(&cfg, za, "v1", &v);
        CHECK(v.rollback_window == 0 && (zext(za)->zv.set & ZV_ROLLBACK_WINDOW));
        zone_vopts_effective(&cfg, zb, "v1", &v);
        CHECK(v.rollback_window == 90);
        zone_vopts_effective(&cfg, zc, "v1", &v);
        CHECK(v.rollback_window == 86400);
        zone_vopts_effective(&cfg, zd, "v2", &v);
        CHECK(v.rollback_window == 7200 && cfg.zv.rollback_window == 7200);
        free_server_config_fields(&cfg);
    }
    expect_an_error("rollback junk", "options { rollback-window soon; };", "rollback-window: invalid value 'soon'");
    expect_an_error("rollback negative", "options { rollback-window -5; };", "rollback-window: invalid value '-5'");
    expect_an_error("rollback unit", "zone \"z.test\" { type master; file \"z\"; rollback-window 5x; };", "zone 'z.test.'|rollback-window: invalid value '5x'");
    expect_an_error("rollback iso", "view v { match-clients { any; }; rollback-window P1D; };", "view 'v'|rollback-window: invalid value 'P1D'");
    expect_an_error("rollback too big", "options { rollback-window 4294967296; };", "rollback-window: invalid value");
    /* masterfile-format: text is read, raw is refused clearly (no silent text read of a raw file) */
    if (ok_with("masterfile text", "options { masterfile-format text; }; zone \"z.test\" { type master; file \"z\"; masterfile-format TEXT; };", "", &cfg))
        free_server_config_fields(&cfg);
    expect_an_error("masterfile raw", "options { masterfile-format raw; };", "line 1|masterfile-format raw is not supported|text format only");
    expect_an_error("masterfile raw zone", "zone \"z.test\" { type secondary; primaries { 192.0.2.1; }; file \"z\"; masterfile-format raw; };", "zone 'z.test.'|masterfile-format raw is not supported");
    expect_an_error("masterfile map", "view v { match-clients { any; }; masterfile-format map; };", "masterfile-format: invalid value 'map'");
    /* the check-* family */
    if (ok_with("checks",
                "options { check-names primary ignore; check-names slave warn; check-names response fail; check-dup-records fail; check-mx ignore;\n"
                "  check-mx-cname warn; check-srv-cname ignore; check-integrity no; check-wildcard yes; check-sibling no; check-svcb no; check-spf ignore; };\n"
                "zone \"z.test\" { type master; file \"z\"; };\n", "check-sibling is accepted, no effect|check-spf is accepted", &cfg)) {
        zone_vopts_effective(&cfg, first_zone(&cfg), "__default__", &v);
        CHECK(v.chk[ZC_NAMES_PRIMARY] == CHK_IGNORE && v.chk[ZC_NAMES_SECONDARY] == CHK_WARN && v.chk[ZC_NAMES_RESPONSE] == CHK_FAIL);
        CHECK(v.chk[ZC_DUP_RECORDS] == CHK_FAIL && v.chk[ZC_MX] == CHK_IGNORE && v.chk[ZC_MX_CNAME] == CHK_WARN && v.chk[ZC_SRV_CNAME] == CHK_IGNORE);
        CHECK(v.chk[ZC_INTEGRITY] == CHK_IGNORE && v.chk[ZC_WILDCARD] == CHK_FAIL && v.chk[ZC_SIBLING] == CHK_IGNORE && v.chk[ZC_SVCB] == CHK_IGNORE);
        CHECK(v.chk[ZC_SPF] == CHK_IGNORE);
        CHECK(v.check_names == CHK_IGNORE);                 /* a primary zone takes check-names primary */
        free_server_config_fields(&cfg);
    }
    /* check-svcb is honored (no "no effect" warning) and inherits options -> view -> zone */
    if (ok_with("check-svcb inheritance",
                "options { check-svcb no; };\n"
                "view v1 { match-clients { 127.0.0.1; }; check-svcb yes;\n"
                "  zone \"a.test\" { type master; file \"a\"; };\n"
                "  zone \"b.test\" { type master; file \"b\"; check-svcb no; }; };\n"
                "view v2 { match-clients { any; };\n"
                "  zone \"c.test\" { type master; file \"c\"; };\n"
                "  zone \"d.test\" { type master; file \"d\"; check-svcb yes; }; };\n", "", &cfg)) {
        view_config_t *v1 = cfg.views, *v2 = cfg.views ? cfg.views->next : NULL;
        zone_vopts_effective(&cfg, view_find_zone_config(v1, "a.test"), "v1", &v); CHECK(v.chk[ZC_SVCB] == CHK_FAIL);
        zone_vopts_effective(&cfg, view_find_zone_config(v1, "b.test"), "v1", &v); CHECK(v.chk[ZC_SVCB] == CHK_IGNORE);
        zone_vopts_effective(&cfg, view_find_zone_config(v2, "c.test"), "v2", &v); CHECK(v.chk[ZC_SVCB] == CHK_IGNORE);
        zone_vopts_effective(&cfg, view_find_zone_config(v2, "d.test"), "v2", &v); CHECK(v.chk[ZC_SVCB] == CHK_FAIL);
        free_server_config_fields(&cfg);
    }
    /* zone: check-names <mode> is the zone's own and wins; a secondary zone takes the secondary value of options */
    if (ok_with("zone check-names",
                "options { check-names primary fail; check-names secondary warn; };\n"
                "zone \"p.test\" { type master; file \"p\"; check-names ignore; };\n"
                "zone \"q.test\" { type master; file \"q\"; };\n"
                "zone \"s.test\" { type slave; primaries { 192.0.2.1; }; };\n", "", &cfg)) {
        zone_vopts_effective(&cfg, view_find_zone_config(cfg.views, "p.test"), "__default__", &v);
        CHECK(v.check_names == CHK_IGNORE);
        zone_vopts_effective(&cfg, view_find_zone_config(cfg.views, "q.test"), "__default__", &v);
        CHECK(v.check_names == CHK_FAIL);
        zone_vopts_effective(&cfg, view_find_zone_config(cfg.views, "s.test"), "__default__", &v);
        CHECK(v.check_names == CHK_WARN);
        free_server_config_fields(&cfg);
    }
    /* view-level check-* replace options' for its zones */
    if (ok_with("view checks", "options { check-mx fail; };\nview w { match-clients { any; }; check-mx ignore; check-names master warn; zone \"z.test\" { type master; file \"z\"; }; };", "", &cfg)) {
        zone_vopts_effective(&cfg, view_find_zone_config(cfg.views, "z.test"), "w", &v);
        CHECK(v.chk[ZC_MX] == CHK_IGNORE && v.check_names == CHK_WARN);
        free_server_config_fields(&cfg);
    }
    expect_an_error("check mode", "options { check-mx maybe; };", "check-mx: invalid value 'maybe'|fail, warn or ignore");
    expect_an_error("check bool", "options { check-integrity warn; };", "check-integrity: invalid value 'warn'|yes or no");
    expect_an_error("check spf", "options { check-spf fail; };", "check-spf: invalid value 'fail'|warn or ignore");
    expect_an_error("check-names type", "options { check-names nobody fail; };", "check-names: invalid type 'nobody'");
    expect_an_error("check-names mode", "options { check-names primary maybe; };", "check-names: invalid mode 'maybe'");
    expect_an_error("zone check-names", "zone \"z.test\" { type master; file \"z\"; check-names primary; };", "check-names: invalid mode 'primary'");
    expect_an_error("check semicolon", "options { check-mx warn };", "");
}

/* zone_arena_check_limits(): max-records, max-records-per-type, max-types-per-name and max-zone-ttl on a parsed and indexed zone */
static void test_bind_option_values_limits(void) {
    static char ztext[] =
        "$ORIGIN lim.test.\n$TTL 3600\n"
        "@ IN SOA ns1 admin 1 3600 1800 604800 86400\n"
        "@ IN NS ns1\n"
        "ns1 IN A 192.0.2.1\n"
        "www 300 IN A 192.0.2.10\n"
        "www 300 IN A 192.0.2.11\n"
        "www 300 IN A 192.0.2.12\n"
        "www IN TXT \"x\"\n"
        "www IN MX 10 ns1\n"
        "long 7200 IN A 192.0.2.20\n";
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t pc = { .base_dir = ".", .default_origin = "lim.test.", .is_standalone_mode = true, .err_out = &err };
    CHECK(parse_zone_fast(ztext, strlen(ztext), &arena, &pc) >= 0);
    CHECK(build_zone_index(&arena, true) == 0);
    char e[320];
    zone_limits_t l = {0};
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == 0);                  /* no limits */
    CHECK(zone_arena_check_limits(NULL, &l, e, sizeof(e)) == 0 && zone_arena_check_limits(&arena, NULL, e, sizeof(e)) == 0);
    l.max_records = 9;                                                              /* 9 RRs: SOA NS A A A A TXT MX A = 9 */
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == 0);
    l.max_records = 8;
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == -1 && strstr(e, "9 records") && strstr(e, "max-records 8"));
    memset(&l, 0, sizeof(l));
    l.max_per_type = 3;
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == 0);
    l.max_per_type = 2;
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == -1 && strstr(e, "www.lim.test.") && strstr(e, "3 records of type 1") && strstr(e, "max-records-per-type 2"));
    memset(&l, 0, sizeof(l));
    l.max_types_per_name = 3;                                                       /* www has A, TXT, MX */
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == 0);
    l.max_types_per_name = 2;
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == -1 && strstr(e, "www.lim.test.") && strstr(e, "3 record types") && strstr(e, "max-types-per-name 2"));
    memset(&l, 0, sizeof(l));
    l.max_zone_ttl = 7200;
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == 0);
    l.max_zone_ttl = 3600;
    CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == -1 && strstr(e, "long.lim.test.") && strstr(e, "TTL 7200") && strstr(e, "max-zone-ttl 3600"));
    zone_arena_destroy(&arena);
    /* max-records counts an RR that the zone holds more than once once (BIND: the RRs of the database), with or without an index; max-records-per-type each time */
    static char repeated[] =
        "$ORIGIN lim.test.\n$TTL 3600\n@ IN SOA ns1 admin 1 3600 1800 604800 86400\n@ IN NS ns1\n@ IN NS NS1\nns1 IN A 192.0.2.1\n"
        "www IN A 192.0.2.10\nwww 300 IN A 192.0.2.10\nWWW IN A 192.0.2.10\nwww IN TXT \"x\"\nwww IN TXT \"X\"\n";
    for (int index = 0; index < 2; index++) {
        zone_arena_init(&arena);
        char *copy = arena_strdup(&arena, repeated);                                 /* 9 records, 6 RRs: SOA NS A A TXT TXT */
        CHECK(copy && parse_zone_fast(copy, strlen(copy), &arena, &pc) >= 0 && arena.count == 9);
        if (index) CHECK(build_zone_index(&arena, true) == 0);
        memset(&l, 0, sizeof(l));
        l.max_records = 6;
        CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == 0);
        l.max_records = 5;
        CHECK(zone_arena_check_limits(&arena, &l, e, sizeof(e)) == -1 && strstr(e, "6 records") && strstr(e, "max-records 5"));
        l.max_records = 0;
        l.max_per_type = 2;
        CHECK(!index || (zone_arena_check_limits(&arena, &l, e, sizeof(e)) == -1 && strstr(e, "3 records of type 1")));
        zone_arena_destroy(&arena);
    }
    /* an arena without an index (no hash table): the per-name limits cannot be checked and are skipped; the counts still are */
    zone_arena_t bare;
    memset(&bare, 0, sizeof(bare));
    zone_arena_init(&bare);
    memset(&l, 0, sizeof(l));
    l.max_per_type = 1;
    CHECK(zone_arena_check_limits(&bare, &l, e, sizeof(e)) == 0);
    zone_arena_destroy(&bare);
}

/* BIND names of settings KariDNS has (udp-receive-buffer, udp-send-buffer, tcp-receive-buffer, tcp-send-buffer, max-udp-size), edns-udp-size,
 * require-server-cookie; BIND 9.20.4 bin/named/server.c (CAP_IF_NOT_ZERO(v, 4096, INT32_MAX); max-udp-size held to 512..4096) */
static void test_bind_option_values_aliases(void) {
    server_config_t cfg;
    if (ok_with("udp buffers", "options { udp-receive-buffer 65536; udp-send-buffer 32768; };", "", &cfg)) {
        CHECK(cfg.udp_recvbuf_size == 65536 && cfg.udp_sndbuf_size == 32768);
        CHECK(cfg.udp_recvbuf_set && cfg.udp_sndbuf_set);       /* (written: a WARNING) */
        free_server_config_fields(&cfg);
    }
    if (ok_with("udp buffer floor", "options { udp-receive-buffer 100; udp-send-buffer 0; };", "", &cfg)) {
        CHECK(cfg.udp_recvbuf_size == 4096);                    /* BIND raises a non-zero size to 4096 */
        CHECK(cfg.udp_sndbuf_size == 4 * 1024 * 1024);          /* 0 is the system's size: KariDNS keeps its own default */
        CHECK(cfg.udp_recvbuf_set && !cfg.udp_sndbuf_set);      /* (0 keeps the default: not written) */
        free_server_config_fields(&cfg);
    }
    if (ok_with("both names, one value", "options { udp-recvbuf-size 65536; udp-receive-buffer 65536; udp-sndbuf-size 8k; udp-send-buffer 8192; };", "", &cfg)) {
        CHECK(cfg.udp_recvbuf_size == 65536 && cfg.udp_sndbuf_size == 8192);
        free_server_config_fields(&cfg);
    }
    expect_an_error("recv conflict", "options {\n udp-recvbuf-size 65536;\n udp-receive-buffer 131072;\n};", "line 3|udp-receive-buffer 131072 and udp-recvbuf-size 65536|line 2|same setting");
    expect_an_error("send conflict", "options { udp-send-buffer 8192; udp-sndbuf-size 16384; };", "udp-sndbuf-size 16384 and udp-send-buffer 8192");
    if (ok_with("same name twice", "options { udp-receive-buffer 8192; udp-receive-buffer 16384; };", "", &cfg)) {
        CHECK(cfg.udp_recvbuf_size == 16384);
        free_server_config_fields(&cfg);
    }
    if (ok_with("tcp buffers", "options { tcp-window 65536; tcp-receive-buffer 131072; };", "", &cfg)) {
        CHECK(cfg_tcp_rcvbuf(&cfg) == 131072 && cfg_tcp_sndbuf(&cfg) == 65536);   /* a direction written replaces tcp-window for it */
        free_server_config_fields(&cfg);
    }
    if (ok_with("tcp send", "options { tcp-send-buffer 20000; };", "", &cfg)) {
        CHECK(cfg_tcp_rcvbuf(&cfg) == 0 && cfg_tcp_sndbuf(&cfg) == 20000);
        free_server_config_fields(&cfg);
    }
    expect_an_error("tcp buffer junk", "options { tcp-receive-buffer big; };", "tcp-receive-buffer");
    /* max-udp-size = udp-bufsize; BIND holds the value to 512..4096 */
    if (ok_with("max-udp-size", "options { max-udp-size 1400; };", "", &cfg)) {
        CHECK(cfg.udp_bufsize == 1400);
        free_server_config_fields(&cfg);
    }
    if (ok_with("max-udp-size clamp", "options { max-udp-size 100; };", "max-udp-size 100 is out of range (512..4096): raising to 512", &cfg)) {
        CHECK(cfg.udp_bufsize == 512);
        free_server_config_fields(&cfg);
    }
    if (ok_with("max-udp-size clamp up", "options { max-udp-size 9000; };", "max-udp-size 9000 is out of range (512..4096): lowering to 4096", &cfg)) {
        CHECK(cfg.udp_bufsize == 4096);
        free_server_config_fields(&cfg);
    }
    if (ok_with("udp-bufsize and max-udp-size agree", "options { udp-bufsize 1400; max-udp-size 1400; };", "", &cfg)) free_server_config_fields(&cfg);
    expect_an_error("udp size conflict", "options { udp-bufsize 1400; max-udp-size 1500; };", "max-udp-size 1500 and udp-bufsize 1400|same setting");
    expect_an_error("max-udp-size junk", "options { max-udp-size big; };", "max-udp-size");
    if (ok_with("edns-udp-size", "options { edns-udp-size 1232; };", "", &cfg)) {
        CHECK(cfg.udp_bufsize == 0);                                         /* it is not the size of the responses */
        free_server_config_fields(&cfg);
    }
    /* view { max-udp-size; require-server-cookie; } */
    if (ok_with("view", "options { require-server-cookie yes; };\nview v { match-clients { any; }; max-udp-size 900; require-server-cookie no; };", "", &cfg)) {
        const view_config_t *vw = config_find_view(&cfg, "V");
        CHECK(vw && vw->max_udp_size == 900 && vw->require_cookie_set && !vw->require_cookie);
        CHECK(cfg.any_view_max_udp && cfg.any_view_cookie && cfg.require_server_cookie);
        CHECK(!config_require_server_cookie(&cfg, "v") && config_require_server_cookie(&cfg, "other") && config_require_server_cookie(&cfg, NULL));
        CHECK(config_find_view(&cfg, "") == NULL && config_find_view(&cfg, NULL) == NULL && config_find_view(NULL, "v") == NULL);
        CHECK(!config_require_server_cookie(NULL, "v"));
        free_server_config_fields(&cfg);
    }
    expect_an_error("view cookie value", "view v { match-clients { any; }; require-server-cookie maybe; };", "require-server-cookie");
    expect_an_error("view max-udp-size", "view v { match-clients { any; }; max-udp-size x; };", "max-udp-size");
    expect_an_error("cookie value", "options { require-server-cookie maybe; };", "require-server-cookie");
}

/* dnstap in the BIND 9.20 grammar (lib/isccfg/namedconf.c cfg_type_dnstap, dtout_fields; lib/isccfg/check.c check_dnstap(), the dnstap-output checks) */
static void test_bind_option_values_dnstap(void) {
    server_config_t cfg;
    if (ok_with("bind list", "options { dnstap { auth; }; dnstap-output unix \"/var/run/dnstap.sock\"; dnstap-identity \"id-1\"; dnstap-version \"v-1\"; };", "", &cfg)) {
        CHECK(cfg.dnstap.enabled && cfg.dnstap.bind_form && cfg.dnstap.log_auth_query && cfg.dnstap.log_auth_response);
        CHECK_STR(cfg.dnstap.socket_path, "/var/run/dnstap.sock");
        CHECK_STR(cfg.dnstap.identity, "id-1");
        CHECK_STR(cfg.dnstap.version, "v-1");
        free_server_config_fields(&cfg);
    }
    if (ok_with("auth query only", "options { dnstap { auth query; }; dnstap-output unix \"/s\"; };", "", &cfg)) {
        CHECK(cfg.dnstap.log_auth_query && !cfg.dnstap.log_auth_response);
        free_server_config_fields(&cfg);
    }
    if (ok_with("auth response, again", "options { dnstap { auth response; client query; }; dnstap-output unix \"/s\"; };", "client is accepted, no effect", &cfg)) {
        CHECK(!cfg.dnstap.log_auth_query && cfg.dnstap.log_auth_response);
        free_server_config_fields(&cfg);
    }
    if (ok_with("all and update", "options { dnstap { all response; update; resolver; forwarder; }; dnstap-output unix \"/s\"; };",
                "all: only the auth messages|update is accepted, no effect|resolver is accepted|forwarder is accepted", &cfg)) {
        CHECK(!cfg.dnstap.log_auth_query && cfg.dnstap.log_auth_response);
        free_server_config_fields(&cfg);
    }
    if (ok_with("only types KariDNS does not send", "options { dnstap { client; }; dnstap-output unix \"/s\"; };", "", &cfg)) {
        CHECK(cfg.dnstap.enabled && !cfg.dnstap.log_auth_query && !cfg.dnstap.log_auth_response);
        free_server_config_fields(&cfg);
    }
    if (ok_with("any order and case", "options { dnstap-output UNIX \"/s\"; dnstap { AUTH Query; }; dnstap-identity none; dnstap-version none; };", "", &cfg)) {
        CHECK(cfg.dnstap.log_auth_query && !cfg.dnstap.log_auth_response && cfg.dnstap.identity == NULL && cfg.dnstap.version == NULL);
        free_server_config_fields(&cfg);
    }
    if (ok_with("identity hostname", "options { dnstap-identity hostname; };", "", &cfg)) {
        char hn[256];
        CHECK(gethostname(hn, sizeof(hn)) == 0);
        hn[255] = 0;
        CHECK(cfg.dnstap.identity && strcmp(cfg.dnstap.identity, hn) == 0);
        free_server_config_fields(&cfg);
    }
    if (ok_with("quoted none", "options { dnstap-identity \"none\"; dnstap-version \"none\"; };", "", &cfg)) {
        CHECK_STR(cfg.dnstap.identity, "none");
        CHECK_STR(cfg.dnstap.version, "none");
        free_server_config_fields(&cfg);
    }
    expect_debug("fstrm", "options { fstrm-set-buffer-hint 8192; fstrm-set-flush-timeout 1; fstrm-set-input-queue-size 512; fstrm-set-output-notify-threshold 32;\n"
                "  fstrm-set-output-queue-model mpsc; fstrm-set-output-queue-size 1024; fstrm-set-reopen-interval 5s; };", "line 1: options fstrm-set-buffer-hint: no effect in KariDNS|line 2: options fstrm-set-reopen-interval: no effect");
    /* the KariDNS grammar keeps working, and its values agree with the BIND ones or the file is refused */
    if (ok_with("kariDNS form", "options { dnstap { socket \"/k\"; identity \"i\"; version \"v\"; queue-size 100; auth-query yes; auth-response no; }; };", "", &cfg)) {
        CHECK(!cfg.dnstap.bind_form && cfg.dnstap.log_auth_query && !cfg.dnstap.log_auth_response && cfg.dnstap.queue_size == 100);
        CHECK_STR(cfg.dnstap.socket_path, "/k");
        free_server_config_fields(&cfg);
    }
    if (ok_with("both forms, same values", "options { dnstap-output unix \"/k\"; dnstap { socket \"/k\"; }; dnstap-identity \"i\"; };", "", &cfg)) free_server_config_fields(&cfg);
    expect_an_error("socket differs", "options {\n dnstap-output unix \"/a\";\n dnstap { socket \"/b\"; };\n};", "line 3|dnstap: '/b' differs from '/a'|dnstap-output / dnstap-identity / dnstap-version");
    expect_an_error("identity differs", "options { dnstap { identity \"x\"; }; dnstap-identity \"y\"; };", "options dnstap-identity|'y' differs from 'x'");
    expect_an_error("version differs", "options { dnstap-version \"y\"; dnstap { version \"x\"; }; };", "dnstap: 'x' differs from 'y'");
    expect_an_error("mixed, bind first", "options { dnstap { auth; socket \"/s\"; }; dnstap-output unix \"/s\"; };", "'socket' is not a dnstap message type");
    expect_an_error("mixed, kariDNS first", "options { dnstap { socket \"/s\"; auth; }; };", "'auth' is a message type of the BIND list");
    expect_an_error("output required", "options { dnstap { auth; }; };", "'dnstap-output' must be set if 'dnstap' is set");
    expect_an_error("file output", "options { dnstap { auth; }; dnstap-output file \"/var/log/dnstap\" size 10m versions 3; };", "mode file is not supported|dnstap-output unix");
    expect_an_error("unix with size", "options { dnstap-output unix \"/s\" size 10m; };", "size, versions and suffix cannot be set with mode unix");
    expect_an_error("output mode", "options { dnstap-output tcp \"/s\"; };", "dnstap-output: invalid mode 'tcp'");
    expect_an_error("output junk", "options { dnstap-output unix \"/s\" nothing 1; };", "");
    expect_an_error("fstrm model", "options { fstrm-set-output-queue-model fifo; };", "fstrm-set-output-queue-model: invalid value 'fifo'");
    expect_an_error("fstrm number", "options { fstrm-set-buffer-hint -1; };", "fstrm-set-buffer-hint: invalid value");
    expect_an_error("fstrm interval", "options { fstrm-set-reopen-interval soon; };", "fstrm-set-reopen-interval: invalid value 'soon'");
    expect_an_error("type word", "options { dnstap { auth sometimes; }; dnstap-output unix \"/s\"; };", "");
    expect_an_error("identity semicolon", "options { dnstap-identity \"x\" };", "");
}

/* catalog-zones (BIND 9.20 lib/isccfg/namedconf.c catz_zone_fields; check.c check_catz(): each name once, default-primaries and default-masters not both) */
static void test_bind_option_values_catalog_zones(void) {
    server_config_t cfg;
    if (ok_with("options list",
                "options { catalog-zones { zone \"cat.test\" default-primaries { 192.0.2.1 port 5353 key k; 192.0.2.2; } zone-directory \"/x\" in-memory no min-update-interval 5m;\n"
                "  zone cat2.test; }; };\n"
                "zone \"cat.test\" { type secondary; primaries { 192.0.2.1; }; };\n"
                "zone \"cat2.test\" { type secondary; primaries { 192.0.2.1; }; };\n"
                "zone \"plain.test\" { type master; file \"p\"; };\n",
                "default-primaries is accepted, no effect|zone-directory is accepted|in-memory no is accepted|min-update-interval is accepted", &cfg)) {
        CHECK(view_find_zone_config(cfg.views, "cat.test")->is_catalog && view_find_zone_config(cfg.views, "cat2.test")->is_catalog);
        CHECK(!view_find_zone_config(cfg.views, "plain.test")->is_catalog);
        free_server_config_fields(&cfg);
    }
    /* the statement of a view marks the zones of that view only; in-memory yes is what KariDNS does anyway */
    if (ok_with("view list",
                "view a { match-clients { 192.0.2.0/24; }; catalog-zones { zone \"c.test\" in-memory yes; }; zone \"c.test\" { type secondary; primaries { 192.0.2.1; }; }; };\n"
                "view b { match-clients { any; }; zone \"c.test\" { type secondary; primaries { 192.0.2.1; }; }; };\n",
                "in-memory yes is how KariDNS always works", &cfg)) {
        CHECK(view_find_zone_config(cfg.views, "c.test")->is_catalog);
        CHECK(!view_find_zone_config(cfg.views->next, "c.test")->is_catalog);
        free_server_config_fields(&cfg);
    }
    /* a name that is no zone: said, not fatal */
    if (ok_with("no such zone", "options { catalog-zones { zone \"nothing.test\"; }; };\nview v { match-clients { any; }; catalog-zones { zone \"nope.test\"; }; };\n",
                "options catalog-zones: 'nothing.test' is not a zone|view catalog-zones: 'nope.test' is not a zone of view 'v'", &cfg))
        free_server_config_fields(&cfg);
    expect_an_error("twice", "options { catalog-zones { zone \"cat.test\"; zone \"CAT.test.\"; }; };", "catalog zone 'CAT.test.' is listed twice");
    expect_an_error("primaries and masters", "options { catalog-zones { zone \"c.test\" default-primaries { 192.0.2.1; } default-masters { 192.0.2.2; }; }; };",
                    "'default-primaries' and 'default-masters' can not be both defined");
    expect_an_error("not zone", "options { catalog-zones { member \"c.test\"; }; };", "expected `zone \"name\"`, found 'member'");
    expect_an_error("unknown option", "options { catalog-zones { zone \"c.test\" frobnicate yes; }; };", "unknown option 'frobnicate'");
    expect_an_error("bad bool", "options { catalog-zones { zone \"c.test\" in-memory sometimes; }; };", "invalid in-memory 'sometimes'");
    expect_an_error("bad interval", "options { catalog-zones { zone \"c.test\" min-update-interval soon; }; };", "invalid min-update-interval 'soon'");
    expect_an_error("unclosed list", "options { catalog-zones { zone \"c.test\" default-primaries { 192.0.2.1;", "");
    expect_an_error("no brace", "options { catalog-zones zone \"c.test\"; };", "");
    expect_an_error("name missing", "options { catalog-zones { zone ; }; };", "");
    expect_an_error("semicolon", "options { catalog-zones { zone \"c.test\" } };", "");
    expect_an_error("view bad", "view v { match-clients { any; }; catalog-zones { zone \"c.test\" default-primaries { 192.0.2.1; } default-masters { 192.0.2.1; }; }; };",
                    "view 'v'|can not be both defined");
}

/* update-policy: grammar from BIND 9.20.4 lib/isccfg/namedconf.c (grant_fields, matchtype_enums), evaluation from lib/dns/ssu.c
 * dns_ssutable_checkrules(): the first rule that matches decides; the identity is the signer's name or *.suffix (a proper subdomain); no rrtype list
 * is every type but NS, SOA and RRSIG; ANY in the list is every type. */
static void test_bind_option_values_update_policy(void) {
    server_config_t cfg;
    if (ok_with("rules",
                "zone \"up.test\" { type master; file \"u\"; update-policy {\n"
                "  deny k1 name bad.up.test. A;\n"
                "  grant k1 zonesub A AAAA;\n"
                "  grant *.dyn.test. self x A;\n"
                "  grant host.up.test. name www.up.test. ANY;\n"
                "  grant k2 selfsub k2 CNAME;\n"
                "  grant k3 selfwild k3 TXT;\n"
                "  grant k5 wildcard *.w.up.test. TXT;\n"
                "  grant k6 subdomain sub.up.test.;\n"
                "  grant k7 krb5-self k7 A;\n"
                "}; };\n", "update-policy: grant krb5-self is not supported", &cfg)) {
        const update_policy_t *p = zext(first_zone(&cfg))->upd_policy;
        CHECK(p && p->count == 8);                              /* the krb5-self grant is dropped */
        CHECK(p && p->rules[1].mtype == UPD_SUBDOMAIN && strcmp(p->rules[1].name, "up.test.") == 0);   /* zonesub: the zone */
        CHECK(p && !update_policy_allows(p, "k1", "bad.up.test.", 1));                     /* the deny comes first */
        CHECK(p && update_policy_allows(p, "k1", "bad.up.test.", 28));                     /* ... only for A */
        CHECK(p && update_policy_allows(p, "k1", "www.up.test.", 1) && update_policy_allows(p, "K1.", "www.up.test.", 28));
        CHECK(p && !update_policy_allows(p, "k1", "www.up.test.", 16) && !update_policy_allows(p, "k1", "www.up.test.", 15));   /* not in the list */
        CHECK(p && !update_policy_allows(p, "k1", "www.other.test.", 1));                  /* outside the zone */
        CHECK(p && !update_policy_allows(p, NULL, "www.up.test.", 1) && !update_policy_allows(NULL, "k1", "www.up.test.", 1));
        CHECK(p && !update_policy_allows(p, "k1", NULL, 1));
        CHECK(p && update_policy_allows(p, "h1.dyn.test.", "h1.dyn.test.", 1));            /* *.suffix identity, self */
        CHECK(p && !update_policy_allows(p, "h1.dyn.test.", "h2.dyn.test.", 1) && !update_policy_allows(p, "dyn.test.", "dyn.test.", 1));
        CHECK(p && update_policy_allows(p, "host.up.test.", "www.up.test.", 2));          /* ANY includes NS */
        CHECK(p && !update_policy_allows(p, "host.up.test.", "mail.up.test.", 1));
        CHECK(p && update_policy_allows(p, "k2", "k2", 5) && update_policy_allows(p, "k2", "a.k2", 5) && !update_policy_allows(p, "k2", "other", 5));
        CHECK(p && update_policy_allows(p, "k3", "a.k3", 16) && !update_policy_allows(p, "k3", "k3", 16));   /* selfwild: a proper subdomain */
        CHECK(p && update_policy_allows(p, "k5", "a.w.up.test.", 16) && !update_policy_allows(p, "k5", "w.up.test.", 16));
        CHECK(p && update_policy_allows(p, "k6", "x.sub.up.test.", 1) && update_policy_allows(p, "k6", "sub.up.test.", 16));
        CHECK(p && !update_policy_allows(p, "k6", "x.sub.up.test.", 2) && !update_policy_allows(p, "k6", "x.sub.up.test.", 6) &&
              !update_policy_allows(p, "k6", "x.sub.up.test.", 46));   /* no type list: not NS, SOA, RRSIG */
        CHECK(p && !update_policy_allows(p, "k6", "up.test.", 1));
        CHECK(p && !update_policy_allows(p, "k7", "k7", 1));       /* the dropped grant allows nothing */
        free_server_config_fields(&cfg);
    }
    /* `*` alone (and `*.`) is the wildcard under the root: every key, and as the name of a wildcard rule every name (BIND lib/dns/name.c dns_name_matcheswildcard()).  It was taken for a key of that
     * name: a grant for all refused them, and a deny for all let them in */
    if (ok_with("every key",
                "zone \"g.test\" { type master; file \"u\"; update-policy { grant * zonesub A; }; };\n"
                "zone \"d.test\" { type master; file \"u\"; update-policy { deny * name keep.d.test. ANY; grant k1 zonesub ANY; }; };\n"
                "zone \"dot.test\" { type master; file \"u\"; update-policy { deny *. name keep.dot.test. ANY; grant \"*\" wildcard * TXT; grant *. wildcard *. AAAA; }; };\n"
                "zone \"self.test\" { type master; file \"u\"; update-policy { grant * self * A; grant * selfsub . AAAA; grant * selfwild . TXT; }; };\n", "", &cfg)) {
        const update_policy_t *g = zext(view_find_zone_config(cfg.views, "g.test"))->upd_policy, *d = zext(view_find_zone_config(cfg.views, "d.test"))->upd_policy;
        const update_policy_t *t = zext(view_find_zone_config(cfg.views, "dot.test"))->upd_policy, *s = zext(view_find_zone_config(cfg.views, "self.test"))->upd_policy;
        CHECK(g && update_policy_allows(g, "k1", "www.g.test.", 1) && update_policy_allows(g, "a.b.c.", "www.g.test.", 1) && !update_policy_allows(g, "k1", "www.g.test.", 16));
        CHECK(g && !update_policy_allows(g, NULL, "www.g.test.", 1) && !update_policy_allows(g, ".", "www.g.test.", 1));      /* (the root is not below itself) */
        CHECK(d && !update_policy_allows(d, "k1", "keep.d.test.", 1) && update_policy_allows(d, "k1", "www.d.test.", 1) && !update_policy_allows(d, "k2", "www.d.test.", 1));
        CHECK(t && !update_policy_allows(t, "k1", "keep.dot.test.", 16) && update_policy_allows(t, "k1", "x.dot.test.", 16) && update_policy_allows(t, "k1.x", "dot.test.", 28));
        CHECK(s && update_policy_allows(s, "h.self.test.", "h.self.test.", 1) && !update_policy_allows(s, "h.self.test.", "i.self.test.", 1));
        CHECK(s && update_policy_allows(s, "h.self.test.", "a.h.self.test.", 28) && update_policy_allows(s, "h.self.test.", "a.h.self.test.", 16) && !update_policy_allows(s, "h.self.test.", "h.self.test.", 16));
        free_server_config_fields(&cfg);
    }
    /* (a label that only begins with a star is none) */
    if (ok_with("a star in a label", "zone \"g.test\" { type master; file \"u\"; update-policy { grant *x zonesub A; grant x.* zonesub A; }; };", "", &cfg)) {
        const update_policy_t *g = zext(first_zone(&cfg))->upd_policy;
        CHECK(g && !update_policy_allows(g, "k1", "www.g.test.", 1) && !update_policy_allows(g, "x.k1", "www.g.test.", 1) && update_policy_allows(g, "*x", "www.g.test.", 1));
        free_server_config_fields(&cfg);
    }
    /* a grant for a wildcard trusts every key below it: none of them may have the secret of the sample; a deny trusts nobody */
#define PLACEHOLDER_KEY "key \"a.b\" { algorithm hmac-sha256; secret \"" KARIDNS_SAMPLE_SECRET_PLACEHOLDER "\"; };\n"
    expect_an_error("grant * and the sample's secret", PLACEHOLDER_KEY "zone \"z.test\" { type master; file \"z\"; update-policy { grant * zonesub A; }; };", "key 'a.b' is used here but its secret is still the sample");
    expect_an_error("grant *.b and the sample's secret", PLACEHOLDER_KEY "zone \"z.test\" { type master; file \"z\"; update-policy { grant *.b zonesub A; }; };", "key 'a.b' is used here");
    /* ... if it can change something in the zone with that: not by the names of the key itself when the zone has none of them, and not behind a deny for the whole zone and every type */
    static const struct { const char *key, *zone, *policy; bool bad; } reach[] = {
      { "a.b", "z.test", "grant * self * A;", false }, { "a.b", "z.test", "grant * selfsub * A;", false }, { "a.b", "z.test", "grant * selfwild * A;", false },
      { "h.z.test", "z.test", "grant * self * A;", true }, { "H.Z.Test.", "z.test", "grant * self * A;", true }, { "z.test", "z.test", "grant * self * A;", true },
      { "h.z.test", "z.test", "grant * selfsub * A;", true }, { "h.z.test", "z.test", "grant * selfwild * A;", true }, { "xz.test", "z.test", "grant * selfsub * A;", false },
      { "test", "z.test", "grant * self * A;", false }, { "test", "z.test", "grant * selfsub * A;", true }, { "test", "z.test", "grant * selfwild * A;", true },      /* (a key above the zone) */
      { "est", "z.test", "grant * selfsub * A;", false }, { "h.z.test", "z.test", "grant *.other self * A;", false },
      { "a.b", "z.test", "deny a.b zonesub ANY; grant * zonesub A;", false }, { "a.b", "z.test", "deny * zonesub ANY; grant * zonesub A;", false },
      { "a.b", "z.test", "deny *.b zonesub ANY; grant * zonesub ANY;", false }, { "a.b", "z.test", "deny *.c zonesub ANY; grant * zonesub A;", true },
      { "a.b", "z.test", "grant * zonesub A; deny * zonesub ANY;", true }, { "a.b", "z.test", "deny a.b zonesub A; grant * zonesub A;", true },
      { "a.b", "z.test", "deny a.b zonesub; grant * zonesub;", true }, { "a.b", "z.test", "deny a.b zonesub A ANY; grant * zonesub A;", false },
      { "a.b", "z.test", "deny a.b subdomain test ANY; grant * zonesub A;", false }, { "a.b", "z.test", "deny a.b subdomain x.z.test ANY; grant * zonesub A;", true },
      { "a.b", "z.test", "deny a.b name z.test ANY; grant * zonesub A;", true }, { "a.b", "z.test", "deny a.b wildcard *.z.test ANY; grant * zonesub A;", true },
      { "a.b", "z.test", "deny a.b wildcard *.test ANY; grant * zonesub A;", false }, { "a.b", "z.test", "deny a.b wildcard * ANY; grant * zonesub A;", false },
      { "a.b", "z.test", "deny a.b self * ANY; grant * zonesub A;", true }, { "a.b", "z.test", "deny a.b selfsub * ANY; grant * zonesub A;", true },
      { "test", "z.test", "deny * selfsub * ANY; grant * zonesub A;", false }, { "test", "z.test", "deny * selfwild * ANY; grant * zonesub A;", false },
      { "z.test", "z.test", "deny * selfsub * ANY; grant * zonesub A;", false }, { "z.test", "z.test", "deny * selfwild * ANY; grant * zonesub A;", true },
      { "a.b", "z.test", "deny a.b zonesub A;", false }, { "a.b", "z.test", "deny * zonesub A; grant *.c zonesub A;", false },
      { "a.b", "z.test", "deny a.b zonesub ANY; grant a.b zonesub A;", true },      /* (named to be used) */
      { "a.b", "z.test", "deny a.b zonesub ANY; grant * zonesub A; grant *.b name x.z.test A;", false },
    };
    for (size_t i = 0; i < sizeof(reach) / sizeof(reach[0]); i++) {
        char txt[1024], what[300];
        snprintf(what, sizeof(what), "key %s: %s", reach[i].key, reach[i].policy);
        snprintf(txt, sizeof(txt), "key \"%s\" { algorithm hmac-sha256; secret \"" KARIDNS_SAMPLE_SECRET_PLACEHOLDER "\"; };\nzone \"%s\" { type master; file \"z\"; update-policy { %s }; };", reach[i].key, reach[i].zone, reach[i].policy);
        if (reach[i].bad) expect_an_error(what, txt, "is used here but its secret is still the sample");
        else if (ok_with(what, txt, "placeholder", &cfg)) {      /* (the warning for a key with this secret) */
            /* and it is so: the key may change nothing */
            const update_policy_t *const p = zext(first_zone(&cfg))->upd_policy;
            const char *const names[] = { "z.test.", "x.z.test.", "a.x.z.test.", "h.z.test.", "a.h.z.test.", "*.z.test.", "b.z.test." };
            static const uint16_t types[] = { 1, 2, 5, 6, 16, 28, 46, 65 };
            int may = 0;
            for (size_t n = 0; n < sizeof(names) / sizeof(names[0]); n++)
                for (size_t t = 0; t < sizeof(types) / sizeof(types[0]); t++) may += update_policy_allows(p, reach[i].key, names[n], types[t]);
            CHECK_MSG(may == 0, "%s: %d changes are allowed", what, may);
            free_server_config_fields(&cfg);
        }
    }
    /* A zone shared with in-view: a request through that view is signed with the keys of that view, also with one that has the name of a key of the owner's view.  v1: its keys, what is in its zone, what else is in
     * it; v2: its keys, what its in-view zone and it have besides */
#define SAMPLE_K(n) "key \"" n "\" { algorithm hmac-sha256; secret \"" KARIDNS_SAMPLE_SECRET_PLACEHOLDER "\"; }; "
#define GOOD_K(n) "key \"" n "\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; }; "
    static const struct { const char *keys1, *zone1, *more1, *keys2, *zone2, *more2, *want; } shared[] = {
      { "", "update-policy { grant * zonesub A; };", "", SAMPLE_K("p"), "", "", "zone 'z.test.' in view 'v2' update-policy: key 'p'" },
      { GOOD_K("k"), "update-policy { grant k zonesub A; };", "", SAMPLE_K("k"), "", "", "zone 'z.test.' in view 'v2' update-policy: key 'k'" },
      { GOOD_K("k"), "allow-update { key k; };", "", SAMPLE_K("k"), "", "", "zone 'z.test.' in view 'v2' allow-update: key 'k'" },
      { GOOD_K("k"), "allow-transfer { 192.0.2.1; key k; };", "", SAMPLE_K("K."), "", "", "zone 'z.test.' in view 'v2' allow-transfer: key 'K.'" },
      { GOOD_K("k"), "allow-notify { key k; };", "", SAMPLE_K("k"), "", "", "in view 'v2' allow-notify" },
      { GOOD_K("k"), "allow-query { key k; };", "", SAMPLE_K("k"), "", "", "in view 'v2' allow-query" },
      { GOOD_K("k"), "tsig-key \"k\";", "", SAMPLE_K("k"), "", "", "in view 'v2' tsig-key" },
      { GOOD_K("k"), "", "allow-update { key k; }; ", SAMPLE_K("k"), "", "", "in view 'v2' allow-update" },      /* (the owner's view: its lists hold, unless in-view-settings says view) */
      /* all of them with a good key, or with one that these rights are not for */
      { "", "update-policy { grant * zonesub A; };", "", GOOD_K("p"), "", "", NULL },
      { GOOD_K("k"), "update-policy { grant k zonesub A; }; tsig-key \"k\"; allow-transfer { key k; };", "", GOOD_K("k"), "", "", NULL },
      { GOOD_K("k"), "update-policy { grant k zonesub A; }; tsig-key \"k\"; allow-transfer { key k; };", "", SAMPLE_K("other"), "", "", NULL },
      { "", "update-policy { grant * self * A; };", "", SAMPLE_K("p"), "", "", NULL },
      { "", "update-policy { deny p zonesub ANY; grant * zonesub A; };", "", SAMPLE_K("p"), "", "", NULL },
      { GOOD_K("k"), "allow-update { key k; };", "", SAMPLE_K("k"), "allow-update { none; }; ", "in-view-settings view; ", NULL },      /* (the list of the in-view zone holds) */
      { GOOD_K("k"), "", "allow-update { key k; }; ", SAMPLE_K("k"), "", "in-view-settings view; ", NULL },                          /* (that of v1 does not) */
    };
    for (size_t i = 0; i < sizeof(shared) / sizeof(shared[0]); i++) {
        char txt[2048], what[40];
        snprintf(what, sizeof(what), "in-view and the sample's secret, %zu", i);
        snprintf(txt, sizeof(txt), "view \"v1\" { match-clients { 127.0.0.1; }; %s%szone \"z.test\" { type master; file \"z\"; %s }; };\nview \"v2\" { %s%szone \"z.test\" { in-view \"v1\"; %s}; };", shared[i].keys1,
                 shared[i].more1, shared[i].zone1, shared[i].keys2, shared[i].more2, shared[i].zone2);
        if (shared[i].want) expect_an_error(what, txt, shared[i].want);
        else if (ok_with(what, txt, "", &cfg)) free_server_config_fields(&cfg);
    }
    /* (a third view is looked at as well, and a view that does not share the zone is not) */
    expect_an_error("in-view, the third view", "view \"v1\" { match-clients { 127.0.0.1; }; zone \"z.test\" { type master; file \"z\"; update-policy { grant * zonesub A; }; }; };\nview \"v2\" { match-clients { 127.0.0.2; }; " GOOD_K("p")
                    "zone \"z.test\" { in-view \"v1\"; }; };\nview \"v3\" { " SAMPLE_K("p") "zone \"z.test\" { in-view \"v1\"; }; };", "zone 'z.test.' in view 'v3' update-policy");
    if (ok_with("a view without the zone", "view \"v1\" { match-clients { 127.0.0.1; }; zone \"z.test\" { type master; file \"z\"; update-policy { grant * zonesub A; }; }; };\nview \"v2\" { " SAMPLE_K("p") "zone \"y.test\" { type master; file \"y\"; }; };", "", &cfg))
        free_server_config_fields(&cfg);
    /* an empty policy refuses everything; a zone without one has none */
    if (ok_with("empty", "zone \"up.test\" { type master; file \"u\"; update-policy { }; };\nzone \"none.test\" { type master; file \"n\"; };", "", &cfg)) {
        const update_policy_t *p = zext(view_find_zone_config(cfg.views, "up.test"))->upd_policy;
        CHECK(p && p->count == 0 && !update_policy_allows(p, "k", "a.up.test.", 1));
        CHECK(zext(view_find_zone_config(cfg.views, "none.test"))->upd_policy == NULL);
        free_server_config_fields(&cfg);
    }
    /* what KariDNS cannot evaluate: a deny is an error (it would allow what the file forbids), BIND's local needs its session key, a count limit is not enforced */
    expect_an_error("deny tcp-self", "zone \"z.test\" { type master; file \"z\"; update-policy { deny k tcp-self x A; }; };", "update-policy: deny tcp-self cannot be evaluated");
    expect_an_error("local", "zone \"z.test\" { type master; file \"z\"; update-policy local; };", "update-policy local is not supported");
    expect_an_error("count", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k zonesub A(3); }; };", "the count limit of 'A(3)' is not supported");
    expect_an_error("allow-update", "zone \"z.test\" { type master; file \"z\"; allow-update { any; }; update-policy { grant k zonesub ANY; }; };",
                    "zone 'z.test.': 'allow-update' is ignored when 'update-policy' is present");
    expect_an_error("allow-update first", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k zonesub ANY; }; allow-update { key k; }; };", "'allow-update' is ignored when");
    expect_an_error("mode", "zone \"z.test\" { type master; file \"z\"; update-policy { allow k zonesub ANY; }; };", "expected grant or deny, found 'allow'");
    expect_an_error("match type", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k everything x A; }; };", "'everything' is not a match type");
    expect_an_error("record type", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k zonesub NOSUCH; }; };", "'NOSUCH' is not a record type");
    expect_an_error("wildcard name", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k wildcard w.z.test. A; }; };", "a wildcard rule needs a name of the form *.suffix");
    expect_an_error("too many types", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k zonesub A AAAA TXT MX NS SRV PTR CNAME DS TLSA CAA SSHFP NAPTR LOC HINFO RP SPF; }; };",
                    "more than 16 types in one rule");
    {
        char big[4096];
        size_t n = (size_t)snprintf(big, sizeof(big), "zone \"z.test\" { type master; file \"z\"; update-policy {\n");
        for (int i = 0; i < 65; i++) n += (size_t)snprintf(big + n, sizeof(big) - n, "grant k zonesub A;\n");
        snprintf(big + n, sizeof(big) - n, "}; };");
        expect_an_error("too many rules", big, "more than 64 rules");
    }
    expect_an_error("no brace", "zone \"z.test\" { type master; file \"z\"; update-policy grant; };", "");
    expect_an_error("truncated", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k self", "");
    expect_an_error("no semicolon", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k zonesub A } };", "");
    expect_an_error("after rules", "zone \"z.test\" { type master; file \"z\"; update-policy { grant k zonesub A; } };", "");
    {
        char longname[400];
        memset(longname, 'a', 300);
        longname[300] = 0;
        char txt[1200];
        snprintf(txt, sizeof(txt), "zone \"z.test\" { type master; file \"z\"; update-policy { grant %s zonesub A; }; };", longname);
        expect_an_error("identity too long", txt, "the identity is too long");
        snprintf(txt, sizeof(txt), "zone \"z.test\" { type master; file \"z\"; update-policy { grant k name %s A; }; };", longname);
        expect_an_error("name too long", txt, "the name is too long");
    }
    /* the copy of a zone's configuration made for settings received from a primary keeps the policy (zone_ext_clone) */
    if (ok_with("clone", "zone \"c.test\" { type master; file \"c\"; update-policy { grant k zonesub A; }; };", "", &cfg)) {
        char note[200];
        zone_config_t *base = first_zone(&cfg) ? view_find_zone_config(cfg.views, "c.test") : NULL;
        zone_config_t *copy = base ? zone_config_with_received("c.test.", base, NULL, &cfg, note, sizeof(note)) : NULL;
        CHECK(copy && zext(copy)->upd_policy && zext(copy)->upd_policy != zext(base)->upd_policy && zext(copy)->upd_policy->count == 1);
        if (copy) free_zone_config(copy);
        free_server_config_fields(&cfg);
    }
}

/* ---- BIND compatibility, batch 8: zone { in-view }, in-view-settings, minimal-responses in view { }, the >100 warning ----
 * lib/isccfg/check.c check_zoneconf() (the target must exist in a view defined earlier; only in-view, forward and forwarders may be written with it),
 * bin/named/server.c configure_zone() (the zone object of the other view is added to this view), lib/ns/query.c (client->view->minimalresponses). */
#define IV_OWN "view \"a\" { match-clients { 127.0.0.2; }; zone \"x.test\" { type primary; file \"x.db\"; }; };\n"
#define IV_B(body) "view \"b\" { match-clients { any; }; zone \"x.test\" { " body " }; };"
static void test_in_view(void) {
    server_config_t cfg;
    char msg[4096];
    /* the plain case: b shares the primary zone of a */
    if (ok_with("in-view", IV_OWN IV_B("in-view \"a\";"), "", &cfg)) {
        const view_config_t *a = config_find_view(&cfg, "a"), *b = config_find_view(&cfg, "b");
        CHECK(a && b && cfg.any_in_view);
        CHECK(b && !b->zones && b->in_view_zones && !b->in_view_zones->next);                  /* the stub is not in the list of zone { } blocks */
        CHECK(b && view_find_zone_config(b, "x.test") == NULL);                                 /* ... nor found as one ... */
        zone_config_t *s = b ? view_find_in_view(b, "x.test.") : NULL;                          /* ... but found as a stub (a trailing dot is the same name) */
        CHECK(s && s->type == NULL && zext(s)->iv && strcmp(zext(s)->iv->view, "a") == 0);
        CHECK(s && zext(s)->iv->target == view_find_zone_config(a, "x.test"));
        CHECK(s && config_in_view_mode(&cfg, b, zext(s)->iv) == IVS_OWNER);                     /* the default is BIND's behaviour */
        char sh[64];
        CHECK(config_in_view_sharers(&cfg, "a", "x.test.", sh, sizeof(sh)) == 1 && strcmp(sh, "b") == 0);
        CHECK(config_in_view_sharers(&cfg, "b", "x.test.", sh, sizeof(sh)) == 0 && sh[0] == '\0');
        CHECK(config_in_view_sharers(&cfg, "a", "y.test.", sh, sizeof(sh)) == 0);
        free_server_config_fields(&cfg);
    }
    /* a secondary zone can be shared; several views can share the zone; forward / forwarders are allowed next to in-view */
    if (ok_with("secondary, three views, forwarders",
                "view \"a\" { match-clients { 127.0.0.2; }; zone \"x.test\" { type secondary; primaries { 192.0.2.1; }; }; };\n"
                "view \"b\" { match-clients { 127.0.0.3; }; zone \"x.test\" { in-view \"a\"; forward only; forwarders { 192.0.2.53; }; }; };\n"
                "view \"c\" { match-clients { any; }; zone \"x.test\" { in-view \"A\"; }; };", "", &cfg)) {
        char sh[64];
        CHECK(config_in_view_sharers(&cfg, "a", "x.test", sh, sizeof(sh)) == 2 && strcmp(sh, "b, c") == 0);
        free_server_config_fields(&cfg);
    }
    /* the sharers list ends with "..." when it does not fit */
    if (ok_with("sharers truncated",
                IV_OWN "view \"bbbbbbbbbb\" { match-clients { any; }; zone \"x.test\" { in-view \"a\"; }; };"
                "view \"cccccccccc\" { match-clients { any; }; zone \"x.test\" { in-view \"a\"; }; };", "", &cfg)) {
        char sh[16];
        CHECK(config_in_view_sharers(&cfg, "a", "x.test", sh, sizeof(sh)) == 2 && strlen(sh) < sizeof(sh) && strcmp(sh + strlen(sh) - 3, "...") == 0);
        CHECK(config_in_view_sharers(&cfg, "a", "x.test", NULL, 0) == 2);
        free_server_config_fields(&cfg);
    }

    /* the BIND errors, with the text of lib/isccfg/check.c */
    expect_an_error("no such view", "view \"b\" { match-clients { any; }; zone \"x.test\" { in-view \"nope\"; }; };",
                    "line 1|zone 'x.test.'|'in-view' zone 'x.test.' does not exist in view 'nope', or view 'nope' is not yet defined");
    expect_an_error("no such zone", IV_OWN "view \"b\" { match-clients { any; }; zone \"y.test\" { in-view \"a\"; }; };",
                    "'in-view' zone 'y.test.' does not exist in view 'a', or view 'a' is not yet defined");
    /* a catalog zone cannot be shared, however it was made one: catalog-zone yes; (always refused) and the catalog-zones { zone } lists of options and
     * view (they were applied after this check, so the target was not a catalog zone yet) */
    expect_an_error("in-view of a catalog zone (catalog-zone yes)", "view \"a\" { match-clients { 127.0.0.2; }; zone \"x.test\" { type primary; file \"x.db\"; catalog-zone yes; }; };\n"
                    IV_B("in-view \"a\";"), "is not a primary or secondary zone");
    expect_an_error("in-view of a catalog zone (options catalog-zones)", "options { catalog-zones { zone \"x.test\"; }; };\n" IV_OWN IV_B("in-view \"a\";"),
                    "is not a primary or secondary zone");
    expect_an_error("in-view of a catalog zone (view catalog-zones)",
                    "view \"a\" { match-clients { 127.0.0.2; }; catalog-zones { zone \"x.test\"; }; zone \"x.test\" { type primary; file \"x.db\"; }; };\n"
                    IV_B("in-view \"a\";"), "is not a primary or secondary zone");
    expect_an_error("target view defined later", IV_B("in-view \"a\";") "\n" IV_OWN,
                    "'in-view' zone 'x.test.' does not exist in view 'a', or view 'a' is not yet defined");
    expect_an_error("target is the view itself",
                    "view \"a\" { match-clients { any; }; zone \"x.test\" { type primary; file \"x.db\"; }; zone \"y.test\" { in-view \"a\"; }; };",
                    "does not exist in view 'a', or view 'a' is not yet defined");
    expect_an_error("outside every view", "zone \"x.test\" { in-view \"a\"; };", "'in-view' zone 'x.test.' does not exist in view 'a'");
    expect_an_error("type with in-view", IV_OWN IV_B("type primary; in-view \"a\";"),
                    "zone 'x.test.': 'in-view' used with incompatible zone options");
    expect_an_error("skipped type after in-view", IV_OWN IV_B("in-view \"a\"; type hint;"),
                    "zone 'x.test.': 'in-view' used with incompatible zone options");
    expect_an_error("file with in-view", IV_OWN IV_B("in-view \"a\"; file \"x.db\";"),
                    "zone 'x.test.': 'in-view' used with incompatible zone options");
    expect_an_error("also-notify with in-view", IV_OWN IV_B("in-view \"a\"; also-notify { 192.0.2.9; };"),
                    "'in-view' used with incompatible zone options");
    expect_an_error("in-view twice in one view", IV_OWN "view \"b\" { match-clients { any; }; zone \"x.test\" { in-view \"a\"; }; zone \"x.test\" { in-view \"a\"; }; };",
                    "Duplicate zone 'x.test.' defined in view 'b'");
    expect_an_error("zone, then in-view of one name in a view",
                    IV_OWN "view \"b\" { match-clients { any; }; zone \"x.test\" { type primary; file \"y.db\"; }; zone \"x.test\" { in-view \"a\"; }; };",
                    "Duplicate zone 'x.test.' defined in view 'b'");
    expect_an_error("in-view, then zone of one name in a view",
                    IV_OWN "view \"b\" { match-clients { any; }; zone \"x.test\" { in-view \"a\"; }; zone \"x.test\" { type primary; file \"y.db\"; }; };",
                    "Duplicate zone 'x.test.' defined in view 'b'");
    expect_an_error("in-view needs a name", IV_OWN IV_B("in-view;"), "");
    expect_an_error("in-view needs a semicolon", IV_OWN IV_B("in-view \"a\""), "");
    /* what cannot be shared in phase 1 */
    expect_an_error("program zone",
                    "options { allow-program-zones yes; };\nview \"a\" { match-clients { 127.0.0.2; }; zone \"x.test\" { type program; program \"/bin/true\"; }; };\n"
                    IV_B("in-view \"a\";"), "is not a primary or secondary zone");
    expect_an_error("forward zone",
                    "view \"a\" { match-clients { 127.0.0.2; }; zone \"x.test\" { type forward; forwarders { 192.0.2.53; }; }; };\n" IV_B("in-view \"a\";"),
                    "is not a primary or secondary zone");
    expect_an_error("catalog zone",
                    "view \"a\" { match-clients { 127.0.0.2; }; zone \"x.test\" { type primary; file \"x.db\"; catalog-zone yes; }; };\n" IV_B("in-view \"a\";"),
                    "is not a primary or secondary zone");
    expect_an_error("a skipped zone type is not a target",
                    "view \"a\" { match-clients { 127.0.0.2; }; zone \"x.test\" { type hint; file \"h\"; }; };\n" IV_B("in-view \"a\";"),
                    "does not exist in view 'a'");

    /* D1a phase 2 (design 9): a name that is no zone { } of the owner is accepted when the owner can hold zones from the database or a catalog zone's members: it is found in
     * the owner's directory at run time (zone_inview_t.db_target, target stays NULL) */
    #define IV_DB "options { database { driver sqlite3; database-file \"/x.db\"; }; };\n"
    if (ok_with("in-view of a zone of the database", IV_DB "view \"a\" { match-clients { 127.0.0.2; }; };\n" IV_B("in-view \"a\";"), "", &cfg)) {
        const view_config_t *b = config_find_view(&cfg, "b");
        const zone_inview_t *iv = (b && b->in_view_zones) ? zext(b->in_view_zones)->iv : NULL;
        CHECK_MSG(iv && iv->db_target && iv->target == NULL && cfg.any_in_view && strcmp(iv->view, "a") == 0, "the stub of a zone of the database");
        free_server_config_fields(&cfg);
    }
    if (ok_with("in-view of a zone of the database of a view's own file", IV_DB "view \"a\" { match-clients { 127.0.0.2; }; database-file \"/y.db\"; };\n" IV_B("in-view \"a\";"), "", &cfg)) {
        const view_config_t *b = config_find_view(&cfg, "b");
        CHECK_MSG(b && b->in_view_zones && zext(b->in_view_zones)->iv->db_target, "the stub of a zone of the view's own database");
        free_server_config_fields(&cfg);
    }
    if (ok_with("in-view of a member of a catalog zone", "view \"a\" { match-clients { 127.0.0.2; }; zone \"cat.test\" { type primary; file \"c.db\"; catalog-zone yes; }; };\n" IV_B("in-view \"a\";"), "", &cfg)) {
        const view_config_t *b = config_find_view(&cfg, "b");
        CHECK_MSG(b && b->in_view_zones && zext(b->in_view_zones)->iv->db_target, "the stub of a catalog member");
        free_server_config_fields(&cfg);
    }
    if (ok_with("a zone { } of the owner is still the target", IV_DB IV_OWN IV_B("in-view \"a\";"), "", &cfg)) {
        const view_config_t *b = config_find_view(&cfg, "b");
        const zone_inview_t *iv = (b && b->in_view_zones) ? zext(b->in_view_zones)->iv : NULL;
        CHECK_MSG(iv && !iv->db_target && iv->target != NULL, "a zone { } block wins over the database");
        free_server_config_fields(&cfg);
    }
    expect_an_error("the owner takes no database", IV_DB "view \"a\" { match-clients { 127.0.0.2; }; database none; };\n" IV_B("in-view \"a\";"),
                    "does not exist in view 'a'");
    expect_an_error("the owner has neither a database nor a catalog zone", "view \"a\" { match-clients { 127.0.0.2; }; };\n" IV_B("in-view \"a\";"),
                    "does not exist in view 'a'");
    expect_an_error("a database does not make a view defined later a target", IV_DB IV_B("in-view \"c\";") "\nview \"c\" { match-clients { 127.0.0.4; }; };",
                    "does not exist in view 'c'");
    #undef IV_DB

    /* in-view-settings: values and places */
    static const struct { const char *text; int mode; } ivs[] = { { "owner", IVS_OWNER }, { "view", IVS_VIEW }, { "VIEW", IVS_VIEW }, { "Owner", IVS_OWNER } };
    for (size_t i = 0; i < sizeof(ivs) / sizeof(ivs[0]); i++) {
        char txt[512];
        snprintf(txt, sizeof(txt), "options { in-view-settings %s; };\n" IV_OWN IV_B("in-view \"a\";"), ivs[i].text);
        if (ok_with(ivs[i].text, txt, "", &cfg)) {
            const view_config_t *b = config_find_view(&cfg, "b");
            CHECK_MSG(cfg.in_view_settings == ivs[i].mode && b && config_in_view_mode(&cfg, b, zext(b->in_view_zones)->iv) == ivs[i].mode,
                      "options in-view-settings %s", ivs[i].text);
            free_server_config_fields(&cfg);
        }
    }
    /* the zone's value wins over the view's, which wins over options' */
    if (ok_with("in-view-settings levels",
                "options { in-view-settings view; };\n" IV_OWN
                "view \"b\" { match-clients { 127.0.0.3; }; in-view-settings owner; zone \"x.test\" { in-view \"a\"; }; };\n"
                "view \"c\" { match-clients { 127.0.0.4; }; in-view-settings owner; zone \"x.test\" { in-view \"a\"; in-view-settings view; }; };\n"
                "view \"d\" { match-clients { any; }; zone \"x.test\" { in-view \"a\"; }; };", "", &cfg)) {
        CHECK(config_in_view_mode(&cfg, config_find_view(&cfg, "b"), zext(config_find_view(&cfg, "b")->in_view_zones)->iv) == IVS_OWNER);
        CHECK(config_in_view_mode(&cfg, config_find_view(&cfg, "c"), zext(config_find_view(&cfg, "c")->in_view_zones)->iv) == IVS_VIEW);
        CHECK(config_in_view_mode(&cfg, config_find_view(&cfg, "d"), zext(config_find_view(&cfg, "d")->in_view_zones)->iv) == IVS_VIEW);
        free_server_config_fields(&cfg);
    }
    expect_an_error("in-view-settings value (options)", "options { in-view-settings both; };", "line 1|options|in-view-settings: invalid value 'both'|owner or view");
    expect_an_error("in-view-settings value (view)", "view \"v\" { match-clients { any; }; in-view-settings x; };", "view 'v'|in-view-settings: invalid value 'x'");
    expect_an_error("in-view-settings value (zone)", IV_OWN IV_B("in-view \"a\"; in-view-settings x;"), "invalid in-view-settings value 'x'|owner or view");
    expect_an_error("in-view-settings semicolon", "options { in-view-settings view };", "");
    expect_an_error("in-view-settings without in-view", "zone \"x.test\" { type primary; file \"x\"; in-view-settings view; };",
                    "'in-view-settings' is only valid in a zone with 'in-view'");
    if (ok_with("in-view-settings alone in options and view", "options { in-view-settings view; };\nview \"v\" { match-clients { any; }; in-view-settings owner; };", "", &cfg))
        free_server_config_fields(&cfg);

    /* owner: the ACLs are refused in an in-view zone (BIND's error); view: they are accepted, and are the stub's own */
    static const char *const acls[] = { "allow-query { 127.0.0.3; };", "allow-query-on { any; };", "allow-transfer { 127.0.0.3; };", "allow-update { 127.0.0.3; };",
                                        "allow-notify { 127.0.0.3; };" };
    for (size_t i = 0; i < sizeof(acls) / sizeof(acls[0]); i++) {
        char txt[640];
        snprintf(txt, sizeof(txt), IV_OWN IV_B("in-view \"a\"; %s"), acls[i]);
        expect_an_error(acls[i], txt, "zone 'x.test.'|'in-view' used with incompatible zone options|in-view-settings view");
        snprintf(txt, sizeof(txt), IV_OWN IV_B("in-view \"a\"; in-view-settings view; %s"), acls[i]);
        if (ok_with(acls[i], txt, "", &cfg)) {
            const view_config_t *b = config_find_view(&cfg, "b");
            const zone_config_t *s = b ? b->in_view_zones : NULL;
            CHECK_MSG(s && (zext(s)->acl.query || zext(s)->acl.query_on || zext(s)->acl.transfer || zext(s)->acl.update || zext(s)->acl.notify), "%s", acls[i]);
            free_server_config_fields(&cfg);
        }
        snprintf(txt, sizeof(txt), "options { in-view-settings view; };\n" IV_OWN IV_B("in-view \"a\"; %s"), acls[i]);
        if (ok_with(acls[i], txt, "", &cfg)) free_server_config_fields(&cfg);
        snprintf(txt, sizeof(txt), IV_OWN "view \"b\" { match-clients { any; }; in-view-settings view; zone \"x.test\" { in-view \"a\"; %s }; };", acls[i]);
        if (ok_with(acls[i], txt, "", &cfg)) free_server_config_fields(&cfg);
        /* the zone's own `owner` wins over the options' `view` */
        snprintf(txt, sizeof(txt), "options { in-view-settings view; };\n" IV_OWN IV_B("in-view \"a\"; in-view-settings owner; %s"), acls[i]);
        expect_an_error("owner in the zone", txt, "'in-view' used with incompatible zone options");
    }
    /* named ACLs and keys in the stub's lists are resolved like those of any zone; a query ACL of the stub turns the query path's ACL check on */
    if (ok_with("stub ACL names and keys",
                "key \"k1\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };\nacl \"friends\" { 127.0.0.3; };\n" IV_OWN
                "view \"b\" { match-clients { any; }; in-view-settings view; zone \"x.test\" { in-view \"a\"; allow-query { friends; }; allow-transfer { key \"k1\"; }; }; };",
                "", &cfg)) {
        const view_config_t *b = config_find_view(&cfg, "b");
        const zone_config_t *s = b ? b->in_view_zones : NULL;
        CHECK(cfg.acl_query_active && s && zext(s)->acl.query && zext(s)->acl.transfer);
        free_server_config_fields(&cfg);
    }
    expect_an_error("stub ACL with an undefined name",
                    IV_OWN "view \"b\" { match-clients { any; }; in-view-settings view; zone \"x.test\" { in-view \"a\"; allow-query { nobody; }; }; };",
                    "zone 'x.test.' allow-query");

    /* the ACL chain (dns_tsig_acl.c): stub, zone, view, options in view mode; zone, owner view, options in owner mode */
    {
        const char *txt =
            "options { allow-query { 127.0.0.9; }; allow-transfer { 127.0.0.9; }; };\n"
            "view \"a\" { match-clients { 127.0.0.2; }; allow-query { 127.0.0.10; }; allow-transfer { 127.0.0.10; };\n"
            "  zone \"x.test\" { type primary; file \"x.db\"; allow-update { 127.0.0.11; }; }; };\n"
            "view \"b\" { match-clients { 127.0.0.3; }; allow-query { 127.0.0.12; }; allow-transfer { 127.0.0.12; }; allow-notify { 127.0.0.12; };\n"
            "  zone \"x.test\" { in-view \"a\"; }; };\n"
            "view \"c\" { match-clients { 127.0.0.4; }; allow-query { 127.0.0.13; }; allow-transfer { 127.0.0.13; }; in-view-settings view;\n"
            "  zone \"x.test\" { in-view \"a\"; allow-query { 127.0.0.14; }; }; };\n";
        if (ok_with("chain config", txt, "", &cfg)) {
            const zone_config_t *own = view_find_zone_config(config_find_view(&cfg, "a"), "x.test");
            const aml_t *l;
            /* through the owner view: zone (update), then the view a, then options */
            l = config_acl_for(&cfg, own, "a", AML_ACL_QUERY);
            CHECK(l && l == config_find_view(&cfg, "a")->acl.query);
            l = config_acl_for(&cfg, own, "a", AML_ACL_UPDATE);
            CHECK(l && l == zext(own)->acl.update);
            /* through b, owner mode: the owner view's lists, not b's */
            l = config_acl_for(&cfg, own, "b", AML_ACL_QUERY);
            CHECK(l && l == config_find_view(&cfg, "a")->acl.query);
            l = config_acl_for(&cfg, own, "b", AML_ACL_TRANSFER);
            CHECK(l && l == config_find_view(&cfg, "a")->acl.transfer);
            l = config_acl_for(&cfg, own, "b", AML_ACL_UPDATE);
            CHECK(l && l == zext(own)->acl.update);
            l = config_acl_for(&cfg, own, "b", AML_ACL_NOTIFY);              /* b's allow-notify is not the owner's: a and options have none */
            CHECK(l == NULL);
            /* through c, view mode: the stub's own allow-query, else the owner zone's, else c's, else options' */
            l = config_acl_for(&cfg, own, "c", AML_ACL_QUERY);
            CHECK(l && l == zext(config_find_view(&cfg, "c")->in_view_zones)->acl.query);
            l = config_acl_for(&cfg, own, "c", AML_ACL_UPDATE);              /* c writes none: the owner zone's */
            CHECK(l && l == zext(own)->acl.update);
            l = config_acl_for(&cfg, own, "c", AML_ACL_TRANSFER);            /* neither the stub nor the zone: the referencing view's */
            CHECK(l && l == config_find_view(&cfg, "c")->acl.transfer);
            l = config_acl_for(&cfg, own, "c", AML_ACL_NOTIFY);              /* nowhere */
            CHECK(l == NULL);
            /* an unknown view name falls back to the zone and options */
            l = config_acl_for(&cfg, own, "nope", AML_ACL_QUERY);
            CHECK(l && l == cfg.acl.query);
            /* the evaluation functions use the same chain */
            CHECK(query_acl_permits(&cfg, own, "a", "127.0.0.10", NULL, NULL));
            CHECK(query_acl_permits(&cfg, own, "b", "127.0.0.10", NULL, NULL));          /* b -> owner view a's allow-query */
            CHECK(!query_acl_permits(&cfg, own, "b", "127.0.0.12", NULL, NULL));         /* b's own allow-query does not apply in owner mode */
            CHECK(query_acl_permits(&cfg, own, "c", "127.0.0.14", NULL, NULL));          /* c: the stub's allow-query */
            CHECK(!query_acl_permits(&cfg, own, "c", "127.0.0.13", NULL, NULL));         /* c's view allow-query is overridden by the stub's */
            CHECK(xfr_tcp_in_view(&cfg, own, "a", "127.0.0.10", NULL));
            CHECK(xfr_tcp_in_view(&cfg, own, "b", "127.0.0.10", NULL));
            CHECK(!xfr_tcp_in_view(&cfg, own, "b", "127.0.0.12", NULL));
            CHECK(xfr_tcp_in_view(&cfg, own, "c", "127.0.0.13", NULL)); /* c: no stub / zone list, c's view list */
            CHECK(!xfr_tcp_in_view(&cfg, own, "c", "127.0.0.10", NULL));
            CHECK(zone_update_acl_allows_in_view(&cfg, own, "b", "127.0.0.11", NULL));
            CHECK(zone_update_acl_allows_in_view(&cfg, own, "c", "127.0.0.11", NULL));
            CHECK(!zone_notify_acl_allows(&cfg, own, "b", "127.0.0.12", NULL));
            free_server_config_fields(&cfg);
        }
    }
    /* the stub's own transfer / update list decides in view mode, over the owner's flat lists (allow-transfer of the zone as written) */
    if (ok_with("stub transfer over owner flat list",
                "view \"a\" { match-clients { 127.0.0.2; };\n  zone \"x.test\" { type primary; file \"x.db\"; allow-transfer { 127.0.0.20; }; allow-update { 127.0.0.20; }; }; };\n"
                "view \"b\" { match-clients { any; }; in-view-settings view; zone \"x.test\" { in-view \"a\"; allow-transfer { 127.0.0.21; }; allow-update { 127.0.0.21; }; }; };",
                "", &cfg)) {
        const zone_config_t *own = view_find_zone_config(config_find_view(&cfg, "a"), "x.test");
        CHECK(xfr_tcp_in_view(&cfg, own, "a", "127.0.0.20", NULL) && !xfr_tcp_in_view(&cfg, own, "a", "127.0.0.21", NULL));
        CHECK(xfr_tcp_in_view(&cfg, own, "b", "127.0.0.21", NULL) && !xfr_tcp_in_view(&cfg, own, "b", "127.0.0.20", NULL));
        CHECK(zone_update_acl_allows_in_view(&cfg, own, "a", "127.0.0.20", NULL) && !zone_update_acl_allows_in_view(&cfg, own, "a", "127.0.0.21", NULL));
        CHECK(zone_update_acl_allows_in_view(&cfg, own, "b", "127.0.0.21", NULL) && !zone_update_acl_allows_in_view(&cfg, own, "b", "127.0.0.20", NULL));
        free_server_config_fields(&cfg);
    }
    /* owner mode through b: the owner's lists */
    if (ok_with("owner mode keeps the owner's flat lists",
                "view \"a\" { match-clients { 127.0.0.2; };\n  zone \"x.test\" { type primary; file \"x.db\"; allow-transfer { 127.0.0.20; }; }; };\n" IV_B("in-view \"a\";"),
                "", &cfg)) {
        const zone_config_t *own = view_find_zone_config(config_find_view(&cfg, "a"), "x.test");
        CHECK(xfr_tcp_in_view(&cfg, own, "b", "127.0.0.20", NULL) && !xfr_tcp_in_view(&cfg, own, "b", "127.0.0.21", NULL));
        free_server_config_fields(&cfg);
    }

    /* the file:line of the in-view statement is in the target error (karicheck prints the same text) */
    expect_an_error("line of the error", IV_OWN "\n\nview \"b\" { match-clients { any; };\n  zone \"y.test\" { in-view \"a\"; }; };", "line 5|zone 'y.test.'");
    /* a configuration with an in-view stub is freed whole, also when a later statement fails */
    expect_an_error("freed on a later error", IV_OWN "view \"b\" { match-clients { any; }; zone \"x.test\" { in-view \"a\"; }; bogus-option 1; };", "bogus-option");

    /* view { minimal-responses } is a real per-view value (it was ignored with a warning) */
    if (ok_with("view minimal-responses",
                "options { minimal-responses no-auth; };\n"
                "view \"a\" { match-clients { 127.0.0.2; }; minimal-responses yes; };\n"
                "view \"b\" { match-clients { 127.0.0.3; }; minimal-responses no-auth-recursive; };\n"
                "view \"c\" { match-clients { 127.0.0.4; }; minimal-responses no; };\n"
                "view \"d\" { match-clients { any; }; };", "", &cfg)) {
        CHECK(cfg.any_view_minimal);
        CHECK(config_minimal_responses(&cfg, config_find_view(&cfg, "a")) == MINIMAL_YES);
        CHECK(config_minimal_responses(&cfg, config_find_view(&cfg, "b")) == MINIMAL_NO_AUTH_RECURSIVE);
        CHECK(config_minimal_responses(&cfg, config_find_view(&cfg, "c")) == MINIMAL_NO);                  /* an explicit no beats options' */
        CHECK(config_minimal_responses(&cfg, config_find_view(&cfg, "d")) == MINIMAL_NO_AUTH);             /* not written: options' */
        CHECK(config_minimal_responses(&cfg, NULL) == MINIMAL_NO_AUTH);
        free_server_config_fields(&cfg);
    }
    if (ok_with("no view minimal-responses", "options { minimal-responses yes; };\nview \"a\" { match-clients { any; }; };", "", &cfg)) {
        CHECK(!cfg.any_view_minimal);
        CHECK(config_minimal_responses(&cfg, config_find_view(&cfg, "a")) == MINIMAL_YES);
        free_server_config_fields(&cfg);
    }
    expect_an_error("view minimal-responses value", "view \"a\" { match-clients { any; }; minimal-responses maybe; };", "view 'a'|minimal-responses: invalid value 'maybe'");
    expect_an_error("view minimal-responses semicolon", "view \"a\" { match-clients { any; }; minimal-responses yes };", "");

    /* max-records-per-type / max-types-per-name above BIND's default of 100: a warning (the value is applied as written); max-records has none */
    static const char *const lvl[] = {
        "options { %s 101; };", "view \"v\" { match-clients { any; }; %s 101; };", "zone \"x.test\" { type primary; file \"x\"; %s 101; };" };
    static const char *const opts[] = { "max-records-per-type", "max-types-per-name" };
    for (size_t l = 0; l < 3; l++) {
        for (size_t o = 0; o < 2; o++) {
            char txt[256];
            snprintf(txt, sizeof(txt), lvl[l], opts[o]);
            if (ok_with(txt, txt, "line 1|above BIND's default of 100", &cfg)) free_server_config_fields(&cfg);
        }
    }
    {
        int rc = parse_capture("options { max-records-per-type 100; max-types-per-name 100; max-records 5000; };", &cfg, msg, sizeof(msg));
        CHECK(rc == 0 && strstr(msg, "above BIND") == NULL);
        if (rc == 0) free_server_config_fields(&cfg);
        rc = parse_capture("options { max-records-per-type 500; };", &cfg, msg, sizeof(msg));
        CHECK(rc == 0 && strstr(msg, "above BIND's default of 100") != NULL && cfg.zv.max_per_type == 500);
        if (rc == 0) free_server_config_fields(&cfg);
    }
}

/* ------------------------------------------------------------------------ */
/* Review fixes, low batch L1 (config parser) */

/* db_settings_parse() with stderr captured into msg (the settings text of a database zone is hostile input) */
static zone_ext_shared_t *db_parse_capture(const char *text, char *err, size_t errlen, char *msg, size_t msglen) {
    char path[] = "/tmp/an_l1_XXXXXX";
    int tmp = mkstemp(path);
    msg[0] = '\0';
    fflush(stderr);
    int saved = dup(2);
    if (tmp >= 0) dup2(tmp, 2);
    zone_ext_shared_t *sh = db_settings_parse(text, strlen(text), err, errlen);
    fflush(stderr);
    if (saved >= 0) { dup2(saved, 2); close(saved); }
    if (tmp >= 0) {
        ssize_t n = pread(tmp, msg, msglen - 1, 0);
        msg[n > 0 ? n : 0] = '\0';
        close(tmp);
        unlink(path);
    }
    return sh;
}

static void test_low_l1(void) {
    printf("[TEST] review fixes, low batch L1 (config parser)...\n");
    server_config_t cfg;
    char msg[4096], err[200];

    /* S1: an `any` inside a negated list cannot be written in the flat list (it used to be dropped: !{ any; } with 192.0.2.1 gave 192.0.2.1) */
    expect_db_reject("allow-transfer { !{ any; }; 192.0.2.1; };", "allow-transfer");
    if (parse_ok("zone \"a.test\" { type master; file \"f\"; allow-transfer { !{ any; }; 192.0.2.1; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        char out[1024];
        size_t rn = z ? zone_settings_render(&cfg, z, false, out, sizeof(out)) : 0;
        CHECK(rn > 0 && strstr(out, "allow-transfer { none; };\n") != NULL);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"a.test\" { type master; file \"f\"; allow-transfer { !any; 192.0.2.1; }; };", &cfg)) {   /* !any itself is exact: nobody */
        char out[1024];
        const zone_config_t *z = first_zone(&cfg);
        size_t rn = z ? zone_settings_render(&cfg, z, false, out, sizeof(out)) : 0;
        CHECK(rn > 0 && strstr(out, "allow-transfer { none; };\n") != NULL);
        free_server_config_fields(&cfg);
    }

    /* S4: a hostile value in the settings text reaches neither stderr nor the error text */
    {
        static const char *const bad[] = {
            "additional-from-auth HOSTILEVALUE;", "ixfr-history HOSTILEVALUE;", "notify-retry-backoff HOSTILEVALUE;",
            "transfer-acl-match HOSTILEVALUE;", "zone-tcp-mss HOSTILEVALUE;" };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            zone_ext_shared_t *sh = db_parse_capture(bad[i], err, sizeof(err), msg, sizeof(msg));
            CHECK(sh == NULL);
            if (sh) zone_ext_shared_unref(sh);
            CHECK_MSG(strstr(msg, "HOSTILEVALUE") == NULL && strstr(err, "HOSTILEVALUE") == NULL, "%s: value echoed: %s | %s", bad[i], msg, err);
        }
        int rc = parse_capture("options { ixfr-history HOSTILEVALUE; };", &cfg, msg, sizeof(msg));   /* (a configuration file still names the value) */
        CHECK(rc == -1 && strstr(msg, "HOSTILEVALUE") != NULL);
    }

    /* S6: an unterminated comment or string and a token over 4096 bytes are syntax errors */
    expect_an_error("unterminated comment", "options { port 5300; };\n/* zone \"a.test\" { type master; file \"f\"; };\n", "unterminated /* comment");
    expect_an_error("unterminated comment in options", "options { port 5300; /* the rest of the file is lost\n", "unterminated /* comment");
    expect_an_error("unterminated string", "options { version \"abc; };\n", "unterminated quoted string");
    {
        char *big = malloc(5400);
        CHECK(big != NULL);
        if (big) {
            int n = snprintf(big, 64, "acl \"");
            memset(big + n, 'a', 4097); n += 4097;
            snprintf(big + n, 64, "\" { 192.0.2.1; };");
            expect_an_error("quoted token of 4097 bytes", big, "token longer than 4096");
            n = snprintf(big, 64, "acl ");
            memset(big + n, 'b', 4097); n += 4097;
            snprintf(big + n, 64, " { 192.0.2.1; };");
            expect_an_error("bare token of 4097 bytes", big, "token longer than 4096");
            n = snprintf(big, 64, "acl \"");
            memset(big + n, 'c', 4096); n += 4096;
            snprintf(big + n, 64, "\" { 192.0.2.1; };");
            if (parse_ok(big, &cfg)) free_server_config_fields(&cfg);   /* exactly 4096 is fine */
            free(big);
        }
    }
    if (parse_ok("options { port 5300; }; /* closed */ // line\n# hash\n", &cfg)) free_server_config_fields(&cfg);

    /* S8: an include path over PATH_MAX is an error, not a truncated path.  The token itself stays within the 4096-byte
     * token limit (Linux has PATH_MAX 4096, FreeBSD 1024): a relative name of PATH_MAX - 1 bytes is over the limit only once
     * it is resolved ("./" + name). */
    {
        char *big = malloc(PATH_MAX + 128);
        CHECK(big != NULL);
        if (big) {
            int n = snprintf(big, 32, "include \"");
            memset(big + n, 'x', PATH_MAX - 1); n += PATH_MAX - 1;
            snprintf(big + n, 16, "\";");
            expect_an_error("include path over PATH_MAX", big, "include path is longer than");
            free(big);
        }
    }

    /* S10: a tag entry that is not an address or prefix is an error (it used to become an entry that never matches) */
    expect_an_error("ecs-tags bad prefix", "options { ecs-enable yes; ecs-tags { tag \"a\" { 192.0.2.0/24; 999.0.0.0/8; }; }; };", "Invalid CIDR '999.0.0.0/8' in options.ecs-tags tag 'a'");
    expect_an_error("location-tags bad text", "options { location-tags { tag \"a\" { not-an-address; }; }; };", "Invalid CIDR 'not-an-address' in options.location-tags tag 'a'");
    expect_an_error("zone ecs-tags bad prefix", "zone \"z.test\" { type master; file \"f\"; ecs-tags { tag \"b\" { 10.0.0.0/99; }; }; };", "Invalid CIDR '10.0.0.0/99' in ecs-tags tag 'b'");

    /* R1: minimal-any-ttl is a TTL (RFC 2181 section 8: 0..2^31-1) */
    if (parse_ok("options { minimal-any-ttl 2147483647; };", &cfg)) {
        CHECK(cfg.minimal_any_ttl == 2147483647u);
        free_server_config_fields(&cfg);
    }
    expect_reject("minimal-any-ttl 2^31", "options { minimal-any-ttl 2147483648; };");
    expect_reject("minimal-any-ttl 2^32", "options { minimal-any-ttl 4294967296; };");
    expect_reject("minimal-any-ttl 2^64", "options { minimal-any-ttl 18446744073709551616; };");
    expect_reject("minimal-any-ttl empty", "options { minimal-any-ttl \"\"; };");

    /* R5: white space after the padding of a secret does not change its length (25 bytes, "WA==") */
    {
        static const char *const sec[] = { "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0WA==", "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0WA== ", "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0WA==\t \n" };
        char txt[512];
        for (size_t i = 0; i < 3; i++) {
            snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; secret \"%s\"; };", sec[i]);
            if (parse_ok(txt, &cfg)) {
                CHECK(cfg.keys && cfg.keys->secret_decoded_len == 25);
                free_server_config_fields(&cfg);
            }
            snprintf(txt, sizeof(txt), "control-channel { algorithm hmac-sha256; secret \"%s\"; };", sec[i]);
            if (parse_ok(txt, &cfg)) {
                CHECK(cfg.control.secret_decoded_len == 25);
                free_server_config_fields(&cfg);
            }
        }
    }

    /* F1: the second rate-limit block replaces the first and frees its exempt-clients (LSan sees a leak) */
    if (parse_ok("options { rate-limit { responses-per-second 5; exempt-clients { 192.0.2.1; 192.0.2.3; }; }; "
                 "rate-limit { responses-per-second 7; exempt-clients { 192.0.2.2; }; }; };", &cfg)) {
        CHECK(cfg.rrl.responses_per_second == 7 && cfg.rrl.exempt_clients && cfg.rrl.exempt_clients->count == 1);
        CHECK(aml_allows_ip(cfg.rrl.exempt_clients, "192.0.2.2", NULL) && !aml_allows_ip(cfg.rrl.exempt_clients, "192.0.2.1", NULL));
        free_server_config_fields(&cfg);
    }

    /* F4: a statement that is skipped is named, with file:line */
    {
        int rc = parse_capture("options { port 5300; };\nzonee \"a.test\" { type master; file \"f\"; };\n", &cfg, msg, sizeof(msg));
        CHECK(rc == 0);
        CHECK_MSG(strstr(msg, "unknown statement 'zonee' is skipped") != NULL && strstr(msg, "line 2") != NULL, "%s", msg);
        if (rc == 0) free_server_config_fields(&cfg);
        rc = parse_capture("statistics-channels { inet 127.0.0.1 port 8053; };\nzonee { };\n", &cfg, msg, sizeof(msg));
        CHECK(rc == 0 && strstr(msg, "statistics-channels") != NULL && strstr(msg, "unknown statement 'zonee'") != NULL);
        if (rc == 0) free_server_config_fields(&cfg);
    }

    /* F7: a wrong token after the value (the token is freed; LSan sees a leak) */
    expect_reject("minimal-any-ttl two values", "options { minimal-any-ttl 5 6; };");
    expect_reject("query-log-max-qps two values", "options { query-log-max-qps 5 6; };");
    expect_reject("query-log-buffer-size two values", "options { query-log-buffer-size 2048 x; };");
    expect_reject("max-mqtypes two values", "options { max-mqtypes 2 3; };");
    expect_reject("wire-cache-max-records two values", "options { wire-cache-max-records 5 6; };");
    expect_reject("additional-from-auth two values", "options { additional-from-auth yes no; };");

    /* dnstap: a socket path longer than sockaddr_un.sun_path is an error (it was cut: another socket was connected) */
    {
        char longp[300], txt[700];
        memset(longp, 'p', sizeof(longp));
        longp[0] = '/';
        longp[299] = '\0';
        snprintf(txt, sizeof(txt), "options { dnstap { auth; }; dnstap-output unix \"%s\"; };", longp);
        expect_an_error("dnstap-output long path", txt, "a UNIX socket path holds at most");
        snprintf(txt, sizeof(txt), "options { dnstap { socket \"%s\"; }; };", longp);
        expect_an_error("dnstap socket long path", txt, "a UNIX socket path holds at most");
        if (parse_ok("options { dnstap { auth; }; dnstap-output unix \"/var/run/karidns/dnstap.sock\"; };", &cfg)) free_server_config_fields(&cfg);
    }

    /* catalog member transfers keep the key names in fixed buffers: a name over 255 bytes is refused where the key is defined */
    {
        char kn[400], txt[900];
        memset(kn, 'k', sizeof(kn));
        kn[256] = '\0';
        snprintf(txt, sizeof(txt), "key \"%s\" { algorithm hmac-sha256; secret \"%s\"; };", kn, SECRET_OK);
        expect_an_error("key name of 256 bytes", txt, "longer than 255");
        kn[255] = '\0';
        snprintf(txt, sizeof(txt), "key \"%s\" { algorithm hmac-sha256; secret \"%s\"; };", kn, SECRET_OK);
        if (parse_ok(txt, &cfg)) free_server_config_fields(&cfg);
    }

    /* D1: host bits below the prefix length: a warning with file:line, still accepted */
    {
        int rc = parse_capture("options { allow-query { 192.0.2.0/24; 10.0.0.1/8; }; };\n", &cfg, msg, sizeof(msg));
        CHECK(rc == 0 && strstr(msg, "'10.0.0.1/8' has host bits set") != NULL && strstr(msg, "'192.0.2.0/24'") == NULL);
        if (rc == 0) free_server_config_fields(&cfg);
        rc = parse_capture("options { allow-query { 2001:db8::1/32; 192.0.2.1; 192.0.2.1/32; ::/0; }; };\n", &cfg, msg, sizeof(msg));
        CHECK(rc == 0 && strstr(msg, "'2001:db8::1/32' has host bits set") != NULL && strstr(msg, "'192.0.2.1'") == NULL && strstr(msg, "'192.0.2.1/32'") == NULL);
        if (rc == 0) free_server_config_fields(&cfg);
    }

    /* D18/D19: the placeholder secret is an error where something trusts the key, a warning where nobody does */
    {
#define PH "UkVQTEFDRS1NRTpvcGVuc3NsLXJhbmQtYmFzZTY0LTMy"
        int rc = parse_capture("control-channel { algorithm hmac-sha256; secret \"" PH "\"; };", &cfg, msg, sizeof(msg));
        CHECK(rc == -1 && strstr(msg, "control-channel: secret is still the sample placeholder") != NULL);
        rc = parse_capture("key \"k\" { algorithm hmac-sha256; secret \"" PH "\"; };", &cfg, msg, sizeof(msg));
        CHECK(rc == 0 && strstr(msg, "still the sample placeholder") != NULL);   /* nobody uses it: a warning */
        if (rc == 0) free_server_config_fields(&cfg);
        static const char *const used[] = {
            "zone \"a.test\" { type master; file \"f\"; allow-transfer { key k; }; };",
            "zone \"a.test\" { type master; file \"f\"; allow-update { key k; }; };",
            "zone \"a.test\" { type master; file \"f\"; allow-update { k; }; };",
            "zone \"a.test\" { type master; file \"f\"; update-policy { grant k zonesub ANY; }; };",
            "acl \"trusted\" { key k; };",
            "options { allow-query { key k; }; };",
            "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { key \"k\"; }; }; };",
            "control-channel { algorithm hmac-sha256; secret \"" SECRET_OK "\"; keys { \"k\" read-only yes; }; };",
        };
        for (size_t i = 0; i < sizeof(used) / sizeof(used[0]); i++) {
            char txt[1024];
            snprintf(txt, sizeof(txt), "key \"k\" { algorithm hmac-sha256; secret \"" PH "\"; };\n%s", used[i]);
            rc = parse_capture(txt, &cfg, msg, sizeof(msg));
            CHECK_MSG(rc == -1 && strstr(msg, "sample placeholder") != NULL, "%s: rc=%d %s", used[i], rc, msg);
            if (rc == 0) free_server_config_fields(&cfg);
        }
        /* the same text with a real secret is fine */
        if (parse_ok("key \"k\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };\nzone \"a.test\" { type master; file \"f\"; allow-transfer { key k; }; };", &cfg))
            free_server_config_fields(&cfg);
#undef PH
    }
}

/* D2: a prefix is inside the acl-ceiling only if one non-negated entry covers all of it (and no negated entry touches it) */
static void test_low_l1_ceiling(void) {
    printf("[TEST] review fixes, low batch L1 (acl-ceiling covers the whole prefix)...\n");
    static const struct { const char *ceiling, *zone_acl; bool written; } cases[] = {
        { "10.0.0.0/8;", "10.0.0.0/8;", true },
        { "10.0.0.0/8;", "10.1.0.0/16;", true },
        { "10.0.0.0/9; 10.128.0.0/9;", "10.0.0.0/8;", false },      /* the ends are inside, the whole prefix is only covered by two entries */
        { "10.0.0.0/8; !10.1.0.0/16;", "10.0.0.0/8;", true },       /* a hole behind the permission is none: the first match decides */
        { "!10.1.0.0/16; 10.0.0.0/8;", "10.0.0.0/8;", false },      /* a hole in the middle */
        { "!10.1.0.0/16; 10.0.0.0/8;", "10.1.2.0/24;", false },
        { "!10.1.0.0/16; 10.0.0.0/8;", "10.2.0.0/16;", true },
        { "10.0.0.0/8; !10.1.0.0/16;", "10.2.0.0/16;", true },
        { "10.0.0.0/8; !10.1.0.0/16;", "10.1.2.0/24;", true },
        { "10.0.0.0/16;", "10.0.0.0/8;", false },                    /* the ceiling is narrower */
        { "any;", "192.0.2.0/24;", true },
        { "0.0.0.0/0;", "any;", false },                             /* any needs both families */
        { "0.0.0.0/0; ::/0;", "any;", true },
        /* the first match decides: what stands behind a permission for the whole prefix does not count */
        { "192.0.2.0/24; none;", "192.0.2.9;", true },
        { "192.0.2.0/24; !192.0.2.0/25;", "192.0.2.9;", true },
        { "!192.0.2.0/25; 192.0.2.0/24;", "192.0.2.9;", false },
        { "192.0.2.9; !192.0.2.0/25; 192.0.2.0/24;", "192.0.2.0/24;", false },
        { "192.0.2.9; none;", "192.0.2.0/24;", false },
        { "none; 192.0.2.0/24;", "192.0.2.9;", false },
        { "any; none;", "any;", true },
        { "0.0.0.0/0; none; ::/0;", "any;", false },
        { "{ none; }; 192.0.2.0/24;", "192.0.2.9;", true },
        { "{ 192.0.2.0/24; none; }; !192.0.2.9;", "192.0.2.9;", true },
        { "!{ 198.51.100.0/24; none; 192.0.2.9; }; 192.0.2.0/24;", "192.0.2.9;", true },
        { "any;", "any;", true },
        { "2001:db8::/32;", "2001:db8:1::/48;", true },
        { "2001:db8::/32;", "2001:db8::/31;", false },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char txt[512], out[1024], err[200];
        server_config_t cc;
        snprintf(txt, sizeof(txt), "options { database { driver sqlite3; database-file \"/x.db\"; acl-ceiling { %s }; }; };", cases[i].ceiling);
        if (!parse_ok(txt, &cc)) continue;
        snprintf(txt, sizeof(txt), "allow-transfer { %s };", cases[i].zone_acl);
        zone_ext_shared_t *sh = db_settings_parse(txt, strlen(txt), err, sizeof(err));
        CHECK_MSG(sh != NULL, "%s", txt);
        if (sh) {
            zone_config_t *z = calloc(1, sizeof(*z));
            z->domain = strdup("db.test.");
            z->type = strdup("master");
            z->ext = &sh->ext;
            z->ext_shared = true;
            size_t rn = zone_settings_render(&cc, z, false, out, sizeof(out));
            bool written = rn > 0 && strstr(out, "allow-transfer { none; };\n") == NULL;
            CHECK_MSG(written == cases[i].written, "ceiling { %s } zone { %s }: rendered: %s", cases[i].ceiling, cases[i].zone_acl, out);
            free_zone_config(z);
        }
        free_server_config_fields(&cc);
    }
}

/* D6: a configuration whose CONFIG message for the loader would not fit KDB_MAX_BODY is refused when it is read */
static void test_low_l1_config_body(void) {
    printf("[TEST] review fixes, low batch L1 (database CONFIG message size)...\n");
    char path[1100];
    memset(path, 'd', 1000);
    path[0] = '/';
    path[1000] = '\0';
    for (int views = 900; views <= 1000; views += 100) {
        size_t cap = (size_t)views * 1200 + 256;
        char *txt = malloc(cap), *p = txt;
        CHECK(txt != NULL);
        if (!txt) return;
        p += snprintf(p, cap, "options { database { driver sqlite3; database-file \"/x.db\"; }; };\n");
        for (int v = 0; v < views; v++)
            p += snprintf(p, cap - (size_t)(p - txt), "view \"v%d\" { database-file \"%s\"; };\n", v, path);
        server_config_t c;
        char msg[2048];
        int rc = parse_capture(txt, &c, msg, sizeof(msg));
        if (views == 900) {            /* about 960 KB: fits */
            CHECK_MSG(rc == 0, "%d views: %s", views, msg);
            if (rc == 0) free_server_config_fields(&c);
        } else {                       /* about 1.07 MB: does not */
            CHECK_MSG(rc == -1 && strstr(msg, "CONFIG message for the loader would be") != NULL, "%d views: rc=%d %s", views, rc, msg);
        }
        free(txt);
    }
}

/* review lows of the server group: an nsid that cannot be sent is refused, a file that is not a regular file or holds a NUL is not read, a bool
 * statement with the wrong token is an error with a place */
static void test_review_lows_g4(void) {
    printf("[TEST] review lows (nsid cap, files that are not read, bool statement errors)...\n");
    char nsid_ok[256], nsid_long[256];
    char val[KARIDNS_NSID_MAX + 2];
    memset(val, 'n', sizeof(val));
    val[KARIDNS_NSID_MAX] = '\0';
    snprintf(nsid_ok, sizeof(nsid_ok), "options { nsid \"%s\"; };", val);
    val[KARIDNS_NSID_MAX] = 'n';
    val[KARIDNS_NSID_MAX + 1] = '\0';
    snprintf(nsid_long, sizeof(nsid_long), "options { nsid \"%s\"; };", val);
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    if (parse_ok(nsid_ok, &cfg)) free_server_config_fields(&cfg);
    expect_reject("nsid longer than KARIDNS_NSID_MAX", nsid_long);
    expect_reject("bool statement with a block", "options { querylog { }; };");
    expect_reject("bool statement without ';'", "options { querylog yes }; ");
    expect_reject("bool statement with a bad value", "options { querylog maybe; };");

    char root[] = "/tmp/kdns_g4_XXXXXX";
    if (!mkdtemp(root)) { printf("  [FAIL] mkdtemp\n"); g_failed++; return; }
    char path[PATH_MAX];
    struct stat st;
    snprintf(path, sizeof(path), "%s/fifo", root);
    CHECK(mkfifo(path, 0600) == 0);
    CHECK(read_entire_file_stat(path, &st) == NULL);                   /* a FIFO: not opened for a writer, not read */
    unlink(path);
    snprintf(path, sizeof(path), "%s/nul.conf", root);
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    if (f) { fwrite("options { };\0 zone", 1, 19, f); fclose(f); }
    CHECK(read_entire_file_stat(path, &st) == NULL);                   /* the rest after a NUL would be ignored: refused */
    unlink(path);
    snprintf(path, sizeof(path), "%s/ok.conf", root);
    f = fopen(path, "wb");
    CHECK(f != NULL);
    if (f) { fputs("options { };\n", f); fclose(f); }
    char *txt = read_entire_file_stat(path, &st);
    CHECK(txt != NULL && strcmp(txt, "options { };\n") == 0 && S_ISREG(st.st_mode));
    free(txt);
    unlink(path);
    rmdir(root);
}


/* R3 PR 3 (review of 0.7, config#1, config#2, config#3, H6-1, H6-2, H6-I1) */
#define R3_DBP "options { database { driver sqlite3; database-file \"/x\"; "
static void test_r3_pr3_config(void) {
    printf("[TEST] R3 PR3: negation in a nested list, database alias-resolver cap, strict dnstap and rate-limit, second rate-limit block...\n");
    server_config_t cfg;
    /* config#1: a negated element of a nested (or named) list is "no match" there, the flat list denies it: when anything follows the nested
     * list the view has to be chosen by the list itself (192.0.2.9 is in no `lan`, so `any` takes it).  The flat list only denies more than the
     * list does (flat_narrower, not flat_inexact), which the other users of the flat list can live with (below) */
    static const char *const nested_views[] = {
        "view \"v\" { match-clients { { !192.0.2.9; 192.0.2.0/24; }; any; }; zone \"example.com\" { type master; file \"z\"; }; };",
        "acl lan { !192.0.2.9; 192.0.2.0/24; }; view \"v\" { match-clients { lan; any; }; zone \"example.com\" { type master; file \"z\"; }; };",
        "acl lan { !192.0.2.9; 192.0.2.0/24; }; view \"v\" { match-clients { { lan; }; any; }; zone \"example.com\" { type master; file \"z\"; }; };",
        "acl lan { !192.0.2.9; 192.0.2.0/24; }; acl outer { lan; 198.51.100.0/24; }; view \"v\" { match-clients { outer; }; zone \"example.com\" { type master; file \"z\"; }; };",
    };
    for (size_t i = 0; i < sizeof(nested_views) / sizeof(nested_views[0]); i++) {
        if (parse_ok(nested_views[i], &cfg)) {
            const view_config_t *v = cfg.views;
            CHECK(v && v->acl.match && v->acl.match->flat_narrower && !v->acl.match->flat_inexact && v->match_clients_count == 0);
            if (v && v->acl.match) {
                CHECK(aml_allows_ip(v->acl.match, "192.0.2.1", NULL));
                if (i < 3) CHECK(aml_allows_ip(v->acl.match, "192.0.2.9", NULL));       /* (the flat list would deny it) */
                else CHECK(!aml_allows_ip(v->acl.match, "192.0.2.9", NULL));            /* outer: lan says no match for it, nothing else takes it */
            }
            free_server_config_fields(&cfg);
        }
    }
    /* ... and when nothing follows, the flat list says the same (192.0.2.9 is denied in both), so the view keeps its flat list */
    static const char *const tail_views[] = {
        "view \"v\" { match-clients { { !192.0.2.9; 192.0.2.0/24; }; }; zone \"example.com\" { type master; file \"z\"; }; };",
        "acl lan { !192.0.2.9; 192.0.2.0/24; }; view \"v\" { match-clients { lan; }; zone \"example.com\" { type master; file \"z\"; }; };",
        "acl lan { !192.0.2.9; 192.0.2.0/24; }; view \"v\" { match-clients { any; lan; }; zone \"example.com\" { type master; file \"z\"; }; };",
    };
    for (size_t i = 0; i < sizeof(tail_views) / sizeof(tail_views[0]); i++) {
        if (parse_ok(tail_views[i], &cfg)) {
            const view_config_t *v = cfg.views;
            CHECK(v && v->acl.match && !v->acl.match->flat_inexact && !v->acl.match->flat_narrower && v->match_clients_count >= 2);
            free_server_config_fields(&cfg);
        }
    }
    /* the other lists: a negation in a nested list that something follows only makes the flat list deny more than BIND does (flat_narrower), so
     * allow-transfer keeps its flat list in the settings a secondary gets, the settings text of a database zone is accepted, and ecs-trusted-resolvers
     * and acl-ceiling take an acl like that (R3 review M1, M2).  What the flat list would allow too much (a double negation) is still `none` / refused. */
    if (parse_ok("zone \"z.test\" { type master; file \"z\"; allow-transfer { { !192.0.2.9; 192.0.2.0/24; }; 198.51.100.0/24; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->acl.transfer && zext(z)->acl.transfer->flat_narrower && !zext(z)->acl.transfer->flat_inexact);
        char out[1024];
        size_t rn = z ? zone_settings_render(&cfg, z, false, out, sizeof(out)) : 0;
        CHECK(rn > 0 && strstr(out, "allow-transfer { none; };\n") == NULL && strstr(out, "198.51.100.0/24") != NULL && strstr(out, "!192.0.2.9") != NULL);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("acl internal { !192.0.2.9; 192.0.2.0/24; }; zone \"z.test\" { type master; file \"z\"; allow-transfer { internal; 198.51.100.0/24; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        char out[1024];
        size_t rn = z ? zone_settings_render(&cfg, z, false, out, sizeof(out)) : 0;
        CHECK(rn > 0 && strstr(out, "allow-transfer { none; };\n") == NULL && strstr(out, "198.51.100.0/24") != NULL);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"z.test\" { type master; file \"z\"; allow-transfer { { !192.0.2.9; 192.0.2.0/24; }; }; };", &cfg)) {
        const zone_config_t *z = first_zone(&cfg);
        CHECK(z && zext(z)->acl.transfer && !zext(z)->acl.transfer->flat_inexact && !zext(z)->acl.transfer->flat_narrower);
        free_server_config_fields(&cfg);
    }
    if (parse_ok("zone \"z.test\" { type master; file \"z\"; allow-transfer { !{ !10.0.0.1; }; 198.51.100.0/24; }; };", &cfg)) {   /* a double negation: wider */
        const zone_config_t *z = first_zone(&cfg);
        char out[1024];
        size_t rn = z ? zone_settings_render(&cfg, z, false, out, sizeof(out)) : 0;
        CHECK(z && zext(z)->acl.transfer && zext(z)->acl.transfer->flat_inexact);
        CHECK(rn > 0 && strstr(out, "allow-transfer { none; };\n") != NULL);
        free_server_config_fields(&cfg);
    }
    {
        char err[200];
        zone_ext_shared_t *sh = db_parse_quiet("allow-transfer { { !192.0.2.9; 192.0.2.0/24; }; 198.51.100.0/24; };", err, sizeof(err));
        CHECK(sh != NULL);
        zone_ext_shared_unref(sh);
        sh = db_parse_quiet("allow-update { { !192.0.2.9; 192.0.2.0/24; }; 198.51.100.0/24; };", err, sizeof(err));
        CHECK(sh != NULL);
        zone_ext_shared_unref(sh);
        sh = db_parse_quiet("allow-transfer { { !192.0.2.9; 192.0.2.0/24; }; };", err, sizeof(err));
        CHECK(sh != NULL);
        zone_ext_shared_unref(sh);
    }
    expect_db_reject("allow-transfer { !{ !192.0.2.9; }; 198.51.100.0/24; };", "allow-transfer");
    expect_db_reject("allow-update { !{ !192.0.2.9; }; 198.51.100.0/24; };", "allow-update");
    {
        static const char *const nacl = "acl x { { !192.0.2.9; 192.0.2.0/24; }; 198.51.100.0/24; };";
        char cfgtxt[512];
        snprintf(cfgtxt, sizeof(cfgtxt), "%s options { ecs-trusted-resolvers { x; }; };", nacl);
        if (parse_ok(cfgtxt, &cfg)) {
            CHECK(cfg.ecs_trusted_resolvers_count > 0);
            free_server_config_fields(&cfg);
        }
        snprintf(cfgtxt, sizeof(cfgtxt), "%s " R3_DBP "acl-ceiling { x; }; }; };", nacl);
        if (parse_ok(cfgtxt, &cfg)) {
            CHECK(cfg.database.acl_ceiling_count > 0);
            free_server_config_fields(&cfg);
        }
        snprintf(cfgtxt, sizeof(cfgtxt), "%s zone \"z.test\" { type master; file \"z\"; ecs-trusted-resolvers { x; }; };", nacl);
        if (parse_ok(cfgtxt, &cfg)) free_server_config_fields(&cfg);
        /* what a flat list cannot say stays refused, with the message that says why */
        expect_an_error("ecs-trusted-resolvers: an acl with a double negation", "acl y { !{ !10.0.0.1; }; 198.51.100.0/24; }; options { ecs-trusted-resolvers { y; }; };",
                        "negated element inside a negated list");
        expect_reject("acl-ceiling: an acl with a double negation", "acl y { !{ !10.0.0.1; }; 198.51.100.0/24; };" R3_DBP "acl-ceiling { y; }; }; };");
    }

    /* config#2: the database block has the limit of 8 resolvers that options and zone have */
    expect_reject("database alias-resolver: 9 entries",
                  R3_DBP "alias-resolver { 192.0.2.1; 192.0.2.2; 192.0.2.3; 192.0.2.4; 192.0.2.5; 192.0.2.6; 192.0.2.7; 192.0.2.8; 192.0.2.9; }; }; };");
    if (parse_ok(R3_DBP "alias-resolver { 192.0.2.1; 192.0.2.2; 192.0.2.3; 192.0.2.4; 192.0.2.5; 192.0.2.6; 192.0.2.7; 192.0.2.8; }; }; };", &cfg)) {
        CHECK(cfg.database.alias_resolver_count == 8);
        free_server_config_fields(&cfg);
    }
    expect_an_error("database alias-resolver: the message", R3_DBP "alias-resolver { 192.0.2.1; 192.0.2.2; 192.0.2.3; 192.0.2.4; 192.0.2.5; 192.0.2.6; "
                    "192.0.2.7; 192.0.2.8; 192.0.2.9; }; }; };", "database: alias-resolver has more than 8 entries");

    /* config#3, H6-I1: dnstap { } of KariDNS has no unknown option, needs its socket, and is written once */
    expect_an_error("dnstap: an unknown option", "dnstap { socket \"/s\"; sokcet \"/t\"; };", "dnstap: unknown option 'sokcet'");
    expect_an_error("dnstap: a misspelt socket leaves none", "dnstap { sokcet \"/s\"; };", "dnstap: unknown option 'sokcet'");
    expect_an_error("dnstap: an empty block", "dnstap { };", "dnstap: 'socket' must be set");
    expect_an_error("dnstap: no socket", "options { dnstap { identity \"ns1\"; queue-size 128; }; };", "dnstap: 'socket' must be set");
    if (parse_ok("options { dnstap { identity \"ns1\"; }; dnstap-output unix \"/s\"; };", &cfg)) {   /* the BIND statement may give the socket, in any order */
        CHECK_STR(cfg.dnstap.socket_path, "/s");
        free_server_config_fields(&cfg);
    }
    expect_an_error("dnstap: the block twice", "dnstap { socket \"/a\"; }; dnstap { socket \"/b\"; };", "dnstap: the block is given twice");
    expect_an_error("dnstap: in options and at the top level", "options { dnstap { socket \"/a\"; }; }; dnstap { socket \"/b\"; };",
                    "dnstap: the block is given twice");
    expect_an_error("dnstap: the BIND list twice", "options { dnstap { auth; }; dnstap { all; }; dnstap-output unix \"/s\"; };", "dnstap: the block is given twice");

    /* H6-1: a second rate-limit block starts from the defaults, nothing of the first stays (early-drop was left) */
    if (parse_ok("options { rate-limit { responses-per-second 9; nodata-per-second 7; nxdomains-per-second 6; errors-per-second 5; referrals-per-second 4; "
                 "all-per-second 3; ipv4-prefix-length 20; ipv6-prefix-length 50; window 9; slip 1; log-only yes; early-drop yes; "
                 "exempt-clients { 192.0.2.1; }; }; rate-limit { responses-per-second 2; }; };", &cfg)) {
        const rate_limit_config_t *r = &cfg.rrl;
        CHECK(r->configured && r->responses_per_second == 2);
        CHECK(!r->early_drop && !r->log_only);
        CHECK(r->nodata_per_second == 2 && !r->nodata_per_second_set && r->referrals_per_second == 2 && !r->referrals_per_second_set);
        CHECK(r->nxdomains_per_second == 0 && r->errors_per_second == 0 && r->all_per_second == 0);
        CHECK(r->ipv4_prefix_length == 24 && !r->ipv4_prefix_length_set && r->ipv6_prefix_length == 56 && !r->ipv6_prefix_length_set);
        CHECK(r->window_seconds == 15 && r->slip == 2);
        CHECK(r->exempt_clients == NULL);
        free_server_config_fields(&cfg);
    }
}
/* 0.8 carryovers: one statement in one place; the text must parse and hold `want` once on standard error with "[WARNING]", and nothing at debug 1 about it */
static void expect_bind_warning(const char *txt, const char *want) {
    server_config_t cfg;
    char msg[4096];
    g_dbg_lines[0] = '\0';
    klog_set_hook(dbg_hook);
    int rc = parse_capture(txt, &cfg, msg, sizeof(msg));
    klog_set_hook(NULL);
    g_checks += 3;
    if (rc != 0) { g_failed++; printf("  [FAIL] rejected: %s\n         %s\n", txt, msg); return; }
    free_server_config_fields(&cfg);
    const char *at = strstr(msg, want), *w = strstr(msg, "[WARNING]");
    if (!at || strstr(at + 1, want) || !w || strstr(w + 1, "[WARNING]")) { g_failed++; printf("  [FAIL] not one warning with '%s' for: %s\n         %s\n", want, txt, msg); }
    if (g_dbg_lines[0]) { g_failed++; printf("  [FAIL] a debug line too: %s\n", g_dbg_lines); }
}

/* The options of BIND 9.20 that were "unknown option" (an error) or silent although BIND itself warns, in each place where BIND 9.20.32 takes them */
static void test_bind_920_options(void) {
    printf("[TEST] BIND 9.20 options: a warning, or a line at debug 1, by place...\n");
    enum { O = 1, V = 2, Z = 4 };
    static const struct { int places; const char *key, *rest, *stance; } loud[] = {
        { O | V, "dnssec-must-be-secure", "\"x.test\" yes", " (BIND 9.20 calls it deprecated)" }, { V, "managed-keys", "{ }", " (BIND 9.20 calls it deprecated)" },
        { V, "trusted-keys", "{ }", " (BIND 9.20 calls it deprecated)" }, { O | V, "max-validations-per-fetch", "16", " (BIND 9.20 calls it experimental)" },
        { O | V, "max-validation-failures-per-fetch", "1", " (BIND 9.20 calls it experimental)" }, { O | V | Z, "dialup", "no", " (BIND 9.20 calls it deprecated)" },
        { O | V | Z, "dnskey-sig-validity", "14", " (BIND 9.20 calls it obsolete)" }, { O | V, "allow-new-zones", "yes", "" }, { O | V, "auth-nxdomain", "yes", "" },
        { O | V, "no-case-compress", "{ any; }", "" }, { O | V | Z, "dnssec-loadkeys-interval", "60", "" }, { O | V | Z, "notify-defer", "5", "" }, { Z, "checkds", "yes", "" },
        { O, "responselog", "yes", "" }, { O, "heartbeat-interval", "60", " (BIND 9.20 calls it deprecated)" }, { O | V, "max-query-restarts", "11", "" },
        /* every other option that BIND 9.20.32 calls deprecated, obsolete or experimental (lib/isccfg/namedconf.c, the flags of the clauses) */
        { O | V, "sortlist", "{ { any; }; }", " (BIND 9.20 calls it deprecated)" }, { O | V, "nxdomain-redirect", "\"r.test\"", " (BIND 9.20 calls it deprecated)" },
        { O, "tkey-gssapi-credential", "\"c\"", " (BIND 9.20 calls it deprecated)" }, { O, "avoid-v4-udp-ports", "{ 1024; }", " (BIND 9.20 calls it deprecated)" },
        { O, "avoid-v6-udp-ports", "{ 1024; }", " (BIND 9.20 calls it deprecated)" }, { O, "use-v4-udp-ports", "{ range 1024 65535; }", " (BIND 9.20 calls it deprecated)" },
        { O, "use-v6-udp-ports", "{ range 1024 65535; }", " (BIND 9.20 calls it deprecated)" }, { O | V | Z, "sig-validity-interval", "30", " (BIND 9.20 calls it obsolete)" },
        { O | V | Z, "update-check-ksk", "yes", " (BIND 9.20 calls it obsolete)" }, { O | V | Z, "dnssec-dnskey-kskonly", "yes", " (BIND 9.20 calls it obsolete)" },
        { O | V | Z, "dnssec-secure-to-insecure", "no", " (BIND 9.20 calls it obsolete)" }, { O | V | Z, "dnssec-update-mode", "maintain", " (BIND 9.20 calls it obsolete)" },
        { O, "keep-response-order", "{ none; }", " (BIND 9.20 calls it obsolete)" }, { O, "tkey-domain", "\"t.test\"", " (BIND 9.20 calls it obsolete)" },
        { O | V, "allow-proxy", "{ any; }", " (BIND 9.20 calls it experimental)" }, { O | V, "allow-proxy-on", "{ any; }", " (BIND 9.20 calls it deprecated)" },
        /* what the next 9.20 deprecates */
        { O | V, "allow-recursion-on", "{ any; }", " (BIND 9.20 calls it deprecated)" }, { O | V, "allow-query-cache-on", "{ any; }", " (BIND 9.20 calls it deprecated)" },
        { V | Z, "inline-signing", "yes", " (BIND 9.20 calls it deprecated)" },
        { O, "sig0checks-quota", "1", " (BIND 9.20 calls it experimental)" }, { O, "sig0checks-quota-exempt", "{ none; }", " (BIND 9.20 calls it experimental)" },
    };
    static const struct { int places; const char *key, *rest; } quiet[] = {
        { O | V, "auth-nxdomain", "no" }, { O | V, "max-query-count", "200" }, { O, "tcp-reuse-timeout", "50" },
        { O | V, "sig0key-checks-limit", "16" }, { O | V, "sig0message-checks-limit", "2" }, { O | V, "ipv4only-enable", "yes" }, { O | V, "ipv4only-contact", "\"c.test\"" },
        { O | V, "ipv4only-server", "\"s.test\"" }, { O | V, "resolver-use-dns64", "no" }, { O | V, "zero-no-soa-ttl-cache", "no" }, { O | V, "root-key-sentinel", "yes" },
        { O | V, "dnsrps-enable", "no" }, { O | V, "dnsrps-options", "{ a b; }" }, { O, "dnsrps-library", "\"/l.so\"" }, { O | V, "new-zones-directory", "\"d\"" },
        { O | V | Z, "masterfile-style", "full" }, { O | V | Z, "nsec3-test-zone", "no" }, { O, "responselog", "no" },
    };
    static const char *const fmt[3] = { "options { %s %s; };", "view \"v\" { match-clients { any; }; %s %s; };", "zone \"z.test\" { type primary; file \"z\"; %s %s; };" };
    char txt[512], want[256];
    for (int p = 0; p < 3; p++) {
        for (size_t i = 0; i < sizeof(loud) / sizeof(loud[0]); i++) {
            if (!(loud[i].places & (1 << p))) continue;
            snprintf(txt, sizeof(txt), fmt[p], loud[i].key, loud[i].rest);
            snprintf(want, sizeof(want), "'%s' is a BIND option that KariDNS does not implement; it is ignored%s\n", loud[i].key, loud[i].stance);
            expect_bind_warning(txt, want);
        }
        for (size_t i = 0; i < sizeof(quiet) / sizeof(quiet[0]); i++) {
            if (!(quiet[i].places & (1 << p))) continue;
            snprintf(txt, sizeof(txt), fmt[p], quiet[i].key, quiet[i].rest);
            snprintf(want, sizeof(want), "'%s' is a BIND option without an effect", quiet[i].key);
            expect_debug(quiet[i].key, txt, want);
        }
    }
    /* allow-query-on is read and applied; the next BIND 9.20 calls it deprecated, in every place */
    expect_bind_warning("options { allow-query-on { any; }; };", "line 1: options: option 'allow-query-on' is deprecated");
    expect_bind_warning("view \"v\" { match-clients { any; }; allow-query-on { any; }; };", "line 1: view 'v': option 'allow-query-on' is deprecated");
    expect_bind_warning("zone \"z.test\" { type primary; file \"z\"; allow-query-on { any; }; };", "line 1: zone 'z.test.': option 'allow-query-on' is deprecated");
    /* at the top level too, as BIND */
    expect_bind_warning("managed-keys { . initial-key 257 3 8 \"AwEAAQ==\"; };", "line 1: configuration: 'managed-keys' is for a resolver that validates; it is ignored (BIND 9.20 calls it deprecated)");
    expect_bind_warning("trusted-keys { . 257 3 8 \"AwEAAQ==\"; };", "line 1: configuration: 'trusted-keys' is for a resolver that validates; it is ignored (BIND 9.20 calls it deprecated)");
    /* where BIND refuses one, it stays an error */
    expect_an_error("responselog in a view", "view \"v\" { responselog yes; };", "unknown option 'responselog'");
    expect_an_error("tcp-reuse-timeout in a view", "view \"v\" { tcp-reuse-timeout 5; };", "unknown option 'tcp-reuse-timeout'");
    expect_an_error("no-case-compress in a zone", "zone \"z.test\" { type primary; file \"z\"; no-case-compress { any; }; };", "unknown option 'no-case-compress'");
    expect_an_error("managed-keys in options", "options { managed-keys { }; };", "unknown option 'managed-keys'");
}

/* plugin, dlz and dyndb: read as BIND reads them, skipped with one warning; what follows still applies */
static void test_bind_modules(void) {
    printf("[TEST] plugin / dlz / dyndb statements of BIND...\n");
    static const char *const good[][2] = {
        { "plugin query \"filter-aaaa.so\";", "plugin \"filter-aaaa.so\" is ignored" },
        { "plugin query \"/l/filter-aaaa.so\" { filter-aaaa-on-v4 yes; filter-aaaa { 192.0.2.0/24; }; };", "plugin \"/l/filter-aaaa.so\" is ignored" },
        { "plugin query \"p\" { };", "plugin \"p\" is ignored" },
        { "dlz \"ex\" { database \"dlopen /l/dlz.so a } b\"; // }\n # }\n /* } */ search no; };", "dlz \"ex\" is ignored" },      /* tokens, as the rest of the file */
        /* the text of plugin and dyndb is bytes (lib/isc/lex.c lexstate_btext): no comments, no quotes, a backslash before a brace */
        { "dyndb \"ipa\" \"/usr/lib/bind/ldap.so\" { uri \"ldap://host.example\"; };", "dyndb \"ipa\" \"/usr/lib/bind/ldap.so\" is ignored" },
        { "dyndb \"s\" \"/l/s.so\" { uri ldap://h; };", "dyndb \"s\" \"/l/s.so\" is ignored" },
        { "dyndb \"s\" \"/l/s.so\" { a { b { c; }; }; # {no} // {no} /* {no} \"open; };", "dyndb \"s\" \"/l/s.so\" is ignored" },
        { "dyndb \"s\" \"/l/s.so\" { a \\} \\{ \\\\{ b; }; };", "dyndb \"s\" \"/l/s.so\" is ignored" },
        { "plugin query \"p\" { uri http://h/*; \"open; };", "plugin \"p\" is ignored" },
        { "plugin query \"p\" /* } */ // {\n { a; } # {\n ;", "plugin \"p\" is ignored" },      /* (outside the braces a comment is one) */
        { "dyndb s \"/l/s.so\" { include \"/nonexistent/file\"; };", "dyndb \"s\" \"/l/s.so\" is ignored" },      /* the module's text: opens nothing */
    };
    char txt[2048], msg[4096];
    server_config_t cfg;
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        expect_bind_warning(good[i][0], good[i][1]);
        for (int in_view = 0; in_view < 2; in_view++) {
            snprintf(txt, sizeof(txt), in_view ? "view \"v\" { match-clients { any; };\n %s\n zone \"a.test\" { type primary; file \"a\"; }; };" : "%s\nzone \"a.test\" { type primary; file \"a\"; };", good[i][0]);
            int rc = parse_capture(txt, &cfg, msg, sizeof(msg));
            CHECK(rc == 0 && strstr(msg, good[i][1]) && strstr(msg, in_view ? "line 2: view 'v': " : "line 1: configuration: "));
            if (rc != 0) continue;
            CHECK(first_zone(&cfg) != NULL && strncmp(first_zone(&cfg)->domain, "a.test", 6) == 0);
            free_server_config_fields(&cfg);
        }
    }
    /* what BIND refuses too; nothing is swallowed up to the end of the file without a word */
    static const char *const bad[][2] = {
        { "plugin;", "plugin: expected 'query'" }, { "plugin update \"p\";", "expected 'query'" }, { "plugin query;", "expected the path of a library" },
        { "plugin query \"p\" yes;", "expected '{' or ';'" }, { "plugin query \"p\" { a; }", "expected" }, { "plugin query \"p\"", "expected '{' or ';'" },
        { "dlz { };", "expected a name" }, { "dlz \"d\";", "expected '{'" }, { "dlz \"d\" { a;", "the block is not closed" },
        { "dyndb \"s\" { };", "expected the path of a library" }, { "dyndb \"s\" \"l\";", "expected '{'" }, { "dyndb \"s\" \"l\" { a { b; };", "the block is not closed" },
        { "dlz \"d\" { \"open };", "" }, { "dlz \"d\" { /* open };", "" }, { "dyndb \"s\" \"l\" { a \\};", "the block is not closed" }, { "dyndb \"s\" \"l\" { a \\\\{ b; };", "the block is not closed" },
        { "dyndb \"s\" \"l\" { a \"}\"; };", "" },      /* the brace in quotes ends the text, as in BIND */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        expect_an_error("module, top level", bad[i][0], bad[i][1]);
        snprintf(txt, sizeof(txt), "view \"v\" { %s", bad[i][0]);
        expect_an_error("module, view", txt, bad[i][1]);
    }
    for (int i = 0; i < 4; i++) {      /* 64 levels of braces are read, 65 are not */
        const int depth = 64 + (i & 1);
        const bool dlz = i >= 2;
        size_t n = (size_t)snprintf(txt, sizeof(txt), dlz ? "dlz s " : "dyndb s l ");
        for (int k = 0; k < depth; k++) txt[n++] = '{';
        for (int k = 0; k < depth; k++) { txt[n++] = '}'; txt[n++] = ';'; }
        txt[n] = '\0';
        if (depth == 64) expect_bind_warning(txt, dlz ? "dlz \"s\" is ignored" : "dyndb \"s\" \"l\" is ignored");
        else expect_an_error("65 levels", txt, "more than 64 levels of braces");
    }
    expect_an_error("plugin in options", "options { plugin query \"p\"; };", "unknown option 'plugin'");
    expect_an_error("plugin in a zone", "zone \"z.test\" { type primary; file \"z\"; plugin query \"p\"; };", "unknown option 'plugin'");
    expect_bind_warning("zone \"z.test\" { type primary; file \"z\"; dlz \"d\"; };", "option 'dlz' is a BIND option");
}

/* view { rate-limit { } } */
static void test_view_rate_limit(void) {
    printf("[TEST] rate-limit block (per view)...\n");
    server_config_t cfg;
    if (parse_ok("acl \"lan\" { 192.0.2.0/24; };\noptions { rate-limit { responses-per-second 50; }; };\n"
                 "view \"a\" { match-clients { 192.0.2.1; }; rate-limit { responses-per-second 5; slip 3; exempt-clients { lan; }; }; };\n"
                 "view \"b\" { match-clients { 192.0.2.2; }; rate-limit { }; };\nview \"c\" { match-clients { any; }; };", &cfg)) {
        const view_config_t *a = config_find_view(&cfg, "a"), *b = config_find_view(&cfg, "b"), *c = config_find_view(&cfg, "c");
        CHECK(a && b && c && cfg.any_view_rrl && cfg.rrl.responses_per_second == 50);
        if (a && b && c) {
            CHECK(a->rrl.configured && a->rrl.responses_per_second == 5 && a->rrl.nodata_per_second == 5 && a->rrl.slip == 3);
            CHECK(a->rrl.exempt_clients && a->rrl.exempt_clients->count == 1);
            CHECK(b->rrl.configured && b->rrl.responses_per_second == 0 && b->rrl.all_per_second == 0);      /* no limit in this view */
            CHECK(!c->rrl.configured);                                                                     /* options' */
        }
        free_server_config_fields(&cfg);
    }
    if (parse_ok("options { rate-limit { responses-per-second 50; }; }; view \"v\" { match-clients { any; }; };", &cfg)) {
        CHECK(!cfg.any_view_rrl);
        free_server_config_fields(&cfg);
    }
    expect_an_error("bad number in a view", "view \"v\" { rate-limit { responses-per-second x; exempt-clients { any; }; }; };", "responses-per-second");
    expect_an_error("after the list", "view \"v\" { rate-limit { exempt-clients { any; }; window 0; }; };", "window");
    expect_an_error("unknown acl", "view \"v\" { match-clients { any; }; rate-limit { exempt-clients { nolist; }; }; };", "nolist");
    expect_reject("view rate-limit without ;", "view \"v\" { rate-limit { responses-per-second 5; } };");
}

/* ---- the settings a secondary receives: primary and secondary decide alike about a transfer ---- */
#define DECIDE_KEYS "key \"k\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };\nkey \"j\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };\n"
#define DECIDE_KEY_K "key \"k\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };\n"

/* The settings the primary sends for the zone go to a secondary with the keys skeys, which fetches the zone with the key `fetch` (its tsig-key; NULL: none) and
 * has no list of its own; every client is then asked at both.  Returns the number of clients that only the primary lets in; *open_n: those that only the
 * secondary does (must be 0).  The secondary after it, which gets the settings from this one, is asked too. */
static int decide_compare(const server_config_t *p, const zone_config_t *zp, const char *view, const char *skeys, const char *fetch, char *text, size_t cap, int *open_n) {
    static const char *const clients[] = { "10.1.1.1", "10.1.2.2", "10.2.2.2", "192.0.2.5", "198.51.100.1", "2001:db8::1" };
    static const char *const signer[] = { NULL, "k", "j", "f" };
    static const xfr_via_t vias[] = { { XFR_OVER_TCP, 53, false }, { XFR_OVER_TCP, 54, false }, { XFR_OVER_TLS, 853, false }, { XFR_OVER_TLS, 853, true }, { XFR_OVER_UDP, 53, false } };
    char sconf[1500], own[80] = "", text2[4096], err[200];
    if (fetch) snprintf(own, sizeof(own), "tsig-key \"%s\";", fetch);
    snprintf(sconf, sizeof(sconf), "%skey \"f\" { algorithm hmac-sha256; secret \"" SECRET_OK "\"; };\nzone \"z.test\" { type slave; masters { 192.0.2.1; }; %s };", skeys, own);
    int strict = 0;
    *open_n = 0;
    size_t n = zone_settings_render_in_view(p, zp, view, false, text, cap);
    CHECK(n != (size_t)-1 && n == strlen(text));
    if (n == (size_t)-1 || !strstr(text, "allow-transfer")) return -1;            /* nothing is said about transfers: the secondary's own lists decide */
    CHECK_MSG(!strstr(text, "allow-transfer { none; }") || !strstr(text, "-match any"), "%s", text);
    server_config_t s;
    zone_ext_shared_t *rx = db_parse_quiet(text, err, sizeof(err));
    CHECK_MSG(rx != NULL, "%s: %s", err, text);
    if (!rx || !parse_ok(sconf, &s)) return -1;
    zone_config_t *zs = zone_config_with_received("z.test.", first_zone(&s), &rx->ext, &s, err, sizeof(err));
    CHECK(zs != NULL);
    CHECK(zs && (zext(zs)->tsig_key != NULL) == (fetch != NULL));               /* (it still fetches the zone with the key) */
    zone_config_t *zs1 = zone_config_with_received("z.test.", first_zone(&s), &rx->ext, &s, err, sizeof(err));
    CHECK(zs && zs1 && zext(zs)->num != 0 && zext(zs1)->num != 0 && zext(zs)->num != zext(zs1)->num && zext(first_zone(&s))->num == 0);      /* 0.8 A3: a number of its own, each time */
    if (zs1) free_zone_config(zs1);
    n = zs ? zone_settings_render(&s, zs, false, text2, sizeof(text2)) : 0;
    zone_ext_shared_t *rx2 = db_parse_quiet(text2, err, sizeof(err));
    zone_config_t *zn = rx2 ? zone_config_with_received("z.test.", first_zone(&s), &rx2->ext, &s, err, sizeof(err)) : NULL;
    CHECK_MSG(n > 0 && zn && strstr(text2, "allow-transfer"), "%s", text2);
    for (size_t c = 0; zs && zn && c < sizeof(clients) / sizeof(clients[0]); c++)
        for (size_t kv = 0; kv < sizeof(signer) / sizeof(signer[0]) * (sizeof(vias) / sizeof(vias[0])); kv++) {
            const size_t k = kv % (sizeof(signer) / sizeof(signer[0]));
            const xfr_via_t *const via = &vias[kv / (sizeof(signer) / sizeof(signer[0]))];
            bool a = zone_transfer_acl_allows_in_view(p, zp, view, clients[c], signer[k], via);
            bool b = zone_transfer_acl_allows_in_view(&s, zs, NULL, clients[c], signer[k], via);
            CHECK_MSG(b == zone_transfer_acl_allows_in_view(&s, zn, NULL, clients[c], signer[k], via), "%s passed on as %s", text, text2);
            if (b && !a) (*open_n)++;
            if (a && !b) strict++;
        }
    free_zone_config(zs);
    free_zone_config(zn);
    zone_ext_shared_unref(rx);
    if (rx2) zone_ext_shared_unref(rx2);
    free_server_config_fields(&s);
    return strict;
}

/* The same decision made from the text of the list, for a zone of the file: a client is compared with what the manual says and not with the code that decides (primary and secondary can be wrong together).
 * One list, *p behind its brace: > 0 the first element that matches is not negated, < 0 it is, 0 none.  what: REF_ALL, REF_ADDR (no key matches), REF_KEY (what lets an address in is passed over: only a key is taken, and what refuses everybody ends the list as ever), REF_EVERY (for a negated list in it: > 0 when the list matches the key from every address) or REF_LIVE (> 0: there is a key that is not behind `none`, negated or not) */
enum { REF_ALL, REF_ADDR, REF_KEY, REF_LIVE, REF_EVERY };
#define REF_NN "192.0.2.0/24; key \"k\"; }"
#define REF_KK "!{ !key \"k\"; any; }; 10.0.0.0/8; }"          /* an address of 10.0.0.0/8 and the key k */
#define REF_NK "!key \"k\"; any; }"
#define REF_ACLS "acl nn { " REF_NN ";\nacl kk { " REF_KK ";\nacl nk { " REF_NK ";\n"
static int ref_match(const char **p, const char *ip, const char *key, int what) {
    int r = 0;
    for (;;) {
        while (**p == ' ' || **p == ';') (*p)++;
        if (**p == '\0' || **p == '}') { if (**p) (*p)++; return r; }
        const bool bang = **p == '!';
        if (bang) (*p)++;
        bool neg = bang, m = false;
        if (**p == '{') {
            (*p)++;
            m = ref_match(p, ip, key, what == REF_KEY && neg ? REF_EVERY : what) > 0 || (what == REF_EVERY && neg);
            if (what == REF_LIVE) neg = false;
        } else {
            char w[64], kn[8];
            size_t n = strcspn(*p, ";");
            snprintf(w, sizeof(w), "%.*s", (int)n, *p);
            *p += n;
            if (strcmp(w, "nn") == 0 || strcmp(w, "kk") == 0 || strcmp(w, "nk") == 0) {
                const char *nn = strcmp(w, "nn") == 0 ? REF_NN : w[0] == 'k' ? REF_KK : REF_NK;
                m = ref_match(&nn, ip, key, what == REF_KEY && neg ? REF_EVERY : what) > 0 || (what == REF_EVERY && neg);
                if (what == REF_LIVE) neg = false;
            } else if (sscanf(w, "key \"%7[^\"]\"", kn) == 1) {
                m = what == REF_LIVE || (what != REF_ADDR && key && strcmp(kn, key) == 0);
                if (what == REF_LIVE) neg = false;
            } else if (strcmp(w, "any") == 0 || strcmp(w, "none") == 0) {
                if (w[0] == 'n') neg = !neg;
                m = what < REF_KEY || what == REF_EVERY || neg;                 /* `none` ends the list for a key as well; `any` does not name it */
            } else {
                char *one[1] = { w };
                m = what == REF_EVERY ? neg : what == REF_KEY ? neg && strcmp(w, "::/0") == 0 : what < REF_KEY && ip && check_acl(ip, one, 1);      /* (!::/0 stands behind !0.0.0.0/0 here: nobody) */
            }
        }
        if (m && r == 0) r = neg ? -1 : 1;                  /* (read on: the end of the list is still to be found) */
    }
}

static bool ref_addrs(const char *list) { return !list[strspn(list, " ")] || strpbrk(list, "0123456789") || strstr(list, "any") || strstr(list, "none") || strstr(list, "nn") || strstr(list, "kk") || strstr(list, "nk"); }

/* list: of the statement in force, front: what stands before it, match: transfer-acl-match any (1), all (2); zk: the tsig-key of the zone where it counts */
static bool ref_allows(const char *list, const char *front, int match, const char *zk, const char *ip, const char *key, const xfr_via_t *via) {
    const char *p1 = list, *p2 = list, *p3 = list, *p5 = list;
    const int m = ref_match(&p1, ip, key, REF_ALL), a = ref_match(&p2, ip, key, REF_ADDR);
    const bool zs = zk && key && strcmp(zk, key) == 0, only = key && m > 0 && ref_match(&p5, ip, NULL, REF_ALL) <= 0;      /* the list asks this address for the key */
    const bool k = zs || only || (key && ref_match(&p3, NULL, key, REF_KEY) > 0);      /* ... or it is a key of the list */
    const bool addrs = ref_addrs(list);
    if ((strstr(front, "port 53") && via->port != 53) || (strstr(front, "port 853") && via->port != 853)) return false;
    if (strstr(front, "tcp") && via->transport != XFR_OVER_TCP) return false;
    if (strstr(front, "tls") && (via->transport != XFR_OVER_TLS || !(via->client_cert || k))) return false;
    /* `any` does not split a list with a negated key into addresses and keys */
    if (match == 0 || (match == 1 && (strstr(list, "!key") || strstr(list, "!{ key") || strstr(list, "!nn") || strstr(list, "kk") || strstr(list, "nk")))) return zk && addrs ? m > 0 && k : m > 0 || zs;
    const char *p4 = list;
    const bool keys = zk || ref_match(&p4, ip, NULL, REF_LIVE) > 0;      /* a kind of entry that is not there is not asked for */
    if (addrs && keys) return match == 1 ? a > 0 || k : a > 0 && k && m >= 0;
    return addrs ? a > 0 : keys && k;
}

/* the clients about whom the primary decides otherwise than ref_allows() */
static int ref_compare(const server_config_t *p, const zone_config_t *zp, const char *view, const char *list, const char *front, int match, const char *zk, const char *conf) {
    static const char *const clients[] = { "10.1.1.1", "10.1.2.2", "10.2.2.2", "192.0.2.5", "198.51.100.1", "2001:db8::1" };
    static const char *const signer[] = { NULL, "k", "j", "f" };
    static const xfr_via_t vias[] = { { XFR_OVER_TCP, 53, false }, { XFR_OVER_TCP, 54, false }, { XFR_OVER_TLS, 853, false }, { XFR_OVER_TLS, 853, true }, { XFR_OVER_UDP, 53, false } };
    int bad = 0;
    for (size_t c = 0; c < sizeof(clients) / sizeof(clients[0]); c++)
        for (size_t k = 0; k < sizeof(signer) / sizeof(signer[0]); k++)
            for (size_t v = 0; v < sizeof(vias) / sizeof(vias[0]); v++) {
                const bool got = zone_transfer_acl_allows_in_view(p, zp, view, clients[c], signer[k], &vias[v]);
                if (got == ref_allows(list, front, match, zk, clients[c], signer[k], &vias[v])) continue;
                if (!bad++) printf("  [FAIL] %s signed with %s (transport %d, port %d, certificate %d): %s; list %s { %s } in %s\n", clients[c], signer[k] ? signer[k] : "nothing", (int)vias[v].transport,
                                   (int)vias[v].port, vias[v].client_cert, got ? "let in" : "refused", front, list, conf);
            }
    return bad;
}

static uint32_t decide_rnd(uint32_t *s, uint32_t n) {
    *s ^= *s << 13; *s ^= *s >> 17; *s ^= *s << 5;
    return *s % n;
}

static void test_secondary_decides_as_primary(void) {
    printf("[TEST] settings for the secondaries: primary and secondary decide alike about allow-transfer...\n");
    char text[4096], conf[4096];
    server_config_t p;
    int open_n;
    static const char *const own[] = { NULL, "k", "f" };       /* the tsig-key of the secondary: none, a key of the lists, a key of no list */

    /* database zones: { zone's statements, ceiling, further database statements, what is sent, the same decision for every client } */
    static const struct { const char *zone, *ceiling, *more, *sent; bool same; } db[] = {
        { "allow-transfer { 10.0.0.0/8; key k; };", "192.0.2.0/24; key \"k\";", "", "allow-transfer { 10.0.0.0/8; key \"k\"; };\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; };", "10.0.0.0/8;", "", "allow-transfer { 10.0.0.0/8; key \"k\"; };\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; };", "192.0.2.0/24; key \"j\";", "", "allow-transfer { none; };\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; key j; };", "192.0.2.0/24; key \"k\";", "", "allow-transfer { 10.0.0.0/8; key \"k\"; };\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; key j; };", "10.0.0.0/8; key \"k\";", "", "allow-transfer { 10.0.0.0/8; key \"k\"; key \"j\"; };\n", true },
        { "allow-transfer { 10.0.0.0/8; 192.0.2.0/24; key k; key j; };", "192.0.2.0/24;", "", "allow-transfer { 192.0.2.0/24; key \"k\"; key \"j\"; };\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; }; transfer-acl-match any;", "10.0.0.0/8; key \"k\";", "", "allow-transfer { 10.0.0.0/8; key \"k\"; };\ntransfer-acl-match any;\n", true },
        { "allow-transfer { 10.0.0.0/8; };", "192.0.2.0/24; key \"k\";", "", "allow-transfer { 10.0.0.0/8; key \"k\"; };\ntransfer-acl-match all;\n", true },
        { "allow-transfer { key k; };", "192.0.2.0/24; key \"j\";", "", "allow-transfer { 192.0.2.0/24; key \"k\"; };\ntransfer-acl-match all;\n", true },
        { "allow-transfer { 10.0.0.0/8; };", "10.0.0.0/8; key \"k\";", "acl-ceiling-match all;", "allow-transfer { 10.0.0.0/8; key \"k\"; };\ntransfer-acl-match all;\n", true },
        { "allow-transfer { key k; };", "10.0.0.0/8; key \"k\"; key \"j\";", "acl-ceiling-match all;", "allow-transfer { 10.0.0.0/8; key \"k\"; };\ntransfer-acl-match all;\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; }; transfer-acl-match any;", "any; key \"k\";", "acl-ceiling-match all;", "allow-transfer { any; key \"k\"; };\ntransfer-acl-match all;\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; }; transfer-acl-match any;", "any; key \"k\"; key \"j\";", "acl-ceiling-match all;", "allow-transfer { 10.0.0.0/8; key \"k\"; key \"j\"; };\ntransfer-acl-match all;\n", false },
        { "allow-transfer { 10.0.0.0/8; key k; };", "10.0.0.0/8; key \"j\";", "acl-ceiling-match all;", "allow-transfer { none; };\n", true },
        { "also-notify { 192.0.2.7; };", "10.0.0.0/8; key \"k\";", "", "allow-transfer { none; };\n", true },
        { "also-notify { 192.0.2.7; };", "10.0.0.0/8; key \"k\";", "acl-ceiling-match all;", "allow-transfer { none; };\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; }; transfer-acl-match any;", "192.0.2.0/24; key \"j\";", "", "allow-transfer { none; };\n", false },
        /* `!none` is `any`, in the ceiling too */
        { "allow-transfer { key k; };", "!none; key \"j\";", "", "allow-transfer { any; key \"k\"; };\ntransfer-acl-match all;\n", true },
        { "allow-transfer { 10.0.0.0/8; key k; };", "!10.1.1.1; !none;", "", "allow-transfer { none; };\n", false },
        { "allow-transfer { 10.0.0.0/8; !none; };", "10.0.0.0/8;", "", "allow-transfer { 10.0.0.0/8; };\n", true },
        { "allow-transfer { 10.0.0.0/8; key ghost; };", "10.0.0.0/8;", "", "allow-transfer { none; };\n", true },
        { "allow-transfer { 10.0.0.0/8; key ghost; }; transfer-acl-match any;", "10.0.0.0/8;", "", "allow-transfer { none; };\n", true },
    };
    for (size_t i = 0; i < sizeof(db) / sizeof(db[0]); i++) {
        snprintf(conf, sizeof(conf), "%soptions { database { driver sqlite3; database-file \"/nonexistent\"; acl-ceiling { %s }; %s }; };", DECIDE_KEYS, db[i].ceiling, db[i].more);
        if (!parse_ok(conf, &p)) continue;
        zone_config_t *z = db_zone_from(db[i].zone);
        for (int k = 0; k < 3; k++) {
            int strict = z ? decide_compare(&p, z, NULL, DECIDE_KEYS, own[k], text, sizeof(text), &open_n) : -1;
            CHECK_MSG(strict >= 0 && open_n == 0 && (strict == 0) == db[i].same, "%s ceiling { %s } %s: %d only at the primary, %d only at the secondary: %s", db[i].zone, db[i].ceiling, db[i].more, strict, open_n, text);
            CHECK_MSG(strncmp(text, db[i].sent, strlen(db[i].sent)) == 0, "%s ceiling { %s } %s: sent %s", db[i].zone, db[i].ceiling, db[i].more, text);
        }
        free_zone_config(z);
        free_server_config_fields(&p);
    }

    /* ecs-trusted-resolvers of a database zone, cut at the ceiling: never a resolver that the primary does not believe */
    static const struct { const char *l, *ceiling, *sent; } ecs[] = {
        { "!none;", "10.0.0.0/8;", "ecs-trusted-resolvers { none; };\n" },
        { "!none;", "any;", "ecs-trusted-resolvers { any; };\n" },
        { "!none;", "!none;", "ecs-trusted-resolvers { any; };\n" },
        { "10.1.0.0/16; !none;", "10.0.0.0/8;", "ecs-trusted-resolvers { 10.1.0.0/16; };\n" },
        { "!none; 10.1.0.0/16;", "10.0.0.0/8;", "ecs-trusted-resolvers { 10.1.0.0/16; };\n" },
        { "!10.1.0.0/16; !none;", "any;", "ecs-trusted-resolvers { !10.1.0.0/16; any; };\n" },
        { "10.1.0.0/16; none; any;", "any;", "ecs-trusted-resolvers { 10.1.0.0/16; };\n" },
        { "none;", "any;", "ecs-trusted-resolvers { none; };\n" },
    };
    for (size_t i = 0; i < sizeof(ecs) / sizeof(ecs[0]); i++) {
        char set[200];
        snprintf(conf, sizeof(conf), "options { database { driver sqlite3; database-file \"/nonexistent\"; acl-ceiling { %s }; }; };", ecs[i].ceiling);
        if (!parse_ok(conf, &p)) continue;
        snprintf(set, sizeof(set), "ecs-trusted-resolvers { %s };", ecs[i].l);
        zone_config_t *z = db_zone_from(set);
        if (z) (void)zone_settings_render(&p, z, false, text, sizeof(text));
        CHECK_MSG(z && strstr(text, ecs[i].sent), "%s ceiling { %s }: sent %s", set, ecs[i].ceiling, text);
        CHECK_MSG(z && zone_trusted_render(&p, z, text, sizeof(text)) == strlen(ecs[i].sent) && strcmp(text, ecs[i].sent) == 0, "%s ceiling { %s }: by itself %s", set, ecs[i].ceiling, text);      /* (Extended AXFR v2) */
        free_zone_config(z);
        free_server_config_fields(&p);
    }
    if (parse_ok("options { ecs-trusted-resolvers { !none; }; }; " ZONE_MIN, &p)) {
        (void)zone_settings_render(&p, first_zone(&p), false, text, sizeof(text));
        CHECK_MSG(strstr(text, "ecs-trusted-resolvers { any; };\n"), "%s", text);
        CHECK(zone_trusted_render(&p, NULL, text, sizeof(text)) > 0 && strcmp(text, "ecs-trusted-resolvers { any; };\n") == 0);
        free_server_config_fields(&p);
    }

    if (parse_ok("options { ecs-trusted-resolvers { 192.0.2.1; 192.0.2.2; 192.0.2.3; 192.0.2.4; }; }; " ZONE_MIN, &p)) {      /* a list that does not fit is not cut short */
        CHECK(zone_trusted_render(&p, first_zone(&p), text, 64) > 0 && strcmp(text, "ecs-trusted-resolvers { none; };\n") == 0);
        free_server_config_fields(&p);
    }
    if (parse_ok(ZONE_MIN, &p)) {
        CHECK(zone_trusted_render(&p, first_zone(&p), text, sizeof(text)) == 0 && text[0] == '\0');
        free_server_config_fields(&p);
    }

    /* zones of the file: what is written in options, in the view and in the zone, and what is sent */
    static const aml_iface_t ifs[1] = { { .family = AF_INET, .addr = { 10, 1, 1, 1 }, .mask = { 255, 255 } } };
    aml_set_interfaces(ifs, 1);      /* localhost, localnets */
    static const struct { const char *options, *view, *zone, *sent; bool same; } fz[] = {
        { "", "", "type slave; masters { 192.0.2.1; }; tsig-key \"k\"; allow-transfer { 10.0.0.0/8; };", "allow-transfer { 10.0.0.0/8; key \"k\"; };\n", true },
        { "", "", "type master; tsig-key \"k\"; allow-transfer { 10.0.0.0/8; };", "allow-transfer { 10.0.0.0/8; key \"k\"; };\n", true },
        { "allow-transfer { 10.0.0.0/8; };", "", "type master; tsig-key \"k\";", "allow-transfer { 10.0.0.0/8; key \"k\"; };\n", true },
        { "", "allow-transfer { { !10.1.1.1; 10.0.0.0/8; }; };", "type master; tsig-key \"k\";", "allow-transfer { !10.1.1.1; 10.0.0.0/8; key \"k\"; };\n", true },
        { "allow-transfer { !key \"j\"; any; };", "", "type master; tsig-key \"k\";", "allow-transfer { none; };\n", false },
        { "allow-transfer { !{ localhost; }; localnets; };", "", "type master; tsig-key \"k\";", "allow-transfer { !10.1.1.1/32; 10.1.1.1/16; key \"k\"; };\n", true },
        { "allow-transfer { 10.0.0.0/8; };", "", "type master; tsig-key \"k\"; transfer-acl-match any;", "allow-transfer { 10.0.0.0/8; key \"k\"; };\ntransfer-acl-match any;\n", true },
        { "", "", "type master; tsig-key \"k\";", "allow-transfer { key \"k\"; };\n", true },
        { "allow-transfer { any; };", "", "type master; allow-transfer { };", "allow-transfer { none; };\n", true },
        { "allow-transfer { any; };", "", "type master; allow-transfer { !key \"k\"; };", "allow-transfer { none; };\n", true },
        { "allow-transfer { any; };", "", "type master; allow-transfer { !{ any; }; };", "allow-transfer { none; };\n", true },
        { "", "", "type master; allow-transfer { }; tsig-key \"k\";", "allow-transfer { none; };\n", true },
        /* `none` ends the list; it is not written in front of the keys, where it would end the list of the secondary */
        { "", "", "type master; allow-transfer { none; key \"k\"; 10.0.0.0/8; };", "allow-transfer { none; };\n", true },
        { "", "", "type master; allow-transfer { key \"k\"; none; 10.0.0.0/8; };", "allow-transfer { key \"k\"; };\ntransfer-acl-match any;\n", true },
        { "", "", "type master; allow-transfer { 10.0.0.0/8; none; }; tsig-key \"k\";", "allow-transfer { 10.0.0.0/8; key \"k\"; };\n", true },
        { "allow-transfer { none; 10.0.0.0/8; };", "", "type master; tsig-key \"k\";", "allow-transfer { none; };\n", true },
        { "", "allow-transfer { { none; key \"j\"; }; 10.0.0.0/8; none; key \"j\"; };", "type master; tsig-key \"k\"; transfer-acl-match any;", "allow-transfer { 10.0.0.0/8; key \"k\"; };\ntransfer-acl-match any;\n", true },
        /* the port and the transport of the list that decides, wherever it is written */
        { "", "", "type master; allow-transfer transport tls { key \"k\"; };", "allow-transfer transport tls { key \"k\"; };\n", true },
        { "allow-transfer port 853 transport tls { key \"j\"; };", "", "type master; tsig-key \"k\";", "allow-transfer port 853 transport tls { key \"j\"; key \"k\"; };\n", true },
        { "allow-transfer { any; };", "allow-transfer transport tcp { 10.0.0.0/8; };", "type master; tsig-key \"k\";", "allow-transfer transport tcp { 10.0.0.0/8; key \"k\"; };\n", true },
        { "allow-transfer transport tls { any; key \"k\"; };", "", "type master; allow-transfer { };", "allow-transfer { none; };\n", true },
        { "", "", "type master; allow-transfer { 10.0.0.0/8; key \"k\"; };", "allow-transfer { 10.0.0.0/8; key \"k\"; };\ntransfer-acl-match any;\n", true },
        { "", "", "type master; allow-transfer { 10.0.0.0/8; key \"k\"; }; transfer-acl-match all;", "allow-transfer { 10.0.0.0/8; key \"k\"; };\ntransfer-acl-match all;\n", true },
        { "", "", "type master; allow-transfer { !10.1.1.1; 10.0.0.0/8; key \"k\"; };", "allow-transfer { !10.1.1.1; 10.0.0.0/8; key \"k\"; };\n", false },
        { "", "", "type master; allow-transfer { !10.1.1.1; key \"k\"; };", "allow-transfer { none; };\n", false },
        { "", "", "type master; allow-transfer { !10.1.1.1; key \"k\"; }; transfer-acl-match any;", "allow-transfer { !10.1.1.1; key \"k\"; };\ntransfer-acl-match any;\n", true },
        { "", "", "type master; allow-transfer { 10.0.0.0/8; key \"j\"; }; tsig-key \"k\";", "allow-transfer { 10.0.0.0/8; key \"j\"; key \"k\"; };\n", false },
        { "", "", "type master; allow-transfer { 10.0.0.0/8; key \"j\"; none; any; }; tsig-key \"k\";", "allow-transfer { 10.0.0.0/8; key \"j\"; key \"k\"; };\n", false },
        { "", "", "type master; allow-transfer { { !10.1.1.1; 10.0.0.0/8; }; any; };", "allow-transfer { !10.1.1.1; 10.0.0.0/8; any; };\n", false },
        { "", "", "type master; allow-transfer { any; key \"j\"; }; tsig-key \"k\";", "allow-transfer { any; key \"j\"; key \"k\"; };\n", true },
    };
    for (size_t i = 0; i < sizeof(fz) / sizeof(fz[0]); i++) {
        snprintf(conf, sizeof(conf), "%soptions { %s };\nview \"w\" { match-clients { any; }; %s zone \"z.test\" { file \"z\"; %s }; };", DECIDE_KEYS, fz[i].options, fz[i].view, fz[i].zone);
        if (!parse_ok(conf, &p)) continue;
        for (int k = 0; k < 3; k++) {
            int strict = decide_compare(&p, first_zone(&p), "w", DECIDE_KEYS, own[k], text, sizeof(text), &open_n);
            CHECK_MSG(strict >= 0 && open_n == 0 && (strict == 0) == fz[i].same, "%s: %d only at the primary, %d only at the secondary: %s", conf, strict, open_n, text);
            CHECK_MSG(strncmp(text, fz[i].sent, strlen(fz[i].sent)) == 0, "%s: sent %s", conf, text);
        }
        CHECK_MSG(zone_settings_say_transfer(&p, first_zone(&p), "w") == !(strstr(fz[i].options, "!key") || strstr(fz[i].zone, "!key") || strstr(fz[i].zone, "!{ any") || !fz[i].same), "%s", conf);
        free_server_config_fields(&p);
    }
    aml_set_interfaces(NULL, 0);
    /* nothing is written in the zone: nothing is said */
    if (parse_ok("options { allow-transfer { 10.0.0.0/8; }; }; " ZONE_MIN, &p)) {
        CHECK(decide_compare(&p, first_zone(&p), NULL, DECIDE_KEYS, NULL, text, sizeof(text), &open_n) == -1 && !strstr(text, "transfer"));
        free_server_config_fields(&p);
    }
    /* a zone shared with a view that has a list of its own there (in-view-settings view), and with one that has none */
    snprintf(conf, sizeof(conf), "%sview \"v1\" { match-clients { 10.0.0.0/8; }; zone \"z.test\" { type master; file \"z\"; allow-transfer { any; }; }; };\n"
             "view \"v2\" { match-clients { any; }; in-view-settings view; zone \"z.test\" { in-view \"v1\"; allow-transfer transport tcp { 192.0.2.0/24; key \"j\"; }; }; };\n"
             "view \"v3\" { match-clients { any; }; zone \"z.test\" { in-view \"v1\"; }; };", DECIDE_KEYS);
    if (parse_ok(conf, &p)) {
        CHECK(decide_compare(&p, first_zone(&p), "v1", DECIDE_KEYS, NULL, text, sizeof(text), &open_n) == 0 && open_n == 0 && strstr(text, "allow-transfer { any; };\n"));
        CHECK(decide_compare(&p, first_zone(&p), "v2", DECIDE_KEYS, NULL, text, sizeof(text), &open_n) == 0 && open_n == 0 && strstr(text, "allow-transfer transport tcp { 192.0.2.0/24; key \"j\"; };\ntransfer-acl-match any;\n"));
        CHECK(decide_compare(&p, first_zone(&p), "v3", DECIDE_KEYS, NULL, text, sizeof(text), &open_n) == 0 && open_n == 0 && strstr(text, "allow-transfer { any; };\n"));
        /* a text that does not fit: the list is not left out without a word */
        CHECK(zone_settings_render_in_view(&p, first_zone(&p), "v2", false, text, 70) == (size_t)-1 && strcmp(text, "allow-transfer { none; };\n" KARIDNS_SETTINGS_WHOLE) == 0);
        CHECK(zone_settings_render(&p, first_zone(&p), false, text, 20) == (size_t)-1 && text[0] == '\0');
        free_server_config_fields(&p);
    }

    /* A text of 0.7 does not say that the tsig-key of the primary was a condition of its list: until the zone comes from a newer sender the secondary's own tsig-key stays the condition that it was in 0.7,
     * and it is sent on */
    static const struct { const char *text; bool addr, addr_k, k; } old[] = {
        { "allow-transfer { 10.0.0.0/8; };\n", false, true, false },
        { "allow-transfer { 10.0.0.0/8; };\n" KARIDNS_SETTINGS_WHOLE, true, true, false },
        { "allow-transfer { 10.0.0.0/8; };\n" KARIDNS_SETTINGS_WHOLE "zone-udp-bufsize 1232;\n", false, true, false },      /* (only as the last line) */
        { "allow-transfer { 10.0.0.0/8; key \"j\"; };\n", false, true, false },
        { "allow-transfer { none; };\n", false, false, false },
        /* a list that lets nobody in, and one with a key that is not known here: nobody, whatever transfer-acl-match says */
        { "allow-transfer { none; };\ntransfer-acl-match any;\n", false, false, false },
        { "allow-transfer { 10.0.0.0/8; key \"ghost\"; };\ntransfer-acl-match any;\n", false, false, false },
        { "allow-transfer { 10.0.0.0/8; key \"ghost\"; };\n", false, false, false },
        { "allow-transfer { 10.0.0.0/8; key \"j\"; };\ntransfer-acl-match any;\n", true, true, true },
    };
    for (size_t i = 0; i < sizeof(old) / sizeof(old[0]); i++) {
        static const xfr_via_t tcp = { XFR_OVER_TCP, 53, false };
        char err[200];
        zone_ext_shared_t *rx = db_parse_quiet(old[i].text, err, sizeof(err)), *rx2 = NULL;
        CHECK(rx != NULL);
        if (!rx) continue;
        if (parse_ok(DECIDE_KEYS "zone \"z.test\" { type slave; masters { 192.0.2.1; }; tsig-key \"k\"; };", &p)) {
            zone_config_t *z = zone_config_with_received("z.test.", first_zone(&p), &rx->ext, &p, err, sizeof(err)), *next = NULL;
            if (z && zone_settings_render(&p, z, false, text, sizeof(text)) > 0 && (rx2 = db_parse_quiet(text, err, sizeof(err))) != NULL)
                next = zone_config_with_received("z.test.", first_zone(&p), &rx2->ext, &p, err, sizeof(err));
            const zone_config_t *const both[2] = { z, next };
            for (int n = 0; n < 2; n++)
                CHECK_MSG(both[n] && zone_transfer_acl_allows_in_view(&p, both[n], NULL, "10.1.1.1", NULL, &tcp) == old[i].addr && zone_transfer_acl_allows_in_view(&p, both[n], NULL, "10.1.1.1", "k", &tcp) == old[i].addr_k &&
                          zone_transfer_acl_allows_in_view(&p, both[n], NULL, "192.0.2.9", "k", &tcp) == old[i].k, "%s%s, sent on as %s", n ? "sent on: " : "", old[i].text, text);
            free_zone_config(z);
            free_zone_config(next);
            free_server_config_fields(&p);
        }
        zone_ext_shared_unref(rx);
        if (rx2) zone_ext_shared_unref(rx2);
    }

    /* lists, ceilings and options by chance; a key that the primary or the secondary does not have */
    static const char *const el[] = { "10.0.0.0/8;", "10.1.0.0/16;", "!10.1.0.0/16;", "!10.1.1.1;", "192.0.2.0/24;", "any;", "none;", "key \"k\";", "key \"j\";", "!none;",   /* (a ceiling takes these) */
                                      "!{ !key \"k\"; any; }; 10.0.0.0/8;", "!{ !key \"j\"; any; }; 192.0.2.0/24;", "!{ !10.0.0.0/8; any; }; key \"j\";", "{ !{ !key \"j\"; any; }; 10.0.0.0/8; };", "kk;", "!nk; 10.0.0.0/8;", "!nk;", "!{ any; };", "!{ !key \"j\"; any; };", "!0.0.0.0/0; !::/0;", "!{ !key \"k\"; any; };",
                                      "!key \"k\";", "!key \"j\";", "!{ !key \"k\"; };", "!{ key \"j\"; };", "{ !key \"k\"; key \"j\"; };", "!{ !10.1.0.0/16; any; };",
                                      "{ 10.1.0.0/16; key \"j\"; };", "!{ 10.1.0.0/16; };", "{ !10.1.1.1; 10.0.0.0/8; };", "nn;", "!nn;", "2001:db8::/32;", "none;", "{ none; key \"k\"; };", "{ key \"j\"; !any; 10.0.0.0/8; };", "!{ none; };" };
    enum { EL_CEILING = 10 };
    /* (the listeners are there for transport tls: an address in such a list needs one that asks for a certificate) */
    static const char *const front[] = { "", "", "", "transport tcp", "transport tls", "port 853 transport tls", "port 53" };
#define DECIDE_LISTEN "listen-on { any; }; listen-on tls t { any; }; "
#define DECIDE_TLS "tls t { cert-file \"c\"; key-file \"k\"; ca-file \"ca\"; };\n"
    static const char *const match[] = { "", "transfer-acl-match any;", "transfer-acl-match all;" };
    uint32_t seed = 20261226;
    int compared = 0, same = 0, only_primary = 0, only_secondary = 0, by_text = 0, stubs = 0, wrong = 0, silent = 0, warned = 0, needless = 0;
    for (int it = 0; it < 8000; it++) {
        char l[400] = "", l2[400] = "", c[400] = "", st[600], st2[600];
        for (uint32_t i = 0, n = decide_rnd(&seed, 5); i < n; i++) strcat(l, el[decide_rnd(&seed, sizeof(el) / sizeof(el[0]))]);
        const char *const fr = front[decide_rnd(&seed, sizeof(front) / sizeof(front[0]))];
        for (uint32_t i = 0, n = 1 + decide_rnd(&seed, 3); i < n; i++) strcat(c, el[decide_rnd(&seed, EL_CEILING)]);
        for (uint32_t i = 0, n = 1 + decide_rnd(&seed, 2); i < n; i++) strcat(l2, el[decide_rnd(&seed, sizeof(el) / sizeof(el[0]))]);
        const char *m = match[decide_rnd(&seed, 3)], *skeys = decide_rnd(&seed, 8) ? DECIDE_KEYS : DECIDE_KEY_K;
        const char *const fr2 = front[decide_rnd(&seed, sizeof(front) / sizeof(front[0]))];
        const uint32_t where = decide_rnd(&seed, 9);        /* 0-2: a database zone; 3-5: the list is the zone's, the view's or that of options; 6-7: the list of a stub (in-view-settings view) over a zone of the file, or one of the database (8) */
        const bool db_zone = where < 3 || where == 8, stub = where >= 6;
        const bool tk = decide_rnd(&seed, 2), slave = decide_rnd(&seed, 2);
        const char *const fetch = own[decide_rnd(&seed, 3)];
        snprintf(st, sizeof(st), "allow-transfer %s { %s };", fr, l);
        snprintf(st2, sizeof(st2), "allow-transfer %s { %s };", fr2, l2);
        const bool own2 = stub && decide_rnd(&seed, 2);     /* the zone behind the stub has a list too */
        if (stub)
            snprintf(conf, sizeof(conf), "%s" DECIDE_TLS REF_ACLS "options { " DECIDE_LISTEN "%s };\nview \"v\" { match-clients { none; }; %s%s%s%s%s%s };\n"
                     "view \"w\" { match-clients { any; }; in-view-settings view; zone \"z.test\" { in-view \"v\"; %s }; };", DECIDE_KEYS,
                     db_zone ? "database { driver sqlite3; database-file \"/nonexistent\"; acl-ceiling { 10.0.0.0/8; key \"k\"; }; };" : "",
                     db_zone ? "" : "zone \"z.test\" { file \"z\"; type ", db_zone ? "" : slave ? "slave; masters { 192.0.2.1; };" : "master;", !db_zone && own2 ? st2 : "", db_zone ? "" : m,
                     !db_zone && tk ? "tsig-key \"k\";" : "", db_zone ? "" : "};", st);
        else if (where < 3)
            snprintf(conf, sizeof(conf), "%s" DECIDE_TLS "options { " DECIDE_LISTEN "database { driver sqlite3; database-file \"/nonexistent\"; acl-ceiling { %s }; %s }; };", decide_rnd(&seed, 6) ? DECIDE_KEYS : DECIDE_KEY_K, c,
                     decide_rnd(&seed, 2) ? "acl-ceiling-match all;" : "");
        else
            snprintf(conf, sizeof(conf), "%s" DECIDE_TLS REF_ACLS "options { " DECIDE_LISTEN "%s };\nview \"w\" { match-clients { any; }; %s zone \"z.test\" { type %s file \"z\"; %s %s %s }; };", DECIDE_KEYS,
                     where == 5 ? st : "", where == 4 ? st : "", slave ? "slave; masters { 192.0.2.1; };" : "master;", where == 3 ? st : "", m, tk ? "tsig-key \"k\";" : "");
        if (parse_quiet(conf, &p) != 0) continue;
        zone_config_t *z = NULL;
        if (db_zone) {
            char err[200];
            if (where < 3) snprintf(st, sizeof(st), "allow-transfer %s { %s }; %s", fr, l, m);
            else snprintf(st, sizeof(st), "masters { 192.0.2.1; }; %s %s %s", tk ? "tsig-key \"k\";" : "", own2 ? "allow-transfer { 10.0.0.0/8; key \"k\"; };" : "", m);
            zone_ext_shared_t *sh = db_parse_quiet(st, err, sizeof(err));
            if (sh && (z = calloc(1, sizeof(*z))) != NULL) {
                z->domain = strdup("z.test.");
                z->type = strdup("master");
                z->ext = &sh->ext;
                z->ext_shared = true;
            }
        }
        const zone_config_t *zp = db_zone ? z : first_zone(&p);
        int strict = zp ? decide_compare(&p, zp, where < 3 ? NULL : "w", skeys, fetch, text, sizeof(text), &open_n) : -1;
        if (zp && where >= 3) {
            by_text++;
            stubs += stub;
            if (ref_compare(&p, zp, "w", l, fr, !m[0] || (where == 8 && strstr(m, "any")) ? 0 : strstr(m, "any") ? 1 : 2, tk && (!stub || (where < 8 && ref_addrs(l) && !strstr(m, "any"))) ? "k" : NULL, conf)) wrong++;
        }
        /* the settings of a zone of the file refuse somebody at a secondary with the same keys: zone_settings_say_transfer() knows it */
        if (strict >= 0 && !db_zone && strcmp(skeys, DECIDE_KEYS) == 0) {
            const bool say = zone_settings_say_transfer(&p, zp, "w");
            if (strict && say) {
                silent++;
                printf("  [FAIL] nothing is said about %d clients that the secondary refuses: %s sent %s\n", strict, conf, text);
            }
            warned += !say;
            needless += !say && !strict;
        }
        if (strict >= 0) {
            compared++;
            if (open_n) {
                only_secondary++;
                printf("  [FAIL] a client the primary refuses: %s zone { %s } sent %s\n", conf, st, text);
            } else if (strict) {
                only_primary++;
            } else {
                same++;
            }
        }
        free_zone_config(z);
        free_server_config_fields(&p);
    }
    printf("  -> %d zones by chance: %d decide alike, %d refuse somebody at the secondary, %d let somebody in\n", compared, same, only_primary, only_secondary);
    printf("  -> %d of them compared with the text of their list (%d of an in-view zone), %d decided otherwise\n", by_text, stubs, wrong);
    printf("  -> %d lists that the settings cannot say, %d of them without a client here that shows it; %d without a word\n", warned, needless, silent);
    CHECK(only_secondary == 0 && wrong == 0 && silent == 0 && warned > needless);
    CHECK(compared > 3000 && same > compared * 7 / 10 && by_text > 2000 && stubs > 800);
}


int main(void) {
    printf("=== Starting Config Directive Tests ===\n");
    test_bind_920_options();
    test_bind_modules();
    test_view_rate_limit();
    test_r3_pr3_config();
    test_review_lows_g4();
    test_in_view();
    test_bind_option_values_update_policy();
    test_bind_option_values_catalog_zones();
    test_bind_option_values_dnstap();
    test_bind_option_values_aliases();
    test_bind_option_values_tcp();
    test_bind_option_values_minimal_chaos();
    test_bind_option_values_zone();
    test_bind_option_values_limits();
    test_defaults();
    test_boolean_directives();
    test_numeric_directives();
    test_numeric_directives_invalid();
    test_buffer_sizes();
    test_transport_params();
    test_notify_retry();
    test_ixfr_history_option();
    test_xfr_limits_option();
    test_additional_from_auth();
    test_thread_options();
    test_options_syntax_errors();
    test_ecs_and_location_tags();
    test_ecs_trusted_resolvers();
    test_dnstap_block();
    test_database_block();
    test_zone_types_and_files();
    test_zone_program_and_forward();
    test_program_zone_guard();
    test_publish_feed();
    test_replicate();
    test_remote_control();
    test_zone_rate_limit();
    test_alerts_block();
    test_audit_gemini_config();
    test_acl_lists();
    test_tsig_key_blocks();
    test_control_channel();
    test_control_keys();
    test_control_allow_group();
    test_tsig_key_used();
    test_logging_channels();
    test_structure_and_validation();
    test_config_cidr_matching();
    test_config_negative_patterns();
    test_boolean_statements_everywhere();
    test_logging_category_lists();
    test_zone_type_case();
    test_named_acls();
    test_alias_resolver_option();
    test_alias_max_refresh_option();
    test_db_also_notify_cap_and_exempt_clients();
    test_exempt_clients_match_list();
    test_zone_config_index();
    test_zone_ext_layout();
    test_zone_flat_list_removed();
    test_db_settings_and_acl_match();
    test_db_ecs_trusted();
    test_acl_ceiling_match_and_masters();
    test_refusals_and_limits();
    test_statements_need_a_semicolon();
    test_also_notify_bind();
    test_primaries_and_notify_mode();
    test_primary_settings_unsigned();
    test_strict_options_and_key();
    test_bind_compat_paths();
    test_bind_logging();
    test_low_l1();
    test_low_l1_ceiling();
    test_low_l1_config_body();
    test_secondary_decides_as_primary();

    printf("[*] %d checks, %d failed\n", g_checks, g_failed);
    if (g_failed) {
        printf("=== Config Directive Tests FAILED ===\n");
        return 1;
    }
    printf("=== All Config Directive Tests PASSED ===\n");
    return 0;
}
