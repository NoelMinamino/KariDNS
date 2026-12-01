#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include <stdbool.h>
#include <time.h>

#include "../dns_wire.h"
#include "../dns_config_parser.h"
#include "test_zext.h"
#include "../dns_zone_parser.h"
#include "../dns_utils.h"
#include "../dns_diag.h"

#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#define TTL_NS 259200UL
#define TTL_POSITIVE 86400UL
#define TTL_NEGATIVE 2560UL

// Stub for open_via_dir_cache when running unit tests outside full server
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode;
    (void)writable;
    return open(path, flags);
}

static int test_count = 0;
static int pass_count = 0;

#define TEST_ASSERT(expr, msg) do { \
    test_count++; \
    if (expr) { \
        pass_count++; \
    } else { \
        printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
    } \
} while(0)

/* ============================================================================
 * Test 1: 各種レコードの基本パース検証 (., &, +, =, -, @, ', ^, C, Z, :, %)
 * ============================================================================ */
static void test_basic_records(void) {
    printf("--- Test 1: Basic Records Parsing ---\n");

    const char *data =
        "# Comment line should be ignored\n"
        "\n" // empty line
        "-bad.example.com:1.2.3.4:300\n" // disabled line, skipped
        ".example.com:192.168.1.1:a:259200\n" // SOA + NS + A
        "&sub.example.com:192.168.1.2:ns1.sub:86400\n" // NS + A (x has dot)
        "+www.example.com:192.168.1.10:3600\n" // A
        "=mail.example.com:192.168.1.20:7200\n" // A + PTR
        "@example.com:192.168.1.30:mx1:10:1800\n" // MX + A
        "'txt.example.com:Hello\\040World:300\n" // TXT
        "^ptr.example.com:target.example.com:600\n" // PTR
        "Calias.example.com:www.example.com:1200\n" // CNAME
        "Zcustom.example.com:ns1.custom.example.com:admin.custom.example.com:2026090201:7200:3600:1209600:300:600\n" // Full SOA
        ":ssh.example.com:44:\\002\\011\\001\\012\\023\\045:3600\n" // Generic RR (SSHFP type 44; fingerprint type 9: any size)
        "%l1:192.168\n"; // location directive (a code is 1-2 characters: "loc1" is an error since review Z-6)

    char buf[4096];
    strncpy(buf, data, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';

    zone_arena_t arena;
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .default_origin = "example.com.",
        .err_out = &err
    };

    int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
    TEST_ASSERT(count > 0, "parse_tinydns_data should succeed");
    printf("Parsed %d records into arena (count=%zu)\n", count, arena.count);

    // 検証: SOA for example.com.
    bool found_soa = false;
    bool found_ns = false;
    bool found_glue_a = false;
    bool found_www_a = false;
    bool found_mail_a = false;
    bool found_mx = false;
    bool found_txt = false;
    bool found_cname = false;

    for (size_t i = 0; i < arena.count; i++) {
        dns_record_t *r = &arena.records[i];
        if (r->type_code == 6 && strcmp(r->name, "example.com.") == 0) {
            found_soa = true;
            TEST_ASSERT(strcmp(r->rdata[0], "a.ns.example.com.") == 0, "SOA mname x expansion");
            TEST_ASSERT(strcmp(r->rdata[1], "hostmaster.example.com.") == 0, "SOA rname");
            TEST_ASSERT(r->ttl_value == TTL_NEGATIVE, "SOA TTL default");
        }
        if (r->type_code == 2 && strcmp(r->name, "example.com.") == 0) {
            found_ns = true;
            TEST_ASSERT(strcmp(r->rdata[0], "a.ns.example.com.") == 0, "NS target");
            TEST_ASSERT(r->ttl_value == 259200, "NS TTL");
        }
        if (r->type_code == 1 && strcmp(r->name, "a.ns.example.com.") == 0) {
            found_glue_a = true;
            TEST_ASSERT(strcmp(r->rdata[0], "192.168.1.1") == 0, "Glue A IP");
        }
        if (r->type_code == 1 && strcmp(r->name, "www.example.com.") == 0) {
            found_www_a = true;
            TEST_ASSERT(strcmp(r->rdata[0], "192.168.1.10") == 0, "www A IP");
            TEST_ASSERT(r->ttl_value == 3600, "www A TTL");
        }
        if (r->type_code == 1 && strcmp(r->name, "mail.example.com.") == 0) {
            found_mail_a = true;
            TEST_ASSERT(strcmp(r->rdata[0], "192.168.1.20") == 0, "mail A IP");
            TEST_ASSERT(r->ttl_value == 7200, "mail A TTL");
        }
        if (r->type_code == 15 && strcmp(r->name, "example.com.") == 0) {
            found_mx = true;
            TEST_ASSERT(strcmp(r->rdata[0], "10") == 0, "MX preference");
            TEST_ASSERT(strcmp(r->rdata[1], "mx1.mx.example.com.") == 0, "MX target x expansion");
            TEST_ASSERT(r->ttl_value == 1800, "MX TTL");
        }
        if (r->type_code == 16 && strcmp(r->name, "txt.example.com.") == 0) {
            found_txt = true;
            TEST_ASSERT(strcmp(r->rdata[0], "Hello World") == 0, "TXT octal escape \\040");
            TEST_ASSERT(r->ttl_value == 300, "TXT TTL");
        }
        if (r->type_code == 5 && strcmp(r->name, "alias.example.com.") == 0) {
            found_cname = true;
            TEST_ASSERT(strcmp(r->rdata[0], "www.example.com.") == 0, "CNAME target");
        }
    }

    TEST_ASSERT(found_soa, "Found SOA");
    TEST_ASSERT(found_ns, "Found NS");
    TEST_ASSERT(found_glue_a, "Found Glue A");
    TEST_ASSERT(found_www_a, "Found www A");
    TEST_ASSERT(found_mail_a, "Found mail A");
    TEST_ASSERT(found_mx, "Found MX");
    TEST_ASSERT(found_txt, "Found TXT");
    TEST_ASSERT(found_cname, "Found CNAME");

    zone_arena_destroy(&arena);
}

/* ============================================================================
 * Test 2: TXT 127バイトチャンク分割検証
 * ============================================================================ */
static void test_txt_127_byte_chunking(void) {
    printf("--- Test 2: TXT 127-byte Chunking ---\n");

    // 300バイトのテキスト文字列を作成 (127 + 127 + 46 = 300) -> 3 chunks
    char txt_line[600];
    strcpy(txt_line, "'longtxt.example.com:");
    size_t header_len = strlen(txt_line);
    for (int i = 0; i < 300; i++) {
        txt_line[header_len + i] = 'A' + (i % 26);
    }
    txt_line[header_len + 300] = '\0';
    strcat(txt_line, ":3600\n");

    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };

    int count = parse_tinydns_data(txt_line, strlen(txt_line), &arena, &ctx);
    TEST_ASSERT(count == 1, "parse long TXT");
    TEST_ASSERT(arena.count == 1, "1 record in arena");

    dns_record_t *rec = &arena.records[0];
    TEST_ASSERT(rec->type_code == 16, "Record is TXT");
    TEST_ASSERT(rec->rdata_count == 3, "TXT split into exactly 3 chunks (127+127+46)");
    if (rec->rdata_count == 3) {
        TEST_ASSERT(strlen(rec->rdata[0]) == 127, "Chunk 0 is 127 bytes");
        TEST_ASSERT(strlen(rec->rdata[1]) == 127, "Chunk 1 is 127 bytes");
        TEST_ASSERT(strlen(rec->rdata[2]) == 46, "Chunk 2 is 46 bytes");
    }
    zone_arena_destroy(&arena);

    // 6096バイト超のTXTレコードが拒否されることを検証
    char *huge_txt = malloc(7000);
    if (huge_txt) {
        strcpy(huge_txt, "'overlong.example.com:");
        size_t hlen = strlen(huge_txt);
        for (int i = 0; i < 6200; i++) huge_txt[hlen + i] = 'X';
        huge_txt[hlen + 6200] = '\0';
        strcat(huge_txt, ":3600\n");

        zone_arena_t arena_huge;
        zone_arena_init(&arena_huge);
        parse_error_t err_huge = {0};
        parse_context_t ctx_huge = { .default_origin = "example.com.", .err_out = &err_huge };

        int res_huge = parse_tinydns_data(huge_txt, strlen(huge_txt), &arena_huge, &ctx_huge);
        TEST_ASSERT(res_huge < 0, "Oversized TXT (>6096 bytes) rejected with error");
        zone_arena_destroy(&arena_huge);
        free(huge_txt);
    }
}

/* one tinydns text: the parse result; *msg the error message (or NULL) */
static int g_tdns_code;   /* parse_error_t.diag_code of the last tdns_parse_text() */
static int tdns_parse_text(const char *text, const char **msg, zone_arena_t *arena) {
    static char buf[4096];
    static parse_error_t err;
    snprintf(buf, sizeof(buf), "%s", text);
    zone_arena_init(arena);
    memset(&err, 0, sizeof(err));
    parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };
    int rc = parse_tinydns_data(buf, strlen(buf), arena, &ctx);
    if (msg) *msg = err.error_message;
    g_tdns_code = err.diag_code;
    return rc;
}

/* a line that must fail with a message that contains want */
static void tdns_expect_error(const char *line, const char *want) {
    zone_arena_t arena;
    const char *msg = NULL;
    int rc = tdns_parse_text(line, &msg, &arena);
    bool ok = rc < 0 && msg && strstr(msg, want);
    if (!ok) printf("  line '%s': rc %d, message '%s' (want '%s')\n", line, rc, msg ? msg : "(none)", want);
    TEST_ASSERT(ok, "malformed tinydns field is an error of the file");
    zone_arena_destroy(&arena);
}

/* ============================================================================
 * Test 3: IPv4 フィールド (review Z-4, user decision 2026-11-22: strict, not djbdns' ip4_scan()).  djbdns kept the low 8 bits of an
 * octet ("256.0.0.1" -> 0.0.0.1), ignored trailing junk ("1.2.3.4junk" -> 1.2.3.4) and made no record for text that is no address.
 * ============================================================================ */
static void test_loose_ip4_scan(void) {
    printf("--- Test 3: IPv4 fields are strict ---\n");
    static const char *const bad_ip[] = { "256.0.0.1", "999.1.1.1", "10.20.30.40trailingstuff", "not-an-ip", "1.2.3", "1.2.3.4.5",
                                          "1..2.3", "0001.2.3.4", "1.2.3.4 ", "-1.2.3.4", ".1.2.3" };
    static const char *const tmpl[] = { "+h.example.com:%s:300\n", "=h.example.com:%s:300\n", ".example.com:%s:a:300\n", "&example.com:%s:a:300\n",
                                        "@example.com:%s:a:10:300\n", "Sexample.com:%s:t.example.com:5060:1:2:300\n" };
    for (size_t i = 0; i < sizeof(bad_ip) / sizeof(bad_ip[0]); i++)
        for (size_t t = 0; t < sizeof(tmpl) / sizeof(tmpl[0]); t++) {
            char line[256];
            snprintf(line, sizeof(line), tmpl[t], bad_ip[i]);
            tdns_expect_error(line, "Invalid IPv4 address");
        }
    /* the edges, leading zeros (decimal, up to 3 digits) and an empty field ("no address", as in djbdns) */
    zone_arena_t arena;
    TEST_ASSERT(tdns_parse_text("+a.example.com:0.0.0.0:300\n+b.example.com:255.255.255.255:300\n+c.example.com:010.001.000.009:300\n"
                                "+d.example.com::300\n", NULL, &arena) == 3, "valid IPv4 fields and an empty one");
    for (size_t i = 0; i < arena.count; i++) {
        dns_record_t *r = &arena.records[i];
        if (strcmp(r->name, "a.example.com.") == 0) TEST_ASSERT(strcmp(r->rdata[0], "0.0.0.0") == 0, "0.0.0.0");
        if (strcmp(r->name, "b.example.com.") == 0) TEST_ASSERT(strcmp(r->rdata[0], "255.255.255.255") == 0, "255.255.255.255");
        if (strcmp(r->name, "c.example.com.") == 0) TEST_ASSERT(strcmp(r->rdata[0], "10.1.0.9") == 0, "leading zeros are decimal");
    }
    zone_arena_destroy(&arena);
    /* the location prefix of a % line: octets 0-255, nothing after them but "/n" */
    tdns_expect_error("%in:192.300\n", "Invalid IPv4 prefix");
    tdns_expect_error("%in:192.168x\n", "Invalid IPv4 prefix");
    tdns_expect_error("%in:1.2.3.4.5\n", "Invalid IPv4 prefix");
    tdns_expect_error("%in:abc\n", "Invalid IPv4 prefix");
    TEST_ASSERT(tdns_parse_text("%in:192.168\n%ex:10.0.0.0/8\n%df:\n%dt:10.\n", NULL, &arena) == 0 && arena.location_count == 4, "valid prefixes");
    if (arena.location_count == 4) {
        TEST_ASSERT(arena.locations[0].prefix_bits == 16 && arena.locations[1].prefix_bits == 8 && arena.locations[2].prefix_bits == 0 &&
                    arena.locations[3].prefix_bits == 8 && arena.locations[3].prefix[0] == 10, "prefix lengths");
    }
    zone_arena_destroy(&arena);
}

/* Test 3c: a field refused for a cause a zone check of karicheck has a code for carries that code (parse_error_t.diag_code), so that karicheck
 * names it instead of zone.syntax (dns_zone_lint.c never sees the line); the line is refused all the same.  Other causes keep 0 (zone.syntax). */
static void test_field_codes(void) {
    printf("--- Test 3c: the codes of refused fields ---\n");
    static const struct { const char *line; int code; } cases[] = {
        { "3h.example.com:20010db80000000000000000000000zz:3600\n", DC_ZONE_TINYDNS_IPV6_HEX },
        { "6h.example.com:20010db801:3600\n", DC_ZONE_TINYDNS_IPV6_HEX },
        { "%ab:10.0.0.0/33\n", DC_ZONE_LOCATION_PREFIX },
        { "%ab:10.0.0.0/x\n", DC_NONE },
        { "Ssip.example.com::t.example.com:70000:1:2:300\n", DC_ZONE_SRV_PORT_RANGE },
        { "Ssip.example.com::t.example.com:5060:70000:2:300\n", DC_ZONE_SRV_WEIGHT_RANGE },
        { "Ssip.example.com::t.example.com:5060:1:x:300\n", DC_ZONE_SRV_PRIORITY_RANGE },
        { "Nexample.com:70000:10:u:E2U+sip:!x!y!:.:300\n", DC_ZONE_NAPTR_ORDER_RANGE },
        { "Nexample.com:10:70000:u:E2U+sip:!x!y!:.:300\n", DC_ZONE_NAPTR_PREFERENCE_RANGE },
        { "_h.example.com:256:2:0123:300\n", DC_ZONE_SSHFP_ALGORITHM_RANGE },
        { "_h.example.com:4:256:0123:300\n", DC_ZONE_SSHFP_FPTYPE_RANGE },
        { "_h.example.com:4:2:012:300\n", DC_ZONE_SSHFP_FINGERPRINT_HEX },
        { "+h.example.com:999.1.1.1:300\n", DC_NONE },
        { "@example.com::mx.example.com:70000:300\n", DC_NONE },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        zone_arena_t arena;
        int rc = tdns_parse_text(cases[i].line, NULL, &arena);
        if (rc >= 0 || g_tdns_code != cases[i].code) printf("  line '%s': rc %d, code %d (want %d)\n", cases[i].line, rc, g_tdns_code, cases[i].code);
        TEST_ASSERT(rc < 0 && g_tdns_code == cases[i].code, "a refused field carries the code of its check");
        zone_arena_destroy(&arena);
    }
    /* an empty ip6 field is no address (docs/karidns.md "TINYDNS ZONE FORMAT"): no AAAA, no error */
    zone_arena_t arena;
    TEST_ASSERT(tdns_parse_text("3h.example.com::3600\n", NULL, &arena) == 0 && g_tdns_code == 0, "an empty ip6 field: no record, no error");
    zone_arena_destroy(&arena);
}

/* ============================================================================
 * Test 3b: the other fields that djbdns reads loosely (review Z-6): IPv6, location code, time stamp, NAPTR strings, SSHFP fingerprint
 * ============================================================================ */
static void test_strict_fields(void) {
    printf("--- Test 3b: IPv6, location, time stamp, NAPTR, SSHFP fields are strict ---\n");
    tdns_expect_error("3h.example.com:20010db80000000000000000000000zz:3600\n", "Invalid IPv6 address");
    tdns_expect_error("6h.example.com:20010db801:3600\n", "Invalid IPv6 address");
    tdns_expect_error("3h.example.com:2001-0db8-0000-0000-0000-0000-0000-0001:3600\n", "Invalid IPv6 address");
    tdns_expect_error("+h.example.com:192.0.2.1:300::abc\n", "Invalid location code");
    tdns_expect_error("%abc:10.0.0.0/8\n", "Invalid location code");
    tdns_expect_error("+h.example.com:192.0.2.1:300:400000003b9acZ00\n", "Invalid timestamp");
    tdns_expect_error("+h.example.com:192.0.2.1:300:20260101T000000\n", "Invalid timestamp");
    tdns_expect_error("+h.example.com:192.0.2.1:300:40000000000000000\n", "Invalid timestamp");   /* 17 digits */
    tdns_expect_error("Nn.example.com:100:10:s\\000x:SIP+D2U:!^.*$!x!:.:3600\n", "Invalid NAPTR");
    tdns_expect_error("Nn.example.com:100:10:s:SIP\\000D2U:!^.*$!x!:.:3600\n", "Invalid NAPTR");
    {
        char line[700];
        int o = snprintf(line, sizeof(line), "Nn.example.com:100:10:s:SIP:");
        for (int i = 0; i < 256; i++) line[o++] = 'r';
        snprintf(line + o, sizeof(line) - (size_t)o, ":.:3600\n");
        tdns_expect_error(line, "Invalid NAPTR");
    }
    tdns_expect_error("_s.example.com:1:1:nothex:3600\n", "Invalid SSHFP fingerprint");
    tdns_expect_error("_s.example.com:1:1:abc:3600\n", "Invalid SSHFP fingerprint");   /* odd */
    /* what stays valid: upper-case time stamp digits, a 1-2 character location, an SSHFP fingerprint longer than 64 octets */
    zone_arena_t arena;
    char fp[200];
    for (int i = 0; i < 160; i++) fp[i] = "0123456789ABCDEF"[i % 16];
    fp[160] = '\0';
    char text[512];
    snprintf(text, sizeof(text), "+h.example.com:192.0.2.1:300:400000003B9ACA00:i\n3h6.example.com:20010DB8000000000000000000000001:300::in\n"
                                 "_s.example.com:1:9:%s:300\n", fp);   /* (fingerprint type 9: any size; 1 and 2 have theirs) */
    TEST_ASSERT(tdns_parse_text(text, NULL, &arena) == 3, "valid strict fields");
    for (size_t i = 0; i < arena.count; i++) {
        dns_record_t *r = &arena.records[i];
        if (r->type_code == 1) TEST_ASSERT(r->tinydns_ttd == 1000000000 && r->tinydns_loc[0] == 'i' && r->tinydns_loc[1] == 0, "ttd and location");
        if (r->type_code == 44) TEST_ASSERT(strlen(r->rdata[2]) == 160, "a long SSHFP fingerprint is kept");
    }
    zone_arena_destroy(&arena);
}

/* ============================================================================
 * Test 4: 汎用レコードの禁止タイプ拒否検証 (0, 2, 5, 6, 12, 15, 252)
 * ============================================================================ */
static void test_generic_record_prohibited_types(void) {
    printf("--- Test 4: Generic Record Prohibited Types ---\n");

    uint16_t bad_types[] = {0, 2, 5, 6, 12, 15, 252};
    for (size_t t = 0; t < sizeof(bad_types)/sizeof(bad_types[0]); t++) {
        char line[256];
        snprintf(line, sizeof(line), ":gen.example.com:%u:\\001\\002:3600\n", bad_types[t]);

        zone_arena_t arena;
        zone_arena_init(&arena);
        parse_error_t err = {0};
        parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };

        int res = parse_tinydns_data(line, strlen(line), &arena, &ctx);
        TEST_ASSERT(res < 0, "Prohibited generic RR type rejected");
        zone_arena_destroy(&arena);
    }

    // 許可されるタイプ (例: 28 = AAAA, 33 = SRV)
    const char *good_line = ":ipv6.example.com:28:\\040\\001\\015\\270\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\001:3600\n";
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };

    char good_buf[256];
    strcpy(good_buf, good_line);
    int res = parse_tinydns_data(good_buf, strlen(good_buf), &arena, &ctx);
    TEST_ASSERT(res == 1, "Valid generic AAAA record accepted");
    if (res == 1) {
        TEST_ASSERT(arena.records[0].type_code == 28, "Type code 28");
        TEST_ASSERT(arena.records[0].generic_len == 16, "Generic len 16");
        TEST_ASSERT(arena.records[0].generic_data != NULL, "Generic data not null");
    }
    zone_arena_destroy(&arena);
}

/* ============================================================================
 * Test 5: 正引き・逆引き混在および親子ゾーンの振り分け検証
 * ============================================================================ */
/* zone_exists コールバック (サーバーと karicheck は view の索引を引く) の代わりの線形版 */
typedef struct { const char **names; int count; } zone_list_t;
static bool list_has_zone(const void *ud, const char *name) {
    const zone_list_t *l = ud;
    for (int i = 0; i < l->count; i++)
        if (domain_names_match_ci(l->names[i], name)) return true;
    return false;
}

/* lookup = true: all_zone_names の代わりに zone_exists で同じ結果になること */
static void run_zone_filtering(bool lookup) {
    printf("--- Test 5: Zone Filtering and Parent-Child Delegation (%s) ---\n",
           lookup ? "zone_exists callback" : "all_zone_names");

    const char *shared_data =
        ".example.com:192.168.1.1:a:259200\n"
        "+host.example.com:192.168.1.10:3600\n"
        "+host.sub.example.com:192.168.1.20:3600\n"
        "=revhost.example.com:192.168.1.50:3600\n"; // A + PTR (50.1.168.192.in-addr.arpa.)

    const char *all_zones[] = {
        "example.com.",
        "sub.example.com.",
        "1.168.192.in-addr.arpa."
    };
    int all_zones_count = 3;
    zone_list_t list1 = { all_zones, all_zones_count };

    // 1. 親ゾーン example.com. のパース
    {
        char buf[1024]; strcpy(buf, shared_data);
        zone_arena_t arena; zone_arena_init(&arena);
        parse_error_t err = {0};
        parse_context_t ctx = {
            .default_origin = "example.com.",
            .all_zone_names = lookup ? NULL : all_zones,
            .all_zone_count = lookup ? 0 : all_zones_count,
            .zone_exists = lookup ? list_has_zone : NULL,
            .zone_exists_ud = &list1,
            .err_out = &err
        };
        int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
        TEST_ASSERT(count > 0, "Parent zone parsed");

        bool has_host_example = false;
        bool has_sub_host = false;
        bool has_ptr = false;

        for (size_t i = 0; i < arena.count; i++) {
            if (strcmp(arena.records[i].name, "host.example.com.") == 0) has_host_example = true;
            if (strcmp(arena.records[i].name, "host.sub.example.com.") == 0) has_sub_host = true;
            if (arena.records[i].type_code == 12) has_ptr = true;
        }

        TEST_ASSERT(has_host_example, "Parent zone has host.example.com.");
        TEST_ASSERT(!has_sub_host, "Parent zone DOES NOT have host.sub.example.com. (delegated to child)");
        TEST_ASSERT(!has_ptr, "Parent zone DOES NOT have in-addr.arpa PTR");
        zone_arena_destroy(&arena);
    }

    // 2. 子ゾーン sub.example.com. のパース
    {
        char buf[1024]; strcpy(buf, shared_data);
        zone_arena_t arena; zone_arena_init(&arena);
        parse_error_t err = {0};
        parse_context_t ctx = {
            .default_origin = "sub.example.com.",
            .all_zone_names = lookup ? NULL : all_zones,
            .all_zone_count = lookup ? 0 : all_zones_count,
            .zone_exists = lookup ? list_has_zone : NULL,
            .zone_exists_ud = &list1,
            .err_out = &err
        };
        int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
        TEST_ASSERT(count == 1, "Child zone parsed exactly 1 record");

        if (count == 1) {
            TEST_ASSERT(strcmp(arena.records[0].name, "host.sub.example.com.") == 0, "Child zone owns host.sub.example.com.");
        }
        zone_arena_destroy(&arena);
    }

    // 3. 逆引きゾーン 1.168.192.in-addr.arpa. のパース
    {
        char buf[1024]; strcpy(buf, shared_data);
        zone_arena_t arena; zone_arena_init(&arena);
        parse_error_t err = {0};
        parse_context_t ctx = {
            .default_origin = "1.168.192.in-addr.arpa.",
            .all_zone_names = lookup ? NULL : all_zones,
            .all_zone_count = lookup ? 0 : all_zones_count,
            .zone_exists = lookup ? list_has_zone : NULL,
            .zone_exists_ud = &list1,
            .err_out = &err
        };
        int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
        TEST_ASSERT(count == 1, "Reverse zone parsed exactly 1 PTR record");

        if (count == 1) {
            TEST_ASSERT(strcmp(arena.records[0].name, "50.1.168.192.in-addr.arpa.") == 0, "Reverse PTR name matched");
            TEST_ASSERT(strcmp(arena.records[0].rdata[0], "revhost.example.com.") == 0, "Reverse PTR target matched");
        }
        zone_arena_destroy(&arena);
    }

    // 4. R-27: records that belong to no configured zone are counted (and not loaded);
    //    PTRs generated by '=' lines for a reverse zone that is not configured are not counted
    {
        char buf[1024];
        strcpy(buf, ".example.com:192.0.2.1:a:259200\n"
                    "+stray.other.test:192.0.2.9:3600\n"
                    "+stray2.other.test:192.0.2.8:3600\n"
                    "=rev2.example.com:198.51.100.7:3600\n");
        const char *zones2[] = { "example.com." };
        zone_list_t list2 = { zones2, 1 };
        zone_arena_t arena; zone_arena_init(&arena);
        parse_error_t err = {0};
        parse_context_t ctx = {
            .default_origin = "example.com.",
            .all_zone_names = lookup ? NULL : zones2,
            .all_zone_count = lookup ? 0 : 1,
            .zone_exists = lookup ? list_has_zone : NULL,
            .zone_exists_ud = &list2,
            .err_out = &err
        };
        int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
        TEST_ASSERT(count > 0, "Zone with orphan lines parsed");
        TEST_ASSERT(ctx.out_of_zone_count == 2, "Two records outside every configured zone counted");
        TEST_ASSERT(ctx.first_out_of_zone && strcmp(ctx.first_out_of_zone, "stray.other.test.") == 0,
                    "First out-of-zone owner reported");
        bool stray_loaded = false;
        for (size_t i = 0; i < arena.count; i++)
            if (strstr(arena.records[i].name, "other.test")) stray_loaded = true;
        TEST_ASSERT(!stray_loaded, "Out-of-zone records are not loaded");
        zone_arena_destroy(&arena);

        /* without a zone list (karicheck standalone) nothing can be classified: not counted */
        strcpy(buf, "+stray.other.test:192.0.2.9:3600\n.example.com:192.0.2.1:a:259200\n");
        zone_arena_init(&arena);
        parse_context_t ctx2 = { .default_origin = "example.com.", .err_out = &err };
        (void)parse_tinydns_data(buf, strlen(buf), &arena, &ctx2);
        TEST_ASSERT(ctx2.out_of_zone_count == 0, "No zone list: out-of-zone records not counted");
        zone_arena_destroy(&arena);
    }
}

static void test_zone_filtering_and_parent_child(void) {
    run_zone_filtering(false);
    run_zone_filtering(true);
}

/* ============================================================================
 * Test 6: 設定パーサー (file-format tinydns;) 検証
 * ============================================================================ */
static void test_config_file_format(void) {
    printf("--- Test 6: Config Parser file-format ---\n");

    const char *conf =
        "options { port 5353; };\n"
        "zone \"example.com\" {\n"
        "    type master;\n"
        "    file \"example.tinydns\";\n"
        "    file-format tinydns;\n"
        "};\n"
        "zone \"bind.example\" {\n"
        "    type master;\n"
        "    file \"bind.zone\";\n"
        "    file-format bind;\n"
        "};\n";

    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));

    int res = parse_named_conf(conf, &cfg);
    TEST_ASSERT(res == 0, "Config parsed successfully");

    zone_config_t *z1 = cfg.views ? cfg.views->zones : cfg.zones;
    TEST_ASSERT(z1 != NULL, "Zone 1 exists");
    if (z1) {
        TEST_ASSERT(strcmp(z1->domain, "example.com.") == 0, "Zone 1 domain");
        TEST_ASSERT(zext(z1)->file_format != NULL && strcmp(zext(z1)->file_format, "tinydns") == 0, "Zone 1 file-format is tinydns");
        
        zone_config_t *z2 = z1->next;
        TEST_ASSERT(z2 != NULL, "Zone 2 exists");
        if (z2) {
            TEST_ASSERT(strcmp(z2->domain, "bind.example.") == 0, "Zone 2 domain");
            TEST_ASSERT(zext(z2)->file_format != NULL && strcmp(zext(z2)->file_format, "bind") == 0, "Zone 2 file-format is bind");
        }
    }

    free_server_config_fields(&cfg);
}

/* ============================================================================
 * Test 7: timestamp 評価とカウントダウンTTL検証 (案A: パース時はスキップせずttd/countdownを保持)
 * ============================================================================ */
static void test_timestamp_evaluation(void) {
    printf("--- Test 7: Timestamp Parsing & TTD Fields (Plan A) ---\n");

    time_t now = time(NULL);

    // 1. アクティベーション時刻 (ttl != 0)
    // 過去のタイムスタンプ: 2001-09-09 (0x400000003b9aca00 -> Unix 1000000000)
    // 未来のタイムスタンプ: 2065-01-24 (0x40000000b2d05e00 -> Unix 3000000000)
    // 案Aではパーサーでスキップされず、両方生成されて tinydns_ttd が設定される
    const char *act_data =
        "+act_past.example.com:192.168.1.1:300:400000003b9aca00\n"
        "+act_future.example.com:192.168.1.2:300:40000000b2d05e00\n";

    {
        char buf[512]; strcpy(buf, act_data);
        zone_arena_t arena; zone_arena_init(&arena);
        parse_error_t err = {0};
        parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };

        int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
        TEST_ASSERT(count == 2, "Activation timestamp: both records preserved in Plan A");
        TEST_ASSERT(arena.count == 2, "Arena count is 2");
        TEST_ASSERT(arena.is_tinydns_format == true, "arena.is_tinydns_format is true");

        for (size_t i = 0; i < arena.count; i++) {
            dns_record_t *r = &arena.records[i];
            if (strcmp(r->name, "act_past.example.com.") == 0) {
                TEST_ASSERT(r->ttl_value == 300, "Past record TTL preserved");
                TEST_ASSERT(r->tinydns_ttd == 1000000000, "Past TTD is 1000000000");
                TEST_ASSERT(r->tinydns_ttl_countdown == false, "Past countdown flag is false");
            }
            if (strcmp(r->name, "act_future.example.com.") == 0) {
                TEST_ASSERT(r->ttl_value == 300, "Future record TTL preserved");
                TEST_ASSERT(r->tinydns_ttd == 3000000000LL, "Future TTD is 3000000000");
                TEST_ASSERT(r->tinydns_ttl_countdown == false, "Future countdown flag is false");
            }
        }
        zone_arena_destroy(&arena);
    }

    // 2. カウントダウンTTL (ttl == 0)
    // 案Aでは過去・未来ともスキップされず、ttl_value=0, tinydns_ttl_countdown=true で保持される
    uint64_t ts_past_tai = 4611686018427387904ULL + 1000000000ULL; // 過去
    uint64_t ts_future_tai = 4611686018427387904ULL + (uint64_t)(now + 300); // 未来 (約300秒後)

    char count_data[512];
    snprintf(count_data, sizeof(count_data),
        "+cnt_past.example.com:192.168.1.3:0:%016llx\n"
        "+cnt_future.example.com:192.168.1.4:0:%016llx\n",
        (unsigned long long)ts_past_tai, (unsigned long long)ts_future_tai);

    {
        zone_arena_t arena; zone_arena_init(&arena);
        parse_error_t err = {0};
        parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };

        int count = parse_tinydns_data(count_data, strlen(count_data), &arena, &ctx);
        TEST_ASSERT(count == 2, "Countdown TTL: both records preserved in Plan A");
        TEST_ASSERT(arena.count == 2, "Arena count is 2");

        for (size_t i = 0; i < arena.count; i++) {
            dns_record_t *r = &arena.records[i];
            if (strcmp(r->name, "cnt_past.example.com.") == 0) {
                TEST_ASSERT(r->ttl_value == 0, "Past countdown raw TTL is 0");
                TEST_ASSERT(r->tinydns_ttd == 1000000000, "Past countdown TTD is 1000000000");
                TEST_ASSERT(r->tinydns_ttl_countdown == true, "Past countdown flag is true");
            }
            if (strcmp(r->name, "cnt_future.example.com.") == 0) {
                TEST_ASSERT(r->ttl_value == 0, "Future countdown raw TTL is 0");
                TEST_ASSERT(r->tinydns_ttd == (time_t)(now + 300), "Future countdown TTD matches now+300");
                TEST_ASSERT(r->tinydns_ttl_countdown == true, "Future countdown flag is true");
            }
        }
        zone_arena_destroy(&arena);
    }

    // 3. 不正な16進数文字を含むタイムスタンプ: review Z-6 からエラー (ttdparse() は 0 として読んでいた)
    tdns_expect_error("+badhex.example.com:192.168.1.5:300:400000003b9acZ00\n", "Invalid timestamp");

    // 4. timestamp フィールドが空 -> 従来通りの TTL で生成、tinydns_ttd=0
    const char *empty_ts_data =
        "+notimestamp.example.com:192.168.1.6:300\n";
    {
        char buf[256]; strcpy(buf, empty_ts_data);
        zone_arena_t arena; zone_arena_init(&arena);
        parse_error_t err = {0};
        parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };

        int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
        TEST_ASSERT(count == 1, "Empty timestamp field parsed normally");
        if (arena.count == 1) {
            TEST_ASSERT(arena.records[0].ttl_value == 300, "TTL is 300");
            TEST_ASSERT(arena.records[0].tinydns_ttd == 0, "tinydns_ttd is 0");
            TEST_ASSERT(arena.records[0].tinydns_ttl_countdown == false, "tinydns_ttl_countdown is false");
        }
        zone_arena_destroy(&arena);
    }
}

/* ============================================================================
 * Test 8: location (%) ディレクティブおよびレコードの location フィールド検証
 * ============================================================================ */
static void test_location_directive_and_records(void) {
    printf("--- Test 8: Location Directives and Records ---\n");

    const char *data =
        "%in:192.168\n"
        "%ex:10.0.1.2\n"
        "%df\n"
        "+www.example.com:192.168.1.10:300::in\n"
        "+www.example.com:10.0.1.10:300::ex\n"
        "+www.example.com:1.2.3.4:300\n"
        "=mail.example.com:192.168.1.20:300::in\n"
        "@example.com:192.168.1.30:mx1:10:300::in\n"
        "'txt.example.com:Internal:300::in\n"
        "^ptr.example.com:internal.example.com:300::in\n"
        "Calias.example.com:www.example.com:300::in\n"
        ".example.com:192.168.1.1:a:259200::in\n"
        "&sub.example.com:192.168.1.2:ns1.sub:86400::in\n"
        "Zcustom.example.com:ns1.example.com:admin.example.com:1:7200:3600:1209600:300:600::in\n"
        ":ssh.example.com:44:\\002\\011\\001\\012\\023\\045:3600::in\n";

    char *buf = strdup(data);
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };

    int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
    TEST_ASSERT(count > 0, "parse_tinydns_data with locations succeeds");
    TEST_ASSERT(arena.location_count == 3, "location_count is 3");

    if (arena.location_count >= 3) {
        TEST_ASSERT(arena.locations[0].code[0] == 'i' && arena.locations[0].code[1] == 'n', "loc 0 code is 'in'");
        TEST_ASSERT(arena.locations[0].prefix_bits == 16, "loc 0 prefix is /16");
        TEST_ASSERT(arena.locations[0].prefix[0] == 192 && arena.locations[0].prefix[1] == 168, "loc 0 prefix 192.168");

        TEST_ASSERT(arena.locations[1].code[0] == 'e' && arena.locations[1].code[1] == 'x', "loc 1 code is 'ex'");
        TEST_ASSERT(arena.locations[1].prefix_bits == 32, "loc 1 prefix is /32");
        TEST_ASSERT(arena.locations[1].prefix[0] == 10 && arena.locations[1].prefix[1] == 0 &&
                    arena.locations[1].prefix[2] == 1 && arena.locations[1].prefix[3] == 2, "loc 1 prefix 10.0.1.2");

        TEST_ASSERT(arena.locations[2].code[0] == 'd' && arena.locations[2].code[1] == 'f', "loc 2 code is 'df'");
        TEST_ASSERT(arena.locations[2].prefix_bits == 0, "loc 2 prefix is /0");
    }

    // Verify records have correct location codes
    bool found_in_www = false;
    bool found_ex_www = false;
    bool found_def_www = false;
    for (size_t i = 0; i < arena.count; i++) {
        dns_record_t *r = &arena.records[i];
        if (strcmp(r->name, "www.example.com.") == 0 && r->type_code == 1) {
            if (r->tinydns_loc[0] == 'i' && r->tinydns_loc[1] == 'n') found_in_www = true;
            if (r->tinydns_loc[0] == 'e' && r->tinydns_loc[1] == 'x') found_ex_www = true;
            if (r->tinydns_loc[0] == 0 && r->tinydns_loc[1] == 0) found_def_www = true;
        }
    }
    TEST_ASSERT(found_in_www, "Found www A with loc 'in'");
    TEST_ASSERT(found_ex_www, "Found www A with loc 'ex'");
    TEST_ASSERT(found_def_www, "Found www A with no loc");

    zone_arena_destroy(&arena);
    free(buf);

    // 4096 limit test
    {
        zone_arena_t arena4k;
        zone_arena_init(&arena4k);
        char *bigbuf = malloc(4105 * 32);
        size_t bpos = 0;
        for (int i = 0; i < 4100; i++) {
            bpos += sprintf(bigbuf + bpos, "%%xx:10.0.%d.%d\n", (i >> 8) & 0xFF, i & 0xFF);
        }
        /* review low L4 [15] (D14): the 4097th location line fails the load (it used to be dropped with a warning) */
        TEST_ASSERT(parse_tinydns_data(bigbuf, bpos, &arena4k, &ctx) < 0, "more than 4096 location lines are a parse error");
        TEST_ASSERT(ctx.err_out && ctx.err_out->error_message && strstr(ctx.err_out->error_message, "Too many location lines"), "...with a message");
        TEST_ASSERT(arena4k.location_count == 4096, "location_count stays at 4096");
        bpos = 0;
        for (int i = 0; i < 4096; i++) bpos += sprintf(bigbuf + bpos, "%%xx:10.0.%d.%d\n", (i >> 8) & 0xFF, i & 0xFF);
        zone_arena_destroy(&arena4k);
        zone_arena_init(&arena4k);
        TEST_ASSERT(parse_tinydns_data(bigbuf, bpos, &arena4k, &ctx) >= 0 && arena4k.location_count == 4096, "exactly 4096 location lines load");
        zone_arena_destroy(&arena4k);
        free(bigbuf);
    }
}

/* ============================================================================
 * Test 8b: "%lo:prefix/n" CIDR prefix lengths (KariDNS extension)
 * ============================================================================ */
static void test_location_cidr_prefix(void) {
    printf("--- Test 8b: Location CIDR Prefix Lengths ---\n");

    const char *data =
        "%aa:10.0.0.0/8\n"        /* /8 although four octets are given */
        "%bb:10.16.3.4/12\n"      /* host bits are cleared: 10.16.0.0/12 */
        "%cc:192.168/24\n"        /* missing octets are zero: 192.168.0.0/24 */
        "%dd:172.16.\n"           /* djbdns form: two octets = /16 */
        "%ee:0.0.0.0/0\n"
        "+www.example.com:192.0.2.1:300\n";
    char *buf = strdup(data);
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t err = {0};
    parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };
    int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
    TEST_ASSERT(count > 0, "CIDR location lines parse");
    TEST_ASSERT(arena.location_count == 5, "five CIDR locations");
    if (arena.location_count == 5) {
        tinydns_location_entry_t *l = arena.locations;
        TEST_ASSERT(l[0].prefix_bits == 8 && l[0].prefix[0] == 10 && l[0].prefix[1] == 0, "10.0.0.0/8 is /8");
        TEST_ASSERT(l[1].prefix_bits == 12 && l[1].prefix[1] == 16 && l[1].prefix[2] == 0 && l[1].prefix[3] == 0,
                    "10.16.3.4/12 masked to 10.16.0.0/12");
        TEST_ASSERT(l[2].prefix_bits == 24 && l[2].prefix[0] == 192 && l[2].prefix[1] == 168 && l[2].prefix[2] == 0,
                    "192.168/24");
        TEST_ASSERT(l[3].prefix_bits == 16, "172.16. stays /16");
        TEST_ASSERT(l[4].prefix_bits == 0, "0.0.0.0/0");

    }
    zone_arena_destroy(&arena);
    free(buf);

    /* invalid prefix lengths are rejected */
    static const char *bad[] = { "%xx:10.0.0.0/33\n", "%xx:10.0.0.0/\n", "%xx:10.0.0.0/8x\n", "%xx:10.0.0.0/999\n" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char *b = strdup(bad[i]);
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t e = {0};
        parse_context_t c = { .default_origin = "example.com.", .err_out = &e };
        int rc = parse_tinydns_data(b, strlen(b), &a, &c);
        TEST_ASSERT(rc < 0 && a.location_count == 0 && e.error_message != NULL, "invalid /n rejected");
        zone_arena_destroy(&a);
        free(b);
    }
}

/* ============================================================================
 * Test 9: サードパーティパッチ追加書式検証 (Type 3, 6, S, N, _)
 * ============================================================================ */
static void test_third_party_patch_records(void) {
    printf("--- Test 9: Third-party Patch Records Parsing (3, 6, S, N, _) ---\n");

    const char *data =
        // Type 3: AAAA only
        "3aaaa.example.com:20010db8000000000000000000000001:3600\n"
        // Type 6: AAAA + PTR (ip6.arpa + ip6.int)
        "6dual.example.com:20010db8000000000000000000000002:7200\n"
        // Type S: SRV (+ target A)
        "S_sip._tcp.example.com:192.168.1.50:sip.example.com:5060:10:20:1800\n"
        // Type N: NAPTR (note: colons inside fields must be escaped as \072 in tinydns)
        "Nnaptr.example.com:100:10:s:SIP+D2U:!^.*$!sip\\072info@example.com!:.:3600\n"
        // Type _: SSHFP (owner is ssh.example.com)
        "_ssh.example.com:1:1:123456789abcdef67890123456789abcdef67890:3600\n";
    /* (the malformed 3 / _ lines that were left out here are errors since review Z-6: test_strict_fields) */

    char *buf = strdup(data);
    zone_arena_t arena;
    zone_arena_init(&arena);

    parse_error_t err = {0};
    parse_context_t ctx = {
        .default_origin = NULL, // 全ゾーン許容 (ip6.arpa/int の逆引きPTRを含む)
        .err_out = &err
    };

    int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
    TEST_ASSERT(count > 0, "parse_tinydns_data should succeed for 3, 6, S, N, _");
    printf("Parsed %d records into arena\n", count);

    bool found_type3 = false;
    bool found_type6_aaaa = false;
    bool found_type6_arpa = false;
    bool found_type6_int = false;
    bool found_srv = false;
    bool found_srv_a = false;
    bool found_naptr = false;
    bool found_sshfp = false;
    bool found_bad = false;

    for (size_t i = 0; i < arena.count; i++) {
        dns_record_t *r = &arena.records[i];

        // Type 3: AAAA
        if (strcmp(r->name, "aaaa.example.com.") == 0 && r->type_code == 28) {
            found_type3 = true;
            TEST_ASSERT(strcmp(r->rdata[0], "2001:db8::1") == 0, "Type 3 AAAA IPv6 normalized");
            TEST_ASSERT(r->ttl_value == 3600, "Type 3 TTL");
        }

        // Type 6: AAAA
        if (strcmp(r->name, "dual.example.com.") == 0 && r->type_code == 28) {
            found_type6_aaaa = true;
            TEST_ASSERT(strcmp(r->rdata[0], "2001:db8::2") == 0, "Type 6 AAAA IPv6 normalized");
            TEST_ASSERT(r->ttl_value == 7200, "Type 6 TTL");
        }

        // Type 6: PTR in ip6.arpa
        if (strcmp(r->name, "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.") == 0 &&
            r->type_code == 12) {
            found_type6_arpa = true;
            TEST_ASSERT(strcmp(r->rdata[0], "dual.example.com.") == 0, "Type 6 PTR ip6.arpa target");
            TEST_ASSERT(r->ttl_value == 7200, "Type 6 PTR ip6.arpa TTL");
        }

        // Type 6: PTR in ip6.int
        if (strcmp(r->name, "2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.int.") == 0 &&
            r->type_code == 12) {
            found_type6_int = true;
            TEST_ASSERT(strcmp(r->rdata[0], "dual.example.com.") == 0, "Type 6 PTR ip6.int target");
            TEST_ASSERT(r->ttl_value == 7200, "Type 6 PTR ip6.int TTL");
        }

        // Type S: SRV
        if (strcmp(r->name, "_sip._tcp.example.com.") == 0 && r->type_code == 33) {
            found_srv = true;
            TEST_ASSERT(r->rdata_count == 4, "SRV rdata_count is 4");
            TEST_ASSERT(strcmp(r->rdata[0], "20") == 0, "SRV priority");
            TEST_ASSERT(strcmp(r->rdata[1], "10") == 0, "SRV weight");
            TEST_ASSERT(strcmp(r->rdata[2], "5060") == 0, "SRV port");
            TEST_ASSERT(strcmp(r->rdata[3], "sip.example.com.") == 0, "SRV target");
            TEST_ASSERT(r->ttl_value == 1800, "SRV TTL");
        }

        // Type S: target A
        if (strcmp(r->name, "sip.example.com.") == 0 && r->type_code == 1) {
            found_srv_a = true;
            TEST_ASSERT(strcmp(r->rdata[0], "192.168.1.50") == 0, "SRV target A IP");
            TEST_ASSERT(r->ttl_value == 1800, "SRV target A TTL");
        }

        // Type N: NAPTR
        if (strcmp(r->name, "naptr.example.com.") == 0 && r->type_code == 35) {
            found_naptr = true;
            TEST_ASSERT(r->rdata_count == 6, "NAPTR rdata_count is 6");
            TEST_ASSERT(strcmp(r->rdata[0], "100") == 0, "NAPTR order");
            TEST_ASSERT(strcmp(r->rdata[1], "10") == 0, "NAPTR pref");
            TEST_ASSERT(strcmp(r->rdata[2], "s") == 0, "NAPTR flags");
            TEST_ASSERT(strcmp(r->rdata[3], "SIP+D2U") == 0, "NAPTR service");
            TEST_ASSERT(strcmp(r->rdata[4], "!^.*$!sip:info@example.com!") == 0, "NAPTR regexp");
            TEST_ASSERT(strcmp(r->rdata[5], ".") == 0, "NAPTR replacement root");
            TEST_ASSERT(r->ttl_value == 3600, "NAPTR TTL");
        }

        // Type _: SSHFP
        if (strcmp(r->name, "ssh.example.com.") == 0 && r->type_code == 44) {
            found_sshfp = true;
            TEST_ASSERT(r->rdata_count == 3, "SSHFP rdata_count is 3");
            TEST_ASSERT(strcmp(r->rdata[0], "1") == 0, "SSHFP algorithm");
            TEST_ASSERT(strcmp(r->rdata[1], "1") == 0, "SSHFP fp_type");
            TEST_ASSERT(strcmp(r->rdata[2], "123456789abcdef67890123456789abcdef67890") == 0, "SSHFP fingerprint hex");
            TEST_ASSERT(r->ttl_value == 3600, "SSHFP TTL");
        }

        if (strstr(r->name, "bad") != NULL || strstr(r->name, "short") != NULL) {
            found_bad = true;
        }

        // Wire serialization dry-run check
        uint8_t wire[512];
        uint16_t offset = 0;
        compress_ctx_t comp = {0};
        compress_ctx_init_packet(&comp);
        int wire_res = serialize_dns_record(wire, sizeof(wire), &offset, r, &comp, NULL, 0xFFFFFFFF);
        TEST_ASSERT(wire_res == 0, "Record wire serialization must succeed");
    }

    TEST_ASSERT(found_type3, "Found Type 3 AAAA");
    TEST_ASSERT(found_type6_aaaa, "Found Type 6 AAAA");
    TEST_ASSERT(found_type6_arpa, "Found Type 6 PTR ip6.arpa");
    TEST_ASSERT(found_type6_int, "Found Type 6 PTR ip6.int");
    TEST_ASSERT(found_srv, "Found Type S SRV");
    TEST_ASSERT(found_srv_a, "Found Type S target A");
    TEST_ASSERT(found_naptr, "Found Type N NAPTR");
    TEST_ASSERT(found_sshfp, "Found Type _ SSHFP");
    TEST_ASSERT(!found_bad, "Bad records must not be created");

    zone_arena_destroy(&arena);
    free(buf);
}

/* X-13: SOA serial は ctx->source_mtime から取り、パスを stat しない
 * (存在しないパスを visited_paths[0] に置いても mtime が使われる)。0 なら読み込み時刻。 */
static void test_soa_serial_from_source_mtime(void) {
    printf("--- Test: SOA serial from source_mtime (X-13) ---\n");
    for (int with_mtime = 0; with_mtime <= 1; with_mtime++) {
        char buf[] = ".tiny.test:192.0.2.1:a:300\n";
        zone_arena_t arena;
        zone_arena_init(&arena);
        parse_error_t err = {0};
        char *paths[1] = { "/nonexistent.test/tiny.data" };
        parse_context_t ctx = { .default_origin = "tiny.test.", .err_out = &err,
                                .visited_paths = paths, .visited_count = 1, .visited_cap = 1,
                                .source_mtime = with_mtime ? (time_t)1700000000 : 0 };
        time_t before = time(NULL);
        int count = parse_tinydns_data(buf, strlen(buf), &arena, &ctx);
        time_t after = time(NULL);
        TEST_ASSERT(count > 0, "tinydns data parses");
        const char *serial = NULL;
        for (size_t i = 0; i < arena.count; i++)
            if (arena.records[i].type_code == 6 && arena.records[i].rdata_count >= 3) serial = arena.records[i].rdata[2];
        TEST_ASSERT(serial != NULL, "SOA present");
        if (serial && with_mtime) {
            TEST_ASSERT(strcmp(serial, "1700000000") == 0, "SOA serial is source_mtime");
        } else if (serial) {
            unsigned long s = strtoul(serial, NULL, 10);
            TEST_ASSERT(s >= (unsigned long)before && s <= (unsigned long)after, "SOA serial is the load time without source_mtime");
        }
        zone_arena_destroy(&arena);
    }
}

/* ============================================================================
 * review low batch L4: TXT with a NUL octet, SOA TTL 0 as a number, hostmaster.<zone> too long, the out-of-zone count,
 * non-numeric / signed TTL (D13)
 * ============================================================================ */
static int tl4_parse(const char *data, parse_context_t *ctx, zone_arena_t *arena) {
    char *buf = strdup(data);
    zone_arena_init(arena);
    int rc = parse_tinydns_data(buf, strlen(buf), arena, ctx);
    free(buf);
    return rc;
}

static const dns_record_t *tl4_find(const zone_arena_t *a, const char *name, uint16_t type) {
    for (size_t i = 0; i < a->count; i++)
        if (a->records[i].type_code == type && strcmp(a->records[i].name, name) == 0) return &a->records[i];
    return NULL;
}

static void test_low_l4_tinydns(void) {
    printf("--- Test L4: review low batch L4 ---\n");
    zone_arena_t arena;
    parse_error_t err = {0};
    parse_context_t ctx = { .default_origin = "example.com.", .err_out = &err };

    /* [3] a NUL octet (\000) in a TXT string used to end its chunk: the octets are kept, in 127-octet strings as tinydns does */
    TEST_ASSERT(tl4_parse("'t.example.com:a\\000b:300\n", &ctx, &arena) > 0, "TXT with \\000 parses");
    {
        const dns_record_t *t = tl4_find(&arena, "t.example.com.", 16);
        TEST_ASSERT(t != NULL, "TXT record exists");
        uint8_t wire[512];
        uint16_t off = 0;
        if (t && serialize_dns_record(wire, sizeof(wire), &off, t, NULL, NULL, 0xFFFFFFFF) == 0) {
            size_t p = 0;
            while (wire[p]) p += 1 + wire[p];
            p++;
            size_t rdlen = ((size_t)wire[p + 8] << 8) | wire[p + 9];
            static const uint8_t want[] = { 3, 'a', 0, 'b' };
            TEST_ASSERT(rdlen == sizeof(want) && memcmp(wire + p + 10, want, sizeof(want)) == 0, "TXT RDATA is 03 61 00 62");
        } else {
            TEST_ASSERT(false, "TXT with \\000 serializes");
        }
    }
    zone_arena_destroy(&arena);
    {   /* 300 octets with a NUL in the middle: strings of 127, 127 and 46 */
        char line[1024] = "'long.example.com:";
        size_t n = strlen(line);
        for (int i = 0; i < 300; i++) {
            if (i == 150) { memcpy(line + n, "\\000", 4); n += 4; }
            else line[n++] = 'q';
        }
        strcpy(line + n, ":300\n");
        TEST_ASSERT(tl4_parse(line, &ctx, &arena) > 0, "long TXT with \\000 parses");
        const dns_record_t *t = tl4_find(&arena, "long.example.com.", 16);
        uint8_t wire[1024];
        uint16_t off = 0;
        TEST_ASSERT(t && serialize_dns_record(wire, sizeof(wire), &off, t, NULL, NULL, 0xFFFFFFFF) == 0, "...and serializes");
        if (t) {
            size_t p = 0;
            while (wire[p]) p += 1 + wire[p];
            p++;
            size_t rdlen = ((size_t)wire[p + 8] << 8) | wire[p + 9];
            const uint8_t *rd = wire + p + 10;
            TEST_ASSERT(rdlen == 300 + 3 && rd[0] == 127 && rd[128] == 127 && rd[256] == 46 && rd[152] == 0, "127-octet strings, the NUL kept");
        }
        zone_arena_destroy(&arena);
    }

    /* [5] the SOA TTL of a '.' line is 0 when the field is the number 0 ("0", "00"), 2560 otherwise */
    {
        static const struct { const char *line; unsigned ttl; } soa[] = {
            { ".example.com:192.0.2.1:a:0\n", 0 }, { ".example.com:192.0.2.1:a:00\n", 0 },
            { ".example.com:192.0.2.1:a:5\n", 2560 }, { ".example.com:192.0.2.1:a\n", 2560 },
        };
        for (size_t i = 0; i < sizeof(soa) / sizeof(soa[0]); i++) {
            TEST_ASSERT(tl4_parse(soa[i].line, &ctx, &arena) > 0, "'.' line parses");
            const dns_record_t *s = tl4_find(&arena, "example.com.", 6);
            TEST_ASSERT(s && s->ttl_value == soa[i].ttl, "SOA TTL of a '.' line");
            zone_arena_destroy(&arena);
        }
    }

    /* [6] hostmaster.<zone> that does not fit 255 octets is an error (the SOA RNAME used to become "hostmaster.") */
    {
        char zone[300], line[400];
        size_t n = 0;
        for (int lab = 0; lab < 4; lab++) {
            int len = lab == 3 ? 60 : 61;                       /* wire: 3 x 62 + 61 + root = 248 octets */
            memset(zone + n, 'z', (size_t)len); n += (size_t)len;
            zone[n++] = '.';
        }
        zone[n] = '\0';
        snprintf(line, sizeof(line), ".%s:192.0.2.1:a\n", zone);
        parse_error_t e2 = {0};
        parse_context_t c2 = { .default_origin = zone, .err_out = &e2 };
        TEST_ASSERT(tl4_parse(line, &c2, &arena) < 0, "hostmaster.<zone> over 255 octets fails the line");
        TEST_ASSERT(e2.error_message && strstr(e2.error_message, "Name too long"), "...with a message");
        zone_arena_destroy(&arena);
        snprintf(line, sizeof(line), "&%s:192.0.2.1:a\n", zone);       /* an NS line has no RNAME and the name fits */
        TEST_ASSERT(tl4_parse(line, &c2, &arena) > 0, "the same zone name in an '&' line loads");
        zone_arena_destroy(&arena);
    }

    /* [10] a '.' line outside every zone is counted once */
    {
        const char *zones[1] = { "example.com." };
        parse_error_t e3 = {0};
        parse_context_t c3 = { .default_origin = "example.com.", .err_out = &e3, .all_zone_names = zones, .all_zone_count = 1 };
        TEST_ASSERT(tl4_parse(".other.test::a\n", &c3, &arena) >= 0, "out-of-zone '.' line is skipped");
        TEST_ASSERT(c3.out_of_zone_count == 1, "...and counted once");
        zone_arena_destroy(&arena);
        c3.out_of_zone_count = 0;
        TEST_ASSERT(tl4_parse("&other.test::a\n", &c3, &arena) >= 0 && c3.out_of_zone_count == 1, "an out-of-zone '&' line is counted once");
        zone_arena_destroy(&arena);
    }

    /* [1] (D13) a TTL (or SOA time) that is not decimal digits is a parse error, never 0 or a huge value */
    {
        static const char *const bad[] = {
            "+www.example.com:192.0.2.1:abc\n", "+www.example.com:192.0.2.1:-1\n", "+www.example.com:192.0.2.1:+5\n",
            "+www.example.com:192.0.2.1:12x\n", ".example.com:192.0.2.1:a:x\n", "@example.com:192.0.2.1:mx:10:abc\n",
            "'t.example.com:txt:1.5\n", "Calias.example.com:www.example.com:-3\n",
            "Zexample.com:a.ns.example.com.:h.example.com.:1:abc:900:604800:300:300\n",
            "Zexample.com:a.ns.example.com.:h.example.com.:1:3600:900:604800:300:-1\n",
        };
        for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            parse_error_t e4 = {0};
            parse_context_t c4 = { .default_origin = "example.com.", .err_out = &e4 };
            if (tl4_parse(bad[i], &c4, &arena) >= 0) { printf("  must fail: %s", bad[i]); TEST_ASSERT(false, "bad TTL accepted"); }
            else TEST_ASSERT(e4.error_message && strstr(e4.error_message, "Invalid TTL"), "bad TTL message");
            zone_arena_destroy(&arena);
        }
        /* empty keeps the default, a huge number is cut to 2147483647 (RFC 8767 4) */
        TEST_ASSERT(tl4_parse("+www.example.com:192.0.2.1:\n+big.example.com:192.0.2.2:99999999999\n", &ctx, &arena) > 0, "empty and huge TTLs load");
        const dns_record_t *w = tl4_find(&arena, "www.example.com.", 1), *b = tl4_find(&arena, "big.example.com.", 1);
        TEST_ASSERT(w && w->ttl_value == TTL_POSITIVE && b && b->ttl_value == 2147483647u, "default TTL and clamped TTL");
        zone_arena_destroy(&arena);
    }
}

int main(void) {
    printf("==================================================\n");
    printf(" Running KariDNS tinydns Parser Tests (djbdns 1.05)\n");
    printf("==================================================\n");

    test_low_l4_tinydns();
    test_basic_records();
    test_txt_127_byte_chunking();
    test_loose_ip4_scan();
    test_strict_fields();
    test_field_codes();
    test_generic_record_prohibited_types();
    test_zone_filtering_and_parent_child();
    test_config_file_format();
    test_timestamp_evaluation();
    test_location_directive_and_records();
    test_location_cidr_prefix();
    test_third_party_patch_records();
    test_soa_serial_from_source_mtime();

    printf("==================================================\n");
    printf(" Test Results: %d / %d Passed\n", pass_count, test_count);
    printf("==================================================\n");

    return (pass_count == test_count) ? 0 : 1;
}
