/*
 * test_deleg.c - extensible delegations (draft-ietf-deleg-13, draft-ietf-dnsop-delext-14): the RDATA of DELEG and DELEGPARAM (dns_deleg.h).
 */
#define OPENSSL_SUPPRESS_DEPRECATED 1
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <assert.h>

#include "dns_wire.h"
#include "dns_utils.h"
#include "dns_deleg.h"
#include "dns_zone_parser.h"

/* the RDATA that the tokens of `text` (split at blanks outside quotes) give; NULL, or why there is none */
static const char *from_text(const char *text, const char *origin, uint8_t *out, size_t *len) {
    static char buf[8192];
    const char *tok[64];
    int n = 0;
    snprintf(buf, sizeof(buf), "%s", text);
    for (char *p = buf; *p;) {
        while (*p == ' ') p++;
        if (!*p) break;
        tok[n++] = p;
        bool q = false;
        for (; *p && (q || *p != ' '); p++) {
            if (*p == '\\' && p[1]) p++;
            else if (*p == '"') q = !q;
        }
        if (*p) *p++ = '\0';
    }
    return dns_deleg_from_text(tok, n, origin, out, 65535, len);
}

static size_t unhex(const char *s, uint8_t *out) {
    size_t n = 0;
    for (; *s; s++) {
        unsigned v;
        if (*s == ' ') continue;
        assert(sscanf(s, "%2x", &v) == 1);
        out[n++] = (uint8_t)v;
        s++;
    }
    return n;
}

/* text -> octets -> text */
static void test_text(void) {
    printf("[TEST] DELEG: presentation form, the vectors of draft-ietf-deleg-13 Appendix B and more...\n");
    static const struct { const char *in, *hex, *out; } v[] = {
        /* Appendix B, figures 1 to 4 */
        { "mandatory=server-ipv4 server-ipv4=192.0.2.1,192.0.2.2", "0000 0002 0001 0001 0008 c0000201 c0000202", "mandatory=server-ipv4 server-ipv4=192.0.2.1,192.0.2.2" },
        { "key0=\\000\\001 key1=\\192\\000\\002\\001\\192\\000\\002\\002", "0000 0002 0001 0001 0008 c0000201 c0000202", "mandatory=server-ipv4 server-ipv4=192.0.2.1,192.0.2.2" },
        { "server-ipv6=\"2001:db8::1,2001:db8::53:1\"", "0002 0020 20010db8000000000000000000000001 20010db8000000000000000000530001", "server-ipv6=2001:db8::1,2001:db8::53:1" },
        { "server-name=NS2.EXAMPLE.NET.,ns3.example.org.", "0003 0022 034e5332 074558414d504c45 034e4554 00 036e7333 076578616d706c65 036f7267 00", "server-name=NS2.EXAMPLE.NET.,ns3.example.org." },
        { "server-name=\"NS2.EXAMPLE.NET.,ns3.example.org.\"", "0003 0022 034e5332 074558414d504c45 034e4554 00 036e7333 076578616d706c65 036f7267 00", "server-name=NS2.EXAMPLE.NET.,ns3.example.org." },
        { "include-delegparam=param.example.net.", "0004 0013 05706172616d 076578616d706c65 036e6574 00", "include-delegparam=param.example.net." },
        /* the example of section 3.4: relative names, an octet and a comma in a label */
        { "server-name=\"simple.example,abc\\027def\\,ghi.example\"", "0003 0029 0673696d706c65 076578616d706c65 01 6f 00 0b 6162631b6465662c676869 076578616d706c65 01 6f 00",
          "server-name=\"simple.example.o.,abc\\027def\\,ghi.example.o.\"" },
        /* Appendix A.7 */
        { "", "", "\\# 0" },
        { "key65280=\\032\\037\\041\\045", "ff00 0004 2025292d", "key65280=\" %)-\"" },
        { "key65281=\"char-string with whitespace\"", "ff01 001b 636861722d737472696e6720776974682077686974657370616365", "key65281=\"char-string with whitespace\"" },
        { "server-name=ns1.test. include-delegparam=i2.test.", "0003 000a 036e7331 0474657374 00 0004 0009 026932 0474657374 00", "server-name=ns1.test. include-delegparam=i2.test." },
        { "mandatory=key65534", "0000 0002 fffe", "mandatory=key65534" },
        /* any order of the keys; keys without a value; the root; labels with a dot, a backslash, a quote, a blank */
        { "server-ipv6=::1 key7 server-ipv4=192.0.2.1 mandatory=key7,server-ipv6,server-ipv4", "0000 0006 0001 0002 0007 0001 0004 c0000201 0002 0010 00000000000000000000000000000001 0007 0000",
          "mandatory=server-ipv4,server-ipv6,key7 server-ipv4=192.0.2.1 server-ipv6=::1 key7" },
        { "server-name=.", "0003 0001 00", "server-name=." },
        { "server-name=\"a\\.b.test.,c\\\\d.test.,e\\\"f.test.,g h.test.\"", "0003 0028 03612e62 0474657374 00 03635c64 0474657374 00 03652266 0474657374 00 03672068 0474657374 00",
          "server-name=\"a\\.b.test.,c\\\\d.test.,e\\\"f.test.,g h.test.\"" },
        { "key65535=a", "ffff 0001 61", "key65535=a" },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        uint8_t a[65535], b[4096];
        size_t la = 0;
        char t[4096];
        const char *why = from_text(v[i].in, "o.", a, &la);
        if (why) fprintf(stderr, "%s: %s\n", v[i].in, why);
        assert(!why);
        const size_t lb = unhex(v[i].hex, b);
        if (la != lb || memcmp(a, b, la) != 0) fprintf(stderr, "%s: other octets (%zu, %zu)\n", v[i].in, la, lb);
        assert(la == lb && memcmp(a, b, la) == 0);
        assert(dns_deleg_check(a, la) == NULL);
        const long n = dns_deleg_to_text(a, la, t, sizeof(t));
        if (n < 0 || strcmp(t, v[i].out) != 0) fprintf(stderr, "%s: written as %s\n", v[i].in, n < 0 ? "(none)" : t);
        assert(n == (long)strlen(t) && strcmp(t, v[i].out) == 0);
        assert((size_t)n < DNS_DELEG_TEXT_MAX(la));
        if (la == 0) continue;
        /* what is written reads back, and needs its room */
        size_t lc = 0;
        uint8_t c[65535];
        assert(from_text(t, "other.", c, &lc) == NULL && lc == la && memcmp(a, c, la) == 0);
        assert(dns_deleg_to_text(a, la, t, (size_t)n) == -1 && dns_deleg_to_text(a, la, t, 0) == -1);
        const char *one[1] = { "server-name=ns1.example.net.,ns2.example.net." };
        for (size_t cap = 0; cap < 38; cap++) assert(dns_deleg_from_text(one, 1, ".", c, cap, &lc) != NULL);
        assert(dns_deleg_from_text(one, 1, ".", c, 38, &lc) == NULL && lc == 38);
    }
    static const char *const bad[] = {
        "mandatory", "invalid", "foo=bar", "server-ipv4", "server-ipv4=", "server-ipv4=192.0.2.1,", "server-ipv4=,192.0.2.1", "server-ipv4=192.0.2.256", "server-ipv4=2001:db8::1", "server-ipv6=192.0.2.1",
        "server-ipv4=192.0.2\\.1", "server-ipv4=192.0.2.1 server-ipv4=192.0.2.2", "key1=\\192\\000\\002\\001 server-ipv4=192.0.2.2", "key1=abc", "key2=abcd", "key3=abc", "key4", "key0=a", "key0=\\000\\000",
        "key01=a", "key65536=a", "key=a", "keyx=a", "mandatory=mandatory", "mandatory=key0", "mandatory=server-ipv4,server-ipv4", "mandatory=nokey", "mandatory=", "server-name=", "server-name=a.,", "server-name=,a.",
        "server-name=a..b.", "server-name=.a.", "server-name=a.,,b.", "server-name=\"a.", "server-name=a\\", "server-name=a\\25", "server-name=a\\256.", "server-name=a\"b.", "key9=a\"b", "key9=\"a", "key9=\\999", "Server-Name=a.",
        "server-name=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.",
        "server-name=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        uint8_t a[65535];
        size_t la;
        const char *why = from_text(bad[i], "o.", a, &la);
        if (!why || !*why) fprintf(stderr, "%s: taken\n", bad[i]);
        assert(why && *why);
    }
    printf("  [PASS] %zu forms read and written, %zu refused\n", sizeof(v) / sizeof(v[0]), sizeof(bad) / sizeof(bad[0]));
}

static void test_wire(void) {
    printf("[TEST] DELEG: the octets that are no DelegInfos, and what karicheck says of well-formed ones...\n");
    static const char *const bad[] = {
        "00", "0001", "000100", "0001 0004 c00002", "0001 0004 c0000201 00", "0002 0010 00000000000000000000000000000001 0001 0004 c0000201", "0001 0004 c0000201 0001 0004 c0000201", "0001 0000", "0001 0003 c00002",
        "0002 0004 c0000201", "0003 0000", "0003 0001 01", "0003 0002 c00c", "0003 0003 0161 40", "0000 0000", "0000 0001 01", "0000 0002 0000", "0000 0004 0002 0001", "0000 0004 0001 0001", "ff00 0001",
    };
    uint8_t b[256];
    const char *why = NULL;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        const size_t n = unhex(bad[i], b);
        char t[64];
        assert(dns_deleg_check(b, n) != NULL && dns_deleg_to_text(b, n, t, sizeof(t)) == -1);
        assert(dns_rdata_structure_check(DNS_TYPE_DELEG, b, n, &why) == DNS_RDF_DELEG_INFOS && why && *why);
        assert(dns_rdata_structure_check(DNS_TYPE_DELEGPARAM, b, n, &why) == DNS_RDF_DELEG_INFOS);
        assert(dns_rdata_structure_check(DNS_TYPE_DELEG + 1, b, n, &why) == DNS_RDF_OK);       /* another Delegation Type: its RDATA is not known */
    }
    assert(dns_rdata_structure_check(DNS_TYPE_DELEG, b, 0, &why) == DNS_RDF_OK);

    static const struct { const char *text, *owner; unsigned notes; } l[] = {
        { "server-ipv4=192.0.2.1", "a.test.", 0 }, { "server-ipv6=::1", "a.test.", 0 }, { "server-ipv4=192.0.2.1 server-ipv6=::1", "a.test.", 0 }, { "server-name=ns.b.test.", "a.test.", 0 },
        { "include-delegparam=p.b.test. key9=x", "a.test.", 0 }, { "mandatory=server-ipv4,key9 server-ipv4=192.0.2.1 key9", "a.test.", 0 },
        { "", "a.test.", DNS_DELEG_L_NO_SERVER }, { "key65280=x", "a.test.", DNS_DELEG_L_NO_SERVER }, { "mandatory=key65534", "a.test.", DNS_DELEG_L_NO_SERVER | DNS_DELEG_L_MANDATORY },
        { "server-ipv4=192.0.2.1 server-name=ns.b.test.", "a.test.", DNS_DELEG_L_COMBINATION }, { "server-ipv6=::1 include-delegparam=i.b.test.", "a.test.", DNS_DELEG_L_COMBINATION },
        { "server-name=ns.b.test. include-delegparam=i.b.test.", "a.test.", DNS_DELEG_L_COMBINATION }, { "mandatory=server-ipv6 server-ipv4=192.0.2.1", "a.test.", DNS_DELEG_L_MANDATORY },
        { "server-name=ns.b.test.,A.test.", "a.TEST.", DNS_DELEG_L_BELOW }, { "include-delegparam=x.y.a.test.", "a.test.", DNS_DELEG_L_BELOW }, { "server-name=xa.test.", "a.test.", 0 },
        { "include-delegparam=x.y.a.test.", NULL, 0 },
    };
    for (size_t i = 0; i < sizeof(l) / sizeof(l[0]); i++) {
        uint8_t a[65535];
        size_t la;
        assert(from_text(l[i].text, ".", a, &la) == NULL);
        if (dns_deleg_lint(a, la, l[i].owner) != l[i].notes) fprintf(stderr, "%s: notes %x\n", l[i].text, dns_deleg_lint(a, la, l[i].owner));
        assert(dns_deleg_lint(a, la, l[i].owner) == l[i].notes);
    }
    printf("  [PASS] the check and the notes\n");
}

static void test_types(void) {
    printf("[TEST] Delegation Types: the ranges of draft-ietf-dnsop-delext-14 section 3...\n");
    size_t all = 0, omit = 0, keep = 0;
    for (unsigned t = 0; t <= 0xFFFF; t++) {
        const bool d = t >= 61440 && t <= 61951, o = t >= 61440 && t <= 61567, p = t >= 61568 && t <= 61695;
        assert(dns_type_is_delegation((uint16_t)t) == d && dns_type_ns_omitting((uint16_t)t) == o && dns_type_ns_preserving((uint16_t)t) == p);
        assert(dns_type_parent_side((uint16_t)t, true) == (d || t == 43) && dns_type_parent_side((uint16_t)t, false) == (t == 43));
        all += d;
        omit += o;
        keep += p;
    }
    assert(all == 512 && omit == 128 && keep == 128);
    assert(get_type_code("DELEG") == 61440 && get_type_code("delegparam") == 54 && get_type_code("TYPE61440") == 61440);
    assert(strcmp(dns_type_to_string(61440), "DELEG") == 0 && strcmp(dns_type_to_string(54), "DELEGPARAM") == 0);
    printf("  [PASS] 512 types\n");
}

/* zone text: a record of DELEG is its octets, whatever it was written as */
static void test_zone_text(void) {
    printf("[TEST] DELEG in a zone file...\n");
    static const struct { const char *line, *hex; } v[] = {
        { "a DELEG server-name=ns1,ns2.other. ; a comment", "0003 0017 036e7331 017a 0474657374 00 036e7332 056f74686572 00" },
        { "a 60 IN DELEG ( server-ipv4=192.0.2.1\n server-ipv6=::1 )", "0001 0004 c0000201 0002 0010 00000000000000000000000000000001" },
        { "a TYPE61440 server-ipv4=\"192.0.2.1\"", "0001 0004 c0000201" },
        { "a DELEG \\# 8 0001 0004 c0000201", "0001 0004 c0000201" },
        { "a DELEG", "" },
        { "a DELEG \\# 0", "" },
        { "a DELEGPARAM key9=\"a;b (c)\"", "0009 0007 613b6220286329" },
        { "a deleg server-name=@.", "0003 0003 014000" },
    };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        char text[512];
        uint8_t b[128];
        snprintf(text, sizeof(text), "$ORIGIN z.test.\n$TTL 300\n%s\nb A 192.0.2.7\n", v[i].line);
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t err = {0};
        parse_context_t ctx = { .base_dir = ".", .default_origin = "z.test.", .is_standalone_mode = true, .err_out = &err };
        const int n = parse_zone_fast(text, strlen(text), &a, &ctx);
        if (n < 0) fprintf(stderr, "%s: %s\n", v[i].line, err.error_message ? err.error_message : "?");
        assert(n == 2 && a.count == 2);
        const dns_record_t *r = &a.records[0];
        const size_t len = unhex(v[i].hex, b);
        assert(r->generic_data && r->generic_len == len && memcmp(r->generic_data, b, len) == 0);
        assert(r->type_code == (strstr(v[i].line, "PARAM") ? 54 : 61440) && strcmp(a.records[1].name, "b.z.test.") == 0);
        zone_arena_destroy(&a);
    }
    static const char *const bad[] = { "a DELEG server-name", "a DELEG \"server-name=x.\"", "a DELEG server-ipv4=192.0.2.1 server-ipv4=192.0.2.1", "a DELEG \\# 1 00", "a DELEG \\# 4 00010000", "a DELEGPARAM nokey=1", "a A key=\"1\"" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char text[512];
        snprintf(text, sizeof(text), "$ORIGIN z.test.\n$TTL 300\n%s\n", bad[i]);
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t err = {0};
        parse_context_t ctx = { .base_dir = ".", .default_origin = "z.test.", .is_standalone_mode = true, .err_out = &err };
        assert(parse_zone_fast(text, strlen(text), &a, &ctx) < 0 && err.error_message);
        zone_arena_destroy(&a);
    }
    printf("  [PASS] text, generic form, no RDATA\n");
}

int main(void) {
    test_types();
    test_text();
    test_wire();
    test_zone_text();
    printf("=== All DELEG tests passed ===\n");
    return 0;
}
