/*
 * test_zone_text.c - the zone-file writer of the ZoneExporter (dns_zone_text.c) and the shared field table of dns_zone_rows.c.
 *
 *  1. every RR type the zone parser knows: text -> parse -> write -> parse gives the same records; the file is the same when the records
 *     come in another order (canonical order, RFC 4034 section 6); streaming (no_verify) gives the same bytes.
 *  2. the BIND format byte for byte: $ORIGIN, $TTL, owners relative to the zone, names in RDATA relative or absolute, TTL and class only when
 *     they differ, escapes in owners and strings, canonical order.
 *  3. $LOCATION / $ECS-SUBNET tags and their definitions.
 *  4. hostile content: nothing in an owner, a name, a string or a tag can end a line, start a directive or a comment, or change the record
 *     set; what the format cannot hold makes the writer fail and name the record.
 *  5. the tinydns data file: every line type, time stamps, countdown TTLs, location codes and % lines; the BIND format refuses what only
 *     the data file can say.
 *  6. database zones: rows -> reader -> writer (a presigned NSEC3 zone made with the signer tools when they are installed, a tinydns zone).
 *  7. dns_zone_text_same_zone() reports each kind of difference; sinks that fail; the field table.
 *  8. BIND parity of the parser: '\' before a line break, the escapes of the DNSSEC names (RRSIG / SIG signer, NSEC next, DSYNC target)
 *     and their $ORIGIN, extra fields of the fixed-count types.
 *
 * Usage: test_zone_text [tests-dir]   (default tests; reads tests/db/tdz.test.data)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <sys/stat.h>
#include <syslog.h>

#include "dns_zone_render.h"
#include "dns_zone_text.h"
#include "dns_zone_rows.h"
#include "dns_pdns_reader.h"
#include "dns_utils.h"
#include "db/zrows_feed.h"

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

/* defined in dns_server_core.c / dns_priv_sandbox.c in the server (the configuration parser of the reader calls it) */
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)path; (void)flags; (void)mode; (void)writable;
    return -1;
}

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CHECK_STR(actual, expected) do { g_checks++; const char *a_ = (actual); const char *e_ = (expected); \
    if (!a_ || strcmp(a_, e_) != 0) { g_failed++; printf("  [FAIL] %s:%d: %s\n    expected:\n%s\n    got:\n%s\n", \
        __FILE__, __LINE__, #actual, e_, a_ ? a_ : "(null)"); } } while (0)
#define CHECK_HAS(actual, needle) do { g_checks++; const char *a_ = (actual); const char *n_ = (needle); \
    if (!a_ || !strstr(a_, n_)) { g_failed++; printf("  [FAIL] %s:%d: \"%s\" lacks \"%s\"\n", \
        __FILE__, __LINE__, a_ ? a_ : "(null)", n_); } } while (0)
#define CHECK_LACKS(actual, needle) do { g_checks++; const char *a_ = (actual); const char *n_ = (needle); \
    if (!a_ || strstr(a_, n_)) { g_failed++; printf("  [FAIL] %s:%d: \"%s\" has \"%s\"\n", \
        __FILE__, __LINE__, a_ ? a_ : "(null)", n_); } } while (0)

static const char *g_tests_dir = "tests";

/* ------------------------------------------------------------------ helpers */
typedef struct { char *p; size_t len, cap; int calls, fail_at; } sinkbuf_t;

static int sink_collect(void *ud, const char *d, size_t n) {
    sinkbuf_t *s = ud;
    s->calls++;
    if (s->fail_at && s->calls >= s->fail_at) return -1;
    if (s->len + n + 1 > s->cap) {
        s->cap = (s->len + n + 1) * 2;
        s->p = realloc(s->p, s->cap);
    }
    memcpy(s->p + s->len, d, n);
    s->len += n;
    s->p[s->len] = '\0';
    return 0;
}

/* the text of a zone; NULL (and err) when the writer fails.  Caller frees. */
static char *write_text(const zone_arena_t *a, const char *apex, dzt_format_t fmt, bool no_verify, char *err, size_t errlen) {
    sinkbuf_t s = { 0 };
    dzt_opts_t o = { fmt, no_verify, false };
    err[0] = '\0';
    if (!dns_zone_text_write(a, apex, &o, sink_collect, &s, err, errlen)) {
        free(s.p);
        return NULL;
    }
    if (!s.p) s.p = strdup("");
    return s.p;
}

static bool parse_bind_ctx(const char *text, zone_arena_t *a, char *err, size_t errlen, bool pdns_svc_names) {
    zone_arena_init(a);
    char *buf = strdup(text);
    if (!buf || zone_arena_add_file(a, buf, strdup(text), strdup("test")) != 0) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    parse_error_t perr;
    memset(&perr, 0, sizeof(perr));
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = ".";
    ctx.err_out = &perr;
    ctx.pdns_svc_names = pdns_svc_names;
    int rc = parse_zone_fast(buf, strlen(buf), a, &ctx);
    if (rc < 0) snprintf(err, errlen, "%s", perr.error_message ? perr.error_message : "parse error");
    return rc >= 0;
}
static bool parse_bind(const char *text, zone_arena_t *a, char *err, size_t errlen) { return parse_bind_ctx(text, a, err, errlen, false); }
/* PowerDNS content: the SvcParamKey names ohttp and tls-supported-groups are read (parse_context_t.pdns_svc_names) */
static bool parse_pdns_text(const char *text, zone_arena_t *a, char *err, size_t errlen) { return parse_bind_ctx(text, a, err, errlen, true); }

static bool parse_tdns(const char *text, const char *apex, zone_arena_t *a, char *err, size_t errlen) {
    zone_arena_init(a);
    char *buf = strdup(text);
    if (!buf || zone_arena_add_file(a, buf, strdup(text), strdup("test")) != 0) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    parse_error_t perr;
    memset(&perr, 0, sizeof(perr));
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = apex;
    ctx.err_out = &perr;
    ctx.source_mtime = 1700000000;
    int rc = parse_tinydns_data(buf, strlen(buf), a, &ctx);
    if (rc < 0) snprintf(err, errlen, "%s", perr.error_message ? perr.error_message : "parse error");
    return rc >= 0;
}

static size_t count_char(const char *s, char c) {
    size_t n = 0;
    for (; *s; s++) n += *s == c;
    return n;
}

static void reverse_records(zone_arena_t *a) {
    for (size_t i = 0, j = a->count; i + 1 < j; i++, j--) {
        dns_record_t t = a->records[i];
        a->records[i] = a->records[j - 1];
        a->records[j - 1] = t;
    }
}

/* text -> parse -> write -> parse: the same zone; the file does not depend on the order of the records, nor on streaming.  Returns the
 * file (caller frees) or NULL. */
static char *roundtrip(const char *label, const char *text, const char *apex, dzt_format_t fmt) {
    char err[600], why[400];
    zone_arena_t a, b;
    if (!parse_bind(text, &a, err, sizeof(err))) {
        CHECK_MSG(false, "%s: the test zone does not parse: %s", label, err);
        zone_arena_destroy(&a);
        return NULL;
    }
    char *w1 = write_text(&a, apex, fmt, false, err, sizeof(err));
    CHECK_MSG(w1 != NULL, "%s: write: %s", label, err);
    if (!w1) {
        zone_arena_destroy(&a);
        return NULL;
    }
    if (parse_bind(w1, &b, err, sizeof(err))) {
        CHECK_MSG(dns_zone_text_same_zone(&a, &b, why, sizeof(why)), "%s: read back: %s\n%s", label, why, w1);
        char *w2 = write_text(&b, apex, fmt, false, err, sizeof(err));
        CHECK_MSG(w2 && strcmp(w1, w2) == 0, "%s: a second round gives another file", label);
        free(w2);
    } else {
        CHECK_MSG(false, "%s: the file does not parse: %s\n%s", label, err, w1);
    }
    zone_arena_destroy(&b);
    char *w3 = write_text(&a, apex, fmt, true, err, sizeof(err));
    CHECK_MSG(w3 && strcmp(w1, w3) == 0, "%s: streaming gives other bytes", label);
    free(w3);
    reverse_records(&a);
    char *w4 = write_text(&a, apex, fmt, false, err, sizeof(err));
    CHECK_MSG(w4 && strcmp(w1, w4) == 0, "%s: the file depends on the order of the records", label);
    free(w4);
    zone_arena_destroy(&a);
    return w1;
}

/* ------------------------------------------------------------------ 1. every RR type */
typedef struct { const char *type, *rdata; } sample_t;

#define B64 "AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o"
#define HEX32 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static const sample_t k_samples[] = {
    { "A", "192.0.2.1" },
    { "NS", "ns1" },
    { "MD", "md.example.net." },
    { "MF", "mf" },
    { "CNAME", "www" },
    { "SOA", "ns1 hostmaster.example.org. 2024010101 1h 30m 1w 5m" },
    { "MB", "mb" },
    { "MG", "mg.example.test." },
    { "MR", "mr" },
    { "NULL", "\\# 2 dead" },
    { "WKS", "192.0.2.1 TCP 25 80" },
    { "PTR", "host.example.net." },
    { "HINFO", "\"x86\" \"lin;ux\"" },
    { "MINFO", "rm em.example.net." },
    { "MX", "10 mail" },
    { "MX", "0 ." },
    { "TXT", "\"hello world\" \"a;b\" \"q\\\"uote\" \"back\\\\slash\" \"(x)\" \"\" \"ctl\\001\\010x\" \"high\\200\\255\"" },
    { "RP", "admin txt.example.net." },
    { "AFSDB", "1 afs" },
    { "X25", "\"311061700956\"" },
    { "ISDN", "\"150862028003217\" \"004\"" },
    { "RT", "10 rt" },
    { "NSAP", "0x47.0005.80.005a00.0000.0001.e133.ffffff000161.00" },
    { "NSAP-PTR", "nsap" },
    { "SIG", "A 8 0 300 20300101000000 20200101000000 12345 example.test. " B64 },
    { "KEY", "256 3 8 " B64 },
    { "PX", "10 map822 mapx400.example.net." },
    { "GPOS", "-32.882333 116.8 10.0" },
    { "AAAA", "2001:db8::1" },
    { "LOC", "52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m" },
    { "NXT", "next A MX" },
    { "EID", "0102 0304 05" },
    { "NIMLOC", "0A0b0c" },
    { "SRV", "1 2 5060 sip" },
    { "ATMA", "+61.2.1234.5678" },
    { "NAPTR", "100 10 \"S\" \"SIP+D2U\" \"!^.*$!sip:x@example.test!\" _sip._udp" },
    { "KX", "10 kx" },
    { "CERT", "1 2 3 " B64 },
    { "A6", "64 ::1:2:3:4 pfx" },
    { "DNAME", "target" },
    { "SINK", "1 2 3 " B64 },
    { "APL", "1:192.0.2.0/24 !2:2001:db8::/32" },
    { "DS", "12345 8 2 " HEX32 },
    { "SSHFP", "1 1 123456789abcdef67890123456789abcdef67890" },
    { "IPSECKEY", "10 3 2 gw " B64 },
    { "IPSECKEY", "10 1 2 192.0.2.38 " B64 },
    { "RRSIG", "A 8 3 300 20300101000000 20200101000000 12345 example.test. AwEAAcvPyrbeMXE2CxVF Jhnp JAWoJJJMiqpbRVvIgN0o" },
    { "NSEC", "next A RRSIG NSEC" },
    { "RRSIG", "A 8 3 300 20300101000000 20200101000000 12345 @ " B64 },   /* (a relative signer gets the origin) */
    { "DNSKEY", "257 3 8 " B64 },
    { "DHCID", "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=" },
    { "NSEC3", "1 0 5 AABB 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A RRSIG" },
    { "NSEC3PARAM", "1 0 5 AABB" },
    { "TLSA", "3 1 1 " HEX32 },
    { "SMIMEA", "3 1 1 " HEX32 },
    { "HIP", "2 200100107B1A74DF365639CC39F1D578 " B64 " rvs.example.net." },
    { "NINFO", "\"zs\"" },
    { "RKEY", "0 3 5 " B64 },
    { "TALINK", "prev next.example.net." },
    { "CDS", "12345 8 2 " HEX32 },
    { "CDNSKEY", "257 3 8 " B64 },
    { "OPENPGPKEY", B64 },
    { "CSYNC", "66 3 A NS AAAA" },
    { "ZONEMD", "2018031900 1 1 62e6cf51b02e54b9b5f967d547ce43136792901f9f88e637493daaf401c92c279dd10f0edb1c56f8080211f8480ee306" },
    { "SVCB", "1 svc alpn=\"h2,h3\" port=8443" },
    { "SVCB", "0 ." },
    { "HTTPS", "1 . alpn=h2" },
    { "HTTPS", "1 www.example.test. alpn=h2" },
    { "DELEGPARAM", "server-ipv4=192.0.2.1,192.0.2.2 server-ipv6=2001:db8::1" },
    { "DELEGPARAM", "server-name=\"a\\,b.example.test.,c.example.test.\"" },
    { "DELEGPARAM", "\\# 0" },
    { "DELEG", "mandatory=server-ipv4 server-ipv4=192.0.2.1 key65280=\"a b\\\\\"" },
    { "DELEG", "include-delegparam=a.example.test.,b.example.test." },
    { "DSYNC", "CDS NOTIFY 5359 target.example.net." },
    { "HHIT", B64 },
    { "BRID", B64 },
    { "SPF", "\"v=spf1 -all\"" },
    { "UINFO", "\\# 5 616c696365" },
    { "UID", "\\# 4 000003E8" },
    { "GID", "\\# 4 000003E9" },
    { "UNSPEC", "\\# 2 0102" },
    { "NID", "10 2001:db8:1:2" },
    { "L32", "10 192.0.2.1" },
    { "L64", "10 2001:db8:1:2" },
    { "LP", "10 l" },
    { "EUI48", "00-00-5e-00-53-2a" },
    { "EUI64", "00-00-5e-ef-10-00-00-2a" },
    { "URI", "10 1 \"https://example.test/\"" },
    { "CAA", "0 issue \"ca.test\"" },
    { "AVC", "\"app=1\"" },
    { "DOA", "1 2 3 \"text/plain\" " B64 },
    { "AMTRELAY", "10 0 3 relay" },
    { "AMTRELAY", "10 0 1 192.0.2.5" },
    { "RESINFO", "\"qnamemin\" \"exterr=15-17\"" },
    { "WALLET", "\"btc\" \"bc1qexample\"" },
    { "TA", "12345 8 2 " HEX32 },
    { "DLV", "12345 8 2 " HEX32 },
    { "TYPE65534", "\\# 3 010203" },
    { "TYPE1234", "\\# 0" },
    { "ALIAS", "target.example.net." },
    { "LUA", "A \"return '192.0.2.1'\"" },
};

static const char k_head[] = "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ NS ns1\nns1 A 192.0.2.1\n";

static bool sample_listed(const char *name) {
    for (size_t i = 0; i < sizeof(k_samples) / sizeof(k_samples[0]); i++)
        if (strcasecmp(k_samples[i].type, name) == 0) return true;
    return false;
}

static void test_every_type(void) {
    printf("every RR type the parser knows\n");
    for (size_t i = 0; i < sizeof(k_samples) / sizeof(k_samples[0]); i++) {
        const sample_t *s = &k_samples[i];
        char zone[4096], label[100];
        snprintf(label, sizeof(label), "%s %.40s", s->type, s->rdata);
        if (strcmp(s->type, "SOA") == 0) snprintf(zone, sizeof(zone), "$ORIGIN example.test.\n$TTL 300\n@ SOA %s\n@ NS ns1\n", s->rdata);
        const char *own = strcmp(s->type, "NSEC3") == 0 ? "t0" : "t";   /* (the owner of an NSEC3 is a base32hex label, RFC 5155 3) */
        if (strcmp(s->type, "SOA") != 0) snprintf(zone, sizeof(zone), "%s%s 7200 IN %s %s\n", k_head, own, s->type, s->rdata);
        char *w = roundtrip(label, zone, "example.test.", DZT_AUTO);
        if (!w) continue;
        if (strcmp(s->type, "SOA") != 0) {
            char want[200];
            snprintf(want, sizeof(want), "\n%s 7200 %s ", own, strcmp(s->type, "ALIAS") == 0 ? "TYPE65401" : strcmp(s->type, "LUA") == 0 ? "TYPE65402" : s->type);
            if (strcasecmp(s->type, "EID") != 0 && strcasecmp(s->type, "NIMLOC") != 0) CHECK_HAS(w, want);
        }
        /* NSAP is written with its "0x" (RFC 1706 section 5; BIND refuses the bare digits), 0.6.2 */
        if (strcmp(s->type, "NSAP") == 0) CHECK_HAS(w, " NSAP 0x47000580005a0000000001e133ffffff00016100\n");
        free(w);
    }
    /* every type with a name is in the table (meta types cannot be zone data) */
    int missing = 0;
    for (unsigned c = 1; c <= 65535; c++) {
        const char *n = dns_type_to_string((uint16_t)c);
        if (strncmp(n, "TYPE", 4) == 0 || get_type_code(n) != c || is_meta_rrtype((uint16_t)c)) continue;
        if (!sample_listed(n)) {
            printf("  [FAIL] type %s (%u) has no sample\n", n, c);
            missing++;
        }
    }
    CHECK(missing == 0);
}

/* ------------------------------------------------------------------ 2. the BIND format byte for byte */
static void test_format(void) {
    printf("BIND format\n");
    const char *in =
        "$ORIGIN example.test.\n$TTL 300\n"
        "@ 3600 SOA ns1 hostmaster.example.org. 2024010101 7200 3600 1209600 300\n"
        "@ NS ns1\n@ NS ns2.example.org.\n@ MX 10 mail\n@ TXT \"v=spf1 -all\"\n"
        "ns1 A 192.0.2.1\nns1 AAAA 2001:db8::1\nmail A 192.0.2.2\nwww CNAME ns1.example.test.\n"
        "*.wild A 192.0.2.9\n"
        "a\\.b A 192.0.2.3\nsp\\032ace A 192.0.2.4\nx.y.z A 192.0.2.5\n"
        "\\;semi\\(paren\\)\\$dollar\\@at\\\"quote TXT \"a\\\"b\" \"c\\\\d\" \"e\\010f\" \"\\200\"\n"
        "other.example.net. 60 A 192.0.2.6\n"
        "EXAMPLE.test. 300 TXT \"upper owner\"\n"
        "Mixed.Example.Test. 300 A 192.0.2.7\n"
        "srv SRV 1 2 5060 sip.example.test.\nsip A 192.0.2.8\n"
        "ch 300 CH TXT \"in the CH class\"\n";
    char err[400];
    zone_arena_t a;
    CHECK(parse_bind(in, &a, err, sizeof(err)) == false);        /* a zone has one class: the CH record is refused */
    zone_arena_destroy(&a);
    in = "$ORIGIN example.test.\n$TTL 300\n"
         "@ 3600 SOA ns1 hostmaster.example.org. 2024010101 7200 3600 1209600 300\n"
         "@ NS ns1\n@ NS ns2.example.org.\n@ MX 10 mail\n@ TXT \"v=spf1 -all\"\n"
         "ns1 A 192.0.2.1\nns1 AAAA 2001:db8::1\nmail A 192.0.2.2\nwww CNAME ns1.example.test.\n"
         "*.wild A 192.0.2.9\n"
         "a\\.b A 192.0.2.3\nsp\\032ace A 192.0.2.4\nx.y.z A 192.0.2.5\n"
         "\\;semi\\(paren\\)\\$dollar\\@at\\\"quote TXT \"a\\\"b\" \"c\\\\d\" \"e\\010f\" \"\\200\"\n"
         "other.example.net. 60 A 192.0.2.6\n"
         "EXAMPLE.test. 300 TXT \"upper owner\"\n"
         "Mixed.Example.Test. 300 A 192.0.2.7\n"
         "srv SRV 1 2 5060 sip.example.test.\nsip A 192.0.2.8\n";
    char *w = roundtrip("format", in, "example.test.", DZT_BIND);
    const char *want =
        "$ORIGIN example.test.\n$TTL 300\n"
        "other.example.net. 60 A 192.0.2.6\n"                    /* net sorts before test (RFC 4034 section 6.1) */
        "@ NS ns1\n"                                              /* type 2 before 6 */
        "@ NS ns2.example.org.\n"
        "@ 3600 SOA ns1 hostmaster.example.org. 2024010101 7200 3600 1209600 300\n"
        "@ MX 10 mail\n"
        "EXAMPLE.test. TXT \"upper owner\"\n"                     /* the same name, another spelling: not the exact suffix, so absolute */
        "@ TXT \"v=spf1 -all\"\n"
        "\\;semi\\(paren\\)\\$dollar\\@at\\\"quote TXT \"a\\\"b\" \"c\\\\d\" \"e\\010f\" \"\\200\"\n"
        "a\\.b A 192.0.2.3\n"
        "mail A 192.0.2.2\n"
        "Mixed.Example.Test. A 192.0.2.7\n"
        "ns1 A 192.0.2.1\n"
        "ns1 AAAA 2001:db8::1\n"
        "sip A 192.0.2.8\n"
        "sp\\032ace A 192.0.2.4\n"
        "srv SRV 1 2 5060 sip\n"
        "*.wild A 192.0.2.9\n"
        "www CNAME ns1\n"
        "x.y.z A 192.0.2.5\n";
    if (w) CHECK_STR(w, want);
    free(w);
}

/* the file for a zone written under another apex notation, the root zone, and a zone with nothing in it */
static void test_apex(void) {
    printf("apex forms\n");
    const char *in = "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\n";
    char *w1 = roundtrip("apex with dot", in, "example.test.", DZT_BIND);
    char *w2 = roundtrip("apex without dot", in, "example.test", DZT_BIND);
    CHECK(w1 && w2 && strcmp(w1, w2) == 0);
    free(w1);
    free(w2);
    /* the root zone: nothing is relative, "@" is the root */
    char *w = roundtrip("root", "$ORIGIN .\n$TTL 300\n. SOA a.root-servers.test. nstld.test. 1 2 3 4 5\n. NS a.root-servers.test.\ntest. NS ns.test.\nns.test. A 192.0.2.1\n", ".", DZT_BIND);
    if (w) {
        CHECK_HAS(w, "$ORIGIN .\n");
        CHECK_HAS(w, "@ SOA a.root-servers.test. nstld.test. 1 2 3 4 5\n");
        CHECK_HAS(w, "test. NS ns.test.\n");
    }
    free(w);
    /* a name that only looks like a suffix of the apex, and an escaped dot in front of it */
    w = roundtrip("suffix", "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nxexample.test. A 192.0.2.1\na\\.example.test. A 192.0.2.2\n@ CNAME xexample.test.\n", "example.test.", DZT_BIND);
    if (w) {
        CHECK_HAS(w, "xexample.test. A 192.0.2.1\n");
        CHECK_HAS(w, "\na\\.example.test. A 192.0.2.2\n");      /* "a.example" is a label of test., not of example.test. */
    }
    free(w);
    /* the names the parser keeps escaped since review fix L4 (IPSECKEY / AMTRELAY gateway of type 3, SVCB / HTTPS target, HIP Rendezvous
     * Servers), outside the apex with an escape from the $ORIGIN (\199) and with an escaped dot: written as names, read back the same
     * (fuzz_zone_text found the IPSECKEY one written as a quoted token, which read back as another name) */
    w = roundtrip("escaped names in the RDATA",
                  "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\n$ORIGIN tes\\199t.\n"
                  "t1 IPSECKEY 10 3 2 gw " B64 "\nt2 AMTRELAY 10 0 3 re\\.lay\nt3 SVCB 1 s\\.vc\nt4 HTTPS 1 svc\n"
                  "t5 HIP 2 200100107B1A74DF365639CC39F1D578 " B64 " rv\\.s rvs2\n",
                  "example.test.", DZT_BIND);
    if (w) {
        CHECK_HAS(w, "IPSECKEY 10 3 2 gw.tes\\199t. ");
        CHECK_HAS(w, "AMTRELAY 10 0 3 re\\.lay.tes\\199t.\n");
        CHECK_HAS(w, "SVCB 1 s\\.vc.tes\\199t.\n");
    }
    free(w);
    /* an empty zone */
    zone_arena_t a;
    char err[300];
    zone_arena_init(&a);
    w = write_text(&a, "example.test.", DZT_BIND, false, err, sizeof(err));
    CHECK_MSG(w != NULL, "%s", err);
    if (w) CHECK_STR(w, "$ORIGIN example.test.\n$TTL 3600\n");
    free(w);
    w = write_text(&a, "example.test.", DZT_TINYDNS, false, err, sizeof(err));
    CHECK_MSG(w != NULL && w[0] == '\0', "an empty data file: %s", err);
    free(w);
    CHECK(write_text(&a, "", DZT_BIND, false, err, sizeof(err)) == NULL);
    CHECK_HAS(err, "zone name");
    CHECK(write_text(&a, "a..b", DZT_BIND, false, err, sizeof(err)) == NULL);
    CHECK(write_text(&a, NULL, DZT_BIND, false, err, sizeof(err)) == NULL);
    zone_arena_destroy(&a);
}

/* the most common TTL is the $TTL, a class other than IN is written, the TTL of an explicit 0 */
static void test_ttl_class(void) {
    printf("TTL and class\n");
    char *w = roundtrip("ttl", "$ORIGIN example.test.\n$TTL 300\n@ 3600 SOA ns1 h 1 2 3 4 5\n@ 60 NS ns1\na 60 A 192.0.2.1\nb 60 A 192.0.2.2\nc 0 A 192.0.2.3\nd 2147483647 A 192.0.2.4\ne 7200 A 192.0.2.5\n", "example.test.", DZT_BIND);
    if (w) {
        CHECK_HAS(w, "$TTL 60\n");
        CHECK_HAS(w, "@ 3600 SOA ");
        CHECK_HAS(w, "\nc 0 A 192.0.2.3\n");
        CHECK_HAS(w, "\nd 2147483647 A 192.0.2.4\n");
        CHECK_HAS(w, "\na A 192.0.2.1\n");
    }
    free(w);
    w = roundtrip("class", "$ORIGIN example.test.\n$TTL 300\n@ CH SOA ns1 h 1 2 3 4 5\n@ CH NS ns1\nx CH TXT \"hi\"\n", "example.test.", DZT_BIND);
    if (w) CHECK_HAS(w, "@ CH SOA ");
    free(w);
    w = roundtrip("class number", "$ORIGIN example.test.\n$TTL 300\n@ CLASS200 SOA ns1 h 1 2 3 4 5\nx CLASS200 TXT \"hi\"\n", "example.test.", DZT_BIND);
    if (w) CHECK_HAS(w, "@ CLASS200 SOA ");
    free(w);
}

/* ------------------------------------------------------------------ 3. tags */
static void test_tags(void) {
    printf("$LOCATION / $ECS-SUBNET tags\n");
    const char *in =
        "$ORIGIN tagz.test.\n$TTL 300\n"
        "@ SOA ns1 hostmaster ( 2026102401 3600 600 86400 300 )\n@ NS ns1\nns1 A 192.0.2.53\n"
        "$LOCATION-TAG lan 127.0.0.2/32 127.0.0.3/32\n$LOCATION-TAG wan 127.0.0.4/32 10.0.0.0/8\n$LOCATION-TAG lo6 ::1/128\n"
        "$ECS-SUBNET-TAG east 198.51.100.0/24 2001:db8:1::/48\n$ECS-SUBNET-TAG west 203.0.113.0/24\n"
        "www A 192.0.2.1\n$LOCATION lan\nwww A 192.0.2.10\nmail A 192.0.2.11\n$LOCATION wan\nwww A 192.0.2.20\nwww AAAA 2001:db8::20\n"
        "$LOCATION none\n$ECS-SUBNET east\ngeo A 192.0.2.30\n$ECS-SUBNET west\ngeo A 192.0.2.40\n$ECS-SUBNET\ngeo A 192.0.2.50\n"
        "$LOCATION lan\n$ECS-SUBNET east\nboth TXT \"lan and east\"\n$LOCATION wan\n$ECS-SUBNET\nboth TXT \"wan only\"\n$LOCATION\nboth TXT \"everybody\"\n";
    char *w = roundtrip("tags", in, "tagz.test.", DZT_BIND);
    if (w) {
        CHECK_HAS(w, "$LOCATION-TAG lan 127.0.0.2/32 127.0.0.3/32\n$LOCATION-TAG wan 127.0.0.4/32 10.0.0.0/8\n$LOCATION-TAG lo6 ::1/128\n"
                     "$ECS-SUBNET-TAG east 198.51.100.0/24 2001:db8:1::/48\n$ECS-SUBNET-TAG west 203.0.113.0/24\n");
        CHECK_HAS(w, "$LOCATION lan\nmail A 192.0.2.11\n");
        CHECK_HAS(w, "$LOCATION wan\n");
        CHECK_HAS(w, "$LOCATION none\n");
        CHECK_HAS(w, "$ECS-SUBNET none\n");
        /* the same as the checked-in zone of the DB tags test */
        char path[600];
        snprintf(path, sizeof(path), "%s/db/tagz.test.zone", g_tests_dir);
        zone_arena_t fa;
        char err[400], apex[DNS_NAME_TEXT_SIZE];
        if (zrows_load_zone_file(path, NULL, &fa, apex, sizeof(apex), err, sizeof(err))) {
            char *w2 = write_text(&fa, apex, DZT_BIND, false, err, sizeof(err));
            CHECK_MSG(w2 != NULL, "%s: %s", path, err);
            free(w2);
            zone_arena_destroy(&fa);
        } else {
            CHECK_MSG(false, "%s: %s", path, err);
        }
    }
    free(w);
    /* the same record with another TTL, tag or ECS tag: they differ in nothing else, the order is still total (untagged first, a lower TTL first) */
    w = roundtrip("same data", "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\n"
                               "$LOCATION lan\nwww A 192.0.2.5\n$ECS-SUBNET east\nwww A 192.0.2.5\n$LOCATION none\n$ECS-SUBNET none\n"
                               "www 60 A 192.0.2.5\nwww A 192.0.2.5\n", "example.test.", DZT_BIND);
    if (w) {
        CHECK_HAS(w, "\nwww 60 A 192.0.2.5\nwww A 192.0.2.5\n$LOCATION lan\nwww A 192.0.2.5\n$ECS-SUBNET east\nwww A 192.0.2.5\n");
    }
    free(w);
}

/* ------------------------------------------------------------------ 4. hostile content */
static void hostile_base(zone_arena_t *a) {
    char err[300];
    CHECK(parse_bind("$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nt TXT \"x\"\nc CNAME ns1\n", a, err, sizeof(err)));
}

static void expect_fail(const char *label, const zone_arena_t *a, dzt_format_t fmt, const char *needle) {
    char err[600];
    char *w = write_text(a, "example.test.", fmt, false, err, sizeof(err));
    CHECK_MSG(w == NULL, "%s: the writer accepted it:\n%s", label, w ? w : "");
    if (!w) {
        CHECK_MSG(strstr(err, needle) != NULL, "%s: the message lacks '%s': %s", label, needle, err);
        CHECK_MSG(strstr(err, "record") != NULL || strstr(err, "definition") != NULL || strstr(err, "zone"), "%s: it names nothing: %s", label, err);
    }
    free(w);
}

static void test_hostile(void) {
    printf("hostile content\n");
    char err[600], why[300];
    /* escapes that stand for the bytes the lexer reads as structure: in an owner, in a name, in strings */
    zone_arena_t a, b;
    const char *in = "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\n"
         "ev\\010il\\;x\\(y\\)\\$z\\@w\\\"q\\ \\\\ A 192.0.2.7\n"
         "c CNAME ev\\010il\\;x\\(y\\)\\$z\\@w\\\"q\\ \\\\\n"
         "t TXT \"line1\\010$INCLUDE /etc/passwd\" \"semi;colon\" \"paren(\" \")x\" \"quote\\\"s\" \"back\\\\slash\" \"hi\\200\" \"\\013\\013\"\n"
         "n TXT \"nul\\000x\"\n"      /* a NUL octet: the RDATA is kept as the octets, so the writer prints the RFC 3597 form (review low L4) */
         "\\$INCLUDE TXT \"no\"\n\\$ORIGIN TXT \"no\"\n\\;x TXT \"no\"\n";
    char *w = roundtrip("hostile escapes", in, "example.test.", DZT_BIND);
    if (w) {
        /* one line per record, the two header lines, and no other directive or comment */
        CHECK_MSG(count_char(w, '\n') == 2 + 10, "%zu lines", count_char(w, '\n'));
        CHECK_LACKS(w, "\n$INCLUDE");
        CHECK_LACKS(w, "\n$ORIGIN");
        CHECK_LACKS(w, "\n;");
        CHECK_HAS(w, "\\$INCLUDE TXT \"no\"\n");
        CHECK_HAS(w, "\"line1\\010$INCLUDE /etc/passwd\"");
        CHECK(parse_bind(w, &b, err, sizeof(err)));
        CHECK_MSG(b.count == 10, "%zu records", b.count);
        CHECK_HAS(w, "n TXT \\# 6 056e756c0078");
        zone_arena_destroy(&b);
    }
    free(w);

    /* a '\' that is the last byte of the file escapes nothing (RFC 1035 5.1: \X quotes X).  It used to end the field and then escape the '.'
     * the origin was appended with: the nightly fuzz_zone_text input made the name ":\215N\." without its final dot, which the writer gave
     * back as a relative name; under example.test. "a\" became "a\.example.test.", two labels instead of three */
    static const char *const dangling[] = { "$ORIGIN  .\n@ NS :\327N\\", "$ORIGIN example.test.\n@ NS a\\", "$ORIGIN example.test.\na\\",
                                            "$ORIGIN example.test.\nt TXT \"x\" y\\" };
    for (size_t i = 0; i < sizeof(dangling) / sizeof(dangling[0]); i++) {
        CHECK_MSG(!parse_bind(dangling[i], &b, err, sizeof(err)), "input %zu was read", i);
        CHECK_HAS(err, "escapes nothing");
        zone_arena_destroy(&b);
    }
    /* an escaped '\' at the end of the file is the octet '\' */
    CHECK_MSG(parse_bind("$ORIGIN example.test.\n@ NS a\\\\", &b, err, sizeof(err)), "%s", err);
    CHECK(b.count == 1 && strcmp(b.records[0].rdata[0], "a\\\\.example.test.") == 0);
    zone_arena_destroy(&b);

    /* values no parser would make, put in by hand (hostile_base(): 0 SOA, 1 NS, 2 ns1 A, 3 t TXT, 4 c CNAME): a raw newline or a directive
     * in a string is escaped, in a name it is refused */
    hostile_base(&a);
    a.records[3].rdata[0] = "raw\n$INCLUDE /etc/passwd\n; and \"quotes\" ( ) \\ done"; a.records[3].is_cached = false;
    w = write_text(&a, "example.test.", DZT_BIND, false, err, sizeof(err));
    CHECK_MSG(w != NULL, "a string with raw control characters: %s", err);
    if (w) {
        CHECK_MSG(count_char(w, '\n') == 2 + 5, "%zu lines", count_char(w, '\n'));
        CHECK_LACKS(w, "\n$INCLUDE");
        CHECK(parse_bind(w, &b, err, sizeof(err)));
        CHECK(dns_zone_text_same_zone(&a, &b, why, sizeof(why)));
        zone_arena_destroy(&b);
    }
    free(w);
    a.records[3].rdata[0] = "x"; a.records[3].is_cached = false;
    a.records[2].name = "evil\n$INCLUDE /etc/passwd\nx.example.test.";
    expect_fail("owner with a newline", &a, DZT_BIND, "record 3");
    a.records[2].name = "ns1.example.test.";
    a.records[4].rdata[0] = "x\n$INCLUDE y.example.test."; a.records[4].is_cached = false;
    expect_fail("name with a newline", &a, DZT_BIND, "record 5");
    a.records[4].rdata[0] = "ns1.example.test."; a.records[4].is_cached = false;
    a.records[2].name = "a b.example.test.";
    expect_fail("owner with a blank", &a, DZT_BIND, "record 3");
    /* a name without its final dot ("ns1\." is the one label "ns1."): written as it is, the parser reads it as relative and appends the
     * $ORIGIN, another name (nightly fuzz_zone_text, RFC 1035 5.1).  Refused also when the writer does not verify its text */
    static const char *const no_dot[] = { "ns1\\.", "ns1", "x\\\\\\." };
    for (size_t i = 0; i < sizeof(no_dot) / sizeof(no_dot[0]); i++) {
        a.records[2].name = (char *)no_dot[i];
        for (int f = 0; f < 2; f++) {
            char *nw = write_text(&a, "example.test.", f ? DZT_TINYDNS : DZT_BIND, true, err, sizeof(err));
            CHECK_MSG(nw == NULL && strstr(err, "record 3"), "owner '%s' (%s): %s", no_dot[i], f ? "tinydns" : "BIND", nw ? nw : err);
            free(nw);
        }
    }
    a.records[2].name = "ns1.example.test.";
    a.records[4].rdata[0] = "ns1\\."; a.records[4].is_cached = false;
    w = write_text(&a, "example.test.", DZT_BIND, true, err, sizeof(err));
    CHECK_MSG(w == NULL && strstr(err, "record 5"), "CNAME target without its final dot: %s", w ? w : err);
    free(w);
    a.records[4].rdata[0] = "ns1.example.test."; a.records[4].is_cached = false;
    a.records[2].rdata[0] = "192.0.2.1 ; 198.51.100.1"; a.records[2].is_cached = false;
    expect_fail("an address that is not one", &a, DZT_BIND, "record 3");
    a.records[2].rdata[0] = "192.0.2.1"; a.records[2].is_cached = false;
    a.records[3].rdata[0] = NULL; a.records[3].is_cached = false;
    expect_fail("a missing field", &a, DZT_BIND, "record 4");
    a.records[3].rdata[0] = "x"; a.records[3].is_cached = false;
    a.records[3].rdata_count = 0;
    expect_fail("no RDATA", &a, DZT_BIND, "record 4");
    a.records[3].rdata_count = 1;
    zone_arena_destroy(&a);

    /* tags: a name the lexer would split or end the line at */
    static const char *bad_tags[] = { "x y", "x;y", "x\ny", "ev\"il", "a(b", "a\\b", "none", "DEFAULT", "", "0123456789012345678901234567890123456789012345678901234567890123" };
    for (size_t i = 0; i < sizeof(bad_tags) / sizeof(bad_tags[0]); i++) {
        hostile_base(&a);
        a.records[2].bind_location_tag = (char *)bad_tags[i];
        expect_fail("location tag", &a, DZT_BIND, "tag");
        a.records[2].bind_location_tag = NULL;
        a.records[2].ecs_subnet_tag = (char *)bad_tags[i];
        expect_fail("ecs tag", &a, DZT_BIND, "tag");
        zone_arena_destroy(&a);
    }
    hostile_base(&a);
    a.records[2].bind_location_tag = "ok-tag_1.2";
    a.records[2].ecs_subnet_tag = "ECS:tag";
    w = write_text(&a, "example.test.", DZT_BIND, false, err, sizeof(err));
    CHECK_MSG(w != NULL, "%s", err);
    if (w) CHECK_HAS(w, "c CNAME ns1\n$LOCATION ok-tag_1.2\n$ECS-SUBNET ECS:tag\nns1 A 192.0.2.1\n$LOCATION none\n$ECS-SUBNET none\nt TXT \"x\"\n");
    free(w);
    a.records[2].bind_location_tag = NULL;
    a.records[2].ecs_subnet_tag = NULL;
    /* tag definitions */
    ecs_cidr_entry_t cd[2];
    memset(cd, 0, sizeof(cd));
    cd[0].cidr = "10.0.0.0/8";
    cd[1].cidr = "10.0.0.0/8; $INCLUDE x";
    ecs_tag_def_t def = { "lan", cd, 1 };
    a.bind_location_tags = &def;
    a.bind_location_tag_count = 1;
    w = write_text(&a, "example.test.", DZT_BIND, false, err, sizeof(err));
    CHECK_MSG(w != NULL, "%s", err);
    if (w) CHECK_HAS(w, "$LOCATION-TAG lan 10.0.0.0/8\n");
    free(w);
    def.cidr_count = 2;
    expect_fail("a CIDR with a directive", &a, DZT_BIND, "CIDR 2");
    def.cidr_count = 0;
    expect_fail("a definition without a CIDR", &a, DZT_BIND, "definition 1");
    def.cidr_count = 1;
    def.tag = "bad tag";
    expect_fail("a bad definition name", &a, DZT_BIND, "definition 1");
    a.bind_location_tags = NULL;
    a.bind_location_tag_count = 0;
    a.bind_ecs_tags = &def;
    a.bind_ecs_tag_count = 1;
    expect_fail("a bad ECS definition name", &a, DZT_BIND, "$ECS-SUBNET-TAG");
    a.bind_ecs_tags = NULL;
    a.bind_ecs_tag_count = 0;
    /* a record the encoder refuses is a failure that names it, not a file with a hole */
    a.records[2].rdata[0] = "not-an-address"; a.records[2].is_cached = false;
    expect_fail("unencodable RDATA", &a, DZT_BIND, "record 3");
    a.records[2].rdata[0] = "192.0.2.1"; a.records[2].is_cached = false;
    a.records[2].name = NULL;
    expect_fail("no owner", &a, DZT_BIND, "record 3");
    zone_arena_destroy(&a);

    /* without the verification the text is not parsed again (the fuzz harness does that itself) */
    hostile_base(&a);
    w = write_text(&a, "example.test.", DZT_BIND, true, err, sizeof(err));
    CHECK(w != NULL);
    free(w);
    zone_arena_destroy(&a);
}

/* ------------------------------------------------------------------ 5. the tinydns data file */
static const char k_tdns[] =
    "Zt.test:ns1.t.test:hostmaster.t.test:2026110501:3600:600:86400:300:300\n"
    "&t.test::ns1.t.test:300\n"
    "&sub.t.test::ns.other.example.:3600:400000000000000a:l2\n"
    "+ns1.t.test:192.0.2.53:300\n"
    "%l2:127.0.0.2\n%lw:10.0.0.0/8\n%ab:192.0.2.0/24\n%c:203.0.113.7\n"
    "+www.t.test:192.0.2.1:300\n+www.t.test:192.0.2.12:300::l2\n+www.t.test:192.0.2.14:300::lw\n"
    "+cd.t.test:192.0.2.20:0:400000007fffffff\n+cd2.t.test:192.0.2.25:0:400000007fffffff:l2\n"
    "+act.t.test:192.0.2.21:300:400000000000000a\n+both.t.test:192.0.2.23:300:400000000000000a:ab\n"
    "+a\\056b.t.test:192.0.2.30:300::l2\n"
    "+dup.t.test:192.0.2.77:300\n+dup.t.test:192.0.2.77:300::l2\n+dup.t.test:192.0.2.77:300:400000000000000a\n"
    "@t.test::mail.t.test:10:300\n+mail.t.test:192.0.2.60:300\n"
    "'txt.t.test:v=spf1 -all\\072 \\134 end:300\n"
    "'long.t.test:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:300\n"
    "'empty.t.test::300\n"
    "Cc.t.test:www.t.test:300\n^ptr.t.test:host.example.:300\n"
    "3ip6.t.test:20010db8000000000000000000000001:300\n"
    ":gen.t.test:65280:\\001\\002\\072colon:300:400000000000000a:ab\n"
    "Ssrv.t.test:192.0.2.9:sip.t.test:5060:1:10:300\n"
    "Nnaptr.t.test:100:10:s:SIP+D2U:!^.*$!sip\\072x!:.:300\n"
    "_ssh.t.test:1:1:123456789abcdef0123456789abcdef012345678:300\n";

static void test_tinydns(void) {
    printf("tinydns data file\n");
    char err[600], why[300];
    zone_arena_t a, b;
    if (!parse_tdns(k_tdns, "t.test.", &a, err, sizeof(err))) {
        CHECK_MSG(false, "the data file does not parse: %s", err);
        zone_arena_destroy(&a);
        return;
    }
    CHECK(a.is_tinydns_format && a.location_count == 4);
    char *w = write_text(&a, "t.test.", DZT_AUTO, false, err, sizeof(err));
    CHECK_MSG(w != NULL, "%s", err);
    if (w) {
        CHECK(parse_tdns(w, "t.test.", &b, err, sizeof(err)));
        CHECK_MSG(dns_zone_text_same_zone(&a, &b, why, sizeof(why)), "read back: %s\n%s", why, w);
        CHECK(b.is_tinydns_format && b.location_count == 4);
        char *w2 = write_text(&b, "t.test.", DZT_TINYDNS, false, err, sizeof(err));
        CHECK_MSG(w2 && strcmp(w, w2) == 0, "a second round gives another file");
        free(w2);
        zone_arena_destroy(&b);
        /* what the lines look like */
        CHECK_HAS(w, "%l2:127.0.0.2/32\n%lw:10.0.0.0/8\n%ab:192.0.2.0/24\n%c:203.0.113.7/32\n");
        CHECK_HAS(w, "Zt.test.:ns1.t.test.:hostmaster.t.test.:2026110501:3600:600:86400:300:300::\n");
        CHECK_HAS(w, "+www.t.test.:192.0.2.12:300::l2\n");
        CHECK_HAS(w, "+cd.t.test.:192.0.2.20:0:400000007fffffff:\n");
        CHECK_HAS(w, "+both.t.test.:192.0.2.23:300:400000000000000a:ab\n");
        CHECK_HAS(w, "+a\\056b.t.test.:192.0.2.30:300::l2\n");
        CHECK_HAS(w, "&sub.t.test.::ns.other.example.:3600:400000000000000a:l2\n");
        CHECK_HAS(w, "@t.test.::mail.t.test.:10:300::\n");
        CHECK_HAS(w, "'txt.t.test.:v=spf1\\040-all\\072\\040\\134\\040end:300::\n");
        CHECK_HAS(w, "3ip6.t.test.:20010db8000000000000000000000001:300::\n");
        CHECK_HAS(w, "^ptr.t.test.:host.example.:300::\n");
        CHECK_HAS(w, "Cc.t.test.:www.t.test.:300::\n");
        CHECK_HAS(w, ":srv.t.test.:33:");              /* SRV, NAPTR and SSHFP are generic lines */
        CHECK_HAS(w, ":gen.t.test.:65280:\\001\\002\\072colon:300:400000000000000a:ab\n");
        CHECK_MSG(count_char(w, '\n') == 4 + 28, "%zu lines", count_char(w, '\n'));
    }
    free(w);
    /* the data file zone in the BIND format: refused for its location definitions, and for the first record with an attribute */
    expect_fail("locations in BIND", &a, DZT_BIND, "location definitions");
    free(a.locations);
    a.locations = NULL;
    a.location_count = 0;
    expect_fail("time stamp in BIND", &a, DZT_BIND, "tinydns");
    zone_arena_destroy(&a);
    for (const char *line = "+x.t.test:192.0.2.1:300:400000000000000a\n"; line; line = NULL) {
        char text[300];
        snprintf(text, sizeof(text), "Zt.test:ns1.t.test:h.t.test:1:2:3:4:5:6\n%s", line);
        CHECK(parse_tdns(text, "t.test.", &a, err, sizeof(err)));
        expect_fail("time stamp in BIND", &a, DZT_BIND, "record 2");
        zone_arena_destroy(&a);
    }
    for (const char *line = "+x.t.test:192.0.2.1:300::l2\n"; line; line = NULL) {
        char text[300];
        snprintf(text, sizeof(text), "Zt.test:ns1.t.test:h.t.test:1:2:3:4:5:6\n%s", line);
        CHECK(parse_tdns(text, "t.test.", &a, err, sizeof(err)));
        expect_fail("location code in BIND", &a, DZT_BIND, "record 2");
        zone_arena_destroy(&a);
    }
    /* a data file zone without attributes can be written in the BIND format */
    CHECK(parse_tdns("Zt.test:ns1.t.test:h.t.test:1:2:3:4:5:6\n&t.test::ns1.t.test:300\n+ns1.t.test:192.0.2.53:300\n", "t.test.", &a, err, sizeof(err)));
    w = write_text(&a, "t.test.", DZT_BIND, false, err, sizeof(err));
    CHECK_MSG(w != NULL, "%s", err);
    if (w) CHECK_HAS(w, "\nns1 A 192.0.2.53\n");
    free(w);
    w = write_text(&a, "t.test.", DZT_AUTO, false, err, sizeof(err));
    CHECK(w != NULL && w[0] == '&');
    free(w);
    zone_arena_destroy(&a);

    /* a zone of the BIND parser written as a data file: TXT strings that are not what the data file makes of the text, and the other
     * types, are generic lines; what cannot be written is refused */
    const char *in = "$ORIGIN t.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nt TXT \"a\" \"b\"\nu TXT \"\"\nv TXT \"x\"\n"
         "s SRV 1 2 5060 ns1\nm MX 10 ns1\nn NAPTR 1 2 \"s\" \"x\" \"\" ns1\nss SSHFP 1 1 123456789abcdef0123456789abcdef012345678\nh HINFO \"a\" \"b c\"\n"
         "w TXT \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n"
         "x A \\# 4 c0000201\nl 7 AAAA 2001:db8::1\n";
    CHECK_MSG(parse_bind(in, &a, err, sizeof(err)), "%s", err);
    w = write_text(&a, "t.test.", DZT_TINYDNS, false, err, sizeof(err));
    CHECK_MSG(w != NULL, "%s", err);
    if (w) {
        CHECK_HAS(w, ":t.t.test.:16:\\001a\\001b:300::\n");
        CHECK_HAS(w, "'u.t.test.::300::\n");
        CHECK_HAS(w, "'v.t.test.:x:300::\n");
    }
    free(w);
    zone_arena_destroy(&a);
}

/* ------------------------------------------------------------------ 6. loaders and database zones */
static char g_dir[512];

static bool tool(const char *name) {
    char cmd[300];
    snprintf(cmd, sizeof(cmd), "command -v %s >/dev/null 2>&1", name);
    return system(cmd) == 0;
}

static void put_file(const char *name, const char *text, char *path, size_t pathlen) {
    snprintf(path, pathlen, "%s/%s", g_dir, name);
    FILE *f = fopen(path, "w");
    CHECK(f != NULL);
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static void test_loaders(void) {
    printf("zone file and data file loaders (dns_zone_rows.c)\n");
    char err[600], apex[DNS_NAME_TEXT_SIZE], p1[700], p2[700], p3[700];
    zone_arena_t a;
    put_file("main.zone", "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\n$INCLUDE inc.zone\nout.example.net. A 192.0.2.99\n", p1, sizeof(p1));
    put_file("inc.zone", "ns1 A 192.0.2.1\nwww A 192.0.2.2\n", p2, sizeof(p2));
    CHECK_MSG(zrows_load_zone_file(p1, NULL, &a, apex, sizeof(apex), err, sizeof(err)), "%s", err);
    CHECK_STR(apex, "example.test.");
    CHECK_MSG(a.count == 4, "%zu records (the one outside the zone is dropped)", a.count);
    char *w = write_text(&a, apex, DZT_BIND, false, err, sizeof(err));
    CHECK_MSG(w != NULL, "%s", err);
    if (w) CHECK_HAS(w, "www A 192.0.2.2\n");
    free(w);
    zrows_t rows;
    CHECK_MSG(zrows_from_arena(&a, apex, &rows, err, sizeof(err)), "%s", err);
    CHECK(rows.n == 4);
    CHECK_STR(rows.zone, "example.test");
    zrows_free(&rows);
    zone_arena_destroy(&a);
    /* NSAP: the row content is "0x" and the digits (RFC 1706 section 5), 0.6.2; the bare digits of older rows still read */
    put_file("nsap.zone", "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nosi NSAP 0x47.0005.80.005a00\n", p3, sizeof(p3));
    CHECK_MSG(zrows_load_zone_file(p3, NULL, &a, apex, sizeof(apex), err, sizeof(err)), "%s", err);
    CHECK_MSG(zrows_from_arena(&a, apex, &rows, err, sizeof(err)), "%s", err);
    bool nsap_seen = false;
    for (size_t i = 0; i < rows.n; i++)
        if (rows.rows[i].type && strcmp(rows.rows[i].type, "NSAP") == 0) { CHECK_STR(rows.rows[i].content, "0x47000580005a00"); nsap_seen = true; }
    CHECK(nsap_seen);
    zrows_free(&rows);
    zone_arena_destroy(&a);
    CHECK_MSG(zrows_load_zone_file(p1, "example.test.", &a, apex, sizeof(apex), err, sizeof(err)), "%s", err);
    zone_arena_destroy(&a);
    CHECK(!zrows_load_zone_file("/nonexistent/dir/x.zone", NULL, &a, apex, sizeof(apex), err, sizeof(err)));
    CHECK_HAS(err, "cannot read");
    put_file("bad.zone", "$ORIGIN x.test.\n@ SOA ns1 h 1 2 3 4 5\nfoo bar baz\n", p3, sizeof(p3));
    CHECK(!zrows_load_zone_file(p3, NULL, &a, apex, sizeof(apex), err, sizeof(err)));
    put_file("nosoa.zone", "$ORIGIN x.test.\n@ NS ns1\n", p3, sizeof(p3));
    CHECK(!zrows_load_zone_file(p3, NULL, &a, apex, sizeof(apex), err, sizeof(err)));
    CHECK_HAS(err, "no SOA");
    CHECK(!zrows_from_arena(&a, "", &rows, err, sizeof(err)));      /* a bad zone name */

    /* the tinydns data file of the DB tests */
    char tdz[700];
    char **names = NULL;
    int nn = 0;
    snprintf(tdz, sizeof(tdz), "%s/db/tdz.test.data", g_tests_dir);
    CHECK_MSG(zrows_tinydns_apexes(tdz, &names, &nn, err, sizeof(err)), "%s", err);
    CHECK(nn == 1 && names && strcmp(names[0], "tdz.test.") == 0);
    for (int i = 0; i < nn; i++) free(names[i]);
    free(names);
    CHECK_MSG(zrows_load_tinydns_file(tdz, NULL, NULL, 0, &a, apex, sizeof(apex), err, sizeof(err)), "%s", err);
    CHECK_STR(apex, "tdz.test.");
    CHECK(a.is_tinydns_format && a.location_count == 3);
    zone_arena_destroy(&a);
    const char *zones[] = { "tdz.test." };
    CHECK_MSG(zrows_load_tinydns_file(tdz, "tdz.test", zones, 1, &a, apex, sizeof(apex), err, sizeof(err)), "%s", err);
    zone_arena_destroy(&a);
    CHECK(!zrows_tinydns_apexes("/nonexistent/dir/x.data", &names, &nn, err, sizeof(err)));
    CHECK_HAS(err, "cannot read");
    put_file("nosoa.data", "+a.t.test:192.0.2.1:300\n", p3, sizeof(p3));
    CHECK(!zrows_tinydns_apexes(p3, &names, &nn, err, sizeof(err)));
    CHECK_HAS(err, "no SOA");
    CHECK(!zrows_load_tinydns_file(p3, NULL, NULL, 0, &a, apex, sizeof(apex), err, sizeof(err)));
    put_file("two.data", "Za.test:ns.a.test:h.a.test:1:2:3:4:5:6\nZA.test:ns.a.test:h.a.test:1:2:3:4:5:6\nZb.test:ns.b.test:h.b.test:1:2:3:4:5:6\n", p3, sizeof(p3));
    CHECK_MSG(zrows_tinydns_apexes(p3, &names, &nn, err, sizeof(err)), "%s", err);
    CHECK_MSG(nn == 2, "%d apexes (a name once)", nn);
    for (int i = 0; i < nn; i++) free(names[i]);
    free(names);
}

/* a zone file's rows through the reader: the arena the exporter gets from a database zone.  NULL: err says why */
static pdns_zone_t *through_reader(const zone_arena_t *fa, const char *apex, char *err, size_t errlen) {
    zrows_t rows;
    if (!zrows_from_arena((zone_arena_t *)fa, apex, &rows, err, errlen)) return NULL;
    pdns_zone_t *z = pdns_zone_new(rows.zone, NULL);
    db_meta_row_t meta[2];
    size_t nmeta = 0;
    if (rows.presigned) meta[nmeta++] = (db_meta_row_t){ 1, "PRESIGNED", "1", NULL };
    if (rows.nsec3param) meta[nmeta++] = (db_meta_row_t){ 1, "NSEC3PARAM", rows.nsec3param, NULL };
    int rc = z ? 0 : -1;
    for (size_t k = 0; rc == 0 && k < rows.n; k++) rc = pdns_zone_add_record(z, &rows.rows[k]);
    for (size_t k = 0; rc == 0 && k < nmeta; k++) rc = pdns_zone_add_meta(z, &meta[k]);
    if (rc == 0) rc = zrows_feed_ext(&rows, z);
    if (rc == 0) rc = pdns_zone_finish(z);
    if (rc != 0) {
        snprintf(err, errlen, "%s", z ? z->error : "out of memory");
        pdns_zone_free(z);
        z = NULL;
    }
    zrows_free(&rows);
    return z;
}

static void test_db_zones(void) {
    printf("zones that come from database rows\n");
    char err[600], why[300], apex[DNS_NAME_TEXT_SIZE], path[700];
    zone_arena_t fa, b;
    /* $LOCATION / $ECS-SUBNET tags */
    snprintf(path, sizeof(path), "%s/db/tagz.test.zone", g_tests_dir);
    if (zrows_load_zone_file(path, NULL, &fa, apex, sizeof(apex), err, sizeof(err))) {
        pdns_zone_t *z = through_reader(&fa, apex, err, sizeof(err));
        CHECK_MSG(z != NULL, "%s", err);
        if (z) {
            CHECK_MSG(dns_zone_text_same_zone(&fa, &z->arena, why, sizeof(why)), "file against rows: %s", why);
            char *w = write_text(&z->arena, apex, DZT_AUTO, false, err, sizeof(err));
            CHECK_MSG(w != NULL, "%s", err);
            if (w) {
                CHECK(parse_bind(w, &b, err, sizeof(err)));
                CHECK_MSG(dns_zone_text_same_zone(&z->arena, &b, why, sizeof(why)), "%s", why);
                zone_arena_destroy(&b);
            }
            free(w);
            pdns_zone_free(z);
        }
        zone_arena_destroy(&fa);
    } else {
        CHECK_MSG(false, "%s: %s", path, err);
    }
    /* a tinydns data file: time stamps, countdown TTLs, location codes and the % lines come back from the rows */
    snprintf(path, sizeof(path), "%s/db/tdz.test.data", g_tests_dir);
    if (zrows_load_tinydns_file(path, NULL, NULL, 0, &fa, apex, sizeof(apex), err, sizeof(err))) {
        pdns_zone_t *z = through_reader(&fa, apex, err, sizeof(err));
        CHECK_MSG(z != NULL, "%s", err);
        if (z) {
            CHECK(z->arena.is_tinydns_format && z->arena.location_count == 3);
            CHECK_MSG(dns_zone_text_same_zone(&fa, &z->arena, why, sizeof(why)), "file against rows: %s", why);
            char *w = write_text(&z->arena, apex, DZT_AUTO, false, err, sizeof(err));
            CHECK_MSG(w != NULL, "%s", err);
            if (w) {
                CHECK(w[0] == '%');
                CHECK(parse_tdns(w, apex, &b, err, sizeof(err)));
                CHECK_MSG(dns_zone_text_same_zone(&fa, &b, why, sizeof(why)), "data file written from the rows against the file: %s", why);
                zone_arena_destroy(&b);
            }
            free(w);
            expect_fail("rows of a data file in BIND", &z->arena, DZT_BIND, "tinydns");
            pdns_zone_free(z);
        }
        zone_arena_destroy(&fa);
    } else {
        CHECK_MSG(false, "%s: %s", path, err);
    }
}

/* a signed zone (NSEC and NSEC3) as the database holds it: rows, reader (which rebuilds NSEC3PARAM / NSEC3 / NSEC), writer.  The file must
 * be the zone the signer made, and BIND's dnssec-verify must accept it: the file alone serves the zone. */
static const char k_signed_zone[] =
    "$ORIGIN %s.\n$TTL 300\n"
    "@ IN SOA ns1 hostmaster 2026101301 3600 600 86400 300\n"
    "@ IN NS ns1\n@ IN NS ns2\n@ IN MX 10 mail\n@ IN TXT \"v=spf1 -all\"\n"
    "ns1 IN A 192.0.2.53\nns1 IN AAAA 2001:db8::53\nns2 IN A 192.0.2.54\n"
    "mail IN A 192.0.2.25\nwww IN A 192.0.2.80\nw2 IN CNAME www\ndn IN DNAME target\ntarget IN A 192.0.2.99\n"
    "*.wild IN A 192.0.2.100\nx.y.z.ent IN A 192.0.2.110\n"
    "sec IN NS ns1.sec\nsec IN DS 12345 13 2 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF\nns1.sec IN A 192.0.2.131\n"
    "ins IN NS ns1.ins\nns1.ins IN A 192.0.2.141\n";

static void test_signed(const char *z, const char *opts) {
    char cmd[1600], path[700], err[600], why[300], apex[DNS_NAME_TEXT_SIZE];
    snprintf(path, sizeof(path), "%s/%s.zone", g_dir, z);
    FILE *fp = fopen(path, "w");
    CHECK(fp != NULL);
    if (!fp) return;
    fprintf(fp, k_signed_zone, z);
    fclose(fp);
    snprintf(cmd, sizeof(cmd),
             "cd %s && dnssec-keygen -q -a ECDSAP256SHA256 -f KSK %s >/dev/null 2>&1 && dnssec-keygen -q -a ECDSAP256SHA256 %s >/dev/null 2>&1 && "
             "dnssec-signzone -q -S -K . %s -o %s -f %s.signed %s.zone >/dev/null 2>&1",
             g_dir, z, z, opts, z, z, z);
    if (system(cmd) != 0) {
        CHECK_MSG(false, "%s: the signer failed", z);
        return;
    }
    snprintf(path, sizeof(path), "%s/%s.signed", g_dir, z);
    zone_arena_t fa, b;
    if (!zrows_load_zone_file(path, NULL, &fa, apex, sizeof(apex), err, sizeof(err))) {
        CHECK_MSG(false, "%s: %s", path, err);
        return;
    }
    pdns_zone_t *pz = through_reader(&fa, apex, err, sizeof(err));
    CHECK_MSG(pz != NULL, "%s: %s", z, err);
    if (pz) {
        CHECK_MSG(pz->presigned_mode != PS_NONE && pz->n_synth > 0, "%s: the reader rebuilt no chain", z);
        char *w = write_text(&pz->arena, apex, DZT_AUTO, false, err, sizeof(err));
        CHECK_MSG(w != NULL, "%s: %s", z, err);
        if (w) {
            CHECK(parse_bind(w, &b, err, sizeof(err)));
            CHECK_MSG(dns_zone_text_same_zone(&pz->arena, &b, why, sizeof(why)), "%s: %s", z, why);
            CHECK_MSG(dns_zone_text_same_zone(&fa, &b, why, sizeof(why)), "%s: the file against the signer's: %s", z, why);
            zone_arena_destroy(&b);
            CHECK_HAS(w, " NSEC");
            if (tool("dnssec-verify")) {
                snprintf(path, sizeof(path), "%s/%s.out", g_dir, z);
                FILE *o = fopen(path, "w");
                if (o) {
                    fputs(w, o);
                    fclose(o);
                }
                snprintf(cmd, sizeof(cmd), "dnssec-verify -q -o %s %s > %s/%s.verify 2>&1", z, path, g_dir, z);
                CHECK_MSG(system(cmd) == 0, "%s: dnssec-verify refuses the exported file (see %s/%s.verify)", z, g_dir, z);
            } else {
                printf("  [note] %s: dnssec-verify is not installed, the exported file was not verified by BIND\n", z);
            }
        }
        free(w);
        pdns_zone_free(pz);
    }
    zone_arena_destroy(&fa);
}

/* the presigned layout of an NSEC3 Opt-Out zone written by hand (no signer tool needed: the signatures are never checked here): an empty
 * non-terminal below a name two labels deep, an insecure delegation (no DS: no ordername with Opt-Out), a name below it (occluded: auth 0),
 * a secure delegation (DS: hashed), the NSEC3 / NSEC3PARAM rows dropped and turned into metadata */
static const db_record_row_t *find_row(const zrows_t *r, const char *name, const char *type, size_t *idx) {
    for (size_t i = 0; i < r->n; i++) {
        const char *t = r->rows[i].type;
        if (strcmp(r->rows[i].name, name) == 0 && ((!type && !t) || (type && t && strcmp(t, type) == 0))) {
            if (idx) *idx = i;
            return &r->rows[i];
        }
    }
    return NULL;
}

static void test_presigned_rows(void) {
    printf("presigned rows of a hand-written NSEC3 Opt-Out zone (dns_zone_rows.c)\n");
    char err[600];
    zone_arena_t a;
    const char *text =
        "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\n@ NSEC3PARAM 1 0 0 -\nns1 A 192.0.2.1\n"
        "a.b A 192.0.2.2\nsub NS ns.sub\nns.sub A 192.0.2.3\nsec NS ns1\n"
        "sec DS 12345 8 2 0000000000000000000000000000000000000000000000000000000000000000\n"
        "0123456789abcdefghijklmnopqrstuv NSEC3 1 1 0 - 0123456789abcdefghijklmnopqrstuu A RRSIG\n"
        "0123456789abcdefghijklmnopqrstuv RRSIG NSEC3 8 3 300 20300101000000 20200101000000 12345 example.test. AAAA\n";
    CHECK_MSG(parse_bind(text, &a, err, sizeof(err)), "%s", err);
    zrows_t rows;
    if (!zrows_from_arena(&a, "example.test.", &rows, err, sizeof(err))) {
        CHECK_MSG(false, "%s", err);
        zone_arena_destroy(&a);
        return;
    }
    CHECK(rows.presigned);
    CHECK_MSG(rows.nsec3param && strcmp(rows.nsec3param, "1 1 0 -") == 0, "NSEC3PARAM metadata '%s' (flags of the NSEC3 RR)",
              rows.nsec3param ? rows.nsec3param : "(null)");
    CHECK(!find_row(&rows, "example.test", "NSEC3PARAM", NULL));
    CHECK(!find_row(&rows, "0123456789abcdefghijklmnopqrstuv.example.test", "NSEC3", NULL));
    CHECK(find_row(&rows, "0123456789abcdefghijklmnopqrstuv.example.test", "RRSIG", NULL));
    size_t i = 0;
    const db_record_row_t *r = find_row(&rows, "b.example.test", NULL, &i);
    CHECK_MSG(r && r->ordername && strlen(r->ordername) == 32 && rows.auth[i] == 1, "the empty non-terminal b.example.test");
    r = find_row(&rows, "a.b.example.test", "A", &i);
    CHECK(r && r->ordername && rows.auth[i] == 1);
    r = find_row(&rows, "sub.example.test", "NS", &i);
    CHECK_MSG(r && !r->ordername && rows.auth[i] == 0, "the insecure delegation: no ordername (Opt-Out), auth 0");
    r = find_row(&rows, "ns.sub.example.test", "A", &i);
    CHECK_MSG(r && !r->ordername && rows.auth[i] == 0, "below the delegation: occluded, auth 0");
    r = find_row(&rows, "sec.example.test", "NS", &i);
    CHECK_MSG(r && r->ordername && rows.auth[i] == 0, "the secure delegation: hashed, auth 0");
    r = find_row(&rows, "sec.example.test", "DS", &i);
    CHECK(r && r->ordername && rows.auth[i] == 1);
    CHECK(!find_row(&rows, "sub.example.test", NULL, NULL));       /* a delegation point is an owner, not an ENT */
    zrows_free(&rows);
    zone_arena_destroy(&a);
}

static void test_presigned_zones(void) {
    printf("presigned zones (signer tools)\n");
    if (!tool("dnssec-signzone") || !tool("dnssec-keygen")) {
        printf("  [note] dnssec-signzone / dnssec-keygen are not installed: no signed zone is exported here\n");
        return;
    }
    test_signed("zt-nsec.test", "");
    test_signed("zt-n3.test", "-3 AABBCCDD -H 3");
    test_signed("zt-oo.test", "-3 - -H 0 -A");
}

/* ------------------------------------------------------------------ 7. the comparison, the sinks, the field table */
static void test_same_zone(void) {
    printf("dns_zone_text_same_zone, sinks, write_file\n");
    char err[600], why[300];
    zone_arena_t a, b;
    const char *base = "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nwww TXT \"x\"\n";
    CHECK(parse_bind(base, &a, err, sizeof(err)));
    CHECK(parse_bind(base, &b, err, sizeof(err)));
    CHECK_MSG(dns_zone_text_same_zone(&a, &b, why, sizeof(why)), "%s", why);
    zone_arena_destroy(&b);
    static const struct { const char *text, *needle; } diffs[] = {
        { "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\n", "records" },
        { "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.2\nwww TXT \"x\"\n", "differs" },
        { "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nwww TXT \"y\"\n", "differs" },
        { "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nwww 301 TXT \"x\"\n", "differs" },
        { "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nWWW TXT \"x\"\n", "differs" },
        { "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\n$LOCATION lan\nwww TXT \"x\"\n", "differs" },
        { "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\n$ECS-SUBNET e\nwww TXT \"x\"\n", "differs" },
        { "$ORIGIN example.test.\n$TTL 300\n$LOCATION-TAG lan 10.0.0.0/8\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nwww TXT \"x\"\n", "$LOCATION-TAG" },
        { "$ORIGIN example.test.\n$TTL 300\n$ECS-SUBNET-TAG e 10.0.0.0/8\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\nwww TXT \"x\"\n", "$ECS-SUBNET-TAG" },
    };
    for (size_t i = 0; i < sizeof(diffs) / sizeof(diffs[0]); i++) {
        CHECK(parse_bind(diffs[i].text, &b, err, sizeof(err)));
        CHECK_MSG(!dns_zone_text_same_zone(&a, &b, why, sizeof(why)), "difference %zu not seen", i);
        CHECK_MSG(strstr(why, diffs[i].needle) != NULL, "difference %zu: '%s' lacks '%s'", i, why, diffs[i].needle);
        zone_arena_destroy(&b);
    }
    /* the same tag definitions with another CIDR, another tag, another number; the same locations or not */
    const char *d1 = "$ORIGIN example.test.\n$TTL 300\n$LOCATION-TAG lan 10.0.0.0/8\n@ SOA ns1 h 1 2 3 4 5\n";
    const char *d2 = "$ORIGIN example.test.\n$TTL 300\n$LOCATION-TAG lan 10.0.0.0/9\n@ SOA ns1 h 1 2 3 4 5\n";
    const char *d3 = "$ORIGIN example.test.\n$TTL 300\n$LOCATION-TAG wan 10.0.0.0/8\n@ SOA ns1 h 1 2 3 4 5\n";
    const char *d4 = "$ORIGIN example.test.\n$TTL 300\n$LOCATION-TAG lan 10.0.0.0/8 198.51.100.0/24\n@ SOA ns1 h 1 2 3 4 5\n";
    zone_arena_t c;
    CHECK(parse_bind(d1, &c, err, sizeof(err)));
    const char *others[] = { d2, d3, d4 };
    for (size_t i = 0; i < 3; i++) {
        CHECK(parse_bind(others[i], &b, err, sizeof(err)));
        CHECK_MSG(!dns_zone_text_same_zone(&c, &b, why, sizeof(why)), "definition difference %zu not seen", i);
        zone_arena_destroy(&b);
    }
    zone_arena_destroy(&c);
    zone_arena_t t1, t2;
    CHECK(parse_tdns("%l2:127.0.0.2\n+a.t.test:192.0.2.1:300\n", "t.test.", &t1, err, sizeof(err)));
    CHECK(parse_tdns("%l2:127.0.0.3\n+a.t.test:192.0.2.1:300\n", "t.test.", &t2, err, sizeof(err)));
    CHECK(!dns_zone_text_same_zone(&t1, &t2, why, sizeof(why)));
    CHECK_HAS(why, "location");
    zone_arena_destroy(&t2);
    CHECK(parse_tdns("%l2:127.0.0.2\n+a.t.test:192.0.2.1:300::l2\n", "t.test.", &t2, err, sizeof(err)));
    CHECK(!dns_zone_text_same_zone(&t1, &t2, why, sizeof(why)));            /* a location code on the record */
    zone_arena_destroy(&t2);
    CHECK(parse_tdns("%l2:127.0.0.2\n+a.t.test:192.0.2.1:300:400000000000000a\n", "t.test.", &t2, err, sizeof(err)));
    CHECK(!dns_zone_text_same_zone(&t1, &t2, why, sizeof(why)));            /* a time stamp */
    zone_arena_destroy(&t2);
    zone_arena_destroy(&t1);
    /* a record that cannot be encoded makes the comparison fail, not crash */
    CHECK(parse_bind(base, &b, err, sizeof(err)));
    b.records[2].rdata[0] = "nonsense";
    b.records[2].is_cached = false;
    CHECK(!dns_zone_text_same_zone(&a, &b, why, sizeof(why)));
    CHECK_HAS(why, "record 3");
    zone_arena_destroy(&b);

    /* sinks: a failing one stops the write, with and without verification; a file */
    sinkbuf_t s = { 0 };
    dzt_opts_t o = { DZT_AUTO, false, false };
    s.fail_at = 1;
    CHECK(!dns_zone_text_write(&a, "example.test.", &o, sink_collect, &s, err, sizeof(err)));
    CHECK_HAS(err, "could not be written");
    o.no_verify = true;
    CHECK(!dns_zone_text_write(&a, "example.test.", &o, sink_collect, &s, err, sizeof(err)));
    zone_arena_destroy(&a);
    /* more than DZT_FLUSH_AT bytes are handed over in pieces when the text is not verified, and one failing piece stops the write */
    char *big = malloc(2 << 20), *p;
    CHECK(big != NULL);
    p = big;
    p += sprintf(p, "$ORIGIN example.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\n");
    for (int i = 0; i < 3000; i++) p += sprintf(p, "h%d TXT \"%0100d\"\n", i, i);
    CHECK_MSG(parse_bind(big, &a, err, sizeof(err)), "%s", err);
    free(big);
    memset(&s, 0, sizeof(s));
    CHECK(dns_zone_text_write(&a, "example.test.", &o, sink_collect, &s, err, sizeof(err)));
    CHECK_MSG(s.calls >= 3 && s.len > 300000, "%d pieces, %zu bytes", s.calls, s.len);
    char *whole = write_text(&a, "example.test.", DZT_BIND, false, err, sizeof(err));
    CHECK(whole && s.p && strcmp(whole, s.p) == 0);
    free(whole);
    free(s.p);
    memset(&s, 0, sizeof(s));
    s.fail_at = 2;
    CHECK(!dns_zone_text_write(&a, "example.test.", &o, sink_collect, &s, err, sizeof(err)));
    CHECK_HAS(err, "could not be written");
    free(s.p);
    FILE *tf = tmpfile();
    CHECK(tf != NULL);
    if (tf) {
        CHECK_MSG(dns_zone_text_write_file(&a, "example.test.", NULL, tf, err, sizeof(err)), "%s", err);
        CHECK(ftell(tf) > 300000);
        fclose(tf);
    }
    zone_arena_destroy(&a);
}

/* ---- 8. dns_zone_render.c: stored records as the text a change set takes (karidns-zone render; 0.6.0 item F) ---- */

/* the text of line i of the input, or NULL */
static char *render_one(const char *zone, const char *line, char *err, size_t errlen) {
    zr_result_t *r = NULL;
    size_t n = 0;
    char *out = NULL;
    if (zr_render(zone, line, strlen(line), &r, &n, err, errlen) != 0 || n != 1) return NULL;
    if (r[0].rdata) out = strdup(r[0].rdata);
    else snprintf(err, errlen, "%s", r[0].err);
    zr_free(r, n);
    return out;
}

#define RENDERS(line, want) do { char e_[300] = ""; char *t_ = render_one("example.test", line, e_, sizeof(e_)); \
    CHECK_MSG(t_ != NULL && strcmp(t_, want) == 0, "%s: got \"%s\" (%s)", line, t_ ? t_ : "(none)", e_); free(t_); } while (0)
#define REFUSES(line, needle) do { char e_[300] = ""; char *t_ = render_one("example.test", line, e_, sizeof(e_)); \
    CHECK_MSG(t_ == NULL && strstr(e_, needle) != NULL, "%s: got \"%s\" / \"%s\"", line, t_ ? t_ : "(none)", e_); free(t_); } while (0)

static void test_render(void) {
    /* names absolute, the priority of MX and SRV in front (as the exporter and the diff of `apply` write them) */
    RENDERS("example.test\tMX\t10\tmail.example.test", "10 mail.example.test.");
    RENDERS("example.test\tMX\t-\tmail", "0 mail.");                               /* NULL prio is 0; a name without a dot is relative to the root, as PowerDNS means it */
    RENDERS("example.test\tMX\t0\t10 mail.example.test", "10 mail.example.test.");  /* the preference is in the content and the column says 0: the content stands */
    RENDERS("_sip._tcp.example.test\tSRV\t20\t5 5060 sip.example.test", "20 5 5060 sip.example.test.");
    RENDERS("_sip._tcp.example.test\tsrv\t-\t0 5 5060 sip.example.test", "0 5 5060 sip.example.test.");
    RENDERS("www.example.test\tA\t-\t192.0.2.1", "192.0.2.1");
    RENDERS("osi.example.test\tNSAP\t-\t0x47.0005.80.005a00", "0x47000580005a00");   /* 0.6.2: with its "0x" (RFC 1706 section 5) */
    RENDERS("osi.example.test\tNSAP\t-\t47000580005a00", "0x47000580005a00");        /* the bare digits of rows written before 0.6.2 */
    REFUSES("osi.example.test\tNSAP\t-\t0.x47000580005a00", "NSAP");
    RENDERS("www.example.test\tAAAA\t0\t2001:DB8:0:0::1", "2001:DB8:0:0::1");        /* the text as it was parsed: the zone-file writer does not rewrite an address */
    RENDERS("www.example.test\tCNAME\t-\tTarget.Example.TEST", "Target.Example.TEST.");
    RENDERS("example.test\tNS\t0\tns1.example.test.", "ns1.example.test.");
    RENDERS("example.test\tSOA\t0\tns1.example.test hostmaster.example.test 10 7200 3600 1209600 300", "ns1.example.test. hostmaster.example.test. 10 7200 3600 1209600 300");
    /* strings: quoted, escaped as the zone-file writer does; a TAB is part of the content */
    RENDERS("t.example.test\tTXT\t-\t\"hello\" \"wor ld\"", "\"hello\" \"wor ld\"");
    RENDERS("t.example.test\tTXT\t-\thello", "\"hello\"");
    RENDERS("t.example.test\tTXT\t-\t\"a;b\" \"c\\\"d\"", "\"a;b\" \"c\\\"d\"");
    RENDERS("t.example.test\tTXT\t-\t\"a\tb\"", "\"a\\009b\"");
    RENDERS("example.test\tCAA\t-\t0 issue \"ca.example.test\"", "0 issue \"ca.example.test\"");
    RENDERS("t.example.test\tTYPE65400\t-\t\\# 4 deadbeef", "\\# 4 deadbeef");
    /* the root name is "." (a null MX, RFC 7505; no service, RFC 2782): "@" would be the origin of the zone the line is read for */
    RENDERS("n.example.test\tMX\t-\t0 .", "0 .");
    RENDERS("n.example.test\tSRV\t-\t0 0 0 .", "0 0 0 .");
    RENDERS("n.example.test\tMX\t0\t.", "0 .");
    {
        char e[300] = "";
        char *t = render_one("example.test", "n.example.test\tNAPTR\t-\t100 10 \"\" \"\" \"\" .", e, sizeof(e));
        CHECK_MSG(t != NULL && t[strlen(t) - 1] == '.' && strchr(t, '@') == NULL, "NAPTR: %s", t ? t : e);
        free(t);
    }
    /* the others are refused one by one and say why; the reader's own row id and zone name are not in the message */
    REFUSES("www.example.test\tA\t-\tnot-an-address", "IPv4");
    REFUSES("www.example.test\tALIAS\t-\ttarget.example.test", "shown as stored");
    REFUSES("www.example.test\tlua\t-\tA \"return 1\"", "shown as stored");
    REFUSES("www.example.test\tMX\t7\t10 mail", "ambiguous");
    REFUSES("www.example.test\tMX\t70000\tmail", "outside 0..65535");
    REFUSES("www.example.test\tTXT\t-\ta;b", "comment");
    REFUSES("www.example.test\tTXT\t-\t\"open", "quote");
    REFUSES("www.example.test\tTXT\t-\t$INCLUDE x", "directive");
    REFUSES("www.example.test\tTXT\t-\t(a", "parenthesis");
    REFUSES("www.example.test\tTXT\t-\ta\rb", "line break");
    REFUSES("www.example.test\tTXT\t-\t \t", "empty");
    REFUSES("www.example.test\tTXT\t-\t", "empty");
    REFUSES("www.other.test\tA\t-\t192.0.2.1", "outside the zone");
    REFUSES("www.example.test\tSOA\t-\tns1 h 1 2 3 4 5", "not at the zone apex");
    REFUSES("www.example.test\tbad_type\t-\tx", "type");
    REFUSES("a b.example.test\tA\t-\t192.0.2.1", "owner");
    { char e[300] = ""; char *t = render_one("example.test", "www.example.test\tA\t-\tx", e, sizeof(e)); CHECK(t == NULL); CHECK(strstr(e, "records.id") == NULL && strstr(e, "zone '") == NULL); free(t); }

    /* the whole input: results in the order of the lines, one bad record does not touch the others, the last line needs no LF, nothing is an empty list */
    {
        const char in[] = "a.example.test\tA\t-\t192.0.2.1\nb.example.test\tA\t-\tbad\nc.example.test\tA\t-\t192.0.2.3";
        zr_result_t *r = NULL;
        size_t n = 0;
        char err[200];
        CHECK(zr_render("example.test.", in, sizeof(in) - 1, &r, &n, err, sizeof(err)) == 0 && n == 3);          /* the zone with its final dot */
        CHECK(n == 3 && r[0].rdata && !r[1].rdata && r[2].rdata);
        CHECK(n == 3 && r[1].err[0] != '\0');
        CHECK_STR(n == 3 ? r[2].rdata : NULL, "192.0.2.3");
        zr_free(r, n);
        CHECK(zr_render("example.test", "", 0, &r, &n, err, sizeof(err)) == 0 && n == 0);
        zr_free(r, n);
        zr_free(NULL, 0);
    }
    /* a NUL inside a field: the record is refused (a C string would end there), the input is not */
    {
        const char in[] = "a.example.test\tTXT\t-\tab\0cd\n";
        zr_result_t *r = NULL;
        size_t n = 0;
        char err[200];
        CHECK(zr_render("example.test", in, sizeof(in) - 1, &r, &n, err, sizeof(err)) == 0 && n == 1 && !r[0].rdata);
        CHECK(n == 1 && strstr(r[0].err, "NUL") != NULL);
        zr_free(r, n);
    }
    /* an input that is not in the form is refused as a whole, with the line */
    {
        const char *bad[] = { "only-owner\n", "a\tb\tc\n", "\tA\t-\t1.2.3.4\n", "a.example.test\t\t-\t1\n", "a.example.test\tA\t1x\t1.2.3.4\n", "a.example.test\tA\t\t1.2.3.4\n",
                              "a.example.test\tA\t-\t1.2.3.4\n\n", "a.example.test\tA\t1234567890123456789\t1.2.3.4\n", "a.example.test\tA\t-\t1.2.3.4\nzzz\n" };
        for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
            zr_result_t *r = (zr_result_t *)1;
            size_t n = 7;
            char err[200] = "";
            CHECK_MSG(zr_render("example.test", bad[i], strlen(bad[i]), &r, &n, err, sizeof(err)) == -1 && r == NULL && n == 0 && strstr(err, "line ") != NULL, "bad input %zu: \"%s\"", i, err);
        }
        char err[200] = "";
        zr_result_t *r = NULL;
        size_t n = 0;
        CHECK(zr_render("example.test", "a.example.test\tA\t-\t1.2.3.4\nzzz\n", 32, &r, &n, err, sizeof(err)) == -1 && strstr(err, "line 2") != NULL);
        char *many = malloc(ZR_MAX_RECORDS + 2);
        CHECK(many != NULL);
        if (many) {
            memset(many, '\n', ZR_MAX_RECORDS + 1);
            CHECK(zr_render("example.test", many, ZR_MAX_RECORDS + 1, &r, &n, err, sizeof(err)) == -1 && strstr(err, "more than") != NULL);
            free(many);
        }
    }
    /* a zone that is not a zone: every record is refused with the reader's reason */
    {
        zr_result_t *r = NULL;
        size_t n = 0;
        char err[200];
        CHECK(zr_render("a..b", "a.b\tA\t-\t192.0.2.1\n", 18, &r, &n, err, sizeof(err)) == 0 && n == 1 && !r[0].rdata && r[0].err[0]);
        zr_free(r, n);
    }
    /* what is rendered is a fixed point: the text as the content (the priority is in it now, the column is NULL) renders to itself (the round trip of the GUI) */
    {
        const char *samples[] = {
            "example.test\tMX\t10\tmail.example.test", "_sip._tcp.example.test\tSRV\t1\t2 3 sip.example.test", "t.example.test\tTXT\t-\t\"a\" \"b c\" \"\\\"q\\\"\" \"\\092\"",
            "example.test\tSOA\t-\tns1.example.test hostmaster.example.test 1 2 3 4 5", "example.test\tCAA\t-\t128 issuewild \"x;y\"", "w.example.test\tAAAA\t-\t::ffff:192.0.2.1",
            "w.example.test\tCNAME\t-\ta.b", "w.example.test\tNAPTR\t-\t100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:x@example.test!\" .", "w.example.test\tHINFO\t-\t\"PC\" \"Linux\"",
            "w.example.test\tSSHFP\t-\t4 2 ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789", "w.example.test\tTYPE65401\t-\t\\# 3 016100",
            "n.example.test\tMX\t-\t0 .", "n.example.test\tSRV\t-\t0 0 0 .", "n.example.test\tNAPTR\t-\t100 10 \"u\" \"E2U+sip\" \"\" .",
            "example.test\tDNAME\t-\ttarget.example.test", "w.example.test\tTLSA\t-\t3 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
        };
        for (size_t i = 0; i < sizeof(samples) / sizeof(*samples); i++) {
            char e1[300] = "", e2[300] = "", line[2048];
            char *t1 = render_one("example.test", samples[i], e1, sizeof(e1));
            CHECK_MSG(t1 != NULL, "%s: %s", samples[i], e1);
            if (!t1) continue;
            const char *tab1 = strchr(samples[i], '\t');
            const char *tab2 = tab1 ? strchr(tab1 + 1, '\t') : NULL;
            snprintf(line, sizeof(line), "%.*s\t-\t%s", (int)(tab2 - samples[i]), samples[i], t1);
            char *t2 = render_one("example.test", line, e2, sizeof(e2));
            CHECK_MSG(t2 != NULL && strcmp(t1, t2) == 0, "%s: \"%s\" renders to \"%s\" (%s)", samples[i], t1, t2 ? t2 : "(none)", e2);
            free(t1);
            free(t2);
        }
    }
}

/* the wire RDATA of record i of a; the length, -1 when it does not encode */
static long rdata_wire(const zone_arena_t *a, size_t i, uint8_t *w, size_t cap) {
    return i < a->count ? dns_record_canonical_rdata(&a->records[i], w, cap) : -1;
}

/* BIND parity of the zone parser (named-checkzone 9.20 is the reference; tests/run_zone_bind_parity_test.sh compares with it when installed) */
static void test_bind_parity(void) {
    printf("BIND parity of the parser\n");
    zone_arena_t b;
    char err[512];
    static const char head[] = "$ORIGIN example.test.\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\nns AAAA 2001:db8::1\n";
    char text[1024];

    /* 1. outside quotes a '\' before a line break escapes nothing (RFC 1035 5.1: an entry continues only inside "( )").  It used to make the
     *    LF / CR an octet of the field and join the next line into the record: "x CNAME a\" + "b A 192.0.2.2" was the CNAME "a\010b" and
     *    the A record of b was lost.  BIND: unexpected end of input */
    static const char *const bs_nl[] = { "x CNAME a\\\nb A 192.0.2.2\n", "a\\\nb A 192.0.2.2\n", "a\\\r\nb A 192.0.2.2\n",
                                         "x MX 10 a\\\nb A 192.0.2.2\n", "x MX ( 10 a\\\n b )\n" };
    for (size_t i = 0; i < sizeof(bs_nl) / sizeof(bs_nl[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, bs_nl[i]);
        CHECK_MSG(!parse_bind(text, &b, err, sizeof(err)), "case %zu was read", i);
        CHECK_HAS(err, "end of a line");
        zone_arena_destroy(&b);
    }
    CHECK(!parse_bind("$ORIGIN .\nx.test. CNAME a\\\nb.test. A 192.0.2.2\n", &b, err, sizeof(err)));
    CHECK_HAS(err, "end of a line");
    zone_arena_destroy(&b);
    /* an escaped '\' before the line break is the octet '\'; inside quotes "\" + LF is the octet LF (as in BIND) */
    snprintf(text, sizeof(text), "%sx CNAME a\\\\\nt TXT \"a\\\nb\"\n", head);
    CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s", err);
    CHECK(b.count == 6 && strcmp(b.records[4].rdata[0], "a\\\\.example.test.") == 0 && strcmp(b.records[5].rdata[0], "a\nb") == 0);
    zone_arena_destroy(&b);

    /* 2. the SIG / RRSIG signer, the NSEC next name and the DSYNC target are domain names (RFC 4034 sections 3.2 and 4.2, RFC 2535 section
     *    7.2, RFC 9859 section 2.2): their escapes are kept (they were unescaped first and read again as text: "a\.b." became two labels)
     *    and a relative name gets the $ORIGIN (it got the root) */
    snprintf(text, sizeof(text),
             "%s"
             "n1 NSEC a\\.b. A\n"                                                         /* 4: one label "a.b" */
             "n2 NSEC a A\n"                                                              /* 5: a.example.test. */
             "n3 NSEC a\\. A\n"                                                           /* 6: the label "a." under the origin */
             "n4 NSEC @ A\n"                                                              /* 7 */
             "s1 RRSIG A 8 2 300 20300101000000 20200101000000 1 a\\046b. AAAA\n"         /* 8: \046 is '.' inside the label */
             "s2 RRSIG A 8 2 300 20300101000000 20200101000000 1 a\\\\. AAAA\n"          /* 9: the label "a\" */
             "s3 SIG A 8 3 300 20300101000000 20200101000000 1 sub AAAA\n"               /* 10 */
             "d1 DSYNC CDS NOTIFY 5359 a\\.b\n",                                          /* 11 */
             head);
    CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s", err);
    CHECK(b.count == 12);
    if (b.count == 12) {
        CHECK_STR(b.records[4].rdata[0], "a\\.b.");
        CHECK_STR(b.records[5].rdata[0], "a.example.test.");
        CHECK_STR(b.records[6].rdata[0], "a\\..example.test.");
        CHECK_STR(b.records[7].rdata[0], "example.test.");
        CHECK_STR(b.records[9].rdata[7], "a\\\\.");
        CHECK_STR(b.records[10].rdata[7], "sub.example.test.");
        CHECK_STR(b.records[11].rdata[3], "a\\.b.example.test.");
        uint8_t w[512];
        static const uint8_t ab[] = { 3, 'a', '.', 'b', 0 };
        long n = rdata_wire(&b, 4, w, sizeof(w));
        CHECK(n > 5 && memcmp(w, ab, sizeof(ab)) == 0);
        static const uint8_t adot[] = { 2, 'a', '.', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0 };
        n = rdata_wire(&b, 6, w, sizeof(w));
        CHECK(n > (long)sizeof(adot) && memcmp(w, adot, sizeof(adot)) == 0);
        n = rdata_wire(&b, 8, w, sizeof(w));                                                /* 18 octets of fixed fields, then the signer */
        CHECK(n > 18 + 5 && memcmp(w + 18, ab, sizeof(ab)) == 0);
        static const uint8_t abs_[] = { 2, 'a', '\\', 0 };
        n = rdata_wire(&b, 9, w, sizeof(w));
        CHECK(n > 18 + 4 && memcmp(w + 18, abs_, sizeof(abs_)) == 0);
        static const uint8_t dsync[] = { 3, 'a', '.', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0 };
        n = rdata_wire(&b, 11, w, sizeof(w));
        CHECK(n == 5 + (long)sizeof(dsync) && memcmp(w + 5, dsync, sizeof(dsync)) == 0);
        /* the writer gives them as names (relative inside the zone, never a quoted token, which named-checkzone refuses) and reading its
         * text gives the same zone */
        char *t = write_text(&b, "example.test.", DZT_BIND, false, err, sizeof(err));
        CHECK_MSG(t != NULL, "%s", err);
        if (t) {
            CHECK_LACKS(t, "\"a");
            CHECK_HAS(t, "NSEC a\\.b. A");
            CHECK_HAS(t, "NSEC a\\. A");      /* the label "a." under the apex, relative */
            CHECK_HAS(t, " a\\\\. AAAA");
            CHECK_HAS(t, "5359 a\\.b\n");
            zone_arena_t c;
            CHECK_MSG(parse_bind(t, &c, err, sizeof(err)), "%s", err);
            char why[256];
            CHECK_MSG(dns_zone_text_same_zone(&b, &c, why, sizeof(why)), "%s", why);
            zone_arena_destroy(&c);
            free(t);
        }
    }
    zone_arena_destroy(&b);

    /* 3. a type with a fixed number of fields takes no more (BIND: extra input text); the encoder used to read the fields it needs and drop
     *    the rest */
    static const char *const extra[] = { "x CNAME a b c\n", "x MX 10 a b\n", "x SRV 0 0 53 a b\n", "x NS a b\n", "x PTR a b\n",
                                         "x DNAME a b\n", "x CAA 0 issue \"ca.example\" x\n", "x URI 1 1 \"https://a.example/\" x\n",
                                         "x NAPTR 1 1 \"s\" \"E2U+sip\" \"\" a b\n", "x RP a b c\n", "x AFSDB 1 a b\n",
                                         "x DSYNC CDS NOTIFY 5359 a b\n", "x NSEC3PARAM 1 0 0 - x\n", "x EUI48 00-00-5e-00-53-2a x\n",
                                         "x 300 IN SOA a b 1 2 3 4 5 6\n", "$TTL 60 x\n", "$TTL 60 60\n",
                                         "$ORIGIN sub.example.test. x\n", "$LOCATION a b\n" };
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, extra[i]);
        CHECK_MSG(!parse_bind(text, &b, err, sizeof(err)), "'%s' was read", extra[i]);
        CHECK_HAS(err, "extra input text");
        zone_arena_destroy(&b);
    }
    /* the types whose last field is a list or a value split into tokens take any number of them */
    snprintf(text, sizeof(text), "%st1 TXT a b c\nm1 MX 10 a\nn1 NSEC a A AAAA TXT\nd1 DS 1 8 2 0123456789abcdef0123456789abcdef "
             "0123456789abcdef0123456789abcdef\nc1 CAA 0 issue \"ca.example\"\n", head);
    CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s", err);
    zone_arena_destroy(&b);
    snprintf(text, sizeof(text), "%s$TTL 60 ; a comment\n$ORIGIN example.test. ; a comment\n", head);
    CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s", err);
    zone_arena_destroy(&b);

    /* 4. what else BIND refuses: a quoted string where a name, a number or an address is (unexpected token), an AMTRELAY of type 0 without
     *    the relay "." (RFC 8777 4.3.1), an RRSIG signer with more labels than the Labels field (RFC 4035 5.3.1; BIND: out of range) */
    static const struct { const char *line, *msg; } refused[] = {
        { "x CNAME \"a\"\n", "a quoted string" }, { "x MX 10 \"a\"\n", "a quoted string" }, { "x MX \"10\" a\n", "a quoted string" },
        { "x A \"192.0.2.1\"\n", "a quoted string" }, { "x NSEC \"a\" A\n", "a quoted string" },
        { "x RRSIG A 8 3 300 20300101000000 20200101000000 1 \"sub\" AAAA\n", "a quoted string" },
        { "x AMTRELAY 10 0 0\n", "AMTRELAY" }, { "x AMTRELAY 10 0 0 a\n", "AMTRELAY" },
        { "x RRSIG A 8 2 300 20300101000000 20200101000000 1 sub AAAA\n", "more labels" },
        { "x RRSIG A 8 0 300 20300101000000 20200101000000 1 a. AAAA\n", "more labels" },
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, refused[i].line);
        CHECK_MSG(!parse_bind(text, &b, err, sizeof(err)), "'%s' was read", refused[i].line);
        CHECK_HAS(err, refused[i].msg);
        zone_arena_destroy(&b);
    }
    snprintf(text, sizeof(text),
             "%sq1 TXT \"a\" \"b c\"\nq2 CAA 0 issue \"ca.example\"\nq3 NAPTR 1 1 \"s\" \"E2U+sip\" \"\" a\nq4 HTTPS 1 \"a\"\nq5 HINFO \"c\" \"o\"\nq6 GPOS \"-32.6\" \"116.8\" \"10.0\"\n"
             "m1 AMTRELAY 10 0 0 .\nm2 AMTRELAY 10 1 3 relay\n"
             "r1 RRSIG A 8 2 300 20300101000000 20200101000000 1 a.b. AAAA\nr2 RRSIG A 8 0 300 20300101000000 20200101000000 1 . AAAA\n"
             "r3 RRSIG A 8 2 300 20300101000000 20200101000000 1 a\\.b.c. AAAA\nr4 SIG A 8 1 300 20300101000000 20200101000000 1 a.b. AAAA\n", head);
    CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s", err);
    zone_arena_destroy(&b);
    /* the fuzz_zone_text case: a SIG type covered of bytes above 0x7E was taken (as type 0), written quoted and not read back; it is
     * refused now (as an RRSIG's) */
    snprintf(text, sizeof(text), "%sx SIG \"\xff\xff" "A\" 8 1 300 20300101000000 20200101000000 1 a.b. AAAA\n", head);
    CHECK(!parse_bind(text, &b, err, sizeof(err)));
    zone_arena_destroy(&b);
    snprintf(text, sizeof(text), "%sx SIG \\255\\255A 8 1 300 20300101000000 20200101000000 1 a.b. AAAA\n", head);
    CHECK(!parse_bind(text, &b, err, sizeof(err)));
    CHECK_HAS(err, "type covered");
    zone_arena_destroy(&b);

    /* an SSHFP without a fingerprint: BIND takes it for type 0 and a type it does not know, refuses it for SHA-1 / SHA-256.  The writer gives
     * it as "1 0" (fuzz_zone_text: a tinydns '_' line made it, written as "1 0 \"\"", which is a quoted string where none may be) */
    snprintf(text, sizeof(text), "%sf0 SSHFP 1 0\nf9 SSHFP 1 9\n", head);
    CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s", err);
    if (b.count == 6) {
        char *t = write_text(&b, "example.test.", DZT_BIND, false, err, sizeof(err));
        CHECK_MSG(t != NULL, "%s", err);
        if (t) {
            CHECK_HAS(t, "SSHFP 1 0\n");
            CHECK_HAS(t, "SSHFP 1 9\n");
            zone_arena_t c;
            CHECK_MSG(parse_bind(t, &c, err, sizeof(err)), "%s", err);
            zone_arena_destroy(&c);
            free(t);
        }
    }
    zone_arena_destroy(&b);
    snprintf(text, sizeof(text), "%sf1 SSHFP 1 1\n", head);
    CHECK(!parse_bind(text, &b, err, sizeof(err)));
    zone_arena_destroy(&b);
}

/* SVCB / HTTPS SvcParams (RFC 9460 2.1, Appendix A), KEY without a key (RFC 2535 3.1.2, 7.1), DOA with empty data (draft-durand-doa-over-dns-03
 * 3.3).  The writer wrote alpn="h2,h3" as alpn=\"h2,h3\", which BIND reads as the alpn-id "h2,h3" in quotes; the parser now keeps a SvcParam in
 * the canonical text form of dns_svcparam_canon(), which the writers write as it is (tests/run_zone_bind_parity_test.sh reads it with BIND) */
static void test_svcb_params(void) {
    printf("SVCB / HTTPS SvcParams, KEY without a key, DOA without data\n");
    static const struct { const char *in, *canon; } cv[] = {
        { "alpn", "alpn" },
        { "alpn=h2,h3", "alpn=h2,h3" },
        { "alpn=\"h2,h3\"", "alpn=h2,h3" },
        { "alpn=h2\\,h3", "alpn=h2,h3" },                                   /* char-string decoding first: two alpn-ids */
        { "alpn=\"f\\\\\\\\oo\\\\,bar,h2\"", "alpn=\"f\\\\\\\\oo\\\\,bar,h2\"" },   /* Figure 10 */
        { "alpn=f\\\\\\092oo\\092,bar,h2", "alpn=\"f\\\\\\\\oo\\\\,bar,h2\"" },     /* Figure 10, the other form */
        { "key65000=\"a b\"", "key65000=\"a b\"" },
        { "key65000=\\\"ab\\\"", "key65000=\"\\\"ab\\\"\"" },
        { "key65000=\"a\\\"b\"", "key65000=\"a\\\"b\"" },
        { "key65000=\"\\000x\\255\"", "key65000=\"\\000x\\255\"" },
        { "key65000=\"a\tb\"", "key65000=\"a\\009b\"" },
        { "key65000=\"a;b(c)\"", "key65000=\"a;b(c)\"" },
        { "key65000=a\\;b", "key65000=\"a;b\"" },
        { "key65000=\"\"", "key65000" },
        { "key65000=", "key65000" },
        { "key65000==", "key65000==" },
        { "port=\"53\"", "port=53" },
        { "ech=\"AA AA\"", "ech=AAAA" },                                    /* the blanks BIND skips inside ech are left out */
        { "ech=\"AA\tAA\"", "ech=AAAA" },                                   /* (a tab: svc_canon() refused it, the encoder's skip was dead) */
        { "ech=\"AA\r AA \"", "ech=AAAA" },
        { "ech=\"\t \"", "ech" },
        { "dohpath=/q{?dns}", "dohpath=\"/q{?dns}\"" },                       /* RFC 9461 5: the name as written (BIND writes key7) */
        { "dohpath=\"/q{?dns} \\001\"", "dohpath=\"/q{?dns} \\001\"" },
    };
    for (size_t i = 0; i < sizeof(cv) / sizeof(cv[0]); i++) {
        char out[256];
        const char *why = NULL;
        size_t n = dns_svcparam_canon(cv[i].in, out, sizeof(out), &why);
        CHECK_MSG(n != (size_t)-1, "%s: %s", cv[i].in, why ? why : "?");
        if (n != (size_t)-1) {
            CHECK_STR(out, cv[i].canon);
            CHECK_MSG(n == strlen(out) && dns_svcparam_is_canon(out), "%s", out);
            char again[256];
            CHECK(dns_svcparam_canon(out, again, sizeof(again), NULL) == n && strcmp(again, out) == 0);   /* idempotent */
        }
        CHECK_MSG(strcmp(cv[i].in, cv[i].canon) == 0 || !dns_svcparam_is_canon(cv[i].in), "%s", cv[i].in);
    }
    static const char *const bad[] = { "ALPN=h2", "KEY65000=x", "=x", "key65000=a=\"b\"", "key65000=a\"b", "key65000=\\1a", "key65000=\\256",
                                       "key65000=a\\", "key65000=\"a", "ipv4hint=192.0.2.1\\,192.0.2.2", "mandatory=alpn\\,port", "port=\\053",
                                       "ech=\"AA\\065A\"", "ech=\"AA\vAA\"", "ech=\"AA\fAA\"", "ech=\"AA\\009AA\"" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char out[256];
        CHECK_MSG(dns_svcparam_canon(bad[i], out, sizeof(out), NULL) == (size_t)-1, "%s was taken", bad[i]);
        CHECK(!dns_svcparam_is_canon(bad[i]));
    }
    char small[6];
    CHECK(dns_svcparam_canon("alpn=h2", small, sizeof(small), NULL) == (size_t)-1);   /* no room */

    zone_arena_t b;
    char err[512];
    static const char head[] = "$ORIGIN example.test.\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n";
    char text[2048];
    snprintf(text, sizeof(text),
             "%s"
             "s1 SVCB 1 . alpn=\"h2,h3\" mandatory=alpn\n"                          /* 3 */
             "s2 SVCB 16 foo.example.org. alpn=\"f\\\\\\\\oo\\\\,bar,h2\"\n"        /* 4: Figure 10 */
             "s3 SVCB 1 . key65000=\"a b\" key65001=\"a\\\"b\\\\\" key65002=\"\\000\"\n"   /* 5 */
             "s4 HTTPS 1 . ech=\"\" key3=ab no-default-alpn=\"\" alpn=h2\n"         /* 6 */
             "k1 KEY 49152 3 0\n"                                                    /* 7 */
             "d1 DOA 0 1 2 \"\" -\n"                                                 /* 8 */
             "d2 DOA 0 1 2 x AAAA BBBB\n",                                           /* 9 */
             head);
    CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s", err);
    CHECK(b.count == 10);
    if (b.count == 10) {
        CHECK_STR(b.records[3].rdata[2], "alpn=h2,h3");
        CHECK_STR(b.records[4].rdata[2], "alpn=\"f\\\\\\\\oo\\\\,bar,h2\"");
        CHECK_STR(b.records[5].rdata[2], "key65000=\"a b\"");
        CHECK_STR(b.records[5].rdata[3], "key65001=\"a\\\"b\\\\\"");
        CHECK_STR(b.records[5].rdata[4], "key65002=\"\\000\"");
        uint8_t w[512];
        /* Figure 10: alpn-ids "f\oo,bar" and "h2" */
        static const uint8_t fig10[] = { 0, 16, 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'o', 'r', 'g', 0,
                                         0, 1, 0, 12, 8, 'f', '\\', 'o', 'o', ',', 'b', 'a', 'r', 2, 'h', '2' };
        long n = rdata_wire(&b, 4, w, sizeof(w));
        CHECK(n == (long)sizeof(fig10) && memcmp(w, fig10, sizeof(fig10)) == 0);
        static const uint8_t keys[] = { 0, 1, 0, 0xfd, 0xe8, 0, 3, 'a', ' ', 'b', 0xfd, 0xe9, 0, 4, 'a', '"', 'b', '\\', 0xfd, 0xea, 0, 1, 0 };
        n = rdata_wire(&b, 5, w, sizeof(w));
        CHECK(n == (long)sizeof(keys) && memcmp(w, keys, sizeof(keys)) == 0);
        /* key3=ab is the wire form of port (RFC 9460 2.1: 0x6162 = 24930); ech="" an empty value */
        static const uint8_t https[] = { 0, 1, 0, 0, 1, 0, 3, 2, 'h', '2', 0, 2, 0, 0, 0, 3, 0, 2, 'a', 'b', 0, 5, 0, 0 };
        n = rdata_wire(&b, 6, w, sizeof(w));
        CHECK(n == (long)sizeof(https) && memcmp(w, https, sizeof(https)) == 0);
        static const uint8_t nokey[] = { 0xc0, 0, 3, 0 };
        n = rdata_wire(&b, 7, w, sizeof(w));
        CHECK(n == (long)sizeof(nokey) && memcmp(w, nokey, sizeof(nokey)) == 0);
        static const uint8_t doa[] = { 0, 0, 0, 0, 0, 0, 0, 1, 2, 0 };
        n = rdata_wire(&b, 8, w, sizeof(w));
        CHECK(n == (long)sizeof(doa) && memcmp(w, doa, sizeof(doa)) == 0);
        char *t = write_text(&b, "example.test.", DZT_BIND, false, err, sizeof(err));
        CHECK_MSG(t != NULL, "%s", err);
        if (t) {
            CHECK_LACKS(t, "\\\"h2");
            CHECK_HAS(t, "SVCB 1 . alpn=h2,h3 mandatory=alpn\n");
            CHECK_HAS(t, "alpn=\"f\\\\\\\\oo\\\\,bar,h2\"\n");
            CHECK_HAS(t, "key65000=\"a b\" key65001=\"a\\\"b\\\\\" key65002=\"\\000\"\n");
            CHECK_HAS(t, "HTTPS 1 . ech key3=ab no-default-alpn alpn=h2\n");
            CHECK_HAS(t, "KEY 49152 3 0\n");
            CHECK_HAS(t, "DOA 0 1 2 \"\" -\n");
            CHECK_HAS(t, "DOA 0 1 2 \"x\" AAAA BBBB\n");
            zone_arena_t c;
            CHECK_MSG(parse_bind(t, &c, err, sizeof(err)), "%s", err);
            char why[256];
            CHECK_MSG(dns_zone_text_same_zone(&b, &c, why, sizeof(why)), "%s", why);
            zone_arena_destroy(&c);
            free(t);
        }
    }
    zone_arena_destroy(&b);

    static const char *const refused[] = {
        "x SVCB 1 . \"alpn=h2\"\n", "x SVCB \"1\" . alpn=h2\n", "x SVCB 1 . alpn=\"\"\n", "x SVCB 1 . alpn=h2,\n", "x SVCB 1 . alpn=,h2\n",
        "x SVCB 1 . alpn=\"a\\\\\"\n", "x SVCB 1 . key00001=h2\n", "x SVCB 1 . key1=h2\n", "x SVCB 1 . ipv4hint=192.0.2.1,\n",
        "x SVCB 1 . mandatory=alpn, alpn=h2\n", "x SVCB 1 . mandatory=key065000 key65000=x\n", "x SVCB 1 . ech=AAAA=\n",
        "x TXT a=\"b\"\n", "x CAA 0 issue a=\"b\"\n",
        "x KEY 49152 3 0 AAAA\n", "x KEY 256 3 8\n", "x DNSKEY 49152 3 8\n",
        "x DOA 0 1 2 \"\"\n", "x DOA 0 1 2 \"\" - AAAA\n", "x DOA 0 1 2 \"\" \"-\"\n", "x DOA abc 1 2 \"\" -\n", "x DOA 4294967296 1 2 \"\" -\n",
        "x RRSIG A 8 2 1h 20300101000000 20200101000000 1 example.test. AAAA\n", "x CSYNC abc 0 A\n",
    };
    for (size_t i = 0; i < sizeof(refused) / sizeof(refused[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, refused[i]);
        bool ok = parse_bind(text, &b, err, sizeof(err));
        if (ok) {   /* (some are refused when the record is encoded, as the loader does) */
            uint8_t w[512];
            ok = rdata_wire(&b, b.count - 1, w, sizeof(w)) >= 0;
        }
        CHECK_MSG(!ok, "%s was taken", refused[i]);
        zone_arena_destroy(&b);
    }

    /* PowerDNS's LUA / ALIAS are no BIND types: the rule of a '"' inside a field is not theirs (their fields are unescaped in place by the
     * rewrite to TYPE65402 / TYPE65401; a LUA of a PowerDNS database with \" in its content was refused, where it is kept with a warning) */
    static const char *const pdns_kept[] = { "x LUA A \\\"return 1\\\"\n", "x LUA A \"return \\\"192.0.2.1\\\"\"\n", "x LUA TXT a=\"b\"\n" };
    for (size_t i = 0; i < sizeof(pdns_kept) / sizeof(pdns_kept[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, pdns_kept[i]);
        CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s: %s", pdns_kept[i], err);
        size_t lua = 0;
        for (size_t r = 0; r < b.count; r++) lua += b.records[r].type_code == 65402;
        CHECK_MSG(lua == 1, "%s: %zu LUA records", pdns_kept[i], lua);
        zone_arena_destroy(&b);
    }
}

/* the record of owner x (the last one of the zone) */
static const dns_record_t *rec_x(const zone_arena_t *a) {
    for (size_t i = a->count; i-- > 0;)
        if (a->records[i].name && strncmp(a->records[i].name, "x.", 2) == 0) return &a->records[i];
    return NULL;
}

/* BIND parity 2 (named-checkzone 9.20.31 is the reference; tests/run_zone_bind_parity_test.sh section 8 compares with it) */
static void test_bind_parity_2(void) {
    printf("BIND parity 2: dohpath, DNSSEC / CERT mnemonics, CSYNC without types, check-svcb, ech blanks\n");
    zone_arena_t b;
    char err[512], text[2048];
    static const char head[] = "$ORIGIN example.test.\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n";
    static const char h64[] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /* the mnemonics and numbers as BIND reads them (dns_wire.c) */
    uint16_t v16 = 0;
    uint8_t v8 = 0;
    static const struct { const char *s; long v; } kf[] = {
        { "256", 256 }, { "0101", 101 }, { "0xC000", 0xC000 }, { "0XC000", 0xC000 }, { "0x0", 0 }, { "1f", 31 }, { "0b1", 0xB1 },
        { "000000000256", 256 }, { "NOKEY", 0xC000 }, { "nokey", 0xC000 }, { "NOAUTH|NOCONF|EXTEND", 0xD000 }, { "ZONE|SIG0", 256 },
        { "zone|host", 0x300 }, { "Z", 256 }, { "N", 0x4000 }, { "FLAG1", 0x20 }, { "S", 0 }, { "K", 1 }, { "KSK|ZONE", 257 },
        { "ZONE|", 256 }, { "SIG15", 15 }, { "USER", 0 }, { "NTYP3", 0x300 },
        { "0x", -1 }, { "0x10000", -1 }, { "65536", -1 }, { "0000000000256", -1 }, { "ab", -1 }, { "FF", -1 }, { "A", -1 }, { "-1", -1 },
        { "+256", -1 }, { "256|ZONE", -1 }, { "ZONE|1", -1 }, { "ZONEX", -1 }, { "SIG16", -1 }, { "SEP", -1 }, { "REVOKE", -1 },
        { "|ZONE", -1 }, { "ZONE||HOST", -1 }, { "", -1 }, { "0o10", -1 }, { "4294967296", -1 }, { "0x100000000", -1 },
    };
    for (size_t i = 0; i < sizeof(kf) / sizeof(kf[0]); i++) {
        bool ok = dns_keyflags_from_text(kf[i].s, &v16);
        CHECK_MSG(ok == (kf[i].v >= 0) && (!ok || v16 == kf[i].v), "flags %s: %d %u", kf[i].s, ok, v16);
    }
    CHECK(dns_secproto_from_text("dnssec", &v8) && v8 == 3 && dns_secproto_from_text("ALL", &v8) && v8 == 255);
    CHECK(dns_secproto_from_text("003", &v8) && v8 == 3 && !dns_secproto_from_text("0x03", &v8) && !dns_secproto_from_text("256", &v8));
    CHECK(!dns_secproto_from_text("DNS", &v8));
    CHECK(dns_secalg_from_text("ECDSA256", &v8) && v8 == 13 && dns_secalg_from_text("rsasha256", &v8) && v8 == 8);
    CHECK(dns_secalg_from_text("NSEC3RSASHA1", &v8) && v8 == 7 && dns_secalg_from_text("00008", &v8) && v8 == 8);
    CHECK(!dns_secalg_from_text("ECC", &v8) && !dns_secalg_from_text("RSASHA1-NSEC3-SHA1", &v8) && !dns_secalg_from_text("0x08", &v8));
    CHECK(!dns_secalg_from_text("RSA", &v8) && !dns_secalg_from_text("DELETE", &v8) && !dns_secalg_from_text(NULL, &v8));
    CHECK(dns_dsdigest_from_text("SHA-256", &v8) && v8 == 2 && dns_dsdigest_from_text("sha1", &v8) && v8 == 1);
    CHECK(dns_dsdigest_from_text("SHA384", &v8) && v8 == 4 && dns_dsdigest_from_text("GOST", &v8) && v8 == 3);
    CHECK(!dns_dsdigest_from_text("SHA", &v8) && !dns_dsdigest_from_text("GOST94", &v8));
    CHECK(dns_cert_type_from_text("pkix", &v16) && v16 == 1 && dns_cert_type_from_text("0001", &v16) && v16 == 1);
    CHECK(!dns_cert_type_from_text("0x01", &v16) && !dns_cert_type_from_text("X509", &v16) && !dns_cert_type_from_text("65536", &v16));
    CHECK(strcmp(dns_secalg_mnemonic(13), "ECDSAP256SHA256") == 0 && dns_secalg_mnemonic(4) == NULL && dns_secalg_mnemonic(255) == NULL);
    CHECK(strcmp(dns_cert_type_mnemonic(254), "OID") == 0 && dns_cert_type_mnemonic(0) == NULL);

    /* the parser keeps the numbers (every writer writes them; CERT by name, as BIND writes it) */
    snprintf(text, sizeof(text),
             "%s"
             "k1 KEY 0xC000 3 0\n"
             "k2 KEY NOAUTH|NOCONF|EXTEND DNSSEC 0\n"
             "k3 DNSKEY ZONE|KSK 3 RSASHA256 AQAB\n"
             "k4 CDNSKEY 0x101 3 ECDSAP256SHA256 AQAB\n"
             "d1 DS 1 ECDSA256 SHA-256 %s\n"
             "d2 CDS 1 008 002 %s\n"
             "s1 RRSIG A RSASHA256 2 300 20300101000000 20200101000000 1 example.test. AAAA\n"
             "s2 SIG A dsa 2 300 20300101000000 20200101000000 1 example.test. AAAA\n"
             "c1 CERT pkix 0 rsasha1 AQAB\n"
             "c2 CERT 1 0 4 AQAB\n"
             "c3 CERT 65535 0 PRIVATEOID AQAB\n"
             "y1 CSYNC 1 0\n"
             "y2 CSYNC 4294967295 65535\n",
             head, h64, h64);
    CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s", err);
    static const struct { const char *owner, *f0, *f1, *f2; } num[] = {
        { "k1.", "49152", "3", "0" }, { "k2.", "53248", "3", "0" }, { "k3.", "257", "3", "8" }, { "k4.", "257", "3", "13" },
        { "d1.", "1", "13", "2" }, { "d2.", "1", "8", "2" }, { "s1.", "A", "8", "2" }, { "s2.", "A", "3", "2" },
        { "c1.", "1", "0", "5" }, { "c2.", "1", "0", "4" }, { "c3.", "65535", "0", "254" }, { "y1.", "1", "0", NULL },
    };
    for (size_t i = 0; i < sizeof(num) / sizeof(num[0]); i++) {
        const dns_record_t *r = NULL;
        for (size_t k = 0; k < b.count; k++)
            if (strncmp(b.records[k].name, num[i].owner, strlen(num[i].owner)) == 0) r = &b.records[k];
        CHECK_MSG(r && r->rdata_count >= (num[i].f2 ? 3 : 2), "%s", num[i].owner);
        if (!r) continue;
        CHECK_STR(r->rdata[0], num[i].f0);
        CHECK_STR(r->rdata[1], num[i].f1);
        if (num[i].f2) CHECK_STR(r->rdata[2], num[i].f2);
    }
    char *w = write_text(&b, "example.test.", DZT_BIND, false, err, sizeof(err));
    CHECK_MSG(w, "%s", err);
    if (w) {
        CHECK_HAS(w, " KEY 49152 3 0\n");
        CHECK_HAS(w, " DNSKEY 257 3 8 AQAB\n");
        CHECK_HAS(w, " DS 1 13 2 ");
        CHECK_HAS(w, " RRSIG A 8 2 300 ");
        CHECK_HAS(w, " CERT PKIX 0 RSASHA1 AQAB\n");
        CHECK_HAS(w, " CERT PKIX 0 4 AQAB\n");
        CHECK_HAS(w, " CERT 65535 0 PRIVATEOID AQAB\n");
        CHECK_HAS(w, " CSYNC 1 0\n");
        free(w);
    }
    uint8_t wire[512];
    long n = -1;
    for (size_t k = 0; k < b.count; k++)
        if (strncmp(b.records[k].name, "y1.", 3) == 0) n = rdata_wire(&b, k, wire, sizeof(wire));
    CHECK_MSG(n == 6 && memcmp(wire, "\0\0\0\1\0\0", 6) == 0, "CSYNC 1 0 is %ld octets", n);   /* RFC 7477 2.1.1: no type, an empty bit map */
    zrows_t rows;   /* the PowerDNS content: numbers (PowerDNS reads no mnemonic) */
    CHECK_MSG(zrows_from_arena(&b, "example.test.", &rows, err, sizeof(err)), "%s", err);
    const db_record_row_t *row = find_row(&rows, "c1.example.test", "CERT", NULL);
    CHECK_MSG(row && strcmp(row->content, "1 0 5 AQAB") == 0, "%s", row ? row->content : "(none)");
    row = find_row(&rows, "k1.example.test", "KEY", NULL);
    CHECK_MSG(row && strcmp(row->content, "49152 3 0") == 0, "%s", row ? row->content : "(none)");
    row = find_row(&rows, "d1.example.test", "DS", NULL);
    CHECK_MSG(row && strncmp(row->content, "1 13 2 ", 7) == 0, "%s", row ? row->content : "(none)");
    row = find_row(&rows, "y1.example.test", "CSYNC", NULL);
    CHECK_MSG(row && strcmp(row->content, "1 0") == 0, "%s", row ? row->content : "(none)");
    zrows_free(&rows);
    zone_arena_destroy(&b);
    RENDERS("example.test\tDS\t-\t1 ECDSA256 SHA-256 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "1 13 2 bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");   /* PowerDNS content: numbers */
    RENDERS("example.test\tCERT\t-\t1 0 8 AQAB", "PKIX 0 RSASHA256 AQAB");   /* the zone-file text (karidns-zone render): CERT by name */

    /* dohpath (RFC 9461 5) as BIND checks it, and BIND's check-svcb */
    static const char *const ok[] = {
        "x SVCB 1 . alpn=h2 dohpath=/dns-query{?dns}\n", "x SVCB 1 . key7=/q{?dns}\n", "x SVCB 1 . mandatory=dohpath dohpath=/{?dns}\n",
        "x SVCB 1 . dohpath=/q{+dns}{#x}{.y}{/z}{&w}?a={dns}\n", "x SVCB 1 . dohpath=/q{?x_y*,dns:9999,%41}\n",
        "x SVCB 1 . dohpath=/q{?dns}}#f%aF\n", "x SVCB 1 . dohpath=\"/q \\001\\\"\\\\<>|\\195\\169\\240\\159\\152\\128\\237\\160\\128{?dns}\"\n",
        "x SVCB 1 . dohpath=/q{?x:3,dns}\n",                                         /* (BIND refuses it: RFC 6570 2.4 takes it) */
        "x HTTPS 0 h.example. alpn=h2\n", "x SVCB 0 h.example.\n", "x SVCB 1 . ech=\"AE\tAB\"\n", "x SVCB 1 . ech=\"AE \t AB\"\n",
        "_dns.x SVCB 1 h.example. alpn=dot\n", "_dns.x SVCB 1 h.example. alpn=h2 dohpath=/q{?dns}\n", "x._dns.x SVCB 1 . alpn=h2\n",
        "_08._dns.x SVCB 1 . alpn=h2\n", "_65536._dns.x SVCB 1 . alpn=h2\n", "_dns.x HTTPS 1 . alpn=h2\n", "_dns.x SVCB 1 . alpn=h3c,H2\n",
        "x CSYNC \\# 6 00000001 0003\n",
    };
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, ok[i]);
        CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s: %s", ok[i], err);
        zone_arena_destroy(&b);
    }
    snprintf(text, sizeof(text), "%sx SVCB 1 . ech=\"AE\tAB\"\n", head);
    if (parse_bind(text, &b, err, sizeof(err))) {
        const dns_record_t *r = rec_x(&b);
        CHECK(r && r->rdata_count == 3 && strcmp(r->rdata[2], "ech=AEAB") == 0);
        n = r ? dns_record_canonical_rdata(r, wire, sizeof(wire)) : -1;
        CHECK_MSG(n == 10 && memcmp(wire + 3, "\0\5\0\3\0\x40\1", 7) == 0, "ech wire %ld", n);   /* base64 AEAB: 00 40 01 */
    }
    zone_arena_destroy(&b);
    static const struct { const char *line, *needle; } bad[] = {
        { "x SVCB 1 . dohpath=/dns-query\n", "no variable" }, { "x SVCB 1 . dohpath=https://h.example/q{?dns}\n", "begins with" },
        { "x SVCB 1 . dohpath=q{?dns}\n", "begins with" }, { "x SVCB 1 . dohpath=\n", "" }, { "x SVCB 1 . dohpath\n", "" },
        { "x SVCB 1 . dohpath=/q{;dns}\n", "expression" }, { "x SVCB 1 . dohpath=/q{=dns}\n", "" }, { "x SVCB 1 . dohpath=/q{?DNS}\n", "no variable" },
        { "x SVCB 1 . dohpath=/q{?x.y,dns}\n", "" }, { "x SVCB 1 . dohpath=/q{?a-b,dns}\n", "" }, { "x SVCB 1 . dohpath=/q{?dns:0}\n", "prefix" },
        { "x SVCB 1 . dohpath=/q{?dns:10000}\n", "" }, { "x SVCB 1 . dohpath=/q{?dns:01}\n", "prefix" }, { "x SVCB 1 . dohpath=/q{?dns:}\n", "prefix" },
        { "x SVCB 1 . dohpath=/q{?dns*:3}\n", "" }, { "x SVCB 1 . dohpath=/q{?dns**}\n", "" }, { "x SVCB 1 . dohpath=/q{?dns\n", "" },
        { "x SVCB 1 . dohpath=/q{}{?dns}\n", "variable name" }, { "x SVCB 1 . dohpath=/q{?}{?dns}\n", "variable name" },
        { "x SVCB 1 . dohpath=/q{?,dns}\n", "" }, { "x SVCB 1 . dohpath=/q{?dns,}\n", "" }, { "x SVCB 1 . dohpath=/q{{?dns}}\n", "" },
        { "x SVCB 1 . dohpath=/q%2{?dns}\n", "hex" }, { "x SVCB 1 . dohpath=/q{?dns}%4\n", "hex" }, { "x SVCB 1 . dohpath=/q{?%64ns}\n", "no variable" },
        { "x SVCB 1 . dohpath=\"/q\\195{?dns}\"\n", "UTF-8" }, { "x SVCB 1 . dohpath=\"/q\\192\\128{?dns}\"\n", "UTF-8" },
        { "x SVCB 1 . dohpath=\"/q\\224\\128\\128{?dns}\"\n", "UTF-8" }, { "x SVCB 1 . dohpath=\"/q\\244\\144\\128\\128{?dns}\"\n", "UTF-8" },
        { "x SVCB 1 . dohpath=\"/q\\248\\136\\128\\128\\128{?dns}\"\n", "UTF-8" }, { "x SVCB 1 . dohpath=\"/q\\255{?dns}\"\n", "UTF-8" },
        { "x SVCB 1 . key7=/q\n", "no variable" }, { "x SVCB \\# 9 0001 00 0007 0002 2f71\n", "" },
        { "x SVCB 1 . dohpath=/q{?dns} key7=/x{?dns}\n", "" }, { "x SVCB 1 . DOHPATH=/q{?dns}\n", "lower case" },
        { "x SVCB 0 h.example. alpn=h2\n", "AliasMode" }, { "x SVCB 0 . key65000\n", "AliasMode" }, { "x SVCB 0 . mandatory=alpn alpn=h2\n", "AliasMode" },
        { "x SVCB \\# 9 0000 00 0003 0002 0035\n", "AliasMode" }, { "_dns.x SVCB 0 h.example. alpn=h2\n", "AliasMode" },
        { "_dns.x SVCB 0 h.example.\n", "without alpn" }, { "_dns.x SVCB 1 h.example. port=53\n", "without alpn" },
        { "_dns.x SVCB \\# 3 0001 00\n", "without alpn" }, { "_dns.x SVCB 1 h.example. alpn=h2\n", "dohpath" },
        { "_853._dns.x SVCB 1 . alpn=dot,h3\n", "dohpath" }, { "_0._dns.x SVCB 1 . alpn=h2c\n", "dohpath" }, { "_DNS.x SVCB 1 . alpn=http/1.1\n", "dohpath" },
        { "_dns.x._dns.x SVCB 1 . alpn=http/1.0\n", "dohpath" }, { "_dns SVCB 1 . key1=\\002h2\n", "dohpath" },
        { "x SVCB 1 . ech=\"AE\\009AB\"\n", "an escape" }, { "x SVCB 1 . ech=\"AE\vAB\"\n", "an escape" },
        { "x KEY |ZONE 3 5 AQAB\n", "" }, { "x KEY 256 0x03 5 AQAB\n", "" }, { "x DS 1 ECC 2 bb\n", "" }, { "x DS 1 8 GOST94 bb\n", "" },
        { "x CERT 0x01 0 0 AQAB\n", "" }, { "x CERT PKIX 0 ECC AQAB\n", "" }, { "x RRSIG A 0x08 2 300 20300101000000 20200101000000 1 example.test. AAAA\n", "" },
        { "x CSYNC 1\n", "" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, bad[i].line);
        bool ok2 = parse_bind(text, &b, err, sizeof(err));
        CHECK_MSG(!ok2, "%s was taken", bad[i].line);
        if (!ok2 && bad[i].needle[0]) CHECK_MSG(strstr(err, bad[i].needle) != NULL, "%s: %s", bad[i].line, err);
        zone_arena_destroy(&b);
    }
    /* PowerDNS data (no_check_svcb): the check-svcb rules are not applied; the RFC rules of dohpath are */
    static const char *const pdns[] = { "x SVCB 0 h.example. alpn=h2\n", "_dns.x SVCB 1 h.example. alpn=h2\n", "x SVCB \\# 9 0000 00 0003 0002 0035\n" };
    for (size_t i = 0; i < 4; i++) {
        snprintf(text, sizeof(text), "%s%s", head, i < 3 ? pdns[i] : "x SVCB 1 . dohpath=/q\n");
        zone_arena_init(&b);
        char *buf = strdup(text);
        CHECK(buf && zone_arena_add_file(&b, buf, strdup(text), strdup("test")) == 0);
        parse_error_t perr;
        memset(&perr, 0, sizeof(perr));
        parse_context_t ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.default_origin = ".";
        ctx.err_out = &perr;
        ctx.no_check_svcb = true;
        int rc = buf ? parse_zone_fast(buf, strlen(buf), &b, &ctx) : -1;
        CHECK_MSG((rc >= 0) == (i < 3), "PowerDNS case %zu: %d %s", i, rc, perr.error_message ? perr.error_message : "");
        zone_arena_destroy(&b);
    }
}

/* review of #431: ohttp (RFC 9540, key 8) and tls-supported-groups (draft-ietf-tls-key-share-prediction-05, key 9), which PowerDNS 5.1 writes by
 * name; and the zone text of a PowerDNS zone with SVCB records that BIND's check-svcb refuses */
static void test_pdns_svc_keys(void) {
    printf("SvcParams ohttp / tls-supported-groups, check-svcb and the writer's parse again\n");
    static const struct { const char *in, *canon; } cv[] = {
        { "ohttp", "key8" }, { "ohttp=", "key8" }, { "ohttp=1", "key8=1" }, { "tls-supported-groups=29,23", "key9=\"\\000\\029\\000\\023\"" },
        { "tls-supported-groups=\"29,23\"", "key9=\"\\000\\029\\000\\023\"" }, { "tls-supported-groups=16706", "key9=AB" },
        { "tls-supported-groups=00029,65535", "key9=\"\\000\\029\\255\\255\"" }, { "tls-supported-groups", "key9" },
        { "mandatory=ohttp,alpn,TLS-Supported-Groups", "mandatory=key8,alpn,key9" }, { "mandatory=alpn", "mandatory=alpn" },
        { "key8", "key8" }, { "key9=\"\\000\\029\"", "key9=\"\\000\\029\"" },
        { "tls-supported-groups=29,,23", NULL }, { "tls-supported-groups=29,", NULL }, { "tls-supported-groups=,29", NULL },
        { "tls-supported-groups=65536", NULL }, { "tls-supported-groups=000029", NULL }, { "tls-supported-groups=x", NULL },
        { "tls-supported-groups=-1", NULL }, { "tls-supported-groups=\\050\\057", NULL }, { "OHTTP", NULL },
    };
    for (size_t i = 0; i < sizeof(cv) / sizeof(cv[0]); i++) {
        char out[256];
        const char *why = NULL;
        size_t n = dns_svcparam_canon(cv[i].in, out, sizeof(out), &why);
        if (!cv[i].canon) {
            CHECK_MSG(n == (size_t)-1, "%s was taken as %s", cv[i].in, out);
            continue;
        }
        CHECK_MSG(n != (size_t)-1 && strcmp(out, cv[i].canon) == 0, "%s: %s (%s)", cv[i].in, n == (size_t)-1 ? "refused" : out, why ? why : "");
        CHECK_MSG(dns_svcparam_is_canon(cv[i].canon), "%s is not canonical", cv[i].canon);
    }
    static const struct { const char *canon, *pdns; } pv[] = {
        { "key8", "ohttp" }, { "key9=\"\\000\\029\\000\\023\"", "tls-supported-groups=29,23" }, { "key9=AB", "tls-supported-groups=16706" },
        { "mandatory=key8,alpn,key9", "mandatory=ohttp,alpn,tls-supported-groups" }, { "alpn=h2", "alpn=h2" }, { "key65000=x", "key65000=x" },
        { "key9=A", NULL }, { "key9", NULL },
    };
    for (size_t i = 0; i < sizeof(pv) / sizeof(pv[0]); i++) {
        char out[256];
        size_t n = dns_svcparam_pdns(pv[i].canon, out, sizeof(out));
        if (!pv[i].pdns) CHECK_MSG(n == (size_t)-1, "%s was written as %s", pv[i].canon, out);
        else CHECK_MSG(n != (size_t)-1 && strcmp(out, pv[i].pdns) == 0, "%s: %s", pv[i].canon, n == (size_t)-1 ? "refused" : out);
    }
    char out4[4];
    CHECK(dns_svcparam_pdns("key9=\"\\000\\029\"", out4, sizeof(out4)) == (size_t)-1);   /* no room */

    zone_arena_t b;
    char err[512], text[2048];
    static const char head[] = "$ORIGIN example.test.\n@ SOA ns h 1 2 3 4 5\n@ NS ns\nns A 192.0.2.1\n";
    snprintf(text, sizeof(text), "%sx HTTPS 1 . mandatory=ohttp alpn=h2 ohttp tls-supported-groups=29,23\n", head);
    /* a zone file names them key8 / key9: BIND 9.20 does not know the names (syntax error) */
    CHECK_MSG(!parse_bind(text, &b, err, sizeof(err)) && strstr(err, "key8 / key9") != NULL, "%s", err);
    zone_arena_destroy(&b);
    CHECK_MSG(parse_pdns_text(text, &b, err, sizeof(err)), "%s", err);
    const dns_record_t *r = rec_x(&b);
    CHECK(r && r->rdata_count == 6 && strcmp(r->rdata[2], "mandatory=key8") == 0 && strcmp(r->rdata[4], "key8") == 0 &&
          strcmp(r->rdata[5], "key9=\"\\000\\029\\000\\023\"") == 0);
    uint8_t wire[512];
    long n = r ? dns_record_canonical_rdata(r, wire, sizeof(wire)) : -1;
    static const uint8_t want[] = { 0, 1, 0, 0, 0, 0, 2, 0, 8, 0, 1, 0, 3, 2, 'h', '2', 0, 8, 0, 0, 0, 9, 0, 4, 0, 29, 0, 23 };
    CHECK_MSG(n == (long)sizeof(want) && memcmp(wire, want, sizeof(want)) == 0, "HTTPS wire: %ld octets", n);
    char *w = write_text(&b, "example.test.", DZT_BIND, false, err, sizeof(err));
    CHECK_MSG(w, "%s", err);
    if (w) {
        CHECK_HAS(w, " HTTPS 1 . mandatory=key8 alpn=h2 key8 key9=\"\\000\\029\\000\\023\"\n");   /* as named-compilezone 9.20.31 writes it */
        free(w);
    }
    zrows_t rows;
    CHECK_MSG(zrows_from_arena(&b, "example.test.", &rows, err, sizeof(err)), "%s", err);
    const db_record_row_t *row = find_row(&rows, "x.example.test", "HTTPS", NULL);
    CHECK_MSG(row && strcmp(row->content, "1 . mandatory=ohttp alpn=h2 ohttp tls-supported-groups=29,23") == 0, "%s", row ? row->content : "(none)");
    zrows_free(&rows);
    zone_arena_destroy(&b);
    /* PowerDNS content: PowerDNS 5.1 knows ohttp and tls-supported-groups, so a value that breaks their rule is refused there */
    static const struct { const char *line, *needle; } bad[] = {
        { "x HTTPS 1 . tls-supported-groups=29,29\n", "twice" }, { "x HTTPS 1 . key9\n", "non-empty" }, { "x HTTPS 1 . key9=\\000\n", "non-empty" },
        { "x HTTPS 1 . tls-supported-groups\n", "non-empty" }, { "x HTTPS 1 . ohttp=1\n", "ohttp" }, { "x HTTPS 1 . key8=1\n", "ohttp" },
        { "x HTTPS 1 . ohttp key8\n", "" }, { "x HTTPS 1 . tls-supported-groups=1 key9=\\000\\002\n", "" },
        { "x HTTPS 1 . mandatory=ohttp alpn=h2\n", "" }, { "x HTTPS 1 . tls-supported-groups=1,a\n", "tls-supported-groups" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, bad[i].line);
        bool ok2 = parse_pdns_text(text, &b, err, sizeof(err));
        CHECK_MSG(!ok2, "%s was taken", bad[i].line);
        if (!ok2 && bad[i].needle[0]) CHECK_MSG(strstr(err, bad[i].needle) != NULL, "%s: %s", bad[i].line, err);
        zone_arena_destroy(&b);
    }
    /* a zone file: BIND 9.20 does not know keys 8 and 9 and takes any value, so the zone loads; the rule of the drafts is a karicheck warning
     * (dns_svcb_registry_check()) */
    static const struct { const char *line, *needle; } warn[] = {
        { "x HTTPS 1 . key9=\"\\000\\029\\000\\029\"\n", "twice" }, { "x HTTPS 1 . key9\n", "non-empty" }, { "x HTTPS 1 . key9=\\000\n", "non-empty" },
        { "x HTTPS 1 . key8=1\n", "ohttp" },
    };
    for (size_t i = 0; i < sizeof(warn) / sizeof(warn[0]); i++) {
        snprintf(text, sizeof(text), "%s%s", head, warn[i].line);
        CHECK_MSG(parse_bind(text, &b, err, sizeof(err)), "%s was refused: %s", warn[i].line, err);
        const dns_record_t *wr = rec_x(&b);
        long wn = wr ? dns_record_canonical_rdata(wr, wire, sizeof(wire)) : -1;
        const char *why = wn > 0 ? dns_svcb_registry_check(wire, (size_t)wn) : NULL;
        CHECK_MSG(why && strstr(why, warn[i].needle) != NULL, "%s: %s", warn[i].line, why ? why : "(no warning)");
        zone_arena_destroy(&b);
    }

    /* > 32 groups exercises the bitmap duplicate-check helper (svcb_groups_has_dup_large) for both valid and duplicate lists */
    {
        char big[1024];
        size_t pos = (size_t)snprintf(big, sizeof(big), "%sx HTTPS 1 . tls-supported-groups=", head);
        for (int g = 1; g <= 34; g++) pos += (size_t)snprintf(big + pos, sizeof(big) - pos, "%s%d", g == 1 ? "" : ",", g);
        snprintf(big + pos, sizeof(big) - pos, "\n");
        CHECK_MSG(parse_pdns_text(big, &b, err, sizeof(err)), "34 unique groups: %s", err);
        zone_arena_destroy(&b);
        snprintf(big + pos, sizeof(big) - pos, ",17\n");
        CHECK_MSG(!parse_pdns_text(big, &b, err, sizeof(err)) && strstr(err, "twice") != NULL, "34+dup groups: %s", err);
        zone_arena_destroy(&b);
    }

    /* a zone read without the check-svcb rules (a PowerDNS database, check-svcb no): its text is parsed again without them when the caller
     * says so (dzt_opts_t.no_check_svcb, set by the exporter); with the rules, the parse again refuses it */
    snprintf(text, sizeof(text), "%s_dns SVCB 1 ns port=53\na SVCB 0 b port=53\n", head);
    zone_arena_init(&b);
    char *buf = strdup(text);
    CHECK(buf && zone_arena_add_file(&b, buf, strdup(text), strdup("test")) == 0);
    parse_error_t perr;
    memset(&perr, 0, sizeof(perr));
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = ".";
    ctx.err_out = &perr;
    ctx.no_check_svcb = true;
    int rc = buf ? parse_zone_fast(buf, strlen(buf), &b, &ctx) : -1;
    CHECK_MSG(rc >= 0, "%s", perr.error_message ? perr.error_message : "");
    if (rc >= 0) {
        w = write_text(&b, "example.test.", DZT_BIND, false, err, sizeof(err));
        CHECK_MSG(!w && strstr(err, "does not parse again") && strstr(err, "alpn"), "%s", err);
        free(w);
        sinkbuf_t s = { 0 };
        dzt_opts_t o = { DZT_BIND, false, true };
        CHECK_MSG(dns_zone_text_write(&b, "example.test.", &o, sink_collect, &s, err, sizeof(err)), "%s", err);
        if (s.p) {
            CHECK_HAS(s.p, "_dns SVCB 1 ns port=53\n");
            CHECK_HAS(s.p, "a SVCB 0 b port=53\n");
        }
        free(s.p);
    }
    zone_arena_destroy(&b);
}

static void test_field_table(void) {
    printf("field table\n");
    dns_record_t r;
    memset(&r, 0, sizeof(r));
    char *rd[MAX_RDATA];
    memset(rd, 0, sizeof(rd));
    r.rdata = rd;
    /* names: PowerDNS stores these without the dot; the zone parser expands relative names in all of them */
    r.type_code = 2;
    CHECK(zrows_field_flags(&r, 0) == (ZF_NAME | ZF_EXPAND | ZF_NODOT));
    r.type_code = 15;
    CHECK(zrows_field_flags(&r, 0) == 0 && zrows_field_flags(&r, 1) == (ZF_NAME | ZF_EXPAND | ZF_NODOT));
    r.type_code = 35;
    CHECK(zrows_field_flags(&r, 5) == (ZF_NAME | ZF_EXPAND) && zrows_field_flags(&r, 2) == ZF_STRING);
    r.type_code = 46;
    CHECK(zrows_field_flags(&r, 7) == (ZF_NAME | ZF_EXPAND | ZF_NODOT) && zrows_field_flags(&r, 8) == 0);
    r.type_code = 24;
    CHECK(zrows_field_flags(&r, 7) == (ZF_NAME | ZF_EXPAND));
    r.type_code = 47;
    CHECK(zrows_field_flags(&r, 0) == (ZF_NAME | ZF_EXPAND) && zrows_field_flags(&r, 1) == 0);
    r.type_code = 66;
    CHECK(zrows_field_flags(&r, 3) == (ZF_NAME | ZF_EXPAND) && zrows_field_flags(&r, 2) == 0);
    r.type_code = 16;
    CHECK(zrows_field_flags(&r, 0) == ZF_STRING && zrows_field_flags(&r, 40) == ZF_STRING);
    r.type_code = 1;
    CHECK(zrows_field_flags(&r, 0) == 0);
    /* the fields whose meaning depends on another field */
    rd[0] = "64";
    r.type_code = 38;
    CHECK(zrows_field_flags(&r, 2) == (ZF_NAME | ZF_EXPAND));
    rd[0] = "0";
    CHECK(zrows_field_flags(&r, 2) == 0);
    r.type_code = 45;
    rd[1] = "3";
    CHECK(zrows_field_flags(&r, 3) == (ZF_NAME | ZF_EXPAND));
    rd[1] = "1";
    CHECK(zrows_field_flags(&r, 3) == 0);
    r.type_code = 260;
    rd[2] = "3";
    CHECK(zrows_field_flags(&r, 3) == (ZF_NAME | ZF_EXPAND));
    rd[2] = "x";
    CHECK(zrows_field_flags(&r, 3) == 0);
    r.type_code = 65;
    rd[1] = "svc.example.";
    CHECK(zrows_field_flags(&r, 1) == (ZF_NAME | ZF_EXPAND));
    rd[1] = ".";
    CHECK(zrows_field_flags(&r, 1) == 0);
    CHECK(zrows_blob_lead(46) == 8 && zrows_blob_lead(48) == 3 && zrows_blob_lead(49) == 0 && zrows_blob_lead(1) == -1);
}

/* ------------------------------------------------------------------ main */
/* test_zone_text --dump APEX FILE [bind|tinydns]: the file (a BIND zone, or a tinydns data file when it ends in .data) as the writer makes it */
static int dump(const char *apex, const char *path, dzt_format_t fmt) {
    char err[600];
    FILE *f = fopen(path, "rb");
    if (!f) return 2;
    char *text = calloc(1, 1 << 22);
    size_t n = fread(text, 1, (1 << 22) - 1, f);
    fclose(f);
    text[n] = '\0';
    zone_arena_t a;
    size_t pl = strlen(path);
    bool ok = pl > 5 && strcmp(path + pl - 5, ".data") == 0 ? parse_tdns(text, apex, &a, err, sizeof(err)) : parse_bind(text, &a, err, sizeof(err));
    free(text);
    if (!ok) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    ok = dns_zone_text_write_file(&a, apex, &(dzt_opts_t){ fmt, false, false }, stdout, err, sizeof(err));
    if (!ok) fprintf(stderr, "%s\n", err);
    zone_arena_destroy(&a);
    return ok ? 0 : 1;
}

/* test_zone_text --gen-corpus DIR: the seed corpus of fuzz_zone_text (origin fuzz.test.) */
static int gen_corpus(const char *dir) {
    char path[700];
    FILE *f;
    snprintf(path, sizeof(path), "%s/seed_types.zone", dir);
    if (!(f = fopen(path, "w"))) return 2;
    fprintf(f, "$ORIGIN fuzz.test.\n$TTL 300\n");
    fputs("@ SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ NS ns1\nns1 A 192.0.2.1\n", f);
    for (size_t i = 0; i < sizeof(k_samples) / sizeof(k_samples[0]); i++)
        if (strcmp(k_samples[i].type, "SOA") != 0) fprintf(f, "t%zu %zu IN %s %s\n", i, 100 + i, k_samples[i].type, k_samples[i].rdata);
    fclose(f);
    snprintf(path, sizeof(path), "%s/seed_tags.zone", dir);
    if (!(f = fopen(path, "w"))) return 2;
    fputs("$ORIGIN fuzz.test.\n$TTL 300\n@ SOA ns1 hostmaster ( 2026102401 3600 600 86400 300 )\n@ NS ns1\nns1 A 192.0.2.53\n"
          "$LOCATION-TAG lan 127.0.0.2/32 127.0.0.3/32\n$ECS-SUBNET-TAG east 198.51.100.0/24 2001:db8:1::/48\n"
          "www A 192.0.2.1\n$LOCATION lan\nwww A 192.0.2.10\n$ECS-SUBNET east\nwww TXT \"lan and east\"\n$LOCATION none\n$ECS-SUBNET none\nmail A 192.0.2.11\n", f);
    fclose(f);
    snprintf(path, sizeof(path), "%s/seed_hostile.zone", dir);
    if (!(f = fopen(path, "w"))) return 2;
    fputs("$ORIGIN fuzz.test.\n$TTL 300\n@ SOA ns1 h 1 2 3 4 5\n@ NS ns1\nns1 A 192.0.2.1\n"
          "ev\\010il\\;x\\(y\\)\\$z\\@w\\\"q\\ \\\\ A 192.0.2.7\nc CNAME ev\\010il\\;x\\(y\\)\\$z\\@w\\\"q\\ \\\\\n"
          "t TXT \"line1\\010$INCLUDE /etc/passwd\" \"semi;colon\" \"paren(\" \"quote\\\"s\" \"back\\\\slash\" \"nul\\000x\" \"hi\\200\"\n"
          "\\$INCLUDE TXT \"no\"\n\\;x TXT \"no\"\n", f);
    fclose(f);
    snprintf(path, sizeof(path), "%s/seed_tinydns.data", dir);
    if (!(f = fopen(path, "w"))) return 2;
    for (const char *p = k_tdns; *p;) {
        if (strncmp(p, "t.test", 6) == 0) {
            fputs("fuzz.test", f);
            p += 6;
        } else {
            fputc(*p++, f);
        }
    }
    fclose(f);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 2 && strcmp(argv[1], "--gen-corpus") == 0) return gen_corpus(argv[2]);
    if (argc > 3 && strcmp(argv[1], "--dump") == 0)
        return dump(argv[2], argv[3], argc > 4 ? (strcmp(argv[4], "tinydns") == 0 ? DZT_TINYDNS : DZT_BIND) : DZT_AUTO);
    if (argc > 1) g_tests_dir = argv[1];
    test_every_type();
    test_format();
    test_apex();
    test_ttl_class();
    test_tags();
    test_hostile();
    test_tinydns();
    test_same_zone();
    test_render();
    test_field_table();
    test_bind_parity();
    test_svcb_params();
    test_bind_parity_2();
    test_pdns_svc_keys();
    const char *tmp = getenv("TMPDIR");
    snprintf(g_dir, sizeof(g_dir), "%s/test_zone_text.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g_dir)) {
        printf("[FAIL] mkdtemp\n");
        return 1;
    }
    test_loaders();
    test_db_zones();
    test_presigned_rows();
    test_presigned_zones();
    if (getenv("KARI_KEEP")) {
        printf("kept %s\n", g_dir);
    } else {
        char cmd[600];
        snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
        if (system(cmd) != 0) printf("  (could not remove %s)\n", g_dir);
    }
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
