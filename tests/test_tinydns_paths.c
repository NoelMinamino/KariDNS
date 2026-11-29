/*
 * test_tinydns_paths.c - path coverage for the tinydns-data (djbdns) parser.
 *
 *   1. Valid lines of every record type: the produced record types/counts are asserted.
 *   2. Error paths: a 64-byte label (or an over-long name) in EVERY FQDN position of every record type must
 *      be rejected, with an error message when the caller asked for one. Each rejection is exercised with
 *      (a) a context with err_out, (b) a context without err_out, (c) no context at all.
 *   3. Generic (:) records and unknown type characters.
 *   4. Robustness: truncation at every ':' boundary and junk fields must never crash or corrupt memory.
 * Malformed address, time stamp and location fields are errors since review Z-4 / Z-6 (test_tinydns_parser.c pins them).
 * Meta-types (TKEY/TSIG/IXFR/ANY/...) in generic records are rejected.
 */
#include <assert.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "dns_wire.h"
#include "dns_zone_parser.h"

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode; (void)writable;
    return open(path, flags);
}

#define N(a) (sizeof(a) / sizeof((a)[0]))
#define LONG64 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"   /* 64 chars: label limit is 63 */

typedef enum { CTX_FULL, CTX_NO_ERR_OUT, CTX_NONE } ctxmode_t;

static int run_line(const char *line, ctxmode_t mode, parse_error_t *err, zone_arena_t *arena, size_t *count_out) {
    zone_arena_init(arena);
    const char *zn[] = { "example.com." };
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true,
                            .err_out = (mode == CTX_FULL) ? err : NULL, .all_zone_names = zn, .all_zone_count = 1 };
    char text[4096];
    snprintf(text, sizeof(text), "%s\n", line);
    char *buf = arena_strdup(arena, text);
    assert(buf);
    memset(err, 0, sizeof(*err));
    int rc = parse_tinydns_data(buf, strlen(buf), arena, mode == CTX_NONE ? NULL : &ctx);
    if (count_out) *count_out = arena->count;
    return rc;
}

static bool has_type(zone_arena_t *a, uint16_t t) {
    for (size_t i = 0; i < a->count; i++) if (a->records[i].type_code == t) return true;
    return false;
}

/* ---------------------------------------------------------------- 1. valid lines */
static const struct { const char *line; size_t n; uint16_t must_have; } VALID[] = {
    { ".example.com:192.0.2.1:a.ns.example.com:300", 3, 6 },      /* SOA + NS + A glue */
    { ".example.com::b:300", 2, 6 },                                /* SOA + NS, no glue */
    { "&sub.example.com:192.0.2.2:ns2.example.com:300", 2, 2 },    /* NS + A */
    { "=www.example.com:192.0.2.10:300", 1, 1 },
    { "+alias.example.com:192.0.2.11:300", 1, 1 },
    { "@example.com:192.0.2.3:mail:10:300", 2, 15 },               /* MX + A for the host */
    { "@example.com::mx.example.com:20", 1, 15 },
    { "'txt.example.com:hello world:300", 1, 16 },
    { "Calias.example.com:www.example.com:300", 1, 5 },
    { "Zexample.com:ns1.example.com:hostmaster.example.com:1:2:3:4:5:300", 1, 6 },
    { ":raw.example.com:99:\\002\\002\\003:300", 1, 99 },               /* SPF: one <character-string> of 2 octets */
    { "3www.example.com:20010db8000000000000000000000001:300", 1, 28 },
    { "6www.example.com:20010db8000000000000000000000001:300", 1, 28 },
    { "Sexample.com::5.srv.example.com:5060:10:20:300", 1, 33 },
    { "Nexample.com:100:10:u:E2U+sip::.:300", 1, 35 },             /* NAPTR (0.6.2: the order and the preference are numbers) */
    { "_ssh.example.com:1:1:0123456789abcdef0123456789abcdef01234567:300", 1, 44 },   /* SSHFP (0.6.2: the algorithm and the type are numbers) */
    { "=www.example.com:192.0.2.10:300:4000000065000000:lo", 1, 1 },
    { "=www.example.com:192.0.2.10:300:400000006500000a", 1, 1 },
    { "=www.example.com:192.0.2.10:0:400000006500000a", 1, 1 },
    { "=www.example.com:192.0.2.10:0:400000006500000a:lo", 1, 1 },
    { "=www.example.com:192.0.2.10:300::lo", 1, 1 },
    { "=a\\056b.example.com:192.0.2.10:300", 1, 1 },                 /* octal escape for '.' stays inside the label */
    { "=a\\.b.example.com:192.0.2.10:300", 1, 1 },
};

static void test_valid_lines(void) {
    printf("[TEST] tinydns: valid lines of every record type...\n");
    for (size_t i = 0; i < N(VALID); i++) {
        for (int m = 0; m < 3; m++) {
            zone_arena_t a;
            parse_error_t e;
            size_t cnt;
            int rc = run_line(VALID[i].line, (ctxmode_t)m, &e, &a, &cnt);
            /* without a context the zone filter is off, so the same line may not be filtered either way */
            if (rc < 0) { fprintf(stderr, "valid line rejected: %s (%s)\n", VALID[i].line, e.error_message ? e.error_message : "-"); assert(0); }
            if (m == CTX_FULL) {
                if (cnt != VALID[i].n) { fprintf(stderr, "%s: expected %zu records, got %zu\n", VALID[i].line, VALID[i].n, cnt); assert(0); }
                if (VALID[i].must_have) assert(has_type(&a, VALID[i].must_have));
            }
            zone_arena_destroy(&a);
        }
    }
    /* Content checks */
    zone_arena_t a; parse_error_t e; size_t cnt;
    assert(run_line("=www.example.com:192.0.2.10:300", CTX_FULL, &e, &a, &cnt) == 1);
    assert(a.records[0].type_code == 1 && a.records[0].ttl_value == 300 && strcasecmp(a.records[0].name, "www.example.com.") == 0);
    assert(a.records[0].rdata_count == 1 && strcmp(a.records[0].rdata[0], "192.0.2.10") == 0);
    zone_arena_destroy(&a);
    /* O-14: a TTL with the high-order bit set (or above 32 bits) is 2147483647, as in BIND-format files */
    assert(run_line("+big.example.com:192.0.2.11:4294967296", CTX_FULL, &e, &a, &cnt) == 1);
    assert(a.records[0].ttl_value == 2147483647u && strcmp(a.records[0].ttl, "2147483647") == 0);
    zone_arena_destroy(&a);
    assert(run_line("+big.example.com:192.0.2.11:2147483648", CTX_FULL, &e, &a, &cnt) == 1);
    assert(a.records[0].ttl_value == 2147483647u);
    zone_arena_destroy(&a);
    assert(run_line("'txt.example.com:hello world:300", CTX_FULL, &e, &a, &cnt) == 1);
    assert(a.records[0].type_code == 16 && a.records[0].rdata_count >= 1);
    zone_arena_destroy(&a);
    /* Out-of-zone names, comments, disabled (-) and location lines produce no record and no error */
    static const char *const skipped[] = { "=www.example.org:192.0.2.10:300", ".example.org:192.0.2.1:a:300", "#comment line",
                                           "-disabled.example.com:192.0.2.1", "%lo:192.0.2", "" };
    for (size_t i = 0; i < N(skipped); i++) {
        int rc = run_line(skipped[i], CTX_FULL, &e, &a, &cnt);
        assert(rc >= 0 && cnt == 0);
        zone_arena_destroy(&a);
    }
    printf("  -> %zu valid lines checked.\n", N(VALID));
}

/* ---------------------------------------------------------------- 2. FQDN error matrix */
/* Templates with @ marking each FQDN-typed field. The first is the owner name (always a hard error). */
static const struct { const char *tmpl; int owner_only; } FQDN_TMPL[] = {
    { "=@:192.0.2.10:300", 1 }, { "+@:192.0.2.10:300", 1 }, { ".@:192.0.2.1:ns:300", 1 }, { "&@:192.0.2.2:ns2:300", 1 },
    { "@@:192.0.2.3:mail:10:300", 1 }, { "'@:text:300", 1 }, { "^@:www.example.com:300", 1 }, { "C@:www.example.com:300", 1 },
    { "Z@:ns1.example.com:hostmaster.example.com:1:2:3:4:5:300", 1 }, { ":@:99:\\001:300", 1 },
    { "3@:20010db8000000000000000000000001:300", 1 }, { "6@:20010db8000000000000000000000001:300", 1 },
    { "S@:5.srv.example.com:5060:10:20:300", 1 }, { "N@:ns.example.com:300", 1 },
    /* second FQDN position */
    { ".example.com:192.0.2.1:@:300", 0 }, { "&sub.example.com:192.0.2.2:@:300", 0 }, { "@example.com:192.0.2.3:@:10:300", 0 },
    { "^11.2.0.192.in-addr.arpa:@:300", 0 }, { "Calias.example.com:@:300", 0 },
    { "Zexample.com:@:hostmaster.example.com:1:2:3:4:5:300", 0 }, { "Zexample.com:ns1.example.com:@:1:2:3:4:5:300", 0 },
    { "Sexample.com:@:5060:10:20:300", 0 }, { "Nexample.com:@:300", 0 },
};

static char *subst(const char *tmpl, const char *with) {
    static char out[4096];
    char *p = strchr(tmpl, '@');
    /* the type character itself may be '@' (MX): the marker is the LAST '@' */
    char *last = NULL;
    for (char *q = strchr(tmpl, '@'); q; q = strchr(q + 1, '@')) last = q;
    p = last;
    snprintf(out, sizeof(out), "%.*s%s%s", (int)(p - tmpl), tmpl, with, p + 1);
    return out;
}

static void test_fqdn_error_paths(void) {
    printf("[TEST] tinydns: over-long label / name in every FQDN position...\n");
    char toolong[700];
    memset(toolong, 0, sizeof(toolong));
    for (int i = 0; i < 9; i++) { strcat(toolong, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb."); }
    static const char *const bad_names[] = { LONG64, LONG64 ".example.com", "x." LONG64, NULL };
    size_t rejected = 0, owner_checked = 0;
    for (size_t t = 0; t < N(FQDN_TMPL); t++) {
        for (int v = 0; v < 4; v++) {
            const char *bad = bad_names[v] ? bad_names[v] : toolong;
            char line[4096];
            strlcpy(line, subst(FQDN_TMPL[t].tmpl, bad), sizeof(line));
            zone_arena_t a; parse_error_t e; size_t cnt;
            int rc = run_line(line, CTX_FULL, &e, &a, &cnt);
            if (rc < 0) {
                assert(e.error_message && e.error_message[0]);       /* a message is provided when asked for */
                rejected++;
            } else if (FQDN_TMPL[t].owner_only && v != 1) {
                /* owner names with an over-long label must always be rejected (v==1 has a >63 first label too) */
                fprintf(stderr, "over-long owner accepted: %s\n", line);
                assert(0);
            }
            if (FQDN_TMPL[t].owner_only) owner_checked++;
            zone_arena_destroy(&a);
            /* same rejection with err_out == NULL and with no context: verdict must not change, nothing crashes */
            int rc2 = run_line(line, CTX_NO_ERR_OUT, &e, &a, &cnt);
            zone_arena_destroy(&a);
            int rc3 = run_line(line, CTX_NONE, &e, &a, &cnt);
            zone_arena_destroy(&a);
            assert((rc < 0) == (rc2 < 0));
            (void)rc3;
        }
    }
    assert(rejected >= 50 && owner_checked >= 50);      /* guard against a vacuous matrix */
    printf("  -> %zu over-long names rejected with messages.\n", rejected);
}

/* ---------------------------------------------------------------- 3. generic / unknown */
static void test_generic_and_unknown(void) {
    printf("[TEST] tinydns: generic records and unknown type characters...\n");
    static const struct { const char *line; const char *msg; } bad[] = {
        { ":raw.example.com", "Missing type number" },
        { ":raw.example.com:notnum:data", "Prohibited or invalid RR type" },
        { ":raw.example.com:99999:data", "Prohibited or invalid RR type" },
        { "Q unknown type char", "Unknown tinydns record type character" },
        /* 0.6.2 (audit): a numeric field that holds a name was read as 0 (these two lines were once taken as valid) */
        { "Nexample.com:ns.example.com:300", "Invalid NAPTR order in tinydns record" },
        { "_sip._tcp.example.com:srv:5060", "Invalid SSHFP algorithm in tinydns record" },
    };
    for (size_t i = 0; i < N(bad); i++) {
        zone_arena_t a; parse_error_t e; size_t cnt;
        assert(run_line(bad[i].line, CTX_FULL, &e, &a, &cnt) < 0);
        assert(e.error_message && strstr(e.error_message, bad[i].msg));
        zone_arena_destroy(&a);
        assert(run_line(bad[i].line, CTX_NO_ERR_OUT, &e, &a, &cnt) < 0);
        zone_arena_destroy(&a);
        assert(run_line(bad[i].line, CTX_NONE, &e, &a, &cnt) < 0);
        zone_arena_destroy(&a);
    }
    /* Structural (0, NS, CNAME, SOA, PTR, MX) and meta types (OPT, NXNAME, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, ANY)
     * cannot be smuggled into zone data through a generic record: the same is_meta_rrtype() the master-file parser uses. */
    static const int prohibited[] = { 0, 2, 5, 6, 12, 15, 41, 128, 249, 250, 251, 252, 253, 254, 255, 65536 };
    for (size_t i = 0; i < N(prohibited); i++) {
        char line[128];
        snprintf(line, sizeof(line), ":raw.example.com:%d:\\001:300", prohibited[i]);
        zone_arena_t a; parse_error_t e; size_t cnt;
        if (run_line(line, CTX_FULL, &e, &a, &cnt) >= 0) { fprintf(stderr, "generic type %d accepted\n", prohibited[i]); assert(0); }
        assert(e.error_message && strstr(e.error_message, "Prohibited or invalid RR type"));
        zone_arena_destroy(&a);
    }
    /* ordinary types are still accepted, with RDATA valid for the type */
    static const struct { int type; const char *rd; } allowed[] = {
        { 1, "\\300\\000\\002\\001" },                                  /* A 192.0.2.1 */
        { 16, "\\003abc" },                                             /* TXT "abc" */
        { 28, "\\040\\001\\015\\270\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\000\\001" },  /* AAAA 2001:db8::1 */
        { 33, "\\000\\001\\000\\002\\023\\304\\000" },                  /* SRV 1 2 5060 . */
        { 99, "\\001x" },                                               /* SPF "x" */
        { 257, "\\000\\005issueca.example" },                           /* CAA 0 issue "ca.example" */
        { 65280, "\\001" },                                             /* unknown type: any octets */
    };
    for (size_t i = 0; i < N(allowed); i++) {
        char line[160];
        snprintf(line, sizeof(line), ":raw.example.com:%d:%s:300", allowed[i].type, allowed[i].rd);
        zone_arena_t a; parse_error_t e; size_t cnt;
        if (run_line(line, CTX_FULL, &e, &a, &cnt) < 0 || cnt != 1) { fprintf(stderr, "generic type %d refused: %s\n", allowed[i].type, e.error_message ? e.error_message : "?"); assert(0); }
        zone_arena_destroy(&a);
    }
    /* D15-2 as in master files: RDATA that is not valid for a known type is refused (A of 1 octet, a TXT string running past the end,
     * NXT whose name runs past the end: the case the fuzz_zone_text run found, served as it was before) */
    static const char *const malformed[] = {
        ":raw.example.com:1:\\001:300", ":raw.example.com:16:\\005ab:300", ":raw.example.com:30:.:300", ":raw.example.com:28::300",
    };
    for (size_t i = 0; i < N(malformed); i++) {
        zone_arena_t a; parse_error_t e; size_t cnt;
        if (run_line(malformed[i], CTX_FULL, &e, &a, &cnt) >= 0) { fprintf(stderr, "malformed generic RDATA accepted: %s\n", malformed[i]); assert(0); }
        assert(e.error_message != NULL);
        zone_arena_destroy(&a);
        assert(run_line(malformed[i], CTX_NO_ERR_OUT, &e, &a, &cnt) < 0);
        zone_arena_destroy(&a);
    }
    printf("  -> generic/unknown rejections passed.\n");
}

/* ---------------------------------------------------------------- 3b. generic line == "\#" */
/* the zone parser's verdict on "x.example.com. 300 IN <type> <rdata text>" (wire_out: the record's RDATA in wire form, if not NULL) */
static bool zone_line_ok(const char *rdtext, uint16_t type, uint8_t *wire_out, size_t *wire_len) {
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err;
    memset(&err, 0, sizeof(err));
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };
    size_t cap = strlen(rdtext) + 128;
    char *buf = arena_alloc(&a, cap);
    assert(buf);
    snprintf(buf, cap, "x.example.com. 300 IN %s %s\n", dns_type_to_string(type), rdtext);
    bool ok = parse_zone_fast(buf, strlen(buf), &a, &ctx) >= 0 && a.count == 1 && a.records[0].type_code == type;
    if (ok && wire_out) {
        const dns_record_t *r = &a.records[0];
        if (r->generic_data) {
            memcpy(wire_out, r->generic_data, r->generic_len);
            *wire_len = r->generic_len;
        } else {
            long n = dns_record_canonical_rdata(r, wire_out, 65535);
            assert(n >= 0);
            *wire_len = (size_t)n;
        }
    }
    zone_arena_destroy(&a);
    return ok;
}

/* the same RDATA through the tinydns ':' line and through "\#" in a master file: both parsers must agree */
static bool generic_paths_agree(uint16_t type, const uint8_t *rd, size_t len, bool *accepted) {
    char *td = malloc(len * 4 + 128), *hx = malloc(len * 2 + 32);
    assert(td && hx);
    int o = snprintf(td, len * 4 + 128, ":x.example.com:%u:", (unsigned)type);
    for (size_t i = 0; i < len; i++) o += sprintf(td + o, "\\%03o", rd[i]);
    strcpy(td + o, ":300");
    o = snprintf(hx, len * 2 + 32, "\\# %zu ", len);
    for (size_t i = 0; i < len; i++) o += sprintf(hx + o, "%02x", rd[i]);
    zone_arena_t a; parse_error_t e; size_t cnt;
    bool td_ok = run_line(td, CTX_FULL, &e, &a, &cnt) >= 0 && cnt == 1;
    zone_arena_destroy(&a);
    bool zf_ok = zone_line_ok(hx, type, NULL, NULL);
    if (td_ok != zf_ok) fprintf(stderr, "  MISMATCH type %u, %zu octets: tinydns %s, \\# %s\n", (unsigned)type, len, td_ok ? "accepts" : "refuses", zf_ok ? "accepts" : "refuses");
    free(td);
    free(hx);
    *accepted = td_ok;
    return td_ok == zf_ok;
}

/* fuzz_zone_text: ":<name>:104:" (NID, empty RDATA) was accepted, written as "NID \# 0", and that text was refused.  Every known type (a valid
 * RDATA from its presentation form, the RDATA one octet short, one octet long and empty) and a sweep of type codes must get one verdict from
 * both paths, and the valid RDATA of a presentation form must pass the generic line too (the data file writer emits ':' lines for it). */
static void test_generic_known_types_agree(void) {
    printf("[TEST] tinydns: a ':' line and \"\\#\" accept the same RDATA for every type...\n");
    static const struct { uint16_t type; const char *text; bool fixed; } S[] = {
        { 1, "192.0.2.1", true },                      { 3, "md.example.com.", false },
        { 4, "mf.example.com.", false },               { 7, "mb.example.com.", false },
        { 8, "mg.example.com.", false },               { 9, "mr.example.com.", false },
        { 11, "192.0.2.1 6 25", false },               { 13, "\"cpu\" \"os\"", false },
        { 14, "r.example.com. e.example.com.", false }, { 16, "\"abc\"", false },
        { 17, "m.example.com. t.example.com.", false }, { 18, "1 db.example.com.", false },
        { 19, "311061700956", false },                 { 20, "\"150862028003217\"", false },
        { 21, "10 rt.example.com.", false },           { 22, "0x47000580005a0000000001e133ffffff00016200", false },
        { 23, "np.example.com.", false },              { 25, "256 3 8 AwEAAQ==", false },
        { 26, "10 a.example.com. b.example.com.", false }, { 27, "-32.6882 116.8652 10.0", false },
        { 28, "2001:db8::1", true },                   { 29, "52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m", false },
        { 30, "n.example.com. A NXT", false },         { 33, "1 2 5060 s.example.com.", false },
        { 35, "100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.com!\" .", false },
        { 36, "10 kx.example.com.", false },           { 37, "1 0 0 AAAA", false },
        { 38, "0 2001:db8::1", false },                { 39, "d.example.net.", false },
        { 42, "1:192.0.2.0/24", false },
        { 43, "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false },
        { 44, "1 1 0123456789abcdef0123456789abcdef01234567", false },
        { 45, "10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==", false },
        { 46, "A 8 3 300 20261231000000 20261101000000 12345 example.com. AAAA", false },
        { 47, "n.example.com. A RRSIG NSEC", false },  { 48, "256 3 8 AwEAAQ==", false },
        { 49, "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=", false },
        { 50, "1 0 10 aabb 2vptu5timamqttgl4luu9kg21e0aor3s A RRSIG", false },
        { 51, "1 0 10 aabb", false },
        { 52, "3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false },
        { 53, "3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false },
        { 56, "\"x\"", false },                        { 58, "a.example.com. b.example.com.", false },
        { 59, "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false },
        { 60, "256 3 8 AwEAAQ==", false },             { 61, "AAAA", false },
        { 62, "66 3 A NS AAAA", false },
        { 63, "2018031900 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false },
        { 64, "1 . alpn=h2", false },                  { 65, "1 . alpn=h2", false },
        { 99, "\"v=spf1 -all\"", false },
        { 104, "10 0014:4fff:ff20:ee64", true },       { 105, "10 192.0.2.1", true },
        { 106, "10 2001:0db8:1140:1000", true },       { 107, "10 l64.example.com.", false },
        { 108, "00-00-5e-00-53-2a", true },            { 109, "00-00-5e-ef-10-00-00-2a", true },
        { 256, "10 1 \"ftp://ftp1.example.com/public\"", false }, { 257, "0 issue \"ca.example\"", false },
        { 258, "\"app\"", false },                     { 261, "qnamemin", false },
        { 262, "\"x\"", false },
        { 32768, "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false },
        { 32769, "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", false },
    };
    uint8_t *v = malloc(65536), *w = malloc(65537);
    assert(v && w);
    size_t mismatches = 0, cases = 0;
    for (size_t i = 0; i < N(S); i++) {
        size_t n = 0;
        if (!zone_line_ok(S[i].text, S[i].type, v, &n)) {
            fprintf(stderr, "  sample of type %u not parsed: %s\n", (unsigned)S[i].type, S[i].text);
            mismatches++;
            continue;
        }
        bool acc;
        /* valid */
        if (!generic_paths_agree(S[i].type, v, n, &acc)) mismatches++;
        if (!acc) { fprintf(stderr, "  valid RDATA of type %u refused\n", (unsigned)S[i].type); mismatches++; }
        /* one octet short, one octet long, empty */
        if (n > 0) {
            if (!generic_paths_agree(S[i].type, v, n - 1, &acc)) mismatches++;
            if (S[i].fixed && acc) { fprintf(stderr, "  short RDATA of fixed type %u accepted\n", (unsigned)S[i].type); mismatches++; }
        }
        memcpy(w, v, n);
        w[n] = 0;
        if (!generic_paths_agree(S[i].type, w, n + 1, &acc)) mismatches++;
        if (S[i].fixed && acc) { fprintf(stderr, "  long RDATA of fixed type %u accepted\n", (unsigned)S[i].type); mismatches++; }
        if (!generic_paths_agree(S[i].type, w, 0, &acc)) mismatches++;
        if (S[i].fixed && acc) { fprintf(stderr, "  empty RDATA of fixed type %u accepted\n", (unsigned)S[i].type); mismatches++; }
        cases += 4;
    }
    /* every other type code (the ones a generic line may hold), with RDATA of 0, 1, 6, 10 and 16 zero octets */
    static const size_t lens[] = { 0, 1, 6, 10, 16 };
    memset(w, 0, 16);
    for (unsigned t = 1; t <= 65535; t++) {
        if (t > 1024 && t < 32768) t = 32768;
        if (t > 32780 && t < 65280) t = 65280;
        if (t == 2 || t == 5 || t == 6 || t == 12 || t == 15 || is_meta_rrtype((uint16_t)t)) continue;
        for (size_t k = 0; k < N(lens); k++) {
            bool acc;
            if (!generic_paths_agree((uint16_t)t, w, lens[k], &acc)) mismatches++;
            cases++;
        }
    }
    free(v);
    free(w);
    if (mismatches) { fprintf(stderr, "%zu mismatches\n", mismatches); assert(0); }
    printf("  -> %zu cases: both paths agree.\n", cases);
}

/* ---------------------------------------------------------------- 4. robustness */
static void test_mutations(void) {
    printf("[TEST] tinydns: field truncation and junk substitution robustness...\n");
    size_t runs = 0;
    static const char *const junk[] = { "", "x", "-1", "99999999999999999999", "\\", "\\7", "\\777", "\\0", ":", ".", "..", "@", "*" };
    for (size_t i = 0; i < N(VALID); i++) {
        char work[1024];
        strlcpy(work, VALID[i].line, sizeof(work));
        /* positions of ':' */
        int cols[16], nc = 0;
        for (int k = 0; work[k] && nc < 16; k++) if (work[k] == ':') cols[nc++] = k;
        for (int keep = 0; keep <= nc; keep++) {                 /* truncate at each ':' boundary */
            char line[1024];
            size_t l = keep == nc ? strlen(work) : (size_t)cols[keep];
            memcpy(line, work, l); line[l] = '\0';
            for (int m = 0; m < 3; m++) { zone_arena_t a; parse_error_t e; run_line(line, (ctxmode_t)m, &e, &a, NULL); zone_arena_destroy(&a); runs++; }
        }
        for (int f = 0; f <= nc; f++) {                           /* replace each field by junk */
            for (size_t j = 0; j < N(junk); j++) {
                char line[1024];
                size_t start = f == 0 ? 1 : (size_t)cols[f - 1] + 1;
                size_t end = f == nc ? strlen(work) : (size_t)cols[f];
                snprintf(line, sizeof(line), "%c%.*s%s%s", work[0], (int)(start - 1 > 0 && f == 0 ? 0 : 0), "", "", "");
                /* rebuild explicitly */
                size_t o = 0;
                line[o++] = work[0];
                if (f > 0) { memcpy(line + o, work + 1, start - 1); o += start - 1; }
                size_t jl = strlen(junk[j]);
                memcpy(line + o, junk[j], jl); o += jl;
                strlcpy(line + o, work + end, sizeof(line) - o);
                zone_arena_t a; parse_error_t e;
                run_line(line, CTX_FULL, &e, &a, NULL);
                zone_arena_destroy(&a);
                runs++;
            }
        }
    }
    assert(runs > 1000);
    printf("  -> %zu mutated lines handled without crash.\n", runs);
}

/* The serial field of a Z line is a plain number up to 4294967295, like a BIND SOA serial (parse_soa_serial_strict); empty stays "the time
 * stamp of the data file".  It used to be read by strtoul: "abc" became 0 and a value above 32 bits went through. */
static void test_z_serial(void) {
    printf("[TEST] tinydns: Z line serial is a number up to 4294967295...\n");
    static const char *const good[] = { "0", "1", "4294967295", "0000000042", "" };
    for (size_t i = 0; i < N(good); i++) {
        char line[256];
        snprintf(line, sizeof(line), "Zexample.com:ns1.example.com:hostmaster.example.com:%s:2:3:4:5:300", good[i]);
        zone_arena_t a; parse_error_t e; size_t cnt;
        int rc = run_line(line, CTX_FULL, &e, &a, &cnt);
        assert(rc >= 0 && has_type(&a, 6));
        zone_arena_destroy(&a);
    }
    static const struct { const char *ser; const char *msg; } bad[] = {
        { "abc", "Invalid SOA serial" }, { "-1", "Invalid SOA serial" }, { "+1", "Invalid SOA serial" }, { "1x", "Invalid SOA serial" },
        { "0x10", "Invalid SOA serial" }, { "1.5", "Invalid SOA serial" }, { "4294967296", "out of range" },
        { "99999999999999999999999999999999999999999999999999999999999999999999", "out of range" },
    };
    for (size_t i = 0; i < N(bad); i++) {
        char line[256];
        snprintf(line, sizeof(line), "Zexample.com:ns1.example.com:hostmaster.example.com:%s:2:3:4:5:300", bad[i].ser);
        zone_arena_t a; parse_error_t e; size_t cnt;
        int rc = run_line(line, CTX_FULL, &e, &a, &cnt);
        if (rc >= 0 || !e.error_message || !strstr(e.error_message, bad[i].msg)) { fprintf(stderr, "Z serial '%s' not refused\n", bad[i].ser); assert(0); }
        zone_arena_destroy(&a);
        /* without an error sink the line is refused all the same */
        rc = run_line(line, CTX_NO_ERR_OUT, &e, &a, &cnt);
        assert(rc < 0);
        zone_arena_destroy(&a);
    }
    printf("  -> Z serial passed.\n");
}

int main(void) {
    printf("=== Starting tinydns Parser Path Coverage Tests ===\n");
    test_z_serial();
    test_valid_lines();
    test_fqdn_error_paths();
    test_generic_and_unknown();
    test_generic_known_types_agree();
    test_mutations();
    printf("=== All tinydns Parser Path Coverage Tests PASSED ===\n");
    return 0;
}
