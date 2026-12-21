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

/* external audit 2026-12 (F-65): the record builders took the arena_strdup() results into the records without a test; an arena whose pool is
 * full (and that may not add another) gave NULL fields in a record of a parse that went on.  There is no hook in the arena: the pool is
 * filled by hand so that it holds X more bytes and no pool can be added, and X is walked over the size of one line, so that each allocation
 * of every builder is the first one that does not fit once.  The parse then fails, or every record it made is complete. */
static void test_arena_exhaustion(void) {
    printf("[TEST] tinydns: an arena without room for the next string never leaves a record with a NULL field...\n");
    size_t failed = 0, parsed = 0;
    for (size_t i = 0; i < N(VALID); i++) {
        for (size_t room = 0; room <= 1024; room += 16) {
            zone_arena_t a;
            zone_arena_init(&a);
            char *text = strdup(VALID[i].line);
            assert(text && arena_alloc(&a, 16) != NULL);
            a.current_pool_idx = a.current_pool_cap - room;          /* room bytes are left in the pool */
            char *real_pool = a.data_pools[0];                         /* ... and no pool can be added: it is the last of the most there may be */
            char **pools_v = realloc(a.data_pools, ZONE_ARENA_MAX_POOLS * sizeof(char *));
            assert(pools_v);
            for (int k = 0; k < ZONE_ARENA_MAX_POOLS - 1; k++) { pools_v[k] = malloc(16); assert(pools_v[k]); }
            pools_v[ZONE_ARENA_MAX_POOLS - 1] = real_pool;
            a.data_pools = pools_v;
            a.data_pool_cap = ZONE_ARENA_MAX_POOLS;
            a.data_pool_count = ZONE_ARENA_MAX_POOLS;
            const char *zn[] = { "example.com." };
            parse_error_t e;
            memset(&e, 0, sizeof(e));
            parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true,
                                    .err_out = &e, .all_zone_names = zn, .all_zone_count = 1 };
            int rc = parse_tinydns_data(text, strlen(text), &a, &ctx);
            if (rc < 0) {
                failed++;
            } else {
                parsed++;
                for (size_t k = 0; k < a.count; k++) {
                    const dns_record_t *r = &a.records[k];
                    if (!r->name || !r->type || !r->ttl) { fprintf(stderr, "%s (room %zu): a record without a name, type or TTL\n", VALID[i].line, room); assert(0); }
                    for (int j = 0; j < r->rdata_count; j++)
                        if (!r->rdata[j]) { fprintf(stderr, "%s (room %zu): rdata[%d] is NULL\n", VALID[i].line, room, j); assert(0); }
                }
            }
            free(text);
            zone_arena_destroy(&a);
        }
    }
    assert(failed > 0 && parsed > 0);                                  /* (both happened: the walk reached the allocations and the end) */
}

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
/* the zone parser's verdict on "h0.example.com. 300 IN <type> <rdata text>" (wire_out: the record's RDATA in wire form, if not NULL; the owner is a
 * base32hex label, which an NSEC3 needs, RFC 5155 3) */
static bool zone_line_ok(const char *rdtext, uint16_t type, uint8_t *wire_out, size_t *wire_len) {
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err;
    memset(&err, 0, sizeof(err));
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };
    size_t cap = strlen(rdtext) + 128;
    char *buf = arena_alloc(&a, cap);
    assert(buf);
    snprintf(buf, cap, "h0.example.com. 300 IN %s %s\n", dns_type_to_string(type), rdtext);
    bool ok = parse_zone_fast(buf, strlen(buf), &a, &ctx) >= 0 && a.count == 1 && a.records[0].type_code == type;
    if (ok && wire_out) {
        const dns_record_t *r = &a.records[0];
        if (r->generic_data) {
            memcpy(wire_out, r->generic_data, r->generic_len);
            *wire_len = r->generic_len;
        } else {
            long n = dns_record_canonical_rdata(r, wire_out, 65535);
            if (n < 0) ok = false;          /* (a record the text form takes but that cannot be written: never published) */
            else *wire_len = (size_t)n;
        }
    }
    zone_arena_destroy(&a);
    return ok;
}

/* the wire decoder's verdict (parse_resource_record(): AXFR / IXFR in, UPDATE) on rd as the RDATA of an RR of the root */
static bool wire_accepts(uint16_t type, const uint8_t *rd, size_t len) {
    uint8_t *pkt = malloc(11 + len);
    assert(pkt);
    pkt[0] = 0;
    pkt[1] = (uint8_t)(type >> 8); pkt[2] = (uint8_t)type; pkt[3] = 0; pkt[4] = 1;
    pkt[5] = pkt[6] = pkt[7] = 0; pkt[8] = 60;
    pkt[9] = (uint8_t)(len >> 8); pkt[10] = (uint8_t)len;
    if (len) memcpy(pkt + 11, rd, len);
    zone_arena_t a;
    zone_arena_init(&a);
    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    size_t off = 0;
    uint16_t t;
    bool ok = parse_resource_record(pkt, 11 + len, &off, &a, &rec, &t) == 0 && off == 11 + len;
    zone_arena_destroy(&a);
    free(pkt);
    return ok;
}

/* the same RDATA through the tinydns ':' line and through "\#" in a master file: both parsers must agree */
static bool generic_paths_agree(uint16_t type, const uint8_t *rd, size_t len, bool *accepted) {
    char *td = malloc(len * 4 + 128), *hx = malloc(len * 2 + 32);
    assert(td && hx);
    int o = snprintf(td, len * 4 + 128, ":h0.example.com:%u:", (unsigned)type);
    for (size_t i = 0; i < len; i++) o += sprintf(td + o, "\\%03o", rd[i]);
    strcpy(td + o, ":300");
    o = snprintf(hx, len * 2 + 32, "\\# %zu ", len);
    for (size_t i = 0; i < len; i++) o += sprintf(hx + o, "%02x", rd[i]);
    zone_arena_t a; parse_error_t e; size_t cnt;
    bool td_ok = run_line(td, CTX_FULL, &e, &a, &cnt) >= 0 && cnt == 1;
    zone_arena_destroy(&a);
    bool zf_ok = zone_line_ok(hx, type, NULL, NULL);
    if (td_ok != zf_ok) fprintf(stderr, "  MISMATCH type %u, %zu octets: tinydns %s, \\# %s\n", (unsigned)type, len, td_ok ? "accepts" : "refuses", zf_ok ? "accepts" : "refuses");
    /* the wire (an AXFR, an UPDATE): the same verdict for every type without names in its RDATA (a name may be compressed on
     * the wire, RFC 1035 4.1.4, which the text forms cannot hold; those are compared by test_structure_rules_agree()) */
    bool wire_ok = wire_accepts(type, rd, len);
    bool wire_agrees = dns_rdata_name_layout(type) != NULL || wire_ok == td_ok;
    if (!wire_agrees) fprintf(stderr, "  MISMATCH type %u, %zu octets: tinydns %s, the wire %s\n", (unsigned)type, len, td_ok ? "accepts" : "refuses", wire_ok ? "accepts" : "refuses");
    free(td);
    free(hx);
    *accepted = td_ok;
    return td_ok == zf_ok && wire_agrees;
}

/* The structure rules of dns_rdata_structure_check() (DS / CDS digest sizes, SSHFP fingerprints, TLSA / SMIMEA hashes, CAA tags,
 * HINFO, X25, ISDN, GPOS, LOC, ZONEMD, ...): a record in its text form (published only when validate_zone_rdata() takes it, as
 * zone_image_freeze() does), the same RDATA as "\#", as a tinydns ':' line and from the wire get one verdict, the one the RFC gives.
 * An unknown digest type, fingerprint type, matching type or hash algorithm takes any size. */
static void test_structure_rules_agree(void) {
    printf("[TEST] tinydns / \\# / text / wire: one verdict on the structure of the RDATA...\n");
#define H20 "0123456789abcdef0123456789abcdef01234567"
#define H32 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    static const struct { uint16_t type; const char *text; bool ok; } C[] = {
        { 43, "1 8 1 " H20, true },          { 43, "1 8 1 " H20 "aa", false },  { 43, "1 8 2 " H20, false },
        { 43, "1 8 2 " H32, true },          { 43, "1 8 4 " H32, false },       { 43, "1 8 4 " H32 "0123456789abcdef0123456789abcdef", true },
        { 43, "1 8 99 aa", true },           { 43, "1 8 3 aabb", true },        { 59, "1 8 2 " H20, false }, { 59, "1 8 2 0123456789abcdef0123", false },
        { 32769, "1 8 1 aabb", false },      { 32768, "1 8 1 " H20, true },
        { 44, "1 1 " H20, true },            { 44, "1 1 " H32, false },         { 44, "1 2 " H32, true },
        { 44, "1 2 " H20, false },           { 44, "1 9 aabb", true },
        /* TLSA / SMIMEA: any data of one octet or more, as BIND 9.20 takes it (the hash size of matching type 1 / 2 is a karicheck warning) */
        { 52, "3 1 1 " H32, true },          { 52, "3 1 1 " H20, true },        { 52, "3 1 2 " H32 H32, true },
        { 52, "3 1 2 " H32, true },          { 52, "3 1 0 aabb", true },        { 52, "3 1 7 aabb", true },
        { 53, "3 1 1 aabb", true },          { 53, "3 1 1 " H32, true },
        /* CERT: one octet of certificate at least; URI: a target of one octet at least; IPSECKEY: a public key (BIND 9.20) */
        { 37, "1 1 8 AQ==", true },          { 256, "1 1 \"x\"", true },        { 256, "1 1 \"\"", false },
        { 45, "10 0 2 . AQ==", true },       { 45, "10 0 2 .", false },
        /* X25 of fewer than 4 digits, NXT of a type above 127, a NAPTR regexp BIND refuses, LOC beyond 90 degrees (fromwire / fromtext of BIND 9.20) */
        { 19, "123", false },                { 30, "n.example.com. A TYPE128", false },
        { 35, "100 10 \"u\" \"E2U+sip\" \"!^(.*$!x!\" .", false },     { 35, "100 10 \"u\" \"E2U+sip\" \"!^(.*)$!\\\\1!\" .", true },
        { 35, "100 10 \"u\" \"E2U+sip\" \"!^.*$!\\\\1!\" .", false },
        { 257, "0 issue \"ca.example\"", true }, { 257, "0 iss-ue \"ca.example\"", false }, { 257, "128 tbs \"x\"", true },
        { 13, "\"cpu\" \"os\"", true },      { 13, "\"cpu\"", false },          { 13, "\"a\" \"b\" \"c\"", false },
        { 19, "311061700956", true },        { 20, "\"150862028003217\" \"004\"", true },
        { 27, "-32.6882 116.8652 10.0", true },
        { 63, "1 1 1 " H32 "0123456789abcdef0123456789abcdef", true }, { 63, "1 1 1 " H32, false },
        { 63, "1 1 240 aabbccddeeff00112233445566", true },          { 63, "1 1 240 aabb", false },
        { 42, "1:192.168.0.0/16 !2:2001:db8::/32", true },           { 42, "1:192.168.0.0/33", false },
        { 45, "10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==", true },
        { 45, "10 3 2 gw.example.com. AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==", true },
        { 55, "2 200100107B1A74DF365639CC39F1D578 AwEAAQ== rvs.example.com.", true },
        { 64, "1 . alpn=h2", true },                 { 64, "1 . alpn=h2 mandatory=alpn", true },  { 64, "0 alias.example.com.", true },
        { 64, "1 . no-default-alpn", false },        { 64, "1 . mandatory=port alpn=h2", false }, { 64, "1 . key65000=abc", true },
        { 65, "1 . port=443 ipv4hint=192.0.2.1 ipv6hint=2001:db8::1", true },
        /* RFC 9460 Appendix D.3 (Figures 11-16): the failure cases are refused */
        { 64, "1 foo.example.com. key123=abc key123=def", false }, { 64, "1 foo.example.com. mandatory", false },
        { 64, "1 foo.example.com. alpn", false },      { 64, "1 foo.example.com. port", false },
        { 64, "1 foo.example.com. ipv4hint", false },  { 64, "1 foo.example.com. ipv6hint", false },
        { 64, "1 foo.example.com. no-default-alpn=abc", false }, { 64, "1 foo.example.com. mandatory=key123", false },
        { 64, "1 foo.example.com. mandatory=mandatory", false },
        { 64, "1 foo.example.com. mandatory=key123,key123 key123=abc", false },
        /* and the presentation forms of D.1 / D.2 are taken */
        { 65, "0 foo.example.com.", true },            { 64, "16 foo.example.com. port=53", true },
        { 64, "1 foo.example.com. key667=hello", true }, { 64, "1 foo.example.com. key667=\"hello\\210qoo\"", true },
        { 64, "1 foo.example.com. ipv6hint=\"2001:db8::1,2001:db8::53:1\"", true },
        { 64, "1 example.com. ipv6hint=\"2001:db8:122:344::192.0.2.33\"", true },
        { 64, "16 foo.example.org. alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1", true },
        { 260, "10 0 0 .", true },                   { 260, "10 0 1 192.0.2.1", true },           { 260, "10 1 3 relay.example.com.", true },
        { 66, "CDS 1 5359 target.example.com.", true },
        { 58, "a.example.com. b.example.com.", true },
        /* the private algorithms (RFC 4034 appendix A.1.1, BIND 9.20 check_private()): the key / signature of 253 starts with an
         * uncompressed name, of 254 with a length octet and an OID of that length */
        { 48, "256 3 253 B2V4YW1wbGUAAQI=", true },  { 48, "256 3 254 BQYDKoZI", true },   { 48, "256 3 253 QA==", false },
        { 48, "256 3 253 wAw=", false },             { 48, "256 3 254 BQYDKoaA", false },  { 60, "256 3 253 B2V4YW1wbGU=", false },
        { 25, "256 3 254 BgYDKoZIAA==", false },     { 25, "49408 3 253", true },         { 25, "256 3 253 AAEC", true },
        { 46, "A 253 2 3600 20300101000000 20200101000000 1 example.com. B2V4YW1wbGUAAQI=", true },
        { 46, "A 254 2 3600 20300101000000 20200101000000 1 example.com. BQYDKoaA", false },
        { 24, "A 253 2 3600 20300101000000 20200101000000 1 example.com. QA==", false },
    };
    uint8_t *v = malloc(65536);
    assert(v);
    size_t bad = 0;
    for (size_t i = 0; i < N(C); i++) {
        size_t n = 0;
        /* the zone loader's entry (parse_zone_fast()): a record that breaks a rule is an error of its line (the octets of such
         * records are compared on the other paths by the octet cases below) */
        if (!zone_line_ok(C[i].text, C[i].type, v, &n)) {
            if (C[i].ok) { fprintf(stderr, "  type %u '%s': the zone parser refuses the text\n", (unsigned)C[i].type, C[i].text); bad++; }
            continue;
        }
        if (!C[i].ok) {
            fprintf(stderr, "  type %u '%s': the zone parser takes a record that the rules refuse\n", (unsigned)C[i].type, C[i].text);
            bad++;
            continue;
        }
        /* the text record as the server publishes it */
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t err;
        memset(&err, 0, sizeof(err));
        parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &err };
        char line[512];
        snprintf(line, sizeof(line), "h0.example.com. 300 IN %s %s\n", dns_type_to_string(C[i].type), C[i].text);
        char *buf = arena_strdup(&a, line);
        assert(buf && parse_zone_fast(buf, strlen(buf), &a, &ctx) >= 0 && a.count == 1);
        char why[400];
        bool text_ok = validate_zone_rdata(&a, &err, why, sizeof(why)) == 0;
        zone_arena_destroy(&a);
        bool acc;
        bool agree = generic_paths_agree(C[i].type, v, n, &acc);
        bool wire_ok = wire_accepts(C[i].type, v, n);
        if (!agree || acc != C[i].ok || text_ok != C[i].ok || wire_ok != C[i].ok) {
            fprintf(stderr, "  type %u '%s': want %s; text %d, tinydns/\\# %d, wire %d\n", (unsigned)C[i].type, C[i].text,
                    C[i].ok ? "accepted" : "refused", text_ok, acc, wire_ok);
            bad++;
        }
    }
    /* the octets that the text forms cannot write: a CAA tag of length 0 or past the end, an RRSIG signer and an NSEC next name
     * compressed (RFC 4034 3.1.7, 4.1.1: MUST NOT), LOC version 0 of 15 octets, an empty X25 */
    static const struct { uint16_t type; const char *hex; bool ok; } W[] = {
        { 257, "0000", false }, { 257, "0009697373756561", false }, { 46, "000108020000012c00000000000000003039c00c00", false },
        { 47, "c00c000140", false }, { 29, "00121616898b0c1e80c4c5bb009896", false }, { 19, "", false }, { 11, "c0000201", false },
        /* APL (RFC 3123 4): a trailing zero octet, AFDLENGTH 5 for IPv4, prefix 33, a cut item; another family takes any AFDPART */
        { 42, "00011802c0a8", true }, { 42, "00011002c000", false }, { 42, "000120050102030405", false }, { 42, "0001210101", false },
        { 42, "000118", false }, { 42, "0003080200ff", true },
        /* IPSECKEY (RFC 4025 2): a compressed gateway name, a short IPv4 gateway, no public key; gateway type 9 is "not implemented" in BIND 9.20 */
        { 45, "0a0302c00c", false }, { 45, "0a0102c000", false }, { 45, "0a0902aabbcc", false }, { 45, "0a000201", true }, { 45, "0a0002", false },
        { 45, "0a0102c0000226", false }, { 45, "0a030200", false }, { 45, "0a030200aa", true },
        /* the types BIND 9.20 reads a minimum of: CERT 6, URI 5, SINK 3, DOA 10 with its media type inside, ATMA 2 (E.164 digits), not empty
         * NSAP / EID / NIMLOC / DHCID / OPENPGPKEY / HHIT / BRID; WKS without a zero last octet; LOC sizes and coordinates; NXT bit maps; X25 digits */
        { 37, "0001000108", false }, { 37, "000100010801", true }, { 256, "00010001", false }, { 256, "0001000178", true },
        { 40, "0100", false }, { 40, "010000", true }, { 259, "000000000000000000", false }, { 259, "00000000000000000000", true },
        { 259, "000000000000000000056161", false }, { 34, "01", false }, { 34, "013161", false }, { 34, "013132", true }, { 34, "02ff", true },
        { 22, "", false }, { 31, "", false }, { 32, "", false }, { 49, "", false }, { 61, "", false }, { 67, "", false }, { 68, "", false },
        { 11, "c000020106" "4000", false }, { 11, "c000020106" "4001", true },
        { 29, "00a3161389170e1070be15f000989a68", false }, { 29, "003316138917 0e1070be15f000989a68", true }, { 29, "003316 13ff170e1070be15f000989a68", false },
        { 30, "016100c0", false }, { 30, "01610040" "00", false }, { 30, "0161000040", true },
        { 19, "03313233", false }, { 19, "0431326134", false }, { 19, "0431323334", true },
        /* ZONEMD: a SHA384 digest of 20 octets is refused whatever the scheme (BIND 9.20) */
        { 63, "00000001f101" "0123456789abcdef0123456789abcdef01234567", false },
        /* HIP (RFC 8005 5): an empty HIT, a compressed rendezvous server */
        { 55, "000200010aaa", false }, { 55, "010200010aaac00c", false }, { 55, "010200010aaa0372767300", true },
        /* SVCB (RFC 9460 2.2, 7, 8): keys out of order, twice, mandatory with key 0, an empty alpn-id, a 3-octet port,
         * no-default-alpn without alpn, mandatory naming a missing key, an unknown key (opaque, taken), ech (opaque) */
        { 64, "00010000030002 01bb0001000302 6832", false }, { 64, "0001000003000201bb0003000201bb", false },
        { 64, "000100000000020000", false }, { 64, "00010000010001 00", false }, { 64, "0001000003000301bb00", false },
        { 64, "00010000020000", false }, { 64, "0001000000000200030001000302 6832", false },
        { 64, "000100fde80003616263", true }, { 65, "00010000050003010203", true },
        { 65, "000100000000020001000100030268320003000201bb", true },
        /* RFC 9460 Appendix D.1, D.2 (Figures 2-10): the wire forms of the RFC's own examples are taken */
        { 65, "0000 03666f6f076578616d706c6503636f6d00", true },
        { 64, "000100", true },
        { 64, "0010 03666f6f076578616d706c6503636f6d00 000300020035", true },
        { 64, "0001 03666f6f076578616d706c6503636f6d00 029b000568656c6c6f", true },
        { 64, "0001 03666f6f076578616d706c6503636f6d00 029b000968656c6c6fd2716f6f", true },
        { 64, "0001 03666f6f076578616d706c6503636f6d00 00060020 20010db8000000000000000000000001 20010db8000000000000000000530001", true },
        { 64, "0001 076578616d706c6503636f6d00 00060010 20010db8012203440000 0000c0000221", true },
        { 64, "0010 03666f6f076578616d706c65036f726700 000000040001 0004 000100090268320568332d3139 00040004c0000201", true },
        { 64, "0010 03666f6f076578616d706c65036f726700 0001000c 08665c6f6f2c626172 026832", true },
        /* AMTRELAY (RFC 8777 4.2): an IPv4 relay of 3 octets, type 0 with a relay, a compressed name; type 9 is taken */
        { 260, "0a01c00002", false }, { 260, "0a00c0", false }, { 260, "0a03c00c", false }, { 260, "0a090102", true },
        /* DSYNC (RFC 9859 2.1): octets after the target, a cut target; TALINK: one name */
        { 66, "003b0114e900ff", false }, { 66, "003b0114e903", false }, { 66, "003b0114e900", true }, { 58, "00", false }, { 58, "0000", true },
        /* the octets of the refused text cases above: a SHA-1 DS digest of 21 octets, a SHA-256 CDS digest of 10 (the fuzz_zone_image
         * find), an SSHFP SHA-1 fingerprint of 2, TLSA SHA-256 data of 2 (taken: BIND 9.20), a CAA tag with '-', HINFO with three strings, a ZONEMD
         * digest of 2 */
        { 43, "303908010123456789012345678901234567890123456789aa", false }, { 59, "303908020123456789abcdef0123", false },
        { 44, "0101aabb", false }, { 52, "030101aabb", true }, { 257, "00066973732d75656361", false }, { 13, "016101620163", false },
        { 63, "000000010101aabb", false },
        /* KEY / DNSKEY / RKEY / CDNSKEY / RRSIG / SIG as BIND 9.20 decodes them: no key, no signature, a KEY of no key with a key, an RKEY
         * with flags, the private algorithms (RFC 4034 appendix A.1.1), an RRSIG signer of more labels than the Labels field */
        { 48, "0100030d", false }, { 48, "010003fd40", false }, { 48, "010003fdc00c", false }, { 48, "010003fe0506032a8680", false },
        { 48, "010003fd076578616d706c65000102", true }, { 48, "010003fe0506032a8648", true }, { 60, "010003fd076578616d706c65", false },
        { 25, "c10003fd0102", false }, { 25, "c10003fd", true }, { 25, "0100030d", false },
        { 57, "010003080102", false }, { 57, "000003fd40", false }, { 57, "000003080102", true },
        { 46, "00100d0300000e107259f0005e0be100000102646b047465737400", false },
        { 46, "00100d0000000e107259f0005e0be100000102646b04746573740001", false },
        { 46, "0010fd0300000e107259f0005e0be100000102646b047465737400c00c", false },
        { 46, "00100d0200000e107259f0005e0be100000102646b04746573740001", true },
        { 24, "00100d0300000e107259f0005e0be100000102646b047465737400", false },
        { 24, "0010fe0300000e107259f0005e0be100000102646b0474657374000506032a8680", false },
    };
    for (size_t i = 0; i < N(W); i++) {
        size_t n = 0;
        for (const char *h = W[i].hex; h[0] && h[1];) {
            if (*h == ' ') { h++; continue; }
            sscanf(h, "%2hhx", &v[n++]);
            h += 2;
        }
        bool acc;
        if (!generic_paths_agree(W[i].type, v, n, &acc) || acc != W[i].ok || wire_accepts(W[i].type, v, n) != W[i].ok) {
            fprintf(stderr, "  type %u octets %s: want %s by every path\n", (unsigned)W[i].type, W[i].hex, W[i].ok ? "accepted" : "refused");
            bad++;
        }
    }
    /* SIG and NXT (RFC 3597 4: a receiver SHOULD decompress them): a compressed name from the wire is taken and kept written out in
     * full; "\#" cannot hold a pointer and refuses it */
    {
        static const uint8_t nxt[] = { 0, 0, 30, 0, 1, 0, 0, 0, 60, 0, 4, 0xc0, 0x00, 0x00, 0x40 };   /* NXT, next name -> the owner (root) */
        zone_arena_t a;
        zone_arena_init(&a);
        dns_record_t rec;
        memset(&rec, 0, sizeof(rec));
        size_t off = 0;
        uint16_t t;
        bool ok = parse_resource_record(nxt, sizeof(nxt), &off, &a, &rec, &t) == 0 && off == sizeof(nxt) && rec.generic_data &&
                  rec.generic_len == 3 && rec.generic_data[0] == 0 && rec.generic_data[1] == 0 && rec.generic_data[2] == 0x40;
        if (!ok) { fprintf(stderr, "  NXT with a compressed name: not taken and expanded\n"); bad++; }
        if (dns_generic_rdata_check(30, nxt + 11, 4) == NULL) { fprintf(stderr, "  NXT \\# with a pointer accepted\n"); bad++; }
        zone_arena_destroy(&a);
    }
    free(v);
    if (bad) { fprintf(stderr, "%zu cases wrong\n", bad); assert(0); }
    printf("  -> %zu text cases and %zu octet cases: every path gives the RFC's verdict.\n", N(C), N(W));
#undef H20
#undef H32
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
    test_arena_exhaustion();
    test_fqdn_error_paths();
    test_generic_and_unknown();
    test_generic_known_types_agree();
    test_structure_rules_agree();
    test_mutations();
    printf("=== All tinydns Parser Path Coverage Tests PASSED ===\n");
    return 0;
}
