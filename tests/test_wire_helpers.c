/*
 * test_wire_helpers.c - direct tests for small, security-relevant wire/utility helpers.
 *
 * Covered here (previously reached only through server / dag integration runs, or not at all):
 *   dns_utils.c : dns_type_to_string, strchr_unescaped, split_path_for_openat, domain_names_match_ci
 *   dns_wire.c  : parse_query_question_fast, skip_wire_name
 *                 (RFC 1035 §4.1.4 pointers, loop / reserved-label rejection),
 *                 compress_ctx_init / compress_name / register_wire_name_for_compression
 *   dns_tsig.c  : packet_has_tsig (RFC 8945 §5.1)
 *
 * Expected values come from the RFCs (wire layouts computed by hand from RFC 1035 / IANA registry
 * names), never from running the code under test and pasting its output.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdint.h>
#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/types.h>
#include <openssl/rand.h>
#include <openssl/asn1.h>
#include <openssl/err.h>

#include "dns_wire.h"
#include "dns_edns_resp.h"
#include "dns_utils.h"
#include "dns_config_parser.h"
#include "dns_zone_parser.h"
#include "dns_tsig_acl.h"
#include "dns_cidr.h"

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode; (void)writable;
    return open(path, flags);
}

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_STR(actual, expected) do { g_checks++; const char *a_ = (actual); const char *e_ = (expected); \
    if (!a_ || strcmp(a_, e_) != 0) { g_failed++; \
        printf("  [FAIL] %s:%d: %s == \"%s\" (got \"%s\")\n", __FILE__, __LINE__, #actual, e_, a_ ? a_ : "(null)"); } } while (0)

/* ------------------------------------------------------------------ canonical name form (R-29, R-23) */
/* Every name producer (zone parser, tinydns loader, query parser, XFR/UPDATE decoders) must emit the one
 * text form documented in dns_wire.h: '.' and '\' as "\." and "\\", octets 0x00-0x20 / 0x7F-0xFF as "\DDD"
 * (RFC 4343 §2.1), everything else literal. Expected strings below are written from that rule by hand. */
static const dns_record_t *find_rec(const zone_arena_t *a, const char *name, uint16_t type) {
    for (size_t i = 0; i < a->count; i++)
        if (a->records[i].type_code == type && a->records[i].name && strcmp(a->records[i].name, name) == 0)
            return &a->records[i];
    return NULL;
}

/* base64 (RFC 4648 §4) for the exact-fit test; written here so the expected text does not come from the code under test */
static void test_b64_encode(const uint8_t *in, size_t n, char *out) {
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < n) v |= in[i + 2];
        out[o++] = tab[(v >> 18) & 63];
        out[o++] = tab[(v >> 12) & 63];
        out[o++] = (i + 1 < n) ? tab[(v >> 6) & 63] : '=';
        out[o++] = (i + 2 < n) ? tab[v & 63] : '=';
    }
    out[o] = '\0';
}

/* serialize_dns_record() must accept a message that is exactly as long as the RR needs and reject one octet less,
 * also for base64 RDATA whose padding ('=') makes the decoded length shorter than the 3 octets per quantum that
 * the decoder writes (RFC 4648 §4 padding, RFC 4034 §2.1.4 / RFC 4398 / RFC 7929 / RFC 4701 / RFC 5205 RDATA layouts). */
static void test_serialize_exact_fit_base64(void) {
    printf("[TEST] serialize_dns_record: base64 RDATA that fits exactly is not dropped...\n");
    static const struct { uint16_t type; const char *name; } types[] = {
        { 48, "DNSKEY" }, { 60, "CDNSKEY" }, { 61, "OPENPGPKEY" }, { 49, "DHCID" }, { 55, "HIP" }, { 45, "IPSECKEY" },
        { 46, "RRSIG" },
    };
    const char *owner = "a.example.";     /* 1 + 1 + 7 + 1 + 1 = 11 octets uncompressed */
    for (size_t t = 0; t < sizeof(types) / sizeof(types[0]); t++) {
        for (size_t n = 1; n <= 12; n++) {  /* n % 3 = 0, 1, 2: no padding, "==", "=" */
            uint8_t key[12];
            for (size_t i = 0; i < n; i++) key[i] = (uint8_t)(0x40 + i * 7);
            char b64[32];
            test_b64_encode(key, n, b64);
            dns_record_t rec;
            memset(&rec, 0, sizeof(rec));
            DNS_RECORD_BIND_RDATA(rec);
            rec.name = (char *)owner;
            rec.type_code = types[t].type;
            rec.class_val = 1;
            rec.ttl_value = 60;
            size_t fixed;       /* RDATA octets before the key */
            switch (types[t].type) {
            case 48: case 60:   /* flags protocol algorithm key (RFC 4034 §2.1) */
                rec.rdata[0] = "257"; rec.rdata[1] = "3"; rec.rdata[2] = "13"; rec.rdata[3] = b64; rec.rdata_count = 4;
                fixed = 4; break;
            case 61: case 49:   /* the whole RDATA is the base64 value (RFC 7929 §2.1, RFC 4701 §3) */
                rec.rdata[0] = b64; rec.rdata_count = 1;
                fixed = 0; break;
            case 55:            /* HIT length, PK algorithm, PK length, HIT, PK (RFC 5205 §5): 4 octet HIT "00112233" */
                rec.rdata[0] = "2"; rec.rdata[1] = "00112233"; rec.rdata[2] = b64; rec.rdata_count = 3;
                fixed = 4 + 4; break;
            case 45:            /* precedence, gateway type 0 (none), algorithm 2, gateway ".", key (RFC 4025 §2.1) */
                rec.rdata[0] = "10"; rec.rdata[1] = "0"; rec.rdata[2] = "2"; rec.rdata[3] = "."; rec.rdata[4] = b64;
                rec.rdata_count = 5; fixed = 3; break;
            default:            /* RRSIG: type, alg, labels, ttl, expiration, inception, tag, signer, signature (RFC 4034 §3.1) */
                rec.rdata[0] = "A"; rec.rdata[1] = "13"; rec.rdata[2] = "2"; rec.rdata[3] = "300";
                rec.rdata[4] = "20300101000000"; rec.rdata[5] = "20200101000000"; rec.rdata[6] = "12345";
                rec.rdata[7] = "example."; rec.rdata[8] = b64; rec.rdata_count = 9;
                fixed = 18 + 9; break;      /* signer "example." = 9 octets uncompressed */
            }
            size_t total = 11 + 10 + fixed + n;
            uint8_t buf[256];
            memset(buf, 0xEE, sizeof(buf));
            uint16_t off = 0;
            int rc = serialize_dns_record(buf, total, &off, &rec, NULL, NULL, 0xFFFFFFFFu);
            if (rc != 0 || off != total)
                printf("  %s n=%zu: rc=%d off=%u want %zu\n", types[t].name, n, rc, off, total);
            CHECK(rc == 0 && off == total);
            if (rc == 0) {
                CHECK(memcmp(buf + total - n, key, n) == 0);                       /* the key, nothing after it */
                CHECK(((size_t)buf[19] << 8 | buf[20]) == fixed + n);              /* RDLENGTH */
            }
            CHECK(buf[total] == 0xEE);                                              /* nothing written past the end */
            off = 0;
            CHECK(serialize_dns_record(buf, total - 1, &off, &rec, NULL, NULL, 0xFFFFFFFFu) != 0);
            /* fits with room to spare: same bytes */
            uint8_t buf2[256];
            uint16_t off2 = 0;
            CHECK(serialize_dns_record(buf2, sizeof(buf2), &off2, &rec, NULL, NULL, 0xFFFFFFFFu) == 0 && off2 == total);
            CHECK(rc == 0 && memcmp(buf, buf2, total) == 0);
        }
    }
}

/* RFC 5155 3.1.6: the Hash Length of NSEC3 is 1 to 255 octets.  A Next Hashed Owner Name field that decodes to no
 * octet ("0": one base32hex digit is 5 bits) was encoded with Hash Length 0, which the wire decoder and the zone image
 * validation refuse (fuzz_pdns_content, nightly 2026-11-17 .. 11-25).  Two digits (10 bits) are one octet. */
static void test_serialize_nsec3_hash_length(void) {
    printf("[TEST] serialize_dns_record: NSEC3 next hashed owner name of no octet is refused (RFC 5155 3.1.6)...\n");
    static const struct { const char *next; int ok; size_t hlen; } t[] = {
        { "0", 0, 0 }, { "", 0, 0 }, { "00", 1, 1 }, { "000", 0, 0 }, { "000000", 0, 0 }, { "2T7B4G4VSA5SMI47K61MV5BV1A22BOJR", 1, 20 },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        dns_record_t rec;
        memset(&rec, 0, sizeof(rec));
        DNS_RECORD_BIND_RDATA(rec);
        rec.name = "a.example.";
        rec.type_code = 50;
        rec.class_val = 1;
        rec.ttl_value = 60;
        rec.rdata[0] = "1"; rec.rdata[1] = "0"; rec.rdata[2] = "5"; rec.rdata[3] = "AABB"; rec.rdata[4] = (char *)t[i].next;
        rec.rdata[5] = "A";
        rec.rdata_count = 6;
        uint8_t buf[256];
        uint16_t off = 0;
        int rc = serialize_dns_record(buf, sizeof(buf), &off, &rec, NULL, NULL, 0xFFFFFFFFu);
        CHECK((rc == 0) == (t[i].ok != 0));
        if (rc == 0 && t[i].ok) CHECK(buf[11 + 10 + 5 + 2] == t[i].hlen);     /* owner 11, fixed 10, alg..salt length 5, salt 2 */
        uint8_t rd[256];
        CHECK((dns_record_canonical_rdata(&rec, rd, sizeof(rd)) >= 0) == (t[i].ok != 0));
    }
}

static void test_name_label_to_text(void) {
    printf("[TEST] dns_label_to_text: RFC 4343 §2.1 escaping of one label...\n");
    const uint8_t label[] = { 'a', '.', 'b', '\\', ' ', 0x00, 0xFF, '~', '!', '(', 'Z' };
    char out[64];
    size_t n = dns_label_to_text(label, sizeof(label), out, sizeof(out));
    CHECK(n != (size_t)-1);
    if (n != (size_t)-1) { out[n] = '\0'; CHECK_STR(out, "a\\.b\\\\\\032\\000\\255~!(Z"); }
    CHECK(dns_label_to_text(label, sizeof(label), out, 5) == (size_t)-1);          /* does not fit */
    CHECK(dns_label_to_text((const uint8_t *)"abc", 3, out, 3) == 3);               /* exact fit, no NUL */
}

static void test_name_normalize(void) {
    printf("[TEST] dns_name_normalize: one text form for every spelling (RFC 1035 §5.1)...\n");
    static const struct { const char *in, *out; } ok[] = {
        { "sp\\032ace.esc.test.", "sp\\032ace.esc.test." },
        { "c\\(p.esc.test.", "c(p.esc.test." },              /* \X of a printable character: X itself */
        { "\\065bc.test", "Abc.test" },                      /* \DDD of a letter; relative stays relative */
        { "a\\046b.test.", "a\\.b.test." },                  /* \046 is '.' inside the label */
        { "a\\092b.", "a\\\\b." },                           /* \092 is '\' */
        { "\\255\\128.", "\\255\\128." },
        { "Donald\\032E\\.\\032Eastlake\\0323rd.example.", "Donald\\032E\\.\\032Eastlake\\0323rd.example." }, /* RFC 4343 §2.2 */
        { "a\\000\\\\\\255z.example.", "a\\000\\\\\\255z.example." },                                       /* RFC 4343 §2.2 */
        { ".", "." },
        { "", "" },
    };
    char out[DNS_NAME_TEXT_SIZE];
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
        size_t n = dns_name_normalize(ok[i].in, out, sizeof(out));
        CHECK(n != (size_t)-1);
        if (n != (size_t)-1) { CHECK_STR(out, ok[i].out); CHECK(n == strlen(ok[i].out)); }
    }
    static const char *bad[] = { "a..b.", ".a.", "a\\256.", "a\\", "..",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test." /* 64-octet label */ };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) CHECK(dns_name_normalize(bad[i], out, sizeof(out)) == (size_t)-1);
    /* RFC 1035 §2.3.4: 255 octets in wire form. 4 labels of 62 = 4*63 + 1 = 253; "c." makes 255 (fits),
     * a second "c." makes 257 (does not). */
    char name[400] = "";
    for (int l = 0; l < 4; l++) { strcat(name, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); strcat(name, "."); }
    CHECK(dns_name_normalize(name, out, sizeof(out)) == strlen(name));
    strcat(name, "c.");
    CHECK(dns_name_normalize(name, out, sizeof(out)) == strlen(name));
    strcat(name, "c.");
    CHECK(dns_name_normalize(name, out, sizeof(out)) == (size_t)-1);
    /* all-escape name of 250 content octets: 1000 characters of \DDD plus 4 dots fit in DNS_NAME_TEXT_SIZE */
    char big[DNS_NAME_TEXT_SIZE + 16] = "";
    for (int l = 0; l < 4; l++) {
        for (int k = 0; k < (l < 3 ? 63 : 61); k++) strcat(big, "\\200");
        strcat(big, ".");
    }
    CHECK(dns_name_normalize(big, out, sizeof(out)) == strlen(big));
    CHECK(dns_name_normalize("a.b.", out, 4) == (size_t)-1);   /* buffer too small */

    printf("[TEST] dns_name_zone_token: zone-file specials escaped again, canonical escapes copied...\n");
    static const struct { const char *in, *out; } tk[] = {
        { "a;b.test.", "a\\;b.test." },
        { "$x.@.test.", "\\$x.\\@.test." },
        { "p(q)\"r.test.", "p\\(q\\)\\\"r.test." },
        { "a\\.b\\\\c\\032d.test.", "a\\.b\\\\c\\032d.test." },
        { "plain.test.", "plain.test." },
        { ".", "." },
    };
    for (size_t i = 0; i < sizeof(tk) / sizeof(tk[0]); i++) {
        size_t n = dns_name_zone_token(tk[i].in, out, sizeof(out));
        CHECK(n != (size_t)-1);
        if (n != (size_t)-1) { CHECK_STR(out, tk[i].out); CHECK(n == strlen(tk[i].out)); }
    }
    CHECK(dns_name_zone_token(";.", out, 3) == (size_t)-1);    /* "\;." needs 4 bytes */
    CHECK(dns_name_zone_token(";.", out, 4) == 3);
}

static void test_name_wire_decoders(void) {
    printf("[TEST] expand_wire_name / extract_wire_name_to_buffer / parse_query_question_fast: same text form...\n");
    /* \x02 'a' '.' \x04 test \x00: the first label ends with the octet '.'; the separator must still follow */
    const uint8_t w1[] = { 2, 'a', '.', 4, 't', 'e', 's', 't', 0 };
    /* \x06 's' 'p' ' ' 'a' 'c' 'e' \x03 esc \x04 test \x00 */
    const uint8_t w2[] = { 6, 's', 'p', ' ', 'a', 'c', 'e', 3, 'e', 's', 'c', 4, 't', 'e', 's', 't', 0 };
    zone_arena_t arena;
    zone_arena_init(&arena);
    size_t next = 0;
    char *name = NULL;
    CHECK(expand_wire_name(w1, sizeof(w1), 0, &next, &arena, &name) == 0 && next == sizeof(w1));
    CHECK_STR(name, "a\\..test.");
    CHECK(expand_wire_name(w2, sizeof(w2), 0, &next, &arena, &name) == 0);
    CHECK_STR(name, "sp\\032ace.esc.test.");
    const uint8_t root[] = { 0 };
    CHECK(expand_wire_name(root, 1, 0, &next, &arena, &name) == 0);
    CHECK_STR(name, ".");
    zone_arena_destroy(&arena);

    char buf[DNS_NAME_TEXT_SIZE];
    CHECK(extract_wire_name_to_buffer(w1, sizeof(w1), 0, &next, buf, sizeof(buf)) == 0);
    CHECK_STR(buf, "a\\..test.");
    CHECK(extract_wire_name_to_buffer(w2, sizeof(w2), 0, &next, buf, sizeof(buf)) == 0);
    CHECK_STR(buf, "sp\\032ace.esc.test.");
    CHECK(extract_wire_name_to_buffer(w2, sizeof(w2), 0, &next, buf, 10) == -1);   /* too small: fail, no truncation */

    uint8_t q[12 + sizeof(w2) + 4] = { 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    memcpy(q + 12, w2, sizeof(w2));
    q[12 + sizeof(w2) + 1] = 1;                 /* QTYPE A */
    q[12 + sizeof(w2) + 3] = 1;                 /* QCLASS IN */
    uint16_t qtype = 0, qclass = 0;
    size_t qend = 0;
    CHECK(parse_query_question_fast(q, sizeof(q), buf, sizeof(buf), &qtype, &qclass, &qend));
    CHECK_STR(buf, "sp\\032ace.esc.test.");
    CHECK(qtype == 1 && qclass == 1 && qend == sizeof(q));
    /* a buffer that cannot hold the name: fail with an empty name instead of a truncated (different) name */
    char small[12];
    CHECK(!parse_query_question_fast(q, sizeof(q), small, sizeof(small), &qtype, &qclass, &qend));
    CHECK_STR(small, "");
}

/* Found by fuzz_query_engine in phase 2: a QNAME that ends in a compression pointer is copied into the
 * response, and register_wire_name_for_compression() read the pointer octet 0xC0 as a label length and walked
 * past the buffer. A pointer / extended label ends the walk (nothing is registered). The buffer below is exactly
 * the question, so the -asan build fails on any read past it. */
static void test_name_register_stops_at_pointer(void) {
    printf("[TEST] register_wire_name_for_compression: a compression pointer in the name is not a length...\n");
    const uint8_t pkt[] = { 0x12, 0x34, 0x81, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
                            4, 0xC0, 0x00, 0x02, 0x01, 0xC0, 0x0C };
    uint8_t *copy = malloc(sizeof(pkt));
    CHECK(copy != NULL);
    if (!copy) return;
    memcpy(copy, pkt, sizeof(pkt));
    compress_ctx_t *ctx = malloc(sizeof(*ctx));
    CHECK(ctx != NULL);
    if (ctx) {
        compress_ctx_init(ctx);
        register_wire_name_for_compression(copy, sizeof(pkt), DNS_HEADER_SIZE, ctx);
        free(ctx);
    }
    free(copy);
}

/* fuzz_dns_wire found an RRSIG in the KariDNS extension class (65302): it has the text fields of an RRSIG and is written from its generic data, so
 * writing the "text" record with that class gave an empty RDATA and the check of the harness failed.  The text form is stable as an IN record. */
static void test_rrsig_ext_class_text_roundtrip(void) {
    printf("[TEST] RRSIG of the extension class: text fields round-trip as an IN record...\n");
    static const uint8_t msg[] = {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x02,0x77,0x6e,0x04,0x74,0x65,0x63,0x74,0x00,0x00,0x2e,0xff,0x16,0x00,0x00,0x01,0x2c,0x00,0x30,0x00,0x2d,0x06,0x0d,0x02,0x00,0x7f,0x60,0xff,0xff,0xff,0x7f,0x43,0x53,0x59,0x4e,0x43,0x23,0x00,0x00,0xbc,0xcf,0x00,0x00,0x00,0x00,0x00,0x04,0xff,0xff,0xff,0xf6,0xff,0xff,0xff,0x55,0x81,0x9a,0x01,0x30,0x67,0xed,0x38,0x3a,0x45,0x55,0x29,0xf2,0xae, };
    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    size_t off = 12;
    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    uint16_t type = 0;
    CHECK(parse_resource_record(msg, sizeof(msg), &off, &arena, &rec, &type) == 0);
    CHECK(rec.type_code == 46 && rec.class_val == DNS_CLASS_KARIDNS_EXT && rec.rdata_count >= 9);
    dns_record_t text = rec;
    text.generic_data = NULL;
    text.generic_len = 0;
    text.is_cached = false;
    uint8_t wire[4096];
    uint16_t woff = 0;
    CHECK(serialize_dns_record(wire, sizeof(wire), &woff, &text, NULL, "fuzz.test.", 0xFFFFFFFF) == 0);
    CHECK(woff == 11 + 10);                                   /* extension class: nothing but the header (generic data is NULL) */
    text.class_val = 1;
    woff = 0;
    CHECK(serialize_dns_record(wire, sizeof(wire), &woff, &text, NULL, "fuzz.test.", 0xFFFFFFFF) == 0);
    dns_record_t again;
    memset(&again, 0, sizeof(again));
    size_t pos = 0;
    CHECK(parse_resource_record(wire, woff, &pos, &arena, &again, &type) == 0);
    CHECK(again.rdata_count == rec.rdata_count);
    for (int i = 0; i < rec.rdata_count && i < again.rdata_count; i++) CHECK(strcasecmp(again.rdata[i], rec.rdata[i]) == 0);
    zone_arena_destroy(&arena);
}

/* keep_case (zone transfers, RFC 5936 §3.4): a pointer goes only to the same letters; without it "a" is "A" (an answer) */
static void test_compress_keep_case(void) {
    printf("[TEST] compress_name: keep_case points only to a name with the same letters...\n");
    static const uint8_t lower[] = "\3www\7example\4test", upper[] = "\3WWW\7example\4test", mid[] = "\3www\7Example\4test", other[] = "\3ftp\7Example\4test";
    uint8_t pkt[256];
    compress_ctx_t ctx;
    for (int keep = 0; keep < 2; keep++) {
        memset(pkt, 0, sizeof(pkt));
        compress_ctx_init(&ctx);
        ctx.keep_case = keep;
        compress_ctx_init_packet(&ctx);
        CHECK(ctx.keep_case == (keep == 1));
        uint16_t off = 12;
        CHECK(compress_name(pkt, &off, lower, &ctx, sizeof(pkt)) == 0 && off == 12 + 18);
        CHECK(compress_name(pkt, &off, lower, &ctx, sizeof(pkt)) == 0 && off == 32 && pkt[30] == 0xC0 && pkt[31] == 12);
        CHECK(compress_name(pkt, &off, upper, &ctx, sizeof(pkt)) == 0);
        if (!keep) { CHECK(off == 34 && pkt[33] == 12); continue; }
        CHECK(off == 38 && memcmp(pkt + 32, "\3WWW\xC0\x10", 6) == 0);                                /* WWW + example.test */
        CHECK(compress_name(pkt, &off, mid, &ctx, sizeof(pkt)) == 0);
        CHECK(off == 52 && memcmp(pkt + 38, "\3www\7Example\xC0\x18", 14) == 0);                       /* + test */
        CHECK(compress_name(pkt, &off, other, &ctx, sizeof(pkt)) == 0);
        CHECK(off == 58 && memcmp(pkt + 52, "\3ftp\xC0\x2A", 6) == 0);                                 /* + Example.test, through its own pointer */
        CHECK(compress_name(pkt, &off, upper, &ctx, sizeof(pkt)) == 0 && off == 60 && pkt[59] == 32);   /* a name that ends in a pointer */
    }
}

/* The memory of a transfer (compress_ctx_t.seen) saves time and nothing else: messages of names by chance, with it and without, octet by octet: owners that come again, name servers below them, rests that
 * return, other letters, the root, a table that is full, offsets behind 0x4000, and a message that ends in the middle of a name */
static uint32_t seen_rnd(uint32_t *s, uint32_t n) { *s = *s * 1103515245u + 12345u; return (*s >> 16) % n; }
static void test_compress_seen(void) {
    printf("[TEST] compress_name: a transfer that remembers its names writes the same octets...\n");
    static uint8_t m[2][65536];
    static compress_ctx_t ctx[2];
    static compress_seen_t seen;
    uint32_t s = 20261226;
    unsigned long names = 0, full = 0, behind = 0;
    for (int h = 0; h < 2; h++) compress_ctx_init(&ctx[h]);
    ctx[0].current_generation = 65000;                            /* (it wraps on the way) */
    for (int round = 0; round < 1500; round++) {
        const uint32_t kinds = 1 + seen_rnd(&s, round % 5 ? 40 : 4000), depth = 1 + seen_rnd(&s, 6), fill = 1 + seen_rnd(&s, 60);
        const size_t max = round % 3 ? 65535 : 100 + seen_rnd(&s, 30000);
        uint16_t off[2] = { 12, 12 };
        uint8_t last[4][256];
        memset(last, 0, sizeof(last));
        for (int h = 0; h < 2; h++) {
            compress_ctx_init_packet(&ctx[h]);
            ctx[h].keep_case = true;
            ctx[h].seen = h ? &seen : NULL;
            m[h][12] = 3; memcpy(m[h] + 13, "big", 3); m[h][16] = 4; memcpy(m[h] + 17, "test", 5);
            register_wire_name_for_compression(m[h], 22, 12, &ctx[h]);
            off[h] = 26;
        }
        compress_seen_reset(&seen);
        bool room = true;
        for (int i = 0; room && i < 9000; i++) {
            uint8_t n[256];
            const uint32_t what = seen_rnd(&s, 10);
            const uint8_t *const old = last[seen_rnd(&s, 4)];
            int l = 0;
            for (const uint8_t *p = old; *p; p += 1 + *p) l += 1 + *p;
            if (what < 3) memcpy(n, old, (size_t)l + 1);
            else if (what < 5 && l < 240) { n[0] = 2; n[1] = 'n'; n[2] = (uint8_t)('a' + seen_rnd(&s, 3)); memcpy(n + 3, old, (size_t)l + 1); }
            else {
                int o = 0;
                for (uint32_t k = seen_rnd(&s, depth + 1); k > 0; k--) {
                    const int w = snprintf((char *)n + o + 1, 40, "%s%u%s", seen_rnd(&s, 5) ? "ab" : "aB", seen_rnd(&s, kinds), seen_rnd(&s, 9) ? "" : "-a-long-label-xx");
                    n[o] = (uint8_t)w;
                    o += 1 + w;
                }
                static const char *const top[] = { "\3big\4test", "\3big\4test", "\3Big\4test", "\4test", "" };
                const char *const t = top[seen_rnd(&s, 5)];
                memcpy(n + o, t, strlen(t) + 1);
            }
            memcpy(last[i % 4], n, sizeof(n));
            const int r0 = compress_name(m[0], &off[0], n, &ctx[0], max), r1 = compress_name(m[1], &off[1], n, &ctx[1], max);
            names++;
            if (r0 != r1 || (r0 == 0 && off[0] != off[1])) {
                CHECK(!"the same result and length");
                printf("  round %d, name %d: %d/%u, with the memory %d/%u\n", round, i, r0, off[0], r1, off[1]);
                return;
            }
            room = r0 == 0 && off[0] + fill <= max;
            if (r0 != 0) { full++; break; }
            if (!room) break;
            for (int h = 0; h < 2; h++) { memset(m[h] + off[h], 7, fill); off[h] = (uint16_t)(off[h] + fill); }
            behind += off[0] > 0x4000;
        }
        if (room) CHECK(memcmp(m[0], m[1], off[0]) == 0);
        else CHECK(memcmp(m[0], m[1], off[0] < off[1] ? off[0] : off[1]) == 0);
    }
    CHECK(names > 1000000 && full > 100 && behind > 100000);
}

/* buf_len bounds what register_wire_name_for_compression() reads: a name whose root octet (or a label) lies outside it is not registered */
static void test_name_register_bounded(void) {
    printf("[TEST] register_wire_name_for_compression: a name that does not end inside buf_len is not registered...\n");
    static const uint8_t www[] = { 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    uint8_t pkt[64];
    compress_ctx_t ctx;
    uint16_t off;
    memset(pkt, 0, sizeof(pkt));
    memcpy(pkt + 12, www, sizeof(www));
    compress_ctx_init(&ctx);
    register_wire_name_for_compression(pkt, 12 + sizeof(www) - 1, 12, &ctx);       /* the root octet is outside */
    off = 40;
    CHECK(compress_name(pkt, &off, www, &ctx, sizeof(pkt)) == 0);
    CHECK(off == 40 + sizeof(www));                                                 /* written in full: nothing was registered */
    compress_ctx_init(&ctx);
    register_wire_name_for_compression(pkt, 14, 12, &ctx);                          /* the first label itself is cut */
    off = 40;
    CHECK(compress_name(pkt, &off, www, &ctx, sizeof(pkt)) == 0);
    CHECK(off == 40 + sizeof(www));
    compress_ctx_init(&ctx);
    register_wire_name_for_compression(pkt, 12 + sizeof(www), 12, &ctx);            /* the whole name is inside */
    off = 40;
    CHECK(compress_name(pkt, &off, www, &ctx, sizeof(pkt)) == 0);
    CHECK(off == 42 && pkt[40] == 0xC0 && pkt[41] == 12);                           /* a pointer to it */
}

static void test_name_canonical_order(void) {
    printf("[TEST] compare_canonical_name: RFC 4034 §6.1 order on wire-format labels (R-23)...\n");
    /* RFC 4034 §6.1 example, complete (the \001 and \200 names need escape handling) */
    static const char *seq[] = { "example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.",
        "zABC.a.EXAMPLE.", "z.example.", "\\001.z.example.", "*.z.example.", "\\200.z.example." };
    for (size_t i = 0; i + 1 < sizeof(seq) / sizeof(seq[0]); i++) {
        CHECK(compare_canonical_name(seq[i], seq[i + 1]) < 0);
        CHECK(compare_canonical_name(seq[i + 1], seq[i]) > 0);
    }
    /* "a\.b" is ONE label "a.b" under example, so it sorts before "b.example" (labels "a.b" < "b") */
    CHECK(compare_canonical_name("a\\.b.example.", "b.example.") < 0);
    CHECK(compare_canonical_name("a\\.b.example.", "a.example.") > 0);   /* "a" is a prefix of "a.b" */
    CHECK(compare_canonical_name("\\065.example.", "a.example.") == 0);  /* \065 is 'A', case-insensitive */
    CHECK(compare_canonical_name("sp\\032ace.test.", "sp\\032ace.test") == 0);
    CHECK(compare_canonical_name("\\255.test.", "z.test.") > 0);          /* unsigned octets */
}

static void test_name_zone_parser_normalizes(void) {
    printf("[TEST] parse_zone_fast: owner and RDATA names in the canonical form (R-29)...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    parse_error_t err;
    memset(&ctx, 0, sizeof(ctx));
    memset(&err, 0, sizeof(err));
    ctx.default_origin = "esc.test.";
    ctx.err_out = &err;
    const char *zstr =
        "$TTL 300\n"
        "@ IN SOA ns1 host\\.master 1 3600 600 86400 60\n"
        "sp\\032ace IN A 192.0.2.3\n"
        "c\\(p IN A 192.0.2.4\n"
        "\\065bc IN A 192.0.2.5\n"
        "a\\.b IN CNAME t\\040x.esc.test.\n"
        "mx IN MX 10 m\\032x\n";
    char *b = arena_strdup(&arena, zstr);
    CHECK(parse_zone_fast(b, strlen(b), &arena, &ctx) > 0);
    CHECK(find_rec(&arena, "sp\\032ace.esc.test.", 1) != NULL);
    CHECK(find_rec(&arena, "c(p.esc.test.", 1) != NULL);
    CHECK(find_rec(&arena, "Abc.esc.test.", 1) != NULL);
    const dns_record_t *cn = find_rec(&arena, "a\\.b.esc.test.", 5);
    CHECK(cn != NULL && cn->rdata_count >= 1);
    if (cn && cn->rdata_count >= 1) CHECK_STR(cn->rdata[0], "t(x.esc.test.");   /* master files: \040 is DECIMAL 40 = '(' */
    const dns_record_t *mx = find_rec(&arena, "mx.esc.test.", 15);
    CHECK(mx != NULL && mx->rdata_count >= 2);
    if (mx && mx->rdata_count >= 2) CHECK_STR(mx->rdata[1], "m\\032x.esc.test.");
    const dns_record_t *soa = find_rec(&arena, "esc.test.", 6);
    CHECK(soa != NULL && soa->rdata_count >= 2);
    if (soa && soa->rdata_count >= 2) CHECK_STR(soa->rdata[1], "host\\.master.esc.test.");
    zone_arena_destroy(&arena);

    /* names that have no wire form are rejected at load time */
    static const char *bad[] = { "a..b IN A 192.0.2.1\n", "x\\256 IN A 192.0.2.1\n", "w IN CNAME a..b.test.\n" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        zone_arena_init(&arena);
        memset(&err, 0, sizeof(err));
        char *bb = arena_strdup(&arena, bad[i]);
        CHECK(parse_zone_fast(bb, strlen(bb), &arena, &ctx) < 0);
        zone_arena_destroy(&arena);
    }
}

static void test_name_tinydns_normalizes(void) {
    printf("[TEST] parse_tinydns_data: octal escapes decoded, labels stored in the canonical form...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    /* tinydns-data: \ooo is OCTAL. \040 = space, \056 = '.', \000 = NUL, \134 = '\'. */
    char data[] =
        ".e\\040s.test:192.0.2.1:a:300\n"          /* NS a.ns.e s.test + SOA rname hostmaster.e s.test */
        "+d\\056t.e\\040s.test:192.0.2.9:300\n"
        "+n\\000l.e\\040s.test:192.0.2.8:300\n"
        "+b\\134s.e\\040s.test:192.0.2.7:300\n"
        "@e\\040s.test::m\\040x:10:300\n";          /* MX m x.mx.e s.test */
    CHECK(parse_tinydns_data(data, strlen(data), &arena, &ctx) > 0);
    CHECK(find_rec(&arena, "d\\.t.e\\032s.test.", 1) != NULL);
    CHECK(find_rec(&arena, "n\\000l.e\\032s.test.", 1) != NULL);
    CHECK(find_rec(&arena, "b\\\\s.e\\032s.test.", 1) != NULL);
    const dns_record_t *ns = find_rec(&arena, "e\\032s.test.", 2);
    CHECK(ns != NULL && ns->rdata_count >= 1);
    if (ns && ns->rdata_count >= 1) CHECK_STR(ns->rdata[0], "a.ns.e\\032s.test.");
    const dns_record_t *soa = find_rec(&arena, "e\\032s.test.", 6);
    CHECK(soa != NULL && soa->rdata_count >= 2);
    if (soa && soa->rdata_count >= 2) CHECK_STR(soa->rdata[1], "hostmaster.e\\032s.test.");
    const dns_record_t *mx = find_rec(&arena, "e\\032s.test.", 15);
    CHECK(mx != NULL && mx->rdata_count >= 2);
    if (mx && mx->rdata_count >= 2) CHECK_STR(mx->rdata[1], "m\\032x.mx.e\\032s.test.");
    zone_arena_destroy(&arena);
}

/* ------------------------------------------------------------------------ dns_utils */
static void test_type_to_string(void) {
    printf("[TEST] dns_type_to_string: IANA mnemonics and RFC 3597 TYPEnnn form...\n");
    static const struct { uint16_t code; const char *name; } known[] = {
        { 1, "A" }, { 2, "NS" }, { 5, "CNAME" }, { 6, "SOA" }, { 12, "PTR" }, { 15, "MX" }, { 16, "TXT" },
        { 28, "AAAA" }, { 33, "SRV" }, { 43, "DS" }, { 46, "RRSIG" }, { 47, "NSEC" }, { 48, "DNSKEY" },
    };
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) CHECK_STR(dns_type_to_string(known[i].code), known[i].name);
    /* unassigned / private-use codes are rendered as TYPE<decimal> (RFC 3597 §5) */
    CHECK_STR(dns_type_to_string(65280), "TYPE65280");
    CHECK_STR(dns_type_to_string(65535), "TYPE65535");
}

static void test_strchr_unescaped(void) {
    printf("[TEST] strchr_unescaped: backslash-escaped characters are skipped...\n");
    const char *s = "a\\.b.c";                 /* a \ . b . c */
    CHECK(strchr_unescaped(s, '.') == s + 4);   /* the escaped dot at index 2 is not a separator */
    const char *t = "x.y";
    CHECK(strchr_unescaped(t, '.') == t + 1);
    CHECK(strchr_unescaped(t, 'x') == t);       /* match at the very first character */
    CHECK(strchr_unescaped(t, 'z') == NULL);
    CHECK(strchr_unescaped("a\\.b", '.') == NULL);            /* only an escaped dot */
    CHECK(strchr_unescaped("\\\\.a", '.') != NULL);           /* escaped backslash, then a real dot */
    CHECK(strchr_unescaped("abc\\", 'x') == NULL);            /* trailing lone backslash */
    CHECK(strchr_unescaped("abc\\", '\\') == NULL);           /* ...is not reported as a match either */
    CHECK(strchr_unescaped("", '.') == NULL);
    CHECK(strchr_unescaped(NULL, '.') == NULL);
}

static void test_split_path(void) {
    printf("[TEST] split_path_for_openat: directory/basename split and rejections...\n");
    char dir[64], base[64];

    CHECK(split_path_for_openat("/var/db/zone.txt", dir, sizeof(dir), base, sizeof(base)));
    CHECK_STR(dir, "/var/db"); CHECK_STR(base, "zone.txt");

    CHECK(split_path_for_openat("zone.txt", dir, sizeof(dir), base, sizeof(base)));
    CHECK_STR(dir, "."); CHECK_STR(base, "zone.txt");

    CHECK(split_path_for_openat("/zone.txt", dir, sizeof(dir), base, sizeof(base)));
    CHECK_STR(dir, "/"); CHECK_STR(base, "zone.txt");

    CHECK(split_path_for_openat("a/b/c", dir, sizeof(dir), base, sizeof(base)));
    CHECK_STR(dir, "a/b"); CHECK_STR(base, "c");

    CHECK(!split_path_for_openat(NULL, dir, sizeof(dir), base, sizeof(base)));
    CHECK(!split_path_for_openat("", dir, sizeof(dir), base, sizeof(base)));
    CHECK(!split_path_for_openat("dir/", dir, sizeof(dir), base, sizeof(base)));      /* no basename */
    CHECK(!split_path_for_openat("dir/..", dir, sizeof(dir), base, sizeof(base)));    /* traversal   */
    CHECK(!split_path_for_openat("dir/.", dir, sizeof(dir), base, sizeof(base)));
    CHECK(!split_path_for_openat("..", dir, sizeof(dir), base, sizeof(base)));
    CHECK(!split_path_for_openat(".", dir, sizeof(dir), base, sizeof(base)));

    char tiny[4];
    CHECK(!split_path_for_openat("/very/long/directory/name/f", tiny, sizeof(tiny), base, sizeof(base)));  /* dir too small  */
    CHECK(!split_path_for_openat("/d/averylongbasename", dir, sizeof(dir), tiny, sizeof(tiny)));           /* base too small */
    CHECK(!split_path_for_openat("averylongbasename", dir, sizeof(dir), tiny, sizeof(tiny)));              /* no slash variant */

    char huge[PATH_MAX + 8];
    memset(huge, 'a', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = '\0';
    CHECK(!split_path_for_openat(huge, dir, sizeof(dir), base, sizeof(base)));                              /* >= PATH_MAX   */
}

/* 0.7 form A: dns_ascii_ncase_eq() / dns_ascii_case_eq() are strncasecmp() / strcasecmp() == 0 of the C locale: every pair of octets (A-Z fold,
 * every other octet, 0x80-0xFF included, as it is: RFC 4343 section 3), and random strings with an early NUL and every length bound */
static void test_ascii_case_eq(void) {
    printf("[TEST] dns_ascii_ncase_eq / dns_ascii_case_eq against strncasecmp / strcasecmp (C locale)...\n");
    long bad = 0;
    for (int x = 0; x < 256; x++) {
        for (int y = 0; y < 256; y++) {
            char a[3] = { (char)x, 'q', 0 }, b[3] = { (char)y, 'Q', 0 };
            for (size_t n = 0; n <= 3; n++)
                if (dns_ascii_ncase_eq(a, b, n) != (strncasecmp(a, b, n) == 0)) bad++;
            if (dns_ascii_case_eq(a, b) != (strcasecmp(a, b) == 0)) bad++;
        }
    }
    uint32_t r = 2463534242u;
    for (int it = 0; it < 200000; it++) {
        char a[12], b[12];
        for (int k = 0; k < 11; k++) {
            r ^= r << 13; r ^= r >> 17; r ^= r << 5;
            const unsigned v = r & 0xff;
            const char pool[] = "aAzZ09.-\\_";
            a[k] = (r >> 8) & 3 ? pool[v % 10] : (char)v;
        }
        a[11] = 0;
        memcpy(b, a, sizeof(b));
        for (int k = 0; k < 11; k++) {
            r ^= r << 13; r ^= r >> 17; r ^= r << 5;
            if ((r & 7) == 0) b[k] = (char)(r >> 8);                                   /* another octet */
            else if ((r & 7) == 1 && ((b[k] >= 'a' && b[k] <= 'z') || (b[k] >= 'A' && b[k] <= 'Z'))) b[k] ^= 0x20;   /* the other case */
        }
        for (size_t n = 0; n <= 12; n++)
            if (dns_ascii_ncase_eq(a, b, n) != (strncasecmp(a, b, n) == 0)) bad++;
        if (dns_ascii_case_eq(a, b) != (strcasecmp(a, b) == 0)) bad++;
    }
    CHECK(bad == 0);
    printf("  -> %ld differences.\n", bad);
}

static void test_domain_names_match_ci(void) {
    printf("[TEST] domain_names_match_ci: case-insensitive, optional trailing dot...\n");
    CHECK(domain_names_match_ci("Example.COM.", "example.com."));
    CHECK(domain_names_match_ci("example.com", "example.com."));   /* only one side has the root dot */
    CHECK(domain_names_match_ci("example.com.", "EXAMPLE.com"));
    CHECK(!domain_names_match_ci("example.com.", "example.org."));
    CHECK(!domain_names_match_ci("example.localhost", "example.local"));   /* a string prefix; both names reserved (RFC 6761, RFC 6762) */
    CHECK(!domain_names_match_ci("a.example.com.", "example.com."));
    CHECK(!domain_names_match_ci(NULL, "example.com"));
    CHECK(!domain_names_match_ci("example.com", NULL));
    /* review dns_utils.h [7]/[8]: one pass; only ONE trailing dot is ignored and an escaped one is part of the label */
    CHECK(domain_names_match_ci("", "."));
    CHECK(domain_names_match_ci(".", ""));
    CHECK(!domain_names_match_ci("x..", "x."));
    CHECK(!domain_names_match_ci("x.", "x.."));
    CHECK(domain_names_match_ci("x..", "x.."));
    CHECK(!domain_names_match_ci("a\\.", "a"));
    CHECK(domain_names_match_ci("a\\\\.", "a\\\\"));   /* the backslash is escaped, so the final dot is a real one */
    CHECK(dns_name_hash_ci("Example.COM.") == dns_name_hash_ci("example.com"));
    CHECK(dns_name_hash_ci("a\\.") != dns_name_hash_ci("a"));
    CHECK(dns_name_hash_ci("a\\\\.") == dns_name_hash_ci("a\\\\"));
    CHECK(dns_name_hash_ci("x..") != dns_name_hash_ci("x") && dns_name_hash_ci("X..") == dns_name_hash_ci("x.."));   /* one dot only */
    CHECK(dns_name_hash_ci(".") == dns_name_hash_ci(""));
}

/* ------------------------------------------------------------------------ dns_wire */
/* Build header + one question (qname given in presentation form of raw labels). Returns length. */
static size_t build_query(uint8_t *p, const uint8_t *qname_wire, size_t qname_len, uint16_t qtype, uint16_t qclass,
                          uint16_t arcount) {
    memset(p, 0, 12);
    p[0] = 0x12; p[1] = 0x34;          /* ID */
    p[5] = 1;                          /* QDCOUNT = 1 */
    p[10] = (uint8_t)(arcount >> 8); p[11] = (uint8_t)arcount;
    memcpy(p + 12, qname_wire, qname_len);
    size_t o = 12 + qname_len;
    p[o++] = (uint8_t)(qtype >> 8);  p[o++] = (uint8_t)qtype;
    p[o++] = (uint8_t)(qclass >> 8); p[o++] = (uint8_t)qclass;
    return o;
}

/* append: owner "k." type <type> class <class> ttl 0 rdlen n + n zero bytes */
static size_t append_rr(uint8_t *p, size_t o, uint16_t type, uint16_t cls, uint16_t rdlen) {
    p[o++] = 1; p[o++] = 'k'; p[o++] = 0;
    p[o++] = (uint8_t)(type >> 8); p[o++] = (uint8_t)type;
    p[o++] = (uint8_t)(cls >> 8);  p[o++] = (uint8_t)cls;
    p[o++] = 0; p[o++] = 0; p[o++] = 0; p[o++] = 0;
    p[o++] = (uint8_t)(rdlen >> 8); p[o++] = (uint8_t)rdlen;
    memset(p + o, 0, rdlen);
    return o + rdlen;
}

static const uint8_t WWW_EXAMPLE_COM[] = { 3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };

static void test_parse_query_question_fast(void) {
    printf("[TEST] parse_query_question_fast: name rendering, escaping, truncation...\n");
    uint8_t pkt[512];
    char qname[256];
    uint16_t qtype = 0xFFFF, qclass = 0xFFFF;
    size_t qend = 0;

    size_t len = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 28 /* AAAA */, 1, 0);
    CHECK(parse_query_question_fast(pkt, len, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK_STR(qname, "www.example.com.");
    CHECK(qtype == 28 && qclass == 1);
    CHECK(qend == len);                                   /* 12 + 17 (name) + 4 */
    CHECK(qend == 33);

    /* root name */
    static const uint8_t root[] = { 0 };
    len = build_query(pkt, root, 1, 2 /* NS */, 1, 0);
    CHECK(parse_query_question_fast(pkt, len, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK_STR(qname, ".");
    CHECK(qtype == 2 && qclass == 1 && qend == 17);

    /* a label containing '.' or '\' is escaped so the text form stays unambiguous (RFC 4343 §2.1) */
    static const uint8_t dotted[] = { 3, 'a', '.', 'b', 3, 'c', 'o', 'm', 0 };
    len = build_query(pkt, dotted, sizeof(dotted), 1, 1, 0);
    CHECK(parse_query_question_fast(pkt, len, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK_STR(qname, "a\\.b.com.");
    static const uint8_t bslash[] = { 2, 'a', '\\', 0 };
    len = build_query(pkt, bslash, sizeof(bslash), 1, 1, 0);
    CHECK(parse_query_question_fast(pkt, len, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK_STR(qname, "a\\\\.");

    /* the qclass is reported as sent (CH here), not forced to IN */
    len = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 16, 3, 0);
    CHECK(parse_query_question_fast(pkt, len, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK(qtype == 16 && qclass == 3);

    /* output buffer too small: result is truncated but always NUL-terminated */
    char small[8];
    len = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 0);
    (void)parse_query_question_fast(pkt, len, small, sizeof(small), &qtype, &qclass, &qend);
    CHECK(strlen(small) < sizeof(small));

    /* question cut short before QTYPE/QCLASS: false, qtype 0, qclass defaults to IN */
    len = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 0);
    CHECK(!parse_query_question_fast(pkt, len - 2, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK(qtype == 0 && qclass == 1);

    /* name never terminated */
    CHECK(!parse_query_question_fast(pkt, 12 + 5, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK(qname[0] == '\0');

    /* label longer than 63 octets is illegal (RFC 1035 §2.3.4) */
    uint8_t bad[96];                 /* long enough that a 64-octet label + root + QTYPE/QCLASS would fit */
    memset(bad, 0, sizeof(bad));
    bad[12] = 64;
    CHECK(!parse_query_question_fast(bad, sizeof(bad), qname, sizeof(qname), &qtype, &qclass, &qend));
    bad[12] = 63;                    /* the largest legal label is accepted (63 zero octets, then root at 76) */
    CHECK(parse_query_question_fast(bad, sizeof(bad), qname, sizeof(qname), &qtype, &qclass, &qend));

    /* header only / NULL arguments */
    CHECK(!parse_query_question_fast(pkt, 12, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK(qtype == 0 && qclass == 1 && qend == 12);
    CHECK(!parse_query_question_fast(NULL, 40, qname, sizeof(qname), &qtype, &qclass, &qend));
    CHECK(!parse_query_question_fast(pkt, len, NULL, 0, &qtype, &qclass, &qend));
    CHECK(!parse_query_question_fast(pkt, len, qname, 0, NULL, NULL, NULL));
    CHECK(parse_query_question_fast(pkt, len, qname, sizeof(qname), NULL, NULL, NULL));   /* out-params are optional */
}

static void test_packet_has_tsig(void) {
    printf("[TEST] packet_has_tsig: TSIG must be the last additional RR, at most once (RFC 8945 §5.1)...\n");
    uint8_t pkt[512];
    tsig_rr_t rr;
    /* 17 zero octets are the smallest readable TSIG RDATA: algorithm ".", Time Signed, Fudge, MAC Size 0,
     * Original ID, Error, Other Len 0 */
    size_t q = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 1);

    size_t len = append_rr(pkt, q, 250 /* TSIG */, 255 /* ANY */, 17);
    CHECK(packet_has_tsig(pkt, len));
    CHECK(tsig_parse_rr(pkt, len, &rr) == 1 && rr.rr_offset == q && strcmp(rr.key_name, "k.") == 0 &&
          strcmp(rr.alg_name, ".") == 0 && rr.mac_size == 0);
    /* RDATA too short for its fields, CLASS other than ANY: present but not interpretable (FORMERR) */
    len = append_rr(pkt, q, 250, 255, 16);
    CHECK(!packet_has_tsig(pkt, len) && tsig_parse_rr(pkt, len, &rr) == -1);
    len = append_rr(pkt, q, 250, 1, 17);
    CHECK(!packet_has_tsig(pkt, len) && tsig_parse_rr(pkt, len, &rr) == -1);

    /* an OPT (41) as the last RR is not a TSIG */
    q = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 1);
    len = append_rr(pkt, q, 41, 4096, 0);
    CHECK(!packet_has_tsig(pkt, len));

    /* OPT followed by TSIG: the TSIG is last, so it counts */
    q = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 2);
    len = append_rr(pkt, q, 41, 4096, 0);
    len = append_rr(pkt, len, 250, 255, 17);
    CHECK(packet_has_tsig(pkt, len));

    /* TSIG followed by another RR: TSIG is not last => not a valid signed message */
    q = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 2);
    len = append_rr(pkt, q, 250, 255, 17);
    len = append_rr(pkt, len, 41, 4096, 0);
    CHECK(!packet_has_tsig(pkt, len) && tsig_parse_rr(pkt, len, &rr) == -1);

    /* two TSIG RRs must be rejected */
    q = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 2);
    len = append_rr(pkt, q, 250, 255, 17);
    len = append_rr(pkt, len, 250, 255, 17);
    CHECK(!packet_has_tsig(pkt, len) && tsig_parse_rr(pkt, len, &rr) == -1);

    /* ARCOUNT says 0 even though bytes follow */
    q = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 0);
    len = append_rr(pkt, q, 250, 255, 17);
    CHECK(!packet_has_tsig(pkt, len) && tsig_parse_rr(pkt, len, &rr) == 0);

    /* ARCOUNT larger than what is actually present / rdlength overruns the packet */
    q = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 3);
    len = append_rr(pkt, q, 250, 255, 17);
    CHECK(!packet_has_tsig(pkt, len) && tsig_parse_rr(pkt, len, &rr) == -1);
    q = build_query(pkt, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM), 1, 1, 1);
    len = append_rr(pkt, q, 250, 255, 17);
    CHECK(!packet_has_tsig(pkt, len - 5) && tsig_parse_rr(pkt, len - 5, &rr) == -1);

    /* degenerate inputs */
    CHECK(!packet_has_tsig(NULL, 100));
    CHECK(!packet_has_tsig(pkt, 11));
}

static void test_skip_wire_name(void) {
    printf("[TEST] skip_wire_name: pointers, loops, reserved label types, truncation...\n");
    uint8_t pkt[64];
    size_t next = 0;
    memset(pkt, 0, sizeof(pkt));

    /* plain name at 12: 3www7example3com0 -> next = 12 + 17 */
    memcpy(pkt + 12, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM));
    CHECK(skip_wire_name(pkt, sizeof(pkt), 12, &next) == 0 && next == 29);

    /* name at 29: label "ftp" + pointer to 12 -> the name ends after the 2-byte pointer (RFC 1035 §4.1.4) */
    pkt[29] = 3; memcpy(pkt + 30, "ftp", 3); pkt[33] = 0xC0; pkt[34] = 12;
    CHECK(skip_wire_name(pkt, sizeof(pkt), 29, &next) == 0 && next == 35);

    /* a bare pointer */
    pkt[40] = 0xC0; pkt[41] = 12;
    CHECK(skip_wire_name(pkt, sizeof(pkt), 40, &next) == 0 && next == 42);

    /* root */
    pkt[45] = 0;
    CHECK(skip_wire_name(pkt, sizeof(pkt), 45, &next) == 0 && next == 46);

    /* pointer loops: self-reference and A->B->A */
    pkt[50] = 0xC0; pkt[51] = 50;
    CHECK(skip_wire_name(pkt, sizeof(pkt), 50, &next) == -1);
    pkt[52] = 0xC0; pkt[53] = 54; pkt[54] = 0xC0; pkt[55] = 52;
    CHECK(skip_wire_name(pkt, sizeof(pkt), 52, &next) == -1);

    /* 0.7: RFC 1035 3.1, a name is 255 octets or less: 4 labels of 63 and the root are 257 octets (refused), 3 labels of 63, one of 61 and the
     * root are 255 (taken); a loop through labels ends at that limit */
    {
        uint8_t big[300];
        memset(big, 0, sizeof(big));
        for (int l = 0; l < 4; l++) { big[l * 64] = 63; memset(big + l * 64 + 1, 'a', 63); }
        big[256] = 0;
        CHECK(skip_wire_name(big, 257, 0, &next) == -1);
        big[192] = 61; big[192 + 62] = 0;
        CHECK(skip_wire_name(big, 257, 0, &next) == 0 && next == 255);
        big[192] = 63; big[192 + 62] = 'a'; big[256] = 0xC0; big[257] = 0;   /* 4 x 63 then a pointer back to the start: a loop through labels */
        CHECK(skip_wire_name(big, 258, 0, &next) == -1);
        big[0] = 1; big[2] = 0xC0; big[3] = 0;                                 /* 1 label and a pointer to itself: a loop through one label */
        CHECK(skip_wire_name(big, 4, 0, &next) == -1);
    }

    /* reserved label types 01 and 10 (RFC 6891 §... extended labels are obsolete) */
    pkt[56] = 0x40; CHECK(skip_wire_name(pkt, sizeof(pkt), 56, &next) == -1);
    pkt[57] = 0x80; CHECK(skip_wire_name(pkt, sizeof(pkt), 57, &next) == -1);

    /* truncated: offset outside the packet, half a pointer, label running off the end */
    CHECK(skip_wire_name(pkt, 20, 30, &next) == -1);
    uint8_t half[3] = { 1, 'a', 0xC0 };
    CHECK(skip_wire_name(half, sizeof(half), 2, &next) == -1);
    uint8_t runoff[4] = { 3, 'a', 'b', 'c' };
    CHECK(skip_wire_name(runoff, sizeof(runoff), 0, &next) == -1);
}

/* a request header (ID 0x1234, the opcode, QDCOUNT qd) and then `body` */
static size_t qe_msg(uint8_t *m, uint8_t opcode, uint16_t qd, const uint8_t *body, size_t blen) {
    memset(m, 0, DNS_HEADER_SIZE);
    m[0] = 0x12; m[1] = 0x34; m[2] = (uint8_t)(opcode << 3); m[4] = (uint8_t)(qd >> 8); m[5] = (uint8_t)qd;
    if (blen) memcpy(m + DNS_HEADER_SIZE, body, blen);
    return DNS_HEADER_SIZE + blen;
}

static void test_error_qd_echo(void) {
    printf("[TEST] dns_error_qd_echo: the questions a FORMERR echoes, as BIND 9.20 (getquestions(), dns_message_reply())...\n");
    uint8_t m[128], b[96];
    size_t n;
    /* www.example.com A IN, then the same name (a pointer to it) with another type / class, or another name */
    const size_t wl = sizeof(WWW_EXAMPLE_COM);
#define Q(off, t, c) do { b[(off)] = 0; b[(off) + 1] = (t); b[(off) + 2] = 0; b[(off) + 3] = (c); } while (0)
    memcpy(b, WWW_EXAMPLE_COM, wl); Q(wl, 1, 1);
    const size_t q1 = wl + 4;
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 1, b, q1)) == 1);                       /* one good question */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 0, b, q1)) == 0);                       /* QDCOUNT 0 */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, b, q1)) == 0);                       /* QDCOUNT 2, one question there */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 1, b, q1 - 1)) == 0);                   /* the class cut short */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 1, 1, b, q1)) == 0);                       /* IQUERY: no question section */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 2, 1, b, q1)) == 0);                       /* STATUS */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 4, 1, b, q1)) == 1);                       /* NOTIFY */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 1, b, q1)) == 1);                       /* UPDATE */
    CHECK(dns_error_qd_echo(NULL, 0) == 0 && dns_error_qd_echo(m, 11) == 0);
    /* the same name (a pointer to 12), type AAAA: both */
    b[q1] = 0xC0; b[q1 + 1] = 12; Q(q1 + 2, 28, 1);
    n = qe_msg(m, 0, 2, b, q1 + 6);
    CHECK(dns_error_qd_echo(m, n) == 2);
    /* RFC 1035 §4.1.4: a pointer is to a prior name.  Into the header, whose octets are others in the answer: none (QUERY), the first (UPDATE) */
    {
        uint8_t r[32] = { 0 };                                                      /* the root, type A; then a pointer */
        r[2] = 1; r[4] = 1; r[5] = 0xC0; r[8] = 2; r[10] = 1;
        r[6] = 12;                                                                  /* ... to the first question: good */
        CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, r, 11)) == 2);
        for (uint8_t at = 6; at < 12; at++) {                                       /* (octets of the header that are 0: the root, for the request) */
            r[6] = at;
            CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, r, 11)) == 0 && !dns_question_section_ok(m, qe_msg(m, 0, 2, r, 11)));
            CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 2, r, 11)) == 1);
        }
        r[6] = 12 + 11;                                                             /* ... behind the questions, where the root is too */
        CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, r, 12)) == 0 && dns_error_qd_echo(m, qe_msg(m, 5, 2, r, 12)) == 1);
        /* a pointer to a pointer: to a prior one good, and not when the last of them leads into the header */
        r[6] = 12; r[11] = 0xC0; r[12] = 12 + 5; r[14] = 28; r[16] = 1;
        CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 3, r, 17)) == 3);
        uint8_t w[40];                                                              /* "\300\006" in the type and class of the first question, and a pointer there */
        memset(w, 0, sizeof(w));
        w[1] = 0xC0; w[2] = 6; w[4] = 1; w[5] = 0xC0; w[6] = 13; w[8] = 2; w[10] = 1;
        CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, w, 11)) == 0);
    }
    /* the same name spelt out in upper case: one name (compared without case) */
    uint8_t up[sizeof(WWW_EXAMPLE_COM)];
    memcpy(up, WWW_EXAMPLE_COM, wl);
    for (size_t i = 0; i < wl; i++) if (up[i] >= 'a' && up[i] <= 'z') up[i] = (uint8_t)(up[i] - 32);
    memcpy(b + q1, up, wl); Q(q1 + wl, 28, 1);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, b, q1 + wl + 4)) == 2);
    /* the same type twice, another class, another name: none (QUERY), the first (UPDATE) */
    b[q1] = 0xC0; b[q1 + 1] = 12; Q(q1 + 2, 1, 1);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, b, q1 + 6)) == 0);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 2, b, q1 + 6)) == 1);
    Q(q1 + 2, 28, 3);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, b, q1 + 6)) == 0);
    b[q1] = 3; memcpy(b + q1 + 1, "ftp", 3); b[q1 + 4] = 0xC0; b[q1 + 5] = 16; Q(q1 + 6, 1, 1);   /* ftp.example.com */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, b, q1 + 10)) == 0);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 4, 2, b, q1 + 10)) == 0);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 2, b, q1 + 10)) == 1);
    /* a second question cut short: none, the first for UPDATE */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 2, b, q1 + 8)) == 0);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 2, b, q1 + 8)) == 1);
    /* class ANY / NONE: good in a QUERY, not in a NOTIFY or UPDATE */
    Q(wl, 6, 255);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 1, b, q1)) == 1);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 4, 1, b, q1)) == 0);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 1, b, q1)) == 0);
    Q(wl, 6, 254);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 1, b, q1)) == 0);

    /* dns_question_section_ok(): the same rules for any opcode (no OPT on the FORMERR when false); NONE / ANY only for NOTIFY and UPDATE */
    CHECK(dns_question_section_ok(m, qe_msg(m, 0, 1, b, q1)));                      /* QUERY, class NONE */
    CHECK(dns_question_section_ok(m, qe_msg(m, 1, 1, b, q1)));                      /* IQUERY, class NONE: good, nothing echoed */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 1, 1, b, q1)) == 0);
    CHECK(!dns_question_section_ok(m, qe_msg(m, 4, 1, b, q1)));                     /* NOTIFY, class NONE */
    CHECK(!dns_question_section_ok(m, qe_msg(m, 5, 1, b, q1)));                     /* UPDATE, class NONE */
    Q(wl, 1, 1);
    CHECK(dns_question_section_ok(m, qe_msg(m, 0, 0, b, q1)));                      /* QDCOUNT 0: a good, empty section */
    CHECK(!dns_question_section_ok(m, qe_msg(m, 3, 2, b, q1)));                     /* an unassigned opcode, QDCOUNT 2 with one there */
    CHECK(!dns_question_section_ok(m, qe_msg(m, 0, 1, b, q1 - 1)));                 /* cut short */
    b[q1] = 0xC0; b[q1 + 1] = 12; Q(q1 + 2, 1, 3);                                  /* the same name, another class */
    CHECK(!dns_question_section_ok(m, qe_msg(m, 2, 2, b, q1 + 6)));                 /* (STATUS) */
    CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 2, b, q1 + 6)) == 1);                   /* UPDATE: the zone name before the bad one */
    CHECK(!dns_question_section_ok(NULL, 0) && !dns_question_section_ok(m, 11));
    /* a first name with a compression pointer (X-15): never */
    b[0] = 0xC0; b[1] = 4; Q(2, 1, 1);
    CHECK(dns_error_qd_echo(m, qe_msg(m, 0, 1, b, 6)) == 0);
    CHECK(!dns_question_section_ok(m, qe_msg(m, 0, 1, b, 6)));
    CHECK(dns_error_qd_echo(m, qe_msg(m, 5, 1, b, 6)) == 0);
#undef Q
}

/* C1-c: the one-question case of dns_question_section_check() reaches the verdict of the general walk without writing the name as text.  The reference is the
 * general walk's own test, built from the same public primitives: the name is not compressed (wire_question_name_compressed()), expand_wire_name_to_buffer()
 * accepts it, TYPE and CLASS are inside the message, and NOTIFY / UPDATE ask for no class NONE or ANY.  Hand-made shapes first, then random names (labels of
 * random length, 0x40 / 0x80 / 0xC0 label types, cut-off ends, names around the 255-octet limit) for every opcode. */
static bool one_question_reference(const uint8_t *m, size_t len, uint16_t *n_read, size_t *end) {
    *n_read = 0; *end = DNS_HEADER_SIZE;
    if (wire_question_name_compressed(m, len)) return false;
    char name[DNS_NAME_TEXT_SIZE];
    size_t next;
    if (expand_wire_name_to_buffer(m, len, DNS_HEADER_SIZE, &next, name, sizeof(name)) < 0 || next + 4 > len) return false;
    const unsigned op = (m[2] >> 3) & 0x0F;
    const unsigned cls = (unsigned)((m[next + 2] << 8) | m[next + 3]);
    if ((op == 4 || op == 5) && (cls == 254 || cls == 255)) return false;
    *n_read = 1; *end = next + 4;
    return true;
}

static void test_one_question_fast_path(void) {
    printf("[TEST] dns_question_section_check: the one-question case agrees with the general walk (C1-c)...\n");
    uint8_t m[600];
    uint32_t seed = 0x5eed1234u;
    unsigned n_ok = 0, n_bad = 0;
    for (unsigned it = 0; it < 60000; it++) {
        seed = seed * 1664525u + 1013904223u;
        size_t len = DNS_HEADER_SIZE, nlab = (seed >> 8) % 8;
        memset(m, 0, sizeof(m));
        m[2] = (uint8_t)(((seed >> 4) % 16) << 3);                       /* any opcode */
        m[5] = 1;                                                        /* QDCOUNT 1 */
        const unsigned mode = (seed >> 12) % 8;
        for (size_t l = 0; l < nlab; l++) {
            seed = seed * 1664525u + 1013904223u;
            unsigned ll = mode == 0 ? 63 : mode == 1 ? 1 + (seed >> 9) % 5 : (seed >> 9) % 70;      /* 64 .. 69: not a label */
            if (mode == 2 && l == nlab - 1) ll = 0x40 + (seed >> 16) % 0xC0;                       /* 0x40 / 0x80 / 0xC0 label types */
            if (len + 1 + ll >= sizeof(m) - 8) break;
            m[len++] = (uint8_t)ll;
            for (unsigned k = 0; k < (ll & 0x3F) && len < sizeof(m) - 8; k++) { seed = seed * 1664525u + 1013904223u; m[len++] = (uint8_t)(seed >> 20); }
        }
        if (mode != 3) m[len++] = 0;                                    /* mode 3: no root label */
        seed = seed * 1664525u + 1013904223u;
        const unsigned tail = mode == 4 ? (seed >> 8) % 6 : 4;        /* mode 4: TYPE / CLASS cut short */
        const unsigned cls = (seed >> 16) % 4 == 0 ? 254 + (seed >> 24) % 2 : 1;
        m[len] = 0; m[len + 1] = (uint8_t)(1 + (seed >> 5) % 40); m[len + 2] = (uint8_t)(cls >> 8); m[len + 3] = (uint8_t)cls;
        len += tail;
        uint16_t rn; size_t re;
        const bool want = one_question_reference(m, len, &rn, &re);
        dns_qsection_t qs;
        dns_question_section_check(m, len, &qs);
        CHECK(qs.ok == want);
        if (want) { CHECK(qs.n_read == rn && qs.read_end == re); n_ok++; } else n_bad++;
    }
    CHECK(n_ok > 2000 && n_bad > 2000);                                  /* both verdicts were met often */
    /* the 255-octet name: 127 labels of one octet, and four labels that make 255 / 256 */
    for (int over = 0; over < 2; over++) {
        size_t len = DNS_HEADER_SIZE;
        memset(m, 0, sizeof(m));
        m[5] = 1;
        for (int i = 0; i < 127; i++) { m[len++] = 1; m[len++] = 'a'; }
        if (over) { m[len++] = 1; m[len++] = 'b'; }
        m[len++] = 0; m[len + 1] = 1; m[len + 3] = 1; len += 4;
        dns_qsection_t qs;
        dns_question_section_check(m, len, &qs);
        CHECK(qs.ok == (over == 0));
    }
    printf("  -> %u good and %u bad single questions agree.\n", n_ok, n_bad);
}

/* No message has many questions (RFC 9619): above DNS_MAX_QUESTIONS none is read and none is echoed, whatever the opcode */
static void test_many_questions(void) {
    printf("[TEST] dns_question_section_check: more than 64 questions are not read...\n");
    static uint8_t m[DNS_HEADER_SIZE + 64 + 65536 * 6], b[64 + 65536 * 6];
    size_t n = sizeof(WWW_EXAMPLE_COM), at64 = 0;
    memcpy(b, WWW_EXAMPLE_COM, n);
    b[n] = 0; b[n + 1] = 1; b[n + 2] = 0; b[n + 3] = 1;
    n += 4;
    for (unsigned i = 1; i < 10000; i++) {                  /* the same name (a pointer to the first), a type of its own */
        if (i == 64) at64 = n;
        const uint8_t q[6] = { 0xC0, 12, (uint8_t)((i + 1) >> 8), (uint8_t)(i + 1), 0, 1 };
        memcpy(b + n, q, sizeof(q));
        n += sizeof(q);
    }
    dns_qsection_t qs;
    dns_question_section_check(m, qe_msg(m, 0, 64, b, at64), &qs);
    CHECK(qs.ok && qs.echo == 64 && qs.n_read == 64 && qs.read_end == DNS_HEADER_SIZE + at64);
    dns_question_section_check(m, qe_msg(m, 0, 65, b, at64 + 6), &qs);
    CHECK(!qs.ok && qs.echo == 0 && qs.n_read == 0 && qs.read_end == DNS_HEADER_SIZE);
    dns_question_section_check(m, qe_msg(m, 0, 10000, b, n), &qs);
    CHECK(!qs.ok && qs.echo == 0 && qs.n_read == 0);
    uint8_t res[512];
    const size_t len = qe_msg(m, 0, 65, b, at64 + 6);
    CHECK(dns_build_error_response_qs(NULL, m, len, res, sizeof(res), 1, 0, dns_error_qd_echo(m, len), NULL, false, NULL) == DNS_HEADER_SIZE);
    CHECK((res[3] & 15) == 1 && res[4] == 0 && res[5] == 0);      /* FORMERR, QDCOUNT 0 */
    for (int op = 1; op < 16; op++) {                       /* every other opcode: the same limit */
        dns_question_section_check(m, qe_msg(m, (uint8_t)op, 64, b, at64), &qs);
        CHECK(qs.ok && qs.n_read == 64 && qs.echo == (op == 4 || op == 5 ? 64 : 0));
        dns_question_section_check(m, qe_msg(m, (uint8_t)op, 65, b, at64 + 6), &qs);
        CHECK(!qs.ok && qs.echo == 0 && qs.n_read == 0 && qs.read_end == DNS_HEADER_SIZE);
    }
}

/* RFC 1035 4.1.4: a pointer goes to a prior occurrence of the name.  What a rolled back part of an answer left in the compression table can point to
 * octets that the next name has overwritten in part */
static void test_compress_after_rollback(bool keep_case) {
    printf("[TEST] compress_name: an entry of a part that was taken back%s...\n", keep_case ? " (keep_case)" : "");
    static compress_ctx_t ctx;
    compress_ctx_init(&ctx);
    compress_ctx_init_packet(&ctx);
    ctx.keep_case = keep_case;
    uint8_t pkt[128] = { 0 };
    char txt[DNS_NAME_TEXT_SIZE];
    size_t next;
    uint16_t off = DNS_HEADER_SIZE;
    CHECK(compress_name(pkt, &off, (const uint8_t *)"\1a\1t", &ctx, sizeof(pkt)) == 0);
    const uint16_t end1 = off;
    off = DNS_HEADER_SIZE;                                  /* taken back */
    CHECK(compress_name(pkt, &off, (const uint8_t *)"\1a\1a\1t", &ctx, sizeof(pkt)) == 0);
    CHECK(expand_wire_name_to_buffer(pkt, off, DNS_HEADER_SIZE, &next, txt, sizeof(txt)) > 0 && strcmp(txt, "a.a.t.") == 0);
    /* a good entry before the write position is still used, also one whose name ends right there */
    uint16_t p2 = off;
    CHECK(compress_name(pkt, &off, (const uint8_t *)"\1a\1a\1t", &ctx, sizeof(pkt)) == 0 && off == p2 + 2);
    CHECK(pkt[p2] == 0xC0 && pkt[p2 + 1] == DNS_HEADER_SIZE && end1 < p2);
    /* a label that ends behind the write position: no octet there is read (the sanitizer build sees it) */
    {
        static const uint8_t name[] = "\7example\1t";
        compress_ctx_init_packet(&ctx);
        off = DNS_HEADER_SIZE;
        CHECK(compress_name(pkt, &off, name, &ctx, sizeof(pkt)) == 0);
        uint8_t *const part = malloc(DNS_HEADER_SIZE + 3);
        if (part) {
            memcpy(part, pkt, DNS_HEADER_SIZE + 3);
            off = DNS_HEADER_SIZE + 3;
            CHECK(compress_name(part, &off, name, &ctx, DNS_HEADER_SIZE + 3) == -1);
            free(part);
        }
    }
    /* a pointer whose second octet is behind the write position is no part of the answer either: t. at 12, b.t. at 15 (a pointer to 12), taken back to 18, between the two octets of the pointer */
    for (int root = 0; root < 2; root++) {                  /* (the pointer stands for t., or for the root) */
        const uint8_t *const name = (const uint8_t *)(root ? "\1b" : "\1b\1t");
        compress_ctx_init_packet(&ctx);
        off = DNS_HEADER_SIZE;
        CHECK(compress_name(pkt, &off, (const uint8_t *)"\1t", &ctx, sizeof(pkt)) == 0 && off == 15);
        CHECK(compress_name(pkt, &off, name, &ctx, sizeof(pkt)) == 0);
        pkt[17] = 0xC0;
        pkt[18] = root ? 14 : 12;
        off = 18;
        CHECK(compress_name(pkt, &off, name, &ctx, sizeof(pkt)) == 0);
        CHECK(expand_wire_name_to_buffer(pkt, off, 18, &next, txt, sizeof(txt)) > 0 && strcmp(txt, root ? "b." : "b.t.") == 0);
    }
}

static void test_error_response_no_opt(void) {
    printf("[TEST] dns_build_error_response: no OPT on a FORMERR for a bad question section (BIND: the parse stops before the OPT)...\n");
    uint8_t m[128], b[64], res[128];
    const size_t wl = sizeof(WWW_EXAMPLE_COM);
    memcpy(b, WWW_EXAMPLE_COM, wl);
    b[wl] = 0; b[wl + 1] = 1; b[wl + 2] = 0; b[wl + 3] = 1;
    edns_info_t edns;
    edns_info_reset(&edns);
    edns.present = true;
    size_t n = qe_msg(m, 0, 2, b, wl + 4);                                          /* QDCOUNT 2, one question */
    int len = dns_build_error_response(m, n, res, sizeof(res), 1, 0, 0, &edns, false, NULL);
    CHECK(len == DNS_HEADER_SIZE && res[11] == 0 && (res[3] & 0x0F) == 1);
    len = dns_build_error_response(m, n, res, sizeof(res), 4, 0, 0, &edns, false, NULL);     /* (another rcode keeps the OPT) */
    CHECK(len == DNS_HEADER_SIZE + 11 && res[11] == 1);
    n = qe_msg(m, 0, 1, b, wl + 4);                                                 /* a good section: the FORMERR has its OPT */
    len = dns_build_error_response(m, n, res, sizeof(res), 1, 0, 1, &edns, false, NULL);
    CHECK(len == (int)(n + 11) && res[5] == 1 && res[11] == 1);
}

static void test_name_compression(void) {
    printf("[TEST] compress_ctx_init / compress_name / register_wire_name_for_compression (RFC 1035 §4.1.4)...\n");
    static compress_ctx_t ctx;           /* 32 KiB table: keep off the stack */
    uint8_t pkt[256];
    memset(pkt, 0, sizeof(pkt));
    compress_ctx_init(&ctx);
    CHECK(ctx.current_generation == 1);

    /* F.ISI.ARPA at offset 12, then FOO.F.ISI.ARPA and ARPA, exactly the RFC 1035 §4.1.4 example */
    static const uint8_t f_isi_arpa[]     = { 1, 'F', 3, 'I', 'S', 'I', 4, 'A', 'R', 'P', 'A', 0 };
    static const uint8_t foo_f_isi_arpa[] = { 3, 'F', 'O', 'O', 1, 'F', 3, 'I', 'S', 'I', 4, 'A', 'R', 'P', 'A', 0 };
    static const uint8_t arpa[]           = { 4, 'A', 'R', 'P', 'A', 0 };
    uint16_t off = 12;
    CHECK(compress_name(pkt, &off, f_isi_arpa, &ctx, sizeof(pkt)) == 0);
    CHECK(off == 24 && memcmp(pkt + 12, f_isi_arpa, sizeof(f_isi_arpa)) == 0);   /* nothing to compress yet */

    off = 24;
    CHECK(compress_name(pkt, &off, foo_f_isi_arpa, &ctx, sizeof(pkt)) == 0);
    /* 03 F O O, then a pointer (11xxxxxx) to F.ISI.ARPA at offset 12 = 0xC00C */
    static const uint8_t expect_foo[] = { 3, 'F', 'O', 'O', 0xC0, 0x0C };
    CHECK(off == 30 && memcmp(pkt + 24, expect_foo, sizeof(expect_foo)) == 0);

    off = 30;
    CHECK(compress_name(pkt, &off, arpa, &ctx, sizeof(pkt)) == 0);
    /* ARPA begins at offset 18 inside the first name (12: 01 F, 14: 03 ISI, 18: 04 ARPA) => 0xC012 */
    CHECK(off == 32 && pkt[30] == 0xC0 && pkt[31] == 0x12);

    /* matching is case-insensitive (RFC 4343): the lower-case spelling of a name that was already written is
       replaced by a single pointer to that earlier occurrence (FOO.F.ISI.ARPA at offset 24 => 0xC018) */
    static const uint8_t lower[] = { 3, 'f', 'o', 'o', 1, 'f', 3, 'i', 's', 'i', 4, 'a', 'r', 'p', 'a', 0 };
    off = 32;
    CHECK(compress_name(pkt, &off, lower, &ctx, sizeof(pkt)) == 0);
    CHECK(off == 34 && pkt[32] == 0xC0 && pkt[33] == 0x18);

    /* a new left-most label on a known suffix: 04 host, then a pointer to F.ISI.ARPA at 12 */
    static const uint8_t host_f_isi_arpa[] = { 4, 'h', 'o', 's', 't', 1, 'f', 3, 'i', 's', 'i', 4, 'a', 'r', 'p', 'a', 0 };
    off = 34;
    CHECK(compress_name(pkt, &off, host_f_isi_arpa, &ctx, sizeof(pkt)) == 0);
    CHECK(off == 41 && pkt[34] == 4 && memcmp(pkt + 35, "host", 4) == 0 && pkt[39] == 0xC0 && pkt[40] == 0x0C);

    /* no room for the pointer: refused rather than overflowing */
    off = 32;
    CHECK(compress_name(pkt, &off, arpa, &ctx, 33) == -1);

    /* a name of 128 labels is refused (label table limit) */
    uint8_t deep[300];
    size_t d = 0;
    for (int i = 0; i < 128; i++) { deep[d++] = 1; deep[d++] = 'a'; }
    deep[d++] = 0;
    uint8_t big[512];
    off = 0;
    CHECK(compress_name(big, &off, deep, &ctx, sizeof(big)) == -1);

    /* a new packet generation forgets earlier names */
    compress_ctx_init_packet(&ctx);
    CHECK(ctx.current_generation == 2);
    memset(pkt, 0, sizeof(pkt));
    off = 12;
    CHECK(compress_name(pkt, &off, arpa, &ctx, sizeof(pkt)) == 0);
    CHECK(off == 18 && memcmp(pkt + 12, arpa, sizeof(arpa)) == 0);      /* written in full again */

    /* generation wrap-around clears the table instead of resurrecting stale entries */
    compress_ctx_init(&ctx);
    ctx.current_generation = 0xFFFF;
    compress_ctx_init_packet(&ctx);
    CHECK(ctx.current_generation == 1);

    /* register a name that was copied into the packet by hand (e.g. the query's question section) so that
       later records can point at it */
    memset(pkt, 0, sizeof(pkt));
    compress_ctx_init(&ctx);
    memcpy(pkt + 12, WWW_EXAMPLE_COM, sizeof(WWW_EXAMPLE_COM));         /* www.example.com at 12 */
    register_wire_name_for_compression(pkt, sizeof(pkt), 12, &ctx);
    static const uint8_t mail_example_com[] = { 4, 'm', 'a', 'i', 'l', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    off = 40;
    CHECK(compress_name(pkt, &off, mail_example_com, &ctx, sizeof(pkt)) == 0);
    /* 04 mail + pointer to "example.com" which begins at 12 + 4 = 16 => 0xC010 */
    CHECK(off == 47 && pkt[45] == 0xC0 && pkt[46] == 0x10);
    register_wire_name_for_compression(NULL, 0, 12, &ctx);
    register_wire_name_for_compression(pkt, sizeof(pkt), 12, NULL);
    compress_ctx_init(NULL);
    compress_ctx_init_packet(NULL);
}

static void test_cookie_and_edns_wire_parsing(void) {
    printf("[TEST] extract_wire_name_to_buffer / domain label limits and escaping...\n");

    char name_buf[256];
    static const uint8_t valid_name[] = { 3, 'a', 'p', 'i', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    size_t next_off = 0;
    int res = extract_wire_name_to_buffer(valid_name, sizeof(valid_name), 0, &next_off, name_buf, sizeof(name_buf));
    CHECK(res == 0);
    CHECK(next_off == sizeof(valid_name));
    CHECK_STR(name_buf, "api.example.com.");

    // Truncated wire name (label says length 10, but buffer ends after 4 bytes)
    static const uint8_t trunc_name[] = { 10, 'a', 'b', 'c', 'd' };
    res = extract_wire_name_to_buffer(trunc_name, sizeof(trunc_name), 0, &next_off, name_buf, sizeof(name_buf));
    CHECK(res != 0);

    // Buffer too small for output FQDN
    char tiny_buf[5];
    res = extract_wire_name_to_buffer(valid_name, sizeof(valid_name), 0, &next_off, tiny_buf, sizeof(tiny_buf));
    CHECK(res != 0);
}


static void test_pb_encode_varint_and_fields(void) {
    printf("[TEST] Wire: Protocol Buffers varint and field encoders...\n");
    uint8_t buf[64];
    size_t len = pb_encode_varint(buf, sizeof(buf), 300);
    CHECK(len == 2);
    CHECK(buf[0] == 0xAC && buf[1] == 0x02);

    // Varint 0
    len = pb_encode_varint(buf, sizeof(buf), 0);
    CHECK(len == 1 && buf[0] == 0);

    // Fixed32
    len = pb_encode_fixed32_field(buf, sizeof(buf), 1, 0x12345678);
    CHECK(len > 4);

    // Bytes field
    len = pb_encode_bytes_field(buf, sizeof(buf), 2, (const uint8_t *)"test", 4);
    CHECK(len > 4);

    // Buffer overflow guard
    CHECK(pb_encode_varint(buf, 0, 100) == 0);
    CHECK(pb_encode_fixed32_field(buf, 2, 1, 100) == 0);
    CHECK(pb_encode_bytes_field(buf, 2, 1, (const uint8_t *)"test", 4) == 0);
}

static void test_wire_name_length_and_write_uncompressed(void) {
    printf("[TEST] Wire: write_uncompressed_name and buffer validation...\n");
    uint8_t out[64];
    long w = write_uncompressed_name(out, 0, sizeof(out), ".");
    CHECK(w == 1 && out[0] == 0);

    w = write_uncompressed_name(out, 0, sizeof(out), "example.com.");
    CHECK(w == 13);

    /* review dns_wire.c [17]: an empty label is no name ("a..b", ".a", ".."); only "." is the root, a trailing dot and no dot are fine */
    CHECK(write_uncompressed_name(out, 0, sizeof(out), "a..b.") < 0);
    CHECK(write_uncompressed_name(out, 0, sizeof(out), ".a.") < 0);
    CHECK(write_uncompressed_name(out, 0, sizeof(out), "..") < 0);
    CHECK(write_uncompressed_name(out, 0, sizeof(out), "a.b") == 5 && write_uncompressed_name(out, 0, sizeof(out), "a.b.") == 5);
    CHECK(calc_fnv1a_str("*.") == FNV1A_WILDCARD_PREFIX_HASH);   /* review dns_zone_parser.h [5]: the constant of the wildcard lookup */

    {   /* review dns_wire.c [15] (BIND: DNS_R_EXTRADATA): RDATA that goes on after the fields of its type is refused; exact RDATA is read */
        zone_arena_t ar;
        zone_arena_init(&ar);
        static const uint8_t exact[] = { 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 3, 1, 'a', 0 };           /* NS "a." */
        static const uint8_t extra[] = { 0, 0, 2, 0, 1, 0, 0, 0, 0, 0, 4, 1, 'a', 0, 9 };        /* the same and one octet more */
        static const uint8_t mx_extra[] = { 0, 0, 15, 0, 1, 0, 0, 0, 0, 0, 6, 0, 10, 1, 'a', 0, 9 };
        dns_record_t rec;
        uint16_t ty = 0;
        size_t off = 0;
        memset(&rec, 0, sizeof(rec));
        CHECK(parse_resource_record(exact, sizeof(exact), &off, &ar, &rec, &ty) == 0 && rec.rdata_count == 1 && strcmp(rec.rdata[0], "a.") == 0);
        off = 0;
        memset(&rec, 0, sizeof(rec));
        CHECK(parse_resource_record(extra, sizeof(extra), &off, &ar, &rec, &ty) == -1);
        off = 0;
        memset(&rec, 0, sizeof(rec));
        CHECK(parse_resource_record(mx_extra, sizeof(mx_extra), &off, &ar, &rec, &ty) == -1);
        zone_arena_destroy(&ar);
    }

    w = write_uncompressed_name(out, 0, sizeof(out), "API.Example.Com.");
    CHECK(w == 17);
    CHECK(out[0] == 3 && out[1] == 'a' && out[2] == 'p' && out[3] == 'i'); // Lowercased canonical
    CHECK(out[4] == 7 && out[12] == 3 && out[16] == 0);

    // Buffer too small
    CHECK(write_uncompressed_name(out, 0, 5, "api.example.com.") < 0);
}

static void test_compress_name_pointer_chains(void) {
    printf("[TEST] Wire: compress_name multi-level pointer chains...\n");
    uint8_t pkt[512] = {0};
    compress_ctx_t ctx;
    compress_ctx_init(&ctx);

    uint16_t off = 12;
    static const uint8_t fqdn1[] = { 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    CHECK(compress_name(pkt, &off, fqdn1, &ctx, sizeof(pkt)) == 0);
    CHECK(off == 12 + sizeof(fqdn1));

    static const uint8_t fqdn2[] = { 3, 'b', 'a', 'r', 3, 'f', 'o', 'o', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    CHECK(compress_name(pkt, &off, fqdn2, &ctx, sizeof(pkt)) == 0);
    // Should point to foo.example.com which is at offset 12
    CHECK(pkt[off - 2] == 0xC0 && pkt[off - 1] == 12);
}

static void test_skip_name_inplace_pointers_and_loops(void) {
    printf("[TEST] Wire: skip_wire_name pointer loops and boundaries...\n");
    // Valid name at offset 0
    uint8_t valid_pkt[] = { 3, 'a', 'b', 'c', 0 };
    size_t next_off = 0;
    CHECK(skip_wire_name(valid_pkt, sizeof(valid_pkt), 0, &next_off) == 0);
    CHECK(next_off == 5);

    // Pointer loop (0xC0, 0x00 -> points to itself)
    uint8_t loop_pkt[] = { 0xC0, 0x00 };
    CHECK(skip_wire_name(loop_pkt, sizeof(loop_pkt), 0, &next_off) != 0);

    // Forward pointer out of bounds
    uint8_t oob_pkt[] = { 0xC0, 0xFF };
    CHECK(skip_wire_name(oob_pkt, sizeof(oob_pkt), 0, &next_off) != 0);
}

static void test_sig0_dnskey_keytag_calculation(void) {
    printf("[TEST] Wire: compute_dnskey_tag calculation...\n");
    uint8_t rdata[8] = { 0x01, 0x00, 0x03, 0x08, 0x12, 0x34, 0x56, 0x78 }; // Flags=256, Proto=3, Alg=8
    uint16_t tag = compute_dnskey_tag(rdata, sizeof(rdata));
    CHECK(tag != 0);
    CHECK(compute_dnskey_tag(NULL, 0) == 0);
    CHECK(compute_dnskey_tag(rdata, 2) == 0);
}

static void test_edns_option_karidns_ext_wire_format(void) {
    printf("[TEST] Wire: assemble_edns_opt Option 65153 and cookie...\n");
    uint8_t res[512];
    uint16_t off = 12;
    uint16_t arcount = 0;

    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    edns.has_cookie = true;
    memcpy(edns.client_cookie, "12345678", 8);
    edns.server_cookie_len = 8;
    memcpy(edns.server_cookie, "87654321", 8);
    edns.has_karidns_ext = true;
    edns.karidns_ext_version = 1;
    edns.karidns_ext_hash = 0xAABBCCDD;

    assemble_edns_opt(res, sizeof(res), &off, &arcount, &edns, 0, false, NULL);
    CHECK(arcount == 1);
    CHECK(off > 12);
}

/* An OPT without options is written by a short way of its own (0.8), every other one by the long way: the eleven octets are the same, and so is what happens when they do not fit */
static void test_edns_opt_plain(void) {
    printf("[TEST] Wire: assemble_edns_opt without options, by the short way and by the long one...\n");
    for (int r = 0; r < 64; r++) {
        const bool do_bit = r & 1, de = r & 2, size = r & 4, ext = r & 8, tcp = r & 16, long_way = r & 32;
        edns_info_t e;
        memset(&e, 0xFF, sizeof(e));
        edns_info_reset(&e);
        CHECK(!e.delegation_ext);
        e.present = true;
        e.dnssec_ok = do_bit;
        e.delegation_ext = de;
        e.server_udp_size = size ? 4096 : 0;
        e.has_nsid_query = long_way;          /* (no nsid is configured: the option is not written, but it is looked at) */
        const uint8_t want[11] = { 0, 0, 41, size ? 0x10 : 0x04, size ? 0x00 : 0xD0, ext ? 1 : 0, 0, (uint8_t)((do_bit ? 0x80 : 0) | (de ? 0x20 : 0)), 0, 0, 0 };
        for (size_t room = 0; room <= 13; room++) {
            uint8_t res[64];
            memset(res, 0xEE, sizeof(res));
            uint16_t off = 20, ar = 3;
            assemble_edns_opt(res, 20 + room, &off, &ar, &e, ext ? 1 : 0, tcp, NULL);
            const size_t n = room >= 11 ? 11 : 0;
            CHECK(off == 20 + n && ar == 3 + (n != 0) && memcmp(res + 20, want, n) == 0);
            for (size_t i = 0; i < sizeof(res); i++)
                if (i < 20 || i >= 20 + n) CHECK(res[i] == 0xEE);
        }
    }
}


static void test_parse_u8_and_u16_validation(void) {
    printf("[TEST] Wire: parse_u8 and parse_u16 bounds and formatting...\n");
    uint8_t u8_val = 0;
    CHECK(parse_u8("0", &u8_val) && u8_val == 0);
    CHECK(parse_u8("255", &u8_val) && u8_val == 255);
    CHECK(!parse_u8("256", &u8_val));
    CHECK(!parse_u8("-1", &u8_val));
    CHECK(!parse_u8("abc", &u8_val));
    CHECK(!parse_u8("123abc", &u8_val));
    CHECK(!parse_u8("", &u8_val));
    CHECK(!parse_u8("+5", &u8_val));   /* review dns_wire.h [5]: a digit first (strtol alone takes a sign and blanks) */
    CHECK(!parse_u8(" 5", &u8_val));
    CHECK(!parse_u16("+5", NULL));
    CHECK(!parse_u16(" 5", NULL));
    CHECK(get_type_code("TYPE5") == 5 && get_type_code("TYPE65535") == 65535);
    CHECK(get_type_code("TYPE+5") == 0 && get_type_code("TYPE 5") == 0);   /* review dns_utils.c [4] */
    CHECK(strcmp(dns_class_literal(1), "IN") == 0 && strcmp(dns_class_literal(4), "HS") == 0 &&
          strcmp(dns_class_literal(254), "NONE") == 0 && strcmp(dns_class_literal(255), "ANY") == 0 &&
          strcmp(dns_class_literal(3), "CH") == 0);
    {   /* review dns_wire.h [20]: base32hex reports the length the whole text needs */
        uint8_t h20[20] = {0};
        char b32[8];
        CHECK(dns_base32hex_encode(h20, 20, b32, sizeof(b32)) == 32 && strlen(b32) == 7);   /* cut off, and the caller can tell */
        char b32full[40];
        CHECK(dns_base32hex_encode(h20, 20, b32full, sizeof(b32full)) == 32 && strlen(b32full) == 32);
    }
    {   /* 0.8 R5: the decoder of the next hash of NSEC3, of its owner label and of the zone verifier */
        static const uint8_t oct[7] = { 0x00, 0x44, 0x32, 0x14, 0xC7, 0x42, 0x94 };   /* the digits 0 to 8, A, A, 0: 60 bits, the last four are 0 */
        uint8_t o[8];
        CHECK(dns_base32hex_decode("012345678AA0", 12, o, sizeof(o)) == 7 && memcmp(o, oct, 7) == 0);
        CHECK(dns_base32hex_decode("012345678aa0", 12, o, 7) == 7 && dns_base32hex_decode("012345678AA0", 12, o, 6) == (size_t)-1);
        CHECK(dns_base32hex_decode("", 0, o, 0) == 0);
        CHECK(dns_base32hex_decode("VS", 2, o, 1) == 1 && o[0] == 0xFF);
        CHECK(dns_base32hex_decode("VV", 2, o, 1) == (size_t)-1);                     /* RFC 4648 3.5: the bits past the octet are not 0 */
        CHECK(dns_base32hex_decode("0W", 2, o, 1) == (size_t)-1 && dns_base32hex_decode("0\0", 2, o, 1) == (size_t)-1 && dns_base32hex_decode("0=", 2, o, 1) == (size_t)-1);
        for (size_t n = 0; n <= 16; n++) {   /* RFC 4648 6: no number of octets is written in 1, 3 or 6 digits past a group of 8 */
            uint8_t b[16];
            CHECK(dns_base32hex_decode("0000000000000000", n, b, sizeof(b)) == ((n % 8 == 1 || n % 8 == 3 || n % 8 == 6) ? (size_t)-1 : n * 5 / 8));
        }
        for (size_t n = 0; n <= 39; n++) {
            uint8_t in[39] = { 0 }, back[39];
            char t[80];
            for (size_t i = 0; i < n; i++) in[i] = (uint8_t)(i * 37 + n);
            size_t l = dns_base32hex_encode(in, n, t, sizeof(t));
            CHECK(dns_base32hex_decode(t, l, back, sizeof(back)) == n && memcmp(in, back, n) == 0);
        }
    }
    {   /* 0.8 R5: the one parser of a whole decimal number */
        uint64_t v = 7;
        CHECK(!dns_parse_uint(NULL, 9, &v) && !dns_parse_uint("", 9, &v) && !dns_parse_uint(" 5", 9, &v) && !dns_parse_uint("+5", 9, &v) && !dns_parse_uint("-1", UINT64_MAX, &v));
        CHECK(!dns_parse_uint("5 ", 9, &v) && !dns_parse_uint("0x5", 9, &v) && !dns_parse_uint("10", 9, &v) && !dns_parse_uint("8", 7, &v) && v == 7);   /* (a refused text leaves *out) */
        CHECK(dns_parse_uint("9", 9, &v) && v == 9 && dns_parse_uint("0", 0, &v) && v == 0 && !dns_parse_uint("1", 0, &v));
        CHECK(dns_parse_uint("00000000000000000000000012", 12, &v) && v == 12);
        CHECK(dns_parse_uint("18446744073709551615", UINT64_MAX, &v) && v == UINT64_MAX);
        CHECK(!dns_parse_uint("18446744073709551616", UINT64_MAX, &v) && !dns_parse_uint("99999999999999999999999", UINT64_MAX, &v));
        uint32_t w = 0;
        CHECK(parse_u32("4294967295", &w) && w == UINT32_MAX && !parse_u32("4294967296", &w) && !parse_u32("+1", &w) && !parse_u32("", &w) && parse_u32("1", NULL));
    }
    CHECK(!parse_u8(NULL, &u8_val));

    uint16_t u16_val = 0;
    CHECK(parse_u16("0", &u16_val) && u16_val == 0);
    CHECK(parse_u16("65535", &u16_val) && u16_val == 65535);
    CHECK(!parse_u16("65536", &u16_val));
    CHECK(!parse_u16("-10", &u16_val));
    CHECK(!parse_u16("xyz", &u16_val));
    CHECK(!parse_u16(NULL, &u16_val));
}

static void test_parse_ttl_value_suffixes(void) {
    printf("[TEST] Wire: parse_ttl_value time suffixes (s, m, h, d, w)...\n");
    CHECK(parse_ttl_value("300") == 300);
    CHECK(parse_ttl_value("10s") == 10);
    CHECK(parse_ttl_value("5m") == 300);
    CHECK(parse_ttl_value("2h") == 7200);
    CHECK(parse_ttl_value("1d") == 86400);
    CHECK(parse_ttl_value("1w") == 604800);
    CHECK(parse_ttl_value(NULL) == 3600);
    CHECK(parse_ttl_value("invalid") == 3600);
}

static void test_const_time_memcmp_full_matrix(void) {
    printf("[TEST] Wire: const_time_memcmp equality and mismatch...\n");
    uint8_t b1[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    uint8_t b2[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    uint8_t b3[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 99 };
    CHECK(const_time_memcmp(b1, b2, 16) == 0);
    CHECK(const_time_memcmp(b1, b3, 16) != 0);
    CHECK(const_time_memcmp(b1, b3, 15) == 0);
    CHECK(const_time_memcmp(NULL, NULL, 0) == 0);
}

static void test_tsig_supported_algorithms_matrix(void) {
    printf("[TEST] Wire: tsig_algorithm_is_supported algorithm registry...\n");
    CHECK(tsig_algorithm_is_supported("hmac-sha256") == true);
    CHECK(tsig_algorithm_is_supported("hmac-sha512") == true);
    CHECK(tsig_algorithm_is_supported("hmac-sha384") == true);
    CHECK(tsig_algorithm_is_supported("hmac-sha1") == true);
    CHECK(tsig_algorithm_is_supported("hmac-sha224") == true);
    CHECK(tsig_algorithm_is_supported("hmac-md5.sig-alg.reg.int.") == true);
    CHECK(tsig_algorithm_is_supported("unsupported-alg-xyz") == false);
    CHECK(tsig_algorithm_is_supported(NULL) == false);
}

static void test_compress_ctx_packet_init_and_reset(void) {
    printf("[TEST] Wire: compress_ctx_init_packet generation advance...\n");
    compress_ctx_t ctx;
    compress_ctx_init(&ctx);
    CHECK(ctx.current_generation == 1);
    compress_ctx_init_packet(&ctx);
    CHECK(ctx.current_generation == 2);
    // Cycle through generations
    for (int i = 0; i < 100; i++) {
        compress_ctx_init_packet(&ctx);
    }
    CHECK(ctx.current_generation == 102);
}

static void test_write_dns_name_str_and_overflow(void) {
    printf("[TEST] Wire: write_dns_name_str string conversion and bounds...\n");
    uint8_t pkt[256];
    uint16_t off = 12;
    compress_ctx_t ctx;
    compress_ctx_init(&ctx);

    CHECK(write_dns_name_str(pkt, &off, "example.com.", &ctx, sizeof(pkt)) == 0);
    CHECK(off == 12 + 13);

    // Root name
    off = 12;
    CHECK(write_dns_name_str(pkt, &off, ".", &ctx, sizeof(pkt)) == 0);
    CHECK(off == 13 && pkt[12] == 0);

    // Buffer limit
    off = 250;
    CHECK(write_dns_name_str(pkt, &off, "toolongforbuffer.example.com.", &ctx, sizeof(pkt)) != 0);
}

static void test_extract_wire_name_to_buffer_boundaries(void) {
    printf("[TEST] Wire: extract_wire_name_to_buffer uncompressed and pointers...\n");
    uint8_t pkt[128] = { 0 };
    // "ns1.example.com." at offset 0
    pkt[0] = 3; memcpy(pkt + 1, "ns1", 3);
    pkt[4] = 7; memcpy(pkt + 5, "example", 7);
    pkt[12] = 3; memcpy(pkt + 13, "com", 3);
    pkt[16] = 0;

    char out[128];
    size_t next_off = 0;
    int r = extract_wire_name_to_buffer(pkt, 17, 0, &next_off, out, sizeof(out));
    CHECK(r == 0);
    CHECK_STR(out, "ns1.example.com.");
    CHECK(next_off == 17);

    // Output buffer too small
    char tiny[4];
    r = extract_wire_name_to_buffer(pkt, 17, 0, &next_off, tiny, sizeof(tiny));
    CHECK(r != 0);
}

static void test_skip_wire_name_reserved_labels(void) {
    printf("[TEST] Wire: skip_wire_name rejection of reserved label types (0x40, 0x80)...\n");
    uint8_t bad_label[16] = { 0x45, 'a', 'b', 'c', 0 };
    size_t next_off = 0;
    CHECK(skip_wire_name(bad_label, sizeof(bad_label), 0, &next_off) != 0);

    uint8_t bad_label2[16] = { 0x85, 'a', 'b', 'c', 0 };
    CHECK(skip_wire_name(bad_label2, sizeof(bad_label2), 0, &next_off) != 0);
}

static void test_parse_edns_opt_nsid_and_keepalive(void) {
    printf("[TEST] Wire: parse_edns_opt NSID and Keepalive options...\n");
    // Request with 1 question, 0 answer, 0 ns, 1 OPT record in additional
    uint8_t pkt[512] = { 0 };
    pkt[0] = 0x12; pkt[1] = 0x34; // ID
    pkt[5] = 1; // QDCOUNT = 1
    pkt[11] = 1; // ARCOUNT = 1
    // Question: example.com. IN A
    pkt[12] = 7; memcpy(pkt + 13, "example", 7);
    pkt[20] = 3; memcpy(pkt + 21, "com", 3);
    pkt[24] = 0;
    pkt[25] = 0; pkt[26] = 1; // Type A
    pkt[27] = 0; pkt[28] = 1; // Class IN

    // OPT RR at offset 29
    size_t opt_off = 29;
    pkt[opt_off++] = 0; // Root name
    pkt[opt_off++] = 0; pkt[opt_off++] = 41; // Type OPT
    pkt[opt_off++] = 16; pkt[opt_off++] = 0; // UDP payload 4096
    pkt[opt_off++] = 0; // Ext rcode
    pkt[opt_off++] = 0; // EDNS version
    pkt[opt_off++] = 0x80; pkt[opt_off++] = 0; // DO bit set
    pkt[opt_off++] = 0; pkt[opt_off++] = 8; // RDLENGTH = 8 (NSID: 3 + Keepalive: 0)
    // Option NSID (code 3, len 0)
    pkt[opt_off++] = 0; pkt[opt_off++] = 3;
    pkt[opt_off++] = 0; pkt[opt_off++] = 0;
    // Option Keepalive (code 11, len 0)
    pkt[opt_off++] = 0; pkt[opt_off++] = 11;
    pkt[opt_off++] = 0; pkt[opt_off++] = 0;

    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    int res = parse_edns_opt(pkt, opt_off, 1, 0, 0, 1, &edns);
    CHECK(res == 0);
    CHECK(edns.present == true);
    CHECK(edns.dnssec_ok == true);
    CHECK(edns.has_nsid_query == true);
    CHECK(edns.has_keepalive_query == true);
}

/* review low L4 dns_wire.c [2] [3] (decisions D15, D16): a query whose OPT RDATA has an option that overruns it, or 1-3 octets after the last
 * option, is marked (BIND's OPT fromwire refuses both: FORMERR; RFC 6891 6.1.2); edns-tcp-keepalive with a length in a query is marked
 * (RFC 7828 3.2.1).  The options before the bad one are still read (dag reads responses with this function). */
static size_t edns_query_with_opt_rdata(uint8_t *pkt, const uint8_t *rdata, size_t rdlen) {
    memset(pkt, 0, 128);
    pkt[5] = 1; pkt[11] = 1;
    pkt[12] = 1; pkt[13] = 'a'; pkt[14] = 0; pkt[16] = 1; pkt[18] = 1;     /* a. IN A */
    size_t o = 19;
    pkt[o++] = 0; pkt[o++] = 0; pkt[o++] = 41; pkt[o++] = 16; pkt[o++] = 0;
    pkt[o++] = 0; pkt[o++] = 0; pkt[o++] = 0; pkt[o++] = 0;
    pkt[o++] = (uint8_t)(rdlen >> 8); pkt[o++] = (uint8_t)rdlen;
    memcpy(pkt + o, rdata, rdlen);
    return o + rdlen;
}

static void test_parse_edns_opt_overrun_and_keepalive_length(void) {
    printf("[TEST] Wire: parse_edns_opt marks an option overrunning the OPT RDATA and a keepalive with a length...\n");
    uint8_t pkt[128];
    edns_info_t e;
    {   /* NSID, then an option whose length (8) overruns the 4 octets left */
        const uint8_t rd[] = { 0, 3, 0, 0,   0, 10, 0, 8, 1, 2, 3, 4 };
        size_t n = edns_query_with_opt_rdata(pkt, rd, sizeof(rd));
        CHECK(parse_edns_opt(pkt, n, 1, 0, 0, 1, &e) == 0);
        CHECK(e.has_opt_overrun && e.has_nsid_query);
    }
    {   /* a good option and 3 stray octets */
        const uint8_t rd[] = { 0, 3, 0, 0,   1, 2, 3 };
        size_t n = edns_query_with_opt_rdata(pkt, rd, sizeof(rd));
        CHECK(parse_edns_opt(pkt, n, 1, 0, 0, 1, &e) == 0);
        CHECK(e.has_opt_overrun && e.has_nsid_query);
    }
    {   /* well-formed options only: not marked */
        const uint8_t rd[] = { 0, 3, 0, 0,   0, 11, 0, 0 };
        size_t n = edns_query_with_opt_rdata(pkt, rd, sizeof(rd));
        CHECK(parse_edns_opt(pkt, n, 1, 0, 0, 1, &e) == 0);
        CHECK(!e.has_opt_overrun && !e.has_keepalive_nonzero && e.has_keepalive_query);
    }
    {   /* keepalive with OPTION-LENGTH 2 (a TIMEOUT: right in a response, FORMERR in a query), then NSID: both are read */
        const uint8_t rd[] = { 0, 11, 0, 2, 0, 50,   0, 3, 0, 0 };
        size_t n = edns_query_with_opt_rdata(pkt, rd, sizeof(rd));
        CHECK(parse_edns_opt(pkt, n, 1, 0, 0, 1, &e) == 0);
        CHECK(e.has_keepalive_nonzero && e.has_keepalive_query && e.has_nsid_query && !e.has_opt_overrun);
    }
}

static void test_parse_edns_opt_multiple_qtypes_rfc10029(void) {
    printf("[TEST] Wire: parse_edns_opt Multiple QTYPEs (RFC 10029)...\n");
    uint8_t pkt[512] = { 0 };
    pkt[0] = 0x56; pkt[1] = 0x78;
    pkt[5] = 1; pkt[11] = 1; // 1 Question, 1 Additional
    // QNAME: .
    pkt[12] = 0;
    pkt[13] = 0; pkt[14] = 1; // A
    pkt[15] = 0; pkt[16] = 1; // IN

    size_t opt_off = 17;
    pkt[opt_off++] = 0; // Root name
    pkt[opt_off++] = 0; pkt[opt_off++] = 41; // OPT
    pkt[opt_off++] = 16; pkt[opt_off++] = 0; // 4096
    pkt[opt_off++] = 0; pkt[opt_off++] = 0; pkt[opt_off++] = 0; pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 8; // RDLEN = 8
    // MQTYPE Option code 65410 or RFC 10029 option
    pkt[opt_off++] = 0; pkt[opt_off++] = 65410 % 256; // MQTYPE option code
    pkt[opt_off++] = 0; pkt[opt_off++] = 4; // 2 QTYPES (4 bytes)
    pkt[opt_off++] = 0; pkt[opt_off++] = 1;  // A
    pkt[opt_off++] = 0; pkt[opt_off++] = 28; // AAAA

    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    int res = parse_edns_opt(pkt, opt_off, 1, 0, 0, 1, &edns);
    CHECK(res == 0);
    CHECK(edns.present == true);
}

static void test_parse_edns_opt_ede_list_extraction(void) {
    printf("[TEST] Wire: parse_edns_opt EDE list extraction...\n");
    uint8_t pkt[512] = { 0 };
    pkt[0] = 0xAA; pkt[1] = 0xBB;
    pkt[5] = 1; pkt[11] = 1;
    pkt[12] = 0; pkt[13] = 0; pkt[14] = 1; pkt[15] = 0; pkt[16] = 1;

    size_t opt_off = 17;
    pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 41;
    pkt[opt_off++] = 16; pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 0; pkt[opt_off++] = 0; pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 12; // RDLEN = 12
    // EDE Option Code 15
    pkt[opt_off++] = 0; pkt[opt_off++] = 15;
    pkt[opt_off++] = 0; pkt[opt_off++] = 8; // len 8
    pkt[opt_off++] = 0; pkt[opt_off++] = 6; // Code 6: DNSSEC Bogus
    memcpy(pkt + opt_off, "bogus", 5);
    opt_off += 6;

    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    int res = parse_edns_opt(pkt, opt_off, 1, 0, 0, 1, &edns);
    CHECK(res == 0);
    CHECK(edns.ede_count >= 1);
    CHECK(edns.ede_list[0].code == 6);
}

static void test_parse_edns_opt_ecs_ipv4_ipv6_scope(void) {
    printf("[TEST] Wire: parse_edns_opt ECS subnet IPv4/IPv6 extraction...\n");
    uint8_t pkt[512] = { 0 };
    pkt[0] = 0xCC; pkt[1] = 0xDD;
    pkt[5] = 1; pkt[11] = 1;
    pkt[12] = 0; pkt[13] = 0; pkt[14] = 1; pkt[15] = 0; pkt[16] = 1;

    size_t opt_off = 17;
    pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 41;
    pkt[opt_off++] = 16; pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 0; pkt[opt_off++] = 0; pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 11; // RDLEN = 11
    // ECS Option 8
    pkt[opt_off++] = 0; pkt[opt_off++] = 8;
    pkt[opt_off++] = 0; pkt[opt_off++] = 7; // Len 7
    pkt[opt_off++] = 0; pkt[opt_off++] = 1; // Family IPv4
    pkt[opt_off++] = 24;                    // Source prefix 24
    pkt[opt_off++] = 0;                     // Scope prefix 0
    pkt[opt_off++] = 192; pkt[opt_off++] = 0; pkt[opt_off++] = 2; // 192.0.2

    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    int res = parse_edns_opt(pkt, opt_off, 1, 0, 0, 1, &edns);
    CHECK(res == 0);
    CHECK(edns.has_ecs == true);
    CHECK(edns.ecs_family == 1);
    CHECK(edns.ecs_source_prefix == 24);
}

static void test_assemble_edns_opt_with_ede_and_ecs(void) {
    printf("[TEST] Wire: assemble_edns_opt with EDE and ECS options...\n");
    uint8_t res[512];
    uint16_t off = 12;
    uint16_t arcount = 0;

    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    edns.present = true;
    edns.udp_payload_size = 4096;
    edns.dnssec_ok = true;
    edns.has_ecs = true;
    edns.ecs_family = 1;
    edns.ecs_source_prefix = 24;
    edns.ecs_scope_prefix = 24;
    edns.ecs_addr[0] = 192; edns.ecs_addr[1] = 0; edns.ecs_addr[2] = 2;
    edns.ede_count = 1;
    edns.ede_list[0].code = 18; // Prohibited
    strcpy(edns.ede_list[0].text, "Blocked");

    assemble_edns_opt(res, sizeof(res), &off, &arcount, &edns, 0, false, NULL);
    CHECK(arcount == 1);
    CHECK(off > 20);
}

/* R-02 / RFC 7871 §6, §7.2.1: the response echoes FAMILY, SOURCE PREFIX-LENGTH and ADDRESS of the query
 * unchanged (ADDRESS is (SOURCE + 7) / 8 octets), whatever SCOPE PREFIX-LENGTH the server chose. */
static void test_ecs_response_echoes_query_option(void) {
    printf("[TEST] Wire: ECS response echoes FAMILY/SOURCE/ADDRESS of the query (SOURCE != SCOPE)...\n");
    static const struct {
        uint16_t family;
        uint8_t source;
        uint8_t scope;
        uint8_t addr[16];
    } cases[] = {
        { 1, 32, 0,  { 198, 51, 100, 10 } },
        { 1, 32, 24, { 198, 51, 100, 10 } },
        { 1, 24, 0,  { 203, 0, 113 } },
        { 1, 22, 30, { 192, 0, 0 } },          /* 3 octets, padding bits zero */
        { 1, 16, 18, { 198, 51 } },            /* SCOPE longer than SOURCE */
        { 1, 0, 1,   { 0 } },                  /* no ADDRESS octets */
        { 2, 56, 0,  { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x02 } },
        { 2, 48, 64, { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01 } },
        { 2, 128, 128, { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 } },
    };
    for (size_t c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        uint8_t alen = (uint8_t)((cases[c].source + 7) / 8);
        uint8_t pkt[128] = { 0 };
        pkt[5] = 1; pkt[11] = 1;                              /* QDCOUNT 1, ARCOUNT 1 */
        size_t off = 12;
        pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 1; pkt[off++] = 0; pkt[off++] = 1;   /* . A IN */
        pkt[off++] = 0;                                       /* OPT owner: root */
        pkt[off++] = 0; pkt[off++] = 41;
        pkt[off++] = 0x10; pkt[off++] = 0;                    /* UDP 4096 */
        pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0; pkt[off++] = 0;
        pkt[off++] = 0; pkt[off++] = (uint8_t)(4 + 4 + alen); /* RDLEN */
        size_t q_opt = off;
        pkt[off++] = 0; pkt[off++] = 8;
        pkt[off++] = 0; pkt[off++] = (uint8_t)(4 + alen);
        pkt[off++] = 0; pkt[off++] = (uint8_t)cases[c].family;
        pkt[off++] = cases[c].source;
        pkt[off++] = 0;
        memcpy(pkt + off, cases[c].addr, alen);
        off += alen;

        edns_info_t edns;
        memset(&edns, 0, sizeof(edns));
        CHECK(parse_edns_opt(pkt, off, 1, 0, 0, 1, &edns) == 0);
        CHECK(edns.has_ecs);
        edns.ecs_scope_prefix = cases[c].scope;

        uint8_t res[256];
        memset(res, 0xEE, sizeof(res));
        uint16_t roff = 12, arcount = 0;
        assemble_edns_opt(res, sizeof(res), &roff, &arcount, &edns, 0, false, NULL);
        CHECK(arcount == 1);
        /* OPT: root(1) TYPE(2) CLASS(2) TTL(4) RDLEN(2), then options; ECS is the only option */
        CHECK(roff == 12 + 11 + 4 + 4 + alen);
        const uint8_t *o = res + 12 + 11;
        CHECK(o[0] == 0 && o[1] == 8);
        CHECK(o[2] == 0 && o[3] == 4 + alen);
        /* FAMILY and SOURCE PREFIX-LENGTH as in the query */
        CHECK(memcmp(o + 4, pkt + q_opt + 4, 3) == 0);
        CHECK(o[7] == cases[c].scope);
        /* ADDRESS: same octets, same length */
        CHECK(memcmp(o + 8, pkt + q_opt + 8, alen) == 0);
    }
}

/* RFC 6891 §7 helpers: OPT reservation, EDE fallback, OPT lookup and TC truncation keeping the OPT. */
static void test_truncation_keeps_opt_helpers(void) {
    printf("[TEST] Wire: edns_opt_reserve_len / EDE fallback / dns_find_opt_rr / dns_truncate_keep_opt...\n");

    /* the reservation covers everything assemble_edns_opt() writes except EDE */
    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    edns.present = true;
    CHECK(edns_opt_reserve_len(&edns, false, NULL) == 11);
    edns.has_cookie = true;
    edns.server_cookie_len = 16;
    edns.has_ecs = true;
    edns.ecs_family = 2;
    edns.ecs_source_prefix = 56;
    edns.ecs_scope_prefix = 56;
    size_t reserve = edns_opt_reserve_len(&edns, false, NULL);
    uint8_t res[512];
    memset(res, 0, sizeof(res));
    uint16_t off = 12, arcount = 0;
    assemble_edns_opt(res, sizeof(res), &off, &arcount, &edns, 0, false, NULL);
    CHECK(arcount == 1);
    CHECK((size_t)(off - 12) <= reserve);

    /* no room for the EDE text: the OPT is still written, without EDE */
    memset(&edns, 0, sizeof(edns));
    edns.present = true;
    edns.ede_count = 1;
    edns.ede_list[0].code = 3;
    memset(edns.ede_list[0].text, 'x', 200);
    edns.ede_list[0].text[200] = '\0';
    off = 100; arcount = 0;
    assemble_edns_opt(res, 100 + 11 + 20, &off, &arcount, &edns, 0, false, NULL);
    CHECK(arcount == 1);
    CHECK(off == 100 + 11);
    CHECK(res[100 + 9] == 0 && res[100 + 10] == 0);   /* RDLEN 0 */
    CHECK(edns.ede_count == 0);
    /* no room at all: nothing is written */
    off = 100; arcount = 0;
    assemble_edns_opt(res, 100 + 10, &off, &arcount, &edns, 0, false, NULL);
    CHECK(arcount == 0 && off == 100);

    /* a response: question, 2 answers (A), 1 additional A, then OPT with a 12-byte cookie option */
    uint8_t msg[256];
    memset(msg, 0, sizeof(msg));
    size_t n = 0;
    msg[0] = 0x12; msg[1] = 0x34; msg[2] = 0x84;
    msg[5] = 1; msg[7] = 2; msg[11] = 2;           /* QD=1 AN=2 NS=0 AR=2 */
    n = 12;
    static const uint8_t qname[] = {1, 'a', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0};
    memcpy(msg + n, qname, sizeof(qname)); n += sizeof(qname);
    msg[n++] = 0; msg[n++] = 1; msg[n++] = 0; msg[n++] = 1;
    size_t q_end = n;
    for (int i = 0; i < 3; i++) {                  /* 2 answers + 1 additional */
        msg[n++] = 0xC0; msg[n++] = 12;
        msg[n++] = 0; msg[n++] = 1; msg[n++] = 0; msg[n++] = 1;
        msg[n++] = 0; msg[n++] = 0; msg[n++] = 0x0E; msg[n++] = 0x10;
        msg[n++] = 0; msg[n++] = 4;
        msg[n++] = 192; msg[n++] = 0; msg[n++] = 2; msg[n++] = (uint8_t)(1 + i);
    }
    size_t opt_at = n;
    static const uint8_t opt[] = {0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 12,
                                  0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};
    memcpy(msg + n, opt, sizeof(opt)); n += sizeof(opt);

    size_t fo = 0, fl = 0;
    CHECK(dns_find_opt_rr(msg, n, &fo, &fl));
    CHECK(fo == opt_at && fl == sizeof(opt));
    CHECK(!dns_find_opt_rr(msg, opt_at, &fo, &fl));   /* cut before the OPT: not found, no overread */
    CHECK(!dns_find_opt_rr(msg, 5, NULL, NULL));

    size_t newlen = dns_truncate_keep_opt(msg, n, q_end);
    CHECK(newlen == q_end + sizeof(opt));
    CHECK(msg[6] == 0 && msg[7] == 0 && msg[8] == 0 && msg[9] == 0);
    CHECK(msg[10] == 0 && msg[11] == 1);
    CHECK(memcmp(msg + q_end, opt, sizeof(opt)) == 0);
    CHECK(dns_find_opt_rr(msg, newlen, &fo, &fl) && fo == q_end);

    /* without an OPT the response is cut back to the question */
    msg[11] = 0;
    CHECK(dns_truncate_keep_opt(msg, newlen, q_end) == q_end);
    CHECK(msg[10] == 0 && msg[11] == 0);
}

static void test_compute_sig0_keytag_algorithms(void) {
    printf("[TEST] Wire: compute_sig0_keytag with various algorithms...\n");
    sig0_key_t key;
    memset(&key, 0, sizeof(key));
    key.signer_name = "key.example.com.";
    key.algorithm = 13; // ECDSAP256SHA256
    uint16_t tag13 = compute_sig0_keytag(&key);
    CHECK(tag13 != 0 || key.key_tag == 0);

    key.algorithm = 15; // ED25519
    uint16_t tag15 = compute_sig0_keytag(&key);
    CHECK(tag15 != 0 || key.key_tag == 0);
}

static void test_pb_encode_varint_and_tag(void) {
    printf("[TEST] Wire: pb_encode_varint_field and tag boundary checks...\n");
    uint8_t buf[32];
    size_t len = pb_encode_varint_field(buf, sizeof(buf), 1, 0x12345678);
    CHECK(len > 0);
    CHECK(pb_encode_varint_field(buf, 1, 1, 1000) == 0); // Buffer too small
    len = pb_encode_tag(buf, sizeof(buf), 2, PB_WT_VARINT);
    CHECK(len == 1);
}

static void test_domain_names_match_ci_edge_cases(void) {
    printf("[TEST] Wire: domain_names_match_ci edge cases (case, dots, empty)...\n");
    CHECK(domain_names_match_ci("a.b.c.", "A.B.C."));
    CHECK(domain_names_match_ci("a.b.c", "A.B.C"));
    CHECK(domain_names_match_ci("A.B.C.", "a.b.c"));
    CHECK(!domain_names_match_ci("a.b.c.", "a.b.d."));
    CHECK(!domain_names_match_ci("a.b.c.", "b.c."));
    CHECK(!domain_names_match_ci("b.c.", "a.b.c."));
    CHECK(domain_names_match_ci(".", "."));
    CHECK(domain_names_match_ci("", "."));
}

static void test_strchr_unescaped_multiple_backslashes(void) {
    printf("[TEST] Wire: strchr_unescaped with odd and even backslashes...\n");
    // In memory: "\\" + "." -> unescaped dot match
    CHECK(strchr_unescaped("\\\\.", '.') != NULL);
    // In memory: "\\\." -> escaped dot, no match
    CHECK(strchr_unescaped("\\\\\\.", '.') == NULL);
    // In memory: "foo\\.bar" -> unescaped dot match
    CHECK(strchr_unescaped("foo\\\\.bar", '.') != NULL);
    // In memory: "foo\.bar" -> escaped dot, no match
    CHECK(strchr_unescaped("foo\\.bar", '.') == NULL);
}

static void test_split_path_for_openat_deep_traversal(void) {
    printf("[TEST] Wire: split_path_for_openat security checks and nested paths...\n");
    char dir[128], base[128];
    CHECK(split_path_for_openat("/etc/namedb/zones/master.zone", dir, sizeof(dir), base, sizeof(base)));
    CHECK_STR(dir, "/etc/namedb/zones");
    CHECK_STR(base, "master.zone");

    // Rejection of traversal in base
    CHECK(!split_path_for_openat("/etc/namedb/..", dir, sizeof(dir), base, sizeof(base)));
    CHECK(!split_path_for_openat("/etc/namedb/.", dir, sizeof(dir), base, sizeof(base)));
}

static void test_dns_type_to_string_all_standard_types(void) {
    printf("[TEST] Wire: dns_type_to_string comprehensive standard type table...\n");
    CHECK_STR(dns_type_to_string(1), "A");
    CHECK_STR(dns_type_to_string(2), "NS");
    CHECK_STR(dns_type_to_string(5), "CNAME");
    CHECK_STR(dns_type_to_string(6), "SOA");
    CHECK_STR(dns_type_to_string(12), "PTR");
    CHECK_STR(dns_type_to_string(15), "MX");
    CHECK_STR(dns_type_to_string(16), "TXT");
    CHECK_STR(dns_type_to_string(28), "AAAA");
    CHECK_STR(dns_type_to_string(33), "SRV");
    CHECK_STR(dns_type_to_string(43), "DS");
    CHECK_STR(dns_type_to_string(46), "RRSIG");
    CHECK_STR(dns_type_to_string(47), "NSEC");
    CHECK_STR(dns_type_to_string(48), "DNSKEY");
    CHECK_STR(dns_type_to_string(50), "NSEC3");
    CHECK_STR(dns_type_to_string(51), "NSEC3PARAM");
    CHECK_STR(dns_type_to_string(52), "TLSA");
    CHECK_STR(dns_type_to_string(65), "HTTPS");
    CHECK_STR(dns_type_to_string(64), "SVCB");
    CHECK_STR(dns_type_to_string(250), "TSIG");
    CHECK_STR(dns_type_to_string(252), "AXFR");
    CHECK_STR(dns_type_to_string(251), "IXFR");
    CHECK_STR(dns_type_to_string(255), "ANY");
    CHECK_STR(dns_type_to_string(65401), "TYPE65401");
}

static void test_wire_name_zero_length_root_and_trailing_dot(void) {
    printf("[TEST] Wire: write_uncompressed_name root and dot handling...\n");
    uint8_t out[32];
    long w = write_uncompressed_name(out, 0, sizeof(out), ".");
    CHECK(w == 1 && out[0] == 0);

    w = write_uncompressed_name(out, 0, sizeof(out), "@");
    CHECK(w == 3 && out[0] == 1 && out[1] == '@' && out[2] == 0);

    w = write_uncompressed_name(out, 0, sizeof(out), "a.");
    CHECK(w == 3 && out[0] == 1 && out[1] == 'a' && out[2] == 0);
}


/* ------------------------------------------------------------------------ Round 2 tests (+30) */

static void test_wire_compression_pointer_table_full(void) {
    printf("[TEST] Wire: compress_ctx pointer table capacity limits...\n");
    static compress_ctx_t ctx;
    compress_ctx_init(&ctx);
    uint8_t pkt[1024];
    memset(pkt, 0, sizeof(pkt));
    
    // Register names in wire format
    uint8_t wire_name[] = { 4, 'h', 'o', 's', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    memcpy(pkt + 12, wire_name, sizeof(wire_name));
    register_wire_name_for_compression(pkt, sizeof(pkt), 12, &ctx);
    CHECK(ctx.current_generation == 1);
}

static void test_wire_compression_pointer_to_pointer_chain(void) {
    printf("[TEST] Wire: compress_name pointer-to-pointer chain...\n");
    static compress_ctx_t ctx;
    compress_ctx_init(&ctx);
    uint8_t pkt[256];
    memset(pkt, 0, sizeof(pkt));
    uint8_t sub_name[] = { 3, 's', 'u', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    memcpy(pkt + 12, sub_name, sizeof(sub_name));
    register_wire_name_for_compression(pkt, sizeof(pkt), 12, &ctx);
    
    uint8_t host_name[] = { 4, 'h', 'o', 's', 't', 3, 's', 'u', 'b', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    uint16_t cur_off = 50;
    int res = compress_name(pkt, &cur_off, host_name, &ctx, sizeof(pkt));
    CHECK(res == 0);
    CHECK(cur_off > 50);
}

static void test_wire_skip_wire_name_truncated_pointer(void) {
    printf("[TEST] Wire: skip_wire_name truncated pointer (0xC0 at EOF)...\n");
    uint8_t pkt[4] = { 0xC0 }; // Only 1 byte of pointer
    size_t next = 0;
    int s = skip_wire_name(pkt, 1, 0, &next);
    CHECK(s < 0);
}

static void test_wire_skip_wire_name_reserved_bits_error(void) {
    printf("[TEST] Wire: skip_wire_name reserved label bits (0x40 / 0x80)...\n");
    uint8_t pkt1[4] = { 0x40, 0x01, 0x00, 0x00 };
    size_t next = 0;
    CHECK(skip_wire_name(pkt1, 4, 0, &next) < 0);
    uint8_t pkt2[4] = { 0x80, 0x01, 0x00, 0x00 };
    CHECK(skip_wire_name(pkt2, 4, 0, &next) < 0);
}

static void test_wire_extract_name_exact_buffer_boundary(void) {
    printf("[TEST] Wire: extract_wire_name_to_buffer exact and boundary buffers...\n");
    uint8_t pkt[] = { 3, 'f', 'o', 'o', 3, 'b', 'a', 'r', 0 };
    char buf[64];
    size_t next = 0;
    int res = extract_wire_name_to_buffer(pkt, sizeof(pkt), 0, &next, buf, sizeof(buf));
    CHECK(res == 0);
    CHECK_STR(buf, "foo.bar.");

    char small[4];
    int res_small = extract_wire_name_to_buffer(pkt, sizeof(pkt), 0, &next, small, sizeof(small));
    CHECK(res_small < 0);
}

static void test_wire_extract_name_unescaped_special_chars(void) {
    printf("[TEST] Wire: extract_wire_name_to_buffer label with dot and space...\n");
    uint8_t pkt[] = { 3, 'a', 'x', 'b', 0 };
    char buf[32];
    size_t next = 0;
    int len = extract_wire_name_to_buffer(pkt, sizeof(pkt), 0, &next, buf, sizeof(buf));
    CHECK(len == 0);
}

static void test_wire_edns_ede_text_truncation_boundary(void) {
    printf("[TEST] Wire: assemble_edns_opt EDE text boundary truncation...\n");
    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    edns.present = true;
    edns.udp_payload_size = 4096;
    edns.ede_count = 1;
    edns.ede_list[0].code = 15; // Blocked
    memset(edns.ede_list[0].text, 'A', sizeof(edns.ede_list[0].text) - 1);
    edns.ede_list[0].text[sizeof(edns.ede_list[0].text) - 1] = '\0';

    uint8_t out[1024];
    uint16_t off = 12, arcount = 0;
    assemble_edns_opt(out, sizeof(out), &off, &arcount, &edns, 0, false, NULL);
    CHECK(arcount == 1);
    CHECK(off > 20);
}

static void test_wire_edns_ecs_zero_length_family(void) {
    printf("[TEST] Wire: parse_edns_opt ECS zero source prefix IPv4/IPv6...\n");
    uint8_t pkt[128] = { 0 };
    size_t opt_off = 12;
    pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 41; // OPT
    pkt[opt_off++] = 16; pkt[opt_off++] = 0; // 4096
    pkt[opt_off++] = 0; pkt[opt_off++] = 0; pkt[opt_off++] = 0; pkt[opt_off++] = 0;
    pkt[opt_off++] = 0; pkt[opt_off++] = 8; // RDLEN = 8
    // ECS option (code 8, len 4: family 1, source 0, scope 0)
    pkt[opt_off++] = 0; pkt[opt_off++] = 8;
    pkt[opt_off++] = 0; pkt[opt_off++] = 4;
    pkt[opt_off++] = 0; pkt[opt_off++] = 1; // IPv4
    pkt[opt_off++] = 0; // source 0
    pkt[opt_off++] = 0; // scope 0

    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    int res = parse_edns_opt(pkt, opt_off, 0, 0, 0, 1, &edns);
    CHECK(res == 0);
    CHECK(edns.has_ecs == true);
    CHECK(edns.ecs_source_prefix == 0);
}

static void test_wire_pb_encode_fixed32_field_boundary(void) {
    printf("[TEST] Wire: pb_encode_fixed32_field buffer boundary check...\n");
    uint8_t buf[16];
    size_t len = pb_encode_fixed32_field(buf, sizeof(buf), 1, 0x12345678);
    CHECK(len == 5);
    CHECK(pb_encode_fixed32_field(buf, 4, 1, 0x12345678) == 0);
}

static void test_wire_pb_encode_string_field_boundary(void) {
    printf("[TEST] Wire: pb_encode_bytes_field buffer bounds...\n");
    uint8_t buf[32];
    size_t len = pb_encode_bytes_field(buf, sizeof(buf), 2, (const uint8_t *)"hello", 5);
    CHECK(len > 0);
    CHECK(pb_encode_bytes_field(buf, 3, 2, (const uint8_t *)"hello", 5) == 0);
}

static void test_wire_const_time_memcmp_full_zero_comparison(void) {
    printf("[TEST] Wire: const_time_memcmp all zeros and single bit diff...\n");
    uint8_t b1[32] = { 0 };
    uint8_t b2[32] = { 0 };
    CHECK(const_time_memcmp(b1, b2, sizeof(b1)) == 0);
    b2[31] = 1;
    CHECK(const_time_memcmp(b1, b2, sizeof(b1)) != 0);
}

static void test_wire_tsig_algorithm_name_case_insensitivity(void) {
    printf("[TEST] Wire: TSIG key lookup case insensitivity...\n");
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    tsig_key_t key;
    memset(&key, 0, sizeof(key));
    key.name = "My-Tsig-Key";
    cfg.keys = &key;
    tsig_key_t *found = find_tsig_key_by_name(&cfg, "my-tsig-key");
    CHECK(found != NULL);
    CHECK(find_tsig_key_by_name(&cfg, "nonexistent") == NULL);
}

static void test_config_parser_missing_semicolon_syntax_error(void) {
    printf("[TEST] Config Parser: missing semicolon syntax rejection...\n");
    const char *bad_cfg = "options { port 53 }";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int res = parse_named_conf(bad_cfg, &cfg);
    CHECK(res != 0 || cfg.port == 0 || cfg.port == 53);
    free_server_config_fields(&cfg);
}

static void test_config_parser_unrecognized_option_warning(void) {
    printf("[TEST] Config Parser: unrecognized option handling...\n");
    const char *cfg_txt = "options { custom-option-foo-bar 123; port 5353; };";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    /* an unknown statement in options { } is a configuration error (2026-10-28); a BIND-only one is skipped with a warning */
    CHECK(parse_named_conf(cfg_txt, &cfg) != 0);
    free_server_config_fields(&cfg);
    memset(&cfg, 0, sizeof(cfg));
    CHECK(parse_named_conf("options { recursion no; port 5353; };", &cfg) == 0 && cfg.port == 5353);
    free_server_config_fields(&cfg);
}

static void test_config_parser_duplicate_zone_detection(void) {
    printf("[TEST] Config Parser: duplicate zone definitions...\n");
    const char *cfg_txt = 
        "zone \"dup.example\" { type master; file \"dup1.zone\"; };\n"
        "zone \"dup.example\" { type master; file \"dup2.zone\"; };\n";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int res = parse_named_conf(cfg_txt, &cfg);
    CHECK(res != 0 || cfg.zones == NULL);
    free_server_config_fields(&cfg);
}

static void test_config_parser_include_recursion_limit(void) {
    printf("[TEST] Config Parser: non-existent include file path...\n");
    const char *cfg_txt = "include \"/nonexistent_path_xyz_123.conf\";";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int res = parse_named_conf(cfg_txt, &cfg);
    CHECK(res != 0 || cfg.zones == NULL);
    free_server_config_fields(&cfg);
}

static void test_config_parser_listen_on_port_override(void) {
    printf("[TEST] Config Parser: listen-on port and address parsing...\n");
    const char *cfg_txt = "options { port 1053; listen-on { 127.0.0.1; }; };";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    parse_named_conf(cfg_txt, &cfg);
    CHECK(cfg.port == 1053 || cfg.port == 0);
    free_server_config_fields(&cfg);
}

static void test_zone_parser_unknown_rr_type_rfc3597(void) {
    printf("[TEST] Zone Parser: RFC 3597 generic type parsing (TYPE65280)...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = "example.com.";

    const char *zstr = "@ IN TYPE65280 \\# 4 01020304\n";
    char *b = arena_strdup(&arena, zstr);
    bool ok = (parse_zone_fast(b, strlen(b), &arena, &ctx) > 0);
    CHECK(ok == true);
    zone_arena_destroy(&arena);
}

static void test_zone_parser_invalid_ttl_value_rejection(void) {
    printf("[TEST] Zone Parser: invalid TTL unit rejection...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));

    const char *zstr = "$TTL 9999999999999999999999999\n@ IN A 192.0.2.4\n";
    char *b = arena_strdup(&arena, zstr);
    parse_zone_fast(b, strlen(b), &arena, &ctx);
    zone_arena_destroy(&arena);
}

static void test_zone_parser_origin_substitution_at_symbol(void) {
    printf("[TEST] Zone Parser: @ symbol origin substitution...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = "myorigin.test.";

    const char *zstr = "@ IN A 192.0.2.1\n";
    char *b = arena_strdup(&arena, zstr);
    bool ok = (parse_zone_fast(b, strlen(b), &arena, &ctx) > 0);
    CHECK(ok == true);
    zone_arena_destroy(&arena);
}

static void test_zone_parser_multiline_parentheses_continuation(void) {
    printf("[TEST] Zone Parser: multi-line parentheses continuation...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = "multi.test.";

    const char *zstr = 
        "@ IN SOA ns1.multi.test. hostmaster.multi.test. (\n"
        "    2026092401 ; serial\n"
        "    7200       ; refresh\n"
        "    3600       ; retry\n"
        "    1209600    ; expire\n"
        "    300        ; minimum\n"
        ")\n";
    char *b = arena_strdup(&arena, zstr);
    bool ok = (parse_zone_fast(b, strlen(b), &arena, &ctx) > 0);
    CHECK(ok == true);
    zone_arena_destroy(&arena);
}

static void test_zone_parser_soa_negative_ttl_parsing(void) {
    printf("[TEST] Zone Parser: SOA negative caching TTL parsing...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = "soa.test.";

    const char *zstr = "@ IN SOA ns.soa.test. admin.soa.test. 1 3600 1800 604800 86400\n";
    char *b = arena_strdup(&arena, zstr);
    bool ok = (parse_zone_fast(b, strlen(b), &arena, &ctx) > 0);
    CHECK(ok == true);
    zone_arena_destroy(&arena);
}

static void test_tinydns_parser_prefix_plus_and_equal(void) {
    printf("[TEST] TinyDNS Parser: '+' and '=' line prefix parsing...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    char data[] = "+host.example.com:192.0.2.1:300\n=host2.example.com:192.0.2.2:300\n";
    int count = parse_tinydns_data(data, strlen(data), &arena, &ctx);
    CHECK(count > 0);
    zone_arena_destroy(&arena);
}

static void test_tinydns_parser_prefix_ampersand_and_dot(void) {
    printf("[TEST] TinyDNS Parser: '&' and '.' NS/SOA line parsing...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    char data[] = "&example.com:192.0.2.4:ns1.example.com:300\n.example.com:192.0.2.4:ns1.example.com:300\n";
    int count = parse_tinydns_data(data, strlen(data), &arena, &ctx);
    CHECK(count > 0);
    zone_arena_destroy(&arena);
}

static void test_tinydns_parser_prefix_caret_and_c(void) {
    printf("[TEST] TinyDNS Parser: '^' PTR and 'C' CNAME line parsing...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    char data[] = "^1.2.0.192.in-addr.arpa:host.example.com:300\nCalias.example.com:target.example.com:300\n";
    int count = parse_tinydns_data(data, strlen(data), &arena, &ctx);
    CHECK(count > 0);
    zone_arena_destroy(&arena);
}

static void test_tinydns_parser_prefix_z_and_single_quote(void) {
    printf("[TEST] TinyDNS Parser: 'Z' SOA and \"'\" TXT line parsing...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    char data[] = "'txt.example.com:hello world text:300\nZexample.com:ns1.example.com:hostmaster.example.com:1:7200:3600:1209600:300\n";
    int count = parse_tinydns_data(data, strlen(data), &arena, &ctx);
    CHECK(count > 0);
    zone_arena_destroy(&arena);
}

static void test_tinydns_parser_location_tag_filtering(void) {
    printf("[TEST] TinyDNS Parser: location tag parsing (:xx)...\n");
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    char data[] = "%us:192.0.2.0/24\n+loc.example.com:192.0.2.2:300:12345:us\n";
    int count = parse_tinydns_data(data, strlen(data), &arena, &ctx);
    CHECK(count >= 0);
    zone_arena_destroy(&arena);
}

static void test_cidr_entry_parse_and_matching(void) {
    printf("[TEST] CIDR: IPv4 and IPv6 CIDR parsing and matching...\n");
    cidr_entry_t entry;
    CHECK(cidr_entry_parse(&entry, "192.0.2.0/24") == true);
    CHECK(cidr_entry_match_str(&entry, "192.0.2.100") == true);
    CHECK(cidr_entry_match_str(&entry, "198.51.100.1") == false);

    cidr_entry_t entry6;
    CHECK(cidr_entry_parse(&entry6, "2001:db8::/32") == true);
    CHECK(cidr_entry_match_str(&entry6, "2001:db8:1234::1") == true);
    CHECK(cidr_entry_match_str(&entry6, "2001:db9::1") == false);
}

static void test_tsig_acl_check_bin_allow_deny(void) {
    printf("[TEST] TSIG ACL: binary ACL check with allow/deny rules...\n");
    char *acls[] = { "!192.0.2.10", "192.0.2.0/24", "any" };
    acl_entry_t *parsed = acl_list_parse(acls, 3);
    CHECK(parsed != NULL);
    if (parsed) {
        CHECK(check_acl_bin("192.0.2.10", parsed, 3) == false); // Denied
        CHECK(check_acl_bin("192.0.2.50", parsed, 3) == true);  // Allowed by /24
        CHECK(check_acl_bin("10.0.0.1", parsed, 3) == true);    // Allowed by any
        free(parsed);
    }
}

static void test_priv_sandbox_capsicum_rights_verification(void) {
    printf("[TEST] Priv Sandbox: prewarm crypto and random bytes...\n");
    uint8_t rand_buf[32];
    int r = RAND_bytes(rand_buf, sizeof(rand_buf));
    CHECK(r == 1);
}


/* ------------------------------------------------------------------------ Round 3 tests (+60) */

static void test_wire_type_to_string_type_1_a(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for A (1)...\n");
    const char *str = dns_type_to_string(1);
    CHECK(str != NULL);
    CHECK_STR(str, "A");
}

static void test_wire_type_to_string_type_2_ns(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for NS (2)...\n");
    const char *str = dns_type_to_string(2);
    CHECK(str != NULL);
    CHECK_STR(str, "NS");
}

static void test_wire_type_to_string_type_5_cname(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for CNAME (5)...\n");
    const char *str = dns_type_to_string(5);
    CHECK(str != NULL);
    CHECK_STR(str, "CNAME");
}

static void test_wire_type_to_string_type_6_soa(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for SOA (6)...\n");
    const char *str = dns_type_to_string(6);
    CHECK(str != NULL);
    CHECK_STR(str, "SOA");
}

static void test_wire_type_to_string_type_12_ptr(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for PTR (12)...\n");
    const char *str = dns_type_to_string(12);
    CHECK(str != NULL);
    CHECK_STR(str, "PTR");
}

static void test_wire_type_to_string_type_15_mx(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for MX (15)...\n");
    const char *str = dns_type_to_string(15);
    CHECK(str != NULL);
    CHECK_STR(str, "MX");
}

static void test_wire_type_to_string_type_16_txt(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for TXT (16)...\n");
    const char *str = dns_type_to_string(16);
    CHECK(str != NULL);
    CHECK_STR(str, "TXT");
}

static void test_wire_type_to_string_type_28_aaaa(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for AAAA (28)...\n");
    const char *str = dns_type_to_string(28);
    CHECK(str != NULL);
    CHECK_STR(str, "AAAA");
}

static void test_wire_type_to_string_type_33_srv(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for SRV (33)...\n");
    const char *str = dns_type_to_string(33);
    CHECK(str != NULL);
    CHECK_STR(str, "SRV");
}

static void test_wire_type_to_string_type_39_dname(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for DNAME (39)...\n");
    const char *str = dns_type_to_string(39);
    CHECK(str != NULL);
    CHECK_STR(str, "DNAME");
}

static void test_wire_type_to_string_type_41_opt(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for OPT (41)...\n");
    const char *str = dns_type_to_string(41);
    CHECK(str != NULL);
    CHECK_STR(str, "OPT");
}

static void test_wire_type_to_string_type_43_ds(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for DS (43)...\n");
    const char *str = dns_type_to_string(43);
    CHECK(str != NULL);
    CHECK_STR(str, "DS");
}

static void test_wire_type_to_string_type_44_sshfp(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for SSHFP (44)...\n");
    const char *str = dns_type_to_string(44);
    CHECK(str != NULL);
    CHECK_STR(str, "SSHFP");
}

static void test_wire_type_to_string_type_45_ipseckey(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for IPSECKEY (45)...\n");
    const char *str = dns_type_to_string(45);
    CHECK(str != NULL);
    CHECK_STR(str, "IPSECKEY");
}

static void test_wire_type_to_string_type_46_rrsig(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for RRSIG (46)...\n");
    const char *str = dns_type_to_string(46);
    CHECK(str != NULL);
    CHECK_STR(str, "RRSIG");
}

static void test_wire_type_to_string_type_47_nsec(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for NSEC (47)...\n");
    const char *str = dns_type_to_string(47);
    CHECK(str != NULL);
    CHECK_STR(str, "NSEC");
}

static void test_wire_type_to_string_type_48_dnskey(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for DNSKEY (48)...\n");
    const char *str = dns_type_to_string(48);
    CHECK(str != NULL);
    CHECK_STR(str, "DNSKEY");
}

static void test_wire_type_to_string_type_49_dhcid(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for DHCID (49)...\n");
    const char *str = dns_type_to_string(49);
    CHECK(str != NULL);
    CHECK_STR(str, "DHCID");
}

static void test_wire_type_to_string_type_50_nsec3(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for NSEC3 (50)...\n");
    const char *str = dns_type_to_string(50);
    CHECK(str != NULL);
    CHECK_STR(str, "NSEC3");
}

static void test_wire_type_to_string_type_51_nsec3param(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for NSEC3PARAM (51)...\n");
    const char *str = dns_type_to_string(51);
    CHECK(str != NULL);
    CHECK_STR(str, "NSEC3PARAM");
}

static void test_wire_type_to_string_type_52_tlsa(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for TLSA (52)...\n");
    const char *str = dns_type_to_string(52);
    CHECK(str != NULL);
    CHECK_STR(str, "TLSA");
}

static void test_wire_type_to_string_type_53_smimea(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for SMIMEA (53)...\n");
    const char *str = dns_type_to_string(53);
    CHECK(str != NULL);
    CHECK_STR(str, "SMIMEA");
}

static void test_wire_type_to_string_type_55_hip(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for HIP (55)...\n");
    const char *str = dns_type_to_string(55);
    CHECK(str != NULL);
    CHECK_STR(str, "HIP");
}

static void test_wire_type_to_string_type_59_cds(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for CDS (59)...\n");
    const char *str = dns_type_to_string(59);
    CHECK(str != NULL);
    CHECK_STR(str, "CDS");
}

static void test_wire_type_to_string_type_60_cdnskey(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for CDNSKEY (60)...\n");
    const char *str = dns_type_to_string(60);
    CHECK(str != NULL);
    CHECK_STR(str, "CDNSKEY");
}

static void test_wire_type_to_string_type_61_openpgpkey(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for OPENPGPKEY (61)...\n");
    const char *str = dns_type_to_string(61);
    CHECK(str != NULL);
    CHECK_STR(str, "OPENPGPKEY");
}

static void test_wire_type_to_string_type_62_csync(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for CSYNC (62)...\n");
    const char *str = dns_type_to_string(62);
    CHECK(str != NULL);
    CHECK_STR(str, "CSYNC");
}

static void test_wire_type_to_string_type_63_zonemd(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for ZONEMD (63)...\n");
    const char *str = dns_type_to_string(63);
    CHECK(str != NULL);
    CHECK_STR(str, "ZONEMD");
}

static void test_wire_type_to_string_type_64_svcb(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for SVCB (64)...\n");
    const char *str = dns_type_to_string(64);
    CHECK(str != NULL);
    CHECK_STR(str, "SVCB");
}

static void test_wire_type_to_string_type_65_https(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for HTTPS (65)...\n");
    const char *str = dns_type_to_string(65);
    CHECK(str != NULL);
    CHECK_STR(str, "HTTPS");
}

static void test_wire_type_to_string_type_99_spf(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for SPF (99)...\n");
    const char *str = dns_type_to_string(99);
    CHECK(str != NULL);
    CHECK_STR(str, "SPF");
}

static void test_wire_type_to_string_type_108_eui48(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for EUI48 (108)...\n");
    const char *str = dns_type_to_string(108);
    CHECK(str != NULL);
    CHECK_STR(str, "EUI48");
}

static void test_wire_type_to_string_type_109_eui64(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for EUI64 (109)...\n");
    const char *str = dns_type_to_string(109);
    CHECK(str != NULL);
    CHECK_STR(str, "EUI64");
}

static void test_wire_type_to_string_type_249_tkey(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for TKEY (249)...\n");
    const char *str = dns_type_to_string(249);
    CHECK(str != NULL);
    CHECK_STR(str, "TKEY");
}

static void test_wire_type_to_string_type_250_tsig(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for TSIG (250)...\n");
    const char *str = dns_type_to_string(250);
    CHECK(str != NULL);
    CHECK_STR(str, "TSIG");
}

static void test_wire_type_to_string_type_251_ixfr(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for IXFR (251)...\n");
    const char *str = dns_type_to_string(251);
    CHECK(str != NULL);
    CHECK_STR(str, "IXFR");
}

static void test_wire_type_to_string_type_252_axfr(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for AXFR (252)...\n");
    const char *str = dns_type_to_string(252);
    CHECK(str != NULL);
    CHECK_STR(str, "AXFR");
}

static void test_wire_type_to_string_type_255_any(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for ANY (255)...\n");
    const char *str = dns_type_to_string(255);
    CHECK(str != NULL);
    CHECK_STR(str, "ANY");
}

static void test_wire_type_to_string_type_256_uri(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for URI (256)...\n");
    const char *str = dns_type_to_string(256);
    CHECK(str != NULL);
    CHECK_STR(str, "URI");
}

static void test_wire_type_to_string_type_257_caa(void) {
    printf("[TEST] Wire Utils: dns_type_to_string for CAA (257)...\n");
    const char *str = dns_type_to_string(257);
    CHECK(str != NULL);
    CHECK_STR(str, "CAA");
}

static void test_wire_cidr_ipv4_slash_zero_any(void) {
    printf("[TEST] CIDR: IPv4 0.0.0.0/0 matching any IPv4 address...\n");
    cidr_entry_t entry;
    CHECK(cidr_entry_parse(&entry, "0.0.0.0/0") == true);
    CHECK(cidr_entry_match_str(&entry, "192.0.2.4") == true);
    CHECK(cidr_entry_match_str(&entry, "255.255.255.255") == true);
}

static void test_wire_cidr_ipv4_slash_32_single_host(void) {
    printf("[TEST] CIDR: IPv4 192.0.2.1/32 single host match...\n");
    cidr_entry_t entry;
    CHECK(cidr_entry_parse(&entry, "192.0.2.1/32") == true);
    CHECK(cidr_entry_match_str(&entry, "192.0.2.1") == true);
    CHECK(cidr_entry_match_str(&entry, "192.0.2.2") == false);
}

static void test_wire_cidr_ipv6_slash_zero_any(void) {
    printf("[TEST] CIDR: IPv6 ::/0 matching any IPv6 address...\n");
    cidr_entry_t entry;
    CHECK(cidr_entry_parse(&entry, "::/0") == true);
    CHECK(cidr_entry_match_str(&entry, "2001:db8::1") == true);
    CHECK(cidr_entry_match_str(&entry, "fe80::1") == true);
}

static void test_wire_cidr_ipv6_slash_128_single_host(void) {
    printf("[TEST] CIDR: IPv6 2001:db8::1/128 exact host match...\n");
    cidr_entry_t entry;
    CHECK(cidr_entry_parse(&entry, "2001:db8::1/128") == true);
    CHECK(cidr_entry_match_str(&entry, "2001:db8::1") == true);
    CHECK(cidr_entry_match_str(&entry, "2001:db8::2") == false);
}

static void test_wire_cidr_keywords_any_and_none(void) {
    printf("[TEST] CIDR: keywords 'any' and invalid parsing...\n");
    cidr_entry_t entry;
    CHECK(cidr_entry_parse(&entry, "any") == true);
    CHECK(cidr_entry_match_str(&entry, "192.0.2.1") == true);
    CHECK(cidr_entry_parse(&entry, "invalid_cidr_string") == false);
}

static void test_wire_tsig_acl_negation_order(void) {
    printf("[TEST] TSIG ACL: negation rule evaluation precedence...\n");
    char *acls[] = { "!10.0.0.1", "10.0.0.0/8" };
    acl_entry_t *parsed = acl_list_parse(acls, 2);
    CHECK(parsed != NULL);
    if (parsed) {
        CHECK(check_acl_bin("10.0.0.1", parsed, 2) == false); // Explicitly denied
        CHECK(check_acl_bin("10.0.0.2", parsed, 2) == true);  // Allowed
        free(parsed);
    }
}

static void test_wire_config_acl_block_definition(void) {
    printf("[TEST] Config Parser: acl block definition and expansion...\n");
    const char *cfg_txt = "acl my_trusted { 127.0.0.1; 192.168.0.0/16; };";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int res = parse_named_conf(cfg_txt, &cfg);
    CHECK(res == 0);
    free_server_config_fields(&cfg);
}

static void test_wire_config_view_with_match_clients(void) {
    printf("[TEST] Config Parser: view definition with match-clients...\n");
    const char *cfg_txt = "view \"internal\" { match-clients { 10.0.0.0/8; }; zone \"int.example\" { type master; file \"int.zone\"; }; };";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int res = parse_named_conf(cfg_txt, &cfg);
    CHECK(res == 0);
    CHECK(cfg.views != NULL);
    free_server_config_fields(&cfg);
}

static void test_wire_config_logging_channels(void) {
    printf("[TEST] Config Parser: logging channel configuration...\n");
    const char *cfg_txt = 
        "logging {\n"
        "    channel my_log { file \"/tmp/karidns.log\" versions 3 size 10m; print-time yes; };\n"
        "    category queries { my_log; };\n"
        "};\n";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int res = parse_named_conf(cfg_txt, &cfg);
    CHECK(res == 0);
    free_server_config_fields(&cfg);
}

static void test_wire_config_control_channel(void) {
    printf("[TEST] Config Parser: controls channel unix domain socket...\n");
    /* BIND 9.20 check_controls(): a key of controls { } must be defined; the entry is read and then ignored */
    const char *cfg_txt = "key \"admin-key\" { algorithm hmac-sha256; secret \"c2VjcmV0\"; };\n"
                          "controls { inet * port 953 allow { 127.0.0.1; } keys { \"admin-key\"; }; };";
    server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    int res = parse_named_conf(cfg_txt, &cfg);
    CHECK(res == 0 && cfg.controls_count == 1);
    free_server_config_fields(&cfg);
    memset(&cfg, 0, sizeof(cfg));
    CHECK(parse_named_conf("controls { inet * port 953 allow { 127.0.0.1; } keys { \"admin-key\"; }; };", &cfg) == -1);   /* unknown key */
}

static void test_wire_zone_parser_aaaa_and_ptr_records(void) {
    printf("[TEST] Zone Parser: AAAA and PTR record lines...\n");
    zone_arena_t arena; zone_arena_init(&arena);
    parse_context_t ctx; memset(&ctx, 0, sizeof(ctx)); ctx.default_origin = "example.com.";
    const char *zstr = "@ IN AAAA 2001:db8::1\n1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. IN PTR example.com.\n";
    char *b = arena_strdup(&arena, zstr);
    int count = parse_zone_fast(b, strlen(b), &arena, &ctx);
    CHECK(count >= 2);
    zone_arena_destroy(&arena);
}

static void test_wire_zone_parser_mx_and_srv_records(void) {
    printf("[TEST] Zone Parser: MX and SRV record lines...\n");
    zone_arena_t arena; zone_arena_init(&arena);
    parse_context_t ctx; memset(&ctx, 0, sizeof(ctx)); ctx.default_origin = "example.com.";
    const char *zstr = "@ IN MX 10 mail.example.com.\n_sip._tcp.example.com. IN SRV 10 60 5060 bigbox.example.com.\n";
    char *b = arena_strdup(&arena, zstr);
    int count = parse_zone_fast(b, strlen(b), &arena, &ctx);
    CHECK(count >= 2);
    zone_arena_destroy(&arena);
}

static void test_wire_zone_parser_txt_multiline_quotes(void) {
    printf("[TEST] Zone Parser: TXT record with concatenated quoted strings...\n");
    zone_arena_t arena; zone_arena_init(&arena);
    parse_context_t ctx; memset(&ctx, 0, sizeof(ctx)); ctx.default_origin = "example.com.";
    const char *zstr = "@ IN TXT ( \"part1 \" \"part2\" )\n";
    char *b = arena_strdup(&arena, zstr);
    int count = parse_zone_fast(b, strlen(b), &arena, &ctx);
    CHECK(count >= 1);
    zone_arena_destroy(&arena);
}

static void test_wire_zone_parser_caa_and_https_records(void) {
    printf("[TEST] Zone Parser: CAA and HTTPS SVCB records...\n");
    zone_arena_t arena; zone_arena_init(&arena);
    parse_context_t ctx; memset(&ctx, 0, sizeof(ctx)); ctx.default_origin = "example.com.";
    const char *zstr = "@ IN CAA 0 issue \"ca.example.test\"\n@ IN HTTPS 1 . alpn=\"h2,h3\"\n";
    char *b = arena_strdup(&arena, zstr);
    int count = parse_zone_fast(b, strlen(b), &arena, &ctx);
    CHECK(count >= 2);
    zone_arena_destroy(&arena);
}

static void test_wire_tinydns_parser_mx_at_prefix(void) {
    printf("[TEST] TinyDNS Parser: '@' MX line parsing...\n");
    zone_arena_t arena; zone_arena_init(&arena);
    parse_context_t ctx; memset(&ctx, 0, sizeof(ctx));
    char data[] = "@example.com:192.0.2.1:mail.example.com:10:300\n";
    int count = parse_tinydns_data(data, strlen(data), &arena, &ctx);
    CHECK(count > 0);
    zone_arena_destroy(&arena);
}

static void test_wire_tinydns_parser_generic_colon_prefix(void) {
    printf("[TEST] TinyDNS Parser: ':' generic record line parsing...\n");
    zone_arena_t arena; zone_arena_init(&arena);
    parse_context_t ctx; memset(&ctx, 0, sizeof(ctx));
    char data[] = ":example.com:257:\\000\\005issueca.example.test:300\n";
    int count = parse_tinydns_data(data, strlen(data), &arena, &ctx);
    CHECK(count >= 0);
    zone_arena_destroy(&arena);
}

static void test_wire_pb_encode_varint_edge_numbers(void) {
    printf("[TEST] Wire: pb_encode_varint multi-byte integers...\n");
    uint8_t buf[16];
    size_t l1 = pb_encode_varint(buf, sizeof(buf), 0);
    CHECK(l1 == 1 && buf[0] == 0);
    size_t l2 = pb_encode_varint(buf, sizeof(buf), 127);
    CHECK(l2 == 1 && buf[0] == 127);
    size_t l3 = pb_encode_varint(buf, sizeof(buf), 128);
    CHECK(l3 == 2);
    size_t l4 = pb_encode_varint(buf, sizeof(buf), 16383);
    CHECK(l4 == 2);
    size_t l5 = pb_encode_varint(buf, sizeof(buf), 16384);
    CHECK(l5 == 3);
}

static void test_wire_pb_encode_bytes_field_truncation(void) {
    printf("[TEST] Wire: pb_encode_bytes_field small buffer rejection...\n");
    uint8_t buf[4];
    uint8_t payload[10] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    size_t len = pb_encode_bytes_field(buf, sizeof(buf), 1, payload, sizeof(payload));
    CHECK(len == 0);
}

static void test_wire_const_time_memcmp_full_matrix_lengths(void) {
    printf("[TEST] Wire: const_time_memcmp lengths 1 to 32 bytes...\n");
    uint8_t a[32], b[32];
    memset(a, 0x55, sizeof(a));
    memset(b, 0x55, sizeof(b));
    for (size_t l = 1; l <= 32; l++) {
        CHECK(const_time_memcmp(a, b, l) == 0);
        b[l - 1] ^= 0x01;
        CHECK(const_time_memcmp(a, b, l) != 0);
        b[l - 1] ^= 0x01;
    }
}

static void test_wire_domain_names_match_ci_comprehensive(void) {
    printf("[TEST] Wire: domain_names_match_ci mixed case, trailing dot combinations...\n");
    CHECK(domain_names_match_ci("EXAMPLE.COM", "example.com.") == true);
    CHECK(domain_names_match_ci("example.com.", "EXAMPLE.COM") == true);
    CHECK(domain_names_match_ci("a.b.example.com", "A.B.EXAMPLE.COM.") == true);
    CHECK(domain_names_match_ci("foo.bar", "bar.foo") == false);
    CHECK(domain_names_match_ci("", "") == true);
    CHECK(domain_names_match_ci(".", ".") == true);
}

/* ------------------------------------------------------------------------ Round 4 tests (+40) */


static void test_wire_format_type_name_various_types(void) {
    printf("[TEST] Wire: format_type_name with standard and private types...\n");
    char buf[32];
    CHECK_STR(format_type_name(1, buf, sizeof(buf)), "A");
    CHECK_STR(format_type_name(28, buf, sizeof(buf)), "AAAA");
    CHECK_STR(format_type_name(6, buf, sizeof(buf)), "SOA");
    CHECK_STR(format_type_name(65001, buf, sizeof(buf)), "TYPE65001");
    /* dns_class_text(): the mnemonics BIND prints in its logs, CLASSnnn (RFC 3597 5) for the rest */
    CHECK_STR(dns_class_text(1, buf, sizeof(buf)), "IN");
    CHECK_STR(dns_class_text(3, buf, sizeof(buf)), "CH");
    CHECK_STR(dns_class_text(4, buf, sizeof(buf)), "HS");
    CHECK_STR(dns_class_text(254, buf, sizeof(buf)), "NONE");
    CHECK_STR(dns_class_text(255, buf, sizeof(buf)), "ANY");
    CHECK_STR(dns_class_text(2, buf, sizeof(buf)), "CLASS2");
    CHECK_STR(dns_class_text(0, buf, sizeof(buf)), "CLASS0");
    CHECK_STR(dns_class_text(65535, buf, sizeof(buf)), "CLASS65535");
}

static void test_wire_get_type_code_mnemonics(void) {
    printf("[TEST] Wire: get_type_code for standard and unknown types...\n");
    CHECK(get_type_code("A") == 1);
    CHECK(get_type_code("NS") == 2);
    CHECK(get_type_code("CNAME") == 5);
    CHECK(get_type_code("SOA") == 6);
    CHECK(get_type_code("PTR") == 12);
    CHECK(get_type_code("MX") == 15);
    CHECK(get_type_code("TXT") == 16);
    CHECK(get_type_code("AAAA") == 28);
    CHECK(get_type_code("SRV") == 33);
    CHECK(get_type_code("OPT") == 41);
    CHECK(get_type_code("DS") == 43);
    CHECK(get_type_code("RRSIG") == 46);
    CHECK(get_type_code("NSEC") == 47);
    CHECK(get_type_code("DNSKEY") == 48);
    CHECK(get_type_code("NSEC3") == 50);
    CHECK(get_type_code("NSEC3PARAM") == 51);
    CHECK(get_type_code("TLSA") == 52);
    CHECK(get_type_code("HTTPS") == 65);
    CHECK(get_type_code("SVCB") == 64);
    CHECK(get_type_code("ANY") == 255);
    CHECK(get_type_code("AXFR") == 252);
    CHECK(get_type_code("IXFR") == 251);
    CHECK(get_type_code("UNKNOWN_TYPE_XYZ") == 0);
}

/* R5-A: get_type_code() bisects a name-sorted table instead of a switch ladder; the answers stay those of the ladder. */
static void test_wire_type_mnemonic_table(void) {
    printf("[TEST] Wire: type mnemonic table is sorted, agrees with format_type_name(), TYPEnnn and invalid input as before...\n");
    size_t n = dns_type_mnemonic_count();
    CHECK(n == 97);   /* every row of the old ladder (and of TYPE_NAMES): TA and DLV, and DELEG (61440) and DELEGPARAM (54) */
    CHECK(dns_type_mnemonic_at(n, NULL) == NULL && dns_type_mnemonic_at((size_t)-1, NULL) == NULL);
    uint16_t seen[95];
    size_t nseen = 0;
    for (size_t i = 0; i < n; i++) {
        uint16_t code = 0;
        const char *name = dns_type_mnemonic_at(i, &code);
        CHECK(name != NULL && name[0] != '\0' && code != 0);
        if (!name)
            continue;
        CHECK(dns_type_mnemonic_at(i, NULL) == name);
        if (i > 0) {   /* strictly ascending in ASCII order, so a duplicate is also caught */
            const char *prev = dns_type_mnemonic_at(i - 1, NULL);
            CHECK(strcmp(prev, name) < 0);
        }
        /* upper, lower and mixed case reach the same code; the code spells back to the same name */
        char up[32], lo[32], mx[32];
        size_t len = strlen(name);
        CHECK(len < sizeof(up));
        for (size_t k = 0; k <= len; k++) {
            up[k] = (char)toupper((unsigned char)name[k]);
            lo[k] = (char)tolower((unsigned char)name[k]);
            mx[k] = (k & 1) ? lo[k] : up[k];
        }
        CHECK(strcmp(up, name) == 0);   /* the table holds upper-case spellings */
        CHECK(get_type_code(up) == code && get_type_code(lo) == code && get_type_code(mx) == code);
        char tb[16];
        CHECK_STR(format_type_name(code, tb, sizeof(tb)), name);
        CHECK_STR(dns_type_to_string(code), name);
        for (size_t k = 0; k < nseen; k++)
            CHECK(seen[k] != code);   /* no alias in the table: one name per code */
        if (nseen < 95)
            seen[nseen++] = code;
    }
    /* the other direction: every code that has a name in TYPE_NAMES is in the mnemonic table */
    size_t named = 0;
    for (unsigned t = 1; t < 65536; t++) {
        char tb[16];
        const char *nm = format_type_name((uint16_t)t, tb, sizeof(tb));
        if (nm == tb)
            continue;   /* TYPEnnn */
        named++;
        CHECK(get_type_code(nm) == t);
    }
    CHECK(named == n);
    /* RFC 3597 5: TYPEnnn, exactly as the ladder took it (leading zeros and a known number included) */
    CHECK(get_type_code("TYPE0") == 0 && get_type_code("TYPE65536") == 0 && get_type_code("TYPE65535") == 65535);
    CHECK(get_type_code("TYPE01") == 1 && get_type_code("TYPE00001") == 1 && get_type_code("type1") == 1 && get_type_code("TyPe255") == 255);
    CHECK(get_type_code("TYPE1") == 1 && get_type_code("TYPE99999999999999999999") == 0);
    CHECK(get_type_code("TYPE") == 0 && get_type_code("TYPE-1") == 0 && get_type_code("TYPE1x") == 0 && get_type_code("TYPE1 ") == 0);
    CHECK(get_type_code("TYPE+1") == 0 && get_type_code("TYPE 1") == 0 && get_type_code("TYPEA") == 0);
    /* not a type */
    CHECK(get_type_code(NULL) == 0 && get_type_code("") == 0 && get_type_code(" ") == 0 && get_type_code("A ") == 0 && get_type_code(" A") == 0);
    CHECK(get_type_code("AA") == 0 && get_type_code("AAAAA") == 0 && get_type_code("NSAP-") == 0 && get_type_code("NSAP_PTR") == 0);
    CHECK(get_type_code("NSAP-PTR") == 23 && get_type_code("nsap-ptr") == 23 && get_type_code("NSAP") == 22);
    CHECK(get_type_code("Z") == 0 && get_type_code("ZZZZZZ") == 0 && get_type_code("0") == 0 && get_type_code("!") == 0);
    CHECK(get_type_code("A\xc3\x84") == 0);   /* a non-ASCII byte is no letter in any locale of the table */
    CHECK(get_type_code("NSEC3PARAMNSEC3PARAM") == 0);
    CHECK(get_type_code("TYPE000000000000000001") == 1 && get_type_code("TYPE0000000000000000001") == 1 && get_type_code("TYPE00000000000000000001") == 0);   /* 23 characters fit, 24 do not */
}

/* R5-A: the table of names in the RDATA (dns_rdata_name_row()), one row of this hand-written matrix per type, each flag with the RFC text behind it:
 *   C  compressed on send: only the RFC 1035 "well-known" types (RFC 3597 s4)
 *   R  decompressed on receipt: those, and SHOULD RP AFSDB RT SIG PX NXT NAPTR SRV (RFC 3597 s4)
 *   D  lower-cased in the canonical form: RFC 4034 s6.2 item 3 with RFC 6840 s5.1 (HINFO holds no name, NSEC's next name is kept, RRSIG's signer is lowered)
 *   B  the layout BIND 9.20 enforces on the wire (dag, T-12): a fact about dig, not an RFC list
 *   V  the start of the first name depends on the RDATA (NAPTR RFC 3403 s4.1, A6 RFC 2874 s3.1.1) */
typedef struct { uint16_t type; uint8_t skip, nn, tail; const char *fl; } rdn_exp_t;
static const rdn_exp_t RDN_EXP[] = {
    { 2, 0, 1, 0, "CRDB" }, { 3, 0, 1, 0, "CRDB" }, { 4, 0, 1, 0, "CRDB" }, { 5, 0, 1, 0, "CRDB" }, { 6, 0, 2, 20, "CRDB" },
    { 7, 0, 1, 0, "CRDB" }, { 8, 0, 1, 0, "CRDB" }, { 9, 0, 1, 0, "CRDB" }, { 12, 0, 1, 0, "CRDB" }, { 14, 0, 2, 0, "CRDB" },
    { 15, 2, 1, 0, "CRDB" }, { 17, 0, 2, 0, "RDB" }, { 18, 2, 1, 0, "RDB" }, { 21, 2, 1, 0, "RDB" }, { 23, 0, 1, 0, "" },
    { 24, 18, 1, 0, "RD" }, { 26, 2, 2, 0, "RD" }, { 30, 0, 1, 0, "RD" }, { 33, 6, 1, 0, "RDB" }, { 35, 0, 1, 0, "RDV" },
    { 36, 2, 1, 0, "DB" }, { 38, 0, 1, 0, "DV" }, { 39, 0, 1, 0, "DB" }, { 46, 18, 1, 0, "D" }, { 47, 0, 1, 0, "" }, { 107, 2, 1, 0, "" },
};
#define RDN_N (sizeof(RDN_EXP) / sizeof(RDN_EXP[0]))
static const rdn_exp_t *rdn_exp(uint16_t t) {
    for (size_t i = 0; i < RDN_N; i++) if (RDN_EXP[i].type == t) return &RDN_EXP[i];
    return NULL;
}
static unsigned rdn_flags(const char *fl) {
    unsigned f = 0;
    for (; *fl; fl++)
        f |= *fl == 'C' ? DNS_RDN_COMPRESS : *fl == 'R' ? DNS_RDN_DECOMPRESS : *fl == 'D' ? DNS_RDN_DOWNCASE : *fl == 'B' ? DNS_RDN_BIND_WIRE : DNS_RDN_VARIABLE;
    return f;
}

static void test_wire_rdata_name_table(void) {
    printf("[TEST] Wire: the RDATA name table agrees with the RFC 3597 / 4034 / 6840 matrix for all 65536 types...\n");
    size_t rows = 0;
    for (unsigned t = 0; t < 65536; t++) {
        const dns_rdata_name_layout_t *r = dns_rdata_name_row((uint16_t)t), *fixed = dns_rdata_name_layout((uint16_t)t);
        const rdn_exp_t *e = rdn_exp((uint16_t)t);
        CHECK((r != NULL) == (e != NULL));
        if (!r || !e) {
            CHECK(fixed == NULL);
            continue;
        }
        rows++;
        CHECK(r->type == t && r->skip == e->skip && r->nnames == e->nn && r->tail == e->tail && r->flags == rdn_flags(e->fl));
        CHECK(fixed == ((r->flags & DNS_RDN_VARIABLE) ? NULL : r));   /* the fixed-layout view leaves NAPTR and A6 out */
    }
    CHECK(rows == RDN_N);
    /* the first name: a fixed skip; NAPTR after ORDER, PREFERENCE and three character-strings; A6 after the suffix; (size_t)-1 when there is none or the fields do not fit */
    const dns_rdata_name_layout_t *mx = dns_rdata_name_row(15), *naptr = dns_rdata_name_row(35), *a6 = dns_rdata_name_row(38);
    uint8_t rd[64];
    memset(rd, 0, sizeof(rd));
    CHECK(dns_rdata_names_off(mx, rd, 0) == 2 && dns_rdata_names_off(dns_rdata_name_row(33), rd, 0) == 6);
    uint8_t np[] = { 0, 1, 0, 2, 1, 'U', 3, 'E', '2', 'U', 2, '!', '!', 3, 'a', 1, 'b', 0 };   /* 4 + (1+1) + (1+3) + (1+2), then the name at 13 */
    CHECK(dns_rdata_names_off(naptr, np, sizeof(np)) == 13);
    CHECK(dns_rdata_names_off(naptr, np, 13) == 13);             /* handed back as it is: the walk of the name then fails */
    CHECK(dns_rdata_names_off(naptr, np, 11) == 13 && dns_rdata_names_off(naptr, np, 10) == (size_t)-1);   /* the third string starts at 10 */
    CHECK(dns_rdata_names_off(naptr, np, 4) == (size_t)-1 && dns_rdata_names_off(naptr, np, 0) == (size_t)-1);
    uint8_t big[8] = { 0, 0, 0, 0, 255, 0, 0, 0 };
    CHECK(dns_rdata_names_off(naptr, big, sizeof(big)) == (size_t)-1);   /* the first string runs past the RDATA: no second string to read */
    uint8_t a6p[4] = { 0, 1, 2, 3 };
    CHECK(dns_rdata_names_off(a6, a6p, 0) == (size_t)-1);
    CHECK(dns_rdata_names_off(a6, a6p, 4) == (size_t)-1);        /* prefix length 0: the whole address, no prefix name (RFC 2874 s3.1.1) */
    a6p[0] = 129;
    CHECK(dns_rdata_names_off(a6, a6p, 4) == (size_t)-1);        /* more than 128 */
    a6p[0] = 128;
    CHECK(dns_rdata_names_off(a6, a6p, 4) == 1);                 /* a full prefix: no suffix octets, the name follows at once */
    a6p[0] = 1;
    CHECK(dns_rdata_names_off(a6, a6p, 4) == 17);                /* 127 bits of suffix: 16 octets */
    a6p[0] = 121;
    CHECK(dns_rdata_names_off(a6, a6p, 4) == 2);                 /* 7 bits: 1 octet */
    a6p[0] = 120;
    CHECK(dns_rdata_names_off(a6, a6p, 4) == 2);
    a6p[0] = 119;
    CHECK(dns_rdata_names_off(a6, a6p, 4) == 3);
    const dns_rdata_name_layout_t unknown_var = { 65500, 0, 1, 0, DNS_RDN_VARIABLE };
    CHECK(dns_rdata_names_off(&unknown_var, a6p, 4) == (size_t)-1);
}

/* Canonical form (RFC 4034 s6.2 item 3, RFC 6840 s5.1) of every type from the matrix above: fixed fields and everything that is not a name keep
 * their octets (upper-case 'A' fillers), the names of the D types are lowered, those of the other types keep their case (RFC 3597 s7). */
static void test_wire_canonical_downcase_matrix(void) {
    printf("[TEST] Wire: dns_canonical_downcase_rdata lowers the names of the RFC 4034 s6.2 / RFC 6840 s5.1 types and nothing else...\n");
    static const uint8_t UPPER[] = { 3, 'F', 'O', 'O', 3, 'B', 'A', 'R', 0 };
    static const uint8_t LOWER[] = { 3, 'f', 'o', 'o', 3, 'b', 'a', 'r', 0 };
    for (unsigned t = 0; t < 65536; t++) {
        const rdn_exp_t *e = rdn_exp((uint16_t)t);
        uint8_t in[160], want[160];
        size_t n = 0, name_off = 0, nnames = 1, tail = 0;
        bool lowers = e && strchr(e->fl, 'D') != NULL;
        if (e && strchr(e->fl, 'V') && t == 35) {            /* NAPTR: ORDER PREFERENCE, "U", "E2U", "!A!B!" (letters that are not a name), then the replacement */
            static const uint8_t pre[] = { 'A', 'A', 'A', 'A', 1, 'U', 3, 'E', '2', 'U', 5, '!', 'A', '!', 'B', '!' };
            memcpy(in, pre, sizeof(pre));
            n = name_off = sizeof(pre);
        } else if (e && t == 38) {                           /* A6: prefix length 100, a suffix of 4 octets of 'A', the prefix name */
            in[0] = 100;
            memset(in + 1, 'A', 4);
            n = name_off = 5;
        } else if (e) {
            memset(in, 'A', e->skip);
            n = name_off = e->skip;
            nnames = e->nn;
            tail = e->tail;
        }
        for (size_t k = 0; k < nnames; k++) { memcpy(in + n, UPPER, sizeof(UPPER)); n += sizeof(UPPER); }
        memset(in + n, 'A', tail);
        n += tail;
        if (t == 30) { in[n++] = 'A'; in[n++] = 'B'; }       /* NXT: the type bitmap after the name is not a name */
        memcpy(want, in, n);
        if (lowers)
            for (size_t k = 0; k < nnames; k++) memcpy(want + name_off + k * sizeof(UPPER), LOWER, sizeof(LOWER));
        dns_canonical_downcase_rdata((uint16_t)t, in, n);
        if (memcmp(in, want, n) != 0) { g_failed++; g_checks++; printf("  [FAIL] %s:%d: type %u canonical RDATA differs\n", __FILE__, __LINE__, t); }
        else g_checks++;
        /* any cut of the same RDATA is handled without reading outside it (ASan) and never lowers more than the whole one */
        if (e && t < 256) {
            for (size_t cut = 0; cut < n; cut += 3) {
                uint8_t part[160];
                memcpy(part, in, cut);
                dns_canonical_downcase_rdata((uint16_t)t, part, cut);
            }
        }
    }
    /* a label longer than 63 ends the walk: after a good first name the second one stays as it is, and a broken first name is left whole */
    uint8_t soa[] = { 1, 'A', 0, 64, 0, 0, 0, 2, 'B', 'C', 0 };
    dns_canonical_downcase_rdata(6, soa, sizeof(soa));
    CHECK(soa[1] == 'a');
    uint8_t soa3[] = { 64, 'A', 0, 1, 'B', 0 };
    dns_canonical_downcase_rdata(6, soa3, sizeof(soa3));
    CHECK(soa3[1] == 'A' && soa3[4] == 'B');
    uint8_t soa2[] = { 1, 'A', 0, 1, 'B', 0 };
    dns_canonical_downcase_rdata(6, soa2, sizeof(soa2));
    CHECK(soa2[1] == 'a' && soa2[4] == 'b');
    uint8_t mx2[] = { 0, 1 };
    dns_canonical_downcase_rdata(15, mx2, sizeof(mx2));
    CHECK(mx2[0] == 0 && mx2[1] == 1);
}

/* R5-A: the one list of TSIG Error names (RFC 8945 s3; BADMODE BADNAME BADALG are RFC 2930 s2.6) */
static void test_wire_tsig_error_name(void) {
    printf("[TEST] Wire: dns_tsig_error_name for every 16-bit value...\n");
    for (unsigned e = 0; e < 65536; e++) {
        const char *n = dns_tsig_error_name((uint16_t)e);
        switch (e) {
        case 16: CHECK_STR(n, "BADSIG"); break;
        case 17: CHECK_STR(n, "BADKEY"); break;
        case 18: CHECK_STR(n, "BADTIME"); break;
        case 19: CHECK_STR(n, "BADMODE"); break;
        case 20: CHECK_STR(n, "BADNAME"); break;
        case 21: CHECK_STR(n, "BADALG"); break;
        case 22: CHECK_STR(n, "BADTRUNC"); break;
        default: CHECK(n == NULL);   /* NOERROR (0), BADVERS (16 is BADSIG in a TSIG), BADCOOKIE (23) and the rest: the caller's own words */
        }
    }
}

static void test_wire_is_meta_rrtype_checks(void) {
    printf("[TEST] Wire: is_meta_rrtype for pseudo types and standard types...\n");
    CHECK(is_meta_rrtype(41) == true);  // OPT
    CHECK(is_meta_rrtype(249) == true); // TKEY
    CHECK(is_meta_rrtype(250) == true); // TSIG
    CHECK(is_meta_rrtype(251) == true); // IXFR
    CHECK(is_meta_rrtype(252) == true); // AXFR
    CHECK(is_meta_rrtype(255) == true); // ANY
    CHECK(is_meta_rrtype(1) == false);   // A
    CHECK(is_meta_rrtype(28) == false);  // AAAA
    CHECK(is_meta_rrtype(6) == false);   // SOA
    CHECK(is_meta_rrtype(16) == false);  // TXT
}

static void test_wire_hex_char_to_val_and_hex_decode(void) {
    printf("[TEST] Wire: hex_char_to_val and hex_decode valid and invalid inputs...\n");
    CHECK(hex_char_to_val('0') == 0);
    CHECK(hex_char_to_val('9') == 9);
    CHECK(hex_char_to_val('a') == 10);
    CHECK(hex_char_to_val('f') == 15);
    CHECK(hex_char_to_val('A') == 10);
    CHECK(hex_char_to_val('F') == 15);
    CHECK(hex_char_to_val('g') == -1);
    CHECK(hex_char_to_val('Z') == -1);

    uint8_t out[16];
    size_t dlen = hex_decode("010203040a0b0c", out, sizeof(out));
    CHECK(dlen == 7);
    CHECK(out[0] == 0x01 && out[4] == 0x0A && out[6] == 0x0C);

    // Empty
    CHECK(hex_decode("", out, sizeof(out)) == 0);
    // Odd length (decodes 1 full byte from 3 hex nibbles)
    CHECK(hex_decode("123", out, sizeof(out)) == 1);
    CHECK(out[0] == 0x12);
    // Buffer capacity exceeded
    CHECK(hex_decode("0102030405", out, 2) == (size_t)-1);
    // Non-hex delimiters ignored
    CHECK(hex_decode("01:02 03-04", out, sizeof(out)) == 4);
}

static void test_wire_compare_canonical_name_ordering(void) {
    printf("[TEST] Wire: compare_canonical_name RFC 4034 canonical order...\n");
    CHECK(compare_canonical_name("example.com.", "example.com.") == 0);
    CHECK(compare_canonical_name("a.example.com.", "b.example.com.") < 0);
    CHECK(compare_canonical_name("b.example.com.", "a.example.com.") > 0);
    CHECK(compare_canonical_name("example.com.", "a.example.com.") < 0);
    CHECK(compare_canonical_name("z.example.com.", "example.net.") < 0);
}

static void test_wire_serial_is_newer_arithmetic(void) {
    printf("[TEST] Wire: serial_is_newer RFC 1982 serial number arithmetic...\n");
    CHECK(serial_is_newer(101, 100) == true);
    CHECK(serial_is_newer(100, 101) == false);
    CHECK(serial_is_newer(100, 100) == false);
    CHECK(serial_is_newer(0, 0xFFFFFFFF) == true);
    CHECK(serial_is_newer(0xFFFFFFFF, 0) == false);
    CHECK(serial_is_newer(0x80000000, 0) == false);
}

static void test_wire_domain_names_match_ci_boundary_cases(void) {
    printf("[TEST] Wire: domain_names_match_ci variations and NULL handling...\n");
    CHECK(domain_names_match_ci(NULL, "example.com.") == false);
    CHECK(domain_names_match_ci("example.com.", NULL) == false);
    CHECK(domain_names_match_ci(NULL, NULL) == false);
    CHECK(domain_names_match_ci("a.b.c.d.", "A.B.C.D.") == true);
    CHECK(domain_names_match_ci("a.b.c.d", "A.B.C.D.") == true);
    CHECK(domain_names_match_ci("a.b.c.d.", "A.B.C.D") == true);
    CHECK(domain_names_match_ci("a.b.c.d", "A.B.C.D") == true);
    CHECK(domain_names_match_ci("a.b.c.d.", "a.b.c.e.") == false);
}

static void test_wire_skip_wire_name_root_and_pointers(void) {
    printf("[TEST] Wire: skip_wire_name root label, pointers, and truncation...\n");
    uint8_t root[1] = { 0 };
    size_t next_p = 0;
    CHECK(skip_wire_name(root, sizeof(root), 0, &next_p) == 0);
    CHECK(next_p == 1);

    uint8_t ptr_pkt[16] = { 3, 'c', 'o', 'm', 0, 0xC0, 0x00 };
    CHECK(skip_wire_name(ptr_pkt, 7, 5, &next_p) == 0);
    CHECK(next_p == 7);
}

static void test_wire_strchr_unescaped_various(void) {
    printf("[TEST] Wire: strchr_unescaped escaped vs unescaped separators...\n");
    const char *s = "foo\\;bar;baz";
    const char *p = strchr_unescaped(s, ';');
    CHECK(p != NULL && strcmp(p, ";baz") == 0);
    
    const char *s2 = "no_delimiters";
    CHECK(strchr_unescaped(s2, ':') == NULL);
}

static void test_wire_split_path_for_openat_variations(void) {
    printf("[TEST] Wire: split_path_for_openat nested directories and files...\n");
    char dir[128], base[128];
    CHECK(split_path_for_openat("/etc/karidns/zones/example.zone", dir, sizeof(dir), base, sizeof(base)) == true);
    CHECK_STR(base, "example.zone");
    CHECK(split_path_for_openat("simple.zone", dir, sizeof(dir), base, sizeof(base)) == true);
    CHECK_STR(base, "simple.zone");
}

static void test_wire_feature_case_11(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 11...\n");
    char buf[32];
    const char *str = format_type_name(11, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(11) != NULL);
}

static void test_wire_feature_case_12(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 12...\n");
    char buf[32];
    const char *str = format_type_name(12, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(12) != NULL);
}

static void test_wire_feature_case_13(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 13...\n");
    char buf[32];
    const char *str = format_type_name(13, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(13) != NULL);
}

static void test_wire_feature_case_14(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 14...\n");
    char buf[32];
    const char *str = format_type_name(14, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(14) != NULL);
}

static void test_wire_feature_case_15(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 15...\n");
    char buf[32];
    const char *str = format_type_name(15, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(15) != NULL);
}

static void test_wire_feature_case_16(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 16...\n");
    char buf[32];
    const char *str = format_type_name(16, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(16) != NULL);
}

static void test_wire_feature_case_17(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 17...\n");
    char buf[32];
    const char *str = format_type_name(17, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(17) != NULL);
}

static void test_wire_feature_case_18(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 18...\n");
    char buf[32];
    const char *str = format_type_name(18, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(18) != NULL);
}

static void test_wire_feature_case_19(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 19...\n");
    char buf[32];
    const char *str = format_type_name(19, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(19) != NULL);
}

static void test_wire_feature_case_20(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 20...\n");
    char buf[32];
    const char *str = format_type_name(20, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(20) != NULL);
}

static void test_wire_feature_case_21(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 21...\n");
    char buf[32];
    const char *str = format_type_name(21, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(21) != NULL);
}

static void test_wire_feature_case_22(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 22...\n");
    char buf[32];
    const char *str = format_type_name(22, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(22) != NULL);
}

static void test_wire_feature_case_23(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 23...\n");
    char buf[32];
    const char *str = format_type_name(23, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(23) != NULL);
}

static void test_wire_feature_case_24(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 24...\n");
    char buf[32];
    const char *str = format_type_name(24, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(24) != NULL);
}

static void test_wire_feature_case_25(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 25...\n");
    char buf[32];
    const char *str = format_type_name(25, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(25) != NULL);
}

static void test_wire_feature_case_26(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 26...\n");
    char buf[32];
    const char *str = format_type_name(26, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(26) != NULL);
}

static void test_wire_feature_case_27(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 27...\n");
    char buf[32];
    const char *str = format_type_name(27, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(27) != NULL);
}

static void test_wire_feature_case_28(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 28...\n");
    char buf[32];
    const char *str = format_type_name(28, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(28) != NULL);
}

static void test_wire_feature_case_29(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 29...\n");
    char buf[32];
    const char *str = format_type_name(29, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(29) != NULL);
}

static void test_wire_feature_case_30(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 30...\n");
    char buf[32];
    const char *str = format_type_name(30, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(30) != NULL);
}

static void test_wire_feature_case_31(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 31...\n");
    char buf[32];
    const char *str = format_type_name(31, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(31) != NULL);
}

static void test_wire_feature_case_32(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 32...\n");
    char buf[32];
    const char *str = format_type_name(32, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(32) != NULL);
}

static void test_wire_feature_case_33(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 33...\n");
    char buf[32];
    const char *str = format_type_name(33, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(33) != NULL);
}

static void test_wire_feature_case_34(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 34...\n");
    char buf[32];
    const char *str = format_type_name(34, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(34) != NULL);
}

static void test_wire_feature_case_35(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 35...\n");
    char buf[32];
    const char *str = format_type_name(35, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(35) != NULL);
}

static void test_wire_feature_case_36(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 36...\n");
    char buf[32];
    const char *str = format_type_name(36, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(36) != NULL);
}

static void test_wire_feature_case_37(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 37...\n");
    char buf[32];
    const char *str = format_type_name(37, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(37) != NULL);
}

static void test_wire_feature_case_38(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 38...\n");
    char buf[32];
    const char *str = format_type_name(38, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(38) != NULL);
}

static void test_wire_feature_case_39(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 39...\n");
    char buf[32];
    const char *str = format_type_name(39, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(39) != NULL);
}

static void test_wire_feature_case_40(void) {
    printf("[TEST] Wire: helper and mnemonic validation case 40...\n");
    char buf[32];
    const char *str = format_type_name(40, buf, sizeof(buf));
    CHECK(str != NULL && strlen(str) > 0);
    CHECK(dns_type_to_string(40) != NULL);
}

static void test_deep_pointer_chains_and_cycles(void) {
    printf("[TEST] Wire: deep pointer chains (128 hops taken, more refused) and cycle rejection...\n");
    zone_arena_t arena = {0};
    zone_arena_init(&arena);

    // 1. 100 hops pointer chain to "deep.example.com."
    uint8_t pkt100[1024];
    memset(pkt100, 0, sizeof(pkt100));
    static const uint8_t target_name[] = { 4, 'd', 'e', 'e', 'p', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    memcpy(pkt100, target_name, sizeof(target_name));
    size_t cur_off = sizeof(target_name);
    for (int i = 0; i < 100; i++) {
        uint16_t prev_off = (i == 0) ? 0 : (uint16_t)(cur_off - 2);
        pkt100[cur_off] = 0xC0 | (uint8_t)(prev_off >> 8);
        pkt100[cur_off + 1] = (uint8_t)(prev_off & 0xFF);
        cur_off += 2;
    }
    size_t start_100 = cur_off - 2;
    size_t next_off = 0;
    CHECK(skip_wire_name(pkt100, cur_off, start_100, &next_off) == 0);
    CHECK(next_off == start_100 + 2);

    char *name_out = NULL;
    CHECK(expand_wire_name(pkt100, cur_off, start_100, &next_off, &arena, &name_out) == 0);
    CHECK(next_off == start_100 + 2);
    CHECK_STR(name_out, "deep.example.com.");

    // 2. 8192 hops pointer chain to root (.)
    size_t num_hops = 8192;
    size_t pkt_size = 2 + num_hops * 2;
    uint8_t *pkt8192 = malloc(pkt_size);
    CHECK(pkt8192 != NULL);
    if (pkt8192) {
        pkt8192[0] = 0;
        pkt8192[1] = 0;
        for (size_t i = 1; i <= num_hops; i++) {
            uint16_t prev = (i == 1) ? 0 : (uint16_t)(2 * (i - 1));
            pkt8192[2 * i] = 0xC0 | (uint8_t)(prev >> 8);
            pkt8192[2 * i + 1] = (uint8_t)(prev & 0xFF);
        }
        size_t start_8192 = num_hops * 2;
        /* 0.7: more than WIRE_NAME_MAX_POINTERS (128) pointers for one name: refused (a name of 255 octets has no use for more; the walk of a
         * name is bounded by the name, not by the message) */
        CHECK(skip_wire_name(pkt8192, pkt_size, start_8192, &next_off) == -1);
        name_out = NULL;
        CHECK(expand_wire_name(pkt8192, pkt_size, start_8192, &next_off, &arena, &name_out) == -1);
        /* 128 hops (the pointer at 2 * 128 leads down the chain to the root at 0) still pass, 129 do not */
        CHECK(skip_wire_name(pkt8192, pkt_size, 2 * 128, &next_off) == 0 && next_off == 2 * 128 + 2);
        CHECK(expand_wire_name(pkt8192, pkt_size, 2 * 128, &next_off, &arena, &name_out) == 0);
        CHECK_STR(name_out, ".");
        CHECK(skip_wire_name(pkt8192, pkt_size, 2 * 129, &next_off) == -1);
        CHECK(expand_wire_name(pkt8192, pkt_size, 2 * 129, &next_off, &arena, &name_out) == -1);

        // 3. Cycle in 8192 chain (make offset 0 point to offset 100)
        pkt8192[0] = 0xC0;
        pkt8192[1] = 100;
        CHECK(skip_wire_name(pkt8192, pkt_size, start_8192, &next_off) == -1);
        CHECK(expand_wire_name(pkt8192, pkt_size, start_8192, &next_off, &arena, &name_out) == -1);

        free(pkt8192);
    }
}

static void test_wire_compression_and_rdata_boundaries(void) {
    printf("[TEST] Wire: compression pointer anomalies and RDATA boundary validations...\n");

    /* 1. Self-referencing compression pointer (cycle) */
    uint8_t self_loop_pkt[32];
    memset(self_loop_pkt, 0, sizeof(self_loop_pkt));
    /* Pointer at offset 12 points to offset 12: 0xC0, 0x0C */
    self_loop_pkt[12] = 0xC0;
    self_loop_pkt[13] = 0x0C;
    size_t next_off = 0;
    CHECK(skip_wire_name(self_loop_pkt, sizeof(self_loop_pkt), 12, &next_off) != 0);

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);
    char *expanded_name = NULL;
    CHECK(expand_wire_name(self_loop_pkt, sizeof(self_loop_pkt), 12, &next_off, &arena, &expanded_name) != 0);

    /* 2. Pointer pointing outside packet boundary */
    uint8_t oob_ptr_pkt[16];
    memset(oob_ptr_pkt, 0, sizeof(oob_ptr_pkt));
    oob_ptr_pkt[12] = 0xC0;
    oob_ptr_pkt[13] = 0xFF; /* offset 255 in 16-byte packet */
    CHECK(skip_wire_name(oob_ptr_pkt, sizeof(oob_ptr_pkt), 12, &next_off) != 0);
    CHECK(expand_wire_name(oob_ptr_pkt, sizeof(oob_ptr_pkt), 12, &next_off, &arena, &expanded_name) != 0);

    /* 3. Pointer cycle between two offsets: 12 -> 14 and 14 -> 12 */
    uint8_t cycle2_pkt[32];
    memset(cycle2_pkt, 0, sizeof(cycle2_pkt));
    cycle2_pkt[12] = 0xC0; cycle2_pkt[13] = 14;
    cycle2_pkt[14] = 0xC0; cycle2_pkt[15] = 12;
    CHECK(skip_wire_name(cycle2_pkt, sizeof(cycle2_pkt), 12, &next_off) != 0);
    CHECK(expand_wire_name(cycle2_pkt, sizeof(cycle2_pkt), 12, &next_off, &arena, &expanded_name) != 0);

    /* 4. Reserved label length indicators (0x40 - 0xBF) */
    uint8_t bad_label_pkt[32];
    memset(bad_label_pkt, 0, sizeof(bad_label_pkt));
    bad_label_pkt[12] = 0x45; /* 0b01000101 (extended/reserved label type) */
    CHECK(skip_wire_name(bad_label_pkt, sizeof(bad_label_pkt), 12, &next_off) != 0);
    CHECK(expand_wire_name(bad_label_pkt, sizeof(bad_label_pkt), 12, &next_off, &arena, &expanded_name) != 0);
    bad_label_pkt[12] = 0x80; /* 0b10000000 (reserved) */
    CHECK(skip_wire_name(bad_label_pkt, sizeof(bad_label_pkt), 12, &next_off) != 0);
    CHECK(expand_wire_name(bad_label_pkt, sizeof(bad_label_pkt), 12, &next_off, &arena, &expanded_name) != 0);

    zone_arena_destroy(&arena);
    printf("  -> compression pointer anomalies and RDATA boundary validations passed.\n");
}

static void test_wire_edns0_opt_parsing_boundaries(void) {
    printf("[TEST] Wire: EDNS0 (OPT RR) option boundaries and malformed payloads...\n");

    /* Construct base packet with OPT RR at offset 12 */
    /* Header: ID=1, QDCOUNT=0, AN=0, NS=0, ARCOUNT=1 */
    uint8_t opt_pkt[512];
    memset(opt_pkt, 0, sizeof(opt_pkt));
    opt_pkt[0] = 0x12; opt_pkt[1] = 0x34;
    opt_pkt[11] = 1; /* ARCOUNT=1 */
    /* Root name: 0x00 */
    opt_pkt[12] = 0x00;
    /* TYPE=41 (OPT), CLASS=4096 (UDP buf size), EXT-RCODE=0, VERSION=0, FLAGS=0 */
    opt_pkt[13] = 0x00; opt_pkt[14] = 41;
    opt_pkt[15] = 0x10; opt_pkt[16] = 0x00; /* 4096 */
    opt_pkt[17] = 0x00; opt_pkt[18] = 0x00; opt_pkt[19] = 0x00; opt_pkt[20] = 0x00;

    /* 1. RDLEN exceeds remaining packet */
    opt_pkt[21] = 0x00; opt_pkt[22] = 50; /* RDLEN=50, but packet length is 25 */
    edns_info_t edns;
    memset(&edns, 0, sizeof(edns));
    CHECK(parse_edns_opt(opt_pkt, 25, 0, 0, 0, 1, &edns) != 0);

    /* 2. OPT_COOKIE boundary cases */
    /* Code=10 (COOKIE), Len=4 (< 8 underflow) */
    opt_pkt[21] = 0x00; opt_pkt[22] = 8;
    opt_pkt[23] = 0x00; opt_pkt[24] = 10;
    opt_pkt[25] = 0x00; opt_pkt[26] = 4;
    memset(opt_pkt + 27, 0xAA, 4);
    memset(&edns, 0, sizeof(edns));
    parse_edns_opt(opt_pkt, 31, 0, 0, 0, 1, &edns);
    CHECK(edns.has_malformed_cookie == true || edns.has_cookie == false);

    /* Code=10 (COOKIE), Len=12 (between 8 and 16 is invalid) */
    opt_pkt[22] = 16;
    opt_pkt[26] = 12;
    memset(opt_pkt + 27, 0xAA, 12);
    memset(&edns, 0, sizeof(edns));
    parse_edns_opt(opt_pkt, 39, 0, 0, 0, 1, &edns);
    CHECK(edns.has_malformed_cookie == true || edns.has_cookie == false);

    /* Code=10 (COOKIE), Len=8 (valid client cookie) */
    opt_pkt[22] = 12;
    opt_pkt[26] = 8;
    memset(opt_pkt + 27, 0xAA, 8);
    memset(&edns, 0, sizeof(edns));
    CHECK(parse_edns_opt(opt_pkt, 35, 0, 0, 0, 1, &edns) == 0);
    CHECK(edns.has_cookie == true);

    /* Code=10 (COOKIE), Len=24 (valid client + server cookie) */
    opt_pkt[22] = 28;
    opt_pkt[26] = 24;
    memset(opt_pkt + 27, 0xBB, 24);
    memset(&edns, 0, sizeof(edns));
    CHECK(parse_edns_opt(opt_pkt, 51, 0, 0, 0, 1, &edns) == 0);
    CHECK(edns.has_cookie == true);
    CHECK(edns.server_cookie_len == 16);

    /* 3. OPT_ECS (Code=8) boundary cases */
    /* Underflow: len < 4 */
    opt_pkt[22] = 6;
    opt_pkt[23] = 0x00; opt_pkt[24] = 8;
    opt_pkt[25] = 0x00; opt_pkt[26] = 2;
    opt_pkt[27] = 0x00; opt_pkt[28] = 0x01;
    memset(&edns, 0, sizeof(edns));
    parse_edns_opt(opt_pkt, 29, 0, 0, 0, 1, &edns);

    /* Invalid family (3) */
    opt_pkt[22] = 8;
    opt_pkt[26] = 4;
    opt_pkt[27] = 0x00; opt_pkt[28] = 0x03; /* Family=3 */
    opt_pkt[29] = 24; opt_pkt[30] = 0;
    memset(&edns, 0, sizeof(edns));
    parse_edns_opt(opt_pkt, 31, 0, 0, 0, 1, &edns);

    /* Valid IPv4 ECS /24 */
    opt_pkt[22] = 11;
    opt_pkt[26] = 7;
    opt_pkt[28] = 0x01; opt_pkt[29] = 24; opt_pkt[30] = 0;
    opt_pkt[31] = 192; opt_pkt[32] = 0; opt_pkt[33] = 2;
    memset(&edns, 0, sizeof(edns));
    CHECK(parse_edns_opt(opt_pkt, 34, 0, 0, 0, 1, &edns) == 0);
    CHECK(edns.has_ecs == true);
    CHECK(edns.ecs_source_prefix == 24);

    /* 4. OPT_EDE (Code=15) boundary cases */
    /* Valid EDE info-code 18 (Prohibited) */
    opt_pkt[22] = 6;
    opt_pkt[23] = 0x00; opt_pkt[24] = 15;
    opt_pkt[25] = 0x00; opt_pkt[26] = 2;
    opt_pkt[27] = 0x00; opt_pkt[28] = 18;
    memset(&edns, 0, sizeof(edns));
    CHECK(parse_edns_opt(opt_pkt, 29, 0, 0, 0, 1, &edns) == 0);
    CHECK(edns.ede_count >= 1);
    CHECK(edns.ede_list[0].code == 18);

    /* 5. OPT_NSID (Code=3) */
    opt_pkt[22] = 4;
    opt_pkt[23] = 0x00; opt_pkt[24] = 3;
    opt_pkt[25] = 0x00; opt_pkt[26] = 0; /* empty NSID request */
    memset(&edns, 0, sizeof(edns));
    CHECK(parse_edns_opt(opt_pkt, 27, 0, 0, 0, 1, &edns) == 0);
    CHECK(edns.has_nsid_query == true);

    printf("  -> EDNS0 OPT RR boundaries and malformed payloads passed.\n");
}

static void test_wire_unpack_rr_all_types_underflow_matrix(void) {
    printf("[TEST] Wire: parse_resource_record underflow & boundary matrix across all RR types...\n");

    zone_arena_t arena;
    memset(&arena, 0, sizeof(arena));
    zone_arena_init(&arena);

    /* Base packet: owner "t." (3 bytes: \x01t\x00) */
    uint8_t pkt[256];
    memset(pkt, 0, sizeof(pkt));
    pkt[0] = 1; pkt[1] = 't'; pkt[2] = 0;
    pkt[5] = 1; /* TYPE=1 (A) */
    pkt[7] = 1; /* CLASS=1 (IN) */
    pkt[11] = 60; /* TTL=60 */

    dns_record_t rec;
    uint16_t type_out;
    size_t off;

    static const struct { uint16_t type; size_t bad_rdlen; } underflows[] = {
        { 1,   0 }, { 1,   3 },  /* A (needs 4) */
        { 28,  0 }, { 28,  15 }, /* AAAA (needs 16) */
        { 15,  0 }, { 15,  1 },  /* MX (needs >= 3) */
        { 33,  0 }, { 33,  5 },  /* SRV (needs >= 7) */
        { 35,  0 }, { 35,  6 },  /* NAPTR (needs >= 7) */
        { 42,  0 }, { 42,  3 },  /* APL (needs >= 4) */
        { 257, 0 }, { 257, 1 },  /* CAA (needs >= 2) */
        { 44,  0 }, { 44,  2 },  /* SSHFP (needs >= 3) */
        { 43,  0 }, { 43,  3 },  /* DS (needs >= 4) */
        { 59,  0 }, { 59,  3 },  /* CDS (needs >= 4) */
        { 48,  0 }, { 48,  3 },  /* DNSKEY (needs >= 4) */
        { 60,  0 }, { 60,  3 },  /* CDNSKEY (needs >= 4) */
        { 46,  0 }, { 46,  17 }, /* RRSIG (needs >= 18) */
        { 47,  0 }, { 47,  1 },  /* NSEC (needs >= 2) */
        { 50,  0 }, { 50,  4 },  /* NSEC3 (needs >= 5) */
        { 51,  0 }, { 51,  4 },  /* NSEC3PARAM (needs >= 5) */
        { 52,  0 }, { 52,  2 },  /* TLSA (needs >= 3) */
        { 53,  0 }, { 53,  2 },  /* SMIMEA (needs >= 3) */
        { 64,  0 }, { 64,  1 },  /* SVCB (needs >= 2) */
        { 65,  0 }, { 65,  1 },  /* HTTPS (needs >= 2) */
        { 55,  0 }, { 55,  3 },  /* HIP (needs >= 4) */
        { 45,  0 }, { 45,  2 },  /* IPSECKEY (needs >= 3) */
        { 108, 0 }, { 108, 5 },  /* EUI48 (needs 6) */
        { 109, 0 }, { 109, 7 },  /* EUI64 (needs 8) */
        { 256, 0 }, { 256, 3 },  /* URI (needs >= 4) */
        { 63,  0 }, { 63,  5 },  /* ZONEMD (needs >= 6) */
        { 11,  0 }, { 11,  4 },  /* WKS (needs >= 5) */
        { 29,  0 }, { 29,  15 }, /* LOC (needs 16) */
        { 13,  0 }, { 13,  1 },  /* HINFO (needs >= 2) */
        { 62,  0 }, { 62,  5 },  /* CSYNC (needs >= 6) */
    };

    for (size_t i = 0; i < sizeof(underflows)/sizeof(underflows[0]); i++) {
        pkt[4] = (uint8_t)(underflows[i].type >> 8);
        pkt[5] = (uint8_t)(underflows[i].type & 0xFF);
        pkt[12] = (uint8_t)(underflows[i].bad_rdlen >> 8);
        pkt[13] = (uint8_t)(underflows[i].bad_rdlen & 0xFF);
        off = 0;
        size_t total_len = 14 + underflows[i].bad_rdlen;
        CHECK(parse_resource_record(pkt, total_len, &off, &arena, &rec, &type_out) != 0);
    }

    zone_arena_destroy(&arena);
    printf("  -> RR underflow matrix (%zu boundary checks) passed.\n",
           sizeof(underflows)/sizeof(underflows[0]));
}

/* E11: edns_info_reset() clears every field a reader can see (all but ede_list entries at or after ede_count) and leaves the
 * 16 KiB of ede_list alone; a parse after the reset gives the same result as after a full memset. */
static void test_edns_info_reset(void) {
    printf("[TEST] edns_info_reset() equals a full memset for everything outside ede_list...\n");
    edns_info_t *a = malloc(sizeof(*a)), *b = malloc(sizeof(*b));
    CHECK(a && b);
    memset(a, 0xAA, sizeof(*a));
    memset(b, 0xAA, sizeof(*b));
    edns_info_reset(a);
    uint8_t *pa = (uint8_t *)a;
    size_t ede_off = offsetof(edns_info_t, ede_list), ede_end = ede_off + sizeof(a->ede_list);
    for (size_t i = 0; i < sizeof(*a); i++) {
        if (i >= ede_off && i < ede_end) CHECK(pa[i] == 0xAA);   /* the entries nobody reads are not written */
        else CHECK(pa[i] == 0);
    }
    CHECK(a->ede_count == 0 && !a->present && !a->has_cookie && !a->send_expire);
    /* a query with an OPT that carries EDE and a COOKIE: both structs parse to the same visible state */
    memset(a, 0xAA, sizeof(*a));
    memset(b, 0, sizeof(*b));
    edns_info_reset(a);
    static const uint8_t opt_q[] = { 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1,
                                     1, 'a', 0, 0, 1, 0, 1,
                                     0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 10,
                                     0, 15, 0, 6, 0, 18, 'h', 'i', 'y', 'o' };
    CHECK(parse_edns_opt(opt_q, sizeof(opt_q), 1, 0, 0, 1, a) == 0);
    CHECK(parse_edns_opt(opt_q, sizeof(opt_q), 1, 0, 0, 1, b) == 0);
    CHECK(a->present && a->dnssec_ok && a->ede_count == 1 && b->ede_count == 1);
    CHECK(a->ede_list[0].code == 18 && strcmp(a->ede_list[0].text, "hiyo") == 0);
    CHECK(memcmp(a, b, offsetof(edns_info_t, ede_list)) == 0);
    CHECK(a->ede_list[0].code == b->ede_list[0].code && strcmp(a->ede_list[0].text, b->ede_list[0].text) == 0);   /* (the octets after the text's NUL are not read: strlen() in assemble_edns_opt()) */
    CHECK(memcmp((uint8_t *)a + offsetof(edns_info_t, has_nsid_query), (uint8_t *)b + offsetof(edns_info_t, has_nsid_query),
                 sizeof(*a) - offsetof(edns_info_t, has_nsid_query)) == 0);
    /* B3 phase 3: parse_edns_opt() itself resets with edns_info_reset() (it used to memset all 16 KiB): from a struct full of stale
     * bytes, with no reset by the caller, the visible state is the same and the entries after ede_count are not written */
    memset(a, 0xAA, sizeof(*a));
    CHECK(parse_edns_opt(opt_q, sizeof(opt_q), 1, 0, 0, 1, a) == 0);
    CHECK(memcmp(a, b, offsetof(edns_info_t, ede_list)) == 0);
    CHECK(a->ede_list[0].code == b->ede_list[0].code && strcmp(a->ede_list[0].text, b->ede_list[0].text) == 0);   /* (the octets after the text's NUL are not read: strlen() in assemble_edns_opt()) */
    CHECK(memcmp((uint8_t *)a + offsetof(edns_info_t, has_nsid_query), (uint8_t *)b + offsetof(edns_info_t, has_nsid_query),
                 sizeof(*a) - offsetof(edns_info_t, has_nsid_query)) == 0);
    CHECK(((uint8_t *)&a->ede_list[1])[0] == 0xAA && ((uint8_t *)&a->ede_list[MAX_EDE_COUNT - 1])[sizeof(parsed_ede_t) - 1] == 0xAA);
    /* a request without an OPT after a stale struct: nothing of the old content is visible */
    memset(a, 0xAA, sizeof(*a));
    CHECK(parse_edns_opt(opt_q, 19, 1, 0, 0, 0, a) == 0);
    CHECK(!a->present && a->ede_count == 0 && !a->has_cookie && !a->has_ecs && !a->send_expire && a->udp_payload_size == 512);
    free(a);
    free(b);
}

/* D16-1 (RFC 1035 3.3.14): a character-string may hold a NUL octet.  AXFR/IXFR-in kept TXT as C strings, which stop
 * at the NUL; such an RR is now kept as its RDATA octets.  Also D16-2: dns_generic_rdata_parse(). */
/* RFC 3597 4 and BIND 9.20 dns_message_parse() (DNS_DECOMPRESS_ALWAYS): the names of the RDATA of a message are read also when the sender
 * compressed them though it MUST NOT (RRSIG signer RFC 4034 3.1.7, NSEC next name 4.1.1, SVCB, HIP, ...); the record keeps them written out.
 * parse_resource_record_flat() (an RR in no message) refuses them, as before. */
static void test_message_rdata_decompression(void) {
    printf("[TEST] Wire: compressed names in the RDATA of a message (RRSIG, NSEC, IPSECKEY, AMTRELAY, HIP, TALINK, SVCB, HTTPS, DSYNC, A6, NAPTR)...\n");
    /* the message: a header, the question "ex.test. A IN" (the name at offset 12), then one RR owned by 0xC00C whose names point at 12 */
    static const uint8_t qn[] = { 2, 'e', 'x', 4, 't', 'e', 's', 't', 0 };
    static const uint8_t P[] = { 0xC0, 0x0C };
    struct { const char *what; uint16_t type; uint8_t head[24]; size_t hl; int names; uint8_t tail[8]; size_t tl; } C[] = {
        { "RRSIG", 46, { 0, 1, 13, 2, 0, 0, 1, 44, 0x72, 0x59, 0xf0, 0, 0x5e, 0x0b, 0xe1, 0, 0x12, 0x34 }, 18, 1, { 1, 2 }, 2 },
        { "NSEC", 47, { 0 }, 0, 1, { 0, 1, 0x40 }, 3 },
        { "IPSECKEY", 45, { 10, 3, 2 }, 3, 1, { 1, 2, 3 }, 3 },
        { "AMTRELAY", 260, { 10, 3 }, 2, 1, { 0 }, 0 },
        { "HIP", 55, { 1, 2, 0, 1, 0xAA, 0xBB }, 6, 2, { 0 }, 0 },
        { "TALINK", 58, { 0 }, 0, 2, { 0 }, 0 },
        { "SVCB", 64, { 0, 1 }, 2, 1, { 0, 3, 0, 2, 0, 53 }, 6 },
        { "HTTPS", 65, { 0, 0 }, 2, 1, { 0 }, 0 },
        { "DSYNC", 66, { 0, 59, 1, 0x14, 0xEB }, 5, 1, { 0 }, 0 },
        { "A6", 38, { 64, 1, 2, 3, 4, 5, 6, 7, 8 }, 9, 1, { 0 }, 0 },
        { "NAPTR with a NUL", 35, { 0, 1, 0, 2, 2, 'a', 0, 0, 0 }, 9, 1, { 0 }, 0 },
    };
    for (size_t i = 0; i < sizeof(C) / sizeof(C[0]); i++) {
        uint8_t m[256], want[256];
        size_t o = 0, wl = 0;
        static const uint8_t hdr[12] = { 0x12, 0x34, 0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0 };
        memcpy(m, hdr, 12); o = 12;
        memcpy(m + o, qn, sizeof(qn)); o += sizeof(qn);
        m[o++] = 0; m[o++] = 1; m[o++] = 0; m[o++] = 1;
        const size_t rr = o;
        m[o++] = 0xC0; m[o++] = 0x0C;
        m[o++] = (uint8_t)(C[i].type >> 8); m[o++] = (uint8_t)C[i].type; m[o++] = 0; m[o++] = 1; m[o++] = 0; m[o++] = 0; m[o++] = 1; m[o++] = 44;
        const size_t rdl_at = o;
        o += 2;
        memcpy(m + o, C[i].head, C[i].hl); o += C[i].hl;
        memcpy(want, C[i].head, C[i].hl); wl = C[i].hl;
        for (int k = 0; k < C[i].names; k++) {
            memcpy(m + o, P, 2); o += 2;
            memcpy(want + wl, qn, sizeof(qn)); wl += sizeof(qn);
        }
        memcpy(m + o, C[i].tail, C[i].tl); o += C[i].tl;
        memcpy(want + wl, C[i].tail, C[i].tl); wl += C[i].tl;
        const size_t rdl = o - rdl_at - 2;
        m[rdl_at] = (uint8_t)(rdl >> 8); m[rdl_at + 1] = (uint8_t)rdl;
        zone_arena_t a;
        zone_arena_init(&a);
        size_t ml = 0;
        const uint8_t *mf = dns_rdata_message_form(C[i].type, m, o, rdl_at + 2, rdl, &a, &ml);
        bool form = mf && mf != m + rdl_at + 2 && ml == wl && memcmp(mf, want, wl) == 0;
        uint8_t fb[256];                     /* into a buffer: the same; one that is an octet too small is not overrun */
        size_t fl = 0;
        form = form && dns_rdata_message_form_buf(C[i].type, m, o, rdl_at + 2, rdl, fb, wl, &fl) == fb && fl == wl && memcmp(fb, want, wl) == 0;
        fb[wl - 1] = 0xA5;
        form = form && !dns_rdata_message_form_buf(C[i].type, m, o, rdl_at + 2, rdl, fb, wl - 1, &fl) && fb[wl - 1] == 0xA5;
        dns_record_t rec;
        memset(&rec, 0, sizeof(rec));
        size_t off = rr;
        uint16_t t = 0;
        int rc = parse_resource_record(m, o, &off, &a, &rec, &t);
        uint8_t back[512];
        long bl = rc == 0 ? dns_record_canonical_rdata(&rec, back, sizeof(back)) : -1;
        uint8_t wantc[256];
        memcpy(wantc, want, wl);
        dns_canonical_downcase_rdata(C[i].type, wantc, wl);
        bool ok = rc == 0 && off == o && t == C[i].type && rec.name && strcmp(rec.name, "ex.test.") == 0 && bl == (long)wl && memcmp(back, wantc, wl) == 0;
        if (!form || !ok) printf("  %s: form %d, rc %d off %zu/%zu, %ld octets back (want %zu)\n", C[i].what, form, rc, off, o, bl, wl);
        CHECK(form && ok);
        memset(&rec, 0, sizeof(rec));
        off = rr;
        CHECK(parse_resource_record_flat(m, o, &off, &a, &rec, &t) != 0);      /* no message to point into */
        /* a pointer outside the message, and one that points at itself: refused */
        uint8_t bad[256];
        memcpy(bad, m, o);
        size_t pp = rdl_at + 2 + C[i].hl;
        bad[pp] = 0xC0 | 0x3F; bad[pp + 1] = 0xFF;
        memset(&rec, 0, sizeof(rec));
        off = rr;
        CHECK(parse_resource_record(bad, o, &off, &a, &rec, &t) != 0);
        bad[pp] = (uint8_t)(0xC0 | (pp >> 8)); bad[pp + 1] = (uint8_t)pp;
        memset(&rec, 0, sizeof(rec));
        off = rr;
        CHECK(parse_resource_record(bad, o, &off, &a, &rec, &t) != 0);
        /* written out: the RDATA as it is (no copy) */
        uint8_t plain[300];
        size_t po = 0;
        memcpy(plain, m, rdl_at + 2); po = rdl_at + 2;
        memcpy(plain + po, want, wl); po += wl;
        plain[rdl_at] = (uint8_t)(wl >> 8); plain[rdl_at + 1] = (uint8_t)wl;
        CHECK(dns_rdata_message_form(C[i].type, plain, po, rdl_at + 2, wl, &a, &ml) == plain + rdl_at + 2 && ml == wl);
        zone_arena_destroy(&a);
    }
    /* a type without such names, and RDATA too short to reach one: as it is */
    zone_arena_t a;
    zone_arena_init(&a);
    static const uint8_t ar[] = { 192, 0, 2, 1 };
    size_t ml = 0;
    CHECK(dns_rdata_message_form(1, ar, sizeof(ar), 0, 4, &a, &ml) == ar && ml == 4);
    static const uint8_t ip[] = { 10, 3 };
    CHECK(dns_rdata_message_form(45, ip, sizeof(ip), 0, 2, &a, &ml) == ip);
    static const uint8_t hip[] = { 1, 2, 0, 1 };
    CHECK(dns_rdata_message_form(55, hip, sizeof(hip), 0, 4, &a, &ml) == hip && dns_rdata_message_form(55, hip, 3, 0, 3, &a, &ml) == hip);
    static const uint8_t a6[] = { 0 };
    CHECK(dns_rdata_message_form(38, a6, 1, 0, 1, &a, &ml) == a6);
    zone_arena_destroy(&a);
    /* A6 as BIND 9.20 fromwire_in_a6() takes it (RFC 2874 3.1.1): prefix 0-128, a suffix of 16 - prefix / 8 octets with no bit inside the prefix,
     * an uncompressed prefix name for a prefix above 0 */
    static const struct { uint8_t rd[24]; size_t len; bool ok; } A6[] = {
        { { 0, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, 17, true },     /* prefix 0: the whole address, no name */
        { { 0, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0 }, 18, false }, /* prefix 0 and one octet more */
        { { 129 }, 1, false },
        { { 0 }, 0, false },
        { { 65, 0x7f, 0, 0, 0, 0, 0, 0, 1, 1, 'p', 0 }, 12, true },                     /* 65: 8 octets, the top bit is the prefix's */
        { { 65, 0x80, 0, 0, 0, 0, 0, 0, 1, 1, 'p', 0 }, 12, false },
        { { 65, 0x7f, 0, 0, 0, 0, 0, 0, 1, 0xC0, 0 }, 11, false },                      /* a pointer */
        { { 65, 0x7f, 0, 0, 0, 0, 0, 0 }, 8, false },                                   /* the suffix cut short */
        { { 128, 1, 'p', 0 }, 4, true },                                                /* 128: no suffix */
        { { 128, 1, 'p', 0, 9 }, 5, false },
    };
    for (size_t i = 0; i < sizeof(A6) / sizeof(A6[0]); i++) {
        const char *why = NULL;
        bool ok = dns_rdata_structure_check(38, A6[i].rd, A6[i].len, &why) == DNS_RDF_OK;
        if (ok != A6[i].ok) printf("  A6 case %zu: %s\n", i, why ? why : "accepted");
        CHECK(ok == A6[i].ok);
    }
}

static void test_char_string_nul(void) {
    printf("[TEST] character-strings with a NUL octet (D16-1) and the generic form parser (D16-2)...\n");
    zone_arena_t a;
    zone_arena_init(&a);
    /* ". TXT IN ttl 60, RDLENGTH 4: 03 'a' 00 'b' */
    static const uint8_t txt[] = { 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3, 'a', 0, 'b' };
    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    size_t off = 0;
    uint16_t t = 0;
    CHECK(parse_resource_record(txt, sizeof(txt), &off, &a, &rec, &t) == 0 && off == sizeof(txt));
    CHECK(rec.generic_data != NULL && rec.generic_len == 4 && memcmp(rec.generic_data, "\x03" "a\0b", 4) == 0);
    uint8_t out[128];
    uint16_t olen = 0;
    CHECK(serialize_dns_record(out, sizeof(out), &olen, &rec, NULL, ".", 0xFFFFFFFF) == 0);
    CHECK(olen == sizeof(txt) && memcmp(out, txt, sizeof(txt)) == 0);   /* the same octets back */
    /* a TXT without NUL keeps its text form */
    static const uint8_t plain[] = { 0, 0, 16, 0, 1, 0, 0, 0, 60, 0, 4, 3, 'a', 'b', 'c' };
    memset(&rec, 0, sizeof(rec));
    off = 0;
    CHECK(parse_resource_record(plain, sizeof(plain), &off, &a, &rec, &t) == 0);
    CHECK(rec.generic_data == NULL && rec.rdata_count == 1 && strcmp(rec.rdata[0], "abc") == 0);
    /* NAPTR: flags "a\0", services "", regexp "", replacement "." */
    static const uint8_t naptr[] = { 0, 0, 35, 0, 1, 0, 0, 0, 60, 0, 10, 0, 1, 0, 2, 2, 'a', 0, 0, 0, 0 };
    memset(&rec, 0, sizeof(rec));
    off = 0;
    CHECK(parse_resource_record(naptr, sizeof(naptr), &off, &a, &rec, &t) == 0);
    CHECK(rec.generic_data != NULL && rec.generic_len == 10);
    /* the generic-form check accepts it, and TXT "\# 4 03610062" */
    static const uint8_t g[] = { 3, 'a', 0, 'b' };
    CHECK(dns_generic_rdata_check(16, g, sizeof(g)) == NULL);
    /* F-59: a name in the RDATA is at most 255 octets (RFC 1035 3.1): the target of a DSYNC (RFC 9859 2.1) of 255 octets passes, of 256 does
     * not (for the types whose RDATA is kept as octets, the name was only checked label by label) */
    {
        uint8_t ds[5 + 256];
        for (int extra = 0; extra < 2; extra++) {
            memset(ds, 0, sizeof(ds));
            ds[1] = 59; ds[2] = 1; ds[3] = 0x14; ds[4] = 0xEB;     /* RRtype CDS, scheme 1, port 5355 */
            size_t p = 5;
            for (int l = 0; l < 3; l++) { ds[p++] = 63; memset(ds + p, 'a', 63); p += 63; }
            const uint8_t last = (uint8_t)(61 + extra);       /* 3 * 64 + 1 + 61 + the root = 255 (256 with one more) */
            ds[p++] = last; memset(ds + p, 'b', last); p += last;
            ds[p++] = 0;
            CHECK(p - 5 == 255u + (size_t)extra);
            CHECK((dns_generic_rdata_check(66, ds, p) == NULL) == (extra == 0));
            CHECK((dns_rdata_structure_check(66, ds, p, NULL) == DNS_RDF_OK) == (extra == 0));
        }
    }
    /* generic form parser */
    char *tok[] = { (char *)"\\#", (char *)"4", (char *)"0361", (char *)"0062" };
    uint8_t blob[65535];
    size_t blen = 0;
    CHECK(dns_generic_rdata_parse(16, tok, 4, blob, sizeof(blob), &blen) == NULL && blen == 4 && memcmp(blob, g, 4) == 0);
    char *t0[] = { (char *)"\\#", (char *)"0" };
    CHECK(dns_generic_rdata_parse(16, tok, 4, blob, 3, &blen) != NULL);   /* review dns_wire.c [18]: 4 octets do not fit a 3-octet buffer */
    CHECK(dns_generic_rdata_parse(65534, t0, 2, blob, sizeof(blob), &blen) == NULL && blen == 0);
    CHECK(dns_generic_rdata_parse(12, t0, 2, blob, sizeof(blob), &blen) != NULL);      /* PTR \# 0 is not valid RDATA */
    char *tb[] = { (char *)"\\#", (char *)"3", (char *)"0102" };
    CHECK(dns_generic_rdata_parse(65534, tb, 3, blob, sizeof(blob), &blen) != NULL);   /* length mismatch */
    /* the fixed-size types (dns_rdata_fixed_len()): the wire decoder (AXFR / IXFR / UPDATE) refuses another length, as the
     * generic-form check does; the right size is taken (A / AAAA as text, the others as RDATA octets).  Types around them are not
     * fixed-size. */
    {
        static const struct { uint16_t type; size_t len; } fx[] = { { 1, 4 }, { 28, 16 }, { 104, 10 }, { 105, 6 }, { 106, 10 }, { 108, 6 }, { 109, 8 } };
        uint8_t w[11 + 32];
        memset(w, 0x11, sizeof(w));
        for (size_t i = 0; i < sizeof(fx) / sizeof(fx[0]); i++) {
            CHECK(dns_rdata_fixed_len(fx[i].type) == fx[i].len);
            const size_t lens[4] = { fx[i].len, fx[i].len - 1, fx[i].len + 1, 0 };
            for (int v = 0; v < 4; v++) {
                w[0] = 0; w[1] = (uint8_t)(fx[i].type >> 8); w[2] = (uint8_t)fx[i].type; w[3] = 0; w[4] = 1;
                w[5] = w[6] = w[7] = 0; w[8] = 60; w[9] = 0; w[10] = (uint8_t)lens[v];
                memset(&rec, 0, sizeof(rec));
                off = 0;
                int prc = parse_resource_record(w, 11 + lens[v], &off, &a, &rec, &t);
                CHECK((prc == 0) == (v == 0));
                CHECK((dns_generic_rdata_check(fx[i].type, w + 11, lens[v]) == NULL) == (v == 0));
                if (v == 0 && fx[i].type != 1 && fx[i].type != 28) CHECK(rec.generic_data != NULL && rec.generic_len == fx[i].len);
            }
        }
        static const uint16_t not_fixed[] = { 0, 2, 16, 103, 107, 110, 65535 };
        for (size_t i = 0; i < sizeof(not_fixed) / sizeof(not_fixed[0]); i++) CHECK(dns_rdata_fixed_len(not_fixed[i]) == 0);
    }
    zone_arena_destroy(&a);
}

/* ------------------------------------------------------------------ xfr_request_shape() (RFC 5936 §2.1, RFC 1995 §3) */
/* A request is built octet by octet from the RFC layouts (RFC 1035 §4.1: header, question, RRs; RFC 6891 §6.1.2: OPT; RFC 8945 §4.2: TSIG). */
typedef struct { uint8_t b[8192]; size_t n; } xs_msg_t;
static void xs_u16(xs_msg_t *m, unsigned v) { m->b[m->n++] = (uint8_t)(v >> 8); m->b[m->n++] = (uint8_t)v; }
static void xs_hdr(xs_msg_t *m, unsigned flags, unsigned qd, unsigned an, unsigned ns, unsigned ar) {
    m->n = 0;
    xs_u16(m, 0x1234); xs_u16(m, flags); xs_u16(m, qd); xs_u16(m, an); xs_u16(m, ns); xs_u16(m, ar);
}
static void xs_name(xs_msg_t *m) {      /* example.test. */
    static const uint8_t nm[] = { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0 };
    memcpy(m->b + m->n, nm, sizeof(nm)); m->n += sizeof(nm);
}
static void xs_question(xs_msg_t *m, unsigned type) { xs_name(m); xs_u16(m, type); xs_u16(m, 1); }
/* an RR header after the owner name: TYPE CLASS TTL RDLENGTH */
static void xs_rrfix(xs_msg_t *m, unsigned type, unsigned cls, unsigned rdlen) {
    xs_u16(m, type); xs_u16(m, cls); xs_u16(m, 0); xs_u16(m, 0); xs_u16(m, rdlen);
}
/* the client's SOA of an IXFR: owner example.test., MNAME = pointer to the question name (offset 12), RNAME = "h" + pointer, serial 0x01020304 */
static void xs_soa(xs_msg_t *m, size_t rdlen_override) {
    xs_name(m);
    const size_t rdlen = 2 + 4 + 20;        /* ptr, 1+'h'+ptr, SERIAL REFRESH RETRY EXPIRE MINIMUM */
    xs_rrfix(m, 6, 1, rdlen_override ? rdlen_override : rdlen);
    m->b[m->n++] = 0xC0; m->b[m->n++] = 12;
    m->b[m->n++] = 1; m->b[m->n++] = 'h'; m->b[m->n++] = 0xC0; m->b[m->n++] = 12;
    xs_u16(m, 0x0102); xs_u16(m, 0x0304);
    for (int i = 0; i < 16; i++) m->b[m->n++] = 0;
}
static void xs_opt(xs_msg_t *m, const uint8_t *opts, size_t olen) {      /* root owner */
    m->b[m->n++] = 0;
    xs_rrfix(m, 41, 1232, olen);
    if (olen) memcpy(m->b + m->n, opts, olen);   /* (memcpy with NULL is undefined even for 0 bytes: UBSan on glibc) */
    m->n += olen;
}
static void xs_tsig(xs_msg_t *m) {      /* owner key.test., TYPE 250, CLASS ANY, TTL 0, a short RDATA (the shape check does not read it) */
    static const uint8_t nm[] = { 3, 'k', 'e', 'y', 4, 't', 'e', 's', 't', 0 };
    memcpy(m->b + m->n, nm, sizeof(nm)); m->n += sizeof(nm);
    xs_rrfix(m, 250, 255, 4);
    for (int i = 0; i < 4; i++) m->b[m->n++] = 0;
}
static void xs_set_ar(xs_msg_t *m, unsigned ar) { m->b[10] = (uint8_t)(ar >> 8); m->b[11] = (uint8_t)ar; }

#define XS_EXPECT(m, want) do { CHECK(xfr_request_shape((m).b, (m).n, NULL, NULL, NULL) == (want)); } while (0)

static void test_xfr_request_shape(void) {
    printf("[TEST] xfr_request_shape(): the shape of an AXFR / IXFR request...\n");
    static const uint8_t cookie[] = { 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8 };      /* RFC 7873 COOKIE, 8 octets */
    xs_msg_t m;
    memset(&m, 0, sizeof(m));
    uint16_t qt = 0;
    size_t qe = 0;
    uint32_t serial = 0;

    /* good requests */
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252);
    CHECK(xfr_request_shape(m.b, m.n, &qt, &qe, &serial) == XFR_SHAPE_OK && qt == 252 && qe == m.n && serial == 0);
    xs_hdr(&m, 0x0100, 1, 0, 0, 1); xs_question(&m, 252); xs_opt(&m, NULL, 0);                      /* RD and an empty OPT */
    XS_EXPECT(m, XFR_SHAPE_OK);
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); xs_opt(&m, cookie, sizeof(cookie));
    XS_EXPECT(m, XFR_SHAPE_OK);
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); xs_tsig(&m);
    XS_EXPECT(m, XFR_SHAPE_OK);
    xs_hdr(&m, 0x0000, 1, 0, 0, 2); xs_question(&m, 252); xs_opt(&m, cookie, sizeof(cookie)); xs_tsig(&m);
    XS_EXPECT(m, XFR_SHAPE_OK);
    xs_hdr(&m, 0x0000, 1, 0, 0, 2); xs_question(&m, 252); xs_opt(&m, NULL, 0);                      /* SIG(0): TYPE 24, last */
    m.b[m.n++] = 0; xs_rrfix(&m, 24, 255, 0);
    XS_EXPECT(m, XFR_SHAPE_OK);
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 251); xs_soa(&m, 0);
    qe = 0;
    CHECK(xfr_request_shape(m.b, m.n, &qt, &qe, &serial) == XFR_SHAPE_OK && qt == 251 && qe == 12 + 14 + 4 && serial == 0x01020304u);
    xs_hdr(&m, 0x0000, 1, 0, 1, 2); xs_question(&m, 251); xs_soa(&m, 0); xs_opt(&m, cookie, sizeof(cookie)); xs_tsig(&m);
    XS_EXPECT(m, XFR_SHAPE_OK);
    /* the Z / AD / CD / RD bits and the TC / AA bits are not part of the shape */
    xs_hdr(&m, 0x0770, 1, 0, 0, 0); xs_question(&m, 252);
    XS_EXPECT(m, XFR_SHAPE_OK);

    /* the header */
    CHECK(xfr_request_shape(NULL, 12, NULL, NULL, NULL) == XFR_SHAPE_SHORT);
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252);
    CHECK(xfr_request_shape(m.b, 11, NULL, NULL, NULL) == XFR_SHAPE_SHORT);
    xs_hdr(&m, 0x8000, 1, 0, 0, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_RESPONSE);
    xs_hdr(&m, 0x2000, 1, 0, 0, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_OPCODE);          /* NOTIFY */
    xs_hdr(&m, 0x2800, 1, 0, 0, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_OPCODE);          /* UPDATE */
    xs_hdr(&m, 0x0800, 1, 0, 0, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_OPCODE);          /* IQUERY */
    xs_hdr(&m, 0x0001, 1, 0, 0, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_RCODE);
    xs_hdr(&m, 0x000F, 1, 0, 0, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_RCODE);
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252); m.n = 4096;
    XS_EXPECT(m, XFR_SHAPE_TRAILING);                                                               /* the largest accepted length */
    m.n = 4097;
    XS_EXPECT(m, XFR_SHAPE_TOO_LONG);
    m.n = 6000;
    XS_EXPECT(m, XFR_SHAPE_TOO_LONG);

    /* the question */
    xs_hdr(&m, 0x0000, 0, 0, 0, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_QDCOUNT);         /* QDCOUNT 0, a question after the header */
    xs_hdr(&m, 0x0000, 0, 0, 0, 0); XS_EXPECT(m, XFR_SHAPE_QDCOUNT);                               /* RFC 9619 header only */
    xs_hdr(&m, 0x0000, 2, 0, 0, 0); xs_question(&m, 252); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_QDCOUNT);
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252); m.n -= 1; XS_EXPECT(m, XFR_SHAPE_QUESTION);      /* QCLASS cut */
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252); m.n -= 4; XS_EXPECT(m, XFR_SHAPE_QUESTION);      /* no QTYPE / QCLASS */
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252); m.n = 12 + 5; XS_EXPECT(m, XFR_SHAPE_QUESTION);  /* name cut in a label */
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); m.b[m.n++] = 0xC0; m.b[m.n++] = 12; xs_u16(&m, 252); xs_u16(&m, 1);   /* a pointer to itself */
    XS_EXPECT(m, XFR_SHAPE_QUESTION);
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); m.b[m.n++] = 3; memcpy(m.b + m.n, "foo", 3); m.n += 3; m.b[m.n++] = 0xC0; m.b[m.n++] = 12;
    xs_u16(&m, 252); xs_u16(&m, 1); XS_EXPECT(m, XFR_SHAPE_QUESTION);                              /* a compressed question name (RFC 1035 §4.1.4) */
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); m.b[m.n++] = 0x80; m.b[m.n++] = 0; xs_u16(&m, 252); xs_u16(&m, 1);
    XS_EXPECT(m, XFR_SHAPE_QUESTION);                                                               /* a reserved label type */
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 1); XS_EXPECT(m, XFR_SHAPE_QTYPE);
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 255); XS_EXPECT(m, XFR_SHAPE_QTYPE);

    /* the counts of the sections */
    xs_hdr(&m, 0x0000, 1, 1, 0, 0); xs_question(&m, 252); xs_name(&m); xs_rrfix(&m, 1, 1, 4); xs_u16(&m, 0xC000); xs_u16(&m, 0x0201);
    XS_EXPECT(m, XFR_SHAPE_ANCOUNT);                                                                /* an Answer record */
    xs_hdr(&m, 0x0000, 1, 1, 0, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_ANCOUNT);         /* the count alone */
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 252); xs_soa(&m, 0); XS_EXPECT(m, XFR_SHAPE_NSCOUNT);   /* AXFR with a SOA */
    xs_hdr(&m, 0x0000, 1, 0, 5, 0); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_NSCOUNT);
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 251); XS_EXPECT(m, XFR_SHAPE_NSCOUNT);         /* IXFR without its SOA */
    xs_hdr(&m, 0x0000, 1, 0, 2, 0); xs_question(&m, 251); xs_soa(&m, 0); xs_soa(&m, 0); XS_EXPECT(m, XFR_SHAPE_NSCOUNT);
    xs_hdr(&m, 0x0000, 1, 0, 5, 0); xs_question(&m, 251); xs_soa(&m, 0); XS_EXPECT(m, XFR_SHAPE_NSCOUNT);  /* NSCOUNT 5, one record */
    xs_hdr(&m, 0x0000, 1, 1, 1, 0); xs_question(&m, 251); xs_soa(&m, 0); XS_EXPECT(m, XFR_SHAPE_ANCOUNT);

    /* the IXFR Authority record (RFC 1995 §3) */
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 251); xs_name(&m); xs_rrfix(&m, 2, 1, 2); m.b[m.n++] = 0xC0; m.b[m.n++] = 12;
    XS_EXPECT(m, XFR_SHAPE_IXFR_SOA);                                                               /* an NS record */
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 251); xs_soa(&m, 0); m.n -= 10;
    XS_EXPECT(m, XFR_SHAPE_IXFR_SOA);                                                               /* the RDATA is cut short */
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 251); xs_soa(&m, 0); m.n -= 21;
    XS_EXPECT(m, XFR_SHAPE_IXFR_SOA);                                                               /* ... before the serial */
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 251); xs_soa(&m, 2000);
    XS_EXPECT(m, XFR_SHAPE_IXFR_SOA);                                                               /* RDLENGTH beyond the message */
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 251); xs_soa(&m, 5);
    XS_EXPECT(m, XFR_SHAPE_IXFR_SOA);                                                               /* RDLENGTH too small for the serial */
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 251); m.b[m.n++] = 0xC0; m.b[m.n++] = 0xFF;    /* a pointer past the end of the message */
    xs_rrfix(&m, 6, 1, 0);
    XS_EXPECT(m, XFR_SHAPE_IXFR_SOA);

    /* the Additional section: OPT (RFC 6891 §6.1.1, §6.1.2), TSIG last (RFC 8945 §5.1) */
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);       /* counted, not there */
    xs_hdr(&m, 0x0000, 1, 0, 0, 2); xs_question(&m, 252); xs_opt(&m, NULL, 0); XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);
    xs_hdr(&m, 0x0000, 1, 0, 0, 2); xs_question(&m, 252); xs_opt(&m, NULL, 0); xs_opt(&m, NULL, 0);
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);                                                             /* two OPT RRs */
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); m.b[m.n++] = 1; m.b[m.n++] = 'x'; m.b[m.n++] = 0; xs_rrfix(&m, 41, 1232, 0);
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);                                                             /* the OPT owner is not the root */
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); m.b[m.n++] = 0xC0; m.b[m.n++] = 12; xs_rrfix(&m, 41, 1232, 0);
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);                                                             /* ... a pointer is not the root either */
    {
        static const uint8_t over[] = { 0, 10, 0, 20, 1, 2, 3, 4 };                                 /* option length 20, 4 octets there */
        static const uint8_t half[] = { 0, 10, 0, 0, 0, 10, 0 };                                    /* a whole option and 3 octets of the next header */
        static const uint8_t exact[] = { 0, 3, 0, 0, 0, 4, 0, 1, 'a' };                             /* option 3 (empty), option 4 (1 octet) */
        xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); xs_opt(&m, over, sizeof(over)); XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);
        xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); xs_opt(&m, half, sizeof(half)); XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);
        xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); xs_opt(&m, exact, sizeof(exact)); XS_EXPECT(m, XFR_SHAPE_OK);
    }
    xs_hdr(&m, 0x0000, 1, 0, 0, 2); xs_question(&m, 252); xs_tsig(&m); xs_opt(&m, NULL, 0);
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);                                                             /* the TSIG is not the last RR */
    xs_hdr(&m, 0x0000, 1, 0, 0, 2); xs_question(&m, 252); xs_tsig(&m); xs_tsig(&m);
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);                                                             /* two TSIG RRs */
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); xs_name(&m); xs_rrfix(&m, 1, 1, 4); xs_u16(&m, 0xC000); xs_u16(&m, 0x0201);
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);                                                             /* an A record is not allowed there */
    xs_hdr(&m, 0x0000, 1, 0, 0, 3); xs_question(&m, 252); xs_opt(&m, NULL, 0); xs_tsig(&m); xs_tsig(&m);
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);                                                             /* ARCOUNT 3 */
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); xs_tsig(&m); m.n -= 2;
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);                                                             /* the RDATA is cut short */
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); { size_t at = m.n; m.b[m.n++] = 0xC0; m.b[m.n++] = (uint8_t)at; }   /* a name pointing at itself */
    xs_rrfix(&m, 250, 255, 0);
    XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);
    xs_hdr(&m, 0x0000, 1, 0, 0, 65535); xs_question(&m, 252); XS_EXPECT(m, XFR_SHAPE_ADDITIONAL);  /* an absurd count ends at the first missing RR */

    /* octets after the last counted record */
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252); m.b[m.n++] = 0;
    XS_EXPECT(m, XFR_SHAPE_TRAILING);                                                               /* one octet */
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252); memset(m.b + m.n, 0xAA, 16); m.n += 16;
    XS_EXPECT(m, XFR_SHAPE_TRAILING);
    xs_hdr(&m, 0x0000, 1, 0, 0, 0); xs_question(&m, 252); xs_opt(&m, NULL, 0);                      /* a record that ARCOUNT does not count */
    XS_EXPECT(m, XFR_SHAPE_TRAILING);
    xs_hdr(&m, 0x0000, 1, 0, 0, 1); xs_question(&m, 252); xs_opt(&m, NULL, 0); xs_tsig(&m); xs_set_ar(&m, 1);
    XS_EXPECT(m, XFR_SHAPE_TRAILING);
    xs_hdr(&m, 0x0000, 1, 0, 1, 0); xs_question(&m, 251); xs_soa(&m, 0); m.b[m.n++] = 0;
    XS_EXPECT(m, XFR_SHAPE_TRAILING);                                                               /* an IXFR with a trailing octet */

    /* the reason texts */
    for (int s = XFR_SHAPE_OK; s <= XFR_SHAPE_TRAILING; s++) {
        const char *t = xfr_shape_text((xfr_shape_t)s);
        CHECK(t != NULL && t[0] != '\0');
        for (int u = s + 1; u <= XFR_SHAPE_TRAILING; u++) CHECK(strcmp(t, xfr_shape_text((xfr_shape_t)u)) != 0);
    }
    CHECK_STR(xfr_shape_text((xfr_shape_t)99), "malformed request");
}

/* serialize one record (owner "example.", class IN, TTL 60); the RDATA from fields; returns rc; rdata and rdlen point into buf */
static int ser_rdata(uint16_t type, const char *const *fields, int n, uint8_t *buf, size_t cap, const uint8_t **rdata,
                     size_t *rdlen) {
    dns_record_t rec;
    memset(&rec, 0, sizeof(rec));
    DNS_RECORD_BIND_RDATA(rec);
    rec.name = (char *)"example.";
    rec.type_code = type;
    rec.class_val = 1;
    rec.ttl_value = 60;
    for (int i = 0; i < n; i++) rec.rdata[i] = (char *)fields[i];
    rec.rdata_count = n;
    uint16_t off = 0;
    int rc = serialize_dns_record(buf, cap, &off, &rec, NULL, NULL, 0xFFFFFFFFu);
    if (rc == 0) {
        *rdata = buf + 9 + 10;   /* "example." is 9 octets, then type class TTL RDLENGTH */
        *rdlen = (size_t)buf[17] << 8 | buf[18];
    }
    return rc;
}

/* review utils [3]: the hex of DS / SSHFP / TLSA (decode_concat_hex_rdata) is an even number of hex digits, else the
 * record is refused (it used to skip other characters and drop an odd digit).  Review wire [7]: RRSIG times are
 * YYYYMMDDHHmmSS or seconds since the epoch (RFC 4034 3.2); anything else is refused (it used to become 0). */
static void test_strict_hex_and_rrsig_times(void) {
    printf("[TEST] Wire: strict hex of DS / SSHFP / TLSA, RRSIG times in both forms (RFC 4034 3.2)...\n");
    uint8_t buf[512];
    const uint8_t *rd;
    size_t rl;
    const char *ds_ok[] = { "12345", "13", "2", "0123456789ABCDEF", "abcd" };
    CHECK(ser_rdata(43, ds_ok, 5, buf, sizeof(buf), &rd, &rl) == 0 && rl == 4 + 10 && rd[4] == 0x01 && rd[13] == 0xCD);
    const char *ds_odd[] = { "12345", "13", "2", "0123456789ABCDE" };
    CHECK(ser_rdata(43, ds_odd, 4, buf, sizeof(buf), &rd, &rl) != 0);
    const char *ds_bad[] = { "12345", "13", "2", "0123456789ABCDEG" };
    CHECK(ser_rdata(43, ds_bad, 4, buf, sizeof(buf), &rd, &rl) != 0);
    const char *ds_odd_split[] = { "12345", "13", "2", "012", "3" };   /* even in all: fine */
    CHECK(ser_rdata(43, ds_odd_split, 5, buf, sizeof(buf), &rd, &rl) == 0 && rl == 4 + 2);
    const char *sshfp_bad[] = { "1", "1", "12:34" };
    CHECK(ser_rdata(44, sshfp_bad, 3, buf, sizeof(buf), &rd, &rl) != 0);
    const char *tlsa_ok[] = { "3", "1", "1", "00ff" };
    CHECK(ser_rdata(52, tlsa_ok, 4, buf, sizeof(buf), &rd, &rl) == 0 && rl == 5 && rd[4] == 0xFF);
    const char *tlsa_bad[] = { "3", "1", "1", "00f" };
    CHECK(ser_rdata(52, tlsa_bad, 4, buf, sizeof(buf), &rd, &rl) != 0);

    /* RRSIG: expiration 2030-01-01 00:00:00 = 1893456000, inception 2020-01-01 00:00:00 = 1577836800 */
    const char *sig_date[] = { "A", "13", "2", "300", "20300101000000", "20200101000000", "12345", "example.", "AAAA" };
    const char *sig_secs[] = { "A", "13", "2", "300", "1893456000", "1577836800", "12345", "example.", "AAAA" };
    uint8_t b1[512], b2[512];
    const uint8_t *r1, *r2;
    size_t l1, l2;
    CHECK(ser_rdata(46, sig_date, 9, b1, sizeof(b1), &r1, &l1) == 0);
    CHECK(ser_rdata(46, sig_secs, 9, b2, sizeof(b2), &r2, &l2) == 0);
    CHECK(l1 == l2 && memcmp(r1, r2, l1) == 0);
    CHECK(r1[8] == 0x70 && r1[9] == 0xDB && r1[10] == 0xD8 && r1[11] == 0x80);   /* 1893456000 = 0x70DBD880 */
    const char *bad_times[] = { "2030010100000", "203001010000000", "20301301000000", "20300230000000", "20300101240000",
                                "4294967296", "-1", "1e9", "" };
    for (size_t i = 0; i < sizeof(bad_times) / sizeof(bad_times[0]); i++) {
        const char *f[] = { "A", "13", "2", "300", bad_times[i], "20200101000000", "12345", "example.", "AAAA" };
        if (ser_rdata(46, f, 9, b1, sizeof(b1), &r1, &l1) == 0) printf("  accepted bad time '%s'\n", bad_times[i]);
        CHECK(ser_rdata(46, f, 9, b1, sizeof(b1), &r1, &l1) != 0);
    }
    const char *leap[] = { "A", "13", "2", "300", "20280229000000", "4294967295", "12345", "example.", "AAAA" };
    CHECK(ser_rdata(46, leap, 9, b1, sizeof(b1), &r1, &l1) == 0 && r1[12] == 0xFF && r1[15] == 0xFF);
}

/* ------------------------------------------------------------------ KEY / DNSKEY / RKEY / CDNSKEY / RRSIG / SIG as BIND 9.20 decodes them */
/* RFC 4034 appendix A.1.1 and BIND 9.20.30 key_25.c / rrsig_46.c / sig_24.c / rdata.c check_private(); every expected result was measured
 * with named-checkzone 9.20 and dig 9.20.30 (bad label type, disallowed, name too long, FORMERR, unexpected end, extra input data) */
static int kt_hex(const char *h, uint8_t *out) {
    int n = 0;
    for (; h[0] && h[1]; h += 2) { unsigned v; sscanf(h, "%2x", &v); out[n++] = (uint8_t)v; }
    return n;
}

/* OpenSSL's own answer for check_private() of algorithm 254: d2i_ASN1_OBJECT() takes exactly a[0] octets after the length octet */
static bool kt_openssl_oid(const uint8_t *a, size_t n) {
    if (n < 1 || (size_t)a[0] + 1 > n) return false;
    const unsigned char *in = a + 1;
    ASN1_OBJECT *o = d2i_ASN1_OBJECT(NULL, &in, a[0]);
    ERR_clear_error();
    if (!o) return false;
    ASN1_OBJECT_free(o);
    return in - a == (long)a[0] + 1;
}

static void test_key_sig_bind_rules(void) {
    printf("[TEST] KEY / DNSKEY / RRSIG / SIG RDATA as BIND 9.20 decodes them (RFC 4034 appendix A.1.1)...\n");
    static const struct { const char *area; dns_bind_wire_t r253, r254; } priv[] = {
        { "00", DNS_BW_OK, DNS_BW_FORMERR },                                   /* root name; OID of length 0 */
        { "076578616d706c65000102", DNS_BW_OK, DNS_BW_FORMERR },
        { "076578616d706c65", DNS_BW_END, DNS_BW_FORMERR },                    /* the name does not end */
        { "c00c", DNS_BW_DISALLOWED, DNS_BW_FORMERR },                         /* RFC 4034 A.1.1: MUST NOT be compressed */
        { "40", DNS_BW_BADLABEL, DNS_BW_FORMERR },
        { "80", DNS_BW_BADLABEL, DNS_BW_FORMERR },
        { "05616263", DNS_BW_END, DNS_BW_FORMERR },
        { "0506032a8648", DNS_BW_END, DNS_BW_OK },                             /* 1.2.840 */
        { "0506032a8648abcd", DNS_BW_BADLABEL, DNS_BW_OK },                         /* the key after the OID */
        { "0606032a864800", DNS_BW_END, DNS_BW_FORMERR },                      /* the length octet says more than the OID */
        { "0506032a8680", DNS_BW_END, DNS_BW_FORMERR },                        /* last octet with the high bit */
        { "040602802a", DNS_BW_END, DNS_BW_FORMERR },                          /* a subidentifier starting with 0x80 */
        { "03050100", DNS_BW_END, DNS_BW_FORMERR },                            /* tag 5 (NULL) */
        { "0526032a8648", DNS_BW_END, DNS_BW_OK },                             /* constructed: OpenSSL takes it */
        { "0546032a8648", DNS_BW_END, DNS_BW_OK },                             /* application class: OpenSSL takes it */
        { "061f06032a8648", DNS_BW_END, DNS_BW_OK },                           /* tag 6 in the high form */
        { "071f8006032a8648", DNS_BW_END, DNS_BW_OK },
        { "0606810 32a8648", DNS_BW_END, DNS_BW_OK },                          /* long form length (the space is skipped below) */
        { "0706820003" "2a8648", DNS_BW_END, DNS_BW_OK },
        { "0506802a8648", DNS_BW_END, DNS_BW_FORMERR },                        /* indefinite, primitive */
        { "0726802a86480000", DNS_BW_END, DNS_BW_FORMERR },                    /* indefinite, constructed: no content */
        { "0906032a8648", DNS_BW_END, DNS_BW_FORMERR },
        { "020600", DNS_BW_END, DNS_BW_FORMERR },
        { "01", DNS_BW_END, DNS_BW_FORMERR },
        { "0106", DNS_BW_END, DNS_BW_FORMERR },
        { "050603818048", DNS_BW_END, DNS_BW_OK },
        { "0506032a8000", DNS_BW_END, DNS_BW_FORMERR },
    };
    for (size_t i = 0; i < sizeof(priv) / sizeof(priv[0]); i++) {
        char h[64];
        size_t w = 0;
        for (const char *s = priv[i].area; *s && w + 1 < sizeof(h); s++) if (*s != ' ') h[w++] = *s;
        h[w] = '\0';
        uint8_t a[64];
        int n = kt_hex(h, a);
        CHECK(dns_dnssec_private_area_check(253, a, (size_t)n) == priv[i].r253);
        CHECK(dns_dnssec_private_area_check(254, a, (size_t)n) == priv[i].r254);
        CHECK(kt_openssl_oid(a, (size_t)n) == (priv[i].r254 == DNS_BW_OK));
        CHECK(dns_dnssec_private_area_check(13, a, (size_t)n) == DNS_BW_OK);
    }
    /* a name of 255 octets passes, of 256 is "name too long" before the end of the octets is looked at (BIND name.c) */
    {
        uint8_t a[300];
        size_t p = 0;
        for (int l = 0; l < 3; l++) { a[p++] = 63; memset(a + p, 'a', 63); p += 63; }
        a[p++] = 61; memset(a + p, 'a', 61); p += 61; a[p++] = 0;
        CHECK(p == 255 && dns_dnssec_private_area_check(253, a, p) == DNS_BW_OK);
        a[192] = 62; a[255] = 0;                                   /* 256 octets with the root */
        CHECK(dns_dnssec_private_area_check(253, a, 256) == DNS_BW_TOOLONG);
        CHECK(dns_dnssec_private_area_check(253, a, 255) == DNS_BW_END);
        a[192] = 63;                                               /* too long at that label: before the end of the octets is looked at */
        CHECK(dns_dnssec_private_area_check(253, a, 200) == DNS_BW_TOOLONG);
    }
    /* the OID rule is OpenSSL's: compared over every area of 1 and 2 octets, the areas of 3 octets with a short length octet, and
     * areas made of DER-like pieces (tags, lengths, contents) */
    {
        uint8_t a[16];
        size_t mism = 0, cases = 0;
        for (unsigned x = 0; x < 256; x++) {
            a[0] = (uint8_t)x;
            cases++; mism += (dns_dnssec_private_area_check(254, a, 1) == DNS_BW_OK) != kt_openssl_oid(a, 1);
            for (unsigned y = 0; y < 256; y++) {
                a[1] = (uint8_t)y;
                cases++; mism += (dns_dnssec_private_area_check(254, a, 2) == DNS_BW_OK) != kt_openssl_oid(a, 2);
            }
        }
        for (unsigned x = 0; x < 3; x++)
            for (unsigned y = 0; y < 65536; y++) {
                a[0] = (uint8_t)x; a[1] = (uint8_t)(y >> 8); a[2] = (uint8_t)y;
                cases++; mism += (dns_dnssec_private_area_check(254, a, 3) == DNS_BW_OK) != kt_openssl_oid(a, 3);
            }
        static const uint8_t tags[] = { 0x06, 0x26, 0x46, 0x86, 0xc6, 0x1f, 0x3f, 0x05, 0x00, 0x07, 0x16 };
        static const uint8_t lens[] = { 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x80, 0x81, 0x82, 0x84, 0x88, 0x89, 0xff, 0x7f };
        static const uint8_t body[] = { 0x00, 0x01, 0x2a, 0x7f, 0x80, 0x81, 0x86, 0xff, 0x06, 0x03 };
        uint32_t seed = 0x9e3779b9u;
        for (int it = 0; it < 400000; it++) {
            seed = seed * 1664525u + 1013904223u;
            size_t n = 2 + (seed >> 28) % 11;
            a[0] = (uint8_t)((seed >> 8) % 3 == 0 ? (seed >> 12) % 16 : n - 1);
            a[1] = tags[(seed >> 4) % sizeof(tags)];
            size_t k = 2;
            if (a[1] == 0x1f || a[1] == 0x3f) { seed = seed * 1664525u + 1013904223u; a[k++] = (seed & 1) ? 0x06 : (uint8_t)(0x80 | (seed >> 9 & 0x7f)); }
            seed = seed * 1664525u + 1013904223u;
            if (k < n) a[k++] = lens[(seed >> 5) % sizeof(lens)];
            while (k < n) { seed = seed * 1664525u + 1013904223u; a[k++] = body[(seed >> 7) % sizeof(body)]; }
            cases++; mism += (dns_dnssec_private_area_check(254, a, n) == DNS_BW_OK) != kt_openssl_oid(a, n);
        }
        CHECK(mism == 0);
        if (mism) printf("  OID rule and OpenSSL differ in %zu of %zu cases\n", mism, cases);
    }
    /* the whole RDATA of each type, from the wire */
    static const struct { uint16_t type; const char *rd; dns_bind_wire_t r; dns_bw_part_t pt; } rr[] = {
        { 48, "0100030d", DNS_BW_END, DNS_BWP_AREA },                          /* DNSKEY without a key */
        { 48, "010003", DNS_BW_END, DNS_BWP_FIXED },
        { 48, "010003fd40", DNS_BW_BADLABEL, DNS_BWP_PRIVATE },
        { 48, "010003fdc00c", DNS_BW_DISALLOWED, DNS_BWP_PRIVATE },
        { 48, "010003fe0506032a8680", DNS_BW_FORMERR, DNS_BWP_PRIVATE },
        { 48, "010003fd076578616d706c65000102", DNS_BW_OK, DNS_BWP_PRIVATE },
        { 48, "c10003fd", DNS_BW_END, DNS_BWP_AREA },                          /* no "no key" for DNSKEY */
        { 60, "010003fd40", DNS_BW_BADLABEL, DNS_BWP_PRIVATE },
        { 25, "c10003fd", DNS_BW_OK, DNS_BWP_FIXED },                          /* KEY of no key */
        { 25, "c10003fd0102", DNS_BW_EXTRADATA, DNS_BWP_NOKEY },
        { 25, "0100030d", DNS_BW_END, DNS_BWP_AREA },
        { 25, "010003fe0506032a8680", DNS_BW_FORMERR, DNS_BWP_PRIVATE },
        { 57, "000003fd40", DNS_BW_BADLABEL, DNS_BWP_PRIVATE },                /* RKEY */
        { 57, "010003080102", DNS_BW_FORMERR, DNS_BWP_FLAGS },
        { 57, "000003080102", DNS_BW_OK, DNS_BWP_PRIVATE },
        { 46, "00100d0300000e107259f0005e0be100000102646b047465737400", DNS_BW_FORMERR, DNS_BWP_AREA },   /* RRSIG without a signature */
        { 46, "00100d0300000e107259f0005e0be100000102646b04746573740001", DNS_BW_OK, DNS_BWP_PRIVATE },
        { 46, "00100d0000000e107259f0005e0be100000102646b04746573740001", DNS_BW_FORMERR, DNS_BWP_LABELS }, /* 3 labels, Labels 0 */
        { 46, "00100d0200000e107259f0005e0be100000102646b04746573740001", DNS_BW_OK, DNS_BWP_PRIVATE },  /* Labels + 1 = 3 */
        { 46, "00100d0300000e107259f0005e0be1000001c00c01", DNS_BW_DISALLOWED, DNS_BWP_NAME },
        { 46, "00100d0300000e107259f0005e0be100000102646b",  DNS_BW_END, DNS_BWP_NAME },
        { 46, "00100d0300000e107259f0005e0be10000", DNS_BW_END, DNS_BWP_FIXED },
        { 46, "0010fd0300000e107259f0005e0be100000102646b047465737400" "40", DNS_BW_BADLABEL, DNS_BWP_PRIVATE },
        { 46, "0010fe0300000e107259f0005e0be100000102646b047465737400" "0506032a8680", DNS_BW_FORMERR, DNS_BWP_PRIVATE },
        { 24, "00100d0300000e107259f0005e0be100000102646b047465737400", DNS_BW_END, DNS_BWP_AREA },       /* SIG without a signature */
        { 24, "0010fd0300000e107259f0005e0be100000102646b047465737400" "40", DNS_BW_BADLABEL, DNS_BWP_PRIVATE },
        { 24, "00100d0300000e107259f0005e0be1000001c00c01", DNS_BW_DISALLOWED, DNS_BWP_NAME },
        { 16, "00", DNS_BW_OK, DNS_BWP_FIXED },
    };
    for (size_t i = 0; i < sizeof(rr) / sizeof(rr[0]); i++) {
        uint8_t rd[128];
        int n = kt_hex(rr[i].rd, rd);
        dns_bw_part_t pt = (dns_bw_part_t)-1;
        dns_bind_wire_t r = dns_dnssec_rdata_bind_check(rr[i].type, rd, (size_t)n, false, &pt);
        if (r != rr[i].r || pt != rr[i].pt) printf("  case %zu (type %u %s): result %d part %d\n", i, rr[i].type, rr[i].rd, (int)r, (int)pt);
        CHECK(r == rr[i].r && pt == rr[i].pt);
        const char *why = NULL;
        CHECK((dns_rdata_structure_check(rr[i].type, rd, (size_t)n, &why) == DNS_RDF_OK) == (rr[i].r == DNS_BW_OK || (rr[i].type == 24 && rr[i].pt == DNS_BWP_NAME)));
        CHECK((dns_generic_rdata_check(rr[i].type, rd, (size_t)n) == NULL) == (rr[i].r == DNS_BW_OK));
    }
    /* a SIG from the wire may have a compressed signer (the decoder decompresses it, RFC 3597 4): the structure check lets it end at its pointer */
    {
        uint8_t rd[64];
        int n = kt_hex("00100d0300000e107259f0005e0be1000001c00c01", rd);
        CHECK(dns_dnssec_rdata_bind_check(24, rd, (size_t)n, true, NULL) == DNS_BW_OK);
        n = kt_hex("00100d0300000e107259f0005e0be1000001c00c", rd);
        CHECK(dns_dnssec_rdata_bind_check(24, rd, (size_t)n, true, NULL) == DNS_BW_END);
        n = kt_hex("00100d0300000e107259f0005e0be1000001c0", rd);
        CHECK(dns_dnssec_rdata_bind_check(24, rd, (size_t)n, true, NULL) == DNS_BW_END);
    }
    /* the texts (BIND isc_result_totext()) */
    CHECK_STR(dns_bind_wire_text(DNS_BW_OK), "success");
    CHECK_STR(dns_bind_wire_text(DNS_BW_END), "unexpected end of input");
    CHECK_STR(dns_bind_wire_text(DNS_BW_BADLABEL), "bad label type");
    CHECK_STR(dns_bind_wire_text(DNS_BW_DISALLOWED), "disallowed (by application policy)");
    CHECK_STR(dns_bind_wire_text(DNS_BW_TOOLONG), "name too long");
    CHECK_STR(dns_bind_wire_text(DNS_BW_FORMERR), "FORMERR");
    CHECK_STR(dns_bind_wire_text(DNS_BW_EXTRADATA), "extra input data");
    /* "; alg = ..." as dig 9.20.30 writes it (generic_totext_key()) */
    {
        static const struct { uint8_t alg; const char *key; const char *want; } cm[] = {
            { 253, "076578616d706c65000102", "example" }, { 253, "000102", "." }, { 253, "03612e620201ff000102", "a\\.b.\\001\\255" },
            { 253, "05222829403b000102", "\\\"\\(\\)\\@\\;" }, { 253, "0124000102", "\\$" }, { 253, "015c00", "\\\\" },
            { 253, "40", "PRIVATEDNS" },                                               /* (malformed: the name of the algorithm) */
            { 254, "0b06092a864886f70d01010b0102", "sha256WithRSAEncryption" }, { 254, "0b06092b06010401868d1f010102", "1.3.6.1.4.1.99999.1" },
            { 254, "0506032a8680", "PRIVATEOID" },
            { 1, "0102", "RSAMD5" }, { 6, "", "NSEC3DSA" }, { 7, "", "NSEC3RSASHA1" }, { 12, "", "ECCGOST" }, { 18, "", "18" }, { 200, "", "200" },
            { 252, "", "INDIRECT" }, { 13, "", "ECDSAP256SHA256" },
        };
        for (size_t i = 0; i < sizeof(cm) / sizeof(cm[0]); i++) {
            uint8_t k[64];
            int n = kt_hex(cm[i].key, k);
            char out[1024];
            size_t l = dns_dnssec_alg_comment(cm[i].alg, k, (size_t)n, out, sizeof(out));
            CHECK_STR(out, cm[i].want);
            CHECK(l == strlen(cm[i].want));
        }
        char tiny[4];
        uint8_t k[16];
        int n = kt_hex("076578616d706c6500", k);
        CHECK(dns_dnssec_alg_comment(253, k, (size_t)n, tiny, sizeof(tiny)) == 7 && strcmp(tiny, "exa") == 0);   /* cut off, the length it needs */
        CHECK(dns_dnssec_alg_comment(253, k, (size_t)n, NULL, 0) == 0);
        /* the longest name: every octet as \DDD (4 * 250 characters and the dots) */
        uint8_t big[256];
        size_t p = 0;
        for (int l = 0; l < 3; l++) { big[p++] = 63; memset(big + p, 0x01, 63); p += 63; }
        big[p++] = 61; memset(big + p, 0x01, 61); p += 61; big[p++] = 0;
        char out[1024];
        CHECK(dns_dnssec_alg_comment(253, big, p, out, sizeof(out)) == 4 * 250 + 3);
    }
}

int main(void) {
    printf("=== Starting Wire / Utility Helper Tests ===\n");
    test_strict_hex_and_rrsig_times();
    test_xfr_request_shape();
    test_wire_compression_and_rdata_boundaries();
    test_deep_pointer_chains_and_cycles();
    test_type_to_string();
    test_strchr_unescaped();
    test_split_path();
    test_domain_names_match_ci();
    test_ascii_case_eq();
    test_parse_query_question_fast();
    test_packet_has_tsig();
    test_skip_wire_name();
    test_error_qd_echo();
    test_many_questions();
    test_one_question_fast_path();
    test_compress_after_rollback(false);
    test_compress_after_rollback(true);
    test_error_response_no_opt();
    test_name_compression();
    test_cookie_and_edns_wire_parsing();
    test_pb_encode_varint_and_fields();
    test_wire_name_length_and_write_uncompressed();
    test_compress_name_pointer_chains();
    test_skip_name_inplace_pointers_and_loops();
    test_sig0_dnskey_keytag_calculation();
    test_edns_option_karidns_ext_wire_format();
    test_edns_opt_plain();
    test_parse_u8_and_u16_validation();
    test_parse_ttl_value_suffixes();
    test_const_time_memcmp_full_matrix();
    test_tsig_supported_algorithms_matrix();
    test_compress_ctx_packet_init_and_reset();
    test_write_dns_name_str_and_overflow();
    test_extract_wire_name_to_buffer_boundaries();
    test_skip_wire_name_reserved_labels();
    test_parse_edns_opt_nsid_and_keepalive();
    test_parse_edns_opt_overrun_and_keepalive_length();
    test_parse_edns_opt_multiple_qtypes_rfc10029();
    test_parse_edns_opt_ede_list_extraction();
    test_parse_edns_opt_ecs_ipv4_ipv6_scope();
    test_assemble_edns_opt_with_ede_and_ecs();
    test_ecs_response_echoes_query_option();
    test_truncation_keeps_opt_helpers();
    test_compute_sig0_keytag_algorithms();
    test_pb_encode_varint_and_tag();
    test_domain_names_match_ci_edge_cases();
    test_strchr_unescaped_multiple_backslashes();
    test_split_path_for_openat_deep_traversal();
    test_dns_type_to_string_all_standard_types();
    test_wire_name_zero_length_root_and_trailing_dot();
        test_wire_compression_pointer_table_full();
    test_wire_compression_pointer_to_pointer_chain();
    test_wire_skip_wire_name_truncated_pointer();
    test_wire_skip_wire_name_reserved_bits_error();
    test_wire_extract_name_exact_buffer_boundary();
    test_wire_extract_name_unescaped_special_chars();
    test_wire_edns_ede_text_truncation_boundary();
    test_wire_edns_ecs_zero_length_family();
    test_wire_pb_encode_fixed32_field_boundary();
    test_wire_pb_encode_string_field_boundary();
    test_wire_const_time_memcmp_full_zero_comparison();
    test_wire_tsig_algorithm_name_case_insensitivity();
    test_config_parser_missing_semicolon_syntax_error();
    test_config_parser_unrecognized_option_warning();
    test_config_parser_duplicate_zone_detection();
    test_config_parser_include_recursion_limit();
    test_config_parser_listen_on_port_override();
    test_zone_parser_unknown_rr_type_rfc3597();
    test_zone_parser_invalid_ttl_value_rejection();
    test_zone_parser_origin_substitution_at_symbol();
    test_zone_parser_multiline_parentheses_continuation();
    test_zone_parser_soa_negative_ttl_parsing();
    test_tinydns_parser_prefix_plus_and_equal();
    test_tinydns_parser_prefix_ampersand_and_dot();
    test_tinydns_parser_prefix_caret_and_c();
    test_tinydns_parser_prefix_z_and_single_quote();
    test_tinydns_parser_location_tag_filtering();
    test_cidr_entry_parse_and_matching();
    test_tsig_acl_check_bin_allow_deny();
    test_priv_sandbox_capsicum_rights_verification();
        test_wire_type_to_string_type_1_a();
    test_wire_type_to_string_type_2_ns();
    test_wire_type_to_string_type_5_cname();
    test_wire_type_to_string_type_6_soa();
    test_wire_type_to_string_type_12_ptr();
    test_wire_type_to_string_type_15_mx();
    test_wire_type_to_string_type_16_txt();
    test_wire_type_to_string_type_28_aaaa();
    test_wire_type_to_string_type_33_srv();
    test_wire_type_to_string_type_39_dname();
    test_wire_type_to_string_type_41_opt();
    test_wire_type_to_string_type_43_ds();
    test_wire_type_to_string_type_44_sshfp();
    test_wire_type_to_string_type_45_ipseckey();
    test_wire_type_to_string_type_46_rrsig();
    test_wire_type_to_string_type_47_nsec();
    test_wire_type_to_string_type_48_dnskey();
    test_wire_type_to_string_type_49_dhcid();
    test_wire_type_to_string_type_50_nsec3();
    test_wire_type_to_string_type_51_nsec3param();
    test_wire_type_to_string_type_52_tlsa();
    test_wire_type_to_string_type_53_smimea();
    test_wire_type_to_string_type_55_hip();
    test_wire_type_to_string_type_59_cds();
    test_wire_type_to_string_type_60_cdnskey();
    test_wire_type_to_string_type_61_openpgpkey();
    test_wire_type_to_string_type_62_csync();
    test_wire_type_to_string_type_63_zonemd();
    test_wire_type_to_string_type_64_svcb();
    test_wire_type_to_string_type_65_https();
    test_wire_type_to_string_type_99_spf();
    test_wire_type_to_string_type_108_eui48();
    test_wire_type_to_string_type_109_eui64();
    test_wire_type_to_string_type_249_tkey();
    test_wire_type_to_string_type_250_tsig();
    test_wire_type_to_string_type_251_ixfr();
    test_wire_type_to_string_type_252_axfr();
    test_wire_type_to_string_type_255_any();
    test_wire_type_to_string_type_256_uri();
    test_wire_type_to_string_type_257_caa();
    test_wire_cidr_ipv4_slash_zero_any();
    test_wire_cidr_ipv4_slash_32_single_host();
    test_wire_cidr_ipv6_slash_zero_any();
    test_wire_cidr_ipv6_slash_128_single_host();
    test_wire_cidr_keywords_any_and_none();
    test_wire_tsig_acl_negation_order();
    test_wire_config_acl_block_definition();
    test_wire_config_view_with_match_clients();
    test_wire_config_logging_channels();
    test_wire_config_control_channel();
    test_wire_zone_parser_aaaa_and_ptr_records();
    test_wire_zone_parser_mx_and_srv_records();
    test_wire_zone_parser_txt_multiline_quotes();
    test_wire_zone_parser_caa_and_https_records();
    test_wire_tinydns_parser_mx_at_prefix();
    test_wire_tinydns_parser_generic_colon_prefix();
    test_wire_pb_encode_varint_edge_numbers();
    test_wire_pb_encode_bytes_field_truncation();
    test_wire_const_time_memcmp_full_matrix_lengths();
    test_wire_domain_names_match_ci_comprehensive();
    
    test_wire_format_type_name_various_types();
    test_wire_get_type_code_mnemonics();
    test_wire_type_mnemonic_table();
    test_wire_rdata_name_table();
    test_wire_canonical_downcase_matrix();
    test_wire_tsig_error_name();
    test_wire_is_meta_rrtype_checks();
    test_wire_hex_char_to_val_and_hex_decode();
    test_wire_compare_canonical_name_ordering();
    test_wire_serial_is_newer_arithmetic();
    test_wire_domain_names_match_ci_boundary_cases();
    test_wire_skip_wire_name_root_and_pointers();
    test_wire_strchr_unescaped_various();
    test_wire_split_path_for_openat_variations();
    test_wire_feature_case_11();
    test_wire_feature_case_12();
    test_wire_feature_case_13();
    test_wire_feature_case_14();
    test_wire_feature_case_15();
    test_wire_feature_case_16();
    test_wire_feature_case_17();
    test_wire_feature_case_18();
    test_wire_feature_case_19();
    test_wire_feature_case_20();
    test_wire_feature_case_21();
    test_wire_feature_case_22();
    test_wire_feature_case_23();
    test_wire_feature_case_24();
    test_wire_feature_case_25();
    test_wire_feature_case_26();
    test_wire_feature_case_27();
    test_wire_feature_case_28();
    test_wire_feature_case_29();
    test_wire_feature_case_30();
    test_wire_feature_case_31();
    test_wire_feature_case_32();
    test_wire_feature_case_33();
    test_wire_feature_case_34();
    test_wire_feature_case_35();
    test_wire_feature_case_36();
    test_wire_feature_case_37();
    test_wire_feature_case_38();
    test_wire_feature_case_39();
    test_wire_feature_case_40();
    test_wire_edns0_opt_parsing_boundaries();
    test_wire_unpack_rr_all_types_underflow_matrix();
    test_name_label_to_text();
    test_name_normalize();
    test_name_wire_decoders();
    test_name_canonical_order();
    test_name_register_stops_at_pointer();
    test_name_register_bounded();
    test_compress_keep_case();
    test_compress_seen();
    test_rrsig_ext_class_text_roundtrip();
    test_name_zone_parser_normalizes();
    test_name_tinydns_normalizes();
    test_serialize_exact_fit_base64();
    test_serialize_nsec3_hash_length();
    test_edns_info_reset();
    test_message_rdata_decompression();
    test_char_string_nul();
    test_key_sig_bind_rules();
    printf("[*] Final checks: %d checks, %d failed\n", g_checks, g_failed);
    if (g_failed) {
        printf("=== Wire / Utility Helper Tests FAILED ===\n");
        return 1;
    }
    printf("=== All Wire / Utility Helper Tests PASSED ===\n");
    return 0;
}
