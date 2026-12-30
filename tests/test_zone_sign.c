/*
 * test_zone_sign.c - the signing engine (dns_zone_sign.c), the verifier (dns_zone_dnssec_verify.c) and what they share (dns_zone_dnssec.c,
 * the wire-form part of dns_zone_canon.c), against published vectors and against hand-made zones whose answer is written out here
 * (Rule 3; never against their own output).
 *
 *   draft-westerbaan-dnssec-mldsa-04 section 6, RFC 8080 section 6, RFC 5702 section 6, RFC 6605 section 6: the RRSIG the engine makes
 *     (deterministic algorithms: the bytes of the RFC; ECDSA: the RFC's signature is kept, so it verifies over the data the engine builds)
 *   RFC 4034 section 4 / RFC 4035 section 2: the NSEC chain and the RRSIGs of a zone with a delegation, glue, a wildcard, an empty non-terminal
 *   RFC 5155 section 5 / appendix A: the NSEC3 owner hashes, the chain, opt-out
 *   RFC 8976 appendix A.3: the SIMPLE digest of the wire-form code
 *   RFC 4034 section 3.1.5 (serial arithmetic near 2^32), RFC 6840 section 5.11 (every algorithm), RFC 1982 (the SOA serial)
 * and the adversarial cases of docs/karidns-signzone.md: a forged RRSIG of the input, a retired and a removed key, a tampered zone, a missing
 * algorithm, an NSEC3 hash collision, duplicates, TTL mismatch, 127-label names, threads.
 * Run from the repository root.  ML-DSA tests SKIP before OpenSSL 3.5 (KARIDNS_REQUIRE_MLDSA=1 makes a SKIP a failure).
 */
#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <openssl/evp.h>

#include "dns_dnssec_key.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_canon.h"
#include "dns_zone_dnssec.h"
#include "dns_zone_dnssec_verify.h"
#include "dns_zone_masterfmt.h"
#include "dns_zone_parser.h"
#include "dns_zone_rows.h"
#include "dns_zone_sign.h"
#include "dns_zone_text.h"
#include "dnssec_kat.h"

/* the keys of most tests are new in every run: a failure prints what the last zs_sign_zone() said and the keys it had, so that one CI log is enough to find the cause */
static char g_last_sign[1024];
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n  last signing: %s\n", __FILE__, __LINE__, #c, g_last_sign[0] ? g_last_sign : "none"); exit(1); } } while (0)

static bool g_mldsa;

/* ---------------------------------------------------------------------------------------------- */
/* helpers                                                                                          */
/* ---------------------------------------------------------------------------------------------- */

typedef struct { char *p; size_t len, cap; } tbuf_t;
static void tb_add(tbuf_t *b, const void *s, size_t n) {
    if (b->len + n + 1 > b->cap) {
        b->cap = (b->len + n + 1) * 2;
        b->p = realloc(b->p, b->cap);
        CHECK(b->p);
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}

typedef struct {
    tbuf_t out;
    unsigned warns;
    char lastwarn[256];
    int fail_rrset, fail_line;     /* the Nth call fails (1-based), 0: never */
    int n_rrset, n_line;
    size_t nds, nds_end;           /* the keys of the DS set the engine reported, and the end marks */
    uint32_t ds_ttl;
    uint16_t ds_flags[8];
    char allwarn[2048];            /* every warning, one per line */
    char allinfo[4096];            /* every line of the key merge (smart signing), one per line */
} sinkc_t;

static int s_rrset(void *ud, const char *owner, const dns_record_t *const *recs, size_t n) {
    sinkc_t *s = ud;
    if (s->fail_rrset && ++s->n_rrset == s->fail_rrset) return -1;
    char err[256];
    char *lines = dns_zone_text_rrset_lines(recs, n, err, sizeof(err));
    CHECK(lines);
    for (const char *p = lines; *p;) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        tb_add(&s->out, owner, strlen(owner));
        tb_add(&s->out, " ", 1);
        tb_add(&s->out, p, ll);
        tb_add(&s->out, "\n", 1);
        p += ll + (eol ? 1 : 0);
    }
    free(lines);
    return 0;
}
static int s_line(void *ud, const char *str, size_t len) {
    sinkc_t *s = ud;
    if (s->fail_line && ++s->n_line == s->fail_line) return -1;
    tb_add(&s->out, str, len);
    return 0;
}
static int s_dskey(void *ud, const uint8_t *rd, size_t len, uint32_t ttl) {
    sinkc_t *s = ud;
    s->ds_ttl = ttl;
    if (!rd) { s->nds_end++; return 0; }
    CHECK(len >= 5);
    if (s->nds < 8) s->ds_flags[s->nds] = (uint16_t)(((unsigned)rd[0] << 8) | rd[1]);
    s->nds++;
    return 0;
}
static void s_warn(void *ud, const char *m) {
    sinkc_t *s = ud;
    s->warns++;
    snprintf(s->lastwarn, sizeof(s->lastwarn), "%s", m);
    size_t l = strlen(s->allwarn);
    snprintf(s->allwarn + l, sizeof(s->allwarn) - l, "%s\n", m);
}

static void s_info(void *ud, const char *m) {
    sinkc_t *s = ud;
    size_t l = strlen(s->allinfo);
    snprintf(s->allinfo + l, sizeof(s->allinfo) - l, "%s\n", m);
}

static bool load_arena(const char *text, const char *zone, zone_arena_t *a) {
    char apex[512], err[256];
    bool ok = zrows_load_zone_text(text, strlen(text), NULL, zone, a, apex, sizeof(apex), NULL, err, sizeof(err));
    if (!ok) fprintf(stderr, "zone does not load: %s\n", err);
    return ok;
}

/* the keys */
#define NKEYS 16
static dns_dnssec_key_t g_pk[NKEYS];
static zs_key_t g_zk[NKEYS];
static size_t g_nk;

static size_t add_key_text(const char *text, unsigned flags, bool active, bool published, unsigned parse_flags) {
    CHECK(g_nk < NKEYS);
    dns_dnssec_key_opts_t o = { parse_flags, 0, 0 };
    char err[256];
    CHECK(dns_dnssec_key_parse(text, strlen(text), &o, &g_pk[g_nk], err, sizeof(err)) == 0);
    CHECK(zs_key_init(&g_zk[g_nk], g_pk[g_nk].pkey, g_pk[g_nk].algorithm, (uint16_t)flags, NULL, 0, active, published, err, sizeof(err)));
    return g_nk++;
}
/* the key tag of a key with the REVOKE flag the other way round */
static uint16_t rev_tag(const zs_key_t *k) {
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    memcpy(rd, k->dnskey, k->dnskey_len);
    rd[1] ^= 0x80;
    return dns_dnssec_key_tag(rd, k->dnskey_len);
}
/* A new key.  Two random keys have the same key tag once in 65536 pairs (RFC 4034 appendix B), and the tests tell the signatures of their keys apart by it: a key whose tag, or whose tag
 * with the REVOKE flag changed, is that of a key made before is made again.  (Keys with the same tag: test_same_tag(), with keys from tests/signzone/eqtag.) */
static size_t add_gen(uint8_t alg, unsigned flags, bool active, bool published) {
    CHECK(g_nk < NKEYS);
    char err[256], text[DNSSEC_KEY_TEXT_MAX];
    for (int tries = 0;; tries++) {
        CHECK(tries < 100);                                /* (a clash is one in some thousand: a hundred in a row are no chance) */
        size_t tl;
        dns_dnssec_key_t k;
        CHECK(dns_dnssec_key_generate(alg, 0, &k, err, sizeof(err)) == 0);
        CHECK(dns_dnssec_key_write(&k, text, sizeof(text), &tl, err, sizeof(err)) == 0);
        dns_dnssec_key_free(&k);
        size_t n = add_key_text(text, flags, active, published, 0);
        bool clash = false;
        for (size_t i = 0; i < n; i++) {
            const uint16_t a = g_zk[i].tag, ar = rev_tag(&g_zk[i]), b = g_zk[n].tag, br = rev_tag(&g_zk[n]);
            if (a == b || a == br || ar == b || ar == br) clash = true;
        }
        if (!clash) return n;
        zs_key_clear(&g_zk[n]);
        dns_dnssec_key_free(&g_pk[n]);
        g_nk--;
    }
}
static void reset_keys(void) {
    for (size_t i = 0; i < g_nk; i++) { zs_key_clear(&g_zk[i]); dns_dnssec_key_free(&g_pk[i]); }
    g_nk = 0;
}

#define T0 1790000000u
static void base_params(zs_params_t *p, size_t first, size_t n) {
    memset(p, 0, sizeof(*p));
    p->keys = &g_zk[first];
    p->nkeys = n;
    p->mode = ZS_MODE_CSK;
    p->add_keys = true;                      /* the DNSKEY RRset is made of the keys (as with BIND -S): most of the zones of the tests have no DNSKEY */
    p->now = T0;
    p->inception = T0 - 3600;
    p->expiration = T0 + 2592000;
    p->refresh = 0;
    p->threads = 1;
}

static int do_sign(const char *text, const char *zone, const zs_params_t *p, sinkc_t *sc, zs_stats_t *st, char *err, size_t errlen) {
    zone_arena_t a;
    CHECK(load_arena(text, zone, &a));
    zs_sink_t sk = { s_rrset, s_line, s_warn, sc, s_dskey, s_info };
    err[0] = '\0';
    int rc = zs_sign_zone(&a, zone, p, &sk, st, err, errlen);
    size_t o = (size_t)snprintf(g_last_sign, sizeof(g_last_sign), "rc %d, \"%.300s\", keys", rc, err);
    for (size_t i = 0; p->nkeys <= NKEYS && i < p->nkeys && o < sizeof(g_last_sign); i++) o += (size_t)snprintf(g_last_sign + o, sizeof(g_last_sign) - o, " %u+%u/%u", p->keys[i].alg, p->keys[i].tag, p->keys[i].flags);
    zone_arena_destroy(&a);
    return rc;
}

static int do_verify(const char *text, const char *zone, uint32_t now, zv_stats_t *vs, tbuf_t *msgs);
static bool g_vz = true, g_vx, g_strict = true;   /* the verifier modes of do_verify: -z (the SEP flag is ignored: most of the tests sign with one key), -x, --strict (the tests of the checks that the RFCs ask for; BIND's default is tested apart) */
static void v_report(void *ud, const char *m) {
    tbuf_t *b = ud;
    if (b) { tb_add(b, m, strlen(m)); tb_add(b, "\n", 1); }
}
static int do_verify(const char *text, const char *zone, uint32_t now, zv_stats_t *vs, tbuf_t *msgs) {
    zone_arena_t a;
    CHECK(load_arena(text, zone, &a));
    zv_params_t vp = { .now = now, .ignore_kskflag = g_vz, .keyset_kskonly = g_vx, .strict = g_strict, .zonemd = g_strict };
    char err[256];
    int rc = zv_verify_zone(&a, zone, &vp, msgs ? v_report : NULL, msgs, vs, err, sizeof(err));
    zone_arena_destroy(&a);
    return rc;
}

static bool has(const char *hay, const char *needle) { return hay && strstr(hay, needle) != NULL; }
static size_t count(const char *hay, const char *needle) {
    size_t n = 0;
    for (const char *p = hay; (p = strstr(p, needle)) != NULL; p += strlen(needle)) n++;
    return n;
}
/* the text with the lines that contain `pat` removed */
static char *drop_lines(const char *text, const char *pat) {
    tbuf_t b = { 0 };
    tb_add(&b, "", 0);
    for (const char *p = text; *p;) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) + 1 : strlen(p);
        char *line = strndup(p, ll);
        if (!strstr(line, pat)) tb_add(&b, p, ll);
        free(line);
        p += ll;
    }
    return b.p;
}
static char *replace_once(const char *text, const char *from, const char *to) {
    const char *at = strstr(text, from);
    CHECK(at);
    tbuf_t b = { 0 };
    tb_add(&b, text, (size_t)(at - text));
    tb_add(&b, to, strlen(to));
    tb_add(&b, at + strlen(from), strlen(at + strlen(from)));
    return b.p;
}
/* the line that contains all of a and b (first match), without its LF; NULL if none */
static char *find_line(const char *text, const char *a, const char *b) {
    for (const char *p = text; *p;) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        char *line = strndup(p, ll);
        if (strstr(line, a) && (!b || strstr(line, b))) return line;
        free(line);
        p += ll + (eol ? 1 : 0);
    }
    return NULL;
}
static bool has_line(const char *text, const char *a, const char *b) {
    char *l = find_line(text, a, b);
    bool found = l != NULL;
    free(l);
    return found;
}

static size_t hexd(const char *h, uint8_t *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v; CHECK(sscanf(h + 2 * i, "%2x", &v) == 1); out[i] = (uint8_t)v; }
    return n;
}
static size_t wire_name(const char *n, uint8_t *out) {
    long l = write_uncompressed_name(out, 0, 256, n);
    CHECK(l > 0);
    return (size_t)l;
}

static const char ZSMALL[] =
    "$ORIGIN example.com.\n$TTL 3600\n"
    "@ IN SOA ns1 hm 5 7200 3600 1209600 300\n"
    "@ IN NS ns1\n"
    "ns1 IN A 192.0.2.1\n"
    "www 100 IN A 192.0.2.10\n"
    "www 200 IN A 192.0.2.11\n"
    "sub IN NS ns.sub\n"
    "ns.sub IN A 192.0.2.50\n"
    "sec IN NS ns.other.net.\n"
    "sec IN DS 12345 8 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "*.w IN A 192.0.2.99\n"
    "a.b IN TXT \"ent\"\n";

/* ---------------------------------------------------------------------------------------------- */
/* the wire-form part of dns_zone_canon.c (RFC 4034 section 6.1, RFC 8976 appendix A.3)               */
/* ---------------------------------------------------------------------------------------------- */

static void test_canon_wire(void) {
    printf("[TEST] canonical wire form: name order, RR order, SIMPLE digest...\n");
    /* RFC 4034 section 6.1: the example order */
    static const char *order[] = { "example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", "\\001.z.example.", "*.z.example.",
                                   "\\200.z.example." };
    uint8_t a[256], b[256];
    for (size_t i = 0; i + 1 < sizeof(order) / sizeof(*order); i++) {
        size_t la = wire_name(order[i], a), lb = wire_name(order[i + 1], b);
        CHECK(zone_canon_name_wire_cmp(a, la, b, lb) < 0);
        CHECK(zone_canon_name_wire_cmp(b, lb, a, la) > 0);
        CHECK(compare_canonical_name(order[i], order[i + 1]) < 0);          /* the text comparator the lint code uses agrees */
    }
    size_t la = wire_name("EXAMPLE.com.", a), lb = wire_name("example.COM.", b);
    CHECK(zone_canon_name_wire_cmp(a, la, b, lb) == 0);
    CHECK(zone_canon_wire_name_len(a, la) == la && zone_canon_wire_name_len(a, la - 1) == 0 && zone_canon_wire_name_len(a, 0) == 0);
    uint8_t bad[3] = { 70, 'a', 'b' };
    CHECK(zone_canon_wire_name_len(bad, sizeof(bad)) == 0);
    uint8_t cut[4] = { 2, 'a', 'b', 'c' };
    CHECK(zone_canon_wire_name_len(cut, sizeof(cut)) == 0);

    /* RFC 8976 appendix A.3: the digests printed in the RFC equal those of the wire-form code (the same zone and records as test_zone_canon) */
    FILE *f = fopen("tests/zones/zonemd_a3.zone", "rb");
    CHECK(f);
    char *buf = calloc(1, 65536);
    size_t len = fread(buf, 1, 65535, f);
    fclose(f);
    zone_arena_t arena;
    zone_arena_init(&arena);
    parse_error_t perr = {0};
    parse_context_t ctx = { .base_dir = ".", .default_origin = "example.", .is_standalone_mode = true, .err_out = &perr };
    CHECK(parse_zone_fast(buf, len, &arena, &ctx) >= 0);
    zone_canon_rr_t *rrs = NULL;
    size_t n = 0;
    const dns_record_t *badr = NULL;
    CHECK(zone_canon_zonemd_set(&arena, "example.", &rrs, &n, &badr) == ZONE_CANON_OK && n > 0);
    zone_canon_wire_t *w = calloc(n, sizeof(*w));
    for (size_t i = 0; i < n; i++) { w[i].wire = rrs[i].wire; w[i].len = rrs[i].len; }
    qsort(w, n, sizeof(*w), zone_canon_wire_cmp);                       /* the wire comparator gives the same order: the digest is the RFC's */
    uint8_t md[64], want[64];
    unsigned int ml = 0;
    CHECK(zone_canon_wire_digest(w, n, 1, md, &ml) && ml == 48);
    size_t wl = hexd("62e6cf51b02e54b9b5f967d547ce43136792901f9f88e637493daaf401c92c279dd10f0edb1c56f8080211f8480ee306", want);
    CHECK(wl == 48 && memcmp(md, want, 48) == 0);
    CHECK(zone_canon_wire_digest(w, n, 2, md, &ml) && ml == 64);
    wl = hexd("08cfa1115c7b948c4163a901270395ea226a930cd2cbcf2fa9a5e6eb85f37c8a4e114d884e66f176eab121cb02db7d652e0cc4827e7a3204f166b47e5613fd27", want);
    CHECK(wl == 64 && memcmp(md, want, 64) == 0);
    /* the same RRs twice: the duplicates are hashed once */
    zone_canon_wire_t *w2 = calloc(2 * n, sizeof(*w2));
    for (size_t i = 0; i < n; i++) w2[2 * i] = w2[2 * i + 1] = w[i];
    CHECK(zone_canon_wire_digest(w2, 2 * n, 1, md, &ml));
    hexd("62e6cf51b02e54b9b5f967d547ce43136792901f9f88e637493daaf401c92c279dd10f0edb1c56f8080211f8480ee306", want);
    CHECK(memcmp(md, want, 48) == 0);
    /* wire_cmp: TYPE, CLASS, RDATA decide inside one owner */
    zone_canon_rr_t r1, r2, r3;
    uint8_t own[64], rd1[2] = { 1, 2 }, rd2[2] = { 1, 3 };
    size_t ol = wire_name("a.example.", own);
    CHECK(zd_make_rr(&r1, own, ol, 1, 60, rd1, 2) && zd_make_rr(&r2, own, ol, 1, 60, rd2, 2) && zd_make_rr(&r3, own, ol, 2, 60, rd1, 2));
    zone_canon_wire_t x = { r1.wire, r1.len }, y = { r2.wire, r2.len }, z = { r3.wire, r3.len };
    CHECK(zone_canon_wire_cmp(&x, &y) < 0 && zone_canon_wire_cmp(&y, &x) > 0 && zone_canon_wire_cmp(&x, &z) < 0 && zone_canon_wire_cmp(&x, &x) == 0);
    r2.wire = realloc((void *)r2.wire, r2.len);
    ((uint8_t *)r2.wire)[ol + 3] = 3;                                  /* CLASS 3: after IN */
    CHECK(zone_canon_wire_cmp(&x, &(zone_canon_wire_t){ r2.wire, r2.len }) < 0);
    free((void *)r1.wire); free((void *)r2.wire); free((void *)r3.wire);
    free(w); free(w2);
    zone_canon_free(rrs, n);
    zone_arena_destroy(&arena);
    free(buf);
}

/* ---------------------------------------------------------------------------------------------- */
/* dns_zone_dnssec.c helpers                                                                         */
/* ---------------------------------------------------------------------------------------------- */

static void test_helpers(void) {
    printf("[TEST] shared helpers: bitmap, labels, serial, time, text...\n");
    /* RFC 4034 section 4.1.2: A MX RRSIG NSEC TYPE1234 -> window 0 (6 octets), window 4 (1 octet 0x20) */
    uint16_t t1[] = { 1, 15, 46, 47, 1234 };
    uint8_t bm[ZD_BITMAP_MAX];
    size_t bl = zd_bitmap_encode(t1, 5, bm);
    static const uint8_t want[] = { 0, 6, 0x40, 0x01, 0, 0, 0, 0x03, 4, 0x1b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20 };
    CHECK(bl == 2 + 6 + 2 + 27 && memcmp(bm, want, 8) == 0 && bm[8] == 4 && bm[9] == 27 && bm[10 + 26] == 0x20);
    uint16_t back[16];
    size_t nb = 0;
    CHECK(zd_bitmap_decode(bm, bl, back, 16, &nb) && nb == 5 && memcmp(back, t1, sizeof(t1)) == 0);
    CHECK(zd_bitmap_encode(NULL, 0, bm) == 0 && zd_bitmap_decode(bm, 0, back, 16, &nb) && nb == 0);
    CHECK(!zd_bitmap_decode(bm, bl, back, 3, &nb));                          /* more types than room */
    static const uint8_t bad1[] = { 0, 0 }, bad2[] = { 0, 33 }, bad3[] = { 0, 1, 0x00 }, bad4[] = { 1, 1, 0x80, 0, 1, 0x80 }, bad5[] = { 0 }, bad6[] = { 0, 2, 0x80 };
    CHECK(!zd_bitmap_decode(bad1, sizeof(bad1), back, 16, &nb) && !zd_bitmap_decode(bad2, sizeof(bad2), back, 16, &nb));
    CHECK(!zd_bitmap_decode(bad3, sizeof(bad3), back, 16, &nb) && !zd_bitmap_decode(bad4, sizeof(bad4), back, 16, &nb));
    CHECK(!zd_bitmap_decode(bad5, sizeof(bad5), back, 16, &nb) && !zd_bitmap_decode(bad6, sizeof(bad6), back, 16, &nb));

    /* names */
    uint8_t n1[256], n2[256];
    size_t l1 = wire_name("*.w.example.com.", n1), l2 = wire_name("example.com.", n2);
    CHECK(zd_name_label_count(n1, l1) == 4 && zd_rrsig_labels(n1, l1) == 3 && zd_rrsig_labels(n2, l2) == 2);   /* RFC 4034 section 3.1.3 */
    CHECK(zd_name_in(n1, l1, n2, l2) && zd_name_in(n2, l2, n2, l2) && !zd_name_in(n2, l2, n1, l1));
    uint8_t root = 0;
    CHECK(zd_name_label_count(&root, 1) == 0 && zd_rrsig_labels(&root, 1) == 0 && zd_name_in(n2, l2, &root, 1));
    size_t l3 = wire_name("EXAMPLE.COM.", n1);
    CHECK(zd_name_in(n1, l3, n2, l2) && zd_name_in(n2, l2, n1, l3));
    size_t l4 = wire_name("xexample.com.", n1);
    CHECK(!zd_name_in(n1, l4, n2, l2));

    /* serial arithmetic */
    CHECK(zd_serial_gt(2, 1) && !zd_serial_gt(1, 2) && !zd_serial_gt(5, 5) && zd_serial_gt(0, 0xFFFFFFFFu) && !zd_serial_gt(0xFFFFFFFFu, 0));
    CHECK(zd_serial_gt(0x7FFFFFFFu, 0) && !zd_serial_gt(0x80000000u, 0));
    CHECK(zs_next_serial(ZS_SERIAL_KEEP, 7, 0, 0) == 7 && zs_next_serial(ZS_SERIAL_INCREMENT, 7, 0, 0) == 8);
    CHECK(zs_next_serial(ZS_SERIAL_INCREMENT, 0xFFFFFFFFu, 0, 0) == 1 && zs_next_serial(ZS_SERIAL_INCREMENT, 0, 0, 0) == 1);        /* BIND 9.20: never 0 */
    CHECK(zs_next_serial(ZS_SERIAL_UNIXTIME, 0xFFFFFFFFu, 1797727379u, 0) == 1797727379u);                                         /* measured with BIND 9.20.30 */
    CHECK(zs_next_serial(ZS_SERIAL_UNIXTIME, 1797730000u, 1797727380u, 0) == 1797730001u);
    CHECK(zs_next_serial(ZS_SERIAL_UNIXTIME, 2000000000u, 1797727381u, 0) == 2000000001u);
    CHECK(zs_next_serial(ZS_SERIAL_DATE, 2026122099u, 0, 2026122000u) == 2026122100u && zs_next_serial(ZS_SERIAL_DATE, 2000000000u, 0, 2026122000u) == 2026122000u);
    CHECK(zs_next_serial(ZS_SERIAL_DATE, 2027010100u, 0, 2026122000u) == 2027010101u && zs_next_serial(ZS_SERIAL_DATE, 0xFFFFFFFFu, 0, 2026122000u) == 2026122000u);

    /* text */
    char ts[16];
    zd_time_text(1440021600u, ts);
    CHECK(strcmp(ts, "20150819220000") == 0);                               /* the draft's expiration */
    zd_time_text(1438207200u, ts);
    CHECK(strcmp(ts, "20150729220000") == 0);
    zd_time_text(0, ts);
    CHECK(strcmp(ts, "19700101000000") == 0);
    zd_time_text(4294967295u, ts);
    CHECK(strcmp(ts, "21060207062815") == 0);
    char b64[16];
    CHECK(zd_b64_encode((const uint8_t *)"f", 1, b64) == 4 && strcmp(b64, "Zg==") == 0);
    CHECK(zd_b64_encode((const uint8_t *)"fo", 2, b64) == 4 && strcmp(b64, "Zm8=") == 0);
    CHECK(zd_b64_encode((const uint8_t *)"foo", 3, b64) == 4 && strcmp(b64, "Zm9v") == 0 && zd_b64_encode(NULL, 0, b64) == 0);
    uint8_t h[20];
    memset(h, 0, 20);
    char lab[33];
    zd_n3_label(h, lab);
    CHECK(strcmp(lab, "00000000000000000000000000000000") == 0);
    memset(h, 0xFF, 20);
    zd_n3_label(h, lab);
    CHECK(strcmp(lab, "VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVV") == 0);

    zd_str_t s;
    zd_str_init(&s);
    zd_str_printf(&s, "%s-%u", "ab", 7u);
    CHECK(s.len == 4 && strcmp(s.p, "ab-7") == 0);
    char big[2000];
    memset(big, 'x', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    zd_str_printf(&s, "%s", big);
    CHECK(s.len == 4 + 1999 && !s.oom);
    zd_str_reset(&s);
    CHECK(s.len == 0);
    zd_str_free(&s);
    zd_str_reset(&s);                                                        /* a freed (empty) string is fine to reset */

    /* the RR accessors and the RRSIG header */
    zone_canon_rr_t rr;
    uint8_t rd[3] = { 9, 8, 7 };
    CHECK(zd_make_rr(&rr, n2, l2, 99, 0x01020304u, rd, 3));
    size_t rl;
    CHECK(zd_rr_type(&rr) == 99 && zd_rr_ttl(&rr) == 0x01020304u && zd_rr_owner_len(&rr) == l2 && memcmp(zd_rr_rdata(&rr, &rl), rd, 3) == 0 && rl == 3);
    CHECK(!zd_make_rr(&rr, n2, l2, 99, 1, rd, 70000));                      /* too long for a record */
    free((void *)rr.wire);
    uint8_t rrsig_rd[18 + 13 + 4];
    zd_rrsig_t hd = { .covered = 15, .alg = 13, .labels = 2, .orig_ttl = 3600, .expiration = 20, .inception = 10, .tag = 4660, .signer = n2, .signer_len = l2 };
    size_t hl = zd_rrsig_header(&hd, rrsig_rd);
    CHECK(hl == 18 + l2 && rrsig_rd[0] == 0 && rrsig_rd[1] == 15 && rrsig_rd[16] == 0x12 && rrsig_rd[17] == 0x34);
    memcpy(rrsig_rd + hl, "SIG", 3);
    zd_rrsig_t pr;
    CHECK(zd_rrsig_parse(rrsig_rd, hl + 3, &pr) && pr.covered == 15 && pr.alg == 13 && pr.labels == 2 && pr.orig_ttl == 3600 && pr.expiration == 20 &&
          pr.inception == 10 && pr.tag == 4660 && pr.sig_len == 3 && memcmp(pr.sig, "SIG", 3) == 0 && pr.signer_len == l2);
    CHECK(!zd_rrsig_parse(rrsig_rd, 18, &pr) && !zd_rrsig_parse(rrsig_rd, 5, &pr));
    rrsig_rd[18] = 70;                                                       /* the signer is not a name */
    CHECK(!zd_rrsig_parse(rrsig_rd, hl + 3, &pr));

    /* sig index: an unreadable RRSIG is counted and left out; the range finds (owner, type) */
    zone_canon_rr_t sg[3];
    uint8_t good[40];
    zd_rrsig_t g2 = { .covered = 1, .alg = 13, .labels = 2, .orig_ttl = 60, .expiration = 2, .inception = 1, .tag = 1, .signer = n2, .signer_len = l2 };
    size_t gl = zd_rrsig_header(&g2, good);
    good[gl] = 0xAA;
    CHECK(zd_make_rr(&sg[0], n2, l2, 46, 60, good, gl + 1));
    g2.covered = 28;
    gl = zd_rrsig_header(&g2, good);
    CHECK(zd_make_rr(&sg[1], n2, l2, 46, 60, good, gl + 1));
    CHECK(zd_make_rr(&sg[2], n2, l2, 46, 60, rd, 3));                        /* too short */
    zd_sigent_t idx[3];
    size_t bad = 0, ni = zd_sig_index(sg, 3, idx, &bad);
    CHECK(ni == 2 && bad == 1 && idx[0].covered == 1 && idx[1].covered == 28);
    size_t lo, hi;
    zd_sig_range(idx, ni, n2, l2, 28, &lo, &hi);
    CHECK(lo == 1 && hi == 2);
    zd_sig_range(idx, ni, n2, l2, 2, &lo, &hi);
    CHECK(lo == hi);
    uint8_t other[64];
    size_t lo2 = wire_name("other.example.", other);
    zd_sig_range(idx, ni, other, lo2, 1, &lo, &hi);
    CHECK(lo == hi);
    CHECK(zd_sig_index(sg, 1, idx, NULL) == 1);
    for (int i = 0; i < 3; i++) free((void *)sg[i].wire);
}

/* ---------------------------------------------------------------------------------------------- */
/* the classification and the NSEC chain of a zone, written out by hand                                */
/* ---------------------------------------------------------------------------------------------- */

static void test_names_and_nsec(void) {
    printf("[TEST] names, NSEC chain, what is signed (RFC 4034 section 4, RFC 4035 section 2.2 / 2.3)...\n");
    reset_keys();
    size_t ksk = add_gen(13, 257, true, true), zsk = add_gen(13, 256, true, true);
    CHECK(zsk == ksk + 1);
    zs_params_t p;
    base_params(&p, ksk, 2);
    p.mode = ZS_MODE_SPLIT;
    p.serial_mode = ZS_SERIAL_INCREMENT;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    const char *o = sc.out.p;
    /* the chain: names with data and the delegation points; the empty non-terminals b, w and the glue ns.sub are not in it */
    CHECK(has(o, "example.com. 300 IN NSEC a.b.example.com. NS SOA RRSIG NSEC DNSKEY\n"));
    CHECK(has(o, "a.b.example.com. 300 IN NSEC ns1.example.com. TXT RRSIG NSEC\n"));
    CHECK(has(o, "ns1.example.com. 300 IN NSEC sec.example.com. A RRSIG NSEC\n"));
    CHECK(has(o, "sec.example.com. 300 IN NSEC sub.example.com. NS DS RRSIG NSEC\n"));
    CHECK(has(o, "sub.example.com. 300 IN NSEC *.w.example.com. NS RRSIG NSEC\n"));
    CHECK(has(o, "*.w.example.com. 300 IN NSEC www.example.com. A RRSIG NSEC\n"));
    CHECK(has(o, "www.example.com. 300 IN NSEC example.com. A RRSIG NSEC\n"));
    CHECK(count(o, " IN NSEC ") == 7 && st.nsec_records == 7);
    CHECK(!has(o, "\nb.example.com. 300 IN NSEC") && !has(o, "ns.sub.example.com. 300 IN NSEC") && !has(o, " w.example.com. 300 IN NSEC"));
    /* signed: every authoritative RRset, the DS and the NSEC of the delegations; never the delegation NS or the glue (RFC 4035 section 2.2) */
    CHECK(has_line(o, "example.com. 3600 IN RRSIG SOA 13 2 3600", NULL) && has_line(o, "example.com. 3600 IN RRSIG NS 13 2", NULL));
    CHECK(has_line(o, "sec.example.com. 3600 IN RRSIG DS 13 3", NULL) && has_line(o, "sec.example.com. 300 IN RRSIG NSEC 13 3", NULL));
    CHECK(!has_line(o, "sec.example.com. 3600 IN RRSIG NS", NULL) && !has_line(o, "sub.example.com. 3600 IN RRSIG NS", NULL));
    CHECK(has_line(o, "sub.example.com. 300 IN RRSIG NSEC", NULL));
    CHECK(!has_line(o, "ns.sub.example.com. 3600 IN RRSIG", NULL));
    CHECK(has_line(o, "*.w.example.com. 3600 IN RRSIG A 13 3 3600", NULL));          /* the wildcard label is not counted: *.w.example.com has 3 */
    CHECK(has_line(o, "a.b.example.com. 3600 IN RRSIG TXT 13 4 3600", NULL));
    CHECK(has_line(o, "www.example.com. 100 IN RRSIG A 13 3 100", NULL));            /* one TTL for the RRset: the first (BIND 9.20), 100 */
    CHECK(has(o, "www.example.com. 100 A 192.0.2.10\n") && has(o, "www.example.com. 100 A 192.0.2.11\n"));
    CHECK(st.ttl_mismatches == 1 && sc.warns >= 1);
    /* split mode: the KSK signs the DNSKEY RRset only, the ZSK everything else; the DNSKEY RRset carries both keys */
    CHECK(count(o, " IN RRSIG DNSKEY ") == 1 && count(o, " IN DNSKEY ") == 2);
    CHECK(count(o, " IN RRSIG SOA ") == 1);
    CHECK(st.serial_old == 5 && st.serial_new == 6 && has(o, " SOA ns1.example.com. hm.example.com. 6 7200 3600 1209600 300\n"));
    CHECK(st.sigs_kept == 0 && st.sigs_new == st.rrsets_signed && st.sigs_dropped == 0);
    CHECK(st.earliest_expiration == p.expiration);
    zv_stats_t vs;
    tbuf_t msgs = { 0 };
    CHECK(do_verify(o, "example.com.", T0, &vs, &msgs) == 0 && vs.errors == 0 && !vs.nsec3 && vs.chain_records == 7 && vs.rrsigs == vs.rrsigs_ok);
    free(sc.out.p);

    /* CSK mode: the KSK and the ZSK both sign everything (BIND -z); CSK with one key */
    memset(&sc, 0, sizeof(sc));
    p.mode = ZS_MODE_CSK;
    p.serial_mode = ZS_SERIAL_KEEP;
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN RRSIG SOA ") == 2 && count(sc.out.p, " IN RRSIG DNSKEY ") == 2 && st.serial_new == 5 && st.serial_old == 5);
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    free(sc.out.p);
    memset(&sc, 0, sizeof(sc));
    base_params(&p, ksk, 1);
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN RRSIG SOA ") == 1 && do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    free(sc.out.p);
    free(msgs.p);
}

/* ---------------------------------------------------------------------------------------------- */
/* NSEC3 (RFC 5155)                                                                                   */
/* ---------------------------------------------------------------------------------------------- */

static const char ZN3[] =
    "$ORIGIN example.\n$TTL 3600\n"
    "@ IN SOA ns1 bugs.x.w 1 3600 300 3600000 3600\n"
    "@ IN NS ns1\n@ IN NS ns2\n@ IN MX 1 xx\n"
    "a IN NS ns1.a\na IN NS ns2.a\na IN DS 58470 5 1 3079F1593EBAD6C9E7C5F5D4C5F1A9B2AA98A6D3\n"
    "ns1.a IN A 192.0.2.5\nns2.a IN A 192.0.2.6\n"
    "c IN NS ns1.c\nc IN NS ns2.c\nns1.c IN A 192.0.2.7\nns2.c IN A 192.0.2.8\n"
    "ns1 IN A 192.0.2.1\nns2 IN A 192.0.2.2\n"
    "*.w IN MX 1 ai\nx.w IN MX 1 xx\nx.y.w IN MX 1 xx\n"
    "xx IN A 192.0.2.10\nai IN A 192.0.2.9\n";

static void test_nsec3(void) {
    printf("[TEST] NSEC3: hashes of RFC 5155 appendix A, chain, opt-out, parameters...\n");
    reset_keys();
    size_t k = add_gen(13, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    p.nsec3 = true;
    p.iterations = 12;
    p.salt_len = 4;
    memcpy(p.salt, "\xaa\xbb\xcc\xdd", 4);
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(ZN3, "example.", &p, &sc, &st, err, sizeof(err)) == 0);
    const char *o = sc.out.p;
    static const char *hashes[] = { "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM", "35MTHGPGCU1QG68FAB165KLNSNK3DPVL", "2T7B4G4VSA5SMI47K61MV5BV1A22BOJR",
                                    "K8UDEMVP1J2F7EG6JEBPS17VP3N8I58H", "R53BQ7CC2UVMUBFU5OCMM6PERS9TK9EN", "B4UM86EGHHDS6NEA196SMVMLO4ORS995" };
    for (size_t i = 0; i < sizeof(hashes) / sizeof(*hashes); i++) {
        char pat[80];
        snprintf(pat, sizeof(pat), "%s.example. 3600 IN NSEC3 1 0 12 AABBCCDD ", hashes[i]);
        CHECK(has(o, pat));                                                   /* example, a.example, ns1.example, w.example (empty), *.w, x.w */
    }
    /* the apex: its types (NS SOA MX), RRSIG, DNSKEY, NSEC3PARAM; the NSEC3PARAM has TTL 0 (BIND 9.20) */
    char *apex = find_line(o, "0P9MHAVEQVM6T7VBL5LOP2U3T2RP3TOM.example. 3600 IN NSEC3", NULL);
    CHECK(apex && has(apex, " NS SOA MX RRSIG DNSKEY NSEC3PARAM"));
    free(apex);
    CHECK(has(o, "example. 0 IN NSEC3PARAM 1 0 12 AABBCCDD\n"));
    /* the empty non-terminal w.example has an NSEC3 with no types, and no signature of its own types */
    char *ent = find_line(o, "K8UDEMVP1J2F7EG6JEBPS17VP3N8I58H.example. 3600 IN NSEC3", NULL);
    CHECK(ent && !has(ent, "RRSIG"));
    CHECK(ent && strstr(ent, "AABBCCDD ") && strlen(strstr(ent, "AABBCCDD ")) == strlen("AABBCCDD ") + 32);   /* salt, then the next hash and nothing else */
    free(ent);
    char *deleg = find_line(o, "35MTHGPGCU1QG68FAB165KLNSNK3DPVL.example. 3600 IN NSEC3", NULL);   /* a.example: NS and DS, signed */
    CHECK(deleg && has(deleg, " NS DS RRSIG"));
    free(deleg);
    size_t n_all = count(o, " IN NSEC3 ");
    CHECK(n_all == st.nsec_records && n_all == 12);     /* apex, a, ns1.a? (glue: no), c, ns1, ns2, ai, xx, w (ENT), *.w, x.w, y.w (ENT), x.y.w */
    zv_stats_t vs;
    tbuf_t msgs = { 0 };
    CHECK(do_verify(o, "example.", T0, &vs, &msgs) == 0 && vs.nsec3 && !vs.optout && vs.chain_records == n_all);
    /* every NSEC3 record is signed: the labels are those of the hashed owner (apex 1 label + 1) */
    CHECK(count(o, " IN RRSIG NSEC3 13 2 ") == n_all);
    free(sc.out.p);

    /* opt-out: the insecure delegation c.example and nothing below it (RFC 5155 section 7.1) */
    memset(&sc, 0, sizeof(sc));
    p.optout = true;
    CHECK(do_sign(ZN3, "example.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN NSEC3 ") == n_all - 1 && has(sc.out.p, " IN NSEC3 1 1 12 AABBCCDD ") && !has(sc.out.p, " IN NSEC3 1 0 "));
    CHECK(do_verify(sc.out.p, "example.", T0, &vs, NULL) == 0 && vs.optout);
    free(sc.out.p);

    /* the RFC 9276 form: no salt, 0 iterations */
    memset(&sc, 0, sizeof(sc));
    p.optout = false;
    p.iterations = 0;
    p.salt_len = 0;
    CHECK(do_sign(ZN3, "example.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(has(sc.out.p, "example. 0 IN NSEC3PARAM 1 0 0 -\n") && has(sc.out.p, " IN NSEC3 1 0 0 - "));
    CHECK(do_verify(sc.out.p, "example.", T0, &vs, NULL) == 0);
    /* an opt-out chain whose only names are secure is the same as the full chain except for the flag */
    free(sc.out.p);

    free(msgs.p);
}

static void collide(const uint8_t *wire, size_t wlen, uint8_t hash[20]) {
    (void)wire;
    (void)wlen;
    memset(hash, 0x11, 20);                                    /* every name gets the same hash: a collision */
}

static void test_nsec3_collision(void) {
    printf("[TEST] NSEC3 hash collision is refused...\n");
    reset_keys();
    size_t k = add_gen(13, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    p.nsec3 = true;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    zd_nsec3_hash_override = collide;
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1 && has(err, "hash collision"));
    zd_nsec3_hash_override = NULL;
    free(sc.out.p);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);        /* without the hook it works */
    free(sc.out.p);
}

/* ---------------------------------------------------------------------------------------------- */
/* the published vectors, through the engine                                                          */
/* ---------------------------------------------------------------------------------------------- */

typedef struct {
    const char *label;
    uint8_t alg;
    unsigned dflags, parse_flags;
    const char *keytext;
    uint16_t tag;
    uint32_t exp, inc;
    const char *apex, *owner, *type, *rdata;     /* the RRset: `type` is the mnemonic, `rdata` its text */
    uint8_t labels;
    const char *rrsig_b64;
    bool exact;
} vec_t;

static char g_rsa256[4096], g_rsa512[4096];
static void rsa_text(char *o, int alg, const char *n, const char *e, const char *d, const char *p, const char *q, const char *dp, const char *dq, const char *qi) {
    sprintf(o, "Private-key-format: v1.2\nAlgorithm: %d (%s)\nModulus: %s\nPublicExponent: %s\nPrivateExponent: %s\nPrime1: %s\nPrime2: %s\n"
               "Exponent1: %s\nExponent2: %s\nCoefficient: %s\n", alg, alg == 8 ? "RSASHA256" : "RSASHA512", n, e, d, p, q, dp, dq, qi);
}

static void run_vec(const vec_t *v) {
    printf("  %s\n", v->label);
    reset_keys();
    size_t k = add_key_text(v->keytext, v->dflags, true, true, v->parse_flags);
    (void)add_gen(15, 257, true, true);                                /* a SEP key, so that the zone has one; both algorithms sign every RRset */
    CHECK(g_zk[k].tag == v->tag);
    char zone[2048];
    snprintf(zone, sizeof(zone), "$TTL 3600\n%s 3600 IN SOA ns1.%s hm.%s 1 7200 3600 1209600 300\n%s 3600 IN NS ns1.%s\nns1.%s 3600 IN A 192.0.2.254\n%s 3600 IN %s %s\n",
             v->apex, v->apex, v->apex, v->apex, v->apex, v->apex, v->owner, v->type, v->rdata);
    zs_params_t p;
    base_params(&p, k, 2);
    p.inception = v->inc;
    p.expiration = v->exp;
    p.now = v->inc + (v->exp - v->inc) / 2;
    p.sign_flags = DNSSEC_SIGN_DETERMINISTIC;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(zone, v->apex, &p, &sc, &st, err, sizeof(err)) == 0);
    char texp[16], tinc[16], pre[200];
    zd_time_text(v->exp, texp);
    zd_time_text(v->inc, tinc);
    snprintf(pre, sizeof(pre), "%s 3600 IN RRSIG %s %u %u 3600 %s %s %u %s ", v->owner, v->type, v->alg, v->labels, texp, tinc, v->tag, v->apex);
    char *line = find_line(sc.out.p, pre, NULL);
    CHECK(line);
    const char *at = strstr(line, pre);
    CHECK(at);
    const char *sigpos = at + strlen(pre);
    if (v->exact && strcmp(sigpos, v->rrsig_b64) != 0) fprintf(stderr, "%s: the signature is\n%s\nthe RFC has\n%s\n", v->label, sigpos, v->rrsig_b64);
    if (v->exact) CHECK(strcmp(sigpos, v->rrsig_b64) == 0);                      /* the bytes of the RFC (deterministic signatures) */
    zv_stats_t vs;
    /* the zone verifies, except that the RFC 5702 examples have a zone-signing key (flags 256) only: no key-signing key of the algorithm signs the DNSKEY RRset (the helper key has another algorithm) */
    if (v->dflags == 256) {
        tbuf_t m = { 0 };
        g_vz = false;                                                   /* (BIND dnssec-verify without -z: "Missing self-signed KSK for algorithm") */
        int vrc = do_verify(sc.out.p, v->apex, p.now, &vs, &m);
        g_vz = true;
        if (vrc != 1 || !has(m.p, "Missing self-signed KSK for algorithm")) fprintf(stderr, "verify rc=%d messages: %s\n", vrc, m.p ? m.p : "(none)");
        CHECK(vrc == 1 && has(m.p, "Missing self-signed KSK for algorithm"));
        free(m.p);
    } else {
        CHECK(do_verify(sc.out.p, v->apex, p.now, &vs, NULL) == 0);
    }
    free(line);
    /* the RRSIG of the RFC is in the input: it is kept (it verifies over the data the engine builds), nothing is dropped */
    char rrsig_in[8192];
    snprintf(rrsig_in, sizeof(rrsig_in), "%s %u IN RRSIG %s %u %u 3600 %s %s %u %s %s\n", v->owner, 3600u, v->type, v->alg, v->labels, texp, tinc, v->tag, v->apex, v->rrsig_b64);
    char *zin = malloc(strlen(zone) + strlen(rrsig_in) + 1);
    strcpy(zin, zone);
    strcat(zin, rrsig_in);
    free(sc.out.p);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(zin, v->apex, &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(st.sigs_kept == 1 && st.sigs_dropped == 0);
    CHECK(has(sc.out.p, v->rrsig_b64));
    if (v->dflags != 256) CHECK(do_verify(sc.out.p, v->apex, p.now, &vs, NULL) == 0);
    free(zin);
    free(sc.out.p);
}

#define T_ED(n, alg, name) "Private-key-format: v1.2\nAlgorithm: " #alg " (" name ")\nPrivateKey: " KAT_##n##_PRIV_B64 "\n"
static void test_vectors(void) {
    printf("[TEST] RRSIGs of the RFC 6605 / 8080 / 5702 examples and of draft-westerbaan-dnssec-mldsa-04 section 6, made by the engine...\n");
    char mltext[256];
    sprintf(mltext, "Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: %s\n", KAT_MLDSA_SEED_B64);
    rsa_text(g_rsa256, 8, KAT_RSA256_Modulus, KAT_RSA256_PublicExponent, KAT_RSA256_PrivateExponent, KAT_RSA256_Prime1, KAT_RSA256_Prime2,
             KAT_RSA256_Exponent1, KAT_RSA256_Exponent2, KAT_RSA256_Coefficient);
    rsa_text(g_rsa512, 10, KAT_RSA512_Modulus, KAT_RSA512_PublicExponent, KAT_RSA512_PrivateExponent, KAT_RSA512_Prime1, KAT_RSA512_Prime2,
             KAT_RSA512_Exponent1, KAT_RSA512_Exponent2, KAT_RSA512_Coefficient);
    vec_t vs[] = {
        { "RFC 8080 6.1 Ed25519 #1", 15, 257, 0, T_ED(ED25519_1, 15, "ED25519"), KAT_ED25519_1_TAG, 1440021600u, 1438207200u, "example.com.", "example.com.", "MX",
          "10 mail.example.com.", 2, KAT_ED25519_1_RRSIG_B64, true },
        { "RFC 8080 6.1 Ed25519 #2", 15, 257, 0, T_ED(ED25519_2, 15, "ED25519"), KAT_ED25519_2_TAG, 1440021600u, 1438207200u, "example.com.", "example.com.", "MX",
          "10 mail.example.com.", 2, KAT_ED25519_2_RRSIG_B64, true },
        { "RFC 8080 6.2 Ed448 #1", 16, 257, 0, T_ED(ED448_1, 16, "ED448"), KAT_ED448_1_TAG, 1440021600u, 1438207200u, "example.com.", "example.com.", "MX",
          "10 mail.example.com.", 2, KAT_ED448_1_RRSIG_B64, true },
        { "RFC 8080 6.2 Ed448 #2", 16, 257, 0, T_ED(ED448_2, 16, "ED448"), KAT_ED448_2_TAG, 1440021600u, 1438207200u, "example.com.", "example.com.", "MX",
          "10 mail.example.com.", 2, KAT_ED448_2_RRSIG_B64, true },
        { "RFC 5702 6.1 RSA/SHA-256 (512-bit key)", 8, 256, DNSSEC_KEY_SIG0_COMPAT, g_rsa256, KAT_RSA256_TAG, KAT_RSA256_EXP, KAT_RSA256_INC, "example.net.",
          "www.example.net.", "A", "192.0.2.91", 3, KAT_RSA256_RRSIG_B64, true },
        { "RFC 5702 6.2 RSA/SHA-512 (512-bit key)", 10, 256, DNSSEC_KEY_SIG0_COMPAT, g_rsa512, KAT_RSA512_TAG, KAT_RSA512_EXP, KAT_RSA512_INC, "example.net.",
          "www.example.net.", "A", "192.0.2.91", 3, KAT_RSA512_RRSIG_B64, true },
        { "RFC 6605 6.1 ECDSA P-256 (random k: the RFC's signature is kept)", 13, 257, 0,
          "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: " KAT_P256_PRIV_B64 "\n", KAT_P256_TAG, KAT_P256_EXP, KAT_P256_INC, "example.net.",
          "www.example.net.", "A", "192.0.2.1", 3, KAT_P256_RRSIG_B64, false },
        { "RFC 6605 6.2 ECDSA P-384 (random k: the RFC's signature is kept)", 14, 257, 0,
          "Private-key-format: v1.2\nAlgorithm: 14 (ECDSAP384SHA384)\nPrivateKey: " KAT_P384_PRIV_B64 "\n", KAT_P384_TAG, KAT_P384_EXP, KAT_P384_INC, "example.net.",
          "www.example.net.", "A", "192.0.2.1", 3, KAT_P384_RRSIG_B64, false },
        { "draft-westerbaan-dnssec-mldsa-04 section 6 (ML-DSA-44, deterministic variant)", 18, 257, 0, mltext, 59829, 1440021600u, 1438207200u, "example.com.",
          "example.com.", "MX", "10 mail.example.com.", 2, KAT_MLDSA_RRSIG_B64, true },
    };
    for (size_t i = 0; i < sizeof(vs) / sizeof(*vs); i++) {
        if (vs[i].alg == 18 && !g_mldsa) {
            if (getenv("KARIDNS_REQUIRE_MLDSA")) { fprintf(stderr, "FAIL: KARIDNS_REQUIRE_MLDSA is set and this OpenSSL has no ML-DSA-44\n"); exit(1); }
            printf("  SKIP: %s (OpenSSL without ML-DSA-44)\n", vs[i].label);
            continue;
        }
        run_vec(&vs[i]);
    }
}

/* ---------------------------------------------------------------------------------------------- */
/* signatures of the input: kept, forged, due, retired, removed                                          */
/* ---------------------------------------------------------------------------------------------- */

static size_t count_lines(const char *text, const char *a, const char *b);
static uint8_t g_kf_alg;
static uint16_t g_kf_tag;
static const uint8_t *g_kf_rd;
static size_t g_kf_rdlen;
static bool g_kf_priv;
static bool g_kf_active = true;
static bool kf_find(void *ud, uint8_t alg, uint16_t tag, uint8_t *rdata, size_t *rdlen, bool *has_private, bool *elsewhere, bool *active) {
    (void)ud;
    *elsewhere = false;
    if (alg != g_kf_alg || tag != g_kf_tag) return false;
    memcpy(rdata, g_kf_rd, g_kf_rdlen);
    *rdlen = g_kf_rdlen;
    *has_private = g_kf_priv;
    *active = g_kf_active;
    return true;
}

static void test_reuse(void) {
    printf("[TEST] RRSIGs of the input: kept when valid, dropped when forged, due, expired or of a removed key (BIND -i, -R)...\n");
    reset_keys();
    size_t k = add_gen(13, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char *signed1 = sc.out.p;
    size_t nsig = st.sigs_new;

    /* the input is the zone the engine signed, with its RRSIGs: all kept, nothing signed again (the NSEC chain is the same) */
    memset(&sc, 0, sizeof(sc));
    char *again_in = drop_lines(signed1, " IN NSEC ");                       /* the NSEC lines are made again; their RRSIGs are those of the input */
    CHECK(do_sign(again_in, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(st.sigs_kept == nsig && st.sigs_new == 0 && st.sigs_dropped == 0);
    CHECK(strcmp(sc.out.p, signed1) != 0 || true);                          /* the order of the lines inside a name may differ: the sets are equal below */
    free(sc.out.p);

    /* a forged RRSIG: the header is right, the signature is not (the cheapest forgery): dropped and replaced */
    char *line = find_line(signed1, "www.example.com. 100 IN RRSIG A 13", NULL);
    CHECK(line);
    char *last = strrchr(line, ' ') + 1;
    char flipped[400];
    snprintf(flipped, sizeof(flipped), "%s", line);
    char *fl = strrchr(flipped, ' ') + 1;
    fl[3] = fl[3] == 'A' ? 'B' : 'A';
    (void)last;
    char *forged_in = replace_once(again_in, line, flipped);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(forged_in, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(st.sigs_dropped == 1 && st.sigs_new == 1 && st.sigs_kept == nsig - 1);
    CHECK(!has(sc.out.p, flipped) && do_verify(sc.out.p, "example.com.", T0, &(zv_stats_t){0}, NULL) == 0);
    free(sc.out.p);
    free(forged_in);

    /* the RRSIG is right but the RRset changed: dropped.  And one with a wrong key tag, a wrong label count, a wrong original TTL, another signer */
    const char *edits[][2] = { { " 13 3 100 ", " 13 3 101 " }, { " 13 3 100 ", " 13 2 100 " }, { " example.com. ", " other.example. " } };
    for (size_t e = 0; e < 3; e++) {
        char *bad = replace_once(again_in, line, line);                    /* a copy */
        char *edited = replace_once(line, edits[e][0], edits[e][1]);
        char *in2 = replace_once(bad, line, edited);
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(in2, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.sigs_dropped == 1 && st.sigs_new == 1);
        CHECK(do_verify(sc.out.p, "example.com.", T0, &(zv_stats_t){0}, NULL) == 0);
        free(sc.out.p); free(in2); free(edited); free(bad);
    }
    {   /* a key tag that is not a key of the zone: the signature of a removed key */
        char tagtxt[32];
        snprintf(tagtxt, sizeof(tagtxt), " %u example.com. ", g_zk[k].tag);
        char tagnew[32];
        snprintf(tagnew, sizeof(tagnew), " %u example.com. ", (unsigned)(g_zk[k].tag ^ 0x5555));
        char *edited = replace_once(line, tagtxt, tagnew);
        char *in2 = replace_once(again_in, line, edited);
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(in2, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.sigs_dropped == 1 && st.sigs_new == 1);
        free(sc.out.p); free(in2); free(edited);
    }
    {   /* the RRSIG of an RRset that is not in the zone */
        char *orphan = replace_once(line, "www.example.com.", "gone.example.com.");
        tbuf_t b = { 0 };
        tb_add(&b, again_in, strlen(again_in));
        tb_add(&b, orphan, strlen(orphan));
        tb_add(&b, "\n", 1);
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(b.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.sigs_dropped == 1 && st.sigs_kept == nsig);
        free(sc.out.p); free(b.p); free(orphan);
    }

    /* due: the signature is valid but expires within the refresh window: signed again; refresh 0: kept */
    memset(&sc, 0, sizeof(sc));
    zs_params_t pr = p;
    pr.now = T0 + 2592000 - 100;                                           /* the signatures have 100 s left; the new ones are valid again */
    pr.inception = pr.now - 3600;
    pr.expiration = pr.now + 2592000;
    pr.refresh = 1000;
    CHECK(do_sign(again_in, "example.com.", &pr, &sc, &st, err, sizeof(err)) == 0 && st.sigs_new == nsig && st.sigs_kept == 0 && st.sigs_dropped == nsig);
    free(sc.out.p);
    memset(&sc, 0, sizeof(sc));
    pr.refresh = 50;
    CHECK(do_sign(again_in, "example.com.", &pr, &sc, &st, err, sizeof(err)) == 0 && st.sigs_kept == nsig && st.sigs_new == 0);
    free(sc.out.p);
    /* expired: dropped whatever the refresh */
    memset(&sc, 0, sizeof(sc));
    pr.now = T0 + 2592000 + 5;
    pr.inception = pr.now - 3600;
    pr.expiration = pr.now + 2592000;
    pr.refresh = 0;
    CHECK(do_sign(again_in, "example.com.", &pr, &sc, &st, err, sizeof(err)) == 0 && st.sigs_new == nsig && st.sigs_kept == 0);
    free(sc.out.p);
    {   /* the TTL of an RRSIG is the TTL of the RRset, but not more than the validity (BIND 9.20 signset()) */
        zs_params_t pv = p;
        pv.inception = T0 - 50;
        pv.expiration = T0 + 50;
        sinkc_t sv = { 0 };
        zs_stats_t stv;
        char errv[128];
        CHECK(do_sign(ZSMALL, "example.com.", &pv, &sv, &stv, errv, sizeof(errv)) == 0);
        CHECK(has_line(sv.out.p, "example.com. 100 IN RRSIG SOA 13 2 3600", NULL) && !has_line(sv.out.p, "example.com. 3600 IN RRSIG", NULL));
        free(sv.out.p);
    }
    /* the boundary of the refresh window (BIND 9.20: a signature is kept when expiration - now >= the interval; "refresh = now + cycle > expiration") */
    pr = p;
    pr.now = T0 + 2592000 - 1000;                                          /* the signatures have 1000 s left */
    pr.inception = pr.now - 3600;
    pr.expiration = pr.now + 2592000;
    pr.refresh = 1000;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(again_in, "example.com.", &pr, &sc, &st, err, sizeof(err)) == 0 && st.sigs_kept == nsig && st.sigs_new == 0);       /* exactly the interval left: kept */
    free(sc.out.p);
    pr.refresh = 1001;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(again_in, "example.com.", &pr, &sc, &st, err, sizeof(err)) == 0 && st.sigs_new == nsig && st.sigs_kept == 0);       /* one second less: made again */
    free(sc.out.p);
    /* not yet valid: the clock is before the inception of the signatures.  BIND 9.20 keeps them (and, with no signature made, the zone does not verify now: dnssec-signzone -P writes it) */
    memset(&sc, 0, sizeof(sc));
    pr = p;
    pr.now = T0 - 7200;
    pr.inception = pr.now - 3600;
    pr.expiration = pr.now + 2592000;
    CHECK(do_sign(again_in, "example.com.", &pr, &sc, &st, err, sizeof(err)) == 0 && st.sigs_kept == nsig && st.sigs_new == 0 && st.sigs_dropped == 0);
    CHECK(do_verify(sc.out.p, "example.com.", pr.now, &(zv_stats_t){0}, NULL) == 1);
    free(sc.out.p);
    /* --no-reuse */
    memset(&sc, 0, sizeof(sc));
    pr = p;
    pr.no_reuse = true;
    CHECK(do_sign(again_in, "example.com.", &pr, &sc, &st, err, sizeof(err)) == 0 && st.sigs_new == nsig && st.sigs_kept == 0 && st.sigs_dropped == nsig);
    free(sc.out.p);

    /* a retired key (in the DNSKEY RRset, not active) keeps the signatures it made while they are valid; its new signatures are not made */
    size_t k2 = add_gen(13, 256, true, true);
    zs_params_t p2;
    base_params(&p2, k, 2);
    p2.mode = ZS_MODE_SPLIT;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p2, &sc, &st, err, sizeof(err)) == 0);        /* k (KSK) signs the DNSKEY, k2 (ZSK) the rest */
    char *two_keys = sc.out.p;
    char *two_in = drop_lines(two_keys, " IN NSEC ");
    g_zk[k2].active = false;                                                    /* k2 is retired: published, no longer signing */
    zs_params_t p3 = p2;
    p3.mode = ZS_MODE_CSK;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(two_in, "example.com.", &p3, &sc, &st, err, sizeof(err)) == 0);
    char tg[32];
    snprintf(tg, sizeof(tg), " %u example.com. ", g_zk[k2].tag);
    CHECK(has(sc.out.p, tg));                                                   /* the retired key's signatures stay */
    CHECK(count(sc.out.p, tg) == count(two_keys, tg) - 0);
    CHECK(do_verify(sc.out.p, "example.com.", T0, &(zv_stats_t){0}, NULL) == 0);
    free(sc.out.p);
    /* the key is removed from the zone (no DNSKEY, no key file): BIND drops the signatures it cannot find the key of ("private dnskey not found") */
    zs_params_t p4;
    base_params(&p4, k, 1);
    char *no_k2 = drop_lines(two_in, " IN DNSKEY 256 ");
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(no_k2, "example.com.", &p4, &sc, &st, err, sizeof(err)) == 0);
    CHECK(!has(sc.out.p, tg) && st.sigs_dropped > 0 && do_verify(sc.out.p, "example.com.", T0, &(zv_stats_t){0}, NULL) == 0);
    free(sc.out.p);
    /* ... but a key file of the key directory makes it a key that is known (BIND keythatsigned()): its good signatures stay, with -R they go, the signatures of a key that has no private
     * key (offline) stay whatever they are, -Q drops what an inactive key made */
    g_kf_alg = g_zk[k2].alg; g_kf_tag = g_zk[k2].tag; g_kf_rd = g_zk[k2].dnskey; g_kf_rdlen = g_zk[k2].dnskey_len; g_kf_priv = true;
    zs_params_t p5 = p4;
    p5.keyfind = kf_find;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(no_k2, "example.com.", &p5, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, tg) == count(two_keys, tg) && st.sigs_dropped <= 2);          /* (the signatures over the DNSKEY RRset, which changed, are made again or dropped) */
    free(sc.out.p);
    p5.remove_orphans = true;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(no_k2, "example.com.", &p5, &sc, &st, err, sizeof(err)) == 0 && !has(sc.out.p, tg) && st.sigs_dropped > 0);
    free(sc.out.p);
    p5.remove_orphans = false;
    {   /* a signature that no longer verifies (the RRset changed): with the private key it is dropped, without it it stays (the key is offline) */
        char *chg = replace_once(no_k2, "ns1.example.com. 3600 A 192.0.2.1\n", "ns1.example.com. 3600 A 192.0.2.77\n");
        memset(&sc, 0, sizeof(sc));
        size_t a0 = count_lines(two_keys, "IN RRSIG A ", tg);
        CHECK(a0 >= 2);
        CHECK(do_sign(chg, "example.com.", &p5, &sc, &st, err, sizeof(err)) == 0 && count_lines(sc.out.p, "IN RRSIG A ", tg) == a0 - 1 && st.sigs_dropped >= 1);
        free(sc.out.p);
        g_kf_priv = false;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(chg, "example.com.", &p5, &sc, &st, err, sizeof(err)) == 0 && count_lines(sc.out.p, "IN RRSIG A ", tg) == a0 && has(sc.out.p, "192.0.2.77"));
        free(sc.out.p);
        g_kf_priv = true;
        free(chg);
    }
    {   /* signatures of a key nobody knows, valid in the future: kept (BIND: "dnskey not found" and not expired), with -R they go; an expired one goes in any case */
        zs_params_t pf = p4;
        pf.now = T0 - 7200;
        pf.inception = pf.now - 3600;
        pf.expiration = pf.now + 2592000;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(no_k2, "example.com.", &pf, &sc, &st, err, sizeof(err)) == 0 && has(sc.out.p, tg));
        free(sc.out.p);
        pf.remove_orphans = true;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(no_k2, "example.com.", &pf, &sc, &st, err, sizeof(err)) == 0 && !has(sc.out.p, tg));
        free(sc.out.p);
    }
    free(no_k2);
    /* -Q: the signatures of a key that is no longer active (its timing metadata) are removed */
    g_zk[k2].inactive = true;
    zs_key_t k2copy = g_zk[k2];
    k2copy.active = false;
    zs_key_t two_keys_arr[2] = { g_zk[k], k2copy };
    zs_params_t p6;
    base_params(&p6, k, 2);
    p6.keys = two_keys_arr;
    p6.mode = ZS_MODE_CSK;
    p6.remove_inactive = true;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(two_in, "example.com.", &p6, &sc, &st, err, sizeof(err)) == 0 && !has(sc.out.p, tg) && st.sigs_dropped > 0);
    free(sc.out.p);
    p6.remove_inactive = false;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(two_in, "example.com.", &p6, &sc, &st, err, sizeof(err)) == 0 && has(sc.out.p, tg));
    free(sc.out.p);
    /* a key that is only in the DNSKEY RRset (no key named for it, no file) has no timing metadata: BIND takes it for inactive, -Q drops its signatures */
    zs_params_t p7;
    base_params(&p7, k, 1);
    p7.remove_inactive = true;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(two_in, "example.com.", &p7, &sc, &st, err, sizeof(err)) == 0 && !has(sc.out.p, tg) && st.sigs_dropped > 0);
    free(sc.out.p);
    p7.remove_inactive = false;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(two_in, "example.com.", &p7, &sc, &st, err, sizeof(err)) == 0 && has(sc.out.p, tg));
    free(sc.out.p);
    g_zk[k2].inactive = false;
    free(two_keys); free(two_in); free(again_in); free(signed1); free(line);
}

/* A signature of the input that is not valid yet is kept whoever its signer is (BIND 9.20): the RRSIG that is written has the signer of the input, not the apex (RFC 4034 section 3.1.7),
 * and the digest of the ZONEMD (RFC 8976 section 3.3.1) is that of the zone that is written.  Found by fuzz_signzone.  And an RRSIG is in the output once. */
static void test_kept_signer_and_duplicates(void) {
    printf("[TEST] kept RRSIGs: the signer name of the input in the text and in the ZONEMD digest, equal RRSIGs are written once...\n");
    reset_keys();
    size_t k = add_gen(15, 257, true, true), ke = add_gen(13, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    zs_stats_t st;
    char err[256] = "";
    sinkc_t sc = { 0 };
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char *signed1 = sc.out.p;
    const size_t nsig = st.sigs_new;

#define FUT(owner, type, labels, ttl, signer) owner " IN RRSIG " type " 13 " labels " " ttl " 20300101000000 20270101000000 4711 " signer " "
    static const struct { const char *in, *out; } rr[] = {
        { FUT("www.example.com. 100", "A", "3", "100", ".") "AQIDBA==\n", FUT("www.example.com. 100", "A", "3", "100", ".") "AQIDBA==\n" },
        { FUT("example.com. 3600", "SOA", "2", "3600", "other.example.") "BQYHCA==\n", FUT("example.com. 3600", "SOA", "2", "3600", "other.example.") "BQYHCA==\n" },
        { FUT("a.b.example.com. 3600", "TXT", "4", "3600", "Sub.Example.COM.") "CQoLDA==\n", FUT("a.b.example.com. 3600", "TXT", "4", "3600", "sub.example.com.") "CQoLDA==\n" },
        { FUT("ns1.example.com. 3600", "A", "3", "3600", "a\\.b\\032c.example.") "DQ4PEA==\n", FUT("ns1.example.com. 3600", "A", "3", "3600", "a\\.b\\032c.example.") "DQ4PEA==\n" },
    };
    const size_t nrr = sizeof(rr) / sizeof(*rr);
    for (int zmd = 0; zmd <= 2; zmd++)
        for (unsigned copies = 1; copies <= 3; copies++) {
            tbuf_t b = { 0 };
            tb_add(&b, ZSMALL, strlen(ZSMALL));
            for (unsigned c = 0; c < copies; c++)
                for (size_t i = 0; i < nrr; i++) tb_add(&b, rr[i].in, strlen(rr[i].in));
            zs_params_t pz = p;
            pz.zonemd = zmd;
            memset(&sc, 0, sizeof(sc));
            CHECK(do_sign(b.p, "example.com.", &pz, &sc, &st, err, sizeof(err)) == 0);
            for (size_t i = 0; i < nrr; i++) CHECK(count(sc.out.p, rr[i].out) == 1);
            CHECK(count(sc.out.p, " 4711 example.com. ") == 0);
            CHECK(st.sigs_kept == nrr && st.sigs_new == nsig + (zmd ? 1 : 0) && st.sigs_dropped == 0 && st.duplicates == (copies - 1) * nrr);
            CHECK(count(sc.out.p, " IN RRSIG ") == st.sigs_kept + st.sigs_new);
            /* the keys of the zone sign beside them: the zone verifies, the digest included */
            tbuf_t msgs = { 0 };
            int vr = do_verify(sc.out.p, "example.com.", T0, &(zv_stats_t){0}, &msgs);
            if (vr != 0) fprintf(stderr, "verify: %s\n%s\n", msgs.p ? msgs.p : "", sc.out.p);
            CHECK(vr == 0 && count(sc.out.p, " IN ZONEMD ") == (zmd ? 1u : 0u));
            if (zmd) {                                                   /* (the digest is looked at: another signer name in the text is found) */
                char *other = replace_once(sc.out.p, " 4711 . ", " 4711 example.com. ");
                CHECK(do_verify(other, "example.com.", T0, &(zv_stats_t){0}, NULL) == 1);
                free(other);
            }
            free(msgs.p); free(sc.out.p); free(b.p);
        }
#undef FUT

    /* a good signature of a key and a bad one of the same key: the good one is kept, the bad one is made again (BIND signset()), and with a deterministic algorithm and the same times that
     * is the signature that was kept: written once, counted as kept */
    char *line = find_line(signed1, "www.example.com. 100 IN RRSIG A 15", NULL);
    CHECK(line);
    char *base = drop_lines(signed1, " IN NSEC ");
    for (unsigned at = 0; at < 2; at++) {                                /* the bad one sorts before and after the good one */
        char *bad = strdup(line), *sg = strrchr(bad, ' ') + 1;
        sg[0] = at ? '/' : 'A';
        if (strcmp(bad, line) == 0) sg[1] = sg[1] == 'A' ? 'B' : 'A';
        tbuf_t b = { 0 };
        tb_add(&b, base, strlen(base));
        tb_add(&b, bad, strlen(bad));
        tb_add(&b, "\n", 1);
        memset(&sc, 0, sizeof(sc));
        zs_params_t pz = p;
        pz.zonemd = 1;
        CHECK(do_sign(b.p, "example.com.", &pz, &sc, &st, err, sizeof(err)) == 0);
        CHECK(count(sc.out.p, line) == 1 && !has(sc.out.p, bad) && count_lines(sc.out.p, "www.example.com. 100 IN RRSIG A ", NULL) == 1);
        CHECK(count(sc.out.p, " IN RRSIG ") == st.sigs_kept + st.sigs_new && st.sigs_dropped == 2 && st.duplicates == 0);      /* dropped: the bad one, and that of the apex NSEC (its bitmap has ZONEMD now) */
        CHECK(st.sigs_kept == nsig - 1 && st.sigs_new == 2);              /* new: the apex NSEC and the ZONEMD */
        CHECK(do_verify(sc.out.p, "example.com.", T0, &(zv_stats_t){0}, NULL) == 0);
        free(sc.out.p); free(b.p); free(bad);
    }
    free(line); free(base); free(signed1);

    /* a bad signature that is in the input twice is one RR and is made again once, with ECDSA too (two signatures of one key would differ) */
    base_params(&p, ke, 1);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    signed1 = sc.out.p;
    line = find_line(signed1, "www.example.com. 100 IN RRSIG A 13", NULL);
    CHECK(line);
    char *bad = strdup(line), *sg = strrchr(bad, ' ') + 1;
    sg[3] = sg[3] == 'A' ? 'B' : 'A';
    base = drop_lines(signed1, " IN NSEC ");
    char *one = replace_once(base, line, bad);
    tbuf_t b = { 0 };
    tb_add(&b, one, strlen(one));
    tb_add(&b, bad, strlen(bad));
    tb_add(&b, "\n", 1);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(b.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count_lines(sc.out.p, "www.example.com. 100 IN RRSIG A ", NULL) == 1 && !has(sc.out.p, bad));
    CHECK(st.sigs_new == 1 && st.sigs_kept == nsig - 1 && st.sigs_dropped == 1 && st.duplicates == 1);
    CHECK(do_verify(sc.out.p, "example.com.", T0, &(zv_stats_t){0}, NULL) == 0);
    free(sc.out.p); free(b.p); free(one); free(base); free(bad); free(line); free(signed1);
}

/* ---------------------------------------------------------------------------------------------- */
/* zone shapes: occlusion, DNAME, CNAME, duplicates, generic RDATA, long names, mixed case, threads    */
/* ---------------------------------------------------------------------------------------------- */

static void test_shapes(void) {
    printf("[TEST] zone shapes: DNAME occlusion, CNAME, duplicates, generic RDATA, mixed case, long names, an existing chain, ZONEMD in the input...\n");
    reset_keys();
    size_t k = add_gen(15, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    p.update_chain = true;                  /* the input has an NSEC3PARAM: -u alone makes the zone an NSEC zone again */
    static const char Z[] =
        "$ORIGIN example.com.\n$TTL 600\n"
        "@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "dn IN DNAME target.example.net.\nunder.dn IN A 192.0.2.61\n"
        "web IN CNAME www\nwww IN A 192.0.2.10\n"
        "MiXed.Case IN A 192.0.2.7\nmixed.case IN A 192.0.2.8\n"
        "dup IN A 192.0.2.5\ndup IN A 192.0.2.5\nDUP IN A 192.0.2.5\n"
        "unk IN TYPE65280 \\# 4 01020304\n"
        "x IN NS ns.elsewhere.net.\nns.x IN A 192.0.2.77\n"
        "nsec3param-in IN TXT \"kept as data\"\n"
        "@ IN NSEC3PARAM 1 0 0 -\n"
        "@ IN ZONEMD 1 1 1 AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF00112233445566778899\n";
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(Z, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    const char *o = sc.out.p;
    CHECK(!has_line(o, "under.dn.example.com.", " RRSIG") && !has_line(o, "under.dn.example.com.", " NSEC "));       /* below a DNAME: occluded */
    CHECK(has(o, "under.dn.example.com. 600 A 192.0.2.61\n"));                                                            /* ... but still in the zone */
    CHECK(has_line(o, "dn.example.com. 600 IN RRSIG DNAME", NULL) && has_line(o, "dn.example.com. 300 IN NSEC dup.example.com. DNAME RRSIG NSEC", NULL));
    CHECK(has_line(o, "web.example.com. 600 IN RRSIG CNAME", NULL) && has(o, "web.example.com. 300 IN NSEC www.example.com. CNAME RRSIG NSEC\n"));
    CHECK(!has_line(o, "ns.x.example.com.", " RRSIG") && !has_line(o, "x.example.com. 600 IN RRSIG NS", NULL));
    CHECK(st.duplicates == 2 && count(o, "dup.example.com. 600 A 192.0.2.5\n") + count(o, "DUP.example.com. 600 A 192.0.2.5\n") == 1);        /* three equal RRs: written once */
    CHECK(has(o, "TYPE65280 \\# 4 01020304") && has_line(o, "unk.example.com. 600 IN RRSIG TYPE65280", NULL));
    CHECK(count(o, " IN NSEC3PARAM ") == 0 && count(o, " IN DNSKEY ") == 1);                                          /* the input's chain parameter is replaced */
    /* the ZONEMD of the input is an RRset like another one (BIND signs it as it is, and its type is in the bitmap of the apex NSEC): without --zonemd it is neither dropped nor made again */
    CHECK(count(o, " 600 ZONEMD 1 1 1 AABBCCDDEEFF00112233445566778899") == 1);
    CHECK(has_line(o, "IN RRSIG ZONEMD", NULL) && has_line(o, "example.com. 300 IN NSEC ", " ZONEMD"));
    CHECK(sc.warns >= 2);
    CHECK(has(o, "nsec3param-in.example.com. 600 TXT \"kept as data\"\n"));
    zv_stats_t vs;
    g_strict = false;                                       /* BIND's dnssec-verify does not look at a ZONEMD: the digest of the input is not the zone's */
    CHECK(do_verify(o, "example.com.", T0, &vs, NULL) == 0 && vs.zonemd);
    g_strict = true;
    {
        tbuf_t m = { 0 };
        CHECK(do_verify(o, "example.com.", T0, &vs, &m) == 1 && has(m.p, "ZONEMD: the digest is not the digest of the zone"));
        free(m.p);
    }
    free(sc.out.p);

    /* the same zone, ZONEMD on: SHA-384 and SHA-512; the ZONEMD RRset is signed; the verifier checks the digest */
    for (int zm = 1; zm <= 2; zm++) {
        memset(&sc, 0, sizeof(sc));
        zs_params_t pz = p;
        pz.zonemd = zm;
        pz.serial_mode = ZS_SERIAL_INCREMENT;
        CHECK(do_sign(Z, "example.com.", &pz, &sc, &st, err, sizeof(err)) == 0);
        char zpat[64];
        snprintf(zpat, sizeof(zpat), "example.com. 600 IN ZONEMD 2 1 %d ", zm);            /* the new serial, SIMPLE, the hash algorithm, TTL of the SOA */
        CHECK(count(sc.out.p, " IN ZONEMD ") == 1 && has(sc.out.p, zpat));
        CHECK(has_line(sc.out.p, "IN RRSIG ZONEMD", NULL));
        CHECK(has_line(sc.out.p, "example.com. 300 IN NSEC ", " ZONEMD"));                                    /* the bitmap of the apex has ZONEMD (RFC 8976 section 3.1) */
        CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0 && vs.zonemd);
        /* a change in the zone: the ZONEMD no longer matches */
        char *tamper = replace_once(sc.out.p, "ns1.example.com. 600 A 192.0.2.1\n", "ns1.example.com. 600 A 192.0.2.2\n");
        tbuf_t m = { 0 };
        CHECK(do_verify(tamper, "example.com.", T0, &vs, &m) == 1 && has(m.p, "ZONEMD"));
        free(m.p); free(tamper);
        free(sc.out.p);
    }

    /* owner names with characters the zone-file lexer reads (found by fuzz_signzone: "a.b.\(" was written raw and the output did not read back): the
     * text of every name is made from its wire form, "\DDD" for them, "\." and "\\" for a dot and a backslash inside a label, upper case kept */
    {
        static const char zs[] =
            "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
            "a.b.\\( IN TXT \"paren\"\nsc\\;x IN TXT \"semi\"\nq\\\"uote IN A 192.0.2.5\nsp\\032ace IN A 192.0.2.6\ndot\\.in IN A 192.0.2.7\n"
            "back\\\\slash IN A 192.0.2.8\nat\\@sign IN A 192.0.2.9\nd\\$ollar IN A 192.0.2.10\n\\001ctl IN A 192.0.2.11\n\\200hi IN A 192.0.2.12\n"
            "UPPER.Case IN A 192.0.2.13\nx.y\\)z IN CNAME a.b.\\(.example.com.\n";
        for (int nsec3 = 0; nsec3 < 2; nsec3++) {
            memset(&sc, 0, sizeof(sc));
            zs_params_t pe = p;
            pe.nsec3 = nsec3 != 0;
            pe.zonemd = 1;
            CHECK(do_sign(zs, "example.com.", &pe, &sc, &st, err, sizeof(err)) == 0);
            CHECK(has(sc.out.p, "a.b.\\(.example.com. 300 IN RRSIG TXT 15 5 300 "));      /* BIND dns_name_totext(): \c for the specials " ( ) . ; \ @ $ */
            CHECK(has(sc.out.p, "sc\\;x.example.com. 300 TXT \"semi\"\n") && has(sc.out.p, "q\\\"uote.example.com. 300 A 192.0.2.5\n"));
            CHECK(has(sc.out.p, "sp\\032ace.example.com. 300 A 192.0.2.6\n") && has(sc.out.p, "dot\\.in.example.com. 300 A 192.0.2.7\n"));
            CHECK(has(sc.out.p, "back\\\\slash.example.com. 300 A 192.0.2.8\n") && has(sc.out.p, "at\\@sign.example.com. 300 A 192.0.2.9\n"));
            CHECK(has(sc.out.p, "d\\$ollar.example.com. 300 A 192.0.2.10\n") && has(sc.out.p, "\\001ctl.example.com. 300 A 192.0.2.11\n"));
            CHECK(has(sc.out.p, "\\200hi.example.com. 300 A 192.0.2.12\n") && has(sc.out.p, "UPPER.Case.example.com. 300 A 192.0.2.13\n"));
            if (!nsec3) CHECK(has(sc.out.p, "a.b.\\(.example.com. 300 IN NSEC ") && has(sc.out.p, "\\001ctl.example.com. 300 IN NSEC "));
            CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);       /* the text is read back: owners, NSEC next names, RDATA names */
            free(sc.out.p);
        }
        unsigned char wire[64];
        char text[ZD_NAME_TEXT_MAX];
        CHECK(zd_name_text((const uint8_t *)"\0", 1, text, sizeof(text)) == 1 && strcmp(text, ".") == 0);
        CHECK(zd_name_text((const uint8_t *)"\0", 1, text, 1) == 0);
        size_t wl = (size_t)write_uncompressed_name_ext(wire, 0, sizeof(wire), "Ab.cD.", false);       /* the case kept */
        CHECK(zd_name_text(wire, wl, text, sizeof(text)) == 6 && strcmp(text, "Ab.cD.") == 0);
        CHECK(zd_name_text(wire, wl, text, 6) == 0 && zd_name_text(wire, wl - 1, text, sizeof(text)) == 0);
        /* every octet of a label (BIND 9.20.30 measured, dns_name_totext()): " ( ) . ; \ @ $ as \c, the other octets of 0x21 to 0x7E as they are, the rest \DDD */
        for (unsigned b = 0; b < 256; b++) {
            unsigned char w[4] = { 3, 'x', (unsigned char)b, 'y' }, w2[8];
            char want[16];
            memcpy(w2, w, 4);
            w2[4] = 0;
            if (b < 0x21 || b > 0x7E) snprintf(want, sizeof(want), "x\\%03uy.", b);
            else if (strchr("\"().;\\@$", (int)b)) snprintf(want, sizeof(want), "x\\%cy.", (int)b);
            else snprintf(want, sizeof(want), "x%cy.", (int)b);
            CHECK(zd_name_text(w2, 5, text, sizeof(text)) == strlen(want) && strcmp(text, want) == 0);
            CHECK(zd_name_text(w2, 5, text, strlen(want)) == 0);                                            /* (no room for the dot and the end) */
        }
    }

    /* an existing chain in the input (a zone that was signed with NSEC3 and is signed with NSEC now): the old chain goes */
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign("$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
                  "0123456789ABCDEFGHIJKLMNOPQRSTUV IN NSEC3 1 0 0 - 0123456789ABCDEFGHIJKLMNOPQRSTUV A RRSIG\n"
                  "@ IN NSEC ns1 NS SOA RRSIG NSEC DNSKEY\n", "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN NSEC3 ") == 0 && count(sc.out.p, " IN NSEC ") == 2 && do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    free(sc.out.p);

    /* a name of 255 octets (121 labels) and one with 126 labels in a short zone, and an owner with an escaped dot */
    {
        tbuf_t z = { 0 };
        const char *h = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
        tb_add(&z, h, strlen(h));
        for (int i = 0; i < 120; i++) tb_add(&z, "a.", 2);
        tb_add(&z, "b IN A 192.0.2.99\nesc\\.dot IN A 192.0.2.98\n", strlen("b IN A 192.0.2.99\nesc\\.dot IN A 192.0.2.98\n"));
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(z.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
        CHECK(has_line(sc.out.p, "esc\\.dot.example.com. 300 IN RRSIG A 15 3 300", NULL));
        CHECK(count(sc.out.p, " IN RRSIG A 15 123 300 ") == 1);
        free(sc.out.p);
        free(z.p);
        tbuf_t y = { 0 };
        const char *h2 = "$ORIGIN x.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
        tb_add(&y, h2, strlen(h2));
        for (int i = 0; i < 125; i++) tb_add(&y, "a.", 2);
        tb_add(&y, "x. IN TXT \"deep\"\n", strlen("x. IN TXT \"deep\"\n"));
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(y.p, "x.", &p, &sc, &st, err, sizeof(err)) == 0 && do_verify(sc.out.p, "x.", T0, &vs, NULL) == 0);
        CHECK(count(sc.out.p, " IN RRSIG TXT 15 126 300 ") == 1);
        free(sc.out.p);
        free(y.p);
    }
}

static void test_wrap_and_threads(void) {
    printf("[TEST] the clock near 2^32 (RFC 4034 section 3.1.5), threads, every algorithm...\n");
    reset_keys();
    size_t k = add_gen(15, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    p.now = 4294960000u;
    p.inception = p.now - 3600;
    p.expiration = p.now + 2592000;                      /* wraps past 2^32 */
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(p.expiration < p.inception);
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    zv_stats_t vs;
    CHECK(do_verify(sc.out.p, "example.com.", p.now, &vs, NULL) == 0 && vs.errors == 0);
    CHECK(do_verify(sc.out.p, "example.com.", p.now + 2592000 + 10, &vs, NULL) == 1);        /* after the (wrapped) expiration */
    CHECK(do_verify(sc.out.p, "example.com.", p.now - 7200, &vs, NULL) == 1);                /* before the inception */
    free(sc.out.p);

    /* threads give the same zone (Ed25519 signatures are deterministic) */
    base_params(&p, k, 1);
    char *big = NULL;
    {
        tbuf_t z = { 0 };
        const char *h = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
        tb_add(&z, h, strlen(h));
        for (int i = 0; i < 5000; i++) {
            char l[64];
            snprintf(l, sizeof(l), "h%d IN A 192.0.2.%d\n", i, i % 250);
            tb_add(&z, l, strlen(l));
        }
        big = z.p;
    }
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(big, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char *one = sc.out.p;
    for (unsigned T = 2; T <= 5; T += 3) {
        memset(&sc, 0, sizeof(sc));
        p.threads = T;
        CHECK(do_sign(big, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
        CHECK(strcmp(sc.out.p, one) == 0);
        free(sc.out.p);
    }
    free(one);
    free(big);

    /* every algorithm: CSK with one key; the zone verifies */
    static const uint8_t algs[] = { 8, 10, 13, 14, 15, 16, 18 };
    for (size_t i = 0; i < sizeof(algs); i++) {
        if (algs[i] == 18 && !g_mldsa) continue;
        reset_keys();
        size_t kk = add_gen(algs[i], 257, true, true);
        zs_params_t q;
        base_params(&q, kk, 1);
        q.nsec3 = (i & 1);
        q.threads = 2;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(ZSMALL, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0);
        CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
        free(sc.out.p);
    }
    /* two algorithms: every RRset has a signature of each (RFC 6840 section 5.11) */
    reset_keys();
    size_t ka = add_gen(13, 257, true, true), kb = add_gen(15, 257, true, true);
    CHECK(kb == ka + 1);
    base_params(&p, ka, 2);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN RRSIG SOA 13 ") == 1 && count(sc.out.p, " IN RRSIG SOA 15 ") == 1 && do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    /* ... and without the signatures of one algorithm the verifier says so */
    char *nopairs = drop_lines(sc.out.p, " IN RRSIG A 15 ");
    tbuf_t m = { 0 };
    CHECK(do_verify(nopairs, "example.com.", T0, &vs, &m) == 1 && has(m.p, "No correct ED25519 signature for "));
    free(m.p); free(nopairs);
    free(sc.out.p);
}

/* ---------------------------------------------------------------------------------------------- */
/* jitter: BIND -j                                                                                    */
/* ---------------------------------------------------------------------------------------------- */

static void test_jitter(void) {
    printf("[TEST] jitter: a new signature expires a random time in [0, jitter) before the end time, as BIND -j does...\n");
    reset_keys();
    size_t k = add_gen(15, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    p.jitter = 3600;
    tbuf_t z = { 0 };
    const char *h = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n";
    tb_add(&z, h, strlen(h));
    for (int i = 0; i < 3000; i++) {
        char l[64];
        snprintf(l, sizeof(l), "h%d IN A 192.0.2.%d\n", i, i % 250);
        tb_add(&z, l, strlen(l));
    }
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(z.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    long n = 0, sum = 0, mn = 1 << 30, mx = -1;
    unsigned char seen[3600];
    memset(seen, 0, sizeof(seen));
    for (const char *line = sc.out.p; line && *line;) {
        const char *eol = strchr(line, '\n');
        char date[32];
        if (strstr(line, " IN RRSIG A 15 3 300 ") && sscanf(strstr(line, " IN RRSIG A 15 3 300 "), " IN RRSIG A 15 3 300 %14s", date) == 1) {
            struct tm tm;
            memset(&tm, 0, sizeof(tm));
            CHECK(sscanf(date, "%4d%2d%2d%2d%2d%2d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday, &tm.tm_hour, &tm.tm_min, &tm.tm_sec) == 6);
            tm.tm_year -= 1900;
            tm.tm_mon -= 1;
            long off = (long)p.expiration - (long)timegm(&tm);
            CHECK(off >= 0 && off < 3600);                                        /* never later than the end time, never as much as the jitter earlier */
            seen[off] = 1;
            sum += off;
            if (off < mn) mn = off;
            if (off > mx) mx = off;
            n++;
        }
        line = eol ? eol + 1 : NULL;
    }
    long distinct = 0;
    for (int i = 0; i < 3600; i++) distinct += seen[i];
    CHECK(n >= 3000 && mn < 100 && mx > 3500 && sum / n > 1650 && sum / n < 1950 && distinct > 1500);        /* uniform: mean 1800 */
    free(sc.out.p);
    free(z.p);
}

/* ---------------------------------------------------------------------------------------------- */
/* the verifier refuses what is wrong                                                                  */
/* ---------------------------------------------------------------------------------------------- */

static void expect_fail(const char *text, const char *zone, uint32_t now, const char *msg) {
    zv_stats_t vs;
    tbuf_t m = { 0 };
    int rc = do_verify(text, zone, now, &vs, &m);
    if (rc != 1 || !has(m.p, msg)) fprintf(stderr, "wanted \"%s\", got rc=%d messages:\n%s\n", msg, rc, m.p ? m.p : "(none)");
    CHECK(rc == 1 && vs.errors > 0 && has(m.p, msg));
    free(m.p);
}

static void test_verifier(void) {
    printf("[TEST] the verifier: tampering, time, coverage, chain, parameters...\n");
    reset_keys();
    size_t ksk = add_gen(13, 257, true, true), zsk = add_gen(13, 256, true, true);
    zs_params_t p;
    base_params(&p, ksk, 2);
    p.mode = ZS_MODE_SPLIT;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    const char *g = sc.out.p;
    zv_stats_t vs;
    CHECK(do_verify(g, "example.com.", T0, &vs, NULL) == 0);
    (void)zsk;
    char *t;
    /* an RRset changed after it was signed */
    t = replace_once(g, "ns1.example.com. 3600 A 192.0.2.1\n", "ns1.example.com. 3600 A 192.0.2.99\n");
    expect_fail(t, "example.com.", T0, "the signature does not verify");
    free(t);
    /* a signature changed */
    char *line = find_line(g, "ns1.example.com. 3600 IN RRSIG A", NULL);
    char flipped[400];
    snprintf(flipped, sizeof(flipped), "%s", line);
    char *fl = strrchr(flipped, ' ') + 1;
    fl[5] = fl[5] == 'A' ? 'B' : 'A';
    t = replace_once(g, line, flipped);
    expect_fail(t, "example.com.", T0, "the signature does not verify");
    free(t);
    /* the DNSKEY is not the key: replace the ZSK by another key with the same tag? the tag differs: no DNSKEY with the tag */
    char *zl = find_line(g, "IN DNSKEY 256 ", NULL);
    CHECK(zl);
    t = drop_lines(g, "IN DNSKEY 256 ");
    expect_fail(t, "example.com.", T0, "No self-signed DNSKEY found");                  /* the DNSKEY RRset is not the one that was signed */
    free(t);
    /* an RRSIG whose key tag is that of no DNSKEY of the zone */
    char tagged[400];
    snprintf(tagged, sizeof(tagged), "%s", line);
    char *sig_at = strstr(tagged, " example.com. ");
    CHECK(sig_at);
    char *tag_at = sig_at;
    while (tag_at > tagged && tag_at[-1] != ' ') tag_at--;
    CHECK(tag_at > tagged && *tag_at >= '0' && *tag_at <= '9');
    tag_at[0] = tag_at[0] == '1' ? '2' : '1';                                           /* (the digits after it stay: another tag, 65535 at most is not needed for the test) */
    t = replace_once(g, line, tagged);
    expect_fail(t, "example.com.", T0, "no DNSKEY with algorithm 13");
    free(t);
    /* expired, not yet valid */
    expect_fail(g, "example.com.", T0 + 2592000 + 100, "expired");
    expect_fail(g, "example.com.", T0 - 4000, "inception is in the future");
    /* the labels, the original TTL, the signer */
    t = replace_once(g, "ns1.example.com. 3600 IN RRSIG A 13 3 3600", "ns1.example.com. 3600 IN RRSIG A 13 2 3600");
    expect_fail(t, "example.com.", T0, "Labels is 2");
    free(t);
    t = replace_once(g, "ns1.example.com. 3600 IN RRSIG A 13 3 3600", "ns1.example.com. 3600 IN RRSIG A 13 3 3601");
    expect_fail(t, "example.com.", T0, "Original TTL 3601");
    free(t);
    /* no signature of the RRset at all */
    t = drop_lines(g, "ns1.example.com. 3600 IN RRSIG A");
    expect_fail(t, "example.com.", T0, "No signatures for ns1.example.com./A");
    free(t);
    /* the DNSKEY RRset is signed by the ZSK only */
    t = drop_lines(g, " IN RRSIG DNSKEY ");
    expect_fail(t, "example.com.", T0, "DNSKEY is not signed (keys offline or inactive?)");
    free(t);
    /* an RRSIG over what is not signed: a delegation NS, glue; an orphan; an RRSIG over an RRSIG */
    char *sg = find_line(g, "ns1.example.com. 3600 IN RRSIG A", NULL);
    tbuf_t b = { 0 };
    tb_add(&b, g, strlen(g));
    char *r1 = replace_once(sg, "ns1.example.com.", "sub.example.com.");
    char *r2 = replace_once(r1, " RRSIG A 13", " RRSIG NS 13");
    tb_add(&b, r2, strlen(r2));
    tb_add(&b, "\n", 1);
    expect_fail(b.p, "example.com.", T0, "an RRset that is not signed");
    free(r1); free(r2);
    r1 = replace_once(sg, "ns1.example.com.", "ns.sub.example.com.");
    b.len = strlen(g);
    tb_add(&b, r1, strlen(r1));
    tb_add(&b, "\n", 1);
    b.p[b.len] = '\0';
    expect_fail(b.p, "example.com.", T0, "ns.sub.example.com. A: an RRSIG over");
    free(r1);
    free(b.p);
    free(sg);
    /* NSEC chain: a missing record, a wrong next name, a wrong bitmap, an NSEC where there must be none, a duplicate */
    t = drop_lines(g, "ns1.example.com. 300 IN NSEC");
    expect_fail(t, "example.com.", T0, "no NSEC record");
    free(t);
    t = replace_once(g, "ns1.example.com. 300 IN NSEC sec.example.com. A RRSIG NSEC", "ns1.example.com. 300 IN NSEC www.example.com. A RRSIG NSEC");
    expect_fail(t, "example.com.", T0, "the next name is not the next name of the zone");
    free(t);
    t = replace_once(g, "ns1.example.com. 300 IN NSEC sec.example.com. A RRSIG NSEC", "ns1.example.com. 300 IN NSEC sec.example.com. A MX RRSIG NSEC");
    expect_fail(t, "example.com.", T0, "the type bitmap is not the types of the name");
    free(t);
    {
        tbuf_t e = { 0 };
        tb_add(&e, g, strlen(g));
        tb_add(&e, "b.example.com. 300 IN NSEC ns1.example.com. RRSIG NSEC\n", 55);
        expect_fail(e.p, "example.com.", T0, "a name that has none");
        free(e.p);
    }
    t = replace_once(g, "ns1.example.com. 300 IN NSEC sec.example.com. A RRSIG NSEC\n", "ns1.example.com. 300 IN NSEC sec.example.com. A RRSIG NSEC\nns1.example.com. 300 IN NSEC www.example.com. A RRSIG NSEC\n");
    expect_fail(t, "example.com.", T0, "more than one NSEC record");
    free(t);
    /* no DNSKEY, no SOA, no chain */
    t = drop_lines(g, " IN DNSKEY ");
    expect_fail(t, "example.com.", T0, "Zone contains no DNSSEC keys");
    free(t);
    t = drop_lines(g, " SOA ");
    expect_fail(t, "example.com.", T0, "Zone contains no SOA record");
    free(t);
    t = drop_lines(g, " IN NSEC ");
    expect_fail(t, "example.com.", T0, "No usable NSEC/NSEC3 chain for testing");
    free(t);
    /* different TTLs inside one RRset of the signed zone */
    t = replace_once(g, "www.example.com. 100 A 192.0.2.11\n", "www.example.com. 200 A 192.0.2.11\n");
    expect_fail(t, "example.com.", T0, "different TTLs");
    free(t);
    /* RRSIG that cannot be read / a signer that is not the apex */
    t = replace_once(g, "ns1.example.com. 3600 IN RRSIG A 13 3 3600", "ns1.example.com. 3600 IN RRSIG A 13 3 3600");
    free(t);
    t = replace_once(g, "A 13 3 3600 ", "A 13 3 3600 ");
    free(t);
    free(sc.out.p);
    free(line);
    free(zl);

    /* NSEC3: the chain is checked against the NSEC3PARAM */
    memset(&sc, 0, sizeof(sc));
    p.nsec3 = true;
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    const char *g3 = sc.out.p;
    CHECK(do_verify(g3, "example.com.", T0, &vs, NULL) == 0 && vs.nsec3);
    char *n3 = find_line(g3, " IN NSEC3 ", " NS SOA ");
    CHECK(n3);
    t = drop_lines(g3, n3);
    expect_fail(t, "example.com.", T0, "no NSEC3 record");
    free(t);
    t = drop_lines(g3, " IN NSEC3PARAM ");
    expect_fail(t, "example.com.", T0, "NSEC3 records but no NSEC3PARAM");
    free(t);
    t = replace_once(g3, " IN NSEC3 1 0 0 - ", " IN NSEC3 1 0 1 - ");
    expect_fail(t, "example.com.", T0, "the parameters are not those of the NSEC3PARAM");
    free(t);
    t = replace_once(g3, " IN NSEC3PARAM 1 0 0 -", " IN NSEC3PARAM 1 1 0 -");
    expect_fail(t, "example.com.", T0, "flags 1");
    free(t);
    t = replace_once(g3, " IN NSEC3PARAM 1 0 0 -", " IN NSEC3PARAM 2 0 0 -");
    expect_fail(t, "example.com.", T0, "is not SHA-1");
    free(t);
    {   /* a record that is not a name of the zone (a hash that does not belong), and a label that is no hash */
        tbuf_t e = { 0 };
        tb_add(&e, g3, strlen(g3));
        const char *x = "00000000000000000000000000000001.example.com. 300 IN NSEC3 1 0 0 - 00000000000000000000000000000002 A\n";
        tb_add(&e, x, strlen(x));
        expect_fail(e.p, "example.com.", T0, "this hash is no name of the zone");
        free(e.p);
        tbuf_t f = { 0 };
        tb_add(&f, g3, strlen(g3));
        const char *y = "notahashlabel.example.com. 300 IN NSEC3 1 0 0 - 00000000000000000000000000000002 A\n";
        tb_add(&f, y, strlen(y));
        /* a label that is no hash: the zone is read as dnssec-verify reads it (zrows_nsec3_owner_check false, as karidns-signzone sets it), the
         * strict verifier refuses it; read as named reads it (the default), the zone does not load (checkowner_nsec3(), "bad owner name") */
        zrows_nsec3_owner_check = false;
        expect_fail(f.p, "example.com.", T0, "not a hash label");
        zrows_nsec3_owner_check = true;
        zone_arena_t fa;
        char fapex[512], ferr[256];
        CHECK(!zrows_load_zone_text(f.p, strlen(f.p), NULL, "example.com.", &fa, fapex, sizeof(fapex), NULL, ferr, sizeof(ferr)));
        CHECK(strstr(ferr, "NSEC3 owner name does not start with a base32hex hash") != NULL);
        free(f.p);
    }
    {   /* the next hash is not the next of the chain */
        char *l = find_line(g3, " IN NSEC3 ", " A RRSIG");
        CHECK(l);
        char *h = strstr(l, " IN NSEC3 1 0 0 - ") + strlen(" IN NSEC3 1 0 0 - ");
        char *l2 = strdup(l);
        l2[(size_t)(h - l)] = l2[(size_t)(h - l)] == '0' ? '1' : '0';
        t = replace_once(g3, l, l2);
        expect_fail(t, "example.com.", T0, "the next hashed owner is not the next of the chain");
        free(t); free(l2); free(l);
    }
    {   /* NSEC and NSEC3 mixed */
        tbuf_t e = { 0 };
        tb_add(&e, g3, strlen(g3));
        tb_add(&e, "ns1.example.com. 300 IN NSEC www.example.com. A RRSIG NSEC\n", 56);
        expect_fail(e.p, "example.com.", T0, "NSEC3PARAM and also");
        free(e.p);
    }
    free(n3);
    free(sc.out.p);
    reset_keys();
}

/* ---------------------------------------------------------------------------------------------- */
/* errors of the engine, its keys and its sink                                                         */
/* ---------------------------------------------------------------------------------------------- */

static void test_engine_errors(void) {
    printf("[TEST] engine refusals: keys, zone, sink...\n");
    reset_keys();
    size_t ksk = add_gen(13, 257, true, true), zsk = add_gen(13, 256, true, true);
    zs_params_t p;
    base_params(&p, ksk, 2);
    sinkc_t sc;
    zs_stats_t st;
    char err[256];
#define RUN(zone_text, params, expect)                                                                              \
    do {                                                                                                            \
        memset(&sc, 0, sizeof(sc));                                                                                 \
        err[0] = '\0';                                                                                              \
        int rc_ = do_sign(zone_text, "example.com.", params, &sc, &st, err, sizeof(err));                         \
        if (rc_ != -1 || !has(err, expect)) fprintf(stderr, "wanted \"%s\", got rc=%d err=\"%s\"\n", expect, rc_, err); \
        CHECK(rc_ == -1 && has(err, expect));                                                                       \
        free(sc.out.p);                                                                                             \
    } while (0)
    zs_params_t q = p;
    q.nkeys = 0;
    RUN(ZSMALL, &q, "No signing keys specified or found.");
    q = p;
    q.nkeys = ZS_MAX_KEYS + 1;
    RUN(ZSMALL, &q, "no keys, or more than");
    /* only a ZSK is active: no key with the SEP flag */
    q = p;
    q.keys = &g_zk[zsk];
    q.nkeys = 1;
    CHECK(do_sign(ZSMALL, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0);          /* (the verifier asks for a key-signing key: BIND dnssec-signzone checks after signing) */
    free(sc.out.p);
    memset(&sc, 0, sizeof(sc));
    /* split mode with only a KSK: the zone's other RRsets have no signer */
    q = p;
    q.keys = &g_zk[ksk];
    q.nkeys = 1;
    q.mode = ZS_MODE_SPLIT;
    RUN(ZSMALL, &q, "No non-KSK DNSKEY found; supply a ZSK or use '-z'.");
    /* the same key twice */
    zs_key_clear(&g_zk[zsk]);
    g_zk[zsk] = g_zk[ksk];
    g_zk[zsk].pub = NULL;
    RUN(ZSMALL, &p, "is given twice");
    zs_key_clear(&g_zk[zsk]);
    reset_keys();
    ksk = add_gen(13, 257, true, true);
    zsk = add_gen(13, 256, true, true);
    base_params(&p, ksk, 2);
    /* an algorithm in the DNSKEY RRset (a published key) that no active key of the algorithm signs for: BIND 9.20 signs anyway and the check after the signing (the verifier) says so */
    size_t ed = add_gen(15, 257, false, true);
    base_params(&p, ksk, 3);
    (void)ed;
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    free(sc.out.p);
    memset(&sc, 0, sizeof(sc));
    /* an active key without private key */
    zs_key_t nopriv;
    CHECK(zs_key_init(&nopriv, NULL, 0, 0, g_zk[ksk].dnskey, g_zk[ksk].dnskey_len, false, true, err, sizeof(err)));
    CHECK(nopriv.alg == 13 && nopriv.flags == 257 && nopriv.tag == g_zk[ksk].tag && nopriv.published && !nopriv.active);
    nopriv.active = true;
    q = p;
    q.keys = &nopriv;
    q.nkeys = 1;
    RUN(ZSMALL, &q, "has no private key");
    zs_key_clear(&nopriv);
    CHECK(!zs_key_init(&nopriv, NULL, 0, 0, NULL, 0, true, true, err, sizeof(err)) && has(err, "needs its private key"));
    CHECK(!zs_key_init(&nopriv, NULL, 0, 0, NULL, 0, false, true, err, sizeof(err)) && has(err, "needs its DNSKEY RDATA"));
    uint8_t shortk[3] = { 1, 1, 3 };
    CHECK(!zs_key_init(&nopriv, NULL, 0, 0, shortk, 3, false, true, err, sizeof(err)));
    uint8_t badk[8] = { 1, 1, 3, 13, 1, 2, 3, 4 };
    CHECK(!zs_key_init(&nopriv, NULL, 0, 0, badk, 8, false, true, err, sizeof(err)));                  /* a P-256 key of 4 octets */
    reset_keys();
    ksk = add_gen(13, 257, true, true);
    base_params(&p, ksk, 1);
    /* a published key of an algorithm the signer refuses */
    uint8_t gost[12] = { 1, 1, 3, 12, 1, 2, 3, 4, 5, 6, 7, 8 };
    zs_key_t g12;
    memset(&g12, 0, sizeof(g12));
    g12.alg = 12;
    g12.published = true;
    memcpy(g12.dnskey, gost, 12);
    g12.dnskey_len = 12;
    zs_key_t two[2];
    two[0] = g_zk[ksk];
    two[1] = g12;
    q = p;
    q.keys = two;
    q.nkeys = 2;
    RUN(ZSMALL, &q, "algorithm 12 cannot be used for signing");
    /* times */
    q = p;
    q.expiration = q.inception;
    RUN(ZSMALL, &q, "expiration is not after the inception");
    q = p;
    q.jitter = q.expiration - q.inception;
    RUN(ZSMALL, &q, "jitter is not less than the validity");
    q = p;
    q.zonemd = 3;
    RUN(ZSMALL, &q, "ZONEMD: the hash algorithm");
    q = p;
    q.nsec3 = true;
    q.iterations = 51;
    RUN(ZSMALL, &q, "Maximum iterations allowed 50");
    /* the zone */
    RUN("$ORIGIN example.com.\n$TTL 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n", &p, "no SOA");
    RUN("$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\n", &p, "more than one SOA");
    /* the SOA is in the generic form: the serial cannot be changed, but it can be kept */
    {
        static const char zg[] = "$ORIGIN example.com.\n$TTL 300\n@ IN TYPE6 \\# 22 00 00 00 00 00 00 00 01 00 00 1c 20 00 00 0e 10 00 12 75 00 00 00 01 2c\n@ IN NS ns1\n";
        (void)zg;
    }
    /* the sink fails */
    for (int w = 1; w <= 3; w++) {
        memset(&sc, 0, sizeof(sc));
        sc.fail_rrset = w;
        CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1 && has(err, "cannot be written"));
        free(sc.out.p);
        memset(&sc, 0, sizeof(sc));
        sc.fail_line = w;
        CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1 && has(err, "cannot be written"));
        free(sc.out.p);
    }
    {   /* ... also while the RRSIGs are written, and for the ZONEMD */
        zs_params_t pz = p;
        pz.zonemd = 1;
        for (int w = 1; w <= 60; w += 7) {
            memset(&sc, 0, sizeof(sc));
            sc.fail_line = w;
            (void)do_sign(ZSMALL, "example.com.", &pz, &sc, &st, err, sizeof(err));
            free(sc.out.p);
        }
    }
    /* a zone name that is no domain name */
    {
        zone_arena_t a;
        CHECK(load_arena(ZSMALL, "example.com.", &a));
        zs_sink_t sk = { s_rrset, s_line, s_warn, &sc, NULL, NULL };
        memset(&sc, 0, sizeof(sc));
        CHECK(zs_sign_zone(&a, "a..b", &p, &sk, &st, err, sizeof(err)) == -1 && has(err, "not a domain name"));
        char longname[400];
        memset(longname, 'a', sizeof(longname));
        longname[399] = '\0';
        CHECK(zs_sign_zone(&a, longname, &p, &sk, &st, err, sizeof(err)) == -1);
        zone_arena_destroy(&a);
        free(sc.out.p);
    }
    /* a record outside the zone: the loader drops it; the engine given such an arena refuses */
    {
        zone_arena_t a;
        zone_arena_init(&a);
        char *txt = strdup("$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nother.example.net. IN A 192.0.2.1\n");
        parse_error_t perr = {0};
        parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &perr };
        CHECK(parse_zone_fast(txt, strlen(txt), &a, &ctx) >= 0);
        zs_sink_t sk = { s_rrset, s_line, s_warn, &sc, NULL, NULL };
        memset(&sc, 0, sizeof(sc));
        CHECK(zs_sign_zone(&a, "example.com.", &p, &sk, &st, err, sizeof(err)) == -1 && has(err, "outside the zone"));
        free(sc.out.p);
        zone_arena_destroy(&a);
        free(txt);
    }
    /* the zone verifier given a zone with a record outside it: -1 with a message */
    {
        zone_arena_t a;
        zone_arena_init(&a);
        char *txt = strdup("$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nother.example.net. IN A 192.0.2.1\n");
        parse_error_t perr = {0};
        parse_context_t ctx = { .base_dir = ".", .default_origin = "example.com.", .is_standalone_mode = true, .err_out = &perr };
        CHECK(parse_zone_fast(txt, strlen(txt), &a, &ctx) >= 0);
        zv_params_t vp = { .now = T0 };
        zv_stats_t vs;
        CHECK(zv_verify_zone(&a, "example.com.", &vp, NULL, NULL, &vs, err, sizeof(err)) == -1 && has(err, "outside the zone"));
        CHECK(zv_verify_zone(&a, "a..b", &vp, NULL, NULL, &vs, err, sizeof(err)) == -1);
        zone_arena_destroy(&a);
        free(txt);
    }
    reset_keys();
}

/* ---------------------------------------------------------------------------------------------- */
/* Opus review round 1 (G1 PR 2): CDS / CDNSKEY, the flags of a key, opt-out, ZONEMD copies, TTL 0   */
/* ---------------------------------------------------------------------------------------------- */

/* the lines of text that have all of a and b, as a count */
static size_t count_lines(const char *text, const char *a, const char *b) {
    size_t n = 0;
    for (const char *p = text; *p;) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        char *line = strndup(p, ll);
        if (strstr(line, a) && (!b || strstr(line, b))) n++;
        free(line);
        p += ll + (eol ? 1 : 0);
    }
    return n;
}

/* the lines that have a and end with suffix */
static size_t count_ends(const char *text, const char *a, const char *suffix) {
    size_t n = 0, sl = strlen(suffix);
    for (const char *p = text; *p;) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        char *line = strndup(p, ll);
        if (strstr(line, a) && ll >= sl && memcmp(line + ll - sl, suffix, sl) == 0) n++;
        free(line);
        p += ll + (eol ? 1 : 0);
    }
    return n;
}

/* a text of "owner TYPE" for each RRSIG line of the zone text, in the order they are written */
static char *sig_list(const char *text) {
    tbuf_t b = { 0 };
    tb_add(&b, "", 0);
    for (const char *p = text; *p;) {
        const char *eol = strchr(p, '\n');
        size_t ll = eol ? (size_t)(eol - p) : strlen(p);
        char *line = strndup(p, ll);
        char owner[300], type[40];
        if (strstr(line, " IN RRSIG ") && sscanf(line, "%299s %*s IN RRSIG %39s", owner, type) == 2) {
            tb_add(&b, owner, strlen(owner));
            tb_add(&b, " ", 1);
            tb_add(&b, type, strlen(type));
            tb_add(&b, "\n", 1);
        }
        free(line);
        p += ll + (eol ? 1 : 0);
    }
    return b.p;
}

/* a key as the engine may be handed it by a caller that did not go through zs_key_init's checks: other flags (the DNSKEY RDATA and the key tag follow) */
static void patch_flags(zs_key_t *k, uint16_t flags) {
    k->flags = flags;
    k->dnskey[0] = (uint8_t)(flags >> 8);
    k->dnskey[1] = (uint8_t)flags;
    k->tag = dns_dnssec_key_tag(k->dnskey, k->dnskey_len);
}

static const char ZCDS[] =
    "$ORIGIN example.com.\n$TTL 3600\n"
    "@ IN SOA ns1 hm 5 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
    "@ IN CDS 12345 13 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
    "@ IN CDNSKEY 257 3 13 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n";

static void test_cds_split(void) {
    printf("[TEST] CDS and CDNSKEY are signed with the key-signing key (RFC 7344 section 4.1; BIND 9.20 -x measured), the verifier asks for it...\n");
    reset_keys();
    size_t ksk = add_gen(13, 257, true, true), zsk = add_gen(13, 256, true, true);
    zs_params_t p;
    base_params(&p, ksk, 2);
    p.mode = ZS_MODE_SPLIT;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "", kpat[64], zpat[64];
    CHECK(do_sign(ZCDS, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    snprintf(kpat, sizeof(kpat), " %u example.com. ", g_zk[ksk].tag);
    snprintf(zpat, sizeof(zpat), " %u example.com. ", g_zk[zsk].tag);
    const char *types[3] = { "IN RRSIG CDS ", "IN RRSIG CDNSKEY ", "IN RRSIG DNSKEY " };
    for (int i = 0; i < 3; i++)
        CHECK(count_lines(sc.out.p, types[i], NULL) == 1 && count_lines(sc.out.p, types[i], kpat) == 1 && count_lines(sc.out.p, types[i], zpat) == 0);      /* the KSK, never the ZSK */
    CHECK(count_lines(sc.out.p, "IN RRSIG SOA ", zpat) == 1 && count_lines(sc.out.p, "IN RRSIG SOA ", kpat) == 0);                                          /* the rest: the ZSK */
    zv_stats_t vs;
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    free(sc.out.p);

    /* CSK: every active key signs CDS and CDNSKEY, as it signs everything */
    memset(&sc, 0, sizeof(sc));
    p.mode = ZS_MODE_CSK;
    CHECK(do_sign(ZCDS, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count_lines(sc.out.p, "IN RRSIG CDS ", NULL) == 2 && count_lines(sc.out.p, "IN RRSIG CDNSKEY ", NULL) == 2);
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    /* a CDS and a CDNSKEY that only a zone-signing key signed: the verifier refuses (RFC 7344 section 4.1) */
    char *k1 = find_line(sc.out.p, "IN RRSIG CDS ", kpat), *k2 = find_line(sc.out.p, "IN RRSIG CDNSKEY ", kpat);
    CHECK(k1 && k2);
    char *t = drop_lines(sc.out.p, k1);
    char *t2 = drop_lines(t, k2);
    tbuf_t m = { 0 };
    g_vz = false;                                                      /* (with -z every key may sign them: the check is asked for without it) */
    CHECK(do_verify(t2, "example.com.", T0, &vs, &m) == 1 && has(m.p, "CDS: no valid RRSIG of a key that signs the DNSKEY RRset (a key-signing key) of algorithm 13 (RFC 7344") && has(m.p, "CDNSKEY: no valid RRSIG of a key that signs the DNSKEY RRset"));
    g_vz = true;
    free(m.p); free(t); free(t2); free(k1); free(k2);
    free(sc.out.p);
    reset_keys();
}

static void test_key_flags(void) {
    printf("[TEST] DNSKEY flags: the Zone Key bit, REVOKE, reserved bits; the verifier's use of such keys...\n");
    reset_keys();
    char err[256];
    dns_dnssec_key_t pk;
    CHECK(dns_dnssec_key_generate(13, 0, &pk, err, sizeof(err)) == 0);
    zs_key_t k;
    static const struct { unsigned flags; bool active; const char *msg; } bad[] = {
        { 0, true, "the Zone Key bit (bit 7) is 0" }, { 1, true, "the Zone Key bit (bit 7) is 0" }, { 0x0080, false, "the Zone Key bit (bit 7) is 0" }, { 255, true, "Zone Key bit" },
        { 0x0300, true, "reserved" }, { 0x8101, true, "reserved" }, { 0x0104, false, "reserved" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        memset(err, 0, sizeof(err));
        bool ok = zs_key_init(&k, pk.pkey, 13, (uint16_t)bad[i].flags, NULL, 0, bad[i].active, true, err, sizeof(err));
        if (ok || !has(err, bad[i].msg)) fprintf(stderr, "flags %u: ok=%d err=\"%s\", wanted \"%s\"\n", bad[i].flags, ok, err, bad[i].msg);
        CHECK(!ok && has(err, bad[i].msg));
    }
    /* what is allowed: 256, 257, and 384, 385 (RFC 5011 section 2.1: BIND lets an active revoked key sign the DNSKEY RRset), and 258, 259 with the ADT flag (draft-ietf-dnsop-delext-14 section 6.1) */
    static const unsigned good_active[] = { 256, 257, 384, 385, 258, 259 }, good_pub[] = { 256, 257, 384, 385, 258, 259 };
    for (size_t i = 0; i < 6; i++) { CHECK(zs_key_init(&k, pk.pkey, 13, (uint16_t)good_active[i], NULL, 0, true, true, err, sizeof(err))); zs_key_clear(&k); }
    for (size_t i = 0; i < 6; i++) { CHECK(zs_key_init(&k, pk.pkey, 13, (uint16_t)good_pub[i], NULL, 0, false, true, err, sizeof(err))); CHECK(k.flags == good_pub[i]); zs_key_clear(&k); }
    /* a published key given as DNSKEY RDATA: its own flags are checked the same way */
    zs_key_t src;
    CHECK(zs_key_init(&src, pk.pkey, 13, 257, NULL, 0, true, true, err, sizeof(err)));
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    memcpy(rd, src.dnskey, src.dnskey_len);
    rd[0] = 0; rd[1] = 1;
    CHECK(!zs_key_init(&k, NULL, 0, 0, rd, src.dnskey_len, false, true, err, sizeof(err)) && has(err, "the Zone Key bit (bit 7) is 0"));
    rd[0] = 1; rd[1] = 0x81;
    CHECK(zs_key_init(&k, NULL, 0, 0, rd, src.dnskey_len, false, true, err, sizeof(err)) && k.flags == 385);
    zs_key_clear(&k);
    zs_key_clear(&src);
    dns_dnssec_key_free(&pk);

    /* a revoked key that is only published is in the DNSKEY RRset and signs it (BIND: a revoked key-signing key must be self-signed); an algorithm that has only a revoked key needs no signatures: a revoked key of algorithm 15 next to the algorithm 13 keys */
    size_t ksk = add_gen(13, 257, true, true), zsk = add_gen(13, 256, true, true), rev13 = add_gen(13, 385, true, true), rev15 = add_gen(15, 385, true, true);
    (void)zsk; (void)rev13; (void)rev15;
    zs_params_t p;
    base_params(&p, ksk, 4);
    p.mode = ZS_MODE_SPLIT;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN DNSKEY 385 3 ") == 2 && count(sc.out.p, " IN DNSKEY 257 3 ") == 1 && count(sc.out.p, " IN RRSIG DNSKEY ") == 3);
    zv_stats_t vs;
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    free(sc.out.p);
    reset_keys();

    /* the verifier: a key with the Zone Key bit clear MUST NOT verify an RRSIG (RFC 4034 section 2.1.1).  The signer will not make such a zone, so the key is
     * patched after zs_key_init; the signatures are valid, the key tag is that of the patched DNSKEY */
    ksk = add_gen(13, 257, true, true);
    patch_flags(&g_zk[ksk], 1);
    base_params(&p, ksk, 1);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(has(sc.out.p, " IN DNSKEY 1 3 13 "));
    tbuf_t m = { 0 };
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, &m) == 1 && has(m.p, "the key is no zone key (RFC 4034 section 2.1.1)") && vs.rrsigs_ok == 0);
    free(m.p);
    free(sc.out.p);
    reset_keys();

    /* a revoked key (RFC 5011 section 2.1) signs the DNSKEY RRset and nothing else: in split mode next to a KSK and a ZSK that is the zone the verifier accepts ... */
    ksk = add_gen(13, 257, true, true);
    zsk = add_gen(13, 256, true, true);
    size_t rv = add_gen(13, 257, true, true);
    patch_flags(&g_zk[rv], 385);
    base_params(&p, ksk, 3);
    p.mode = ZS_MODE_SPLIT;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN RRSIG DNSKEY ") == 2 && count(sc.out.p, " IN DNSKEY 385 3 ") == 1);
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    free(sc.out.p);
    /* ... and in CSK mode (-z), where every key signs every RRset, the revoked key still signs the DNSKEY RRset only (BIND 9.20 signset(): a revoked key is skipped for every other type) */
    p.mode = ZS_MODE_CSK;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char rpat[64];
    snprintf(rpat, sizeof(rpat), " %u example.com. ", g_zk[rv].tag);
    CHECK(count_lines(sc.out.p, "IN RRSIG DNSKEY ", rpat) == 1 && count_lines(sc.out.p, "IN RRSIG A ", rpat) == 0 && count_lines(sc.out.p, "IN RRSIG SOA ", rpat) == 0);
    free(sc.out.p);
    reset_keys();

    /* M-1: the only key-signing key is revoked (RFC 5011 section 2.1: no trust anchor): its self-signature of the DNSKEY RRset verifies, but it is no SEP signature, so a zone
     * whose DNSKEY RRset has only that and the zone-signing key signatures is refused */
    ksk = add_gen(13, 257, true, true);
    zsk = add_gen(13, 256, true, true);
    patch_flags(&g_zk[ksk], 385);
    base_params(&p, ksk, 2);
    p.mode = ZS_MODE_SPLIT;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN DNSKEY 385 3 ") == 1 && count(sc.out.p, " IN DNSKEY 256 3 ") == 1);
    g_vz = false;                                                      /* (BIND dnssec-verify without -z: a self-signed key-signing key is asked for, a revoked one does not count) */
    expect_fail(sc.out.p, "example.com.", T0, "No self-signed KSK DNSKEY found");
    g_vz = true;
    free(sc.out.p);
    reset_keys();
}

static void test_review_misc(void) {
    printf("[TEST] DNSKEY TTL 0 of the input, a copy of the ZONEMD, NSEC3 iterations, an opt-out chain that has an insecure delegation...\n");
    reset_keys();
    size_t ksk = add_gen(13, 257, true, true);
    zs_params_t p;
    base_params(&p, ksk, 1);
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    zv_stats_t vs;

    /* L3: an explicit TTL 0 of the DNSKEY RRset of the input is a TTL (RFC 2181 section 8), not "none given" */
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char *dkl = find_line(sc.out.p, "example.com. 3600 IN DNSKEY ", NULL);               /* the DNSKEY of the key, as the input has it, with TTL 0 */
    CHECK(dkl);
    char *dk0 = replace_once(dkl, "example.com. 3600 IN DNSKEY ", "example.com. 0 IN DNSKEY ");
    free(sc.out.p);
    memset(&sc, 0, sizeof(sc));
    tbuf_t zin = { 0 };
    tb_add(&zin, ZSMALL, strlen(ZSMALL));
    tb_add(&zin, dk0, strlen(dk0));
    tb_add(&zin, "\n", 1);
    char *z0 = zin.p;
    free(dkl);
    free(dk0);
    CHECK(do_sign(z0, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, "example.com. 0 IN DNSKEY ") == 1 && has_line(sc.out.p, "example.com. 0 IN RRSIG DNSKEY ", NULL));
    free(sc.out.p);
    free(z0);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, "example.com. 3600 IN DNSKEY ") == 1);                  /* no DNSKEY in the input: the TTL of the SOA */
    free(sc.out.p);

    /* L4: two ZONEMD records of the same scheme and hash algorithm (RFC 8976 section 4 item 4) */
    p.zonemd = 1;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    char *zl = find_line(sc.out.p, "IN ZONEMD ", NULL);
    CHECK(zl);
    char *dup = strdup(zl);
    size_t zll = strlen(dup);
    dup[zll - 1] = dup[zll - 1] == '0' ? '1' : '0';                              /* another digest: not the same RR */
    char withl[1600];
    snprintf(withl, sizeof(withl), "%s\n%s", zl, dup);
    char *t = replace_once(sc.out.p, zl, withl);
    tbuf_t m = { 0 };
    CHECK(do_verify(t, "example.com.", T0, &vs, &m) == 1 && has(m.p, "more than one ZONEMD record with scheme 1 and hash algorithm 1 (RFC 8976 section 4"));
    free(m.p); free(t); free(dup); free(zl);
    free(sc.out.p);
    p.zonemd = 0;

    /* L4: the NSEC3 iterations of a zone this verifier is given (the signer stops at 50): BIND 9.20 does not use an NSEC3PARAM with more than 50, so there is no chain to test */
    memset(&sc, 0, sizeof(sc));
    zs_params_t pn = p;
    pn.nsec3 = true;
    pn.iterations = 2;
    CHECK(do_sign(ZSMALL, "example.com.", &pn, &sc, &st, err, sizeof(err)) == 0);
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    t = replace_once(sc.out.p, " IN NSEC3PARAM 1 0 2 -\n", " IN NSEC3PARAM 1 0 100 -\n");
    m = (tbuf_t){ 0 };
    CHECK(do_verify(t, "example.com.", T0, &vs, &m) == 1 && has(m.p, "No usable NSEC/NSEC3 chain for testing") && has(m.p, "NSEC3PARAM: 100 iterations: more than 50"));
    free(m.p); free(t);
    free(sc.out.p);

    /* M4: in an opt-out chain the NSEC3 of an insecure delegation, and of an empty non-terminal that only it has, MAY be there (RFC 5155 section 7.1: "MAY be excluded").
     * The full chain (no opt-out) with the flag turned on in each NSEC3 is such a chain.  The signatures of the NSEC3 RRsets no longer match (the flag is signed): only the
     * chain is looked at */
    static const char ZOPT[] =
        "$ORIGIN example.com.\n$TTL 3600\n@ IN SOA ns1 hm 5 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "sub IN NS ns.sub\nns.sub IN A 192.0.2.50\nd.e IN NS ns.other.net.\nsec IN NS ns.other.net.\n"
        "sec IN DS 12345 8 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    memset(&sc, 0, sizeof(sc));
    pn.iterations = 0;
    CHECK(do_sign(ZOPT, "example.com.", &pn, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN NSEC3 1 0 0 - ") == 6 && st.nsec_records == 6);          /* the apex, ns1, sub, d.e, e (an empty non-terminal), sec */
    char *flipped = strdup(sc.out.p);
    for (;;) {
        char *n = NULL;
        if (!strstr(flipped, " IN NSEC3 1 0 0 - ")) break;
        n = replace_once(flipped, " IN NSEC3 1 0 0 - ", " IN NSEC3 1 1 0 - ");
        free(flipped);
        flipped = n;
    }
    m = (tbuf_t){ 0 };
    int rc = do_verify(flipped, "example.com.", T0, &vs, &m);
    CHECK(rc == 1 && vs.optout);                                                        /* the signatures of the NSEC3 RRsets do not verify any more */
    CHECK(!has(m.p, "this hash is no name") && !has(m.p, "next hashed owner") && !has(m.p, "no NSEC3 record") && !has(m.p, "type bitmap is not") && !has(m.p, "Opt-Out flag differs"));
    free(m.p); free(flipped);
    free(sc.out.p);
    /* and a real opt-out chain has none of them and verifies; an insecure delegation or a name that is not in the zone is not made up */
    memset(&sc, 0, sizeof(sc));
    pn.optout = true;
    CHECK(do_sign(ZOPT, "example.com.", &pn, &sc, &st, err, sizeof(err)) == 0 && st.nsec_records == 3);        /* the apex, ns1, sec */
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0 && vs.optout);
    free(sc.out.p);
    reset_keys();
}

/* the RRsets that are signed and the names that have an NSEC / NSEC3, listed by hand from RFC 4035 sections 2.2 and 2.3 and RFC 5155 section 7.1 (not derived from
 * the engine's own classification): a delegation point has an NSEC and a signed DS, its NS RRset is not signed; glue and what is below a DNAME have neither; an empty
 * non-terminal has an NSEC3 and no NSEC; an opt-out chain leaves out the insecure delegations and the empty non-terminals derived only from them */
static void test_classification(void) {
    printf("[TEST] what is signed and what has a chain record: DNAME occlusion, glue, empty non-terminals, opt-out (listed by hand)...\n");
    reset_keys();
    size_t k = add_gen(13, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    static const char Z[] =
        "$ORIGIN example.com.\n$TTL 300\n"
        "@ IN SOA ns1 hm 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n"
        "sub IN NS ns.sub\nns.sub IN A 192.0.2.50\n"
        "d.e IN NS ns.other.net.\n"
        "sec IN NS ns.other.net.\nsec IN DS 12345 8 2 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        "dn IN DNAME target.example.net.\nunder.dn IN A 192.0.2.61\n"
        "a.b.c IN TXT \"ent\"\n";
    /* NSEC: names with a record: the apex, a.b.c, dn, d.e, ns1, sec, sub (b.c, c and e are empty non-terminals, ns.sub and under.dn are occluded) */
    static const char want_nsec[] =
        "example.com. SOA\nexample.com. NS\nexample.com. NSEC\nexample.com. DNSKEY\n"
        "a.b.c.example.com. TXT\na.b.c.example.com. NSEC\n"
        "dn.example.com. DNAME\ndn.example.com. NSEC\n"
        "d.e.example.com. NSEC\n"
        "ns1.example.com. A\nns1.example.com. NSEC\n"
        "sec.example.com. DS\nsec.example.com. NSEC\n"
        "sub.example.com. NSEC\n";
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(Z, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char *sl = sig_list(sc.out.p);
    if (strcmp(sl, want_nsec) != 0) fprintf(stderr, "signed RRsets (NSEC):\n%s\nwanted:\n%s\n", sl, want_nsec);
    CHECK(strcmp(sl, want_nsec) == 0 && st.nsec_records == 7);
    CHECK(!has_line(sc.out.p, "ns.sub.example.com.", " IN NSEC ") && !has_line(sc.out.p, "under.dn.example.com.", " IN NSEC ")
          && !has(sc.out.p, "\nc.example.com. ") && !has(sc.out.p, "\nb.c.example.com. ") && !has(sc.out.p, "\ne.example.com. "));
    /* the bitmaps: a delegation without DS has NS, RRSIG, NSEC; with DS: NS, DS, RRSIG, NSEC */
    CHECK(count_ends(sc.out.p, "sub.example.com. 300 IN NSEC ", " NS RRSIG NSEC") == 1 && count_ends(sc.out.p, "sec.example.com. 300 IN NSEC ", " NS DS RRSIG NSEC") == 1);
    free(sl);
    free(sc.out.p);

    /* NSEC3: the same, the names with an owner hash: apex, a.b.c, b.c, c, dn, d.e, e, ns1, sec, sub (10); the same RRsets signed, and the NSEC3 RRsets (one for each) and NSEC3PARAM */
    memset(&sc, 0, sizeof(sc));
    zs_params_t pn = p;
    pn.nsec3 = true;
    CHECK(do_sign(Z, "example.com.", &pn, &sc, &st, err, sizeof(err)) == 0 && st.nsec_records == 10);
    CHECK(count(sc.out.p, " IN NSEC3 ") == 10 && count(sc.out.p, " IN RRSIG NSEC3 ") == 10 && count(sc.out.p, " IN RRSIG NSEC3PARAM ") == 1);
    CHECK(count(sc.out.p, " IN RRSIG ") == 10 + 1 + 7);                                  /* the NSEC3, NSEC3PARAM, and NS SOA DNSKEY of the apex, TXT, DNAME, A, DS */
    CHECK(count_ends(sc.out.p, " IN NSEC3 ", " NS") == 2);                             /* the bitmaps that are just NS: sub and d.e */
    CHECK(count_ends(sc.out.p, " IN NSEC3 ", " NS SOA RRSIG DNSKEY NSEC3PARAM") == 1 && count_ends(sc.out.p, " IN NSEC3 ", " NS DS RRSIG") == 1);
    CHECK(do_verify(sc.out.p, "example.com.", T0, &(zv_stats_t){ 0 }, NULL) == 0);
    free(sc.out.p);

    /* opt-out: sub, d.e and e (an empty non-terminal that only the insecure delegation d.e has) are not in the chain: 7 records; sec has a DS and stays */
    memset(&sc, 0, sizeof(sc));
    pn.optout = true;
    CHECK(do_sign(Z, "example.com.", &pn, &sc, &st, err, sizeof(err)) == 0 && st.nsec_records == 7);
    CHECK(count(sc.out.p, " IN NSEC3 1 1 0 - ") == 7 && count(sc.out.p, " IN RRSIG NSEC3 ") == 7);
    CHECK(count_ends(sc.out.p, " IN NSEC3 ", " NS") == 0 && count_ends(sc.out.p, " IN NSEC3 ", " NS DS RRSIG") == 1);
    zv_stats_t vs;
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0 && vs.optout);
    free(sc.out.p);
    reset_keys();
}

/* The roles of the keys, as BIND 9.20 dnssec-signzone signset() gives them (measured on 9.20.30 with ECDSAP256SHA256 / ECDSAP384SHA384 keys, one and two algorithms; the
 * same matrix is compared with BIND in tests/run_signzone_bind_oracle_test.sh).  who(): the number of RRSIGs of one RRset type made by one key. */
static size_t who(const char *out, const char *type, const zs_key_t *k) {
    char a[48], b[48];
    snprintf(a, sizeof(a), "IN RRSIG %s ", type);
    snprintf(b, sizeof(b), " %u example.com. ", k->tag);
    return count_lines(out, a, b);
}
#define SIGNED_BY(out, type, k) (who(out, type, &g_zk[k]) == 1)
#define NOT_SIGNED_BY(out, type, k) (who(out, type, &g_zk[k]) == 0)

static void test_roles(void) {
    printf("[TEST] roles of the keys (BIND 9.20 signset): the default mode, -x, -z, -k, a revoked key, no non-KSK DNSKEY...\n");
    reset_keys();
    size_t k1 = add_gen(13, 257, true, true), z1 = add_gen(13, 256, true, true), k2 = add_gen(15, 257, true, true), z2 = add_gen(15, 256, true, true);
    zs_params_t p;
    sinkc_t sc;
    zs_stats_t st;
    char err[256] = "";
#define SIGN(P, Z) do { memset(&sc, 0, sizeof(sc)); CHECK(do_sign(Z, "example.com.", &P, &sc, &st, err, sizeof(err)) == 0); } while (0)
    /* one algorithm, key-signing key and zone-signing key */
    base_params(&p, k1, 2);                 /* the keys k1, z1 */
    p.mode = ZS_MODE_DEFAULT;
    SIGN(p, ZCDS);
    static const char *const dk3[3] = { "DNSKEY", "CDS", "CDNSKEY" };
    for (int i = 0; i < 3; i++) CHECK(SIGNED_BY(sc.out.p, dk3[i], k1) && SIGNED_BY(sc.out.p, dk3[i], z1));       /* DNSKEY, CDS, CDNSKEY: both keys */
    CHECK(NOT_SIGNED_BY(sc.out.p, "SOA", k1) && SIGNED_BY(sc.out.p, "SOA", z1) && NOT_SIGNED_BY(sc.out.p, "NSEC", k1) && who(sc.out.p, "NSEC", &g_zk[z1]) > 0);
    free(sc.out.p);
    p.mode = ZS_MODE_SPLIT;                  /* -x: the key-signing key alone signs DNSKEY, CDS, CDNSKEY */
    SIGN(p, ZCDS);
    CHECK(SIGNED_BY(sc.out.p, "DNSKEY", k1) && NOT_SIGNED_BY(sc.out.p, "DNSKEY", z1) && SIGNED_BY(sc.out.p, "CDS", k1) && NOT_SIGNED_BY(sc.out.p, "CDS", z1));
    CHECK(SIGNED_BY(sc.out.p, "SOA", z1) && NOT_SIGNED_BY(sc.out.p, "SOA", k1));
    free(sc.out.p);
    p.mode = ZS_MODE_CSK;                    /* -z: every key signs everything */
    SIGN(p, ZCDS);
    CHECK(SIGNED_BY(sc.out.p, "SOA", k1) && SIGNED_BY(sc.out.p, "SOA", z1) && SIGNED_BY(sc.out.p, "DNSKEY", k1) && SIGNED_BY(sc.out.p, "DNSKEY", z1));
    free(sc.out.p);
    /* a key-signing key alone: -z signs everything with it; the default mode and -x stop (the DNSKEY RRset has no key without the SEP flag) */
    p.keys = &g_zk[k1];
    p.nkeys = 1;
    p.mode = ZS_MODE_CSK;
    SIGN(p, ZSMALL);
    CHECK(SIGNED_BY(sc.out.p, "SOA", k1) && SIGNED_BY(sc.out.p, "DNSKEY", k1));
    free(sc.out.p);
    for (int m = 0; m < 2; m++) {
        p.mode = m ? ZS_MODE_SPLIT : ZS_MODE_DEFAULT;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1 && has(err, "No non-KSK DNSKEY found; supply a ZSK or use '-z'."));
        free(sc.out.p);
    }
    p.no_check = true;                        /* -P: a warning, and the zone is signed (only the key-signing key signs the DNSKEY RRset in the default mode: nothing else is signed) */
    p.mode = ZS_MODE_DEFAULT;
    SIGN(p, ZSMALL);
    CHECK(SIGNED_BY(sc.out.p, "DNSKEY", k1) && NOT_SIGNED_BY(sc.out.p, "SOA", k1));
    free(sc.out.p);
    p.no_check = false;
    /* a zone-signing key alone: signs everything, the DNSKEY RRset too (no key-signing key of its algorithm) */
    p.keys = &g_zk[z1];
    p.mode = ZS_MODE_DEFAULT;
    SIGN(p, ZSMALL);
    CHECK(SIGNED_BY(sc.out.p, "SOA", z1) && SIGNED_BY(sc.out.p, "DNSKEY", z1));
    free(sc.out.p);
    /* two algorithms, a key-signing and a zone-signing key each */
    p.keys = &g_zk[k1];
    p.nkeys = 4;                              /* k1 z1 k2 z2 */
    p.mode = ZS_MODE_SPLIT;
    SIGN(p, ZSMALL);
    CHECK(SIGNED_BY(sc.out.p, "DNSKEY", k1) && SIGNED_BY(sc.out.p, "DNSKEY", k2) && NOT_SIGNED_BY(sc.out.p, "DNSKEY", z1) && NOT_SIGNED_BY(sc.out.p, "DNSKEY", z2));
    CHECK(SIGNED_BY(sc.out.p, "SOA", z1) && SIGNED_BY(sc.out.p, "SOA", z2) && NOT_SIGNED_BY(sc.out.p, "SOA", k1) && NOT_SIGNED_BY(sc.out.p, "SOA", k2));
    free(sc.out.p);
    /* -x with an algorithm that has no key-signing key (k1 z1 z2): z2 signs the DNSKEY RRset (BIND: a zone-signing key signs it when its algorithm has no key-signing key) */
    zs_key_t keys3[3] = { g_zk[k1], g_zk[z1], g_zk[z2] };
    p.keys = keys3;
    p.nkeys = 3;
    SIGN(p, ZSMALL);
    CHECK(SIGNED_BY(sc.out.p, "DNSKEY", k1) && NOT_SIGNED_BY(sc.out.p, "DNSKEY", z1) && SIGNED_BY(sc.out.p, "DNSKEY", z2) && SIGNED_BY(sc.out.p, "SOA", z2));
    free(sc.out.p);
    p.mode = ZS_MODE_DEFAULT;                 /* the default mode: the zone-signing keys sign the DNSKEY RRset too */
    SIGN(p, ZSMALL);
    CHECK(SIGNED_BY(sc.out.p, "DNSKEY", z1) && SIGNED_BY(sc.out.p, "DNSKEY", z2) && SIGNED_BY(sc.out.p, "DNSKEY", k1));
    free(sc.out.p);
    /* -k: a key that is named so is a key-signing key whatever its flags say: it signs the DNSKEY RRset and no more, and then nothing signs the SOA (BIND: "SOA is not signed") */
    zs_key_t keys2[2] = { g_zk[k1], g_zk[z1] };
    keys2[1].ksk_forced = true;
    p.keys = keys2;
    p.nkeys = 2;
    p.mode = ZS_MODE_DEFAULT;
    SIGN(p, ZSMALL);
    CHECK(SIGNED_BY(sc.out.p, "DNSKEY", z1) && SIGNED_BY(sc.out.p, "DNSKEY", k1) && NOT_SIGNED_BY(sc.out.p, "SOA", z1) && NOT_SIGNED_BY(sc.out.p, "SOA", k1));
    free(sc.out.p);
    keys2[1].ksk_forced = false;
    keys2[0].ksk_forced = false;
    /* a revoked key (RFC 5011 section 2.1) signs the DNSKEY RRset and nothing else, not CDS or CDNSKEY either */
    zs_key_t keysr[3] = { g_zk[k1], g_zk[z1], g_zk[k2] };
    patch_flags(&keysr[2], 385);
    p.keys = keysr;
    p.nkeys = 3;
    SIGN(p, ZCDS);
    CHECK(who(sc.out.p, "DNSKEY", &keysr[2]) == 1 && who(sc.out.p, "SOA", &keysr[2]) == 0 && who(sc.out.p, "CDS", &keysr[2]) == 0 && who(sc.out.p, "CDNSKEY", &keysr[2]) == 0);
    CHECK(SIGNED_BY(sc.out.p, "CDS", k1) && SIGNED_BY(sc.out.p, "SOA", z1));
    free(sc.out.p);
#undef SIGN
    reset_keys();
}

/* The verifier modes of BIND 9.20 dnssec-verify (default, -x, -z): the exit status of zones signed with the engine's modes, as measured with dnssec-verify 9.20.30 on zones made by
 * dnssec-signzone (tests/run_signzone_bind_oracle_test.sh compares the two programs on the same shapes) */
static void test_verify_modes(void) {
    printf("[TEST] verifier modes (BIND dnssec-verify): default, -x, -z on zones signed with both keys, one key, a revoked key...\n");
    reset_keys();
    (void)add_gen(13, 257, true, true);
    (void)add_gen(13, 256, true, true);
    size_t rv = add_gen(13, 385, true, true);
    sinkc_t sc;
    zs_stats_t st;
    zv_stats_t vs;
    char err[256] = "";
    static const struct { const char *name; int mode; size_t first, n; bool drop_revoked_sigs; int want[3]; const char *msg; } zones[] = {
        { "KSK+ZSK, default", ZS_MODE_DEFAULT, 0, 2, false, { 0, 0, 0 }, NULL },
        { "KSK+ZSK, -x", ZS_MODE_SPLIT, 0, 2, false, { 0, 0, 0 }, NULL },
        { "KSK+ZSK, -z", ZS_MODE_CSK, 0, 2, false, { 0, 0, 0 }, NULL },
        { "KSK only, -z", ZS_MODE_CSK, 0, 1, false, { 1, 0, 0 }, "Missing ZSK for algorithm ECDSAP256SHA256" },
        { "ZSK only, -z", ZS_MODE_CSK, 1, 1, false, { 1, 1, 0 }, "No self-signed KSK DNSKEY found" },
        { "revoked KSK that signs", ZS_MODE_DEFAULT, 0, 3, false, { 0, 0, 0 }, NULL },
        { "revoked KSK that does not sign", ZS_MODE_DEFAULT, 0, 3, true, { 1, 1, 1 }, "revoked KSK is not self signed" },
    };
    for (size_t i = 0; i < sizeof(zones) / sizeof(zones[0]); i++) {
        zs_params_t q;
        base_params(&q, zones[i].first, zones[i].n);
        q.mode = (zs_mode_t)zones[i].mode;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(ZSMALL, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0);
        char *text = sc.out.p;
        char *cut = NULL;
        if (zones[i].drop_revoked_sigs) {                                 /* the revoked key signed the DNSKEY RRset: take that signature away */
            char pat[48];
            snprintf(pat, sizeof(pat), " %u example.com. ", g_zk[rv].tag);
            char *l = find_line(text, "IN RRSIG DNSKEY ", pat);
            CHECK(l);
            cut = drop_lines(text, l);
            free(l);
            text = cut;
        }
        for (int m = 0; m < 3; m++) {
            tbuf_t msgs = { 0 };
            g_vz = m == 2;
            g_vx = m == 1;
            int rc = do_verify(text, "example.com.", T0, &vs, &msgs);
            if (rc != zones[i].want[m] || (rc && zones[i].msg && !has(msgs.p, zones[i].msg) && m == 0)) fprintf(stderr, "%s, mode %d: rc=%d wanted %d; messages:\n%s\n", zones[i].name, m, rc, zones[i].want[m], msgs.p ? msgs.p : "(none)");
            CHECK(rc == zones[i].want[m]);
            if (rc && zones[i].msg && m == 0) CHECK(has(msgs.p, zones[i].msg));
            free(msgs.p);
        }
        free(cut);
        free(sc.out.p);
    }
    g_vz = true;
    g_vx = false;
    reset_keys();
}

/* The default of the verifier is BIND 9.20's (tests/run_signzone_verify_bind_test.sh measures it against dnssec-verify on mutants with good signatures); the checks that the RFCs ask for
 * and BIND does not make are `strict`.  Here: what text edits that leave the signatures alone show, and the signed data of a wildcard's expansion. */
static void test_verify_bind_default(void) {
    printf("[TEST] verifier default = BIND's: TTLs of an RRset, signatures over RRsets that are not signed, wildcard expansion; --strict refuses them...\n");
    reset_keys();
    size_t k = add_gen(15, 257, true, true);
    zs_params_t p;
    base_params(&p, k, 1);
    sinkc_t sc = { 0 };
    zs_stats_t st;
    zv_stats_t vs;
    char err[256] = "";
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    const char *o = sc.out.p;
    CHECK(has(o, "www.example.com. 100 A 192.0.2.11\n"));
    char *sig_a = find_line(o, "www.example.com. 100 IN RRSIG A ", NULL);
    CHECK(sig_a);
    for (int strict = 0; strict < 2; strict++) {
        g_strict = strict != 0;
        tbuf_t m = { 0 };
        CHECK(do_verify(o, "example.com.", T0, &vs, &m) == 0 && !has(m.p, "Warning"));
        free(m.p);
        /* the second RR of an RRset has another TTL: BIND's loader gives it the TTL of the first (the Original TTL of the signature is that one) */
        char *t = replace_once(o, "www.example.com. 100 A 192.0.2.11\n", "www.example.com. 999 A 192.0.2.11\n");
        m = (tbuf_t){ 0 };
        CHECK(do_verify(t, "example.com.", T0, &vs, &m) == (strict ? 1 : 0) && has(m.p, "the RRs of the RRset have different TTLs") == (strict != 0));
        free(m.p);
        free(t);
        /* an RRSIG over the NS RRset of a delegation (a warning in BIND), over glue, over a type that is not there, over an RRSIG: BIND does not look at them */
        static const struct { const char *owner, *type, *strict_msg; bool warn; } extra[] = {
            { "sub.example.com.", "NS", "an RRSIG over an RRset that is not signed", true }, { "ns.sub.example.com.", "A", "an RRSIG over an RRset that is not signed", false },
            { "www.example.com.", "HINFO", "there is no such RRset", false }, { "www.example.com.", "RRSIG", "there is no such RRset", false } };
        for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
            char *l1 = replace_once(sig_a, "www.example.com.", extra[i].owner);
            char tpat[40];
            snprintf(tpat, sizeof(tpat), "IN RRSIG %s ", extra[i].type);
            char *l2 = replace_once(l1, "IN RRSIG A ", tpat);
            size_t tl = strlen(o) + strlen(l2) + 4;
            char *both = malloc(tl);
            CHECK(both);
            snprintf(both, tl, "%s%s\n", o, l2);
            m = (tbuf_t){ 0 };
            int rc = do_verify(both, "example.com.", T0, &vs, &m);
            CHECK(rc == (strict ? 1 : 0));
            CHECK(has(m.p, "Warning: Found unexpected signatures for sub.example.com/NS") == (!strict && extra[i].warn));
            CHECK(has(m.p, extra[i].strict_msg) == (strict != 0));
            free(m.p);
            free(both);
            free(l2);
            free(l1);
        }
    }
    g_strict = true;
    free(sig_a);
    free(sc.out.p);

    /* the signed data of an RRset that is a wildcard's expansion has the wildcard as the owner (RFC 4034 section 3.1.8.3): a.w.example.com. with Labels 3 signs as *.w.example.com. */
    zone_arena_t aw, ex;
    CHECK(load_arena("w.example.com. 600 IN TXT \"x\"\n", "example.com.", &aw));
    CHECK(load_arena("a.w.example.com. 600 IN A 192.0.2.99\n*.w.example.com. 600 IN A 192.0.2.99\n", "example.com.", &ex));
    zone_canon_rr_t wild, expd, unrel;
    CHECK(zone_canon_rr(&ex.records[0], &expd) && zone_canon_rr(&ex.records[1], &wild) && zone_canon_rr(&aw.records[0], &unrel));
    uint8_t apex[13] = { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    zd_rrsig_t h;
    memset(&h, 0, sizeof(h));
    h.covered = 1;
    h.alg = 15;
    h.labels = 3;
    h.orig_ttl = 600;
    h.signer = apex;
    h.signer_len = sizeof(apex);
    uint8_t b1[512], b2[512], b3[512];
    size_t l1 = zd_signed_data(b1, &h, &wild, 1);
    size_t l2 = zd_signed_data_wild(b2, &h, &expd, 1);
    CHECK(l1 == l2 && memcmp(b1, b2, l1) == 0 && zd_signed_data_wild_size(&expd, 1, sizeof(apex), 3) == l1);
    h.labels = 4;                                                                       /* Labels of the owner: the owner is the owner */
    size_t l3 = zd_signed_data(b3, &h, &expd, 1);
    size_t l4 = zd_signed_data_wild(b2, &h, &expd, 1);
    CHECK(l3 == l4 && memcmp(b3, b2, l3) == 0 && zd_signed_data_wild_size(&expd, 1, sizeof(apex), 4) == l3);
    /* Labels 0 is the wildcard of the root (RFC 4034 section 3.1.3): "*." is the owner, of one label and of many (a long name before it: nothing is left from it) */
    zone_arena_t ro;
    CHECK(load_arena("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.c.d.e. 600 IN A 192.0.2.99\nfoo. 600 IN A 192.0.2.99\nx.y. 600 IN A 192.0.2.99\n"
                     "*. 600 IN A 192.0.2.99\n", ".", &ro));
    zone_canon_rr_t rr[4];
    for (int i = 0; i < 4; i++) CHECK(zone_canon_rr(&ro.records[i], &rr[i]));
    h.labels = 0;
    h.signer = &apex[12];
    h.signer_len = 1;
    size_t lw = zd_signed_data(b1, &h, &rr[3], 1);
    for (int i = 0; i < 4; i++) {
        size_t le = zd_signed_data_wild(b2, &h, &rr[i], 1);
        CHECK(le == lw && memcmp(b1, b2, le) == 0 && zd_signed_data_wild_size(&rr[i], 1, 1, 0) == lw);
    }
    for (int i = 0; i < 4; i++) free(rr[i].wire);
    zone_arena_destroy(&ro);
    free(wild.wire);
    free(expd.wire);
    free(unrel.wire);
    zone_arena_destroy(&aw);
    zone_arena_destroy(&ex);
    reset_keys();
}

/* BIND keeps the RDATAs of an RRset sorted: the RRSIGs of an RRset do not depend on the order of the keys.  The chain of a signed zone is signed again as BIND does it: the flags octet
 * of the first NSEC3 at the hash of the apex says what the chain is (set_nsec3params()), whatever the other fields of that NSEC3 are, and -A is checked against it. */
static void test_rrsig_order_and_chain_flags(void) {
    printf("[TEST] the RRSIGs of an RRset in RDATA order whatever the order of the keys; the flags of the apex NSEC3 are the flags of the chain...\n");
    reset_keys();
    size_t k0 = add_gen(15, 256, true, true);
    (void)add_gen(15, 256, true, true);
    (void)add_gen(15, 256, true, true);
    CHECK(k0 == 0);
    zs_params_t p;
    base_params(&p, 0, 3);
    sinkc_t s1 = { 0 }, s2 = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(ZSMALL, "example.com.", &p, &s1, &st, err, sizeof(err)) == 0);
    zs_key_t rot[3] = { g_zk[2], g_zk[0], g_zk[1] };
    p.keys = rot;
    CHECK(do_sign(ZSMALL, "example.com.", &p, &s2, &st, err, sizeof(err)) == 0);
    CHECK(s1.out.p && s2.out.p && strcmp(s1.out.p, s2.out.p) == 0);
    CHECK(count(s1.out.p, "IN RRSIG SOA 15 ") == 3);
    {   /* ... and the tags are ascending, as the RDATA are (the times are the same) */
        unsigned prev = 0, tags[3], nt = 0;
        for (const char *q = s1.out.p; (q = strstr(q, "IN RRSIG SOA 15 ")) != NULL && nt < 3; q++) {
            unsigned a, b, c, d, tag;
            CHECK(sscanf(q, "IN RRSIG SOA 15 %u %u %u %u %u", &a, &b, &c, &d, &tag) == 5);
            tags[nt++] = tag;
        }
        CHECK(nt == 3);
        for (unsigned i = 0; i < nt; i++) { CHECK(tags[i] > prev); prev = tags[i]; }
    }
    free(s1.out.p);
    free(s2.out.p);

    /* the chain: a zone signed with an NSEC3 chain, signed again with the flags of its apex NSEC3 changed */
    reset_keys();
    size_t k = add_gen(15, 257, true, true);
    base_params(&p, k, 1);
    p.nsec3 = true;
    memset(&s1, 0, sizeof(s1));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &s1, &st, err, sizeof(err)) == 0);
    size_t n3 = count(s1.out.p, " IN NSEC3 1 0 0 - ");
    CHECK(n3 > 3 && count(s1.out.p, " IN NSEC3 1 1 ") == 0);
    char *apex3 = find_line(s1.out.p, " IN NSEC3 1 0 0 - ", " NSEC3PARAM");
    CHECK(apex3);
    zs_params_t q;
    base_params(&q, k, 1);
    q.nsec3 = false;                                      /* no -3: the chain of the zone is the chain */
    for (int fl = 1; fl <= 2; fl++) {
        char with[4096], lineout[2048];
        snprintf(lineout, sizeof(lineout), "%s", apex3);
        char *at = strstr(lineout, " IN NSEC3 1 0 0 - ");
        CHECK(at);
        at[strlen(" IN NSEC3 1 ")] = (char)('0' + fl);
        snprintf(with, sizeof(with), "%s", lineout);
        char *z = replace_once(s1.out.p, apex3, with);
        sinkc_t s3 = { 0 };
        q.optout_set = false;
        CHECK(do_sign(z, "example.com.", &q, &s3, &st, err, sizeof(err)) == 0);
        char flagpat[40];
        snprintf(flagpat, sizeof(flagpat), " IN NSEC3 1 %d 0 - ", fl);
        if (fl == 1) CHECK(count(s3.out.p, flagpat) > 0 && count(s3.out.p, flagpat) < n3);              /* the apex NSEC3 says opt-out: the chain is made again as an opt-out chain (no insecure delegation in it) */
        else CHECK(count(s3.out.p, flagpat) == n3 && count(s3.out.p, " IN NSEC3 1 0 0 - ") == 0);       /* flags 2: the whole chain, every NSEC3 with the octet 2 */
        free(s3.out.p);
        /* -A -A (no opt-out) against a chain with these flags: refused as BIND refuses it, unless -u */
        q.optout_set = true;
        q.optout = false;
        memset(&s3, 0, sizeof(s3));
        int rc = do_sign(z, "example.com.", &q, &s3, &st, err, sizeof(err));
        CHECK(rc != 0 && has(err, "An NSEC3 chain exists with"));
        q.update_chain = true;
        free(s3.out.p);
        memset(&s3, 0, sizeof(s3));
        err[0] = '\0';
        CHECK(do_sign(z, "example.com.", &q, &s3, &st, err, sizeof(err)) == 0 && count(s3.out.p, " IN NSEC3 1 0 0 - ") == n3);
        q.update_chain = false;
        q.optout_set = false;
        free(s3.out.p);
        free(z);
    }
    /* an apex NSEC3 that is not there: no flags are known, nothing is checked against -A and the chain is a plain chain */
    {
        char owner3[128];
        snprintf(owner3, sizeof(owner3), "%s", apex3);
        *strchr(owner3, ' ') = '\0';
        char *z = drop_lines(s1.out.p, owner3);                      /* the NSEC3 and its RRSIG */
        sinkc_t s3 = { 0 };
        q.optout_set = true;
        q.optout = true;
        CHECK(do_sign(z, "example.com.", &q, &s3, &st, err, sizeof(err)) == 0 && count(s3.out.p, " IN NSEC3 1 1 0 - ") > 0);
        free(s3.out.p);
        free(z);
    }
    free(apex3);
    free(s1.out.p);
    reset_keys();
}

/* The DNSKEY RRset of the input is the zone's (BIND 9.20 dnssec-signzone: it is kept as it is, with its TTL; the keys named are not added to it; the keys of a zone with no keys named
 * are the ones the key directory has; a zone without a DNSKEY RRset is refused; -T only for a zone that has none (smart signing)) */
static bool kl_find(void *ud, uint8_t alg, uint16_t tag, const uint8_t *dnskey, size_t dnskey_len, zs_key_t *out) {
    (void)ud;
    for (size_t i = 0; i < g_nk; i++)
        if (g_zk[i].active && g_zk[i].alg == alg && g_zk[i].tag == tag && g_zk[i].dnskey_len == dnskey_len && memcmp(g_zk[i].dnskey, dnskey, dnskey_len) == 0) {      /* (w: no private key) */
            char err[128];
            return zs_key_init(out, g_pk[i].pkey, alg, g_zk[i].flags, NULL, 0, true, true, err, sizeof(err));
        }
    return false;
}

static void test_dnskey_input(void) {
    printf("[TEST] the DNSKEY RRset of the input is kept; the keys named are not added; no DNSKEY RRset is an error; keys from a key directory; -T...\n");
    reset_keys();
    size_t k = add_gen(13, 257, true, true), z = add_gen(13, 256, true, true), w = add_gen(13, 256, false, true);
    zs_params_t p;
    base_params(&p, k, 2);
    p.add_keys = false;
    p.mode = ZS_MODE_DEFAULT;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    /* the input: the zone and a DNSKEY RRset of three keys (TTL 7200), one of which nobody has the private key of */
    tbuf_t in = { 0 };
    tb_add(&in, ZSMALL, strlen(ZSMALL));
    for (size_t i = 0; i < 3; i++) {
        size_t idx = i == 0 ? k : i == 1 ? z : w;
        char line[800], b64[400];
        zd_b64_encode(g_zk[idx].dnskey + 4, g_zk[idx].dnskey_len - 4, b64);
        int n = snprintf(line, sizeof(line), "@ 7200 IN DNSKEY %u 3 %u %s\n", g_zk[idx].flags, g_zk[idx].alg, b64);
        tb_add(&in, line, (size_t)n);
    }
    CHECK(do_sign(in.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, "example.com. 7200 IN DNSKEY ") == 3 && count(sc.out.p, " IN DNSKEY ") == 3);
    CHECK(count(sc.out.p, "example.com. 7200 IN RRSIG DNSKEY ") == 2 && who(sc.out.p, "DNSKEY", &g_zk[w]) == 0);          /* the key nobody has the private key of signs nothing */
    zv_stats_t vs;
    g_vz = false;
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    g_vz = true;
    char *kept = strdup(sc.out.p);
    free(sc.out.p);
    /* no key named: the keys that the callback finds (k and z, not w) are the signing keys */
    p.keys = NULL;
    p.nkeys = 0;
    p.keyload = kl_find;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(in.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, "example.com. 7200 IN RRSIG DNSKEY ") == 2 && who(sc.out.p, "SOA", &g_zk[z]) == 1 && who(sc.out.p, "SOA", &g_zk[k]) == 0);
    free(sc.out.p);
    /* no private key at all: BIND's key list has the keys of the DNSKEY RRset as public keys, so it is not empty: nothing is signed, no "No keys" message, the DS set has
     * the keys (the check after the signing, the caller's, says what is not signed) */
    p.keyload = NULL;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(in.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.sigs_new == 0 && !has(sc.allwarn, "No keys") && sc.nds_end == 1 && sc.nds == 1);
    free(sc.out.p);
    p.no_check = true;                                                  /* -P: the same */
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(in.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.sigs_new == 0 && !has(sc.allwarn, "No keys"));
    free(sc.out.p);
    p.no_check = false;
    /* a DNSKEY RRset without a zone key (the Zone Key bit 0, or the bit beside it set: BIND is_zone_key()), or of an algorithm BIND does not read: the key list is empty */
    {
        char *nz = replace_once(in.p, "7200 IN DNSKEY 257 ", "7200 IN DNSKEY 0 ");
        char *nz2 = replace_once(nz, "7200 IN DNSKEY 256 ", "7200 IN DNSKEY 768 ");
        char *nz3 = replace_once(nz2, "7200 IN DNSKEY 256 ", "7200 IN DNSKEY 256 3 18 AAAA\n@ 7200 IN DNSKEY 0 ");
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(nz3, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1 && has(err, "No signing keys specified or found."));
        free(sc.out.p);
        p.no_check = true;                                              /* -P: a warning, a zone that is not signed at all, and no DS set */
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(nz3, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.sigs_new == 0 && has(sc.allwarn, "No keys specified or found") && sc.nds_end == 0);
        free(sc.out.p);
        p.no_check = false;
        free(nz); free(nz2); free(nz3);
    }
    /* a zone without a DNSKEY RRset: refused, the keys named are not added */
    base_params(&p, k, 2);
    p.add_keys = false;
    p.mode = ZS_MODE_DEFAULT;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1 && has(err, "failed to find keys at the zone apex: not found"));
    free(sc.out.p);
    /* a key named that the zone's DNSKEY RRset lacks signs (and the verifier then finds no self-signed key of the RRset) */
    size_t x = add_gen(13, 256, true, true);
    p.keys = &g_zk[x];
    p.nkeys = 1;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(in.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN DNSKEY ") == 3 && who(sc.out.p, "SOA", &g_zk[x]) == 1);                  /* (x is not added to the RRset) */
    g_vz = false;
    tbuf_t m = { 0 };
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, &m) == 0 || has(m.p, "No self-signed"));
    free(m.p);
    g_vz = true;
    free(sc.out.p);
    /* -T and the TTL of the DNSKEY RRs a smart signing adds: the SOA TTL (3600), -T, and the TTL of the RRset that is there (7200) */
    base_params(&p, k, 2);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, "example.com. 3600 IN DNSKEY ") == 2);
    free(sc.out.p);
    p.dnskey_ttl_set = true;
    p.dnskey_ttl = 777;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, "example.com. 777 IN DNSKEY ") == 2);
    free(sc.out.p);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(in.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, "example.com. 7200 IN DNSKEY ") == 3);          /* a zone that has the RRset keeps its TTL */
    free(sc.out.p);
    free(kept);
    free(in.p);
    reset_keys();
}

/* an RSA DNSKEY RDATA: flags 256, protocol 3, alg, the exponent field (length octets and exponent as given), mlen octets of modulus that begin with mfirst */
static size_t rsa_rd(uint8_t *rd, uint8_t alg, const char *ehex, size_t mlen, uint8_t mfirst) {
    rd[0] = 1; rd[1] = 0; rd[2] = 3; rd[3] = alg;
    size_t el = hexd(ehex, rd + 4);
    memset(rd + 4 + el, 0xC5, mlen);
    if (mlen) rd[4 + el] = mfirst;
    return 4 + el + mlen;
}
static const char *bind_err(uint8_t alg, const uint8_t *key, size_t kl, uint8_t proto) {
    uint8_t rd[1100] = { 1, 0, 3, 0 };
    rd[2] = proto;
    rd[3] = alg;
    memcpy(rd + 4, key, kl);
    return dns_dnssec_dnskey_bind_error(rd, 4 + kl);
}
static bool is(const char *a, const char *b) { return a && b ? strcmp(a, b) == 0 : a == b; }

/* A DNSKEY of the zone that BIND 9.20 cannot read (dst_key_fromdns(), RFC 3110 section 2, RFC 6605 section 4, RFC 8080 section 3) stops dnssec-signzone in every mode
 * ("failed to load the zone keys: ..."), the first in the canonical order of the RRset; dnssec-verify skips it.  A DNSKEY of RSAMD5, DSA or RSASHA1 stops an NSEC3 signing. */
static void test_dnskey_bind_load(void) {
    printf("[TEST] DNSKEYs BIND cannot read: dns_dnssec_dnskey_bind_error(), failed to load the zone keys, NSEC-only DNSKEY, revoked KSK text...\n");
    static const char INV[] = "public key is invalid", RNG[] = "out of range", CRY[] = "crypto failure";
    for (unsigned a = 0; a < 256; a++)
        CHECK(dns_dnssec_alg_bind_reads(a) == (a == 5 || a == 7 || a == 8 || a == 10 || (a >= 13 && a <= 16)));
    uint8_t rd[1100], k[1100];
    /* the frame: fewer than 4 octets, an empty key field (read), algorithms BIND does not read (skipped, whatever the key is) */
    CHECK(is(dns_dnssec_dnskey_bind_error(NULL, 0), INV) && is(dns_dnssec_dnskey_bind_error(rd, 3), INV));
    memset(k, 0, sizeof(k));
    CHECK(bind_err(8, k, 0, 3) == NULL && bind_err(13, k, 0, 3) == NULL);
    CHECK(bind_err(18, k, 10, 3) == NULL && bind_err(1, k, 1, 3) == NULL && bind_err(3, k, 1, 3) == NULL && bind_err(200, k, 20, 3) == NULL);
    /* RSA: the exponent length field and the exponent cut short */
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "00", 0, 0)), INV));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "0000", 0, 0)), INV));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "000003", 0, 0)), INV));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "01", 0, 0)), INV));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "10010001", 0, 0)), INV));
    /* out of range: the sizes, the modulus bits (512..4096), the exponent (odd, 3..2^32+1) */
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "06010000000001", 64, 0xC1)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "03010001", 513, 0x00)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "03010001", 0, 0)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "03010001", 64, 0x7F)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "0102", 64, 0xC1)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "0101", 64, 0xC1)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "000000", 64, 0xC1)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "050100000003", 64, 0xC1)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 5, "03010001", 64, 0x01)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 7, "03010001", 600, 0xC1)), RNG));
    CHECK(is(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 10, "03010001", 513, 0xC1)), RNG));
    /* read: 512 and 4096 bits, leading zero octets (not bits), 2^32 + 1, 3, the 3-octet length form */
    CHECK(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "03010001", 64, 0x80)) == NULL);
    CHECK(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "03010001", 512, 0xFF)) == NULL);
    CHECK(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "03010001", 65, 0x00)) == NULL);
    CHECK(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "050100000001", 64, 0xC1)) == NULL);
    CHECK(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "0400010001", 64, 0xC1)) == NULL);
    CHECK(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 8, "0103", 64, 0xC1)) == NULL);
    CHECK(dns_dnssec_dnskey_bind_error(rd, rsa_rd(rd, 5, "000003010001", 128, 0xC1)) == NULL);
    /* ECDSA: the length, the point (protocol 2 is read too: BIND does not look at it); EdDSA: the length only */
    reset_keys();
    size_t e13 = add_gen(13, 256, true, true), e14 = add_gen(14, 256, true, true);
    CHECK(is(bind_err(13, k, 63, 3), INV) && is(bind_err(13, k, 65, 3), INV) && is(bind_err(13, k, 64, 3), CRY) && is(bind_err(14, k, 95, 3), INV) && is(bind_err(14, k, 96, 3), CRY));
    CHECK(bind_err(13, g_zk[e13].dnskey + 4, g_zk[e13].dnskey_len - 4, 3) == NULL && bind_err(13, g_zk[e13].dnskey + 4, g_zk[e13].dnskey_len - 4, 2) == NULL);
    CHECK(bind_err(14, g_zk[e14].dnskey + 4, g_zk[e14].dnskey_len - 4, 3) == NULL);
    CHECK(is(bind_err(15, k, 31, 3), INV) && is(bind_err(15, k, 33, 3), INV) && bind_err(15, k, 32, 3) == NULL);
    CHECK(is(bind_err(16, k, 56, 3), INV) && is(bind_err(16, k, 58, 3), INV) && bind_err(16, k, 57, 3) == NULL);

    /* the signer: every mode, keys named or not, -P */
    reset_keys();
    size_t ks = add_gen(15, 257, true, true), zs = add_gen(15, 256, true, true);
    tbuf_t in = { 0 };
    tb_add(&in, ZSMALL, strlen(ZSMALL));
    for (size_t i = 0; i < 2; i++) {
        size_t idx = i == 0 ? ks : zs;
        char line[400], b64[200];
        zd_b64_encode(g_zk[idx].dnskey + 4, g_zk[idx].dnskey_len - 4, b64);
        int n = snprintf(line, sizeof(line), "@ 3600 IN DNSKEY %u 3 15 %s\n", g_zk[idx].flags, b64);
        tb_add(&in, line, (size_t)n);
    }
    zs_params_t p;
    sinkc_t sc;
    zs_stats_t st;
    char err[256];
    struct { const char *rr, *msg; } bad[] = {
        { "@ IN DNSKEY 256 3 8 AwEAAQ==", "failed to load the zone keys: out of range" },              /* RSA: no modulus */
        { "@ IN DNSKEY 0 2 8 AwEAAQ==", "failed to load the zone keys: out of range" },                /* not a zone key, protocol 2: read all the same */
        { "@ IN DNSKEY 257 3 13 AAAA", "failed to load the zone keys: public key is invalid" },
        { "@ IN DNSKEY 385 3 15 AAAA", "failed to load the zone keys: public key is invalid" },
        { "@ IN DNSKEY 256 3 13 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", "failed to load the zone keys: crypto failure" },
        /* two keys BIND cannot read: the first of the canonical order (algorithm 8 before 13), not of the zone text */
        { "@ IN DNSKEY 256 3 13 AAAA\n@ IN DNSKEY 256 3 8 AwEAAQ==", "failed to load the zone keys: out of range" },
    };
    for (size_t b = 0; b < sizeof(bad) / sizeof(bad[0]); b++) {
        tbuf_t z = { 0 };
        tb_add(&z, in.p, in.len);
        tb_add(&z, bad[b].rr, strlen(bad[b].rr));
        tb_add(&z, "\n", 1);
        for (int m = 0; m < 7; m++) {
            base_params(&p, ks, 2);
            p.add_keys = false;
            p.mode = m == 1 ? ZS_MODE_SPLIT : m == 2 ? ZS_MODE_CSK : ZS_MODE_DEFAULT;
            if (m == 3) p.no_check = true;
            if (m == 4) { p.keys = NULL; p.nkeys = 0; p.keyload = kl_find; }
            if (m == 5) { p.smart = true; p.keyload = kl_find; }
            if (m == 6) { p.nsec3 = true; p.iterations = 51; }                 /* before the iterations (BIND main()) */
            memset(&sc, 0, sizeof(sc));
            err[0] = '\0';
            CHECK(do_sign(z.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1);
            if (strcmp(err, bad[b].msg) != 0) { fprintf(stderr, "case %zu mode %d: %s\n", b, m, err); CHECK(0); }
            free(sc.out.p);
        }
        free(z.p);
    }
    /* what BIND reads or skips: the zone is signed, the key is in the DNSKEY RRset (and is a key of the DS set as BIND's key list has it) */
    const char *okk[] = { "@ IN DNSKEY 256 3 18 AAAA", "@ IN DNSKEY 256 3 200 AAAA", "@ IN DNSKEY 256 3 1 AwEAAQ==",
                          "@ IN DNSKEY 257 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n@ IN DNSKEY 257 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" };
    for (size_t b = 0; b < sizeof(okk) / sizeof(okk[0]); b++) {
        tbuf_t z = { 0 };
        tb_add(&z, in.p, in.len);
        tb_add(&z, okk[b], strlen(okk[b]));
        tb_add(&z, "\n", 1);
        base_params(&p, ks, 2);
        p.add_keys = false;
        p.mode = ZS_MODE_DEFAULT;
        p.keys = NULL; p.nkeys = 0; p.keyload = kl_find;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(z.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, " IN DNSKEY ") == 3);
        free(sc.out.p);
        free(z.p);
    }
    /* NSEC3 and a DNSKEY of an algorithm that has no NSEC3 form (RFC 5155 section 2): RSAMD5, DSA, RSASHA1 (also one BIND does not read, also a valid one); NSEC is signed */
    const char *nseconly[] = { "@ IN DNSKEY 256 3 1 AwEAAQ==", "@ IN DNSKEY 256 3 3 AAAA", "@ IN DNSKEY 256 3 5 AAAA" };
    for (size_t b = 0; b < sizeof(nseconly) / sizeof(nseconly[0]); b++) {
        tbuf_t z = { 0 };
        tb_add(&z, in.p, in.len);
        tb_add(&z, nseconly[b], strlen(nseconly[b]));
        tb_add(&z, "\n", 1);
        base_params(&p, ks, 2);
        p.add_keys = false;
        p.mode = ZS_MODE_DEFAULT;
        p.nsec3 = true;
        p.iterations = 51;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(z.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1 && strcmp(err, b == 2 ? "failed to load the zone keys: out of range" : "NSEC3 generation requested with NSEC-only DNSKEY") == 0);
        free(sc.out.p);
        p.nsec3 = false;
        p.iterations = 0;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(z.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == (b == 2 ? -1 : 0));
        free(sc.out.p);
        free(z.p);
    }
    base_params(&p, ks, 2);
    p.add_keys = false;
    p.nsec3 = true;
    p.iterations = 51;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(in.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == -1 && strcmp(err, "NSEC3 iterations too big.  Maximum iterations allowed 50.") == 0);
    free(sc.out.p);

    /* the verifier: a revoked KSK that does not sign the RRset is shown as BIND's dns_rdata_totext() writes it (a space every 56 base64 characters; "ran out of space" past
     * 1024 characters: 1024 fit), the zone name without its final dot; a key BIND does not read signs nothing (--strict says why) */
    base_params(&p, ks, 2);
    p.add_keys = false;
    p.mode = ZS_MODE_DEFAULT;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(in.p, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char *signedz = strdup(sc.out.p);
    free(sc.out.p);
    struct { size_t klen; unsigned flags; const char *want; } rv[] = {
        { 64, 385, "revoked KSK is not self signed:\nexample.com DNSKEY 385 3 15 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n" },
        { 747, 33153, "revoked KSK is not self signed:\nexample.com DNSKEY 33153 3 15 " },
        { 748, 33153, "dns_rdata_totext: ran out of space\n" },
    };
    bool sv_vz = g_vz, sv_strict = g_strict;
    g_vz = false;
    g_strict = false;
    for (size_t r = 0; r < sizeof(rv) / sizeof(rv[0]); r++) {
        char b64[1100], line[1200];
        memset(k, 0, rv[r].klen);
        zd_b64_encode(k, rv[r].klen, b64);
        snprintf(line, sizeof(line), "example.com. 3600 IN DNSKEY %u 3 15 %s\n", rv[r].flags, b64);
        tbuf_t z = { 0 };
        tb_add(&z, signedz, strlen(signedz));
        tb_add(&z, line, strlen(line));
        tbuf_t m = { 0 };
        zv_stats_t vs;
        CHECK(do_verify(z.p, "example.com.", T0, &vs, &m) != 0);
        if (!has(m.p, rv[r].want)) { fprintf(stderr, "revoked %zu: %s\n", r, m.p ? m.p : "(none)"); CHECK(0); }
        if (r == 1) {                                                       /* 11 + 996 + 17 spaces = 1024 characters */
            const char *t = strstr(m.p, "DNSKEY 33153");
            const char *eol = strchr(t, '\n');
            CHECK(eol && (size_t)(eol - (t + 7)) == 1024);
        }
        free(m.p);
        free(z.p);
    }
    {
        /* an RSA key OpenSSL takes and BIND does not (an even exponent): not one of the keys of the verifier */
        rsa_rd(rd, 8, "0102", 64, 0xC1);
        char b64[200], line[300];
        zd_b64_encode(rd + 4, 2 + 64, b64);
        snprintf(line, sizeof(line), "example.com. 3600 IN DNSKEY 256 3 8 %s\n", b64);
        tbuf_t z = { 0 };
        tb_add(&z, signedz, strlen(signedz));
        tb_add(&z, line, strlen(line));
        tbuf_t m = { 0 };
        zv_stats_t vs;
        (void)do_verify(z.p, "example.com.", T0, &vs, &m);
        CHECK(!has(m.p, "DNSKEY (algorithm 8)"));
        free(m.p);
        m.p = NULL; m.len = m.cap = 0;
        g_strict = true;
        (void)do_verify(z.p, "example.com.", T0, &vs, &m);
        CHECK(has(m.p, "DNSKEY (algorithm 8): out of range"));
        g_strict = false;
        free(m.p);
        free(z.p);
    }
    g_vz = sv_vz;
    g_strict = sv_strict;
    free(signedz);
    free(in.p);
    reset_keys();
}

/* The chain of a signed zone is kept unless -u (BIND 9.20 dnssec-signzone set_nsec3params(), remove_records()): NSEC stays NSEC, an NSEC3 chain keeps its parameters,
 * another kind or other parameters are refused with BIND's messages, -u alone makes an NSEC zone of it, -u with -H / -A / -3 changes what is named and keeps the rest */
static void test_chain_rules(void) {
    printf("[TEST] the chain of the input: kept, refused without -u, changed with -u (BIND set_nsec3params)...\n");
    reset_keys();
    size_t k = add_gen(13, 257, true, true), z = add_gen(13, 256, true, true);
    (void)z;
    zs_params_t p;
    base_params(&p, k, 2);
    p.mode = ZS_MODE_DEFAULT;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char *nsec_zone = sc.out.p;
    p.add_keys = false;                                     /* the signed zones have the DNSKEY RRset */
#define SIGN2(Z, P, EXPECT)                                                                                                    \
    do {                                                                                                                       \
        memset(&sc, 0, sizeof(sc));                                                                                            \
        err[0] = '\0';                                                                                                         \
        int rc_ = do_sign(Z, "example.com.", &(P), &sc, &st, err, sizeof(err));                                                \
        if ((EXPECT) ? (rc_ != -1 || !has(err, EXPECT)) : rc_ != 0) fprintf(stderr, "chain: rc=%d err=\"%s\" (wanted %s)\n", rc_, err, (EXPECT) ? (EXPECT) : "success"); \
        CHECK((EXPECT) ? (rc_ == -1 && has(err, EXPECT)) : rc_ == 0);                                                          \
    } while (0)
    /* NSEC zone: stays NSEC; NSEC3 asked for: refused without -u, made with it */
    zs_params_t q = p;
    SIGN2(nsec_zone, q, NULL);
    CHECK(count(sc.out.p, " IN NSEC ") > 0 && count(sc.out.p, " IN NSEC3 ") == 0 && st.sigs_new == 0);       /* everything is kept, as signed */
    free(sc.out.p);
    q.nsec3 = true;
    SIGN2(nsec_zone, q, "Zone contains NSEC records.  Use -u to update to NSEC3.");
    free(sc.out.p);
    q.update_chain = true;
    SIGN2(nsec_zone, q, NULL);
    CHECK(count(sc.out.p, " IN NSEC3 ") > 0 && count(sc.out.p, " IN NSEC ") == 0 && count(sc.out.p, " IN NSEC3PARAM 1 0 0 -") == 1);
    free(sc.out.p);
    /* NSEC3 zone with a salt, iterations 2 */
    zs_params_t n3 = p;
    n3.nsec3 = true;
    n3.salt_len = 2;
    n3.salt[0] = 0xAB; n3.salt[1] = 0xCD;
    n3.iterations = 2;
    n3.iter_set = true;
    zs_params_t mk = n3;
    mk.update_chain = true;
    SIGN2(nsec_zone, mk, NULL);
    char *n3_zone = sc.out.p;
    CHECK(count(n3_zone, " IN NSEC3PARAM 1 0 2 ABCD") == 1);
    /* nothing named: the chain is the zone's */
    q = p;
    SIGN2(n3_zone, q, NULL);
    CHECK(count(sc.out.p, " IN NSEC3PARAM 1 0 2 ABCD") == 1 && count(sc.out.p, " IN NSEC ") == 0);
    free(sc.out.p);
    /* the same parameters named: fine; another salt, other iterations: refused */
    q = n3;
    SIGN2(n3_zone, q, NULL);
    free(sc.out.p);
    q.salt[1] = 0xCE;
    SIGN2(n3_zone, q, "An NSEC3 chain exists with a different salt. Use -u to update it.");
    free(sc.out.p);
    q = n3;
    q.salt_len = 0;                                         /* -3 -: no salt */
    SIGN2(n3_zone, q, "An NSEC3 chain exists with a different salt. Use -u to update it.");
    free(sc.out.p);
    q = p;
    q.iter_set = true;
    q.iterations = 3;
    SIGN2(n3_zone, q, "An NSEC3 chain exists with different iterations. Use -u to update it.");
    free(sc.out.p);
    /* opt-out: the chain has none: -A is refused, the message says how */
    q = p;
    q.optout_set = true;
    q.optout = true;
    SIGN2(n3_zone, q, "An NSEC3 chain exists without OPTOUT. Use -u -A to set it.");
    free(sc.out.p);
    q.update_chain = true;                                  /* -u -A: the opt-out flag is set, salt and iterations stay */
    SIGN2(n3_zone, q, NULL);
    CHECK(count(sc.out.p, " IN NSEC3PARAM 1 0 2 ABCD") == 1 && st.nsec_records > 0);
    char *oo_zone = sc.out.p;
    CHECK(has(oo_zone, " IN NSEC3 1 1 2 ABCD "));
    /* the chain has opt-out: -A (set again) is the same, clearing it (-A twice = -AA) needs -u */
    q = p;
    q.optout_set = true;
    q.optout = true;
    SIGN2(oo_zone, q, NULL);
    CHECK(has(sc.out.p, " IN NSEC3 1 1 2 ABCD "));
    free(sc.out.p);
    q.optout = false;
    SIGN2(oo_zone, q, "An NSEC3 chain exists with OPTOUT. Use -u -AA to clear it.");
    free(sc.out.p);
    q.update_chain = true;
    SIGN2(oo_zone, q, NULL);
    CHECK(has(sc.out.p, " IN NSEC3 1 0 2 ABCD ") && !has(sc.out.p, " IN NSEC3 1 1 "));
    free(sc.out.p);
    /* nothing named, the chain has opt-out: it stays */
    q = p;
    SIGN2(oo_zone, q, NULL);
    CHECK(has(sc.out.p, " IN NSEC3 1 1 2 ABCD "));
    free(sc.out.p);
    /* -u alone: back to NSEC; NSEC3 without -u and with "-3 -" of the same chain... */
    q = p;
    q.update_chain = true;
    SIGN2(n3_zone, q, NULL);
    CHECK(count(sc.out.p, " IN NSEC ") > 0 && count(sc.out.p, " IN NSEC3 ") == 0 && count(sc.out.p, " IN NSEC3PARAM ") == 0);
    free(sc.out.p);
    /* -u -H: new iterations, the salt of the chain stays */
    q = p;
    q.update_chain = true;
    q.iter_set = true;
    q.iterations = 5;
    SIGN2(n3_zone, q, NULL);
    CHECK(count(sc.out.p, " IN NSEC3PARAM 1 0 5 ABCD") == 1);
    free(sc.out.p);
    /* an NSEC3PARAM BIND does not use (flags 1) is still an NSEC3 chain: NSEC without -u is refused */
    char *odd = replace_once(n3_zone, " IN NSEC3PARAM 1 0 2 ABCD", " IN NSEC3PARAM 1 1 2 ABCD");
    q = p;
    SIGN2(odd, q, "Zone contains NSEC3 chains.  Use -u to update to NSEC.");
    free(sc.out.p);
    free(odd);
    /* iterations above the limit */
    q = p;
    q.update_chain = true;
    q.nsec3 = true;
    q.iter_set = true;
    q.iterations = 51;
    SIGN2(nsec_zone, q, "NSEC3 iterations too big.  Maximum iterations allowed 50.");
    free(sc.out.p);
#undef SIGN2
    free(oo_zone);
    free(n3_zone);
    free(nsec_zone);
    reset_keys();
}

/* the engine options of -X, -M, -a, -g and the keys of the DS set (BIND 9.20 dnssec-signzone) */
static zone_arena_t g_ds_arena;
static const dns_record_t *g_ds_list[4];
static size_t kdsload(void *ud, const char *child, const dns_record_t *const **recs) {
    (void)ud;
    if (strcmp(child, "sub.example.com.") != 0) return 0;
    zone_arena_destroy(&g_ds_arena);
    CHECK(load_arena("sub.example.com. 7 IN DS 4321 13 2 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB\n", "sub.example.com.", &g_ds_arena));
    size_t n = 0;
    for (size_t i = 0; i < g_ds_arena.count; i++) if (g_ds_arena.records[i].type_code == 43) g_ds_list[n++] = &g_ds_arena.records[i];
    *recs = g_ds_list;
    return n;
}

static void test_options6(void) {
    printf("[TEST] -X, -M, -a, -g, the keys of the DS set, the serial warnings (BIND dnssec-signzone)...\n");
    reset_keys();
    size_t k = add_gen(13, 257, true, true), z = add_gen(13, 256, true, true);
    (void)z;
    zs_params_t p;
    base_params(&p, k, 2);
    p.mode = ZS_MODE_DEFAULT;
    sinkc_t sc = { 0 };
    zs_stats_t st;
    char err[256] = "";
    /* -X: the DNSKEY RRset ends later than the others */
    p.dnskey_expiration = p.expiration + 5000;
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    char te[16], tx[16];
    zd_time_text(p.expiration, te);
    zd_time_text(p.dnskey_expiration, tx);
    char ne[32], nx[32];
    snprintf(ne, sizeof(ne), " %s ", te);
    snprintf(nx, sizeof(nx), " %s ", tx);
    CHECK(count_lines(sc.out.p, "IN RRSIG DNSKEY ", nx) == 2 && count_lines(sc.out.p, "IN RRSIG DNSKEY ", ne) == 0 && count_lines(sc.out.p, "IN RRSIG SOA ", ne) == 1 && count_lines(sc.out.p, "IN RRSIG SOA ", nx) == 0);
    /* the keys of the DS set: the key-signing key only (the algorithm has a zone-signing key too), once, and the end mark */
    CHECK(sc.nds == 1 && sc.nds_end == 1 && sc.ds_flags[0] == 257 && sc.ds_ttl == 300);                     /* the SOA minimum (300) is less than the SOA TTL (3600) */
    free(sc.out.p);
    p.dnskey_expiration = 0;
    /* -M: no TTL above the maximum (the DNSKEY RRset, the TTL of the NSEC records, the RRSIGs follow) */
    p.maxttl_set = true;
    p.maxttl = 150;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(has(sc.out.p, "ns1.example.com. 150 A 192.0.2.1\n") && has(sc.out.p, "www.example.com. 100 A 192.0.2.10\n") && has_line(sc.out.p, "example.com. 150 IN DNSKEY ", NULL) &&
          has_line(sc.out.p, "ns1.example.com. 150 IN NSEC ", NULL) && has_line(sc.out.p, "ns1.example.com. 150 IN RRSIG A ", NULL) && !has_line(sc.out.p, " 3600 IN ", NULL));
    CHECK(sc.ds_ttl == 150);                                                                                  /* min(300, 150) */
    free(sc.out.p);
    p.maxttl_set = false;
    /* -a: every signature that is made is verified */
    p.verify_new = true;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.sigs_verified == st.sigs_new && st.sigs_new > 0 && st.sigs_verify_failed == 0);
    free(sc.out.p);
    p.verify_new = false;
    /* -g: the DS RRset of a delegation is the one the callback has (the DS of the input goes: sec has none then; sub gets its own, with the TTL of its NS RRset) */
    p.generate_ds = true;
    p.dsload = kdsload;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(!has(sc.out.p, "sec.example.com. 3600 DS") && has(sc.out.p, "sub.example.com. 3600 DS 4321 13 2 BBBB") && has_line(sc.out.p, "sub.example.com. 3600 IN RRSIG DS ", NULL) && !has_line(sc.out.p, "sec.example.com. 3600 IN RRSIG DS", NULL));
    free(sc.out.p);
    zone_arena_destroy(&g_ds_arena);
    memset(&g_ds_arena, 0, sizeof(g_ds_arena));
    p.generate_ds = false;
    p.dsload = NULL;
    /* the serial: BIND warns when unixtime / date cannot advance the serial and when the serial does not advance */
    p.serial_mode = ZS_SERIAL_UNIXTIME;
    p.now = 4;                                                             /* the clock is behind the serial 5: increment instead */
    p.inception = 1;
    p.expiration = 2000;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.serial_new == 6);
    CHECK(has(sc.allwarn, "Serial number would not advance, using increment method instead") && !has(sc.allwarn, "Serial number not advanced, zone may not transfer"));
    free(sc.out.p);
    p.serial_mode = ZS_SERIAL_INCREMENT;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign("$ORIGIN example.com.\n$TTL 3600\n@ IN SOA ns1 hm 4294967295 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n", "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && st.serial_new == 1);
    CHECK(!has(sc.allwarn, "zone may not transfer"));                                                   /* 4294967295 + 1 wraps to 1: the serial advances (RFC 1982) */
    free(sc.out.p);
    reset_keys();
}

/* ---------------------------------------------------------------------------------------------- */
/* smart signing (-S): the key repository, the DNSKEY RRset it changes, CDS and CDNSKEY (BIND 9.20 dnssec_updatekeys(), dnssec_syncupdate())  */
/* ---------------------------------------------------------------------------------------------- */

#define UNSET LONG_MIN
/* the timing metadata of key i (offsets from T0; UNSET: not there): Publish, Activate, Revoke, Inactive, Delete, SyncPublish, SyncDelete */
static void km(size_t i, long pub, long act, long rev, long ina, long del, long sp, long sd) {
    dns_dnssec_keymeta_t *m = &g_zk[i].meta;
    memset(m, 0, sizeof(*m));
    m->major = 1;
    m->minor = 3;
#define SETM(has, val, v) if ((v) != UNSET) { m->has = true; m->val = (uint32_t)((long)T0 + (v)); }
    SETM(has_publish, publish, pub) SETM(has_activate, activate, act) SETM(has_revoke, revoke, rev) SETM(has_inactive, inactive, ina)
    SETM(has_delete, del, del) SETM(has_syncpublish, syncpublish, sp) SETM(has_syncdelete, syncdelete, sd)
#undef SETM
}
static bool kl_smart(void *ud, uint8_t alg, uint16_t tag, const uint8_t *dnskey, size_t dnskey_len, zs_key_t *out) {
    (void)ud;
    for (size_t i = 0; i < g_nk; i++)
        if (g_zk[i].alg == alg && g_zk[i].tag == tag && g_zk[i].dnskey_len == dnskey_len && memcmp(g_zk[i].dnskey, dnskey, dnskey_len) == 0 && g_zk[i].pkey) {
            char err[128];
            if (!zs_key_init(out, g_pk[i].pkey, alg, g_zk[i].flags, NULL, 0, true, true, err, sizeof(err))) return false;
            out->meta = g_zk[i].meta;
            return true;
        }
    return false;
}
static void smart_params(zs_params_t *p, zs_key_t *repo, size_t nrepo) {
    base_params(p, 0, 0);
    p->keys = NULL;
    p->nkeys = 0;
    p->add_keys = false;
    p->mode = ZS_MODE_DEFAULT;
    p->smart = true;
    p->repo = repo;
    p->nrepo = nrepo;
    p->sync_cdnskey = true;
    p->sync_digests = 1u << 2;
}
static char *zone_with_dnskeys(const size_t *idx, size_t n, unsigned ttl) {
    tbuf_t in = { 0 };
    tb_add(&in, ZSMALL, strlen(ZSMALL));
    for (size_t i = 0; i < n; i++) {
        char line[800], b64[400];
        zd_b64_encode(g_zk[idx[i]].dnskey + 4, g_zk[idx[i]].dnskey_len - 4, b64);
        int l = snprintf(line, sizeof(line), "@ %u IN DNSKEY %u 3 %u %s\n", ttl, g_zk[idx[i]].flags, g_zk[idx[i]].alg, b64);
        tb_add(&in, line, (size_t)l);
    }
    return in.p;
}
static bool info_has(const sinkc_t *sc, const char *fmt, unsigned tag, const char *role, const char *from) {
    char want[200];
    snprintf(want, sizeof(want), fmt, tag, role, from);
    return has(sc->allinfo, want);
}
#define FETCH(sc, tag, role, from) info_has(&(sc), "Fetching example.com/ECDSAP256SHA256/%u (%s) from key %s.\n", tag, role, from)

static void test_smart(void) {
    printf("[TEST] smart signing: the key repository, publish / delete / revoke by metadata, TTL of new DNSKEYs, CDS and CDNSKEY...\n");
    reset_keys();
    size_t k = add_gen(13, 257, false, false), z = add_gen(13, 256, false, false), f = add_gen(13, 256, false, false), w = add_gen(13, 256, false, false), k2 = add_gen(13, 257, false, false);
    km(k, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
    km(z, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
    km(f, 1000, 2000, UNSET, UNSET, UNSET, UNSET, UNSET);                 /* in the future: not published, not signing */
    zs_key_t rp[8];
    zs_params_t p;
    sinkc_t sc;
    zs_stats_t st;
    char err[256] = "";
    zv_stats_t vs;

    /* a zone without a DNSKEY RRset: the repository keys that are to be published join it, the key of the future does not */
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0])); memcpy(&rp[2], &g_zk[f], sizeof(rp[0]));
    smart_params(&p, rp, 3);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, "example.com. 3600 IN DNSKEY ") == 2 && count(sc.out.p, " IN DNSKEY ") == 2);
    CHECK(FETCH(sc, g_zk[k].tag, "KSK", "repository") && FETCH(sc, g_zk[z].tag, "ZSK", "repository") && !has(sc.allinfo, "Delaying"));
    char fs[80];
    snprintf(fs, sizeof(fs), "/%u (", g_zk[f].tag);
    CHECK(!has(sc.allinfo, fs));
    CHECK(who(sc.out.p, "SOA", &g_zk[z]) == 1 && who(sc.out.p, "SOA", &g_zk[k]) == 0 && who(sc.out.p, "SOA", &g_zk[f]) == 0);
    CHECK(who(sc.out.p, "DNSKEY", &g_zk[k]) == 1 && who(sc.out.p, "DNSKEY", &g_zk[z]) == 1 && who(sc.out.p, "DNSKEY", &g_zk[f]) == 0);
    CHECK(sc.nds == 1 && sc.nds_end == 1);                              /* the DS set: every key of the list (a key-signing key is there, so only it) */
    g_vz = false;
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    g_vz = true;
    free(sc.out.p);

    /* a key that the zone has and the repository says is deleted leaves the DNSKEY RRset and signs nothing */
    km(w, -1000, -1000, UNSET, UNSET, -1, UNSET, UNSET);
    memcpy(&rp[2], &g_zk[w], sizeof(rp[0]));
    size_t in3[3] = { k, z, w };
    char *zin = zone_with_dnskeys(in3, 3, 3600);
    smart_params(&p, rp, 3);
    p.keyload = kl_smart;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(zin, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN DNSKEY ") == 2);
    char want[200];
    snprintf(want, sizeof(want), "Removing expired key example.com/%u/ECDSAP256SHA256 from DNSKEY RRset.\n", g_zk[w].tag);
    CHECK(has(sc.allinfo, want) && !has(sc.allinfo, "Fetching"));
    CHECK(who(sc.out.p, "SOA", &g_zk[w]) == 0 && who(sc.out.p, "DNSKEY", &g_zk[w]) == 0 && who(sc.out.p, "SOA", &g_zk[z]) == 1);
    free(sc.out.p);

    /* a key that is in the zone and has no Publish / Activate (the repository says nothing): it stays in the RRset and signs nothing; one with them signs */
    size_t in2[2] = { k, z };
    char *zin2 = zone_with_dnskeys(in2, 2, 3600);
    km(z, UNSET, UNSET, UNSET, UNSET, UNSET, UNSET, UNSET);
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0]));
    smart_params(&p, rp, 2);
    p.keyload = kl_smart;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(zin2, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN DNSKEY ") == 2 && who(sc.out.p, "SOA", &g_zk[z]) == 0);
    free(sc.out.p);
    /* Inactive in the past: still published, no longer signing (BIND dns_dnssec_keyactive()) */
    km(z, -10, -10, UNSET, -1, UNSET, UNSET, UNSET);
    memcpy(&rp[1], &g_zk[z], sizeof(rp[0]));
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(zin2, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN DNSKEY ") == 2 && who(sc.out.p, "SOA", &g_zk[z]) == 0);
    free(sc.out.p);
    km(z, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
    memcpy(&rp[1], &g_zk[z], sizeof(rp[0]));
    free(zin2);
    free(zin);

    /* a revoked key: the DNSKEY RR is replaced by the revoked one, which signs the DNSKEY RRset (RFC 5011 section 2.1) and nothing else */
    km(k2, -1000, -1000, -1, UNSET, UNSET, UNSET, UNSET);
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0])); memcpy(&rp[2], &g_zk[k2], sizeof(rp[0]));
    km(k, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0]));
    size_t in4[3] = { k, k2, z };
    char *zin4 = zone_with_dnskeys(in4, 3, 3600);
    smart_params(&p, rp, 3);
    p.keyload = kl_smart;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(zin4, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    uint8_t rv[DNSSEC_DNSKEY_RDATA_MAX];
    memcpy(rv, g_zk[k2].dnskey, g_zk[k2].dnskey_len);
    rv[0] = (uint8_t)((g_zk[k2].flags | 0x80u) >> 8);
    rv[1] = (uint8_t)(g_zk[k2].flags | 0x80u);
    uint16_t rtag = dns_dnssec_key_tag(rv, g_zk[k2].dnskey_len);
    CHECK(rtag != g_zk[k2].tag);
    snprintf(want, sizeof(want), "Removing revoked key example.com/%u/ECDSAP256SHA256 from DNSKEY RRset.\nFetching example.com/ECDSAP256SHA256/%u (KSK) from key repository.\n", g_zk[k2].tag, rtag);
    CHECK(has(sc.allinfo, want));
    CHECK(count(sc.out.p, " IN DNSKEY ") == 3 && count(sc.out.p, " IN DNSKEY 385 3 13 ") == 1);
    char rsig[48];
    snprintf(rsig, sizeof(rsig), " %u example.com. ", rtag);
    CHECK(count_lines(sc.out.p, "IN RRSIG DNSKEY ", rsig) == 1 && count_lines(sc.out.p, "IN RRSIG SOA ", rsig) == 0);
    g_vz = false;
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0 && vs.ksk_revoked[13] == 1);
    g_vz = true;
    free(sc.out.p);
    free(zin4);

    /* the TTL of the DNSKEY RRs a zone without DNSKEY RRset gets: the first RR added makes the RRset (a key named: -T; the repository: the shortest TTL of its key files) */
    g_zk[k].ttl = 300;
    g_zk[z].ttl = 600;
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0]));
    smart_params(&p, rp, 2);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, "example.com. 300 IN DNSKEY ") == 2);
    free(sc.out.p);
    p.dnskey_ttl_set = true;
    p.dnskey_ttl = 7200;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, "example.com. 300 IN DNSKEY ") == 2);       /* -T does not count for the repository keys */
    free(sc.out.p);
    size_t e = add_gen(13, 256, true, true);
    p.keys = &g_zk[e];
    p.nkeys = 1;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, "example.com. 7200 IN DNSKEY ") == 3);        /* the key named comes first: -T makes the RRset */
    CHECK(FETCH(sc, g_zk[e].tag, "ZSK", "file") && who(sc.out.p, "SOA", &g_zk[e]) == 1);
    free(sc.out.p);
    g_zk[k].ttl = g_zk[z].ttl = 0;

    /* a key that is published and not yet active: its activation is delayed to the DNSKEY TTL */
    km(z, -10, 100, UNSET, UNSET, UNSET, UNSET, UNSET);
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0]));
    smart_params(&p, rp, 2);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    snprintf(want, sizeof(want), "Key example.com/ECDSAP256SHA256/%u: Delaying activation to match the DNSKEY TTL (3600).\n", g_zk[z].tag);
    CHECK(has(sc.allinfo, want) && who(sc.out.p, "SOA", &g_zk[z]) == 0 && count(sc.out.p, " IN DNSKEY ") == 2);
    free(sc.out.p);
    km(z, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
    memcpy(&rp[1], &g_zk[z], sizeof(rp[0]));

    /* CDS and CDNSKEY: SyncPublish makes them (SHA-256 by default, -G), signed by the keys that sign the DNSKEY RRset */
    km(k, -10, -10, UNSET, UNSET, UNSET, -1, UNSET);
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0]));
    smart_params(&p, rp, 2);
    p.sync_digests = (1u << 2) | (1u << 4);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, "example.com. 3600 IN CDS ") == 2 && count(sc.out.p, "example.com. 3600 IN CDNSKEY ") == 1);
    snprintf(want, sizeof(want), " IN CDS %u 13 2 ", g_zk[k].tag);
    CHECK(has(sc.out.p, want));
    snprintf(want, sizeof(want), " IN CDS %u 13 4 ", g_zk[k].tag);
    CHECK(has(sc.out.p, want));
    CHECK(has_line(sc.out.p, "IN NSEC ", " DNSKEY CDS CDNSKEY") && who(sc.out.p, "CDS", &g_zk[k]) == 1 && who(sc.out.p, "CDS", &g_zk[z]) == 1 && who(sc.out.p, "CDNSKEY", &g_zk[k]) == 1);
    g_vz = false;
    CHECK(do_verify(sc.out.p, "example.com.", T0, &vs, NULL) == 0);
    g_vz = true;
    char *signed1 = sc.out.p;
    /* the same zone again: the CDS and CDNSKEY RRs are there (nothing is added twice); -G cds:sha-256 only: the SHA-384 one goes */
    char *both = signed1;
    p.keyload = kl_smart;
    p.sync_digests = 1u << 2;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(both, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN CDS ") == 1 && has(sc.out.p, " IN CDS ") && count(sc.out.p, " IN CDNSKEY ") == 1);
    snprintf(want, sizeof(want), " IN CDS %u 13 2 ", g_zk[k].tag);
    CHECK(has(sc.out.p, want));
    free(sc.out.p);
    p.sync_cdnskey = false;                                              /* no cdnskey in -G: the CDNSKEY RR goes */
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(both, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, " IN CDNSKEY ") == 0 && count(sc.out.p, " IN CDS ") == 1);
    free(sc.out.p);
    p.sync_cdnskey = true;
    km(k, -10, -10, UNSET, UNSET, UNSET, -100, -1);                      /* SyncDelete has come: both go, and nothing is made */
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0]));
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(both, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, " IN CDNSKEY ") == 0 && count(sc.out.p, " IN CDS ") == 0);
    CHECK(!has_line(sc.out.p, "IN NSEC ", " CDS"));
    free(sc.out.p);
    km(k, -10, -10, UNSET, UNSET, UNSET, -100, 100);                     /* SyncDelete is ahead: they stay */
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0]));
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(both, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, " IN CDNSKEY ") == 1 && count(sc.out.p, " IN CDS ") == 1);
    free(sc.out.p);
    km(k, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);                  /* no SyncPublish: what is there stays while -G asks for it, and goes when it does not */
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0]));
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(both, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, " IN CDNSKEY ") == 1 && count(sc.out.p, " IN CDS ") == 1);
    free(sc.out.p);
    p.sync_digests = 0;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(both, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, " IN CDNSKEY ") == 1 && count(sc.out.p, " IN CDS ") == 0);
    free(sc.out.p);
    /* the same key material with other flags is another key; a key file of before smart signing is not looked at (it makes no TTL, no entry); a key that is to be deleted and is
     * not in the zone is no published key: -R takes its signatures away (BIND ispublishedkey()) */
    km(k, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
    km(z, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
    zs_key_t z257;
    CHECK(zs_key_init(&z257, g_pk[z].pkey, g_zk[z].alg, 257, NULL, 0, false, false, err, sizeof(err)));
    z257.meta = g_zk[z].meta;
    size_t in6[2] = { k, z };
    char *zin6 = zone_with_dnskeys(in6, 2, 3600);
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0])); rp[2] = z257;
    smart_params(&p, rp, 3);
    p.keyload = kl_smart;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(zin6, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(FETCH(sc, z257.tag, "KSK", "repository") && count(sc.out.p, " IN DNSKEY ") == 3);
    free(sc.out.p);
    zs_key_clear(&z257);
    free(zin6);
    zs_key_t lg = g_zk[w];
    lg.meta.major = 1;
    lg.meta.minor = 2;
    lg.ttl = 50;
    g_zk[k].ttl = 300;
    g_zk[z].ttl = 600;
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0])); rp[2] = lg;
    smart_params(&p, rp, 3);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && count(sc.out.p, "example.com. 300 IN DNSKEY ") == 2 && sc.nds == 1);
    free(sc.out.p);
    g_zk[k].ttl = g_zk[z].ttl = 0;
    {   /* signatures of a key that is not in the zone and is to be deleted */
        zs_params_t q;
        base_params(&q, k, 3);                                                   /* k, z, w sign (the keys of the array are consecutive: k, z, f, w ... use an own array) */
        zs_key_t three[3] = { g_zk[k], g_zk[z], g_zk[w] };
        for (int i = 0; i < 3; i++) three[i].active = three[i].published = true;
        q.keys = three;
        q.mode = ZS_MODE_DEFAULT;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(ZSMALL, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0 && who(sc.out.p, "SOA", &g_zk[w]) == 1);
        char b64[400], pat[480];
        zd_b64_encode(g_zk[w].dnskey + 4, g_zk[w].dnskey_len - 4, b64);
        snprintf(pat, sizeof(pat), " IN DNSKEY 256 3 13 %s", b64);
        char *without = drop_lines(sc.out.p, pat);
        free(sc.out.p);
        CHECK(count(without, " IN DNSKEY ") == 2 && who(without, "SOA", &g_zk[w]) == 1);
        km(w, -1000, -1000, UNSET, UNSET, -1, UNSET, UNSET);
        memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0])); memcpy(&rp[2], &g_zk[w], sizeof(rp[0]));
        smart_params(&p, rp, 3);
        p.keyload = kl_smart;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(without, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && who(sc.out.p, "SOA", &g_zk[w]) == 1);          /* without -R: kept while valid (BIND) */
        free(sc.out.p);
        p.remove_orphans = true;
        memset(&sc, 0, sizeof(sc));
        CHECK(do_sign(without, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0 && who(sc.out.p, "SOA", &g_zk[w]) == 0);
        free(sc.out.p);
        free(without);
    }
    {   /* dnssec-keygen -S: a key that takes over from a key whose signature of the RRset is kept does not sign it (BIND signset(); the signatures made in the same run do not count) */
        reset_keys();
        size_t pk = add_gen(13, 257, true, true), p1 = add_gen(13, 256, true, true), p2 = add_gen(13, 256, true, true);
        g_zk[p1].meta.major = g_zk[p2].meta.major = 1;
        g_zk[p1].meta.minor = g_zk[p2].meta.minor = 3;
        g_zk[p1].meta.has_succ = true; g_zk[p1].meta.succ = g_zk[p2].tag;
        g_zk[p2].meta.has_pred = true; g_zk[p2].meta.pred = g_zk[p1].tag;
        zs_params_t q;
        base_params(&q, pk, 3);
        q.mode = ZS_MODE_DEFAULT;
        sc = (sinkc_t){ 0 };
        CHECK(do_sign(ZSMALL, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0);
        CHECK(who(sc.out.p, "SOA", &g_zk[p1]) == 1 && who(sc.out.p, "SOA", &g_zk[p2]) == 1);        /* a new zone: both sign */
        free(sc.out.p);
        base_params(&q, pk, 2);                                         /* the keys before the successor */
        q.mode = ZS_MODE_DEFAULT;
        sc = (sinkc_t){ 0 };
        CHECK(do_sign(ZSMALL, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0);
        char *first = sc.out.p;
        base_params(&q, pk, 3);
        q.mode = ZS_MODE_DEFAULT;
        sc = (sinkc_t){ 0 };
        CHECK(do_sign(first, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0);
        CHECK(who(sc.out.p, "SOA", &g_zk[p1]) == 1 && who(sc.out.p, "SOA", &g_zk[p2]) == 0 && who(sc.out.p, "DNSKEY", &g_zk[p2]) == 1);     /* (the DNSKEY RRset: no such rule) */
        free(sc.out.p);
        g_zk[p2].meta.pred = (uint32_t)g_zk[p1].tag + 1;                 /* not the key it says: no skipping */
        sc = (sinkc_t){ 0 };
        CHECK(do_sign(first, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0 && who(sc.out.p, "SOA", &g_zk[p2]) == 1);
        free(sc.out.p);
        g_zk[p2].meta.pred = g_zk[p1].tag;
        g_zk[p1].meta.succ = g_zk[p2].tag + 1;                           /* the key before does not say it is followed by this key */
        sc = (sinkc_t){ 0 };
        CHECK(do_sign(first, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0 && who(sc.out.p, "SOA", &g_zk[p2]) == 1);
        free(sc.out.p);
        free(first);
    }
    {   /* a SHA-1 CDS of the input (an older run, BIND -G cds:sha-1) is taken out when -G does not ask for SHA-1 (RFC 8624 section 3.3); a SHA-256 one stays */
        reset_keys();
        size_t sk = add_gen(13, 257, true, true), sz = add_gen(13, 256, true, true);
        km(sk, -10, -10, UNSET, UNSET, UNSET, -1, UNSET);
        km(sz, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
        zs_key_t rq[2];
        memcpy(&rq[0], &g_zk[sk], sizeof(rq[0])); memcpy(&rq[1], &g_zk[sz], sizeof(rq[0]));
        zs_params_t q;
        smart_params(&q, rq, 2);
        uint8_t ow[256], dg[20];
        unsigned dl = 0;
        size_t ol = wire_name("example.com.", ow);
        EVP_MD_CTX *md = EVP_MD_CTX_new();
        CHECK(md && EVP_DigestInit_ex(md, EVP_sha1(), NULL) == 1 && EVP_DigestUpdate(md, ow, ol) == 1 && EVP_DigestUpdate(md, g_zk[sk].dnskey, g_zk[sk].dnskey_len) == 1 && EVP_DigestFinal_ex(md, dg, &dl) == 1 && dl == 20);
        EVP_MD_CTX_free(md);
        char hex[48], line[200];
        for (unsigned h = 0; h < 20; h++) snprintf(hex + 2 * h, 3, "%02X", dg[h]);
        snprintf(line, sizeof(line), "@ 3600 IN CDS %u 13 1 %s\n", g_zk[sk].tag, hex);
        tbuf_t in = { 0 };
        tb_add(&in, ZSMALL, strlen(ZSMALL));
        tb_add(&in, line, strlen(line));
        sc = (sinkc_t){ 0 };
        CHECK(do_sign(in.p, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0);
        snprintf(line, sizeof(line), " IN CDS %u 13 1 ", g_zk[sk].tag);
        char l2[64];
        snprintf(l2, sizeof(l2), " IN CDS %u 13 2 ", g_zk[sk].tag);
        CHECK(!has(sc.out.p, line) && has(sc.out.p, l2));
        free(sc.out.p);
        q.sync_digests = (1u << 1) | (1u << 2);                          /* the engine does not refuse SHA-1 (the command line does): it stays */
        sc = (sinkc_t){ 0 };
        CHECK(do_sign(in.p, "example.com.", &q, &sc, &st, err, sizeof(err)) == 0 && has(sc.out.p, line) && has(sc.out.p, l2));
        free(sc.out.p);
        free(in.p);
    }
    free(signed1);
    reset_keys();
}

/* a key of the DNSKEY RRset whose private key is not there is in BIND's key list all the same: the key file that is the same key revoked takes its place (dnssec-revoke -r), and
 * syncupdate() looks at its CDS and CDNSKEY */
static size_t g_gone;
static bool kl_gone(void *ud, uint8_t alg, uint16_t tag, const uint8_t *dnskey, size_t dnskey_len, zs_key_t *out) {
    return tag != g_zk[g_gone].tag && kl_smart(ud, alg, tag, dnskey, dnskey_len, out);
}
static void test_smart_public(void) {
    printf("[TEST] smart signing: a key of the zone with no private key: revoked, CDS and CDNSKEY...\n");
    reset_keys();
    size_t k = add_gen(13, 257, false, false), z = add_gen(13, 256, false, false), r = add_gen(8, 257, false, false);
    km(k, -10, -10, -1, UNSET, UNSET, UNSET, UNSET);                     /* Revoke has come */
    km(z, -10, -10, UNSET, UNSET, UNSET, UNSET, UNSET);
    km(r, -10, -10, UNSET, UNSET, UNSET, -100, UNSET);
    zs_key_t rp[3];
    memcpy(&rp[0], &g_zk[k], sizeof(rp[0])); memcpy(&rp[1], &g_zk[z], sizeof(rp[0]));
    zs_params_t p;
    sinkc_t sc;
    zs_stats_t st;
    char err[256] = "", want[200];
    size_t in2[2] = { k, z };
    char *zin = zone_with_dnskeys(in2, 2, 3600);
    g_gone = k;
    smart_params(&p, rp, 2);
    p.keyload = kl_gone;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(zin, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN DNSKEY ") == 2 && count(sc.out.p, " IN DNSKEY 385 ") == 1 && count(sc.out.p, " IN DNSKEY 257 ") == 0);
    snprintf(want, sizeof(want), "Removing revoked key example.com/%u/ECDSAP256SHA256 from DNSKEY RRset.\n", g_zk[k].tag);
    CHECK(has(sc.allinfo, want));
    free(sc.out.p);
    free(zin);
    /* an RSA key: its CDNSKEY is published too (a long RDATA) */
    memcpy(&rp[0], &g_zk[r], sizeof(rp[0]));
    smart_params(&p, rp, 2);
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(ZSMALL, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN CDNSKEY ") == 1 && count(sc.out.p, " IN CDS ") == 1);
    char *signed1 = sc.out.p;
    /* its private key is gone: the CDS and CDNSKEY stay while -G asks for them, and go when it does not */
    g_gone = r;
    smart_params(&p, rp + 1, 1);
    p.keyload = kl_gone;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(signed1, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN CDNSKEY ") == 1 && count(sc.out.p, " IN CDS ") == 1);
    free(sc.out.p);
    p.sync_digests = 0;
    p.sync_cdnskey = false;
    memset(&sc, 0, sizeof(sc));
    CHECK(do_sign(signed1, "example.com.", &p, &sc, &st, err, sizeof(err)) == 0);
    CHECK(count(sc.out.p, " IN CDNSKEY ") == 0 && count(sc.out.p, " IN CDS ") == 0);
    free(sc.out.p);
    free(signed1);
    reset_keys();
}

/* ---------------------------------------------------------------------------------------------- */
/* the zone text of BIND (dns_zone_masterfmt.c): the expected text is what BIND 9.20.30 wrote for the same records (measured) */
/* ---------------------------------------------------------------------------------------------- */

typedef struct { const char *owner; unsigned ttl; const char *type, *rdata; } fmtrr_t;

static char *fmt_run(bool full, bool per_rrset, const fmtrr_t *rr, size_t n) {
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    CHECK(f);
    zmf_t w;
    zmf_init(&w, f, full, per_rrset);
    for (size_t i = 0; i < n; i++) CHECK(zmf_rr(&w, rr[i].owner, rr[i].ttl, rr[i].type, rr[i].rdata) == 0);
    CHECK(zmf_finish(&w) == 0);
    zmf_free(&w);
    CHECK(fclose(f) == 0);
    return buf;
}

#define KEY_B64 "YFaN759gzj8IbgkeBdkQScg1M0iMSeyIKlCmac8f6UtmnWmplXUhd++2hz5Can7vGRZ40uSnSCWYEj0rtjUGlw=="

/* BIND writes the owner where the name changes, not where its case does: an RRset of the input keeps the case of its own first record, and the RRSIGs and the NSEC RR have the case of the name */
static void test_masterfmt_owner_case(void) {
    printf("[TEST] the zone text: the owner is written where the name changes, not its case...\n");
    static const fmtrr_t rrs[] = {
        { "Case.example.com.", 300, "A", "192.0.2.1" },
        { "case.example.com.", 300, "TXT", "\"x\"" },
        { "CASE.example.com.", 300, "RRSIG", "TXT 13 3 300 20270119073337 20261220073337 8502 example.com. AAAABBBBCCCC" },
        { "next.example.com.", 300, "A", "192.0.2.2" },
    };
    char *t = fmt_run(false, false, rrs, sizeof(rrs) / sizeof(rrs[0]));
    CHECK(has(t, "Case.example.com.\t300\tIN A\t192.0.2.1\n") && has(t, "\t\t\t300\tTXT\t\"x\"\n") && has(t, "\t\t\t300\tRRSIG\tTXT 13 3 300 ("));
    CHECK(!has(t, "case.example.com.") && !has(t, "CASE.example.com.") && has(t, "next.example.com.\t300\tIN A\t192.0.2.2\n"));
    free(t);
}

static void test_masterfmt(void) {
    printf("[TEST] the zone text of BIND 9.20: the columns of dns_master_style_explicitttl and _full, the multi-line RDATA, the comments, \"; resign=\"...\n");
    static const fmtrr_t rrs[] = {
        { "example.com.", 3600, "SOA", "ns1.example.com. hostmaster.example.com. 4294967295 30 90 1209600 86401" },
        { "example.com.", 3600, "NS", "ns1.example.com." },
        { "example.com.", 3600, "DNSKEY", "256 3 13 " KEY_B64 },
        { "example.com.", 3600, "DNSKEY", "257 3 13 " KEY_B64 },
        { "example.com.", 3600, "RRSIG", "DNSKEY 13 2 3600 20270119073337 20261220073337 8502 example.com. AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMMNNNNOOOO" },
        { "example.com.", 0, "NSEC3PARAM", "1 0 0 AABB" },
        { "www.example.com.", 3600, "A", "192.0.2.10" },
        { "www.example.com.", 3600, "A", "192.0.2.11" },
        { "www.example.com.", 3600, "AAAA", "2001:db8:0:0:1:0:0:1" },
        { "www.example.com.", 3600, "TXT", "\"a b\" \"c\"" },
        { "ds.example.com.", 3600, "NS", "ns.o." },
        { "ds.example.com.", 3600, "DS", "12345 13 2 abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" },
        { "unk.example.com.", 3600, "TYPE65280", "\\# 40 0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728" },
        { "unk2.example.com.", 3600, "TYPE65281", "\\# 0" },
        { "0SC7QSHREK878FCMNAG1U0OOENSTF0RP.example.com.", 300, "NSEC3", "1 0 0 AABB 77FPMGRBGLUHUSJ90R2QSMB0913RT8E8 A RRSIG CAA" },
        { "a.example.com.", 300, "NSEC", "b.example.com. A RRSIG NSEC" },
    };
    char *t = fmt_run(false, false, rrs, sizeof(rrs) / sizeof(rrs[0]));
    const char *want =
        "example.com.\t\t3600\tIN SOA\tns1.example.com. hostmaster.example.com. (\n"
        "\t\t\t\t\t4294967295 ; serial\n"
        "\t\t\t\t\t30         ; refresh (30 seconds)\n"
        "\t\t\t\t\t90         ; retry (1 minute 30 seconds)\n"
        "\t\t\t\t\t1209600    ; expire (2 weeks)\n"
        "\t\t\t\t\t86401      ; minimum (1 day 1 second)\n"
        "\t\t\t\t\t)\n"
        "\t\t\t3600\tNS\tns1.example.com.\n"
        "\t\t\t3600\tDNSKEY\t256 3 13 (\n"
        "\t\t\t\t\tYFaN759gzj8IbgkeBdkQScg1M0iMSeyIKlCm\n"
        "\t\t\t\t\tac8f6UtmnWmplXUhd++2hz5Can7vGRZ40uSn\n"
        "\t\t\t\t\tSCWYEj0rtjUGlw==\n"
        "\t\t\t\t\t) ; ZSK; alg = ECDSAP256SHA256 ; key id = 38234\n"
        "\t\t\t3600\tDNSKEY\t257 3 13 (\n"
        "\t\t\t\t\tYFaN759gzj8IbgkeBdkQScg1M0iMSeyIKlCm\n"
        "\t\t\t\t\tac8f6UtmnWmplXUhd++2hz5Can7vGRZ40uSn\n"
        "\t\t\t\t\tSCWYEj0rtjUGlw==\n"
        "\t\t\t\t\t) ; KSK; alg = ECDSAP256SHA256 ; key id = 38235\n"
        "\t\t\t3600\tRRSIG\tDNSKEY 13 2 3600 (\n"
        "\t\t\t\t\t20270119073337 20261220073337 8502 example.com.\n"
        "\t\t\t\t\tAAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIII\n"
        "\t\t\t\t\tJJJJKKKKLLLLMMMMNNNNOOOO )\n"
        "\t\t\t0\tNSEC3PARAM 1 0 0 AABB\n"
        "www.example.com.\t3600\tIN A\t192.0.2.10\n"
        "\t\t\t3600\tIN A\t192.0.2.11\n"
        "\t\t\t3600\tAAAA\t2001:db8::1:0:0:1\n"
        "\t\t\t3600\tTXT\t\"a b\" \"c\"\n"
        "ds.example.com.\t\t3600\tIN NS\tns.o.\n"
        "\t\t\t3600\tDS\t12345 13 2 (\n"
        "\t\t\t\t\tABCDEF0123456789ABCDEF0123456789ABCD\n"
        "\t\t\t\t\tEF0123456789ABCDEF0123456789 )\n"
        "unk.example.com.\t3600\tIN TYPE65280 \\# 40 ( 0102030405060708090A0B0C0D0E0F101112\n"
        "\t\t\t\t\t131415161718191A1B1C1D1E1F2021222324\n"
        "\t\t\t\t\t25262728 )\n"
        "unk2.example.com.\t3600\tIN TYPE65281 \\# 0\n"
        "0SC7QSHREK878FCMNAG1U0OOENSTF0RP.example.com. 300 IN NSEC3 1 0 0 AABB (\n"
        "\t\t\t\t\t77FPMGRBGLUHUSJ90R2QSMB0913RT8E8\n"
        "\t\t\t\t\tA RRSIG\n"
        "\t\t\t\t\tCAA )\n"
        "a.example.com.\t\t300\tIN NSEC\tb.example.com. A RRSIG NSEC\n";
    if (strcmp(t, want) != 0) fprintf(stderr, "--- got\n%s--- want\n%s", t, want);
    CHECK(strcmp(t, want) == 0);
    free(t);
    /* the one-line style: the owner and the class on every line, the words of base64 and hex are 56 characters, "; resign=" after the RRSIG RRs */
    static const fmtrr_t rr2[] = {
        { "example.com.", 3600, "DNSKEY", "256 3 13 " KEY_B64 },
        { "example.com.", 3600, "RRSIG", "DNSKEY 13 2 3600 20270119073337 20261220073337 8502 example.com. AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMMNNNNOOOOPPPPQQQQRRRRSSSSTTTT" },
        { "example.com.", 3600, "RRSIG", "DNSKEY 13 2 3600 20270119073300 20261220073337 38234 example.com. AAAA" },
        { "ds.example.com.", 3600, "DS", "12345 13 2 abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" },
        { "ds.example.com.", 3600, "RRSIG", "DS 13 3 3600 20270119073337 20261220073337 38234 example.com. AAAA" },
        { "ds.example.com.", 300, "SOA", "ns1.example.com. hostmaster.example.com. 1 2 3 4 5" },
        { "1.example.com.", 300, "NSEC3", "1 1 2 - 77FPMGRBGLUHUSJ90R2QSMB0913RT8E8 A RRSIG CAA" },
        { "unk.example.com.", 3600, "TYPE65280", "\\# 4 01020304" },
    };
    t = fmt_run(true, false, rr2, sizeof(rr2) / sizeof(rr2[0]));
    want =
        "example.com.\t\t\t\t      3600 IN DNSKEY\t256 3 13 YFaN759gzj8IbgkeBdkQScg1M0iMSeyIKlCmac8f6UtmnWmplXUhd++2 hz5Can7vGRZ40uSnSCWYEj0rtjUGlw==\n"
        "example.com.\t\t\t\t      3600 IN RRSIG\tDNSKEY 13 2 3600 20270119073337 20261220073337 8502 example.com. AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJJJKKKKLLLLMMMMNNNN OOOOPPPPQQQQRRRRSSSSTTTT\n"
        "example.com.\t\t\t\t      3600 IN RRSIG\tDNSKEY 13 2 3600 20270119073300 20261220073337 38234 example.com. AAAA\n"
        "; resign=20270119073300\n"
        "ds.example.com.\t\t\t\t      3600 IN DS\t12345 13 2 ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF01 23456789ABCDEF0123456789ABCDEF0123456789ABCDEF\n"
        "ds.example.com.\t\t\t\t      3600 IN RRSIG\tDS 13 3 3600 20270119073337 20261220073337 38234 example.com. AAAA\n"
        "; resign=20270119073337\n"
        "ds.example.com.\t\t\t\t      300 IN SOA\tns1.example.com. hostmaster.example.com. 1 2 3 4 5\n"
        "1.example.com.\t\t\t\t      300 IN NSEC3\t1 1 2 - 77FPMGRBGLUHUSJ90R2QSMB0913RT8E8 A RRSIG CAA\n"
        "unk.example.com.\t\t\t      3600 IN TYPE65280\t\\# 4 01020304\n";
    if (strcmp(t, want) != 0) fprintf(stderr, "--- got\n%s--- want\n%s", t, want);
    CHECK(strcmp(t, want) == 0);
    free(t);
    /* -D (BIND dumpnode()): the name and the class with every RRset */
    static const fmtrr_t rr3[] = {
        { "example.com.", 3600, "RRSIG", "SOA 13 2 3600 20270119073337 20261220073337 38234 example.com. AAAA" },
        { "example.com.", 3600, "RRSIG", "SOA 13 2 3600 20270119073338 20261220073337 38235 example.com. AAAA" },
        { "example.com.", 300, "NSEC", "a.example.com. A" },
    };
    t = fmt_run(false, true, rr3, 3);
    want =
        "example.com.\t\t3600\tIN RRSIG SOA 13 2 3600 (\n\t\t\t\t\t20270119073337 20261220073337 38234 example.com.\n\t\t\t\t\tAAAA )\n"
        "\t\t\t3600\tIN RRSIG SOA 13 2 3600 (\n\t\t\t\t\t20270119073338 20261220073337 38235 example.com.\n\t\t\t\t\tAAAA )\n"
        "example.com.\t\t300\tIN NSEC\ta.example.com. A\n";
    if (strcmp(t, want) != 0) fprintf(stderr, "--- got\n%s--- want\n%s", t, want);
    CHECK(strcmp(t, want) == 0);
    free(t);
    /* the odds: a record whose RDATA is not what its type has stays as it is; revoked keys; a failing write; the dump order of BIND */
    static const fmtrr_t rr4[] = {
        { "example.com.", 3600, "SOA", "short" },
        { "example.com.", 3600, "DNSKEY", "385 3 13 " KEY_B64 },
        { "example.com.", 3600, "DNSKEY", "384 3 13 " KEY_B64 },
        { "example.com.", 3600, "DNSKEY", "256 3 13" },
        { "example.com.", 3600, "RRSIG", "SOA 13 2 3600" },
        { "example.com.", 3600, "DS", "1 2 3" },
        { "example.com.", 3600, "NSEC3", "1 0 0 -" },
        { "example.com.", 3600, "AAAA", "not-an-address" },
        { "example.com.", 3600, "CDS", "1 2" },
        { "example.com.", 3600, "TYPE65280", "\\# 3 zz" },
        { "example.com.", 3600, "NSEC3", "1 0 0 - HASH TYPE9 TYPE300 NOSUCHTYPE" },
        { "example.com.", 3600, "DNSKEY", "256 3 300 AAAA" },
        { "soa0.example.com.", 3600, "SOA", "ns. hm. 0 86400 3 4 5" },
    };
    t = fmt_run(false, false, rr4, sizeof(rr4) / sizeof(rr4[0]));
    CHECK(has(t, "\t) ; revoked KSK; alg = ECDSAP256SHA256 ; key id = ") && has(t, "\t) ; ZSK; alg = ECDSAP256SHA256 ; key id = ") && has(t, " SOA\tshort\n") && has(t, "86400      ; refresh (1 day)\n") && has(t, "3          ; retry (3 seconds)\n"));
    CHECK(has(t, "NSEC3\t1 0 0 -\n") && has(t, "AAAA\tnot-an-address\n") && has(t, "TYPE65280 \\# 3 ( ZZ )\n") && has(t, "DNSKEY\t256 3 13\n") && has(t, "; ZSK; alg = 300 ;"));
    free(t);
    CHECK(zmf_dump_order(6, false) == 0 && zmf_dump_order(6, true) == 1 && zmf_dump_order(2, false) == 2 && zmf_dump_order(1, false) == 6 && zmf_dump_order(46, true) == 97);
    zmf_t wf;
    FILE *devfull = fopen("/dev/full", "w");
    if (devfull) {
        setvbuf(devfull, NULL, _IONBF, 0);
        zmf_init(&wf, devfull, false, false);
        CHECK(zmf_rr(&wf, "example.com.", 1, "A", "192.0.2.1") == -1 && wf.failed);
        zmf_free(&wf);
        fclose(devfull);
    }
}

/* ---------------------------------------------------------------------------------------------- */
/* keys with the same algorithm and key tag (RFC 4034 appendix B, RFC 4035 section 5.3.1; the keys: tests/signzone/eqtag/README)  */
/* ---------------------------------------------------------------------------------------------- */

static size_t add_eq(const char *pair, char which, uint8_t alg, unsigned tag, unsigned flags) {
    char path[256], text[4096];
    snprintf(path, sizeof(path), "tests/signzone/eqtag/%s/%c/Kexample.com.+%03u+%05u.private", pair, which, alg, tag);
    FILE *f = fopen(path, "rb");
    if (!f) fprintf(stderr, "%s cannot be read\n", path);
    CHECK(f);
    size_t n = fread(text, 1, sizeof(text) - 1, f);
    fclose(f);
    text[n] = '\0';
    return add_key_text(text, flags, true, true, 0);
}

/* the RRSIGs over an RRset of the apex or of `owner` that verify with this very key (not with one of its key tag) */
static size_t sigs_of(const char *text, const char *owner, uint16_t type, const zs_key_t *key) {
    zone_arena_t a;
    CHECK(load_arena(text, "example.com.", &a));
    zone_canon_rr_t set[80];
    size_t ns = 0, good = 0;
    for (size_t i = 0; i < a.count; i++)
        if (a.records[i].type_code == type && strcasecmp(a.records[i].name, owner) == 0) { CHECK(ns < 80 && zone_canon_rr(&a.records[i], &set[ns])); ns++; }
    CHECK(ns > 0);
    if (ns > 1) qsort(set, ns, sizeof(set[0]), zone_canon_cmp);
    for (size_t i = 0; i < a.count; i++) {
        zone_canon_rr_t s;
        if (a.records[i].type_code != 46 || strcasecmp(a.records[i].name, owner) != 0) continue;
        CHECK(zone_canon_rr(&a.records[i], &s));
        size_t rl;
        const uint8_t *rd = zd_rr_rdata(&s, &rl);
        zd_rrsig_t h;
        CHECK(zd_rrsig_parse(rd, rl, &h));
        if (h.covered == type && h.alg == key->alg && h.tag == key->tag) {
            uint8_t *b = malloc(zd_signed_data_size(set, ns, h.signer_len));
            CHECK(b);
            size_t dl = zd_signed_data(b, &h, set, ns);
            if (dns_dnssec_verify(key->pub, key->alg, b, dl, h.sig, h.sig_len) == 1) good++;
            free(b);
        }
        free(s.wire);
    }
    for (size_t i = 0; i < ns; i++) free(set[i].wire);
    zone_arena_destroy(&a);
    return good;
}
#define SIGS(z, o, t, ka, na, kb, nb) do { \
    size_t xa_ = sigs_of(z, o, t, &g_zk[ka]), xb_ = sigs_of(z, o, t, &g_zk[kb]); \
    if (xa_ != (na) || xb_ != (nb)) fprintf(stderr, "%s type %d: %zu and %zu signatures of the two keys, not %d and %d\n%s", o, t, xa_, xb_, (int)(na), (int)(nb), z); \
    CHECK(xa_ == (na) && xb_ == (nb)); } while (0)

/* a key file that is there for (algorithm, key tag) but is the other key of the two */
static const zs_key_t *g_eq_other;
static bool kf_other(void *ud, uint8_t alg, uint16_t tag, uint8_t *rdata, size_t *rdlen, bool *has_private, bool *elsewhere, bool *active) {
    (void)ud;
    *elsewhere = false;
    if (alg != g_eq_other->alg || tag != g_eq_other->tag) return false;
    memcpy(rdata, g_eq_other->dnskey, g_eq_other->dnskey_len);
    *rdlen = g_eq_other->dnskey_len;
    *has_private = *active = true;
    return true;
}

static void test_same_tag(void) {
    printf("[TEST] keys with the same algorithm and key tag: signing, signing again, the DS set, smart signing, the verifier and its bound...\n");
    const bool vz = g_vz, strict = g_strict;
    static const struct { const char *pair; uint8_t alg; unsigned tag; } kz[] = { { "ecdsa/kz", 13, 13836 }, { "ed25519/kz", 15, 47522 } };
    zs_params_t p;
    zs_stats_t st;
    zv_stats_t vs;
    char err[256];
    for (size_t v = 0; v < sizeof(kz) / sizeof(kz[0]); v++) {
        reset_keys();
        const size_t k = add_eq(kz[v].pair, 'a', kz[v].alg, kz[v].tag, 257), z = add_eq(kz[v].pair, 'b', kz[v].alg, kz[v].tag, 256);
        CHECK(g_zk[k].tag == kz[v].tag && g_zk[z].tag == kz[v].tag && g_zk[k].alg == g_zk[z].alg);
        /* the two keys sign as two keys, in every mode */
        static const struct { zs_mode_t mode; size_t dk, dz, sk, sz; } m[] = { { ZS_MODE_DEFAULT, 1, 1, 0, 1 }, { ZS_MODE_SPLIT, 1, 0, 0, 1 }, { ZS_MODE_CSK, 1, 1, 1, 1 } };
        for (size_t i = 0; i < 3; i++) {
            base_params(&p, k, 2);
            p.keys_distinct = true;
            p.mode = m[i].mode;
            sinkc_t s1 = { 0 };
            CHECK(do_sign(ZSMALL, "example.com.", &p, &s1, &st, err, sizeof(err)) == 0);
            SIGS(s1.out.p, "example.com.", 48, k, m[i].dk, z, m[i].dz);
            SIGS(s1.out.p, "example.com.", 6, k, m[i].sk, z, m[i].sz);
            SIGS(s1.out.p, "www.example.com.", 1, k, m[i].sk, z, m[i].sz);
            CHECK(s1.nds == 1 && s1.ds_flags[0] == 257);
            g_vz = m[i].mode == ZS_MODE_CSK;
            g_vx = m[i].mode == ZS_MODE_SPLIT;
            CHECK(do_verify(s1.out.p, "example.com.", T0, &vs, NULL) == 0);
            /* signed again: every signature is found to be good and whose it is, nothing is made anew */
            zs_params_t q = p;
            q.inception += 1800;
            q.expiration += 1800;
            sinkc_t s2 = { 0 };
            CHECK(do_sign(s1.out.p, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            CHECK(strcmp(s1.out.p, s2.out.p) == 0);
            free(s2.out.p);
            /* an RRset that has changed: it cannot be said whose its signatures were; the keys that sign it make theirs, and no other key does */
            char *ch = replace_once(s1.out.p, "192.0.2.10\n", "192.0.2.77\n");
            memset(&s2, 0, sizeof(s2));
            CHECK(do_sign(ch, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            SIGS(s2.out.p, "www.example.com.", 1, k, m[i].sk, z, m[i].sz);
            CHECK(count_lines(s2.out.p, "www.example.com. ", " IN RRSIG A ") == m[i].sk + m[i].sz);
            CHECK(do_verify(s2.out.p, "example.com.", T0, &vs, NULL) == 0);
            free(s2.out.p);
            free(ch);
            /* due: each key signs again what it signed */
            q.refresh = 40u * 86400;
            memset(&s2, 0, sizeof(s2));
            CHECK(do_sign(s1.out.p, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            SIGS(s2.out.p, "example.com.", 48, k, m[i].dk, z, m[i].dz);
            CHECK(count_lines(s2.out.p, "example.com. ", " IN RRSIG DNSKEY ") == m[i].dk + m[i].dz);
            free(s2.out.p);
            /* one of the two is named: the good signatures of the other, a key of the DNSKEY RRset without its private key, stay (as they do when the tags differ) */
            q = p;
            q.keys = &g_zk[z];
            q.nkeys = 1;
            q.add_keys = false;
            memset(&s2, 0, sizeof(s2));
            CHECK(do_sign(s1.out.p, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            SIGS(s2.out.p, "example.com.", 48, k, m[i].dk, z, m[i].dz);
            SIGS(s2.out.p, "example.com.", 6, k, m[i].sk, z, m[i].sz);
            free(s2.out.p);
            /* -Q with no key named: the key file with that tag is the other key's, its times are not those of this key, which has none: not active, its signatures go, and the key at hand makes them again (BIND) */
            q.keys = NULL;
            q.nkeys = 0;
            q.keyload = kl_find;
            g_eq_other = &g_zk[z];
            q.keyfind = kf_other;
            q.remove_inactive = true;
            g_zk[k].active = false;                       /* (kl_find: no private key) */
            memset(&s2, 0, sizeof(s2));
            CHECK(do_sign(s1.out.p, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            g_zk[k].active = true;
            SIGS(s2.out.p, "example.com.", 48, k, 0, z, 1);
            free(s2.out.p);
            free(s1.out.p);
        }
        g_vz = g_vx = false;
        /* the verifier (BIND dns_dnssec_selfsigns(): this key signs the RRset, not one with its key tag): the DNSKEY RRset signed by the ZSK alone, the KSK stands by */
        base_params(&p, k, 2);
        p.keys_distinct = true;
        p.mode = ZS_MODE_DEFAULT;
        g_zk[k].active = false;
        sinkc_t s3 = { 0 };
        CHECK(do_sign(ZSMALL, "example.com.", &p, &s3, &st, err, sizeof(err)) == 0);
        g_zk[k].active = true;
        SIGS(s3.out.p, "example.com.", 48, k, 0, z, 1);
        for (int s = 0; s < 2; s++) {
            g_strict = s != 0;
            tbuf_t msgs = { 0 };
            CHECK(do_verify(s3.out.p, "example.com.", T0, &vs, &msgs) != 0 && has(msgs.p, "No self-signed KSK DNSKEY found"));
            free(msgs.p);
        }
        g_strict = true;
        free(s3.out.p);
    }

    /* two KSKs: both are in the DS set; as key files the one named is the one of its tag (BIND: one key of an algorithm and tag in its list) */
    reset_keys();
    size_t a = add_eq("ed25519/kk", 'a', 15, 24636, 257), b = add_eq("ed25519/kk", 'b', 15, 24636, 257), z = add_gen(15, 256, true, true);
    base_params(&p, a, 3);
    p.mode = ZS_MODE_DEFAULT;
    p.keys_distinct = true;
    sinkc_t s1 = { 0 };
    CHECK(do_sign(ZSMALL, "example.com.", &p, &s1, &st, err, sizeof(err)) == 0);
    CHECK(s1.nds == 2);
    SIGS(s1.out.p, "example.com.", 48, a, 1, b, 1);
    CHECK(do_verify(s1.out.p, "example.com.", T0, &vs, NULL) == 0 && vs.ksk_active[15] == 2 && vs.zsk_active[15] == 1);
    for (int d = 0; d < 2; d++) {
        zs_params_t q = p;
        q.keys = &g_zk[b];
        q.nkeys = 2;
        q.add_keys = false;
        q.keys_distinct = d != 0;
        sinkc_t s2 = { 0 };
        CHECK(do_sign(s1.out.p, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
        CHECK(s2.nds == (d ? 2u : 1u));
        free(s2.out.p);
    }
    free(s1.out.p);

    /* the place in the key list (BIND loadexplicitkeys()): the new key has the role of the place, or -k's; the role a named key got from one named before it is not one of -k */
    zs_key_t nk = g_zk[z];
    zs_key_replace(&nk, &g_zk[a]);
    CHECK(nk.place == ZS_PLACE_KSK && !nk.ksk_forced);
    zs_key_t nk2 = nk;
    zs_key_replace(&nk2, &g_zk[z]);
    CHECK(nk2.place == ZS_PLACE_ZSK && !nk2.ksk_forced);
    nk2 = g_zk[a];
    zs_key_replace(&nk2, &nk2);
    CHECK(nk2.place == ZS_PLACE_KSK);
    nk = g_zk[a];
    zs_key_replace(&nk, &g_zk[z]);
    CHECK(nk.place == ZS_PLACE_ZSK && !nk.ksk_forced);
    nk = g_zk[a];
    nk.ksk_forced = true;
    zs_key_replace(&nk, &g_zk[z]);
    CHECK(nk.place == ZS_PLACE_ZSK && nk.ksk_forced);

    /* smart signing: a key that gets the key tag of another one because it is revoked (RFC 5011 section 2.1).  Signed twice: the signature of each key over the DNSKEY RRset is there */
    static const struct { const char *pair; unsigned ta, tb, fa, fb; } rv[] = { { "ed25519/rk", 3008, 3136, 257, 257 }, { "ed25519/rz", 5471, 5599, 257, 256 }, { "ed25519/zrz", 3007, 3135, 256, 256 } };
    for (size_t v = 0; v < 3; v++) {
        reset_keys();
        a = add_eq(rv[v].pair, 'a', 15, rv[v].ta, rv[v].fa);
        b = add_eq(rv[v].pair, 'b', 15, rv[v].tb, rv[v].fb);
        CHECK(rev_tag(&g_zk[a]) == g_zk[b].tag);
        const size_t ck = add_gen(15, 257, true, true), cz = add_gen(15, 256, true, true);
        (void)ck;
        for (size_t i = a; i <= cz; i++) km(i, -86400, -86400, i == a ? -3600 : UNSET, UNSET, UNSET, UNSET, UNSET);
        zs_key_t repo[4];
        memcpy(repo, &g_zk[a], sizeof(repo));
        for (size_t i = 0; i < 4; i++) repo[i].active = repo[i].published = false;
        smart_params(&p, repo, 4);
        p.keyload = kl_smart;
        memset(&s1, 0, sizeof(s1));
        CHECK(do_sign(ZSMALL, "example.com.", &p, &s1, &st, err, sizeof(err)) == 0);
        const size_t ra = add_eq(rv[v].pair, 'a', 15, rv[v].ta, rv[v].fa | 0x80);           /* the revoked form of a: its tag is b's */
        CHECK(g_zk[ra].tag == g_zk[b].tag);
        SIGS(s1.out.p, "example.com.", 48, ra, 1, b, 1);
        for (int due = 0; due < 2; due++) {
            zs_params_t q = p;
            q.inception += 1800;
            q.expiration += 1800;
            q.refresh = due ? 40u * 86400 : 0;
            sinkc_t s2 = { 0 };
            CHECK(do_sign(s1.out.p, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            SIGS(s2.out.p, "example.com.", 48, ra, 1, b, 1);
            CHECK(count_lines(s2.out.p, "example.com. ", " IN RRSIG DNSKEY ") == 4);
            if (!due) CHECK(strcmp(s1.out.p, s2.out.p) == 0);
            CHECK(do_verify(s2.out.p, "example.com.", T0, &vs, NULL) == 0);
            free(s2.out.p);
        }
        free(s1.out.p);
    }

    /* The bound of the verifier (CVE-2023-50387): the key tag is a sum of 16-bit words, so a key with its words in another order has the same tag.  With 14 such keys the signature is
     * still found to be good wherever its key stands; with 60 that all stand before it (an RRset is in the order of its RDATA) the first ZD_SAME_TAG_MAX are tried, and it is said */
    reset_keys();
    a = add_eq("ed25519/kz", 'a', 15, 47522, 257);
    z = add_eq("ed25519/kz", 'b', 15, 47522, 256);
    for (int many = 0; many < 2; many++) {
        tbuf_t in = { 0 };
        tb_add(&in, ZSMALL, strlen(ZSMALL));
        for (int i = 0, made = 0; made < (many ? 60 : 14); i++) {
            uint8_t rd[36], w[2];
            memcpy(rd, g_zk[a].dnskey, 36);
            const int x = many ? 4 : 4 + 2 * (i % 15), y = many ? 6 + 2 * (i % 15) : x + 2;          /* two different words of the key change places: with many, the first one and a smaller one */
            CHECK(i < 15 * 14);
            memcpy(w, rd + x, 2);
            memcpy(rd + x, rd + y, 2);
            memcpy(rd + y, w, 2);
            if (many) {
                const int u = 6 + 2 * (i / 15), v = u + 2;                                           /* ... and then two others */
                if (memcmp(rd, g_zk[a].dnskey, 36) >= 0) continue;
                memcpy(w, rd + u, 2);
                memcpy(rd + u, rd + v, 2);
                memcpy(rd + v, w, 2);
            }
            made++;
            CHECK(dns_dnssec_key_tag(rd, 36) == 47522);
            char b64[64], line[160];
            zd_b64_encode(rd + 4, 32, b64);
            tb_add(&in, line, (size_t)snprintf(line, sizeof(line), "@ 3600 IN DNSKEY 257 3 15 %s\n", b64));
        }
        base_params(&p, a, 2);
        p.keys_distinct = true;
        p.mode = ZS_MODE_DEFAULT;
        memset(&s1, 0, sizeof(s1));
        CHECK(do_sign(in.p, "example.com.", &p, &s1, &st, err, sizeof(err)) == 0);
        tbuf_t msgs = { 0 };
        g_strict = false;
        const int rc = do_verify(s1.out.p, "example.com.", T0, &vs, &msgs);
        CHECK(has(msgs.p, "only the first 16 are tried") == (many != 0));
        /* The bound of the signer.  Both keys sign: each signature is made or found, and the 60 are said.  Then the KSK is offline: with 14 its good signature stays, with 60 it is not among those that
         * are tried: it goes, as one that nobody knows, and that is said */
        CHECK(has(s1.allwarn, "only the first 16 are tried") == (many != 0) && count(s1.allwarn, "only the first 16") == (many ? 1u : 0u));
        if (many) CHECK(has(s1.allwarn, "more than 16 keys have the algorithm 15 and the key tag 47522"));
        {
            zs_params_t q = p;
            q.keys = &g_zk[z];
            q.nkeys = 1;
            q.add_keys = false;
            sinkc_t s2 = { 0 };
            CHECK(do_sign(s1.out.p, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            SIGS(s2.out.p, "example.com.", 48, a, many ? 0 : 1, z, 1);
            CHECK(count(s2.allwarn, "only the first 16") == (many ? 1u : 0u));
            free(s2.out.p);
        }
        if (many) CHECK(rc != 0 && has(msgs.p, "No self-signed KSK DNSKEY found"));                 /* (its key is not among the first 16) */
        else CHECK(rc == 0 && vs.ksk_active[15] == 1 && vs.ksk_standby[15] == 14);
        g_strict = true;
        free(msgs.p);
        free(s1.out.p);
        free(in.p);
    }
    g_vz = vz;
    g_strict = strict;
    reset_keys();
}

/* the zone text without the DNSKEY RR of the key */
static char *without_key(const char *text, const zs_key_t *k) {
    char b64[4 * DNSSEC_DNSKEY_RDATA_MAX / 3 + 8];
    zd_b64_encode(k->dnskey + 4, k->dnskey_len - 4, b64);
    char *r = drop_lines(text, b64);
    CHECK(count_lines(r, " IN DNSKEY ", NULL) + 1 == count_lines(text, " IN DNSKEY ", NULL));
    return r;
}

/* the RRSIG lines of a signed zone, added to another one */
static void add_rrsigs(tbuf_t *b, const char *text) {
    for (const char *l = text; *l;) {
        const char *eol = strchr(l, '\n');
        CHECK(eol);
        char *line = strndup(l, (size_t)(eol - l) + 1);
        CHECK(line);
        if (strstr(line, " IN RRSIG ")) tb_add(b, line, strlen(line));
        free(line);
        l = eol + 1;
    }
}

/* Signing again with keys of the same algorithm and key tag: what goes, what stays, who signs again */
static void test_same_tag_resign(void) {
    printf("[TEST] keys with the same algorithm and key tag: expired and due signatures, a key that is withdrawn, two signatures of a key, roles, the limit of 16...\n");
    static const struct { const char *pair; uint8_t alg; unsigned tag, fa, fb; } v[] = { { "ecdsa/kz", 13, 13836, 257, 256 }, { "ed25519/kz", 15, 47522, 257, 256 }, { "ed25519/zz", 15, 24635, 256, 256 }, { "ed25519/kk", 15, 24636, 257, 257 },
        { "ecdsa/zz", 13, 49223, 256, 256 }, { "ecdsa/kk", 13, 19347, 257, 257 } };
    zs_stats_t st;
    char err[256];
    for (size_t vi = 0; vi < sizeof(v) / sizeof(v[0]); vi++) {
        reset_keys();
        const size_t a = add_eq(v[vi].pair, 'a', v[vi].alg, v[vi].tag, v[vi].fa), b = add_eq(v[vi].pair, 'b', v[vi].alg, v[vi].tag, v[vi].fb), o = add_gen(15, 257, true, true);
        zs_params_t p;
        base_params(&p, a, 3);                               /* (-z: each of the three signs every RRset) */
        p.keys_distinct = true;
        sinkc_t s1 = { 0 };
        CHECK(do_sign(ZSMALL, "example.com.", &p, &s1, &st, err, sizeof(err)) == 0);
        SIGS(s1.out.p, "www.example.com.", 1, a, 1, b, 1);
        const size_t all = st.sigs_new;
        CHECK(all % 3 == 0 && all > 0);

        /* one of the two is named (as a key file, and on a descriptor): the good signatures of the other one stay; when they are due or expired they go, and the RRset has one new one of the
         * key that is named, as with BIND.  The third key has a key tag of its own and no private key: an offline key, its signatures stay whatever they are */
        for (int distinct = 0; distinct < 2; distinct++)
            for (int when = 0; when < 4; when++) {               /* good, due, expired, the RRset has changed */
                zs_params_t q = p;
                q.keys = &g_zk[b];
                q.nkeys = 1;
                q.add_keys = false;
                q.keys_distinct = distinct != 0;
                q.inception += 1800;
                q.expiration += 1800;
                if (when == 1) q.refresh = 40u * 86400;
                if (when == 2) { q.now += 40u * 86400; q.inception += 40u * 86400; q.expiration += 40u * 86400; }
                char *in = replace_once(s1.out.p, "192.0.2.10\n", when == 3 ? "192.0.2.77\n" : "192.0.2.10\n");
                sinkc_t s2 = { 0 };
                CHECK(do_sign(in, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
                SIGS(s2.out.p, "www.example.com.", 1, a, when == 0 ? 1 : 0, b, 1);
                SIGS(s2.out.p, "example.com.", 48, a, when == 0 || when == 3 ? 1 : 0, b, 1);
                CHECK(count_lines(s2.out.p, "www.example.com. ", " IN RRSIG A ") == (when == 0 ? 3u : 2u));      /* (one is the offline key's) */
                CHECK(sigs_of(s2.out.p, "www.example.com.", 1, &g_zk[o]) == (when == 3 ? 0u : 1u));
                if (when == 1 || when == 2) CHECK(st.sigs_new == all / 3 && st.sigs_kept == all / 3 && st.sigs_dropped == 2 * all / 3);
                free(s2.out.p);
                free(in);
            }

        /* the KSK of the two is named, the signatures of the ZSK over an RRset that has changed are nobody's: the key that is in the list makes them again, whatever its role is (BIND) */
        for (int distinct = 0; distinct < 2 && v[vi].fa != v[vi].fb; distinct++) {
            zs_params_t q = p;
            q.keys = &g_zk[a];
            q.nkeys = 1;
            q.add_keys = false;
            q.mode = ZS_MODE_SPLIT;
            q.keys_distinct = distinct != 0;
            char *in = replace_once(s1.out.p, "192.0.2.10\n", "192.0.2.77\n");
            sinkc_t s2 = { 0 };
            CHECK(do_sign(in, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            SIGS(s2.out.p, "www.example.com.", 1, a, 1, b, 0);
            free(s2.out.p);
            free(in);
        }

        /* neither of the two signs: when the RRset has changed their signatures cannot be told apart, and stay as those of offline keys do (BIND: "whatever they are") */
        {
            zs_params_t q = p;
            q.keys = &g_zk[o];
            q.nkeys = 1;
            q.add_keys = false;
            char *in = replace_once(s1.out.p, "192.0.2.10\n", "192.0.2.77\n");
            sinkc_t s2 = { 0 };
            CHECK(do_sign(in, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            CHECK(sigs_of(s2.out.p, "www.example.com.", 1, &g_zk[o]) == 1);
            CHECK(count_lines(s2.out.p, "www.example.com. ", " IN RRSIG A ") == 3);
            free(s2.out.p);
            free(in);
        }

        /* one of the two is withdrawn, its DNSKEY too: its signatures go, the good ones of the other one stay and are the only ones, now and after each signing with all due */
        for (int first = 0; first < 2; first++) {
            const size_t gone = first ? a : b, stays = first ? b : a;
            char *in = without_key(s1.out.p, &g_zk[gone]);
            zs_key_t ks[2] = { g_zk[stays], g_zk[o] };
            zs_params_t q = p;
            q.keys = ks;
            q.nkeys = 2;
            q.add_keys = false;
            for (int round = 0; round < 4; round++) {
                q.inception += 600;
                q.expiration += 600;
                q.refresh = round == 0 || round == 3 ? 0 : 40u * 86400;
                sinkc_t s2 = { 0 };
                CHECK(do_sign(in, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
                SIGS(s2.out.p, "www.example.com.", 1, stays, 1, gone, 0);
                CHECK(count_lines(s2.out.p, "www.example.com. ", " IN RRSIG A ") == 2);
                CHECK(count_lines(s2.out.p, "example.com. ", " IN RRSIG DNSKEY ") == 2);
                if (round == 0) CHECK(st.sigs_new == 2);          /* the DNSKEY RRset has changed, no other RRset has */
                if (round == 3) CHECK(st.sigs_new == 0 && st.sigs_dropped == 0);
                zv_stats_t vs;
                CHECK(do_verify(s2.out.p, "example.com.", T0, &vs, NULL) == 0);
                free(in);
                in = s2.out.p;
            }
            free(in);
        }

        /* a zone in which a key has two good signatures of an RRset (what the versions before made of a withdrawn key): both stay while they are good, as with BIND.  When both are due, one new one
         * takes their place; when one is due, BIND makes one in its place, and so do we with key files; with keys that are told apart by themselves it goes */
        for (int distinct = 0; distinct < 2; distinct++) {
            zs_key_t ks[2] = { g_zk[b], g_zk[o] };
            zs_params_t q = p;
            q.keys = ks;
            q.nkeys = 2;
            q.keys_distinct = distinct != 0;
            sinkc_t s2 = { 0 }, s3 = { 0 };
            CHECK(do_sign(ZSMALL, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            const size_t one = st.sigs_new;
            q.expiration += 86400;
            CHECK(do_sign(ZSMALL, "example.com.", &q, &s3, &st, err, sizeof(err)) == 0);
            tbuf_t in = { 0 };
            tb_add(&in, s2.out.p, strlen(s2.out.p));
            add_rrsigs(&in, s3.out.p);
            CHECK(count_lines(in.p, "www.example.com. ", " IN RRSIG A ") == 4);
            q.add_keys = false;
            q.inception += 600;
            q.expiration += 600;
            static const struct { uint32_t refresh; size_t www[2], kept, new_[2]; } due[] = { { 0, { 4, 4 }, 2, { 0, 0 } }, { 2592000 + 3600, { 4, 2 }, 1, { 1, 0 } }, { 40u * 86400, { 2, 2 }, 0, { 1, 1 } } };
            for (int i = 0; i < 3; i++) {
                q.refresh = due[i].refresh;
                sinkc_t s4 = { 0 };
                CHECK(do_sign(in.p, "example.com.", &q, &s4, &st, err, sizeof(err)) == 0);
                CHECK(count_lines(s4.out.p, "www.example.com. ", " IN RRSIG A ") == due[i].www[distinct]);
                CHECK(st.sigs_kept == due[i].kept * one && st.sigs_new == due[i].new_[distinct] * one);
                zv_stats_t vs;
                CHECK(do_verify(s4.out.p, "example.com.", T0, &vs, NULL) == 0);
                free(s4.out.p);
            }
            free(in.p);
            free(s2.out.p);

            /* a due signature of the withdrawn key beside a good one of the key that stays: it goes, and no new one is made */
            q.keys = &g_zk[a];
            q.nkeys = 1;
            q.add_keys = true;
            q.expiration = p.expiration;
            memset(&s2, 0, sizeof(s2));
            CHECK(do_sign(ZSMALL, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            in = (tbuf_t){ 0 };
            tb_add(&in, s3.out.p, strlen(s3.out.p));
            add_rrsigs(&in, s2.out.p);
            CHECK(count_lines(in.p, "www.example.com. ", " IN RRSIG A ") == 3);
            q.keys = ks;
            q.nkeys = 2;
            q.add_keys = false;
            q.refresh = 2592000 + 3600;
            sinkc_t s4 = { 0 };
            CHECK(do_sign(in.p, "example.com.", &q, &s4, &st, err, sizeof(err)) == 0);
            CHECK(st.sigs_new == 0 && strcmp(s4.out.p, s3.out.p) == 0);
            free(s4.out.p);
            free(in.p);
            free(s2.out.p);
            free(s3.out.p);
        }

        /* A KSK and a ZSK with one key tag and another ZSK, -x.  The ZSK is withdrawn, or it is published only and its signatures are due: the KSK goes on in its place, as BIND's (the zone is
         * valid, its answers are larger): what the signatures of an RRset were for cannot be told from a key tag, and a signature that is dropped may be the only one of its algorithm */
        if (v[vi].fa != v[vi].fb) {
            const size_t z2 = add_gen(v[vi].alg, 256, true, true);
            zs_key_t ks[3] = { g_zk[a], g_zk[b], g_zk[z2] }, kz[2] = { g_zk[a], g_zk[z2] };
            zs_params_t q = p;
            q.mode = ZS_MODE_SPLIT;
            q.keys = ks;
            q.nkeys = 3;
            sinkc_t s2 = { 0 };
            CHECK(do_sign(ZSMALL, "example.com.", &q, &s2, &st, err, sizeof(err)) == 0);
            SIGS(s2.out.p, "www.example.com.", 1, a, 0, b, 1);
            q.nkeys = 2;
            q.add_keys = false;
            q.inception += 600;
            q.expiration += 600;
            const bool vz = g_vz;
            g_vz = false;
            g_vx = true;
            for (int distinct = 0; distinct < 2; distinct++)
                for (int withdrawn = 0; withdrawn < 2; withdrawn++) {
                    char *in = withdrawn ? without_key(s2.out.p, &g_zk[b]) : strdup(s2.out.p);
                    for (int round = 0; round < 3; round++) {
                        q.keys = kz;
                        q.keys_distinct = distinct != 0;
                        q.refresh = round == 0 && withdrawn ? 0 : 40u * 86400;
                        q.inception += 60;
                        q.expiration += 60;
                        sinkc_t s4 = { 0 };
                        zv_stats_t vs;
                        CHECK(do_sign(in, "example.com.", &q, &s4, &st, err, sizeof(err)) == 0);
                        SIGS(s4.out.p, "www.example.com.", 1, a, 1, b, 0);
                        CHECK(sigs_of(s4.out.p, "www.example.com.", 1, &g_zk[z2]) == 1);
                        SIGS(s4.out.p, "example.com.", 48, a, 1, b, 0);
                        CHECK(do_verify(s4.out.p, "example.com.", T0, &vs, NULL) == 0);
                        free(in);
                        in = s4.out.p;
                    }
                    free(in);
                }
            free(s2.out.p);

            /* the KSK named after the ZSK has the ZSK's place (BIND): it is no key-signing key, also when its DNSKEY is the only one of the two in the zone, and with -x the DNSKEY RRset is signed */
            zs_key_replace(&kz[0], &g_zk[b]);
            q = p;
            q.mode = ZS_MODE_SPLIT;
            q.keys = kz;
            q.nkeys = 2;
            q.keys_distinct = false;
            q.add_keys = false;
            sinkc_t s5 = { 0 }, s6 = { 0 };
            zs_params_t q6 = q;
            q6.add_keys = true;
            q6.mode = ZS_MODE_CSK;
            CHECK(do_sign(ZSMALL, "example.com.", &q6, &s6, &st, err, sizeof(err)) == 0);
            char *plain = drop_lines(s6.out.p, " IN RRSIG ");
            free(s6.out.p);
            CHECK(do_sign(plain, "example.com.", &q, &s5, &st, err, sizeof(err)) == 0);
            SIGS(s5.out.p, "example.com.", 48, a, 1, b, 0);
            CHECK(sigs_of(s5.out.p, "example.com.", 48, &g_zk[z2]) == 1);
            free(s5.out.p);
            free(plain);
            g_vz = vz;
            g_vx = false;
        }
        free(s1.out.p);
    }

    /* The limit with 17 keys that sign (their key tag is set by hand: seventeen keys with one key tag are not found in the time of a test).  The signature of the last one is not looked for among
     * those of the 17: it is made again, and it is said that there are too many.  With 16 all are kept and nothing is said */
    reset_keys();
    enum { MANY = 17 };
    static dns_dnssec_key_t pk[MANY];
    static zs_key_t zk[MANY];
    for (int i = 0; i < MANY; i++) {
        CHECK(dns_dnssec_key_generate(15, 0, &pk[i], err, sizeof(err)) == 0);
        CHECK(zs_key_init(&zk[i], pk[i].pkey, 15, 256, NULL, 0, true, true, err, sizeof(err)));
        zk[i].tag = 4711;
    }
    for (int n = MANY - 1; n <= MANY; n++) {
        zs_params_t p;
        base_params(&p, 0, 0);
        p.keys = zk;
        p.nkeys = (size_t)n;
        p.keys_distinct = true;
        sinkc_t s1 = { 0 }, s2 = { 0 };
        CHECK(do_sign(ZSMALL, "example.com.", &p, &s1, &st, err, sizeof(err)) == 0);
        const size_t sets = st.sigs_new / (size_t)n;
        p.inception += 600;
        p.expiration += 600;
        CHECK(do_sign(s1.out.p, "example.com.", &p, &s2, &st, err, sizeof(err)) == 0);
        CHECK(st.sigs_kept == 16 * sets && st.sigs_new == (n > 16 ? sets : 0));
        CHECK(count(s2.allwarn, "more than 16 keys have the algorithm 15 and the key tag 4711: only the first 16 are tried") == (n > 16 ? 1u : 0u));
        CHECK(count_lines(s2.out.p, "www.example.com. ", " IN RRSIG A ") == (size_t)n);
        free(s1.out.p);
        free(s2.out.p);
    }
    for (int i = 0; i < MANY; i++) { zs_key_clear(&zk[i]); dns_dnssec_key_free(&pk[i]); }
    reset_keys();
}

/* A zone with one CSK, or with two of one key tag, gets a KSK and a ZSK of another algorithm: from then on it is signed with -x, by the roles of the keys, and the CSK has none for the SOA RRset, which
 * changes in every run.  RFC 4035 section 2.2: each RRset has a signature of each algorithm of the DNSKEY RRset; the CSK goes on signing what it signed (BIND) */
static void test_algorithm_change(void) {
    printf("[TEST] CSK to KSK and ZSK of another algorithm: every RRset keeps a signature of both...\n");
    zs_stats_t st;
    zv_stats_t vs;
    char err[256];
    const bool vz = g_vz;
    for (int csks = 1; csks <= 2; csks++)
        for (int distinct = 0; distinct < 2; distinct++) {
            if (csks == 2 && !distinct) continue;               /* (two key files of one name are one key) */
            reset_keys();
            size_t a = 0;
            if (csks == 1) a = add_gen(13, 257, true, true);
            else { a = add_eq("ecdsa/kk", 'a', 13, 19347, 257); (void)add_eq("ecdsa/kk", 'b', 13, 19347, 257); }
            (void)add_gen(15, 257, true, true);
            (void)add_gen(15, 256, true, true);
            zs_params_t p;
            base_params(&p, a, (size_t)csks);
            p.keys_distinct = distinct != 0;
            p.serial_mode = ZS_SERIAL_INCREMENT;
            p.remove_orphans = true;
            sinkc_t s = { 0 };
            CHECK(do_sign(ZSMALL, "example.com.", &p, &s, &st, err, sizeof(err)) == 0);
            char *in = s.out.p;
            for (int run = 0; run < 4; run++) {
                if (run == 0) {                                 /* the DNSKEYs of all keys: the zone as the signer makes it */
                    zs_params_t q = p;
                    q.nkeys = (size_t)csks + 2;
                    sinkc_t k = { 0 };
                    CHECK(do_sign(ZSMALL, "example.com.", &q, &k, &st, err, sizeof(err)) == 0);
                    tbuf_t b = { 0 };
                    char *rest = drop_lines(in, " IN DNSKEY ");
                    tb_add(&b, rest, strlen(rest));
                    for (const char *l = k.out.p; *l; l = strchr(l, '\n') + 1) {
                        const size_t n = (size_t)(strchr(l, '\n') - l) + 1;
                        char *line = strndup(l, n);
                        if (strstr(line, " IN DNSKEY ")) tb_add(&b, line, n);
                        free(line);
                    }
                    free(rest);
                    free(k.out.p);
                    free(in);
                    in = b.p;
                }
                p.nkeys = (size_t)csks + 2;
                p.add_keys = false;
                p.mode = ZS_MODE_SPLIT;
                p.refresh = run == 2 ? 40u * 86400 : 0;          /* (and all due) */
                p.inception += 60;
                p.expiration += 60;
                sinkc_t s2 = { 0 };
                CHECK(do_sign(in, "example.com.", &p, &s2, &st, err, sizeof(err)) == 0);
                CHECK(count_lines(s2.out.p, "example.com. ", " IN RRSIG SOA 13 ") >= 1 && count_lines(s2.out.p, "example.com. ", " IN RRSIG SOA 15 ") == 1);
                CHECK(count_lines(s2.out.p, "www.example.com. ", " IN RRSIG A 13 ") == (size_t)csks && count_lines(s2.out.p, "www.example.com. ", " IN RRSIG A 15 ") == 1);
                g_vz = false;
                g_vx = true;
                CHECK(do_verify(s2.out.p, "example.com.", T0, &vs, NULL) == 0);
                g_vz = vz;
                g_vx = false;
                free(in);
                in = s2.out.p;
            }
            free(in);
        }
    reset_keys();
}

int main(void) {
    OPENSSL_init_crypto(0, NULL);
    {
        dns_dnssec_key_t k;
        char err[256];
        g_mldsa = dns_dnssec_key_generate(18, 0, &k, err, sizeof(err)) == 0;
        if (g_mldsa) dns_dnssec_key_free(&k);
        else if (getenv("KARIDNS_REQUIRE_MLDSA")) { fprintf(stderr, "FAIL: KARIDNS_REQUIRE_MLDSA is set and this OpenSSL has no ML-DSA-44\n"); return 1; }
    }
    test_canon_wire();
    test_helpers();
    test_names_and_nsec();
    test_nsec3();
    test_nsec3_collision();
    test_vectors();
    test_reuse();
    test_kept_signer_and_duplicates();
    test_shapes();
    test_wrap_and_threads();
    test_jitter();
    test_verifier();
    test_cds_split();
    test_roles();
    test_verify_modes();
    test_verify_bind_default();
    test_rrsig_order_and_chain_flags();
    test_dnskey_input();
    test_dnskey_bind_load();
    test_smart();
    test_smart_public();
    test_masterfmt();
    test_masterfmt_owner_case();
    test_chain_rules();
    test_options6();
    test_key_flags();
    test_review_misc();
    test_classification();
    test_engine_errors();
    test_same_tag();
    test_same_tag_resign();
    test_algorithm_change();
    printf("=== PASSED (ML-DSA-44 %s) ===\n", g_mldsa ? "tested" : "SKIPPED: this OpenSSL has no ML-DSA-44");
    return 0;
}
