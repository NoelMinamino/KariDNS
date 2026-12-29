/*
 * test_zone_krs.c - the formats of docs/krs1-spec.md: KRS1 (dns_zone_krs.c, dns_zone_krs_image.c), KRD1 (dns_zone_krs_diff.c), the canonical
 * settings (dns_zone_settings.c), a zone image from a stream (dns_zone_krs_build.c) and KRM1 (dns_krm.c).
 *
 *   test_zone_krs                      all tests; the vectors must be those of tests/vectors/krs1.txt
 *   test_zone_krs --print-vectors      writes that file (tests/krs1_vectors_check.pl computes it again on its own)
 *   test_zone_krs --measure N          time and memory of a zone of N records
 * Run from the repository root.
 */
#include <assert.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#ifdef __FreeBSD__
#include <malloc_np.h>
#endif

#include "dns_config_parser.h"
#include "dns_krm.h"
#include "dns_utils.h"
#include "dns_wire.h"
#include "dns_zone_image.h"
#include "dns_zone_krs.h"
#include "dns_zone_krs_build.h"
#include "dns_zone_parser.h"
#include "dns_zone_settings.h"

int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) {
    (void)mode; (void)writable;
    return open(path, flags);
}

static unsigned g_checks, g_failed;
#define CHECK(c) CHECK_MSG(c, "%s", #c)
#define CHECK_MSG(c, ...) do { g_checks++; if (!(c)) { g_failed++; printf("  [FAIL] line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ---- helpers ---- */
typedef struct { uint8_t *p; size_t n, cap; size_t fail_at; } buf_t;      /* fail_at: a sink that refuses once it has that many octets (0: never) */

static void buf_add(buf_t *b, const void *p, size_t n) {
    if (b->n + n > b->cap) {
        b->cap = (b->n + n) * 2;
        b->p = realloc(b->p, b->cap);
        assert(b->p);
    }
    if (n) memcpy(b->p + b->n, p, n);
    b->n += n;
}
static int buf_sink(void *ud, const uint8_t *p, size_t n) {
    buf_t *b = ud;
    if (b->fail_at && b->n + n >= b->fail_at) return -1;
    buf_add(b, p, n);
    return 0;
}
static bool buf_same(const buf_t *a, const buf_t *b) { return a->n == b->n && memcmp(a->p, b->p, a->n) == 0; }

static uint32_t g_rnd = 1;
static uint32_t rnd(uint32_t n) {      /* repeatable */
    g_rnd = g_rnd * 1103515245u + 12345u;
    return ((g_rnd >> 16) | (g_rnd << 16)) % n;
}

/* the image of a zone text; NULL when the zone is refused */
static zone_image_t *load_as(const char *text, const char *apex, bool tinydns) {
    const size_t len = strlen(text);
    char *buf = strdup(text);
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err = { 0 };
    parse_context_t ctx = { .base_dir = ".", .default_origin = apex, .is_standalone_mode = true, .err_out = &err };
    zone_image_t *img = NULL;
    if ((tinydns ? parse_tinydns_data(buf, len, &a, &ctx) : parse_zone_fast(buf, len, &a, &ctx)) >= 0) {
        (void)zone_arena_drop_out_of_zone(&a, apex, NULL, NULL);
        if (build_zone_index(&a, true) == 0) img = zone_image_freeze(&a, apex);
    }
    zone_arena_destroy(&a);
    free(buf);
    return img;
}
static zone_image_t *load(const char *text) { return load_as(text, "example.test.", false); }

static krs_rc_t stream_of(const zone_image_t *img, const krs_image_opts_t *o, buf_t *out, uint8_t id[KRS_ID_LEN], const char **why) {
    krs_image_t *s = krs_image_new(img, o);
    krs_writer_t *w = krs_writer_new(false, out ? buf_sink : NULL, out);
    assert(s && w);
    krs_src_t src = krs_image_src(s);
    uint64_t size = 0;
    const krs_rc_t rc = krs_copy(&src, w, id, &size, why);
    if (rc == KRS_OK && out) CHECK(size == out->n);
    krs_writer_free(w);
    krs_image_free(s);
    return rc;
}

/* text -> stream and id, which must work */
static void stream(const char *text, bool tinydns, const krs_image_opts_t *opts, buf_t *out, uint8_t id[KRS_ID_LEN]) {
    const krs_image_opts_t plain = { .apex = "example.test." };
    zone_image_t *img = load_as(text, "example.test.", tinydns);
    const char *why = "";
    CHECK_MSG(img != NULL, "the zone does not load: %.200s", text);
    if (!img) exit(1);
    const krs_rc_t rc = stream_of(img, opts ? opts : &plain, out, id, &why);
    CHECK_MSG(rc == KRS_OK, "no stream (%d): %s", rc, why);
    zone_image_free(img);
}
static bool same_id(const char *a, bool ta, const char *b, bool tb) {
    uint8_t x[KRS_ID_LEN], y[KRS_ID_LEN];
    stream(a, ta, NULL, NULL, x);
    stream(b, tb, NULL, NULL, y);
    return memcmp(x, y, KRS_ID_LEN) == 0;
}

/* read a stream in chunks of at most `chunk` octets (0: at once) and write it again */
static krs_rc_t reread(const buf_t *in, bool diff, size_t chunk, buf_t *out, uint8_t *id, const char **why) {
    static char text[200];
    krs_reader_t *r = krs_reader_new(diff);
    krs_writer_t *w = krs_writer_new(diff, buf_sink, out);
    assert(r && w);
    krs_item_t it;
    krs_rc_t rc = KRS_MORE;
    size_t at = 0;
    do {
        size_t n = in->n - at;
        if (chunk && n > chunk) n = 1 + rnd((uint32_t)chunk);
        /* a copy of the exact size, so that a sanitizer sees a read behind it */
        uint8_t *part = malloc(n ? n : 1);
        assert(part);
        memcpy(part, in->p + at, n);
        krs_reader_feed(r, part, n);
        while ((rc = krs_reader_next(r, &it)) == KRS_OK) {
            const krs_rc_t rw = krs_writer_put(w, &it);
            CHECK_MSG(rw == KRS_OK, "what was read cannot be written: %s", krs_writer_why(w));
        }
        free(part);
        at += n;
    } while (rc == KRS_MORE && at < in->n);
    if (rc == KRS_MORE) rc = krs_reader_finish(r, diff ? NULL : id);
    snprintf(text, sizeof(text), "%s", krs_reader_why(r));
    *why = text;
    uint8_t id2[KRS_ID_LEN];
    if (rc == KRS_OK) {
        CHECK(krs_writer_finish(w, diff ? NULL : id2, NULL) == KRS_OK);
        if (!diff) CHECK(memcmp(id, id2, KRS_ID_LEN) == 0);
    }
    krs_writer_free(w);
    krs_reader_free(r);
    return rc;
}

static krs_reader_t *reader_on(const buf_t *b, bool diff) {
    krs_reader_t *r = krs_reader_new(diff);
    assert(r);
    krs_reader_feed(r, b->p, b->n);
    return r;
}

static krs_rc_t make(const buf_t *a, const buf_t *b, const uint8_t ia[KRS_ID_LEN], const uint8_t ib[KRS_ID_LEN], buf_t *out, uint64_t *size, const char **why) {
    krs_reader_t *ra = reader_on(a, false), *rb = reader_on(b, false);
    krs_src_t sa = krs_reader_src(ra), sb = krs_reader_src(rb);
    static char text[200];
    const krs_rc_t rc = krs_diff_make(&sa, &sb, ia, ib, buf_sink, out, size, why);
    snprintf(text, sizeof(text), "%s", rc == KRS_OK ? "" : *why);
    *why = text;
    krs_reader_free(ra);
    krs_reader_free(rb);
    return rc;
}

static krs_rc_t apply(const buf_t *a, const buf_t *d, buf_t *out, uint8_t id[KRS_ID_LEN], const char **why) {
    krs_reader_t *ra = reader_on(a, false), *rd = reader_on(d, true);
    krs_writer_t *w = krs_writer_new(false, buf_sink, out);
    assert(w);
    krs_src_t sa = krs_reader_src(ra), sd = krs_reader_src(rd);
    static char text[200];
    const krs_rc_t rc = krs_diff_apply(&sa, &sd, w, id, why);
    snprintf(text, sizeof(text), "%s", rc == KRS_OK ? "" : *why);
    *why = text;
    krs_writer_free(w);
    krs_reader_free(ra);
    krs_reader_free(rd);
    return rc;
}

/* ---- zones ---- */
#define SOA "@ 3600 IN SOA ns1 host 1 7200 3600 1209600 300\n"
static const char k_plain[] = "$TTL 300\n" SOA "@ IN NS ns1\nns1 IN A 192.0.2.1\nwww IN A 192.0.2.10\nwww IN A 192.0.2.9\nwww IN AAAA 2001:db8::9\n";
static const char k_plain2[] = "$TTL 300\n@ 3600 IN SOA ns1 host 2 7200 3600 1209600 300\n@ IN NS NS1\nns1 301 IN A 192.0.2.1\nmail IN A 192.0.2.7\nwww IN A 192.0.2.10\nwww IN AAAA 2001:db8::a\n";
static const char k_types[] =
    "$TTL 300\n" SOA
    "@ IN NS NS1.Example.TEST.\n@ IN NS ns2.example.net.\nWWW IN A 192.0.2.10\nwww IN AAAA 2001:db8::1\nwww IN TXT \"b\" \"\"\nwww IN TXT \"a\"\n"
    "@ IN MX 10 Mail\nmail IN A 192.0.2.3\n_sip._tcp IN SRV 1 2 5060 mail\n*.wild IN TXT \"any\"\na\\.b.sub IN A 192.0.2.4\n\\001.sub IN A 192.0.2.5\nsub IN A 192.0.2.6\n"
    "\\200.sub IN A 192.0.2.7\nsvc IN HTTPS 1 . alpn=h2,h3 port=8443\nsvc IN CAA 0 issue \"ca.example.net\"\nx IN NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.test!\" .\n"
    "x IN TYPE65280 \\# 3 abcdef\nx IN TYPE65280 \\# 0\n"
    /* the order of names that differ in letter case, two NSEC3 chains */
    "mx IN MX 10 B\nmx IN MX 10 a\nmx IN SRV 0 0 1 D\nmx IN SRV 0 0 1 c\n@ IN NSEC3PARAM 1 0 0 AB\n@ IN NSEC3PARAM 1 0 0 -\n"
    "x IN CNAMEX\n";
/* RDATA that a record in text form cannot hold: a zero octet in a string (record_keep_rdata()) */
static const char k_octets[] = "$TTL 300\n" SOA "@ IN NS ns1\nns1 IN A 192.0.2.1\nx IN TXT \"a\\000b\" \"c\"\nx IN TXT \"\\000\"\n";
/* "MX IN MX 10 b": the first record of mx.example.test. again in other letters, for the vectors only (the server drops it when it makes the image) */
static const char k_types_again[] = "rr = 024d58076578616d706c65047465737400 15 300 000a0162076578616d706c65047465737400\n";
static const char k_tags[] =
    "$TTL 300\n$LOCATION-TAG Inside 10.0.0.0/8 2001:db8:1::1/48\n$LOCATION-TAG outside any\n$ECS-SUBNET-TAG east 198.51.100.7/24\n" SOA
    "@ IN NS ns1\nns1 IN A 192.0.2.1\n$LOCATION INSIDE\nwww IN A 10.0.0.1\nwww 60 IN A 10.0.0.2\n$LOCATION outside\nwww IN A 192.0.2.2\n$ECS-SUBNET East\nwww IN A 192.0.2.3\n"
    "$LOCATION none\n$ECS-SUBNET none\nwww IN A 192.0.2.9\n";
static const char k_tinydns[] =
    "%lo:10\n%lo:10.1\n%ex:192.0.2\n%ex\n"
    "Zexample.test:ns1.example.test:host.example.test:7:7200:3600:1209600:300:3600::ex\n"
    "Zexample.test:ns1.example.test:host.example.test:7:7200:3600:1209600:60:3600\n"
    "&example.test::ns1.example.test:300\n+ns1.example.test:192.0.2.1:300\n+www.example.test:10.0.0.1:60::lo\n+www.example.test:192.0.2.8:0:4000000065b3f2a0\n"
    "+www.example.test:192.0.2.9:300:4000000075b3f2a0:ex\nCgo.example.test:www.example.test:300::lo\nCgo.example.test:ns1.example.test:300\n";
static const char k_settings[] = "allow-transfer port 853 transport tls { !192.0.2.9; 192.0.2.0/24; key \"axfr.example\"; };\ntransfer-acl-match all;\necs-trusted-resolvers { 192.0.2.53; };\n"
                                 "additional-from-auth yes;\nzone-udp-bufsize 1232;\n";

/* ---- vectors ---- */
static void hex(FILE *f, const char *name, const uint8_t *p, size_t n) {
    fprintf(f, "%s = ", name);
    for (size_t i = 0; i < n; i++) fprintf(f, "%02x", p[i]);
    fprintf(f, "\n");
}

/* the zone as the image has it, in the order of the zone: what the Perl implementation starts from */
static void print_zone(FILE *f, const char *name, const char *text, bool tinydns, const char *settings, buf_t *out, uint8_t id[KRS_ID_LEN]) {
    const krs_image_opts_t o = { .apex = "example.test.", .settings = settings, .settings_len = strlen(settings) };
    stream(text, tinydns, &o, out, id);
    zone_image_t *img = load_as(text, "example.test.", tinydns);
    fprintf(f, "\n[zone %s]\n", name);
    hex(f, "settings", (const uint8_t *)settings, strlen(settings));
    int n = 0;
    const tinydns_location_entry_t *l = zone_image_locations(img, &n);
    for (int i = 0; i < n; i++) fprintf(f, "location = %02x%02x %u.%u.%u.%u/%u\n", (uint8_t)l[i].code[0], (uint8_t)l[i].code[1], l[i].prefix[0], l[i].prefix[1], l[i].prefix[2], l[i].prefix[3], l[i].prefix_bits);
    for (int kind = 0; kind < 2; kind++) {
        zone_image_tags_t it;
        zone_image_tag_t t;
        zone_image_tags_open(img, kind, &it);
        while (zone_image_tags_next(&it, &t)) {
            const char *c;
            cidr_entry_t e;
            while (zone_image_tag_next_cidr(&t, &c, &e)) {
                fprintf(f, "%s = %s ", kind ? "ecs-tag" : "location-tag", t.tag);
                if (e.is_any) fprintf(f, "any\n");
                else {
                    for (int i = 0; i < (e.family == AF_INET ? 4 : 16); i++) fprintf(f, "%02x", e.addr[i]);
                    fprintf(f, "/%u\n", e.prefix);
                }
            }
        }
    }
    for (uint32_t q = 0; q < img->n_rrs; q++) {
        const uint32_t k = zone_image_seq_rr(img, q);
        const zone_image_ext_t *e = zone_image_rr_ext(img, k);
        uint8_t w[256];
        const long wl = write_uncompressed_name_ext(w, 0, sizeof(w), e && e->alt_text_off ? zone_image_str(img, e->alt_text_off) : zone_image_name_text(img, zone_image_rr_name(img, k)), false);
        fprintf(f, "rr = ");
        for (long i = 0; i < wl; i++) fprintf(f, "%02x", w[i]);
        fprintf(f, " %u %u ", zone_image_rr_type(img, k), zone_image_rr_ttl(img, k));
        for (uint16_t i = 0; i < zone_image_rr_rdlen(img, k); i++) fprintf(f, "%02x", zone_image_rr_rdata(img, k)[i]);
        if (e && e->loc_tag_off) fprintf(f, " loc=%s", zone_image_str(img, e->loc_tag_off));
        if (e && e->ecs_tag_off) fprintf(f, " ecs=%s", zone_image_str(img, e->ecs_tag_off));
        if (e && (e->loc[0] || e->loc[1])) fprintf(f, " code=%02x%02x", (uint8_t)e->loc[0], (uint8_t)e->loc[1]);
        if (e && e->ttd) fprintf(f, " %s=%lld", e->flags & ZONE_IMAGE_EXT_COUNTDOWN ? "until" : "from", (long long)e->ttd);
        fprintf(f, "\n");
    }
    if (strcmp(name, "types") == 0) fputs(k_types_again, f);
    zone_image_free(img);
    hex(f, "stream", out->p, out->n);
    hex(f, "id", id, KRS_ID_LEN);
}

static size_t wire(const char *name, uint8_t out[256]) {
    const long n = write_uncompressed_name_ext(out, 0, 256, name, true);
    assert(n > 0);
    return (size_t)n;
}

static int entry_cmp(const void *pa, const void *pb) {
    const krm_entry_t *a = pa, *b = pb;
    const int ba = krm_bucket_of(a->name, a->name_len), bb = krm_bucket_of(b->name, b->name_len);
    if (ba != bb) return ba < bb ? -1 : 1;
    const int c = memcmp(a->name, b->name, a->name_len < b->name_len ? a->name_len : b->name_len);
    return c ? c : (int)a->name_len - (int)b->name_len;
}

static void print_vectors(FILE *f) {
    fprintf(f, "# Test vectors of docs/krs1-spec.md (KRS1, KRD1, KRM1).  Written by test_zone_krs --print-vectors, and computed again by\n"
               "# tests/krs1_vectors_check.pl from the lines above each result.  Octets are hexadecimal.  Zone: example.test.\n"
               "# rr = owner type TTL RDATA [attributes], in the order of the zone.\n");
    char types[sizeof(k_types)];
    snprintf(types, sizeof(types), "%s", k_types);
    *strstr(types, "x IN CNAMEX") = '\0';
    buf_t a = { 0 }, b = { 0 }, c = { 0 }, d = { 0 };
    uint8_t ia[KRS_ID_LEN], ib[KRS_ID_LEN], id[KRS_ID_LEN];
    print_zone(f, "plain", k_plain, false, "", &a, ia);
    print_zone(f, "plain2", k_plain2, false, k_settings, &b, ib);
    print_zone(f, "types", types, false, "", &c, id);
    c.n = 0;
    print_zone(f, "tags", k_tags, false, "", &c, id);
    c.n = 0;
    print_zone(f, "tinydns", k_tinydns, true, "", &c, id);
    const char *why = "";
    CHECK_MSG(make(&a, &b, ia, ib, &d, NULL, &why) == KRS_OK, "%s", why);
    fprintf(f, "\n[diff plain plain2]\n");
    hex(f, "diff", d.p, d.n);

    static const char *const names[] = { "example.test.", "example.net.", "a.example.test.", ".", "broken.example." };
    uint8_t w[5][256], out[KRM_ROOT_MAX];
    krm_entry_t e[5];
    memset(e, 0, sizeof(e));
    for (size_t i = 0; i < 5; i++) {
        e[i].name = w[i];
        e[i].name_len = (uint16_t)wire(names[i], w[i]);
        if (i == 4) {
            e[i].state = KRM_UNAVAILABLE;
            continue;
        }
        e[i].serial = (uint32_t)i + 1;
        e[i].size = i ? 1000 * i : a.n;
        memcpy(e[i].id, i ? ib : ia, KRM_ID_LEN);
    }
    fprintf(f, "\n[manifest]\n");
    qsort(e, 5, sizeof(e[0]), entry_cmp);
    static krm_root_t root;
    memset(&root, 0, sizeof(root));
    for (size_t i = 0; i < 5; i++) {
        size_t n = 0;
        fprintf(f, "entry = ");
        for (size_t k = 0; k < e[i].name_len; k++) fprintf(f, "%02x", e[i].name[k]);
        if (e[i].state) fprintf(f, " unavailable\n");
        else {
            char t[KRS_ID_TEXT_SIZE];
            krs_id_text(e[i].id, t);
            fprintf(f, " %u %llu %s\n", e[i].serial, (unsigned long long)e[i].size, t);
        }
        const unsigned bk = (unsigned)krm_bucket_of(e[i].name, e[i].name_len);
        CHECK(krm_bucket_encode(bk, &e[i], 1, out, sizeof(out), &n, &why));      /* (five names, five buckets) */
        hex(f, "bucket", out, n);
        CHECK(!krm_root_has(&root, bk) && krm_bucket_id(out, n, id));
        krm_root_set(&root, bk, id);
    }
    const size_t n = krm_root_encode(&root, out);
    hex(f, "root", out, n);
    CHECK(krm_manifest_id(out, n, id));
    hex(f, "manifest-id", id, KRM_ID_LEN);
    free(a.p); free(b.p); free(c.p); free(d.p);
}

static void test_vectors(void) {
    printf("vectors\n");
    FILE *t = tmpfile(), *f = fopen("tests/vectors/krs1.txt", "rb");
    CHECK(t && f);
    if (!t || !f) return;
    print_vectors(t);
    rewind(t);
    char x[70000], y[70000];
    unsigned line = 0;
    for (;;) {
        const char *px = fgets(x, sizeof(x), t), *py = fgets(y, sizeof(y), f);
        line++;
        if (!px || !py) {
            CHECK_MSG(!px && !py, "tests/vectors/krs1.txt has another number of lines (line %u)", line);
            break;
        }
        CHECK_MSG(strcmp(x, y) == 0, "line %u of tests/vectors/krs1.txt is\n%.300s\nand not\n%.300s", line, y, x);
    }
    fclose(t);
    fclose(f);
}

/* ---- content: what changes the id and what does not ---- */
static void test_content(void) {
    printf("content\n");
#define Z(rest) "$TTL 300\n" SOA "@ IN NS ns1\nns1 IN A 192.0.2.1\n" rest
    /* no content: order of the lines, a repeated record, the way a name, a TTL, an address or RDATA is written, the tinydns format */
    CHECK(same_id(Z("www IN A 192.0.2.2\nwww IN A 192.0.2.3\n"), false, Z("www IN A 192.0.2.3\nwww IN A 192.0.2.2\nwww IN A 192.0.2.3\n"), false));
    CHECK(same_id(Z("www 5m IN AAAA 2001:db8::1\n"), false, Z("www.example.test. 300 IN AAAA 2001:0db8:0:0:0:0:0:1\n"), false));
    CHECK(same_id(Z("www IN A 192.0.2.2\n"), false, Z("www IN A \\# 4 c0000202\n"), false));
    CHECK(same_id(Z("\\119ww IN TXT abc\n"), false, Z("www IN TXT \"abc\"\n"), false));
    CHECK(same_id(Z("www 300 IN A 192.0.2.2\nwww 200 IN A 192.0.2.3\n"), false, Z("www 200 IN A 192.0.2.2\nwww 200 IN A 192.0.2.3\n"), false));      /* RFC 2181 5.2 */
    CHECK(same_id("$TTL 300\n@ 3600 IN SOA ns1 host 7 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.1\n*.w IN MX 10 ns1\n", false,
                  "Zexample.test:ns1.example.test:host.example.test:7:7200:3600:1209600:300:3600\n&example.test::ns1.example.test:300\n+ns1.example.test:192.0.2.1:300\n@*.w.example.test::ns1.example.test:10:300\n", true));
    /* content: the letter case of an owner and of a name in RDATA, a TTL, a record */
    CHECK(!same_id(Z("www IN A 192.0.2.2\n"), false, Z("wwW IN A 192.0.2.2\n"), false));
    CHECK(!same_id(Z("www IN MX 1 ns1\n"), false, Z("www IN MX 1 NS1\n"), false));
    CHECK(!same_id(Z("www IN A 192.0.2.2\n"), false, Z("www 301 IN A 192.0.2.2\n"), false));
    CHECK(!same_id(Z("www IN A 192.0.2.2\n"), false, Z(""), false));
    /* the case of one owner that is written in two ways: both are served as written, whichever comes first */
    CHECK(same_id(Z("www IN A 192.0.2.2\nWWW IN A 192.0.2.3\n"), false, Z("WWW IN A 192.0.2.3\nwww IN A 192.0.2.2\n"), false));
    CHECK(!same_id(Z("www IN A 192.0.2.2\nWWW IN A 192.0.2.3\n"), false, Z("WWW IN A 192.0.2.2\nwww IN A 192.0.2.3\n"), false));
    /* the same record in other letters is there once, as it is written first: the owner, and names in the RDATA of the types of RFC 4034 section 6.2, no others */
    CHECK(same_id(Z("www IN A 192.0.2.2\nWWW IN A 192.0.2.2\n"), false, Z("www IN A 192.0.2.2\n"), false));
    CHECK(!same_id(Z("WWW IN A 192.0.2.2\nwww IN A 192.0.2.2\n"), false, Z("www IN A 192.0.2.2\n"), false));
    CHECK(same_id(Z("www IN MX 1 Ns1\nwww IN MX 1 nS1\n"), false, Z("www IN MX 1 Ns1\n"), false));
    CHECK(same_id(Z("www IN SRV 1 2 3 Ns1\nwww IN SRV 1 2 3 nS1\n"), false, Z("www IN SRV 1 2 3 Ns1\n"), false));
    CHECK(same_id(Z("www IN NAPTR 1 2 \"U\" \"E2U+sip\" \"\" Ns1\nwww IN NAPTR 1 2 \"U\" \"E2U+sip\" \"\" nS1\n"), false, Z("www IN NAPTR 1 2 \"U\" \"E2U+sip\" \"\" Ns1\n"), false));
    CHECK(!same_id(Z("www IN NAPTR 1 2 \"U\" \"E2U+sip\" \"\" ns1\nwww IN NAPTR 1 2 \"u\" \"E2U+sip\" \"\" ns1\n"), false, Z("www IN NAPTR 1 2 \"U\" \"E2U+sip\" \"\" ns1\n"), false));
    CHECK(!same_id(Z("www IN HTTPS 1 Ns1\nwww IN HTTPS 1 nS1\n"), false, Z("www IN HTTPS 1 Ns1\n"), false));
    CHECK(!same_id(Z("www IN TXT abc\nwww IN TXT ABC\n"), false, Z("www IN TXT abc\n"), false));
    /* the same data for other clients is another record */
    CHECK(!same_id(Z("$LOCATION-TAG in 10.0.0.0/8\nwww IN A 192.0.2.2\n$LOCATION in\nwww IN A 192.0.2.2\n"), false, Z("$LOCATION-TAG in 10.0.0.0/8\nwww IN A 192.0.2.2\n"), false));

    /* two NSEC3 chains: the server uses the one whose NSEC3PARAM is first */
    CHECK(!same_id(Z("@ IN NSEC3PARAM 1 0 0 -\n@ IN NSEC3PARAM 1 0 0 AB\n"), false, Z("@ IN NSEC3PARAM 1 0 0 AB\n@ IN NSEC3PARAM 1 0 0 -\n"), false));
    CHECK(same_id(Z("@ IN NSEC3PARAM 1 0 0 -\n@ IN NSEC3PARAM 1 0 0 -\n"), false, Z("@ IN NSEC3PARAM 1 0 0 -\n"), false));

    /* places: the first CNAME or SOA that a client sees is the answer, so there the order is content */
#define TWO(a, b) Z("$LOCATION-TAG in 10.0.0.0/8\n$LOCATION-TAG out 192.0.2.0/24\n" a b "$LOCATION none\n")
#define CN1 "$LOCATION in\ngo IN CNAME www\n"
#define CN2 "$LOCATION none\ngo IN CNAME ns1\n"
#define AAA "$LOCATION in\ngo IN A 192.0.2.8\n"
#define CN3 "$LOCATION out\ngo IN CNAME ns1\n"      /* (beside AAA: no client sees both, else the zone is refused) */
    CHECK(!same_id(TWO(CN1, CN2), false, TWO(CN2, CN1), false));
    CHECK(!same_id(TWO(AAA, CN3), false, TWO(CN3, AAA), false));
    CHECK(same_id(TWO(AAA, "$LOCATION none\ngo IN A 192.0.2.9\n"), false, TWO("$LOCATION none\ngo IN A 192.0.2.9\n", AAA), false));
    /* a record twice, and records elsewhere, move no place; letter case does not make another owner */
    CHECK(same_id(TWO(CN1, CN2), false, TWO(CN1, CN2 CN1), false));
    CHECK(same_id(TWO(CN1, "$LOCATION none\nother IN A 192.0.2.9\n" CN2), false, TWO("$LOCATION none\nother IN A 192.0.2.9\n", CN1 CN2), false));
    CHECK(!same_id(TWO(CN1, "$LOCATION none\nGO IN CNAME ns1\n"), false, TWO("$LOCATION none\nGO IN CNAME ns1\n", CN1), false));

    /* the records of an ordered owner say their places, no others do; NSEC and RRSIG beside a CNAME give no order */
    static const struct { const char *text; unsigned placed, all; } p[] = {
        { TWO(CN1, CN2), 2, 5 }, { TWO(CN3 "$LOCATION in\ngo IN TXT x\n", AAA), 3, 6 }, { Z("go IN CNAME ns1\n"), 0, 4 },
        { Z("go IN CNAME ns1\ngo IN NSEC www CNAME NSEC\n"), 0, 5 }, { Z("@ IN NSEC3PARAM 1 0 0 -\n"), 0, 4 }, { Z("@ IN NSEC3PARAM 1 0 0 -\n@ IN NSEC3PARAM 1 0 0 AB\n"), 4, 5 },
        { Z("$LOCATION-TAG in 10.0.0.0/8\nd IN DNAME example.net.\n$LOCATION in\nd IN DNAME example.org.\n"), 2, 5 },
    };
    for (size_t i = 0; i < sizeof(p) / sizeof(p[0]); i++) {
        zone_image_t *img = load(p[i].text);
        CHECK_MSG(img != NULL, "zone %zu", i);
        if (!img) continue;
        const krs_image_opts_t o = { .apex = "Example.Test" };
        krs_image_t *s = krs_image_new(img, &o);
        krs_item_t it;
        unsigned placed = 0, all = 0, sum = 0;
        while (krs_image_next(s, &it) == KRS_OK) {
            krs_attrs_t a;
            if (it.kind != KRS_RECORD) continue;
            all++;
            CHECK(krs_attrs_parse(it.u.rec.attrs, it.u.rec.attrs_len, &a) == it.u.rec.attrs_len);
            if (a.flags & KRS_A_PLACE) {
                placed++;
                sum += a.place;
            }
        }
        CHECK_MSG(krs_image_next(s, &it) == KRS_DONE && placed == p[i].placed && all == p[i].all && sum == placed * (placed - (placed > 0)) / 2, "zone %zu: %u of %u placed", i, placed, all);
        krs_image_free(s);
        zone_image_free(img);
    }
    /* tinydns: of two definitions of one network the first counts; the time stamp is as written; a location is content without a record too */
#define T "Zexample.test:ns1.example.test:host.example.test:7:7200:3600:1209600:300:3600\n+www.example.test:192.0.2.8:0:4000000065b3f2a0\n"
    CHECK(same_id("%aa:10\n%bb:11\n" T, true, "%bb:11\n%aa:10\n%cc:10\n" T, true));
    CHECK(!same_id("%aa:10\n%cc:10\n" T, true, "%cc:10\n%aa:10\n" T, true));
    CHECK(!same_id(T, true, "%aa:10\n" T, true));
}

static void test_attrs(void) {
    printf("attributes\n");
    const krs_attrs_t a = { .flags = 0x3F, .loc_tag_len = 3, .ecs_tag_len = 2, .location = { 0, 1 }, .place = 0xFEDC, .time = -2, .loc_tag = "AbC", .ecs_tag = "xY" };
    static const uint8_t want[] = { 0x3F, 3, 0x61, 0x62, 0x63, 2, 0x78, 0x79, 0, 1, 255, 255, 255, 255, 255, 255, 255, 254, 0xFE, 0xDC };
    uint8_t out[KRS_ATTR_MAX];
    krs_attrs_t b;
    CHECK(krs_attrs_encode(&a, out) == sizeof(want) && memcmp(out, want, sizeof(want)) == 0);
    CHECK(krs_attrs_parse(out, sizeof(want), &b) == sizeof(want) && b.place == a.place && b.time == a.time && b.loc_tag_len == 3 && memcmp(b.loc_tag, "abc", 3) == 0 && b.ecs_tag_len == 2 && b.location[1] == 1);
    for (size_t n = 0; n < sizeof(want); n++) CHECK(krs_attrs_parse(out, n, &b) == 0);
}

/* ---- the reader and the writer against each other, in chunks of any size ---- */
/* a zone image from a stream that comes in chunks of at most `chunk` octets (0: at once).  What is taken is served as it was sent: the image gives the same octets again */
static krs_rc_t build(const buf_t *in, size_t chunk, uint64_t max_records, uint64_t max_bytes, uint8_t *id, zone_image_t **keep, const char **why) {
    static char text[200];
    krs_build_t *b = krs_build_new("example.test.", max_records, max_bytes);
    zone_image_t *img = NULL;
    krs_rc_t rc = b ? KRS_OK : KRS_E_INTERNAL;
    size_t at = 0, sl = 0;
    if (keep) *keep = NULL;
    while (rc == KRS_OK && at < in->n) {
        size_t n = in->n - at;
        if (chunk && n > chunk) n = 1 + rnd((uint32_t)chunk);
        uint8_t *part = malloc(n);                   /* (a copy of the exact size, as in reread()) */
        assert(part);
        memcpy(part, in->p + at, n);
        rc = krs_build_add(b, part, n);
        free(part);
        at += n;
    }
    if (rc == KRS_OK) rc = krs_build_finish(b, id, &img);
    CHECK((rc == KRS_OK) == (img != NULL));
    snprintf(text, sizeof(text), "%s", b ? krs_build_why(b) : "out of memory");
    *why = text;
    if (b && rc != KRS_OK) CHECK(text[0] && krs_build_finish(b, id, &img) == rc && !img && krs_build_add(b, in->p, 0) == rc);      /* (an error stays) */
    if (img && krs_test_fail_alloc == 0) {
        buf_t out = { 0 };
        uint8_t again[KRS_ID_LEN];
        const char *w = "", *const s = krs_build_settings(b, &sl);
        const krs_image_opts_t o = { .apex = "example.test.", .settings = s, .settings_len = sl };
        CHECK(stream_of(img, &o, &out, again, &w) == KRS_OK && buf_same(in, &out) && memcmp(id, again, KRS_ID_LEN) == 0);
        free(out.p);
    }
    krs_build_free(b);
    if (keep) *keep = img;
    else zone_image_free(img);
    return rc;
}

static void test_round_trip(void) {
    printf("round trip\n");
    static const struct { const char *text; bool tinydns; } z[] = { { k_plain, false }, { k_plain2, false }, { k_tags, false }, { k_tinydns, true }, { k_octets, false } };
    for (size_t i = 0; i < 5; i++) {
        buf_t in = { 0 };
        uint8_t id[KRS_ID_LEN], id2[KRS_ID_LEN];
        const krs_image_opts_t o = { .apex = "example.test.", .settings = k_settings, .settings_len = strlen(k_settings) };
        stream(z[i].text, z[i].tinydns, &o, &in, id);
        const char *why = "";
        static const size_t chunks[] = { 0, 1, 3, 17, 300 };
        for (size_t c = 0; c < 5; c++) {
            buf_t out = { 0 };
            const krs_rc_t rc = reread(&in, false, chunks[c], &out, id2, &why);
            CHECK_MSG(rc == KRS_OK && buf_same(&in, &out) && memcmp(id, id2, KRS_ID_LEN) == 0, "zone %zu, chunks of %zu: %d %s", i, chunks[c], rc, why);
            free(out.p);
            memset(id2, 0, sizeof(id2));
            CHECK_MSG(build(&in, chunks[c], 0, 0, id2, NULL, &why) == KRS_OK && memcmp(id, id2, KRS_ID_LEN) == 0, "zone %zu, chunks of %zu: %s", i, chunks[c], why);
        }
        /* cut anywhere: never taken for a whole zone */
        for (size_t n = 0; n < in.n; n++) {
            const buf_t part = { in.p, n, 0, 0 };
            buf_t out = { 0 };
            CHECK(reread(&part, false, 0, &out, id2, &why) == KRS_E_TRUNCATED && build(&part, 0, 0, 0, id2, NULL, &why) == KRS_E_TRUNCATED);
            free(out.p);
        }
        /* any octet changed: refused, or another content (what is accepted is written again as it was read) */
        unsigned refused = 0;
        for (size_t n = 0; n < in.n; n++) {
            const uint8_t was = in.p[n];
            in.p[n] ^= (uint8_t)(1u << rnd(8));
            buf_t out = { 0 };
            const krs_rc_t rc = reread(&in, false, 0, &out, id2, &why);
            if (rc == KRS_OK) CHECK_MSG(buf_same(&in, &out) && memcmp(id, id2, KRS_ID_LEN) != 0, "octet %zu", n);
            else refused++;
            const krs_rc_t bc = build(&in, 0, 0, 0, id2, NULL, &why);      /* (it refuses more: another apex, settings that are not canonical, two SOA serials) */
            CHECK_MSG(bc != KRS_OK || (rc == KRS_OK && memcmp(id, id2, KRS_ID_LEN) != 0), "octet %zu", n);
            CHECK(bc != KRS_E_INTERNAL);
            free(out.p);
            in.p[n] = was;
        }
        CHECK(refused > in.n / 10);
        free(in.p);
    }
    /* the longest record, and a zone that is longer than the buffer of the writer */
    char *big = malloc(400000);
    size_t n = (size_t)sprintf(big, "$TTL 300\n%s", SOA);
    for (int r = 0; r < 3; r++) {
        n += (size_t)sprintf(big + n, "big IN TYPE65281 \\# 65000 ");
        for (int i = 0; i < 65000; i++) n += (size_t)sprintf(big + n, "%02x", (i * 7 + r) & 255);
        big[n++] = '\n';
        big[n] = '\0';
        if (n > 270000) break;
    }
    buf_t in = { 0 }, out = { 0 };
    uint8_t id[KRS_ID_LEN], id2[KRS_ID_LEN];
    const char *why = "";
    stream(big, false, NULL, &in, id);
    CHECK(in.n > 2 * 65000);
    CHECK_MSG(reread(&in, false, 4096, &out, id2, &why) == KRS_OK && buf_same(&in, &out), "%s", why);
    CHECK(build(&in, 4096, 0, 0, id2, NULL, &why) == KRS_E_MALFORMED && strstr(why, "without settings"));
    const krs_image_opts_t so = { .apex = "example.test.", .settings = k_settings, .settings_len = strlen(k_settings) };
    in.n = 0;
    stream(big, false, &so, &in, id);
    CHECK_MSG(build(&in, 4096, 0, 0, id2, NULL, &why) == KRS_OK && memcmp(id, id2, KRS_ID_LEN) == 0, "%s", why);
    out.n = 0;
    out.fail_at = 1;
    zone_image_t *img = load(big);
    const krs_image_opts_t o = { .apex = "example.test." };
    CHECK(stream_of(img, &o, &out, id, &why) == KRS_E_SINK && strstr(why, "not taken"));
    zone_image_free(img);
    free(in.p);
    free(out.p);
    free(big);
}

/* ---- random zones ---- */
static char *random_zone(void) {
    static const char *const owner[] = { "a", "b", "A", "a.b", "*.b", "c\\.d", "zz.zz", "@", "b.a", "\\000", "ab" };
    static const char *const tag[] = { "none", "in", "OUT", "none" }, *const target[] = { "ns1", "NS1", "Ns1", "b", "B" };
    char *z = malloc(20000);
    size_t n = (size_t)sprintf(z, "$TTL 300\n$LOCATION-TAG in 10.0.0.0/8 any\n$ECS-SUBNET-TAG out 192.0.2.0/%u\n@ %u IN SOA ns1 host %u 2 3 4 5\n", 20 + rnd(5), rnd(3) * 60, rnd(4));
    for (unsigned i = rnd(40); i-- > 0;) {
        const char *o = owner[rnd(11)];
        if (rnd(4) == 0) n += (size_t)sprintf(z + n, "$LOCATION %s\n", tag[rnd(4)]);
        if (rnd(4) == 0) n += (size_t)sprintf(z + n, "$ECS-SUBNET %s\n", tag[rnd(4)]);
        switch (rnd(12)) {
        case 6: n += (size_t)sprintf(z + n, "%s IN SRV %u 0 1 %s\n", o, rnd(2), target[rnd(5)]); break;
        case 7: n += (size_t)sprintf(z + n, "%s IN NAPTR 1 2 \"%s\" \"s\" \"\" %s\n", o, rnd(2) ? "U" : "u", target[rnd(5)]); break;
        case 8: n += (size_t)sprintf(z + n, "%s IN HTTPS 1 %s\n", o, target[rnd(5)]); break;
        case 9: n += (size_t)sprintf(z + n, "%s IN RP %s %s\n", o, target[rnd(5)], target[rnd(5)]); break;
        case 10: n += (size_t)sprintf(z + n, "%s IN LP 1 %s\n", o, target[rnd(5)]); break;
        case 11: n += (size_t)sprintf(z + n, "@ IN NSEC3PARAM 1 0 %u -\n", rnd(3)); break;
        case 0: n += (size_t)sprintf(z + n, "%s %u IN TXT \"%u\"\n", o, rnd(3), rnd(3)); break;
        case 1: n += (size_t)sprintf(z + n, "%s IN MX %u %s\n", o, rnd(3), owner[rnd(3)]); break;
        case 2: n += (size_t)sprintf(z + n, "%s IN CNAME %s\n", o, owner[rnd(3)]); break;
        case 3: n += (size_t)sprintf(z + n, "%s IN TYPE999 \\# 2 0%u0%u\n", o, rnd(3), rnd(3)); break;
        default: n += (size_t)sprintf(z + n, "%s %u IN A 192.0.2.%u\n", o, rnd(2) * 60, rnd(6)); break;
        }
    }
    return z;
}

static void test_random(unsigned rounds) {
    printf("random zones\n");
    unsigned loaded = 0, ordered = 0;
    buf_t prev = { 0 };
    uint8_t pid[KRS_ID_LEN];
    for (unsigned r = 0; r < rounds; r++) {
        g_rnd = r + 1;
        char *text = random_zone();
        zone_image_t *img = load(text);
        if (!img) {                                   /* two CNAMEs, or a CNAME and other data, for the same clients */
            free(text);
            continue;
        }
        loaded++;
        buf_t s = { 0 }, out = { 0 };
        uint8_t id[KRS_ID_LEN], id2[KRS_ID_LEN];
        const krs_image_opts_t o = { .apex = "example.test.", .settings = k_settings, .settings_len = rnd(3) ? strlen(k_settings) : 0 };
        const char *why = "";
        CHECK_MSG(stream_of(img, &o, &s, id, &why) == KRS_OK, "round %u: %s\n%s", r, why, text);
        CHECK_MSG(reread(&s, false, 1 + rnd(200), &out, id2, &why) == KRS_OK && buf_same(&s, &out), "round %u: %s\n%s", r, why, text);
        if (o.settings_len) CHECK_MSG(build(&s, 1 + rnd(200), 0, 0, id2, NULL, &why) == KRS_OK && memcmp(id, id2, KRS_ID_LEN) == 0, "round %u: %s\n%s", r, why, text);
        else CHECK(build(&s, 0, 0, 0, id2, NULL, &why) == KRS_E_MALFORMED);
        /* an image that went through a builder (UPDATE) is the same content, and so is one that was thawed */
        zone_arena_t a;
        zone_arena_init(&a);
        CHECK(zone_image_thaw(img, &a) == 0);
        zone_image_t *again = zone_image_freeze(&a, "example.test.");
        CHECK(again && krs_image_id(again, &o, id2, NULL, &why) == KRS_OK && memcmp(id, id2, KRS_ID_LEN) == 0);
        zone_image_free(again);
        zone_arena_destroy(&a);
        krs_image_t *im = krs_image_new(img, &o);
        krs_item_t it;
        unsigned records = 0;
        while (krs_image_next(im, &it) == KRS_OK) {
            if (it.kind != KRS_RECORD) continue;
            records++;
            if (it.u.rec.attrs[0] & KRS_A_PLACE) ordered++;
        }
        krs_image_free(im);
        CHECK_MSG(records == img->n_rrs, "round %u: %u records, %u in the image\n%s", r, records, img->n_rrs, text);      /* the rule of what is one record is that of zone_image_freeze() */
        /* the difference from the zone before and back */
        if (prev.p) {
            buf_t d = { 0 }, n1 = { 0 }, d2 = { 0 }, n2 = { 0 };
            uint64_t size = 0;
            CHECK_MSG(make(&prev, &s, pid, id, &d, &size, &why) == KRS_OK && size == d.n, "round %u: %s", r, why);
            CHECK_MSG(apply(&prev, &d, &n1, id2, &why) == KRS_OK && buf_same(&n1, &s) && memcmp(id, id2, KRS_ID_LEN) == 0, "round %u: %s", r, why);
            CHECK_MSG(reread(&d, true, 1 + rnd(50), &d2, NULL, &why) == KRS_OK && buf_same(&d, &d2), "round %u: %s", r, why);
            CHECK(make(&s, &prev, id, pid, &n2, NULL, &why) == KRS_OK);
            d2.n = 0;
            CHECK_MSG(apply(&s, &n2, &d2, id2, &why) == KRS_OK && buf_same(&d2, &prev), "round %u: back: %s", r, why);
            /* on another version it does not fit */
            if (memcmp(pid, id, KRS_ID_LEN) != 0) {
                n1.n = 0;
                const krs_rc_t rc = apply(&s, &d, &n1, id2, &why);
                CHECK_MSG(rc < 0 || (rc == KRS_OK && buf_same(&n1, &s)), "round %u: %d", r, rc);
            }
            free(d.p); free(n1.p); free(d2.p); free(n2.p);
        }
        free(prev.p);
        prev = s;
        memcpy(pid, id, KRS_ID_LEN);
        free(out.p);
        zone_image_free(img);
        free(text);
    }
    free(prev.p);
    CHECK_MSG(loaded > rounds / 4 && ordered > 0, "%u of %u zones loaded", loaded, rounds);
}

/* ---- hostile streams: one rule broken at a time ---- */
static void raw_item(buf_t *b, uint8_t kind, const void *p, size_t n) {
    const uint8_t h[5] = { (uint8_t)((n + 1) >> 24), (uint8_t)((n + 1) >> 16), (uint8_t)((n + 1) >> 8), (uint8_t)(n + 1), kind };
    buf_add(b, h, 5);
    buf_add(b, p, n);
}
#define ITEM(b, kind, lit) raw_item(b, kind, lit, sizeof(lit) - 1)
#define APEX "\7example\4test"
#define ZONE "\0\1" APEX "\0"
/* a record: owner in front of the apex, type (2 octets), TTL (4 octets), RDATA with its length, attributes */
#define REC(owner, type, ttl, rd, attrs) owner APEX "\0" type "\0\1" ttl rd attrs
#define TTL1 "\0\0\0\1"
#define A1 "\0\4\300\0\2\1"
#define A2 "\0\4\300\0\2\2"
#define TA "\0\1"
#define TC "\0\5"
#define TS "\0\6"
#define NAMEX "\0\3\1x\0"
#define NAMEY "\0\3\1y\0"
#define N0 "\0"

static void refuse(int line, buf_t *b, bool diff, krs_rc_t want, const char *text) {
    buf_t out = { 0 };
    const char *why = "";
    krs_reader_t *r = krs_reader_new(diff);
    krs_item_t it;
    krs_reader_feed(r, b->p, b->n);
    krs_rc_t rc;
    while ((rc = krs_reader_next(r, &it)) == KRS_OK) {}
    if (rc >= 0) rc = krs_reader_finish(r, NULL);
    why = krs_reader_why(r);
    g_checks++;
    if (rc != want || !strstr(why, text)) {
        g_failed++;
        printf("  [FAIL] line %d: %d '%s', expected %d '%s'\n", line, rc, why, want, text);
    }
    if (rc < 0) CHECK(krs_reader_next(r, &it) == rc && krs_reader_finish(r, NULL) == rc);      /* it stays refused */
    krs_reader_free(r);
    free(out.p);
    b->n = 4;
}
#define REFUSE(want, text) refuse(__LINE__, &b, diff, want, text)
#define END(n) ITEM(&b, KRS_END, "\0\0\0\0\0\0\0" n)

static void test_hostile(void) {
    printf("hostile streams\n");
    buf_t b = { 0 };
    bool diff = false;
    buf_add(&b, "KRS1", 4);
    /* framing */
    ITEM(&b, KRS_ZONE, ZONE); END("\0"); REFUSE(KRS_OK, "");
    b.n = 0; buf_add(&b, "KRS2", 4); REFUSE(KRS_E_MALFORMED, "not the beginning"); memcpy(b.p, "KRS1", 4);
    b.n = 3; REFUSE(KRS_E_TRUNCATED, "ended before");
    REFUSE(KRS_E_TRUNCATED, "ended before");
    buf_add(&b, "\0\0\0\0", 4); REFUSE(KRS_E_MALFORMED, "a length that no item");
    buf_add(&b, "\0\1\1\227", 4); REFUSE(KRS_E_MALFORMED, "a length that no item");      /* 65,943 */
    buf_add(&b, "\0\1\1\226", 4); REFUSE(KRS_E_TRUNCATED, "ended before");               /* 65,942 */
    buf_add(&b, "\377\377\377\377", 4); REFUSE(KRS_E_MALFORMED, "a length that no item");
    ITEM(&b, KRS_ZONE, ZONE); END("\0"); buf_add(&b, "x", 1); REFUSE(KRS_E_MALFORMED, "behind the END");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, 8, ""); REFUSE(KRS_E_MALFORMED, "unknown kind");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, 0, ""); REFUSE(KRS_E_MALFORMED, "unknown kind");
    /* order of the kinds */
    END("\0"); REFUSE(KRS_E_ORDER, "ZONE item is not the first");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_ZONE, ZONE); REFUSE(KRS_E_ORDER, "ZONE item is not the first");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_SETTINGS, "x"); ITEM(&b, KRS_SETTINGS, "x"); REFUSE(KRS_E_ORDER, "settings are there twice");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOCATION, "ab\0\0\0\0\0"); ITEM(&b, KRS_SETTINGS, "x"); REFUSE(KRS_E_ORDER, "behind one of a later kind");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_ECS_TAG, "\1a\0"); ITEM(&b, KRS_LOC_TAG, "\1a\0"); REFUSE(KRS_E_ORDER, "behind one of a later kind");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_RECORD, REC("", TA, TTL1, A1, N0)); ITEM(&b, KRS_ECS_TAG, "\1a\0"); REFUSE(KRS_E_ORDER, "behind one of a later kind");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_DELETE, REC("", TA, TTL1, A1, N0)); REFUSE(KRS_E_MALFORMED, "of a difference");
    { char v[97] = { 0 }; ITEM(&b, KRS_ZONE, ZONE); raw_item(&b, KRS_VERSIONS, v, 97); REFUSE(KRS_E_MALFORMED, "of a difference"); }
    /* ZONE, SETTINGS, LOCATION, tags */
    ITEM(&b, KRS_ZONE, "\0\1"); REFUSE(KRS_E_MALFORMED, "class IN");
    ITEM(&b, KRS_ZONE, "\0\3" APEX "\0"); REFUSE(KRS_E_MALFORMED, "class IN");
    ITEM(&b, KRS_ZONE, "\0\1" APEX); REFUSE(KRS_E_MALFORMED, "zone name");
    ITEM(&b, KRS_ZONE, "\0\1" APEX "\0\0"); REFUSE(KRS_E_MALFORMED, "zone name");
    ITEM(&b, KRS_ZONE, "\0\1\4Test\0"); REFUSE(KRS_E_MALFORMED, "zone name");
    ITEM(&b, KRS_ZONE, "\0\1\300\14"); REFUSE(KRS_E_MALFORMED, "zone name");
    ITEM(&b, KRS_ZONE, "\0\1\0"); ITEM(&b, KRS_RECORD, "\1a\0" TA "\0\1" TTL1 A1 N0); END("\1"); REFUSE(KRS_OK, "");      /* the root zone */
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_SETTINGS, ""); REFUSE(KRS_E_MALFORMED, "empty settings");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_SETTINGS, "a\0b"); REFUSE(KRS_E_MALFORMED, "no text");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_SETTINGS, "a\r\n"); REFUSE(KRS_E_MALFORMED, "no text");
    { char *t = malloc(32769); memset(t, 'x', 32769);
      ITEM(&b, KRS_ZONE, ZONE); raw_item(&b, KRS_SETTINGS, t, 32768); END("\0"); REFUSE(KRS_OK, "");
      ITEM(&b, KRS_ZONE, ZONE); raw_item(&b, KRS_SETTINGS, t, 32769); REFUSE(KRS_E_LIMIT, "32768"); free(t); }
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOCATION, "ab\10\12\0\0"); REFUSE(KRS_E_MALFORMED, "tinydns location");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOCATION, "ab\41\12\0\0\0"); REFUSE(KRS_E_MALFORMED, "tinydns location");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOCATION, "ab\7\13\0\0\0"); REFUSE(KRS_E_MALFORMED, "tinydns location");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOCATION, "ab\10\13\0\0\0"); ITEM(&b, KRS_LOCATION, "aa\10\13\0\0\0"); REFUSE(KRS_E_ORDER, "tinydns location");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOCATION, "ab\10\13\0\0\0"); ITEM(&b, KRS_LOCATION, "aa\7\12\0\0\0"); REFUSE(KRS_E_ORDER, "tinydns location");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOCATION, "ab\7\12\0\0\0"); ITEM(&b, KRS_LOCATION, "ab\10\12\0\0\0"); END("\0"); REFUSE(KRS_OK, "");
    ITEM(&b, KRS_ZONE, ZONE); for (unsigned i = 0; i <= 4096; i++) { const uint8_t l[7] = { 'a', 'b', 32, 10, 0, (uint8_t)(i >> 8), (uint8_t)i }; raw_item(&b, KRS_LOCATION, l, 7); }
    REFUSE(KRS_E_LIMIT, "4096 tinydns locations");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, ""); REFUSE(KRS_E_MALFORMED, "tag definition");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\0\0"); REFUSE(KRS_E_MALFORMED, "tag definition");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1a"); REFUSE(KRS_E_MALFORMED, "tag definition");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\3a\0"); REFUSE(KRS_E_MALFORMED, "tag definition");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1A\0"); REFUSE(KRS_E_MALFORMED, "tag definition");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\2a\0\0"); REFUSE(KRS_E_MALFORMED, "tag definition");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1a\3\0"); REFUSE(KRS_E_MALFORMED, "tag definition");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1a\0\0"); REFUSE(KRS_E_MALFORMED, "address range");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1a\1\10\12\0\0"); REFUSE(KRS_E_MALFORMED, "address range");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1a\1\41\12\0\0\0"); REFUSE(KRS_E_MALFORMED, "address range");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1a\1\10\12\0\0\1"); REFUSE(KRS_E_MALFORMED, "address range");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1a\2\201\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"); REFUSE(KRS_E_MALFORMED, "address range");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_LOC_TAG, "\1a\2\200\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\1"); END("\0"); REFUSE(KRS_OK, "");
    ITEM(&b, KRS_ZONE, ZONE); for (unsigned i = 0; i <= 4096; i++) { const uint8_t t[5] = { 3, (uint8_t)(1 + (i >> 12)), (uint8_t)(128 + ((i >> 6) & 63)), (uint8_t)(128 + (i & 63)), 0 }; raw_item(&b, KRS_ECS_TAG, t, 5); }
    REFUSE(KRS_E_LIMIT, "4096 tag definitions");
    ITEM(&b, KRS_ZONE, ZONE); for (unsigned i = 0; i < 65536; i++) ITEM(&b, i < 9 ? KRS_LOC_TAG : KRS_ECS_TAG, "\1a\0");
    ITEM(&b, KRS_ECS_TAG, "\1a\0"); REFUSE(KRS_E_LIMIT, "65536 address ranges");
    /* records */
#define Z1(rec) do { ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_RECORD, rec); } while (0)
    Z1("\100a"); REFUSE(KRS_E_MALFORMED, "not a domain name");
    Z1(APEX "\0\0\1\0\1\0\0\0\1\0"); REFUSE(KRS_E_MALFORMED, "cut short");
    Z1(REC("", TA, TTL1, "\0\5\300\0\2\1", "")); REFUSE(KRS_E_MALFORMED, "past the end of its record");
    Z1(APEX "\0" TA "\0\3" TTL1 A1 N0); REFUSE(KRS_E_MALFORMED, "another class");
    Z1(REC("", "\0\0", TTL1, A1, N0)); REFUSE(KRS_E_MALFORMED, "cannot be zone data");
    Z1(REC("", "\0\372", TTL1, A1, N0)); REFUSE(KRS_E_MALFORMED, "cannot be zone data");
    Z1(REC("", TA, "\200\0\0\0", A1, N0)); REFUSE(KRS_E_MALFORMED, "TTL above");
    Z1(REC("", TA, "\177\377\377\377", A1, N0)); END("\1"); REFUSE(KRS_OK, "");
    Z1(REC("", TA, TTL1, "\0\3\300\0\2", N0)); REFUSE(KRS_E_MALFORMED, "RDATA");
    Z1(REC("", TC, TTL1, "\0\2\300\14", N0)); REFUSE(KRS_E_MALFORMED, "uncompressed domain name");
    Z1(REC("", TC, TTL1, "\0\4\1x\0y", N0)); REFUSE(KRS_E_MALFORMED, "wrong length");
    Z1(REC("", "\0\36", TTL1, "\0\2\300\14", N0)); REFUSE(KRS_E_MALFORMED, "uncompressed domain name");      /* NXT: its own check follows pointers */
    Z1(REC("", TS, TTL1, "\0\27\1a\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", N0)); REFUSE(KRS_E_MALFORMED, "wrong length");
    Z1(REC("", "\377\171", TTL1, "\0\2\300\14", N0)); REFUSE(KRS_E_MALFORMED, "ALIAS");
    Z1(REC("", "\377\172", TTL1, "\0\1\1", N0)); REFUSE(KRS_E_MALFORMED, "LUA");
    Z1("\4test\0" TA "\0\1" TTL1 A1 N0); REFUSE(KRS_E_MALFORMED, "not in the zone");
    Z1("\10xexample\4test\0" TA "\0\1" TTL1 A1 N0); REFUSE(KRS_E_MALFORMED, "not in the zone");
    Z1("\11x\7example\4test\0" TA "\0\1" TTL1 A1 N0); REFUSE(KRS_E_MALFORMED, "not in the zone");      /* the octets of the zone name inside a label */
    Z1("\1a\7exomple\4test\0" TA "\0\1" TTL1 A1 N0); REFUSE(KRS_E_MALFORMED, "not in the zone");
    Z1("\1a\7eXample\4tESt\0" TA "\0\1" TTL1 A1 N0); END("\1"); REFUSE(KRS_OK, "");
    /* attributes */
#define AT(a) Z1(REC("", TA, TTL1, A1, a))
    AT(""); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\100"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\200"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\0\0"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\1"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\1\0"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\1\1A"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\2\2a"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\4a"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\4\0\0"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\10\0\0\0\0\0\0\0"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\10\0\0\0\0\0\0\0\0"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\20"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\40\0"); REFUSE(KRS_E_MALFORMED, "attributes");
    AT("\37\1a\1b\0x\377\377\377\377\377\377\377\377"); END("\1"); REFUSE(KRS_OK, "");      /* every attribute but the place */
    /* order: each part of the key alone, and nothing twice */
#define TWOREC(x, y) do { ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_RECORD, x); ITEM(&b, KRS_RECORD, y); END("\2"); } while (0)
#define ORDERED(x, y) do { TWOREC(x, y); REFUSE(KRS_OK, ""); TWOREC(y, x); REFUSE(KRS_E_ORDER, "out of order"); SAME(x, x); } while (0)
#define SAME(x, y) do { TWOREC(x, y); REFUSE(KRS_E_ORDER, "there twice"); } while (0)
    ORDERED(REC("\1a", TA, TTL1, A1, N0), REC("\1b", TA, TTL1, A1, N0));
    ORDERED(REC("\1z\1a", TA, TTL1, A1, N0), REC("\1B", TA, TTL1, A1, N0));
    ORDERED(REC("\1a", TA, TTL1, A1, N0), REC("\1a", "\0\20", TTL1, "\0\2\1a", N0));
    ORDERED(REC("\1a", TA, TTL1, A1, N0), REC("\1a", TA, TTL1, A2, N0));
    ORDERED(REC("\1a", "\3\347", TTL1, "\0\1a", N0), REC("\1a", "\3\347", TTL1, "\0\2ab", N0));
    ORDERED(REC("\1a", TA, TTL1, A1, "\1\1x"), REC("\1a", TA, TTL1, A1, "\4ab"));
    ORDERED(REC("\1a", "\0\17", TTL1, "\0\5\0\1\1B\0", N0), REC("\1a", "\0\17", TTL1, "\0\5\0\1\1c\0", N0));      /* MX: the name in its canonical form */
    ORDERED(REC("\1a", "\3\347", TTL1, "\0\1B", N0), REC("\1a", "\3\347", TTL1, "\0\1a", N0));                     /* unknown RDATA: as it is */
    ORDERED(REC("\1a", "\0\17", TTL1, "\0\5\0A\1x\0", N0), REC("\1a", "\0\17", TTL1, "\0\5\0a\1x\0", N0));      /* the preference is no name */
    /* the same record in another spelling: the TTL, letters of the owner, letters of a name in the RDATA */
    SAME(REC("\1a", TA, TTL1, A1, N0), REC("\1a", TA, "\0\0\0\2", A1, N0));
    SAME(REC("\1A", TA, TTL1, A1, N0), REC("\1a", TA, TTL1, A1, N0));
    SAME(REC("\1a", "\0\17", TTL1, "\0\5\0\1\1B\0", N0), REC("\1a", "\0\17", TTL1, "\0\5\0\1\1b\0", N0));
    SAME(REC("\1a", "\0\43", TTL1, "\0\14\0\1\0\1\1U\1s\0\1B\0", N0), REC("\1a", "\0\43", TTL1, "\0\14\0\1\0\1\1U\1s\0\1b\0", N0));      /* NAPTR */
    ORDERED(REC("\1a", "\0\43", TTL1, "\0\14\0\1\0\1\1U\1s\0\1b\0", N0), REC("\1a", "\0\43", TTL1, "\0\14\0\1\0\1\1u\1s\0\1b\0", N0));
    ORDERED(REC("\1a", "\0\101", TTL1, "\0\5\0\1\1B\0", N0), REC("\1a", "\0\101", TTL1, "\0\5\0\1\1b\0", N0));      /* HTTPS: not in the list of RFC 4034 */
    ORDERED(REC("\1a", "\0\57", TTL1, "\0\6\1B\0\0\1\100", N0), REC("\1a", "\0\57", TTL1, "\0\6\1b\0\0\1\100", N0));      /* NSEC: RFC 6840 section 5.1 took it out */
    ORDERED(REC("\1a", TA, TTL1, A1, "\1\1x"), REC("\1a", TA, TTL1, A1, "\2\1x"));      /* one tag, once of a location and once of an ECS range */
    ORDERED(REC("\1a", TA, TTL1, A1, N0), REC("\1a", TA, TTL1, A1, "\1\1x"));
    /* places */
#define P0 "\40\0\0"
#define P1 "\40\0\1"
#define P2 "\40\0\2"
    TWOREC(REC("\1a", TC, TTL1, NAMEX, P1), REC("\1a", TC, TTL1, NAMEY, P0)); REFUSE(KRS_OK, "");
    TWOREC(REC("\1a", TC, TTL1, NAMEX, P0), REC("\1a", TC, TTL1, NAMEX, P1)); REFUSE(KRS_E_ORDER, "twice");
    TWOREC(REC("\1a", TC, TTL1, NAMEX, P0), REC("\1a", TC, TTL1, NAMEY, P0)); REFUSE(KRS_E_ORDER, "one place");
    TWOREC(REC("\1a", TC, TTL1, NAMEX, P0), REC("\1a", TC, TTL1, NAMEY, P2)); REFUSE(KRS_E_ORDER, "gap");
    TWOREC(REC("\1a", TC, TTL1, NAMEX, P0), REC("\1a", TC, TTL1, NAMEY, N0)); REFUSE(KRS_E_ORDER, "some have none");
    TWOREC(REC("\1a", TC, TTL1, NAMEX, N0), REC("\1a", TC, TTL1, NAMEY, N0)); REFUSE(KRS_E_ORDER, "no places");
    TWOREC(REC("\1a", TA, TTL1, A1, P0), REC("\1a", TA, TTL1, A2, P1)); REFUSE(KRS_E_ORDER, "have no order");
    TWOREC(REC("\1a", TA, TTL1, A1, P0), REC("\1a", TC, TTL1, NAMEX, P1)); REFUSE(KRS_OK, "");
    TWOREC(REC("\1a", TC, TTL1, NAMEX, N0), REC("\1b", TC, TTL1, NAMEY, N0)); REFUSE(KRS_OK, "");
    TWOREC(REC("\1a", TC, TTL1, NAMEX, P0), REC("\1b", TC, TTL1, NAMEY, N0)); REFUSE(KRS_E_ORDER, "have no order");
    /* the bitmap of places is clean for the next owner */
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_RECORD, REC("\1a", TC, TTL1, NAMEX, P1)); ITEM(&b, KRS_RECORD, REC("\1a", TC, TTL1, NAMEY, P0));
    ITEM(&b, KRS_RECORD, REC("\1b", TC, TTL1, NAMEX, P1)); ITEM(&b, KRS_RECORD, REC("\1b", TC, TTL1, NAMEY, P0)); END("\4"); REFUSE(KRS_OK, "");
    /* END */
    ITEM(&b, KRS_ZONE, ZONE); END("\1"); REFUSE(KRS_E_MALFORMED, "another number");
    ITEM(&b, KRS_ZONE, ZONE); ITEM(&b, KRS_END, "\0"); REFUSE(KRS_E_MALFORMED, "malformed END");

    /* KRD1 */
    diff = true;
    memcpy(b.p, "KRD1", 4);
    uint8_t v[97] = { 0 };
#define DHEAD(fl) do { v[96] = fl; ITEM(&b, KRS_ZONE, ZONE); raw_item(&b, KRS_VERSIONS, v, 97); } while (0)
#define DEND(d, a) ITEM(&b, KRS_END, "\0\0\0\0\0\0\0" d "\0\0\0\0\0\0\0" a)
    DHEAD(0); DEND("\0", "\0"); REFUSE(KRS_OK, "");
    ITEM(&b, KRS_ZONE, ZONE); DEND("\0", "\0"); REFUSE(KRS_E_ORDER, "VERSIONS item is not the second");
    DHEAD(0); raw_item(&b, KRS_VERSIONS, v, 97); REFUSE(KRS_E_ORDER, "VERSIONS item is not the second");
    DHEAD(2); REFUSE(KRS_E_MALFORMED, "malformed VERSIONS");
    ITEM(&b, KRS_ZONE, ZONE); raw_item(&b, KRS_VERSIONS, v, 96); REFUSE(KRS_E_MALFORMED, "malformed VERSIONS");
    DHEAD(0); ITEM(&b, KRS_SETTINGS, "x"); REFUSE(KRS_E_ORDER, "does not announce");
    DHEAD(1); ITEM(&b, KRS_SETTINGS, "x"); DEND("\0", "\0"); REFUSE(KRS_OK, "");
    DHEAD(0); ITEM(&b, KRS_END, "\0\0\0\0\0\0\0\0"); REFUSE(KRS_E_MALFORMED, "malformed END");
    DHEAD(0); ITEM(&b, KRS_DELETE, REC("\1a", TA, TTL1, A1, N0)); DEND("\0", "\0"); REFUSE(KRS_E_MALFORMED, "another number");
    DHEAD(0); ITEM(&b, KRS_DELETE, REC("\1a", TA, TTL1, A1, N0)); ITEM(&b, KRS_RECORD, REC("\1a", TA, TTL1, A1, N0)); REFUSE(KRS_E_ORDER, "adds the same one");
    DHEAD(0); ITEM(&b, KRS_DELETE, REC("\1a", TA, TTL1, A1, N0)); ITEM(&b, KRS_RECORD, REC("\1A", TA, "\0\0\0\2", A1, N0)); DEND("\1", "\1"); REFUSE(KRS_OK, "");
    DHEAD(0); ITEM(&b, KRS_RECORD, REC("\1a", TA, TTL1, A1, N0)); ITEM(&b, KRS_DELETE, REC("\1a", TA, "\0\0\0\2", A1, N0)); REFUSE(KRS_E_ORDER, "there twice");
    DHEAD(0); ITEM(&b, KRS_DELETE, REC("\1a", TA, TTL1, A1, N0)); ITEM(&b, KRS_DELETE, REC("\1a", TA, "\0\0\0\2", A1, N0)); REFUSE(KRS_E_ORDER, "there twice");
    DHEAD(0); ITEM(&b, KRS_DELETE, REC("\1a", TA, TTL1, A1, N0)); ITEM(&b, KRS_RECORD, REC("\1a", TA, "\0\0\0\2", A1, N0)); ITEM(&b, KRS_RECORD, REC("\1a", TA, "\0\0\0\3", A1, N0)); REFUSE(KRS_E_ORDER, "there twice");
    DHEAD(0); ITEM(&b, KRS_RECORD, REC("\1a", TA, TTL1, A2, N0)); ITEM(&b, KRS_DELETE, REC("\1a", TA, TTL1, A1, N0)); REFUSE(KRS_E_ORDER, "out of order");
    DHEAD(0); ITEM(&b, KRS_DELETE, REC("\1a", TC, TTL1, NAMEX, P0)); ITEM(&b, KRS_RECORD, REC("\1a", TC, TTL1, NAMEX, P1)); DEND("\1", "\1"); REFUSE(KRS_OK, "");
    free(b.p);
}

/* ---- a difference that does not fit ---- */
static void test_diff(void) {
    printf("differences\n");
    buf_t a = { 0 }, b = { 0 }, c = { 0 }, d = { 0 }, out = { 0 };
    uint8_t ia[KRS_ID_LEN], ib[KRS_ID_LEN], ic[KRS_ID_LEN], id[KRS_ID_LEN];
    const krs_image_opts_t os = { .apex = "example.test.", .settings = k_settings, .settings_len = strlen(k_settings) };
    const char *why = "";
    stream(k_plain, false, NULL, &a, ia);
    stream(k_plain2, false, NULL, &b, ib);
    CHECK(make(&a, &a, ia, ia, &d, NULL, &why) == KRS_OK && d.n == 4 + 4 + 3 + 14 + 4 + 98 + 4 + 17);      /* nothing changed: no record in it */
    CHECK(apply(&a, &d, &out, id, &why) == KRS_OK && buf_same(&a, &out));
    d.n = out.n = 0;
    CHECK(make(&a, &b, ia, ib, &d, NULL, &why) == KRS_OK);
    CHECK_MSG(apply(&a, &d, &out, id, &why) == KRS_OK && buf_same(&b, &out), "%s", why);
    out.n = 0;
    CHECK_MSG(apply(&b, &d, &out, id, &why) == KRS_E_MISMATCH && strstr(why, "other letters"), "%s", why);
    /* the wrong id at the end: the old zone has one record more, which the difference does not know */
    out.n = 0;
    stream(Z("ns9 IN A 192.0.2.9\n"), false, NULL, &c, ic);
    buf_t e = { 0 };
    CHECK(make(&a, &a, ia, ib, &e, NULL, &why) == KRS_OK);
    CHECK_MSG(apply(&c, &e, &out, id, &why) == KRS_E_MISMATCH && strstr(why, "content id"), "%s", why);
    /* a record that is there already */
    e.n = out.n = 0;
    buf_t half = { 0 };
    stream(Z(""), false, NULL, &half, id);
    CHECK(make(&half, &c, id, ic, &e, NULL, &why) == KRS_OK);
    CHECK_MSG(apply(&c, &e, &out, id, &why) == KRS_E_MISMATCH && strstr(why, "is there"), "%s", why);
    /* the record is there with another TTL, with other letters */
    for (int k = 0; k < 2; k++) {
        half.n = c.n = e.n = out.n = 0;
        stream(Z("www IN MX 1 mail\n"), false, NULL, &half, ia);
        stream(k ? Z("www IN MX 1 Mail\n") : Z("www 301 IN MX 1 mail\n"), false, NULL, &c, ic);
        CHECK(make(&half, &c, ia, ic, &e, NULL, &why) == KRS_OK && apply(&half, &e, &out, id, &why) == KRS_OK && buf_same(&c, &out) && memcmp(id, ic, KRS_ID_LEN) == 0);
        out.n = 0;
        CHECK_MSG(apply(&c, &e, &out, id, &why) == KRS_E_MISMATCH && strstr(why, "another TTL"), "%s", why);
    }
    a.n = 0;
    stream(k_plain, false, NULL, &a, ia);
    /* only the settings changed; and they went away */
    e.n = out.n = half.n = 0;
    stream(k_plain, false, &os, &half, id);
    CHECK(make(&a, &half, ia, id, &e, NULL, &why) == KRS_OK && e.n < 600);
    CHECK(apply(&a, &e, &out, ic, &why) == KRS_OK && buf_same(&half, &out) && memcmp(ic, id, KRS_ID_LEN) == 0);
    e.n = out.n = 0;
    CHECK(make(&half, &a, id, ia, &e, NULL, &why) == KRS_OK && apply(&half, &e, &out, ic, &why) == KRS_OK && buf_same(&a, &out));
    /* the tables: each kind of change makes a new head */
    static const char *const head[] = {
        "$LOCATION-TAG a 10.0.0.0/8\n", "$LOCATION-TAG b 10.0.0.0/8\n", "$LOCATION-TAG a 10.0.0.0/9\n", "$LOCATION-TAG a 11.0.0.0/8\n", "$LOCATION-TAG a any\n", "$ECS-SUBNET-TAG a 10.0.0.0/8\n",
        "$LOCATION-TAG a 10.0.0.0/8 any\n", "$LOCATION-TAG aa 10.0.0.0/8\n", "$LOCATION-TAG a a00::/8\n",
    };
    for (size_t i = 0; i < 9; i++)
        for (size_t j = 0; j < 9; j++) {
            char x[600], y[600];
            snprintf(x, sizeof(x), "%s%s", head[i], k_plain);
            snprintf(y, sizeof(y), "%s%s", head[j], k_plain);
            half.n = c.n = e.n = out.n = 0;
            stream(x, false, NULL, &half, ia);
            stream(y, false, NULL, &c, ic);
            CHECK((memcmp(ia, ic, KRS_ID_LEN) == 0) == (i == j));
            CHECK(make(&half, &c, ia, ic, &e, NULL, &why) == KRS_OK);
            CHECK_MSG(apply(&half, &e, &out, id, &why) == KRS_OK && buf_same(&c, &out), "heads %zu %zu: %s", i, j, why);
        }
    {   /* tinydns locations */
        half.n = c.n = e.n = out.n = 0;
        stream("%aa:10\n%bb:11\n" T, true, NULL, &half, ia);
        stream("%aa:10\n%cc:11\n" T, true, NULL, &c, ic);
        CHECK(make(&half, &c, ia, ic, &e, NULL, &why) == KRS_OK && apply(&half, &e, &out, id, &why) == KRS_OK && buf_same(&c, &out));
        e.n = 0;
        CHECK(make(&half, &half, ia, ia, &e, NULL, &why) == KRS_OK && e.n == 148);
    }
    /* another zone */
    zone_image_t *img = load_as("$TTL 300\n" SOA, "example.net.", false);
    const krs_image_opts_t on = { .apex = "example.net." };
    half.n = e.n = out.n = 0;
    CHECK(img && stream_of(img, &on, &half, id, &why) == KRS_OK);
    zone_image_free(img);
    CHECK(make(&a, &half, ia, id, &e, NULL, &why) == KRS_E_MISMATCH && strstr(why, "different zones"));
    CHECK(apply(&half, &d, &out, id, &why) == KRS_E_MISMATCH && strstr(why, "another zone"));
    {   /* a zone in the place of a difference */
        krs_reader_t *ra = reader_on(&a, false), *rb = reader_on(&b, false);
        krs_src_t sa = krs_reader_src(ra), sb = krs_reader_src(rb);
        krs_writer_t *w = krs_writer_new(false, NULL, NULL);
        CHECK(krs_diff_apply(&sa, &sb, w, id, &why) == KRS_E_MISMATCH && strcmp(why, "not a difference") == 0);
        krs_writer_free(w);
        krs_reader_free(ra);
        krs_reader_free(rb);
    }
    /* input that ends too early or is broken, in the old version, in the new one and in the difference */
    for (size_t n = 0; n < a.n; n += 7) {
        const buf_t part = { a.p, n, 0, 0 };
        e.n = 0;
        CHECK(make(&part, &b, ia, ib, &e, NULL, &why) < 0);
        CHECK(make(&b, &part, ib, ia, &e, NULL, &why) < 0);
        out.n = 0;
        CHECK(apply(&part, &d, &out, id, &why) < 0 && why[0]);
    }
    for (size_t n = 0; n < d.n; n++) {
        const buf_t part = { d.p, n, 0, 0 };
        out.n = 0;
        CHECK_MSG(apply(&a, &part, &out, id, &why) == KRS_E_TRUNCATED, "%zu: %s", n, why);
        d.p[n] ^= 1;
        out.n = 0;
        const krs_rc_t rc = apply(&a, &d, &out, id, &why);
        CHECK_MSG(rc < 0 || (n >= 4 + 4 + 3 + 14 + 4 + 1 && n < 4 + 4 + 3 + 14 + 4 + 1 + 48) || n == 126, "octet %zu was not missed (%d)", n, rc);      /* the old id is for the caller; octet 126: a new head that is the old one */
        d.p[n] ^= 1;
    }
    /* octets behind the END item, of the difference and of the old version */
    buf_t tail = { 0 };
    for (int k = 0; k < 2; k++) {
        tail.n = out.n = 0;
        buf_add(&tail, k ? a.p : d.p, k ? a.n : d.n);
        buf_add(&tail, "x", 1);
        CHECK_MSG((k ? apply(&tail, &d, &out, id, &why) : apply(&a, &tail, &out, id, &why)) == KRS_E_MALFORMED && strstr(why, "behind the END"), "%d: %s", k, why);
    }
    e.n = 0;
    CHECK(make(&tail, &b, ia, ib, &e, NULL, &why) == KRS_E_MALFORMED && make(&b, &tail, ia, ib, &e, NULL, &why) == KRS_E_MALFORMED);
    free(tail.p);
    /* a sink that does not take the octets */
    e.n = 0;
    e.fail_at = 1;
    CHECK(make(&a, &b, ia, ib, &e, NULL, &why) == KRS_E_SINK);
    CHECK(apply(&a, &d, &e, id, &why) == KRS_E_SINK);
    free(a.p); free(b.p); free(c.p); free(d.p); free(e.p); free(half.p); free(out.p);
}

/* ---- the image as a source: tables of the configuration, what cannot be written ---- */
typedef struct { const char *tag, *cidr[4]; } def_t;
static ecs_tag_def_t *defs_of(const def_t *d, int n) {
    ecs_tag_def_t *v = calloc((size_t)n, sizeof(*v));
    for (int i = 0; i < n; i++) {
        v[i].tag = d[i].tag ? strdup(d[i].tag) : NULL;
        v[i].cidrs = calloc(4, sizeof(ecs_cidr_entry_t));
        for (; v[i].cidr_count < 4 && d[i].cidr[v[i].cidr_count]; v[i].cidr_count++) {
            v[i].cidrs[v[i].cidr_count].cidr = strdup(d[i].cidr[v[i].cidr_count]);
            (void)cidr_entry_parse(&v[i].cidrs[v[i].cidr_count].parsed, d[i].cidr[v[i].cidr_count]);
        }
    }
    return v;
}

/* the ranges a zone gets from the configuration, as "tag family/bits first-octet;" */
static void conf_ranges(const char *text, const def_t *d, int n, int kind, char *out, size_t cap) {
    ecs_tag_def_t *v = defs_of(d, n);
    zone_image_t *img = load(text);
    krs_image_opts_t o = { .apex = "example.test." };
    o.conf_tags[kind] = v;
    o.conf_tag_count[kind] = n;
    krs_image_t *s = krs_image_new(img, &o);
    krs_item_t it;
    krs_rc_t rc;
    size_t l = 0;
    out[0] = '\0';
    while ((rc = krs_image_next(s, &it)) == KRS_OK)
        if (it.kind == KRS_LOC_TAG || it.kind == KRS_ECS_TAG)
            l += (size_t)snprintf(out + l, cap - l, "%s%.*s %u/%u %u;", it.kind == KRS_ECS_TAG ? "ecs:" : "", it.u.range.tag_len, it.u.range.tag, it.u.range.family, it.u.range.bits, it.u.range.addr[0]);
    if (rc < 0) snprintf(out + l, cap - l, "error: %s", krs_image_why(s));
    krs_image_free(s);
    zone_image_free(img);
    free_ecs_tags_array(v, n);
}

static void test_image(void) {
    printf("images\n");
    char got[1000];
#define USES(t) Z("$LOCATION " t "\n$ECS-SUBNET " t "\nwww IN A 192.0.2.2\n")
    static const def_t d[] = { { "far", { "172.16.0.0/12", "2001:db8::/32" } }, { "Shadow", { "10.1.0.0/16", "11.0.0.0/8" } }, { "in", { "10.0.0.0/8", "192.0.2.0/24" } }, { "late", { "10.0.0.0/8", "any" } } };
#define CONF(text, defs, n, kind, want) do { conf_ranges(text, defs, n, kind, got, sizeof(got)); CHECK_MSG(strcmp(got, want) == 0, "%s", got); } while (0)
    /* 4.4: the ranges of the tag, and in front of them what takes clients away */
    CONF(USES("IN"), d, 4, 0, "Shadow 1/16 10;in 1/8 10;in 1/24 192;");
    CONF(USES("far"), d, 4, 0, "far 1/12 172;far 2/32 32;");
    CONF(USES("late"), d, 4, 0, "far 1/12 172;far 2/32 32;Shadow 1/16 10;Shadow 1/8 11;in 1/8 10;in 1/24 192;late 1/8 10;late 0/0 0;");
    CONF(USES("nowhere"), d, 4, 0, "");
    static const def_t chain[] = { { "a", { "10.1.0.0/16" } }, { "b", { "10.0.0.0/8" } }, { "in", { "10.2.0.0/16" } } };      /* a takes clients of b only */
    CONF(USES("in"), chain, 3, 0, "b 1/8 10;in 1/16 10;");
    CONF(Z(""), d, 4, 0, "");
    CONF(USES("in"), d, 0, 0, "");
    /* ECS: the same rule */
    CONF(USES("in"), d, 4, 1, "ecs:Shadow 1/16 10;ecs:in 1/8 10;ecs:in 1/24 192;");
    CONF(Z(""), d, 4, 1, "");
    /* definitions of the zone win, used or not */
    CONF("$LOCATION-TAG x 1.0.0.0/8\n" USES("in"), d, 4, 0, "x 1/8 1;");
    static const def_t bad[] = { { "in", { "nonsense" } } }, noname[] = { { NULL, { "10.0.0.0/8" } } };
    static char longtag[80];
    memset(longtag, 'x', 64);
    const def_t large[] = { { longtag, { "any" } }, { "in", { "any" } } };
    CONF(USES("in"), bad, 1, 0, "");      /* covers no client */
    CONF(USES("in"), noname, 1, 0, "");
    CONF(USES("in"), large, 2, 1, "error: a tag of more than 63 octets");
    /* what a range means does not depend on how it is written; consecutive definitions of one tag are one */
    CHECK(same_id("$LOCATION-TAG in 10.1.2.3/8 11.0.0.0/8\n" USES("in"), false, "$LOCATION-TAG IN 10.0.0.0/8\n$LOCATION-TAG in 11.255.0.0/8\n" USES("In"), false));
    CHECK(!same_id("$LOCATION-TAG in 10.0.0.0/8\n$LOCATION-TAG x 11.0.0.0/8\n" USES("in"), false, "$LOCATION-TAG x 11.0.0.0/8\n$LOCATION-TAG in 10.0.0.0/8\n" USES("in"), false));

    zone_image_t *img = load(k_plain);
    uint8_t id[KRS_ID_LEN];
    const char *why = "";
    char *longset = malloc(40000);
    memset(longset, 'x', 40000);
    krs_image_opts_t o = { .apex = "example..test" };
    CHECK(krs_image_id(img, &o, id, NULL, &why) == KRS_E_MALFORMED && strstr(why, "zone name"));
    o.apex = "example.net.";
    CHECK(krs_image_id(img, &o, id, NULL, &why) == KRS_E_MALFORMED && strstr(why, "not in the zone"));
    o.apex = "example.test.";
    o.settings = longset;
    o.settings_len = 32769;
    CHECK(krs_image_id(img, &o, id, NULL, &why) == KRS_E_LIMIT && strstr(why, "32768"));
    o.settings_len = 32768;
    CHECK(krs_image_id(img, &o, id, NULL, &why) == KRS_OK);
    free(longset);
    /* an image whose owner has no wire form (no freeze makes it) */
    zone_image_name_t *nm = (zone_image_name_t *)(void *)((uint8_t *)img + img->off_names);
    const uint32_t off = nm[0].wire_off;
    nm[0].wire_off = 0;
    o.settings_len = 0;
    CHECK(krs_image_id(img, &o, id, NULL, &why) == KRS_E_MALFORMED && strstr(why, "no wire form"));
    nm[0].wire_off = off;
    zone_image_free(img);

    /* what only a transfer can bring: a long tag, a definition without an address, a location that is not masked, a countdown without a time, trusted resolvers */
    for (int k = 0; k < 7; k++) {
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t err = { 0 };
        parse_context_t ctx = { .base_dir = ".", .default_origin = "example.test.", .is_standalone_mode = true, .err_out = &err };
        char *text = strdup(k_plain);
        CHECK(parse_zone_fast(text, strlen(text), &a, &ctx) >= 0);
        static char *res[] = { (char *)"192.0.2.53", (char *)"!2001:DB8::0/32", (char *)"junk" };
        if (k == 0) a.records[2].bind_location_tag = longtag;
        if (k == 1) a.records[2].ecs_subnet_tag = longtag;
        if (k == 2) {
            a.bind_location_tags = calloc(1, sizeof(ecs_tag_def_t));
            a.bind_location_tags[0].tag = strdup("x");
            a.bind_location_tag_count = 1;
        }
        if (k == 3) {
            static const tinydns_location_entry_t l[2] = { { { 'a', 'b' }, { 10, 1, 2, 3 }, 8 }, { { 'a', 'c' }, { 10, 1, 2, 3 }, 77 } };
            a.locations = malloc(sizeof(l));
            memcpy(a.locations, l, sizeof(l));
            a.location_count = 2;
        }
        if (k == 4) a.records[2].tinydns_ttl_countdown = true;
        if (k >= 5) {
            a.bind_ecs_trusted_resolvers = calloc(3, sizeof(char *));
            for (int i = 0; i < 3; i++) a.bind_ecs_trusted_resolvers[i] = strdup(res[i]);
            a.bind_ecs_trusted_resolver_count = 3;
        }
        CHECK(build_zone_index(&a, true) == 0);
        img = zone_image_freeze(&a, "example.test.");
        CHECK_MSG(img != NULL, "case %d", k);
        char set[400] = "", e[200];
        o.settings = set;
        o.settings_len = 0;
        if (k == 6) {
            int n = 0;
            const acl_entry_t *tr = zone_image_ecs_trusted(img, &n);
            o.settings_len = zone_settings_canonical(NULL, 0, tr, n, set, sizeof(set), e, sizeof(e));
            CHECK_MSG(strcmp(set, "ecs-trusted-resolvers { 192.0.2.53; !2001:db8::/32; };\nadditional-from-auth yes;\n") == 0, "%s", set);
        }
        const krs_rc_t rc = krs_image_id(img, &o, id, NULL, &why);
        static const char *const want[] = { "63 octets", "63 octets", NULL, NULL, NULL, "trusted resolvers", NULL };
        CHECK_MSG(want[k] ? rc == KRS_E_MALFORMED && strstr(why, want[k]) : rc == KRS_OK, "case %d: %d %s", k, rc, why);
        if (k == 3) {
            krs_image_t *s = krs_image_new(img, &o);
            krs_item_t it;
            CHECK(krs_image_next(s, &it) == KRS_OK && krs_image_next(s, &it) == KRS_OK && it.kind == KRS_LOCATION && it.u.location.bits == 8 && memcmp(it.u.location.net, "\12\0\0\0", 4) == 0);
            CHECK(krs_image_next(s, &it) == KRS_OK && it.u.location.bits == 32 && memcmp(it.u.location.net, "\12\1\2\3", 4) == 0);
            krs_image_free(s);
        }
        if (k == 4) {
            uint8_t plain[KRS_ID_LEN];
            stream(k_plain, false, NULL, NULL, plain);
            CHECK(memcmp(plain, id, KRS_ID_LEN) == 0);
        }
        a.records[2].bind_location_tag = NULL;
        a.records[2].ecs_subnet_tag = NULL;
        zone_image_free(img);
        zone_arena_destroy(&a);
        free(text);
    }
    {   /* an ordered owner with too many records: 65,536 fit */
        for (int k = 0; k < 2; k++) {
            char *t = malloc(4000000);
            size_t n = (size_t)sprintf(t, "$TTL 300\n$LOCATION-TAG in 10.0.0.0/8\n$LOCATION-TAG out 192.0.2.0/24\n%s$LOCATION out\ngo IN CNAME ns1\n$LOCATION in\n", SOA);
            for (int i = 0; i < 65535 + k; i++) n += (size_t)sprintf(t + n, "go IN A 10.%d.%d.%d\n", i >> 16, (i >> 8) & 255, i & 255);
            img = load(t);
            CHECK(img != NULL);
            o.settings_len = 0;
            const krs_rc_t rc = krs_image_id(img, &o, id, NULL, &why);
            CHECK_MSG(k ? rc == KRS_E_LIMIT && strstr(why, "65536") : rc == KRS_OK, "%d: %d %s", k, rc, why);
            zone_image_free(img);
            free(t);
        }
    }
}

/* ---- no memory, no hash function ---- */
/* ---- a zone image from the stream of another server: what it refuses that the reader takes ---- */
static void test_build(void) {
    printf("an image from a stream\n");
    const krs_image_opts_t o = { .apex = "example.test.", .settings = k_settings, .settings_len = strlen(k_settings) };
    buf_t s = { 0 };
    uint8_t id[KRS_ID_LEN], id2[KRS_ID_LEN];
    const char *why = "";
    zone_image_t *img;
    stream(k_tags, false, &o, &s, id);
    CHECK(build(&s, 0, 0, 0, id2, &img, &why) == KRS_OK);
    const uint32_t n = img ? img->n_rrs : 0;
    zone_image_free(img);
    /* the limits hold up to the last one, and no further */
    CHECK(build(&s, 7, n, s.n, id2, NULL, &why) == KRS_OK);
    CHECK(build(&s, 7, n - 1, s.n, id2, NULL, &why) == KRS_E_LIMIT && strstr(why, "max-zone-records"));
    CHECK(build(&s, 7, n, s.n - 1, id2, NULL, &why) == KRS_E_LIMIT && strstr(why, "max-zone-bytes"));
    /* another zone; settings that say the same in another way */
    krs_image_opts_t x = o;
    x.apex = "test.";
    s.n = 0;
    stream(k_plain, false, &x, &s, id);
    CHECK(build(&s, 0, 0, 0, id2, NULL, &why) == KRS_E_MALFORMED && strstr(why, "another zone"));
    x = o;
    x.settings = "additional-from-auth  yes;\n";
    x.settings_len = strlen(x.settings);
    s.n = 0;
    stream(k_plain, false, &x, &s, id);
    CHECK(build(&s, 0, 0, 0, id2, NULL, &why) == KRS_E_MALFORMED && strstr(why, "canonical"));
    /* no SOA at the apex; two of them with different serials */
    s.n = 0;
    stream("$TTL 300\n@ IN NS ns1\n", false, &o, &s, id);
    CHECK(build(&s, 0, 0, 0, id2, NULL, &why) == KRS_E_MALFORMED && strstr(why, "no SOA"));
    s.n = 0;
    stream("$TTL 300\n$LOCATION-TAG in 10.0.0.0/8\n$LOCATION in\n@ IN SOA ns1 host 1 2 3 4 5\n$LOCATION none\n@ IN SOA ns1 host 2 2 3 4 5\n", false, &o, &s, id);
    CHECK(build(&s, 0, 0, 0, id2, NULL, &why) == KRS_E_MALFORMED && strstr(why, "SOA"));
    /* a CNAME beside other data: a rule that this server has for every zone, with its reason, and not "no memory".  (No server sends such a zone: here the tag that keeps the two apart becomes that of the other) */
    for (int k = 0; k < 2; k++) {
        s.n = 0;
        stream("$TTL 300\n" SOA "$LOCATION-TAG xy 10.0.0.0/8\n$LOCATION-TAG xz 192.0.2.0/24\n$LOCATION xz\ngo IN CNAME ns1\n$LOCATION xy\ngo IN A 192.0.2.8\n", false, &o, &s, id);
        size_t at = s.n;
        while (at > 0 && memcmp(s.p + at - 1, "xz", 2) != 0) at--;      /* (the last one: that of the CNAME record) */
        CHECK(at > 0);
        if (at > 0 && k) s.p[at] = 'y';
        const krs_rc_t rc = build(&s, 0, 0, 0, id2, NULL, &why);
        CHECK_MSG(k ? rc == KRS_E_LIMIT && strstr(why, "CNAME and other data: 'go.example.test.' has a CNAME and a record of type A ") : rc == KRS_OK, "%d: %d: %s", k, rc, why);
    }
    /* TTLs of one RRset that differ: this server would make them equal, so it would serve another content.  (No server sends them: the last octet of a TTL is changed here) */
    s.n = 0;
    stream("$TTL 300\n" SOA "www IN A 192.0.2.1\nwww IN A 192.0.2.2\n", false, &o, &s, id);
    for (size_t i = 0; i + 14 < s.n; i++)
        if (memcmp(s.p + i, "\0\0\1\x2c\0\4\xc0\0\2\2", 10) == 0) s.p[i + 3]++;
    CHECK(build(&s, 0, 0, 0, id2, NULL, &why) == KRS_E_MISMATCH && strstr(why, "another content"));
    /* records with a tag that no definition has: nobody gets them, whatever this server has in its configuration (4.4).  The image says so with a definition without a range */
    s.n = 0;
    stream("$TTL 300\n" SOA "$LOCATION in\nwww IN A 192.0.2.1\n$LOCATION none\n$ECS-SUBNET out\nwww IN A 192.0.2.2\n", false, &o, &s, id);
    CHECK(build(&s, 0, 0, 0, id2, &img, &why) == KRS_OK && memcmp(id, id2, KRS_ID_LEN) == 0);
    for (int k = 0; img && k < 2; k++) {
        zone_image_tags_t it;
        zone_image_tag_t t;
        const char *text;
        cidr_entry_t net;
        zone_image_tags_open(img, k, &it);
        CHECK(it.left == 1 && zone_image_tags_next(&it, &t) && !zone_image_tag_next_cidr(&t, &text, &net));
    }
    zone_image_free(img);
    /* every allocation of its own that fails: no memory, and nothing else */
    static const struct { const char *text; bool tinydns; } z[] = { { k_tags, false }, { k_tinydns, true }, { "$TTL 300\n" SOA "www IN CNAME a\n$LOCATION-TAG in 10.0.0.0/8\n$LOCATION in\nwww IN CNAME b\n", false } };
    for (int i = 0; i < 3; i++) {
        s.n = 0;
        stream(z[i].text, z[i].tinydns, &o, &s, id);
        int k = 0;
        for (;;) {
            krs_test_fail_alloc = ++k;
            const krs_rc_t rc = build(&s, 50, 0, 0, id2, NULL, &why);
            const bool hit = krs_test_fail_alloc == 0;
            krs_test_fail_alloc = 0;
            CHECK_MSG(rc == (hit ? KRS_E_INTERNAL : KRS_OK), "zone %d, allocation %d: %d %s", i, k, rc, why);
            if (!hit || k > 200) break;
        }
        CHECK_MSG(k > 6 && k <= 200, "zone %d: %d allocations", i, k);
    }
    free(s.p);
}

static void test_failures(void) {
    printf("failures\n");
    static const def_t d[] = { { "in", { "10.0.0.0/8" } } };
    ecs_tag_def_t *v = defs_of(d, 1);
    krs_image_opts_t o = { .apex = "example.test.", .conf_tags = { v, v }, .conf_tag_count = { 1, 1 } };
    zone_image_t *imgs[3] = { load(USES("in") "go IN CNAME www\n$LOCATION none\ngo IN CNAME ns1\n"), load(k_tags), load_as(k_tinydns, "example.test.", true) };
    uint8_t id[KRS_ID_LEN];
    const char *why = "";
    for (int i = 0; i < 3; i++) {
        int n = 0;
        krs_rc_t rc;
        do {
            krs_test_fail_alloc = ++n;
            rc = krs_image_id(imgs[i], &o, id, NULL, &why);
            const bool hit = krs_test_fail_alloc == 0;
            krs_test_fail_alloc = 0;
            if (!hit) break;
            CHECK_MSG(rc == KRS_E_INTERNAL && strcmp(why, "out of memory") == 0, "image %d, allocation %d: %d %s", i, n, rc, why);
        } while (n < 100);
        CHECK_MSG(rc == KRS_OK && n > 4 && n < 100, "image %d: %d allocations", i, n);
    }
    buf_t a = { 0 }, b = { 0 }, out = { 0 };
    uint8_t ia[KRS_ID_LEN], ib[KRS_ID_LEN];
    CHECK(stream_of(imgs[1], &o, &a, ia, &why) == KRS_OK && stream_of(imgs[0], &o, &b, ib, &why) == KRS_OK);
    {
        o.settings = k_settings;
        o.settings_len = strlen(k_settings);
        b.n = 0;
        CHECK(stream_of(imgs[0], &o, &b, ib, &why) == KRS_OK);
        krs_rc_t rc;
        int n = 0;
        do {
            krs_reader_t *ra = reader_on(&a, false), *rb = reader_on(&b, false);
            krs_src_t sa = krs_reader_src(ra), sb = krs_reader_src(rb);
            krs_test_fail_alloc = ++n;
            out.n = 0;
            rc = krs_diff_make(&sa, &sb, ia, ib, buf_sink, &out, NULL, &why);
            const bool hit = krs_test_fail_alloc == 0;
            krs_test_fail_alloc = 0;
            krs_reader_free(ra);
            krs_reader_free(rb);
            if (!hit) break;
            CHECK(rc == KRS_E_INTERNAL && strcmp(why, "out of memory") == 0);
        } while (n < 100);
        CHECK_MSG(rc == KRS_OK && n > 3, "%d allocations: %s", n, why);
    }
    krs_test_fail_alloc = 1;
    CHECK(krs_reader_new(false) == NULL);
    krs_test_fail_hash = krm_test_fail_hash = true;
    CHECK(krs_reader_new(false) == NULL && krs_writer_new(false, NULL, NULL) == NULL);
    CHECK(!krm_bucket_id(a.p, 1, id) && krm_bucket_of((const uint8_t *)"\0", 1) == -1);
    krs_test_fail_hash = krm_test_fail_hash = false;
    /* the hash function fails later: at a flush, at the end of a chunk, at the last step */
    krs_item_t it;
    krs_reader_t *r = krs_reader_new(false);
    krs_reader_feed(r, a.p, 40);
    while (krs_test_fail_hash = true, krs_reader_next(r, &it) == KRS_OK) {}
    CHECK(krs_reader_next(r, &it) == KRS_E_INTERNAL);
    krs_reader_free(r);
    krs_test_fail_hash = false;
    r = reader_on(&a, false);
    krs_rc_t rc;
    while ((rc = krs_reader_next(r, &it)) == KRS_OK && it.kind != KRS_END) {}
    krs_test_fail_hash = true;
    CHECK(krs_reader_finish(r, id) == KRS_E_INTERNAL && strstr(krs_reader_why(r), "hash"));
    krs_test_fail_hash = false;
    krs_reader_free(r);
    r = reader_on(&a, false);
    while ((rc = krs_reader_next(r, &it)) == KRS_OK) {}
    CHECK(rc == KRS_MORE);      /* (whether something follows the END item is not known yet) */
    krs_reader_feed(r, a.p, 0);
    CHECK(krs_reader_next(r, &it) == KRS_MORE);
    krs_test_fail_hash = true;
    CHECK(krs_reader_finish(r, id) == KRS_E_INTERNAL);
    krs_test_fail_hash = false;
    krs_reader_free(r);
    krs_writer_t *w = krs_writer_new(false, NULL, NULL);
    CHECK(krs_writer_why(w)[0] == '\0');
    CHECK(krs_writer_finish(w, id, NULL) == KRS_E_TRUNCATED && krs_writer_put(w, &it) == KRS_E_TRUNCATED);
    krs_writer_free(w);
    w = krs_writer_new(false, NULL, NULL);
    r = reader_on(&a, false);
    while (krs_reader_next(r, &it) == KRS_OK) CHECK(krs_writer_put(w, &it) == KRS_OK);
    krs_test_fail_hash = true;
    CHECK(krs_writer_finish(w, id, NULL) == KRS_E_INTERNAL && krs_writer_finish(w, id, NULL) == KRS_E_INTERNAL);
    krs_test_fail_hash = false;
    krs_writer_free(w);
    /* a difference has no content id */
    w = krs_writer_new(true, NULL, NULL);
    CHECK(krs_writer_put(w, &(krs_item_t){ .kind = KRS_ZONE, .u.zone = { (const uint8_t *)"\0", 1 } }) == KRS_OK);
    CHECK(krs_writer_put(w, &(krs_item_t){ .kind = KRS_VERSIONS }) == KRS_OK && krs_writer_put(w, &(krs_item_t){ .kind = KRS_END }) == KRS_OK);
    CHECK(krs_writer_finish(w, id, NULL) == KRS_E_INTERNAL);
    krs_writer_free(w);
    /* items that a caller made too long, and a kind that there is not */
    static uint8_t zeros[400];
    const krs_item_t wrong[] = {
        { .kind = KRS_ZONE, .u.zone = { zeros, 256 } }, { .kind = KRS_SETTINGS, .u.settings = { (const char *)zeros, 32769 } },
        { .kind = KRS_RECORD, .u.rec = { .owner = zeros, .rdata = zeros, .attrs = zeros, .owner_len = 256, .attrs_len = 1 } },
        { .kind = KRS_RECORD, .u.rec = { .owner = zeros, .rdata = zeros, .attrs = zeros, .owner_len = 1, .attrs_len = 200 } },
        { .kind = (krs_kind_t)9 },
    };
    for (size_t i = 0; i < 5; i++) {
        w = krs_writer_new(false, NULL, NULL);
        CHECK_MSG(krs_writer_put(w, &wrong[i]) == (i < 4 ? KRS_E_LIMIT : KRS_E_MALFORMED), "item %zu", i);
        krs_writer_free(w);
    }
    w = krs_writer_new(false, NULL, NULL);
    CHECK(krs_writer_put(w, &(krs_item_t){ .kind = KRS_ZONE, .u.zone = { (const uint8_t *)"\0", 1 } }) == KRS_OK && krs_writer_put(w, &(krs_item_t){ .kind = KRS_END }) == KRS_OK);
    CHECK(krs_writer_put(w, &(krs_item_t){ .kind = KRS_END }) == KRS_E_ORDER && strstr(krs_writer_why(w), "behind the END"));
    krs_writer_free(w);
    /* a source that fails, and one that ends too early */
    w = krs_writer_new(false, NULL, NULL);
    krs_reader_t *part = krs_reader_new(false);
    krs_reader_feed(part, a.p, 60);
    krs_src_t src = krs_reader_src(part);
    CHECK(krs_copy(&src, w, id, NULL, &why) == KRS_E_TRUNCATED && strstr(why, "ended before"));
    krs_reader_free(part);
    krs_writer_free(w);
    krs_reader_free(r);
    krs_reader_free(NULL);
    krs_writer_free(NULL);
    krs_image_free(NULL);
    for (int i = 0; i < 3; i++) zone_image_free(imgs[i]);
    free_ecs_tags_array(v, 1);
    free(a.p); free(b.p); free(out.p);
}

/* ---- settings ---- */
static void test_settings(void) {
    printf("settings\n");
    static const struct { const char *in, *out; } t[] = {
        /* nothing written is the default written out */
        { "", "additional-from-auth yes;\n" },
        { " \n", "additional-from-auth yes;\n" },
        { "additional-from-auth yes;", "additional-from-auth yes;\n" },
        { k_settings, k_settings },
        { "zone-udp-bufsize 1232; ecs-trusted-resolvers{192.0.2.53/32;};additional-from-auth  yes ; /* c */ transfer-acl-match all;"
          "allow-transfer Port 0853 transport TLS { ! 192.0.2.9; key axfr.EXAMPLE.; 192.0.2.77/24; !192.0.2.9/32; };", k_settings },
        { "allow-transfer { 2001:DB8:0:0::1; 2001:db8::1/32; ::ffff:192.0.2.1; 0.0.0.0/0; !none; any; 192.0.2.9; key k; };",
          "allow-transfer { 2001:db8::1; 2001:db8::/32; ::ffff:192.0.2.1; 0.0.0.0/0; any; key \"k\"; };\nadditional-from-auth yes;\n" },
        /* none is !any: nothing behind it counts, and behind other entries it says nothing itself */
        { "allow-transfer { 192.0.2.1; !any; 192.0.2.2; };", "allow-transfer { 192.0.2.1; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { 192.0.2.1; none; };", "allow-transfer { 192.0.2.1; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { !any; key k; }; transfer-acl-match any;", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { key k; none; };", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { key k; none; }; transfer-acl-match any;", "allow-transfer { key \"k\"; };\ntransfer-acl-match any;\nadditional-from-auth yes;\n" },
        /* nobody is nobody on every port */
        { "allow-transfer port 853 transport tls { none; 192.0.2.1; }; transfer-acl-match any;", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        /* ... and so is a list with nothing but negated entries, of a kind that zone_settings_render() writes as `none` itself */
        { "allow-transfer { !192.0.2.1; };", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { !0.0.0.0/0; };", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { !192.0.2.1; !198.51.100.0/24; none; 192.0.2.2; }; transfer-acl-match all;", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer port 853 { !192.0.2.1; };", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { !192.0.2.1; key k; };", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { !192.0.2.1; key k; }; transfer-acl-match all;", "allow-transfer { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { !192.0.2.1; key k; }; transfer-acl-match any;", "allow-transfer { key \"k\"; };\ntransfer-acl-match any;\nadditional-from-auth yes;\n" },
        { "allow-transfer { !192.0.2.1; 192.0.2.0/24; };", "allow-transfer { !192.0.2.1; 192.0.2.0/24; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { !192.0.2.1; !none; };", "allow-transfer { !192.0.2.1; any; };\nadditional-from-auth yes;\n" },
        { "ecs-trusted-resolvers { !192.0.2.1; };", "ecs-trusted-resolvers { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer port 0 { 192.0.2.1; };", "allow-transfer { 192.0.2.1; };\nadditional-from-auth yes;\n" },
        { "allow-transfer transport tcp { 192.0.2.1; };", "allow-transfer transport tcp { 192.0.2.1; };\nadditional-from-auth yes;\n" },
        /* the mark of a complete list is no content */
        { "allow-transfer { 192.0.2.1; };\n" KARIDNS_SETTINGS_WHOLE, "allow-transfer { 192.0.2.1; };\nadditional-from-auth yes;\n" },
        { "ecs-trusted-resolvers { none; 192.0.2.1; };", "ecs-trusted-resolvers { none; };\nadditional-from-auth yes;\n" },
        { "allow-transfer { 192.0.2.2; 192.0.2.1; };", "allow-transfer { 192.0.2.2; 192.0.2.1; };\nadditional-from-auth yes;\n" },      /* the order stays */
        { "allow-transfer { key b; key \"A.\"; key a; }; transfer-acl-match any; additional-from-auth in-domain;",
          "allow-transfer { key \"a\"; key \"b\"; };\ntransfer-acl-match any;\nadditional-from-auth in-domain;\n" },
        { "allow-transfer { none; }; additional-from-auth no;", "allow-transfer { none; };\nadditional-from-auth no;\n" },
        /* statements of a database zone that are no content */
        { "also-notify { 192.0.2.1; }; allow-update { 192.0.2.1; }; tsig-key k; notify-retries 3; masters { 192.0.2.1; };", "additional-from-auth yes;\n" },
    };
    char out[KARIDNS_SETTINGS_MAX + 1], again[KARIDNS_SETTINGS_MAX + 1], err[200];
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        const size_t n = zone_settings_canonical(t[i].in, strlen(t[i].in), NULL, 0, out, sizeof(out), err, sizeof(err));
        CHECK_MSG(n == strlen(t[i].out) && strcmp(out, t[i].out) == 0, "text %zu: %s", i, n == (size_t)-1 ? err : out);
        CHECK(zone_settings_canonical(out, n, NULL, 0, again, sizeof(again), err, sizeof(err)) == n && strcmp(out, again) == 0);
        CHECK(zone_settings_is_canonical(t[i].out, strlen(t[i].out)));
        if (strcmp(t[i].in, t[i].out) != 0) CHECK(!zone_settings_is_canonical(t[i].in, strlen(t[i].in)));
    }
    static const struct { const char *in, *why; } bad[] = {
        { "file \"x\";", "not allowed" }, { "allow-transfer { office; };", "" }, { "allow-transfer { 192.0.2.1; ", "" }, { "allow-transfer { !key k; };", "" },
        { "allow-transfer { key \"a b\"; };", "key name" }, { "allow-transfer { key \"a..\"; };", "key name" }, { "allow-transfer { key a..b; };", "key name" }, { "allow-transfer { key \".a\"; };", "key name" }, { "allow-transfer { key \".\"; };", "key name" },
         { "zone-udp-bufsize 1;", "" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        err[0] = '\0';
        CHECK_MSG(zone_settings_canonical(bad[i].in, strlen(bad[i].in), NULL, 0, out, sizeof(out), err, sizeof(err)) == (size_t)-1 && err[0] && strstr(err, bad[i].why) && !out[0], "text %zu: %s", i, err);
        CHECK(!zone_settings_is_canonical(bad[i].in, strlen(bad[i].in)));
    }
    CHECK(!zone_settings_is_canonical("", 0));      /* (a server never sends no settings) */
    CHECK(zone_settings_canonical("a\0b", 3, NULL, 0, out, sizeof(out), err, sizeof(err)) == (size_t)-1);
    CHECK(zone_settings_canonical("", 0, NULL, 0, out, 0, err, sizeof(err)) == (size_t)-1);
    CHECK(zone_settings_canonical(k_settings, strlen(k_settings), NULL, 0, out, 40, err, sizeof(err)) == (size_t)-1 && strstr(err, "too long"));
    /* trusted resolvers of the zone take the place of those of the text; none of them is an address: nobody */
    static char *const none[] = { (char *)"junk" }, *const one[] = { (char *)"198.51.100.1" };
    acl_entry_t *a = acl_list_parse((char **)none, 1), *b = acl_list_parse((char **)one, 1);
    CHECK(zone_settings_canonical(k_settings, strlen(k_settings), b, 1, out, sizeof(out), err, sizeof(err)) != (size_t)-1 && strstr(out, "all;\necs-trusted-resolvers { 198.51.100.1; };\n"));
    CHECK(zone_settings_canonical("", 0, a, 1, out, sizeof(out), err, sizeof(err)) != (size_t)-1 && strncmp(out, "ecs-trusted-resolvers { none; };\n", 33) == 0);
    free(a);
    free(b);
    /* 32 KiB: a text that long is refused, and so is one that grows above it */
    char *big = malloc(40000);
    memset(big, ' ', 40000);
    CHECK(zone_settings_canonical(big, KARIDNS_SETTINGS_MAX, NULL, 0, out, sizeof(out), err, sizeof(err)) != (size_t)-1);
    CHECK(zone_settings_canonical(big, KARIDNS_SETTINGS_MAX + 1, NULL, 0, out, sizeof(out), err, sizeof(err)) == (size_t)-1);
    size_t n = (size_t)sprintf(big, "allow-transfer{");
    for (int i = 0; n < 32700; i++) n += (size_t)sprintf(big + n, "10.%d.%d.%d;", i >> 16, (i >> 8) & 255, i & 255);
    n += (size_t)sprintf(big + n, "};");
    CHECK_MSG(n <= KARIDNS_SETTINGS_MAX && zone_settings_canonical(big, n, NULL, 0, out, sizeof(out), err, sizeof(err)) == (size_t)-1 && strstr(err, "too long"), "%zu: %s", n, err);
    free(big);
}

/* ---- manifest ---- */
static void test_manifest(void) {
    printf("manifest\n");
    enum { N = 3000 };
    static uint8_t w[N][256];
    static krm_entry_t e[N];
    static krm_root_t root, back;
    static uint8_t rootb[KRM_ROOT_MAX + 1];
    uint8_t *out = malloc(KRM_BUCKET_MAX + 1), id[KRM_ID_LEN];
    const char *why = "";
    for (int i = 0; i < N; i++) {
        char name[60];
        snprintf(name, sizeof(name), "z%d.%s", i, i % 3 ? "example.test." : "example.net.");
        e[i].name = w[i];
        e[i].name_len = (uint16_t)wire(name, w[i]);
        if ((e[i].state = i % 7 == 0)) continue;
        e[i].serial = (uint32_t)i * 1000003u;
        e[i].size = (uint64_t)i << 33;
        memset(e[i].id, i & 255, KRM_ID_LEN);
    }
    qsort(e, N, sizeof(e[0]), entry_cmp);
    int seen = 0;
    for (int i = 0; i < N;) {
        const unsigned b = (unsigned)krm_bucket_of(e[i].name, e[i].name_len);
        int k = i;
        while (k < N && krm_bucket_of(e[k].name, e[k].name_len) == (int)b) k++;
        size_t n = 0;
        CHECK(krm_bucket_encode(b, &e[i], (uint32_t)(k - i), out, KRM_BUCKET_MAX, &n, &why));
        krm_bucket_t r;
        krm_entry_t x;
        CHECK_MSG(krm_bucket_open(&r, b, out, n, &why), "%s", why);
        for (; krm_bucket_next(&r, &x); seen++) {
            CHECK(seen < N && x.name_len == e[seen].name_len && memcmp(x.name, e[seen].name, x.name_len) == 0 && x.state == e[seen].state && x.serial == e[seen].serial &&
                  x.size == e[seen].size && memcmp(x.id, e[seen].id, KRM_ID_LEN) == 0);
        }
        CHECK(!krm_bucket_open(&r, b ^ 1, out, n, &why));
        for (size_t c = 0; c < n && i < 200; c++) CHECK(!krm_bucket_open(&r, b, out, c, &why));
        CHECK(krm_bucket_id(out, n, id));
        krm_root_set(&root, b, id);
        i = k;
    }
    CHECK(seen == N);
    const size_t n = krm_root_encode(&root, rootb);
    CHECK_MSG(krm_root_decode(&back, rootb, n, &why) && memcmp(&root, &back, sizeof(root)) == 0, "%s", why);
    CHECK(!krm_root_decode(&back, rootb, n - 1, &why) && !krm_root_decode(&back, rootb, n - 48, &why) && strstr(why, "bitmap"));
    CHECK(!krm_root_decode(&back, rootb, 131, &why));
    CHECK(!krm_root_decode(&back, rootb, n + 1, &why) && strstr(why, "bitmap"));
    rootb[3] = '2';
    CHECK(!krm_root_decode(&back, rootb, n, &why) && strstr(why, "version"));
    memset(&root, 0, sizeof(root));
    CHECK(krm_root_encode(&root, rootb) == 132 && krm_root_decode(&back, rootb, 132, &why));

    /* a bucket with one rule broken */
    int i = 0;      /* two neighbours of one bucket, both present */
    while (e[i].state || e[i + 1].state || krm_bucket_of(e[i].name, e[i].name_len) != krm_bucket_of(e[i + 1].name, e[i + 1].name_len)) i++;
    const unsigned b = (unsigned)krm_bucket_of(e[i].name, e[i].name_len);
    size_t len = 0;
    krm_entry_t two[2] = { e[i + 1], e[i] };
    CHECK(!krm_bucket_encode(b, two, 2, out, KRM_BUCKET_MAX, &len, &why) && strstr(why, "out of order"));
    two[1] = two[0];
    CHECK(!krm_bucket_encode(b, two, 2, out, KRM_BUCKET_MAX, &len, &why) && strstr(why, "twice"));
    two[1].state = 2;
    CHECK(!krm_bucket_encode(b, &two[1], 1, out, KRM_BUCKET_MAX, &len, &why) && strstr(why, "state"));
    CHECK(!krm_bucket_encode(b ^ 1, two, 1, out, KRM_BUCKET_MAX, &len, &why) && strstr(why, "another bucket"));
    CHECK(!krm_bucket_encode(b, two, 0, out, KRM_BUCKET_MAX, &len, &why) && !krm_bucket_encode(1024, two, 1, out, KRM_BUCKET_MAX, &len, &why));
    CHECK(!krm_bucket_encode(b, two, 1, out, 9, &len, &why) && !krm_bucket_encode(b, two, 1, out, 10, &len, &why) && strstr(why, "1048576"));
    CHECK(krm_bucket_encode(b, &e[i], 2, out, KRM_BUCKET_MAX, &len, &why));
    krm_bucket_t r;
    static const struct { size_t at; uint8_t v; const char *why; } bad[] = {
        { 0, 'X', "not the bucket" }, { 9, 0, "not the bucket" }, { 9, 1, "behind the last" }, { 9, 3, "fewer entries" }, { 11, 'Z', "malformed" }, { 10, 64, "malformed" }, { 11, 'y', "another bucket" },
    };
    for (size_t k = 0; k < sizeof(bad) / sizeof(bad[0]); k++) {
        const uint8_t was = out[bad[k].at];
        out[bad[k].at] = bad[k].v;
        CHECK_MSG(!krm_bucket_open(&r, b, out, len, &why) && strstr(why, bad[k].why), "case %zu: %s", k, why);
        out[bad[k].at] = was;
    }
    out[10 + e[i].name_len] = 2;
    CHECK(!krm_bucket_open(&r, b, out, len, &why) && strstr(why, "malformed"));
    out[10 + e[i].name_len] = 0;
    {   /* the same entry twice */
        const size_t one = (len - 10 - (size_t)e[i].name_len - (size_t)e[i + 1].name_len) / 2 + e[i].name_len;
        memcpy(out + 10 + one, out + 10, one);
        CHECK(!krm_bucket_open(&r, b, out, 10 + 2 * one, &why) && strstr(why, "twice"));
    }
    CHECK(!krm_bucket_open(&r, b, out, KRM_BUCKET_MAX + 1, &why) && strstr(why, "1048576"));
    /* names: none, too long, cut, upper case */
    uint8_t ln[300];
    memset(ln, 1, sizeof(ln));
    CHECK(krm_bucket_of(ln, 0) == -1 && krm_bucket_of(ln, 255) == -1 && krm_bucket_of(ln, 256) == -1 && krm_bucket_of(ln, 2) == -1);
    ln[254] = 0;
    CHECK(krm_bucket_of(ln, 255) >= 0 && krm_bucket_of((const uint8_t *)"\1A\0", 3) == -1 && krm_bucket_of((const uint8_t *)"\0", 1) >= 0 && krm_bucket_of((const uint8_t *)"\0\0", 2) == -1);
    ln[254] = 1;
    ln[256] = 0;
    CHECK(krm_bucket_of(ln, 257) == -1);
    free(out);
}

/* ---- time and memory ---- */
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
/* octets that this thread has allocated so far: what is allocated during a call is at least what it held at its peak */
static uint64_t allocated(void) {
    uint64_t v = 0;
#ifdef __FreeBSD__
    size_t n = sizeof(v);
    (void)mallctl("thread.allocated", &v, &n, NULL, 0);
#endif
    return v;
}
static int count_sink(void *ud, const uint8_t *p, size_t n) { (void)p; *(uint64_t *)ud += n; return 0; }

static int measure(size_t n) {
    char *text = malloc(200 + n * 48);
    size_t l = (size_t)sprintf(text, "$TTL 300\n%s", SOA);
    for (size_t i = 0; i < n; i++) l += (size_t)sprintf(text + l, "h%zu.d%zu IN A 10.%zu.%zu.%zu\n", (i * 7919) % n / 2, i % 1000, (i >> 16) & 255, (i >> 8) & 255, i & 255);
    zone_image_t *img = load(text);
    free(text);
    if (!img) return 1;
    const krs_image_opts_t o = { .apex = "example.test." };
    uint8_t id[KRS_ID_LEN], id2[KRS_ID_LEN];
    uint64_t size = 0;
    const char *why = "";
    double t = 0;
    printf("%u records, image %u MiB\n", img->n_rrs, img->total_size >> 20);
    for (int i = 0; i < 2; i++) {                    /* (the first walk reads the image into the caches) */
        const uint64_t before = allocated();
        t = now();
        if (krs_image_id(img, &o, id, &size, &why) != KRS_OK) return 1;
        t = now() - t;
        printf("  content id        %8.3f s, stream %llu octets, at most %llu KiB of memory\n", t, (unsigned long long)size, (unsigned long long)(allocated() - before) >> 10);
    }
    /* read, and a difference of two equal zones, both from images: the cost of the two walks */
    krs_image_t *a = krs_image_new(img, &o), *b = krs_image_new(img, &o);
    krs_src_t sa = krs_image_src(a), sb = krs_image_src(b);
    uint64_t dn = 0;
    t = now();
    if (krs_diff_make(&sa, &sb, id, id, count_sink, &dn, NULL, &why) != KRS_OK) return 1;
    printf("  difference        %8.3f s (two walks and the comparison), %llu octets\n", now() - t, (unsigned long long)dn);
    krs_image_free(a);
    krs_image_free(b);
    if (size < 2000000000u) {
        buf_t s = { malloc(size), 0, size, 0 };
        if (!s.p || stream_of(img, &o, &s, id2, &why) != KRS_OK) return 1;
        krs_reader_t *r = krs_reader_new(false);
        krs_item_t it;
        krs_rc_t rc = KRS_MORE;
        t = now();
        for (size_t at = 0; rc == KRS_MORE && at < s.n; at += 65536) {
            krs_reader_feed(r, s.p + at, s.n - at < 65536 ? s.n - at : 65536);
            while ((rc = krs_reader_next(r, &it)) == KRS_OK) {}
        }
        if (krs_reader_finish(r, id2) != KRS_OK || memcmp(id, id2, KRS_ID_LEN) != 0) return 1;
        printf("  read and checked  %8.3f s, in chunks of 64 KiB\n", now() - t);
        krs_reader_free(r);
        free(s.p);
    }
    zone_image_free(img);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--print-vectors") == 0) {
        print_vectors(stdout);
        return g_failed ? 1 : 0;
    }
    if (argc == 3 && strcmp(argv[1], "--measure") == 0) return measure(strtoul(argv[2], NULL, 10));
    test_vectors();
    test_content();
    test_attrs();
    test_round_trip();
    test_hostile();
    test_diff();
    test_image();
    test_build();
    test_failures();
    test_settings();
    test_manifest();
    test_random(400);
    printf("\n%u checks, %u failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
