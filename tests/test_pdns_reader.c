/*
 * test_pdns_reader.c - PowerDNS 5.1 reader core (dns_pdns_reader.c) and the test importer (tests/db/zone2sql.c).
 *
 *  1. every zone file under tests/zones/ that the zone parser loads: file -> zone2sql rows (in memory) -> reader ->
 *     arena.  Comparison rule: the RRs are compared one by one, in order, in a canonical form (owner in lowercase
 *     because PowerDNS lowercases owners, type, class, TTL, RDATA in canonical wire form of
 *     dns_record_canonical_rdata()).  Then KDB1 encoding -> B1 framer / decoder / state machine ->
 *     parse_xfr_packet() -> the same RRs as a multiset (the AXFR order puts the SOA first).
 *  2. a corpus of PowerDNS-format rows per RR type with the expected RDATA wire (by hand, RFC 1035 3.3 / 3.4.1 /
 *     3.3.9 / RFC 2782 / RFC 8659 / RFC 3597) or, for the long types, the RDATA the zone file parser makes of the
 *     same record written in presentation format.
 *  3. one test per rejection rule, each also checking that the error names the zone and records.id.
 *  4. domainmetadata -> settings text, and the text parsed by the configuration parser.
 *  5. KDB1 encoding details (message size, SOA first and last, digest, determinism, refusals).
 *
 * `test_pdns_reader --gen-corpus DIR` writes the seed corpora of fuzz_pdns_content and fuzz_pdns_metadata.
 * Usage: test_pdns_reader [zones-dir]   (default tests/zones)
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
#include <dirent.h>
#include <syslog.h>
#include <sys/stat.h>

#include "dns_pdns_reader.h"
#include "dns_config_parser.h"
#include "dns_utils.h"
#include "dns_zone_krs.h"
#include "db/zone2sql.h"
#include "db/zrows_feed.h"
#include "db/xfr_mocks.h"
#include "db/pdns_roundtrip.h"
#include "db/pdns_confcheck.h"

void syslog(int priority, const char *format, ...) {
    (void)priority;
    (void)format;
}

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_MSG(cond, ...) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: ", __FILE__, __LINE__, #cond); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define CHECK_STR(actual, expected) do { g_checks++; const char *a_ = (actual); const char *e_ = (expected); \
    if (!a_ || strcmp(a_, e_) != 0) { g_failed++; printf("  [FAIL] %s:%d: %s == \"%s\" (got \"%s\")\n", \
        __FILE__, __LINE__, #actual, e_, a_ ? a_ : "(null)"); } } while (0)
#define CHECK_HAS(actual, needle) do { g_checks++; const char *a_ = (actual); const char *n_ = (needle); \
    if (!a_ || !strstr(a_, n_)) { g_failed++; printf("  [FAIL] %s:%d: \"%s\" lacks \"%s\"\n", \
        __FILE__, __LINE__, a_ ? a_ : "(null)", n_); } } while (0)

static const char *g_zones_dir = "tests/zones";

/* ------------------------------------------------------------------ row helpers */
static db_record_row_t R(int64_t id, const char *name, const char *type, const char *content, int64_t ttl, int64_t prio) {
    db_record_row_t r;
    memset(&r, 0, sizeof(r));
    r.id = id; r.name = name; r.type = type; r.content = content; r.ttl = ttl; r.prio = prio;
    return r;
}
static db_record_row_t SOA(void) {
    return R(1, "z.test", "SOA", "ns1.z.test hostmaster.z.test 2024010101 7200 3600 1209600 300", 3600, 0);
}
static db_meta_row_t M(const char *kind, const char *content) {
    db_meta_row_t m;
    m.domain_id = 1; m.kind = kind; m.content = content;
    return m;
}

/* zone "z.test" with the SOA row and the given rows; returns the zone (already finished or failed) */
static pdns_zone_t *build(const db_record_row_t *rows, size_t n, const db_meta_row_t *meta, size_t nm, const pdns_opts_t *o) {
    pdns_zone_t *z = pdns_zone_new("z.test", o);
    if (!z) return NULL;
    db_record_row_t soa = SOA();
    pdns_zone_add_record(z, &soa);
    for (size_t i = 0; i < n; i++) pdns_zone_add_record(z, &rows[i]);
    for (size_t i = 0; i < nm; i++) pdns_zone_add_meta(z, &meta[i]);
    pdns_zone_finish(z);
    return z;
}

static void hex_of(const uint8_t *b, long n, char *out) {
    for (long i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", b[i]);
    out[n < 0 ? 0 : 2 * n] = '\0';
}

/* RDATA hex of record idx of a finished zone */
static void rdata_hex(const pdns_zone_t *z, size_t idx, char *out, size_t cap) {
    static uint8_t buf[65535];
    out[0] = '\0';
    if (idx >= z->arena.count) return;
    long n = dns_record_canonical_rdata(&z->arena.records[idx], buf, sizeof(buf));
    if (n < 0 || (size_t)n * 2 + 1 > cap) { snprintf(out, cap, "ERR"); return; }
    hex_of(buf, n, out);
}

/* RDATA hex the zone file parser makes of "x.z.test. 300 IN <type> <text>" (names absolute in text) */
static bool file_rdata_hex(const char *type, const char *text, char *out, size_t cap) {
    char line[4096];
    snprintf(line, sizeof(line), "$ORIGIN .\n%s 300 IN %s %s\n", strcmp(type, "NSEC3") == 0 ? "h0.z.test." : "x.z.test.", type, text);   /* (an NSEC3 owner is a hash) */
    zone_arena_t a;
    zone_arena_init(&a);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = ".";
    int rc = parse_zone_fast(line, strlen(line), &a, &ctx);
    bool ok = rc == 1;
    if (ok) {
        static uint8_t buf[65535];
        long n = dns_record_canonical_rdata(&a.records[0], buf, sizeof(buf));
        ok = n >= 0 && (size_t)n * 2 + 1 <= cap;
        if (ok) hex_of(buf, n, out);
    }
    zone_arena_destroy(&a);
    return ok;
}

/* ------------------------------------------------------------------ 1. zone files */
static int cmp_names(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

/* ---- an independent oracle for the image of the loader (review of 0.7 M3) ----
 * pdns_roundtrip() compares the loader's image with the loader's own builder, which is the same code twice.  The oracle is the image that the zone FILE path makes of the same zone text (the zone
 * parser, zone_arena_drop_out_of_zone(), the index, zone_image_freeze(): what a file zone is served from).  The two images are compared on everything the engine reads that does not depend on the order
 * in which the RRs were fed: the counts, the header flags, the apex, the NSEC3 parameters, the names with their flags and their RRs (type and TTL, as multisets), the canonical order of the names and the
 * glue list.  The documented normalisation: the order of the RRs inside one owner and the file order (ZONE_IMAGE_F_PERM / off_perm: the loader puts the SOA first), and the RAW / NO_NAMEWIRE flags of the
 * RRs (image_wire_form_flags() gives the loader's image the form of an image made from wire RRs) are not compared; nor is ZONE_IMAGE_F_EXT: the file keeps the case of an owner as it is written (an ext[] entry with the
 * spelling, zonemd_a3.zone has NS2.EXAMPLE.), the database holds names in lower case (PowerDNS), and restrictions to some clients are ZONE_IMAGE_F_VIEW, which is compared; a tinydns zone is not in this list (it needs the data file). */
static int oc_u64_cmp(const void *x, const void *y) { uint64_t a = *(const uint64_t *)x, b = *(const uint64_t *)y; return a < b ? -1 : a > b; }

static bool image_oracle_same(const zone_image_t *a, const zone_image_t *b, char *why, size_t wl) {
#define OC_BAD(...) do { snprintf(why, wl, __VA_ARGS__); return false; } while (0)
    if (a->n_names != b->n_names || a->n_rrs != b->n_rrs) OC_BAD("%u names / %u RRs in the loader's image, %u / %u in the file's", a->n_names, a->n_rrs, b->n_names, b->n_rrs);
    if ((a->flags & ~(uint32_t)(ZONE_IMAGE_F_PERM | ZONE_IMAGE_F_EXT)) != (b->flags & ~(uint32_t)(ZONE_IMAGE_F_PERM | ZONE_IMAGE_F_EXT))) OC_BAD("header flags %x and %x", a->flags, b->flags);
    if (a->n_nsec != b->n_nsec || a->n_n3chains != b->n_n3chains || a->n_n3entries != b->n_n3entries || a->n_glue != b->n_glue || a->n_canon != b->n_canon)
        OC_BAD("index sizes: nsec %u/%u, n3chains %u/%u, n3entries %u/%u, glue %u/%u", a->n_nsec, b->n_nsec, a->n_n3chains, b->n_n3chains, a->n_n3entries, b->n_n3entries, a->n_glue, b->n_glue);
    if (a->apex_name == ZONE_IMAGE_NONE || b->apex_name == ZONE_IMAGE_NONE || strcasecmp(zone_image_name_text(a, a->apex_name), zone_image_name_text(b, b->apex_name)) != 0) OC_BAD("the apex differs");
    if ((a->n3_param_rr == ZONE_IMAGE_NONE) != (b->n3_param_rr == ZONE_IMAGE_NONE) || a->n3_iterations != b->n3_iterations || a->n3_algorithm != b->n3_algorithm || a->n3_salt_len != b->n3_salt_len ||
        (a->n3_salt_len && memcmp((const uint8_t *)a + a->off_strings + a->n3_salt_off, (const uint8_t *)b + b->off_strings + b->n3_salt_off, a->n3_salt_len) != 0))
        OC_BAD("the NSEC3 parameters differ");
    uint64_t *ra = malloc(sizeof(uint64_t) * (a->n_rrs ? a->n_rrs : 1)), *rb = malloc(sizeof(uint64_t) * (a->n_rrs ? a->n_rrs : 1));
    bool ok = ra && rb;
    char msg[300] = "out of memory";
    for (uint32_t id = 0; ok && id < a->n_names; id++) {
        const char *t = zone_image_name_text(a, id);
        const uint32_t jd = zone_image_find_name(b, t);
        if (jd == ZONE_IMAGE_NONE) { snprintf(msg, sizeof(msg), "'%.150s' is not in the file's image", t); ok = false; break; }
        if (zone_image_name_flags(a, id) != zone_image_name_flags(b, jd) || zone_image_name_rr_count(a, id) != zone_image_name_rr_count(b, jd)) {
            snprintf(msg, sizeof(msg), "'%.150s': flags %x / %x, RRs %u / %u", t, zone_image_name_flags(a, id), zone_image_name_flags(b, jd), zone_image_name_rr_count(a, id), zone_image_name_rr_count(b, jd));
            ok = false;
            break;
        }
        const uint32_t n = zone_image_name_rr_count(a, id);
        for (uint32_t k = 0; k < n; k++) {
            const uint32_t x = zone_image_name_first_rr(a, id) + k, y = zone_image_name_first_rr(b, jd) + k;
            ra[k] = ((uint64_t)zone_image_rr_type(a, x) << 48) ^ ((uint64_t)zone_image_rr_ttl(a, x) << 16) ^ zone_image_rr_rdlen(a, x);
            rb[k] = ((uint64_t)zone_image_rr_type(b, y) << 48) ^ ((uint64_t)zone_image_rr_ttl(b, y) << 16) ^ zone_image_rr_rdlen(b, y);
        }
        qsort(ra, n, sizeof(uint64_t), oc_u64_cmp);
        qsort(rb, n, sizeof(uint64_t), oc_u64_cmp);
        if (n && memcmp(ra, rb, n * sizeof(uint64_t)) != 0) { snprintf(msg, sizeof(msg), "'%.150s': the types, TTLs or RDATA lengths of its RRs differ", t); ok = false; }
    }
    const uint32_t *ca = zone_image_u32s(a, a->off_canon), *cb = zone_image_u32s(b, b->off_canon);
    for (uint32_t i = 0; ok && i < a->n_canon; i++)
        if (strcasecmp(zone_image_name_text(a, ca[i]), zone_image_name_text(b, cb[i])) != 0) { snprintf(msg, sizeof(msg), "canonical order differs at %u", i); ok = false; }
    free(ra);
    free(rb);
    if (!ok) { snprintf(why, wl, "%s", msg); return false; }
    return true;
#undef OC_BAD
}

/* the content id (docs/krs1-spec.md) of an image: "" when there is none */
static const char *content_id(const zone_image_t *img, const char *apex, char out[KRS_ID_TEXT_SIZE]) {
    const krs_image_opts_t o = { .apex = apex };
    const char *why = NULL;
    uint8_t id[KRS_ID_LEN];
    out[0] = '\0';
    if (img && krs_image_id(img, &o, id, NULL, &why) == KRS_OK) krs_id_text(id, out);
    return out;
}

/* does the zone write a name in upper case?  (PowerDNS keeps names in lower case, so its zone is served in another spelling: another content) */
static bool has_upper_names(const zone_image_t *img) {
    krs_image_t *s = krs_image_new(img, &(krs_image_opts_t){ .apex = zone_image_name_text(img, img->apex_name) });
    krs_item_t it;
    bool upper = false;
    while (s && !upper && krs_image_next(s, &it) == KRS_OK) {
        if (it.kind != KRS_RECORD) continue;
        for (uint16_t i = 0; i < it.u.rec.owner_len; i++) upper = upper || (it.u.rec.owner[i] >= 'A' && it.u.rec.owner[i] <= 'Z');
        const dns_rdata_name_layout_t *lay = dns_rdata_name_layout(it.u.rec.type);
        for (uint16_t i = lay ? lay->skip : UINT16_MAX; i < it.u.rec.rdlen; i++) upper = upper || (it.u.rec.rdata[i] >= 'A' && it.u.rec.rdata[i] <= 'Z');
    }
    krs_image_free(s);
    return upper;
}

static void test_zone_files(void) {
    printf("zone files (%s)\n", g_zones_dir);
    DIR *d = opendir(g_zones_dir);
    if (!d) {
        printf("  [FAIL] cannot open %s\n", g_zones_dir);
        g_failed++;
        return;
    }
    char *names[256];
    size_t nn = 0;
    struct dirent *e;
    /* (the files that are not tested are "[note]", not "[SKIP]": tests/run_all_suite.sh lists a passing test with a [SKIP] line as one with a skipped part) */
    while ((e = readdir(d)) && nn < 256) {
        size_t l = strlen(e->d_name);
        if (l > 5 && strcmp(e->d_name + l - 5, ".zone") == 0) names[nn++] = strdup(e->d_name);
        else if (e->d_name[0] != '.') printf("  [note] %s: not a .zone file (include fragment, dnskey or hosts data)\n", e->d_name);
    }
    closedir(d);
    qsort(names, nn, sizeof(char *), cmp_names);

    size_t tested = 0, skipped = 0, same_id = 0;
    for (size_t k = 0; k < nn; k++) {
        char path[1024], apex[DNS_NAME_TEXT_SIZE], err[500];
        snprintf(path, sizeof(path), "%s/%s", g_zones_dir, names[k]);
        zone_arena_t fa;
        if (!zrows_load_zone_file(path, NULL, &fa, apex, sizeof(apex), err, sizeof(err))) {
            printf("  [note] %s: the zone parser rejects it (%s)\n", names[k], err);
            skipped++;
            free(names[k]);
            continue;
        }
        bool non_in = false;
        for (size_t i = 0; i < fa.count; i++)
            if (fa.records[i].class_val > 1) non_in = true;
        if (fa.is_tinydns_format || non_in) {
            printf("  [note] %s: %s\n", names[k], fa.is_tinydns_format ? "tinydns data" : "non-IN class records");
            zone_arena_destroy(&fa);
            skipped++;
            free(names[k]);
            continue;
        }
        zrows_t rows;
        if (!zrows_from_arena(&fa, apex, &rows, err, sizeof(err))) {
            printf("  [note] %s: zone2sql cannot represent it (%s)\n", names[k], err);
            zone_arena_destroy(&fa);
            skipped++;
            free(names[k]);
            continue;
        }
        tested++;
        pdns_zone_t *z = pdns_zone_new(rows.zone, NULL);
        CHECK(z != NULL);
        db_meta_row_t meta[2];
        size_t nmeta = 0;
        if (rows.presigned) meta[nmeta++] = M("PRESIGNED", "1");
        if (rows.nsec3param) meta[nmeta++] = M("NSEC3PARAM", rows.nsec3param);
        int rc = z ? 0 : -1;
        for (size_t i = 0; rc == 0 && i < rows.n; i++)
            if (pdns_zone_add_record(z, &rows.rows[i]) != 0) rc = -1;
        for (size_t i = 0; rc == 0 && i < nmeta; i++)
            if (pdns_zone_add_meta(z, &meta[i]) != 0) rc = -1;
        if (rc == 0 && zrows_feed_ext(&rows, z) != 0) rc = -1;           // B8: tags, tinydns attributes, tag definitions
        if (rc == 0) rc = pdns_zone_finish(z);
        const bool refused = strcmp(names[k], "test_lint_cname_coexist.zone") == 0;      /* (0.8: a CNAME beside a TXT: karicheck's error, and no zone of the server) */
        if (refused) CHECK(rc != 0 && z && strstr(z->error, "CNAME and other data: 'bad.example.com.' has a CNAME and a record of type TXT"));
        else
        CHECK_MSG(rc == 0, "%s: reader: %s", names[k], z ? z->error : "(null)");
        if (rc == 0) {
            CHECK_MSG(z->arena.count == fa.count, "%s: %zu RRs from rows, %zu in the file", names[k], z->arena.count, fa.count);
            /* The RRs must be the file's.  A presigned zone (NSEC3 / NSEC chain rebuilt, B5) has its synthesized RRs
             * at the end, so the two sides are compared as sorted sets of canonical lines. */
            size_t bad = 0, nw = 0, ng = 0;
            char **want = rt_sorted_lines(&fa, &nw), **got = rt_sorted_lines(&z->arena, &ng);
            CHECK(want && got && nw == ng);
            for (size_t i = 0; want && got && i < nw && i < ng; i++)
                if (strcmp(want[i], got[i]) != 0 && bad++ < 3)
                    printf("    %s RR differs:\n      file   %.200s\n      reader %.200s\n", names[k], want[i], got[i]);
            if (want) rt_free_lines(want, nw);
            if (got) rt_free_lines(got, ng);
            CHECK_MSG(bad == 0, "%s: %zu RRs differ", names[k], bad);
            // B8: the zone level tables of the file (tag definitions, as the database holds them) are the reader's
            {
                char *tf = rt_flat_tables(&fa), *tr = rt_flat_tables(&z->arena);
                CHECK_MSG(tf && tr && strcmp(tf, tr) == 0, "%s: tag definitions differ:\n%s--\n%s", names[k], tf ? tf : "?", tr ? tr : "?");
                free(tf);
                free(tr);
                if (z->has_ext) printf("  [info] %s: tags / definitions carried (%d location, %d ECS definitions)\n", names[k], z->arena.bind_location_tag_count, z->arena.bind_ecs_tag_count);
            }
            if (rows.presigned) {
                CHECK_MSG(z->presigned_mode == (rows.nsec3param ? PS_NSEC3 : PS_NSEC), "%s: presigned mode %d", names[k], (int)z->presigned_mode);
                CHECK(z->n_synth > 0);
                printf("  [info] %s: presigned layout, %zu NSEC3/NSEC RRs rebuilt\n", names[k], z->n_synth);
            }
            CHECK(z->n_warnings == 0);
            rt_info_t info;
            char why[400];
            bool ok = pdns_roundtrip(z, &info, why, sizeof(why));
            CHECK_MSG(ok, "%s: KDB1 round trip: %s", names[k], why);
            if (ok) {
                /* the oracle: the image that the zone file path makes of the same text against the image the loader makes of its rows (see image_oracle_same()) */
                char oerr[300] = "", owhy[400] = "";
                zone_image_t *li = pdns_zone_build_image(z, oerr, sizeof(oerr));
                zone_arena_shrink_records(&fa);
                zone_image_t *fi = build_zone_index(&fa, true) == 0 ? zone_image_freeze(&fa, apex) : NULL;
                CHECK_MSG(li != NULL, "%s: the loader's image: %s", names[k], oerr);
                CHECK_MSG(fi != NULL, "%s: the file's image cannot be made", names[k]);
                if (li && fi) CHECK_MSG(image_oracle_same(li, fi, owhy, sizeof(owhy)), "%s: the loader's image is not the file's: %s", names[k], owhy);
                {
                    char x[KRS_ID_TEXT_SIZE], y[KRS_ID_TEXT_SIZE];
                    const bool same = strcmp(content_id(li, rows.zone, x), content_id(fi, apex, y)) == 0;
                    CHECK_MSG(x[0] && y[0] && (same || has_upper_names(fi)), "%s: the content id of the loader's zone is %.16s, of the file's zone %.16s", names[k], x, y);
                    if (same) same_id++;
                }
                zone_image_free(li);
                zone_image_free(fi);
                CHECK(info.rr_count <= z->arena.count && info.rr_count >= 1);      /* the RRs of the image: the SOA once; the tag tables and the reset RRs of the extension are not RRs */
                CHECK(info.max_body <= KDB_MAX_BODY && info.n_chunks >= 1);
                printf("  [ OK ] %-34s %6zu RRs, image %llu bytes in %zu messages, zone %s\n", names[k], fa.count, (unsigned long long)info.image_size, info.n_chunks, rows.zone);
            }
        }
        pdns_zone_free(z);
        zrows_free(&rows);
        zone_arena_destroy(&fa);
        free(names[k]);
    }
    printf("  %zu zone files tested, %zu skipped\n", tested, skipped);
    CHECK_MSG(same_id >= 10, "only %zu of them have one content id", same_id);
    CHECK(tested >= 15);
}

static pdns_zone_t *build_ext(const db_record_row_t *rows, size_t n, const db_meta_row_t *meta, size_t nm, const db_tag_row_t *tags,
                              size_t nt, const db_tinydns_row_t *td, size_t ntd, const db_tagdef_row_t *defs, size_t nd);

/* one content, one id: the rows of a database and the zone file (or tinydns data) that says the same */
static void test_content_id(void) {
    printf("content id: rows and files\n");
    static const db_record_row_t rows[] = {
        { 2, 300, 0, false, false, false, "www.z.test", "A", "192.0.2.1", NULL, NULL }, { 3, 60, 0, false, false, false, "www.z.test", "A", "192.0.2.10", NULL, NULL },
        { 4, 300, 10, false, false, false, "z.test", "MX", "mail.z.test", NULL, NULL }, { 5, 300, 0, false, false, false, "mail.z.test", "A", "192.0.2.11", NULL, NULL },
        { 6, 300, 0, false, false, false, "go.z.test", "CNAME", "www.z.test", NULL, NULL }, { 7, 300, 0, false, false, false, "go.z.test", "CNAME", "mail.z.test", NULL, NULL },
    };
#define ZT_SOA "z.test. 3600 IN SOA ns1.z.test. hostmaster.z.test. 2024010101 7200 3600 1209600 300\n"
    static const char bind[] = "$TTL 300\n" ZT_SOA "$LOCATION-TAG lan 127.0.0.3 127.0.0.2/32\n$ECS-SUBNET-TAG east 198.51.100.9/24\n"
                               "mail IN A 192.0.2.11\n$LOCATION LAN\ngo IN CNAME www\nwww 60 IN A 192.0.2.10\n$LOCATION none\n@ IN MX 10 mail\nwww IN A 192.0.2.1\n"
                               "$ECS-SUBNET east\ngo IN CNAME mail\n";
    static const char data[] = "%lo:10\n%l2:10.1\nZz.test:ns1.z.test:hostmaster.z.test:2024010101:7200:3600:1209600:300:3600\n@z.test::mail.z.test:10:300\n+mail.z.test:192.0.2.11:300\n"
                               "+www.z.test:192.0.2.1:300\n+www.z.test:192.0.2.10:60::lo\nCgo.z.test:www.z.test:300:4000000065b3f2a0:lo\nCgo.z.test:mail.z.test:300\n";
    static const db_tag_row_t tags[] = { { 3, "lan", NULL, NULL }, { 6, "lan", NULL, NULL }, { 7, NULL, "east", NULL } };
    static const db_tagdef_row_t defs[] = { { "location", "lan", "127.0.0.3/32", NULL }, { "location", "lan", "127.0.0.2/32", NULL }, { "ecs", "east", "198.51.100.0/24", NULL } };
    static const db_tinydns_row_t td[] = { { 3, false, 0, "lo", false, NULL }, { 6, false, 1706291872, "lo", false, NULL } };
    static const db_tagdef_row_t tdefs[] = { { "tinydns", "lo", "10.0.0.0/8", NULL }, { "tinydns", "l2", "10.1.0.0/16", NULL } };
    for (int k = 0; k < 2; k++) {
        pdns_zone_t *z = k ? build_ext(rows, 6, NULL, 0, NULL, 0, td, 2, tdefs, 2) : build_ext(rows, 6, NULL, 0, tags, 3, NULL, 0, defs, 3);
        char err[300] = "", x[KRS_ID_TEXT_SIZE], y[KRS_ID_TEXT_SIZE];
        CHECK_MSG(!z->failed, "%s", z->error);
        zone_image_t *li = z->failed ? NULL : pdns_zone_build_image(z, err, sizeof(err)), *fi = NULL;
        zone_arena_t a;
        zone_arena_init(&a);
        parse_error_t pe = { 0 };
        parse_context_t ctx = { .base_dir = ".", .default_origin = "z.test.", .is_standalone_mode = true, .err_out = &pe };
        char *text = strdup(k ? data : bind);
        const int n = k ? parse_tinydns_data(text, strlen(text), &a, &ctx) : parse_zone_fast(text, strlen(text), &a, &ctx);
        CHECK_MSG(n >= 0, "%s", pe.error_message ? pe.error_message : "?");
        if (n >= 0 && build_zone_index(&a, true) == 0) fi = zone_image_freeze(&a, "z.test.");
        CHECK_MSG(li && fi, "%s", err);
        CHECK_MSG(strcmp(content_id(li, "z.test", x), content_id(fi, "z.test.", y)) == 0 && x[0], "%s: rows %.16s, file %.16s", k ? "tinydns" : "tags", x, y);
        zone_image_free(li);
        zone_image_free(fi);
        zone_arena_destroy(&a);
        free(text);
        pdns_zone_free(z);
    }
}

/* ------------------------------------------------------------------ 2. corpus */
typedef struct {
    const char *type, *content;
    int64_t prio;           /* the prio column */
    const char *hex;        /* expected RDATA (hand-made); NULL: derive from file_text */
    const char *file_text;  /* the same RDATA in zone file presentation (absolute names) */
} corpus_t;

static const corpus_t k_corpus[] = {
    { "A", "192.0.2.1", 0, "c0000201", NULL },
    { "AAAA", "2001:db8::1", 0, "20010db8000000000000000000000001", NULL },
    { "NS", "ns1.z.test", 0, "036e7331017a047465737400", NULL },
    { "CNAME", "www.z.test", 0, "03777777017a047465737400", NULL },
    { "PTR", "host.z.test", 0, "04686f7374017a047465737400", NULL },
    { "MX", "mail.z.test", 10, "000a046d61696c017a047465737400", NULL },               /* PowerDNS 5.1: prio column */
    { "MX", "10 mail.z.test", 0, "000a046d61696c017a047465737400", NULL },             /* prio in the content */
    { "MX", ".", 0, "000000", NULL },                                                  /* null MX "0 ." (RFC 7505) */
    { "SRV", "2 5060 sip.z.test", 1, "0001000213c403736970017a047465737400", NULL },   /* RFC 2782 */
    { "SRV", "1 2 5060 sip.z.test", 0, "0001000213c403736970017a047465737400", NULL },
    { "TXT", "\"hello world\"", 0, "0b68656c6c6f20776f726c64", NULL },
    { "TXT", "\"a;b\"", 0, "03613b62", NULL },                                         /* ';' inside quotes */
    { "TXT", "\"a\\\"b\"", 0, "03612262", NULL },                                      /* \" */
    { "TXT", "\"\\065bc\"", 0, "03416263", NULL },                                     /* \DDD */
    { "TXT", "\"ab\" \"cd\"", 0, "026162026364", NULL },
    { "TXT", "\"(x)\"", 0, "03287829", NULL },                                         /* parentheses inside quotes */
    { "TXT", "foo", 0, "03666f6f", NULL },
    /* I5: 50 character-strings (more than MAX_RDATA = 48) keep their RDATA octets */
    { "TXT", "\"1\" \"2\" \"3\" \"4\" \"5\" \"6\" \"7\" \"8\" \"9\" \"10\" \"11\" \"12\" \"13\" \"14\" \"15\" \"16\" \"17\" \"18\" \"19\" \"20\" "
             "\"21\" \"22\" \"23\" \"24\" \"25\" \"26\" \"27\" \"28\" \"29\" \"30\" \"31\" \"32\" \"33\" \"34\" \"35\" \"36\" \"37\" \"38\" \"39\" "
             "\"40\" \"41\" \"42\" \"43\" \"44\" \"45\" \"46\" \"47\" \"48\" \"49\" \"50\"", 0,
      "013101320133013401350136013701380139023130023131023132023133023134023135023136023137023138023139023230023231023232023233023234"
      "023235023236023237023238023239023330023331023332023333023334023335023336023337023338023339023430023431023432023433023434023435"
      "023436023437023438023439023530", NULL },
    { "CAA", "0 issue \"ca.test\"", 0, "0005697373756563612e74657374", NULL },         /* RFC 8659 */
    { "HINFO", "\"x86\" \"linux\"", 0, "03783836056c696e7578", NULL },
    { "SOA", "ns1.z.test hostmaster.z.test 1 7200 3600 1209600 300", 0,
      "036e7331017a0474657374000a686f73746d6173746572017a047465737400"
      "00000001" "00001c20" "00000e10" "00127500" "0000012c", NULL },
    { "TYPE65534", "\\# 3 010203", 0, "010203", NULL },                                /* RFC 3597 */
    { "type65534", "\\# 0", 0, "", NULL },
    { "NAPTR", "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.z.test", 0, NULL,
      "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.z.test." },
    { "SSHFP", "1 1 123456789abcdef67890123456789abcdef67890", 0, NULL, "1 1 123456789abcdef67890123456789abcdef67890" },
    { "TLSA", "3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 0, NULL,
      "3 1 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" },
    { "SVCB", "1 svc.z.test alpn=\"h2,h3\" port=8443", 0, NULL, "1 svc.z.test. alpn=\"h2,h3\" port=8443" },
    { "HTTPS", "1 . alpn=h2", 0, NULL, "1 . alpn=h2" },
    { "DS", "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 0, NULL,
      "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" },
    { "DNSKEY", "257 3 8 AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o", 0, NULL,
      "257 3 8 AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o" },
    { "RRSIG", "A 8 3 300 20300101000000 20200101000000 12345 z.test AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o", 0, NULL,
      "A 8 3 300 20300101000000 20200101000000 12345 z.test. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o" },
    { "NSEC", "next.z.test A RRSIG NSEC", 0, NULL, "next.z.test. A RRSIG NSEC" },
    { "NSEC3", "1 0 5 AABB 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A RRSIG", 0, NULL, "1 0 5 AABB 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A RRSIG" },
    { "NSEC3PARAM", "1 0 5 AABB", 0, NULL, "1 0 5 AABB" },
    { "LOC", "52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m", 0, NULL, "52 22 23.000 N 4 53 32.000 E -2.00m 0.00m 10000m 10m" },
    { "DNAME", "target.z.test", 0, NULL, "target.z.test." },
    { "SPF", "\"v=spf1 -all\"", 0, NULL, "\"v=spf1 -all\"" },
    { "URI", "10 1 \"https://z.test/\"", 0, NULL, "10 1 \"https://z.test/\"" },
    { "CDS", "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 0, NULL,
      "12345 8 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" },
    /* content exactly as PowerDNS 5.1.4 stores it (host check with pdnsutil load-zone): the text as typed in the zone
     * file with the names it keeps absolute, uppercase hex, uncompressed IPv6, blanks that were line breaks */
    { "AAAA", "2001:DB8:0:0:0:0:0:1", 0, "20010db8000000000000000000000001", NULL },
    { "TXT", "\"a\\\"b\\\\c\\065\"", 0, "066122625c6341", NULL },
    { "SSHFP", "1 1 123456789ABCDEF67890123456789ABCDEF67890", 0, NULL, "1 1 123456789ABCDEF67890123456789ABCDEF67890" },
    { "NAPTR", "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.z.test.", 0, NULL, "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.z.test." },
    { "SVCB", "1 svc.z.test. alpn=\"h2,h3\" port=8443", 0, NULL, "1 svc.z.test. alpn=\"h2,h3\" port=8443" },
    { "RRSIG", "A 8 3 300 20300101000000 20200101000000 12345 z.test. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o", 0, NULL,
      "A 8 3 300 20300101000000 20200101000000 12345 z.test. AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o" },
    { "NSEC", "next.z.test. A RRSIG NSEC", 0, NULL, "next.z.test. A RRSIG NSEC" },
    { "ZONEMD", "2018031900 1 1  62e6cf51b02e54b9 b5f967d547ce4313 6792901f9f88e637 493daaf401c92c27 9dd10f0edb1c56f8 080211f8480ee306", 0, NULL,
      "2018031900 1 1 62e6cf51b02e54b9b5f967d547ce43136792901f9f88e637493daaf401c92c279dd10f0edb1c56f8080211f8480ee306" },
    { "ZONEMD", "2018031900 1 1 62e6cf51b02e54b9b5f967d547ce43136792901f9f88e637493daaf401c92c279dd10f0edb1c56f8080211f8480ee306", 0, NULL,
      "2018031900 1 1 62e6cf51b02e54b9b5f967d547ce43136792901f9f88e637493daaf401c92c279dd10f0edb1c56f8080211f8480ee306" },
    { "RP", "admin.z.test txt.z.test", 0, NULL, "admin.z.test. txt.z.test." },
    { "AFSDB", "1 afs.z.test", 0, NULL, "1 afs.z.test." },
    { "KX", "10 kx.z.test.", 0, NULL, "10 kx.z.test." },
    { "LP", "10 l.z.test.", 0, NULL, "10 l.z.test." },
    { "MINFO", "rm.z.test. em.z.test.", 0, NULL, "rm.z.test. em.z.test." },
    { "CSYNC", "66 3 A NS AAAA", 0, NULL, "66 3 A NS AAAA" },
    { "EUI48", "00-00-5e-00-53-2a", 0, NULL, "00-00-5e-00-53-2a" },
    { "DHCID", "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=", 0, NULL, "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=" },
    { "L32", "10 192.0.2.1", 0, NULL, "10 192.0.2.1" },
    { "L64", "10 2001:db8:1:2", 0, NULL, "10 2001:db8:1:2" },
    { "NID", "10 2001:db8:1:2", 0, NULL, "10 2001:db8:1:2" },
    { "OPENPGPKEY", "AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o", 0, NULL, "AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o" },
    { "CERT", "1 2 3 AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o", 0, NULL, "1 2 3 AwEAAcvPyrbeMXE2CxVFJhnpJAWoJJJMiqpbRVvIgN0o" },
    { "IPSECKEY", "10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==", 0, NULL,
      "10 1 2 192.0.2.38 AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==" },
    { "SMIMEA", "3 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF", 0, NULL,
      "3 1 1 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF" },
    /* types PowerDNS 5.1.4 cannot hold (pdnsutil rejects them) that the KariDNS zone parser accepts */
    { "HIP", "2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D rvs1.example.com.",
      0, NULL, "2 200100107B1A74DF365639CC39F1D578 AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D rvs1.example.com." },
    { "ISDN", "\"150862028003217\" \"004\"", 0, NULL, "\"150862028003217\" \"004\"" },
    { "PX", "10 map822.z.test. mapx400.z.test.", 0, NULL, "10 map822.z.test. mapx400.z.test." },
    { "RT", "10 rt.z.test.", 0, NULL, "10 rt.z.test." },
};

static void test_corpus(void) {
    printf("corpus: one row per RR type\n");
    for (size_t i = 0; i < sizeof(k_corpus) / sizeof(k_corpus[0]); i++) {
        const corpus_t *c = &k_corpus[i];
        const char *own = strcmp(c->type, "NSEC3") == 0 ? "h0.z.test" : "x.z.test";   /* (the owner of an NSEC3 is a base32hex label, RFC 5155 3) */
        db_record_row_t rows[1] = { R(2, own, c->type, c->content, 300, c->prio) };
        bool is_soa = strcmp(c->type, "SOA") == 0;
        pdns_zone_t *z;
        if (is_soa) {                                  /* the zone own SOA row */
            rows[0] = R(1, "z.test", "SOA", c->content, 300, 0);
            z = pdns_zone_new("z.test", NULL);
            pdns_zone_add_record(z, &rows[0]);
            pdns_zone_finish(z);
        } else {
            z = build(rows, 1, NULL, 0, NULL);
        }
        CHECK_MSG(!z->failed, "%s '%s': %s", c->type, c->content, z->error);
        if (!z->failed) {
            char want[1024], got[2048];
            if (c->hex) snprintf(want, sizeof(want), "%s", c->hex);
            else CHECK_MSG(file_rdata_hex(c->type, c->file_text, want, sizeof(want)), "%s: file parse of '%s'", c->type, c->file_text);
            size_t idx = z->arena.count - 1;
            rdata_hex(z, idx, got, sizeof(got));
            CHECK_MSG(strcmp(got, want) == 0, "%s '%s': got %s want %s", c->type, c->content, got, want);
            CHECK(z->arena.records[idx].ttl_value == 300);
            CHECK(domain_names_match_ci(z->arena.records[idx].name, is_soa ? "z.test." : strcmp(own, "h0.z.test") == 0 ? "h0.z.test." : "x.z.test."));
            CHECK(z->arena.records[idx].class_val == 1);
            rt_info_t info;
            char why[300];
            CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s: round trip: %s", c->type, why);
        }
        pdns_zone_free(z);
    }
}

/* an owner that is the apex, an uppercase owner, a wildcard, an escaped owner */
static void test_owners(void) {
    printf("owners\n");
    db_record_row_t rows[] = {
        R(2, "z.test", "NS", "ns1.z.test", 300, 0),
        R(3, "WWW.Z.TEST", "A", "192.0.2.1", 300, 0),
        R(4, "*.z.test", "A", "192.0.2.2", 300, 0),
        R(5, "a\\032b.z.test", "A", "192.0.2.3", 300, 0),
        R(6, "x.z.test.", "A", "192.0.2.4", 300, 0),              /* a trailing dot is tolerated */
    };
    pdns_zone_t *z = build(rows, 5, NULL, 0, NULL);
    CHECK_MSG(!z->failed, "%s", z->error);
    CHECK(z->arena.count == 6);
    CHECK_STR(z->arena.records[2].name, "WWW.Z.TEST.");            /* case is kept: the comparison is case-insensitive */
    CHECK_STR(z->arena.records[4].name, "a\\032b.z.test.");
    pdns_zone_free(z);

    /* escaped characters that the zone-file tokenizer gives a meaning (RFC 1035 5.1): the canonical owner holds them
     * unescaped, the line must escape them again (fuzz_pdns_content: "\;" made the line a comment, the row vanished) */
    db_record_row_t sp[] = {
        R(2, "a\\;b.z.test", "A", "192.0.2.5", 300, 0),
        R(3, "\\;x.z.test", "A", "192.0.2.6", 300, 0),
        R(4, "\\$x.z.test", "A", "192.0.2.7", 300, 0),
        R(5, "\\@.z.test", "A", "192.0.2.8", 300, 0),
        R(6, "p\\(q\\).z.test", "A", "192.0.2.9", 300, 0),
    };
    z = build(sp, 5, NULL, 0, NULL);
    CHECK_MSG(!z->failed, "%s", z->error);
    CHECK(z->arena.count == 6);
    if (z->arena.count == 6) {
        CHECK_STR(z->arena.records[1].name, "a;b.z.test.");
        CHECK_STR(z->arena.records[2].name, ";x.z.test.");
        CHECK_STR(z->arena.records[3].name, "$x.z.test.");
        CHECK_STR(z->arena.records[4].name, "@.z.test.");
        CHECK_STR(z->arena.records[5].name, "p(q).z.test.");
    }
    pdns_zone_free(z);
}

/* ------------------------------------------------------------------ 3. rejections */
/* A zone with the SOA row and `row` (id 50) must fail with `needle` in the error, naming zone and row 50. */
static void reject(const char *label, db_record_row_t row, const char *needle) {
    row.id = 50;
    pdns_zone_t *z = build(&row, 1, NULL, 0, NULL);
    CHECK_MSG(z->failed, "%s: expected a failure", label);
    if (z->failed) {
        CHECK_MSG(strstr(z->error, "zone 'z.test.'") != NULL, "%s: error lacks the zone: %s", label, z->error);
        CHECK_MSG(strstr(z->error, "records.id 50") != NULL, "%s: error lacks the row id: %s", label, z->error);
        CHECK_MSG(strstr(z->error, needle) != NULL, "%s: error lacks '%s': %s", label, needle, z->error);
        CHECK(z->error_has_row && z->error_row_id == 50);
    }
    pdns_zone_free(z);
}

static void accept_row(const char *label, db_record_row_t row) {
    row.id = 50;
    pdns_zone_t *z = build(&row, 1, NULL, 0, NULL);
    CHECK_MSG(!z->failed, "%s: %s", label, z->error);
    pdns_zone_free(z);
}

static void test_text_check(void) {
    printf("line safety (pdns_text_check)\n");
    static const struct { const char *s; size_t len; bool owner; bool safe; } t[] = {
        { "192.0.2.1", 9, false, true },
        { "\"a;b\"", 5, false, true },                     /* ';' inside quotes */
        { "a\\;b", 4, false, true },                       /* escaped ';' */
        { "\"(x)\"", 5, false, true },
        { "( 10 mail )", 11, false, true },                /* balanced group on one line */
        { "10\tmail.z.test", 14, false, true },            /* TAB is a blank */
        { "\"a\\\"b\"", 6, false, true },                  /* quote escaped inside quotes */
        { "a\\\\", 3, false, true },                       /* escaped backslash at the end: fine */
        { "a;b", 3, false, false },                        /* comment */
        { "a ; b", 5, false, false },
        { "a\nb", 3, false, false },
        { "a\rb", 3, false, false },
        { "a\0b", 3, false, false },                       /* NUL */
        { "a\vb", 3, false, false },                       /* other control characters */
        { "a\x7f", 2, false, false },
        { "$ORIGIN x.", 10, false, false },                /* directive */
        { "  $TTL 5", 8, false, false },
        { "\"abc", 4, false, false },                      /* unbalanced quote */
        { "abc\"", 4, false, false },
        { "\"abc\\\"", 6, false, false },                  /* the escaped quote does not close it */
        { "( 1 2", 5, false, false },                      /* group stays open: swallows the next row */
        { "1 2 )", 5, false, false },
        { ") (", 3, false, false },
        { "( ( 1 )", 7, false, false },                    /* nested */
        { "foo\\", 4, false, false },                      /* lone trailing backslash eats the newline */
        { "\"foo\\", 5, false, false },
        { "@", 1, false, false },                          /* origin shorthand */
        { "10 @", 4, false, false },
        { "\"@\"", 3, false, true },                       /* quoted: text */
        { "a@b", 3, false, true },
        /* owners */
        { "www.z.test", 10, true, true },
        { "a\\032b.z.test", 13, true, true },
        { "a b.z.test", 10, true, false },
        { "a\tb", 3, true, false },
        { "a\"b", 3, true, false },
        { "a(b", 3, true, false },
        { "a)b", 3, true, false },
        { "a;b", 3, true, false },
        { "$x.z.test", 9, true, false },
        { "x.z.test\\", 9, true, false },
    };
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        const char *why = pdns_text_check(t[i].s, t[i].len, t[i].owner);
        CHECK_MSG((why == NULL) == t[i].safe, "case %zu '%.20s' owner=%d: %s", i, t[i].s, t[i].owner, why ? why : "accepted");
    }
}

/* The zone serial is the reference SOA's serial with all its digits.  It was cut to 40 characters: a serial with 60 leading zeros
 * read 0 here and 1 in the SOA record, and the zone failed when it was encoded (fuzz_pdns_content, 2026-11-26).  The timers follow the
 * same decimal rule (soa_decimal()). */
static void test_soa_serial_digits(void) {
    printf("SOA serial with many leading zeros\n");
    char content[200];
    snprintf(content, sizeof(content), "ns1.z.test hostmaster.z.test %0*d 7200 3600 1209600 300", 61, 1);
    db_record_row_t soa = R(1, "z.test", "SOA", content, 3600, 0);
    db_record_row_t a = R(2, "x.z.test", "A", "192.0.2.1", 300, 0);
    pdns_zone_t *z = pdns_zone_new("z.test", NULL);
    CHECK(z != NULL);
    pdns_zone_add_record(z, &soa);
    pdns_zone_add_record(z, &a);
    CHECK_MSG(pdns_zone_finish(z) == 0, "%s", z->error);
    CHECK(z->serial == 1);
    uint32_t s = 0, r1 = 0, r2 = 0, ex = 0;
    CHECK(pdns_soa_serial(content, &s) && s == 1);
    CHECK(pdns_soa_timers(content, &r1, &r2, &ex) && r1 == 7200 && r2 == 3600 && ex == 1209600);
    CHECK(!pdns_soa_serial("a b 4294967296 1 2 3 4", NULL) && !pdns_soa_timers("a b 1 2 3x 4 5", NULL, NULL, NULL));
    rt_info_t info;
    char why[300];
    CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
    CHECK(info.serial == 1);
    pdns_zone_free(z);
}

static void test_rejections(void) {
    printf("rejection rules\n");
    /* content */
    reject("newline", R(0, "x.z.test", "TXT", "\"a\"\nw.z.test. 300 IN A 192.0.2.9", 300, 0), "line break");
    reject("carriage return", R(0, "x.z.test", "TXT", "\"a\"\rb", 300, 0), "line break");
    reject("comment", R(0, "x.z.test", "A", "192.0.2.1 ; hide", 300, 0), "';'");
    reject("directive", R(0, "x.z.test", "TXT", "$INCLUDE /etc/passwd", 300, 0), "'$'");
    reject("leading blanks then directive", R(0, "x.z.test", "TXT", "  $ORIGIN evil.", 300, 0), "'$'");
    reject("unbalanced quote", R(0, "x.z.test", "TXT", "\"abc", 300, 0), "unbalanced double quote");
    reject("open group", R(0, "x.z.test", "TXT", "\"a\" (", 300, 0), "unbalanced parenthesis");
    reject("close without open", R(0, "x.z.test", "TXT", "\"a\" )", 300, 0), "without '('");
    reject("nested group", R(0, "x.z.test", "TXT", "( ( \"a\" ) )", 300, 0), "nested");
    reject("trailing backslash", R(0, "x.z.test", "TXT", "\"a\" b\\", 300, 0), "backslash");
    reject("bare at", R(0, "x.z.test", "CNAME", "@", 300, 0), "'@'");
    reject("control char", R(0, "x.z.test", "TXT", "\"a\x01\"", 300, 0), "control");
    reject("empty content", R(0, "x.z.test", "A", "", 300, 0), "empty content");
    reject("blank content", R(0, "x.z.test", "A", "   ", 300, 0), "empty content");
    reject("NULL content", R(0, "x.z.test", "A", NULL, 300, 0), "empty content");
    /* RFC 5155 3.1.6: Hash Length 1 to 255; "0" decodes to no octet (fuzz_pdns_content: the zone failed at its encoding, not at the row) */
    reject("NSEC3 next hash of no octet", R(0, "h0.z.test", "NSEC3", "1 0 5 AABB 0 A", 300, 0), "cannot be encoded in wire format");
    reject("NSEC3 owner that is no hash", R(0, "x.z.test", "NSEC3", "1 0 5 AABB 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A", 300, 0), "NSEC3 owner name does not start with a base32hex hash");
    /* RFC 3123 5: a text APL item that is not [!]family:address/prefix fails the row at the parser (zone.apl.item), as the wire forms do */
    reject("APL prefix of 33", R(0, "x.z.test", "APL", "1:192.0.2.0/33", 300, 0), "APL item is not");
    reject("APL family 3", R(0, "x.z.test", "APL", "3:192.0.2.0/8", 300, 0), "RFC 3123");
    {
        char *big = malloc(PDNS_MAX_CONTENT + 10);
        memset(big, 'a', PDNS_MAX_CONTENT + 9);
        big[PDNS_MAX_CONTENT + 9] = '\0';
        reject("content too long", R(0, "x.z.test", "TXT", big, 300, 0), "longer than");
        free(big);
    }
    /* owner */
    reject("owner space", R(0, "x y.z.test", "A", "192.0.2.1", 300, 0), "whitespace");
    reject("owner quote", R(0, "x\"y.z.test", "A", "192.0.2.1", 300, 0), "double quote");
    reject("owner semicolon", R(0, "x;y.z.test", "A", "192.0.2.1", 300, 0), "';'");
    reject("owner paren", R(0, "x(y.z.test", "A", "192.0.2.1", 300, 0), "'('");
    reject("owner newline", R(0, "x\n.z.test", "A", "192.0.2.1", 300, 0), "line break");
    reject("owner dollar", R(0, "$origin.z.test", "A", "192.0.2.1", 300, 0), "'$'");
    reject("owner empty", R(0, "", "A", "192.0.2.1", 300, 0), "empty owner");
    reject("owner NULL", R(0, NULL, "A", "192.0.2.1", 300, 0), "empty owner");
    reject("owner trailing backslash", R(0, "x.z.test\\", "A", "192.0.2.1", 300, 0), "backslash");
    reject("owner bad escape", R(0, "x\\300.z.test", "A", "192.0.2.1", 300, 0), "not a valid domain name");
    reject("owner empty label", R(0, "x..z.test", "A", "192.0.2.1", 300, 0), "not a valid domain name");
    {
        char lab[80];
        memset(lab, 'l', 64);
        strcpy(lab + 64, ".z.test");
        reject("owner label 64", R(0, lab, "A", "192.0.2.1", 300, 0), "not a valid domain name");
    }
    /* owner outside the zone (compared in C, label boundary, case-insensitive) */
    reject("outside: other zone", R(0, "x.other.test", "A", "192.0.2.1", 300, 0), "outside the zone");
    reject("outside: suffix without label boundary", R(0, "xz.test", "A", "192.0.2.1", 300, 0), "outside the zone");
    reject("outside: parent", R(0, "test", "A", "192.0.2.1", 300, 0), "outside the zone");
    reject("outside: escaped dot is not a boundary", R(0, "a\\.z.test", "A", "192.0.2.1", 300, 0), "outside the zone");
    {
        db_record_row_t ent = R(0, "x.other.test", NULL, NULL, 0, 0);
        reject("outside: ENT row", ent, "outside the zone");
    }
    accept_row("inside: uppercase", R(0, "X.Z.TEST", "A", "192.0.2.1", 300, 0));
    accept_row("inside: apex", R(0, "Z.test", "NS", "ns1.z.test", 300, 0));
    /* type token */
    reject("type empty", R(0, "x.z.test", "", "192.0.2.1", 300, 0), "type token");
    reject("type with a space", R(0, "x.z.test", "A B", "192.0.2.1", 300, 0), "type token");
    reject("type digit first", R(0, "x.z.test", "1A", "192.0.2.1", 300, 0), "type token");
    reject("type semicolon", R(0, "x.z.test", "A;", "192.0.2.1", 300, 0), "type token");
    reject("type newline", R(0, "x.z.test", "A\n", "192.0.2.1", 300, 0), "type token");
    reject("type too long", R(0, "x.z.test", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "192.0.2.1", 300, 0), "type token");
    reject("type unknown to the parser", R(0, "x.z.test", "FOOBAR", "192.0.2.1", 300, 0), "Unknown record type");
    reject("type meta (AXFR)", R(0, "x.z.test", "AXFR", "192.0.2.1", 300, 0), "Meta-type");
    reject("type OPT", R(0, "x.z.test", "OPT", "0", 300, 0), "Meta-type");
    /* ttl */
    reject("ttl negative", R(0, "x.z.test", "A", "192.0.2.1", -1, 0), "ttl -1");
    reject("ttl 2^31", R(0, "x.z.test", "A", "192.0.2.1", 2147483648LL, 0), "ttl 2147483648");
    reject("ttl huge", R(0, "x.z.test", "A", "192.0.2.1", 9000000000000LL, 0), "outside 0..");
    accept_row("ttl 0", R(0, "x.z.test", "A", "192.0.2.1", 0, 0));
    accept_row("ttl 2^31-1", R(0, "x.z.test", "A", "192.0.2.1", 2147483647, 0));
    /* prio */
    reject("MX two fields and prio", R(0, "x.z.test", "MX", "10 mail.z.test", 300, 5), "ambiguous");
    reject("SRV four fields and prio", R(0, "x.z.test", "SRV", "1 2 5060 sip.z.test", 300, 1), "ambiguous");
    reject("MX prio too large", R(0, "x.z.test", "MX", "mail.z.test", 300, 70000), "prio 70000");
    reject("MX prio negative", R(0, "x.z.test", "MX", "mail.z.test", 300, -1), "prio -1");
    reject("SRV prio too large", R(0, "x.z.test", "SRV", "2 5060 sip.z.test", 300, 65536), "prio 65536");
    accept_row("MX two fields and prio 0", R(0, "x.z.test", "MX", "10 mail.z.test", 300, 0));
    accept_row("MX one field and prio 65535", R(0, "x.z.test", "MX", "mail.z.test", 300, 65535));
    /* the parser's own errors, mapped back to the row */
    reject("bad A", R(0, "x.z.test", "A", "999.1.1.1", 300, 0), "IPv4");
    reject("bad AAAA", R(0, "x.z.test", "AAAA", "nonsense", 300, 0), "IPv6");
    reject("generic length mismatch", R(0, "x.z.test", "TYPE65534", "\\# 5 0102", 300, 0), "length");
    /* RFC 3597 5 (D15-2): the zone parser itself refuses generic RDATA that is not valid for a known type; the
     * reader's own wire check (wire_check_all) stays behind it as defence in depth */
    reject("generic empty PTR", R(0, "x.z.test", "PTR", "\\# 0", 300, 0), "RDATA");
    reject("generic NS with garbage", R(0, "x.z.test", "NS", "\\# 3 010203", 300, 0), "RDATA");
    reject("generic empty MX", R(0, "x.z.test", "MX", "\\# 1 00", 300, 0), "RDATA");
    accept_row("generic A is fine", R(0, "x.z.test", "A", "\\# 4 c0000201", 300, 0));
    accept_row("generic NS with a name", R(0, "x.z.test", "NS", "\\# 4 026e7300", 300, 0));
    reject("generic odd digits", R(0, "x.z.test", "TYPE65534", "\\# 1 012", 300, 0), "odd");
    /* I5: more character-strings than MAX_RDATA is not a "too many fields" error (RFC 1035 §3.3.14); the corpus checks the RDATA */
    accept_row("a TXT with 50 strings is fine", R(0, "x.z.test", "TXT",
        "\"1\" \"2\" \"3\" \"4\" \"5\" \"6\" \"7\" \"8\" \"9\" \"10\" \"11\" \"12\" \"13\" \"14\" \"15\" \"16\" \"17\" \"18\" \"19\" \"20\" "
        "\"21\" \"22\" \"23\" \"24\" \"25\" \"26\" \"27\" \"28\" \"29\" \"30\" \"31\" \"32\" \"33\" \"34\" \"35\" \"36\" \"37\" \"38\" \"39\" "
        "\"40\" \"41\" \"42\" \"43\" \"44\" \"45\" \"46\" \"47\" \"48\" \"49\" \"50\"", 300, 0));
}

/* prio rules that are accepted */
static void test_prio_rules(void) {
    printf("prio rules\n");
    db_record_row_t rows[] = {
        R(2, "m.z.test", "MX", "mail.z.test", 300, 10),                 /* prepend */
        R(3, "m2.z.test", "MX", "20 mail.z.test", 300, 0),              /* as is */
        R(4, "s.z.test", "SRV", "2 5060 sip.z.test", 300, 1),           /* prepend */
        R(5, "a.z.test", "A", "192.0.2.1", 300, 7),                     /* ignored, warning */
        R(6, "a2.z.test", "A", "192.0.2.2", 300, 8),                    /* ignored, same warning */
        R(7, "n.z.test", "MX", "mail.z.test", 300, 0),
    };
    rows[5].prio_null = true;
    pdns_zone_t *z = build(rows, 6, NULL, 0, NULL);
    CHECK_MSG(!z->failed, "%s", z->error);
    CHECK(z->arena.count == 7);
    CHECK(z->arena.records[1].cache.mx.pref == 10);
    CHECK(z->arena.records[2].cache.mx.pref == 20);
    CHECK(z->arena.records[3].cache.srv.priority == 1 && z->arena.records[3].cache.srv.weight == 2);
    CHECK(z->arena.records[6].cache.mx.pref == 0);
    CHECK(z->n_warnings == 1);                       /* aggregated */
    if (z->n_warnings) {
        CHECK_HAS(z->warnings[0], "records.id 5");
        CHECK_HAS(z->warnings[0], "2 record(s)");
    }
    pdns_zone_free(z);
}

static void test_ttl_rules(void) {
    printf("ttl rules\n");
    db_record_row_t rows[] = { R(2, "a.z.test", "A", "192.0.2.1", 0, 0), R(3, "b.z.test", "A", "192.0.2.2", 0, 0),
                               R(4, "c.z.test", "A", "192.0.2.3", 77, 0) };
    rows[0].ttl_null = rows[1].ttl_null = true;
    pdns_opts_t o = { 1800, 0, 0, 0 };
    pdns_zone_t *z = build(rows, 3, NULL, 0, &o);
    CHECK_MSG(!z->failed, "%s", z->error);
    CHECK(z->arena.records[1].ttl_value == 1800 && z->arena.records[2].ttl_value == 1800 && z->arena.records[3].ttl_value == 77);
    CHECK(z->n_warnings == 1);                        /* once per zone, not per row */
    if (z->n_warnings) CHECK_HAS(z->warnings[0], "2 record(s) have a NULL ttl");
    pdns_zone_free(z);
    z = build(rows, 3, NULL, 0, NULL);                /* default-ttl 3600 */
    CHECK(z->arena.records[1].ttl_value == 3600);
    pdns_zone_free(z);
}

/* B9a: ALIAS and LUA rows are read (TYPE65401 / TYPE65402, PowerDNS's own transfer form); their zone rules are checked */
static void test_b9a_alias_lua(void) {
    printf("ALIAS and LUA rows (B9a)\n");
    {
        db_record_row_t rows[] = {
            R(10, "a.z.test", "ALIAS", "target.example.net.", 120, 0),
            R(11, "l.z.test", "LUA", "A \";return {'192.0.2.1'}\"", 120, 0),
            R(12, "l.z.test", "TXT", "\"x\"", 120, 0),
            R(13, "rel.z.test", "ALIAS", "Rel", 120, 0),                     /* a name without a trailing dot is relative to the root in PowerDNS content: here too */
        };
        pdns_zone_t *z = build(rows, 4, NULL, 0, NULL);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK(z->arena.count == 5);
        if (z->arena.count == 5) {
            char hex[256];
            CHECK(z->arena.records[1].type_code == 65401 && z->arena.records[1].class_val == 1);
            rdata_hex(z, 1, hex, sizeof(hex));
            CHECK_STR(hex, "06746172676574076578616d706c65036e657400");
            CHECK(z->arena.records[2].type_code == 65402);
            rdata_hex(z, 2, hex, sizeof(hex));
            CHECK_STR(hex, "0001153b72657475726e207b273139322e302e322e31277d");
            rdata_hex(z, 4, hex, sizeof(hex));
            CHECK_STR(hex, "0352656c00");
        }
        rt_info_t info;
        char why[300];
        CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);     /* KDB1 encoding -> Backend decoder -> the same RRs */
        pdns_zone_free(z);
    }
    {   /* the zone rules */
        db_record_row_t both[] = { R(10, "a.z.test", "ALIAS", "t.example.net.", 120, 0), R(11, "A.z.test", "AAAA", "2001:db8::1", 120, 0) };
        pdns_zone_t *z = build(both, 2, NULL, 0, NULL);
        CHECK(z->failed);
        CHECK_HAS(z->error, "an A or AAAA record");
        pdns_zone_free(z);
        db_record_row_t sig[] = { R(10, "a.z.test", "ALIAS", "t.example.net.", 120, 0),
                                  R(11, "z.test", "DNSKEY", "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==", 120, 0) };
        z = build(sig, 2, NULL, 0, NULL);
        CHECK(z->failed);
        CHECK_HAS(z->error, "DNSSEC");
        pdns_zone_free(z);
        db_meta_row_t pre[] = { M("PRESIGNED", "1") };
        db_record_row_t one[] = { R(10, "a.z.test", "ALIAS", "t.example.net.", 120, 0) };
        z = build(one, 1, pre, 1, NULL);                                   /* a presigned zone carries NSEC3PARAM / signatures, or fails for another reason: never loads with an ALIAS */
        CHECK(z->failed);
        pdns_zone_free(z);
        db_record_row_t txt[] = { R(10, "a.z.test", "ALIAS", "t.example.net.", 120, 0), R(11, "a.z.test", "TXT", "\"x\"", 120, 0) };
        z = build(txt, 2, NULL, 0, NULL);
        CHECK_MSG(!z->failed, "%s", z->error);
        pdns_zone_free(z);
        db_record_row_t badalias[] = { R(10, "a.z.test", "ALIAS", "two names.example.", 120, 0) };
        z = build(badalias, 1, NULL, 0, NULL);
        CHECK(z->failed);
        pdns_zone_free(z);
    }
    {   /* ENABLE-LUA-RECORDS=1: LUA is not run here, so the zone is refused; 0 or no row is fine */
        db_meta_row_t on[] = { M("ENABLE-LUA-RECORDS", "1") };
        pdns_zone_t *z = build(NULL, 0, on, 1, NULL);
        CHECK(z->failed);
        CHECK_HAS(z->error, "ENABLE-LUA-RECORDS");
        pdns_zone_free(z);
        db_meta_row_t off[] = { M("ENABLE-LUA-RECORDS", "0") };
        z = build(NULL, 0, off, 1, NULL);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK(z->n_warnings == 0);
        pdns_zone_free(z);
    }
}

static void test_disabled_and_ent(void) {
    printf("disabled rows and empty non-terminals\n");
    db_record_row_t rows[] = {
        R(2, "bad name", "TXT", "\"unterminated", 300, 0),       /* disabled: nothing about it is checked */
        R(3, "a.b.z.test", "A", "192.0.2.1", 300, 0),
        R(4, "b.z.test", NULL, NULL, 0, 0),                      /* ENT */
        R(5, "ent2.z.test", NULL, "", 0, 0),
        R(6, "off.z.test", NULL, NULL, 0, 0),                    /* disabled ENT */
        R(7, "x.z.test", "ALIAS", "t.z.test", 300, 0),           /* disabled ALIAS: skipped */
    };
    rows[0].disabled = true;
    rows[2].ordername = "ABCDEF";
    rows[4].disabled = true;
    rows[5].disabled = true;
    pdns_zone_t *z = build(rows, 6, NULL, 0, NULL);
    CHECK_MSG(!z->failed, "%s", z->error);
    CHECK(z->arena.count == 2);                                   /* SOA + A */
    CHECK(z->n_ents == 2);
    if (z->n_ents == 2) {
        CHECK_STR(z->ents[0].name, "b.z.test.");
        CHECK_STR(z->ents[0].ordername, "ABCDEF");
        CHECK(z->ents[0].row_id == 4);
        CHECK_STR(z->ents[1].name, "ent2.z.test.");
        CHECK(z->ents[1].ordername == NULL);
    }
    pdns_zone_free(z);
    {   /* L2: the ordername of an ENT is held to the length of the column like that of the other rows (255; longer = the marker) */
        static char big[100000];
        memset(big, 'A', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        db_record_row_t er[] = { R(4, "b.z.test", NULL, NULL, 0, 0), R(5, "c.z.test", NULL, NULL, 0, 0), R(6, "d.z.test", NULL, NULL, 0, 0) };
        er[0].ordername = big;
        er[1].ordername = "ABCDEF";
        char ok255[256];
        memset(ok255, 'B', 255);
        ok255[255] = '\0';
        er[2].ordername = ok255;
        z = build(er, 3, NULL, 0, NULL);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK(z->n_ents == 3);
        if (z->n_ents == 3) {
            CHECK_MSG(z->ents[0].ordername && strlen(z->ents[0].ordername) <= 255, "an ENT ordername of 99,999 octets is not kept whole");
            CHECK_STR(z->ents[1].ordername, "ABCDEF");
            CHECK_MSG(z->ents[2].ordername && strlen(z->ents[2].ordername) == 255, "255 octets are kept");
        }
        pdns_zone_free(z);
    }
}

static void test_zone_level(void) {
    printf("zone level rules\n");
    pdns_zone_t *z;
    /* no SOA */
    z = pdns_zone_new("z.test", NULL);
    db_record_row_t ns = R(2, "z.test", "NS", "ns1.z.test", 300, 0);
    pdns_zone_add_record(z, &ns);
    CHECK(pdns_zone_finish(z) != 0);
    CHECK_HAS(z->error, "no enabled SOA");
    CHECK_HAS(z->error, "zone 'z.test.'");
    CHECK(!z->error_has_row);
    pdns_zone_free(z);
    /* disabled SOA = no SOA */
    z = pdns_zone_new("z.test", NULL);
    db_record_row_t soa = SOA();
    soa.disabled = true;
    pdns_zone_add_record(z, &soa);
    CHECK(pdns_zone_finish(z) != 0);
    pdns_zone_free(z);
    /* B8t-1: several SOAs (a tinydns zone has one per location) must have one serial (RFC 2181 s6.1) */
    db_record_row_t two[] = { R(9, "z.test", "SOA", "ns1.z.test hostmaster.z.test 2 7200 3600 1209600 300", 3600, 0) };
    z = build(two, 1, NULL, 0, NULL);
    CHECK(z->failed);
    CHECK_HAS(z->error, "records.id 1");
    CHECK_HAS(z->error, "different serials");
    pdns_zone_free(z);
    /* ... with one serial the reader accepts them: the reference SOA (not restricted, else the first row) gives the serial.
     * B8t-2: the KDB1 stream is the version 3 encoding: frame SOA, SOA_SET, both SOAs as wrapped body RRs, frame SOA */
    db_record_row_t two_ok[] = { R(9, "z.test", "SOA", "ns2.z.test hostmaster.z.test 2024010101 7200 3600 1209600 300", 3600, 0) };
    z = build(two_ok, 1, NULL, 0, NULL);
    CHECK_MSG(!z->failed, "%s", z->error);
    CHECK(z->n_soa == 2 && z->serial == 2024010101u && z->arena.records[z->soa_index].type_code == 6);
    {   /* two SOAs that every client sees: the reader takes them (one serial), the image is refused where it is built (the Backend refuses it as well: zone_image_validate_ex()) */
        rt_info_t info;
        char why[300];
        CHECK(!pdns_roundtrip(z, &info, why, sizeof(why)) && strstr(why, "same clients"));
    }
    pdns_zone_free(z);
    /* SOA not at the apex */
    reject("SOA below the apex", R(0, "sub.z.test", "SOA", "ns1.z.test hostmaster.z.test 2 7200 3600 1209600 300", 3600, 0), "not at the zone apex");
    /* SOA serials */
    static const struct { const char *content; bool ok; } ser[] = {
        { "ns1.z.test h.z.test 0 7200 3600 1209600 300", true },
        { "ns1.z.test h.z.test 4294967295 7200 3600 1209600 300", true },
        { "ns1.z.test h.z.test 4294967296 7200 3600 1209600 300", false },
        { "ns1.z.test h.z.test -1 7200 3600 1209600 300", false },
        { "ns1.z.test h.z.test +1 7200 3600 1209600 300", false },
        { "ns1.z.test h.z.test 1a 7200 3600 1209600 300", false },
        { "ns1.z.test h.z.test 0x10 7200 3600 1209600 300", false },
        { "ns1.z.test h.z.test", false },
    };
    for (size_t i = 0; i < sizeof(ser) / sizeof(ser[0]); i++) {
        uint32_t s = 77;
        bool r = pdns_soa_serial(ser[i].content, &s);
        CHECK_MSG(r == ser[i].ok, "serial case %zu", i);
    }
    {
        uint32_t s = 0;
        CHECK(pdns_soa_serial("  ns1.z.test\th.z.test   42  1 2 3 4 ", &s) && s == 42);
        CHECK(pdns_soa_serial("a b 4294967295", &s) && s == 4294967295u);
        CHECK(!pdns_soa_serial(NULL, &s) && !pdns_soa_serial("", &s));
    }
    {   /* D1a: refresh, retry and expire, with the rules of the serial (strict decimal, 32 bits, blanks around) */
        uint32_t r = 0, t = 0, e = 0;
        CHECK(pdns_soa_timers("ns1.z.test hostmaster.z.test 2024 3600 600 86400 300", &r, &t, &e) && r == 3600 && t == 600 && e == 86400);
        CHECK(pdns_soa_timers("  a\tb  1  7200\t3600  1209600  ", &r, &t, &e) && r == 7200 && t == 3600 && e == 1209600);
        CHECK(pdns_soa_timers("a b 1 4294967295 0 4294967295", &r, &t, &e) && r == 4294967295u && t == 0 && e == 4294967295u);
        CHECK(pdns_soa_timers("a b 1 2 3 4", NULL, NULL, NULL));                                       /* (only the check) */
        CHECK(!pdns_soa_timers(NULL, &r, &t, &e) && !pdns_soa_timers("", &r, &t, &e));
        CHECK(!pdns_soa_timers("a b 1 2 3", &r, &t, &e));                                              /* the expire is missing */
        CHECK(!pdns_soa_timers("a b 1 2 x 4", &r, &t, &e) && !pdns_soa_timers("a b 1 -2 3 4", &r, &t, &e));
        CHECK(!pdns_soa_timers("a b 1 4294967296 3 4", &r, &t, &e));                                   /* above 32 bits */
    }
    {   /* D1a step 6: the names and the minimum of an SOA content (RFC 1035 3.3.13), canonical absolute */
        char mn[DNS_NAME_TEXT_SIZE], rn[DNS_NAME_TEXT_SIZE], nm[DNS_NAME_TEXT_SIZE];
        uint32_t mi = 0;
        CHECK(pdns_soa_apex("ns1.z.test hostmaster.z.test 2024 3600 600 86400 300", mn, rn, &mi) && strcmp(mn, "ns1.z.test.") == 0 && strcmp(rn, "hostmaster.z.test.") == 0 && mi == 300);
        CHECK(pdns_soa_apex("  NS1.Z.TEST.\thost\\.master.z.test.  1 2 3 4  4294967295 ", mn, rn, &mi) && strcmp(mn, "NS1.Z.TEST.") == 0 && strcmp(rn, "host\\.master.z.test.") == 0 && mi == 4294967295u);   /* (the case is the zone data's, RFC 4343) */
        CHECK(pdns_soa_apex("a b 1 2 3 4 5", mn, rn, NULL));
        CHECK(!pdns_soa_apex(NULL, mn, rn, &mi) && !pdns_soa_apex("", mn, rn, &mi) && !pdns_soa_apex("a b 1 2 3 4", mn, rn, &mi));       /* the minimum is missing */
        CHECK(!pdns_soa_apex("a b 1 2 3 4 x", mn, rn, &mi) && !pdns_soa_apex("a b 1 2 3 4 4294967296", mn, rn, &mi) && !pdns_soa_apex("a..b c 1 2 3 4 5", mn, rn, &mi));
        CHECK(pdns_apex_name("ns1.z.test", nm) && strcmp(nm, "ns1.z.test.") == 0 && pdns_apex_name("NS2.Z.test.", nm) && strcmp(nm, "NS2.Z.test.") == 0);
        CHECK(!pdns_apex_name(NULL, nm) && !pdns_apex_name("", nm) && !pdns_apex_name(".", nm) && !pdns_apex_name("a..b", nm));
    }
    {   /* the zone's only SOA has a serial the DB column could not hold in a 32-bit field */
        z = pdns_zone_new("z.test", NULL);
        db_record_row_t bad = R(50, "z.test", "SOA", "ns1.z.test hostmaster.z.test 4294967296 1 2 3 4", 3600, 0);
        CHECK(pdns_zone_add_record(z, &bad) != 0);
        CHECK_HAS(z->error, "records.id 50");
        CHECK_HAS(z->error, "serial");
        pdns_zone_free(z);
    }
    /* serial from the SOA row */
    {
        db_record_row_t rows[1] = { R(2, "z.test", "NS", "ns1.z.test", 300, 0) };
        z = build(rows, 1, NULL, 0, NULL);
        CHECK(!z->failed && z->serial == 2024010101u);
        pdns_zone_free(z);
    }
    /* limits */
    {
        pdns_opts_t o = { 0, 4, 0, 0 };            /* SOA + 3 rows = 4 RRs: inside; the 5th row is the one that is refused */
        db_record_row_t rows[] = { R(2, "a.z.test", "A", "192.0.2.1", 300, 0), R(3, "b.z.test", "A", "192.0.2.2", 300, 0),
                                   R(4, "c.z.test", "A", "192.0.2.3", 300, 0), R(5, "d.z.test", "A", "192.0.2.4", 300, 0) };
        z = build(rows, 3, NULL, 0, &o);
        CHECK_MSG(!z->failed, "%s", z->error);
        pdns_zone_free(z);
        z = build(rows, 4, NULL, 0, &o);
        CHECK(z->failed);
        CHECK_HAS(z->error, "records.id 5");
        CHECK_HAS(z->error, "max-zone-records");
        pdns_zone_free(z);
        pdns_opts_t o2 = { 0, 0, 200, 0 };
        z = build(rows, 3, NULL, 0, &o2);
        CHECK(z->failed);
        CHECK_HAS(z->error, "size limit");
        pdns_zone_free(z);
    }
    /* a record under a DNAME (RFC 6672): zone check, no single row */
    {
        db_record_row_t rows[] = { R(2, "d.z.test", "DNAME", "other.test", 300, 0), R(3, "www.d.z.test", "A", "192.0.2.1", 300, 0) };
        z = build(rows, 2, NULL, 0, NULL);
        CHECK(z->failed);
        CHECK_HAS(z->error, "DNAME");
        pdns_zone_free(z);
    }
    /* unusable zone names: a failed zone object, one error path */
    static const char *const bad[] = { "", ".", "a b", "a..b", "a\\", NULL };
    for (size_t i = 0; bad[i]; i++) {
        z = pdns_zone_new(bad[i], NULL);
        CHECK_MSG(z && z->failed, "zone name '%s'", bad[i]);
        if (z) {
            db_record_row_t soa2 = SOA();
            CHECK(pdns_zone_add_record(z, &soa2) != 0);
            CHECK(pdns_zone_finish(z) != 0);
        }
        pdns_zone_free(z);
    }
    z = pdns_zone_new("Z.Test.", NULL);               /* trailing dot and case are accepted */
    CHECK(z && !z->failed);
    CHECK_STR(z->name, "Z.Test.");
    pdns_zone_free(z);
    /* the first failing row wins and later rows do not change the message */
    {
        db_record_row_t rows[] = { R(5, "x.z.test", "A", "bad", 300, 0), R(6, "y.z.test", "A", "alsobad", 300, 0) };
        z = build(rows, 2, NULL, 0, NULL);
        CHECK(z->failed);
        CHECK(z->error_row_id == 5);
        pdns_zone_free(z);
    }
}

/* One failing row never lets text of another row change meaning: the number of lines of the generated zone text
 * is the number of rows, and an accepted tricky row leaves its neighbours intact. */
static void test_isolation(void) {
    printf("rows are isolated\n");
    db_record_row_t rows[] = {
        R(2, "a.z.test", "TXT", "\"x\" \\\\", 300, 0),           /* ends with an escaped backslash: fine */
        R(3, "b.z.test", "A", "192.0.2.1", 300, 0),
        R(4, "c.z.test", "TXT", "\"semi;colon\" \"par(en)\"", 300, 0),
        R(5, "d.z.test", "A", "192.0.2.2", 300, 0),
        R(6, "e.z.test", "TXT", "( \"grouped\" )", 300, 0),
        R(7, "f.z.test", "A", "192.0.2.3", 300, 0),
        R(8, "g.z.test", "TXT", "\"a\\\" b\" ", 300, 0),          /* escaped quote, trailing blank */
        R(9, "h.z.test", "A", "192.0.2.4", 300, 0),
    };
    pdns_zone_t *z = build(rows, 8, NULL, 0, NULL);
    CHECK_MSG(!z->failed, "%s", z->error);
    if (!z->failed) {
        CHECK(z->arena.count == 9);
        CHECK(z->n_rows == 9);
        for (size_t i = 0; i < 8; i++) {
            const char *want = rows[i].name;
            CHECK_MSG(domain_names_match_ci(z->arena.records[i + 1].name, want), "row %zu is '%s'", i, z->arena.records[i + 1].name);
        }
    }
    pdns_zone_free(z);
}

/* ------------------------------------------------------------------ 4. metadata -> settings */
static void expect_settings(const char *label, const db_meta_row_t *meta, size_t nm, const char *want, size_t want_warnings) {
    pdns_zone_t *z = build(NULL, 0, meta, nm, NULL);
    CHECK_MSG(!z->failed, "%s: %s", label, z->error);
    if (!z->failed) {
        CHECK_MSG(strcmp(z->settings, want) == 0, "%s: settings '%s', want '%s'", label, z->settings, want);
        CHECK_MSG(z->n_warnings == want_warnings, "%s: %zu warnings (want %zu), first: %s", label, z->n_warnings, want_warnings,
                  z->n_warnings ? z->warnings[0] : "-");
    }
    pdns_zone_free(z);
}

/* RFC 2181 section 5: rows that say the same RR (another TTL, spelling or letter case of a name) are one RR of the image; so is a second row of the same SOA, in a presigned zone too */
static void test_repeated_rows(void) {
    printf("rows that repeat an RR\n");
    static const char *const soa2[] = { "ns1.z.test hostmaster.z.test 2024010101 7200 3600 1209600 300", "NS1.z.test hostmaster.z.test 2024010101 7200 3600 1209600 300",
                                        "ns2.z.test hostmaster.z.test 2024010101 7200 3600 1209600 300" };
    for (int presigned = 0; presigned < 2; presigned++)
        for (size_t k = 0; k < sizeof(soa2) / sizeof(soa2[0]); k++) {
            db_meta_row_t m[] = { M("PRESIGNED", "1") };
            db_record_row_t rows[] = { R(10, "z.test", "SOA", soa2[k], 300, 0), R(11, "x.z.test", "A", "192.0.2.5", 300, 0), R(12, "x.z.test", "A", "192.0.2.5", 100, 0),
                                       R(13, "x.z.test", "A", "192.0.2.6", 300, 0), R(14, "m.z.test", "MX", "Mail.z.test", 300, 10), R(15, "m.z.test", "MX", "mail.z.test", 300, 10) };
            pdns_zone_t *z = build(rows, 6, m, presigned ? 1 : 0, NULL);
            if (presigned && k == 2) {
                CHECK(z->failed);
                CHECK_HAS(z->error, "several or restricted");
                pdns_zone_free(z);
                continue;
            }
            CHECK_MSG(!z->failed, "%s", z->error);
            char err[300] = "";
            zone_image_t *img = z->failed ? NULL : pdns_zone_build_image(z, err, sizeof(err));
            if (k == 2) {                       /* another SOA is not the same RR: the zone is refused, as before */
                CHECK(!img);
                CHECK_HAS(err, "two SOA records for the same clients");
                pdns_zone_free(z);
                continue;
            }
            CHECK_MSG(img != NULL, "%s", err);
            if (img) {
                CHECK_MSG(img->n_rrs == 4u + (uint32_t)z->n_synth, "%u RRs", img->n_rrs);
                const uint32_t x = zone_image_find_name(img, "x.z.test.");
                uint32_t n = 0;
                for (uint32_t rr = zone_image_rrset_next(img, x, 1, 0); rr != ZONE_IMAGE_NONE; rr = zone_image_rrset_next(img, x, 1, rr + 1)) { n++; CHECK(zone_image_rr_ttl(img, rr) == 100); }
                CHECK(n == 2);
            }
            zone_image_free(img);
            pdns_zone_free(z);
        }
}

static void test_metadata(void) {
    printf("domainmetadata -> settings text\n");
    expect_settings("no metadata", NULL, 0, "", 0);
    {
        db_meta_row_t m[] = { M("PRESIGNED", "1"), M("API-RECTIFY", "1"), M("SOA-EDIT-API", "DEFAULT"), M("SOA-EDIT-DNSUPDATE", "DEFAULT"), M("FOO", "x") };
        pdns_zone_t *z = build(NULL, 0, m, 5, NULL);
        CHECK(!z->failed && (z->flags & PDNS_F_PRESIGNED) && !(z->flags & PDNS_F_TINYDNS));
        CHECK_STR(z->settings, "");
        CHECK(z->n_warnings == 0);            /* API-RECTIFY, SOA-EDIT-API, SOA-EDIT-DNSUPDATE and FOO do not change answers */
        pdns_zone_free(z);
    }
    {
        db_meta_row_t m[] = { M("PRESIGNED", "0") };
        pdns_zone_t *z = build(NULL, 0, m, 1, NULL);
        CHECK(!z->failed && !(z->flags & PDNS_F_PRESIGNED));
        pdns_zone_free(z);
        db_meta_row_t m2[] = { M("PRESIGNED", "yes") };
        z = build(NULL, 0, m2, 1, NULL);
        CHECK(!z->failed && !(z->flags & PDNS_F_PRESIGNED) && z->n_warnings == 1);
        pdns_zone_free(z);
    }
    {
        db_meta_row_t m[] = { M("X-KARIDNS-FORMAT", "tinydns"), M("X-KARIDNS-PROFILE", "web-default"), M("NSEC3PARAM", "1 0 5 AABB") };
        pdns_zone_t *z = build(NULL, 0, m, 3, NULL);
        CHECK(!z->failed && (z->flags & PDNS_F_TINYDNS));
        CHECK_STR(z->profile, "web-default");
        CHECK_STR(z->nsec3param, "1 0 5 AABB");
        pdns_zone_free(z);
    }
    {   /* profile names are restricted: no way to smuggle syntax through the profile TLV */
        db_meta_row_t m[] = { M("X-KARIDNS-PROFILE", "bad name\"; x") };
        pdns_zone_t *z = build(NULL, 0, m, 1, NULL);
        CHECK(!z->failed && z->profile[0] == '\0' && z->n_warnings == 1);
        pdns_zone_free(z);
    }
    {
        db_meta_row_t m[] = { M("ALLOW-AXFR-FROM", "192.0.2.1"), M("ALLOW-AXFR-FROM", "2001:db8::/32"), M("ALLOW-AXFR-FROM", "192.0.2.1") };
        expect_settings("allow-transfer addresses", m, 3, "allow-transfer { 192.0.2.1; 2001:db8::/32; };", 0);
    }
    {
        db_meta_row_t m[] = { M("TSIG-ALLOW-AXFR", "xfr-key"), M("TSIG-ALLOW-AXFR", "k2.example") };
        expect_settings("allow-transfer keys", m, 2, "allow-transfer { key \"xfr-key\"; key \"k2.example\"; };", 0);
    }
    {
        db_meta_row_t m[] = { M("TSIG-ALLOW-AXFR", "xfr"), M("ALLOW-AXFR-FROM", "192.0.2.0/24") };
        /* D14 (B7a): PowerDNS accepts an address or a key; the text says so (karidns.conf alone would need both) */
        expect_settings("allow-transfer both", m, 2, "allow-transfer { 192.0.2.0/24; key \"xfr\"; }; transfer-acl-match any;", 0);
    }
    {   /* AUTO-NS and garbage cannot be expressed; the list must not become wider than the metadata: none */
        db_meta_row_t m[] = { M("ALLOW-AXFR-FROM", "AUTO-NS"), M("ALLOW-AXFR-FROM", "192.0.2.4; any") };
        expect_settings("allow-transfer unsupported", m, 2, "allow-transfer { none; };", 2);
    }
    {
        db_meta_row_t m[] = { M("ALSO-NOTIFY", "192.0.2.53"), M("ALSO-NOTIFY", "192.0.2.54:5300"), M("ALSO-NOTIFY", "2001:db8::53"),
                              M("ALSO-NOTIFY", "[2001:db8::54]:5301"), M("ALSO-NOTIFY", "bogus"), M("ALSO-NOTIFY", "192.0.2.1:99999") };
        expect_settings("also-notify", m, 6,
                        "also-notify { 192.0.2.53; 192.0.2.54 port 5300; 2001:db8::53; 2001:db8::54 port 5301; };", 2);
    }
    {
        db_meta_row_t m[] = { M("ALLOW-DNSUPDATE-FROM", "192.0.2.0/24") };
        expect_settings("allow-update addresses", m, 1, "allow-update { 192.0.2.0/24; };", 0);
        db_meta_row_t m2[] = { M("TSIG-ALLOW-DNSUPDATE", "upd") };
        expect_settings("allow-update keys", m2, 1, "allow-update { key \"upd\"; };", 0);
        /* PowerDNS requires address AND key (D14, B7a): update-acl-match all, no warning, not closed */
        db_meta_row_t m3[] = { M("TSIG-ALLOW-DNSUPDATE", "upd"), M("ALLOW-DNSUPDATE-FROM", "192.0.2.0/24") };
        expect_settings("allow-update both", m3, 2, "allow-update { 192.0.2.0/24; key \"upd\"; }; update-acl-match all;", 0);
        /* review pdns_reader [1]: a kind whose rows are all unusable allows nobody; the other kind alone would allow
         * more than was written (any address with the key / any key from the address) */
        db_meta_row_t m4[] = { M("TSIG-ALLOW-DNSUPDATE", "upd"), M("ALLOW-DNSUPDATE-FROM", "AUTO-NS") };
        expect_settings("allow-update keys, addresses all invalid", m4, 2, "allow-update { none; };", 2);
        db_meta_row_t m5[] = { M("TSIG-ALLOW-DNSUPDATE", "bad key;"), M("ALLOW-DNSUPDATE-FROM", "192.0.2.0/24") };
        expect_settings("allow-update addresses, keys all invalid", m5, 2, "allow-update { none; };", 2);
        /* one invalid row beside a valid one of the same kind: the valid one stays */
        db_meta_row_t m6[] = { M("TSIG-ALLOW-DNSUPDATE", "upd"), M("ALLOW-DNSUPDATE-FROM", "AUTO-NS"),
                               M("ALLOW-DNSUPDATE-FROM", "192.0.2.0/24") };
        expect_settings("allow-update one invalid address", m6, 3,
                        "allow-update { 192.0.2.0/24; key \"upd\"; }; update-acl-match all;", 1);
    }
    {
        db_meta_row_t m[] = { M("AXFR-MASTER-TSIG", "master-key"), M("AXFR-MASTER-TSIG", "other") };
        expect_settings("tsig-key", m, 2, "tsig-key \"master-key\";", 1);
    }
    {
        db_meta_row_t m[] = { M("X-KARIDNS-IXFR-HISTORY", "8"), M("X-KARIDNS-NOTIFY-RETRIES", "3"), M("X-KARIDNS-ADDITIONAL-FROM-AUTH", "in-domain"),
                              M("X-KARIDNS-ZONE-UDP-BUFSIZE", "1232"), M("X-KARIDNS-NOTIFY-RETRY-BACKOFF", "exponential"),
                              M("X-KARIDNS-DISABLE-AUTO-TC-FLAG", "yes"), M("X-KARIDNS-ZONE-TCP-WINDOW", "64k"),
                              M("X-KARIDNS-NOTIFY-TCP-TIMEOUT", "25") };
        expect_settings("options", m, 8,
                        "notify-retries 3; notify-retry-backoff exponential; notify-tcp-timeout 25; ixfr-history 8; additional-from-auth in-domain; "
                        "disable-auto-tc-flag yes; zone-udp-bufsize 1232; zone-tcp-window 64k;", 0);
    }
    {   /* D1a step 5: what the memory limit may do with the zone */
        db_meta_row_t m1[] = { M("X-KARIDNS-CACHE", "pin") };
        expect_settings("cache pin", m1, 1, "cache pin;", 0);
        db_meta_row_t m2[] = { M("X-KARIDNS-CACHE", "No-Cache") };
        expect_settings("cache no-cache", m2, 1, "cache No-Cache;", 0);
        db_meta_row_t m3[] = { M("X-KARIDNS-CACHE", "forever") };
        expect_settings("cache invalid", m3, 1, "", 1);
    }
    {   /* invalid option values and unknown options are dropped with a warning, never passed on */
        db_meta_row_t m[] = { M("X-KARIDNS-IXFR-HISTORY", "999"), M("X-KARIDNS-IXFR-HISTORY", "4"), M("X-KARIDNS-NOTIFY-RETRIES", "3; allow-update { any; }"),
                              M("X-KARIDNS-FILE", "/etc/passwd"), M("X-KARIDNS-ZONE-UDP-BUFSIZE", "511"), M("X-KARIDNS-ZONE-TCP-MSS", "65496"),
                              M("X-KARIDNS-ADDITIONAL-FROM-AUTH", "maybe"),
                              M("X-KARIDNS-NOTIFY-TCP-TIMEOUT", "0"), M("X-KARIDNS-NOTIFY-TCP-TIMEOUT", "301") };
        expect_settings("bad options", m, 9, "", 9);
    }
    {   /* a key name cannot carry quotes or semicolons */
        db_meta_row_t m[] = { M("TSIG-ALLOW-AXFR", "k\"; allow-transfer { any; }; x \""), M("AXFR-MASTER-TSIG", "a b") };
        expect_settings("hostile key names", m, 2, "allow-transfer { none; };", 2);
    }
    {   /* three lists of 1000 addresses: the settings text would pass 65535 bytes (a KDB1 TLV length): the zone fails, the
         * text is never cut */
        enum { N = 1000 };
        static char addr[3][N][40];
        static db_meta_row_t m[3 * N];
        static const char *const kinds[3] = { "ALLOW-AXFR-FROM", "ALLOW-DNSUPDATE-FROM", "ALSO-NOTIFY" };
        for (int k = 0; k < 3; k++)
            for (int i = 0; i < N; i++) {
                snprintf(addr[k][i], sizeof(addr[k][i]), "2001:db8:1:2:3:4:%x:%x", k + 1, i + 1);
                m[k * N + i] = M(kinds[k], addr[k][i]);
            }
        pdns_zone_t *z = build(NULL, 0, m, 3 * N, NULL);
        CHECK(z->failed);
        CHECK_HAS(z->error, "longer than 65535");
        pdns_zone_free(z);
        pdns_zone_t *z2 = build(NULL, 0, m, N, NULL);          /* one list fits */
        CHECK(!z2->failed && strlen(z2->settings) > 20000 && strlen(z2->settings) <= PDNS_MAX_SETTINGS);
        pdns_zone_free(z2);
    }
    {   /* DB text echoed in a warning or an error carries no control character (log injection) */
        db_meta_row_t m[] = { M("X-KARIDNS-A\nINJECT\r\x1b[31m", "1") };
        pdns_zone_t *z = build(NULL, 0, m, 1, NULL);
        CHECK(!z->failed && z->n_warnings == 1);
        bool clean = true;
        for (size_t w = 0; w < z->n_warnings; w++)
            for (const char *p = z->warnings[w]; *p; p++)
                if ((unsigned char)*p < 0x20 || (unsigned char)*p >= 0x7F) clean = false;
        CHECK(clean);
        pdns_zone_free(z);
    }
    {   /* found by fuzz_pdns_metadata: allow-update keeps a key as a bare name, which the configuration parser reads as a
         * built-in ACL name or an address first.  Such key names are refused, so a key reference cannot change meaning. */
        db_meta_row_t m[] = { M("TSIG-ALLOW-DNSUPDATE", "any"), M("TSIG-ALLOW-DNSUPDATE", "aNy"), M("TSIG-ALLOW-DNSUPDATE", "None"),
                              M("TSIG-ALLOW-DNSUPDATE", "localnets."), M("TSIG-ALLOW-DNSUPDATE", "192.0.2.1"), M("TSIG-ALLOW-DNSUPDATE", "10.0.0.0"),
                              M("TSIG-ALLOW-AXFR", "localhost"), M("AXFR-MASTER-TSIG", "any") };
        expect_settings("key names that are ACL names", m, 8, "allow-transfer { none; }; allow-update { none; };", 8);
        db_meta_row_t ok[] = { M("TSIG-ALLOW-DNSUPDATE", "anyone"), M("TSIG-ALLOW-DNSUPDATE", "k1") };
        expect_settings("key names near ACL names", ok, 2, "allow-update { key \"anyone\"; key \"k1\"; };", 0);
        pdns_zone_t *z = build(NULL, 0, ok, 2, NULL);
        server_config_t cfg;
        CHECK(pdns_settings_parse(z->settings, &cfg));
        free_server_config_fields(&cfg);
        pdns_zone_free(z);
    }
    {
        db_meta_row_t m[] = { M("SOA-EDIT", "INCEPTION-INCREMENT"), M("SOA-EDIT", "EPOCH"), M("LUA-AXFR-SCRIPT", "x"), M("NSEC3NARROW", "1"),
                              M("PUBLISH-CDS", "2") };
        expect_settings("answer-changing kinds warn once per kind", m, 5, "", 4);
    }
    /* deterministic order whatever the row order */
    {
        db_meta_row_t a[] = { M("ALSO-NOTIFY", "192.0.2.53"), M("X-KARIDNS-IXFR-HISTORY", "2"), M("ALLOW-DNSUPDATE-FROM", "192.0.2.9"),
                              M("TSIG-ALLOW-AXFR", "k"), M("AXFR-MASTER-TSIG", "m") };
        expect_settings("order", a, 5,
                        "tsig-key \"m\"; allow-transfer { key \"k\"; }; also-notify { 192.0.2.53; }; allow-update { 192.0.2.9; }; ixfr-history 2;", 0);
    }
    /* the generated text parses with the configuration parser (wrapped as the design says) */
    {
        db_meta_row_t m[] = { M("ALLOW-AXFR-FROM", "192.0.2.1"), M("ALLOW-AXFR-FROM", "2001:db8::/32"), M("TSIG-ALLOW-AXFR", "xfr"),
                              M("ALSO-NOTIFY", "192.0.2.53"), M("ALSO-NOTIFY", "[2001:db8::54]:5301"), M("TSIG-ALLOW-DNSUPDATE", "upd"),
                              M("AXFR-MASTER-TSIG", "master-key"), M("X-KARIDNS-IXFR-HISTORY", "8"), M("X-KARIDNS-NOTIFY-RETRIES", "3"),
                              M("X-KARIDNS-NOTIFY-RETRY-INTERVAL", "30"), M("X-KARIDNS-NOTIFY-RETRY-BACKOFF", "exponential"),
                              M("X-KARIDNS-NOTIFY-TCP-TIMEOUT", "25"), M("X-KARIDNS-ADDITIONAL-FROM-AUTH", "in-zone"), M("X-KARIDNS-DISABLE-AUTO-TC-FLAG", "true"),
                              M("X-KARIDNS-ZONE-UDP-BUFSIZE", "1232"), M("X-KARIDNS-ZONE-TCP-MSS", "1400"), M("X-KARIDNS-ZONE-TCP-WINDOW", "1m"),
                              M("X-KARIDNS-ZONE-TCP-SNDBUF", "65536") };
        pdns_zone_t *z = build(NULL, 0, m, sizeof(m) / sizeof(m[0]), NULL);
        CHECK_MSG(!z->failed, "%s", z->error);
        server_config_t cfg;
        bool ok = pdns_settings_parse(z->settings, &cfg);
        CHECK_MSG(ok, "configuration parser rejects: %s", z->settings);
        if (ok) {
            const zone_config_t *zc = config_find_zone_any_view(&cfg, "z.test.");
            const zone_ext_t *x = zext(zc);
            CHECK(x->allow_transfer_count == 2 && x->tsig_keys_count == 1);
            CHECK(x->also_notify_count == 2 && x->also_notify[1].port == 5301);
            CHECK(x->allow_update_count == 1);
            CHECK(x->tsig_key && strcmp(x->tsig_key, "master-key") == 0);
            CHECK(x->ixfr_history_set && x->ixfr_history == 8);
            CHECK(x->notify_retry.retries_set && x->notify_retry.retries == 3 && x->notify_retry.interval == 30 &&
                  x->notify_retry.tcp_timeout_set && x->notify_retry.tcp_timeout == 25);
            CHECK(x->disable_auto_tc_flag && x->additional_from_auth_specified);
            CHECK(x->zone_udp_bufsize == 1232 && x->zone_tcp_mss == 1400 && x->zone_tcp_window == 1024 * 1024 &&
                  x->zone_tcp_sndbuf == 65536);
        }
        free_server_config_fields(&cfg);
        pdns_zone_free(z);
    }
    {   /* every accepted and every dropped form together: the text always parses */
        db_meta_row_t m[] = { M("ALLOW-AXFR-FROM", "AUTO-NS"), M("ALLOW-DNSUPDATE-FROM", "10.0.0.0/8"), M("TSIG-ALLOW-DNSUPDATE", "u"),
                              M("ALSO-NOTIFY", "x"), M("X-KARIDNS-IXFR-HISTORY", "-1") };
        pdns_zone_t *z = build(NULL, 0, m, 5, NULL);
        server_config_t cfg;
        CHECK(!z->failed && pdns_settings_parse(z->settings, &cfg));
        free_server_config_fields(&cfg);
        pdns_zone_free(z);
    }
}

/* ------------------------------------------------------------------ 5. KDB1 encoding */
static int stop_emit(void *ud, const uint8_t *m, size_t n) { (void)ud; (void)m; (void)n; return -1; }

typedef struct { int calls; uint32_t serial; uint8_t digest[KDB_DIGEST_LEN]; int answer; } gate_seen_t;
static int test_gate(void *ud, uint32_t serial, const uint8_t digest[KDB_DIGEST_LEN]) {
    gate_seen_t *g = ud;
    g->calls++;
    g->serial = serial;
    memcpy(g->digest, digest, KDB_DIGEST_LEN);
    return g->answer;
}

static void test_kdb(void) {
    printf("KDB1 encoding\n");
    /* many records: one image, ZONE_IMAGE messages of at most KDB_MAX_BODY, the SOA once */
    {
        size_t n = 2500;
        db_record_row_t *rows = calloc(n, sizeof(*rows));
        char (*names)[40] = calloc(n, 40);
        char (*txt)[100] = calloc(n, 100);
        for (size_t i = 0; i < n; i++) {
            snprintf(names[i], 40, "h%zu.z.test", i);
            snprintf(txt[i], 100, "\"%0*zu padding padding padding padding padding\"", 40, i);
            rows[i] = R((int64_t)i + 2, names[i], "TXT", txt[i], 300, 0);
        }
        pdns_zone_t *z = build(rows, n, NULL, 0, NULL);
        CHECK_MSG(!z->failed, "%s", z->error);
        rt_info_t info;
        char why[300];
        bool ok = pdns_roundtrip(z, &info, why, sizeof(why));
        CHECK_MSG(ok, "%s", why);
        CHECK(info.n_chunks >= 1 && info.max_body <= KDB_MAX_BODY && info.image_size > n * 60);
        CHECK(info.rr_count == n + 1);                  /* SOA, n TXT */
        CHECK(info.serial == 2024010101u);
        CHECK(info.flags == 0);

        /* determinism: the same rows give the same bytes */
        rt_buf_t b1 = {0}, b2 = {0};
        pdns_kdb_params_t kp = { 1, 9, KDB_ZK_PRIMARY, "prof", NULL, NULL, NULL, 0, 0 };
        char err[200];
        CHECK(pdns_zone_encode_kdb(z, &kp, rt_emit, &b1, err, sizeof(err)) == 0);
        pdns_zone_t *z2 = build(rows, n, NULL, 0, NULL);
        CHECK(pdns_zone_encode_kdb(z2, &kp, rt_emit, &b2, err, sizeof(err)) == 0);
        CHECK(b1.len == b2.len && b1.len > 0 && memcmp(b1.buf, b2.buf, b1.len) == 0);
        /* the first message is ZONE_BEGIN (the image, ZONE_IMAGE messages, follows), the last ZONE_END */
        CHECK(memcmp(b1.buf, "KDB1", 4) == 0 && b1.buf[5] == KDB_T_ZONE_BEGIN);
        CHECK(memcmp(b1.buf + b1.len - 24, "KDB1", 4) == 0 && b1.buf[b1.len - 24 + 5] == KDB_T_ZONE_END);
        /* changing one row changes the digest */
        rows[17].content = "\"changed\"";
        pdns_zone_t *z3 = build(rows, n, NULL, 0, NULL);
        rt_info_t i3;
        CHECK(pdns_roundtrip(z3, &i3, why, sizeof(why)));
        CHECK(memcmp(i3.digest, info.digest, KDB_DIGEST_LEN) != 0);
        /* the sink can stop the encoding */
        CHECK(pdns_zone_encode_kdb(z, &kp, stop_emit, NULL, err, sizeof(err)) != 0);
        /* B6a: the gate sees the serial and the digest ZONE_BEGIN carries, and can keep the zone back (returns 1, emits nothing) */
        {
            gate_seen_t gs = { 0, 0, { 0 }, 0 };
            pdns_kdb_params_t gp = { 1, 9, KDB_ZK_PRIMARY, "prof", test_gate, &gs, NULL, 0, 0 };
            rt_buf_t b4 = {0};
            gs.answer = 1;
            CHECK(pdns_zone_encode_kdb(z, &gp, rt_emit, &b4, err, sizeof(err)) == 1);
            CHECK(b4.len == 0 && gs.calls == 1 && gs.serial == 2024010101u);
            /* B7a: the profile name is part of the digest; without a profile it is the digest of the data alone */
            CHECK(memcmp(gs.digest, info.digest, KDB_DIGEST_LEN) != 0);
            uint8_t with_prof[KDB_DIGEST_LEN];
            memcpy(with_prof, gs.digest, KDB_DIGEST_LEN);
            pdns_kdb_params_t gn = { 1, 9, KDB_ZK_PRIMARY, "", test_gate, &gs, NULL, 0, 0 };
            CHECK(pdns_zone_encode_kdb(z, &gn, rt_emit, &b4, err, sizeof(err)) == 1);
            CHECK(memcmp(gs.digest, info.digest, KDB_DIGEST_LEN) == 0);
            /* ... and so is the text of the profile: editing a profile makes every zone that names it new */
            pdns_kdb_params_t gt = { 1, 9, KDB_ZK_PRIMARY, "prof", test_gate, &gs, "allow-transfer { 192.0.2.1; };", 0, 0 };
            CHECK(pdns_zone_encode_kdb(z, &gt, rt_emit, &b4, err, sizeof(err)) == 1);
            CHECK(memcmp(gs.digest, with_prof, KDB_DIGEST_LEN) != 0 && memcmp(gs.digest, info.digest, KDB_DIGEST_LEN) != 0);
            uint8_t with_text[KDB_DIGEST_LEN];
            memcpy(with_text, gs.digest, KDB_DIGEST_LEN);
            gt.profile_text = "allow-transfer { 192.0.2.2; };";
            CHECK(pdns_zone_encode_kdb(z, &gt, rt_emit, &b4, err, sizeof(err)) == 1);
            CHECK(memcmp(gs.digest, with_text, KDB_DIGEST_LEN) != 0);
            CHECK(b4.len == 0);
            gs.answer = 0;
            CHECK(pdns_zone_encode_kdb(z, &gp, rt_emit, &b4, err, sizeof(err)) == 0);
            CHECK(b4.len == b1.len && memcmp(b4.buf, b1.buf, b1.len) == 0 && gs.calls == 5);
            free(b4.buf);
        }
        free(b1.buf); free(b2.buf);
        pdns_zone_free(z); pdns_zone_free(z2); pdns_zone_free(z3);
        free(rows); free(names); free(txt);
    }
    {   /* B7a: a metadata-only edit changes the digest (the settings text is part of it), the same metadata does not */
        db_meta_row_t m1[] = { M("ALLOW-AXFR-FROM", "192.0.2.1") }, m2[] = { M("ALLOW-AXFR-FROM", "192.0.2.2") };
        pdns_zone_t *za = build(NULL, 0, NULL, 0, NULL), *zb = build(NULL, 0, m1, 1, NULL), *zc = build(NULL, 0, m2, 1, NULL),
                    *zd = build(NULL, 0, m1, 1, NULL);
        gate_seen_t ga = { 0, 0, { 0 }, 1 }, gb = ga, gc = ga, gd = ga;
        pdns_kdb_params_t pa = { 0, 1, KDB_ZK_PRIMARY, NULL, test_gate, &ga, NULL, 0, 0 }, pb = pa, pc = pa, pd = pa;
        pb.gate_ud = &gb; pc.gate_ud = &gc; pd.gate_ud = &gd;
        char err[200];
        rt_buf_t nb = {0};
        CHECK(pdns_zone_encode_kdb(za, &pa, rt_emit, &nb, err, sizeof(err)) == 1);
        CHECK(pdns_zone_encode_kdb(zb, &pb, rt_emit, &nb, err, sizeof(err)) == 1);
        CHECK(pdns_zone_encode_kdb(zc, &pc, rt_emit, &nb, err, sizeof(err)) == 1);
        CHECK(pdns_zone_encode_kdb(zd, &pd, rt_emit, &nb, err, sizeof(err)) == 1);
        CHECK(memcmp(ga.digest, gb.digest, KDB_DIGEST_LEN) != 0);
        CHECK(memcmp(gb.digest, gc.digest, KDB_DIGEST_LEN) != 0);
        CHECK(memcmp(gb.digest, gd.digest, KDB_DIGEST_LEN) == 0);
        pdns_zone_free(za); pdns_zone_free(zb); pdns_zone_free(zc); pdns_zone_free(zd);
    }
    {   /* L2: PRESIGNED is part of the digest: toggling it on a zone whose rows do not change leaves the bodies and the settings text
         * alone, and the diff must still see the zone as changed (ZONE_BEGIN carries the flag) */
        db_meta_row_t pm[] = { M("PRESIGNED", "1") };
        pdns_zone_t *za = build(NULL, 0, NULL, 0, NULL), *zb = build(NULL, 0, pm, 1, NULL), *zc = build(NULL, 0, pm, 1, NULL);
        CHECK(!za->failed && !zb->failed && (zb->flags & PDNS_F_PRESIGNED));
        gate_seen_t ga = { 0, 0, { 0 }, 1 }, gb = ga, gc = ga;
        pdns_kdb_params_t pa = { 0, 1, KDB_ZK_PRIMARY, NULL, test_gate, &ga, NULL, 0, 0 }, pb = pa, pc = pa;
        pb.gate_ud = &gb; pc.gate_ud = &gc;
        char err[200];
        rt_buf_t nb = {0};
        CHECK(pdns_zone_encode_kdb(za, &pa, rt_emit, &nb, err, sizeof(err)) == 1);
        CHECK(pdns_zone_encode_kdb(zb, &pb, rt_emit, &nb, err, sizeof(err)) == 1);
        CHECK(pdns_zone_encode_kdb(zc, &pc, rt_emit, &nb, err, sizeof(err)) == 1);
        CHECK(memcmp(ga.digest, gb.digest, KDB_DIGEST_LEN) != 0);
        CHECK(memcmp(gb.digest, gc.digest, KDB_DIGEST_LEN) == 0);
        pdns_zone_free(za); pdns_zone_free(zb); pdns_zone_free(zc);
    }
    /* big RDATA through the generic form (one token, up to 65535 octets): messages are filled to the limit, an RR is
     * never split, and one that cannot fit a message of its own is refused with its row id */
    {
        size_t fits = 65450, nofit = 65520;
        char *hex = malloc(nofit * 2 + 32);
        char *content = malloc(nofit * 2 + 32);
        memset(hex, 'a', nofit * 2);
        hex[nofit * 2] = '\0';
        snprintf(content, nofit * 2 + 32, "\\# %zu %.*s", fits, (int)(fits * 2), hex);
        db_record_row_t rows[1] = { R(2, "big.z.test", "TYPE65534", content, 300, 0) };
        pdns_zone_t *z = build(rows, 1, NULL, 0, NULL);
        CHECK_MSG(!z->failed, "%s", z->error);
        if (!z->failed) {
            rt_info_t info;
            char why[300];
            CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
            CHECK(info.n_chunks >= 1 && info.image_size > 65000 && info.rr_count == 2);      /* SOA and the big RR: one image */
        }
        pdns_zone_free(z);
        snprintf(content, nofit * 2 + 32, "\\# %zu %.*s", nofit, (int)(nofit * 2), hex);
        db_record_row_t big = R(60, "big.z.test", "TYPE65534", content, 300, 0);
        z = build(&big, 1, NULL, 0, NULL);
        /* 12 + owner + 10 + 65520 does not fit the RDATA of a record (RDLENGTH 65535, RFC 1035 3.2.1): the zone fails here, naming the row */
        CHECK(z->failed);
        CHECK_HAS(z->error, "records.id 60");
        CHECK_HAS(z->error, "does not fit");
        pdns_zone_free(z);
        free(hex);
        free(content);
    }
    /* refusals */
    {
        char err[300];
        rt_buf_t b = {0};
        db_meta_row_t m[] = { M("X-KARIDNS-FORMAT", "tinydns") };
        pdns_zone_t *z = build(NULL, 0, m, 1, NULL);
        /* B8: a tinydns zone is encoded (also without any time stamp or location): ZONE_BEGIN carries the tinydns flag only */
        rt_info_t tinfo;
        char twhy[300];
        CHECK_MSG(pdns_roundtrip(z, &tinfo, twhy, sizeof(twhy)), "%s", twhy);
        CHECK(tinfo.flags == KDB_ZF_TINYDNS);
        pdns_zone_free(z);
        db_meta_row_t m2[] = { M("PRESIGNED", "1"), M("NSEC3PARAM", "1 0 5 AABB") };
        z = build(NULL, 0, m2, 2, NULL);                              /* B5: NSEC3PARAM without any RRSIG(NSEC3) cannot be rebuilt */
        CHECK(z->failed);
        CHECK_HAS(z->error, "no RRSIG(NSEC3) rows");
        CHECK(pdns_zone_encode_kdb(z, &(pdns_kdb_params_t){0, 1, KDB_ZK_PRIMARY, NULL, NULL, NULL, NULL, 0, 0 }, rt_emit, &b, err, sizeof(err)) != 0);
        pdns_zone_free(z);
        db_meta_row_t m3[] = { M("PRESIGNED", "1") };               /* presigned without NSEC3PARAM: encoded, flag set */
        z = build(NULL, 0, m3, 1, NULL);
        rt_info_t info;
        char why[300];
        CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
        CHECK(info.flags == KDB_ZF_PRESIGNED);
        pdns_zone_free(z);
        /* a failed zone is not encoded */
        db_record_row_t bad[1] = { R(2, "x.z.test", "A", "nope", 300, 0) };
        z = build(bad, 1, NULL, 0, NULL);
        CHECK(pdns_zone_encode_kdb(z, &(pdns_kdb_params_t){0, 1, KDB_ZK_PRIMARY, NULL, NULL, NULL, NULL, 0, 0 }, rt_emit, &b, err, sizeof(err)) != 0);
        pdns_zone_free(z);
        /* size limit */
        pdns_opts_t o = { 0, 0, 0, 100 };
        z = build(NULL, 0, NULL, 0, &o);
        CHECK(!z->failed);
        CHECK(pdns_zone_encode_kdb(z, &(pdns_kdb_params_t){0, 1, KDB_ZK_PRIMARY, NULL, NULL, NULL, NULL, 0, 0 }, rt_emit, &b, err, sizeof(err)) != 0);
        CHECK_HAS(err, "max-zone-bytes");
        pdns_zone_free(z);
        free(b.buf);
    }
    /* settings and profile reach ZONE_BEGIN */
    {
        db_meta_row_t m[] = { M("ALLOW-AXFR-FROM", "192.0.2.1"), M("X-KARIDNS-PROFILE", "p1") };
        pdns_zone_t *z = build(NULL, 0, m, 2, NULL);
        rt_buf_t b = {0};
        char err[200];
        CHECK(pdns_zone_encode_kdb(z, &(pdns_kdb_params_t){5, 42, KDB_ZK_PRIMARY, NULL, NULL, NULL, NULL, 0, 0 }, rt_emit, &b, err, sizeof(err)) == 0);
        static uint8_t fb[KDB_MAX_BODY];
        kdb_framer_t f;
        kdb_framer_init(&f, KDB_FROM_LOADER, fb, sizeof(fb));
        CHECK(kdb_framer_feed(&f, b.buf, b.len) == KDB_OK);
        kdb_frame_t fr;
        CHECK(kdb_framer_next(&f, &fr) == KDB_OK && fr.type == KDB_T_ZONE_BEGIN);
        kdb_msg_t msg;
        char why[200];
        CHECK(kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK);
        CHECK(msg.u.zone_begin.view == 5 && msg.u.zone_begin.source_id == 42 && msg.u.zone_begin.zone_kind == KDB_ZK_PRIMARY &&
              (msg.u.zone_begin.flags & KDB_ZF_IMAGE) && msg.u.zone_begin.image_size > sizeof(zone_image_t));
        CHECK(msg.u.zone_begin.settings.p && msg.u.zone_begin.settings.len == strlen(z->settings) &&
              memcmp(msg.u.zone_begin.settings.p, z->settings, msg.u.zone_begin.settings.len) == 0);
        CHECK(msg.u.zone_begin.profile.len == 2 && memcmp(msg.u.zone_begin.profile.p, "p1", 2) == 0);
        free(b.buf);
        pdns_zone_free(z);
    }
}

/* ------------------------------------------------------------------ B7b: SLAVE and CONSUMER zones */
static pdns_zone_t *build_sec(uint8_t kind, const char *master, const db_meta_row_t *meta, size_t nm) {
    pdns_zone_t *z = pdns_zone_new("s.test", NULL);
    CHECK(z != NULL);
    CHECK(pdns_zone_set_secondary(z, kind, master) == 0);
    for (size_t i = 0; i < nm; i++) pdns_zone_add_meta(z, &meta[i]);
    pdns_zone_finish(z);
    return z;
}

static void sec_digest(pdns_zone_t *z, uint8_t out[KDB_DIGEST_LEN], uint32_t *serial) {
    gate_seen_t g = { 0, 0, { 0 }, 1 };
    pdns_kdb_params_t p = { 0, 7, KDB_ZK_PRIMARY, NULL, test_gate, &g, NULL, 0, 0 };
    char err[200];
    rt_buf_t nb = {0};
    CHECK(pdns_zone_encode_kdb(z, &p, rt_emit, &nb, err, sizeof(err)) == 1 && g.calls == 1);
    memcpy(out, g.digest, KDB_DIGEST_LEN);
    if (serial) *serial = g.serial;
}

static void test_secondary(void) {
    printf("SLAVE / CONSUMER zones (B7b): domains.master, settings, KDB1 without data, digest\n");
    {   /* a secondary zone takes no rows (the loader does not feed them): the caller's error fails the zone */
        pdns_zone_t *z = pdns_zone_new("s.test", NULL);
        db_record_row_t row = { 1, 3600, 0, false, true, false, "s.test", "A", "192.0.2.1", NULL, NULL };
        CHECK(z != NULL && pdns_zone_set_secondary(z, KDB_ZK_SECONDARY, "192.0.2.1") == 0);
        CHECK(pdns_zone_add_record(z, &row) == -1 && z->failed);
        CHECK(strstr(z->error, "secondary zone") != NULL);
        pdns_zone_free(z);
    }
    struct { const char *master, *want; } ok[] = {
        { "192.0.2.1", "masters { 192.0.2.1 port 53; };" },
        { "192.0.2.1:5353", "masters { 192.0.2.1 port 5353; };" },
        { "[2001:db8::1]:5353", "masters { 2001:db8::1 port 5353; };" },
        { "2001:db8::1", "masters { 2001:db8::1 port 53; };" },
        { "[2001:db8::1]", "masters { 2001:db8::1 port 53; };" },
        { "192.0.2.1,192.0.2.2:53", "masters { 192.0.2.1 port 53; 192.0.2.2 port 53; };" },
        { " 192.0.2.1 , 2001:db8::2 \t192.0.2.1 ", "masters { 192.0.2.1 port 53; 2001:db8::2 port 53; };" },     /* blanks tolerated, a repeated address once */
    };
    for (size_t i = 0; i < sizeof(ok) / sizeof(ok[0]); i++) {
        pdns_zone_t *z = build_sec(KDB_ZK_SECONDARY, ok[i].master, NULL, 0);
        CHECK_MSG(!z->failed, "%s: %s", ok[i].master, z->error);
        CHECK_STR(z->settings, ok[i].want);
        char err[200];
        zone_ext_shared_t *sh = db_settings_parse(z->settings, strlen(z->settings), err, sizeof(err));
        CHECK_MSG(sh != NULL, "%s: %s", ok[i].want, err);
        if (sh) zone_ext_shared_unref(sh);
        pdns_zone_free(z);
    }
    const char *bad[] = { NULL, "", "   ", ",", "ns1.example.net", "192.0.2.1,ns1.example.net", "192.0.2.1:0", "192.0.2.1:65536", "192.0.2.1:x",
                          "[2001:db8::1", "[2001:db8::1]:", "[192.0.2.1]:53", "2001:db8::1:53x", "192.0.2.1;",
                          "192.0.2.1 }; file \"/etc/passwd\"; masters {", "fe80::1%em0" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        pdns_zone_t *z = build_sec(KDB_ZK_SECONDARY, bad[i], NULL, 0);
        CHECK_MSG(z->failed, "master %s was accepted", bad[i] ? bad[i] : "(NULL)");
        CHECK_HAS(z->error, "zone 's.test.'");
        CHECK_HAS(z->error, "domains.master");
        pdns_zone_free(z);
    }
    {   /* more than 16 masters: the rest is ignored with a warning */
        char many[600] = "";
        for (int i = 1; i <= 20; i++) {
            char one[24];
            snprintf(one, sizeof(one), "%s192.0.2.%d", i > 1 ? "," : "", i);
            strcat(many, one);
        }
        pdns_zone_t *z = build_sec(KDB_ZK_SECONDARY, many, NULL, 0);
        CHECK(!z->failed && z->n_warnings == 1);
        CHECK_HAS(z->settings, "192.0.2.16 port 53;");
        CHECK(strstr(z->settings, "192.0.2.17") == NULL);
        pdns_zone_free(z);
    }
    {   /* the key, the usual settings and a profile ride along; the records of a SLAVE are not needed (no SOA row either) */
        db_meta_row_t m[] = { M("AXFR-MASTER-TSIG", "k1"), M("ALLOW-AXFR-FROM", "192.0.2.9"), M("ALSO-NOTIFY", "192.0.2.50:5353"),
                              M("X-KARIDNS-PROFILE", "p1"), M("PRESIGNED", "1") };
        pdns_zone_t *z = build_sec(KDB_ZK_CATALOG, "192.0.2.1", m, 5);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK_STR(z->settings, "masters { 192.0.2.1 port 53; }; tsig-key \"k1\"; allow-transfer { 192.0.2.9; }; also-notify { 192.0.2.50 port 5353; };");
        CHECK(z->profile[0] == 'p' && z->serial == 0);
        char err[200];
        zone_ext_shared_t *sh = db_settings_parse(z->settings, strlen(z->settings), err, sizeof(err));
        CHECK_MSG(sh != NULL, "%s", err);
        if (sh) {
            CHECK(sh->ext.masters_count == 1 && sh->ext.tsig_key && strcmp(sh->ext.tsig_key, "k1") == 0 && sh->ext.allow_transfer_count == 1);
            zone_ext_shared_unref(sh);
        }
        /* KDB1: ZONE_BEGIN (catalog kind, serial 0, flags 0, rr_count 0, the settings, the profile) and ZONE_END, nothing between */
        rt_buf_t b = {0};
        pdns_kdb_params_t kp = { 3, 77, KDB_ZK_PRIMARY, NULL, NULL, NULL, NULL, 0, 0 };       /* the zone's own kind wins */
        CHECK(pdns_zone_encode_kdb(z, &kp, rt_emit, &b, err, sizeof(err)) == 0 && b.n_msgs == 2);
        static uint8_t fb[KDB_MAX_BODY];
        kdb_framer_t f;
        kdb_framer_init(&f, KDB_FROM_LOADER, fb, sizeof(fb));
        CHECK(kdb_framer_feed(&f, b.buf, b.len) == KDB_OK);
        kdb_frame_t fr;
        kdb_msg_t msg;
        char why[200];
        CHECK(kdb_framer_next(&f, &fr) == KDB_OK && fr.type == KDB_T_ZONE_BEGIN && kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK);
        CHECK(msg.u.zone_begin.view == 3 && msg.u.zone_begin.source_id == 77 && msg.u.zone_begin.zone_kind == KDB_ZK_CATALOG);
        CHECK(msg.u.zone_begin.serial == 0 && msg.u.zone_begin.flags == 0 && msg.u.zone_begin.rr_count == 0);
        CHECK(msg.u.zone_begin.settings.len == strlen(z->settings) && memcmp(msg.u.zone_begin.settings.p, z->settings, strlen(z->settings)) == 0);
        CHECK(msg.u.zone_begin.profile.len == 2);
        CHECK(kdb_framer_next(&f, &fr) == KDB_OK && fr.type == KDB_T_ZONE_END && kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK);
        CHECK(msg.u.zone_end.rr_count == 0 && kdb_framer_next(&f, &fr) == KDB_MORE);
        free(b.buf);
        pdns_zone_free(z);
    }
    {   /* the digest covers the settings: masters, key, kind, profile and ACLs change it; the same input gives the same digest */
        uint8_t d0[KDB_DIGEST_LEN], d1[KDB_DIGEST_LEN];
        db_meta_row_t k1[] = { M("AXFR-MASTER-TSIG", "k1") }, k2[] = { M("AXFR-MASTER-TSIG", "k2") }, acl[] = { M("ALLOW-AXFR-FROM", "192.0.2.9") },
                      pr[] = { M("X-KARIDNS-PROFILE", "p1") };
        pdns_zone_t *za = build_sec(KDB_ZK_SECONDARY, "192.0.2.1", NULL, 0), *zb = build_sec(KDB_ZK_SECONDARY, "192.0.2.1", NULL, 0);
        uint32_t ser = 9;
        sec_digest(za, d0, &ser);
        CHECK(ser == 0);
        sec_digest(zb, d1, NULL);
        CHECK(memcmp(d0, d1, KDB_DIGEST_LEN) == 0);
        pdns_zone_t *others[] = { build_sec(KDB_ZK_SECONDARY, "192.0.2.2", NULL, 0), build_sec(KDB_ZK_SECONDARY, "192.0.2.1:5353", NULL, 0),
                                  build_sec(KDB_ZK_CATALOG, "192.0.2.1", NULL, 0), build_sec(KDB_ZK_SECONDARY, "192.0.2.1", k1, 1),
                                  build_sec(KDB_ZK_SECONDARY, "192.0.2.1", k2, 1), build_sec(KDB_ZK_SECONDARY, "192.0.2.1", acl, 1),
                                  build_sec(KDB_ZK_SECONDARY, "192.0.2.1", pr, 1) };
        for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) {
            sec_digest(others[i], d1, NULL);
            CHECK_MSG(memcmp(d0, d1, KDB_DIGEST_LEN) != 0, "variant %zu has the digest of the plain zone", i);
            for (size_t j = 0; j < i; j++) {
                uint8_t dj[KDB_DIGEST_LEN];
                sec_digest(others[j], dj, NULL);
                CHECK_MSG(memcmp(dj, d1, KDB_DIGEST_LEN) != 0, "variants %zu and %zu share a digest", i, j);
            }
        }
        for (size_t i = 0; i < sizeof(others) / sizeof(others[0]); i++) pdns_zone_free(others[i]);
        pdns_zone_free(za);
        pdns_zone_free(zb);
        /* a primary zone has no masters statement even when it has the key */
        pdns_zone_t *zp = build(NULL, 0, k1, 1, NULL);
        CHECK(!zp->failed && strstr(zp->settings, "masters") == NULL);
        pdns_zone_free(zp);
    }
}

/* ------------------------------------------------------------------ zone2sql */
/* D17-4 (found by the B4b file vs DB comparison of the lab zones, MINFO; RP / AFSDB / RT / KX and others answered in lower
 * case too): the RDATA names keep the case as written (RFC 4343 s2-s4) in the KDB1 stream and in the file zone alike;
 * only dns_record_canonical_rdata() (RFC 4034 s6.2 item 3) lower-cases them */
static const struct { const char *type, *content, *file_text; int64_t prio; } k_case[] = {
    { "MINFO", "RM.Z.TEST. EM.z.Test.", "RM.Z.TEST. EM.z.Test.", 0 },
    { "RP", "Mbox.Z.TEST. Txt.z.Test.", "Mbox.Z.TEST. Txt.z.Test.", 0 },
    { "AFSDB", "1 AFS.Z.test.", "1 AFS.Z.test.", 0 },
    { "RT", "10 Rt.Z.TEST.", "10 Rt.Z.TEST.", 0 },
    { "KX", "10 Kx.Z.TEST.", "10 Kx.Z.TEST.", 0 },
    { "LP", "10 L.Z.TEST.", "10 L.Z.TEST.", 0 },
    { "PX", "10 Map822.Z.test. MapX400.z.TEST.", "10 Map822.Z.test. MapX400.z.TEST.", 0 },
    { "MX", "MAIL.Z.Test.", "10 MAIL.Z.Test.", 10 },
    { "NS", "NS9.Z.Test.", "NS9.Z.Test.", 0 },
    { "SRV", "1 2 5060 SIP.Z.Test.", "1 2 5060 SIP.Z.Test.", 0 },
    { "NAPTR", "100 10 \"S\" \"SIP+D2U\" \"\" _SIP._udp.Z.Test.", "100 10 \"S\" \"SIP+D2U\" \"\" _SIP._udp.Z.Test.", 0 },
    { "DNAME", "Target.Z.Test.", "Target.Z.Test.", 0 },
};

static size_t upper_count(const uint8_t *p, size_t n) {
    size_t c = 0;
    for (size_t k = 0; k < n; k++) c += (p[k] >= 'A' && p[k] <= 'Z');
    return c;
}

static void test_kdb_name_case(void) {
    printf("RDATA names keep their case (D17-4): file zone, DB zone, KDB1 stream; canonical form lower case\n");
    enum { N = sizeof(k_case) / sizeof(k_case[0]) };
    static db_record_row_t rows[N];
    char *text = malloc(8192);
    size_t tl = (size_t)snprintf(text, 8192, "$ORIGIN .\n");
    for (size_t i = 0; i < N; i++) {
        char owner[40];
        snprintf(owner, sizeof(owner), "t%zu.z.test", i);
        rows[i] = R((int64_t)i + 2, strdup(owner), k_case[i].type, k_case[i].content, 300, k_case[i].prio);
        tl += (size_t)snprintf(text + tl, 8192 - tl, "%s. 300 IN %s %s\n", owner, k_case[i].type, k_case[i].file_text);
    }
    pdns_zone_t *z = build(rows, N, NULL, 0, NULL);
    CHECK_MSG(!z->failed, "%s", z->error);
    zone_arena_t fa;
    zone_arena_init(&fa);
    parse_context_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.default_origin = ".";
    parse_error_t perr = {0};
    ctx.err_out = &perr;
    int prc = parse_zone_fast(text, tl, &fa, &ctx);
    CHECK_MSG(prc == (int)N, "rc %d: %s (offset %zu)", prc, perr.error_message ? perr.error_message : "-", perr.error_offset);
    CHECK(fa.count == N);
    rt_buf_t b = {0};
    char err[200];
    if (!z->failed) CHECK(pdns_zone_encode_kdb(z, &(pdns_kdb_params_t){0, 1, KDB_ZK_PRIMARY, NULL, NULL, NULL, NULL, 0, 0 }, rt_emit, &b, err, sizeof(err)) == 0);
    for (size_t i = 0; i < N && !z->failed && i < fa.count; i++) {
        const dns_record_t *dbrec = NULL;
        for (size_t k = 0; k < z->arena.count; k++)
            if (z->arena.records[k].type_code == fa.records[i].type_code && strcmp(z->arena.records[k].name, fa.records[i].name) == 0)
                dbrec = &z->arena.records[k];
        CHECK_MSG(dbrec != NULL, "%s: not in the DB zone", k_case[i].type);
        if (!dbrec) continue;
        uint8_t wa[1024], wb[1024], wc[1024];
        uint16_t oa = 0, ob = 0, oc = 12;
        CHECK(serialize_dns_record(wa, sizeof(wa), &oa, &fa.records[i], NULL, NULL, 0xFFFFFFFFu) == 0);
        CHECK(serialize_dns_record(wb, sizeof(wb), &ob, dbrec, NULL, NULL, 0xFFFFFFFFu) == 0);
        CHECK_MSG(oa == ob && memcmp(wa, wb, oa) == 0, "%s: file zone and DB zone serialize differently", k_case[i].type);
        compress_ctx_t cc;
        compress_ctx_init(&cc);
        CHECK(serialize_dns_record(wc, sizeof(wc), &oc, &fa.records[i], &cc, NULL, 0xFFFFFFFFu) == 0);
        /* upper-case letters of the names survive, with and without a compression context (NAPTR also has the
         * character-strings "S" and "SIP+D2U", which are never case-folded) */
        CHECK_MSG(upper_count(wa, oa) > 0, "%s: RDATA names were lower-cased without a context", k_case[i].type);
        CHECK_MSG(upper_count(wc + 12, (size_t)oc - 12) > 0, "%s: RDATA names were lower-cased with a context", k_case[i].type);
        /* the canonical form is lower case where RFC 4034 s6.2 item 3 lists the type (not LP, RFC 6742) */
        uint8_t cn[1024];
        long cl = dns_record_canonical_rdata(&fa.records[i], cn, sizeof(cn));
        CHECK(cl > 0);
        size_t uc = upper_count(cn, cl > 0 ? (size_t)cl : 0);
        if (fa.records[i].type_code == 35) CHECK(uc == 6);               /* NAPTR: only the letters of "S" and "SIP+D2U" */
        else if (fa.records[i].type_code == 107) CHECK(uc > 0);           /* LP */
        else CHECK_MSG(uc == 0, "%s: canonical RDATA has upper-case octets", k_case[i].type);
    }
    /* the stream carries the names as written */
    static const uint8_t minfo[] = { 2, 'R', 'M', 1, 'Z', 4, 'T', 'E', 'S', 'T', 0, 2, 'E', 'M', 1, 'z', 4, 'T', 'e', 's', 't', 0 };
    static const uint8_t rp[] = { 4, 'M', 'b', 'o', 'x', 1, 'Z', 4, 'T', 'E', 'S', 'T', 0, 3, 'T', 'x', 't' };
    static const uint8_t afsdb[] = { 0, 1, 3, 'A', 'F', 'S', 1, 'Z', 4, 't', 'e', 's', 't', 0 };
    static const uint8_t rt[] = { 0, 10, 2, 'R', 't', 1, 'Z', 4, 'T', 'E', 'S', 'T', 0 };
    static const uint8_t kx[] = { 0, 10, 2, 'K', 'x', 1, 'Z', 4, 'T', 'E', 'S', 'T', 0 };
    static const uint8_t mx[] = { 0, 10, 4, 'M', 'A', 'I', 'L', 1, 'Z', 4, 'T', 'e', 's', 't', 0 };
    CHECK(b.buf && memmem(b.buf, b.len, minfo, sizeof(minfo)) != NULL);
    CHECK(b.buf && memmem(b.buf, b.len, rp, sizeof(rp)) != NULL);
    CHECK(b.buf && memmem(b.buf, b.len, afsdb, sizeof(afsdb)) != NULL);
    CHECK(b.buf && memmem(b.buf, b.len, rt, sizeof(rt)) != NULL);
    CHECK(b.buf && memmem(b.buf, b.len, kx, sizeof(kx)) != NULL);
    CHECK(b.buf && memmem(b.buf, b.len, mx, sizeof(mx)) != NULL);
    free(b.buf);
    zone_arena_destroy(&fa);
    free(text);
    for (size_t i = 0; i < N; i++) free((void *)rows[i].name);
    pdns_zone_free(z);
}

static void test_zone2sql(void) {
    printf("zone2sql\n");
    char path[600];
    snprintf(path, sizeof(path), "%s/example.com.zone", g_zones_dir);
    zone_arena_t a;
    char apex[DNS_NAME_TEXT_SIZE], err[400];
    if (!zrows_load_zone_file(path, NULL, &a, apex, sizeof(apex), err, sizeof(err))) {
        printf("  [SKIP] %s\n", err);
        return;
    }
    zrows_t rows;
    CHECK(zrows_from_arena(&a, apex, &rows, err, sizeof(err)));
    CHECK_STR(rows.zone, "example.com");
    bool saw_mx = false, saw_srv = false, saw_txt = false;
    for (size_t i = 0; i < rows.n; i++) {
        const db_record_row_t *r = &rows.rows[i];
        CHECK(r->id == (int64_t)i + 1);
        if (!r->type) continue;                                        /* ENT row of a presigned zone */
        CHECK(r->name[strlen(r->name) - 1] != '.');
        for (const char *p = r->name; *p; p++) CHECK(!(*p >= 'A' && *p <= 'Z'));
        if (strcmp(r->type, "MX") == 0 && !saw_mx) {
            saw_mx = true;
            CHECK(r->prio > 0);
            CHECK(r->content[strlen(r->content) - 1] != '.');
        }
        if (strcmp(r->type, "SRV") == 0 && !saw_srv) {
            saw_srv = true;
            CHECK(r->content[strlen(r->content) - 1] != '.');
        }
        if (strcmp(r->type, "TXT") == 0) saw_txt = true;
        if (strcmp(r->type, "SOA") == 0) {
            CHECK(r->content[strlen(r->content) - 1] != '.');
            uint32_t s;
            CHECK(pdns_soa_serial(r->content, &s));
        }
        CHECK(r->prio == 0 || strcmp(r->type, "MX") == 0 || strcmp(r->type, "SRV") == 0);
    }
    CHECK(saw_mx && saw_srv && saw_txt);
    /* SQL, both dialects */
    for (int d = 0; d < 2; d++) {
        char *buf = NULL;
        size_t sz = 0;
        FILE *fp = open_memstream(&buf, &sz);
        z2s_print_sql(fp, d == 0 ? Z2S_SQLITE3 : Z2S_PGSQL, &rows);
        fclose(fp);
        CHECK(strstr(buf, "INSERT INTO domains (name, type) VALUES ('example.com', 'NATIVE');") != NULL);
        CHECK((strstr(buf, "SET standard_conforming_strings") != NULL) == (d == 1));
        CHECK((strstr(buf, ", 0, false, true, NULL);") != NULL) == (d == 1));
        CHECK((strstr(buf, ", 0, 0, 1, NULL);") != NULL) == (d == 0));
        size_t ins = 0;
        for (const char *p = buf; (p = strstr(p, "INSERT INTO records")) != NULL; p++) ins++;
        CHECK(ins == rows.n);
        free(buf);
    }
    zrows_free(&rows);
    zone_arena_destroy(&a);
}

/* ------------------------------------------------------------------ seed corpora for the fuzzers */
#define RS "\x1e"
#define FS "\x1f"

static void write_file(const char *dir, const char *name, const char *data, size_t len) {
    char path[600];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *fp = fopen(path, "wb");
    if (!fp) { perror(path); return; }
    fwrite(data, 1, len, fp);
    fclose(fp);
}

static int gen_corpus(const char *dir) {
    /* fuzz_pdns_content: byte 0 = selector (bit0 = add the SOA row); rows separated by 0x1E, fields by 0x1F:
     * owner, type, content, prio, ttl  (prio / ttl empty = NULL) */
    /* the corpus rows in seeds of at most ~3.5 KB (libFuzzer's default max_len is 4096) */
    char seed[8192];
    size_t n = 0, nseed = 0;
    for (size_t i = 0; i < sizeof(k_corpus) / sizeof(k_corpus[0]); i++) {
        char row[2400], name[64];
        if (strcmp(k_corpus[i].type, "SOA") == 0) continue;     /* the zone has its own SOA row (selector bit0) */
        size_t rl = (size_t)snprintf(row, sizeof(row), "x%zu.fuzz.test" FS "%s" FS "%s" FS "%lld" FS "300", i,
                                     k_corpus[i].type, k_corpus[i].content, (long long)k_corpus[i].prio);
        if (rl >= sizeof(row)) continue;
        if (n > 1 && n + rl + 1 > 3500) {
            snprintf(name, sizeof(name), "content_corpus_%zu.bin", nseed++);
            write_file(dir, name, seed, n);
            n = 0;
        }
        if (n == 0) seed[n++] = 1;
        else if (n > 1) seed[n++] = 0x1E;
        memcpy(seed + n, row, rl);
        n += rl;
    }
    if (n > 1) {
        char name[64];
        snprintf(name, sizeof(name), "content_corpus_%zu.bin", nseed++);
        write_file(dir, name, seed, n);
    }
    const char *hostile[] = {
        "\x01" "a.fuzz.test" FS "TXT" FS "\"x\"\nb.fuzz.test. 300 IN A 192.0.2.1" FS FS "300",
        "\x01" "a.fuzz.test" FS "TXT" FS "\"a\" (" RS "b.fuzz.test" FS "A" FS "192.0.2.1" FS FS "300",
        "\x01" "a.fuzz.test" FS "TXT" FS "x\\" RS "b.fuzz.test" FS "A" FS "192.0.2.1" FS FS "300",
        "\x01" "a.fuzz.test" FS "MX" FS "mail.fuzz.test" FS "10" FS "300" RS "b.fuzz.test" FS "SRV" FS "1 2 mail.fuzz.test" FS "3" FS "",
        "\x01" "fuzz.test" FS "NS" FS "ns1.fuzz.test" FS FS "300" RS "p.fuzz.test" FS "" FS "" FS FS RS "q.p.fuzz.test" FS "A" FS "192.0.2.7" FS FS "0",
        "\x01" "a.fuzz.test" FS "ALIAS" FS "t.fuzz.test" FS FS "300",
        "\x01" "l.fuzz.test" FS "LUA" FS "A \";return {'192.0.2.1'}\"" FS FS "300",
        "\x01" "a.fuzz.test" FS "ALIAS" FS "t.fuzz.test" FS FS "300" RS "a.fuzz.test" FS "A" FS "192.0.2.1" FS FS "300",
        "\x01" "l.fuzz.test" FS "LUA" FS "TXT \"a\" \"b\" \"c\"" FS FS "300" RS "l.fuzz.test" FS "TXT" FS "\"x\"" FS FS "300",
    };
    char name[64];
    for (size_t i = 0; i < sizeof(hostile) / sizeof(hostile[0]); i++) {
        snprintf(name, sizeof(name), "content_hostile_%zu.bin", i);
        write_file(dir, name, hostile[i], strlen(hostile[i]) ? strlen(hostile[i]) : 1);
    }
    {   /* selector 0: no SOA row added, the input brings its own */
        static const char s[] = "\x00" "fuzz.test" FS "SOA" FS "ns.fuzz.test h.fuzz.test 5 1 2 3 4" FS FS "300";
        write_file(dir, "content_own_soa.bin", s, sizeof(s) - 1);
    }

    /* fuzz_pdns_metadata: rows 0x1E, fields 0x1F: kind, content */
    const char *meta =
        "ALLOW-AXFR-FROM" FS "192.0.2.1" RS "ALLOW-AXFR-FROM" FS "2001:db8::/32" RS "TSIG-ALLOW-AXFR" FS "xfr" RS
        "ALSO-NOTIFY" FS "192.0.2.53" RS "ALSO-NOTIFY" FS "[2001:db8::54]:5301" RS "TSIG-ALLOW-DNSUPDATE" FS "upd" RS
        "AXFR-MASTER-TSIG" FS "master-key" RS "X-KARIDNS-IXFR-HISTORY" FS "8" RS "X-KARIDNS-NOTIFY-RETRIES" FS "3" RS
        "X-KARIDNS-NOTIFY-RETRY-INTERVAL" FS "30" RS "X-KARIDNS-NOTIFY-RETRY-BACKOFF" FS "exponential" RS
        "X-KARIDNS-NOTIFY-TCP-TIMEOUT" FS "25" RS "X-KARIDNS-ADDITIONAL-FROM-AUTH" FS "in-zone" RS "X-KARIDNS-DISABLE-AUTO-TC-FLAG" FS "true" RS
        "X-KARIDNS-ZONE-UDP-BUFSIZE" FS "1232" RS "X-KARIDNS-ZONE-TCP-MSS" FS "1400" RS "X-KARIDNS-ZONE-TCP-WINDOW" FS "1m" RS
        "X-KARIDNS-ZONE-TCP-SNDBUF" FS "65536" RS "X-KARIDNS-PROFILE" FS "web" RS "PRESIGNED" FS "1" RS "SOA-EDIT" FS "EPOCH";
    write_file(dir, "metadata_all.bin", meta, strlen(meta));
    const char *meta2 = "ALLOW-DNSUPDATE-FROM" FS "10.0.0.0/8" RS "TSIG-ALLOW-DNSUPDATE" FS "u" RS "ALLOW-AXFR-FROM" FS "AUTO-NS" RS
                        "ALSO-NOTIFY" FS "bogus" RS "X-KARIDNS-IXFR-HISTORY" FS "-1" RS "TSIG-ALLOW-AXFR" FS "k\"; x \"";
    write_file(dir, "metadata_dropped.bin", meta2, strlen(meta2));
    const char *meta3 = "ALLOW-AXFR-FROM" FS "192.0.2.4; any" RS "AXFR-MASTER-TSIG" FS "a b" RS "X-KARIDNS-NOTIFY-RETRIES" FS "3; x";
    write_file(dir, "metadata_hostile.bin", meta3, strlen(meta3));
    return 0;
}

/* ------------------------------------------------------------------ B8: Extended AXFR attributes */
static pdns_zone_t *build_ext(const db_record_row_t *rows, size_t n, const db_meta_row_t *meta, size_t nm, const db_tag_row_t *tags,
                              size_t nt, const db_tinydns_row_t *td, size_t ntd, const db_tagdef_row_t *defs, size_t nd) {
    pdns_zone_t *z = pdns_zone_new("z.test", NULL);
    db_record_row_t soa = SOA();
    pdns_zone_add_record(z, &soa);
    for (size_t i = 0; i < n; i++) pdns_zone_add_record(z, &rows[i]);
    for (size_t i = 0; i < nm; i++) pdns_zone_add_meta(z, &meta[i]);
    for (size_t i = 0; i < nt; i++) pdns_zone_add_tags(z, &tags[i]);
    for (size_t i = 0; i < ntd; i++) pdns_zone_add_tinydns(z, &td[i]);
    for (size_t i = 0; i < nd; i++) pdns_zone_add_tagdef(z, &defs[i]);
    pdns_zone_finish(z);
    return z;
}

static const db_record_row_t k_ext_rows[] = {
    { 2, 300, 0, false, false, false, "www.z.test", "A", "192.0.2.1", NULL, NULL },
    { 3, 300, 0, false, false, false, "www.z.test", "A", "192.0.2.10", NULL, NULL },
    { 4, 300, 0, false, false, false, "mail.z.test", "A", "192.0.2.11", NULL, NULL },
};
static const db_tag_row_t k_ext_tags[] = { { 3, "lan", NULL, NULL }, { 4, "wan", "east", NULL } };
static const db_tagdef_row_t k_ext_defs[] = {
    { "location", "lan", "127.0.0.2/32", NULL }, { "location", "lan", "127.0.0.3/32", NULL }, { "location", "wan", "10.0.0.0/8", NULL },
    { "ecs", "east", "198.51.100.0/24", NULL },
};

static void zone_digest(pdns_zone_t *z, uint8_t out[KDB_DIGEST_LEN]) {
    rt_info_t info;
    char why[300];
    memset(out, 0, KDB_DIGEST_LEN);
    if (z && !z->failed && pdns_roundtrip(z, &info, why, sizeof(why))) memcpy(out, info.digest, KDB_DIGEST_LEN);
}

static void expect_ext_fail(const char *label, const db_tag_row_t *t, const db_tinydns_row_t *d, const db_tagdef_row_t *g, const char *needle) {
    pdns_zone_t *z = build_ext(k_ext_rows, 3, NULL, 0, t, t ? 1 : 0, d, d ? 1 : 0, g, g ? 1 : 0);
    CHECK_MSG(z->failed, "%s: accepted", label);
    if (z->failed) CHECK_MSG(strstr(z->error, "zone 'z.test.'") && strstr(z->error, needle), "%s: error '%s' lacks '%s'", label, z->error, needle);
    pdns_zone_free(z);
}

static void test_ext(void) {
    printf("Extended AXFR attributes (tags, tinydns, definitions)\n");
    {   /* tags and definitions: attached to the records, carried, counted */
        pdns_zone_t *z = build_ext(k_ext_rows, 3, NULL, 0, k_ext_tags, 2, NULL, 0, k_ext_defs, 4);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK(z->has_ext && z->arena.count == 4);
        CHECK(z->arena.records[2].bind_location_tag && strcmp(z->arena.records[2].bind_location_tag, "lan") == 0);
        CHECK(z->arena.records[3].bind_location_tag && z->arena.records[3].ecs_subnet_tag && strcmp(z->arena.records[3].ecs_subnet_tag, "east") == 0);
        CHECK(z->arena.records[1].bind_location_tag == NULL);
        CHECK(z->arena.bind_location_tag_count == 2 && z->arena.bind_location_tags[0].cidr_count == 2);   /* the rows of one tag are one definition */
        CHECK(z->arena.bind_ecs_tag_count == 1);
        rt_info_t info;
        char why[300];
        CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
        CHECK(info.flags == KDB_ZF_EXTENDED);
        /* SOA + 3 rows: the tag and location definitions are tables of the zone (attributes of the image), not RRs */
        CHECK_MSG(info.rr_count == 4 && info.rr_count == z->arena.count, "rr_count %llu", (unsigned long long)info.rr_count);
        pdns_zone_free(z);
    }
    {   /* B8t-1: attributes on the apex SOA (row 1) are read like any other (the B8 interim rejection is gone); B8t-2: the KDB1 stream
         * is the version 3 encoding, which carries them (the SOA is a wrapped body RR, the frame is the reference SOA) */
        db_tag_row_t ts[] = { { 1, "lan", NULL, NULL } };
        pdns_zone_t *z = build_ext(k_ext_rows, 3, NULL, 0, ts, 1, NULL, 0, k_ext_defs, 4);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK(z->arena.records[z->soa_index].bind_location_tag && strcmp(z->arena.records[z->soa_index].bind_location_tag, "lan") == 0);
        rt_info_t info;
        char why[300];
        CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
        pdns_zone_free(z);
        db_tinydns_row_t tds[] = { { 1, false, 10, "l2", false, NULL } };
        db_tagdef_row_t td_defs[] = { { "tinydns", "l2", "127.0.0.2/32", NULL } };
        z = build_ext(k_ext_rows, 3, NULL, 0, NULL, 0, tds, 1, td_defs, 1);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK(z->arena.records[z->soa_index].tinydns_ttd == 10 && z->arena.records[z->soa_index].tinydns_loc[0] == 'l');
        CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
        pdns_zone_free(z);
        /* a tag on a second SOA row: the SOA without attributes is the reference, the serial is the one of both */
        db_record_row_t soa2[] = { R(9, "z.test", "SOA", "ns2.z.test hostmaster.z.test 2024010101 7200 3600 1209600 300", 3600, 0) };
        db_tag_row_t ts2[] = { { 1, "lan", NULL, NULL } };
        z = pdns_zone_new("z.test", NULL);
        db_record_row_t first = SOA();
        pdns_zone_add_record(z, &first);
        pdns_zone_add_record(z, &soa2[0]);
        pdns_zone_add_tags(z, &ts2[0]);
        for (size_t i = 0; i < 3; i++) pdns_zone_add_record(z, &k_ext_rows[i]);
        for (size_t i = 0; i < 4; i++) pdns_zone_add_tagdef(z, &k_ext_defs[i]);
        pdns_zone_finish(z);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK(z->arena.records[z->soa_index].bind_location_tag == NULL && strncmp(z->arena.records[z->soa_index].rdata[0], "ns2.z.test", 10) == 0);
        pdns_zone_free(z);
    }
    {   /* the digest covers the attributes */
        uint8_t d0[KDB_DIGEST_LEN], d1[KDB_DIGEST_LEN], d2[KDB_DIGEST_LEN], d3[KDB_DIGEST_LEN], d4[KDB_DIGEST_LEN], d5[KDB_DIGEST_LEN];
        pdns_zone_t *z = build_ext(k_ext_rows, 3, NULL, 0, k_ext_tags, 2, NULL, 0, k_ext_defs, 4);
        zone_digest(z, d0);
        pdns_zone_free(z);
        z = build_ext(k_ext_rows, 3, NULL, 0, k_ext_tags, 2, NULL, 0, k_ext_defs, 4);
        zone_digest(z, d1);
        pdns_zone_free(z);
        CHECK(memcmp(d0, d1, KDB_DIGEST_LEN) == 0);
        z = build_ext(k_ext_rows, 3, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
        zone_digest(z, d2);
        pdns_zone_free(z);
        CHECK(memcmp(d0, d2, KDB_DIGEST_LEN) != 0);
        db_tag_row_t t2[] = { { 3, "lan", NULL, NULL }, { 4, "wan", "west", NULL } };
        z = build_ext(k_ext_rows, 3, NULL, 0, t2, 2, NULL, 0, k_ext_defs, 4);
        zone_digest(z, d3);
        pdns_zone_free(z);
        CHECK(memcmp(d0, d3, KDB_DIGEST_LEN) != 0);
        db_tagdef_row_t g2[] = { { "location", "lan", "127.0.0.2/32", NULL }, { "location", "lan", "127.0.0.4/32", NULL }, { "location", "wan", "10.0.0.0/8", NULL }, { "ecs", "east", "198.51.100.0/24", NULL } };
        z = build_ext(k_ext_rows, 3, NULL, 0, k_ext_tags, 2, NULL, 0, g2, 4);
        zone_digest(z, d4);
        pdns_zone_free(z);
        CHECK(memcmp(d0, d4, KDB_DIGEST_LEN) != 0);
        db_meta_row_t tm[] = { M("X-KARIDNS-FORMAT", "tinydns") };
        z = build_ext(k_ext_rows, 3, tm, 1, k_ext_tags, 2, NULL, 0, k_ext_defs, 4);
        zone_digest(z, d5);
        pdns_zone_free(z);
        CHECK(memcmp(d0, d5, KDB_DIGEST_LEN) != 0);        /* the tinydns flag alone */
    }
    {   /* tinydns: time stamps, countdown, locations; flags extended + tinydns */
        db_tinydns_row_t td[] = { { 2, false, 2147483647, "l2", true, NULL }, { 3, false, 10, NULL, false, NULL }, { 4, true, 0, "lw", false, NULL } };
        db_tagdef_row_t defs[] = { { "tinydns", "l2", "127.0.0.2/32", NULL }, { "tinydns", "lw", "127.0.0.9/24", NULL } };
        db_meta_row_t tm[] = { M("X-KARIDNS-FORMAT", "tinydns") };
        pdns_zone_t *z = build_ext(k_ext_rows, 3, tm, 1, NULL, 0, td, 3, defs, 2);
        CHECK_MSG(!z->failed, "%s", z->error);
        CHECK(z->arena.records[1].tinydns_ttd == 2147483647 && z->arena.records[1].tinydns_ttl_countdown && z->arena.records[1].tinydns_loc[0] == 'l');
        CHECK(z->arena.records[3].tinydns_ttd == 0 && z->arena.records[3].tinydns_loc[1] == 'w');
        CHECK(z->arena.location_count == 2 && z->arena.locations[1].prefix_bits == 24 && z->arena.locations[1].prefix[3] == 0);   /* network part only */
        rt_info_t info;
        char why[300];
        CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
        CHECK(info.flags == (KDB_ZF_EXTENDED | KDB_ZF_TINYDNS));
        pdns_zone_free(z);
        z = build_ext(k_ext_rows, 3, NULL, 0, NULL, 0, td, 3, NULL, 0);       /* attributes without the metadata: still carried */
        CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
        CHECK(info.flags == (KDB_ZF_EXTENDED | KDB_ZF_TINYDNS));      /* (the image says tinydns for a zone whose RRs carry the attributes, as the Backend found it out of the RRs) */
        pdns_zone_free(z);
    }
    /* rejections: the zone fails, the error names the zone and the row */
    {
        db_tag_row_t t1 = { 3, "none", NULL, NULL }, t2 = { 3, "Default", NULL, NULL }, t3 = { 3, "a b", NULL, NULL }, t4 = { 3, NULL, "this-tag-is-much-too-long-this-tag-is-much-too-long-this-tag-is-much", NULL };
        expect_ext_fail("tag none", &t1, NULL, NULL, "records.id 3");
        expect_ext_fail("tag default", &t2, NULL, NULL, "reserved");
        expect_ext_fail("tag with a blank", &t3, NULL, NULL, "tag name");
        expect_ext_fail("tag longer than 63", &t4, NULL, NULL, "tag name");
        db_tinydns_row_t d1 = { 3, false, -5, NULL, false, NULL }, d2 = { 3, true, 0, NULL, true, NULL }, d3 = { 3, true, 0, "abc", false, NULL }, d4 = { 3, true, 0, "a b", false, NULL };
        expect_ext_fail("negative ttd", NULL, &d1, NULL, "negative");
        expect_ext_fail("countdown without ttd", NULL, &d2, NULL, "countdown");
        expect_ext_fail("location code of 3 characters", NULL, &d3, NULL, "location code");
        expect_ext_fail("location code with a blank", NULL, &d4, NULL, "location code");
        db_tagdef_row_t g1 = { "location", "lan", "300.0.0.0/8", NULL }, g2 = { "ecs", "east", "any", NULL }, g3 = { "tinydns", "l2", "2001:db8::/32", NULL }, g4 = { "location", "none", "192.0.2.0/24", NULL },
                        g5 = { "tinydns", "l2", "garbage", NULL };
        expect_ext_fail("bad CIDR", NULL, NULL, &g1, "not an address or prefix");
        expect_ext_fail("any as a CIDR", NULL, NULL, &g2, "not an address or prefix");
        expect_ext_fail("IPv6 tinydns location", NULL, NULL, &g3, "IPv4");
        expect_ext_fail("reserved tag in a definition", NULL, NULL, &g4, "tag name");
        expect_ext_fail("garbage tinydns location", NULL, NULL, &g5, "not an address or prefix");
        db_tag_row_t two[] = { { 3, "lan", NULL, NULL }, { 3, "wan", NULL, NULL } };
        pdns_zone_t *z = build_ext(k_ext_rows, 3, NULL, 0, two, 2, NULL, 0, NULL, 0);
        CHECK(z->failed && strstr(z->error, "two rows"));
        pdns_zone_free(z);
        /* warnings only: a row of an unknown kind, a row of no enabled record */
        db_tagdef_row_t gu = { "foo", "x", "192.0.2.0/24", NULL };
        db_tag_row_t ts[] = { { 99, "lan", NULL, NULL } };
        z = build_ext(k_ext_rows, 3, NULL, 0, ts, 1, NULL, 0, &gu, 1);
        CHECK_MSG(!z->failed && z->n_warnings == 2, "%s (%zu warnings)", z->error, z->n_warnings);
        pdns_zone_free(z);
        /* rows after pdns_zone_finish() */
        z = build_ext(k_ext_rows, 3, NULL, 0, NULL, 0, NULL, 0, NULL, 0);
        db_tag_row_t late = { 3, "lan", NULL, NULL };
        CHECK(pdns_zone_add_tags(z, &late) != 0);
        pdns_zone_free(z);
    }
    printf("X-KARIDNS-ECS-TRUSTED-RESOLVERS -> ecs-trusted-resolvers\n");
    {
        db_meta_row_t m[] = { M("X-KARIDNS-ECS-TRUSTED-RESOLVERS", "127.0.0.2, 127.0.0.5") };
        expect_settings("trusted resolvers, comma and blank", m, 1, "ecs-trusted-resolvers { 127.0.0.2; 127.0.0.5; };", 0);
        db_meta_row_t m2[] = { M("X-KARIDNS-ECS-TRUSTED-RESOLVERS", "!192.0.2.0/25"), M("x-karidns-ecs-trusted-resolvers", "192.0.2.0/24 2001:db8::/32"), M("X-KARIDNS-ECS-TRUSTED-RESOLVERS", "192.0.2.0/24") };
        expect_settings("several rows, exclusion, duplicates dropped", m2, 3, "ecs-trusted-resolvers { !192.0.2.0/25; 192.0.2.0/24; 2001:db8::/32; };", 0);
        db_meta_row_t m3[] = { M("X-KARIDNS-ECS-TRUSTED-RESOLVERS", "   ") };
        expect_settings("empty list", m3, 1, "", 0);
        db_meta_row_t bad[] = { M("X-KARIDNS-ECS-TRUSTED-RESOLVERS", "127.0.0.2 resolver.example") };
        pdns_zone_t *z = build(NULL, 0, bad, 1, NULL);
        CHECK(z->failed);
        CHECK_HAS(z->error, "X-KARIDNS-ECS-TRUSTED-RESOLVERS entry 'resolver.example'");
        pdns_zone_free(z);
        db_meta_row_t bad2[] = { M("X-KARIDNS-ECS-TRUSTED-RESOLVERS", "127.0.0.2; any") };
        z = build(NULL, 0, bad2, 1, NULL);
        CHECK(z->failed);
        pdns_zone_free(z);
        db_meta_row_t any[] = { M("X-KARIDNS-ECS-TRUSTED-RESOLVERS", "any") };
        z = build(NULL, 0, any, 1, NULL);
        CHECK(z->failed);
        pdns_zone_free(z);
    }
}

/* ------------------------------------------------------------------ limits and rejections that need many rows or a small max-zone-records */
static bool has_warning(const pdns_zone_t *z, const char *needle) {
    for (size_t i = 0; i < z->n_warnings; i++)
        if (strstr(z->warnings[i], needle)) return true;
    return false;
}

static void test_limits(void) {
    printf("limits: max-zone-records, list lengths, metadata rows, tinydns definitions, SOA rules\n");
    char text[64];
    {   /* max-zone-records counts the enabled rows (the SOA is one) and, separately, the RRs of the zone (0.7 M3: the SOA counts once, as the image has it; the AXFR counted it twice) */
        pdns_opts_t o;
        memset(&o, 0, sizeof(o));
        o.max_records = 4;
        db_record_row_t rows[4];
        for (int i = 0; i < 4; i++) {
            snprintf(text, sizeof(text), "192.0.2.%d", i + 1);
            rows[i] = R(2 + i, "a.z.test", "A", strdup(text), 300, 0);
        }
        pdns_zone_t *z = build(rows, 3, NULL, 0, &o);        /* 4 rows, 4 RRs: the limit itself is inside it (the image says n_rrs 4, the Backend accepts n_rrs <= 4) */
        CHECK_MSG(!z->failed, "%s", z->error);
        {
            rt_info_t li;
            char lw[300];
            CHECK_MSG(pdns_roundtrip(z, &li, lw, sizeof(lw)) && li.rr_count == 4, "%s", lw);
        }
        pdns_zone_free(z);
        z = build(rows, 4, NULL, 0, &o);                     /* 5 rows, 5 RRs: one more than the limit */
        CHECK(z->failed);
        if (z->failed) CHECK_MSG(strstr(z->error, "more than 4 rows (max-zone-records)") != NULL, "%s", z->error);
        pdns_zone_free(z);
        {
            db_record_row_t ent[4];
            char en[4][24];
            for (int i = 0; i < 4; i++) {
                snprintf(en[i], sizeof(en[i]), "e%d.z.test", i);
                ent[i] = R(10 + i, en[i], NULL, NULL, 0, 0);               /* an empty non-terminal is a row but no RR */
            }
            z = build(ent, 4, NULL, 0, &o);                 /* SOA and 4 ENT rows: the 5th row */
        }
        CHECK(z->failed);
        if (z->failed) CHECK_MSG(strstr(z->error, "more than 4 rows (max-zone-records)") != NULL, "%s", z->error);
        pdns_zone_free(z);
        o.max_records = 6;
        z = build(rows, 4, NULL, 0, &o);                     /* 5 rows, 5 RRs: inside the limit */
        CHECK_MSG(!z->failed, "%s", z->error);
        pdns_zone_free(z);
        for (int i = 0; i < 4; i++) free((char *)rows[i].content);
    }
    {   /* metadata: a long content is ignored with a warning; the number of rows is bounded */
        char *big = malloc(PDNS_MAX_META_CONTENT + 10);
        memset(big, 'a', PDNS_MAX_META_CONTENT + 1);
        big[PDNS_MAX_META_CONTENT + 1] = '\0';
        db_meta_row_t m[] = { M("X-KARIDNS-PROFILE", big) };
        pdns_zone_t *z = build(NULL, 0, m, 1, NULL);
        CHECK_MSG(!z->failed && has_warning(z, "longer than 4096 bytes ignored"), "%s", z->error);
        pdns_zone_free(z);
        free(big);
        pdns_zone_t *zm = pdns_zone_new("z.test", NULL);
        db_meta_row_t row = M("X-KARIDNS-PROFILE", "p");
        int last = 0;
        for (unsigned i = 0; i <= PDNS_MAX_META_ROWS && last == 0; i++) last = pdns_zone_add_meta(zm, &row);
        CHECK(last == -1 && zm->failed);
        CHECK_HAS(zm->error, "more than 65536 domainmetadata rows");
        pdns_zone_free(zm);
    }
    {   /* the lists of an ACL / key / notify kind keep 1024 entries, the rest is ignored with a warning */
        static const char *const kinds[] = { "ALLOW-AXFR-FROM", "ALLOW-DNSUPDATE-FROM", "TSIG-ALLOW-AXFR", "TSIG-ALLOW-DNSUPDATE", "ALSO-NOTIFY" };
        for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
            pdns_zone_t *z = pdns_zone_new("z.test", NULL);
            db_record_row_t soa = SOA();
            pdns_zone_add_record(z, &soa);
            for (int i = 0; i < 1030; i++) {
                char c[48];
                if (strncmp(kinds[k], "TSIG", 4) == 0) snprintf(c, sizeof(c), "key%d.example", i);
                else snprintf(c, sizeof(c), "10.%d.%d.1", i / 256, i % 256);
                db_meta_row_t m = M(kinds[k], c);
                pdns_zone_add_meta(z, &m);
            }
            pdns_zone_finish(z);
            CHECK_MSG(!z->failed && has_warning(z, "has more than 1024 entries"), "%s: %s (%zu warnings)", kinds[k], z->error, z->n_warnings);
            pdns_zone_free(z);
        }
        pdns_zone_t *z = pdns_zone_new("z.test", NULL);   /* trusted resolvers: one row may hold many entries */
        db_record_row_t soa = SOA();
        pdns_zone_add_record(z, &soa);
        for (int r = 0; r < 4; r++) {
            char *c = malloc(4096);
            size_t n = 0;
            for (int i = 0; i < 300; i++) n += (size_t)snprintf(c + n, 4096 - n, "10.%d.%d.1 ", r, i % 256);
            db_meta_row_t m = M("X-KARIDNS-ECS-TRUSTED-RESOLVERS", c);
            pdns_zone_add_meta(z, &m);
            free(c);
        }
        pdns_zone_finish(z);
        CHECK_MSG(!z->failed && has_warning(z, "X-KARIDNS-ECS-TRUSTED-RESOLVERS has more than 1024 entries"), "%s", z->error);
        pdns_zone_free(z);
    }
    {   /* the extension rows are bounded by max-zone-records too, and a tinydns location needs a code of one or two characters */
        pdns_opts_t o;
        memset(&o, 0, sizeof(o));
        o.max_records = 2;
        pdns_zone_t *z = pdns_zone_new("z.test", &o);
        db_record_row_t soa = SOA();
        pdns_zone_add_record(z, &soa);
        db_tag_row_t t = { 1, "lan", NULL, NULL };
        CHECK(pdns_zone_add_tags(z, &t) == 0 && pdns_zone_add_tags(z, &t) == 0 && pdns_zone_add_tags(z, &t) == -1);
        CHECK_HAS(z->error, "more karidns_record_tags rows than max-zone-records");
        pdns_zone_free(z);
        z = pdns_zone_new("z.test", &o);
        pdns_zone_add_record(z, &soa);
        db_tinydns_row_t d = { 1, false, 10, "l2", false, NULL };
        CHECK(pdns_zone_add_tinydns(z, &d) == 0 && pdns_zone_add_tinydns(z, &d) == 0 && pdns_zone_add_tinydns(z, &d) == -1);
        CHECK_HAS(z->error, "more karidns_record_tinydns rows than max-zone-records");
        pdns_zone_free(z);
        z = pdns_zone_new("z.test", &o);
        pdns_zone_add_record(z, &soa);
        db_tagdef_row_t g = { "location", "lan", "127.0.0.2/32", NULL };
        CHECK(pdns_zone_add_tagdef(z, &g) == 0 && pdns_zone_add_tagdef(z, &g) == 0 && pdns_zone_add_tagdef(z, &g) == -1);
        CHECK_HAS(z->error, "more karidns_zone_tagdefs rows than max-zone-records");
        pdns_zone_free(z);
        db_tagdef_row_t bad_code = { "tinydns", "abc", "127.0.0.2/32", NULL };
        z = pdns_zone_new("z.test", NULL);
        pdns_zone_add_record(z, &soa);
        CHECK(pdns_zone_add_tagdef(z, &bad_code) == -1);
        CHECK_HAS(z->error, "is not a location code");
        pdns_zone_free(z);
        z = pdns_zone_new("z.test", NULL);               /* 4096 locations are the limit of the tinydns data parser */
        pdns_zone_add_record(z, &soa);
        int rc = 0;
        for (int i = 0; i <= 4096 && rc == 0; i++) {
            char cidr[40];
            snprintf(cidr, sizeof(cidr), "10.%d.%d.0/24", i / 256, i % 256);
            db_tagdef_row_t l = { "tinydns", "l2", cidr, NULL };
            rc = pdns_zone_add_tagdef(z, &l);
        }
        CHECK(rc == -1);
        CHECK_HAS(z->error, "more than 4096 tinydns location definitions");
        pdns_zone_free(z);
        /* many prefixes of a few tags: the definition lists grow by doubling and come out in order (the rows of one tag are one definition) */
        z = pdns_zone_new("z.test", NULL);
        pdns_zone_add_record(z, &soa);
        for (int t = 0; t < 20; t++) {
            char tag[16];
            snprintf(tag, sizeof(tag), "t%d", t);
            for (int i = 0; i < 700; i++) {
                char cidr[40];
                snprintf(cidr, sizeof(cidr), "10.%d.%d.0/24", (t * 700 + i) / 256, (t * 700 + i) % 256);
                db_tagdef_row_t l = { t % 2 ? "ecs" : "location", tag, cidr, NULL };
                CHECK(pdns_zone_add_tagdef(z, &l) == 0);
            }
        }
        CHECK(pdns_zone_finish(z) == 0);
        CHECK(z->arena.bind_location_tag_count == 10 && z->arena.bind_ecs_tag_count == 10);
        CHECK(z->arena.bind_location_tags[0].cidr_count == 700 && z->arena.bind_location_tags[9].cidr_count == 700);
        CHECK(strcmp(z->arena.bind_location_tags[9].tag, "t18") == 0 && strcmp(z->arena.bind_location_tags[9].cidrs[699].cidr, "10.0.0.0/24") != 0);
        pdns_zone_free(z);
        /* two rows of karidns_record_tinydns for one record */
        db_tinydns_row_t two[] = { { 3, false, 10, "l2", false, NULL }, { 3, false, 20, "l2", false, NULL } };
        db_tagdef_row_t defs[] = { { "tinydns", "l2", "127.0.0.2/32", NULL } };
        z = build_ext(k_ext_rows, 3, NULL, 0, NULL, 0, two, 2, defs, 1);
        CHECK(z->failed);
        if (z->failed) CHECK_HAS(z->error, "two rows in karidns_record_tinydns for this record");
        pdns_zone_free(z);
    }
    {   /* the SOA row: its serial, its fields, and a presigned zone with more than one SOA */
        pdns_zone_t *z = pdns_zone_new("z.test", NULL);
        db_record_row_t soa = R(1, "z.test", "SOA", "ns1.z.test hostmaster.z.test 4294967296 7200 3600 1209600 300", 3600, 0);
        pdns_zone_add_record(z, &soa);
        pdns_zone_finish(z);
        CHECK(z->failed);
        if (z->failed) CHECK_MSG(strstr(z->error, "serial") != NULL, "%s", z->error);
        pdns_zone_free(z);
        z = pdns_zone_new("z.test", NULL);
        soa = R(1, "z.test", "SOA", "ns1.z.test hostmaster.z.test", 3600, 0);
        pdns_zone_add_record(z, &soa);
        pdns_zone_finish(z);
        CHECK(z->failed);
        if (z->failed) CHECK_MSG(strstr(z->error, "SOA") != NULL, "%s", z->error);
        pdns_zone_free(z);
        z = pdns_zone_new("z.test", NULL);
        soa = SOA();
        db_record_row_t soa2 = R(9, "z.test", "SOA", "ns2.z.test hostmaster.z.test 2024010101 7200 3600 1209600 300", 3600, 0);
        db_meta_row_t pm = M("PRESIGNED", "1");
        pdns_zone_add_record(z, &soa);
        pdns_zone_add_record(z, &soa2);
        pdns_zone_add_meta(z, &pm);
        pdns_zone_finish(z);
        CHECK(z->failed);
        if (z->failed) CHECK_MSG(strstr(z->error, "presigned zone cannot have several") != NULL, "%s", z->error);
        pdns_zone_free(z);
    }
}

/* ------------------------------------------------------------------ D1a milestone 4: the summary of a primary zone */
static void test_summary(void) {
    printf("summary of a primary zone (D1a milestone 4): settings, serial, SOA timers, flags; no rows, no digest, no gate\n");
    db_meta_row_t m[] = { M("ALLOW-AXFR-FROM", "192.0.2.1"), M("PRESIGNED", "1"), M("X-KARIDNS-CACHE", "pin") };
    pdns_zone_t *z = pdns_zone_new("s.test", NULL);
    CHECK(z != NULL);
    pdns_zone_set_summary(z, 4711, true, 7200, 3600, 1209600);
    for (size_t i = 0; i < 3; i++) pdns_zone_add_meta(z, &m[i]);
    CHECK(pdns_zone_finish(z) == 0);                         /* no SOA row: a summary needs none */
    CHECK_MSG(!z->failed, "%s", z->error);
    CHECK(z->serial == 4711);
    CHECK_HAS(z->settings, "allow-transfer { 192.0.2.1; };");
    CHECK_HAS(z->settings, "cache pin;");
    gate_seen_t g = { 0, 0, { 0 }, 0 };
    pdns_kdb_params_t p = { 2, 99, KDB_ZK_PRIMARY, NULL, test_gate, &g, NULL, 0, 0 };
    rt_buf_t b = {0};
    char err[200];
    CHECK(pdns_zone_encode_kdb(z, &p, rt_emit, &b, err, sizeof(err)) == 0 && g.calls == 0);     /* the digest gate is not asked */
    CHECK(b.n_msgs == 2);                                    /* ZONE_BEGIN and ZONE_END */
    static uint8_t fb[KDB_MAX_BODY];
    kdb_framer_t f;
    kdb_framer_init(&f, KDB_FROM_LOADER, fb, sizeof(fb));
    CHECK(kdb_framer_feed(&f, b.buf, b.len) == KDB_OK);
    kdb_frame_t fr;
    kdb_msg_t msg;
    char why[200];
    CHECK(kdb_framer_next(&f, &fr) == KDB_OK && fr.type == KDB_T_ZONE_BEGIN);
    CHECK(kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK);
    const kdb_zone_begin_t *zb = &msg.u.zone_begin;
    CHECK(zb->view == 2 && zb->source_id == 99 && zb->zone_kind == KDB_ZK_PRIMARY && zb->serial == 4711 && zb->rr_count == 0);
    CHECK((zb->flags & KDB_ZF_SUMMARY) && (zb->flags & KDB_ZF_PRESIGNED));
    CHECK(zb->has_soa_timers && zb->soa_refresh == 7200 && zb->soa_retry == 3600 && zb->soa_expire == 1209600);
    uint8_t zero[KDB_DIGEST_LEN] = { 0 };
    CHECK(memcmp(zb->digest, zero, KDB_DIGEST_LEN) == 0);
    CHECK(zb->settings.p && zb->settings.len == strlen(z->settings) && memcmp(zb->settings.p, z->settings, zb->settings.len) == 0);
    CHECK(kdb_framer_next(&f, &fr) == KDB_OK && fr.type == KDB_T_ZONE_END);
    free(b.buf);
    pdns_zone_free(z);
    {   /* without timers: tags 12..14 are absent */
        pdns_zone_t *z2 = pdns_zone_new("t.test", NULL);
        pdns_zone_set_summary(z2, 5, false, 0, 0, 0);
        CHECK(pdns_zone_finish(z2) == 0);
        rt_buf_t b2 = {0};
        CHECK(pdns_zone_encode_kdb(z2, &p, rt_emit, &b2, err, sizeof(err)) == 0);
        kdb_framer_init(&f, KDB_FROM_LOADER, fb, sizeof(fb));
        CHECK(kdb_framer_feed(&f, b2.buf, b2.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
        CHECK(kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK && !msg.u.zone_begin.has_soa_timers);
        free(b2.buf);
        pdns_zone_free(z2);
    }
}

/* D1a step 6: the apex in the summary's ZONE_BEGIN (tags 15..20): names, minimum, TTLs rounded to 2^31 - 1, the NS names as sent; only with the timers */
static void test_summary_apex(void) {
    printf("summary of a primary zone (D1a step 6): the apex, tags 15 to 20\n");
    pdns_zone_t *z = pdns_zone_new("s.test", NULL);
    pdns_zone_set_summary(z, 4711, true, 7200, 3600, 1209600);
    CHECK(pdns_zone_set_apex(z, "ns1.hosting.example.", "host.hosting.example.", 4000000000u, 900, 4294967295u, "ns1.hosting.example.\nns2.hosting.example.", NULL, 0) == 0);
    CHECK(pdns_zone_set_apex(z, "ns1.hosting.example.", "host.hosting.example.", 4000000000u, 900, 4294967295u, "ns1.hosting.example.\nns2.hosting.example.", NULL, 0) == 0);   /* (again: the first copy is freed) */
    CHECK(pdns_zone_finish(z) == 0);
    pdns_kdb_params_t p = { 2, 99, KDB_ZK_PRIMARY, NULL, NULL, NULL, NULL, 0, 0 };
    rt_buf_t b = {0};
    char err[200], why[200];
    CHECK(pdns_zone_encode_kdb(z, &p, rt_emit, &b, err, sizeof(err)) == 0);
    static uint8_t fb[KDB_MAX_BODY];
    kdb_framer_t f;
    kdb_frame_t fr;
    kdb_msg_t msg;
    kdb_framer_init(&f, KDB_FROM_LOADER, fb, sizeof(fb));
    CHECK(kdb_framer_feed(&f, b.buf, b.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
    CHECK(kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK);
    const kdb_zone_begin_t *zb = &msg.u.zone_begin;
    CHECK(zb->has_apex && strcmp(zb->soa_mname, "ns1.hosting.example.") == 0 && strcmp(zb->soa_rname, "host.hosting.example.") == 0);
    CHECK(zb->soa_minimum == 2147483647u && zb->soa_ttl == 900 && zb->ns_ttl == 2147483647u && zb->ns_count == 2);
    CHECK(zb->ns_names_len == strlen("ns1.hosting.example.\nns2.hosting.example.") && memcmp(zb->ns_names, "ns1.hosting.example.\nns2.hosting.example.", zb->ns_names_len) == 0);
    CHECK(zb->glue == NULL && zb->glue_len == 0);                      /* (no glue was given) */
    free(b.buf);
    pdns_zone_free(z);
    {   /* the glue (tag 21): copied with the apex, on the wire as given, replaced by the next call */
        static const uint8_t gl[] = { 0, 1, 0, 0, 0x0e, 0x10, 192, 0, 2, 53 };
        pdns_zone_t *zg = pdns_zone_new("g.test", NULL);
        pdns_zone_set_summary(zg, 4711, true, 7200, 3600, 1209600);
        CHECK(pdns_zone_set_apex(zg, "ns1.g.test.", "host.g.test.", 300, 900, 3600, "ns1.g.test.", gl, sizeof(gl)) == 0);
        CHECK(pdns_zone_set_apex(zg, "ns1.g.test.", "host.g.test.", 300, 900, 3600, "ns1.g.test.", gl, sizeof(gl)) == 0);
        CHECK(pdns_zone_finish(zg) == 0);
        rt_buf_t bg = {0};
        CHECK(pdns_zone_encode_kdb(zg, &p, rt_emit, &bg, err, sizeof(err)) == 0);
        kdb_framer_init(&f, KDB_FROM_LOADER, fb, sizeof(fb));
        CHECK(kdb_framer_feed(&f, bg.buf, bg.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
        CHECK(kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK);
        CHECK(msg.u.zone_begin.has_apex && msg.u.zone_begin.glue_len == sizeof(gl) && memcmp(msg.u.zone_begin.glue, gl, sizeof(gl)) == 0);
        free(bg.buf);
        pdns_zone_free(zg);
        /* the addresses: the octets of the RDATA of an A / AAAA record, 0 for anything else */
        uint8_t ad[16];
        CHECK(pdns_apex_addr(1, "192.0.2.53", ad) == 4 && ad[0] == 192 && ad[3] == 53);
        CHECK(pdns_apex_addr(28, "2001:db8::53", ad) == 16 && ad[0] == 0x20 && ad[15] == 0x53);
        CHECK(pdns_apex_addr(1, "2001:db8::53", ad) == 0 && pdns_apex_addr(28, "192.0.2.53", ad) == 0 && pdns_apex_addr(1, "192.0.2.256", ad) == 0);
        CHECK(pdns_apex_addr(1, "", ad) == 0 && pdns_apex_addr(1, NULL, ad) == 0 && pdns_apex_addr(2, "192.0.2.53", ad) == 0);
    }
    {   /* the NOTIFY addresses (tag 22, D1a step 7): copied, on the wire as given, replaced (len 0 drops them) by the next call */
        static const uint8_t na[] = { 1, 1, 192, 0, 2, 77 };
        pdns_zone_t *zn = pdns_zone_new("n.test", NULL);
        pdns_zone_set_summary(zn, 4712, true, 7200, 3600, 1209600);
        CHECK(pdns_zone_set_apex(zn, "ns1.n.test.", "host.n.test.", 300, 900, 3600, "ns1.n.test.\nns1.prov.test.", NULL, 0) == 0);
        CHECK(pdns_zone_set_notify_addrs(zn, na, sizeof(na)) == 0 && zn->sum_naddr_len == sizeof(na));
        CHECK(pdns_zone_finish(zn) == 0);
        rt_buf_t bn = {0};
        CHECK(pdns_zone_encode_kdb(zn, &p, rt_emit, &bn, err, sizeof(err)) == 0);
        kdb_framer_init(&f, KDB_FROM_LOADER, fb, sizeof(fb));
        CHECK(kdb_framer_feed(&f, bn.buf, bn.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
        CHECK(kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK);
        CHECK(msg.u.zone_begin.has_apex && msg.u.zone_begin.naddrs_len == sizeof(na) && memcmp(msg.u.zone_begin.naddrs, na, sizeof(na)) == 0);
        CHECK(pdns_zone_set_notify_addrs(zn, NULL, 0) == 0 && zn->sum_naddr == NULL && zn->sum_naddr_len == 0);
        free(bn.buf);
        pdns_zone_free(zn);
    }
    {   /* without the timers there is no apex on the wire (the Backend takes tags 15..20 with the timers only) */
        pdns_zone_t *z2 = pdns_zone_new("t.test", NULL);
        pdns_zone_set_summary(z2, 5, false, 0, 0, 0);
        CHECK(pdns_zone_set_apex(z2, "a.example.", "b.example.", 1, 2, 3, "c.example.", NULL, 0) == 0 && pdns_zone_finish(z2) == 0);
        rt_buf_t b2 = {0};
        CHECK(pdns_zone_encode_kdb(z2, &p, rt_emit, &b2, err, sizeof(err)) == 0);
        kdb_framer_init(&f, KDB_FROM_LOADER, fb, sizeof(fb));
        CHECK(kdb_framer_feed(&f, b2.buf, b2.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
        CHECK(kdb_decode(&fr, KDB_VIEWS_ANY, &msg, why, sizeof(why)) == KDB_OK && !msg.u.zone_begin.has_apex);
        free(b2.buf);
        pdns_zone_free(z2);
    }
}

/* ------------------------------------------------------------------ 0.7 M3: the loader's zone image against the Backend's, on generated zones
 *
 * Every pdns_roundtrip() of this file builds the zone as the image the loader sends, reads it through the stream, validates it as the Backend does and thaws it
 * (tests/db/pdns_roundtrip.h): the zone files of tests/zones (DNSSEC with NSEC and NSEC3 chains, presigned layouts, wildcards, delegations with glue,
 * DNAME), the corpus of one RR per type, ALIAS and LUA rules, tinydns and tag zones, SOA sets.  Here the zones are made at random, to reach the shapes that none of those
 * has: the SOA anywhere among the rows, owners with several RRsets and TTLs in one RRset (harmonized), delegations with and without glue, wildcards below wildcards, empty
 * non-terminals, long RRsets, names of the case a database may hold, every kind of record in one zone. */
static uint64_t g_gen_state = 0x9E3779B97F4A7C15ull;
static uint32_t gen_rand(void) {
    g_gen_state ^= g_gen_state << 13;
    g_gen_state ^= g_gen_state >> 7;
    g_gen_state ^= g_gen_state << 17;
    return (uint32_t)(g_gen_state >> 16);
}

#define GEN_MAX_ROWS 80
typedef struct {
    db_record_row_t rows[GEN_MAX_ROWS];
    char names[GEN_MAX_ROWS][80];
    char contents[GEN_MAX_ROWS][200];
    size_t n;
} gen_rows_t;

static void gen_add(gen_rows_t *g, const char *name, const char *type, const char *content, int64_t ttl, int64_t prio) {
    if (g->n >= GEN_MAX_ROWS) return;
    size_t i = g->n++;
    snprintf(g->names[i], sizeof(g->names[i]), "%s", name);
    snprintf(g->contents[i], sizeof(g->contents[i]), "%s", content ? content : "");
    g->rows[i] = R((int64_t)(i + 2), g->names[i], type, content ? g->contents[i] : NULL, ttl, prio);
}

static void gen_owner(char *out, size_t cap, unsigned flavour, unsigned k) {
    switch (flavour % 6) {
    case 0: snprintf(out, cap, "o%u.gen.test", k); break;
    case 1: snprintf(out, cap, "www%u.sub%u.gen.test", k, k % 3); break;
    case 2: snprintf(out, cap, "*.w%u.gen.test", k % 4); break;
    case 3: snprintf(out, cap, "x%u.w%u.gen.test", k, k % 4); break;
    case 4: snprintf(out, cap, "gen.test"); break;                                 /* the apex */
    default: snprintf(out, cap, "d%u.gen.test", k % 5); break;
    }
}

static void gen_zone_rows(gen_rows_t *g) {
    g->n = 0;
    unsigned n = 4 + gen_rand() % 40;
    for (unsigned i = 0; i < n; i++) {
        char owner[80], content[200];
        unsigned k = gen_rand() % 9, fl = gen_rand();
        gen_owner(owner, sizeof(owner), fl, k);
        int64_t ttl = (int64_t[]){ 60, 300, 300, 300, 3600, 86400 }[gen_rand() % 6];
        switch (gen_rand() % 22) {
        case 0: case 1: snprintf(content, sizeof(content), "192.0.2.%u", 1 + gen_rand() % 250); gen_add(g, owner, "A", content, ttl, 0); break;
        case 2: snprintf(content, sizeof(content), "2001:db8::%x", 1 + gen_rand() % 4000); gen_add(g, owner, "AAAA", content, ttl, 0); break;
        case 3: snprintf(content, sizeof(content), "ns%u.gen.test", gen_rand() % 6); gen_add(g, owner, "NS", content, ttl, 0); break;
        case 4: snprintf(content, sizeof(content), "mx%u.gen.test", gen_rand() % 4); gen_add(g, owner, "MX", content, ttl, (int64_t)(gen_rand() % 30)); break;
        case 5: snprintf(content, sizeof(content), "%u %u srv%u.gen.test", gen_rand() % 5, gen_rand() % 100, gen_rand() % 4); gen_add(g, owner, "SRV", content, ttl, 0 + (int64_t)(gen_rand() % 3)); break;
        case 6: snprintf(content, sizeof(content), "\"v=%u\"", gen_rand() % 1000); gen_add(g, owner, "TXT", content, ttl, 0); break;
        case 7: snprintf(content, sizeof(content), "\"a%u\" \"b%u\" \"c\"", gen_rand() % 100, gen_rand() % 100); gen_add(g, owner, "TXT", content, ttl, 0); break;
        case 8: snprintf(content, sizeof(content), "t%u.gen.test", gen_rand() % 6); { char co[80]; snprintf(co, sizeof(co), "c%u.gen.test", gen_rand() % 9); gen_add(g, co, "CNAME", content, ttl, 0); }; break;
        case 9: snprintf(content, sizeof(content), "dn%u.other.test", gen_rand() % 3); { char co[80]; snprintf(co, sizeof(co), "dn%u.gen.test", gen_rand() % 4); gen_add(g, co, "DNAME", content, ttl, 0); }; break;
        case 10: snprintf(content, sizeof(content), "p%u.gen.test", gen_rand() % 6); gen_add(g, owner, "PTR", content, ttl, 0); break;
        case 11: gen_add(g, owner, "CAA", "0 issue \"ca.example.net\"", ttl, 0); break;
        case 12: snprintf(content, sizeof(content), "1 1 %040x", gen_rand()); gen_add(g, owner, "SSHFP", content, ttl, 0); break;
        case 13: snprintf(content, sizeof(content), "3 1 1 %064x", gen_rand()); gen_add(g, owner, "TLSA", content, ttl, 0); break;
        case 14: snprintf(content, sizeof(content), "%u 8 2 %064x", 1 + gen_rand() % 60000, gen_rand()); gen_add(g, owner, "DS", content, ttl, 0); break;
        case 15: gen_add(g, owner, "HINFO", "\"x86\" \"unix\"", ttl, 0); break;
        case 16: gen_add(g, owner, "NAPTR", "100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.net!\" .", ttl, 0); break;
        case 17: gen_add(g, owner, NULL, NULL, 0, 0); break;                     /* an empty non-terminal row */
        case 18: gen_add(g, owner, "TXT", "\"a\\\"b\\\\c\\032d\"", ttl, 0); break;   /* quote, backslash and a decimal escape inside a character-string */
        case 19: snprintf(content, sizeof(content), "\\# 4 %08x", gen_rand()); gen_add(g, owner, "TYPE65280", content, ttl, 0); break;
        case 20: gen_add(g, "gen.test", "NS", "ns1.gen.test", ttl, 0); gen_add(g, "ns1.gen.test", "A", "192.0.2.53", ttl, 0); break;
        default: snprintf(content, sizeof(content), "192.0.2.%u", 1 + gen_rand() % 250); gen_add(g, "ns.d1.gen.test", "A", content, ttl, 0); gen_add(g, "d1.gen.test", "NS", "ns.d1.gen.test", ttl, 0); break;
        }
    }
}

static void test_image_generated(void) {
    printf("zone images: the loader's image against the Backend's on generated zones\n");
    unsigned made = 0, failed_zones = 0, with_soa_late = 0, big = 0;
    gen_rows_t *g = malloc(sizeof(*g));
    for (unsigned iter = 0; iter < 600 && g; iter++) {
        gen_zone_rows(g);
        pdns_zone_t *z = pdns_zone_new("gen.test", NULL);
        if (!z) { CHECK(!"zone"); break; }
        /* the SOA row among the others: first, last, or anywhere (the reader keeps the order of the rows; the Backend's stream opens with the SOA) */
        size_t at = gen_rand() % (g->n + 1);
        if (at) with_soa_late++;
        db_record_row_t soa = R(at ? g->rows[at - 1].id : 1, "gen.test", "SOA", "ns1.gen.test hostmaster.gen.test 2024010101 7200 3600 1209600 300", 3600, 0);
        for (size_t i = 0; i <= g->n; i++) {
            if (i == at) pdns_zone_add_record(z, &soa);
            if (i < g->n) pdns_zone_add_record(z, &g->rows[i]);
        }
        if (pdns_zone_finish(z) != 0) {                   /* (a CNAME beside other data, a bad row: the reader refuses it, as it should) */
            failed_zones++;
            pdns_zone_free(z);
            continue;
        }
        made++;
        if (z->arena.count > 40) big++;
        rt_info_t info;
        char why[400];
        CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "generated zone %u (%zu RRs, SOA at %zu): %s", iter, z->arena.count, at, why);
        pdns_zone_free(z);
    }
    free(g);
    {   /* RDATA the Backend keeps as octets although the type is decoded to text fields: a NUL in a character-string, more character-strings than the fields hold */
        char *many = malloc(8192), *p;
        if (many) {
            p = many;
            for (int i = 0; i < 300; i++) p += sprintf(p, "\"s%d\" ", i);
            db_record_row_t rows[] = { R(2, "many.z.test", "TXT", many, 300, 0), R(3, "nul.z.test", "TXT", "\"a\\000b\"", 300, 0), R(4, "nul.z.test", "TXT", "\"plain\"", 300, 0) };
            pdns_zone_t *z = build(rows, 3, NULL, 0, NULL);
            rt_info_t info;
            char why[400];
            printf("  TXT with 300 strings and with a NUL: %s\n", z->failed ? z->error : "accepted");
            if (!z->failed) CHECK_MSG(pdns_roundtrip(z, &info, why, sizeof(why)), "%s", why);
            pdns_zone_free(z);
            free(many);
        }
    }
    printf("  %u zones built and compared, %u refused by the reader, the SOA was not the first row in %u, %u of more than 40 RRs\n", made, failed_zones, with_soa_late, big);
    CHECK(made > 200 && with_soa_late > 100);
}


/* ------------------------------------------------------------------ 0.8 A10: catalog zone producer (RFC 9432) */
static db_member_row_t CM(int64_t id, const char *name, const char *type, const char *catalog, const char *options) {
    db_member_row_t m;
    memset(&m, 0, sizeof(m));
    m.zone.id = id;
    m.zone.name = name;
    m.zone.type = type;
    m.zone.catalog = catalog;
    m.zone.soa_content = "ns.m.test host.m.test 1 7200 3600 1209600 300";
    m.options = options;
    return m;
}

static db_record_row_t cat_soa(const char *content) {
    return R(1, "cat.test", "SOA", content, 3600, 0);
}

/* is there a record of this type (and owner, if given) whose RDATA is what the zone file parser makes of `text`? */
static bool cat_has(const pdns_zone_t *z, const char *owner, const char *type, const char *text) {
    char want[4096], got[4096];
    if (!file_rdata_hex(type, text, want, sizeof(want))) return false;
    for (size_t i = 0; i < z->arena.count; i++) {
        const dns_record_t *r = &z->arena.records[i];
        if (strcasecmp(r->type, type) != 0 || (owner && !domain_names_match_ci(r->name, owner))) continue;
        rdata_hex(z, i, got, sizeof(got));
        if (strcmp(got, want) == 0) return true;
    }
    return false;
}
/* the records of this type whose owner starts with prefix */
static size_t cat_count(const pdns_zone_t *z, const char *prefix, const char *type) {
    size_t n = 0;
    for (size_t i = 0; i < z->arena.count; i++)
        if ((!type || strcasecmp(z->arena.records[i].type, type) == 0) && strncasecmp(z->arena.records[i].name, prefix, strlen(prefix)) == 0) n++;
    return n;
}

/* the generated zone text of a catalog with these members (NULL: it failed); the catalog is kept in *out */
static pdns_zone_t *cat_zone(pdns_catalog_t *c, uint32_t serial) {
    pdns_zone_t *z = pdns_zone_new("cat.test", NULL);
    if (!z) return NULL;
    if (pdns_catalog_fill(c, z, serial) != 0 || pdns_zone_finish(z) != 0) {
        printf("  catalog zone failed: %s\n", z->error);
        pdns_zone_free(z);
        return NULL;
    }
    return z;
}

static void test_catalog(void) {
    printf("catalog producer (A10)\n");
    /* ---- the PowerDNS 5.1.4 unique labels (A10.6: live AXFR of pdns_server 5.1.4, reproduced byte for byte) ---- */
    static const struct { const char *name; int64_t id; const char *label; } gold[] = {
        { "m1.test.", 2, "1e0v357tftstvou58hu47pv2plst2nfc" },
        { "MixedCase.TEST.", 3, "b9bno1u8j288af2jni30njme9uld4qid" },
        { "m300.test.", 300, "1el7j7h7840fge37o3li6m8dutekd8bq" },
        { "prodmember.test.", 305, "maaosfefpbg175h2pbk6sn1a7p27eelt" },
        { "consumerkey.test.", 307, "l2asl7eia8i9qnpv17p00mc9opqq6s6u" },
        { "coo-trail.test.", 308, "l7v0qv2ohojdhq4koo6up4h7pavo1jle" },
        { "m70000.test.", 70000, "89ob4n8ku9n897j5k1i2uanl241h8esq" },
    };
    for (size_t i = 0; i < sizeof(gold) / sizeof(gold[0]); i++) {
        char lab[33];
        CHECK(pdns_catalog_default_unique(gold[i].name, gold[i].id, lab));
        CHECK_STR(lab, gold[i].label);
    }
    char lab[33];
    CHECK(!pdns_catalog_default_unique(NULL, 1, lab));

    /* ---- the golden catalog: producer cat.test id 1 with the members of the PowerDNS run ---- */
    pdns_catalog_t *c = pdns_catalog_new("cat.test");
    CHECK(c != NULL);
    CHECK(pdns_catalog_new("") == NULL && pdns_catalog_new(NULL) == NULL);
    db_record_row_t soa = cat_soa("ns1.cat.test host.cat.test 7 7200 3600 1209600 300");
    db_record_row_t ns = R(2, "cat.test", "NS", "ns1.cat.test", 3600, 0);
    db_record_row_t junk1 = R(3, "version.cat.test", "TXT", "\"9\"", 60, 0);       /* ignored: the version is synthesized */
    db_record_row_t junk2 = R(4, "a.cat.test", "A", "192.0.2.1", 60, 0);
    db_record_row_t off = R(5, "cat.test", "NS", "ns2.cat.test", 3600, 0);
    off.disabled = true;
    CHECK(pdns_catalog_add_own(c, &soa) == 0 && pdns_catalog_add_own(c, &ns) == 0 && pdns_catalog_add_own(c, &junk1) == 0 && pdns_catalog_add_own(c, &junk2) == 0 &&
          pdns_catalog_add_own(c, &off) == 0);
    db_member_row_t ms[] = {
        CM(2, "m1.test", "MASTER", "cat.test", NULL),
        CM(3, "MixedCase.TEST", "MASTER", "CAT.test.", NULL),                                  /* the catalog name matches in any case, with the dot */
        CM(300, "m300.test", "MASTER", "cat.test", "{\"producer\":{\"coo\":\"other.test\",\"group\":[\"g2\",\"g1\",\"g1\",\"with space\",\"q\\\\x\"]}}"),
        CM(305, "prodmember.test", "PRODUCER", "cat.test", NULL),
        CM(307, "consumerkey.test", "MASTER", "cat.test", "{\"consumer\":{\"group\":[\"x\"]},\"other\":1}"),         /* only "producer" counts */
        CM(308, "coo-trail.test", "MASTER", "cat.test", "{\"producer\":{\"coo\":\"cooz.test.\"}}"),
        CM(4, "sub.m2.test", "MASTER", "cat.test", "{\"producer\":{\"unique\":\"myunique\"}}"),
        CM(9, "native.test", "NATIVE", "cat.test", NULL),                                       /* PowerDNS lists MASTER and PRODUCER only */
        CM(10, "slave.test", "SLAVE", "cat.test", NULL),
        CM(11, "elsewhere.test", "MASTER", "other.test", NULL),                                 /* another catalog */
        CM(12, "nocat.test", "MASTER", NULL, NULL),
    };
    for (size_t i = 0; i < sizeof(ms) / sizeof(ms[0]); i++) CHECK(pdns_catalog_add_member(c, &ms[i]) == 0);
    db_member_row_t nosoa = CM(13, "nosoa.test", "MASTER", "cat.test", NULL);
    nosoa.zone.soa_content = NULL;
    db_member_row_t self = CM(14, "cat.test", "PRODUCER", "cat.test", NULL);
    CHECK(pdns_catalog_add_member(c, &nosoa) == 0 && pdns_catalog_add_member(c, &self) == 0);
    char err[300];
    CHECK(pdns_catalog_finish(c, err, sizeof(err)) == 0);
    CHECK_MSG(pdns_catalog_n_members(c) == 7, "members %zu skipped %zu", pdns_catalog_n_members(c), pdns_catalog_n_skipped(c));
    for (size_t i = 0; i < pdns_catalog_n_warnings(c) && pdns_catalog_n_members(c) != 7; i++) printf("    warning: %s\n", pdns_catalog_warning(c, i));
    CHECK(pdns_catalog_n_excluded(c) == 2);
    CHECK(pdns_catalog_n_skipped(c) == 2);                                                      /* no SOA, self */
    CHECK(pdns_catalog_n_ignored(c) == 2);                                                      /* the version TXT and the A record of P (the disabled row is none) */
    uint32_t dbs = 0;
    CHECK(pdns_catalog_db_serial(c, &dbs) && dbs == 7);
    bool w_native = false, w_self = false, w_nosoa = false;
    for (size_t i = 0; i < pdns_catalog_n_warnings(c); i++) {
        const char *w = pdns_catalog_warning(c, i);
        w_native |= strstr(w, "native.test") && strstr(w, "change the type to MASTER") != NULL;
        w_self |= strstr(w, "itself") != NULL;
        w_nosoa |= strstr(w, "no enabled apex SOA") != NULL;
    }
    CHECK(w_native && w_self && w_nosoa);
    pdns_zone_t *z = cat_zone(c, 9);
    CHECK(z != NULL);
    if (z) {
        CHECK(cat_has(z, "cat.test.", "SOA", "ns1.cat.test. host.cat.test. 9 7200 3600 1209600 300"));
        CHECK(cat_has(z, "cat.test.", "NS", "ns1.cat.test."));
        CHECK(cat_has(z, "version.cat.test.", "TXT", "\"2\""));
        CHECK(cat_count(z, "version.", "TXT") == 1 && !cat_has(z, NULL, "TXT", "\"9\"") && cat_count(z, "a.cat.test.", NULL) == 0);        /* the other rows of P are not served */
        CHECK(cat_has(z, "1e0v357tftstvou58hu47pv2plst2nfc.zones.cat.test.", "PTR", "m1.test."));
        CHECK(cat_has(z, "b9bno1u8j288af2jni30njme9uld4qid.zones.cat.test.", "PTR", "MixedCase.TEST."));
        CHECK(cat_has(z, "1el7j7h7840fge37o3li6m8dutekd8bq.zones.cat.test.", "PTR", "m300.test."));
        CHECK(cat_has(z, "coo.1el7j7h7840fge37o3li6m8dutekd8bq.zones.cat.test.", "PTR", "other.test."));
        CHECK(cat_has(z, "group.1el7j7h7840fge37o3li6m8dutekd8bq.zones.cat.test.", "TXT", "\"g1\""));
        CHECK(cat_has(z, "group.1el7j7h7840fge37o3li6m8dutekd8bq.zones.cat.test.", "TXT", "\"g2\""));
        CHECK(cat_has(z, "group.1el7j7h7840fge37o3li6m8dutekd8bq.zones.cat.test.", "TXT", "\"q\\\\x\""));
        CHECK(cat_has(z, "group.1el7j7h7840fge37o3li6m8dutekd8bq.zones.cat.test.", "TXT", "\"with space\""));
        CHECK(cat_count(z, "group.1el7j7h7840fge37o3li6m8dutekd8bq", "TXT") == 4);        /* g1 twice in the options, once in the zone */
        CHECK(cat_has(z, "maaosfefpbg175h2pbk6sn1a7p27eelt.zones.cat.test.", "PTR", "prodmember.test."));
        CHECK(cat_has(z, "group.maaosfefpbg175h2pbk6sn1a7p27eelt.zones.cat.test.", "TXT", "\"pdns-member-catalog\""));   /* A10-P2 */
        CHECK(cat_has(z, "l2asl7eia8i9qnpv17p00mc9opqq6s6u.zones.cat.test.", "PTR", "consumerkey.test."));
        CHECK(cat_count(z, "group.l2asl7eia8i9qnpv17p00mc9opqq6s6u", NULL) == 0);
        CHECK(cat_has(z, "coo.l7v0qv2ohojdhq4koo6up4h7pavo1jle.zones.cat.test.", "PTR", "cooz.test."));
        CHECK(cat_has(z, "myunique.zones.cat.test.", "PTR", "sub.m2.test."));
        CHECK(!cat_has(z, NULL, "PTR", "native.test.") && !cat_has(z, NULL, "PTR", "slave.test.") && !cat_has(z, NULL, "PTR", "elsewhere.test.") && !cat_has(z, NULL, "PTR", "nosoa.test.") && !cat_has(z, NULL, "PTR", "cat.test."));
        CHECK(z->serial == 9);
        pdns_zone_free(z);
    }
    /* the digest does not depend on the serial, and moves with the content */
    uint8_t d0[KDB_DIGEST_LEN];
    memcpy(d0, pdns_catalog_digest(c), sizeof(d0));
    const uint64_t st0 = pdns_catalog_member_stamp(c);
    pdns_catalog_free(c);
    {
        pdns_catalog_t *c2 = pdns_catalog_new("cat.test");
        db_record_row_t soa2 = cat_soa("ns1.cat.test   host.cat.test 99999 7200 3600 1209600 300");      /* another serial and spacing: the same content */
        pdns_catalog_add_own(c2, &soa2);
        pdns_catalog_add_own(c2, &ns);
        for (size_t i = ms[0].zone.id ? 0 : 0; i < sizeof(ms) / sizeof(ms[0]); i++) pdns_catalog_add_member(c2, &ms[sizeof(ms) / sizeof(ms[0]) - 1 - i]);       /* (any order) */
        pdns_catalog_add_member(c2, &nosoa);
        pdns_catalog_add_member(c2, &self);
        CHECK(pdns_catalog_finish(c2, err, sizeof(err)) == 0);
        CHECK(memcmp(pdns_catalog_digest(c2), d0, sizeof(d0)) == 0);
        CHECK(pdns_catalog_member_stamp(c2) == st0);
        db_member_row_t extra = CM(20, "added.test", "MASTER", "cat.test", NULL);
        pdns_catalog_add_member(c2, &extra);
        pdns_catalog_t *c3 = c2;
        CHECK(pdns_catalog_finish(c3, err, sizeof(err)) == 0);                               /* (already finished: nothing changes) */
        pdns_catalog_free(c2);
        c2 = pdns_catalog_new("cat.test");
        pdns_catalog_add_own(c2, &soa);
        pdns_catalog_add_own(c2, &ns);
        for (size_t i = 0; i < sizeof(ms) / sizeof(ms[0]); i++) pdns_catalog_add_member(c2, &ms[i]);
        pdns_catalog_add_member(c2, &extra);
        CHECK(pdns_catalog_finish(c2, err, sizeof(err)) == 0);
        CHECK(memcmp(pdns_catalog_digest(c2), d0, sizeof(d0)) != 0 && pdns_catalog_member_stamp(c2) != st0 && pdns_catalog_n_members(c2) == 8);
        pdns_catalog_free(c2);
    }

    /* ---- the rules for the odd cases ---- */
    c = pdns_catalog_new("cat.test");
    db_member_row_t odd[] = {
        CM(21, "a.test", "MASTER", "cat.test", "{\"producer\":{\"unique\":\"two.labels\"}}"),                  /* not one label: the member is left out */
        CM(22, "b.test", "MASTER", "cat.test", "{\"producer\":{\"unique\":\"\"}}"),
        CM(23, "c.test", "MASTER", "cat.test", "{\"producer\":{\"unique\":7}}"),
        CM(24, "d.test", "MASTER", "cat.test", "{\"producer\":{\"coo\":\"\",\"group\":\"notarray\"}}"),       /* an empty coo is never PTR . ; a group that is no array is dropped */
        CM(25, "e.test", "MASTER", "cat.test", "{\"producer\": {\"group\":[1,\"ok\",null]}"),                 /* malformed JSON: no properties */
        CM(26, "f.test", "MASTER", "cat.test", "[1,2]"),
        CM(27, "g.test", "MASTER", "cat.test", "{\"producer\":{\"unique\":\"same\"}}"),                       /* the same unique twice: neither is listed */
        CM(28, "h.test", "MASTER", "cat.test", "{\"producer\":{\"unique\":\"SAME\"}}"),
        CM(29, "i.test", "MASTER", "cat.test", "{\"producer\":{\"coo\":\"bad name!\"}}"),
        CM(30, "j.test", "MASTER", "cat.test", "{\"producer\":[1]}"),
        CM(31, "k.test", "MASTER", "cat.test", "{\"producer\":{\"unique\":\"first\",\"unique\":\"second\"}}"),    /* the last key wins */
        CM(32, "A.test", "MASTER", "cat.test", NULL),                                                          /* the same name as a.test but for the case: once */
    };
    for (size_t i = 0; i < sizeof(odd) / sizeof(odd[0]); i++) CHECK(pdns_catalog_add_member(c, &odd[i]) == 0);
    CHECK(pdns_catalog_add_own(c, &soa) == 0);
    CHECK(pdns_catalog_finish(c, err, sizeof(err)) == 0);
    /* listed: d, e, f, i, j, k, and A.test (a.test was left out for its unique); not: b, c, g, h; the name twice */
    CHECK_MSG(pdns_catalog_n_members(c) == 7, "members %zu", pdns_catalog_n_members(c));
    z = cat_zone(c, 5);
    CHECK(z != NULL);
    if (z) {
        CHECK(cat_has(z, NULL, "PTR", "d.test."));
        CHECK(cat_has(z, NULL, "PTR", "e.test."));
        CHECK(cat_has(z, NULL, "PTR", "f.test."));
        CHECK(cat_has(z, NULL, "PTR", "i.test."));
        CHECK(cat_has(z, NULL, "PTR", "j.test."));
        CHECK(cat_has(z, "second.zones.cat.test.", "PTR", "k.test."));
        CHECK(cat_count(z, "first.zones", NULL) == 0);
        CHECK(!cat_has(z, NULL, "PTR", "b.test.") && !cat_has(z, NULL, "PTR", "c.test.") && !cat_has(z, NULL, "PTR", "g.test.") && !cat_has(z, NULL, "PTR", "h.test."));
        CHECK(cat_count(z, "coo.", NULL) == 0);          /* no coo at all: the empty and the bad one are dropped */
        CHECK(cat_count(z, "group.", NULL) == 0);
        CHECK(cat_has(z, "cat.test.", "NS", "invalid."));                                           /* no NS row: the single NS "invalid." (RFC 9432 4) */
        pdns_zone_free(z);
    }
    CHECK(pdns_catalog_n_skipped(c) >= 5);
    pdns_catalog_free(c);

    /* the case of a unique id is kept (PowerDNS 5.1.4: `MyU.test` with unique "MyUnique" is listed as MyUnique) */
    c = pdns_catalog_new("cat.test");
    {
        db_member_row_t myu = CM(306, "MyU.test", "MASTER", "cat.test", "{\"producer\":{\"unique\":\"MyUnique\"}}");
        CHECK(pdns_catalog_add_own(c, &soa) == 0 && pdns_catalog_add_member(c, &myu) == 0 && pdns_catalog_finish(c, err, sizeof(err)) == 0);
        z = cat_zone(c, 5);
        CHECK(z != NULL && cat_has(z, "MyUnique.zones.cat.test.", "PTR", "MyU.test."));
        pdns_zone_free(z);
    }
    pdns_catalog_free(c);

    /* the producer needs its SOA */
    c = pdns_catalog_new("cat.test");
    CHECK(pdns_catalog_finish(c, err, sizeof(err)) == -2);
    CHECK_HAS(err, "no enabled apex SOA");
    pdns_catalog_free(c);
    c = pdns_catalog_new("cat.test");
    db_record_row_t badsoa = cat_soa("ns1.cat.test host.cat.test x 7200 3600 1209600 300");
    pdns_catalog_add_own(c, &badsoa);
    CHECK(pdns_catalog_finish(c, err, sizeof(err)) == -2);
    CHECK_HAS(err, "no readable serial");
    pdns_catalog_free(c);

    /* names at the limit of 255 octets (RFC 1035 2.3.4): each owner the catalog makes, one octet that fits and one that does not.  The catalog as a whole is refused for `version.<P>` alone, and
     * with that reason: an owner that is made has no row in the database that could be named */
    {
        const struct { size_t wire; const char *type, *options; int finish; size_t members; } lim[] = {
            { 247, "MASTER", NULL, 0, 0 }, { 248, "MASTER", NULL, -2, 0 },                                                      /* version. (8) */
            { 255 - 33 - 6, "MASTER", NULL, 0, 1 }, { 255 - 33 - 6 + 1, "MASTER", NULL, 0, 0 },                                 /* <32 octets>.zones. */
            { 255 - 33 - 6 - 4, "MASTER", "{\"producer\":{\"coo\":\"new.test\"}}", 0, 1 }, { 255 - 33 - 6 - 3, "MASTER", "{\"producer\":{\"coo\":\"new.test\"}}", 0, 0 },
            { 255 - 33 - 6 - 6, "MASTER", "{\"producer\":{\"group\":[\"g\"]}}", 0, 1 }, { 255 - 33 - 6 - 5, "MASTER", "{\"producer\":{\"group\":[\"g\"]}}", 0, 0 },
            { 255 - 33 - 6 - 5, "MASTER", "{\"producer\":{\"coo\":\"new.test\",\"group\":[\"g\"]}}", 0, 0 },
            { 255 - 33 - 6 - 6, "PRODUCER", NULL, 0, 1 }, { 255 - 33 - 6 - 5, "PRODUCER", NULL, 0, 0 },
        };
        for (size_t i = 0; i < sizeof(lim) / sizeof(lim[0]); i++) {
            char p[256];
            size_t left = lim[i].wire - 1, o = 0;                                             /* labels of 50 and the rest, without the root */
            while (left) {
                const size_t l = left > 53 ? 51 : left;
                memset(p + o, 'a', l - 1);
                o += l - 1;
                p[o++] = '.';
                left -= l;
            }
            p[o - 1] = '\0';
            c = pdns_catalog_new(p);
            CHECK(c != NULL);
            if (!c) continue;
            db_record_row_t ps = cat_soa("ns1.cat.test host.cat.test 7 7200 3600 1209600 300");
            ps.name = p;
            db_member_row_t m = CM(500, "m.test", lim[i].type, p, lim[i].options);
            CHECK(pdns_catalog_add_own(c, &ps) == 0 && pdns_catalog_add_member(c, &m) == 0);
            const int fr = pdns_catalog_finish(c, err, sizeof(err));
            CHECK_MSG(fr == lim[i].finish && pdns_catalog_n_members(c) == lim[i].members && pdns_catalog_n_skipped(c) == 1 - lim[i].members, "a producer of %zu octets, case %zu: finish %d, %zu member(s), %zu left out",
                      lim[i].wire, i, fr, pdns_catalog_n_members(c), pdns_catalog_n_skipped(c));
            if (fr == -2) CHECK_HAS(err, "the name of the catalog producer zone is too long: 'version.<name>'");
            else if (!lim[i].members) CHECK(pdns_catalog_n_warnings(c) == 1 && strstr(pdns_catalog_warning(c, 0), "zone 'm.test.' (domains.id 500): its node name in the catalog is too long; not listed") != NULL);
            if (fr == 0) {
                z = pdns_zone_new(p, NULL);
                CHECK(z != NULL && pdns_catalog_fill(c, z, 5) == 0 && pdns_zone_finish(z) == 0);
                if (z && z->failed) printf("  %s\n", z->error);
                pdns_zone_free(z);
            }
            pdns_catalog_free(c);
        }
        /* a made row over max-zone-records: the reason without a row */
        c = pdns_catalog_new("cat.test");
        db_member_row_t m = CM(500, "m.test", "MASTER", "cat.test", NULL);
        CHECK(pdns_catalog_add_own(c, &soa) == 0 && pdns_catalog_add_member(c, &m) == 0 && pdns_catalog_finish(c, err, sizeof(err)) == 0);
        pdns_opts_t few = { 0, 3, 0, 0 };
        z = pdns_zone_new("cat.test", &few);
        CHECK(z != NULL && pdns_catalog_fill(c, z, 5) == -1);
        if (z) {
            CHECK(strcmp(z->error, "zone 'cat.test.': more than 3 rows (max-zone-records)") == 0 && !z->error_has_row);
            pdns_zone_free(z);
        }
        pdns_catalog_free(c);
    }

    /* a member name that cannot be written in a zone file line ('$' first): not listed, said so */
    c = pdns_catalog_new("cat.test");
    {
        db_member_row_t dol = CM(401, "\\$dollar.test", "MASTER", "cat.test", NULL);
        db_member_row_t okm = CM(402, "ok.test", "MASTER", "cat.test", NULL);
        CHECK(pdns_catalog_add_own(c, &soa) == 0 && pdns_catalog_add_member(c, &dol) == 0 && pdns_catalog_add_member(c, &okm) == 0);
        CHECK(pdns_catalog_finish(c, err, sizeof(err)) == 0 && pdns_catalog_n_members(c) == 1 && pdns_catalog_n_skipped(c) == 1);
        bool wd = false;
        for (size_t i = 0; i < pdns_catalog_n_warnings(c); i++) wd |= strstr(pdns_catalog_warning(c, i), "starts with '$'") != NULL;
        CHECK(wd);
    }
    pdns_catalog_free(c);

    /* several NS rows of the producer: all of them, in a fixed order whatever the order of the rows */
    c = pdns_catalog_new("cat.test");
    {
        db_record_row_t n1 = soa, n2 = soa;
        n1.id = 71; n1.type = "NS"; n1.content = "ns2.cat.test"; n1.ttl = 300;
        n2.id = 72; n2.type = "NS"; n2.content = "ns1.cat.test"; n2.ttl = 300;
        CHECK(pdns_catalog_add_own(c, &soa) == 0 && pdns_catalog_add_own(c, &n1) == 0 && pdns_catalog_add_own(c, &n2) == 0);
        CHECK(pdns_catalog_finish(c, err, sizeof(err)) == 0);
        z = cat_zone(c, 5);
        CHECK(z != NULL && cat_has(z, "cat.test.", "NS", "ns1.cat.test.") && cat_has(z, "cat.test.", "NS", "ns2.cat.test."));
        pdns_zone_free(z);
    }
    pdns_catalog_free(c);

    /* ---- the options reader on its own ---- */
    pdns_catalog_props_t p;
    CHECK(pdns_catalog_options_parse("{\"producer\":{\"unique\":\"a-b_c\",\"coo\":\"New.Test\",\"group\":[\"\\u00e9\",\"b\",\"a\",\"b\"]}}", &p) == 0);
    CHECK(!p.json_bad && !p.unique_bad && p.unique && strcmp(p.unique, "a-b_c") == 0 && p.coo && strcmp(p.coo, "New.Test.") == 0);
    CHECK(p.n_group == 3 && strcmp(p.group[0], "a") == 0 && strcmp(p.group[1], "b") == 0 && strcmp(p.group[2], "\xc3\xa9") == 0);
    pdns_catalog_props_free(&p);
    CHECK(pdns_catalog_options_parse("", &p) == 0 && !p.json_bad && !p.unique && !p.coo);
    CHECK(pdns_catalog_options_parse(NULL, &p) == 0 && !p.json_bad);
    CHECK(pdns_catalog_options_parse("{}", &p) == 0 && !p.json_bad);
    CHECK(pdns_catalog_options_parse("{\"a\":[1,2,{\"b\":[]}],\"producer\":{}}", &p) == 0 && !p.json_bad);
    static const char *const bad[] = { "{", "{\"producer\":", "{\"producer\":{\"unique\":\"x\"", "nul", "{\"a\":01}", "{\"a\":\"\\x\"}", "{\"a\":\"\\ud800\"}", "{\"a\":\"\\u0000\"}",
                                       "{\"a\":\"\t\"}", "{} x", "{\"a\":1.}", "{\"a\":-}", "{\"a\":tru}", "{'a':1}", "{\"a\":[1,]}", "{\"a\" 1}", "\"str\"" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        CHECK_MSG(pdns_catalog_options_parse(bad[i], &p) == 0 && p.json_bad && !p.unique && !p.coo && p.n_group == 0, "bad[%zu] = %s", i, bad[i]);
        pdns_catalog_props_free(&p);
    }
    {   /* deep nesting is refused, not recursed into without bound */
        char deep[400];
        size_t o = 0;
        o += (size_t)snprintf(deep + o, sizeof(deep) - o, "{\"a\":");
        for (int i = 0; i < 60; i++) deep[o++] = '[';
        for (int i = 0; i < 60; i++) deep[o++] = ']';
        deep[o++] = '}';
        deep[o] = '\0';
        CHECK(pdns_catalog_options_parse(deep, &p) == 0 && p.json_bad);
        pdns_catalog_props_free(&p);
    }
    {   /* a text above the bound; an overlong group; more groups than are kept */
        size_t n = PDNS_CATALOG_OPTIONS_MAX + 10;
        char *big = malloc(n + 1);
        memset(big, ' ', n);
        big[n] = '\0';
        big[0] = '{';
        big[n - 1] = '}';
        CHECK(pdns_catalog_options_parse(big, &p) == 0 && p.json_bad);
        pdns_catalog_props_free(&p);
        free(big);
        char lg[1000];
        size_t o = (size_t)snprintf(lg, sizeof(lg), "{\"producer\":{\"group\":[\"");
        for (int i = 0; i < 256; i++) lg[o++] = 'x';
        o += (size_t)snprintf(lg + o, sizeof(lg) - o, "\",\"ok\"]}}");
        CHECK(pdns_catalog_options_parse(lg, &p) == 0 && !p.json_bad && p.n_group == 1 && strcmp(p.group[0], "ok") == 0 && p.warn[0]);
        pdns_catalog_props_free(&p);
        char *many = malloc(20000);
        size_t m = (size_t)snprintf(many, 20000, "{\"producer\":{\"group\":[");
        for (int i = 0; i < 100; i++) m += (size_t)snprintf(many + m, 20000 - m, "%s\"g%03d\"", i ? "," : "", i);
        snprintf(many + m, 20000 - m, "]}}");
        CHECK(pdns_catalog_options_parse(many, &p) == 0 && p.n_group == PDNS_CATALOG_GROUPS_MAX);
        pdns_catalog_props_free(&p);
        free(many);
    }
    CHECK(pdns_catalog_unique_ok("abc") && pdns_catalog_unique_ok("A-b_9") && !pdns_catalog_unique_ok("") && !pdns_catalog_unique_ok("a.b") && !pdns_catalog_unique_ok("a b") &&
          !pdns_catalog_unique_ok("a\\b") && !pdns_catalog_unique_ok("a\"b") && !pdns_catalog_unique_ok("a;b") && !pdns_catalog_unique_ok("a@b") && !pdns_catalog_unique_ok(NULL));
    /* L1: a `*` would make the node `*.zones.<catalog>`, a wildcard that answers for every name below zones. (RFC 4592) */
    CHECK(!pdns_catalog_unique_ok("*") && !pdns_catalog_unique_ok("a*b") && !pdns_catalog_unique_ok("*a") && !pdns_catalog_unique_ok("a*") && pdns_catalog_unique_ok("a-b"));
    CHECK(pdns_catalog_options_parse("{\"producer\":{\"unique\":\"*\"}}", &p) == 0 && p.unique_bad && !p.json_bad);
    pdns_catalog_props_free(&p);
    /* L2: an empty group is dropped with a warning, not made a `TXT ""` */
    CHECK(pdns_catalog_options_parse("{\"producer\":{\"group\":[\"\",\"ok\",\"\"]}}", &p) == 0 && !p.json_bad && p.n_group == 1 && strcmp(p.group[0], "ok") == 0 && strstr(p.warn, "empty group"));
    pdns_catalog_props_free(&p);
    CHECK(pdns_catalog_options_parse("{\"producer\":{\"group\":[\"\"]}}", &p) == 0 && p.n_group == 0 && strstr(p.warn, "empty group"));
    pdns_catalog_props_free(&p);
    {
        char l64[65];
        memset(l64, 'a', 64);
        l64[64] = '\0';
        CHECK(!pdns_catalog_unique_ok(l64));
        l64[63] = '\0';
        CHECK(pdns_catalog_unique_ok(l64));
    }

    /* ---- a catalog name that is far too long for the nodes it needs: the member is left out, the catalog stays ---- */
    {
        char longp[260];
        snprintf(longp, sizeof(longp), "%.60s.%.60s.%.60s.%.40s.test", "a123456789a123456789a123456789a123456789a123456789a123456789", "b123456789b123456789b123456789b123456789b123456789b123456789",
                 "c123456789c123456789c123456789c123456789c123456789c123456789", "d123456789d123456789d123456789d123456789");
        c = pdns_catalog_new(longp);
        CHECK(c != NULL);
        if (c) {
            db_member_row_t lm = CM(40, "m.test", "MASTER", longp, NULL);
            CHECK(pdns_catalog_add_member(c, &lm) == 0);
            CHECK(pdns_catalog_n_skipped(c) == 1 && strstr(pdns_catalog_warning(c, 0), "too long") != NULL);
            pdns_catalog_free(c);
        }
    }

    /* ---- RFC 1982 serial arithmetic (3.2) ---- */
    CHECK(pdns_serial_gt(2, 1) && !pdns_serial_gt(1, 2) && !pdns_serial_gt(5, 5));
    CHECK(pdns_serial_gt(0, 0xFFFFFFFFu) && !pdns_serial_gt(0xFFFFFFFFu, 0));               /* the wrap */
    CHECK(pdns_serial_gt(0x80000000u - 1, 0) && !pdns_serial_gt(0x80000000u, 0) && !pdns_serial_gt(0, 0x80000000u));    /* 2^31 apart: undefined, never "greater" */
    CHECK(pdns_catalog_next_serial(100, false, 0, 50) == 100);                              /* the database serial is ahead of the clock */
    CHECK(pdns_catalog_next_serial(100, false, 0, 1700000000u) == 1700000000u);             /* the clock */
    CHECK(pdns_catalog_next_serial(100, true, 1700000000u, 1700000000u) == 1700000001u);    /* the Backend's serial + 1 when the clock has not moved */
    CHECK(pdns_catalog_next_serial(2026121901u, true, 2026121901u, 1700000000u) == 2026121902u);  /* the database serial (YYYYMMDDnn) is ahead of the clock: still a new serial */
    CHECK(pdns_catalog_next_serial(5, true, 0xFFFFFFFFu, 3) == 5);                          /* wrapped: 0xFFFFFFFF + 1 = 0; the database serial 5 is ahead of it and of the clock 3 (RFC 1982) */
    CHECK(pdns_catalog_next_serial(5, true, 0xFFFFFFFFu, 10) == 10);
    CHECK(pdns_catalog_next_serial(0xFFFFFFF0u, true, 0xFFFFFFFFu, 3) == 3);                /* the Backend serial wrapped to 0: the clock 3 is ahead of 0 and of 0xFFFFFFF0 */
    CHECK(pdns_catalog_next_serial(0xFFFFFFF0u, true, 0xFFFFFFF0u, 0x10) == 0x10);          /* the clock has wrapped past the database's serial */
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--gen-corpus") == 0) return gen_corpus(argv[2]);
    if (argc == 2) g_zones_dir = argv[1];
    test_text_check();
    test_corpus();
    test_owners();
    test_rejections();
    test_soa_serial_digits();
    test_prio_rules();
    test_ttl_rules();
    test_disabled_and_ent();
    test_b9a_alias_lua();
    test_zone_level();
    test_isolation();
    test_repeated_rows();
    test_metadata();
    test_ext();
    test_image_generated();
    test_limits();
    test_kdb();
    test_secondary();
    test_summary();
    test_summary_apex();
    test_catalog();
    test_kdb_name_case();
    test_zone2sql();
    test_zone_files();
    test_content_id();
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
