/*
 * fuzz_zone_krd.c - differences between two versions of a zone (KRD1: dns_zone_krs_diff.c, docs/krs1-spec.md section 7).
 *
 * The first octet chooses:
 *   0       the rest is a difference from another server.  It is read and written again (the same octets), and applied to a zone.  The zone is the
 *           stream `plain` of tests/vectors/krs1.txt, for which the seeds were made;
 *   other   u16 length, then two streams, the first one of that length.  When both are accepted, the difference between them is made and applied to
 *           the first one, which must give the second one.
 * The harness aborts when one of these does not hold.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "dns_zone_krs.h"

void syslog(int priority, const char *format, ...) { (void)priority; (void)format; }
int open_via_dir_cache(const char *path, int flags, mode_t mode, bool writable) { (void)path; (void)flags; (void)mode; (void)writable; return -1; }

typedef struct { uint8_t *p; size_t n; } buf_t;
static int collect(void *ud, const uint8_t *p, size_t n) {
    buf_t *b = ud;
    uint8_t *np = realloc(b->p, b->n + n);
    if (!np) abort();
    memcpy(np + b->n, p, n);
    b->p = np;
    b->n += n;
    return 0;
}

static krs_reader_t *open_reader(const uint8_t *p, size_t n, bool diff) {
    krs_reader_t *r = krs_reader_new(diff);
    if (!r) abort();
    krs_reader_feed(r, p, n);
    return r;
}

static bool accepted(const uint8_t *p, size_t n, uint8_t id[KRS_ID_LEN]) {
    krs_reader_t *r = open_reader(p, n, false);
    krs_item_t it;
    while (krs_reader_next(r, &it) == KRS_OK) {}
    const bool ok = krs_reader_finish(r, id) == KRS_OK;
    krs_reader_free(r);
    return ok;
}

static krs_rc_t apply(const uint8_t *p, size_t n, const uint8_t *d, size_t dn, buf_t *out, uint8_t id[KRS_ID_LEN]) {
    krs_reader_t *a = open_reader(p, n, false), *b = open_reader(d, dn, true);
    krs_src_t sa = krs_reader_src(a), sb = krs_reader_src(b);
    krs_writer_t *w = krs_writer_new(false, collect, out);
    if (!w) abort();
    const char *why = NULL;
    const krs_rc_t rc = krs_diff_apply(&sa, &sb, w, id, &why);
    if (rc != KRS_OK && (!why || !why[0])) abort();
    krs_writer_free(w);
    krs_reader_free(a);
    krs_reader_free(b);
    return rc;
}

/* the zone `plain`: made here, from its records */
static buf_t g_zone;
int LLVMFuzzerInitialize(int *argc, char ***argv) {
    (void)argc; (void)argv;
#define APEX "\7example\4test"
    static const struct { const char *owner; uint16_t type; uint32_t ttl; const char *rd; uint16_t len; } v[] = {
        { APEX, 2, 300, "\3ns1" APEX, 18 },
        { APEX, 6, 3600, "\3ns1" APEX "\0\4host" APEX "\0\0\0\0\1\0\0\34\40\0\0\16\20\0\22\165\0\0\0\1\54", 57 },
        { "\3ns1" APEX, 1, 300, "\300\0\2\1", 4 },
        { "\3www" APEX, 1, 300, "\300\0\2\11", 4 },
        { "\3www" APEX, 1, 300, "\300\0\2\12", 4 },
        { "\3www" APEX, 28, 300, "\40\1\15\270\0\0\0\0\0\0\0\0\0\0\0\11", 16 },
    };
    krs_writer_t *w = krs_writer_new(false, collect, &g_zone);
    if (!w) abort();
    krs_item_t it = { .kind = KRS_ZONE, .u.zone = { (const uint8_t *)APEX, sizeof(APEX) } };
    krs_rc_t rc = krs_writer_put(w, &it);
    for (size_t i = 0; rc == KRS_OK && i < sizeof(v) / sizeof(v[0]); i++) {
        it = (krs_item_t){ .kind = KRS_RECORD, .u.rec = { .owner = (const uint8_t *)v[i].owner, .rdata = (const uint8_t *)v[i].rd, .attrs = (const uint8_t *)"\0", .ttl = v[i].ttl,
                           .owner_len = (uint16_t)(strlen(v[i].owner) + 1), .type = v[i].type, .cls = 1, .rdlen = v[i].len, .attrs_len = 1 } };
        rc = krs_writer_put(w, &it);
    }
    it = (krs_item_t){ .kind = KRS_END };
    uint8_t id[KRS_ID_LEN];
    if (rc != KRS_OK || krs_writer_put(w, &it) != KRS_OK || krs_writer_finish(w, id, NULL) != KRS_OK) abort();
    krs_writer_free(w);
    return 0;
}

static void foreign_diff(const uint8_t *data, size_t size) {
    krs_reader_t *r = open_reader(data, size, true);
    buf_t out = { 0 };
    krs_writer_t *w = krs_writer_new(true, collect, &out);
    if (!w) abort();
    krs_item_t it;
    while (krs_reader_next(r, &it) == KRS_OK)
        if (krs_writer_put(w, &it) != KRS_OK) abort();
    if (krs_reader_finish(r, NULL) == KRS_OK && (krs_writer_finish(w, NULL, NULL) != KRS_OK || out.n != size || memcmp(out.p, data, size) != 0)) abort();
    krs_writer_free(w);
    krs_reader_free(r);
    uint8_t id[KRS_ID_LEN], id2[KRS_ID_LEN];
    out.n = 0;
    if (apply(g_zone.p, g_zone.n, data, size, &out, id) == KRS_OK && (!accepted(out.p, out.n, id2) || memcmp(id, id2, sizeof(id)) != 0)) abort();
    free(out.p);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    if (data[0] == 0) {
        foreign_diff(data + 1, size - 1);
        return 0;
    }
    if (size < 3) return 0;
    const size_t la = (size_t)data[1] << 8 | data[2];
    data += 3;
    size -= 3;
    if (la > size) return 0;
    const uint8_t *b = data + la;
    const size_t lb = size - la;
    uint8_t ia[KRS_ID_LEN], ib[KRS_ID_LEN], id[KRS_ID_LEN];
    if (!accepted(data, la, ia) || !accepted(b, lb, ib)) return 0;
    krs_reader_t *ra = open_reader(data, la, false), *rb = open_reader(b, lb, false);
    krs_src_t sa = krs_reader_src(ra), sb = krs_reader_src(rb);
    buf_t d = { 0 }, out = { 0 };
    const char *why = NULL;
    const krs_rc_t rc = krs_diff_make(&sa, &sb, ia, ib, collect, &d, NULL, &why);
    if (rc != KRS_OK && rc != KRS_E_MISMATCH) abort();      /* (two zones of different names) */
    if (rc == KRS_OK && (apply(data, la, d.p, d.n, &out, id) != KRS_OK || out.n != lb || memcmp(out.p, b, lb) != 0)) abort();
    krs_reader_free(ra);
    krs_reader_free(rb);
    free(d.p);
    free(out.p);
    return 0;
}
