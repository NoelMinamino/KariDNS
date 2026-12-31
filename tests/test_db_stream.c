/*
 * test_db_stream.c - KDB1 stream codec and Backend state machine (dns_db_stream.c).
 *
 * Round trip of every message type, one test per rejection rule of the framer / decoder / state machine, and
 * byte-at-a-time feeding against whole-buffer feeding.  Expected values come from the protocol rules in
 * dns_db_stream.h (beta design 1.4), RFC 1035 4.1.1 (header layout) and RFC 5936 2.2 (AXFR message rules).
 *
 * `test_db_stream --gen-corpus DIR` writes the seed corpus of tests/fuzz/fuzz_db_stream.c (valid streams).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <syslog.h>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>

#include "dns_db_stream.h"
#include "dns_db_checkproto.h"
#include "dns_zone_image.h"

static int g_checks = 0, g_failed = 0;
#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    printf("  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_RC(label, got, want) do { g_checks++; kdb_rc_t g_ = (got), w_ = (want); if (g_ != w_) { g_failed++; \
    printf("  [FAIL] %s:%d: %s: got %s (%d), want %s (%d)\n", __FILE__, __LINE__, label, kdb_rc_name(g_), (int)g_, \
           kdb_rc_name(w_), (int)w_); } } while (0)
#define CHECK_STR(actual, expected) do { g_checks++; const char *a_ = (actual); const char *e_ = (expected); \
    if (!a_ || strcmp(a_, e_) != 0) { g_failed++; printf("  [FAIL] %s:%d: %s == \"%s\" (got \"%s\")\n", \
        __FILE__, __LINE__, #actual, e_, a_ ? a_ : "(null)"); } } while (0)

#define ZN "example.test."
#define NVIEWS 3
#define IMG_SZ 4096u                         /* the size of the zone image the stream tests announce (0.7 M3) */

static uint8_t g_rbuf[KDB_MAX_BODY];

/* ---------------------------------------------------------------- message builders (loader side) */
static void m_hello(kdb_enc_t *e, uint16_t ver) {
    kdb_enc_begin(e, KDB_T_HELLO);
    kdb_enc_u16(e, 1, ver);
    kdb_enc_str(e, 2, "karidns-dbloader 0.6");
    kdb_enc_str(e, 3, "sqlite3");
    kdb_enc_u32(e, 4, 1234);
    kdb_enc_u32(e, 5, KDB_FEAT_IMAGE); kdb_enc_u32(e, 6, ZONE_IMAGE_VERSION);       /* the Backend takes a loader that builds zone images, and no other */
    kdb_enc_end(e);
}
static void m_inv_req(kdb_enc_t *e) { kdb_enc_begin(e, KDB_T_INVENTORY_REQ); kdb_enc_end(e); }
static void m_batch_begin(kdb_enc_t *e, uint64_t id) {
    kdb_enc_begin(e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(e, 1, id);
    kdb_enc_u8(e, 2, KDB_BATCH_FULL);
    kdb_enc_u64(e, 3, 99);
    kdb_enc_end(e);
}
static void zb_required(kdb_enc_t *e, uint16_t view, const char *name, uint64_t rr) {
    uint8_t dig[KDB_DIGEST_LEN];
    memset(dig, 0xAB, sizeof(dig));
    kdb_enc_u16(e, 1, view);
    kdb_enc_name(e, 2, name);
    kdb_enc_i64(e, 3, 5);
    kdb_enc_u8(e, 4, KDB_ZK_PRIMARY);
    kdb_enc_u32(e, 5, 2024010101u);
    kdb_enc_u32(e, 6, KDB_ZF_PRESIGNED | KDB_ZF_IMAGE);
    kdb_enc_u64(e, 7, rr);
    kdb_enc_u64(e, 23, IMG_SZ);
    kdb_enc_bytes(e, 8, dig, sizeof(dig));
}
static void m_zone_begin(kdb_enc_t *e, uint16_t view, const char *name, uint64_t rr) {
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    zb_required(e, view, name, rr);
    kdb_enc_end(e);
}
/* B7b: a ZONE_BEGIN of another kind (secondary / catalog consumer zones carry no data) */
static void m_zone_begin_kind(kdb_enc_t *e, uint16_t view, const char *name, uint64_t rr, uint8_t kind) {
    uint8_t dig[KDB_DIGEST_LEN];
    memset(dig, 0xCD, sizeof(dig));
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, name); kdb_enc_i64(e, 3, 9); kdb_enc_u8(e, 4, kind);
    kdb_enc_u32(e, 5, 0); kdb_enc_u32(e, 6, 0); kdb_enc_u64(e, 7, rr); kdb_enc_bytes(e, 8, dig, sizeof(dig));
    kdb_enc_str(e, 9, "masters { 192.0.2.1; };");
    kdb_enc_end(e);
}
/* 0.7 M3: the data of a primary zone is a zone image (ZONE_BEGIN with KDB_ZF_IMAGE and its size, ZONE_IMAGE messages).  These tests do not look inside it (zone_image_validate_ex(): tests/test_zone_image.c;
 * the install of the Backend: tests/test_db_registry.c): the state machine reads the header of the image (magic, version, size, n_rrs), adds up the messages and applies the limits.
 * im_bytes(): such an image of `size` octets, the header and then zeros. */
static uint8_t *im_bytes(uint32_t size, uint32_t n_rrs) {
    uint8_t *b = calloc(1, size);
    zone_image_t h;
    memset(&h, 0, sizeof(h));
    h.magic = ZONE_IMAGE_MAGIC;
    h.version = ZONE_IMAGE_VERSION;
    h.total_size = size;
    h.n_rrs = n_rrs;
    memcpy(b, &h, sizeof(h));
    return b;
}
static void im_chunk(kdb_enc_t *e, const uint8_t *p, size_t n) { kdb_enc_raw_msg(e, KDB_T_ZONE_IMAGE, p, n); }
#define IMG_HDR ((uint32_t)sizeof(zone_image_t))
/* the octets [from, to) of the image of IMG_SZ octets that has n_rrs RRs, in one message */
static void m_zone_image_part(kdb_enc_t *e, uint32_t n_rrs, uint32_t from, uint32_t to) {
    uint8_t *b = im_bytes(IMG_SZ, n_rrs);
    im_chunk(e, b + from, to - from);
    free(b);
}
/* the whole image, in n messages (the first holds the header) */
static void m_zone_image_n(kdb_enc_t *e, uint32_t n_rrs, unsigned n) {
    for (unsigned i = 0; i < n; i++) m_zone_image_part(e, n_rrs, IMG_SZ / n * i, i + 1 == n ? IMG_SZ : IMG_SZ / n * (i + 1));
}
static void m_zone_image(kdb_enc_t *e, uint32_t n_rrs) { m_zone_image_n(e, n_rrs, 1); }
static void m_zone_end(kdb_enc_t *e, uint64_t n) { kdb_enc_begin(e, KDB_T_ZONE_END); kdb_enc_u64(e, 1, n); kdb_enc_end(e); }
static void m_zone_abort(kdb_enc_t *e) { kdb_enc_begin(e, KDB_T_ZONE_ABORT); kdb_enc_str(e, 1, "bad row"); kdb_enc_end(e); }
static void m_zone_failed(kdb_enc_t *e) {
    kdb_enc_begin(e, KDB_T_ZONE_FAILED);
    kdb_enc_u16(e, 1, 2); kdb_enc_name(e, 2, "failed.test."); kdb_enc_i64(e, 3, 77); kdb_enc_str(e, 4, "NSEC3 mismatch");
    kdb_enc_end(e);
}
static void m_zone_delete(kdb_enc_t *e) {
    kdb_enc_begin(e, KDB_T_ZONE_DELETE);
    kdb_enc_u16(e, 1, 0); kdb_enc_name(e, 2, "gone.test."); kdb_enc_i64(e, 3, 3);
    kdb_enc_end(e);
}
static void m_profile(kdb_enc_t *e) {
    kdb_enc_begin(e, KDB_T_PROFILE);
    kdb_enc_str(e, 1, "default");
    kdb_enc_str(e, 2, "allow-transfer 192.0.2.0/24\nttl 3600\n");
    kdb_enc_end(e);
}
static void m_batch_end(kdb_enc_t *e, uint64_t id, uint32_t z, uint32_t f, uint32_t d) {
    kdb_enc_begin(e, KDB_T_BATCH_END);
    kdb_enc_u64(e, 1, id); kdb_enc_u32(e, 2, z); kdb_enc_u32(e, 3, f); kdb_enc_u32(e, 4, d);
    kdb_enc_end(e);
}
/* B9: AUTO_STATUS with n entries (view index i % 3) */
static void m_auto_status(kdb_enc_t *e, unsigned n) {
    kdb_enc_begin(e, KDB_T_AUTO_STATUS);
    for (unsigned i = 0; i < n; i++) {
        kdb_enc_nest_begin(e, 1);
        kdb_enc_u16(e, 1, (uint16_t)(i % 3)); kdb_enc_u64(e, 2, 1700000000u + i); kdb_enc_u64(e, 3, 41 + i); kdb_enc_u32(e, 4, i);
        if (i == 1) kdb_enc_str(e, 5, "cannot open the database");
        if (i == 2) {                                   /* B11: the reload request fields */
            kdb_enc_u8(e, 6, KDB_AS_AUTO | KDB_AS_REQ); kdb_enc_str(e, 7, "ns1"); kdb_enc_u64(e, 8, 7); kdb_enc_u8(e, 9, 1);
            kdb_enc_str(e, 10, "cannot write karidns_server_status"); kdb_enc_u64(e, 11, 1700000000u);
        }
        kdb_enc_nest_end(e);
    }
    kdb_enc_end(e);
}
/* a message of the given type that is well formed and acceptable in the state where the type is legal */
static void m_valid(kdb_enc_t *e, uint16_t t) {
    switch (t) {
    case KDB_T_HELLO: m_hello(e, KDB_VERSION); break;
    case KDB_T_INVENTORY_REQ: m_inv_req(e); break;
    case KDB_T_BATCH_BEGIN: m_batch_begin(e, 7); break;
    case KDB_T_ZONE_BEGIN: m_zone_begin(e, 1, ZN, 10); break;
    case KDB_T_ZONE_IMAGE: m_zone_image_part(e, 10, IMG_HDR, IMG_SZ); break;
    case KDB_T_ZONE_END: m_zone_end(e, 10); break;
    case KDB_T_ZONE_ABORT: m_zone_abort(e); break;
    case KDB_T_ZONE_FAILED: m_zone_failed(e); break;
    case KDB_T_ZONE_DELETE: m_zone_delete(e); break;
    case KDB_T_PROFILE: m_profile(e); break;
    case KDB_T_BATCH_END: m_batch_end(e, 7, 0, 0, 0); break;
    case KDB_T_AUTO_STATUS: m_auto_status(e, 2); break;
    }
}

/* ---------------------------------------------------------------- Backend-side builders */
static void m_config(kdb_enc_t *e) {
    kdb_enc_begin(e, KDB_T_CONFIG);
    kdb_enc_u64(e, 1, 5);
    kdb_enc_str(e, 2, "sqlite3");
    kdb_enc_str(e, 3, "ns1");
    for (unsigned i = 0; i < 2; i++) {
        kdb_enc_nest_begin(e, 4);
        kdb_enc_u16(e, 1, (uint16_t)i);
        kdb_enc_str(e, 2, i ? "internal" : "external");
        if (i) kdb_enc_str(e, 3, "/var/db/karidns/internal.sqlite3");
        kdb_enc_u8(e, 5, (uint8_t)i);
        kdb_enc_u32(e, 6, 2);
        kdb_enc_u32(e, 7, 1000);
        kdb_enc_u64(e, 8, KDB_DEFAULT_MAX_ZONE_RECORDS);
        kdb_enc_u64(e, 9, KDB_DEFAULT_MAX_ZONE_BYTES);
        if (!i) kdb_enc_u8(e, 10, 1);                 /* B6b: the first view uses the shared source */
        kdb_enc_nest_end(e);
    }
    kdb_enc_end(e);
}
static void m_reload_req(kdb_enc_t *e, bool one) {
    kdb_enc_begin(e, KDB_T_RELOAD_REQ);
    kdb_enc_u64(e, 1, 42);
    kdb_enc_u8(e, 2, one ? 1 : 0);
    if (one) { kdb_enc_u16(e, 3, 1); kdb_enc_name(e, 4, ZN); }
    kdb_enc_u8(e, 5, 1);
    kdb_enc_end(e);
}
static void inv_entry(kdb_enc_t *e, uint16_t view, const char *name, int64_t sid) {
    uint8_t dig[KDB_DIGEST_LEN];
    memset(dig, (int)sid, sizeof(dig));
    kdb_enc_nest_begin(e, 1);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, name); kdb_enc_i64(e, 3, sid); kdb_enc_u32(e, 4, 100 + (uint32_t)sid);
    kdb_enc_bytes(e, 5, dig, sizeof(dig));
    kdb_enc_nest_end(e);
}
static void m_inventory(kdb_enc_t *e) {
    kdb_enc_begin(e, KDB_T_INVENTORY);
    inv_entry(e, 0, "a.test.", 1);
    inv_entry(e, 1, "b.test.", 2);
    inv_entry(e, 2, ".", 3);
    kdb_enc_end(e);
}
static void m_inventory_end(kdb_enc_t *e) { kdb_enc_begin(e, KDB_T_INVENTORY_END); kdb_enc_u64(e, 1, 11); kdb_enc_u64(e, 2, 3); kdb_enc_end(e); }
static void m_zone_result(kdb_enc_t *e) {
    kdb_enc_begin(e, KDB_T_ZONE_RESULT);
    kdb_enc_u16(e, 1, 2); kdb_enc_name(e, 2, ZN); kdb_enc_u8(e, 3, KDB_ST_REJECTED); kdb_enc_str(e, 4, "unknown key");
    kdb_enc_end(e);
}
static void m_batch_result(kdb_enc_t *e) {
    uint8_t ids[16] = { 0, 0, 0, 0, 0, 0, 0, 42, 0, 0, 0, 0, 0, 0, 1, 0 };
    kdb_enc_begin(e, KDB_T_BATCH_RESULT);
    kdb_enc_u64(e, 1, 9); kdb_enc_bytes(e, 2, ids, sizeof(ids));
    kdb_enc_u32(e, 3, 4); kdb_enc_u32(e, 4, 3); kdb_enc_u32(e, 5, 2); kdb_enc_u32(e, 6, 1);
    kdb_enc_end(e);
}

/* ---------------------------------------------------------------- sessions: framer + state machine */
typedef struct {
    kdb_framer_t f;
    kdb_sm_t sm;
    kdb_msg_t m;
    int nframes;
    uint16_t types[256];
    kdb_rc_t rc;
    char reason[KDB_REASON_LEN];
} sess_t;

static const kdb_limits_t LIM = { 1000, 100000, NVIEWS };

static void sess_init(sess_t *s, const kdb_limits_t *lim) {
    memset(s, 0, sizeof(*s));
    kdb_framer_init(&s->f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    kdb_sm_init(&s->sm, lim ? lim : &LIM);
}

/* chunk == 0: whole buffer.  Stops at the first error (sticky in s->rc). */
static kdb_rc_t sess_feed(sess_t *s, const uint8_t *p, size_t n, size_t chunk) {
    if (s->rc != KDB_OK) return s->rc;
    if (n == 0) return KDB_OK;
    size_t off = 0;
    do {
        size_t c = chunk ? (n - off < chunk ? n - off : chunk) : n - off;
        kdb_rc_t rc = kdb_framer_feed(&s->f, p + off, c);
        off += c;
        for (; rc == KDB_OK;) {
            kdb_frame_t fr;
            rc = kdb_framer_next(&s->f, &fr);
            if (rc == KDB_MORE) { rc = KDB_OK; break; }
            if (rc != KDB_OK) { snprintf(s->reason, sizeof(s->reason), "%s", s->f.reason); break; }
            rc = kdb_sm_accept(&s->sm, &fr, &s->m);
            if (rc != KDB_OK) { snprintf(s->reason, sizeof(s->reason), "%s", s->sm.reason); break; }
            if (s->nframes < 256) s->types[s->nframes] = fr.type;
            s->nframes++;
        }
        if (rc != KDB_OK) { s->rc = rc; return rc; }
    } while (off < n);
    return KDB_OK;
}

/* bring a fresh session to the state st with valid messages */
static void sess_to(sess_t *s, kdb_state_t st) {
    kdb_enc_t e;
    kdb_enc_init(&e);
    if (st >= KDB_S_READY) m_hello(&e, KDB_VERSION);
    if (st >= KDB_S_IN_BATCH) m_batch_begin(&e, 7);
    if (st >= KDB_S_IN_ZONE) { m_zone_begin(&e, 1, ZN, 10); m_zone_image_part(&e, 10, 0, IMG_HDR); }
    CHECK(!e.err);
    CHECK_RC("prefix", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    CHECK(s->sm.state == st);
    kdb_enc_free(&e);
}

/* send message bytes in state st; returns the result for those bytes */
static kdb_rc_t send_in(kdb_state_t st, const uint8_t *p, size_t n, const kdb_limits_t *lim, char *reason) {
    sess_t *s = malloc(sizeof(*s));
    sess_init(s, lim);
    sess_to(s, st);
    kdb_rc_t rc = sess_feed(s, p, n, 0);
    if (reason) snprintf(reason, KDB_REASON_LEN, "%s", s->reason);
    free(s);
    return rc;
}
static kdb_rc_t send_enc(kdb_state_t st, const kdb_enc_t *e) {
    CHECK(!e->err);
    return send_in(st, e->buf, e->len, NULL, NULL);
}

/* ---------------------------------------------------------------- round trips */
static void test_roundtrip_loader(void) {
    printf("[round trip: loader -> Backend]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    m_hello(&e, KDB_VERSION);
    m_inv_req(&e);
    m_batch_begin(&e, 7);
    m_profile(&e);
    kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);          /* with the optional tags */
    zb_required(&e, 2, ZN, 4);
    kdb_enc_str(&e, 9, "ixfr-history 5\n");
    kdb_enc_str(&e, 10, "default");
    kdb_enc_end(&e);
    m_zone_image_n(&e, 4, 2);
    m_zone_end(&e, 4);
    m_zone_begin(&e, 0, "second.test.", 2);       /* aborted */
    m_zone_image_part(&e, 2, 0, 1024);
    m_zone_abort(&e);
    m_zone_failed(&e);
    m_zone_delete(&e);
    m_batch_end(&e, 7, 1, 1, 1);
    CHECK(!e.err);

    sess_t *s = malloc(sizeof(*s));
    for (size_t chunk = 0; chunk <= 1; chunk++) {
        sess_init(s, &LIM);
        const uint8_t *p = e.buf;
        size_t n = e.len, off = 0;
        int idx = 0;
        /* walk by hand to look at every decoded message */
        do {
            size_t c = chunk ? 1 : n;
            CHECK_RC("feed", kdb_framer_feed(&s->f, p + off, c), KDB_OK);
            off += c;
            for (;;) {
                kdb_frame_t fr;
                kdb_rc_t rc = kdb_framer_next(&s->f, &fr);
                if (rc == KDB_MORE) break;
                CHECK_RC("next", rc, KDB_OK);
                if (rc != KDB_OK) goto done;
                rc = kdb_sm_accept(&s->sm, &fr, &s->m);
                CHECK_RC("accept", rc, KDB_OK);
                if (rc != KDB_OK) goto done;
                const kdb_msg_t *m = &s->m;
                switch (idx) {
                case 0: CHECK(m->type == KDB_T_HELLO && m->u.hello.proto == KDB_VERSION && m->u.hello.pid == 1234);
                    CHECK(m->u.hello.driver.len == 7 && memcmp(m->u.hello.driver.p, "sqlite3", 7) == 0);
                    CHECK(m->u.hello.loader_version.len == 20); break;
                case 1: CHECK(m->type == KDB_T_INVENTORY_REQ); break;
                case 2: CHECK(m->u.batch_begin.batch_id == 7 && m->u.batch_begin.kind == KDB_BATCH_FULL && m->u.batch_begin.change_seq == 99); break;
                case 3: CHECK(m->u.profile.name.len == 7 && m->u.profile.settings.len == 37 && m->u.profile.settings.p[27] == '\n'); break;
                case 4: CHECK(m->u.zone_begin.view == 2 && m->u.zone_begin.source_id == 5 && m->u.zone_begin.rr_count == 4);
                    CHECK_STR(m->u.zone_begin.name, ZN);
                    CHECK(m->u.zone_begin.serial == 2024010101u && m->u.zone_begin.flags == (KDB_ZF_PRESIGNED | KDB_ZF_IMAGE) && m->u.zone_begin.image_size == IMG_SZ);
                    CHECK(m->u.zone_begin.digest[0] == 0xAB && m->u.zone_begin.digest[31] == 0xAB);
                    CHECK(m->u.zone_begin.settings.len == 15 && m->u.zone_begin.profile.len == 7); break;
                case 5: CHECK(m->type == KDB_T_ZONE_IMAGE && m->u.zone_image.len == IMG_SZ / 2); break;
                case 6: CHECK(m->type == KDB_T_ZONE_IMAGE && m->u.zone_image.len == IMG_SZ / 2); break;
                case 7: CHECK(m->u.zone_end.rr_count == 4); break;
                case 8: CHECK(m->u.zone_begin.settings.p == NULL && m->u.zone_begin.profile.p == NULL); break;
                case 9: break;
                case 10: CHECK(m->u.zone_abort.reason.len == 7); break;
                case 11: CHECK(m->u.zone_failed.view == 2 && m->u.zone_failed.source_id == 77);
                    CHECK_STR(m->u.zone_failed.name, "failed.test.");
                    CHECK(m->u.zone_failed.reason.len == 14); break;
                case 12: CHECK(m->u.zone_delete.view == 0 && m->u.zone_delete.source_id == 3); CHECK_STR(m->u.zone_delete.name, "gone.test."); break;
                case 13: CHECK(m->u.batch_end.batch_id == 7 && m->u.batch_end.n_zones == 1 && m->u.batch_end.n_failed == 1 && m->u.batch_end.n_deleted == 1); break;
                }
                idx++;
            }
        } while (off < n);
        CHECK(idx == 14);
        CHECK(s->sm.state == KDB_S_READY);
    }
done:
    free(s);
    kdb_enc_free(&e);
}

static void test_roundtrip_backend(void) {
    printf("[round trip: Backend -> loader]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    m_config(&e);
    m_reload_req(&e, false);
    m_reload_req(&e, true);
    m_inventory(&e);
    m_inventory_end(&e);
    m_zone_result(&e);
    m_batch_result(&e);
    CHECK(!e.err);
    kdb_framer_t f;
    kdb_framer_init(&f, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
    CHECK_RC("feed", kdb_framer_feed(&f, e.buf, e.len), KDB_OK);
    int idx = 0;
    for (;;) {
        kdb_frame_t fr;
        kdb_rc_t rc = kdb_framer_next(&f, &fr);
        if (rc == KDB_MORE) break;
        CHECK_RC("next", rc, KDB_OK);
        if (rc != KDB_OK) break;
        kdb_msg_t m;
        char why[KDB_REASON_LEN];
        rc = kdb_decode(&fr, NVIEWS, &m, why, sizeof(why));
        CHECK_RC(why, rc, KDB_OK);
        if (rc != KDB_OK) break;
        switch (idx) {
        case 0: {
            CHECK(m.u.config.generation == 5 && m.u.config.n_views == 2);
            CHECK(m.u.config.driver.len == 7 && m.u.config.server_id.len == 3);
            CHECK(m.u.config.signer_wait);                                      /* tag 9 absent = yes (item C) */
            kdb_iter_t it;
            kdb_config_view_t v;
            kdb_config_views(&m, &it);
            CHECK(kdb_config_views_next(&it, &v) && v.index == 0 && v.name.len == 8 && v.source.p == NULL && v.auto_reload == 0 && v.shared_source == 1);
            CHECK(v.poll_interval == 2 && v.coalesce_ms == 1000 && v.max_zone_records == KDB_DEFAULT_MAX_ZONE_RECORDS);
            CHECK(kdb_config_views_next(&it, &v) && v.index == 1 && v.source.len == 32 && v.auto_reload == 1 && v.shared_source == 0);
            CHECK(v.max_zone_bytes == KDB_DEFAULT_MAX_ZONE_BYTES);
            CHECK(!kdb_config_views_next(&it, &v));
            break;
        }
        case 1: CHECK(m.u.reload_req.request_id == 42 && m.u.reload_req.scope == 0 && !m.u.reload_req.has_zone && m.u.reload_req.force == 1); break;
        case 2: CHECK(m.u.reload_req.scope == 1 && m.u.reload_req.has_zone && m.u.reload_req.view == 1); CHECK_STR(m.u.reload_req.zone, ZN); break;
        case 3: {
            CHECK(m.u.inventory.n_entries == 3);
            kdb_iter_t it;
            kdb_inventory_entry_t en;
            kdb_inventory_entries(&m, &it);
            CHECK(kdb_inventory_entries_next(&it, &en) && en.view == 0 && en.source_id == 1 && en.serial == 101 && en.digest[0] == 1);
            CHECK_STR(en.name, "a.test.");
            CHECK(kdb_inventory_entries_next(&it, &en) && en.view == 1 && en.source_id == 2);
            CHECK(kdb_inventory_entries_next(&it, &en) && en.view == 2); CHECK_STR(en.name, ".");
            CHECK(!kdb_inventory_entries_next(&it, &en));
            break;
        }
        case 4: CHECK(m.u.inventory_end.last_change_seq == 11 && m.u.inventory_end.n_zones == 3); break;
        case 5: CHECK(m.u.zone_result.view == 2 && m.u.zone_result.status == KDB_ST_REJECTED && m.u.zone_result.reason.len == 11 && !m.u.zone_result.has_source_id); CHECK_STR(m.u.zone_result.name, ZN); break;
        case 6: CHECK(m.u.batch_result.batch_id == 9 && m.u.batch_result.n_request_ids == 2 && m.u.batch_result.request_ids[7] == 42);
            CHECK(m.u.batch_result.n_applied == 4 && m.u.batch_result.n_unchanged == 3 && m.u.batch_result.n_rejected == 2 && m.u.batch_result.n_deleted == 1); break;
        }
        idx++;
    }
    CHECK(idx == 7);
    /* the loader-side types are unknown on the loader -> Backend stream and vice versa */
    sess_t *s = malloc(sizeof(*s));
    sess_init(s, &LIM);
    CHECK_RC("backend type on loader stream", sess_feed(s, e.buf, e.len, 0), KDB_E_TYPE);
    free(s);
    kdb_enc_free(&e);
}

/* ---------------------------------------------------------------- framer rejections */
static void test_framer_rejects(void) {
    printf("[framer header rules]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    char reason[KDB_REASON_LEN];

    m_hello(&e, KDB_VERSION);
    e.buf[0] = 'X';
    CHECK_RC("bad magic", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, reason), KDB_E_MAGIC);
    CHECK(strstr(reason, "magic") != NULL);

    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION);
    e.buf[4] = 0x00; e.buf[5] = 0xFF;
    CHECK_RC("unknown type", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, NULL), KDB_E_TYPE);
    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION);
    e.buf[4] = 0x00; e.buf[5] = 0x00;
    CHECK_RC("type 0", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, NULL), KDB_E_TYPE);

    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION);
    e.buf[7] = 1;
    CHECK_RC("flags != 0", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, NULL), KDB_E_FLAGS);
    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION);
    e.buf[6] = 0x80;
    CHECK_RC("flags high bit", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, NULL), KDB_E_FLAGS);

    /* length above the limit is refused from the header alone, before any body arrives */
    uint8_t hdr[KDB_HEADER_LEN] = { 'K', 'D', 'B', '1', 0, 5, 0, 0, 0, 0, 0, 8 };                 /* type 5 was ZONE_DATA (0.7 M3: gone) */
    CHECK_RC("type 5 (the old ZONE_DATA) is unknown", send_in(KDB_S_IN_ZONE, hdr, sizeof(hdr), NULL, reason), KDB_E_TYPE);
    hdr[5] = KDB_T_ZONE_IMAGE; hdr[9] = 0x10; hdr[11] = 1;                                             /* 1 MiB + 1 */
    CHECK_RC("ZONE_IMAGE 1MiB+1", send_in(KDB_S_IN_ZONE, hdr, sizeof(hdr), NULL, reason), KDB_E_LENGTH);
    hdr[11] = 0;                                                                                     /* exactly 1 MiB: wait for the body */
    CHECK_RC("ZONE_IMAGE 1MiB header", send_in(KDB_S_IN_ZONE, hdr, sizeof(hdr), NULL, NULL), KDB_OK);
    hdr[5] = KDB_T_HELLO; hdr[8] = 0; hdr[9] = 0x10; hdr[10] = 0; hdr[11] = 1;                       /* 1 MiB + 1 */
    CHECK_RC("HELLO 1MiB+1", send_in(KDB_S_AWAIT_HELLO, hdr, sizeof(hdr), NULL, NULL), KDB_E_LENGTH);
    hdr[8] = 0xFF; hdr[9] = 0xFF; hdr[10] = 0xFF; hdr[11] = 0xFF;
    CHECK_RC("HELLO 4GiB", send_in(KDB_S_AWAIT_HELLO, hdr, sizeof(hdr), NULL, NULL), KDB_E_LENGTH);
    hdr[8] = 0; hdr[9] = 0x10; hdr[10] = 0; hdr[11] = 0;                                              /* exactly 1 MiB passes the header */
    CHECK_RC("HELLO 1MiB header", send_in(KDB_S_AWAIT_HELLO, hdr, sizeof(hdr), NULL, NULL), KDB_OK);

    /* length above the caller's receive buffer */
    uint8_t small[64];
    kdb_framer_t f;
    kdb_framer_init(&f, KDB_FROM_LOADER, small, sizeof(small));
    kdb_enc_reset(&e); { uint8_t b100[100] = { 0 }; kdb_enc_raw_msg(&e, KDB_T_ZONE_IMAGE, b100, sizeof(b100)); }
    kdb_frame_t fr;
    CHECK_RC("feed", kdb_framer_feed(&f, e.buf, e.len), KDB_OK);
    CHECK_RC("buffer too small", kdb_framer_next(&f, &fr), KDB_E_LENGTH);
    CHECK_RC("sticky", kdb_framer_next(&f, &fr), KDB_E_LENGTH);
    CHECK_RC("feed after error", kdb_framer_feed(&f, e.buf, 1), KDB_E_LENGTH);

    /* feed twice without draining */
    kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    CHECK_RC("feed 1", kdb_framer_feed(&f, e.buf, 5), KDB_OK);
    CHECK_RC("feed 2", kdb_framer_feed(&f, e.buf, 5), KDB_E_STATE);
    CHECK_RC("drain", kdb_framer_next(&f, &fr), KDB_MORE);
    CHECK_RC("feed 3", kdb_framer_feed(&f, e.buf, 5), KDB_OK);

    /* an empty body is a complete message */
    kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    kdb_enc_reset(&e); m_inv_req(&e); m_inv_req(&e);
    CHECK_RC("feed", kdb_framer_feed(&f, e.buf, e.len), KDB_OK);
    CHECK_RC("empty 1", kdb_framer_next(&f, &fr), KDB_OK);
    CHECK(fr.type == KDB_T_INVENTORY_REQ && fr.len == 0);
    CHECK_RC("empty 2", kdb_framer_next(&f, &fr), KDB_OK);
    CHECK_RC("empty end", kdb_framer_next(&f, &fr), KDB_MORE);
    kdb_enc_free(&e);
}

/* ---------------------------------------------------------------- TLV rejections (state: where the type is legal) */
static void test_tlv_rejects(void) {
    printf("[TLV rules]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    char reason[KDB_REASON_LEN];

    /* truncated TLV header (3 bytes) and a value running past the body */
    static const uint8_t t3[3] = { 0, 1, 0 };
    kdb_enc_raw_msg(&e, KDB_T_HELLO, t3, sizeof(t3));
    CHECK_RC("truncated header", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, reason), KDB_E_TLV_TRUNC);
    CHECK(strstr(reason, "HELLO") != NULL);
    static const uint8_t tl[6] = { 0, 1, 0, 9, 0, 1 };
    kdb_enc_reset(&e); kdb_enc_raw_msg(&e, KDB_T_HELLO, tl, sizeof(tl));
    CHECK_RC("value past body", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, NULL), KDB_E_TLV_TRUNC);

    /* duplicate tag */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "y"); kdb_enc_u32(&e, 4, 1); kdb_enc_u32(&e, 4, 2);
    kdb_enc_end(&e);
    CHECK_RC("duplicate tag", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_DUP);

    /* unknown tags: beyond the table and 0 */
    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "y"); kdb_enc_u32(&e, 4, 1); kdb_enc_u8(&e, 7, 0);
    kdb_enc_end(&e);
    CHECK_RC("unknown tag 7", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_UNKNOWN);
    {   /* (the encoder refuses tag 0 itself; the body is made by hand) */
        const uint8_t tag0[] = { 0, 0, 0, 1, 1 };
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
        CHECK(kdb_enc_u8(&e, 0, 1) != 0 && e.err);
        kdb_enc_reset(&e); kdb_enc_raw_msg(&e, KDB_T_HELLO, tag0, sizeof(tag0));
        CHECK_RC("tag 0", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_UNKNOWN);
    }
    {   /* the encoder refuses a raw message of an unknown type or above the limit of its type */
        uint8_t big[70000] = { 0 };
        kdb_enc_reset(&e);
        CHECK(kdb_enc_raw_msg(&e, 0x7777, big, 4) != 0 && e.err);
        kdb_enc_reset(&e);
        CHECK(kdb_enc_raw_msg(&e, 5, big, 4) != 0 && e.err);                       /* (type 5 was ZONE_DATA) */
        kdb_enc_reset(&e);
        CHECK(kdb_enc_raw_msg(&e, KDB_T_ZONE_IMAGE, big, 70000) == 0 && !e.err);
        kdb_enc_reset(&e);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY_REQ); kdb_enc_u8(&e, 1, 1); kdb_enc_end(&e);
    CHECK_RC("tag in empty message", send_enc(KDB_S_READY, &e), KDB_E_TLV_UNKNOWN);

    /* missing required tag */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "y");
    kdb_enc_end(&e);
    CHECK_RC("missing pid", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, reason), KDB_E_TLV_MISSING);
    CHECK(strstr(reason, "tag 4") != NULL);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_END); kdb_enc_end(&e);
    CHECK_RC("ZONE_END without count", send_enc(KDB_S_IN_ZONE, &e), KDB_E_TLV_MISSING);

    /* bad integer lengths */
    static const uint8_t b3[3] = { 0, 0, 1 };
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_bytes(&e, 1, b3, 3); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "y"); kdb_enc_u32(&e, 4, 1);
    kdb_enc_end(&e);
    CHECK_RC("u16 as 3 bytes", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "y"); kdb_enc_u64(&e, 4, 1);
    kdb_enc_end(&e);
    CHECK_RC("u32 as 8 bytes", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_END); kdb_enc_bytes(&e, 1, b3, 0); kdb_enc_end(&e);
    CHECK_RC("u64 as 0 bytes", send_enc(KDB_S_IN_ZONE, &e), KDB_E_TLV_LEN);
    uint8_t dig31[31] = { 0 };
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
    zb_required(&e, 0, ZN, 4); kdb_enc_end(&e);
    CHECK_RC("valid ZONE_BEGIN", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
    zb_required(&e, 0, ZN, 4);
    e.len -= 4 + KDB_DIGEST_LEN;   /* drop the 32-byte digest, add 31 */
    kdb_enc_bytes(&e, 8, dig31, sizeof(dig31)); kdb_enc_end(&e);
    CHECK_RC("digest of 31 bytes", send_enc(KDB_S_IN_BATCH, &e), KDB_E_TLV_LEN);

    /* strings: non-printable bytes, NUL, high bit, too long */
    static const char *bad_str[] = { "ab\001c", "ab\x7f", "a\x80", "tab\there", "line\nfeed" };
    for (size_t i = 0; i < sizeof(bad_str) / sizeof(bad_str[0]); i++) {
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
        kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, bad_str[i]); kdb_enc_str(&e, 3, "y"); kdb_enc_u32(&e, 4, 1);
        kdb_enc_end(&e);
        CHECK_RC("non-printable string", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_STR);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, 1); kdb_enc_bytes(&e, 2, "a\0b", 3); kdb_enc_str(&e, 3, "y"); kdb_enc_u32(&e, 4, 1);
    kdb_enc_end(&e);
    CHECK_RC("NUL in string", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_STR);
    char longs[100];
    memset(longs, 'a', sizeof(longs));
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_u16(&e, 1, 1); kdb_enc_bytes(&e, 2, longs, 65); kdb_enc_str(&e, 3, "y"); kdb_enc_u32(&e, 4, 1);
    kdb_enc_end(&e);
    CHECK_RC("loader_version 65 bytes", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_STR);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_PROFILE);
    kdb_enc_bytes(&e, 1, longs, 0); kdb_enc_str(&e, 2, "x");
    kdb_enc_end(&e);
    CHECK_RC("empty profile name", send_enc(KDB_S_IN_BATCH, &e), KDB_E_TLV_STR);
    /* settings text: TAB and LF are allowed there, other controls are not */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_PROFILE);
    kdb_enc_str(&e, 1, "p"); kdb_enc_str(&e, 2, "a\tb\n\x01");
    kdb_enc_end(&e);
    CHECK_RC("control in settings", send_enc(KDB_S_IN_BATCH, &e), KDB_E_TLV_STR);
    {   /* 65535 bytes of settings fit, the TLV length is a u16 */
        char *big = malloc(65535);
        memset(big, 'x', 65535);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_PROFILE);
        kdb_enc_str(&e, 1, "p"); kdb_enc_bytes(&e, 2, big, 65535);
        kdb_enc_end(&e);
        CHECK(!e.err);
        CHECK_RC("settings 65535", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_PROFILE);
        CHECK(kdb_enc_bytes(&e, 2, big, 65536) != 0 && e.err);   /* the encoder refuses a value above a u16 */
        free(big);
    }

    /* names */
    char lbl65[80];
    memset(lbl65, 'a', 65);
    strcpy(lbl65 + 65, ".test.");
    struct { const char *name; const char *why; } bad_names[] = {
        { "example.test", "relative" }, { "", "empty" }, { "a..test.", "empty label" }, { ".a.test.", "leading dot" },
        { "a b.test.", "space" }, { "a\\b.test.", "non-canonical escape" }, { "a\\.b\\", "dangling escape" },
        { "\\999.test.", "bad decimal escape" }, { "a\x01.test.", "control" }, { "a\xc3\xa9.test.", "UTF-8" },
        { lbl65, "label of 65 octets" },
    };
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_DELETE);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, bad_names[i].name); kdb_enc_i64(&e, 3, 1);
        kdb_enc_end(&e);
        kdb_rc_t rc = send_in(KDB_S_IN_BATCH, e.buf, e.len, NULL, NULL);
        if (rc != KDB_E_TLV_NAME) printf("  name case: %s\n", bad_names[i].why);
        CHECK_RC("bad name", rc, KDB_E_TLV_NAME);
    }
    {   /* a name of 256 octets on the wire; and a text longer than 1024 */
        char nm[1200];
        size_t o = 0;
        for (int l = 0; l < 5; l++) { memset(nm + o, 'a', 63); o += 63; nm[o++] = '.'; }   /* 5 * 64 = 320 > 255 */
        nm[o] = '\0';
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_DELETE);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, nm); kdb_enc_i64(&e, 3, 1); kdb_enc_end(&e);
        CHECK_RC("name above 255 octets", send_enc(KDB_S_IN_BATCH, &e), KDB_E_TLV_NAME);
        memset(nm, 'a', 1100); nm[1100] = '\0';
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_DELETE);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, nm); kdb_enc_i64(&e, 3, 1); kdb_enc_end(&e);
        CHECK_RC("name text above 1024", send_enc(KDB_S_IN_BATCH, &e), KDB_E_TLV_NAME);
    }
    {   /* names that are accepted */
        static const char *good[] = { ".", "a.", "A.Test.", "a\\.b.test.", "a\\032b.test.", "\\000.test.", "_dmarc.example.test." };
        for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
            kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_DELETE);
            kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, good[i]); kdb_enc_i64(&e, 3, 1); kdb_enc_end(&e);
            kdb_rc_t rc = send_enc(KDB_S_IN_BATCH, &e);
            if (rc != KDB_OK) printf("  rejected: %s\n", good[i]);
            CHECK_RC("good name", rc, KDB_OK);
        }
    }

    /* view index and enumerations out of range */
    kdb_enc_reset(&e); m_zone_begin(&e, NVIEWS, ZN, 4);
    CHECK_RC("view index == view count", send_in(KDB_S_IN_BATCH, e.buf, e.len, NULL, reason), KDB_E_RANGE);
    CHECK(strstr(reason, "view index") != NULL);
    kdb_enc_reset(&e); m_zone_begin(&e, NVIEWS - 1, ZN, 4);
    CHECK_RC("view index == count - 1", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    kdb_enc_reset(&e); m_zone_begin(&e, 65535, ZN, 4);
    CHECK_RC("view index 65535", send_enc(KDB_S_IN_BATCH, &e), KDB_E_RANGE);
    kdb_enc_reset(&e); m_zone_delete(&e);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_DELETE);
    kdb_enc_u16(&e, 1, 3); kdb_enc_name(&e, 2, ZN); kdb_enc_i64(&e, 3, 1); kdb_enc_end(&e);
    CHECK_RC("ZONE_DELETE view 3", send_enc(KDB_S_IN_BATCH, &e), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
    kdb_enc_u16(&e, 1, 9); kdb_enc_name(&e, 2, ZN); kdb_enc_i64(&e, 3, 1); kdb_enc_str(&e, 4, "r"); kdb_enc_end(&e);
    CHECK_RC("ZONE_FAILED view 9", send_enc(KDB_S_IN_BATCH, &e), KDB_E_RANGE);
    {
        kdb_limits_t any = { 1000, 100000, KDB_VIEWS_ANY };
        kdb_enc_reset(&e); m_zone_begin(&e, 65535, ZN, 4);
        CHECK_RC("view check off", send_in(KDB_S_IN_BATCH, e.buf, e.len, &any, NULL), KDB_OK);
        kdb_limits_t none = { 1000, 100000, 0 };
        kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 4);
        CHECK_RC("zero views", send_in(KDB_S_IN_BATCH, e.buf, e.len, &none, NULL), KDB_E_RANGE);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(&e, 1, 1); kdb_enc_u8(&e, 2, 5); kdb_enc_u64(&e, 3, 1); kdb_enc_end(&e);
    CHECK_RC("batch kind 5", send_enc(KDB_S_READY, &e), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
    zb_required(&e, 0, ZN, 4);
    /* header, tag 1 (u16), tag 2 (name), tag 3 (i64), then tag 4 header: the zone_kind value byte follows */
    e.buf[KDB_HEADER_LEN + (4 + 2) + (4 + (int)strlen(ZN)) + (4 + 8) + 4] = 3;
    kdb_enc_end(&e);
    CHECK_RC("zone kind 3", send_enc(KDB_S_IN_BATCH, &e), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
    {   /* reserved zone flag bit */
        uint8_t dig[KDB_DIGEST_LEN] = { 0 };
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, ZN); kdb_enc_i64(&e, 3, 1); kdb_enc_u8(&e, 4, 0); kdb_enc_u32(&e, 5, 1);
        kdb_enc_u32(&e, 6, 64); kdb_enc_u64(&e, 7, 4); kdb_enc_bytes(&e, 8, dig, sizeof(dig));
    }
    kdb_enc_end(&e);
    CHECK_RC("reserved zone flag (bit 6; bit 2 is the tinydns flag since B8, bit 3 the fetch summary of D1a, bit 4 the zone image of M3, bit 5 the signer-wait mark of 0.7)", send_enc(KDB_S_IN_BATCH, &e), KDB_E_RANGE);
    kdb_enc_free(&e);
}

/* Backend -> loader direction: the same rules (decoder only) */
static kdb_rc_t decode_backend(const kdb_enc_t *e, uint32_t vc) {
    kdb_framer_t f;
    kdb_framer_init(&f, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
    kdb_rc_t rc = kdb_framer_feed(&f, e->buf, e->len);
    kdb_frame_t fr;
    if (rc == KDB_OK) rc = kdb_framer_next(&f, &fr);
    if (rc != KDB_OK) return rc;
    kdb_msg_t m;
    char why[KDB_REASON_LEN];
    return kdb_decode(&fr, vc, &m, why, sizeof(why));
}

static void test_backend_direction_rejects(void) {
    printf("[Backend -> loader decoder rules]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    m_config(&e);
    CHECK_RC("config ok", decode_backend(&e, 2), KDB_OK);
    /* B6b: shared_source is 0 or 1 */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG);
    kdb_enc_u64(&e, 1, 1); kdb_enc_str(&e, 2, "sqlite3");
    kdb_enc_nest_begin(&e, 4);
    kdb_enc_u16(&e, 1, 0); kdb_enc_str(&e, 2, "v"); kdb_enc_u8(&e, 5, 0); kdb_enc_u32(&e, 6, 2); kdb_enc_u32(&e, 7, 1000);
    kdb_enc_u64(&e, 8, 1); kdb_enc_u64(&e, 9, 1); kdb_enc_u8(&e, 10, 2);
    kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("shared_source 2 is refused", decode_backend(&e, 2), KDB_E_RANGE);
    /* unknown tag inside a nested VIEW entry */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG);
    kdb_enc_u64(&e, 1, 1); kdb_enc_str(&e, 2, "sqlite3");
    kdb_enc_nest_begin(&e, 4); kdb_enc_u16(&e, 77, 0); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("unknown nested tag", decode_backend(&e, 2), KDB_E_TLV_UNKNOWN);
    /* nested entry missing a required tag */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG);
    kdb_enc_u64(&e, 1, 1); kdb_enc_str(&e, 2, "sqlite3");
    kdb_enc_nest_begin(&e, 4); kdb_enc_u16(&e, 1, 0); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("nested missing tag", decode_backend(&e, 2), KDB_E_TLV_MISSING);
    /* nested entry truncated: the nested TLV claims more than its parent holds */
    static const uint8_t bad[] = { 0, 4, 0, 3, 0, 1, 0 };
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG);
    kdb_enc_u64(&e, 1, 1); kdb_enc_str(&e, 2, "sqlite3"); kdb_enc_bytes(&e, 4, bad + 4, 3);
    kdb_enc_end(&e);
    CHECK_RC("nested truncated", decode_backend(&e, 2), KDB_E_TLV_TRUNC);
    /* too many views */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG);
    kdb_enc_u64(&e, 1, 1); kdb_enc_str(&e, 2, "sqlite3");
    for (int i = 0; i <= KDB_MAX_CONFIG_VIEWS; i++) {
        kdb_enc_nest_begin(&e, 4);
        kdb_enc_u16(&e, 1, (uint16_t)i); kdb_enc_str(&e, 2, "v"); kdb_enc_u8(&e, 5, 0); kdb_enc_u32(&e, 6, 1);
        kdb_enc_u32(&e, 7, 1); kdb_enc_u64(&e, 8, 1); kdb_enc_u64(&e, 9, 1);
        kdb_enc_nest_end(&e);
    }
    kdb_enc_end(&e);
    CHECK(!e.err);
    CHECK_RC("1025 views", decode_backend(&e, 2), KDB_E_RANGE);
    /* auto_reload not 0/1 */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG);
    kdb_enc_u64(&e, 1, 1); kdb_enc_str(&e, 2, "sqlite3");
    kdb_enc_nest_begin(&e, 4);
    kdb_enc_u16(&e, 1, 0); kdb_enc_str(&e, 2, "v"); kdb_enc_u8(&e, 5, 2); kdb_enc_u32(&e, 6, 1);
    kdb_enc_u32(&e, 7, 1); kdb_enc_u64(&e, 8, 1); kdb_enc_u64(&e, 9, 1);
    kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("auto_reload 2", decode_backend(&e, 2), KDB_E_RANGE);
    /* signer_wait (item C): 0 and 1, not 2; absent = 1 */
    for (unsigned sw = 0; sw < 3; sw++) {
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG);
        kdb_enc_u64(&e, 1, 1); kdb_enc_str(&e, 2, "sqlite3");
        kdb_enc_nest_begin(&e, 4);
        kdb_enc_u16(&e, 1, 0); kdb_enc_str(&e, 2, "v"); kdb_enc_u8(&e, 5, 1); kdb_enc_u32(&e, 6, 1);
        kdb_enc_u32(&e, 7, 1); kdb_enc_u64(&e, 8, 1); kdb_enc_u64(&e, 9, 1);
        kdb_enc_nest_end(&e);
        kdb_enc_u8(&e, 9, (uint8_t)sw);
        kdb_enc_end(&e);
        CHECK_RC("signer_wait", decode_backend(&e, 2), sw < 2 ? KDB_OK : KDB_E_RANGE);
    }
    /* 0.7 M2: DEBUG carries one level, 0..99, and nothing else */
    for (unsigned lv = 0; lv <= 99; lv += 33) {
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_DEBUG); kdb_enc_u8(&e, 1, (uint8_t)lv); kdb_enc_end(&e);
        CHECK_RC("debug level", decode_backend(&e, 2), KDB_OK);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_DEBUG); kdb_enc_u8(&e, 1, 99); kdb_enc_end(&e);
    {
        kdb_framer_t f;
        kdb_framer_init(&f, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
        kdb_frame_t fr;
        kdb_msg_t m;
        char why[KDB_REASON_LEN];
        CHECK(kdb_framer_feed(&f, e.buf, e.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
        CHECK(kdb_decode(&fr, 2, &m, why, sizeof(why)) == KDB_OK && m.type == KDB_T_DEBUG && m.u.debug.level == 99);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_DEBUG); kdb_enc_u8(&e, 1, 100); kdb_enc_end(&e);
    CHECK_RC("debug 100", decode_backend(&e, 2), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_DEBUG); kdb_enc_end(&e);
    CHECK_RC("debug without a level", decode_backend(&e, 2), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_DEBUG); kdb_enc_u16(&e, 1, 1); kdb_enc_end(&e);
    CHECK_RC("debug level of two bytes", decode_backend(&e, 2), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_DEBUG); kdb_enc_u8(&e, 1, 1); kdb_enc_u8(&e, 2, 1); kdb_enc_end(&e);
    CHECK_RC("debug with a second tag", decode_backend(&e, 2), KDB_E_TLV_UNKNOWN);
    CHECK_STR(kdb_type_name(KDB_T_DEBUG), "DEBUG");
    /* RELOAD_REQ scope / target consistency */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_RELOAD_REQ);
    kdb_enc_u64(&e, 1, 1); kdb_enc_u8(&e, 2, 1); kdb_enc_u8(&e, 5, 0); kdb_enc_end(&e);
    CHECK_RC("scope 1 without zone", decode_backend(&e, 2), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_RELOAD_REQ);
    kdb_enc_u64(&e, 1, 1); kdb_enc_u8(&e, 2, 0); kdb_enc_u16(&e, 3, 0); kdb_enc_name(&e, 4, ZN); kdb_enc_u8(&e, 5, 0); kdb_enc_end(&e);
    CHECK_RC("scope 0 with zone", decode_backend(&e, 2), KDB_E_RANGE);
    kdb_enc_reset(&e); m_reload_req(&e, true);
    CHECK_RC("reload view 1 of 1", decode_backend(&e, 1), KDB_E_RANGE);
    CHECK_RC("reload view 1 of 2", decode_backend(&e, 2), KDB_OK);
    /* 0.8: force 2 (the Backend refused the zone) is for one zone */
    for (int sc = 0; sc < 2; sc++) {
        for (uint8_t fo = 2; fo < 4; fo++) {
            kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_RELOAD_REQ);
            kdb_enc_u64(&e, 1, 1); kdb_enc_u8(&e, 2, (uint8_t)sc);
            if (sc) { kdb_enc_u16(&e, 3, 1); kdb_enc_name(&e, 4, ZN); }
            kdb_enc_u8(&e, 5, fo); kdb_enc_end(&e);
            CHECK_RC("reload force 2, 3", decode_backend(&e, 2), sc == 1 && fo == 2 ? KDB_OK : KDB_E_RANGE);
        }
    }
    /* INVENTORY entry: bad name, view out of range, digest length */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "rel"); kdb_enc_i64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    { uint8_t d[32] = { 0 }; kdb_enc_bytes(&e, 5, d, 32); }
    kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("inventory bad name", decode_backend(&e, 2), KDB_E_TLV_NAME);
    kdb_enc_reset(&e); m_inventory(&e);
    CHECK_RC("inventory view 2 of 2", decode_backend(&e, 2), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "a."); kdb_enc_i64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    { uint8_t d[8] = { 0 }; kdb_enc_bytes(&e, 5, d, 8); }
    kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("inventory digest 8", decode_backend(&e, 2), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY); kdb_enc_u8(&e, 2, 0); kdb_enc_end(&e);
    CHECK_RC("inventory unknown tag", decode_backend(&e, 2), KDB_E_TLV_UNKNOWN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY); kdb_enc_end(&e);
    CHECK_RC("empty inventory chunk", decode_backend(&e, 2), KDB_OK);
    /* ZONE_RESULT status, BATCH_RESULT request ids */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_RESULT);
    kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, ZN); kdb_enc_u8(&e, 3, KDB_ST_SEND_BODY); kdb_enc_end(&e);
    CHECK_RC("status SEND_BODY", decode_backend(&e, 2), KDB_OK);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_RESULT);
    kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, ZN); kdb_enc_u8(&e, 3, KDB_ST_NOT_RESIDENT); kdb_enc_end(&e);
    CHECK_RC("status NOT_RESIDENT", decode_backend(&e, 2), KDB_OK);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_RESULT);
    kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, ZN); kdb_enc_u8(&e, 3, KDB_ST_NOT_RESIDENT + 1); kdb_enc_end(&e);
    CHECK_RC("status 7", decode_backend(&e, 2), KDB_E_RANGE);
    /* 0.7 signer-wait: tag 5, the source id of the answer to an upsert with KDB_EF_HOLD that was not held */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_RESULT);
    kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, ZN); kdb_enc_u8(&e, 3, KDB_ST_APPLIED); kdb_enc_i64(&e, 5, 4242); kdb_enc_end(&e);
    {
        kdb_framer_t f;
        kdb_framer_init(&f, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
        kdb_frame_t fr;
        kdb_msg_t zm;
        char why[KDB_REASON_LEN];
        CHECK(kdb_framer_feed(&f, e.buf, e.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK && kdb_decode(&fr, 2, &zm, why, sizeof(why)) == KDB_OK);
        CHECK(zm.u.zone_result.has_source_id && zm.u.zone_result.source_id == 4242 && zm.u.zone_result.status == KDB_ST_APPLIED);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_RESULT);
    { uint8_t ids[12] = { 0 };
      kdb_enc_u64(&e, 1, 1); kdb_enc_bytes(&e, 2, ids, 12); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u32(&e, 5, 0); kdb_enc_u32(&e, 6, 0); }
    kdb_enc_end(&e);
    CHECK_RC("request ids of 12 bytes", decode_backend(&e, 2), KDB_E_TLV_LEN);
    /* 0.7: tag 7, the store error of the batch (KDB_FEAT_BATCH_STATUS); absent = 0 */
    for (int with = 0; with < 2; with++) {
      kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_RESULT);
      kdb_enc_u64(&e, 1, 9); kdb_enc_u32(&e, 3, 1); kdb_enc_u32(&e, 4, 2); kdb_enc_u32(&e, 5, 3); kdb_enc_u32(&e, 6, 4);
      if (with) kdb_enc_u32(&e, 7, 5);
      kdb_enc_end(&e);
      kdb_framer_t f;
      kdb_framer_init(&f, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
      kdb_rc_t rc = kdb_framer_feed(&f, e.buf, e.len);
      kdb_frame_t fr;
      if (rc == KDB_OK) rc = kdb_framer_next(&f, &fr);
      kdb_msg_t m;
      char why[KDB_REASON_LEN];
      if (rc == KDB_OK) rc = kdb_decode(&fr, 1, &m, why, sizeof(why));
      CHECK_RC("BATCH_RESULT with / without tag 7", rc, KDB_OK);
      CHECK(rc == KDB_OK && m.u.batch_result.batch_id == 9 && m.u.batch_result.n_deleted == 4 && m.u.batch_result.store_error == (with ? 5u : 0u));
    }
    /* loader types on the Backend stream are unknown there */
    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION);
    CHECK_RC("HELLO on Backend stream", decode_backend(&e, 2), KDB_E_TYPE);
    kdb_enc_free(&e);
}

/* CONFIG with one view whose source (tag 3) is `src` bytes long */
static kdb_rc_t decode_config_source(const void *src, size_t n, kdb_config_view_t *out) {
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_enc_begin(&e, KDB_T_CONFIG);
    kdb_enc_u64(&e, 1, 1); kdb_enc_str(&e, 2, "sqlite3");
    kdb_enc_nest_begin(&e, 4);
    kdb_enc_u16(&e, 1, 0); kdb_enc_str(&e, 2, "v"); kdb_enc_bytes(&e, 3, src, n); kdb_enc_u8(&e, 5, 0);
    kdb_enc_u32(&e, 6, 1); kdb_enc_u32(&e, 7, 1); kdb_enc_u64(&e, 8, 1); kdb_enc_u64(&e, 9, 1);
    kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    kdb_framer_t f;
    kdb_framer_init(&f, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
    kdb_rc_t rc = kdb_framer_feed(&f, e.buf, e.len);
    kdb_frame_t fr;
    if (rc == KDB_OK) rc = kdb_framer_next(&f, &fr);
    kdb_msg_t m;
    char why[KDB_REASON_LEN];
    if (rc == KDB_OK) rc = kdb_decode(&fr, 1, &m, why, sizeof(why));
    if (rc == KDB_OK && out) {
        kdb_iter_t it;
        kdb_config_views(&m, &it);
        if (!kdb_config_views_next(&it, out)) rc = KDB_E_TLV_MISSING;
    }
    kdb_enc_free(&e);
    return rc;
}

static void test_path_charset(void) {
    printf("[paths: UTF-8 accepted, kept byte for byte; invalid UTF-8 and controls rejected]\n");
    kdb_config_view_t v;
    /* UTF-8 (2-, 3- and 4-byte sequences) and percent signs are taken literally, not decoded */
    static const char utf8[] = "/var/db/\xE6\x97\xA5\xE6\x9C\xAC/z\xC3\xA9%65 \xF0\x9F\x98\x80.sqlite3";
    CHECK_RC("UTF-8 path", decode_config_source(utf8, sizeof(utf8) - 1, &v), KDB_OK);
    CHECK(v.source.len == sizeof(utf8) - 1 && memcmp(v.source.p, utf8, sizeof(utf8) - 1) == 0);
    static const char pct[] = "/var/db/a%65%2F%00.sqlite3";
    CHECK_RC("percent sequences", decode_config_source(pct, sizeof(pct) - 1, &v), KDB_OK);
    CHECK(v.source.len == sizeof(pct) - 1 && memcmp(v.source.p, pct, sizeof(pct) - 1) == 0);
    static const char max4[] = "\xF4\x8F\xBF\xBF";   /* U+10FFFF */
    CHECK_RC("U+10FFFF", decode_config_source(max4, 4, NULL), KDB_OK);
    static const struct { const char *label; const char *b; size_t n; } bad[] = {
        { "lone continuation byte", "/a\x80", 3 },
        { "overlong 2-byte (C0 AF)", "/a\xC0\xAF", 4 },
        { "overlong 3-byte (E0 80 AF)", "/a\xE0\x80\xAF", 5 },
        { "overlong 4-byte (F0 80 80 AF)", "/a\xF0\x80\x80\xAF", 6 },
        { "surrogate U+D800", "/a\xED\xA0\x80", 5 },
        { "above U+10FFFF (F4 90 80 80)", "/a\xF4\x90\x80\x80", 6 },
        { "F5 lead byte", "/a\xF5\x80\x80\x80", 6 },
        { "truncated 3-byte sequence", "/a\xE3\x81", 4 },
        { "missing continuation", "/a\xE3\x41\x41", 5 },
        { "C0 control", "/a\x01", 3 },
        { "newline", "/a\nb", 4 },
        { "DEL", "/a\x7F", 3 },
        { "C1 control U+0085", "/a\xC2\x85", 4 },
        { "NUL", "/a\0b", 4 },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK_RC(bad[i].label, decode_config_source(bad[i].b, bad[i].n, NULL), KDB_E_TLV_STR);
    CHECK_RC("empty path", decode_config_source("", 0, NULL), KDB_E_TLV_STR);
    static char longp[1025];
    memset(longp, 'a', sizeof(longp));
    CHECK_RC("1023-byte path", decode_config_source(longp, 1023, NULL), KDB_OK);
    CHECK_RC("1024-byte path", decode_config_source(longp, 1024, NULL), KDB_E_TLV_STR);
}

/* ---------------------------------------------------------------- state machine */
static void test_state_matrix(void) {
    printf("[state machine: type x state]\n");
    static const uint16_t types[] = { KDB_T_HELLO, KDB_T_INVENTORY_REQ, KDB_T_BATCH_BEGIN, KDB_T_ZONE_BEGIN,
        KDB_T_ZONE_IMAGE, KDB_T_ZONE_END, KDB_T_ZONE_ABORT, KDB_T_ZONE_FAILED, KDB_T_ZONE_DELETE, KDB_T_PROFILE,
        KDB_T_BATCH_END, KDB_T_AUTO_STATUS };
    /* legal[state][type index] */
    static const bool legal[4][12] = {
        /* AWAIT_HELLO */ { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        /* READY       */ { 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        /* IN_BATCH    */ { 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 1, 0 },
        /* IN_ZONE     */ { 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0 },
    };
    kdb_enc_t e;
    kdb_enc_init(&e);
    for (int st = 0; st < 4; st++)
        for (size_t t = 0; t < 12; t++) {
            kdb_enc_reset(&e);
            m_valid(&e, types[t]);
            kdb_rc_t rc = send_enc((kdb_state_t)st, &e);
            if (legal[st][t]) {
                if (rc == KDB_E_STATE) printf("  state %d type %s rejected as out of state\n", st, kdb_type_name(types[t]));
                CHECK(rc != KDB_E_STATE);
            } else {
                if (rc != KDB_E_STATE) printf("  state %d type %s was not refused\n", st, kdb_type_name(types[t]));
                CHECK_RC("illegal in state", rc, KDB_E_STATE);
            }
        }
    /* the messages that complete a legal transition end in the next state */
    sess_t *s = malloc(sizeof(*s));
    sess_init(s, &LIM);
    sess_to(s, KDB_S_IN_ZONE);
    kdb_enc_reset(&e); m_zone_image_part(&e, 10, IMG_HDR, IMG_SZ); m_zone_end(&e, 10);
    CHECK_RC("finish zone", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    CHECK(s->sm.state == KDB_S_IN_BATCH);
    kdb_enc_reset(&e); m_batch_end(&e, 7, 1, 0, 0);
    CHECK_RC("finish batch", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    CHECK(s->sm.state == KDB_S_READY);
    kdb_enc_reset(&e); m_inv_req(&e);
    CHECK_RC("INVENTORY_REQ after a batch", sess_feed(s, e.buf, e.len, 0), KDB_E_STATE);
    CHECK_RC("sticky error", sess_feed(s, e.buf, 0, 0), KDB_E_STATE);
    CHECK(s->sm.state == KDB_S_ERROR);
    /* INVENTORY_REQ only once */
    sess_init(s, &LIM);
    sess_to(s, KDB_S_READY);
    kdb_enc_reset(&e); m_inv_req(&e); m_inv_req(&e);
    CHECK_RC("INVENTORY_REQ twice", sess_feed(s, e.buf, e.len, 0), KDB_E_STATE);
    /* HELLO twice, version mismatch */
    sess_init(s, &LIM);
    sess_to(s, KDB_S_READY);
    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION);
    CHECK_RC("HELLO twice", sess_feed(s, e.buf, e.len, 0), KDB_E_STATE);
    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION + 1);
    char reason[KDB_REASON_LEN];
    CHECK_RC("another version", send_in(KDB_S_AWAIT_HELLO, e.buf, e.len, NULL, reason), KDB_E_VERSION);
    CHECK(strstr(reason, "version") != NULL);
    kdb_enc_reset(&e); m_hello(&e, 0);
    CHECK_RC("version 0", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_VERSION);
    /* a Backend -> loader message handed to the machine is refused in every state */
    for (int st = 0; st < 4; st++) {
        kdb_enc_reset(&e); m_zone_result(&e);
        sess_t *q = malloc(sizeof(*q));
        sess_init(q, &LIM);
        sess_to(q, (kdb_state_t)st);
        kdb_frame_t fr = { KDB_T_ZONE_RESULT, e.buf + KDB_HEADER_LEN, (uint32_t)(e.len - KDB_HEADER_LEN) };
        CHECK_RC("Backend type to the machine", kdb_sm_accept(&q->sm, &fr, &q->m), KDB_E_STATE);
        free(q);
    }
    /* ZONE_ABORT returns to IN_BATCH and another zone can start */
    sess_init(s, &LIM);
    sess_to(s, KDB_S_IN_ZONE);
    kdb_enc_reset(&e); m_zone_abort(&e); m_zone_begin(&e, 0, "next.test.", 2); m_zone_image(&e, 2); m_zone_end(&e, 2);
    CHECK_RC("abort then next zone", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    CHECK(s->sm.state == KDB_S_IN_BATCH && s->sm.n_zones == 1);
    free(s);
    kdb_enc_free(&e);
}

static void test_counts_and_limits(void) {
    printf("[counts and limits]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    char reason[KDB_REASON_LEN];
    sess_t *s = malloc(sizeof(*s));

    /* ZONE_BEGIN rr_count */
    kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 1);
    CHECK_RC("rr_count 1 (an image has the SOA once)", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 0);
    CHECK_RC("rr_count 0", send_enc(KDB_S_IN_BATCH, &e), KDB_E_COUNT);
    kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 1000);
    CHECK_RC("rr_count == limit", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 1001);
    CHECK_RC("rr_count limit + 1", send_in(KDB_S_IN_BATCH, e.buf, e.len, NULL, reason), KDB_E_LIMIT_RECORDS);
    CHECK(strstr(reason, "max-zone-records") != NULL);
    kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, UINT64_MAX);
    CHECK_RC("rr_count 2^64-1", send_enc(KDB_S_IN_BATCH, &e), KDB_E_LIMIT_RECORDS);
    /* B7b: secondary and catalog consumer zones have rr_count 0 and no data (the primary rule of the image does not apply) */
    for (uint8_t zk = KDB_ZK_SECONDARY; zk <= KDB_ZK_CATALOG; zk++) {
        kdb_enc_reset(&e); m_zone_begin_kind(&e, 0, ZN, 0, zk);
        CHECK_RC("secondary kind, rr_count 0", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
        kdb_enc_reset(&e); m_zone_begin_kind(&e, 0, ZN, 2, zk);
        CHECK_RC("secondary kind, rr_count 2", send_enc(KDB_S_IN_BATCH, &e), KDB_E_COUNT);
        kdb_enc_reset(&e); m_zone_begin_kind(&e, 0, ZN, 1, zk);
        CHECK_RC("secondary kind, rr_count 1", send_enc(KDB_S_IN_BATCH, &e), KDB_E_COUNT);
        sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
        kdb_enc_reset(&e); m_zone_begin_kind(&e, 0, ZN, 0, zk); m_zone_end(&e, 0);
        CHECK_RC("secondary kind: BEGIN, END", sess_feed(s, e.buf, e.len, 0), KDB_OK);
        CHECK(s->sm.state == KDB_S_IN_BATCH && s->sm.n_zones == 1);
        sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
        kdb_enc_reset(&e); m_zone_begin_kind(&e, 0, ZN, 0, zk); m_zone_image_part(&e, 1, 0, IMG_HDR);
        CHECK_RC("secondary kind: ZONE_IMAGE where no image was announced", sess_feed(s, e.buf, e.len, 0), KDB_E_STATE);
        sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
        kdb_enc_reset(&e); m_zone_begin_kind(&e, 0, ZN, 0, zk); m_zone_end(&e, 2);
        CHECK_RC("secondary kind: ZONE_END count differs", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    }
    kdb_enc_reset(&e); m_zone_begin_kind(&e, 0, ZN, 0, KDB_ZK_PRIMARY);
    CHECK_RC("primary kind without the image flag", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    {   /* the default limits */
        kdb_limits_t d = { KDB_DEFAULT_MAX_ZONE_RECORDS, KDB_DEFAULT_MAX_ZONE_BYTES, KDB_VIEWS_ANY };
        kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, KDB_DEFAULT_MAX_ZONE_RECORDS);
        CHECK_RC("10M records", send_in(KDB_S_IN_BATCH, e.buf, e.len, &d, NULL), KDB_OK);
        kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, KDB_DEFAULT_MAX_ZONE_RECORDS + 1);
        CHECK_RC("10M + 1 records", send_in(KDB_S_IN_BATCH, e.buf, e.len, &d, NULL), KDB_E_LIMIT_RECORDS);
        kdb_sm_t sm;
        kdb_sm_init(&sm, NULL);
        CHECK(sm.lim.max_zone_records == 10000000ull && sm.lim.max_zone_bytes == (1ull << 30) && sm.lim.view_count == KDB_VIEWS_ANY);
    }

    /* the RR count: ZONE_BEGIN, the header of the image and ZONE_END say the same */
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
    kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 5); m_zone_image(&e, 6);
    CHECK_RC("n_rrs of the image above rr_count", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    CHECK(strstr(s->reason, "RR count") != NULL);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
    kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 5); m_zone_image(&e, 4);
    CHECK_RC("n_rrs of the image below rr_count", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    {   /* an image has at most 2^32 - 1 RRs: a zone that says more cannot have a header that agrees */
        kdb_limits_t big = { UINT64_MAX, UINT64_MAX, KDB_VIEWS_ANY };
        sess_init(s, &big); sess_to(s, KDB_S_IN_BATCH);
        kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 65535ull * 66000ull); m_zone_image(&e, 1);
        CHECK_RC("rr_count above 32 bits", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    }

    /* ZONE_END */
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_ZONE);   /* declared 10, the header of the image sent */
    kdb_enc_reset(&e); m_zone_end(&e, 11);
    CHECK_RC("ZONE_END count != ZONE_BEGIN", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    CHECK(strstr(s->reason, "ZONE_END") != NULL);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_ZONE);
    kdb_enc_reset(&e); m_zone_end(&e, 10);
    CHECK_RC("ZONE_END count == ZONE_BEGIN, the image incomplete", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    CHECK(strstr(s->reason, "image") != NULL);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_ZONE);
    kdb_enc_reset(&e); m_zone_image_part(&e, 10, IMG_HDR, IMG_SZ); m_zone_end(&e, 4);
    CHECK_RC("ZONE_END count != ZONE_BEGIN, the image complete", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_ZONE);
    kdb_enc_reset(&e); m_zone_image_part(&e, 10, IMG_HDR, IMG_SZ); m_zone_end(&e, 10);
    CHECK_RC("ZONE_END exact", sess_feed(s, e.buf, e.len, 0), KDB_OK);

    /* bytes: the size ZONE_BEGIN announces is the cap, checked before an octet of the image is read */
    {
        kdb_limits_t lb = { 1000, IMG_SZ, NVIEWS };
        sess_init(s, &lb); sess_to(s, KDB_S_IN_BATCH);
        kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 10); m_zone_image(&e, 10); m_zone_end(&e, 10);
        CHECK_RC("bytes == limit", sess_feed(s, e.buf, e.len, 0), KDB_OK);
        kdb_limits_t lb2 = { 1000, IMG_SZ - 8, NVIEWS };
        sess_init(s, &lb2); sess_to(s, KDB_S_IN_BATCH);
        kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 10);
        CHECK_RC("image size above the limit", sess_feed(s, e.buf, e.len, 0), KDB_E_LIMIT_BYTES);
        CHECK(strstr(s->reason, "max-zone-bytes") != NULL);
        /* the counter restarts with the next zone */
        sess_init(s, &lb); sess_to(s, KDB_S_IN_BATCH);
        kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 4); m_zone_image_part(&e, 4, 0, 3000); m_zone_abort(&e);
        m_zone_begin(&e, 0, ZN, 4); m_zone_image(&e, 4); m_zone_end(&e, 4);
        CHECK_RC("bytes per zone", sess_feed(s, e.buf, e.len, 0), KDB_OK);
        kdb_limits_t zero = { 1000, 0, NVIEWS };
        sess_init(s, &zero); sess_to(s, KDB_S_IN_BATCH);
        kdb_enc_reset(&e); m_zone_begin(&e, 0, ZN, 10);
        CHECK_RC("limit 0", sess_feed(s, e.buf, e.len, 0), KDB_E_LIMIT_BYTES);
    }

    /* BATCH_END */
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
    kdb_enc_reset(&e); m_batch_end(&e, 8, 0, 0, 0);
    CHECK_RC("BATCH_END other id", sess_feed(s, e.buf, e.len, 0), KDB_E_SEQ);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
    kdb_enc_reset(&e); m_batch_end(&e, 7, 1, 0, 0);
    CHECK_RC("BATCH_END zones", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
    kdb_enc_reset(&e); m_zone_failed(&e); m_zone_delete(&e); m_zone_delete(&e); m_batch_end(&e, 7, 0, 1, 1);
    CHECK_RC("BATCH_END deleted", sess_feed(s, e.buf, e.len, 0), KDB_E_COUNT);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
    kdb_enc_reset(&e); m_zone_failed(&e); m_zone_delete(&e); m_batch_end(&e, 7, 0, 1, 1);
    CHECK_RC("BATCH_END exact", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    /* an aborted zone is not counted */
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_ZONE);
    kdb_enc_reset(&e); m_zone_abort(&e); m_batch_end(&e, 7, 0, 0, 0);
    CHECK_RC("aborted zone not counted", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    /* a second batch starts its counters again */
    kdb_enc_reset(&e); m_batch_begin(&e, 8); m_zone_delete(&e); m_batch_end(&e, 8, 0, 0, 1);
    CHECK_RC("second batch", sess_feed(s, e.buf, e.len, 0), KDB_OK);

    /* profile count per batch */
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH);
    kdb_enc_reset(&e);
    for (unsigned i = 0; i < KDB_MAX_PROFILES; i++) m_profile(&e);
    CHECK_RC("65535 profiles", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    kdb_enc_reset(&e); m_profile(&e);
    CHECK_RC("65536th profile", sess_feed(s, e.buf, e.len, 0), KDB_E_LIMIT_PROFILES);
    free(s);
    kdb_enc_free(&e);
}

/* ---------------------------------------------------------------- feeding granularity */
static void test_chunking(void) {
    printf("[byte-at-a-time == whole buffer]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    m_hello(&e, KDB_VERSION); m_inv_req(&e); m_batch_begin(&e, 7); m_profile(&e);
    m_zone_begin(&e, 0, ZN, 4); m_zone_image_n(&e, 4, 2); m_zone_end(&e, 4);
    m_zone_failed(&e); m_zone_delete(&e); m_batch_end(&e, 7, 1, 1, 1);
    size_t good_len = e.len;
    CHECK(!e.err);

    sess_t *a = malloc(sizeof(*a)), *b = malloc(sizeof(*b));
    /* the valid stream, and every truncation / single corruption of it */
    for (size_t variant = 0; variant < good_len * 2 + 1; variant++) {
        uint8_t *buf = malloc(good_len);
        memcpy(buf, e.buf, good_len);
        size_t n = good_len;
        if (variant > 0 && variant <= good_len) n = variant - 1;                 /* truncated */
        else if (variant > good_len) buf[variant - good_len - 1] ^= 0xFF;       /* one byte flipped */
        sess_init(a, &LIM);
        sess_init(b, &LIM);
        kdb_rc_t ra = sess_feed(a, buf, n, 0);
        kdb_rc_t rb = sess_feed(b, buf, n, 1);
        kdb_rc_t rc7 = KDB_OK;
        if (variant % 16 == 0) { sess_t *c = malloc(sizeof(*c)); sess_init(c, &LIM); rc7 = sess_feed(c, buf, n, 7); CHECK(rc7 == ra && c->nframes == a->nframes); free(c); }
        if (ra != rb || a->nframes != b->nframes || a->sm.state != b->sm.state ||
            memcmp(a->types, b->types, sizeof(uint16_t) * (a->nframes < 256 ? a->nframes : 256)) != 0 ||
            strcmp(a->reason, b->reason) != 0) {
            printf("  variant %zu differs: whole %s/%d, bytes %s/%d\n", variant, kdb_rc_name(ra), a->nframes, kdb_rc_name(rb), b->nframes);
            g_failed++;
        }
        g_checks++;
        if (variant == 0) { CHECK_RC("valid stream", ra, KDB_OK); CHECK(a->nframes == 11 && a->sm.state == KDB_S_READY); }
        free(buf);
    }
    free(a);
    free(b);
    kdb_enc_free(&e);
}

static void test_encoder(void) {
    printf("[encoder]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    CHECK(kdb_enc_u8(&e, 1, 0) != 0 && e.err);                    /* no open message */
    kdb_enc_reset(&e);
    CHECK(kdb_enc_begin(&e, 0x1234) != 0 && e.err);               /* unknown type */
    kdb_enc_reset(&e);
    CHECK(kdb_enc_begin(&e, KDB_T_HELLO) == 0 && kdb_enc_begin(&e, KDB_T_HELLO) != 0);   /* nested begin */
    kdb_enc_reset(&e);
    kdb_enc_begin(&e, KDB_T_HELLO);
    CHECK(kdb_enc_nest_begin(&e, 4) == 0 && kdb_enc_nest_begin(&e, 4) != 0);             /* one level only */
    kdb_enc_reset(&e);
    kdb_enc_begin(&e, KDB_T_HELLO);
    kdb_enc_nest_begin(&e, 4);
    CHECK(kdb_enc_end(&e) != 0);                                  /* nest still open */
    kdb_enc_reset(&e);
    {   /* a ZONE_IMAGE of 600000 octets is one message (the limit of a frame is 1 MiB) */
        uint8_t *big = calloc(1, 600000);
        CHECK(kdb_enc_raw_msg(&e, KDB_T_ZONE_IMAGE, big, 600000) == 0 && !e.err);
        free(big);
    }
    kdb_enc_reset(&e);
    {   /* a nested entry above 65535 bytes */
        static uint8_t big[40000];
        kdb_enc_begin(&e, KDB_T_INVENTORY);
        kdb_enc_nest_begin(&e, 1);
        kdb_enc_bytes(&e, 1, big, sizeof(big));
        kdb_enc_bytes(&e, 2, big, sizeof(big));
        CHECK(kdb_enc_nest_end(&e) != 0);
    }
    kdb_enc_reset(&e);
    m_hello(&e, KDB_VERSION);                                               /* the buffer is reusable after a reset */
    CHECK(!e.err && e.len > KDB_HEADER_LEN);
    CHECK(memcmp(e.buf, "KDB1", 4) == 0 && e.buf[4] == 0 && e.buf[5] == KDB_T_HELLO && e.buf[6] == 0 && e.buf[7] == 0);
    uint32_t bl = ((uint32_t)e.buf[8] << 24) | ((uint32_t)e.buf[9] << 16) | ((uint32_t)e.buf[10] << 8) | e.buf[11];
    CHECK(bl == e.len - KDB_HEADER_LEN);
    /* HELLO, byte by byte as written in the header comment: tag 1 = u16 version 1 */
    CHECK(e.buf[12] == 0 && e.buf[13] == 1 && e.buf[14] == 0 && e.buf[15] == 2 && e.buf[16] == 0 && e.buf[17] == KDB_VERSION);
    kdb_enc_free(&e);
    CHECK(kdb_type_name(KDB_T_ZONE_BEGIN)[0] == 'Z' && strcmp(kdb_type_name(0x7777), "?") == 0);
}

/* ---------------------------------------------------------------- seed corpus for fuzz_db_stream */
static int write_seed(const char *dir, const char *name, uint8_t selector, const kdb_enc_t *e) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *fp = fopen(path, "wb");
    if (!fp) { perror(path); return -1; }
    fputc(selector, fp);       /* fuzz_db_stream: byte 0 selects chunking and options */
    fwrite(e->buf, 1, e->len, fp);
    fclose(fp);
    return 0;
}

/* ---------------------------------------------------------------- the store protocol (0.7 WP7a): MANIFEST / CHANGES, CONFIG cursors, FETCH_REQ source id */
static void ms_begin(kdb_enc_t *e, uint64_t batch, uint16_t view, uint64_t count, uint64_t cursor, uint8_t valid, uint32_t flags, const char *ident) {
    kdb_enc_begin(e, KDB_T_MANIFEST_BEGIN);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, view); kdb_enc_u64(e, 3, count); kdb_enc_u64(e, 4, cursor); kdb_enc_u8(e, 5, valid);
    if (ident) kdb_enc_bytes(e, 6, ident, strlen(ident));
    kdb_enc_u32(e, 7, flags);
    kdb_enc_end(e);
}
static void ms_page(kdb_enc_t *e, uint64_t batch, uint16_t view, uint32_t page, int n, int64_t first) {
    uint8_t dig[KDB_DIGEST_LEN];
    memset(dig, 0x42, sizeof(dig));
    kdb_enc_begin(e, KDB_T_MANIFEST);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, view); kdb_enc_u32(e, 3, page);
    for (int i = 0; i < n; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "z%lld.test.", (long long)(first + i));
        kdb_enc_nest_begin(e, 4);
        kdb_enc_i64(e, 1, first + i); kdb_enc_name(e, 2, nm); kdb_enc_u8(e, 3, (uint8_t)(i % 3)); kdb_enc_u64(e, 4, (uint64_t)i); kdb_enc_u64(e, 5, 1700000000u + (uint64_t)i);
        if (i % 2) kdb_enc_u8(e, 6, KDB_EF_STAMPED);
        if (i == 0) kdb_enc_u32(e, 7, 77);
        if (i == 1) kdb_enc_bytes(e, 8, dig, sizeof(dig));
        kdb_enc_nest_end(e);
    }
    kdb_enc_end(e);
}
static void ms_end(kdb_enc_t *e, uint64_t batch, uint16_t view, uint64_t n, uint64_t skipped, uint64_t cursor, uint8_t valid, uint8_t complete, const char *ident) {
    kdb_enc_begin(e, KDB_T_MANIFEST_END);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, view); kdb_enc_u64(e, 3, n); kdb_enc_u64(e, 4, skipped); kdb_enc_u64(e, 5, cursor); kdb_enc_u8(e, 6, valid);
    if (ident) kdb_enc_bytes(e, 7, ident, strlen(ident));
    kdb_enc_u8(e, 8, complete);
    kdb_enc_end(e);
}
/* entries: 1 upsert (stamped, forced, serial), 2 upsert (plain), 3 delete without a name, 4 delete with a name */
static void ms_changes_hdr(kdb_enc_t *e, uint64_t batch, uint16_t view, uint64_t cursor, uint8_t last, const char *ident) {
    kdb_enc_begin(e, KDB_T_CHANGES);
    kdb_enc_u64(e, 1, batch); kdb_enc_u16(e, 2, view); kdb_enc_u64(e, 3, cursor); kdb_enc_u8(e, 4, last);
    if (ident) kdb_enc_bytes(e, 5, ident, strlen(ident));
}
static void ms_entry(kdb_enc_t *e, int64_t id, uint8_t op, const char *name, int kind, uint8_t flags) {
    kdb_enc_nest_begin(e, 6);
    kdb_enc_i64(e, 1, id); kdb_enc_u8(e, 2, op);
    if (name) kdb_enc_name(e, 3, name);
    if (kind >= 0) kdb_enc_u8(e, 4, (uint8_t)kind);
    if (op == KDB_CH_UPSERT) { kdb_enc_u64(e, 5, 9); kdb_enc_u64(e, 6, 1700000001u); }
    if (flags) kdb_enc_u8(e, 7, flags);
    if (flags & KDB_EF_FORCE) kdb_enc_u32(e, 8, 4242);
    kdb_enc_nest_end(e);
}
static void ms_changes(kdb_enc_t *e, uint64_t batch, uint16_t view, uint64_t cursor, uint8_t last) {
    ms_changes_hdr(e, batch, view, cursor, last, "sqlite3:1:2");
    ms_entry(e, 1, KDB_CH_UPSERT, "a.test.", 0, KDB_EF_STAMPED | KDB_EF_FORCE);
    ms_entry(e, 2, KDB_CH_UPSERT, "b.test.", 2, 0);
    ms_entry(e, 3, KDB_CH_DELETE, NULL, -1, 0);
    ms_entry(e, 4, KDB_CH_DELETE, "d.test.", -1, 0);
    kdb_enc_end(e);
}

static int gen_corpus_fetch(const char *dir);
static int gen_corpus_image(const char *dir);

static int gen_corpus(const char *dir) {
    kdb_enc_t e;
    kdb_enc_init(&e);
    int rc = 0;
    m_hello(&e, KDB_VERSION); m_inv_req(&e); m_batch_begin(&e, 7); m_profile(&e);
    kdb_enc_begin(&e, KDB_T_ZONE_BEGIN); zb_required(&e, 1, ZN, 4); kdb_enc_str(&e, 9, "ixfr-history 5\n"); kdb_enc_str(&e, 10, "default"); kdb_enc_end(&e);
    m_zone_image_n(&e, 4, 2); m_zone_end(&e, 4);
    m_zone_failed(&e); m_zone_delete(&e); m_batch_end(&e, 7, 1, 1, 1);
    rc |= write_seed(dir, "seed_loader_batch.bin", 0x80, &e);
    kdb_enc_reset(&e);
    m_batch_begin(&e, 3); m_zone_begin(&e, 0, ZN, 4); m_zone_image_part(&e, 4, 0, 1024); m_zone_abort(&e);
    m_zone_begin(&e, 2, "b.test.", 3); m_zone_image(&e, 3); m_zone_end(&e, 3); m_batch_end(&e, 3, 1, 0, 0);
    rc |= write_seed(dir, "seed_loader_abort.bin", 0xC0, &e);   /* bit 6: start in READY */
    kdb_enc_reset(&e);
    kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);       /* B6a: a batch that answers a RELOAD_REQ (tag 4), empty */
    kdb_enc_u64(&e, 1, 9); kdb_enc_u8(&e, 2, KDB_BATCH_ZONE); kdb_enc_u64(&e, 3, 0); kdb_enc_u64(&e, 4, 4242);
    kdb_enc_end(&e);
    m_batch_end(&e, 9, 0, 0, 0);
    rc |= write_seed(dir, "seed_loader_request_batch.bin", 0xC0, &e);
    kdb_enc_reset(&e);
    kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);       /* ... with the one deleted zone it was asked for */
    kdb_enc_u64(&e, 1, 10); kdb_enc_u8(&e, 2, KDB_BATCH_ZONE); kdb_enc_u64(&e, 3, 0); kdb_enc_u64(&e, 4, 4243);
    kdb_enc_end(&e);
    m_zone_delete(&e); m_batch_end(&e, 10, 0, 0, 1);
    rc |= write_seed(dir, "seed_loader_request_delete.bin", 0xC0, &e);
    kdb_enc_reset(&e);
    kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);       /* 0.8 K6: an empty startup batch of a load in which a view could not be read: BATCH_END flags 2 (KDB_BEF_VIEW_ERR) with the mask of tag 6 */
    kdb_enc_u64(&e, 1, 11); kdb_enc_u8(&e, 2, KDB_BATCH_STARTUP); kdb_enc_u64(&e, 3, 0);
    kdb_enc_end(&e);
    {
        const uint8_t mask[2] = { 0x05, 0x80 };
        kdb_enc_begin(&e, KDB_T_BATCH_END);
        kdb_enc_u64(&e, 1, 11); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_VIEW_ERR); kdb_enc_bytes(&e, 6, mask, sizeof(mask));
        kdb_enc_end(&e);
    }
    rc |= write_seed(dir, "seed_loader_batch_view_err.bin", 0xC0, &e);
    kdb_enc_reset(&e);
    kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);       /* ... and flags 3 (KDB_BEF_SIGNER_SET | KDB_BEF_VIEW_ERR), no mask (every view) */
    kdb_enc_u64(&e, 1, 12); kdb_enc_u8(&e, 2, KDB_BATCH_STARTUP); kdb_enc_u64(&e, 3, 0);
    kdb_enc_end(&e);
    kdb_enc_begin(&e, KDB_T_BATCH_END);
    kdb_enc_u64(&e, 1, 12); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_SIGNER_SET | KDB_BEF_VIEW_ERR);
    kdb_enc_end(&e);
    rc |= write_seed(dir, "seed_loader_batch_view_err_signer.bin", 0xC0, &e);
    kdb_enc_reset(&e);
    m_config(&e); m_reload_req(&e, false); m_reload_req(&e, true); m_inventory(&e); m_inventory_end(&e);
    m_zone_result(&e); m_batch_result(&e);
    rc |= write_seed(dir, "seed_backend.bin", 0x80, &e);
    kdb_enc_reset(&e);        /* B7b: a SLAVE and a CONSUMER zone (no data), a primary around them; start inside a batch for the install run */
    m_zone_begin(&e, 0, ZN, 4); m_zone_image_n(&e, 4, 2); m_zone_end(&e, 4);
    m_zone_begin_kind(&e, 0, "s.test.", 0, KDB_ZK_SECONDARY); m_zone_end(&e, 0);
    m_zone_begin_kind(&e, 1, "c.test.", 0, KDB_ZK_CATALOG); m_zone_end(&e, 0);
    m_zone_begin_kind(&e, 0, "s.test.", 0, KDB_ZK_SECONDARY); m_zone_end(&e, 0);
    m_zone_begin(&e, 0, "s.test.", 4); m_zone_image_n(&e, 4, 2); m_zone_end(&e, 4);
    rc |= write_seed(dir, "seed_install_secondary.bin", 0xD0, &e);
    kdb_enc_reset(&e);
    m_hello(&e, KDB_VERSION); m_batch_begin(&e, 1);
    rc |= write_seed(dir, "seed_hello_batch_chunked.bin", 0x03, &e);
    kdb_enc_reset(&e);        /* B9: the auto reload report between two batches */
    m_batch_begin(&e, 2); m_batch_end(&e, 2, 0, 0, 0); m_auto_status(&e, 3); m_batch_begin(&e, 3); m_batch_end(&e, 3, 0, 0, 0);
    rc |= write_seed(dir, "seed_loader_auto_status.bin", 0xC0, &e);
    kdb_enc_reset(&e);        /* 0.7 WP7a: a pass and a drain (the harness starts in READY: BATCH_BEGIN first) */
    m_batch_begin(&e, 7); ms_begin(&e, 7, 1, 10, 55, 1, 0, "sqlite3:1:2"); ms_page(&e, 7, 1, 0, 3, 1); ms_page(&e, 7, 1, 1, 2, 4);
    ms_end(&e, 7, 1, 5, 1, 55, 1, 1, "sqlite3:1:2"); ms_changes(&e, 7, 1, 60, 1); m_zone_delete(&e); m_batch_end(&e, 7, 7, 0, 3);
    rc |= write_seed(dir, "seed_loader_store.bin", 0xC0, &e);
    kdb_enc_reset(&e);
    m_batch_begin(&e, 7); ms_begin(&e, 7, 0, 0, 0, 0, 2, NULL); ms_page(&e, 7, 0, 0, 2, 1); ms_end(&e, 7, 0, 2, 0, 0, 0, 0, NULL); m_batch_end(&e, 7, 2, 0, 0);
    rc |= write_seed(dir, "seed_loader_store_plain.bin", 0xC1, &e);
    kdb_enc_free(&e);
    return rc | gen_corpus_fetch(dir) | gen_corpus_image(dir);
}

/* B6a: BATCH_BEGIN tag 4 request_id (optional u64): the batch answers that RELOAD_REQ */
static void test_batch_request_id(void) {
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    char why[KDB_REASON_LEN];
    kdb_frame_t fr;
    kdb_framer_t f;
    /* with the tag (and tag 6) */
    kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(&e, 1, 5); kdb_enc_u8(&e, 2, KDB_BATCH_ZONE); kdb_enc_u64(&e, 3, 0); kdb_enc_u64(&e, 4, 0x0102030405060708ull); kdb_enc_u8(&e, 6, 1);
    kdb_enc_end(&e);
    kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    CHECK_RC("feed", kdb_framer_feed(&f, e.buf, e.len), KDB_OK);
    CHECK_RC("next", kdb_framer_next(&f, &fr), KDB_OK);
    CHECK_RC("decode with request_id", kdb_decode(&fr, NVIEWS, &m, why, sizeof(why)), KDB_OK);
    CHECK(m.u.batch_begin.request_id == 0x0102030405060708ull && m.u.batch_begin.kind == KDB_BATCH_ZONE && m.u.batch_begin.one_view);
    /* the state machine accepts it and the id of BATCH_END still has to match batch_id */
    CHECK_RC("state machine", send_enc(KDB_S_READY, &e), KDB_OK);
    /* without the tag: request_id 0 */
    kdb_enc_reset(&e); m_batch_begin(&e, 5);
    kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    CHECK_RC("feed2", kdb_framer_feed(&f, e.buf, e.len), KDB_OK);
    CHECK_RC("next2", kdb_framer_next(&f, &fr), KDB_OK);
    CHECK_RC("decode without request_id", kdb_decode(&fr, NVIEWS, &m, why, sizeof(why)), KDB_OK);
    CHECK(m.u.batch_begin.request_id == 0 && !m.u.batch_begin.one_view);
    /* a duplicate tag 4, a short tag 4 and an unknown tag are protocol errors */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(&e, 1, 5); kdb_enc_u8(&e, 2, 3); kdb_enc_u64(&e, 3, 0); kdb_enc_u64(&e, 4, 1); kdb_enc_u64(&e, 4, 2); kdb_enc_end(&e);
    CHECK_RC("duplicate request_id", send_enc(KDB_S_READY, &e), KDB_E_TLV_DUP);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(&e, 1, 5); kdb_enc_u8(&e, 2, 3); kdb_enc_u64(&e, 3, 0); kdb_enc_u32(&e, 4, 1); kdb_enc_end(&e);
    CHECK_RC("request_id of 4 bytes", send_enc(KDB_S_READY, &e), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(&e, 1, 5); kdb_enc_u8(&e, 2, 3); kdb_enc_u64(&e, 3, 0); kdb_enc_u64(&e, 4, 1); kdb_enc_u64(&e, 7, 1); kdb_enc_end(&e);
    CHECK_RC("tag 7 is unknown", send_enc(KDB_S_READY, &e), KDB_E_TLV_UNKNOWN);
    /* review db_ingest [1]: tag 5, the CONFIG generation the batch numbers its views with (optional u64; 0 without it) */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(&e, 1, 5); kdb_enc_u8(&e, 2, KDB_BATCH_DIFF); kdb_enc_u64(&e, 3, 0); kdb_enc_u64(&e, 5, 42); kdb_enc_end(&e);
    kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    CHECK_RC("feed3", kdb_framer_feed(&f, e.buf, e.len), KDB_OK);
    CHECK_RC("next3", kdb_framer_next(&f, &fr), KDB_OK);
    CHECK_RC("decode with the CONFIG generation", kdb_decode(&fr, NVIEWS, &m, why, sizeof(why)), KDB_OK);
    CHECK(m.u.batch_begin.cfg_generation == 42 && m.u.batch_begin.request_id == 0);
    CHECK_RC("state machine (generation)", send_enc(KDB_S_READY, &e), KDB_OK);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_BEGIN);
    kdb_enc_u64(&e, 1, 5); kdb_enc_u8(&e, 2, 3); kdb_enc_u64(&e, 3, 0); kdb_enc_u32(&e, 5, 1); kdb_enc_end(&e);
    CHECK_RC("generation of 4 bytes", send_enc(KDB_S_READY, &e), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); m_batch_begin(&e, 5);
    kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    CHECK_RC("feed4", kdb_framer_feed(&f, e.buf, e.len), KDB_OK);
    CHECK_RC("next4", kdb_framer_next(&f, &fr), KDB_OK);
    CHECK_RC("decode without the generation", kdb_decode(&fr, NVIEWS, &m, why, sizeof(why)), KDB_OK);
    CHECK(m.u.batch_begin.cfg_generation == 0);
    kdb_enc_free(&e);
}

/* B9: AUTO_STATUS, the loader's report on auto reload (legal between batches only, no state change) */
static void test_auto_status(void) {
    printf("[AUTO_STATUS]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    sess_t *s = malloc(sizeof(*s));
    sess_init(s, &LIM);
    sess_to(s, KDB_S_READY);
    m_auto_status(&e, 3);
    CHECK_RC("accepted between batches", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    CHECK(s->sm.state == KDB_S_READY && s->m.type == KDB_T_AUTO_STATUS && s->m.u.auto_status.n_entries == 3);
    kdb_iter_t it;
    kdb_auto_status_entry_t en;
    kdb_auto_status_entries(&s->m, &it);
    for (unsigned i = 0; i < 3; i++) {
        CHECK(kdb_auto_status_entries_next(&it, &en));
        CHECK(en.view == i && en.last_poll == 1700000000u + i && en.applied_seq == 41 + i && en.pending == i);
        CHECK(i == 1 ? (en.error.len == 24 && memcmp(en.error.p, "cannot open the database", 24) == 0) : en.error.p == NULL);
    }
    CHECK(!kdb_auto_status_entries_next(&it, &en));
    /* a batch follows and ends as usual; a report after it is fine again */
    kdb_enc_reset(&e); m_batch_begin(&e, 8); m_batch_end(&e, 8, 0, 0, 0); m_auto_status(&e, 1); m_batch_begin(&e, 9);
    CHECK_RC("around a batch", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    CHECK(s->sm.state == KDB_S_IN_BATCH);
    /* an empty report is valid */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS); kdb_enc_end(&e);
    CHECK_RC("no entries", send_enc(KDB_S_READY, &e), KDB_OK);
    /* decoded with chunks of one byte too */
    sess_init(s, &LIM);
    sess_to(s, KDB_S_READY);
    kdb_enc_reset(&e); m_auto_status(&e, 2);
    CHECK_RC("one byte at a time", sess_feed(s, e.buf, e.len, 1), KDB_OK);
    CHECK(s->m.u.auto_status.n_entries == 2);
    /* the rules of an entry */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, NVIEWS); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("view index out of range", send_enc(KDB_S_READY, &e), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u32(&e, 4, 1); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("missing applied_seq", send_enc(KDB_S_READY, &e), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u16(&e, 4, 1); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("pending of 2 bytes", send_enc(KDB_S_READY, &e), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_u8(&e, 14, 1); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("unknown tag 14", send_enc(KDB_S_READY, &e), KDB_E_TLV_UNKNOWN);
    /* item C (the signer): the optional tags 12 (zones that wait for the signer) and 13 (their first names) */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_u32(&e, 12, 3); kdb_enc_str(&e, 13, "a.test, b.test, and 1 more"); kdb_enc_nest_end(&e);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 1); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    {
        sess_t *ss = malloc(sizeof(*ss));
        kdb_iter_t sit;
        kdb_auto_status_entry_t sen;
        sess_init(ss, &LIM);
        sess_to(ss, KDB_S_READY);
        CHECK_RC("signer wait fields", sess_feed(ss, e.buf, e.len, 0), KDB_OK);
        kdb_auto_status_entries(&ss->m, &sit);
        CHECK(kdb_auto_status_entries_next(&sit, &sen));
        CHECK(sen.view == 0 && sen.sig_wait == 3 && sen.sig_names.len == 26 && memcmp(sen.sig_names.p, "a.test, b.test, and 1 more", 26) == 0);
        CHECK(kdb_auto_status_entries_next(&sit, &sen));
        CHECK(sen.view == 1 && sen.sig_wait == 0 && sen.sig_names.p == NULL);            /* absent = none wait */
        CHECK(!kdb_auto_status_entries_next(&sit, &sen));
        free(ss);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_u8(&e, 12, 3); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("sig_wait of 1 byte", send_enc(KDB_S_READY, &e), KDB_E_TLV_LEN);
    /* B11: the optional tags 6..11 (reload requests of a multi-server database) */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 1); kdb_enc_u64(&e, 2, 0); kdb_enc_u64(&e, 3, 0); kdb_enc_u32(&e, 4, 0);
    kdb_enc_u8(&e, 6, KDB_AS_REQ); kdb_enc_str(&e, 7, "ns1"); kdb_enc_u64(&e, 8, 1234567890123ull); kdb_enc_u8(&e, 9, 1);
    kdb_enc_str(&e, 10, "cannot write karidns_server_status"); kdb_enc_u64(&e, 11, 1700000001u); kdb_enc_nest_end(&e);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 2); kdb_enc_u64(&e, 2, 5); kdb_enc_u64(&e, 3, 6); kdb_enc_u32(&e, 4, 7); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    sess_init(s, &LIM);
    sess_to(s, KDB_S_READY);
    CHECK_RC("request fields", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    kdb_auto_status_entries(&s->m, &it);
    CHECK(kdb_auto_status_entries_next(&it, &en));
    CHECK(en.view == 1 && en.flags == KDB_AS_REQ && en.server_id.len == 3 && memcmp(en.server_id.p, "ns1", 3) == 0 &&
          en.req_generation == 1234567890123ull && en.req_ok && en.req_error.len == 34 && en.req_time == 1700000001u);
    CHECK(kdb_auto_status_entries_next(&it, &en));
    CHECK(en.view == 2 && en.flags == KDB_AS_AUTO && en.server_id.p == NULL && en.req_generation == 0 && !en.req_ok &&
          en.req_error.p == NULL && en.req_time == 0);      /* an entry of B9 / B10 (no flags) is about auto reload */
    CHECK(!kdb_auto_status_entries_next(&it, &en));
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_u8(&e, 6, 4); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("flags above 3", send_enc(KDB_S_READY, &e), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_u8(&e, 9, 2); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("req_ok above 1", send_enc(KDB_S_READY, &e), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_str(&e, 7, ""); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("empty server id", send_enc(KDB_S_READY, &e), KDB_E_TLV_STR);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_str(&e, 7, "01234567890123456789012345678901234567890123456789012345678901234"); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("server id of 65 bytes", send_enc(KDB_S_READY, &e), KDB_E_TLV_STR);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_bytes(&e, 10, "bad\x01text", 8); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("control character in req_error", send_enc(KDB_S_READY, &e), KDB_E_TLV_STR);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_u32(&e, 8, 1); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("req_generation of 4 bytes", send_enc(KDB_S_READY, &e), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_bytes(&e, 5, "bad\x01text", 8); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("control character in the error", send_enc(KDB_S_READY, &e), KDB_E_TLV_STR);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    kdb_enc_u8(&e, 2, 1);
    kdb_enc_end(&e);
    CHECK_RC("tag 2 at the top is unknown", send_enc(KDB_S_READY, &e), KDB_E_TLV_UNKNOWN);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_AUTO_STATUS);
    for (int i = 0; i <= KDB_MAX_CONFIG_VIEWS; i++) {
        kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_u64(&e, 2, 1); kdb_enc_u64(&e, 3, 1); kdb_enc_u32(&e, 4, 1); kdb_enc_nest_end(&e);
    }
    kdb_enc_end(&e);
    CHECK(!e.err);
    CHECK_RC("1025 entries", send_enc(KDB_S_READY, &e), KDB_E_RANGE);
    /* before the HELLO it is refused */
    kdb_enc_reset(&e); m_auto_status(&e, 1);
    CHECK_RC("before HELLO", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_STATE);
    free(s);
    kdb_enc_free(&e);
}

/* ---------------------------------------------------------------- the check protocol (B12, dns_db_checkproto.h) */
static void test_checkproto(void) {
    char out[64], back[64];
    bool trunc;
    /* escape: printable ASCII as it is; TAB, LF, backslash, DEL and bytes above 0x7e as \DDD (decimal) */
    size_t n = chk_escape("a b\tc\n\\d\x7f\xc3\xa9", 11, out, sizeof(out), &trunc);
    CHECK_STR(out, "a b\\009c\\010\\092d\\127\\195\\169");
    CHECK(n == strlen(out) && !trunc);
    /* round trip, byte for byte (a NUL does not come back: chk_unescape() refuses \000, see below) */
    const char raw[] = { 'x', 1, 'y', '\r', '"', '\'', (char)0xff, '\\', '1', '2', '3' };
    n = chk_escape(raw, sizeof(raw), out, sizeof(out), &trunc);
    CHECK(!trunc);
    size_t m = chk_unescape(out, n, back, sizeof(back));
    CHECK(m == sizeof(raw) && memcmp(back, raw, sizeof(raw)) == 0);
    /* truncation never cuts an escape, and says so */
    n = chk_escape("\x01\x02\x03\x04", 4, out, 10, &trunc);
    CHECK(trunc && n == 8 && strcmp(out, "\\001\\002") == 0);
    n = chk_escape("abcdef", 6, out, 4, &trunc);
    CHECK(trunc && n == 3 && strcmp(out, "abc") == 0);
    CHECK(chk_escape("abc", 3, out, 0, &trunc) == 0 && trunc);                /* nothing fits, and it is said */
    CHECK(chk_escape("", 0, out, 0, &trunc) == 0 && !trunc);
    CHECK(chk_escape("abc", 3, out, 0, NULL) == 0);
    CHECK(chk_unescape("a\\000b", 6, back, sizeof(back)) == (size_t)-1);      /* \000: a NUL would cut the C string */
    /* unescape: every malformed input is refused */
    CHECK(chk_unescape("a\\", 2, back, sizeof(back)) == (size_t)-1);          /* a backslash at the end */
    CHECK(chk_unescape("\\12", 3, back, sizeof(back)) == (size_t)-1);         /* two digits */
    CHECK(chk_unescape("\\1x3", 4, back, sizeof(back)) == (size_t)-1);        /* not a digit */
    CHECK(chk_unescape("\\256", 4, back, sizeof(back)) == (size_t)-1);        /* above 255 */
    CHECK(chk_unescape("a\tb", 3, back, sizeof(back)) == (size_t)-1);         /* a raw TAB */
    CHECK(chk_unescape("\x80", 1, back, sizeof(back)) == (size_t)-1);         /* a high byte */
    CHECK(chk_unescape("abcd", 4, back, 4) == (size_t)-1);                    /* does not fit with its NUL */
    CHECK(chk_unescape("abc", 3, back, 4) == 3 && strcmp(back, "abc") == 0);
    CHECK(chk_unescape("", 0, back, 1) == 0);
    CHECK(chk_unescape("a", 1, back, 0) == (size_t)-1);
    /* split */
    char line[] = "E\t\ta.test.\t12\ttext";
    char *f[8];
    CHECK(chk_split(line, f, 8) == 5 && strcmp(f[0], "E") == 0 && f[1][0] == '\0' && strcmp(f[4], "text") == 0);
    char l2[] = "R\t1\t2\t3";
    CHECK(chk_split(l2, f, 3) == -1);                                          /* more fields than room */
    char l2b[] = "R\t1\t2\t3";
    CHECK(chk_split(l2b, f, 4) == 4);
    char l3[] = "Z\tbad\001ctl";
    CHECK(chk_split(l3, f, 8) == -1);                                          /* a control character other than TAB */
    char l3b[] = "Z\tcaf\xc3\xa9", l3c[] = "Z\tdel\x7f";
    CHECK(chk_split(l3b, f, 8) == -1 && chk_split(l3c, f, 8) == -1);           /* DEL and bytes from 0x80: not plain ASCII */
    char l4[] = "";
    CHECK(chk_split(l4, f, 8) == 1 && f[0][0] == '\0');
    char l5[] = "a\t";
    CHECK(chk_split(l5, f, 8) == 2 && f[1][0] == '\0');
    /* printable */
    char p[] = "ok\x01\x1b[31m\x7f\xc3z";
    chk_printable(p);
    CHECK_STR(p, "ok??[31m??z");
}

/* ---------------------------------------------------------------- the fetch stream (D1a, design 6.1) */
static void fz_begin(kdb_enc_t *e, uint16_t view, const char *name, uint64_t rr, uint32_t flags, uint8_t kind, uint64_t req) {
    uint8_t dig[KDB_DIGEST_LEN];
    memset(dig, (flags & KDB_ZF_SUMMARY) ? 0 : 0x6B, sizeof(dig));
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, view); kdb_enc_name(e, 2, name); kdb_enc_i64(e, 3, 5); kdb_enc_u8(e, 4, kind);
    const bool img = kind == KDB_ZK_PRIMARY && !(flags & KDB_ZF_SUMMARY);          /* 0.7 M3: the data of a primary zone is an image */
    kdb_enc_u32(e, 5, 77); kdb_enc_u32(e, 6, flags | (img ? KDB_ZF_IMAGE : 0)); kdb_enc_u64(e, 7, rr); kdb_enc_bytes(e, 8, dig, sizeof(dig));
    if (img) kdb_enc_u64(e, 23, IMG_SZ);
    if (kind != KDB_ZK_PRIMARY) kdb_enc_str(e, 9, "masters { 192.0.2.1; };");
    if (req) kdb_enc_u64(e, 11, req);
    kdb_enc_end(e);
}
static void fz_failed(kdb_enc_t *e, uint64_t req) {
    kdb_enc_begin(e, KDB_T_ZONE_FAILED);
    kdb_enc_u16(e, 1, 2); kdb_enc_name(e, 2, "failed.test."); kdb_enc_i64(e, 3, 7); kdb_enc_str(e, 4, "busy");
    if (req) kdb_enc_u64(e, 5, req);
    kdb_enc_end(e);
}
static void fz_fetch_req(kdb_enc_t *e, uint64_t id, uint16_t view, const char *name, uint8_t prio, uint8_t mode) {
    kdb_enc_begin(e, KDB_T_FETCH_REQ);
    kdb_enc_u64(e, 1, id); kdb_enc_u16(e, 2, view); kdb_enc_name(e, 3, name); kdb_enc_u8(e, 4, prio); kdb_enc_u8(e, 5, mode);
}
static void sess_init_fetch(sess_t *s, const kdb_limits_t *lim) {
    memset(s, 0, sizeof(*s));
    kdb_framer_init(&s->f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    kdb_sm_init_fetch(&s->sm, lim ? lim : &LIM);
}
/* the bytes of e into a fresh fetch session that has been brought to `st` (READY, or IN_ZONE after a primary ZONE_BEGIN) */
static kdb_rc_t fetch_send(kdb_state_t st, const kdb_enc_t *e, char *reason) {
    CHECK(!e->err);
    sess_t *s = malloc(sizeof(*s));
    sess_init_fetch(s, NULL);
    if (st == KDB_S_IN_ZONE) {
        kdb_enc_t p;
        kdb_enc_init(&p);
        fz_begin(&p, 1, ZN, 10, 0, KDB_ZK_PRIMARY, 9);
        CHECK_RC("prefix", sess_feed(s, p.buf, p.len, 0), KDB_OK);
        kdb_enc_free(&p);
    }
    CHECK(s->sm.state == st);
    kdb_rc_t rc = sess_feed(s, e->buf, e->len, 0);
    if (reason) snprintf(reason, KDB_REASON_LEN, "%s", s->reason);
    free(s);
    return rc;
}
/* decode one Backend -> loader frame */
static kdb_rc_t dec_backend(const kdb_enc_t *e, kdb_msg_t *m, char *why) {
    kdb_framer_t f;
    kdb_frame_t fr;
    kdb_framer_init(&f, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
    kdb_rc_t rc = kdb_framer_feed(&f, e->buf, e->len);
    if (rc == KDB_OK) rc = kdb_framer_next(&f, &fr);
    if (rc != KDB_OK) { snprintf(why, KDB_REASON_LEN, "%s", f.reason); return rc; }
    return kdb_decode(&fr, NVIEWS, m, why, KDB_REASON_LEN);
}

static void test_fetch_req_and_inventory(void) {
    printf("[FETCH_REQ and the INVENTORY resident flag]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    char why[KDB_REASON_LEN];
    /* FETCH_REQ: every field comes back */
    fz_fetch_req(&e, 0x0102030405060708ull, 2, "fetch.test.", KDB_FETCH_PRIO_WARM, KDB_FETCH_SUMMARY);
    kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.type == KDB_T_FETCH_REQ && m.u.fetch_req.request_id == 0x0102030405060708ull && m.u.fetch_req.view == 2 &&
          strcmp(m.u.fetch_req.name, "fetch.test.") == 0 && m.u.fetch_req.priority == KDB_FETCH_PRIO_WARM &&
          m.u.fetch_req.mode == KDB_FETCH_SUMMARY && !m.u.fetch_req.has_range);
    CHECK_STR(kdb_type_name(KDB_T_FETCH_REQ), "FETCH_REQ");
    /* with a range (both ends) */
    kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_name(&e, 6, "a.example.test."); kdb_enc_name(&e, 7, "m.example.test."); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ with a range", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.u.fetch_req.has_range && strcmp(m.u.fetch_req.range_lo, "a.example.test.") == 0 && strcmp(m.u.fetch_req.range_hi, "m.example.test.") == 0);
    /* rejected: one end of a range, request id 0, priority 3, mode 2, view out of range, unknown tag 8, a missing field, a bad name, a duplicate */
    kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_name(&e, 6, "a.test."); kdb_enc_end(&e);
    CHECK_RC("range_lo alone", dec_backend(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_name(&e, 7, "a.test."); kdb_enc_end(&e);
    CHECK_RC("range_hi alone", dec_backend(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); fz_fetch_req(&e, 0, 0, ZN, 0, 0); kdb_enc_end(&e);
    CHECK_RC("request id 0", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, KDB_FETCH_PRIO_N, 0); kdb_enc_end(&e);
    CHECK_RC("priority 3", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, KDB_FETCH_LOOKUP_FULL + 1); kdb_enc_end(&e);
    CHECK_RC("mode 4", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, NVIEWS, ZN, 0, 0); kdb_enc_end(&e);
    CHECK_RC("view out of range", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_u32(&e, 10, 7); kdb_enc_end(&e);                      /* 0.8 A10: tag 10 is the serial the Backend has */
    CHECK_RC("tag 10, the serial the Backend has", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.u.fetch_req.has_serial && m.u.fetch_req.have_serial == 7);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, KDB_FETCH_SUMMARY); kdb_enc_u32(&e, 10, 7); kdb_enc_end(&e);
    CHECK_RC("tag 10 with a summary", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_u8(&e, 10, 1); kdb_enc_end(&e);
    CHECK_RC("tag 10 of one octet", dec_backend(&e, &m, why), KDB_E_TLV_LEN);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_u8(&e, 11, 1); kdb_enc_end(&e);
    CHECK_RC("unknown tag 11", dec_backend(&e, &m, why), KDB_E_TLV_UNKNOWN);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_u8(&e, 5, 1); kdb_enc_end(&e);
    CHECK_RC("duplicate tag", dec_backend(&e, &m, why), KDB_E_TLV_DUP);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, "not canonical", 0, 0); kdb_enc_end(&e);
    CHECK_RC("bad name", dec_backend(&e, &m, why), KDB_E_TLV_NAME);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_FETCH_REQ); kdb_enc_u64(&e, 1, 1); kdb_enc_u16(&e, 2, 0); kdb_enc_name(&e, 3, ZN); kdb_enc_u8(&e, 4, 0); kdb_enc_end(&e);
    CHECK_RC("mode missing", dec_backend(&e, &m, why), KDB_E_TLV_MISSING);
    /* the loader cannot send it, and the Backend cannot receive a loader message on this direction */
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ from the loader", send_in(KDB_S_READY, e.buf, e.len, NULL, NULL), KDB_E_TYPE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_u16(&e, 9, 3); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ with tag 9 from the loader", send_in(KDB_S_READY, e.buf, e.len, NULL, NULL), KDB_E_TYPE);     /* (0.7 plan A: the Backend never decodes it) */

    /* INVENTORY: resident (explicit or by default) needs its digest, a non-resident entry has none */
    uint8_t dig[KDB_DIGEST_LEN];
    memset(dig, 0x33, sizeof(dig));
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "res.test."); kdb_enc_i64(&e, 3, 1); kdb_enc_u32(&e, 4, 10);
    kdb_enc_bytes(&e, 5, dig, sizeof(dig)); kdb_enc_u8(&e, 6, 1); kdb_enc_nest_end(&e);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "cold.test."); kdb_enc_i64(&e, 3, 2); kdb_enc_u32(&e, 4, 20);
    kdb_enc_u8(&e, 6, 0); kdb_enc_nest_end(&e);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 2); kdb_enc_name(&e, 2, "dflt.test."); kdb_enc_i64(&e, 3, 3); kdb_enc_u32(&e, 4, 30);
    kdb_enc_bytes(&e, 5, dig, sizeof(dig)); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("INVENTORY with a cold entry", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.u.inventory.n_entries == 3);
    kdb_iter_t it;
    kdb_inventory_entry_t en;
    kdb_inventory_entries(&m, &it);
    CHECK(kdb_inventory_entries_next(&it, &en) && en.resident && strcmp(en.name, "res.test.") == 0 && en.digest[0] == 0x33);
    CHECK(kdb_inventory_entries_next(&it, &en) && !en.resident && strcmp(en.name, "cold.test.") == 0 && en.digest[0] == 0 && en.serial == 20);
    CHECK(kdb_inventory_entries_next(&it, &en) && en.resident && strcmp(en.name, "dflt.test.") == 0 && en.digest[31] == 0x33);
    CHECK(!kdb_inventory_entries_next(&it, &en));
    /* a cold entry may carry a digest anyway; a resident entry without one is refused, by default too */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "x.test."); kdb_enc_i64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_bytes(&e, 5, dig, sizeof(dig)); kdb_enc_u8(&e, 6, 0); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("cold entry with a digest", dec_backend(&e, &m, why), KDB_OK);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "x.test."); kdb_enc_i64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_u8(&e, 6, 1); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("resident without a digest", dec_backend(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "x.test."); kdb_enc_i64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("no flag and no digest", dec_backend(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_INVENTORY);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "x.test."); kdb_enc_i64(&e, 3, 1); kdb_enc_u32(&e, 4, 1);
    kdb_enc_u8(&e, 6, 2); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    CHECK_RC("resident 2", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_free(&e);
}

static void test_fetch_stream_machine(void) {
    printf("[the fetch stream state machine]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    char why[KDB_REASON_LEN];
    /* a whole conversation: a profile and a primary with data, a summary, a secondary, a failure, an aborted zone; byte at a time too */
    m_profile(&e);
    fz_begin(&e, 1, ZN, 4, 0, KDB_ZK_PRIMARY, 11);
    m_zone_image_n(&e, 4, 2); m_zone_end(&e, 4);
    fz_begin(&e, 0, "sum.test.", 0, KDB_ZF_SUMMARY | KDB_ZF_PRESIGNED, KDB_ZK_PRIMARY, 12); m_zone_end(&e, 0);
    fz_begin(&e, 2, "sec.test.", 0, 0, KDB_ZK_SECONDARY, 13); m_zone_end(&e, 0);
    fz_failed(&e, 14);
    fz_begin(&e, 0, "ab.test.", 3, 0, KDB_ZK_PRIMARY, 15); m_zone_image_part(&e, 3, 0, 1024); m_zone_abort(&e);
    CHECK(!e.err);
    for (int chunk = 0; chunk <= 7; chunk += 7) {
        sess_t *s = malloc(sizeof(*s));
        sess_init_fetch(s, NULL);
        CHECK(s->sm.state == KDB_S_READY && s->sm.fetch);
        CHECK_RC("conversation", sess_feed(s, e.buf, e.len, (size_t)chunk), KDB_OK);
        CHECK(s->nframes == 13 && s->sm.state == KDB_S_READY && s->sm.n_profiles == 0);
        free(s);
    }
    sess_t *s = malloc(sizeof(*s));
    sess_init_fetch(s, NULL);
    kdb_enc_t p;
    kdb_enc_init(&p);
    fz_begin(&p, 1, ZN, 4, 0, KDB_ZK_PRIMARY, 77);
    CHECK_RC("begin", sess_feed(s, p.buf, p.len, 0), KDB_OK);
    CHECK(s->sm.state == KDB_S_IN_ZONE && s->sm.zone_req_id == 77 && s->m.u.zone_begin.request_id == 77);
    free(s);
    kdb_enc_free(&p);

    /* what the fetch stream does not take, in READY: everything but PROFILE, ZONE_BEGIN and ZONE_FAILED */
    static const uint16_t no_ready[] = { KDB_T_HELLO, KDB_T_INVENTORY_REQ, KDB_T_BATCH_BEGIN, KDB_T_ZONE_IMAGE, KDB_T_ZONE_END, KDB_T_ZONE_ABORT,
                                         KDB_T_ZONE_DELETE, KDB_T_BATCH_END, KDB_T_AUTO_STATUS };
    for (size_t i = 0; i < sizeof(no_ready) / sizeof(no_ready[0]); i++) {
        kdb_enc_reset(&e);
        m_valid(&e, no_ready[i]);
        CHECK_RC(kdb_type_name(no_ready[i]), fetch_send(KDB_S_READY, &e, why), KDB_E_STATE);
    }
    /* ... and in a zone: only the data, the end and the abort */
    static const uint16_t no_zone[] = { KDB_T_HELLO, KDB_T_INVENTORY_REQ, KDB_T_BATCH_BEGIN, KDB_T_ZONE_BEGIN, KDB_T_ZONE_FAILED, KDB_T_PROFILE,
                                        KDB_T_ZONE_DELETE, KDB_T_BATCH_END, KDB_T_AUTO_STATUS };
    for (size_t i = 0; i < sizeof(no_zone) / sizeof(no_zone[0]); i++) {
        kdb_enc_reset(&e);
        if (no_zone[i] == KDB_T_ZONE_BEGIN) fz_begin(&e, 1, ZN, 10, 0, KDB_ZK_PRIMARY, 8);
        else if (no_zone[i] == KDB_T_ZONE_FAILED) fz_failed(&e, 8);
        else m_valid(&e, no_zone[i]);
        CHECK_RC(kdb_type_name(no_zone[i]), fetch_send(KDB_S_IN_ZONE, &e, why), KDB_E_STATE);
    }
    /* the request id: required on the fetch stream, forbidden on the batch stream, never 0 */
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 10, 0, KDB_ZK_PRIMARY, 0);
    CHECK_RC("ZONE_BEGIN without a request id", fetch_send(KDB_S_READY, &e, why), KDB_E_STATE);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 10, 0, KDB_ZK_PRIMARY, 0); { /* request id 0 written out */
        kdb_enc_t z; kdb_enc_init(&z);
        uint8_t dig[KDB_DIGEST_LEN] = { 0 };
        kdb_enc_begin(&z, KDB_T_ZONE_BEGIN);
        kdb_enc_u16(&z, 1, 1); kdb_enc_name(&z, 2, ZN); kdb_enc_i64(&z, 3, 5); kdb_enc_u8(&z, 4, KDB_ZK_PRIMARY); kdb_enc_u32(&z, 5, 1); kdb_enc_u32(&z, 6, 0);
        kdb_enc_u64(&z, 7, 10); kdb_enc_bytes(&z, 8, dig, sizeof(dig)); kdb_enc_u64(&z, 11, 0); kdb_enc_end(&z);
        CHECK_RC("ZONE_BEGIN request id 0", fetch_send(KDB_S_READY, &z, why), KDB_E_RANGE);
        kdb_enc_free(&z);
    }
    kdb_enc_reset(&e); fz_failed(&e, 0);
    CHECK_RC("ZONE_FAILED without a request id", fetch_send(KDB_S_READY, &e, why), KDB_E_STATE);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 10, 0, KDB_ZK_PRIMARY, 5);
    CHECK_RC("batch stream: ZONE_BEGIN with a request id", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); fz_failed(&e, 5);
    CHECK_RC("batch stream: ZONE_FAILED with a request id", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 0, KDB_ZF_SUMMARY, KDB_ZK_PRIMARY, 0);
    CHECK_RC("batch stream: a summary (D1a milestone 4: allowed, the Backend decides by CONFIG dir_only)", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    /* the SOA timers of a summary: all three or none */
    {
        uint8_t zd[KDB_DIGEST_LEN] = { 0 };
        for (int nt = 0; nt <= 3; nt++) {
            kdb_enc_reset(&e);
            kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
            kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, ZN); kdb_enc_i64(&e, 3, 5); kdb_enc_u8(&e, 4, KDB_ZK_PRIMARY); kdb_enc_u32(&e, 5, 9);
            kdb_enc_u32(&e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, zd, sizeof(zd)); kdb_enc_u64(&e, 11, 5);
            if (nt >= 1) kdb_enc_u32(&e, 12, 3600);
            if (nt >= 2) kdb_enc_u32(&e, 13, 600);
            if (nt >= 3) kdb_enc_u32(&e, 14, 1209600);
            kdb_enc_end(&e);
            sess_t *ts = malloc(sizeof(*ts));
            sess_init_fetch(ts, NULL);
            kdb_rc_t trc = sess_feed(ts, e.buf, e.len, 0);
            if (nt == 0 || nt == 3) {
                CHECK_RC("SOA timers", trc, KDB_OK);
                CHECK(ts->m.u.zone_begin.has_soa_timers == (nt == 3));
                if (nt == 3) CHECK(ts->m.u.zone_begin.soa_refresh == 3600 && ts->m.u.zone_begin.soa_retry == 600 && ts->m.u.zone_begin.soa_expire == 1209600);
            } else {
                CHECK_RC("SOA timers, not all three", trc, KDB_E_TLV_MISSING);
            }
            free(ts);
        }
    }
    /* D1a step 6, the apex of a summary (tags 15..20): all together, with the SOA timers, the TTLs at most 2^31 - 1, 1 to 8 canonical NS names */
    {
        uint8_t zd[KDB_DIGEST_LEN] = { 0 };
        static const struct { const char *what; unsigned skip; uint32_t soa_ttl; const char *ns; uint32_t flags; bool timers; kdb_rc_t want; } ac[] = {
            { "apex", 0, 900, "ns1.hosting.example.\nns2.hosting.example.", KDB_ZF_SUMMARY, true, KDB_OK },
            { "apex, one NS", 0, 0, "ns1.hosting.example.", KDB_ZF_SUMMARY, true, KDB_OK },
            { "apex without tag 15", 15, 900, "ns1.hosting.example.", KDB_ZF_SUMMARY, true, KDB_E_TLV_MISSING },
            { "apex without tag 20", 20, 900, "ns1.hosting.example.", KDB_ZF_SUMMARY, true, KDB_E_TLV_MISSING },
            { "apex, TTL over 2^31 - 1", 0, 0x80000000u, "ns1.hosting.example.", KDB_ZF_SUMMARY, true, KDB_E_RANGE },
            { "apex without the SOA timers", 0, 900, "ns1.hosting.example.", KDB_ZF_SUMMARY, false, KDB_E_RANGE },
            { "apex without the summary flag", 0, 900, "ns1.hosting.example.", 0, true, KDB_E_RANGE },
            { "apex, an NS name that is not absolute", 0, 900, "ns1.hosting.example", KDB_ZF_SUMMARY, true, KDB_E_TLV_NAME },
            { "apex, an empty NS name", 0, 900, "ns1.hosting.example.\n\nns2.hosting.example.", KDB_ZF_SUMMARY, true, KDB_E_TLV_NAME },
            { "apex, a trailing LF", 0, 900, "ns1.hosting.example.\n", KDB_ZF_SUMMARY, true, KDB_E_TLV_NAME },
            { "apex, nine NS names", 0, 900, "a.example.\nb.example.\nc.example.\nd.example.\ne.example.\nf.example.\ng.example.\nh.example.\ni.example.", KDB_ZF_SUMMARY, true, KDB_E_TLV_NAME },
        };
        for (size_t i = 0; i < sizeof(ac) / sizeof(ac[0]); i++) {
            kdb_enc_reset(&e);
            kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
            kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, ZN); kdb_enc_i64(&e, 3, 5); kdb_enc_u8(&e, 4, KDB_ZK_PRIMARY); kdb_enc_u32(&e, 5, 9);
            kdb_enc_u32(&e, 6, ac[i].flags); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, zd, sizeof(zd)); kdb_enc_u64(&e, 11, 5);
            if (ac[i].timers) { kdb_enc_u32(&e, 12, 3600); kdb_enc_u32(&e, 13, 600); kdb_enc_u32(&e, 14, 1209600); }
            if (ac[i].skip != 15) kdb_enc_name(&e, 15, "ns1.hosting.example.");
            kdb_enc_name(&e, 16, "host.hosting.example.");
            kdb_enc_u32(&e, 17, 300); kdb_enc_u32(&e, 18, ac[i].soa_ttl); kdb_enc_u32(&e, 19, 3600);
            if (ac[i].skip != 20) kdb_enc_bytes(&e, 20, (const uint8_t *)ac[i].ns, strlen(ac[i].ns));
            kdb_enc_end(&e);
            sess_t *ts = malloc(sizeof(*ts));
            sess_init_fetch(ts, NULL);
            kdb_rc_t trc = sess_feed(ts, e.buf, e.len, 0);
            CHECK_RC(ac[i].what, trc, ac[i].want);
            if (ac[i].want == KDB_OK) {
                const kdb_zone_begin_t *zb = &ts->m.u.zone_begin;
                CHECK(zb->has_apex && strcmp(zb->soa_mname, "ns1.hosting.example.") == 0 && strcmp(zb->soa_rname, "host.hosting.example.") == 0);
                CHECK(zb->soa_minimum == 300 && zb->soa_ttl == ac[i].soa_ttl && zb->ns_ttl == 3600 && zb->ns_names_len == strlen(ac[i].ns));
                CHECK(zb->ns_count == (i == 0 ? 2 : 1) && memcmp(zb->ns_names, ac[i].ns, zb->ns_names_len) == 0);
            }
            free(ts);
        }
        /* the glue (tag 21): records ns index | type | ttl | address, the indexes below the number of names and not decreasing, at most 8 for one index, the
         * address as long as its type says, the TTL at most 2^31 - 1; it is part of the apex */
        {
            static const uint8_t a1[] = { 0, 1, 0, 0, 0x0e, 0x10, 192, 0, 2, 53 };                                            /* ns 0: A 192.0.2.53, TTL 3600 */
            static const uint8_t a6[] = { 0, 28, 0, 0, 0x0e, 0x10, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53 };   /* ns 0: AAAA 2001:db8::53 */
            uint8_t two[sizeof(a1) + sizeof(a6)], rev[sizeof(a1) + sizeof(a6)], big[9 * sizeof(a1)], bad_ttl[sizeof(a1)], bad_type[sizeof(a1)], cut[sizeof(a1) - 1], ns1[sizeof(a1)];
            memcpy(two, a1, sizeof(a1)); memcpy(two + sizeof(a1), a6, sizeof(a6));
            memcpy(rev, a6, sizeof(a6)); memcpy(rev + sizeof(a6), a1, sizeof(a1));         /* (zone order: the AAAA first) */
            for (int k = 0; k < 9; k++) memcpy(big + k * sizeof(a1), a1, sizeof(a1));
            memcpy(bad_ttl, a1, sizeof(a1)); bad_ttl[2] = 0x80;
            memcpy(bad_type, a1, sizeof(a1)); bad_type[1] = 2;
            memcpy(cut, a1, sizeof(cut));
            memcpy(ns1, a1, sizeof(a1)); ns1[0] = 1;
            uint8_t back[2 * sizeof(a1)];
            memcpy(back, ns1, sizeof(a1)); memcpy(back + sizeof(a1), a1, sizeof(a1));        /* (the index goes back) */
            uint8_t ns2[sizeof(a1)];
            memcpy(ns2, a1, sizeof(a1)); ns2[0] = 2;                                           /* (two names only) */
            const struct { const char *what; const uint8_t *g; size_t gl; bool tag21; bool apex; kdb_rc_t want; } gc[] = {
                { "glue, an A record", a1, sizeof(a1), true, true, KDB_OK },
                { "glue, A and AAAA", two, sizeof(two), true, true, KDB_OK },
                { "glue, AAAA before A (the order of the zone)", rev, sizeof(rev), true, true, KDB_OK },
                { "glue, the second name", ns1, sizeof(ns1), true, true, KDB_OK },
                { "glue, empty", a1, 0, true, true, KDB_OK },
                { "glue, nine records for one name", big, sizeof(big), true, true, KDB_E_RANGE },
                { "glue, TTL over 2^31 - 1", bad_ttl, sizeof(bad_ttl), true, true, KDB_E_RANGE },
                { "glue, a type that is not an address", bad_type, sizeof(bad_type), true, true, KDB_E_RANGE },
                { "glue, a record cut short", cut, sizeof(cut), true, true, KDB_E_RANGE },
                { "glue, the indexes go back", back, sizeof(back), true, true, KDB_E_RANGE },
                { "glue, an index that names no NS name", ns2, sizeof(ns2), true, true, KDB_E_RANGE },
                { "glue without the apex", a1, sizeof(a1), true, false, KDB_E_TLV_MISSING },
            };
            for (size_t i = 0; i < sizeof(gc) / sizeof(gc[0]); i++) {
                kdb_enc_reset(&e);
                kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
                kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, ZN); kdb_enc_i64(&e, 3, 5); kdb_enc_u8(&e, 4, KDB_ZK_PRIMARY); kdb_enc_u32(&e, 5, 9);
                kdb_enc_u32(&e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, zd, sizeof(zd)); kdb_enc_u64(&e, 11, 5);
                kdb_enc_u32(&e, 12, 3600); kdb_enc_u32(&e, 13, 600); kdb_enc_u32(&e, 14, 1209600);
                if (gc[i].apex) {
                    kdb_enc_name(&e, 15, "ns1.hosting.example."); kdb_enc_name(&e, 16, "host.hosting.example.");
                    kdb_enc_u32(&e, 17, 300); kdb_enc_u32(&e, 18, 900); kdb_enc_u32(&e, 19, 3600);
                    kdb_enc_bytes(&e, 20, (const uint8_t *)"ns1.hosting.example.\nns2.hosting.example.", 41);
                }
                if (gc[i].tag21) kdb_enc_bytes(&e, 21, gc[i].g, gc[i].gl);
                kdb_enc_end(&e);
                sess_t *ts = malloc(sizeof(*ts));
                sess_init_fetch(ts, NULL);
                CHECK_RC(gc[i].what, sess_feed(ts, e.buf, e.len, 0), gc[i].want);
                if (gc[i].want == KDB_OK) {
                    const kdb_zone_begin_t *zb = &ts->m.u.zone_begin;
                    CHECK(zb->has_apex && zb->glue_len == gc[i].gl && (gc[i].gl == 0 ? zb->glue == NULL : memcmp(zb->glue, gc[i].g, gc[i].gl) == 0));
                }
                free(ts);
            }
            CHECK(kdb_apex_glue_valid(two, sizeof(two), 1) && !kdb_apex_glue_valid(ns1, sizeof(ns1), 1) && kdb_apex_glue_valid(NULL, 0, 1));
        }
        /* the NOTIFY addresses (tag 22, D1a step 7): records ns index | type | address, the indexes below the number of names and not decreasing, at most 8 for one
         * index, the address as long as its type says; part of the apex, with or without the glue */
        {
            static const uint8_t a1[] = { 1, 1, 192, 0, 2, 53 };                                                       /* ns 1: A 192.0.2.53 */
            static const uint8_t a6[] = { 1, 28, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53 };          /* ns 1: AAAA 2001:db8::53 */
            uint8_t two[sizeof(a1) + sizeof(a6)], big[9 * sizeof(a1)], bad_type[sizeof(a1)], cut[sizeof(a1) - 1], ns0[sizeof(a1)], ns2[sizeof(a1)], back[2 * sizeof(a1)];
            memcpy(two, a1, sizeof(a1)); memcpy(two + sizeof(a1), a6, sizeof(a6));
            for (int k = 0; k < 9; k++) memcpy(big + k * sizeof(a1), a1, sizeof(a1));
            memcpy(bad_type, a1, sizeof(a1)); bad_type[1] = 2;
            memcpy(cut, a1, sizeof(cut));
            memcpy(ns0, a1, sizeof(a1)); ns0[0] = 0;
            memcpy(ns2, a1, sizeof(a1)); ns2[0] = 2;
            memcpy(back, a1, sizeof(a1)); memcpy(back + sizeof(a1), ns0, sizeof(a1));
            const struct { const char *what; const uint8_t *g; size_t gl; bool tag22; bool apex; bool glue; kdb_rc_t want; } nc[] = {
                { "naddrs, an A record", a1, sizeof(a1), true, true, false, KDB_OK },
                { "naddrs, A and AAAA", two, sizeof(two), true, true, false, KDB_OK },
                { "naddrs next to the glue", a1, sizeof(a1), true, true, true, KDB_OK },
                { "naddrs, empty", a1, 0, true, true, false, KDB_OK },
                { "naddrs, nine records for one name", big, sizeof(big), true, true, false, KDB_E_RANGE },
                { "naddrs, a type that is not an address", bad_type, sizeof(bad_type), true, true, false, KDB_E_RANGE },
                { "naddrs, a record cut short", cut, sizeof(cut), true, true, false, KDB_E_RANGE },
                { "naddrs, the indexes go back", back, sizeof(back), true, true, false, KDB_E_RANGE },
                { "naddrs, an index that names no NS name", ns2, sizeof(ns2), true, true, false, KDB_E_RANGE },
                { "naddrs without the apex", a1, sizeof(a1), true, false, false, KDB_E_TLV_MISSING },
            };
            static const uint8_t glue0[] = { 0, 1, 0, 0, 0x0e, 0x10, 192, 0, 2, 54 };
            for (size_t i = 0; i < sizeof(nc) / sizeof(nc[0]); i++) {
                kdb_enc_reset(&e);
                kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
                kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, ZN); kdb_enc_i64(&e, 3, 5); kdb_enc_u8(&e, 4, KDB_ZK_PRIMARY); kdb_enc_u32(&e, 5, 9);
                kdb_enc_u32(&e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, zd, sizeof(zd)); kdb_enc_u64(&e, 11, 5);
                kdb_enc_u32(&e, 12, 3600); kdb_enc_u32(&e, 13, 600); kdb_enc_u32(&e, 14, 1209600);
                if (nc[i].apex) {
                    kdb_enc_name(&e, 15, "ns1.hosting.example."); kdb_enc_name(&e, 16, "host.hosting.example.");
                    kdb_enc_u32(&e, 17, 300); kdb_enc_u32(&e, 18, 900); kdb_enc_u32(&e, 19, 3600);
                    kdb_enc_bytes(&e, 20, (const uint8_t *)"ns1.hosting.example.\nns2.hosting.example.", 41);
                }
                if (nc[i].glue) kdb_enc_bytes(&e, 21, glue0, sizeof(glue0));
                if (nc[i].tag22) kdb_enc_bytes(&e, 22, nc[i].g, nc[i].gl);
                kdb_enc_end(&e);
                sess_t *ts = malloc(sizeof(*ts));
                sess_init_fetch(ts, NULL);
                CHECK_RC(nc[i].what, sess_feed(ts, e.buf, e.len, 0), nc[i].want);
                if (nc[i].want == KDB_OK) {
                    const kdb_zone_begin_t *zb = &ts->m.u.zone_begin;
                    CHECK(zb->has_apex && zb->naddrs_len == nc[i].gl && (nc[i].gl == 0 ? zb->naddrs == NULL : memcmp(zb->naddrs, nc[i].g, nc[i].gl) == 0));
                    CHECK(nc[i].glue ? zb->glue_len == sizeof(glue0) : zb->glue_len == 0);
                }
                free(ts);
            }
            CHECK(kdb_notify_addrs_valid(two, sizeof(two), 2) && !kdb_notify_addrs_valid(two, sizeof(two), 1) && kdb_notify_addrs_valid(NULL, 0, 1));
            /* a zone without the tag has none */
            kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 0, KDB_ZF_SUMMARY, KDB_ZK_PRIMARY, 5);
            sess_t *tn = malloc(sizeof(*tn));
            sess_init_fetch(tn, NULL);
            CHECK_RC("summary without the tags", sess_feed(tn, e.buf, e.len, 0), KDB_OK);
            CHECK(tn->m.u.zone_begin.naddrs == NULL && tn->m.u.zone_begin.naddrs_len == 0);
            free(tn);
        }
        /* a zone without the tags has no apex */
        kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 0, KDB_ZF_SUMMARY, KDB_ZK_PRIMARY, 5);
        sess_t *ts = malloc(sizeof(*ts));
        sess_init_fetch(ts, NULL);
        CHECK_RC("summary without an apex", sess_feed(ts, e.buf, e.len, 0), KDB_OK);
        CHECK(!ts->m.u.zone_begin.has_apex);
        free(ts);
    }
    /* summaries: rr_count 0, only a primary, no data afterwards */
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 3, KDB_ZF_SUMMARY, KDB_ZK_PRIMARY, 5);
    CHECK_RC("summary with records", fetch_send(KDB_S_READY, &e, why), KDB_E_COUNT);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 0, KDB_ZF_SUMMARY, KDB_ZK_SECONDARY, 5);
    CHECK_RC("summary of a secondary", fetch_send(KDB_S_READY, &e, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 0, KDB_ZF_SUMMARY, KDB_ZK_PRIMARY, 5); m_zone_image_part(&e, 1, 0, IMG_HDR);
    CHECK_RC("data after a summary", fetch_send(KDB_S_READY, &e, why), KDB_E_STATE);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 1, 0, KDB_ZK_PRIMARY, 5);
    CHECK_RC("a zone image of one RR (the SOA once)", fetch_send(KDB_S_READY, &e, why), KDB_OK);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 0, 0, KDB_ZK_PRIMARY, 5);
    CHECK_RC("a zone image of no RR", fetch_send(KDB_S_READY, &e, why), KDB_E_COUNT);
    /* the usual limits still hold: a zone above the byte limit, an END with the wrong count, a view out of range */
    kdb_limits_t tiny = { 1000, 100, NVIEWS };
    s = malloc(sizeof(*s));
    sess_init_fetch(s, &tiny);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 4, 0, KDB_ZK_PRIMARY, 6);
    CHECK_RC("zone above max-zone-bytes", sess_feed(s, e.buf, e.len, 0), KDB_E_LIMIT_BYTES);
    CHECK_RC("sticky", sess_feed(s, e.buf, e.len, 0), KDB_E_LIMIT_BYTES);
    free(s);
    kdb_enc_reset(&e); fz_begin(&e, 1, ZN, 4, 0, KDB_ZK_PRIMARY, 6); m_zone_end(&e, 4);
    CHECK_RC("END without the data", fetch_send(KDB_S_READY, &e, why), KDB_E_COUNT);
    kdb_enc_reset(&e); fz_begin(&e, NVIEWS, ZN, 4, 0, KDB_ZK_PRIMARY, 6);
    CHECK_RC("view out of range", fetch_send(KDB_S_READY, &e, why), KDB_E_RANGE);
    /* the profile count of a zone starts again after it (65,535 PROFILEs are allowed between two zones) */
    s = malloc(sizeof(*s));
    sess_init_fetch(s, NULL);
    kdb_enc_reset(&e); m_profile(&e); m_profile(&e);
    CHECK_RC("profiles", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    CHECK(s->sm.n_profiles == 2);
    kdb_enc_reset(&e); fz_failed(&e, 9);
    CHECK_RC("failed", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    CHECK(s->sm.n_profiles == 0 && s->sm.state == KDB_S_READY);
    free(s);
    kdb_enc_free(&e);
}

/* the seeds of the fetch stream (selector bit 3) and of the Backend side messages of D1a */
/* ---------------------------------------------------------------- D1a step 7: the hot list, its messages and its state file */
typedef struct { uint8_t *p; size_t len; kdb_enc_t *enc; int n; uint32_t max_body; } sink_t;
static int sink_emit(void *ud) {              /* a finished message is in sink->enc: keep its bytes */
    sink_t *s = ud;
    if (s->enc->len - KDB_HEADER_LEN > s->max_body) s->max_body = (uint32_t)(s->enc->len - KDB_HEADER_LEN);
    uint8_t *np = realloc(s->p, s->len + s->enc->len);
    if (!np) return -1;
    s->p = np;
    memcpy(s->p + s->len, s->enc->buf, s->enc->len);
    s->len += s->enc->len;
    s->n++;
    return 0;
}
static int sink_fail(void *ud) { (void)ud; return -1; }

/* decode the messages in s (all of one direction) one by one with the framer; calls f(msg, ud) */
static int sink_walk(const sink_t *s, kdb_dir_t dir, uint32_t views, int (*f)(const kdb_msg_t *, void *), void *ud) {
    kdb_framer_t fr;
    kdb_frame_t frame;
    kdb_framer_init(&fr, dir, g_rbuf, sizeof(g_rbuf));
    if (kdb_framer_feed(&fr, s->p, s->len) != KDB_OK) return -1;
    int n = 0;
    while (kdb_framer_next(&fr, &frame) == KDB_OK) {
        kdb_msg_t m;
        char why[KDB_REASON_LEN];
        if (kdb_decode(&frame, views, &m, why, sizeof(why)) != KDB_OK) return -1;
        if (f && f(&m, ud) != 0) return -1;
        n++;
    }
    return n;
}

typedef struct { uint64_t id; uint32_t next_part, entries; bool last_seen, bad; uint32_t limit; int file_state; } hotwalk_t;
static int hot_walk_cb(const kdb_msg_t *m, void *ud) {
    hotwalk_t *w = ud;
    const kdb_hot_list_t *h = &m->u.hot_list;
    if (w->next_part == 0) w->id = h->list_id;
    if (h->list_id != w->id || h->part != w->next_part || w->last_seen) w->bad = true;
    w->next_part = h->part + 1;
    w->last_seen = h->last;
    w->limit = h->limit;
    w->file_state = h->file_state;
    kdb_iter_t it;
    char v[256], z[DNS_NAME_TEXT_SIZE];
    uint32_t k = 0;
    kdb_hot_entries(m, &it);
    while (kdb_hot_entries_next(&it, v, z)) {
        if (!v[0] || !z[0]) w->bad = true;
        k++;
    }
    if (k != h->n_entries) w->bad = true;
    w->entries += k;
    return 0;
}

static void hot_fill(kdb_hotl_t *l, unsigned n, size_t zone_len) {
    for (unsigned i = 0; i < n; i++) {
        char z[400];
        size_t used = 0;
        used += (size_t)snprintf(z, sizeof(z), "z%07u", i);
        /* labels of 60 characters up to about zone_len, then the suffix */
        while (used + 62 < zone_len) {
            z[used++] = '.';
            memset(z + used, 'a', 60);
            used += 60;
        }
        snprintf(z + used, sizeof(z) - used, ".test.");
        CHECK(kdb_hotl_add(l, i % 2 ? "default" : "v2", z));
    }
}

static void test_hot_list(void) {
    printf("[the hot list: messages, parts, state file]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_hotl_t l, l2, l3;
    kdb_hotl_init(&l);
    kdb_hotl_init(&l2);
    kdb_hotl_init(&l3);

    /* the list: only valid pairs go in */
    CHECK(kdb_hotl_add(&l, "default", "a.test.") && kdb_hotl_add(&l, "v 2", "b.test.") && l.n == 2);
    CHECK(!kdb_hotl_add(&l, "", "c.test.") && !kdb_hotl_add(&l, "default", "") && !kdb_hotl_add(&l, "default", "c.test") && !kdb_hotl_add(&l, "default", "a b.test."));
    CHECK(!kdb_hotl_add(&l, "tab\tview", "c.test.") && !kdb_hotl_add(&l, "nl\nview", "c.test.") && !kdb_hotl_add(&l, "\xc3\xa9", "c.test.") && l.n == 2);
    {
        char longview[300];
        memset(longview, 'v', sizeof(longview));
        longview[256] = '\0';
        CHECK(!kdb_hotl_add(&l, longview, "c.test."));
        longview[255] = '\0';
        CHECK(kdb_hotl_add(&l, longview, "c.test.") && l.n == 3);
    }
    {
        size_t pos = 0;
        const char *v, *z;
        CHECK(kdb_hotl_next(&l, &pos, &v, &z) && strcmp(v, "default") == 0 && strcmp(z, "a.test.") == 0);
        CHECK(kdb_hotl_next(&l, &pos, &v, &z) && strcmp(v, "v 2") == 0 && strcmp(z, "b.test.") == 0);
        CHECK(kdb_hotl_next(&l, &pos, &v, &z) && strlen(v) == 255 && kdb_hotl_next(&l, &pos, &v, &z) == false);
    }
    kdb_hotl_clear(&l);
    CHECK(l.n == 0 && l.len == 0);

    /* an empty list is one part, the last */
    {
        sink_t s = { NULL, 0, &e, 0, 0 };
        hotwalk_t w;
        memset(&w, 0, sizeof(w));
        CHECK(kdb_hot_encode(&l, &e, KDB_T_HOT_LIST, 5, 0, -1, 0, sink_emit, &s) == 0 && s.n == 1);
        CHECK(sink_walk(&s, KDB_FROM_BACKEND, KDB_VIEWS_ANY, hot_walk_cb, &w) == 1 && !w.bad && w.last_seen && w.entries == 0 && w.limit == 0 && w.file_state == -1);
        free(s.p);
    }

    /* a short list: limit (tag 5) for the loader, file state (tags 6 and 7) for the Backend */
    CHECK(kdb_hotl_add(&l, "default", "hot1.test.") && kdb_hotl_add(&l, "default", "hot2.test.") && kdb_hotl_add(&l, "v2", "hot3.test."));
    {
        sink_t s = { NULL, 0, &e, 0, 0 };
        hotwalk_t w;
        memset(&w, 0, sizeof(w));
        CHECK(kdb_hot_encode(&l, &e, KDB_T_HOT_LIST, 6, 777, -1, 0, sink_emit, &s) == 0 && s.n == 1);
        CHECK(sink_walk(&s, KDB_FROM_BACKEND, KDB_VIEWS_ANY, hot_walk_cb, &w) == 1 && !w.bad && w.entries == 3 && w.limit == 777 && w.id == 6);
        free(s.p);
        memset(&s, 0, sizeof(s));
        s.enc = &e;
        memset(&w, 0, sizeof(w));
        CHECK(kdb_hot_encode(&l, &e, KDB_T_WARM_LIST, 8, 0, KDB_HF_CORRUPT, 41, sink_emit, &s) == 0 && s.n == 1);
        CHECK(sink_walk(&s, KDB_FROM_LOADER, KDB_VIEWS_ANY, hot_walk_cb, &w) == 1 && !w.bad && w.entries == 3 && w.file_state == KDB_HF_CORRUPT);
        /* the state machine: allowed between batches only, not on the fetch stream */
        kdb_sm_t sm;
        kdb_framer_t fr;
        kdb_frame_t frame;
        kdb_msg_t m;
        kdb_sm_init(&sm, NULL);
        sm.state = KDB_S_READY;
        kdb_framer_init(&fr, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
        CHECK(kdb_framer_feed(&fr, s.p, s.len) == KDB_OK && kdb_framer_next(&fr, &frame) == KDB_OK);
        CHECK_RC("WARM_LIST in READY", kdb_sm_accept(&sm, &frame, &m), KDB_OK);
        CHECK(m.u.hot_list.file_state == KDB_HF_CORRUPT && m.u.hot_list.file_zones == 41 && m.u.hot_list.last && m.u.hot_list.part == 0);
        CHECK_STR(kdb_type_name(KDB_T_WARM_LIST), "WARM_LIST");
        CHECK_STR(kdb_type_name(KDB_T_HOT_LIST), "HOT_LIST");
        CHECK_STR(kdb_type_name(KDB_T_HOT_ACK), "HOT_ACK");
        kdb_sm_init(&sm, NULL);
        sm.state = KDB_S_IN_BATCH;
        kdb_framer_init(&fr, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
        CHECK(kdb_framer_feed(&fr, s.p, s.len) == KDB_OK && kdb_framer_next(&fr, &frame) == KDB_OK);
        CHECK_RC("WARM_LIST in a batch", kdb_sm_accept(&sm, &frame, &m), KDB_E_STATE);
        kdb_sm_init_fetch(&sm, NULL);
        kdb_framer_init(&fr, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
        CHECK(kdb_framer_feed(&fr, s.p, s.len) == KDB_OK && kdb_framer_next(&fr, &frame) == KDB_OK);
        CHECK_RC("WARM_LIST on the fetch stream", kdb_sm_accept(&sm, &frame, &m), KDB_E_STATE);
        /* ... and the direction: a HOT_LIST from the loader and a WARM_LIST from the Backend are unknown types */
        free(s.p);
        memset(&s, 0, sizeof(s));
        s.enc = &e;
        CHECK(kdb_hot_encode(&l, &e, KDB_T_HOT_LIST, 8, 0, -1, 0, sink_emit, &s) == 0);
        kdb_framer_init(&fr, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
        CHECK(kdb_framer_feed(&fr, s.p, s.len) == KDB_OK);
        CHECK_RC("HOT_LIST from the loader", kdb_framer_next(&fr, &frame), KDB_E_TYPE);
        free(s.p);
        memset(&s, 0, sizeof(s));
        s.enc = &e;
        CHECK(kdb_hot_encode(&l, &e, KDB_T_WARM_LIST, 8, 0, -1, 0, sink_emit, &s) == 0);
        kdb_framer_init(&fr, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
        CHECK(kdb_framer_feed(&fr, s.p, s.len) == KDB_OK);
        CHECK_RC("WARM_LIST from the Backend", kdb_framer_next(&fr, &frame), KDB_E_TYPE);
        free(s.p);
    }

    /* the parts: more than KDB_HOT_PART_MAX entries, and more bytes than a message may hold */
    {
        kdb_hotl_t big;
        kdb_hotl_init(&big);
        hot_fill(&big, KDB_HOT_PART_MAX * 2 + 5, 0);
        sink_t s = { NULL, 0, &e, 0, 0 };
        hotwalk_t w;
        memset(&w, 0, sizeof(w));
        CHECK(kdb_hot_encode(&big, &e, KDB_T_HOT_LIST, 9, 100000, -1, 0, sink_emit, &s) == 0 && s.n == 3);
        CHECK(sink_walk(&s, KDB_FROM_BACKEND, KDB_VIEWS_ANY, hot_walk_cb, &w) == 3 && !w.bad && w.last_seen && w.entries == big.n && w.limit == 100000);
        free(s.p);
        kdb_hotl_free(&big);
        kdb_hotl_init(&big);
        hot_fill(&big, 6000, 240);                      /* 6000 names of about 250 bytes: more than the 1 MiB of a message */
        memset(&s, 0, sizeof(s));
        s.enc = &e;
        memset(&w, 0, sizeof(w));
        CHECK(kdb_hot_encode(&big, &e, KDB_T_WARM_LIST, 10, 0, KDB_HF_LOADED, 6000, sink_emit, &s) == 0 && s.n >= 2);
        CHECK(s.max_body <= KDB_MAX_BODY);
        CHECK(sink_walk(&s, KDB_FROM_LOADER, KDB_VIEWS_ANY, hot_walk_cb, &w) == s.n && !w.bad && w.last_seen && w.entries == 6000);
        free(s.p);
        /* the encoder gives up when the sink fails */
        memset(&s, 0, sizeof(s));
        s.enc = &e;
        CHECK(kdb_hot_encode(&big, &e, KDB_T_WARM_LIST, 10, 0, -1, 0, sink_fail, &s) == -1);
        kdb_enc_reset(&e);
        kdb_hotl_free(&big);
        /* the list holds KDB_HOT_MAX pairs and no more */
        kdb_hotl_init(&big);
        hot_fill(&big, KDB_HOT_MAX, 0);
        CHECK(big.n == KDB_HOT_MAX && !kdb_hotl_add(&big, "default", "one-too-many.test."));
        kdb_hotl_free(&big);
    }

    /* hostile messages */
    {
        kdb_msg_t m;
        char why[KDB_REASON_LEN];
        /* a good one to start from: list_id, part, last, one entry */
#define HOT_HEAD(type) kdb_enc_reset(&e); kdb_enc_begin(&e, type); kdb_enc_u64(&e, 1, 1); kdb_enc_u32(&e, 2, 0); kdb_enc_u8(&e, 3, 1)
#define HOT_ENTRY(v, z) kdb_enc_nest_begin(&e, 4); kdb_enc_str(&e, 1, v); kdb_enc_name(&e, 2, z); kdb_enc_nest_end(&e)
        HOT_HEAD(KDB_T_HOT_LIST); HOT_ENTRY("default", "x.test."); kdb_enc_end(&e);
        CHECK_RC("a good HOT_LIST", dec_backend(&e, &m, why), KDB_OK);
        HOT_HEAD(KDB_T_HOT_LIST); HOT_ENTRY("default", "a b.test."); kdb_enc_end(&e);
        CHECK_RC("zone not canonical", dec_backend(&e, &m, why), KDB_E_TLV_NAME);
        HOT_HEAD(KDB_T_HOT_LIST); HOT_ENTRY("default", "relative"); kdb_enc_end(&e);
        CHECK_RC("zone not absolute", dec_backend(&e, &m, why), KDB_E_TLV_NAME);
        HOT_HEAD(KDB_T_HOT_LIST); HOT_ENTRY("", "x.test."); kdb_enc_end(&e);
        CHECK_RC("empty view", dec_backend(&e, &m, why), KDB_E_TLV_STR);
        HOT_HEAD(KDB_T_HOT_LIST); HOT_ENTRY("bad\tview", "x.test."); kdb_enc_end(&e);
        CHECK_RC("view with a tab", dec_backend(&e, &m, why), KDB_E_TLV_STR);
        HOT_HEAD(KDB_T_HOT_LIST); kdb_enc_nest_begin(&e, 4); kdb_enc_str(&e, 1, "default"); kdb_enc_nest_end(&e); kdb_enc_end(&e);
        CHECK_RC("entry without a zone", dec_backend(&e, &m, why), KDB_E_TLV_MISSING);
        HOT_HEAD(KDB_T_HOT_LIST); kdb_enc_nest_begin(&e, 4); kdb_enc_str(&e, 1, "default"); kdb_enc_name(&e, 2, "x.test."); kdb_enc_u8(&e, 3, 1); kdb_enc_nest_end(&e); kdb_enc_end(&e);
        CHECK_RC("unknown tag in an entry", dec_backend(&e, &m, why), KDB_E_TLV_UNKNOWN);
        HOT_HEAD(KDB_T_HOT_LIST); kdb_enc_u8(&e, 3, 0); kdb_enc_end(&e);
        CHECK_RC("duplicate last", dec_backend(&e, &m, why), KDB_E_TLV_DUP);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HOT_LIST); kdb_enc_u32(&e, 2, 0); kdb_enc_u8(&e, 3, 1); kdb_enc_end(&e);
        CHECK_RC("no list id", dec_backend(&e, &m, why), KDB_E_TLV_MISSING);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HOT_LIST); kdb_enc_u64(&e, 1, 1); kdb_enc_u32(&e, 2, 0); kdb_enc_u8(&e, 3, 2); kdb_enc_end(&e);
        CHECK_RC("last = 2", dec_backend(&e, &m, why), KDB_E_RANGE);
        HOT_HEAD(KDB_T_HOT_LIST); kdb_enc_u32(&e, 5, KDB_HOT_MAX + 1); kdb_enc_end(&e);
        CHECK_RC("limit above KDB_HOT_MAX", dec_backend(&e, &m, why), KDB_E_RANGE);
        HOT_HEAD(KDB_T_HOT_LIST); kdb_enc_u8(&e, 6, KDB_HF_N); kdb_enc_end(&e);
        CHECK_RC("file state out of range", dec_backend(&e, &m, why), KDB_E_RANGE);
        HOT_HEAD(KDB_T_HOT_LIST); kdb_enc_u8(&e, 8, 1); kdb_enc_end(&e);
        CHECK_RC("unknown tag 8", dec_backend(&e, &m, why), KDB_E_TLV_UNKNOWN);
        HOT_HEAD(KDB_T_HOT_LIST);
        for (unsigned i = 0; i <= KDB_HOT_PART_MAX; i++) { HOT_ENTRY("v", "x.test."); }
        kdb_enc_end(&e);
        CHECK_RC("more entries than a part may hold", dec_backend(&e, &m, why), KDB_E_RANGE);
        /* HOT_ACK */
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HOT_ACK); kdb_enc_u64(&e, 1, 4); kdb_enc_u8(&e, 2, KDB_HA_FAILED); kdb_enc_u32(&e, 3, 12); kdb_enc_str(&e, 4, "disk full"); kdb_enc_end(&e);
        kdb_framer_t fr;
        kdb_frame_t frame;
        kdb_framer_init(&fr, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
        CHECK(kdb_framer_feed(&fr, e.buf, e.len) == KDB_OK && kdb_framer_next(&fr, &frame) == KDB_OK);
        CHECK_RC("HOT_ACK", kdb_decode(&frame, NVIEWS, &m, why, sizeof(why)), KDB_OK);
        CHECK(m.u.hot_ack.list_id == 4 && m.u.hot_ack.status == KDB_HA_FAILED && m.u.hot_ack.zones == 12 && m.u.hot_ack.error.len == 9);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HOT_ACK); kdb_enc_u64(&e, 1, 4); kdb_enc_u8(&e, 2, KDB_HA_N); kdb_enc_u32(&e, 3, 12); kdb_enc_end(&e);
        kdb_framer_init(&fr, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
        CHECK(kdb_framer_feed(&fr, e.buf, e.len) == KDB_OK && kdb_framer_next(&fr, &frame) == KDB_OK);
        CHECK_RC("HOT_ACK with an unknown status", kdb_decode(&frame, NVIEWS, &m, why, sizeof(why)), KDB_E_RANGE);
        /* the iterators end at once on a message of another type */
        kdb_iter_t it;
        char v[256], z[DNS_NAME_TEXT_SIZE];
        kdb_hot_entries(&m, &it);
        CHECK(!kdb_hot_entries_next(&it, v, z));
#undef HOT_HEAD
#undef HOT_ENTRY
    }

    /* merge: the new zones first, then the old ones nobody asked for, each once, up to the limit */
    kdb_hotl_clear(&l);
    CHECK(kdb_hotl_add(&l, "d", "a.test.") && kdb_hotl_add(&l, "d", "b.test.") && kdb_hotl_add(&l, "d", "a.test."));
    CHECK(kdb_hotl_add(&l2, "d", "b.test.") && kdb_hotl_add(&l2, "d", "c.test.") && kdb_hotl_add(&l2, "e", "b.test.") && kdb_hotl_add(&l2, "d", "d.test."));
    CHECK(kdb_hotl_merge(&l, &l2, 0, &l3) && l3.n == 5);
    {
        size_t pos = 0;
        const char *v, *z;
        const char *want[5][2] = { { "d", "a.test." }, { "d", "b.test." }, { "d", "c.test." }, { "e", "b.test." }, { "d", "d.test." } };
        for (int i = 0; i < 5; i++) CHECK(kdb_hotl_next(&l3, &pos, &v, &z) && strcmp(v, want[i][0]) == 0 && strcmp(z, want[i][1]) == 0);
        CHECK(!kdb_hotl_next(&l3, &pos, &v, &z));
    }
    CHECK(kdb_hotl_merge(&l, &l2, 3, &l3) && l3.n == 3);                    /* the limit */
    CHECK(kdb_hotl_merge(&l, &l2, 1, &l3) && l3.n == 1);
    CHECK(kdb_hotl_merge(&l, &l2, KDB_HOT_MAX + 5, &l3) && l3.n == 5);       /* (above the most: the most) */
    kdb_hotl_clear(&l3);
    CHECK(kdb_hotl_merge(&l3, &l2, 0, &l) && l.n == 4);                      /* an empty list in front */
    CHECK(kdb_hotl_merge(&l2, &l3, 0, &l) && l.n == 4 && kdb_hotl_equal(&l, &l2));                   /* nothing behind */
    kdb_hotl_clear(&l3);
    CHECK(kdb_hotl_merge(&l3, &l3, 0, &l) && l.n == 0);
    CHECK(kdb_hotl_equal(&l, &l3) && !kdb_hotl_equal(&l2, &l3));
    CHECK(kdb_hotl_add(&l3, "d", "b.test.") && !kdb_hotl_equal(&l2, &l3));     /* (same length is not equal) */

    /* the state file text: serialize, parse, and every way a file can be wrong */
    {
        size_t len = 0;
        char why[200];
        char *txt = kdb_hotl_serialize(&l2, &len);
        CHECK(txt && len > 20 && strncmp(txt, "KARIDNS-HOT-LIST 1\n", 19) == 0 && strstr(txt, "\nEND 4 ") != NULL && strstr(txt, "d\tb.test.\n") != NULL);
        kdb_hotl_clear(&l3);
        CHECK(kdb_hotl_parse(txt, len, &l3, why, sizeof(why)) && kdb_hotl_equal(&l2, &l3));
        char *bad = malloc(len + 16);
        CHECK(bad != NULL);
        if (bad) {
#define BAD(label, expr) do { memcpy(bad, txt, len); bad[len] = 0; size_t bl = len; expr; kdb_hotl_clear(&l3); \
            CHECK(!kdb_hotl_parse(bad, bl, &l3, why, sizeof(why)) && l3.n == 0 && why[0]); printf("    (%s: %s)\n", label, why); } while (0)
            BAD("empty", bl = 0);
            BAD("header only", bl = 19);
            BAD("no newline after the header", bl = 18);
            BAD("truncated in the middle of an entry", bl = 19 + 5);
            BAD("truncated before END", bl = (size_t)(strstr(txt, "END") - txt));
            BAD("truncated in the END line", bl = len - 4);
            BAD("END without its newline", bl = len - 1);
            BAD("wrong version", bad[17] = '2');
            BAD("wrong magic", bad[0] = 'X');
            BAD("a wrong count", bad[strstr(txt, "END ") - txt + 4] = '9');
            BAD("a wrong checksum", bad[len - 2] = bad[len - 2] == '0' ? '1' : '0');
            BAD("a changed entry", bad[19] = 'e');
            BAD("a deleted entry", { char *p = bad + 19; char *nl = memchr(p, '\n', len - 19); memmove(p, nl + 1, len - (size_t)(nl + 1 - bad)); bl = len - (size_t)(nl + 1 - p); });
            BAD("bytes after END", { memcpy(bad + len, "x\n", 2); bl = len + 2; });
            BAD("a second END", { memcpy(bad + len, "END 0 00000000\n", 15); bl = len + 15; });
            BAD("an entry without a tab", { char *tab = memchr(bad, '\t', len); *tab = ' '; });
            BAD("a zone that is not canonical", { char *z = strstr(bad, "b.test."); *z = 'B'; });
            BAD("a NUL in an entry", { char *z = strstr(bad, "b.test."); *z = '\0'; });
            BAD("a CR before the newline", { char *z = strstr(bad, "b.test.\n"); z[7] = '\r'; });
            BAD("a sign in the count of END", { char *e2 = strstr(bad, "END 4 "); memmove(e2 + 5, e2 + 4, len - (size_t)(e2 + 4 - bad)); e2[4] = '+'; bl = len + 1; });
            BAD("a blank in END", { char *e2 = strstr(bad, "END 4 "); memmove(e2 + 5, e2 + 4, len - (size_t)(e2 + 4 - bad)); e2[4] = ' '; bl = len + 1; });
            BAD("garbage END", { char *e2 = strstr(bad, "END "); memcpy(e2, "END x ", 6); });
            BAD("a short checksum", { char *e2 = strstr(bad, "END "); e2[strlen(e2) - 2] = '\0'; bl = (size_t)(e2 + strlen(e2) - bad); bad[bl++] = '\n'; });
#undef BAD
            free(bad);
        }
        free(txt);
        /* the largest list, written and read: counts and checksum hold */
        kdb_hotl_t big;
        kdb_hotl_init(&big);
        hot_fill(&big, 5000, 100);
        txt = kdb_hotl_serialize(&big, &len);
        kdb_hotl_clear(&l3);
        CHECK(txt && kdb_hotl_parse(txt, len, &l3, why, sizeof(why)) && l3.n == 5000 && kdb_hotl_equal(&big, &l3));
        free(txt);
        kdb_hotl_free(&big);
    }

    /* the file: atomic write, read, and the ways it can fail */
    {
        char dir[256];
        const char *tmp = getenv("TMPDIR");
        snprintf(dir, sizeof(dir), "%s/kdb_hot_test.XXXXXX", tmp && *tmp ? tmp : "/tmp");
        if (!mkdtemp(dir)) {
            printf("  (no temporary directory: the file checks are skipped)\n");
        } else {
            char path[300], tmpf[320], why[200], cmd[700];
            snprintf(path, sizeof(path), "%s/hot.state", dir);
            snprintf(tmpf, sizeof(tmpf), "%s.tmp", path);
            kdb_hotl_clear(&l3);
            CHECK(kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_MISSING && l3.n == 0);
            CHECK(kdb_hotl_file_write(path, &l2, why, sizeof(why)) == 0);
            struct stat st;
            CHECK(stat(path, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0600 && stat(tmpf, &st) != 0);
            CHECK(kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_LOADED && kdb_hotl_equal(&l2, &l3));
            kdb_hotl_clear(&l);
            CHECK(kdb_hotl_add(&l, "d", "only.test.") && kdb_hotl_file_write(path, &l, why, sizeof(why)) == 0);       /* replaces it */
            CHECK(kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_LOADED && l3.n == 1 && kdb_hotl_equal(&l, &l3));
            kdb_hotl_clear(&l);
            CHECK(kdb_hotl_file_write(path, &l, why, sizeof(why)) == 0 && kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_LOADED && l3.n == 0);      /* an empty list is a valid file */
            /* a file that is empty, truncated, garbage, a directory, too large */
            FILE *fp = fopen(path, "wb");
            CHECK(fp != NULL);
            if (fp) fclose(fp);
            CHECK(kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_CORRUPT && l3.n == 0 && strstr(why, "empty"));
            fp = fopen(path, "wb");
            if (fp) { fputs("KARIDNS-HOT-LIST 1\nd\tabc.test.\nd\tdef.te", fp); fclose(fp); }
            CHECK(kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_CORRUPT && l3.n == 0);
            fp = fopen(path, "wb");
            if (fp) { fputs("this is not a state file\n", fp); fclose(fp); }
            CHECK(kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_CORRUPT);
            CHECK(kdb_hotl_file_read(dir, &l3, why, sizeof(why)) == KDB_HF_UNREADABLE && strstr(why, "regular"));
            fp = fopen(path, "wb");
            if (fp) { CHECK(ftruncate(fileno(fp), (off_t)KDB_HOT_FILE_MAX + 1) == 0); fclose(fp); }
            CHECK(kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_CORRUPT && strstr(why, "larger"));
            /* a file nobody may read */
            if (geteuid() != 0) {
                fp = fopen(path, "wb");
                if (fp) { fputs("x", fp); fclose(fp); }
                CHECK(chmod(path, 0) == 0 && kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_UNREADABLE);
                CHECK(chmod(path, 0600) == 0);
            }
            /* writes that fail say why and leave nothing behind: a directory that is not there, a link in the place of the temporary file, a path too long */
            char gone[320];
            snprintf(gone, sizeof(gone), "%s/nodir/hot.state", dir);
            CHECK(kdb_hotl_file_write(gone, &l2, why, sizeof(why)) == -1 && strstr(why, "cannot create"));
            CHECK(symlink("/nonexistent/target", tmpf) == 0);
            CHECK(kdb_hotl_file_write(path, &l2, why, sizeof(why)) == -1 && strstr(why, "cannot create"));
            CHECK(unlink(tmpf) == 0);
            fp = fopen(tmpf, "wb");                                                                      /* a temporary file an earlier run left: removed, the write goes on */
            if (fp) { fputs("stale", fp); fclose(fp); }
            CHECK(kdb_hotl_file_write(path, &l2, why, sizeof(why)) == 0 && stat(tmpf, &st) != 0 && kdb_hotl_file_read(path, &l3, why, sizeof(why)) == KDB_HF_LOADED);
            CHECK(mkdir(tmpf, 0700) == 0);                                                               /* ... but not a directory, or anything that is not a regular file */
            CHECK(kdb_hotl_file_write(path, &l2, why, sizeof(why)) == -1 && strstr(why, "not a regular file"));
            CHECK(rmdir(tmpf) == 0);
            CHECK(symlink("hot.state", tmpf) == 0);                                                      /* a link to the file itself would be followed by a write that truncates */
            CHECK(kdb_hotl_file_write(path, &l2, why, sizeof(why)) == -1);
            CHECK(unlink(tmpf) == 0);
            {   /* the file is not read through a link, nor from a fifo */
                char lnk[330];
                snprintf(lnk, sizeof(lnk), "%s/hot.link", dir);
                CHECK(symlink("hot.state", lnk) == 0);
                CHECK(kdb_hotl_file_read(lnk, &l3, why, sizeof(why)) == KDB_HF_UNREADABLE && l3.n == 0);
                CHECK(unlink(lnk) == 0);
                char fifo[330];
                snprintf(fifo, sizeof(fifo), "%s/hot.fifo", dir);
                CHECK(mkfifo(fifo, 0600) == 0);
                CHECK(kdb_hotl_file_read(fifo, &l3, why, sizeof(why)) == KDB_HF_UNREADABLE && strstr(why, "regular"));
                CHECK(unlink(fifo) == 0);
            }
            char longp[PATH_MAX + 8];
            memset(longp, 'p', sizeof(longp));
            longp[sizeof(longp) - 1] = '\0';
            CHECK(kdb_hotl_file_write(longp, &l2, why, sizeof(why)) == -1 && strstr(why, "too long"));
            CHECK(mkdir(path, 0700) != 0);                                                             /* (path is a file) */
            CHECK(unlink(path) == 0);
            CHECK(mkdir(path, 0700) == 0);                                                              /* a directory where the file goes: the rename fails */
            CHECK(kdb_hotl_file_write(path, &l2, why, sizeof(why)) == -1 && strstr(why, "cannot write") && stat(tmpf, &st) != 0);
            snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
            if (system(cmd) != 0) printf("  (could not remove %s)\n", dir);
        }
    }
    kdb_hotl_free(&l);
    kdb_hotl_free(&l2);
    kdb_hotl_free(&l3);
    kdb_enc_free(&e);
}

static int gen_corpus_fetch(const char *dir) {
    kdb_enc_t e;
    kdb_enc_init(&e);
    int rc = 0;
    m_profile(&e);
    fz_begin(&e, 1, ZN, 4, 0, KDB_ZK_PRIMARY, 11);
    m_zone_image_n(&e, 4, 2); m_zone_end(&e, 4);
    fz_begin(&e, 0, "sum.test.", 0, KDB_ZF_SUMMARY | KDB_ZF_PRESIGNED, KDB_ZK_PRIMARY, 12); m_zone_end(&e, 0);
    fz_begin(&e, 2, "sec.test.", 0, 0, KDB_ZK_SECONDARY, 13); m_zone_end(&e, 0);
    fz_failed(&e, 14);
    {   /* D1a step 6: a summary with its apex (tags 12..20) */
        uint8_t zd[KDB_DIGEST_LEN] = { 0 };
        kdb_enc_begin(&e, KDB_T_ZONE_BEGIN);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "apx.test."); kdb_enc_i64(&e, 3, 7); kdb_enc_u8(&e, 4, KDB_ZK_PRIMARY); kdb_enc_u32(&e, 5, 9);
        kdb_enc_u32(&e, 6, KDB_ZF_SUMMARY); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, zd, sizeof(zd)); kdb_enc_u64(&e, 11, 16);
        kdb_enc_u32(&e, 12, 3600); kdb_enc_u32(&e, 13, 600); kdb_enc_u32(&e, 14, 1209600);
        kdb_enc_name(&e, 15, "ns1.hosting.example."); kdb_enc_name(&e, 16, "host.hosting.example."); kdb_enc_u32(&e, 17, 300); kdb_enc_u32(&e, 18, 900); kdb_enc_u32(&e, 19, 3600);
        kdb_enc_bytes(&e, 20, (const uint8_t *)"ns1.hosting.example.\nns2.hosting.example.", 41);
        {   /* (the glue of tag 21: an A and an AAAA record of the first name) */
            static const uint8_t gl[] = { 0, 1, 0, 0, 0x0e, 0x10, 192, 0, 2, 53, 0, 28, 0, 0, 0x0e, 0x10, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53 };
            kdb_enc_bytes(&e, 21, gl, sizeof(gl));
        }
        {   /* (D1a step 7, the NOTIFY addresses of tag 22: an A and an AAAA record of the second name) */
            static const uint8_t na[] = { 1, 1, 192, 0, 2, 77, 1, 28, 0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77 };
            kdb_enc_bytes(&e, 22, na, sizeof(na));
        }
        kdb_enc_end(&e);
        m_zone_end(&e, 0);
    }
    fz_begin(&e, 0, "ab.test.", 3, 0, KDB_ZK_PRIMARY, 15); m_zone_image_part(&e, 3, 0, 1024); m_zone_abort(&e);
    rc |= write_seed(dir, "seed_fetch_stream.bin", 0x88, &e);
    rc |= write_seed(dir, "seed_fetch_stream_install.bin", 0x08, &e);        /* (also through the install run) */
    kdb_enc_reset(&e);
    fz_fetch_req(&e, 1, 0, ZN, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL); kdb_enc_end(&e);
    fz_fetch_req(&e, 2, 1, "w.test.", KDB_FETCH_PRIO_WARM, KDB_FETCH_SUMMARY); kdb_enc_name(&e, 6, "a.w.test."); kdb_enc_name(&e, 7, "m.w.test."); kdb_enc_end(&e);
    kdb_enc_begin(&e, KDB_T_INVENTORY);
    uint8_t dig[KDB_DIGEST_LEN] = { 7 };
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "res.test."); kdb_enc_i64(&e, 3, 1); kdb_enc_u32(&e, 4, 10);
    kdb_enc_bytes(&e, 5, dig, sizeof(dig)); kdb_enc_u8(&e, 6, 1); kdb_enc_nest_end(&e);
    kdb_enc_nest_begin(&e, 1); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "cold.test."); kdb_enc_i64(&e, 3, 2); kdb_enc_u32(&e, 4, 20);
    kdb_enc_u8(&e, 6, 0); kdb_enc_nest_end(&e);
    kdb_enc_end(&e);
    kdb_enc_begin(&e, KDB_T_ZONE_RESULT);                       /* D1a: SEND_BODY, the answer to a summary of a zone that has its data */
    kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "res.test."); kdb_enc_u8(&e, 3, KDB_ST_SEND_BODY);
    kdb_enc_end(&e);
    kdb_enc_begin(&e, KDB_T_ZONE_RESULT);                       /* D1a: NOT_RESIDENT, the answer to a body the Backend left out of memory */
    kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "cold.test."); kdb_enc_u8(&e, 3, KDB_ST_NOT_RESIDENT);
    kdb_enc_end(&e);
    rc |= write_seed(dir, "seed_backend_fetch.bin", 0x80, &e);
    {   /* 0.7 plan A: FETCH_REQ tag 9, the foreground pressure: a valid value and the maximum, then (each its own seed: the first error ends a stream) the maximum + 1, a u8 TLV, a duplicate */
        kdb_enc_reset(&e);
        fz_fetch_req(&e, 1, 0, ZN, KDB_FETCH_PRIO_QUERY, KDB_FETCH_FULL); kdb_enc_u16(&e, 9, 3); kdb_enc_end(&e);
        fz_fetch_req(&e, 2, 0, "w.test.", KDB_FETCH_PRIO_BACKGROUND, KDB_FETCH_FULL); kdb_enc_u16(&e, 9, (uint16_t)KDB_FGP_MAX); kdb_enc_end(&e);
        rc |= write_seed(dir, "seed_backend_fetch_fgp.bin", 0x80, &e);
        kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_u16(&e, 9, (uint16_t)(KDB_FGP_MAX + 1)); kdb_enc_end(&e);
        rc |= write_seed(dir, "seed_backend_fetch_fgp_over.bin", 0x80, &e);
        kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_u8(&e, 9, 1); kdb_enc_end(&e);
        rc |= write_seed(dir, "seed_backend_fetch_fgp_len.bin", 0x80, &e);
        kdb_enc_reset(&e); fz_fetch_req(&e, 1, 0, ZN, 0, 0); kdb_enc_u16(&e, 9, 1); kdb_enc_u16(&e, 9, 2); kdb_enc_end(&e);
        rc |= write_seed(dir, "seed_backend_fetch_fgp_dup.bin", 0x80, &e);
    }
    {   /* D1a step 7: the loader's WARM_LIST and HOT_ACK between two batches, the Backend's HOT_LIST, and a state file (selector bit 2) */
        kdb_hotl_t hl;
        kdb_hotl_init(&hl);
        (void)kdb_hotl_add(&hl, "default", "hot1.test.");
        (void)kdb_hotl_add(&hl, "default", "hot2.test.");
        (void)kdb_hotl_add(&hl, "v2", "hot3.test.");
        kdb_enc_t t;
        kdb_enc_init(&t);
        kdb_enc_reset(&e);
        m_batch_begin(&e, 5); m_batch_end(&e, 5, 0, 0, 0);
        sink_t s = { malloc(e.len), e.len, &t, 0, 0 };
        if (s.p) {
            memcpy(s.p, e.buf, e.len);
            (void)kdb_hot_encode(&hl, &t, KDB_T_WARM_LIST, 1, 0, KDB_HF_LOADED, 3, sink_emit, &s);
            kdb_enc_reset(&e);
            kdb_enc_begin(&e, KDB_T_HOT_ACK); kdb_enc_u64(&e, 1, 1); kdb_enc_u8(&e, 2, KDB_HA_WRITTEN); kdb_enc_u32(&e, 3, 3); kdb_enc_str(&e, 4, "none"); kdb_enc_end(&e);
            uint8_t *np = realloc(s.p, s.len + e.len);
            if (np) {
                s.p = np;
                memcpy(s.p + s.len, e.buf, e.len);
                s.len += e.len;
                kdb_enc_t fake = { .buf = s.p, .len = s.len };
                rc |= write_seed(dir, "seed_loader_warm_list.bin", 0xC0, &fake);
            }
            free(s.p);
        }
        sink_t b = { NULL, 0, &t, 0, 0 };
        (void)kdb_hot_encode(&hl, &t, KDB_T_HOT_LIST, 7, 10000, -1, 0, sink_emit, &b);
        if (b.p) {
            kdb_enc_t fake = { .buf = b.p, .len = b.len };
            rc |= write_seed(dir, "seed_backend_hot_list.bin", 0x80, &fake);
            free(b.p);
        }
        size_t tl = 0;
        char *txt = kdb_hotl_serialize(&hl, &tl);
        if (txt) {
            kdb_enc_t fake = { .buf = (uint8_t *)txt, .len = tl };
            rc |= write_seed(dir, "seed_hot_state_file.bin", 0x84, &fake);
            free(txt);
        }
        kdb_enc_free(&t);
        kdb_hotl_free(&hl);
        kdb_enc_reset(&e);
    }
    kdb_enc_free(&e);
    return rc;
}

static kdb_rc_t dec_loader(const kdb_enc_t *e, kdb_msg_t *m, char *why) {
    kdb_framer_t f;
    kdb_frame_t fr;
    kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
    kdb_rc_t rc = kdb_framer_feed(&f, e->buf, e->len);
    if (rc == KDB_OK) rc = kdb_framer_next(&f, &fr);
    if (rc != KDB_OK) { snprintf(why, KDB_REASON_LEN, "%s", f.reason); return rc; }
    return kdb_decode(&fr, NVIEWS, m, why, KDB_REASON_LEN);
}

static void test_store_proto(void) {
    printf("[store protocol: HELLO features, CONFIG cursors, FETCH_REQ source id, MANIFEST, CHANGES]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    char why[KDB_REASON_LEN];

    /* HELLO tag 5 (features) is optional */
    kdb_enc_begin(&e, KDB_T_HELLO); kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 1); kdb_enc_u32(&e, 5, KDB_FEAT_STORE); kdb_enc_end(&e);
    CHECK_RC("HELLO with features", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.hello.features == KDB_FEAT_STORE);
    kdb_enc_reset(&e); m_hello(&e, KDB_VERSION);
    CHECK_RC("HELLO with the image feature only", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.hello.features == KDB_FEAT_IMAGE && m.u.hello.image_version == ZONE_IMAGE_VERSION);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO); kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 1); kdb_enc_end(&e);
    CHECK_RC("HELLO without features (decoded; the state machine refuses it)", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.hello.features == 0);

    /* CONFIG: store_proto and, per view, the cursor and the identity */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG); kdb_enc_u64(&e, 1, 8); kdb_enc_str(&e, 2, "sqlite3");
    kdb_enc_nest_begin(&e, 4);
    kdb_enc_u16(&e, 1, 0); kdb_enc_str(&e, 2, "a"); kdb_enc_u8(&e, 5, 0); kdb_enc_u32(&e, 6, 2); kdb_enc_u32(&e, 7, 1000); kdb_enc_u64(&e, 8, 10); kdb_enc_u64(&e, 9, 20);
    kdb_enc_u64(&e, 11, 123456789012ull); kdb_enc_u8(&e, 12, 1); kdb_enc_bytes(&e, 13, "sqlite3:33:d734c", 16);
    kdb_enc_nest_end(&e);
    kdb_enc_nest_begin(&e, 4);
    kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "b"); kdb_enc_u8(&e, 5, 0); kdb_enc_u32(&e, 6, 2); kdb_enc_u32(&e, 7, 1000); kdb_enc_u64(&e, 8, 10); kdb_enc_u64(&e, 9, 20);
    kdb_enc_u64(&e, 11, 5); kdb_enc_u8(&e, 12, 0);                       /* a cursor that is not valid is none */
    kdb_enc_nest_end(&e);
    kdb_enc_nest_begin(&e, 4);
    kdb_enc_u16(&e, 1, 2); kdb_enc_str(&e, 2, "c"); kdb_enc_u8(&e, 5, 0); kdb_enc_u32(&e, 6, 2); kdb_enc_u32(&e, 7, 1000); kdb_enc_u64(&e, 8, 10); kdb_enc_u64(&e, 9, 20);
    kdb_enc_nest_end(&e);
    kdb_enc_u8(&e, 10, 1);
    kdb_enc_end(&e);
    CHECK_RC("CONFIG with cursors", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.u.config.store_proto && m.u.config.n_views == 3);
    {
        kdb_iter_t it;
        kdb_config_view_t v;
        kdb_config_views(&m, &it);
        CHECK(kdb_config_views_next(&it, &v) && v.has_cursor && v.cursor == 123456789012ull && v.ident_len == 16 && memcmp(v.ident, "sqlite3:33:d734c", 16) == 0);
        CHECK(kdb_config_views_next(&it, &v) && !v.has_cursor && v.cursor == 0 && v.ident_len == 0);
        CHECK(kdb_config_views_next(&it, &v) && !v.has_cursor && v.ident_len == 0);
    }
    kdb_enc_reset(&e); m_config(&e);
    CHECK_RC("CONFIG of the legacy protocol", dec_backend(&e, &m, why), KDB_OK);
    CHECK(!m.u.config.store_proto);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG); kdb_enc_u64(&e, 1, 8); kdb_enc_str(&e, 2, "sqlite3"); kdb_enc_u8(&e, 10, 2); kdb_enc_end(&e);
    CHECK_RC("store_proto 2", dec_backend(&e, &m, why), KDB_E_RANGE);
    /* "could not be read": CONFIG tag 12 says that the Backend takes it, ZONE_FAILED tag 6 says it of a zone */
    for (int v = -1; v <= 2; v++) {
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG); kdb_enc_u64(&e, 1, 8); kdb_enc_str(&e, 2, "sqlite3"); if (v >= 0) kdb_enc_u8(&e, 12, (uint8_t)v); kdb_enc_end(&e);
        CHECK_RC("CONFIG not_read", dec_backend(&e, &m, why), v > 1 ? KDB_E_RANGE : KDB_OK);
        if (v <= 1) CHECK(m.u.config.not_read == (v == 1));
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "f.test."); kdb_enc_i64(&e, 3, 0); kdb_enc_str(&e, 4, "x"); kdb_enc_u64(&e, 5, 7); if (v >= 0) kdb_enc_u8(&e, 6, (uint8_t)v); kdb_enc_end(&e);
        CHECK_RC("ZONE_FAILED not_read", dec_loader(&e, &m, why), v > 1 ? KDB_E_RANGE : KDB_OK);
        if (v <= 1) CHECK(m.u.zone_failed.not_read == (v == 1) && m.u.zone_failed.request_id == 7);
    }
    /* ZONE_FAILED tag 7 (0.8): the zone is a secondary or a catalog consumer; without it a primary */
    for (int v = -1; v <= 3; v++) {
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_FAILED);
        kdb_enc_u16(&e, 1, 0); kdb_enc_name(&e, 2, "f.test."); kdb_enc_i64(&e, 3, 5); kdb_enc_str(&e, 4, "x"); if (v >= 0) kdb_enc_u8(&e, 7, (uint8_t)v); kdb_enc_end(&e);
        CHECK_RC("ZONE_FAILED zone_kind", dec_loader(&e, &m, why), v > 2 ? KDB_E_RANGE : KDB_OK);
        if (v <= 2) CHECK(m.u.zone_failed.zone_kind == (v < 0 ? KDB_ZK_PRIMARY : v) && !m.u.zone_failed.not_read);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CONFIG); kdb_enc_u64(&e, 1, 8); kdb_enc_str(&e, 2, "sqlite3");
    kdb_enc_nest_begin(&e, 4);
    kdb_enc_u16(&e, 1, 0); kdb_enc_str(&e, 2, "a"); kdb_enc_u8(&e, 5, 0); kdb_enc_u32(&e, 6, 2); kdb_enc_u32(&e, 7, 1000); kdb_enc_u64(&e, 8, 10); kdb_enc_u64(&e, 9, 20);
    { uint8_t big[KDB_IDENT_MAX + 1]; memset(big, 'x', sizeof(big)); kdb_enc_bytes(&e, 13, big, sizeof(big)); }
    kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("an identity above 64 bytes", dec_backend(&e, &m, why), KDB_E_TLV_LEN);

    /* FETCH_REQ with a source id */
    kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_i64(&e, 8, 4711); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ with a source id", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.u.fetch_req.source_id == 4711);
    kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ without", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.u.fetch_req.source_id == 0);
    kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_i64(&e, 8, -1); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ with a negative source id", dec_backend(&e, &m, why), KDB_E_RANGE);
    /* 0.7 plan A: tag 9, the foreground pressure: 0, 1 and KDB_FGP_MAX come back; absent is 0; more than KDB_FGP_MAX, a u8 or a u32 TLV, a duplicate are refused */
    {
        const uint32_t ok[] = { 0, 1, KDB_FGP_MAX };
        for (size_t i = 0; i < 3; i++) {
            kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_u16(&e, 9, (uint16_t)ok[i]); kdb_enc_end(&e);
            CHECK_RC("FETCH_REQ with tag 9", dec_backend(&e, &m, why), KDB_OK);
            CHECK(m.u.fetch_req.has_fgp && m.u.fetch_req.fg_pressure == ok[i]);
        }
        kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_end(&e);
        CHECK_RC("FETCH_REQ without tag 9", dec_backend(&e, &m, why), KDB_OK);
        CHECK(!m.u.fetch_req.has_fgp && m.u.fetch_req.fg_pressure == 0);
        kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_u16(&e, 9, (uint16_t)(KDB_FGP_MAX + 1)); kdb_enc_end(&e);
        CHECK_RC("tag 9 above KDB_FGP_MAX", dec_backend(&e, &m, why), KDB_E_RANGE);
        kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_u16(&e, 9, 0xFFFF); kdb_enc_end(&e);
        CHECK_RC("tag 9 at 65535", dec_backend(&e, &m, why), KDB_E_RANGE);
        kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_u8(&e, 9, 1); kdb_enc_end(&e);
        CHECK_RC("tag 9 as a u8", dec_backend(&e, &m, why), KDB_E_TLV_LEN);
        kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_u32(&e, 9, 1); kdb_enc_end(&e);
        CHECK_RC("tag 9 as a u32", dec_backend(&e, &m, why), KDB_E_TLV_LEN);
        kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, 0); kdb_enc_u16(&e, 9, 1); kdb_enc_u16(&e, 9, 2); kdb_enc_end(&e);
        CHECK_RC("tag 9 twice", dec_backend(&e, &m, why), KDB_E_TLV_DUP);
        kdb_enc_reset(&e); fz_fetch_req(&e, 3, 0, ZN, 0, KDB_FETCH_LOOKUP); kdb_enc_u16(&e, 9, 5); kdb_enc_end(&e);
        CHECK_RC("a lookup with tag 9", dec_backend(&e, &m, why), KDB_OK);      /* (the pressure rides on every request, a lookup too) */
        CHECK(m.u.fetch_req.fg_pressure == 5);
    }

    /* MANIFEST_BEGIN / MANIFEST / MANIFEST_END */
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 1000, 55, 1, KDB_MF_PLAIN, "sqlite3:1:2");
    CHECK_RC("MANIFEST_BEGIN", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.manifest_begin.batch_id == 7 && m.u.manifest_begin.view == 1 && m.u.manifest_begin.count == 1000 && m.u.manifest_begin.cursor == 55 && m.u.manifest_begin.cursor_valid);
    CHECK(m.u.manifest_begin.ident_len == 11 && memcmp(m.u.manifest_begin.ident, "sqlite3:1:2", 11) == 0 && m.u.manifest_begin.flags == KDB_MF_PLAIN);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL);
    CHECK_RC("MANIFEST_BEGIN without an identity", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.manifest_begin.ident_len == 0 && !m.u.manifest_begin.cursor_valid);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 2, 0, NULL);
    CHECK_RC("cursor_valid 2", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 4, NULL);
    CHECK_RC("an unknown flag", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); ms_begin(&e, 7, NVIEWS, 0, 0, 0, 0, NULL);
    CHECK_RC("a view that is not configured", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST_BEGIN); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 0); kdb_enc_u64(&e, 3, 0); kdb_enc_u64(&e, 4, 0); kdb_enc_u8(&e, 5, 0); kdb_enc_end(&e);
    CHECK_RC("MANIFEST_BEGIN without flags", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);

    kdb_enc_reset(&e); ms_page(&e, 7, 1, 3, 5, 100);
    CHECK_RC("MANIFEST", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.manifest.page == 3 && m.u.manifest.view == 1 && m.u.manifest.n_entries == 5);
    {
        kdb_iter_t it;
        kdb_manifest_entry_t en;
        kdb_manifest_entries(&m, &it);
        CHECK(kdb_manifest_entries_next(&it, &en) && en.source_id == 100 && en.kind == 0 && !en.stamped && en.has_serial && en.serial == 77 && !en.has_digest);
        CHECK_STR(en.name, "z100.test.");
        CHECK(kdb_manifest_entries_next(&it, &en) && en.source_id == 101 && en.kind == 1 && en.stamped && en.stamp_gen == 1 && en.stamp_time == 1700000001u && !en.has_serial && en.has_digest && en.digest[0] == 0x42);
        CHECK(kdb_manifest_entries_next(&it, &en) && en.kind == 2 && !en.stamped);
        CHECK(kdb_manifest_entries_next(&it, &en) && kdb_manifest_entries_next(&it, &en) && en.source_id == 104);
        CHECK(!kdb_manifest_entries_next(&it, &en));
    }
    kdb_enc_reset(&e); ms_page(&e, 7, 1, 0, 0, 0);
    CHECK_RC("an empty page", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.manifest.n_entries == 0);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
    kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, 1); kdb_enc_name(&e, 2, "a.test."); kdb_enc_u8(&e, 3, 3); kdb_enc_u64(&e, 4, 0); kdb_enc_u64(&e, 5, 0); kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("kind 3", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
    kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, 1); kdb_enc_name(&e, 2, "a.test."); kdb_enc_u8(&e, 3, 0); kdb_enc_u64(&e, 4, 0); kdb_enc_u64(&e, 5, 0); kdb_enc_u8(&e, 6, KDB_EF_FORCE); kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("the force flag is not for a manifest entry", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
    kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, 1); kdb_enc_name(&e, 2, "not canonical"); kdb_enc_u8(&e, 3, 0); kdb_enc_u64(&e, 4, 0); kdb_enc_u64(&e, 5, 0); kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("a name that is not canonical", dec_loader(&e, &m, why), KDB_E_TLV_NAME);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
    kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, 1); kdb_enc_name(&e, 2, "a.test."); kdb_enc_u8(&e, 3, 0); kdb_enc_u64(&e, 4, 0); kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("an entry without its stamp", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);

    kdb_enc_reset(&e); ms_end(&e, 7, 1, 5, 2, 55, 1, 1, "sqlite3:1:2");
    CHECK_RC("MANIFEST_END", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.manifest_end.n_entries == 5 && m.u.manifest_end.n_skipped == 2 && m.u.manifest_end.cursor == 55 && m.u.manifest_end.cursor_valid && m.u.manifest_end.complete && m.u.manifest_end.ident_len == 11);
    kdb_enc_reset(&e); ms_end(&e, 7, 1, 5, 0, 0, 0, 0, NULL);
    CHECK_RC("MANIFEST_END, aborted", dec_loader(&e, &m, why), KDB_OK);
    CHECK(!m.u.manifest_end.complete && !m.u.manifest_end.cursor_valid);
    CHECK(m.u.manifest_end.n_noname == 0);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u64(&e, 3, 5); kdb_enc_u64(&e, 4, 3); kdb_enc_u64(&e, 5, 0); kdb_enc_u8(&e, 6, 0);
    kdb_enc_u8(&e, 8, 0); kdb_enc_u32(&e, 9, 3); kdb_enc_end(&e);
    CHECK_RC("MANIFEST_END, names that cannot be read", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.manifest_end.n_noname == 3 && !m.u.manifest_end.complete);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_CHANGES); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 2); kdb_enc_u64(&e, 3, 99); kdb_enc_u8(&e, 4, 0); kdb_enc_u32(&e, 7, 2); kdb_enc_end(&e);
    CHECK_RC("CHANGES, names that cannot be read", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.changes.n_noname == 2 && !m.u.changes.last);
    kdb_enc_reset(&e); ms_end(&e, 7, 1, 5, 0, 0, 0, 2, NULL);
    CHECK_RC("complete 2", dec_loader(&e, &m, why), KDB_E_RANGE);

    /* CHANGES */
    kdb_enc_reset(&e); ms_changes(&e, 7, 2, 99, 1);
    CHECK_RC("CHANGES", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.changes.batch_id == 7 && m.u.changes.view == 2 && m.u.changes.cursor == 99 && m.u.changes.last && m.u.changes.n_entries == 4 && m.u.changes.ident_len == 11 && m.u.changes.n_noname == 0);
    {
        kdb_iter_t it;
        kdb_changes_entry_t en;
        kdb_changes_entries(&m, &it);
        CHECK(kdb_changes_entries_next(&it, &en) && en.source_id == 1 && en.op == KDB_CH_UPSERT && en.has_name && en.kind == 0 && en.stamped && en.force && en.has_serial && en.serial == 4242 && !en.hold);
        CHECK_STR(en.name, "a.test.");
        CHECK(en.stamp_gen == 9 && en.stamp_time == 1700000001u);
        CHECK(kdb_changes_entries_next(&it, &en) && en.source_id == 2 && en.kind == 2 && !en.stamped && !en.force && !en.hold && !en.has_serial);
        CHECK(kdb_changes_entries_next(&it, &en) && en.source_id == 3 && en.op == KDB_CH_DELETE && !en.has_name && en.name[0] == '\0');
        CHECK(kdb_changes_entries_next(&it, &en) && en.op == KDB_CH_DELETE && en.has_name);
        CHECK_STR(en.name, "d.test.");
        CHECK(!kdb_changes_entries_next(&it, &en));
    }
    /* (round 3, db-store#2) a source id that is not above 0 names no zone (0 is "no id" in the store: its record matches any source); the MANIFEST and CHANGES that carry one are refused,
     * and the entry iterators stop at it */
    for (int64_t bad = 0; bad >= -1; bad--) {
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
        kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, 1); kdb_enc_name(&e, 2, "a.test."); kdb_enc_u8(&e, 3, 0); kdb_enc_u64(&e, 4, 0); kdb_enc_u64(&e, 5, 0); kdb_enc_nest_end(&e);
        kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, bad); kdb_enc_name(&e, 2, "b.test."); kdb_enc_u8(&e, 3, 0); kdb_enc_u64(&e, 4, 0); kdb_enc_u64(&e, 5, 0); kdb_enc_nest_end(&e); kdb_enc_end(&e);
        CHECK_RC(bad == 0 ? "a manifest entry with source id 0" : "a manifest entry with source id -1", dec_loader(&e, &m, why), KDB_E_RANGE);
        kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 0, NULL); ms_entry(&e, 1, KDB_CH_UPSERT, "a.test.", 0, 0); ms_entry(&e, bad, KDB_CH_UPSERT, "b.test.", 0, 0); kdb_enc_end(&e);
        CHECK_RC(bad == 0 ? "an upsert with source id 0" : "an upsert with source id -1", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);
        kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 0, NULL); ms_entry(&e, bad, KDB_CH_DELETE, NULL, -1, 0); kdb_enc_end(&e);
        CHECK_RC(bad == 0 ? "a delete with source id 0" : "a delete with source id -1", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);
    }
    /* (round 3 review, L5) the same for the other messages that name a zone by its source id: a ZONE_BEGIN and a ZONE_HOLD with an id that is not above 0 are refused (a body with no id would put a
     * record in the store that matches any source); ZONE_FAILED and ZONE_DELETE take 0 (a request for a zone the database may not have, a delete by name) and refuse a negative id */
    for (int64_t bad = 0; bad >= -1; bad--) {
        uint8_t dgb[KDB_DIGEST_LEN];
        memset(dgb, 0xCD, sizeof(dgb));
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_BEGIN); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "b.test."); kdb_enc_i64(&e, 3, bad); kdb_enc_u8(&e, 4, KDB_ZK_SECONDARY);
        kdb_enc_u32(&e, 5, 0); kdb_enc_u32(&e, 6, 0); kdb_enc_u64(&e, 7, 0); kdb_enc_bytes(&e, 8, dgb, sizeof(dgb)); kdb_enc_str(&e, 9, "masters { 192.0.2.1; };"); kdb_enc_end(&e);
        CHECK_RC(bad == 0 ? "ZONE_BEGIN with source id 0" : "ZONE_BEGIN with source id -1", dec_loader(&e, &m, why), KDB_E_RANGE);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_HOLD); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "h.test."); kdb_enc_i64(&e, 3, bad); kdb_enc_u8(&e, 4, KDB_HOLD_KEEP); kdb_enc_end(&e);
        CHECK_RC(bad == 0 ? "ZONE_HOLD with source id 0" : "ZONE_HOLD with source id -1", dec_loader(&e, &m, why), KDB_E_RANGE);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_FAILED); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "f.test."); kdb_enc_i64(&e, 3, bad); kdb_enc_str(&e, 4, "no such zone"); kdb_enc_end(&e);
        CHECK_RC(bad == 0 ? "ZONE_FAILED with source id 0" : "ZONE_FAILED with source id -1", dec_loader(&e, &m, why), bad == 0 ? KDB_OK : KDB_E_RANGE);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_DELETE); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "d.test."); kdb_enc_i64(&e, 3, bad); kdb_enc_end(&e);
        CHECK_RC(bad == 0 ? "ZONE_DELETE with source id 0" : "ZONE_DELETE with source id -1", dec_loader(&e, &m, why), bad == 0 ? KDB_OK : KDB_E_RANGE);
    }
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 0, NULL); kdb_enc_end(&e);
    CHECK_RC("CHANGES without entries", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.changes.n_entries == 0 && !m.u.changes.last);
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 0, NULL); ms_entry(&e, 1, 0, "a.test.", 0, 0); kdb_enc_end(&e);
    CHECK_RC("op 0", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 0, NULL); ms_entry(&e, 1, 3, "a.test.", 0, 0); kdb_enc_end(&e);
    CHECK_RC("op 3", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 0, NULL); ms_entry(&e, 1, KDB_CH_UPSERT, NULL, 0, 0); kdb_enc_end(&e);
    CHECK_RC("an upsert without a name", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 0, NULL); ms_entry(&e, 1, KDB_CH_UPSERT, "a.test.", -1, 0); kdb_enc_end(&e);
    CHECK_RC("an upsert without a kind", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 0, NULL); ms_entry(&e, 1, KDB_CH_DELETE, "x y", -1, 0); kdb_enc_end(&e);
    CHECK_RC("a delete with a name that is not canonical", dec_loader(&e, &m, why), KDB_E_TLV_NAME);
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 2, NULL); kdb_enc_end(&e);
    CHECK_RC("last 2", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 1, NULL); ms_entry(&e, 5, KDB_CH_UPSERT, "h.test.", 0, KDB_EF_STAMPED | KDB_EF_HOLD); kdb_enc_end(&e);
    CHECK_RC("an upsert with KDB_EF_HOLD (signer-wait)", dec_loader(&e, &m, why), KDB_OK);
    {
        kdb_iter_t it;
        kdb_changes_entry_t en;
        kdb_changes_entries(&m, &it);
        CHECK(kdb_changes_entries_next(&it, &en) && en.hold && en.stamped && !en.force);
    }
    kdb_enc_reset(&e); ms_changes_hdr(&e, 7, 0, 1, 1, NULL); ms_entry(&e, 5, KDB_CH_UPSERT, "h.test.", 0, 0x8); kdb_enc_end(&e);
    CHECK_RC("entry flag bit 3 is reserved", dec_loader(&e, &m, why), KDB_E_RANGE);

    /* 0.7 signer-wait (d): a MANIFEST entry with KDB_EF_HOLD (the first pass after a start); ZONE_HOLD (without the store protocol); BATCH_END flags */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
    kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, 1); kdb_enc_name(&e, 2, "a.test."); kdb_enc_u8(&e, 3, 0); kdb_enc_u64(&e, 4, 3); kdb_enc_u64(&e, 5, 30); kdb_enc_u8(&e, 6, KDB_EF_STAMPED | KDB_EF_HOLD); kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("a manifest entry with KDB_EF_HOLD", dec_loader(&e, &m, why), KDB_OK);
    {
        kdb_iter_t it;
        kdb_manifest_entry_t en;
        kdb_manifest_entries(&m, &it);
        CHECK(kdb_manifest_entries_next(&it, &en) && en.hold && en.stamped && en.stamp_gen == 3);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
    kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, 1); kdb_enc_name(&e, 2, "a.test."); kdb_enc_u8(&e, 3, 0); kdb_enc_u64(&e, 4, 0); kdb_enc_u64(&e, 5, 0); kdb_enc_u8(&e, 6, KDB_EF_HOLD | KDB_EF_FORCE); kdb_enc_nest_end(&e); kdb_enc_end(&e);
    CHECK_RC("hold and force in a manifest entry", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_HOLD); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "h.test."); kdb_enc_i64(&e, 3, 42); kdb_enc_u8(&e, 4, KDB_HOLD_UNSIGNED); kdb_enc_end(&e);
    CHECK_RC("ZONE_HOLD", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.zone_hold.view == 1 && m.u.zone_hold.source_id == 42 && m.u.zone_hold.state == KDB_HOLD_UNSIGNED);
    CHECK_STR(m.u.zone_hold.name, "h.test.");
    CHECK_STR(kdb_type_name(KDB_T_ZONE_HOLD), "ZONE_HOLD");
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_HOLD); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "h.test."); kdb_enc_i64(&e, 3, 42); kdb_enc_u8(&e, 4, 3); kdb_enc_end(&e);
    CHECK_RC("ZONE_HOLD state 3", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_HOLD); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "h.test."); kdb_enc_i64(&e, 3, 42); kdb_enc_end(&e);
    CHECK_RC("ZONE_HOLD without a state", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_ZONE_HOLD); kdb_enc_u16(&e, 1, 1); kdb_enc_name(&e, 2, "h.test."); kdb_enc_i64(&e, 3, 42); kdb_enc_u8(&e, 4, KDB_HOLD_KEEP); kdb_enc_end(&e);
    CHECK_RC("ZONE_HOLD outside a batch", send_enc(KDB_S_READY, &e), KDB_E_STATE);
    m_batch_end(&e, 7, 0, 0, 0);
    CHECK_RC("ZONE_HOLD in a batch: no count", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    /* 0.8: SERVED_ASK (of zones, or of every zone from a place on) and SERVED */
    for (int k = 0; k < 12; k++) {
        static const struct { const char *what; kdb_rc_t rc; } w[12] = {
            { "SERVED_ASK of two zones", KDB_OK }, { "SERVED_ASK of every zone", KDB_OK }, { "SERVED_ASK of nothing", KDB_E_RANGE }, { "SERVED_ASK of zones and of every zone", KDB_E_RANGE },
            { "SERVED_ASK, seq 0", KDB_E_RANGE }, { "SERVED_ASK, source id 0", KDB_E_RANGE }, { "SERVED_ASK, source id -1", KDB_E_RANGE }, { "SERVED_ASK, a flag that is not defined", KDB_E_RANGE },
            { "SERVED_ASK, no view", KDB_E_TLV_MISSING }, { "SERVED_ASK, an empty view", KDB_E_TLV_STR }, { "SERVED_ASK of too many zones", KDB_E_RANGE }, { "SERVED_ASK, a name that is none", KDB_E_TLV_NAME } };
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_SERVED_ASK);
        kdb_enc_u64(&e, 1, k == 4 ? 0 : 9);
        if (k != 8) kdb_enc_str(&e, 2, k == 9 ? "" : "v1");
        if (k == 1 || k == 3) kdb_enc_u32(&e, 3, 77);
        for (int i = 0; i < (k == 1 || k == 2 ? 0 : k == 10 ? KDB_SERVED_MAX + 1 : 2); i++) {
            kdb_enc_nest_begin(&e, 4);
            kdb_enc_i64(&e, 1, k == 5 ? 0 : k == 6 ? -1 : 42 + i); kdb_enc_name(&e, 2, k == 11 ? "no dot" : "h.test."); kdb_enc_u64(&e, 3, 5); kdb_enc_u64(&e, 4, 50);
            if (i || k == 7) kdb_enc_u8(&e, 5, k == 7 ? KDB_EF_HOLD : KDB_EF_STAMPED | KDB_EF_FORCE);
            kdb_enc_nest_end(&e);
        }
        kdb_enc_end(&e);
        CHECK_RC(w[k].what, dec_loader(&e, &m, why), w[k].rc);
        if (k > 1) continue;
        CHECK(m.u.served.seq == 9 && m.u.served.view.len == 2 && memcmp(m.u.served.view.p, "v1", 2) == 0 && m.u.served.has_pos == (k == 1) && m.u.served.pos == (k == 1 ? 77u : 0u) && m.u.served.n_entries == (k ? 0u : 2u));
        kdb_iter_t it;
        kdb_served_entry_t en;
        kdb_served_entries(&m, &it);
        for (int i = 0; k == 0 && i < 2; i++)
            CHECK(kdb_served_ask_next(&it, &en) && en.source_id == 42 + i && strcmp(en.name, "h.test.") == 0 && en.stamp_gen == 5 && en.stamp_time == 50 && en.stamped == (i == 1) && en.force == (i == 1));
        CHECK(!kdb_served_ask_next(&it, &en));
        CHECK_RC("SERVED_ASK between batches", send_enc(KDB_S_READY, &e), KDB_OK);
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_SERVED_ASK); kdb_enc_u64(&e, 1, 9); kdb_enc_str(&e, 2, "v1"); kdb_enc_u32(&e, 3, 0); kdb_enc_end(&e);
    CHECK_RC("SERVED_ASK in a batch", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    for (int k = 0; k < 7; k++) {
        static const struct { const char *what; kdb_rc_t rc; } w[7] = { { "SERVED", KDB_OK }, { "SERVED, a state that is not defined", KDB_E_RANGE }, { "SERVED, seq 0", KDB_E_RANGE }, { "SERVED, source id 0", KDB_E_RANGE },
                                                                        { "SERVED, too many zones", KDB_E_RANGE }, { "SERVED, no state", KDB_E_TLV_MISSING }, { "SERVED, a reason that is not text", KDB_E_TLV_STR } };
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_SERVED); kdb_enc_u64(&e, 1, k == 2 ? 0 : 9); kdb_enc_u32(&e, 2, 300);
        for (int i = 0; i < (k == 4 ? KDB_SERVED_MAX + 1 : 2); i++) {
            kdb_enc_nest_begin(&e, 3);
            if (k != 5) kdb_enc_u8(&e, 1, k == 1 ? KDB_SV_N : i ? KDB_SV_REFUSED : KDB_SV_SERVED);
            if (i) kdb_enc_str(&e, 2, k == 6 ? "a\nb" : "no key");
            if (i) { kdb_enc_i64(&e, 3, k == 3 ? 0 : 7); kdb_enc_name(&e, 4, "r.test."); kdb_enc_u64(&e, 5, 8); kdb_enc_u64(&e, 6, 80); kdb_enc_u8(&e, 7, KDB_EF_STAMPED); }
            kdb_enc_nest_end(&e);
        }
        kdb_enc_end(&e);
        CHECK_RC(w[k].what, decode_backend(&e, 2), w[k].rc);
        if (k) continue;
        const kdb_frame_t fr = { .type = KDB_T_SERVED, .len = (uint32_t)(e.len - KDB_HEADER_LEN), .body = e.buf + KDB_HEADER_LEN };
        kdb_iter_t it;
        kdb_served_entry_t en;
        CHECK(kdb_decode(&fr, 2, &m, why, sizeof(why)) == KDB_OK && m.u.served.seq == 9 && m.u.served.has_pos && m.u.served.pos == 300 && m.u.served.n_entries == 2);
        kdb_served_entries(&m, &it);
        CHECK(kdb_served_next(&it, &en) && en.state == KDB_SV_SERVED && !en.has_zone && en.reason.p == NULL);
        CHECK(kdb_served_next(&it, &en) && en.state == KDB_SV_REFUSED && en.has_zone && en.source_id == 7 && en.stamp_gen == 8 && en.stamp_time == 80 && en.stamped && en.reason.len == 6);
        CHECK(!kdb_served_next(&it, &en));
    }
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_SIGNER_SET); kdb_enc_end(&e);
    CHECK_RC("BATCH_END with KDB_BEF_SIGNER_SET", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.batch_end.flags == KDB_BEF_SIGNER_SET);
    kdb_enc_reset(&e); m_batch_end(&e, 7, 0, 0, 0);
    CHECK_RC("BATCH_END without flags", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.batch_end.flags == 0);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_VIEW_ERR); kdb_enc_end(&e);
    CHECK_RC("BATCH_END with KDB_BEF_VIEW_ERR (0.8 K6)", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.batch_end.flags == KDB_BEF_VIEW_ERR);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_SIGNER_SET | KDB_BEF_VIEW_ERR); kdb_enc_end(&e);
    CHECK_RC("BATCH_END with both flags", dec_loader(&e, &m, why), KDB_OK);
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, 4); kdb_enc_end(&e);
    CHECK_RC("BATCH_END flag 4", dec_loader(&e, &m, why), KDB_E_RANGE);
    {   /* 0.8 K6 D1: tag 6, the views that were not read (a bit mask: bit n of octet n/8 is view n) */
        static uint8_t big[KDB_VIEW_MASK_MAX + 1];
        const uint8_t mk[3] = { 0x01, 0x00, 0x80 };
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_VIEW_ERR); kdb_enc_bytes(&e, 6, mk, sizeof(mk)); kdb_enc_end(&e);
        CHECK_RC("BATCH_END with the mask of the views not read", dec_loader(&e, &m, why), KDB_OK);
        CHECK(m.u.batch_end.flags == KDB_BEF_VIEW_ERR && m.u.batch_end.view_err.len == sizeof(mk) && memcmp(m.u.batch_end.view_err.p, mk, sizeof(mk)) == 0);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_SIGNER_SET | KDB_BEF_VIEW_ERR); kdb_enc_bytes(&e, 6, big, KDB_VIEW_MASK_MAX); kdb_enc_end(&e);
        CHECK_RC("BATCH_END with the longest mask and both flags", dec_loader(&e, &m, why), KDB_OK);
        CHECK(m.u.batch_end.view_err.len == KDB_VIEW_MASK_MAX);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_u8(&e, 5, KDB_BEF_VIEW_ERR); kdb_enc_bytes(&e, 6, big, KDB_VIEW_MASK_MAX + 1); kdb_enc_end(&e);
        CHECK(dec_loader(&e, &m, why) != KDB_OK);                                                    /* (more than a u16 view number can name) */
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_BATCH_END); kdb_enc_u64(&e, 1, 7); kdb_enc_u32(&e, 2, 0); kdb_enc_u32(&e, 3, 0); kdb_enc_u32(&e, 4, 0); kdb_enc_end(&e);
        CHECK_RC("BATCH_END without flags", dec_loader(&e, &m, why), KDB_OK);
        CHECK(m.u.batch_end.flags == 0 && m.u.batch_end.view_err.p == NULL && m.u.batch_end.view_err.len == 0);
    }

    /* the Backend's state machine: a pass and a drain in a batch (batch 7: sess_to() sends BATCH_BEGIN 7) */
    kdb_enc_reset(&e);
    ms_begin(&e, 7, 1, 10, 55, 1, 0, "sqlite3:1:2");
    ms_page(&e, 7, 1, 0, 3, 1);
    ms_page(&e, 7, 1, 1, 2, 4);
    ms_end(&e, 7, 1, 5, 1, 55, 1, 1, "sqlite3:1:2");
    ms_changes(&e, 7, 1, 60, 1);
    m_zone_delete(&e);
    m_batch_end(&e, 7, 5 + 2, 0, 2 + 1);
    CHECK_RC("a pass, a drain, a ZONE_DELETE, BATCH_END with the counts", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    {
        sess_t *s = malloc(sizeof(*s));
        sess_init(s, &LIM);
        sess_to(s, KDB_S_IN_BATCH);
        CHECK_RC("the same, in one go", sess_feed(s, e.buf, e.len, 0), KDB_OK);
        CHECK(s->sm.state == KDB_S_READY);
        sess_init(s, &LIM);
        sess_to(s, KDB_S_IN_BATCH);
        CHECK_RC("... and a byte at a time", sess_feed(s, e.buf, e.len, 1), KDB_OK);
        CHECK(s->sm.state == KDB_S_READY && s->sm.n_zones == 7 && s->sm.n_deleted == 3 && !s->sm.man_open);
        free(s);
    }
    kdb_enc_reset(&e); ms_begin(&e, 7, 0, 0, 0, 0, 0, NULL); ms_end(&e, 7, 0, 0, 0, 0, 0, 1, NULL); m_batch_end(&e, 7, 0, 0, 0);
    CHECK_RC("an empty pass", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    kdb_enc_reset(&e); ms_begin(&e, 7, 0, 0, 0, 0, 0, NULL); ms_page(&e, 7, 0, 0, 2, 1); ms_end(&e, 7, 0, 2, 0, 0, 0, 0, NULL); m_batch_end(&e, 7, 2, 0, 0);
    CHECK_RC("an aborted pass (complete 0) is still a pass", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);

    kdb_enc_reset(&e); ms_page(&e, 7, 1, 0, 1, 1);
    CHECK_RC("MANIFEST without MANIFEST_BEGIN", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_end(&e, 7, 1, 0, 0, 0, 0, 1, NULL);
    CHECK_RC("MANIFEST_END without MANIFEST_BEGIN", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL);
    CHECK_RC("MANIFEST_BEGIN outside a batch", send_enc(KDB_S_READY, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_begin(&e, 8, 1, 0, 0, 0, 0, NULL);
    CHECK_RC("MANIFEST_BEGIN of another batch", send_enc(KDB_S_IN_BATCH, &e), KDB_E_SEQ);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL);
    CHECK_RC("MANIFEST_BEGIN inside a pass", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 1, 1, 1);
    CHECK_RC("a page that skips one", send_enc(KDB_S_IN_BATCH, &e), KDB_E_SEQ);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 0, 1, 1); ms_page(&e, 7, 1, 0, 1, 2);
    CHECK_RC("a page twice", send_enc(KDB_S_IN_BATCH, &e), KDB_E_SEQ);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 2, 0, 1, 1);
    CHECK_RC("a page of another view", send_enc(KDB_S_IN_BATCH, &e), KDB_E_SEQ);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 8, 1, 0, 1, 1);
    CHECK_RC("a page of another batch", send_enc(KDB_S_IN_BATCH, &e), KDB_E_SEQ);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 0, 2, 1); ms_end(&e, 7, 1, 3, 0, 0, 0, 1, NULL);
    CHECK_RC("MANIFEST_END with another count", send_enc(KDB_S_IN_BATCH, &e), KDB_E_COUNT);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 0, 2, 1); ms_end(&e, 7, 2, 2, 0, 0, 0, 1, NULL);
    CHECK_RC("MANIFEST_END of another view", send_enc(KDB_S_IN_BATCH, &e), KDB_E_SEQ);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); m_batch_end(&e, 7, 0, 0, 0);
    CHECK_RC("BATCH_END inside a pass", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); m_zone_begin(&e, 1, ZN, 10);
    CHECK_RC("ZONE_BEGIN inside a pass", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); m_zone_delete(&e);
    CHECK_RC("ZONE_DELETE inside a pass", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_changes(&e, 7, 1, 60, 1);
    CHECK_RC("CHANGES inside a pass", send_enc(KDB_S_IN_BATCH, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_changes(&e, 8, 1, 60, 1);
    CHECK_RC("CHANGES of another batch", send_enc(KDB_S_IN_BATCH, &e), KDB_E_SEQ);
    kdb_enc_reset(&e); ms_changes(&e, 7, 1, 60, 1);
    CHECK_RC("CHANGES outside a batch", send_enc(KDB_S_READY, &e), KDB_E_STATE);
    kdb_enc_reset(&e); ms_changes(&e, 7, 1, 60, 0); ms_changes(&e, 7, 1, 60, 1); m_batch_end(&e, 7, 4, 0, 4);
    CHECK_RC("two CHANGES in a drain, BATCH_END with the counts", send_enc(KDB_S_IN_BATCH, &e), KDB_OK);
    kdb_enc_reset(&e); ms_changes(&e, 7, 1, 60, 1); m_batch_end(&e, 7, 3, 0, 2);
    CHECK_RC("BATCH_END with the wrong count of upserts", send_enc(KDB_S_IN_BATCH, &e), KDB_E_COUNT);
    kdb_enc_reset(&e); ms_changes(&e, 7, 1, 60, 1); m_batch_end(&e, 7, 2, 0, 1);
    CHECK_RC("BATCH_END with the wrong count of deletes", send_enc(KDB_S_IN_BATCH, &e), KDB_E_COUNT);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 0, 2, 1); ms_end(&e, 7, 1, 2, 0, 0, 0, 1, NULL); m_batch_end(&e, 7, 1, 0, 0);
    CHECK_RC("BATCH_END with the wrong count of manifest entries", send_enc(KDB_S_IN_BATCH, &e), KDB_E_COUNT);
    /* the types have names; the Backend cannot send them */
    CHECK_STR(kdb_type_name(KDB_T_MANIFEST_BEGIN), "MANIFEST_BEGIN");
    CHECK_STR(kdb_type_name(KDB_T_MANIFEST), "MANIFEST");
    CHECK_STR(kdb_type_name(KDB_T_MANIFEST_END), "MANIFEST_END");
    CHECK_STR(kdb_type_name(KDB_T_CHANGES), "CHANGES");
    kdb_enc_reset(&e); ms_changes(&e, 7, 1, 60, 1);
    CHECK_RC("a loader message on the Backend's stream", dec_backend(&e, &m, why), KDB_E_TYPE);
    /* the encoder keeps every message under the limit: 16384 entries of a long name are above 1 MiB, and the encoder says so */
    kdb_enc_reset(&e);
    kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
    {
        char nm[260];
        memset(nm, 'a', sizeof(nm));
        nm[63] = '.'; nm[127] = '.'; nm[191] = '.'; nm[250] = '.'; nm[251] = '\0';
        for (int i = 0; i < 4000; i++) {
            kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, i + 1); kdb_enc_name(&e, 2, nm); kdb_enc_u8(&e, 3, 0); kdb_enc_u64(&e, 4, 0); kdb_enc_u64(&e, 5, 0); kdb_enc_nest_end(&e);
        }
    }
    CHECK(kdb_enc_end(&e) != 0 && e.err);
    kdb_enc_free(&e);
}

/* the names the loader and the Backend log for a result code and a message type: one each, none empty, "?" for the unknown */
/* 0.7: the lookup of a name on the first start: HELLO feature bit, FETCH_REQ mode 2, LOOKUP_RESULT */
static void lk_result(kdb_enc_t *e, uint64_t id, uint16_t view, uint8_t found) {
    kdb_enc_begin(e, KDB_T_LOOKUP_RESULT);
    kdb_enc_u64(e, 1, id); kdb_enc_u16(e, 2, view); kdb_enc_u8(e, 3, found);
}
static void lk_entry(kdb_enc_t *e) {
    kdb_enc_i64(e, 4, 4711); kdb_enc_name(e, 5, "late.test."); kdb_enc_u8(e, 6, KDB_ZK_PRIMARY); kdb_enc_u64(e, 7, 5); kdb_enc_u64(e, 8, 6);
}

static void test_lookup_proto(void) {
    printf("[the lookup of a name: HELLO feature, FETCH_REQ mode 2, LOOKUP_RESULT]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    char why[KDB_REASON_LEN];

    kdb_enc_begin(&e, KDB_T_HELLO); kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 1); kdb_enc_u32(&e, 5, KDB_FEAT_STORE | KDB_FEAT_LOOKUP); kdb_enc_end(&e);
    CHECK_RC("HELLO with both features", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.hello.features == (KDB_FEAT_STORE | KDB_FEAT_LOOKUP));
    CHECK(KDB_FEAT_STORE == 0x1 && KDB_FEAT_LOOKUP == 0x2 && KDB_FEAT_LOOKUP_BODY == 0x4);                      /* (the bits are the protocol: a loader that has the third has the second, the Backend asks mode 3 only of it) */
    kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO); kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "sqlite3"); kdb_enc_u32(&e, 4, 1); kdb_enc_u32(&e, 5, KDB_FEAT_STORE | KDB_FEAT_LOOKUP | KDB_FEAT_LOOKUP_BODY); kdb_enc_end(&e);
    CHECK_RC("HELLO with the body feature", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.hello.features == (KDB_FEAT_STORE | KDB_FEAT_LOOKUP | KDB_FEAT_LOOKUP_BODY));

    /* FETCH_REQ mode 2: a name, no range, no source id */
    kdb_enc_reset(&e); fz_fetch_req(&e, 9, 1, "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ lookup", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.u.fetch_req.mode == KDB_FETCH_LOOKUP && m.u.fetch_req.request_id == 9 && strcmp(m.u.fetch_req.name, "www.late.test.") == 0 && !m.u.fetch_req.has_range && m.u.fetch_req.source_id == 0);
    /* mode 3: the same request, and the body of the zone follows the answer */
    kdb_enc_reset(&e); fz_fetch_req(&e, 9, 1, "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP_FULL); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ lookup with the body", dec_backend(&e, &m, why), KDB_OK);
    CHECK(m.u.fetch_req.mode == KDB_FETCH_LOOKUP_FULL && m.u.fetch_req.mode == 3 && m.u.fetch_req.request_id == 9 && strcmp(m.u.fetch_req.name, "www.late.test.") == 0 && !m.u.fetch_req.has_range && m.u.fetch_req.source_id == 0);
    kdb_enc_reset(&e); fz_fetch_req(&e, 9, 1, "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP_FULL); kdb_enc_i64(&e, 8, 5); kdb_enc_end(&e);
    CHECK_RC("a lookup with the body and a source id", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 9, 1, "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP_FULL); kdb_enc_name(&e, 6, "a.test."); kdb_enc_name(&e, 7, "b.test."); kdb_enc_end(&e);
    CHECK_RC("a lookup with the body and a range", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 9, 1, "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP_FULL + 1); kdb_enc_end(&e);
    CHECK_RC("FETCH_REQ mode 4", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 9, 1, "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP); kdb_enc_i64(&e, 8, 5); kdb_enc_end(&e);
    CHECK_RC("a lookup with a source id", dec_backend(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); fz_fetch_req(&e, 9, 1, "www.late.test.", KDB_FETCH_PRIO_QUERY, KDB_FETCH_LOOKUP); kdb_enc_name(&e, 6, "a.test."); kdb_enc_name(&e, 7, "b.test."); kdb_enc_end(&e);
    CHECK_RC("a lookup with a range", dec_backend(&e, &m, why), KDB_E_RANGE);

    /* LOOKUP_RESULT: a zone (the entry of a manifest), or none */
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 1); lk_entry(&e); kdb_enc_u8(&e, 9, KDB_EF_STAMPED); kdb_enc_u32(&e, 10, 77); kdb_enc_end(&e);
    CHECK_RC("LOOKUP_RESULT found", dec_loader(&e, &m, why), KDB_OK);
    CHECK(m.u.lookup_result.request_id == 9 && m.u.lookup_result.view == 1 && m.u.lookup_result.found && m.u.lookup_result.source_id == 4711 &&
          strcmp(m.u.lookup_result.name, "late.test.") == 0 && m.u.lookup_result.kind == KDB_ZK_PRIMARY && m.u.lookup_result.stamp_gen == 5 && m.u.lookup_result.stamp_time == 6 &&
          m.u.lookup_result.stamped && m.u.lookup_result.has_serial && m.u.lookup_result.serial == 77);
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 1); lk_entry(&e); kdb_enc_end(&e);
    CHECK_RC("LOOKUP_RESULT found, no flags", dec_loader(&e, &m, why), KDB_OK);
    CHECK(!m.u.lookup_result.stamped && !m.u.lookup_result.has_serial);
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 0); kdb_enc_end(&e);
    CHECK_RC("LOOKUP_RESULT none", dec_loader(&e, &m, why), KDB_OK);
    CHECK(!m.u.lookup_result.found && m.u.lookup_result.request_id == 9);
    kdb_enc_reset(&e); lk_result(&e, 0, 1, 0); kdb_enc_end(&e);
    CHECK_RC("LOOKUP_RESULT request id 0", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); lk_result(&e, 9, NVIEWS, 0); kdb_enc_end(&e);
    CHECK_RC("LOOKUP_RESULT of a view that is not configured", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 2); kdb_enc_end(&e);
    CHECK_RC("found 2", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 0); lk_entry(&e); kdb_enc_end(&e);
    CHECK_RC("no zone found, and an entry", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 1); kdb_enc_i64(&e, 4, 4711); kdb_enc_name(&e, 5, "late.test."); kdb_enc_end(&e);
    CHECK_RC("a zone without its kind and stamp", dec_loader(&e, &m, why), KDB_E_TLV_MISSING);
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 1); kdb_enc_i64(&e, 4, 4711); kdb_enc_name(&e, 5, "late.test."); kdb_enc_u8(&e, 6, KDB_ZK_CATALOG + 1); kdb_enc_u64(&e, 7, 5); kdb_enc_u64(&e, 8, 6); kdb_enc_end(&e);
    CHECK_RC("kind 3", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 1); lk_entry(&e); kdb_enc_u8(&e, 9, 4); kdb_enc_end(&e);
    CHECK_RC("an unknown flag", dec_loader(&e, &m, why), KDB_E_RANGE);
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 1); kdb_enc_i64(&e, 4, 4711); kdb_enc_name(&e, 5, "Late.Test"); kdb_enc_u8(&e, 6, 0); kdb_enc_u64(&e, 7, 5); kdb_enc_u64(&e, 8, 6); kdb_enc_end(&e);
    CHECK_RC("a name that is not canonical", dec_loader(&e, &m, why), KDB_E_TLV_NAME);

    /* the state machine: only the fetch stream takes it (in READY), the first stream never does, and not inside a zone */
    kdb_enc_reset(&e); lk_result(&e, 9, 1, 0); kdb_enc_end(&e);
    CHECK_RC("on the fetch stream", fetch_send(KDB_S_READY, &e, why), KDB_OK);
    CHECK_RC("inside a zone of the fetch stream", fetch_send(KDB_S_IN_ZONE, &e, why), KDB_E_STATE);
    CHECK_RC("on the first stream", send_in(KDB_S_READY, e.buf, e.len, NULL, why), KDB_E_STATE);
    CHECK_RC("in a batch", send_in(KDB_S_IN_BATCH, e.buf, e.len, NULL, why), KDB_E_STATE);
    CHECK(strcmp(kdb_type_name(KDB_T_LOOKUP_RESULT), "LOOKUP_RESULT") == 0);
    {                                                                                       /* mode 3: the body of the zone follows the answer on the same stream; the answer leaves the machine where it was, and the zone is read as for a request of the zone */
        sess_t *s = malloc(sizeof(*s));
        sess_init_fetch(s, NULL);
        kdb_enc_reset(&e); lk_result(&e, 9, 1, 1); lk_entry(&e); kdb_enc_end(&e);
        CHECK_RC("the answer, then the body", sess_feed(s, e.buf, e.len, 0), KDB_OK);
        CHECK(s->sm.state == KDB_S_READY);
        kdb_enc_t p;
        kdb_enc_init(&p);
        fz_begin(&p, 1, ZN, 10, 0, KDB_ZK_PRIMARY, 9);
        CHECK_RC("the body after the answer", sess_feed(s, p.buf, p.len, 0), KDB_OK);
        CHECK(s->sm.state == KDB_S_IN_ZONE);
        kdb_enc_free(&p);
        free(s);
    }
    kdb_enc_free(&e);
}

static void test_names(void) {
    printf("result code and message type names\n");
    static const struct { kdb_rc_t rc; const char *name; } rcs[] = {
        { KDB_OK, "ok" }, { KDB_MORE, "more" }, { KDB_E_MAGIC, "bad magic" }, { KDB_E_TYPE, "unknown type" },
        { KDB_E_FLAGS, "bad flags" }, { KDB_E_LENGTH, "bad length" }, { KDB_E_TLV_TRUNC, "truncated TLV" },
        { KDB_E_TLV_DUP, "duplicate tag" }, { KDB_E_TLV_UNKNOWN, "unknown tag" }, { KDB_E_TLV_MISSING, "missing tag" },
        { KDB_E_TLV_LEN, "bad value length" }, { KDB_E_TLV_STR, "bad string" }, { KDB_E_TLV_NAME, "bad name" },
        { KDB_E_RANGE, "value out of range" }, { KDB_E_STATE, "message not allowed in this state" },
        { KDB_E_VERSION, "protocol version mismatch" },
        { KDB_E_COUNT, "RR count mismatch" }, { KDB_E_SEQ, "batch mismatch" },
        { KDB_E_LIMIT_BYTES, "zone byte limit exceeded" }, { KDB_E_LIMIT_RECORDS, "zone record limit exceeded" },
        { KDB_E_LIMIT_PROFILES, "profile limit exceeded" },
    };
    for (size_t i = 0; i < sizeof(rcs) / sizeof(rcs[0]); i++) CHECK_STR(kdb_rc_name(rcs[i].rc), rcs[i].name);
    CHECK_STR(kdb_rc_name((kdb_rc_t)9999), "?");
    CHECK_STR(kdb_type_name(KDB_T_HELLO), "HELLO");
    CHECK_STR(kdb_type_name(KDB_T_ZONE_FAILED), "ZONE_FAILED");
    CHECK_STR(kdb_type_name(0x7fff), "?");
}

/* ---------------------------------------------------------------- 0.7 M2: the pages of a pass handed to the reconcile thread */
/* The stream thread of the Backend: the pages of a pass are only checked for legality (kdb_sm_legal_frame()) and copied; the reconcile thread decodes them and applies the rules of the pass (kdb_man_t).  This is that pair on a
 * buffer of frames: kdb_sm_accept() for the frames the stream thread decodes, kdb_sm_legal_frame() + kdb_man_page() for the pages, kdb_man_end() for the sum.  *zones: what the pages add to BATCH_END's count (the stream
 * thread adds it to sm.n_zones before it accepts BATCH_END, as the Backend does at its barrier).  The first error of either side. */
static kdb_rc_t split_run(sess_t *s, const uint8_t *buf, size_t len, uint64_t *zones, char *why, size_t wl) {
    kdb_framer_t *f = &s->f;
    kdb_man_t man;
    memset(&man, 0, sizeof(man));
    kdb_rc_t rc = kdb_framer_feed(f, buf, len);
    *zones = 0;
    why[0] = '\0';
    while (rc == KDB_OK) {
        kdb_frame_t fr;
        rc = kdb_framer_next(f, &fr);
        if (rc == KDB_MORE) return KDB_OK;
        if (rc != KDB_OK) break;
        if (fr.type == KDB_T_MANIFEST) {
            rc = kdb_sm_legal_frame(&s->sm, fr.type);
            if (rc != KDB_OK) { snprintf(why, wl, "%s", s->sm.reason); return rc; }
            kdb_msg_t m;
            rc = kdb_man_page(&man, &fr, &m, why, wl);                  /* (the other thread) */
            if (rc != KDB_OK) return rc;
            *zones += m.u.manifest.n_entries;
            continue;
        }
        if (fr.type == KDB_T_BATCH_END || fr.type == KDB_T_BATCH_BEGIN) { s->sm.n_zones += *zones; *zones = 0; }
        rc = kdb_sm_accept(&s->sm, &fr, &s->m);
        if (rc != KDB_OK) { snprintf(why, wl, "%s", s->sm.reason); return rc; }
        if (fr.type == KDB_T_MANIFEST_BEGIN) kdb_man_begin(&man, s->m.u.manifest_begin.batch_id, s->m.u.manifest_begin.view, s->sm.lim.view_count);
        if (fr.type == KDB_T_MANIFEST_END) {
            rc = kdb_man_end(&man, &s->m.u.manifest_end, why, wl);
            if (rc != KDB_OK) return rc;
        }
    }
    snprintf(why, wl, "%s", f->reason);
    return rc;
}

static void test_split_pages(void) {
    printf("[0.7 M2: the pages of a pass checked off the stream thread: kdb_sm_legal_frame(), kdb_man_t]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    char why[KDB_REASON_LEN];
    kdb_msg_t m;
    kdb_frame_t fr;
    sess_t *s = malloc(sizeof(*s));
    uint64_t zones;

    /* kdb_sm_legal_frame() is the first half of kdb_sm_accept(): the same answer for the same frame in the same state, and the same state afterwards */
    {
        sess_init(s, &LIM);
        sess_to(s, KDB_S_IN_BATCH);
        CHECK_RC("a page outside a pass is illegal", kdb_sm_legal_frame(&s->sm, KDB_T_MANIFEST), KDB_E_STATE);
        CHECK(s->sm.state == KDB_S_ERROR);
        CHECK_RC("... and stays so (sticky)", kdb_sm_legal_frame(&s->sm, KDB_T_BATCH_END), KDB_E_STATE);
        CHECK(strstr(s->sm.reason, "MANIFEST not allowed in state") != NULL);
        sess_init(s, &LIM);
        sess_to(s, KDB_S_IN_BATCH);
        CHECK_RC("MANIFEST_BEGIN is legal in a batch", kdb_sm_legal_frame(&s->sm, KDB_T_MANIFEST_BEGIN), KDB_OK);
        CHECK(s->sm.state == KDB_S_IN_BATCH && !s->sm.man_open);                    /* (nothing is advanced: that is accept's) */
        kdb_enc_reset(&e); ms_begin(&e, 7, 1, 10, 55, 1, 0, NULL);
        kdb_framer_t f;
        uint8_t *body = malloc(KDB_MAX_BODY);
        kdb_framer_init(&f, KDB_FROM_LOADER, body, KDB_MAX_BODY);
        CHECK(kdb_framer_feed(&f, e.buf, e.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
        CHECK_RC("MANIFEST_BEGIN accepted", kdb_sm_accept(&s->sm, &fr, &m), KDB_OK);
        CHECK(s->sm.man_open);
        CHECK_RC("a page is legal inside a pass", kdb_sm_legal_frame(&s->sm, KDB_T_MANIFEST), KDB_OK);
        CHECK_RC("BATCH_END is not legal inside a pass", kdb_sm_legal_frame(&s->sm, KDB_T_BATCH_END), KDB_E_STATE);
        free(body);
        sess_init(s, &LIM);
        CHECK_RC("nothing is legal before HELLO but HELLO", kdb_sm_legal_frame(&s->sm, KDB_T_MANIFEST), KDB_E_STATE);
    }

    /* a pass whose pages are checked off the stream thread: the same verdicts as in one machine, the same counts for BATCH_END */
    kdb_enc_reset(&e);
    ms_begin(&e, 7, 1, 10, 55, 1, 0, "sqlite3:1:2");
    ms_page(&e, 7, 1, 0, 3, 1);
    ms_page(&e, 7, 1, 1, 2, 4);
    ms_end(&e, 7, 1, 5, 1, 55, 1, 1, "sqlite3:1:2");
    ms_changes(&e, 7, 1, 60, 1);
    m_batch_end(&e, 7, 5 + 2, 0, 2);
    sess_init(s, &LIM);
    sess_to(s, KDB_S_IN_BATCH);
    kdb_sm_defer_manifest(&s->sm);
    CHECK_RC("a pass, a drain, BATCH_END: the pages are not in the machine's count", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), KDB_OK);
    CHECK(s->sm.state == KDB_S_READY && s->sm.n_zones == 7 && s->sm.man_entries == 0 && s->sm.man_page == 0 && !s->sm.man_open);
    {
        /* the same without the split: the machine counted the pages itself (man_entries, man_page) */
        sess_init(s, &LIM);
        sess_to(s, KDB_S_IN_BATCH);
        CHECK_RC("one machine", sess_feed(s, e.buf, e.len, 0), KDB_OK);
        CHECK(s->sm.state == KDB_S_READY && s->sm.n_zones == 7 && s->sm.man_entries == 5 && s->sm.man_page == 2);
    }
    /* the wrong count of manifest entries at BATCH_END is found once the pages are in the count */
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 0, 2, 1); ms_end(&e, 7, 1, 2, 0, 0, 0, 1, NULL); m_batch_end(&e, 7, 1, 0, 0);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH); kdb_sm_defer_manifest(&s->sm);
    CHECK_RC("BATCH_END with the wrong count of manifest entries (split)", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), KDB_E_COUNT);

    /* every rule of the pass is still checked: by kdb_man_t, with the same reasons */
    struct sp_case { const char *what; kdb_rc_t rc; const char *reason; } cases[8];
    int nc = 0;
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 1, 1, 1);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH); kdb_sm_defer_manifest(&s->sm);
    cases[nc++] = (struct sp_case){ "a page that skips one", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), "MANIFEST: page 1, want 0" };
    CHECK(strcmp(why, cases[0].reason) == 0);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 0, 1, 1); ms_page(&e, 7, 1, 0, 1, 2);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH); kdb_sm_defer_manifest(&s->sm);
    cases[nc++] = (struct sp_case){ "a page twice", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), "MANIFEST: page 0, want 1" };
    CHECK(strcmp(why, cases[1].reason) == 0);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 2, 0, 1, 1);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH); kdb_sm_defer_manifest(&s->sm);
    cases[nc++] = (struct sp_case){ "a page of another view", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), "MANIFEST: batch or view differs from MANIFEST_BEGIN" };
    CHECK(strcmp(why, cases[2].reason) == 0);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 8, 1, 0, 1, 1);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH); kdb_sm_defer_manifest(&s->sm);
    cases[nc++] = (struct sp_case){ "a page of another batch", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), "MANIFEST: batch or view differs from MANIFEST_BEGIN" };
    CHECK(strcmp(why, cases[3].reason) == 0);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 0, 2, 1); ms_end(&e, 7, 1, 3, 0, 0, 0, 1, NULL);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH); kdb_sm_defer_manifest(&s->sm);
    cases[nc++] = (struct sp_case){ "MANIFEST_END with another count", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), "MANIFEST_END: n_entries differs from the entries of the pages" };
    CHECK(strcmp(why, cases[4].reason) == 0);
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL); ms_page(&e, 7, 1, 0, 2, 1); ms_end(&e, 7, 2, 2, 0, 0, 0, 1, NULL);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH); kdb_sm_defer_manifest(&s->sm);
    cases[nc++] = (struct sp_case){ "MANIFEST_END of another view (the stream thread's check: the batch and the view are decoded there)", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), "MANIFEST_END: batch or view differs from MANIFEST_BEGIN" };
    CHECK(strcmp(why, cases[5].reason) == 0);
    const kdb_rc_t want[6] = { KDB_E_SEQ, KDB_E_SEQ, KDB_E_SEQ, KDB_E_SEQ, KDB_E_COUNT, KDB_E_SEQ };
    for (int i = 0; i < nc; i++) CHECK_RC(cases[i].what, cases[i].rc, want[i]);
    /* a page that does not decode (a damaged entry) is a protocol error of the thread */
    kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL);
    kdb_enc_begin(&e, KDB_T_MANIFEST); kdb_enc_u64(&e, 1, 7); kdb_enc_u16(&e, 2, 1); kdb_enc_u32(&e, 3, 0);
    kdb_enc_nest_begin(&e, 4); kdb_enc_i64(&e, 1, 5); kdb_enc_nest_end(&e);                  /* (an entry without its name) */
    kdb_enc_end(&e);
    sess_init(s, &LIM); sess_to(s, KDB_S_IN_BATCH); kdb_sm_defer_manifest(&s->sm);
    CHECK_RC("a page whose entry has no name", split_run(s, e.buf, e.len, &zones, why, sizeof(why)), KDB_E_TLV_MISSING);
    /* kdb_man_page() takes pages only */
    {
        kdb_man_t man;
        kdb_man_begin(&man, 7, 1, KDB_VIEWS_ANY);
        kdb_enc_reset(&e); ms_begin(&e, 7, 1, 0, 0, 0, 0, NULL);
        kdb_framer_t f;
        uint8_t *body = malloc(KDB_MAX_BODY);
        kdb_framer_init(&f, KDB_FROM_LOADER, body, KDB_MAX_BODY);
        CHECK(kdb_framer_feed(&f, e.buf, e.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
        CHECK_RC("not a page", kdb_man_page(&man, &fr, &m, why, sizeof(why)), KDB_E_STATE);
        /* a view the configuration does not have is refused by the decode, with the view count of the stream */
        kdb_man_begin(&man, 7, 3, 2);
        kdb_enc_reset(&e); ms_page(&e, 7, 3, 0, 1, 1);
        kdb_framer_init(&f, KDB_FROM_LOADER, body, KDB_MAX_BODY);
        CHECK(kdb_framer_feed(&f, e.buf, e.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
        CHECK(kdb_man_page(&man, &fr, &m, why, sizeof(why)) != KDB_OK);
        free(body);
    }
    free(s);
}
/* ---------------------------------------------------------------- 0.7 M3: zone images (HELLO KDB_FEAT_IMAGE, ZONE_BEGIN flag KDB_ZF_IMAGE, ZONE_IMAGE) */
static void im_hello(kdb_enc_t *e, uint32_t features, bool with_version, uint32_t version) {
    kdb_enc_begin(e, KDB_T_HELLO);
    kdb_enc_u16(e, 1, KDB_VERSION); kdb_enc_str(e, 2, "karidns-dbloader 0.7"); kdb_enc_str(e, 3, "sqlite3"); kdb_enc_u32(e, 4, 1234);
    if (features) kdb_enc_u32(e, 5, features);
    if (with_version) kdb_enc_u32(e, 6, version);
    kdb_enc_end(e);
}
/* ZONE_BEGIN of an image zone; request_id != 0: the fetch stream */
static void im_begin(kdb_enc_t *e, uint32_t flags, uint64_t rr, bool with_size, uint64_t size, uint8_t kind, uint64_t req) {
    uint8_t dig[KDB_DIGEST_LEN];
    memset(dig, 0x42, sizeof(dig));
    kdb_enc_begin(e, KDB_T_ZONE_BEGIN);
    kdb_enc_u16(e, 1, 1); kdb_enc_name(e, 2, ZN); kdb_enc_i64(e, 3, 5); kdb_enc_u8(e, 4, kind); kdb_enc_u32(e, 5, 7); kdb_enc_u32(e, 6, flags);
    kdb_enc_u64(e, 7, rr); kdb_enc_bytes(e, 8, dig, sizeof(dig));
    if (req) kdb_enc_u64(e, 11, req);
    if (with_size) kdb_enc_u64(e, 23, size);
    kdb_enc_end(e);
}
/* a session on the first stream with this HELLO, in a batch */
static sess_t *im_session(uint32_t features, bool with_version, uint32_t version, const kdb_limits_t *lim) {
    sess_t *s = malloc(sizeof(*s));
    sess_init(s, lim);
    kdb_enc_t e;
    kdb_enc_init(&e);
    im_hello(&e, features, with_version, version);
    m_batch_begin(&e, 7);
    CHECK_RC("image session prefix", sess_feed(s, e.buf, e.len, 0), KDB_OK);
    kdb_enc_free(&e);
    return s;
}

/* feed e into s and return the result (a copy of the reason in why) */
static kdb_rc_t im_send(sess_t *s, const kdb_enc_t *e, char *why) {
    CHECK(!e->err);
    kdb_rc_t rc = sess_feed(s, e->buf, e->len, 0);
    if (why) snprintf(why, KDB_REASON_LEN, "%s", s->reason);
    return rc;
}

#define IM_MIN ((uint32_t)(sizeof(zone_image_t) + 8))

static const kdb_limits_t BIGLIM = { 1000, 1ull << 30, NVIEWS };

static void test_zone_image_frames(void) {
    printf("[zone images: HELLO, ZONE_BEGIN flag and size, ZONE_IMAGE chunks]\n");
    kdb_enc_t e;
    kdb_enc_init(&e);
    kdb_msg_t m;
    char why[KDB_REASON_LEN];
    CHECK_STR(kdb_type_name(KDB_T_ZONE_IMAGE), "ZONE_IMAGE");
    CHECK(KDB_T_ZONE_IMAGE == 20 && KDB_FEAT_IMAGE == 8 && KDB_ZF_IMAGE == 16);

    /* HELLO: the version is there exactly when the feature is; a wrong version is a version error, and a loader without the feature is not taken (there is no other way to send a zone) */
    {
        sess_t *s = malloc(sizeof(*s));
        sess_init(s, NULL);
        im_hello(&e, KDB_FEAT_STORE | KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION);
        CHECK_RC("HELLO with the image feature", im_send(s, &e, why), KDB_OK);
        CHECK(s->m.u.hello.image_version == ZONE_IMAGE_VERSION && (s->m.u.hello.features & KDB_FEAT_IMAGE));
        free(s);
        s = malloc(sizeof(*s));
        sess_init(s, NULL);
        kdb_enc_reset(&e); im_hello(&e, KDB_FEAT_STORE, false, 0);
        CHECK_RC("HELLO without it: a loader that sends no images is not taken", im_send(s, &e, why), KDB_E_VERSION);
        CHECK(strstr(why, "zone images") != NULL && s->sm.state == KDB_S_ERROR);
        free(s);
        kdb_enc_reset(&e); im_hello(&e, KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION + 1);
        CHECK_RC("HELLO with another image version", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_VERSION);
        kdb_enc_reset(&e); im_hello(&e, KDB_FEAT_IMAGE, true, 0);
        CHECK_RC("HELLO with image version 0", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_VERSION);
        kdb_enc_reset(&e); im_hello(&e, KDB_FEAT_IMAGE, false, 0);
        CHECK_RC("HELLO: the feature without a version", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_MISSING);
        kdb_enc_reset(&e); im_hello(&e, KDB_FEAT_STORE, true, ZONE_IMAGE_VERSION);
        CHECK_RC("HELLO: a version without the feature", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_MISSING);
        kdb_enc_reset(&e); kdb_enc_begin(&e, KDB_T_HELLO);
        kdb_enc_u16(&e, 1, 1); kdb_enc_str(&e, 2, "x"); kdb_enc_str(&e, 3, "y"); kdb_enc_u32(&e, 4, 1); kdb_enc_u32(&e, 5, 0); kdb_enc_u32(&e, 6, 1); kdb_enc_u8(&e, 7, 0);
        kdb_enc_end(&e);
        CHECK_RC("HELLO: tag 7 is unknown", send_enc(KDB_S_AWAIT_HELLO, &e), KDB_E_TLV_UNKNOWN);
    }

    /* ZONE_BEGIN decoding: the flag and tag 23 go together, a primary with data only */
    {
        kdb_frame_t fr;
        kdb_framer_t f;
        const struct { const char *what; uint32_t flags; bool size; uint64_t sz; uint8_t kind; kdb_rc_t want; } c[] = {
            { "image flag and size", KDB_ZF_IMAGE, true, 4096, KDB_ZK_PRIMARY, KDB_OK },
            { "image flag with extended / presigned / tinydns", KDB_ZF_IMAGE | KDB_ZF_EXTENDED | KDB_ZF_PRESIGNED | KDB_ZF_TINYDNS, true, 4096, KDB_ZK_PRIMARY, KDB_OK },
            { "image flag, no size", KDB_ZF_IMAGE, false, 0, KDB_ZK_PRIMARY, KDB_E_TLV_MISSING },
            { "size without the flag", 0, true, 4096, KDB_ZK_PRIMARY, KDB_E_RANGE },
            { "image of no octets", KDB_ZF_IMAGE, true, 0, KDB_ZK_PRIMARY, KDB_E_RANGE },
            { "image flag on a summary", KDB_ZF_IMAGE | KDB_ZF_SUMMARY, true, 4096, KDB_ZK_PRIMARY, KDB_E_RANGE },
            { "image flag on a secondary", KDB_ZF_IMAGE, true, 4096, KDB_ZK_SECONDARY, KDB_E_RANGE },
            { "image flag on a catalog consumer", KDB_ZF_IMAGE, true, 4096, KDB_ZK_CATALOG, KDB_E_RANGE },
            { "the signer-wait mark (0.7, bit 5) without a request id: not a body of the fetch stream", KDB_ZF_IMAGE | KDB_ZF_SIGNER_WAIT, true, 4096, KDB_ZK_PRIMARY, KDB_E_RANGE },
            { "flag bit 6 is reserved", 64, false, 0, KDB_ZK_PRIMARY, KDB_E_RANGE },
        };
        for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
            kdb_enc_reset(&e);
            im_begin(&e, c[i].flags, 4, c[i].size, c[i].sz, c[i].kind, 0);
            kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
            CHECK(kdb_framer_feed(&f, e.buf, e.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
            kdb_rc_t rc = kdb_decode(&fr, NVIEWS, &m, why, sizeof(why));
            CHECK_RC(c[i].what, rc, c[i].want);
            if (rc == KDB_OK) CHECK(m.u.zone_begin.image_size == ((c[i].flags & KDB_ZF_IMAGE) ? c[i].sz : 0) && m.u.zone_begin.flags == c[i].flags);
        }
    }
    /* 0.7: the signer-wait mark only on a body of the fetch stream (a primary with an image and a request id, no summary) */
    {
        kdb_frame_t fr;
        kdb_framer_t f;
        const struct { const char *what; uint32_t flags; bool size; uint8_t kind; uint64_t req; kdb_rc_t want; } c[] = {
            { "signer-wait mark on a fetched body", KDB_ZF_IMAGE | KDB_ZF_SIGNER_WAIT, true, KDB_ZK_PRIMARY, 9, KDB_OK },
            { "signer-wait mark without a request id", KDB_ZF_IMAGE | KDB_ZF_SIGNER_WAIT, true, KDB_ZK_PRIMARY, 0, KDB_E_RANGE },
            { "signer-wait mark on a summary", KDB_ZF_SUMMARY | KDB_ZF_SIGNER_WAIT, false, KDB_ZK_PRIMARY, 9, KDB_E_RANGE },
            { "signer-wait mark without an image", KDB_ZF_SIGNER_WAIT, false, KDB_ZK_PRIMARY, 9, KDB_E_RANGE },
            { "signer-wait mark on a secondary", KDB_ZF_SIGNER_WAIT, false, KDB_ZK_SECONDARY, 9, KDB_E_RANGE },
        };
        for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
            kdb_enc_reset(&e);
            im_begin(&e, c[i].flags, c[i].kind == KDB_ZK_PRIMARY ? 4 : 0, c[i].size, 4096, c[i].kind, c[i].req);
            kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
            CHECK(kdb_framer_feed(&f, e.buf, e.len) == KDB_OK && kdb_framer_next(&f, &fr) == KDB_OK);
            why[0] = '\0';
            kdb_rc_t rc = kdb_decode(&fr, NVIEWS, &m, why, sizeof(why));
            CHECK_RC(c[i].what, rc, c[i].want);
            if (rc == KDB_OK) CHECK((m.u.zone_begin.flags & KDB_ZF_SIGNER_WAIT) && m.u.zone_begin.request_id == 9);
            else CHECK(strstr(why, "signer-wait") != NULL);
        }
    }

    /* the state machine: accepted, with the chunks in any split that adds up */
    {
        const uint32_t sizes[] = { IM_MIN, 4096, 3 * 65536, 2 * KDB_MAX_BODY + 64, KDB_MAX_BODY, KDB_MAX_BODY + 8 };
        for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
            const uint32_t size = sizes[k];
            uint8_t *img = im_bytes(size, 9);
            sess_t *s = im_session(KDB_FEAT_STORE | KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION, &BIGLIM);
            kdb_enc_t *big = &e;
            kdb_enc_reset(big);
            im_begin(big, KDB_ZF_IMAGE, 9, true, size, KDB_ZK_PRIMARY, 0);
            size_t off = 0;
            const size_t piece = (k % 2) ? KDB_MAX_BODY : (size > 4000 ? 4000 : size);
            while (off < size) {
                size_t n = size - off < piece ? size - off : piece;
                if (off == 0 && n < sizeof(zone_image_t)) n = sizeof(zone_image_t);
                im_chunk(big, img + off, n);
                off += n;
            }
            m_zone_end(big, 9);
            m_batch_end(big, 7, 1, 0, 0);
            CHECK_RC("image zone", im_send(s, big, why), KDB_OK);
            CHECK(s->sm.state == KDB_S_READY && s->sm.n_zones == 1 && s->sm.zone_image && s->sm.zone_image_have == size);
            free(s);
            free(img);
        }
        /* a one-chunk image of the header only is the smallest there is */
        uint8_t *img = im_bytes(IM_MIN, 1);
        sess_t *s = im_session(KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION, NULL);
        kdb_enc_reset(&e);
        im_begin(&e, KDB_ZF_IMAGE, 1, true, IM_MIN, KDB_ZK_PRIMARY, 0);     /* (rr_count 1: an image has one SOA at least, an AXFR two) */
        im_chunk(&e, img, IM_MIN);
        m_zone_end(&e, 1);
        CHECK_RC("one SOA", im_send(s, &e, why), KDB_OK);
        free(s);
        free(img);
    }

    /* what ZONE_BEGIN must hold */
    {
        const struct { const char *what; uint32_t feat; bool ver; uint64_t rr; uint64_t size; kdb_rc_t want; } c[] = {
            { "rr_count 0", KDB_FEAT_IMAGE, true, 0, 4096, KDB_E_COUNT },
            { "rr_count above max-zone-records", KDB_FEAT_IMAGE, true, 1001, 4096, KDB_E_LIMIT_RECORDS },
            { "image smaller than a header", KDB_FEAT_IMAGE, true, 4, IM_MIN - 8, KDB_E_RANGE },
            { "image size not a multiple of 8", KDB_FEAT_IMAGE, true, 4, 4100, KDB_E_RANGE },
            { "image size above 4 GiB", KDB_FEAT_IMAGE, true, 4, 0x100000000ull, KDB_E_RANGE },
            { "image size above max-zone-bytes", KDB_FEAT_IMAGE, true, 4, 100008, KDB_E_LIMIT_BYTES },
            { "image size at max-zone-bytes", KDB_FEAT_IMAGE, true, 4, 100000, KDB_OK },
        };
        for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
            sess_t *s = im_session(c[i].feat, c[i].ver, ZONE_IMAGE_VERSION, NULL);
            kdb_enc_reset(&e);
            im_begin(&e, KDB_ZF_IMAGE, c[i].rr, true, c[i].size, KDB_ZK_PRIMARY, 0);
            CHECK_RC(c[i].what, im_send(s, &e, why), c[i].want);
            if (c[i].want != KDB_OK) CHECK(s->sm.state == KDB_S_ERROR && why[0] != '\0');
            free(s);
        }
    }

    /* the ZONE_IMAGE messages: the sum, the first message, the order */
    {
        const uint32_t size = 4096;
        uint8_t *img = im_bytes(size, 4);
        uint8_t *bad = im_bytes(size, 4);
        zone_image_t h;
        struct { const char *what; int variant; kdb_rc_t want; } c[] = {
            { "first message shorter than the header", 1, KDB_E_LENGTH },
            { "bad magic", 2, KDB_E_RANGE },
            { "another image version", 3, KDB_E_RANGE },
            { "total_size differs from image_size", 4, KDB_E_COUNT },
            { "n_rrs differs from rr_count", 5, KDB_E_COUNT },
            { "more octets than announced", 6, KDB_E_LIMIT_BYTES },
            { "ZONE_END before the image is complete", 7, KDB_E_COUNT },
            { "ZONE_END without a ZONE_IMAGE", 8, KDB_E_COUNT },
            { "ZONE_BEGIN in an image zone", 9, KDB_E_STATE },
            { "an empty ZONE_IMAGE", 10, KDB_E_LENGTH },
            { "ZONE_END with another count", 11, KDB_E_COUNT },
            { "a second message with another header is only octets", 12, KDB_OK },
        };
        for (size_t i = 0; i < sizeof(c) / sizeof(c[0]); i++) {
            sess_t *s = im_session(KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION, NULL);
            kdb_enc_reset(&e);
            im_begin(&e, KDB_ZF_IMAGE, 4, true, size, KDB_ZK_PRIMARY, 0);
            memcpy(bad, img, size);
            memcpy(&h, bad, sizeof(h));
            switch (c[i].variant) {
            case 1: im_chunk(&e, img, sizeof(zone_image_t) - 8); break;
            case 2: h.magic ^= 1; memcpy(bad, &h, sizeof(h)); im_chunk(&e, bad, size); m_zone_end(&e, 4); break;
            case 3: h.version++; memcpy(bad, &h, sizeof(h)); im_chunk(&e, bad, size); m_zone_end(&e, 4); break;
            case 4: h.total_size += 8; memcpy(bad, &h, sizeof(h)); im_chunk(&e, bad, size); m_zone_end(&e, 4); break;
            case 5: h.n_rrs++; memcpy(bad, &h, sizeof(h)); im_chunk(&e, bad, size); m_zone_end(&e, 4); break;
            case 6: im_chunk(&e, img, size); im_chunk(&e, img, 8); break;
            case 7: im_chunk(&e, img, size - 8); m_zone_end(&e, 4); break;
            case 8: m_zone_end(&e, 4); break;
            case 9: im_chunk(&e, img, 1024); m_zone_begin(&e, 1, ZN, 4); break;
            case 10: kdb_enc_raw_msg(&e, KDB_T_ZONE_IMAGE, "", 0); break;
            case 11: im_chunk(&e, img, size); m_zone_end(&e, 5); break;
            case 12: im_chunk(&e, img, 1024); memset(bad, 0xFF, 1024); im_chunk(&e, bad, size - 1024); m_zone_end(&e, 4); break;
            }
            CHECK_RC(c[i].what, im_send(s, &e, why), c[i].want);
            if (c[i].want != KDB_OK) CHECK(s->sm.state == KDB_S_ERROR && why[0] != '\0');
            free(s);
        }
        free(bad);
        /* ZONE_IMAGE where no image zone is open: in a batch, in a zone that has no data, after ZONE_END */
        sess_t *s = im_session(KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION, NULL);
        kdb_enc_reset(&e); im_chunk(&e, img, 64);
        CHECK_RC("ZONE_IMAGE outside a zone", im_send(s, &e, why), KDB_E_STATE);
        free(s);
        s = im_session(KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION, NULL);
        kdb_enc_reset(&e); m_zone_begin_kind(&e, 1, ZN, 0, KDB_ZK_SECONDARY); im_chunk(&e, img, 64);
        CHECK_RC("ZONE_IMAGE in a zone that did not announce an image", im_send(s, &e, why), KDB_E_STATE);
        free(s);
        s = im_session(KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION, NULL);
        kdb_enc_reset(&e); im_begin(&e, KDB_ZF_IMAGE, 4, true, size, KDB_ZK_PRIMARY, 0); im_chunk(&e, img, size); m_zone_end(&e, 4); im_chunk(&e, img, 64);
        CHECK_RC("ZONE_IMAGE after ZONE_END", im_send(s, &e, why), KDB_E_STATE);
        free(s);
        /* a primary zone with data that is not an image is refused: there is no other way to send it */
        s = im_session(KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION, NULL);
        kdb_enc_reset(&e); im_begin(&e, 0, 4, false, 0, KDB_ZK_PRIMARY, 0); m_zone_end(&e, 4);
        CHECK_RC("a primary zone without the image flag", im_send(s, &e, why), KDB_E_STATE);
        CHECK(strstr(why, "zone image") != NULL);
        free(s);
        /* the abort of a zone with an image, and the next zone is a clean start */
        s = im_session(KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION, NULL);
        kdb_enc_reset(&e); im_begin(&e, KDB_ZF_IMAGE, 4, true, size, KDB_ZK_PRIMARY, 0); im_chunk(&e, img, 1024); m_zone_abort(&e);
        m_zone_begin(&e, 1, ZN, 4); m_zone_image(&e, 4); m_zone_end(&e, 4);
        CHECK_RC("abort, then another zone", im_send(s, &e, why), KDB_OK);
        free(s);
        free(img);
    }

    /* a ZONE_IMAGE message above the limit of a frame is refused by the framer, and the Backend never sends one */
    {
        uint8_t hdr[KDB_HEADER_LEN] = { 'K', 'D', 'B', '1', 0, KDB_T_ZONE_IMAGE, 0, 0, 0, 0x10, 0, 1 };
        kdb_framer_t f;
        kdb_framer_init(&f, KDB_FROM_LOADER, g_rbuf, sizeof(g_rbuf));
        CHECK_RC("ZONE_IMAGE of 1 MiB + 1", kdb_framer_feed(&f, hdr, sizeof(hdr)) == KDB_OK ? kdb_framer_next(&f, &(kdb_frame_t){ 0 }) : KDB_E_STATE, KDB_E_LENGTH);
        hdr[9] = 0x0F; hdr[10] = 0xFF; hdr[11] = 0xFF;
        kdb_framer_init(&f, KDB_FROM_BACKEND, g_rbuf, sizeof(g_rbuf));
        CHECK_RC("ZONE_IMAGE from the Backend", kdb_framer_feed(&f, hdr, sizeof(hdr)) == KDB_OK ? kdb_framer_next(&f, &(kdb_frame_t){ 0 }) : KDB_E_STATE, KDB_E_TYPE);
        kdb_enc_reset(&e);
        uint8_t one[8] = { 0 };
        CHECK(kdb_enc_raw_msg(&e, KDB_T_ZONE_IMAGE, one, sizeof(one)) == 0);
        kdb_enc_reset(&e);
        CHECK(kdb_enc_raw_msg(&e, KDB_T_ZONE_IMAGE, one, KDB_MAX_BODY + 1) != 0 && e.err);          /* the encoder keeps to the limit of the type */
    }

    /* the fetch stream: no HELLO, the zone is an image there too */
    {
        uint8_t *img = im_bytes(4096, 4);
        sess_t *s = malloc(sizeof(*s));
        sess_init_fetch(s, NULL);
        kdb_enc_reset(&e);
        im_begin(&e, KDB_ZF_IMAGE, 4, true, 4096, KDB_ZK_PRIMARY, 17);
        im_chunk(&e, img, 4096); m_zone_end(&e, 4);
        CHECK_RC("image on the fetch stream", im_send(s, &e, why), KDB_OK);
        CHECK(s->sm.state == KDB_S_READY && s->sm.n_zones == 1);
        free(s);
        s = malloc(sizeof(*s));
        sess_init_fetch(s, NULL);
        kdb_enc_reset(&e);
        im_begin(&e, 0, 4, false, 0, KDB_ZK_PRIMARY, 17);
        CHECK_RC("a primary zone on the fetch stream without the image flag", im_send(s, &e, why), KDB_E_STATE);
        free(s);
        free(img);
    }
    kdb_enc_free(&e);
}


/* seeds of tests/fuzz/fuzz_db_stream.c for the zone image frames: a first stream that negotiates images and carries two (one in two messages), and a fetch stream with one */
static int gen_corpus_image(const char *dir) {
    kdb_enc_t e;
    kdb_enc_init(&e);
    int rc = 0;
    uint8_t *a = im_bytes(2048, 6), *b = im_bytes(4096, 2);
    im_hello(&e, KDB_FEAT_STORE | KDB_FEAT_IMAGE, true, ZONE_IMAGE_VERSION); m_batch_begin(&e, 7);
    im_begin(&e, KDB_ZF_IMAGE, 6, true, 2048, KDB_ZK_PRIMARY, 0); im_chunk(&e, a, 2048); m_zone_end(&e, 6);
    im_begin(&e, KDB_ZF_IMAGE | KDB_ZF_EXTENDED | KDB_ZF_TINYDNS, 2, true, 4096, KDB_ZK_PRIMARY, 0); im_chunk(&e, b, 1500); im_chunk(&e, b + 1500, 4096 - 1500); m_zone_end(&e, 2);
    m_zone_begin(&e, 1, ZN, 4); m_zone_image(&e, 4); m_zone_end(&e, 4);
    m_batch_end(&e, 7, 3, 0, 0);
    rc |= write_seed(dir, "seed_loader_images.bin", 0x80, &e);
    kdb_enc_reset(&e);
    im_begin(&e, KDB_ZF_IMAGE, 6, true, 2048, KDB_ZK_PRIMARY, 21); im_chunk(&e, a, 2048); m_zone_end(&e, 6);
    rc |= write_seed(dir, "seed_fetch_image.bin", 0x88, &e);
    kdb_enc_free(&e);
    free(a);
    free(b);
    return rc;
}

/* ---------------------------------------------------------------- kdb_config_same_views(): do two CONFIGs name the same views and databases */
typedef struct { const char *driver; unsigned n; struct { uint16_t idx; const char *name, *src, *conn; uint8_t shared; } v[3]; uint64_t gen; uint32_t pass; } sv_t;
static void sv_enc(kdb_enc_t *e, const sv_t *c) {
    kdb_enc_reset(e);
    kdb_enc_begin(e, KDB_T_CONFIG);
    kdb_enc_u64(e, 1, c->gen);
    kdb_enc_str(e, 2, c->driver);
    for (unsigned i = 0; i < c->n; i++) {
        kdb_enc_nest_begin(e, 4);
        kdb_enc_u16(e, 1, c->v[i].idx);
        kdb_enc_str(e, 2, c->v[i].name);
        if (c->v[i].src) kdb_enc_str(e, 3, c->v[i].src);
        if (c->v[i].conn) kdb_enc_str(e, 4, c->v[i].conn);
        kdb_enc_u8(e, 5, (uint8_t)i);
        kdb_enc_u32(e, 6, 2);
        kdb_enc_u32(e, 7, c->pass);                   /* (a limit: no view is another one because of it) */
        kdb_enc_u64(e, 8, KDB_DEFAULT_MAX_ZONE_RECORDS);
        kdb_enc_u64(e, 9, KDB_DEFAULT_MAX_ZONE_BYTES);
        if (c->v[i].shared) kdb_enc_u8(e, 10, 1);
        kdb_enc_nest_end(e);
    }
    kdb_enc_end(e);
}
static bool sv_same(const sv_t *a, const sv_t *b) {
    kdb_enc_t x, y;
    kdb_msg_t m;
    char why[KDB_REASON_LEN];
    kdb_enc_init(&x);
    kdb_enc_init(&y);
    sv_enc(&x, a);
    sv_enc(&y, b);
    CHECK_RC("a CONFIG to compare", dec_backend(&x, &m, why), KDB_OK);
    CHECK_RC("a CONFIG to compare", dec_backend(&y, &m, why), KDB_OK);
    const bool r = kdb_config_same_views(x.buf + KDB_HEADER_LEN, x.len - KDB_HEADER_LEN, y.buf + KDB_HEADER_LEN, y.len - KDB_HEADER_LEN);
    CHECK(r == kdb_config_same_views(y.buf + KDB_HEADER_LEN, y.len - KDB_HEADER_LEN, x.buf + KDB_HEADER_LEN, x.len - KDB_HEADER_LEN));
    kdb_enc_free(&x);
    kdb_enc_free(&y);
    return r;
}
static void test_config_same_views(void) {
    const sv_t base = { "sqlite3", 2, { { 0, "int", "/v/int.db", NULL, 0 }, { 2, "ext", "/v/ext.db", NULL, 0 } }, 5, 1000 };
    sv_t c = base;
    CHECK(sv_same(&base, &c));
    c.gen = 6; c.pass = 7;                          CHECK(sv_same(&base, &c));
    c = base; c.v[1].idx = 3;                       CHECK(!sv_same(&base, &c));       /* another number */
    c = base; c.v[1].name = "exx";                  CHECK(!sv_same(&base, &c));
    c = base; c.v[1].name = "ex";                   CHECK(!sv_same(&base, &c));
    c = base; c.v[1].src = "/v/ext2.db";            CHECK(!sv_same(&base, &c));       /* another database */
    c = base; c.n = 1;                              CHECK(!sv_same(&base, &c));
    c = base; c.v[1].src = NULL; c.v[1].shared = 1; CHECK(!sv_same(&base, &c));
    c = base; c.v[0].name = "ext"; c.v[0].src = "/v/ext.db"; c.v[1].name = "int"; c.v[1].src = "/v/int.db";
    CHECK(!sv_same(&base, &c));                                                       /* the two change places */
    const sv_t pg = { "postgresql", 1, { { 0, "int", NULL, "/v/int.conn", 0 } }, 5, 1000 };
    c = pg;                                         CHECK(sv_same(&pg, &c));
    c.v[0].conn = "/v/ext.conn";                    CHECK(!sv_same(&pg, &c));
    c = pg; c.driver = "sqlite3";                   CHECK(!sv_same(&pg, &c));
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--gen-corpus") == 0) return gen_corpus(argv[2]) ? 1 : 0;
    test_roundtrip_loader();
    test_roundtrip_backend();
    test_framer_rejects();
    test_tlv_rejects();
    test_backend_direction_rejects();
    test_path_charset();
    test_state_matrix();
    test_counts_and_limits();
    test_chunking();
    test_encoder();
    test_batch_request_id();
    test_auto_status();
    test_checkproto();
    test_fetch_req_and_inventory();
    test_fetch_stream_machine();
    test_hot_list();
    test_store_proto();
    test_config_same_views();
    test_lookup_proto();
    test_split_pages();
    test_names();
    test_zone_image_frames();
    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
