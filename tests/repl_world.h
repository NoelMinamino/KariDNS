#ifndef REPL_WORLD_H
#define REPL_WORLD_H

/*
 * repl_world.h - upstreams whose feeds have zones: their streams, buckets and roots, for test_repl_sub.c and fuzz/fuzz_ctrl_kca_backend.c.  Before it: CHECK(), t_rand(), and the headers of KRS1,
 * KRM1, the parser and the settings.
 */
typedef struct { uint8_t *p; size_t n, cap; } buf_t;
static int buf_sink(void *ud, const uint8_t *p, size_t n) {
    buf_t *const b = ud;
    if (n == 0) return 0;
    if (b->n + n > b->cap) CHECK((b->p = realloc(b->p, b->cap = (b->n + n) * 2)));
    memcpy(b->p + b->n, p, n);
    b->n += n;
    return 0;
}
#define ZONES 1000
typedef struct {
    char name[300];
    bool in, there;                              /* in the feed; with data */
    uint32_t serial;
    uint8_t id[48];
    buf_t s;                                     /* its stream */
} uz_t;
typedef struct { uz_t z[ZONES]; int n; uint8_t root[KRM_ROOT_MAX]; size_t root_len; uint8_t id[48]; buf_t bucket[KRM_BUCKETS]; krm_root_t r; } up_t;
static up_t U[2];

static uz_t *uz(up_t *u, const char *name) {
    for (int i = 0; i < u->n; i++) if (strcmp(u->z[i].name, name) == 0) return &u->z[i];
    CHECK(u->n < ZONES);
    snprintf(u->z[u->n].name, sizeof(u->z[0].name), "%s", name);
    return &u->z[u->n++];
}
static const char *g_extra = "";                 /* other lines of the next zones */
static const char *g_soa = "3600 600 86400";   /* REFRESH, RETRY and EXPIRE of them */
/* the zone of this name and serial, with so many TXT records */
static zone_image_t *image_of(const char *name, uint32_t serial, unsigned records) {
    const size_t cap = 700 + strlen(g_extra) + records * 80;
    char *const text = malloc(cap);
    size_t n = (size_t)snprintf(text, cap, "$ORIGIN %s\n$TTL 300\n@ SOA ns1 h %u %s 60\n@ NS ns1\nns1 A 192.0.2.%u\n", name, serial, g_soa, serial % 250 + 1);
    n += (size_t)snprintf(text + n, cap - n, "%s", g_extra);
    for (unsigned i = 0; i < records; i++) n += (size_t)snprintf(text + n, cap - n, "n%u TXT \"%016llx%016llx\"\n", i, (unsigned long long)t_rand(), (unsigned long long)t_rand());
    zone_arena_t a;
    zone_arena_init(&a);
    parse_error_t err = { 0 };
    parse_context_t ctx = { .base_dir = ".", .default_origin = name, .is_standalone_mode = true, .err_out = &err };
    CHECK(parse_zone_fast(text, n, &a, &ctx) >= 0 && build_zone_index(&a, true) == 0);
    zone_image_t *const img = zone_image_freeze(&a, name);
    CHECK(img);
    zone_arena_destroy(&a);
    free(text);
    return img;
}
/* The last streams that has() has made, by their ids: a difference starts from one of them */
static struct { uint8_t id[48]; buf_t s; } OLD_S[64];
static const buf_t *stream_of(const uint8_t *id) {
    for (size_t i = 0; i < sizeof(OLD_S) / sizeof(OLD_S[0]); i++) if (OLD_S[i].s.n && memcmp(OLD_S[i].id, id, 48) == 0) return &OLD_S[i].s;
    return NULL;
}
static void stream_keep(const uz_t *z) {
    static size_t at;
    if (stream_of(z->id)) return;
    memcpy(OLD_S[at].id, z->id, 48);
    OLD_S[at].s.n = 0;
    (void)buf_sink(&OLD_S[at++].s, z->s.p, z->s.n);
    at %= sizeof(OLD_S) / sizeof(OLD_S[0]);
}
static uz_t *has(up_t *u, const char *name, uint32_t serial, unsigned records, const char *settings) {
    uz_t *const z = uz(u, name);
    zone_image_t *const img = image_of(name, serial, records);
    if (!settings) settings = "allow-transfer { none; };\n";
    static char canon[KARIDNS_SETTINGS_MAX + 1];
    char bad[200];
    const krs_image_opts_t o = { .apex = name, .settings = canon, .settings_len = zone_settings_canonical(settings, strlen(settings), NULL, 0, canon, sizeof(canon), bad, sizeof(bad)) };
    CHECK(o.settings_len != (size_t)-1);
    krs_image_t *const im = krs_image_new(img, &o);
    krs_writer_t *const w = krs_writer_new(false, buf_sink, &z->s);
    CHECK(im && w);
    krs_src_t src = krs_image_src(im);
    uint64_t size;
    const char *why;
    z->s.n = 0;
    if (krs_copy(&src, w, z->id, &size, &why) != KRS_OK) printf("%s: %s\n", name, why), exit(1);
    krs_writer_free(w);
    krs_image_free(im);
    zone_image_free(img);
    z->in = z->there = true;
    z->serial = serial;
    stream_keep(z);
    return z;
}
/* The difference between two of them (KRD1), which says that it is one from `from` to `to`.  false: one of them is not there any more */
static inline bool krd_between(const uint8_t *a, const uint8_t *b, const uint8_t *from, const uint8_t *to, buf_t *out) {
    const buf_t *const sa = stream_of(a), *const sb = stream_of(b);
    const char *why = "";
    if (!sa || !sb) return false;
    krs_reader_t *const ra = krs_reader_new(false), *const rb = krs_reader_new(false);
    CHECK(ra && rb);
    krs_reader_feed(ra, sa->p, sa->n);
    krs_reader_feed(rb, sb->p, sb->n);
    krs_src_t old = krs_reader_src(ra), new = krs_reader_src(rb);
    out->n = 0;
    CHECK(krs_diff_make(&old, &new, from, to, buf_sink, out, NULL, &why) == KRS_OK);
    krs_reader_free(ra);
    krs_reader_free(rb);
    return true;
}
static inline void has_not(up_t *u, const char *name) { uz(u, name)->in = false; }
static size_t wire(const char *name, uint8_t *w) {
    const long n = write_uncompressed_name_ext(w, 0, 255, name, true);
    CHECK(n > 0);
    return (size_t)n;
}
static int entry_cmp(const void *pa, const void *pb) {
    const krm_entry_t *const a = pa, *const b = pb;
    const int c = memcmp(a->name, b->name, a->name_len < b->name_len ? a->name_len : b->name_len);
    return c ? c : (int)a->name_len - (int)b->name_len;
}
/* the manifest of what the feed has now */
static void manifest(up_t *u) {
    static krm_entry_t e[ZONES];
    static uint8_t w[ZONES][256];
    static uint8_t out[KRM_BUCKET_MAX];
    memset(&u->r, 0, sizeof(u->r));
    for (unsigned k = 0; k < KRM_BUCKETS; k++) {
        uint32_t n = 0;
        size_t len;
        const char *why;
        uint8_t id[48];
        for (int i = 0; i < u->n; i++) {
            if (!u->z[i].in) continue;
            const size_t l = wire(u->z[i].name, w[n]);
            if (krm_bucket_of(w[n], l) != (int)k) continue;
            e[n] = (krm_entry_t){ .name = w[n], .name_len = (uint16_t)l, .state = u->z[i].there ? KRM_PRESENT : KRM_UNAVAILABLE };
            if (u->z[i].there) {
                e[n].serial = u->z[i].serial;
                e[n].size = u->z[i].s.n;
                memcpy(e[n].id, u->z[i].id, 48);
            }
            n++;
        }
        u->bucket[k].n = 0;
        if (n == 0) continue;
        qsort(e, n, sizeof(*e), entry_cmp);
        CHECK(krm_bucket_encode(k, e, n, out, sizeof(out), &len, &why) && krm_bucket_id(out, len, id));
        (void)buf_sink(&u->bucket[k], out, len);
        krm_root_set(&u->r, k, id);
    }
    u->root_len = krm_root_encode(&u->r, u->root);
    CHECK(krm_manifest_id(u->root, u->root_len, u->id));
}

/* An entry of the ZONES of a REPL_CHANGES at p; its octets.  state 2: the zone has left the feed */
static inline size_t change_put(uint8_t *p, const uz_t *z, uint8_t state) {
    size_t n = wire(z->name, p);
    p[n++] = state;
    if (state != KRM_PRESENT) return n;
    for (int i = 3; i >= 0; i--) p[n++] = (uint8_t)(z->serial >> (8 * i));
    for (int i = 7; i >= 0; i--) p[n++] = (uint8_t)((uint64_t)z->s.n >> (8 * i));
    memcpy(p + n, z->id, 48);
    return n + 48;
}
#endif
