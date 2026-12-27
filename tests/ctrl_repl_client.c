/*
 * ctrl_repl_client.c - a peer that takes a feed from a server (tests/run_repl_publish_test.sh; docs/kdctl1-spec.md 13.5), with the client code of karidns-ctrl.  It believes nothing: every
 * object and every zone is hashed and compared with the id that it was asked for with.
 *
 *   ctrl_repl_client STATE-DIR SERVER FEED SECONDS head [ID [MS]]     the id of the manifest, or "none"; with ID: when it is another one, or after MS
 *   ctrl_repl_client STATE-DIR SERVER FEED SECONDS list               the manifest: a line for each zone, "NAME SERIAL SIZE ID" or "NAME unavailable", sorted
 *   ctrl_repl_client STATE-DIR SERVER FEED SECONDS fetch [NAME...]    all zones that are there, or these: the same lines, with what has come
 *   ctrl_repl_client STATE-DIR SERVER FEED SECONDS changes ID         "to ID", and a line for each change ("NAME gone" too), as they happened
 *   ctrl_repl_client STATE-DIR SERVER FEED SECONDS object TYPE ID     one object: its size
 *
 * Exit status: 0; 1 with a line "status N" (12.6) or what is wrong; 2, 9 as karidns-ctrl call.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#include "../src/ctrld/ctrl_client.h"
#include "ctl_bulk.h"
#include "ctl_rpc.h"
#include "dns_krm.h"
#include "dns_zone_krs.h"

enum { ROOT = 1, BUCKET = 2, BATCH = 3 };
#define OBJECT_MAX (1u << 30)

static client_t CL;
static const char *FEED;

static void fail(const char *what) {
    printf("%s\n", what);
    exit(1);
}
static void *room(size_t n) {
    void *const p = calloc(1, n + 1);
    if (!p) fail("no memory");
    return p;
}
static void hex(const uint8_t *p, char out[2 * CTL_HASH_LEN + 1]) { for (int i = 0; i < CTL_HASH_LEN; i++) snprintf(out + 2 * i, 3, "%02x", p[i]); }
static void unhex(const char *s, uint8_t id[CTL_HASH_LEN]) {
    if (strlen(s) != 2 * CTL_HASH_LEN) fail("an id has 96 digits");
    for (int i = 0; i < CTL_HASH_LEN; i++) if (sscanf(s + 2 * i, "%2hhx", &id[i]) != 1) fail("an id has 96 digits");
}
/* example.com. */
static const char *text(const uint8_t *w) {
    static char t[1100];
    size_t n = 0;
    if (!*w) return ".";
    for (; *w; w += 1 + *w) {
        for (int i = 1; i <= *w; i++) n += (size_t)snprintf(t + n, sizeof(t) - n, w[i] > 0x20 && w[i] < 0x7f && w[i] != '.' && w[i] != '\\' ? "%c" : "\\%03u", w[i]);
        t[n++] = '.';
    }
    t[n] = '\0';
    return t;
}
static size_t wire(const char *s, uint8_t w[256]) {
    size_t n = 0;
    while (*s && *s != '.') {
        const size_t l = strcspn(s, ".");
        if (l > 63 || n + l > 250) fail("no name");
        w[n++] = (uint8_t)l;
        memcpy(w + n, s, l);
        n += l;
        s += l + (s[l] == '.');
    }
    w[n++] = 0;
    return n;
}

/* --- requests and objects ------------------------------------------------------------------------------------------------------------------------------------ */

static void sha384(const uint8_t *p, size_t n, uint8_t out[CTL_HASH_LEN]) {
    const ctl_iov_t v = { p, n };
    if (ctl_hash(CL.c, &v, 1, out) != CTL_OK) fail("no hash");
}

/* the answer; every status but OK ends this program */
static size_t ask(uint16_t op, const uint8_t *tlv, size_t len, uint8_t **body) {
    static uint8_t b[CTL_RPC_REQ_MAX];
    size_t n = 0, bl = 0;
    if (ctl_tlv_put(b, sizeof(b), &n, CTL_T_FEED, FEED, strlen(FEED)) != CTL_OK || n + len > sizeof(b)) fail("a request that is too long");
    if (len) memcpy(b + n, tlv, len);
    const int st = cl_request(&CL, op, b, n + len, body, &bl, NULL);
    if (st < 0) {
        printf("lost\n");
        exit(CL_NO_ANSWER);
    }
    if (st != CTL_ST_OK) {
        printf("status %d\n", st);
        exit(1);
    }
    return bl;
}

typedef struct { uint8_t *p; size_t cap; const ctl_bulk_t *b; } mem_t;
static int mem_write(void *arg, uint64_t off, const uint8_t *p, size_t n) {
    mem_t *const m = arg;
    if (off + n > m->cap) m->p = realloc(m->p, m->cap = m->b->d.total_len);
    if (!m->p || off + n > m->cap) return CTL_ERR;
    memcpy(m->p + off, p, n);
    return CTL_OK;
}
static int mem_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    memcpy(p, ((mem_t *)arg)->p + off, n);
    return CTL_OK;
}

/* the content of an object.  BUSY, on either side, is no answer: the transfer before this one has not quite ended */
static uint8_t *object(uint16_t type, const uint8_t id[CTL_HASH_LEN], size_t *len) {
    ctl_bulk_t b;
    mem_t m = { NULL, 0, &b };
    const ctl_bulk_io_t io = { mem_read, mem_write, &m };
    ctl_bulk_desc_t d = { .object_type = type, .chunk_size = CTL_CHUNK_DEFAULT };
    memcpy(d.object_id, id, CTL_HASH_LEN);
    for (bool up = true;;) {
        const int rc = ctl_bulk_get(&b, CL.c, &CL.s.conn, cl_now().mono, &d, NULL, OBJECT_MAX, &io);
        if (rc != CTL_OK && rc != CTL_ERR_BUSY) fail("a transfer cannot be started");
        while (rc == CTL_OK && b.result == CTL_BULK_RUNNING && cl_now().mono < CL.end && (up = cl_pump(&CL, CL.end))) ctl_bulk_pump(&b, cl_now().mono);
        if (rc == CTL_OK && b.status != CTL_ST_BUSY) break;
        if (rc == CTL_OK) ctl_bulk_free(&b);
        if (!up || cl_now().mono >= CL.end || !cl_pump(&CL, cl_now().mono + 20 * CTL_MSEC)) fail("lost, or busy for the whole time");
    }
    if (b.result != CTL_BULK_COMPLETE) {
        printf("object %u: %s, status %u\n", type, b.result == CTL_BULK_RUNNING ? "lost" : "refused or cut", b.status);
        exit(1);
    }
    const size_t total = (size_t)b.d.total_len;
    ctl_bulk_free(&b);
    if (total < 8 || memcmp(m.p, "KRO1", 4) != 0 || ctl_get16(m.p + 4) != type || m.p[6] > 1 || m.p[7]) fail("not the header of an object");
    if (m.p[6] == 0) {
        memmove(m.p, m.p + 8, *len = total - 8);
        return m.p;
    }
    z_stream z = { .next_in = m.p + 8, .avail_in = (uInt)(total - 8) };
    size_t cap = 1 << 20;
    uint8_t *out = room(cap);
    int r = inflateInit(&z);
    while (r == Z_OK) {
        if (z.total_out == cap && !(out = realloc(out, cap *= 2))) fail("no memory");
        z.next_out = out + z.total_out;
        z.avail_out = (uInt)(cap - z.total_out);
        r = inflate(&z, Z_NO_FLUSH);
    }
    if (r != Z_STREAM_END || z.avail_in) fail("an object that cannot be unpacked");
    *len = z.total_out;
    inflateEnd(&z);
    free(m.p);
    return out;
}

/* --- the manifest ---------------------------------------------------------------------------------------------------------------------------------------------- */

typedef struct { krm_entry_t e; bool got, wanted; } zone_t;
static zone_t *Z;
static size_t NZ;

static bool head(const uint8_t *from, uint32_t ms, uint8_t id[CTL_HASH_LEN]) {
    uint8_t t[100], *b;
    size_t n = 0;
    ctl_tlv_t x;
    if (from) (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, from, CTL_HASH_LEN);
    if (ms) (void)ctl_tlv_put_u32(t, sizeof(t), &n, CTL_T_WAIT, ms);
    n = ask(CTL_OP_REPL_HEAD, t, n, &b);
    const bool there = ctl_tlv_find(b, n, CTL_T_MANIFEST, &x);
    if (there) memcpy(id, x.val, CTL_HASH_LEN);
    free(b);
    return there;
}

static int by_name(const void *pa, const void *pb) {
    const krm_entry_t *const a = &((const zone_t *)pa)->e, *const b = &((const zone_t *)pb)->e;
    const int c = memcmp(a->name, b->name, a->name_len < b->name_len ? a->name_len : b->name_len);
    return c ? c : (int)a->name_len - (int)b->name_len;
}

static void manifest(void) {
    static krm_root_t root;
    uint8_t id[CTL_HASH_LEN], is[CTL_HASH_LEN];
    const char *why;
    size_t len;
    if (!head(NULL, 10000, id)) fail("no whole set yet");      /* (memory of the objects is not given back: the entries point into it) */
    const uint8_t *const r = object(ROOT, id, &len);
    if (!krm_manifest_id(r, len, is) || memcmp(is, id, sizeof(is)) != 0 || !krm_root_decode(&root, r, len, &why)) fail("the root is not the one of the manifest");
    for (unsigned i = 0; i < KRM_BUCKETS; i++) {
        krm_bucket_t b;
        krm_entry_t e;
        if (!krm_root_has(&root, i)) continue;
        const uint8_t *const p = object(BUCKET, root.id[i], &len);
        if (!krm_bucket_id(p, len, is) || memcmp(is, root.id[i], sizeof(is)) != 0 || !krm_bucket_open(&b, i, p, len, &why)) fail("a bucket is not the one of the root");
        while (krm_bucket_next(&b, &e)) {
            if (NZ % 1024 == 0 && !(Z = realloc(Z, (NZ + 1024) * sizeof(*Z)))) fail("no memory");
            Z[NZ++] = (zone_t){ .e = e };
        }
    }
    if (NZ) qsort(Z, NZ, sizeof(*Z), by_name);
}

static void line(const krm_entry_t *e) {
    char h[2 * CTL_HASH_LEN + 1];
    hex(e->id, h);
    if (e->state == KRM_PRESENT) printf("%s %u %llu %s\n", text(e->name), e->serial, (unsigned long long)e->size, h);
    else printf("%s %s\n", text(e->name), e->state == KRM_UNAVAILABLE ? "unavailable" : "gone");
}

/* --- the zones ---------------------------------------------------------------------------------------------------------------------------------------------------- */

static uint32_t rd32(const uint8_t *p) { return ctl_get32(p); }

/* the streams of a batch; every one is read to its end, and has the id that it says */
static void batch(const uint8_t *p, size_t len) {
    size_t at = 0;
    while (at < len) {
        krm_entry_t key = { .name = p + at };
        uint8_t id[KRS_ID_LEN];
        uint64_t size = 0;
        krs_item_t it;
        size_t n = 0;
        while (at + n < len && p[at + n]) n += 1u + p[at + n];
        key.name_len = (uint16_t)++n;
        at += n;
        if (len - at < 4 || p[at] != 0) fail("a zone of an unknown kind");
        at += 4;
        krs_reader_t *const r = krs_reader_new(false);
        krs_rc_t rc = r ? KRS_MORE : KRS_E_INTERNAL;
        uint32_t k;
        while (len - at >= 4 && (k = rd32(p + at)) != 0) {
            at += 4;
            if (k > len - at) fail("a batch that is cut");
            if (rc == KRS_MORE) krs_reader_feed(r, p + at, k);
            while (rc == KRS_MORE && (rc = krs_reader_next(r, &it)) == KRS_OK) {
                if (it.kind == KRS_ZONE && (it.u.zone.apex_len != key.name_len || memcmp(it.u.zone.apex, key.name, key.name_len) != 0)) fail("a stream of another zone");
                rc = KRS_MORE;
            }
            at += k;
            size += k;
        }
        if (len - at < 4 + 12 + KRS_ID_LEN) fail("a batch that is cut");
        const uint8_t *const end = p + at + 4;
        at += 4 + 12 + KRS_ID_LEN;
        zone_t want = { .e = key }, *const z = bsearch(&want, Z, NZ, sizeof(*Z), by_name);
        if (!z || !z->wanted) fail("a zone that was not asked for");
        if (end[0] == 0) {
            if (rc != KRS_MORE || krs_reader_finish(r, id) != KRS_OK) {
                printf("%s: %s\n", text(key.name), krs_reader_why(r));
                exit(1);
            }
            if (memcmp(id, end + 12, sizeof(id)) != 0 || ctl_get64(end + 4) != size) fail("a zone does not have the id that the batch says");
            memcpy(z->e.id, id, sizeof(id));
            z->e.size = size;
            z->got = true;
        }
        krs_reader_free(r);
    }
}

/* One plan: the next zones that are wanted and have not come.  false: nothing came */
static bool plan(void) {
    static uint8_t e[CTL_RPC_REQ_MAX], t[CTL_RPC_REQ_MAX];
    uint8_t *b;
    size_t n = 0, o = 0, count = 0, len;
    ctl_tlv_t id, zones;
    for (size_t i = 0; i < NZ && count < 500; i++) {
        const zone_t *const z = &Z[i];
        if (!z->wanted || z->got) continue;
        if (n + z->e.name_len + 2 * CTL_HASH_LEN > 60000) break;
        memcpy(e + n, z->e.name, z->e.name_len);
        memcpy(e + n + z->e.name_len, z->e.id, CTL_HASH_LEN);
        memset(e + n + z->e.name_len + CTL_HASH_LEN, 0, CTL_HASH_LEN);
        n += z->e.name_len + 2 * CTL_HASH_LEN;
        count++;
    }
    if (!count) return false;
    (void)ctl_tlv_put(t, sizeof(t), &o, CTL_T_ZONES, e, n);
    len = ask(CTL_OP_REPL_PLAN, t, o, &b);
    if (!ctl_tlv_find(b, len, CTL_T_BATCH, &id) || !ctl_tlv_find(b, len, CTL_T_ZONES, &zones)) return false;
    uint8_t *const p = object(BATCH, id.val, &n), is[CTL_HASH_LEN];
    sha384(p, n, is);
    if (memcmp(is, id.val, sizeof(is)) != 0) fail("the batch does not have its id");
    batch(p, n);
    free(p);
    free(b);
    return true;
}

static void fetch(char **names, int n) {
    manifest();
    for (int i = 0; i < n; i++) {
        uint8_t w[256];
        zone_t want = { .e = { .name = w } };
        want.e.name_len = (uint16_t)wire(names[i], w);
        zone_t *const z = NZ ? bsearch(&want, Z, NZ, sizeof(*Z), by_name) : NULL;
        if (!z) fail("a name that is not in the manifest");
        z->wanted = true;
    }
    for (size_t i = 0; i < NZ; i++) Z[i].wanted = Z[i].e.state == KRM_PRESENT && (n == 0 || Z[i].wanted);
    unsigned plans = 0;
    while (plan()) plans++;
    for (size_t i = 0; i < NZ; i++) if (Z[i].wanted) {
        if (Z[i].got) line(&Z[i].e);
        else printf("%s did not come\n", text(Z[i].e.name));
    }
    fprintf(stderr, "%u batch%s\n", plans, plans == 1 ? "" : "es");
}

static void changes(const char *from) {
    uint8_t id[CTL_HASH_LEN], t[100], *b;
    char h[2 * CTL_HASH_LEN + 1];
    size_t n = 0;
    ctl_tlv_t to, z;
    unhex(from, id);
    (void)ctl_tlv_put(t, sizeof(t), &n, CTL_T_MANIFEST, id, sizeof(id));
    n = ask(CTL_OP_REPL_CHANGES, t, n, &b);
    if (!ctl_tlv_find(b, n, CTL_T_MANIFEST, &to) || !ctl_tlv_find(b, n, CTL_T_ZONES, &z)) fail("not an answer to REPL_CHANGES");
    hex(to.val, h);
    printf("to %s\n", h);
    for (size_t at = 0; at < z.len;) {
        krm_entry_t e = { .name = z.val + at };
        while (at < z.len && z.val[at]) at += 1u + z.val[at];
        if (z.len - at < 2) fail("a change that is cut");
        e.state = z.val[at + 1];
        at += 2;
        if (e.state == KRM_PRESENT) {
            if (z.len - at < 12 + CTL_HASH_LEN) fail("a change that is cut");
            e.serial = rd32(z.val + at);
            e.size = ctl_get64(z.val + at + 4);
            memcpy(e.id, z.val + at + 12, CTL_HASH_LEN);
            at += 12 + CTL_HASH_LEN;
        }
        line(&e);
    }
}

int main(int argc, char **argv) {
    uint8_t id[CTL_HASH_LEN];
    char h[2 * CTL_HASH_LEN + 1];
    if (argc < 6) {
        fprintf(stderr, "usage: %s STATE-DIR SERVER FEED SECONDS head|list|fetch|changes|object ...\n", argv[0]);
        return CL_LOCAL;
    }
    const char *const op = argv[5];
    FEED = argv[3];
    int rc = cl_open(&CL, argv[1], (unsigned)atoi(argv[4]));
    if (rc == CL_OK) rc = cl_key_load(&CL, false);
    if (rc == CL_OK) rc = cl_profile_disk(&CL, argv[2]);
    if (rc == CL_OK) rc = cl_connect(&CL);
    if (rc == CL_OK) rc = cl_session(&CL);
    if (rc != CL_OK) return rc;
    if (strcmp(op, "head") == 0) {
        if (argc > 6) unhex(argv[6], id);
        const bool there = head(argc > 6 ? id : NULL, argc > 7 ? (uint32_t)atoi(argv[7]) : 0, id);
        hex(id, h);
        printf("%s\n", there ? h : "none");
    } else if (strcmp(op, "list") == 0) {
        manifest();
        for (size_t i = 0; i < NZ; i++) line(&Z[i].e);
    } else if (strcmp(op, "fetch") == 0) {
        fetch(argv + 6, argc - 6);
    } else if (strcmp(op, "changes") == 0 && argc == 7) {
        changes(argv[6]);
    } else if (strcmp(op, "object") == 0 && argc == 8) {
        size_t len;
        unhex(argv[7], id);
        free(object((uint16_t)atoi(argv[6]), id, &len));
        printf("%zu octets\n", len);
    } else {
        return CL_LOCAL;
    }
    cl_close(&CL);
    cl_free(&CL);
    return 0;
}
