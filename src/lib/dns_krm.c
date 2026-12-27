/*
 * dns_krm.c - KRM1, the manifest of the zones of a server (docs/krs1-spec.md section 8).
 */
#include <string.h>
#include <openssl/evp.h>

#include "dns_krm.h"

#ifdef KARIDNS_UNIT_TEST
bool krm_test_fail_hash;
#define HASH_FAILS() krm_test_fail_hash
#else
#define HASH_FAILS() false
#endif

static void put_be(uint8_t *p, uint64_t v, unsigned n) {
    for (unsigned i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
}

static uint64_t get_be(const uint8_t *p, unsigned n) {
    uint64_t v = 0;
    for (unsigned i = 0; i < n; i++) v = v << 8 | p[i];
    return v;
}

static bool hash(const char *domain, const uint8_t *p, size_t n, uint8_t id[KRM_ID_LEN]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned len = 0;
    const bool ok = md && !HASH_FAILS() && EVP_DigestInit_ex(md, EVP_sha384(), NULL) == 1 && EVP_DigestUpdate(md, domain, strlen(domain)) == 1 &&
                    EVP_DigestUpdate(md, p, n) == 1 && EVP_DigestFinal_ex(md, id, &len) == 1 && len == KRM_ID_LEN;
    EVP_MD_CTX_free(md);
    return ok;
}

bool krm_bucket_id(const uint8_t *buf, size_t len, uint8_t id[KRM_ID_LEN]) { return hash("KRM1 bucket", buf, len, id); }
bool krm_manifest_id(const uint8_t *root, size_t len, uint8_t id[KRM_ID_LEN]) { return hash("KRM1 root", root, len, id); }

/* the octets of the domain name in wire form and lower case that begins at p, 0 = there is none */
static size_t lower_name_len(const uint8_t *p, size_t avail) {
    size_t i = 0;
    while (i < avail && i < 255) {
        const size_t l = p[i++];
        if (l == 0) return i;
        if (l > 63 || l > avail - i) return 0;
        for (const size_t e = i + l; i < e; i++)
            if (p[i] >= 'A' && p[i] <= 'Z') return 0;
    }
    return 0;
}

int krm_bucket_of(const uint8_t *name, size_t len) {
    uint8_t h[KRM_ID_LEN];
    if (len == 0 || lower_name_len(name, len) != len || !hash("KRM1 name", name, len, h)) return -1;
    return h[0] << 2 | h[1] >> 6;
}

/* is the name `a` in front of the name `b`?  (octets, the shorter one first) */
static bool name_before(const uint8_t *a, size_t la, const uint8_t *b, size_t lb) {
    const int c = memcmp(a, b, la < lb ? la : lb);
    return c != 0 ? c < 0 : la < lb;
}

static const char k_order[] = "the zones of a bucket are out of order, or one is there twice";
static const char k_other[] = "a zone of another bucket";
static const char k_large[] = "a bucket of more than 1048576 octets";

bool krm_bucket_encode(unsigned bucket, const krm_entry_t *e, uint32_t n, uint8_t *out, size_t cap, size_t *len, const char **why) {
    if (cap > KRM_BUCKET_MAX) cap = KRM_BUCKET_MAX;
    size_t at = KRM_BUCKET_HDR;
    if (n == 0 || bucket >= KRM_BUCKETS) {
        *why = "a bucket without a zone, or with a number above 1023";
        return false;
    }
    if (cap < at) {
        *why = k_large;
        return false;
    }
    memcpy(out, "KRB1", 4);
    put_be(out + 4, bucket, 2);
    put_be(out + 6, n, 4);
    for (uint32_t i = 0; i < n; i++) {
        const size_t need = (size_t)e[i].name_len + 1 + (e[i].state == KRM_PRESENT ? 4 + 8 + KRM_ID_LEN : 0);
        if (e[i].state > KRM_UNAVAILABLE) {
            *why = "a zone in an unknown state";
            return false;
        }
        if (krm_bucket_of(e[i].name, e[i].name_len) != (int)bucket) {
            *why = k_other;
            return false;
        }
        if (i && !name_before(e[i - 1].name, e[i - 1].name_len, e[i].name, e[i].name_len)) {
            *why = k_order;
            return false;
        }
        if (cap - at < need) {
            *why = k_large;
            return false;
        }
        memcpy(out + at, e[i].name, e[i].name_len);
        at += e[i].name_len;
        out[at++] = e[i].state;
        if (e[i].state == KRM_PRESENT) {
            put_be(out + at, e[i].serial, 4);
            put_be(out + at + 4, e[i].size, 8);
            memcpy(out + at + 12, e[i].id, KRM_ID_LEN);
            at += 12 + KRM_ID_LEN;
        }
    }
    *len = at;
    return true;
}

/* the entry at p; its octets, 0 = malformed */
static size_t entry_parse(const uint8_t *p, size_t avail, krm_entry_t *e) {
    memset(e, 0, sizeof(*e));
    const size_t nl = lower_name_len(p, avail);
    if (nl == 0 || avail - nl < 1 || p[nl] > KRM_UNAVAILABLE) return 0;
    e->name = p;
    e->name_len = (uint16_t)nl;
    e->state = p[nl];
    if (e->state == KRM_UNAVAILABLE) return nl + 1;
    if (avail - nl - 1 < 12 + KRM_ID_LEN) return 0;
    p += nl + 1;
    e->serial = (uint32_t)get_be(p, 4);
    e->size = get_be(p + 4, 8);
    memcpy(e->id, p + 12, KRM_ID_LEN);
    return nl + 1 + 12 + KRM_ID_LEN;
}

bool krm_bucket_open(krm_bucket_t *b, unsigned bucket, const uint8_t *buf, size_t len, const char **why) {
    memset(b, 0, sizeof(*b));
    if (len > KRM_BUCKET_MAX) {
        *why = k_large;
        return false;
    }
    if (len < KRM_BUCKET_HDR || memcmp(buf, "KRB1", 4) != 0 || get_be(buf + 4, 2) != bucket || get_be(buf + 6, 4) == 0) {
        *why = "not the bucket that was asked for";
        return false;
    }
    const uint32_t n = (uint32_t)get_be(buf + 6, 4);
    const uint8_t *p = buf + KRM_BUCKET_HDR, *end = buf + len;
    krm_entry_t e, before = { 0 };
    for (uint32_t i = 0; i < n; i++) {
        const size_t l = entry_parse(p, (size_t)(end - p), &e);
        if (l == 0) {
            *why = "a malformed entry, or fewer entries than announced";
            return false;
        }
        if (krm_bucket_of(e.name, e.name_len) != (int)bucket) {
            *why = k_other;
            return false;
        }
        if (i && !name_before(before.name, before.name_len, e.name, e.name_len)) {
            *why = k_order;
            return false;
        }
        before = e;
        p += l;
    }
    if (p != end) {
        *why = "octets behind the last entry";
        return false;
    }
    b->p = buf + KRM_BUCKET_HDR;
    b->end = end;
    b->left = n;
    return true;
}

bool krm_bucket_next(krm_bucket_t *b, krm_entry_t *e) {
    if (b->left == 0) return false;
    b->left--;
    b->p += entry_parse(b->p, (size_t)(b->end - b->p), e);
    return true;
}

void krm_root_set(krm_root_t *r, unsigned bucket, const uint8_t id[KRM_ID_LEN]) {
    r->used[bucket >> 3] |= (uint8_t)(0x80u >> (bucket & 7));
    memcpy(r->id[bucket], id, KRM_ID_LEN);
}

size_t krm_root_encode(const krm_root_t *r, uint8_t *out) {
    size_t at = KRM_ROOT_MIN;
    memcpy(out, "KRM1", 4);
    memcpy(out + 4, r->used, sizeof(r->used));
    for (unsigned b = 0; b < KRM_BUCKETS; b++) {
        if (!krm_root_has(r, b)) continue;
        memcpy(out + at, r->id[b], KRM_ID_LEN);
        at += KRM_ID_LEN;
    }
    return at;
}

bool krm_root_decode(krm_root_t *r, const uint8_t *buf, size_t len, const char **why) {
    memset(r, 0, sizeof(*r));
    if (len < KRM_ROOT_MIN || memcmp(buf, "KRM1", 4) != 0) {
        *why = "not the root of a manifest of this version";
        return false;
    }
    size_t n = 0;
    for (unsigned i = 0; i < KRM_BUCKETS / 8; i++)
        for (unsigned v = buf[4 + i]; v; v &= v - 1) n++;
    if (len != KRM_ROOT_MIN + n * KRM_ID_LEN) {
        *why = "a root whose length does not fit its bitmap";
        return false;
    }
    memcpy(r->used, buf + 4, sizeof(r->used));
    buf += KRM_ROOT_MIN;
    for (unsigned b = 0; b < KRM_BUCKETS; b++) {
        if (!krm_root_has(r, b)) continue;
        memcpy(r->id[b], buf, KRM_ID_LEN);
        buf += KRM_ID_LEN;
    }
    return true;
}
