/*
 * test_ctl_crypto.c - src/ctl/ctl_keys.c and ctl_selftest.c: published values (ACVP for FIPS 203 and FIPS 204, RFC 5903, RFC 4231, FIPS 180-4), the rules
 * for P-384 shares, and the key schedule against tests/vectors/kdctl1.txt.  tests/ctl_vectors_check.pl computes that file again without this code.
 *
 *   test_ctl_crypto                    the tests
 *   test_ctl_crypto --print-vectors    writes the vector file (OpenSSL 3.5 or later)
 *
 * The parts that need ML-KEM or ML-DSA are skipped before OpenSSL 3.5 (KARIDNS_REQUIRE_MLDSA=1 makes that a failure).
 */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>

#include "ctl_acvp.h"
#include "ctl_bulk.h"
#include "ctl_selftest.h"
#include "ctl_test.h"

static ctl_crypto_t *C;
static bool g_pq;

/* --- every block that libcrypto holds, to look for keys in it (6.8).  The links are stored inverted, so that they hide no leak from LeakSanitizer. --- */

typedef struct {
    size_t n;
    uintptr_t next, prev, pad;
} blk_t;
static uintptr_t g_blocks = ~(uintptr_t)0;
static uint64_t g_allocs;

static blk_t *blk(uintptr_t link) { return (blk_t *)~link; }

static void *mem_get(size_t n, const char *file, int line) {
    (void)file;
    (void)line;
    blk_t *b = n ? malloc(sizeof(*b) + n) : NULL;
    if (!b) return NULL;
    g_allocs++;
    b->n = n;
    b->pad = g_allocs;                                       /* (the number of the allocation: piece_in()) */
    b->prev = ~(uintptr_t)0;
    b->next = g_blocks;
    if (blk(g_blocks)) blk(g_blocks)->prev = ~(uintptr_t)b;
    g_blocks = ~(uintptr_t)b;
    return b + 1;
}

static void mem_put(void *p, const char *file, int line) {
    (void)file;
    (void)line;
    if (!p) return;
    blk_t *b = (blk_t *)p - 1;
    if (blk(b->next)) blk(b->next)->prev = b->prev;
    if (blk(b->prev)) blk(b->prev)->next = b->next;
    else g_blocks = b->next;
    free(b);
}

static void *mem_again(void *p, size_t n, const char *file, int line) {
    void *q = mem_get(n, file, line);
    if (n && !q) return NULL;
    if (p && q) memcpy(q, p, ((blk_t *)p - 1)->n < n ? ((blk_t *)p - 1)->n : n);
    mem_put(p, file, line);
    return q;
}

/* is a piece of 16 bytes from the start or the end of the secret in a live block: as it is, or with the bytes of each 32-bit word turned (AES code does that) */
static bool in_memory(const uint8_t *s, size_t n) {
    uint8_t want[4][16];
    for (int i = 0; i < 16; i++) {
        want[0][i] = s[i];
        want[1][i] = s[n - 16 + (size_t)i];
        want[2][i] = s[i ^ 3];
        want[3][i] = s[n - 16 + (size_t)(i ^ 3)];
    }
    for (const blk_t *b = blk(g_blocks); b; b = blk(b->next)) {
        const uint8_t *p = (const uint8_t *)(b + 1);
        for (size_t k = 0; k + 16 <= b->n; k++) for (int w = 0; w < 4; w++) if (p[k] == want[w][0] && memcmp(p + k, want[w], 16) == 0) return true;
    }
    return false;
}

/* --- what a context makes of an AES key.  With AES instructions the schedule starts with the key as it is; other code of OpenSSL (vpaes on an arm64 CPU without them) keeps
 * the schedule in a transformed form, and the raw key is nowhere.  So the form is taken from contexts of this CPU: the pieces of 16 bytes that a context with the key holds,
 * that a second one with the same key holds as well (no address, no padding of one allocation) and that one with another key does not. --- */

#define SIG_MAX 256
typedef struct {
    size_t n;
    uint8_t b[SIG_MAX][16];
} keyform_t;

/* is the piece in a live block that was allocated after `from` and not after `to` (both values of g_allocs) */
static bool piece_in(const uint8_t *piece, uint64_t from, uint64_t to) {
    for (const blk_t *b = blk(g_blocks); b; b = blk(b->next)) {
        if (b->pad <= from || b->pad > to) continue;
        const uint8_t *p = (const uint8_t *)(b + 1);
        for (size_t k = 0; k + 16 <= b->n; k++) if (p[k] == piece[0] && memcmp(p + k, piece, 16) == 0) return true;
    }
    return false;
}

static bool sig_in_memory(const keyform_t *s) {
    for (size_t i = 0; i < s->n; i++) if (piece_in(s->b[i], 0, UINT64_MAX)) return true;
    return false;
}

static EVP_CIPHER_CTX *gcm_ctx_of(const EVP_CIPHER *g, const uint8_t key[32], const uint8_t iv[12]) {
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    CHECK(x && EVP_EncryptInit_ex2(x, g, key, iv, NULL) == 1);
    return x;
}

static void gcm_sig(const EVP_CIPHER *g, const uint8_t key[32], const uint8_t iv[12], keyform_t *s) {
    uint8_t other[32];
    for (int i = 0; i < 32; i++) other[i] = (uint8_t)~key[i];
    const uint64_t a = g_allocs;
    EVP_CIPHER_CTX *x = gcm_ctx_of(g, key, iv);
    const uint64_t b = g_allocs;
    EVP_CIPHER_CTX *same = gcm_ctx_of(g, key, iv);
    const uint64_t c = g_allocs;
    EVP_CIPHER_CTX *diff = gcm_ctx_of(g, other, iv);
    const uint64_t d = g_allocs;
    s->n = 0;
    for (const blk_t *q = blk(g_blocks); q; q = blk(q->next)) {
        if (q->pad <= a || q->pad > b) continue;
        const uint8_t *p = (const uint8_t *)(q + 1);
        for (size_t k = 0; k + 16 <= q->n && s->n < SIG_MAX; k += 16)
            if (piece_in(p + k, b, c) && !piece_in(p + k, c, d)) memcpy(s->b[s->n++], p + k, 16);
    }
    EVP_CIPHER_CTX_free(x);
    EVP_CIPHER_CTX_free(same);
    EVP_CIPHER_CTX_free(diff);
}

static size_t hexd(const char *h, uint8_t *out) {
    const size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        CHECK(sscanf(h + 2 * i, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
    return n;
}

static bool is_hex(const uint8_t *p, const char *h) {
    uint8_t b[64];
    return memcmp(p, b, hexd(h, b)) == 0;
}

static void hashes(void) {
    uint8_t h[48], x[48];
    CHECK(ctl_hash1(C, "abc", 3, h) == CTL_OK && is_hex(h, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"));
    const ctl_iov_t v[] = { { "a", 1 }, { "", 0 }, { "bc", 2 } };
    CHECK(ctl_hash(C, v, 3, x) == CTL_OK && memcmp(h, x, 48) == 0);
    ctl_hasher_t *s = ctl_hasher_new(C);
    CHECK(s && ctl_hasher_add(s, "ab", 2) == CTL_OK && ctl_hasher_add(s, "c", 1) == CTL_OK && ctl_hasher_final(s, x) == CTL_OK && memcmp(h, x, 48) == 0);
    CHECK(ctl_hasher_final(ctl_hasher_new(C), NULL) == CTL_OK && ctl_hasher_final(NULL, NULL) == CTL_OK && ctl_hasher_final(NULL, x) != CTL_OK);
    CHECK(ctl_hmac(C, (const uint8_t *)"Jefe", 4, "what do ya want for nothing?", 28, h) == CTL_OK
          && is_hex(h, "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"));       /* RFC 4231 test case 2 */
    char label[300];
    memset(label, 'x', sizeof(label));
    label[249] = '\0';                           /* "kdctl1 " and 249 characters are 256 */
    CHECK(ctl_kl(C, h, label, NULL, 0, x, 48) != CTL_OK);
    label[248] = '\0';
    CHECK(ctl_kl(C, h, label, NULL, 0, x, 48) == CTL_OK && ctl_kl(C, h, "a", x, 256, x, 48) != CTL_OK && ctl_kl(C, h, "a", x, 48, x, 65536) != CTL_OK);
    uint8_t a[48], b[48];
    CHECK(ctl_kl(C, h, "i2r", h, 48, a, 48) == CTL_OK && ctl_kl(C, h, "r2i", h, 48, b, 48) == CTL_OK && memcmp(a, b, 48) != 0 && ctl_kl(C, h, "i2r", h, 48, b, 32) == CTL_OK && memcmp(a, b, 32) != 0);
}

static void aead(void) {
    uint8_t key[32], iv[12], n[12], aad[16], p[1200], c[1216], q[1200];
    t_fill(key, 32);
    t_fill(iv, 12);
    t_fill(aad, 16);
    t_fill(p, sizeof(p));
    for (size_t len = 0; len <= 1200; len += 150) {
        CHECK(ctl_seal(C, key, iv, aad, 16, p, len, c) == CTL_OK && ctl_open(C, key, iv, aad, 16, c, len + 16, q) == CTL_OK && memcmp(p, q, len) == 0);
        for (int k = 0; k < 20; k++) {
            uint8_t *const at[] = { c, aad, key, iv };
            const size_t of[] = { len + 16, 16, 32, 12 };
            const size_t w = (size_t)k % 4, i = t_rand() % of[w];
            at[w][i] ^= 0x10;
            CHECK(ctl_open(C, key, iv, aad, 16, c, len + 16, q) != CTL_OK);
            at[w][i] ^= 0x10;
        }
    }
    CHECK(ctl_open(C, key, iv, aad, 16, c, 15, q) != CTL_OK);
    memcpy(c, p, 1000);                          /* in place */
    CHECK(ctl_seal(C, key, iv, aad, 16, c, 1000, c) == CTL_OK && ctl_open(C, key, iv, aad, 16, c, 1016, c) == CTL_OK && memcmp(c, p, 1000) == 0);
    memset(iv, 0xf0, 12);
    ctl_data_nonce(iv, 0x0102030405060708ULL, n);
    CHECK(is_hex(n, "f0f0f0f0f1f2f3f4f5f6f7f8"));
}

/* no key stays in the contexts that are used again (6.8), and the path of a DATA packet allocates nothing */
static void contexts_wiped(void) {
    uint8_t key[32], iv[12], p[600], c[616], h[48], s[CTL_CODE_SECRET], s2[CTL_CODE_SECRET], f[CTL_FPR_LEN], f2[CTL_FPR_LEN];
    char t[CTL_CODE_TEXT];
    t_fill(iv, sizeof(iv));
    t_fill(p, sizeof(p));
    /* the search finds what a context holds that is not wiped */
    t_fill(key, sizeof(key));
    EVP_CIPHER *g = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    static keyform_t sig;
    CHECK(g && x);
    gcm_sig(g, key, iv, &sig);
    CHECK(sig.n >= 15);                                      /* (at least the 15 round keys of AES-256) */
    CHECK(!sig_in_memory(&sig) && EVP_EncryptInit_ex2(x, g, key, iv, NULL) == 1 && sig_in_memory(&sig));
    EVP_CIPHER_CTX_free(x);
    CHECK(!in_memory(key, 32) && !sig_in_memory(&sig));
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    CHECK(m && EVP_DigestInit_ex(m, EVP_sha384(), NULL) == 1 && EVP_DigestUpdate(m, key, 32) == 1 && in_memory(key, 32));
    EVP_MD_CTX_free(m);
    for (int i = 0; i < 3; i++) {
        t_fill(key, sizeof(key));
        gcm_sig(g, key, iv, &sig);                               /* (IV of the calls below: what the context derives from key and IV is looked for too) */
        CHECK(sig.n >= 15 && !sig_in_memory(&sig));
        CHECK(ctl_seal(C, key, iv, p, 16, p, sizeof(p), c) == CTL_OK && !in_memory(key, 32) && !sig_in_memory(&sig));
        CHECK(ctl_open(C, key, iv, p, 16, c, sizeof(c), c) == CTL_OK && !in_memory(key, 32) && !sig_in_memory(&sig));
        CHECK(ctl_open(C, key, iv, p, 16, c, sizeof(c), c) != CTL_OK && !in_memory(key, 32) && !sig_in_memory(&sig));             /* c is not sealed now */
        t_fill(key, sizeof(key));
        CHECK(ctl_hmac(C, key, 32, p, sizeof(p), h) == CTL_OK && !in_memory(key, 32));
        t_fill(h, sizeof(h));
        CHECK(ctl_tag_put(C, h, p, 100) == CTL_OK && !in_memory(h, 48) && ctl_tag_ok(C, h, p, 100) && !in_memory(h, 48));
        CHECK(ctl_kl(C, h, "x", NULL, 0, key, 32) == CTL_OK && !in_memory(h, 48) && !in_memory(key, 32));
        t_fill(s, sizeof(s));
        t_fill(f, sizeof(f));
        CHECK(ctl_code_put(C, s, f, t) == CTL_OK && !in_memory(s, sizeof(s)) && ctl_code_get(C, t, s2, f2) == CTL_OK && !in_memory(s, sizeof(s)));
        t[70] = t[70] == 'A' ? 'B' : 'A';
        CHECK(ctl_code_get(C, t, s2, f2) != CTL_OK && !in_memory(s, sizeof(s)));
    }
    EVP_CIPHER_free(g);
    const uint64_t before = g_allocs;
    for (int i = 0; i < 100; i++) {
        t_fill(key, sizeof(key));
        CHECK(ctl_seal(C, key, iv, p, 16, p, sizeof(p), c) == CTL_OK && ctl_open(C, key, iv, p, 16, c, sizeof(c), c) == CTL_OK && memcmp(c, p, sizeof(p)) == 0);
        CHECK(ctl_open(C, key, iv, p, 16, c, sizeof(c), c) != CTL_OK);
    }
    CHECK(g_allocs == before);
}

static void random_bytes(void) {
    uint8_t a[32] = { 0 }, b[32] = { 0 };
    CHECK(ctl_rand(a, 32) == CTL_OK && ctl_rand_reseed() == CTL_OK && ctl_rand(b, 32) == CTL_OK && memcmp(a, b, 32) != 0);
}

static void p384(void) {
    EVP_PKEY *a, *b;
    uint8_t xa[97], xb[97], sa[48], sb[48];
    CHECK(ctl_p384_gen(C, &a, xa) == CTL_OK && ctl_p384_gen(C, &b, xb) == CTL_OK && xa[0] == 4 && memcmp(xa, xb, 97) != 0);
    CHECK(ctl_p384_derive(C, a, xb, 97, sa) == CTL_OK && ctl_p384_derive(C, b, xa, 97, sb) == CTL_OK && memcmp(sa, sb, 48) == 0);
    uint8_t bad[98];
    memcpy(bad, xb, 97);
    bad[97] = 0;
    CHECK(ctl_p384_derive(C, a, bad, 98, sa) != CTL_OK && ctl_p384_derive(C, a, bad, 96, sa) != CTL_OK && ctl_p384_derive(C, a, bad, 0, sa) != CTL_OK);
    for (unsigned first = 0; first < 256; first++) {
        bad[0] = (uint8_t)first;
        CHECK((ctl_p384_derive(C, a, bad, 97, sa) == CTL_OK) == (first == 4));
    }
    bad[0] = 4;
    for (int i = 0; i < 200; i++) {              /* one wrong bit: off the curve */
        const size_t k = 1 + t_rand() % 96;
        bad[k] ^= 1u << (i % 8);
        CHECK(ctl_p384_derive(C, a, bad, 97, sa) != CTL_OK && ctl_is_zero(sa, 48));
        bad[k] ^= 1u << (i % 8);
    }
    EVP_PKEY_free(a);
    EVP_PKEY_free(b);
    uint8_t zero[48] = { 0 };                    /* no private key */
    CHECK(ctl_test_p384(zero, &a, xa) != CTL_OK && a == NULL);
}

static void selftest(void) {
    const char *what;
    const int r = ctl_selftest(C, &what);
    if (r != CTL_OK) printf("  self-test: %s\n", what);
    CHECK(r == (g_pq ? CTL_OK : CTL_ERR_NO_PQ));
}

static void codes(void) {
    uint8_t s[20], f[16], s2[20], f2[16];
    char t[CTL_CODE_TEXT], u[200];
    for (int i = 0; i < 200; i++) {
        t_fill(s, 20);
        t_fill(f, 16);
        CHECK(ctl_code_put(C, s, f, t) == CTL_OK && strlen(t) == 71 && t[8] == ' ' && t[70] != ' ');
        CHECK(ctl_code_get(C, t, s2, f2) == CTL_OK && memcmp(s, s2, 20) == 0 && memcmp(f, f2, 16) == 0);
        size_t o = 0;                            /* lower case, '-' for ' ', a newline */
        for (size_t k = 0; t[k]; k++) u[o++] = t[k] == ' ' ? '-' : t[k] >= 'A' && t[k] <= 'Z' && i % 2 ? (char)(t[k] + 32) : t[k];
        u[o++] = '\n';
        u[o] = '\0';
        CHECK(ctl_code_get(C, u, s2, f2) == CTL_OK && memcmp(s, s2, 20) == 0);
        const size_t k = t_rand() % 71;
        if (t[k] == ' ') continue;
        const char was = t[k];
        t[k] = was == 'A' ? 'B' : 'A';           /* a typing error (missed once in 2^24) */
        CHECK(ctl_code_get(C, t, s2, f2) != CTL_OK);
        t[k] = '1';                              /* not in the alphabet */
        CHECK(ctl_code_get(C, t, s2, f2) != CTL_OK);
        t[k] = was;
        snprintf(u, sizeof(u), "%sA", t);
        CHECK(ctl_code_get(C, u, s2, f2) != CTL_OK);
        t[70] = '\0';
        CHECK(ctl_code_get(C, t, s2, f2) != CTL_OK && ctl_code_get(C, "", s2, f2) != CTL_OK);
    }
    char ft[CTL_FPR_TEXT];
    hexd("0123456789abcdef00112233445566ff", f);
    ctl_fpr_text(f, ft);
    CHECK(strcmp(ft, "0123 4567 89ab cdef 0011 2233 4455 66ff") == 0);
}

static void tags(void) {
    uint8_t a[48], b[48], l[16], d[1200];
    ctl_ftk_t k, j;
    t_fill(a, 48);
    t_fill(b, 48);
    t_fill(l, 16);
    t_fill(d, sizeof(d));
    CHECK(ctl_ftk(C, a, b, l, &k) == CTL_OK && ctl_ftk(C, b, a, l, &j) == CTL_OK && memcmp(&k, &j, sizeof(k)) != 0 && memcmp(k.i2r, k.r2i, 48) != 0);
    CHECK(ctl_tag_put(C, k.i2r, d, 1184) == CTL_OK && ctl_tag_ok(C, k.i2r, d, 1184) && !ctl_tag_ok(C, k.r2i, d, 1184) && !ctl_tag_ok(C, j.i2r, d, 1184));
    d[1199] ^= 1;
    CHECK(!ctl_tag_ok(C, k.i2r, d, 1184));
    uint8_t m[48], n[48];
    CHECK(ctl_rot_m(C, a, CTL_ROLE_PEER, a, b, k.i2r, m) == CTL_OK && ctl_rot_m(C, a, CTL_ROLE_SERVER, a, b, k.i2r, n) == CTL_OK && memcmp(m, n, 48) != 0);
}

/* what a libcrypto without the PQ algorithms does: every such function says so, and nothing falls back */
static void no_pq(void) {
    static uint8_t big[CTL_SIG_LEN];
    uint8_t s[64] = { 0 }, m[48] = { 0 };
    ctl_sigkey_t k = { .pkey = NULL };
    ctl_eph_t e;
    EVP_PKEY *p;
    CHECK(ctl_sig_from_seed(C, s, &k) == CTL_ERR_NO_PQ && ctl_sig_from_pub(C, big, &k) == CTL_ERR_NO_PQ && ctl_sign(C, &k, m, "x", big) == CTL_ERR_NO_PQ
          && ctl_verify(C, &k, m, "x", big) == CTL_ERR_NO_PQ && ctl_kem_gen(C, &p, big) == CTL_ERR_NO_PQ && ctl_kem_encap(C, big, big, s) == CTL_ERR_NO_PQ
          && ctl_kem_decap(C, NULL, big, s) == CTL_ERR_NO_PQ && ctl_eph_new(C, &e) == CTL_ERR_NO_PQ && e.ec == NULL
          && ctl_test_sign(C, &k, m, "x", big) == CTL_ERR_NO_PQ && ctl_test_kem(C, s, s, &p, big, big, s) == CTL_ERR_NO_PQ);
    ctl_vec_out_t *o = malloc(sizeof(*o));
    CHECK(o && ctl_vec_make(C, &CTL_VEC1, false, o) == CTL_ERR_NO_PQ);
    free(o);
}

/* the decapsulation key of FIPS 203 as bytes */
static EVP_PKEY *dk_import(const uint8_t *dk, size_t n) {
    EVP_PKEY *k = NULL;
    OSSL_PARAM p[] = { OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void *)dk, n), OSSL_PARAM_construct_end() };
    EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    CHECK(x && EVP_PKEY_fromdata_init(x) == 1 && EVP_PKEY_fromdata(x, &k, EVP_PKEY_KEYPAIR, p) == 1);
    EVP_PKEY_CTX_free(x);
    return k;
}

static void acvp_kem(void) {
    static uint8_t ek[CTL_EK_LEN], ct[CTL_CT_LEN], dk[3168];
    uint8_t seed[64], ikme[32] = { 0 }, ss[32], h[48];
    EVP_PKEY *k;
    for (size_t i = 0; i < sizeof(ACVP_KEM_KEYGEN) / sizeof(ACVP_KEM_KEYGEN[0]); i++) {
        CHECK(hexd(ACVP_KEM_KEYGEN[i].seed, seed) == 64 && ctl_test_kem(C, seed, ikme, &k, ek, ct, ss) == CTL_OK && ctl_hash1(C, ek, sizeof(ek), h) == CTL_OK && is_hex(h, ACVP_KEM_KEYGEN[i].h_pub));
        EVP_PKEY_free(k);
    }
    CHECK(hexd(ACVP_DECAP_DK, dk) == 3168 && hexd(ACVP_DECAP_C, ct) == 1568);
    k = dk_import(dk, sizeof(dk));
    CHECK(ctl_kem_decap(C, k, ct, ss) == CTL_OK && is_hex(ss, ACVP_DECAP_K));
    EVP_PKEY_free(k);
    hexd(ACVP_DECAP_MOD_DK, dk);                 /* implicit rejection: no error, and exactly the secret that FIPS 203 6.3 prescribes */
    hexd(ACVP_DECAP_MOD_C, ct);
    k = dk_import(dk, sizeof(dk));
    CHECK(ctl_kem_decap(C, k, ct, ss) == CTL_OK && is_hex(ss, ACVP_DECAP_MOD_K));
    EVP_PKEY_free(k);
    CHECK(hexd(ACVP_EK_GOOD, ek) == 1568 && ctl_kem_encap(C, ek, ct, ss) == CTL_OK);
    CHECK(hexd(ACVP_EK_BAD, ek) == 1568 && ctl_kem_encap(C, ek, ct, ss) != CTL_OK);
}

static void kem_and_ephemeral(void) {
    ctl_eph_t e;
    static uint8_t ct[CTL_CT_LEN];
    uint8_t a[32], b[32];
    CHECK(ctl_eph_new(C, &e) == CTL_OK && ctl_kem_encap(C, e.ek, ct, a) == CTL_OK && ctl_kem_decap(C, e.kem, ct, b) == CTL_OK && memcmp(a, b, 32) == 0);
    ct[1567] ^= 1;
    CHECK(ctl_kem_decap(C, e.kem, ct, b) == CTL_OK && memcmp(a, b, 32) != 0);
    ctl_eph_free(&e);
    CHECK(e.kem == NULL && e.ec == NULL && ctl_is_zero(e.x, sizeof(e.x)));
}

static void signatures(void) {
    static uint8_t s1[CTL_SIG_LEN], s2[CTL_SIG_LEN];
    static const char *const CTX[] = { CTL_CTX_HS1, CTL_CTX_HS2, CTL_CTX_EN1, CTL_CTX_EN2, CTL_CTX_ROT_OLD, CTL_CTX_ROT_NEW };
    uint8_t seed[32], m[48];
    ctl_sigkey_t k, p, o;
    for (size_t i = 0; i < sizeof(ACVP_DSA_KEYGEN) / sizeof(ACVP_DSA_KEYGEN[0]); i++) {
        hexd(ACVP_DSA_KEYGEN[i].seed, seed);
        CHECK(ctl_sig_from_seed(C, seed, &k) == CTL_OK && is_hex(k.h, ACVP_DSA_KEYGEN[i].h_pub));
        if (i == 0) o = k;
        else if (i < 4) ctl_sig_free(&k);
    }
    t_fill(m, 48);
    CHECK(ctl_sig_from_pub(C, k.pk, &p) == CTL_OK && memcmp(p.h, k.h, 48) == 0);
    for (size_t i = 0; i < 6; i++) {
        CHECK(ctl_sign(C, &k, m, CTX[i], s1) == CTL_OK && ctl_sign(C, &k, m, CTX[i], s2) == CTL_OK && memcmp(s1, s2, sizeof(s1)) != 0);      /* hedged */
        for (size_t j = 0; j < 6; j++) CHECK((ctl_verify(C, &p, m, CTX[j], s1) == CTL_OK) == (i == j));      /* 3.3: valid in one place only */
        CHECK(ctl_verify(C, &o, m, CTX[i], s1) != CTL_OK);
        for (int n = 0; n < 5; n++) {
            const size_t at = t_rand() % sizeof(s1);
            s1[at] ^= 4;
            CHECK(ctl_verify(C, &p, m, CTX[i], s1) != CTL_OK);
            s1[at] ^= 4;
        }
        m[5] ^= 1;
        CHECK(ctl_verify(C, &p, m, CTX[i], s1) != CTL_OK);
    }
    CHECK(ctl_sign(C, &p, m, CTL_CTX_HS1, s1) != CTL_OK);          /* a public key cannot sign */
    ctl_sig_free(&k);
    ctl_sig_free(&p);
    ctl_sig_free(&o);
}

/* --- the vector file ------------------------------------------------------------------------------------------------------------------------ */

static void put(FILE *f, const char *name, const uint8_t *p, size_t n) {
    fprintf(f, "%s =", name);
    for (size_t i = 0; i < n; i++) fprintf(f, "%s%02x", i % 64 ? "" : n > 64 ? "\n  " : " ", p[i]);
    fprintf(f, "\n");
}

static int obj_read(void *arg, uint64_t off, uint8_t *p, size_t n) {
    memcpy(p, (const uint8_t *)arg + off, n);
    return CTL_OK;
}

static void put_message(FILE *f, const char *name, const ctl_vec_in_t *in, uint8_t type, const uint8_t *locator, const uint8_t ftk[48], const uint8_t *body) {
    uint8_t d[CTL_DGRAM_MAX];
    char t[32];
    snprintf(t, sizeof(t), "%s_body", name);
    put(f, t, body, ctl_body_len(type));
    for (unsigned i = 0; i < ctl_frag_count(type); i++) {
        const size_t n = ctl_frag_put(d, type, i, in->timestamp, locator, in->hs_id, body);
        CHECK(ctl_tag_put(C, ftk, d, n) == CTL_OK);
        snprintf(t, sizeof(t), "%s_tag%u", name, i);
        put(f, t, d + n, CTL_TAG_LEN);
    }
}

static void put_vector(FILE *f, bool enroll) {
    const ctl_vec_in_t *in = &CTL_VEC1;
    ctl_vec_out_t *o = malloc(sizeof(*o));
    uint8_t b[8], d[64], iv[12];
    CHECK(o && ctl_vec_make(C, in, enroll, o) == CTL_OK);
    fprintf(f, "\n[%s]\n", enroll ? "enrollment" : "handshake");
    put(f, "sig_seed_i", in->sig_seed_i, 32);
    put(f, "sig_seed_r", in->sig_seed_r, 32);
    put(f, "kem_seed", in->kem_seed, 64);
    put(f, "ec_i", in->ec_i, 48);
    put(f, "ec_r", in->ec_r, 48);
    put(f, "locator", in->locator, 16);
    put(f, "hs_id", in->hs_id, 16);
    ctl_put64(b, in->timestamp);
    put(f, "timestamp", b, 8);
    if (enroll) {
        char code[CTL_CODE_TEXT];
        ctl_sigkey_t k;
        CHECK(ctl_sig_from_pub(C, o->pk_r, &k) == CTL_OK && ctl_code_put(C, in->code, k.h, code) == CTL_OK);
        ctl_sig_free(&k);
        put(f, "code_secret", in->code, 20);
        fprintf(f, "code_text = %s\nname_i = %s\nname_r = %s\n", code, in->name_i, in->name_r);
        put(f, "prk_e", o->en.prk_e, 48);
        put(f, "eid", o->en.eid, 16);
        put(f, "en_salt", o->en.en_salt, 48);
        put(f, "key1", o->key1, 32);
        put(f, "iv1", o->iv1, 12);
    }
    put(f, "pk_i", o->pk_i, CTL_PK_LEN);
    put(f, "pk_r", o->pk_r, CTL_PK_LEN);
    put_message(f, "msg1", in, enroll ? CTL_EN1 : CTL_HS1, enroll ? o->en.eid : in->locator, o->ftk.i2r, o->body1);
    put_message(f, "msg2", in, enroll ? CTL_EN2 : CTL_HS2, enroll ? o->en.eid : in->locator, o->ftk.r2i, o->body2);
    put(f, "k_pq", o->kpq, 32);
    put(f, "k_ec", o->kec, 48);
    for (int i = 0; i < 4; i++) {
        char t[24];
        snprintf(t, sizeof(t), "%s%d", enroll ? "e" : "th", i + 1);
        put(f, t, o->th[i], 48);
    }
    put(f, "prk", o->prk, 48);
    put(f, "key2", o->key2, 32);
    put(f, "iv2", o->iv2, 12);
    put(f, "i2r_key", o->traffic.i2r_key, 32);
    put(f, "i2r_iv", o->traffic.i2r_iv, 12);
    put(f, "r2i_key", o->traffic.r2i_key, 32);
    put(f, "r2i_iv", o->traffic.r2i_iv, 12);
    put(f, "exp", o->traffic.exp, 48);
    ctl_data_hdr_put(d, in->index_r, 0x010203);   /* one DATA datagram of the initiator: PING, packet number 66,051 */
    const size_t n = ctl_put_ping(d + 16, 8);
    ctl_data_nonce(o->traffic.i2r_iv, 0x010203, iv);
    CHECK(ctl_seal(C, o->traffic.i2r_key, iv, d, 16, d + 16, n, d + 16) == CTL_OK);
    put(f, "data", d, 16 + n + 16);
    if (!enroll) {                               /* the new key of the peer is the server's key of this vector: only the hashes matter */
        uint8_t hi[48], hr[48], m[48];
        CHECK(ctl_hash1(C, o->pk_i, CTL_PK_LEN, hi) == CTL_OK && ctl_hash1(C, o->pk_r, CTL_PK_LEN, hr) == CTL_OK && ctl_rot_m(C, o->traffic.exp, CTL_ROLE_PEER, hi, hr, hr, m) == CTL_OK);
        put(f, "rot_m_peer", m, 48);
        CHECK(ctl_rot_m(C, o->traffic.exp, CTL_ROLE_SERVER, hr, hi, hi, m) == CTL_OK);
        put(f, "rot_m_server", m, 48);
    }
    free(o);
}

/* K_ec with a leading zero byte must stay 48 bytes in the combiner (3.4) */
static void put_p384(FILE *f, const char *priv, const char *peer) {
    uint8_t a[48], b[48], xa[97], xb[97], s[48], kpq[32], prk[48];
    EVP_PKEY *ka, *kb;
    hexd(priv, a);
    hexd(peer, b);
    CHECK(ctl_test_p384(a, &ka, xa) == CTL_OK && ctl_test_p384(b, &kb, xb) == CTL_OK && ctl_p384_derive(C, ka, xb, 97, s) == CTL_OK);
    for (int i = 0; i < 32; i++) kpq[i] = (uint8_t)i;
    CHECK(ctl_prk(C, NULL, kpq, s, prk) == CTL_OK);
    fprintf(f, "\n[p384]\n");
    put(f, "priv", a, 48);
    put(f, "peer_priv", b, 48);
    put(f, "pub", xa, 97);
    put(f, "peer_pub", xb, 97);
    put(f, "k_pq", kpq, 32);
    put(f, "k_ec", s, 48);
    put(f, "prk", prk, 48);
    EVP_PKEY_free(ka);
    EVP_PKEY_free(kb);
}

static void put_bulk(FILE *f) {
    static uint8_t obj[40000];
    for (size_t i = 0; i < sizeof(obj); i++) obj[i] = (uint8_t)(i * 7 + i / 256);
    ctl_bulk_desc_t d = { .chunk_size = 16384, .total_len = sizeof(obj) };
    const ctl_bulk_io_t io = { obj_read, NULL, obj };
    uint8_t h[48];
    CHECK(ctl_bulk_describe(C, &io, &d) == CTL_OK && ctl_bulk_chunk_hash(C, 2, obj + 32768, 40000 - 32768, h) == CTL_OK);
    fprintf(f, "\n[bulk]\n");                    /* byte i of the object is (7i + i/256) mod 256 */
    put(f, "chunk2_hash", h, 48);
    put(f, "object_hash", d.object_hash, 48);
    put(f, "chunk_root", d.chunk_root, 48);
}

static void write_vectors(FILE *f) {
    fprintf(f, "# KDCTL/1 test vectors (docs/kdctl1-spec.md 3.4, 6, 9.2, 10.1, 13.3).  Written by test_ctl_crypto --print-vectors, and checked by\n"
               "# tests/ctl_vectors_check.pl with its own SHA-384 key schedule, AES-256-GCM and P-384.  All values are hexadecimal.  The signatures are the\n"
               "# deterministic variant of ML-DSA, and ML-KEM ran with a fixed `ikme`; both exist for tests only.\n");
    put_vector(f, false);
    put_vector(f, true);
    put_p384(f, "099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655e35b538041e649ee3faef896783ab194",
             "41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060855cc9bda0aa2942e0308312916b8ed2960e4bd55a7448fc");       /* RFC 5903 8.2 */
    put_p384(f, "110000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000168", "120000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");     /* K_ec starts with 00 */
    put_bulk(f);
}

static void vectors(void) {
    FILE *f = fopen("tests/vectors/kdctl1.txt", "r"), *t = tmpfile();
    CHECK(f && t);
    write_vectors(t);
    rewind(t);
    char a[512], b[512];
    int line = 0;
    while (fgets(b, sizeof(b), t)) {
        line++;
        if (fgets(a, sizeof(a), f) && strcmp(a, b) == 0) continue;
        fprintf(stderr, "FAIL: line %d of tests/vectors/kdctl1.txt differs\n  %s", line, b);
        exit(1);
    }
    CHECK(!fgets(a, sizeof(a), f));
    fclose(f);
    fclose(t);
}

int main(int argc, char **argv) {
    CHECK(CRYPTO_set_mem_functions(mem_get, mem_again, mem_put) == 1);
    const int r = ctl_crypto_new(&C);
    CHECK(C && (r == CTL_OK || r == CTL_ERR_NO_PQ));
    g_pq = ctl_crypto_has_pq(C);
    CHECK(g_pq == (r == CTL_OK));
    if (argc > 1 && strcmp(argv[1], "--print-vectors") == 0) {
        CHECK(g_pq);
        write_vectors(stdout);
        ctl_crypto_free(C);
        return 0;
    }
    printf("test_ctl_crypto\n");
    RUN(hashes);
    RUN(aead);
    RUN(contexts_wiped);
    RUN(random_bytes);
    RUN(p384);
    RUN(codes);
    RUN(tags);
    RUN(selftest);
    if (g_pq) {
        RUN(acvp_kem);
        RUN(kem_and_ephemeral);
        RUN(signatures);
        RUN(vectors);
    } else {
        RUN(no_pq);
        t_no_pq("ML-KEM, ML-DSA and the vectors");
    }
    ctl_crypto_free(C);
    ctl_crypto_free(NULL);
    printf("PASS: test_ctl_crypto\n");
    return 0;
}
