#ifndef CTL_FAKE_PQ_H
#define CTL_FAKE_PQ_H

/*
 * ctl_fake_pq.h - src/ctl/ctl_keys.c with a toy in place of ML-KEM-1024 and ML-DSA-87, chosen at run time by `t_fake_pq`.
 *
 * OpenSSL before 3.5 has neither algorithm, and the state machines of the control channel have to be tested there too.  The toy has the right
 * sizes and the right behaviour (a changed signature is false, a changed ciphertext gives another secret, a bad encapsulation key is refused)
 * and no security at all.  The shipped sources have no such switch: a test that includes this file is linked WITHOUT ctl_keys.o, and gets the
 * real functions, under other names, from here.
 */
#define ctl_crypto_has_pq real_has_pq
#define ctl_sig_from_seed real_sig_from_seed
#define ctl_sig_from_pub real_sig_from_pub
#define ctl_sign real_sign
#define ctl_verify real_verify
#define ctl_kem_gen real_kem_gen
#define ctl_kem_encap real_kem_encap
#define ctl_kem_decap real_kem_decap
#define ctl_eph_new real_eph_new
#include "../src/ctl/ctl_keys.c"
#undef ctl_crypto_has_pq
#undef ctl_sig_from_seed
#undef ctl_sig_from_pub
#undef ctl_sign
#undef ctl_verify
#undef ctl_kem_gen
#undef ctl_kem_encap
#undef ctl_kem_decap
#undef ctl_eph_new

bool ctl_crypto_has_pq(const ctl_crypto_t *c);
int ctl_sig_from_seed(ctl_crypto_t *c, const uint8_t seed[CTL_SIGSEED_LEN], ctl_sigkey_t *k);
int ctl_sig_from_pub(ctl_crypto_t *c, const uint8_t pk[CTL_PK_LEN], ctl_sigkey_t *k);
int ctl_sign(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, uint8_t sig[CTL_SIG_LEN]);
int ctl_verify(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, const uint8_t sig[CTL_SIG_LEN]);
int ctl_kem_gen(ctl_crypto_t *c, EVP_PKEY **key, uint8_t ek[CTL_EK_LEN]);
int ctl_kem_encap(ctl_crypto_t *c, const uint8_t ek[CTL_EK_LEN], uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]);
int ctl_kem_decap(ctl_crypto_t *c, EVP_PKEY *key, const uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]);
int ctl_eph_new(ctl_crypto_t *c, ctl_eph_t *e);

static bool t_fake_pq;
static unsigned t_verifies;                      /* signature checks so far */
static unsigned t_crypto_fails;                  /* this many of the next calls of the toy fail */

static bool toy_fails(void) { return t_crypto_fails && t_crypto_fails-- > 0; }

/* the first `have` bytes decide the rest */
static void toy_fill(uint8_t *p, size_t have, size_t len) { for (size_t i = have; i < len; i++) p[i] = (uint8_t)(p[i % have] ^ i ^ (i >> 8)); }
static bool toy_filled(const uint8_t *p, size_t have, size_t len) {
    for (size_t i = have; i < len; i++) if (p[i] != (uint8_t)(p[i % have] ^ i ^ (i >> 8))) return false;
    return true;
}

bool ctl_crypto_has_pq(const ctl_crypto_t *c) { return t_fake_pq || real_has_pq(c); }

int ctl_sig_from_seed(ctl_crypto_t *c, const uint8_t seed[CTL_SIGSEED_LEN], ctl_sigkey_t *k) {
    if (!t_fake_pq) return real_sig_from_seed(c, seed, k);
    memset(k, 0, sizeof(*k));
    if (toy_fails()) return CTL_ERR;
    ctl_hash1(c, seed, CTL_SIGSEED_LEN, k->pk);
    toy_fill(k->pk, CTL_HASH_LEN, CTL_PK_LEN);
    return ctl_hash1(c, k->pk, CTL_PK_LEN, k->h);
}

int ctl_sig_from_pub(ctl_crypto_t *c, const uint8_t pk[CTL_PK_LEN], ctl_sigkey_t *k) {
    if (!t_fake_pq) return real_sig_from_pub(c, pk, k);
    memset(k, 0, sizeof(*k));
    memcpy(k->pk, pk, CTL_PK_LEN);
    return ctl_hash1(c, pk, CTL_PK_LEN, k->h);
}

static void toy_sig(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, const uint8_t *salt, uint8_t out[CTL_HASH_LEN]) {
    const ctl_iov_t v[] = { { k->h, CTL_HASH_LEN }, { context, strlen(context) }, { m, CTL_HASH_LEN }, { salt, 16 } };
    ctl_hash(c, v, 4, out);
}

int ctl_sign(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, uint8_t sig[CTL_SIG_LEN]) {
    if (!t_fake_pq) return real_sign(c, k, m, context, sig);
    if (toy_fails()) return CTL_ERR;
    ctl_rand(sig, 16);                           /* hedged: two signatures of one message differ */
    toy_sig(c, k, m, context, sig, sig + 16);
    toy_fill(sig, 64, CTL_SIG_LEN);
    return CTL_OK;
}

int ctl_verify(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, const uint8_t sig[CTL_SIG_LEN]) {
    uint8_t want[CTL_HASH_LEN];
    t_verifies++;
    if (!t_fake_pq) return real_verify(c, k, m, context, sig);
    toy_sig(c, k, m, context, sig, want);
    return memcmp(want, sig + 16, sizeof(want)) == 0 && toy_filled(sig, 64, CTL_SIG_LEN) ? CTL_OK : CTL_ERR;
}

/* the private key is an X25519 key object, because EVP_PKEY_free() has to work on it */
int ctl_kem_gen(ctl_crypto_t *c, EVP_PKEY **key, uint8_t ek[CTL_EK_LEN]) {
    if (!t_fake_pq) return real_kem_gen(c, key, ek);
    size_t n = 32;
    *key = toy_fails() ? NULL : EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    if (!*key || EVP_PKEY_get_raw_public_key(*key, ek, &n) != 1) return CTL_ERR;
    toy_fill(ek, 32, CTL_EK_LEN);
    return CTL_OK;
}

static int toy_secret(ctl_crypto_t *c, const uint8_t *pub, const uint8_t *ct, uint8_t ss[CTL_KPQ_LEN]) {
    uint8_t h[CTL_HASH_LEN];
    const ctl_iov_t v[] = { { pub, 32 }, { ct, CTL_CT_LEN } };
    if (ctl_hash(c, v, 2, h) != CTL_OK) return CTL_ERR;
    memcpy(ss, h, CTL_KPQ_LEN);
    return CTL_OK;
}

int ctl_kem_encap(ctl_crypto_t *c, const uint8_t ek[CTL_EK_LEN], uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]) {
    if (!t_fake_pq) return real_kem_encap(c, ek, ct, ss);
    if (toy_fails() || !toy_filled(ek, 32, CTL_EK_LEN) || ctl_rand(ct, 32) != CTL_OK) return CTL_ERR;
    toy_fill(ct, 32, CTL_CT_LEN);
    return toy_secret(c, ek, ct, ss);
}

int ctl_kem_decap(ctl_crypto_t *c, EVP_PKEY *key, const uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]) {
    if (!t_fake_pq) return real_kem_decap(c, key, ct, ss);
    uint8_t pub[32];
    size_t n = sizeof(pub);
    return EVP_PKEY_get_raw_public_key(key, pub, &n) == 1 ? toy_secret(c, pub, ct, ss) : CTL_ERR;
}

int ctl_eph_new(ctl_crypto_t *c, ctl_eph_t *e) {
    if (!t_fake_pq) return real_eph_new(c, e);
    memset(e, 0, sizeof(*e));
    const int r = ctl_kem_gen(c, &e->kem, e->ek);
    if (r == CTL_OK && ctl_p384_gen(c, &e->ec, e->x) == CTL_OK) return CTL_OK;
    ctl_eph_free(e);
    return CTL_ERR;
}

#endif
