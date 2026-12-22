/*
 * ctl_selftest.c - known-answer tests before the start (docs/kdctl1-spec.md 14.8).  See ctl_selftest.h.
 */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>

#include "ctl_selftest.h"
#include "ctl_selftest_vec.h"

#define P_SEED "seed"
#define P_IKME "ikme"                            /* testing only (EVP_KEM-ML-KEM(7)) */
#define P_CONTEXT "context-string"
#define P_DETERMINISTIC "deterministic"

/* --- operations with chosen randomness ------------------------------------------------------------------------------------------------------- */

int ctl_test_sign(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, uint8_t sig[CTL_SIG_LEN]) {
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    int one = 1;
    OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(P_CONTEXT, (void *)context, strlen(context)), OSSL_PARAM_construct_int(P_DETERMINISTIC, &one), OSSL_PARAM_construct_end() };
    EVP_MD_CTX *x = EVP_MD_CTX_new();
    size_t n = CTL_SIG_LEN;
    const bool ok = x && EVP_DigestSignInit_ex(x, NULL, NULL, NULL, NULL, k->pkey, params) == 1 && EVP_DigestSign(x, sig, &n, m, CTL_HASH_LEN) == 1 && n == CTL_SIG_LEN;
    EVP_MD_CTX_free(x);
    ERR_clear_error();
    return ok ? CTL_OK : CTL_ERR;
}

int ctl_test_kem(ctl_crypto_t *c, const uint8_t seed[64], const uint8_t ikme[32], EVP_PKEY **key, uint8_t ek[CTL_EK_LEN], uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]) {
    *key = NULL;
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    OSSL_PARAM ps[] = { OSSL_PARAM_construct_octet_string(P_SEED, (void *)seed, 64), OSSL_PARAM_construct_end() };
    OSSL_PARAM pe[] = { OSSL_PARAM_construct_octet_string(P_IKME, (void *)ikme, 32), OSSL_PARAM_construct_end() };
    EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-1024", NULL);
    size_t n = 0, cl = CTL_CT_LEN, sl = CTL_KPQ_LEN;
    bool ok = g && EVP_PKEY_keygen_init(g) == 1 && EVP_PKEY_CTX_set_params(g, ps) == 1 && EVP_PKEY_generate(g, key) == 1
              && EVP_PKEY_get_octet_string_param(*key, OSSL_PKEY_PARAM_PUB_KEY, ek, CTL_EK_LEN, &n) == 1 && n == CTL_EK_LEN;
    EVP_PKEY_CTX *x = ok ? EVP_PKEY_CTX_new_from_pkey(NULL, *key, NULL) : NULL;
    ok = x && EVP_PKEY_encapsulate_init(x, pe) == 1 && EVP_PKEY_encapsulate(x, ct, &cl, ss, &sl) == 1 && cl == CTL_CT_LEN && sl == CTL_KPQ_LEN;
    EVP_PKEY_CTX_free(x);
    EVP_PKEY_CTX_free(g);
    ERR_clear_error();
    return ok ? CTL_OK : CTL_ERR;
}

int ctl_test_p384(const uint8_t priv[CTL_KEC_LEN], EVP_PKEY **key, uint8_t x[CTL_X_LEN]) {
    char group[] = "P-384";
    uint8_t native[CTL_KEC_LEN];
    *key = NULL;
    EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_secp384r1);
    EC_POINT *p = g ? EC_POINT_new(g) : NULL;
    BIGNUM *k = BN_bin2bn(priv, CTL_KEC_LEN, NULL);
    bool ok = p && k && EC_POINT_mul(g, p, k, NULL, NULL, NULL) == 1 && EC_POINT_point2oct(g, p, POINT_CONVERSION_UNCOMPRESSED, x, CTL_X_LEN, NULL) == CTL_X_LEN
              && BN_bn2nativepad(k, native, sizeof(native)) == (int)sizeof(native);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, native, sizeof(native)),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, x, CTL_X_LEN),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_CTX *f = ok ? EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL) : NULL;
    ok = f && EVP_PKEY_fromdata_init(f) == 1 && EVP_PKEY_fromdata(f, key, EVP_PKEY_KEYPAIR, params) == 1;
    EVP_PKEY_CTX_free(f);
    BN_free(k);
    EC_POINT_free(p);
    EC_GROUP_free(g);
    ERR_clear_error();
    return ok ? CTL_OK : CTL_ERR;
}

/* --- a whole handshake from fixed inputs --------------------------------------------------------------------------------------------------------- */

const ctl_vec_in_t CTL_VEC1 = {
    .sig_seed_i = { 0x01, 0x11, 0x21, 0x31 }, .sig_seed_r = { 0x02, 0x12, 0x22, 0x32 }, .kem_seed = { 0x03, 0x13, 0x23, 0x33 }, .ikme = { 0x04, 0x14, 0x24, 0x34 },
    .ec_i = { 0x05, 0x15, 0x25, 0x35 }, .ec_r = { 0x06, 0x16, 0x26, 0x36 }, .locator = { 0x07, 0x17, 0x27, 0x37 }, .hs_id = { 0x08, 0x18, 0x28, 0x38 },
    .code = { 0x09, 0x19, 0x29, 0x39 }, .timestamp = 1798761600000000ULL, .index_i = 0x0a1a2a3a, .index_r = 0x0b1b2b3b, .name_i = "webadmin1", .name_r = "ns1",
};

#define TRY(x) do { if (r == CTL_OK) r = (x); } while (0)

/* EN1 as far as it differs from HS1 */
static int en1_make(ctl_crypto_t *c, const ctl_vec_in_t *in, const uint8_t hdr[CTL_HDR_LEN], const ctl_params_t *p, const ctl_sigkey_t *ki, const ctl_sigkey_t *kr, ctl_vec_out_t *o, uint8_t sig[CTL_SIG_LEN]) {
    static uint8_t plain[CTL_E1_PLAIN_LEN];
    uint8_t ctx[CTL_HASH_LEN];
    ctl_params_put(plain, p);
    memcpy(plain + CTL_E1_OFF_PK, ki->pk, CTL_PK_LEN);
    int r = ctl_name_put(plain + CTL_E1_OFF_NAME, in->name_i);
    TRY(ctl_e1(c, hdr, kr->h, o->body1, plain, o->th[0]));
    TRY(ctl_test_sign(c, ki, o->th[0], CTL_CTX_EN1, sig));
    memcpy(plain + CTL_E1_OFF_SIG, sig, CTL_SIG_LEN);
    TRY(ctl_en1_ctx(c, hdr, o->body1, ctx));
    TRY(ctl_sealed_key(c, o->en.prk_e, CTL_EN1, ctx, o->key1, o->iv1));
    TRY(ctl_seal(c, o->key1, o->iv1, hdr, CTL_HDR_LEN, plain, sizeof(plain), o->body1 + CTL_OFF_REST));
    return r;
}

int ctl_vec_make(ctl_crypto_t *c, const ctl_vec_in_t *in, bool enroll, ctl_vec_out_t *o) {
    static uint8_t plain[CTL_E2_PLAIN_LEN];
    const size_t off = enroll ? CTL_E2_OFF_SIG : CTL_PARAMS_LEN, sealed = off + CTL_SIG_LEN + CTL_AEAD_TAG;
    uint8_t h1[CTL_HDR_LEN], h2[CTL_HDR_LEN], sig[CTL_SIG_LEN], back[CTL_KEC_LEN];
    ctl_sigkey_t ki = { .pkey = NULL }, kr = { .pkey = NULL };
    EVP_PKEY *kem = NULL, *ei = NULL, *er = NULL;
    ctl_params_t pi, pr;
    memset(o, 0, sizeof(*o));
    ctl_params_default(&pi, false, in->index_i);
    ctl_params_default(&pr, true, in->index_r);
    int r = ctl_sig_from_seed(c, in->sig_seed_i, &ki);
    TRY(ctl_sig_from_seed(c, in->sig_seed_r, &kr));
    TRY(ctl_test_kem(c, in->kem_seed, in->ikme, &kem, o->body1, o->body2, o->kpq));
    TRY(ctl_test_p384(in->ec_i, &ei, o->body1 + CTL_OFF_X));
    TRY(ctl_test_p384(in->ec_r, &er, o->body2 + CTL_OFF_X));
    TRY(ctl_p384_derive(c, er, o->body1 + CTL_OFF_X, CTL_X_LEN, o->kec));
    TRY(ctl_p384_derive(c, ei, o->body2 + CTL_OFF_X, CTL_X_LEN, back));
    if (r == CTL_OK && memcmp(back, o->kec, sizeof(back)) != 0) r = CTL_ERR;
    if (enroll) TRY(ctl_enroll_keys(c, in->code, &o->en));
    if (!enroll) TRY(ctl_ftk(c, kr.h, ki.h, in->locator, &o->ftk));
    if (enroll) o->ftk = o->en.ftk;
    const uint8_t *loc = enroll ? o->en.eid : in->locator;
    ctl_hdr(h1, enroll ? CTL_EN1 : CTL_HS1, in->timestamp, loc, in->hs_id);
    ctl_hdr(h2, enroll ? CTL_EN2 : CTL_HS2, in->timestamp, loc, in->hs_id);
    if (enroll) {
        TRY(en1_make(c, in, h1, &pi, &ki, &kr, o, sig));
    } else {
        ctl_params_put(o->body1 + CTL_OFF_REST, &pi);
        TRY(ctl_th1(c, h1, ki.h, kr.h, o->body1, o->th[0]));
        TRY(ctl_test_sign(c, &ki, o->th[0], CTL_CTX_HS1, sig));
        memcpy(o->body1 + CTL_HS1_OFF_SIG, sig, CTL_SIG_LEN);
    }
    TRY(ctl_th2(c, o->th[0], sig, h2, o->body2, o->th[1]));
    TRY(ctl_prk(c, enroll ? o->en.en_salt : NULL, o->kpq, o->kec, o->prk));
    TRY(ctl_sealed_key(c, o->prk, enroll ? CTL_EN2 : CTL_HS2, o->th[1], o->key2, o->iv2));
    ctl_params_put(plain, &pr);
    if (enroll) {
        memcpy(plain + CTL_E2_OFF_LOC, in->locator, CTL_LOCATOR_LEN);
        memcpy(plain + CTL_E2_OFF_PK, kr.pk, CTL_PK_LEN);
        TRY(ctl_name_put(plain + CTL_E2_OFF_NAME, in->name_r));
    }
    TRY(ctl_th_next(c, o->th[1], plain, off, o->th[2]));
    TRY(ctl_test_sign(c, &kr, o->th[2], enroll ? CTL_CTX_EN2 : CTL_CTX_HS2, plain + off));
    TRY(ctl_seal(c, o->key2, o->iv2, h2, sizeof(h2), plain, off + CTL_SIG_LEN, o->body2 + CTL_OFF_REST));
    TRY(ctl_th_next(c, o->th[1], o->body2 + CTL_OFF_REST, sealed, o->th[3]));
    TRY(ctl_traffic_keys(c, o->prk, o->th[3], &o->traffic));
    memcpy(o->pk_i, ki.pk, CTL_PK_LEN);
    memcpy(o->pk_r, kr.pk, CTL_PK_LEN);
    ctl_sig_free(&ki);
    ctl_sig_free(&kr);
    EVP_PKEY_free(kem);
    EVP_PKEY_free(ei);
    EVP_PKEY_free(er);
    return r;
}

/* --- known answers ---------------------------------------------------------------------------------------------------------------------------------- */

static bool classic_hashes(ctl_crypto_t *c) {
    uint8_t h[CTL_HASH_LEN], key[20], zero[CTL_KEY_LEN] = { 0 }, ct[32], pt[16];
    memset(key, 0x0b, sizeof(key));
    if (ctl_hash1(c, "abc", 3, h) != CTL_OK || memcmp(h, KAT_SHA384_ABC, sizeof(h)) != 0) return false;
    if (ctl_hmac(c, key, sizeof(key), "Hi There", 8, h) != CTL_OK || memcmp(h, KAT_HMAC384, sizeof(h)) != 0) return false;
    if (ctl_hkdf_extract(c, "KDCTL-v1 frag", 13, "abc", 3, h) != CTL_OK || ctl_kl(c, h, "i2r", (const uint8_t *)"abc", 3, h, sizeof(h)) != CTL_OK
        || memcmp(h, KAT_HKDF384, sizeof(h)) != 0) return false;
    if (ctl_seal(c, zero, zero, NULL, 0, zero, 16, ct) != CTL_OK || memcmp(ct, KAT_GCM, sizeof(ct)) != 0) return false;
    if (ctl_open(c, zero, zero, NULL, 0, ct, sizeof(ct), pt) != CTL_OK || memcmp(pt, zero, sizeof(pt)) != 0) return false;
    ct[0] ^= 1;
    return ctl_open(c, zero, zero, NULL, 0, ct, sizeof(ct), pt) != CTL_OK;
}

static bool p384_answer(ctl_crypto_t *c, const uint8_t *priv, const uint8_t *peer, const uint8_t *shared) {
    EVP_PKEY *k;
    uint8_t x[CTL_X_LEN], s[CTL_KEC_LEN];
    const bool ok = ctl_test_p384(priv, &k, x) == CTL_OK && ctl_p384_derive(c, k, peer, CTL_X_LEN, s) == CTL_OK && memcmp(s, shared, sizeof(s)) == 0;
    EVP_PKEY_free(k);
    return ok;
}

/* shares that must be refused (3.4) */
static bool p384_refuses(ctl_crypto_t *c) {
    static const uint8_t FIRST[] = { 0x02, 0x03, 0x06, 0x07, 0x00 };
    EVP_PKEY *k;
    uint8_t x[CTL_X_LEN], bad[CTL_X_LEN], s[CTL_KEC_LEN];
    if (ctl_test_p384(KAT_P384_I, &k, x) != CTL_OK) {
        EVP_PKEY_free(k);
        return false;
    }
    bool ok = true;
    for (size_t i = 0; i < sizeof(FIRST); i++) {
        memcpy(bad, KAT_P384_GR, sizeof(bad));
        bad[0] = FIRST[i];
        ok = ok && ctl_p384_derive(c, k, bad, sizeof(bad), s) != CTL_OK;
    }
    bad[0] = 0x06 | (KAT_P384_GR[CTL_X_LEN - 1] & 1);                    /* the hybrid form that is right */
    ok = ok && ctl_p384_derive(c, k, bad, sizeof(bad), s) != CTL_OK;
    memset(bad, 0, sizeof(bad));
    ok = ok && ctl_p384_derive(c, k, bad, sizeof(bad), s) != CTL_OK;
    bad[0] = 0x04;
    ok = ok && ctl_p384_derive(c, k, bad, sizeof(bad), s) != CTL_OK;     /* (0, 0) is not on the curve */
    memcpy(bad, KAT_P384_GR, sizeof(bad));
    bad[CTL_X_LEN - 1] ^= 1;                                             /* off the curve */
    ok = ok && ctl_p384_derive(c, k, bad, sizeof(bad), s) != CTL_OK;
    memcpy(bad, KAT_P384_OVER_P, sizeof(bad));                           /* a point of the curve, written with x + p */
    ok = ok && ctl_p384_derive(c, k, bad, sizeof(bad), s) != CTL_OK;
    ok = ok && ctl_p384_derive(c, k, KAT_P384_GR, CTL_X_LEN - 1, s) != CTL_OK && ctl_p384_derive(c, k, KAT_P384_GR, sizeof(KAT_P384_GR), s) == CTL_OK;
    EVP_PKEY_free(k);
    return ok;
}

static bool kem_answer(ctl_crypto_t *c) {
    EVP_PKEY *k;
    static uint8_t ek[CTL_EK_LEN], ct[CTL_CT_LEN];
    uint8_t ss[CTL_KPQ_LEN], back[CTL_KPQ_LEN], h[CTL_HASH_LEN];
    bool ok = ctl_test_kem(c, KAT_KEM_SEED, KAT_KEM_IKME, &k, ek, ct, ss) == CTL_OK && ctl_hash1(c, ek, sizeof(ek), h) == CTL_OK && memcmp(h, KAT_KEM_H_EK, sizeof(h)) == 0
              && ctl_hash1(c, ct, sizeof(ct), h) == CTL_OK && memcmp(h, KAT_KEM_H_CT, sizeof(h)) == 0 && memcmp(ss, KAT_KEM_SS, sizeof(ss)) == 0
              && ctl_kem_decap(c, k, ct, back) == CTL_OK && memcmp(back, ss, sizeof(ss)) == 0;
    ct[0] ^= 1;                                                          /* implicit rejection: success, with another secret (6.5) */
    ok = ok && ctl_kem_decap(c, k, ct, back) == CTL_OK && memcmp(back, ss, sizeof(ss)) != 0;
    memset(ek, 0xff, 3);                                                 /* coefficients of 4,095, above the modulus */
    ok = ok && ctl_kem_encap(c, ek, ct, back) != CTL_OK;
    EVP_PKEY_free(k);
    return ok;
}

static bool sig_answer(ctl_crypto_t *c) {
    static uint8_t sig[CTL_SIG_LEN];
    uint8_t m[CTL_HASH_LEN] = { 0x6d }, h[CTL_HASH_LEN];
    ctl_sigkey_t k, pub = { .pkey = NULL };
    bool ok = ctl_sig_from_seed(c, KAT_SIG_SEED, &k) == CTL_OK && memcmp(k.h, KAT_SIG_H_PK, sizeof(h)) == 0 && ctl_sig_from_pub(c, k.pk, &pub) == CTL_OK
              && ctl_test_sign(c, &k, m, CTL_CTX_HS1, sig) == CTL_OK && ctl_hash1(c, sig, sizeof(sig), h) == CTL_OK && memcmp(h, KAT_SIG_H_SIG, sizeof(h)) == 0
              && ctl_verify(c, &pub, m, CTL_CTX_HS1, sig) == CTL_OK && ctl_verify(c, &pub, m, CTL_CTX_HS2, sig) != CTL_OK;
    sig[100] ^= 1;
    ok = ok && ctl_verify(c, &pub, m, CTL_CTX_HS1, sig) != CTL_OK && ctl_sign(c, &k, m, CTL_CTX_HS1, sig) == CTL_OK && ctl_verify(c, &pub, m, CTL_CTX_HS1, sig) == CTL_OK;
    ctl_sig_free(&k);
    ctl_sig_free(&pub);
    return ok;
}

/* EXP depends on every transcript, on both secrets and on every signature before it */
static bool schedule_answer(ctl_crypto_t *c, bool enroll, const uint8_t *exp) {
    ctl_vec_out_t *o = OPENSSL_malloc(sizeof(*o));
    const bool ok = o && ctl_vec_make(c, &CTL_VEC1, enroll, o) == CTL_OK && memcmp(o->traffic.exp, exp, CTL_HASH_LEN) == 0;
    OPENSSL_free(o);
    return ok;
}

int ctl_selftest(ctl_crypto_t *c, const char **what) {
    *what = "SHA-384, HMAC, HKDF or AES-256-GCM";
    if (!classic_hashes(c)) return CTL_ERR;
    *what = "ECDH P-384 (RFC 5903 8.2)";
    if (!p384_answer(c, KAT_P384_I, KAT_P384_GR, KAT_P384_SHARED)) return CTL_ERR;
    *what = "ECDH P-384: leading zero byte";
    if (!p384_answer(c, KAT_P384_Z_I, KAT_P384_Z_GR, KAT_P384_Z_SHARED) || KAT_P384_Z_SHARED[0] != 0) return CTL_ERR;
    *what = "ECDH P-384: a share that must be refused";
    if (!p384_refuses(c)) return CTL_ERR;
    *what = "ML-KEM-1024 and ML-DSA-87 (OpenSSL 3.5 or later is needed)";
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    *what = "ML-KEM-1024";
    if (!kem_answer(c)) return CTL_ERR;
    *what = "ML-DSA-87";
    if (!sig_answer(c)) return CTL_ERR;
    *what = "the key schedule of a handshake";
    if (!schedule_answer(c, false, KAT_VEC1_HS_EXP)) return CTL_ERR;
    *what = "the key schedule of an enrollment";
    if (!schedule_answer(c, true, KAT_VEC1_EN_EXP)) return CTL_ERR;
    *what = NULL;
    return CTL_OK;
}
