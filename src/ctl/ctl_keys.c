/*
 * ctl_keys.c - KDCTL/1 cryptography (docs/kdctl1-spec.md sections 3 and 6).  See ctl_keys.h.
 *
 * Read for this file: OpenSSL 3.5 EVP_KEM-ML-KEM(7), EVP_SIGNATURE-ML-DSA(7), EVP_PKEY-ML-KEM(7), EVP_PKEY-ML-DSA(7), EVP_PKEY_derive(3),
 * EVP_KDF-HKDF(7); FIPS 203 sections 6.3, 7.2, 7.3; FIPS 204 sections 3.4, 5.2, 5.3; RFC 5869 section 2; RFC 5903 section 8.2;
 * RFC 8446 sections 5.3 and 7.1.
 *
 * EVP_DigestSignInit_ex() / EVP_DigestVerifyInit_ex() with a NULL digest are the one-shot ML-DSA calls that OpenSSL 3.0 has as well;
 * EVP_PKEY_sign_message_init() came with 3.4.  Parameter names that 3.0 has no macro for are spelled out.
 */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "ctl_keys.h"

#define KEM_NAME "ML-KEM-1024"
#define SIG_NAME "ML-DSA-87"
#define P_SEED "seed"                            /* OSSL_PKEY_PARAM_ML_DSA_SEED */
#define P_CONTEXT "context-string"               /* OSSL_SIGNATURE_PARAM_CONTEXT_STRING */
#define KL_PREFIX "kdctl1 "

struct ctl_crypto {
    EVP_MD *md;
    EVP_MAC *mac;
    EVP_KDF *kdf;
    EVP_CIPHER *gcm;
    EVP_KEYEXCH *ecdh;
    EVP_KEM *kem;                                /* NULL: no PQ */
    EVP_SIGNATURE *sig;
    EVP_MD_CTX *md_ctx;
    EVP_MAC_CTX *mac_ctx;
    EVP_KDF_CTX *kdf_ctx;
    EVP_CIPHER_CTX *gcm_ctx;
    uint8_t h_proto_h[CTL_HASH_LEN], h_proto_e[CTL_HASH_LEN];
};

/* an OpenSSL error queue that nobody reads would only grow */
static int done(bool ok) {
    if (ok) return CTL_OK;
    ERR_clear_error();
    return CTL_ERR;
}

/* --- context ------------------------------------------------------------------------------------------------------------------------- */

void ctl_crypto_free(ctl_crypto_t *c) {
    if (!c) return;
    EVP_CIPHER_CTX_free(c->gcm_ctx);
    EVP_KDF_CTX_free(c->kdf_ctx);
    EVP_MAC_CTX_free(c->mac_ctx);
    EVP_MD_CTX_free(c->md_ctx);
    EVP_SIGNATURE_free(c->sig);
    EVP_KEM_free(c->kem);
    EVP_KEYEXCH_free(c->ecdh);
    EVP_CIPHER_free(c->gcm);
    EVP_KDF_free(c->kdf);
    EVP_MAC_free(c->mac);
    EVP_MD_free(c->md);
    OPENSSL_free(c);
}

int ctl_crypto_new(ctl_crypto_t **out) {
    *out = NULL;
    ctl_crypto_t *c = OPENSSL_zalloc(sizeof(*c));
    if (!c) return CTL_ERR;
    c->md = EVP_MD_fetch(NULL, "SHA2-384", NULL);
    c->mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    c->kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    c->gcm = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    c->ecdh = EVP_KEYEXCH_fetch(NULL, "ECDH", NULL);
    c->md_ctx = EVP_MD_CTX_new();
    c->mac_ctx = c->mac ? EVP_MAC_CTX_new(c->mac) : NULL;
    c->kdf_ctx = c->kdf ? EVP_KDF_CTX_new(c->kdf) : NULL;
    c->gcm_ctx = EVP_CIPHER_CTX_new();
    if (!c->md || !c->gcm || !c->ecdh || !c->md_ctx || !c->mac_ctx || !c->kdf_ctx || !c->gcm_ctx
        || ctl_hash1(c, CTL_PROTO_H, sizeof(CTL_PROTO_H) - 1, c->h_proto_h) != CTL_OK
        || ctl_hash1(c, CTL_PROTO_E, sizeof(CTL_PROTO_E) - 1, c->h_proto_e) != CTL_OK) {
        ctl_crypto_free(c);
        return done(false);
    }
    c->kem = EVP_KEM_fetch(NULL, KEM_NAME, NULL);
    c->sig = EVP_SIGNATURE_fetch(NULL, SIG_NAME, NULL);
    ERR_clear_error();
    *out = c;
    return ctl_crypto_has_pq(c) ? CTL_OK : CTL_ERR_NO_PQ;
}

bool ctl_crypto_has_pq(const ctl_crypto_t *c) { return c->kem != NULL && c->sig != NULL; }

int ctl_rand(uint8_t *out, size_t n) { return done(RAND_priv_bytes(out, (int)n) == 1); }

int ctl_rand_reseed(void) {
    EVP_RAND_CTX *r = RAND_get0_private(NULL);
    return done(r && EVP_RAND_reseed(r, 1, NULL, 0, NULL, 0) == 1);
}

/* --- hash, HMAC, HKDF --------------------------------------------------------------------------------------------------------------------- */

int ctl_hash(ctl_crypto_t *c, const ctl_iov_t *v, size_t n, uint8_t out[CTL_HASH_LEN]) {
    bool ok = EVP_DigestInit_ex2(c->md_ctx, c->md, NULL) == 1;
    for (size_t i = 0; ok && i < n; i++) ok = EVP_DigestUpdate(c->md_ctx, v[i].p, v[i].n) == 1;
    unsigned len = 0;
    return done(ok && EVP_DigestFinal_ex(c->md_ctx, out, &len) == 1 && len == CTL_HASH_LEN);
}

int ctl_hash1(ctl_crypto_t *c, const void *p, size_t n, uint8_t out[CTL_HASH_LEN]) {
    const ctl_iov_t v = { p, n };
    return ctl_hash(c, &v, 1, out);
}

ctl_hasher_t *ctl_hasher_new(ctl_crypto_t *c) {
    EVP_MD_CTX *h = EVP_MD_CTX_new();
    if (h && EVP_DigestInit_ex2(h, c->md, NULL) == 1) return h;
    EVP_MD_CTX_free(h);
    done(false);
    return NULL;
}

int ctl_hasher_add(ctl_hasher_t *h, const void *p, size_t n) { return done(EVP_DigestUpdate(h, p, n) == 1); }

int ctl_hasher_final(ctl_hasher_t *h, uint8_t *out) {
    const bool ok = !out || (h && EVP_DigestFinal_ex(h, out, NULL) == 1);
    EVP_MD_CTX_free(h);
    return done(ok);
}

/* The contexts live as long as the process and keep the last key: raw, as a key schedule, or as hash states.  A new key of zeros takes the place of all
 * that inside the memory they have (6.8).  Should OpenSSL refuse it, the context is emptied, which frees and cleanses the memory. */
static const uint8_t NO_KEY[CTL_HASH_LEN];

static void mac_wipe(ctl_crypto_t *c) {
    if (!c->mac_ctx || EVP_MAC_init(c->mac_ctx, NO_KEY, sizeof(NO_KEY), NULL) == 1) return;
    EVP_MAC_CTX_free(c->mac_ctx);
    c->mac_ctx = EVP_MAC_CTX_new(c->mac);
}

int ctl_hmac(ctl_crypto_t *c, const uint8_t *key, size_t key_len, const void *p, size_t n, uint8_t out[CTL_HASH_LEN]) {
    char digest[] = "SHA2-384";
    OSSL_PARAM params[] = { OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0), OSSL_PARAM_construct_end() };
    size_t len = 0;
    const bool ok = c->mac_ctx && EVP_MAC_init(c->mac_ctx, key, key_len, params) == 1 && EVP_MAC_update(c->mac_ctx, p, n) == 1
                    && EVP_MAC_final(c->mac_ctx, out, &len, CTL_HASH_LEN) == 1 && len == CTL_HASH_LEN;
    mac_wipe(c);
    return done(ok);
}

static int hkdf(ctl_crypto_t *c, int mode, const void *key, size_t key_len, const char *aux_name, const void *aux, size_t aux_len, uint8_t *out, size_t len) {
    char digest[] = "SHA2-384";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key, key_len),
        OSSL_PARAM_construct_octet_string(aux_name, (void *)aux, aux_len),
        OSSL_PARAM_construct_end(),
    };
    EVP_KDF_CTX_reset(c->kdf_ctx);
    const bool ok = EVP_KDF_derive(c->kdf_ctx, out, len, params) == 1;
    EVP_KDF_CTX_reset(c->kdf_ctx);                                       /* no copy of the key stays */
    return done(ok);
}

int ctl_hkdf_extract(ctl_crypto_t *c, const void *salt, size_t salt_len, const void *ikm, size_t ikm_len, uint8_t prk[CTL_HASH_LEN]) {
    return hkdf(c, EVP_KDF_HKDF_MODE_EXTRACT_ONLY, ikm, ikm_len, OSSL_KDF_PARAM_SALT, salt, salt_len, prk, CTL_HASH_LEN);
}

int ctl_kl(ctl_crypto_t *c, const uint8_t secret[CTL_HASH_LEN], const char *label, const uint8_t *ctx, size_t ctx_len, uint8_t *out, size_t len) {
    uint8_t info[2 + 1 + 255 + 1 + 255];
    const size_t ll = sizeof(KL_PREFIX) - 1 + strlen(label);
    if (ll > 255 || ctx_len > 255 || len > UINT16_MAX) return CTL_ERR;
    size_t o = 0;
    ctl_put16(info, (uint16_t)len);
    o = 2;
    info[o++] = (uint8_t)ll;
    memcpy(info + o, KL_PREFIX, sizeof(KL_PREFIX) - 1);
    memcpy(info + o + sizeof(KL_PREFIX) - 1, label, ll - (sizeof(KL_PREFIX) - 1));
    o += ll;
    info[o++] = (uint8_t)ctx_len;
    if (ctx_len) memcpy(info + o, ctx, ctx_len);
    o += ctx_len;
    return hkdf(c, EVP_KDF_HKDF_MODE_EXPAND_ONLY, secret, CTL_HASH_LEN, OSSL_KDF_PARAM_INFO, info, o, out, len);
}

/* --- AEAD ----------------------------------------------------------------------------------------------------------------------------------- */

/* An init that names the cipher again would free the context's memory and allocate it anew for every packet, so it is named only while the context has none. */
static const EVP_CIPHER *gcm_once(const ctl_crypto_t *c) { return EVP_CIPHER_CTX_get0_cipher(c->gcm_ctx) ? NULL : c->gcm; }

static void gcm_wipe(ctl_crypto_t *c) {                                  /* see mac_wipe() */
    if (EVP_EncryptInit_ex2(c->gcm_ctx, gcm_once(c), NO_KEY, NO_KEY, NULL) != 1) EVP_CIPHER_CTX_reset(c->gcm_ctx);
}

int ctl_seal(ctl_crypto_t *c, const uint8_t key[CTL_KEY_LEN], const uint8_t iv[CTL_IV_LEN], const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len, uint8_t *out) {
    int n = 0, last = 0;
    EVP_CIPHER_CTX *x = c->gcm_ctx;
    const bool ok = EVP_EncryptInit_ex2(x, gcm_once(c), key, iv, NULL) == 1 && EVP_EncryptUpdate(x, NULL, &n, aad, (int)aad_len) == 1
                    && EVP_EncryptUpdate(x, out, &n, in, (int)in_len) == 1 && (size_t)n == in_len && EVP_EncryptFinal_ex(x, out + n, &last) == 1 && last == 0
                    && EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, CTL_AEAD_TAG, out + in_len) == 1;
    gcm_wipe(c);
    return done(ok);
}

int ctl_open(ctl_crypto_t *c, const uint8_t key[CTL_KEY_LEN], const uint8_t iv[CTL_IV_LEN], const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len, uint8_t *out) {
    if (in_len < CTL_AEAD_TAG) return CTL_ERR;
    const size_t len = in_len - CTL_AEAD_TAG;
    uint8_t tag[CTL_AEAD_TAG];
    memcpy(tag, in + len, sizeof(tag));
    int n = 0, last = 0;
    EVP_CIPHER_CTX *x = c->gcm_ctx;
    const bool ok = EVP_DecryptInit_ex2(x, gcm_once(c), key, iv, NULL) == 1 && EVP_DecryptUpdate(x, NULL, &n, aad, (int)aad_len) == 1
                    && EVP_DecryptUpdate(x, out, &n, in, (int)len) == 1 && (size_t)n == len
                    && EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, CTL_AEAD_TAG, tag) == 1 && EVP_DecryptFinal_ex(x, out + n, &last) == 1;
    gcm_wipe(c);
    if (!ok) OPENSSL_cleanse(out, len);                                  /* nobody sees bytes that were not authenticated */
    return done(ok);
}

void ctl_data_nonce(const uint8_t iv[CTL_IV_LEN], uint64_t pn, uint8_t nonce[CTL_IV_LEN]) {
    uint8_t p[8];
    ctl_put64(p, pn);
    memcpy(nonce, iv, CTL_IV_LEN);
    for (int i = 0; i < 8; i++) nonce[4 + i] ^= p[i];
}

/* --- key objects ------------------------------------------------------------------------------------------------------------------------------ */

static EVP_PKEY *key_from_params(const char *type, int selection, OSSL_PARAM *params) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    if (!ctx || EVP_PKEY_fromdata_init(ctx) != 1 || EVP_PKEY_fromdata(ctx, &k, selection, params) != 1) k = NULL;
    EVP_PKEY_CTX_free(ctx);
    return k;
}

static bool pub_get(const EVP_PKEY *k, const char *name, uint8_t *out, size_t want) {
    size_t n = 0;
    return EVP_PKEY_get_octet_string_param(k, name, out, want, &n) == 1 && n == want;
}

/* --- ML-DSA-87 ---------------------------------------------------------------------------------------------------------------------------------- */

static int sig_finish(ctl_crypto_t *c, ctl_sigkey_t *k) {
    if (k->pkey && pub_get(k->pkey, OSSL_PKEY_PARAM_PUB_KEY, k->pk, CTL_PK_LEN) && ctl_hash1(c, k->pk, CTL_PK_LEN, k->h) == CTL_OK) return CTL_OK;
    ctl_sig_free(k);
    return done(false);
}

int ctl_sig_from_seed(ctl_crypto_t *c, const uint8_t seed[CTL_SIGSEED_LEN], ctl_sigkey_t *k) {
    memset(k, 0, sizeof(*k));
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(P_SEED, (void *)seed, CTL_SIGSEED_LEN), OSSL_PARAM_construct_end() };
    k->pkey = key_from_params(SIG_NAME, EVP_PKEY_KEYPAIR, params);
    return sig_finish(c, k);
}

int ctl_sig_from_pub(ctl_crypto_t *c, const uint8_t pk[CTL_PK_LEN], ctl_sigkey_t *k) {
    memset(k, 0, sizeof(*k));
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pk, CTL_PK_LEN), OSSL_PARAM_construct_end() };
    k->pkey = key_from_params(SIG_NAME, EVP_PKEY_PUBLIC_KEY, params);
    return sig_finish(c, k);
}

void ctl_sig_free(ctl_sigkey_t *k) {
    EVP_PKEY_free(k->pkey);
    memset(k, 0, sizeof(*k));
}

int ctl_sign(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, uint8_t sig[CTL_SIG_LEN]) {
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(P_CONTEXT, (void *)context, strlen(context)), OSSL_PARAM_construct_end() };
    EVP_MD_CTX *x = EVP_MD_CTX_new();
    size_t n = CTL_SIG_LEN;
    const bool ok = x && EVP_DigestSignInit_ex(x, NULL, NULL, NULL, NULL, k->pkey, params) == 1 && EVP_DigestSign(x, sig, &n, m, CTL_HASH_LEN) == 1 && n == CTL_SIG_LEN;
    EVP_MD_CTX_free(x);
    return done(ok);
}

int ctl_verify(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, const uint8_t sig[CTL_SIG_LEN]) {
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(P_CONTEXT, (void *)context, strlen(context)), OSSL_PARAM_construct_end() };
    EVP_MD_CTX *x = EVP_MD_CTX_new();
    const bool ok = x && EVP_DigestVerifyInit_ex(x, NULL, NULL, NULL, NULL, k->pkey, params) == 1 && EVP_DigestVerify(x, sig, CTL_SIG_LEN, m, CTL_HASH_LEN) == 1;
    EVP_MD_CTX_free(x);
    return done(ok);
}

void ctl_fpr_text(const uint8_t fpr[CTL_FPR_LEN], char out[CTL_FPR_TEXT]) {
    static const char HEX[] = "0123456789abcdef";
    size_t o = 0;
    for (int i = 0; i < CTL_FPR_LEN; i++) {
        if (i && i % 2 == 0) out[o++] = ' ';
        out[o++] = HEX[fpr[i] >> 4];
        out[o++] = HEX[fpr[i] & 15];
    }
    out[o] = '\0';
}

/* --- ML-KEM-1024 -------------------------------------------------------------------------------------------------------------------------------- */

int ctl_kem_gen(ctl_crypto_t *c, EVP_PKEY **key, uint8_t ek[CTL_EK_LEN]) {
    *key = NULL;
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    *key = EVP_PKEY_Q_keygen(NULL, NULL, KEM_NAME);
    if (*key && pub_get(*key, OSSL_PKEY_PARAM_PUB_KEY, ek, CTL_EK_LEN)) return CTL_OK;
    EVP_PKEY_free(*key);
    *key = NULL;
    return done(false);
}

int ctl_kem_encap(ctl_crypto_t *c, const uint8_t ek[CTL_EK_LEN], uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]) {
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)ek, CTL_EK_LEN), OSSL_PARAM_construct_end() };
    EVP_PKEY *pub = key_from_params(KEM_NAME, EVP_PKEY_PUBLIC_KEY, params);
    EVP_PKEY_CTX *x = pub ? EVP_PKEY_CTX_new_from_pkey(NULL, pub, NULL) : NULL;
    size_t cl = CTL_CT_LEN, sl = CTL_KPQ_LEN;
    const bool ok = x && EVP_PKEY_encapsulate_init(x, NULL) == 1 && EVP_PKEY_encapsulate(x, ct, &cl, ss, &sl) == 1 && cl == CTL_CT_LEN && sl == CTL_KPQ_LEN;
    EVP_PKEY_CTX_free(x);
    EVP_PKEY_free(pub);
    return done(ok);
}

int ctl_kem_decap(ctl_crypto_t *c, EVP_PKEY *key, const uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]) {
    if (!ctl_crypto_has_pq(c)) return CTL_ERR_NO_PQ;
    EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    size_t sl = CTL_KPQ_LEN;
    const bool ok = x && EVP_PKEY_decapsulate_init(x, NULL) == 1 && EVP_PKEY_decapsulate(x, ss, &sl, ct, CTL_CT_LEN) == 1 && sl == CTL_KPQ_LEN;
    EVP_PKEY_CTX_free(x);
    return done(ok);
}

/* --- P-384 (3.4) ----------------------------------------------------------------------------------------------------------------------------------- */

static bool share_ok(const uint8_t *x, size_t len) { return len == CTL_X_LEN && x[0] == 0x04; }

int ctl_p384_gen(ctl_crypto_t *c, EVP_PKEY **key, uint8_t x[CTL_X_LEN]) {
    (void)c;
    *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384");
    /* rule 8: the uncompressed form is asked for, and the own output is checked */
    if (*key && EVP_PKEY_set_utf8_string_param(*key, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, OSSL_PKEY_EC_POINT_CONVERSION_FORMAT_UNCOMPRESSED) == 1
        && pub_get(*key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, x, CTL_X_LEN) && share_ok(x, CTL_X_LEN)) return CTL_OK;
    EVP_PKEY_free(*key);
    *key = NULL;
    return done(false);
}

int ctl_p384_derive(ctl_crypto_t *c, EVP_PKEY *key, const uint8_t *x, size_t x_len, uint8_t secret[CTL_KEC_LEN]) {
    (void)c;
    if (!share_ok(x, x_len)) return CTL_ERR;                             /* rule 1: the length alone lets the hybrid forms 0x06 / 0x07 through */
    char group[] = "P-384";                                              /* rule 5: never from received data */
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)x, CTL_X_LEN),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY *peer = key_from_params("EC", EVP_PKEY_PUBLIC_KEY, params);        /* rule 3: coordinates below p, the point on the curve */
    EVP_PKEY_CTX *d = peer ? EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL) : NULL;
    size_t n = CTL_KEC_LEN;
    const bool ok = d && EVP_PKEY_derive_init(d) == 1 && EVP_PKEY_derive_set_peer(d, peer) == 1 && EVP_PKEY_derive(d, secret, &n) == 1
                    && n == CTL_KEC_LEN;                                 /* rule 6 */
    EVP_PKEY_CTX_free(d);
    EVP_PKEY_free(peer);
    if (!ok) OPENSSL_cleanse(secret, CTL_KEC_LEN);
    return done(ok);
}

int ctl_eph_new(ctl_crypto_t *c, ctl_eph_t *e) {
    memset(e, 0, sizeof(*e));
    int r = ctl_kem_gen(c, &e->kem, e->ek);
    if (r == CTL_OK) r = ctl_p384_gen(c, &e->ec, e->x);
    if (r != CTL_OK) ctl_eph_free(e);
    return r;
}

void ctl_eph_free(ctl_eph_t *e) {
    EVP_PKEY_free(e->kem);
    EVP_PKEY_free(e->ec);
    OPENSSL_cleanse(e, sizeof(*e));
}

/* --- transcripts -------------------------------------------------------------------------------------------------------------------------------------- */

int ctl_th1(ctl_crypto_t *c, const uint8_t hdr[CTL_HDR_LEN], const uint8_t h_pk_i[CTL_HASH_LEN], const uint8_t h_pk_r[CTL_HASH_LEN], const uint8_t *body, uint8_t out[CTL_HASH_LEN]) {
    const ctl_iov_t v[] = { { c->h_proto_h, CTL_HASH_LEN }, { hdr, CTL_HDR_LEN }, { h_pk_i, CTL_HASH_LEN }, { h_pk_r, CTL_HASH_LEN }, { body, CTL_HS1_OFF_SIG } };
    return ctl_hash(c, v, 5, out);
}

int ctl_th2(ctl_crypto_t *c, const uint8_t th1[CTL_HASH_LEN], const uint8_t sig_i[CTL_SIG_LEN], const uint8_t hdr2[CTL_HDR_LEN], const uint8_t *body2, uint8_t out[CTL_HASH_LEN]) {
    const ctl_iov_t v[] = { { th1, CTL_HASH_LEN }, { sig_i, CTL_SIG_LEN }, { hdr2, CTL_HDR_LEN }, { body2, CTL_OFF_REST } };
    return ctl_hash(c, v, 4, out);
}

int ctl_th_next(ctl_crypto_t *c, const uint8_t prev[CTL_HASH_LEN], const uint8_t *tail, size_t n, uint8_t out[CTL_HASH_LEN]) {
    const ctl_iov_t v[] = { { prev, CTL_HASH_LEN }, { tail, n } };
    return ctl_hash(c, v, 2, out);
}

int ctl_e1(ctl_crypto_t *c, const uint8_t hdr[CTL_HDR_LEN], const uint8_t fpr_r[CTL_FPR_LEN], const uint8_t *body, const uint8_t *plain, uint8_t out[CTL_HASH_LEN]) {
    const ctl_iov_t v[] = { { c->h_proto_e, CTL_HASH_LEN }, { hdr, CTL_HDR_LEN }, { fpr_r, CTL_FPR_LEN }, { body, CTL_OFF_REST }, { plain, CTL_E1_OFF_SIG } };
    return ctl_hash(c, v, 5, out);
}

/* --- key schedule --------------------------------------------------------------------------------------------------------------------------------------- */

int ctl_prk(ctl_crypto_t *c, const uint8_t *en_salt, const uint8_t kpq[CTL_KPQ_LEN], const uint8_t kec[CTL_KEC_LEN], uint8_t prk[CTL_HASH_LEN]) {
    uint8_t ikm[CTL_KPQ_LEN + CTL_KEC_LEN];
    memcpy(ikm, kpq, CTL_KPQ_LEN);                                       /* K_pq comes first (SP 800-56C, SP 800-227 4.6.2) */
    memcpy(ikm + CTL_KPQ_LEN, kec, CTL_KEC_LEN);
    const int r = ctl_hkdf_extract(c, en_salt ? en_salt : c->h_proto_h, CTL_HASH_LEN, ikm, sizeof(ikm), prk);
    OPENSSL_cleanse(ikm, sizeof(ikm));
    return r;
}

int ctl_sealed_key(ctl_crypto_t *c, const uint8_t prk[CTL_HASH_LEN], uint8_t type, const uint8_t ctx[CTL_HASH_LEN], uint8_t key[CTL_KEY_LEN], uint8_t iv[CTL_IV_LEN]) {
    const char *kl = type == CTL_HS2 ? "hs2 key" : type == CTL_EN1 ? "en1 key" : "en2 key";
    const char *il = type == CTL_HS2 ? "hs2 iv" : type == CTL_EN1 ? "en1 iv" : "en2 iv";
    const int r = ctl_kl(c, prk, kl, ctx, CTL_HASH_LEN, key, CTL_KEY_LEN);
    return r == CTL_OK ? ctl_kl(c, prk, il, ctx, CTL_HASH_LEN, iv, CTL_IV_LEN) : r;
}

int ctl_traffic_keys(ctl_crypto_t *c, const uint8_t prk[CTL_HASH_LEN], const uint8_t th4[CTL_HASH_LEN], ctl_traffic_t *t) {
    uint8_t s[CTL_HASH_LEN];
    bool ok = ctl_kl(c, prk, "i2r", th4, CTL_HASH_LEN, s, CTL_HASH_LEN) == CTL_OK && ctl_kl(c, s, "key", NULL, 0, t->i2r_key, CTL_KEY_LEN) == CTL_OK
              && ctl_kl(c, s, "iv", NULL, 0, t->i2r_iv, CTL_IV_LEN) == CTL_OK;
    ok = ok && ctl_kl(c, prk, "r2i", th4, CTL_HASH_LEN, s, CTL_HASH_LEN) == CTL_OK && ctl_kl(c, s, "key", NULL, 0, t->r2i_key, CTL_KEY_LEN) == CTL_OK
         && ctl_kl(c, s, "iv", NULL, 0, t->r2i_iv, CTL_IV_LEN) == CTL_OK;
    ok = ok && ctl_kl(c, prk, "export", th4, CTL_HASH_LEN, t->exp, CTL_HASH_LEN) == CTL_OK;
    OPENSSL_cleanse(s, sizeof(s));
    if (!ok) OPENSSL_cleanse(t, sizeof(*t));
    return ok ? CTL_OK : CTL_ERR;
}

static int ftk_pair(ctl_crypto_t *c, const uint8_t secret[CTL_HASH_LEN], const uint8_t locator[CTL_LOCATOR_LEN], ctl_ftk_t *k) {
    const int r = ctl_kl(c, secret, "frag i2r", locator, CTL_LOCATOR_LEN, k->i2r, CTL_HASH_LEN);
    return r == CTL_OK ? ctl_kl(c, secret, "frag r2i", locator, CTL_LOCATOR_LEN, k->r2i, CTL_HASH_LEN) : r;
}

int ctl_ftk(ctl_crypto_t *c, const uint8_t h_pk_r[CTL_HASH_LEN], const uint8_t h_pk_i[CTL_HASH_LEN], const uint8_t locator[CTL_LOCATOR_LEN], ctl_ftk_t *k) {
    static const char SALT[] = "KDCTL-v1 frag";
    uint8_t ikm[2 * CTL_HASH_LEN], ft[CTL_HASH_LEN];
    memcpy(ikm, h_pk_r, CTL_HASH_LEN);
    memcpy(ikm + CTL_HASH_LEN, h_pk_i, CTL_HASH_LEN);
    const int r = ctl_hkdf_extract(c, SALT, sizeof(SALT) - 1, ikm, sizeof(ikm), ft);
    return r == CTL_OK ? ftk_pair(c, ft, locator, k) : r;
}

int ctl_tag_put(ctl_crypto_t *c, const uint8_t ftk[CTL_HASH_LEN], uint8_t *dgram, size_t signed_len) {
    uint8_t mac[CTL_HASH_LEN];
    if (ctl_hmac(c, ftk, CTL_HASH_LEN, dgram, signed_len, mac) != CTL_OK) return CTL_ERR;
    memcpy(dgram + signed_len, mac, CTL_TAG_LEN);
    return CTL_OK;
}

bool ctl_tag_ok(ctl_crypto_t *c, const uint8_t ftk[CTL_HASH_LEN], const uint8_t *dgram, size_t signed_len) {
    uint8_t mac[CTL_HASH_LEN];
    return ctl_hmac(c, ftk, CTL_HASH_LEN, dgram, signed_len, mac) == CTL_OK && CRYPTO_memcmp(mac, dgram + signed_len, CTL_TAG_LEN) == 0;
}

/* --- enrollment ------------------------------------------------------------------------------------------------------------------------------------------------ */

int ctl_enroll_keys(ctl_crypto_t *c, const uint8_t secret[CTL_CODE_SECRET], ctl_enroll_keys_t *k) {
    const bool ok = ctl_hkdf_extract(c, c->h_proto_e, CTL_HASH_LEN, secret, CTL_CODE_SECRET, k->prk_e) == CTL_OK
                    && ctl_kl(c, k->prk_e, "enroll id", NULL, 0, k->eid, CTL_LOCATOR_LEN) == CTL_OK
                    && ctl_kl(c, k->prk_e, "en salt", NULL, 0, k->en_salt, CTL_HASH_LEN) == CTL_OK && ftk_pair(c, k->prk_e, k->eid, &k->ftk) == CTL_OK;
    if (!ok) OPENSSL_cleanse(k, sizeof(*k));
    return ok ? CTL_OK : CTL_ERR;
}

int ctl_en1_ctx(ctl_crypto_t *c, const uint8_t hdr[CTL_HDR_LEN], const uint8_t *body, uint8_t out[CTL_HASH_LEN]) {
    const ctl_iov_t v[] = { { hdr, CTL_HDR_LEN }, { body, CTL_OFF_REST } };
    return ctl_hash(c, v, 2, out);
}

#define CODE_RAW 40                              /* version 1, C 20, fpr_R 16, T3 of the hash of these 37 */
static const char B32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";   /* RFC 4648 section 6 */

int ctl_code_put(ctl_crypto_t *c, const uint8_t secret[CTL_CODE_SECRET], const uint8_t fpr_r[CTL_FPR_LEN], char out[CTL_CODE_TEXT]) {
    uint8_t raw[CODE_RAW], h[CTL_HASH_LEN];
    raw[0] = 1;
    memcpy(raw + 1, secret, CTL_CODE_SECRET);
    memcpy(raw + 1 + CTL_CODE_SECRET, fpr_r, CTL_FPR_LEN);
    const int r = ctl_hash1(c, raw, CODE_RAW - 3, h);
    EVP_MD_CTX_reset(c->md_ctx);                                         /* the last block stays in it, and that is the whole code */
    memcpy(raw + CODE_RAW - 3, h, 3);
    size_t o = 0;
    for (size_t g = 0; g < CODE_RAW / 5; g++) {                          /* 5 bytes are one group of 8 characters */
        uint64_t v = 0;
        for (size_t i = 0; i < 5; i++) v = v << 8 | raw[5 * g + i];
        if (g) out[o++] = ' ';
        for (int s = 35; s >= 0; s -= 5) out[o++] = B32[(v >> s) & 31];
        OPENSSL_cleanse(&v, sizeof(v));
    }
    out[o] = '\0';
    OPENSSL_cleanse(raw, sizeof(raw));
    if (r != CTL_OK) out[0] = '\0';
    return r;
}

int ctl_code_get(ctl_crypto_t *c, const char *text, uint8_t secret[CTL_CODE_SECRET], uint8_t fpr_r[CTL_FPR_LEN]) {
    uint8_t raw[CODE_RAW] = { 0 }, h[CTL_HASH_LEN];
    size_t n = 0;                                                        /* characters read, 5 bits each */
    bool ok = true;
    for (; ok && *text; text++) {
        char ch = *text;
        if (ch == ' ' || ch == '-' || ch == '\t' || ch == '\r' || ch == '\n') continue;
        if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 'a' + 'A');
        const char *p = strchr(B32, ch);
        if (!p || n == CODE_RAW * 8 / 5) {
            ok = false;
            break;
        }
        const unsigned v = (unsigned)(p - B32), bit = (unsigned)(n * 5);
        const unsigned w = v << (11 - bit % 8);                          /* the 5 bits inside the two bytes they can touch */
        raw[bit / 8] |= (uint8_t)(w >> 8);
        if (bit % 8 > 3) raw[bit / 8 + 1] |= (uint8_t)w;
        n++;
    }
    ok = ok && n == CODE_RAW * 8 / 5 && raw[0] == 1 && ctl_hash1(c, raw, CODE_RAW - 3, h) == CTL_OK && memcmp(h, raw + CODE_RAW - 3, 3) == 0;
    EVP_MD_CTX_reset(c->md_ctx);
    if (ok) {
        memcpy(secret, raw + 1, CTL_CODE_SECRET);
        memcpy(fpr_r, raw + 1 + CTL_CODE_SECRET, CTL_FPR_LEN);
    }
    OPENSSL_cleanse(raw, sizeof(raw));
    return ok ? CTL_OK : CTL_ERR;
}

int ctl_rot_m(ctl_crypto_t *c, const uint8_t exp[CTL_HASH_LEN], uint8_t role, const uint8_t h_old[CTL_HASH_LEN], const uint8_t h_new[CTL_HASH_LEN], const uint8_t h_other[CTL_HASH_LEN], uint8_t m[CTL_HASH_LEN]) {
    const ctl_iov_t v[] = { { exp, CTL_HASH_LEN }, { &role, 1 }, { h_old, CTL_HASH_LEN }, { h_new, CTL_HASH_LEN }, { h_other, CTL_HASH_LEN } };
    return ctl_hash(c, v, 5, m);
}
