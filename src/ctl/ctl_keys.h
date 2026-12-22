#ifndef CTL_KEYS_H
#define CTL_KEYS_H

/*
 * ctl_keys.h - KDCTL/1 cryptography: the primitives of suite 0x01, the transcripts and the key schedule (docs/kdctl1-spec.md 3, 6).
 *
 * Every algorithm is fetched at run time (EVP_*_fetch).  The version libcrypto or pkg-config reports is never used to decide anything:
 * a libcrypto without ML-KEM-1024 and ML-DSA-87 gives CTL_ERR_NO_PQ, and there is no fallback to classical algorithms (14.8).  The file
 * compiles against OpenSSL 3.0 and later.
 *
 * Functions return CTL_OK or a negative CTL_ERR_*.  Secrets on the stack are cleansed before return; a secret handed out is the caller's
 * to cleanse (6.8).  No key stays in the OpenSSL contexts that are used again and again.  One ctl_crypto_t belongs to one thread.
 */

#include <openssl/types.h>

#include "ctl_wire.h"

typedef struct ctl_crypto ctl_crypto_t;

/* CTL_OK, or CTL_ERR_NO_PQ: *out works, but every ML-KEM / ML-DSA function returns CTL_ERR_NO_PQ; CTL_ERR: *out is NULL */
int ctl_crypto_new(ctl_crypto_t **out);
void ctl_crypto_free(ctl_crypto_t *c);
bool ctl_crypto_has_pq(const ctl_crypto_t *c);

/* the private DRBG (6.7), and fresh kernel entropy for it with prediction resistance, before each handshake */
int ctl_rand(uint8_t *out, size_t n);
int ctl_rand_reseed(void);

typedef struct {
    const void *p;
    size_t n;
} ctl_iov_t;

/* H, HMAC-SHA-384, HKDF-SHA-384 (RFC 5869) and KL (3.2) */
int ctl_hash(ctl_crypto_t *c, const ctl_iov_t *v, size_t n, uint8_t out[CTL_HASH_LEN]);
int ctl_hash1(ctl_crypto_t *c, const void *p, size_t n, uint8_t out[CTL_HASH_LEN]);
/* a hash over data that comes in pieces; final frees it, and out may be NULL */
typedef struct evp_md_ctx_st ctl_hasher_t;
ctl_hasher_t *ctl_hasher_new(ctl_crypto_t *c);
int ctl_hasher_add(ctl_hasher_t *h, const void *p, size_t n);
int ctl_hasher_final(ctl_hasher_t *h, uint8_t *out);
int ctl_hmac(ctl_crypto_t *c, const uint8_t *key, size_t key_len, const void *p, size_t n, uint8_t out[CTL_HASH_LEN]);
int ctl_hkdf_extract(ctl_crypto_t *c, const void *salt, size_t salt_len, const void *ikm, size_t ikm_len, uint8_t prk[CTL_HASH_LEN]);
int ctl_kl(ctl_crypto_t *c, const uint8_t secret[CTL_HASH_LEN], const char *label, const uint8_t *ctx, size_t ctx_len, uint8_t *out, size_t len);

/* AES-256-GCM: out = ciphertext and 16 bytes of tag; open needs in_len >= 16 and writes in_len - 16 bytes.  in == out is allowed. */
int ctl_seal(ctl_crypto_t *c, const uint8_t key[CTL_KEY_LEN], const uint8_t iv[CTL_IV_LEN], const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len, uint8_t *out);
int ctl_open(ctl_crypto_t *c, const uint8_t key[CTL_KEY_LEN], const uint8_t iv[CTL_IV_LEN], const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t in_len, uint8_t *out);
/* iv XOR (4 zero bytes || packet_number) (6.4) */
void ctl_data_nonce(const uint8_t iv[CTL_IV_LEN], uint64_t pn, uint8_t nonce[CTL_IV_LEN]);

/* --- ML-DSA-87, pure, hedged, with a context string (3.1, 3.3) ------------------------------------------------------------------------- */
#define CTL_CTX_HS1 "KDCTL-v1 HS1"
#define CTL_CTX_HS2 "KDCTL-v1 HS2"
#define CTL_CTX_EN1 "KDCTL-v1 EN1"
#define CTL_CTX_EN2 "KDCTL-v1 EN2"
#define CTL_CTX_ROT_OLD "KDCTL-v1 ROT-OLD"
#define CTL_CTX_ROT_NEW "KDCTL-v1 ROT-NEW"
#define CTL_FPR_LEN 16

typedef struct {
    EVP_PKEY *pkey;                              /* with the private part when it came from a seed */
    uint8_t pk[CTL_PK_LEN];
    uint8_t h[CTL_HASH_LEN];                     /* H(pk); its first 16 bytes are the fingerprint */
} ctl_sigkey_t;
int ctl_sig_from_seed(ctl_crypto_t *c, const uint8_t seed[CTL_SIGSEED_LEN], ctl_sigkey_t *k);
int ctl_sig_from_pub(ctl_crypto_t *c, const uint8_t pk[CTL_PK_LEN], ctl_sigkey_t *k);
void ctl_sig_free(ctl_sigkey_t *k);
int ctl_sign(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, uint8_t sig[CTL_SIG_LEN]);
/* CTL_OK: the signature is valid */
int ctl_verify(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, const uint8_t sig[CTL_SIG_LEN]);
/* 8 groups of 4 hexadecimal digits (1.5) */
#define CTL_FPR_TEXT 40
void ctl_fpr_text(const uint8_t fpr[CTL_FPR_LEN], char out[CTL_FPR_TEXT]);

/* --- key exchange ------------------------------------------------------------------------------------------------------------------------ */
int ctl_kem_gen(ctl_crypto_t *c, EVP_PKEY **key, uint8_t ek[CTL_EK_LEN]);
/* imports ek with the check of FIPS 203 7.2 (length, modulus) and encapsulates */
int ctl_kem_encap(ctl_crypto_t *c, const uint8_t ek[CTL_EK_LEN], uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]);
/* CTL_OK says nothing about ct: a tampered one gives a pseudorandom secret (FIPS 203 6.3, implicit rejection; 6.5) */
int ctl_kem_decap(ctl_crypto_t *c, EVP_PKEY *key, const uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]);

int ctl_p384_gen(ctl_crypto_t *c, EVP_PKEY **key, uint8_t x[CTL_X_LEN]);
/* the rules of 3.4; x_len is checked here so that no caller can forget it.  secret: 48 bytes, leading zeros kept. */
int ctl_p384_derive(ctl_crypto_t *c, EVP_PKEY *key, const uint8_t *x, size_t x_len, uint8_t secret[CTL_KEC_LEN]);

/* the ephemeral keys of an initiator, for one attempt */
typedef struct {
    EVP_PKEY *kem, *ec;
    uint8_t ek[CTL_EK_LEN], x[CTL_X_LEN];
} ctl_eph_t;
int ctl_eph_new(ctl_crypto_t *c, ctl_eph_t *e);
void ctl_eph_free(ctl_eph_t *e);

/* --- transcripts and key schedule (6.1 to 6.3) ---------------------------------------------------------------------------------------------- */
#define CTL_PROTO_H "KariDNS-CTRL/1 HS ML-KEM-1024+P-384 ML-DSA-87 AES-256-GCM SHA-384"
#define CTL_PROTO_E "KariDNS-CTRL/1 EN ML-KEM-1024+P-384 ML-DSA-87 AES-256-GCM SHA-384"

/* th1; body: the first 1,697 bytes of HS1 */
int ctl_th1(ctl_crypto_t *c, const uint8_t hdr[CTL_HDR_LEN], const uint8_t h_pk_i[CTL_HASH_LEN], const uint8_t h_pk_r[CTL_HASH_LEN], const uint8_t *body, uint8_t out[CTL_HASH_LEN]);
/* th2 (and e2, which has the same form): body2 = ct || x_R, 1,665 bytes */
int ctl_th2(ctl_crypto_t *c, const uint8_t th1[CTL_HASH_LEN], const uint8_t sig_i[CTL_SIG_LEN], const uint8_t hdr2[CTL_HDR_LEN], const uint8_t *body2, uint8_t out[CTL_HASH_LEN]);
/* H(prev || tail): th3 (params_R), th4 (sealed_R), e3 (params_R || locator || pk_R || name_R) and e4 (sealed_E2) */
int ctl_th_next(ctl_crypto_t *c, const uint8_t prev[CTL_HASH_LEN], const uint8_t *tail, size_t n, uint8_t out[CTL_HASH_LEN]);
/* e1; body: ek_I || x_I (1,665 bytes); plain: params_I || pk_I || name_I (2,688 bytes) */
int ctl_e1(ctl_crypto_t *c, const uint8_t hdr[CTL_HDR_LEN], const uint8_t fpr_r[CTL_FPR_LEN], const uint8_t *body, const uint8_t *plain, uint8_t out[CTL_HASH_LEN]);

/* PRK = Extract(salt, K_pq || K_ec); salt NULL: H(PROTO_H), else en_salt */
int ctl_prk(ctl_crypto_t *c, const uint8_t *en_salt, const uint8_t kpq[CTL_KPQ_LEN], const uint8_t kec[CTL_KEC_LEN], uint8_t prk[CTL_HASH_LEN]);
/* the key and the nonce of a sealed part: labels "hs2 key" / "hs2 iv", "en1 ..." or "en2 ..." */
int ctl_sealed_key(ctl_crypto_t *c, const uint8_t prk[CTL_HASH_LEN], uint8_t type, const uint8_t ctx[CTL_HASH_LEN], uint8_t key[CTL_KEY_LEN], uint8_t iv[CTL_IV_LEN]);

typedef struct {
    uint8_t i2r_key[CTL_KEY_LEN], i2r_iv[CTL_IV_LEN], r2i_key[CTL_KEY_LEN], r2i_iv[CTL_IV_LEN];
    uint8_t exp[CTL_HASH_LEN];
} ctl_traffic_t;
int ctl_traffic_keys(ctl_crypto_t *c, const uint8_t prk[CTL_HASH_LEN], const uint8_t th4[CTL_HASH_LEN], ctl_traffic_t *t);

/* the datagram tag (6.6) */
typedef struct {
    uint8_t i2r[CTL_HASH_LEN], r2i[CTL_HASH_LEN];
} ctl_ftk_t;
int ctl_ftk(ctl_crypto_t *c, const uint8_t h_pk_r[CTL_HASH_LEN], const uint8_t h_pk_i[CTL_HASH_LEN], const uint8_t locator[CTL_LOCATOR_LEN], ctl_ftk_t *k);
int ctl_tag_put(ctl_crypto_t *c, const uint8_t ftk[CTL_HASH_LEN], uint8_t *dgram, size_t signed_len);       /* writes the 16 bytes after signed_len */
bool ctl_tag_ok(ctl_crypto_t *c, const uint8_t ftk[CTL_HASH_LEN], const uint8_t *dgram, size_t signed_len);  /* constant time */

/* --- enrollment (6.3, 9.2) --------------------------------------------------------------------------------------------------------------------- */
#define CTL_CODE_SECRET 20
#define CTL_CODE_TEXT 72                         /* 64 characters of base32 in 8 groups of 8, 7 spaces, NUL */
typedef struct {
    uint8_t prk_e[CTL_HASH_LEN], en_salt[CTL_HASH_LEN];
    uint8_t eid[CTL_LOCATOR_LEN];
    ctl_ftk_t ftk;
} ctl_enroll_keys_t;
int ctl_enroll_keys(ctl_crypto_t *c, const uint8_t secret[CTL_CODE_SECRET], ctl_enroll_keys_t *k);
/* en1_key's context: H(HDR(EN1) || ek_I || x_I) */
int ctl_en1_ctx(ctl_crypto_t *c, const uint8_t hdr[CTL_HDR_LEN], const uint8_t *body, uint8_t out[CTL_HASH_LEN]);
int ctl_code_put(ctl_crypto_t *c, const uint8_t secret[CTL_CODE_SECRET], const uint8_t fpr_r[CTL_FPR_LEN], char out[CTL_CODE_TEXT]);
/* reads what a person typed: spaces, '-' and lower case are accepted; the last 3 bytes find typing errors */
int ctl_code_get(ctl_crypto_t *c, const char *text, uint8_t secret[CTL_CODE_SECRET], uint8_t fpr_r[CTL_FPR_LEN]);

/* --- rotation (10.1): m = H(EXP || role || H(pk_old) || H(pk_new) || H(pk_other)) ------------------------------------------------------------------- */
#define CTL_ROLE_PEER 0x01
#define CTL_ROLE_SERVER 0x02
int ctl_rot_m(ctl_crypto_t *c, const uint8_t exp[CTL_HASH_LEN], uint8_t role, const uint8_t h_old[CTL_HASH_LEN], const uint8_t h_new[CTL_HASH_LEN], const uint8_t h_other[CTL_HASH_LEN], uint8_t m[CTL_HASH_LEN]);

#endif
