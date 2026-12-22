#ifndef CTL_SELFTEST_H
#define CTL_SELFTEST_H

/*
 * ctl_selftest.h - known answers for the primitives and the key schedule, checked before the endpoint starts (docs/kdctl1-spec.md 14.8).
 *
 * This is the only place in src/ctl/ where randomness can be chosen: `ikme` for ML-KEM and `deterministic` for ML-DSA (6.7).
 * ctl_vec_make() also produces the vectors in tests/vectors/kdctl1.txt.
 */

#include "ctl_keys.h"

/* everything that is random or configured in one handshake */
typedef struct {
    uint8_t sig_seed_i[CTL_SIGSEED_LEN], sig_seed_r[CTL_SIGSEED_LEN];
    uint8_t kem_seed[64];                        /* d || z of the initiator's ML-KEM key */
    uint8_t ikme[32];                            /* the randomness of the encapsulation */
    uint8_t ec_i[CTL_KEC_LEN], ec_r[CTL_KEC_LEN];         /* P-384 private keys */
    uint8_t locator[CTL_LOCATOR_LEN], hs_id[CTL_HSID_LEN];         /* EN: locator is the one that EN2 brings */
    uint8_t code[CTL_CODE_SECRET];               /* EN */
    uint64_t timestamp;
    uint32_t index_i, index_r;
    const char *name_i, *name_r;                 /* EN */
} ctl_vec_in_t;

typedef struct {
    uint8_t pk_i[CTL_PK_LEN], pk_r[CTL_PK_LEN];
    uint8_t kpq[CTL_KPQ_LEN], kec[CTL_KEC_LEN];
    uint8_t th[4][CTL_HASH_LEN];                 /* th1 to th4, or e1 to e4 */
    uint8_t prk[CTL_HASH_LEN];
    uint8_t key1[CTL_KEY_LEN], iv1[CTL_IV_LEN];  /* en1_key, en1_iv */
    uint8_t key2[CTL_KEY_LEN], iv2[CTL_IV_LEN];  /* hs2_* or en2_* */
    ctl_enroll_keys_t en;
    ctl_ftk_t ftk;
    ctl_traffic_t traffic;
    uint8_t body1[CTL_BODY_MAX], body2[CTL_BODY_MAX];
} ctl_vec_out_t;
int ctl_vec_make(ctl_crypto_t *c, const ctl_vec_in_t *in, bool enroll, ctl_vec_out_t *out);
extern const ctl_vec_in_t CTL_VEC1;              /* the inputs of vector 1 */

/* with chosen randomness, for tests */
int ctl_test_sign(ctl_crypto_t *c, const ctl_sigkey_t *k, const uint8_t m[CTL_HASH_LEN], const char *context, uint8_t sig[CTL_SIG_LEN]);
int ctl_test_kem(ctl_crypto_t *c, const uint8_t seed[64], const uint8_t ikme[32], EVP_PKEY **key, uint8_t ek[CTL_EK_LEN], uint8_t ct[CTL_CT_LEN], uint8_t ss[CTL_KPQ_LEN]);
int ctl_test_p384(const uint8_t priv[CTL_KEC_LEN], EVP_PKEY **key, uint8_t x[CTL_X_LEN]);

/* CTL_OK, or the first failure: *what names it.  CTL_ERR_NO_PQ: the classical part is right, and this libcrypto has no PQ. */
int ctl_selftest(ctl_crypto_t *c, const char **what);

#endif
