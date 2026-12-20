/*
 * dns_dnssec_alg.c - the DNSSEC algorithm table.  See dns_dnssec_alg.h.
 *
 * Sizes of the public key field and of the signature field:
 *   RSA (RFC 3110 section 2, RFC 5702 section 3): exponent length (1 octet, or 0 and 2 octets), exponent, modulus; the signature
 *       is as long as the modulus.  RFC 3110 allows moduli of 512 to 4096 bits (the examples of RFC 5702 section 6 are 512 and 1024 bits;
 *       the signer reads private keys of 1024 to 4096 bits and takes exponents up to 32 octets), so the key field is
 *       1 + 1 + 64 .. 1 + 32 + 512 octets and the signature 64 .. 512 octets.
 *   ECDSA (RFC 6605 section 4): P-256 64 and 64 octets, P-384 96 and 96 octets.
 *   EdDSA (RFC 8080 section 3): Ed25519 32 and 64 octets, Ed448 57 and 114 octets (RFC 8032).
 *   ML-DSA-44 (draft-westerbaan-dnssec-mldsa-04 sections 3, 4): 1312 and 2420 octets.
 */
#include "dns_dnssec_alg.h"

#define FIXED(p, s) (p), (p), (s), (s)
#define NOSIZE 0, 0, 0, 0

static const dns_dnssec_alg_t k_algs[] = {
    /* number, mnemonic, use for signing (IANA), reference, EVP type, digest, key sizes, signature sizes, signer policy */
    { 1,   "RSAMD5",             "MUST NOT",        "RFC 9904", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { 3,   "DSA",                "MUST NOT",        "RFC 9904", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { 5,   "RSASHA1",            "MUST NOT",        "RFC 3110, RFC 9905", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { 6,   "DSA-NSEC3-SHA1",     "MUST NOT",        "RFC 9904", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { 7,   "RSASHA1-NSEC3-SHA1", "MUST NOT",        "RFC 5155, RFC 9905", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { DNSSEC_ALG_RSASHA256, "RSASHA256", "RECOMMENDED", "RFC 5702 section 3", "RSA", "SHA256", 66, 545, 64, 512, DNSSEC_SIGN_OK },
    { DNSSEC_ALG_RSASHA512, "RSASHA512", "NOT RECOMMENDED", "RFC 5702 section 3", "RSA", "SHA512", 66, 545, 64, 512, DNSSEC_SIGN_WARN },
    { DNSSEC_ALG_ECCGOST,   "ECC-GOST",  "MUST NOT",    "RFC 5933, RFC 9558", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { DNSSEC_ALG_ECDSAP256SHA256, "ECDSAP256SHA256", "RECOMMENDED", "RFC 6605 section 4", "EC", "SHA256", FIXED(64, 64), DNSSEC_SIGN_OK },
    { DNSSEC_ALG_ECDSAP384SHA384, "ECDSAP384SHA384", "MAY",         "RFC 6605 section 4", "EC", "SHA384", FIXED(96, 96), DNSSEC_SIGN_OK },
    { DNSSEC_ALG_ED25519,   "ED25519",   "RECOMMENDED", "RFC 8080 section 3", "ED25519", NULL, FIXED(32, 64),  DNSSEC_SIGN_OK },
    { DNSSEC_ALG_ED448,     "ED448",     "MAY",         "RFC 8080 section 3", "ED448",   NULL, FIXED(57, 114), DNSSEC_SIGN_OK },
    { DNSSEC_ALG_SM2SM3,    "SM2SM3",    "MAY",         "RFC 9563",           NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { DNSSEC_ALG_MLDSA44,   "MLDSA44",   "MAY",         "draft-westerbaan-dnssec-mldsa-04 sections 3, 4", "ML-DSA-44", NULL,
      FIXED(MLDSA44_PUBKEY_LEN, MLDSA44_SIG_LEN), DNSSEC_SIGN_OK },
    { DNSSEC_ALG_MTLMLDSA44, "MTLMLDSA44", "MAY",       "draft-kaizer-dnsop-ml-dsa-mtl-dnssec", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { DNSSEC_ALG_ECCGOST12, "ECC-GOST12", "MAY",        "RFC 9558",           NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { 252, "INDIRECT",           "MAY",             "RFC 4034 appendix A.1", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { 253, "PRIVATEDNS",         "MAY",             "RFC 4034 appendix A.1", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
    { 254, "PRIVATEOID",         "MAY",             "RFC 4034 appendix A.1", NULL, NULL, NOSIZE, DNSSEC_SIGN_REFUSE },
};

const dns_dnssec_alg_t *dns_dnssec_alg_find(unsigned number) {
    for (size_t i = 0; i < sizeof(k_algs) / sizeof(k_algs[0]); i++)
        if (k_algs[i].number == number) return &k_algs[i];
    return NULL;
}

bool dns_dnssec_alg_can_sign(unsigned number) {
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(number);
    return a && a->sign != DNSSEC_SIGN_REFUSE;
}

const char *dns_dnssec_alg_mnemonic(unsigned number) {
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(number);
    return a ? a->mnemonic : NULL;
}

bool dns_dnssec_alg_bind_reads(unsigned number) {
    return number == DNSSEC_ALG_RSASHA1 || number == DNSSEC_ALG_RSASHA1_NSEC3 || number == DNSSEC_ALG_RSASHA256 || number == DNSSEC_ALG_RSASHA512 ||
           (number >= DNSSEC_ALG_ECDSAP256SHA256 && number <= DNSSEC_ALG_ED448);
}
