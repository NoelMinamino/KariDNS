#ifndef DNS_DNSSEC_ALG_H
#define DNS_DNSSEC_ALG_H

/*
 * dns_dnssec_alg.h - the DNSSEC algorithm table (rank 0, no OpenSSL include: the table only names the OpenSSL key type and digest).
 *
 * One table for what is known about an algorithm number: the IANA mnemonic, the "Use for DNSSEC Signing" status of the IANA
 * "DNS Security Algorithm Numbers" registry (RFC 9904, which obsoletes RFC 8624, makes the registry the canonical source;
 * RFC 9905 deprecates the SHA-1 algorithms 5 and 7), the OpenSSL key type and digest, the size of the public key and of the
 * signature, and whether a signer may generate keys and sign with the algorithm.  The sibling lists (the karicheck table
 * KNOWN_DNSSEC_ALGS, dag, the signer keys.js, the WebAdmin ALGORITHMS, the CHECK constraints of cryptokeys, docs/karidns-api.md)
 * are in the family [dnssec-algorithms] of src/SIBLINGS.
 *
 * The BIND 9.20 text names of dns_secalg_from_text() / dns_secalg_mnemonic() (dns_wire.c) are another thing and stay as they are:
 * BIND 9.20 has no name for algorithm 18.  The mnemonics here are the IANA ones.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* the algorithm numbers the signer knows (RFC 4034 appendix A.1, RFC 5702, RFC 6605, RFC 8080, draft-westerbaan-dnssec-mldsa) */
#define DNSSEC_ALG_RSASHA1 5
#define DNSSEC_ALG_RSASHA1_NSEC3 7
#define DNSSEC_ALG_RSASHA256 8
#define DNSSEC_ALG_RSASHA512 10
#define DNSSEC_ALG_ECCGOST 12
#define DNSSEC_ALG_ECDSAP256SHA256 13
#define DNSSEC_ALG_ECDSAP384SHA384 14
#define DNSSEC_ALG_ED25519 15
#define DNSSEC_ALG_ED448 16
#define DNSSEC_ALG_SM2SM3 17
/* ML-DSA-44 (FIPS 204) as DNSSEC algorithm 18 "MLDSA44" (draft-westerbaan-dnssec-mldsa-04): the DNSKEY / KEY public key
 * field is the bare 1312-octet FIPS 204 public key encoding, the RRSIG / SIG signature field the bare 2420-octet signature (pure
 * ML-DSA with an empty context string).  Needs OpenSSL 3.5 or later at run time. */
#define DNSSEC_ALG_MLDSA44 18
#define DNSSEC_ALG_MTLMLDSA44 19
#define DNSSEC_ALG_ECCGOST12 23
#define MLDSA44_PUBKEY_LEN 1312
#define MLDSA44_SIG_LEN 2420
#define MLDSA44_SEED_LEN 32
#define MLDSA44_PRIVKEY_LEN 2560

/* the algorithm for a new zone key when nothing else is asked: ECDSAP256SHA256, "the RECOMMENDED DNSKEY algorithm for use by new
 * DNSSEC deployments" (RFC 8624 section 3.2, kept by the IANA registry: Use for DNSSEC Signing RECOMMENDED) */
#define DNSSEC_ALG_DEFAULT DNSSEC_ALG_ECDSAP256SHA256

/* what a signer does with the algorithm */
typedef enum {
    DNSSEC_SIGN_REFUSE = 0,      /* MUST NOT or not implemented: no key generation, no signing */
    DNSSEC_SIGN_WARN,            /* works, but the registry says NOT RECOMMENDED: say so */
    DNSSEC_SIGN_OK               /* works */
} dnssec_sign_policy_t;

typedef struct {
    uint8_t number;
    const char *mnemonic;        /* IANA registry */
    const char *use_signing;     /* IANA "Use for DNSSEC Signing" */
    const char *reference;       /* where the key and signature forms are defined */
    const char *evp_type;        /* OpenSSL key type name ("RSA", "EC", "ED25519", "ED448", "ML-DSA-44"); NULL: none */
    const char *digest;          /* OpenSSL digest name; NULL for the pure signatures (EdDSA, ML-DSA) and for what is not implemented */
    uint16_t pubkey_min, pubkey_max;   /* octets of the DNSKEY public key field */
    uint16_t sig_min, sig_max;         /* octets of the RRSIG signature field */
    dnssec_sign_policy_t sign;
} dns_dnssec_alg_t;

/* the row of an algorithm number, NULL for a number that is not in the table (a private or unassigned algorithm) */
const dns_dnssec_alg_t *dns_dnssec_alg_find(unsigned number);
/* the signer may generate keys and sign with it: 8, 10 (warning), 13, 14, 15, 16, 18 */
bool dns_dnssec_alg_can_sign(unsigned number);
/* the IANA mnemonic, NULL for a number that is not in the table */
const char *dns_dnssec_alg_mnemonic(unsigned number);
/* BIND 9.20 implements it (dst_algorithm_supported() with OpenSSL 3): 5, 7, 8, 10, 13, 14, 15, 16.  dnssec-signzone and dnssec-verify read the DNSKEYs of these
 * algorithms (dst_key_fromdns()) and skip the others, algorithm 18 included */
bool dns_dnssec_alg_bind_reads(unsigned number);

#endif /* DNS_DNSSEC_ALG_H */
