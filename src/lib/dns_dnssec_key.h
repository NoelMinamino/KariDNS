#ifndef DNS_DNSSEC_KEY_H
#define DNS_DNSSEC_KEY_H

/*
 * dns_dnssec_key.h - DNSSEC keys and the cryptographic primitives that sign and verify with them (rank 0: shared by the signer, dag's
 * SIG(0), karicheck and the loader; no dependency on dns_wire.c, and it must build with every OpenSSL 3.x on FreeBSD, Linux,
 * macOS and MinGW: algorithm 18 (ML-DSA-44) is looked up by name at run time, so an OpenSSL before 3.5 compiles and returns a clean
 * "unsupported" error instead).
 *
 *   - the ISC `Private-key-format` text of a key, v1.2 and v1.3, read and written (the text the BIND tools write, PowerDNS stores
 *     in cryptokeys.content and karidns-signer reads),
 *   - the EVP_PKEY built from it, the DNSKEY RDATA from an EVP_PKEY and the EVP_PKEY from a DNSKEY RDATA,
 *   - the key tag (RFC 4034 appendix B) and the DS digest (RFC 4034 section 5.1.4),
 *   - sign and verify of a byte string for algorithms 8, 10, 13, 14, 15, 16 and 18,
 *   - the NSEC3 hash (RFC 5155 section 5).
 *
 * Every buffer that held key text, base64 or raw key octets is wiped with OPENSSL_cleanse(); an error message never contains key
 * material.  The algorithm table is dns_dnssec_alg.h.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

#include "dns_dnssec_alg.h"

/* The most the reader takes: the text of a key (an RSA key of 4096 bits is about 3.1 KB, an expanded ML-DSA-44 key 3.5 KB). */
#define DNSSEC_KEY_TEXT_MAX 16384
/* The longest DNSKEY RDATA of an algorithm the signer handles: flags, protocol, algorithm and the ML-DSA-44 public key. */
#define DNSSEC_DNSKEY_RDATA_MAX (4 + MLDSA44_PUBKEY_LEN)
/* The longest signature of an algorithm the signer handles (ML-DSA-44; RSA of 4096 bits is 512 octets). */
#define DNSSEC_SIG_MAX MLDSA44_SIG_LEN
#define DNSSEC_DS_DIGEST_MAX 48
#define DNSSEC_KEY_ERR_LEN 192

/* RSA sizes (RFC 3110 section 2: 512 to 4096 bits).  The reader takes 1024 to 4096 bits, warns below 2048; a new key has 2048 to 4096. */
#define DNSSEC_RSA_SIG0_MIN_BITS 512      /* the floor of the SIG(0) reading (RFC 3110 section 2) */
#define DNSSEC_RSA_IMPORT_MIN_BITS 1024
#define DNSSEC_RSA_NEW_MIN_BITS 2048
#define DNSSEC_RSA_MAX_BITS 4096
#define DNSSEC_RSA_DEFAULT_BITS 2048

/* base64 (RFC 4648 section 4), strict: whole quanta, the alphabet only, '=' at the end only, the unused bits zero.  0 and *olen; -1 when v is not that, or does not fit cap */
int dns_dnssec_b64_decode(const char *v, size_t n, uint8_t *out, size_t cap, size_t *olen);

/* dns_dnssec_key_opts_t.flags */
#define DNSSEC_KEY_SIG0_COMPAT 0x1   /* the legacy-key reading of dag SIG(0): no RSA CRT consistency check, a missing CRT field is fine, no ECDSA scalar range check (the scalar must still have exactly the width of the curve), no RSA 1024-bit import floor (512 bits instead); the key-file format (v1.2 / v1.3), strict base64 and the 512-bit RSA floor still apply */
#define DNSSEC_KEY_BIND_FILE 0x2     /* the text is a BIND .private file: refused when dns_dnssec_keyfile_check() says so; any "v1.N" is read */

/* dns_dnssec_key_t.warnings */
#define DNSSEC_KEYW_RSA_SMALL 0x1           /* an RSA modulus below 2048 bits */
#define DNSSEC_KEYW_MLDSA_EXPANDED 0x2      /* algorithm 18 given as the 2560-octet expanded key, not the 32-octet seed: it cannot be written back as v1.3 */
#define DNSSEC_KEYW_ALG_NOT_RECOMMENDED 0x4 /* the registry says NOT RECOMMENDED (algorithm 10) */

typedef struct {
    unsigned flags;              /* DNSSEC_KEY_* */
    uint8_t force_alg;           /* not 0: this algorithm, whatever the "Algorithm:" line says (dag's -a style override) */
    uint8_t default_alg;         /* not 0: the algorithm when the text has no "Algorithm:" line (dag: from the file name) */
} dns_dnssec_key_opts_t;

typedef struct {
    EVP_PKEY *pkey;              /* owned: dns_dnssec_key_free() */
    uint8_t algorithm;
    unsigned rsa_bits;           /* RSA only */
    unsigned warnings;           /* DNSSEC_KEYW_* */
} dns_dnssec_key_t;

/* Reads the text of a private key.  Algorithms 8, 10, 13, 14, 15, 16, 18.  0 and *out is filled, or -1 and *out is cleared, with a
 * message in err (no key material in it).  Lines: "Name: value", blank lines allowed, the first occurrence of a field wins, the
 * timing lines (Created, Publish, Activate, Revoke, Inactive, Delete, SyncPublish, ...) are ignored; the "Private-key-format:" line
 * must be v1.2 or v1.3; base64 is strict (alphabet, padding at the end only, a whole number of quanta) and every field is bounded. */
int dns_dnssec_key_parse(const char *text, size_t len, const dns_dnssec_key_opts_t *opts, dns_dnssec_key_t *out, char *err, size_t errlen);
/* false, with the line and BIND's words in err: BIND 9.20 would refuse this .private file (no blank and value behind a colon, a date or number that is none, a field of the key twice).
 * A date or number given twice is taken (the later one counts); a line BIND does not know is not looked at. */
bool dns_dnssec_keyfile_check(const char *text, size_t len, char *err, size_t errlen);
void dns_dnssec_key_free(dns_dnssec_key_t *k);   /* EVP_PKEY_free() and a cleared struct; NULL-safe */

/* A new key: RSA (8, 10) of rsa_bits (0: 2048; 2048 to 4096), the curves, Ed25519, Ed448 and ML-DSA-44 (needs OpenSSL 3.5). */
int dns_dnssec_key_generate(uint8_t alg, unsigned rsa_bits, dns_dnssec_key_t *out, char *err, size_t errlen);

/* The text of a key: the classic (BIND / PowerDNS) v1.2 form for 8 to 16, v1.3 for 18 (the 32-octet seed; a key read from the expanded form
 * has no seed and is refused), only the key fields, no timing lines.  *len is the length (without a terminating NUL, which is
 * written too when cap allows).  -1 when cap is too short or the key is not what its algorithm says. */
int dns_dnssec_key_write(const dns_dnssec_key_t *k, char *out, size_t cap, size_t *len, char *err, size_t errlen);

/* The key is of the type and the curve its algorithm number says (RFC 6605 section 1: 13 is P-256, 14 is P-384) */
bool dns_dnssec_pkey_matches_alg(EVP_PKEY *pkey, uint8_t alg);

/* DNSKEY (or KEY, SIG(0)) RDATA of the public part of pkey: flags (2), protocol 3, algorithm, public key field:
 * RFC 3110 section 2 (RSA), RFC 6605 section 4 (ECDSA: x | y, fixed width), RFC 8080 section 3 (EdDSA: the raw public key),
 * draft-westerbaan-dnssec-mldsa-04 section 3 (ML-DSA-44: the 1312 octets).  Returns the length, 0 on failure. */
size_t dns_dnssec_dnskey_rdata(EVP_PKEY *pkey, uint8_t alg, uint16_t flags, uint8_t *out, size_t cap);
/* The public EVP_PKEY of a DNSKEY RDATA (for verify); NULL with a message in err (a key of the wrong size, a point not on the curve, algorithm 18 without OpenSSL 3.5, ...) */
EVP_PKEY *dns_dnssec_pubkey_from_dnskey(const uint8_t *rdata, size_t len, char *err, size_t errlen);
/* What BIND 9.20 dst_key_fromdns() says of a DNSKEY RDATA of the zone (RFC 4034 section 2.1; len is the RDLENGTH, untrusted): NULL when BIND reads the key, an empty key field
 * included, or skips it (an algorithm dns_dnssec_alg_bind_reads() does not name; the protocol is not looked at); else the isc_result_totext() of its error:
 *   "public key is invalid"  fewer than 4 octets; RSA (RFC 3110 section 2): the exponent length field or the exponent is cut short; ECDSA: not 64 / 96 octets (RFC 6605
 *                            section 4); EdDSA: not 32 / 57 octets (RFC 8080 section 3)
 *   "out of range"           RSA: an exponent of more than 5 octets, a modulus field of more than 512 octets, a modulus outside 512..4096 bits (RFC 3110 section 2 "protocol
 *                            limits"), an exponent that is even or outside 3..2^32+1 (BIND's own bound, opensslrsa_link.c)
 *   "crypto failure"         ECDSA: the point is not on the curve */
const char *dns_dnssec_dnskey_bind_error(const uint8_t *rdata, size_t len);
/* BIND 9.20 dst_key_todns() of a key that dst_key_fromdns() read (dns_dnssec_dnskey_bind_error() NULL): the RDATA BIND writes again, as in the dsset- and keyset- files of
 * dnssec-signzone.  An RSA key field loses the leading zero octets of its exponent and modulus (RFC 3110 section 2 prohibits them) and gets the one-octet exponent length; the
 * others are what they were.  The length (at most len), 0 when cap is too small. */
size_t dns_dnssec_dnskey_bind_canon(const uint8_t *rdata, size_t len, uint8_t *out, size_t cap);

/* RFC 4034 appendix B (algorithm 1: the 2 octets before the last 1); 0 for a RDATA shorter than 4 octets */
uint16_t dns_dnssec_key_tag(const uint8_t *dnskey_rdata, size_t len);
/* BIND 9.20 dst_region_computeid(): the sum of RFC 4034 appendix B for every algorithm, 1 included (BIND has no RSAMD5 any more), the
 * "key id" of the comments of dig and dnssec-signzone; 0 for a RDATA shorter than 4 octets.  Not the key tag of an RSAMD5 key (appendix B.1) */
uint16_t dns_dnssec_key_id_bind(const uint8_t *dnskey_rdata, size_t len);

/* RFC 4034 section 5.1.4: digest = hash(canonical owner name | DNSKEY RDATA).  owner is the wire form (it is lower-cased here).
 * digest_type 2 (SHA-256, 32 octets) or 4 (SHA-384, 48 octets, RFC 6605 section 5); type 1 (SHA-1) is refused: MUST NOT for a new DS
 * (RFC 9904 table 3).  0 and *out_len, or -1. */
int dns_dnssec_ds_digest(const uint8_t *owner_wire, size_t owner_len, const uint8_t *dnskey_rdata, size_t rdata_len,
                         int digest_type, uint8_t *out, size_t cap, size_t *out_len);

#define DNSSEC_SIGN_DETERMINISTIC 0x1   /* ML-DSA-44: FIPS 204 deterministic variant (rnd all zero), for known-answer tests; otherwise hedged (G1-D9) */
/* The signature of data (RFC 4034 section 3.1.8.1 data: the caller builds it) in the RRSIG / SIG signature form: PKCS#1 v1.5 with
 * SHA-256 / SHA-512 (8, 10, RFC 5702), ECDSA r | s with SHA-256 / SHA-384 (13, 14, RFC 6605 section 4), pure EdDSA (15, 16,
 * RFC 8080), pure ML-DSA-44 with an empty context (18).  0 and *siglen, or -1 (a key that is not the algorithm's, an algorithm the
 * signer refuses, cap too short). */
int dns_dnssec_sign(EVP_PKEY *pkey, uint8_t alg, unsigned flags, const uint8_t *data, size_t dlen, uint8_t *sig, size_t cap, size_t *siglen);
/* 1: valid, 0: the signature does not verify (also a wrong length), -1: an error (NULL argument, a key that is not the algorithm's) */
int dns_dnssec_verify(EVP_PKEY *pubkey, uint8_t alg, const uint8_t *data, size_t dlen, const uint8_t *sig, size_t siglen);

/* RFC 5155 section 5: IH(salt, x, 0) = H(x | salt), IH(salt, x, k) = H(IH(salt, x, k-1) | salt), H = SHA-1.  owner_wire is the canonical
 * (lower-case, uncompressed) owner name.  md: a context to reuse for many hashes (NULL: one is made for the call).  0 and out[20], or -1. */
int dns_nsec3_hash(EVP_MD_CTX *md, const uint8_t *owner_wire, size_t owner_len, const uint8_t *salt, size_t salt_len,
                   uint32_t iterations, uint8_t out[20]);

/* ---- the timing metadata of a key file (BIND 9.20 lib/dns/dst_api.c, dnssec.c: dns_dnssec_keyactive(), dns_dnssec_get_hints(), syncpublish(), syncdelete()) ----
 * Lines of a .private file ("Publish: 20261220000000") or the comments of a .key file ("; Publish: ...").  The key states of dnssec-policy (.state files) are not read. */
typedef struct {
    int major, minor;                  /* "Private-key-format: v1.3" (0, 0: no such line); 1.2 and older keys have no metadata: every key is taken to be active */
    bool has_created, has_publish, has_activate, has_revoke, has_inactive, has_delete, has_syncpublish, has_syncdelete;
    uint32_t created, publish, activate, revoke, inactive, del, syncpublish, syncdelete;
    bool has_pred, has_succ;           /* "Predecessor: 12345", "Successor: 12345": the key id of the key this one takes over from / that takes over from it (dnssec-keygen -S) */
    uint32_t pred, succ;
} dns_dnssec_keymeta_t;

typedef struct {
    bool publish, sign, revoke, remove;
    uint32_t prepublish;               /* the key is published and its activation is this many seconds away (0: none) */
    bool revoke_flag;                  /* the key is published and to be revoked: it gets the REVOKE flag and signs the DNSKEY RRset */
} dns_dnssec_hints_t;

/* Reads the metadata of a key file text; fields that are not there stay unset */
void dns_dnssec_keymeta_parse(const char *text, size_t len, dns_dnssec_keymeta_t *m);
/* dns_dnssec_keyactive(): not removed, and (published and revoked, or activated and not inactivated) */
bool dns_dnssec_keymeta_active(const dns_dnssec_keymeta_t *m, uint32_t now);
/* dns_dnssec_get_hints() */
void dns_dnssec_keymeta_hints(const dns_dnssec_keymeta_t *m, uint32_t now, dns_dnssec_hints_t *h);
/* CDS / CDNSKEY: SyncPublish is in the past and SyncDelete is not set or not before now; SyncDelete is in the past (not in 1.2 and older key files) */
bool dns_dnssec_keymeta_syncpublish(const dns_dnssec_keymeta_t *m, uint32_t now);
bool dns_dnssec_keymeta_syncdelete(const dns_dnssec_keymeta_t *m, uint32_t now);
/* What a key file pair says: the .private file first, then what only the .key file (its comments) says: fills the fields of dst that are not set from src */
void dns_dnssec_keymeta_merge(dns_dnssec_keymeta_t *dst, const dns_dnssec_keymeta_t *src);


#endif /* DNS_DNSSEC_KEY_H */
