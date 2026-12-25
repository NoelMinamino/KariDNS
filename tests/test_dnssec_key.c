/*
 * test_dnssec_key.c - dns_dnssec_alg.c / dns_dnssec_key.c against published vectors (Rule 3), never against their own output:
 *   draft-westerbaan-dnssec-mldsa-04 section 6 (ML-DSA-44: seed -> DNSKEY, key tag 59829, DS, deterministic RRSIG, hedged round trip)
 *   RFC 8080 section 6 (Ed25519, Ed448), RFC 5702 section 6 (RSA/SHA-256, RSA/SHA-512), RFC 6605 section 6 (ECDSA P-256, P-384),
 *   RFC 4034 section 5.4 (key tag), RFC 5155 appendix A (NSEC3 hashes).
 * The values are in dnssec_kat.h (copied from the texts).  ML-DSA tests SKIP before OpenSSL 3.5 (set KARIDNS_REQUIRE_MLDSA=1 to make
 * a SKIP a failure: the 15.1 and macOS runs).
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "dns_dnssec_key.h"
#include "dnssec_kat.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)

static bool g_mldsa;
/* RFC 8080 section 6 prints its RRSIGs as "MX 3 3600" (algorithm and labels lost) and the printed signatures do not verify (known errata); dnssec_kat.h holds
 * the corrected signatures of the dnspython 2.7.0 test suite for the same keys, data and times (Ed25519 and Ed448 signatures are deterministic: exact) */

static size_t b64d(const char *s, uint8_t *out, size_t cap) {
    size_t n = strlen(s);
    CHECK(n % 4 == 0 && n / 4 * 3 <= cap + 2);
    uint8_t tmp[8192];
    CHECK(n / 4 * 3 <= sizeof(tmp));
    int r = EVP_DecodeBlock(tmp, (const unsigned char *)s, (int)n);
    CHECK(r > 0);
    size_t len = (size_t)r;
    if (n >= 1 && s[n - 1] == '=') len--;
    if (n >= 2 && s[n - 2] == '=') len--;
    CHECK(len <= cap);
    memcpy(out, tmp, len);
    return len;
}

static void b64e(const uint8_t *in, size_t n, char *out) { CHECK(EVP_EncodeBlock((unsigned char *)out, in, (int)n) > 0); }

static size_t hexd(const char *h, uint8_t *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v; CHECK(sscanf(h + 2 * i, "%2x", &v) == 1); out[i] = (uint8_t)v; }
    return n;
}

static size_t wire_name(const char *n, uint8_t *out) {
    size_t o = 0;
    if (strcmp(n, ".") == 0) { out[0] = 0; return 1; }
    while (*n) {
        const char *d = strchr(n, '.');
        size_t l = d ? (size_t)(d - n) : strlen(n);
        out[o++] = (uint8_t)l;
        for (size_t i = 0; i < l; i++) out[o++] = (uint8_t)((n[i] >= 'A' && n[i] <= 'Z') ? n[i] + 32 : n[i]);
        n += l + (d ? 1 : 0);
    }
    out[o++] = 0;
    return o;
}

static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

/* RFC 4034 section 3.1.8.1: RRSIG RDATA without the signature | RR(1) (one RR in the RRset) */
static size_t signed_data(uint8_t *o, uint16_t type, uint8_t alg, uint8_t labels, uint32_t ttl, uint32_t exp, uint32_t inc, uint16_t tag,
                          const char *signer, const char *owner, const uint8_t *rdata, size_t rdlen) {
    size_t p = 0;
    put16(o + p, type); p += 2;
    o[p++] = alg; o[p++] = labels;
    put32(o + p, ttl); p += 4;
    put32(o + p, exp); p += 4;
    put32(o + p, inc); p += 4;
    put16(o + p, tag); p += 2;
    p += wire_name(signer, o + p);
    p += wire_name(owner, o + p);
    put16(o + p, type); p += 2;
    put16(o + p, 1); p += 2;
    put32(o + p, ttl); p += 4;
    put16(o + p, (unsigned)rdlen); p += 2;
    memcpy(o + p, rdata, rdlen);
    return p + rdlen;
}

/* ---------------------------------------------------------------------------------------------- */
static void test_alg_table(void) {
    printf("[TEST] algorithm table...\n");
    static const unsigned can[] = { 8, 10, 13, 14, 15, 16, 18 }, no[] = { 1, 3, 5, 6, 7, 12, 17, 19, 23, 252, 253, 254, 99, 0 };
    for (size_t i = 0; i < sizeof(can) / sizeof(*can); i++) CHECK(dns_dnssec_alg_can_sign(can[i]) && dns_dnssec_alg_find(can[i]) && dns_dnssec_alg_find(can[i])->evp_type);
    for (size_t i = 0; i < sizeof(no) / sizeof(*no); i++) CHECK(!dns_dnssec_alg_can_sign(no[i]));
    CHECK(dns_dnssec_alg_find(99) == NULL && dns_dnssec_alg_mnemonic(99) == NULL);
    CHECK(strcmp(dns_dnssec_alg_mnemonic(18), "MLDSA44") == 0 && strcmp(dns_dnssec_alg_mnemonic(19), "MTLMLDSA44") == 0);
    CHECK(strcmp(dns_dnssec_alg_mnemonic(13), "ECDSAP256SHA256") == 0 && DNSSEC_ALG_DEFAULT == 13);
    CHECK(dns_dnssec_alg_find(10)->sign == DNSSEC_SIGN_WARN && dns_dnssec_alg_find(8)->sign == DNSSEC_SIGN_OK);
    CHECK(dns_dnssec_alg_find(18)->pubkey_min == 1312 && dns_dnssec_alg_find(18)->sig_max == 2420);
    CHECK(dns_dnssec_alg_find(16)->pubkey_min == 57 && dns_dnssec_alg_find(16)->sig_min == 114);
    CHECK(dns_dnssec_alg_find(5)->digest == NULL);
}

static void test_key_tag(void) {
    printf("[TEST] key tag (RFC 4034 section 5.4, appendix B.1)...\n");
    static const uint8_t rdata[] = {
        0x01, 0x00, 0x03, 0x05, 0x01, 0x03, 0x9e, 0x8a, 0x24, 0x74, 0x18, 0xe3, 0x18, 0x90, 0x3b, 0x21,
        0x5a, 0x84, 0x8a, 0xcf, 0xd5, 0xf3, 0x7f, 0x02, 0x6b, 0xd4, 0x06, 0x2d, 0xb2, 0x6c, 0x77, 0x4c,
        0x69, 0x09, 0x68, 0xd5, 0xd5, 0x6d, 0xf8, 0xbf, 0xda, 0x91, 0xe6, 0xf3, 0x6d, 0x9a, 0x27, 0x98,
        0x88, 0xf4, 0x13, 0x33, 0x35, 0x7c, 0x5e, 0x60, 0x29, 0x99, 0x0d, 0x10, 0xfd, 0xf5, 0x66, 0x30,
        0x62, 0xa5, 0x12, 0x76, 0x33, 0x26, 0x98, 0x0a, 0x61, 0x5d, 0xdb, 0xf1, 0x7a, 0x05, 0xdd, 0xfc,
        0xce, 0x7e, 0x5f, 0xb3, 0xab, 0xcc, 0xa0, 0x5a, 0x31, 0xb0, 0x95, 0x74, 0x52, 0xd4, 0x52, 0x1e,
        0x83, 0x87, 0x07, 0x89, 0x06, 0x31, 0x15, 0xbf, 0x97, 0xf6, 0xc3, 0x08, 0xcc, 0xf5, 0x7c, 0xdc,
        0x9c, 0xe7, 0xfe, 0x10, 0xf6, 0xed, 0x1b, 0xd0, 0xcc, 0x06, 0x60, 0x03, 0x8c, 0x50, 0xdc, 0xdb,
        0x0f, 0xeb, 0x96, 0x3c, 0x2f, 0x17 };
    CHECK(sizeof(rdata) == 134 && dns_dnssec_key_tag(rdata, sizeof(rdata)) == 60485);
    CHECK(dns_dnssec_key_tag(rdata, sizeof(rdata) - 1) != 60485);
    CHECK(dns_dnssec_key_tag(NULL, 10) == 0 && dns_dnssec_key_tag(rdata, 3) == 0);
    uint8_t md5key[12] = { 0x01, 0x00, 0x03, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0x12, 0x34, 0x56, 0x78 };
    CHECK(dns_dnssec_key_tag(md5key, sizeof(md5key)) == 0x3456);
}

/* ---------------------------------------------------------------------------------------------- */
typedef struct {
    const char *label;
    uint8_t alg;
    uint16_t dflags;
    unsigned parse_flags;
    const char *text;            /* the private key text (v1.2 / v1.3) */
    const char *dnskey_b64, *ds_hex, *rrsig_b64;
    int ds_type;
    uint16_t tag;
    uint32_t exp, inc;
    const char *signer;          /* also the owner of the DNSKEY */
    const char *owner;
    uint16_t type;
    uint8_t labels;
    uint8_t rdata[40];
    size_t rdlen;
    bool exact;                  /* the signature is deterministic: sign() must give the RFC bytes */
    bool needs_mldsa;
} kat_t;

static void run_kat(const kat_t *k) {
    printf("[TEST] KAT %s...\n", k->label);
    if (k->needs_mldsa && !g_mldsa) {
        printf("  (SKIP: this OpenSSL has no ML-DSA-44; it needs OpenSSL 3.5 or later)\n");
        if (getenv("KARIDNS_REQUIRE_MLDSA")) { fprintf(stderr, "FAIL: KARIDNS_REQUIRE_MLDSA is set\n"); exit(1); }
        return;
    }
    dns_dnssec_key_opts_t o = { k->parse_flags, 0, 0 };
    dns_dnssec_key_t key;
    char err[DNSSEC_KEY_ERR_LEN];
    CHECK(dns_dnssec_key_parse(k->text, strlen(k->text), &o, &key, err, sizeof(err)) == 0);
    CHECK(key.algorithm == k->alg && key.pkey);

    uint8_t want_dnskey[DNSSEC_DNSKEY_RDATA_MAX], rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t wl = 4 + b64d(k->dnskey_b64, want_dnskey + 4, sizeof(want_dnskey) - 4);
    put16(want_dnskey, k->dflags); want_dnskey[2] = 3; want_dnskey[3] = k->alg;
    size_t rl = dns_dnssec_dnskey_rdata(key.pkey, k->alg, k->dflags, rd, sizeof(rd));
    CHECK(rl == wl && memcmp(rd, want_dnskey, wl) == 0);
    CHECK(dns_dnssec_key_tag(rd, rl) == k->tag);

    uint8_t ow[256], ds[DNSSEC_DS_DIGEST_MAX], want_ds[64];
    size_t owl = wire_name(k->signer, ow), dl = 0, wds = hexd(k->ds_hex, want_ds);
    if (k->ds_hex[0] && k->ds_type) {
        CHECK(dns_dnssec_ds_digest(ow, owl, rd, rl, k->ds_type, ds, sizeof(ds), &dl) == 0 && dl == wds && memcmp(ds, want_ds, dl) == 0);
        char up[64];                                   /* the owner is lower-cased by the digest */
        for (size_t i = 0; i < owl; i++) up[i] = (char)((ow[i] >= 'a' && ow[i] <= 'z') ? ow[i] - 32 : ow[i]);
        CHECK(dns_dnssec_ds_digest((uint8_t *)up, owl, rd, rl, k->ds_type, ds, sizeof(ds), &dl) == 0 && memcmp(ds, want_ds, dl) == 0);
    }

    uint8_t data[512], sig[DNSSEC_SIG_MAX], rfc_sig[DNSSEC_SIG_MAX];
    size_t dlen = signed_data(data, k->type, k->alg, k->labels, 3600, k->exp, k->inc, k->tag, k->signer, k->owner, k->rdata, k->rdlen);
    size_t rsl = b64d(k->rrsig_b64, rfc_sig, sizeof(rfc_sig));
    CHECK(dns_dnssec_verify(key.pkey, k->alg, data, dlen, rfc_sig, rsl) == 1);
    EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, err, sizeof(err));
    CHECK(pub);
    CHECK(dns_dnssec_verify(pub, k->alg, data, dlen, rfc_sig, rsl) == 1);
    data[dlen - 1] ^= 1;
    CHECK(dns_dnssec_verify(pub, k->alg, data, dlen, rfc_sig, rsl) == 0);
    data[dlen - 1] ^= 1;
    rfc_sig[rsl / 2] ^= 0x10;
    CHECK(dns_dnssec_verify(pub, k->alg, data, dlen, rfc_sig, rsl) == 0);
    rfc_sig[rsl / 2] ^= 0x10;
    CHECK(dns_dnssec_verify(pub, k->alg, data, dlen, rfc_sig, rsl - 1) == 0);

    size_t sl = 0;
    unsigned fl = k->alg == 18 ? DNSSEC_SIGN_DETERMINISTIC : 0;
    CHECK(dns_dnssec_sign(key.pkey, k->alg, fl, data, dlen, sig, sizeof(sig), &sl) == 0 && sl == rsl);
    if (k->exact) CHECK(memcmp(sig, rfc_sig, sl) == 0);
    CHECK(dns_dnssec_verify(pub, k->alg, data, dlen, sig, sl) == 1);
    if (k->alg == 18) {                                /* hedged (the default) differs and verifies */
        uint8_t hs[DNSSEC_SIG_MAX];
        size_t hl = 0;
        CHECK(dns_dnssec_sign(key.pkey, 18, 0, data, dlen, hs, sizeof(hs), &hl) == 0 && hl == 2420);
        CHECK(memcmp(hs, sig, hl) != 0 && dns_dnssec_verify(pub, 18, data, dlen, hs, hl) == 1);
    }

    char text[DNSSEC_KEY_TEXT_MAX];
    size_t tl = 0;
    CHECK(dns_dnssec_key_write(&key, text, sizeof(text), &tl, err, sizeof(err)) == 0 && tl == strlen(text));
    if (strstr(k->text, "Private-key-format: v1.") && k->alg != 18 && k->alg != 8 && k->alg != 10) CHECK(strcmp(text, k->text) == 0);
    if (k->alg == 18) CHECK(strcmp(text, k->text) == 0);
    dns_dnssec_key_t again;
    CHECK(dns_dnssec_key_parse(text, tl, &o, &again, err, sizeof(err)) == 0);
    uint8_t rd2[DNSSEC_DNSKEY_RDATA_MAX];
    CHECK(dns_dnssec_dnskey_rdata(again.pkey, k->alg, k->dflags, rd2, sizeof(rd2)) == rl && memcmp(rd, rd2, rl) == 0);
    dns_dnssec_key_free(&again);
    EVP_PKEY_free(pub);
    dns_dnssec_key_free(&key);
}

#define T_ED(n, alg, name, v) "Private-key-format: v1.2\nAlgorithm: " #alg " (" name ")\nPrivateKey: " KAT_##n##_PRIV_B64 "\n"
#define MX_RDATA { 0, 10, 4, 'm', 'a', 'i', 'l', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 }
#define MX_LEN 20

static char g_rsa256[4096], g_rsa512[4096];
static void rsa_text(char *o, int alg, const char *n, const char *e, const char *d, const char *p, const char *q, const char *dp, const char *dq, const char *qi) {
    sprintf(o, "Private-key-format: v1.2\nAlgorithm: %d (%s)\nModulus: %s\nPublicExponent: %s\nPrivateExponent: %s\nPrime1: %s\nPrime2: %s\n"
               "Exponent1: %s\nExponent2: %s\nCoefficient: %s\n", alg, alg == 8 ? "RSASHA256" : "RSASHA512", n, e, d, p, q, dp, dq, qi);
}

static void test_kats(void) {
    char mltext[256];
    sprintf(mltext, "Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: %s\n", KAT_MLDSA_SEED_B64);
    rsa_text(g_rsa256, 8, KAT_RSA256_Modulus, KAT_RSA256_PublicExponent, KAT_RSA256_PrivateExponent, KAT_RSA256_Prime1, KAT_RSA256_Prime2,
             KAT_RSA256_Exponent1, KAT_RSA256_Exponent2, KAT_RSA256_Coefficient);
    rsa_text(g_rsa512, 10, KAT_RSA512_Modulus, KAT_RSA512_PublicExponent, KAT_RSA512_PrivateExponent, KAT_RSA512_Prime1, KAT_RSA512_Prime2,
             KAT_RSA512_Exponent1, KAT_RSA512_Exponent2, KAT_RSA512_Coefficient);
    /* RFC 8080 prints the RRSIG as "MX 3 3600" (algorithm and labels lost); the signature verifies with algorithm 15 / 16 and 2 labels */
    kat_t ks[] = {
        { "draft-westerbaan-dnssec-mldsa-04 section 6 (ML-DSA-44, algorithm 18)", 18, 257, 0, mltext, KAT_MLDSA_DNSKEY_B64, KAT_MLDSA_DS_HEX, KAT_MLDSA_RRSIG_B64,
          2, 59829, 1440021600u, 1438207200u, "example.com.", "example.com.", 15, 2, MX_RDATA, MX_LEN, true, true },
        { "RFC 8080 6.1 Ed25519 #1", 15, 257, 0, T_ED(ED25519_1, 15, "ED25519", 0), KAT_ED25519_1_DNSKEY_B64, KAT_ED25519_1_DS_HEX, KAT_ED25519_1_RRSIG_B64,
          2, KAT_ED25519_1_TAG, 1440021600u, 1438207200u, "example.com.", "example.com.", 15, 2, MX_RDATA, MX_LEN, true, false },
        { "RFC 8080 6.1 Ed25519 #2", 15, 257, 0, T_ED(ED25519_2, 15, "ED25519", 0), KAT_ED25519_2_DNSKEY_B64, KAT_ED25519_2_DS_HEX, KAT_ED25519_2_RRSIG_B64,
          2, KAT_ED25519_2_TAG, 1440021600u, 1438207200u, "example.com.", "example.com.", 15, 2, MX_RDATA, MX_LEN, true, false },
        { "RFC 8080 6.2 Ed448 #1", 16, 257, 0, T_ED(ED448_1, 16, "ED448", 0), KAT_ED448_1_DNSKEY_B64, KAT_ED448_1_DS_HEX, KAT_ED448_1_RRSIG_B64,
          2, KAT_ED448_1_TAG, 1440021600u, 1438207200u, "example.com.", "example.com.", 15, 2, MX_RDATA, MX_LEN, true, false },
        { "RFC 8080 6.2 Ed448 #2", 16, 257, 0, T_ED(ED448_2, 16, "ED448", 0), KAT_ED448_2_DNSKEY_B64, KAT_ED448_2_DS_HEX, KAT_ED448_2_RRSIG_B64,
          2, KAT_ED448_2_TAG, 1440021600u, 1438207200u, "example.com.", "example.com.", 15, 2, MX_RDATA, MX_LEN, true, false },
        { "RFC 5702 6.1 RSA/SHA-256 (512-bit key: SIG0_COMPAT)", 8, 256, DNSSEC_KEY_SIG0_COMPAT, g_rsa256, KAT_RSA256_DNSKEY_B64, "", KAT_RSA256_RRSIG_B64,
          0, KAT_RSA256_TAG, KAT_RSA256_EXP, KAT_RSA256_INC, "example.net.", "www.example.net.", 1, 3, { 192, 0, 2, 91 }, 4, true, false },
        { "RFC 5702 6.2 RSA/SHA-512", 10, 256, 0, g_rsa512, KAT_RSA512_DNSKEY_B64, "", KAT_RSA512_RRSIG_B64,
          0, KAT_RSA512_TAG, KAT_RSA512_EXP, KAT_RSA512_INC, "example.net.", "www.example.net.", 1, 3, { 192, 0, 2, 91 }, 4, true, false },
        { "RFC 6605 6.1 ECDSA P-256", 13, 257, 0, "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: " KAT_P256_PRIV_B64 "\n",
          KAT_P256_DNSKEY_B64, KAT_P256_DS_HEX, KAT_P256_RRSIG_B64, 2, KAT_P256_TAG, KAT_P256_EXP, KAT_P256_INC, "example.net.", "www.example.net.", 1, 3,
          { 192, 0, 2, 1 }, 4, false, false },
        { "RFC 6605 6.2 ECDSA P-384", 14, 257, 0, "Private-key-format: v1.2\nAlgorithm: 14 (ECDSAP384SHA384)\nPrivateKey: " KAT_P384_PRIV_B64 "\n",
          KAT_P384_DNSKEY_B64, KAT_P384_DS_HEX, KAT_P384_RRSIG_B64, 4, KAT_P384_TAG, KAT_P384_EXP, KAT_P384_INC, "example.net.", "www.example.net.", 1, 3,
          { 192, 0, 2, 1 }, 4, false, false },
    };
    for (size_t i = 0; i < sizeof(ks) / sizeof(*ks); i++) run_kat(&ks[i]);
    if (g_mldsa) {                                      /* the draft's sizes */
        uint8_t b[2500];
        CHECK(b64d(KAT_MLDSA_DNSKEY_B64, b, sizeof(b)) == 1312 && b64d(KAT_MLDSA_RRSIG_B64, b, sizeof(b)) == 2420);
        printf("  -> ML-DSA-44 draft-04 section 6 matched byte for byte (public key, key tag 59829, DS, deterministic RRSIG)\n");
    }
}

/* ---------------------------------------------------------------------------------------------- */
static void must_fail(const char *text, size_t len, const dns_dnssec_key_opts_t *o, const char *needle) {
    dns_dnssec_key_t k;
    char err[DNSSEC_KEY_ERR_LEN];
    int rc = dns_dnssec_key_parse(text, len, o, &k, err, sizeof(err));
    if (rc == 0 || k.pkey != NULL || (needle && !strstr(err, needle))) {
        fprintf(stderr, "FAIL parse must fail with [%s], rc=%d err=[%s] text=[%.60s]\n", needle ? needle : "", rc, err, text ? text : "(null)");
        exit(1);
    }
}

static void must_pass(const char *text, const dns_dnssec_key_opts_t *o, unsigned warn) {
    dns_dnssec_key_t k;
    char err[DNSSEC_KEY_ERR_LEN];
    if (dns_dnssec_key_parse(text, strlen(text), o, &k, err, sizeof(err)) != 0) { fprintf(stderr, "FAIL parse [%s] for [%.80s]\n", err, text); exit(1); }
    CHECK(k.warnings == warn && k.pkey);
    dns_dnssec_key_free(&k);
}

#define H13 "Private-key-format: v1.2\nAlgorithm: 13 (ECDSAP256SHA256)\n"
static void test_parse_negative(void) {
    printf("[TEST] key text: errors, bounds, first occurrence, timing lines...\n");
    const char *good = KAT_P256_PRIV_B64;
    char t[DNSSEC_KEY_TEXT_MAX + 64];
    must_fail(NULL, 0, NULL, "no content");
    must_fail("", 0, NULL, "no content");
    { dns_dnssec_key_t k; CHECK(dns_dnssec_key_parse("x", 1, NULL, NULL, NULL, 0) == -1); (void)k; }
    memset(t, 'a', sizeof(t));
    must_fail(t, DNSSEC_KEY_TEXT_MAX + 1, NULL, "too long");
    must_fail(H13 "PrivateKey: AAAA\0AAAA\n", sizeof(H13) + 22, NULL, "NUL");
    must_fail("garbage without colon\n", 22, NULL, "private key file format");
    must_fail("Algorithm: 13\n", 14, NULL, "Private-key-format");
    must_fail("Private-key-format: v1.1\nAlgorithm: 13\n", 38, NULL, "Private-key-format");
    must_fail("Private-key-format: v1.4\nAlgorithm: 13\n", 38, NULL, "Private-key-format");
    must_fail("Private-key-format: v1.2\n", 25, NULL, "Algorithm");
    must_fail("Private-key-format: v1.2\nAlgorithm: abc\n", 40, NULL, "not a number");
    must_fail("Private-key-format: v1.2\nAlgorithm: 1234\n", 41, NULL, "not a number");
    must_fail("Private-key-format: v1.2\nAlgorithm: 300\n", 40, NULL, "not a number");
    must_fail("Private-key-format: v1.2\nAlgorithm: 13x\n", 40, NULL, "not a number");
    must_fail("Private-key-format: v1.2\nAlgorithm: 5 (RSASHA1)\n", 48, NULL, "SHA-1");
    must_fail("Private-key-format: v1.2\nAlgorithm: 7\n", 38, NULL, "SHA-1");
    must_fail("Private-key-format: v1.2\nAlgorithm: 12 (ECC-GOST)\n", 50, NULL, "not supported");
    must_fail("Private-key-format: v1.2\nAlgorithm: 99\n", 39, NULL, "not supported");
    must_fail("Private-key-format: v1.2\nAlgorithm: 17\n", 39, NULL, "not supported");
    must_fail("Private-key-format: v1.2\nAlgorithm: 19\n", 39, NULL, "not supported");
    must_fail("Private-key-format: v1.2\nAlgorithm: 23\n", 39, NULL, "not supported");

    char b[512];
#define TRY(val, needle) do { snprintf(b, sizeof(b), H13 "PrivateKey: %s\n", val); must_fail(b, strlen(b), NULL, needle); } while (0)
    TRY("", "base64");
    TRY("AAAA", "not in 1");
    TRY("GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6m", "base64");           /* not a whole quantum */
    TRY("GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6m*", "base64");          /* outside the alphabet */
    TRY("GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et=mQ=", "base64");         /* padding inside */
    TRY("GU6S nQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=", "base64");        /* blank inside */
    TRY("GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=GU6S", "base64");     /* padding then more */
    TRY("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v", "32 octets");  /* 48 octets */
    TRY("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "not in 1");        /* zero scalar */
    TRY("/////////////////////////////////////////////w==", "32 octets");
    TRY("//////////////////////////////////////////8=", "not in 1");   /* 2^256-1 >= n */
    must_fail(H13, strlen(H13), NULL, "PrivateKey");
    /* first occurrence wins, timing lines are ignored, CRLF and blanks are fine */
    snprintf(b, sizeof(b), H13 "Created: 20260101000000\nPublish: 20260101000000\n\n  PrivateKey: %s\nPrivateKey: !!!\nActivate: 1\r\nSyncPublish: 2\n", good);
    must_pass(b, NULL, 0);
    snprintf(b, sizeof(b), "Private-key-format: v1.3\r\nAlgorithm: 13 (ECDSAP256SHA256)\r\nPrivateKey: %s\r\n", good);
    must_pass(b, NULL, 0);
    snprintf(b, sizeof(b), H13 "PrivateKey: !!!\nPrivateKey: %s\n", good);
    must_fail(b, strlen(b), NULL, "base64");
    /* force_alg beats the line, default_alg fills a missing line */
    snprintf(b, sizeof(b), "Private-key-format: v1.2\nAlgorithm: 15\nPrivateKey: %s\n", good);
    { dns_dnssec_key_opts_t o = { 0, 13, 0 }; must_pass(b, &o, 0); }
    snprintf(b, sizeof(b), "Private-key-format: v1.2\nPrivateKey: %s\n", good);
    { dns_dnssec_key_opts_t o = { 0, 0, 13 }; must_pass(b, &o, 0); }
    /* a 31-octet scalar: padded in the strict reading, refused for SIG(0) (exact width) */
    uint8_t s31[31]; memset(s31, 7, sizeof(s31));
    char b31[64]; b64e(s31, 31, b31);
    snprintf(b, sizeof(b), H13 "PrivateKey: %s\n", b31);
    must_pass(b, NULL, 0);
    { dns_dnssec_key_opts_t o = { DNSSEC_KEY_SIG0_COMPAT, 0, 0 }; must_fail(b, strlen(b), &o, "32 octets"); }
    /* RFC 4648 section 3.5: the unused bits before "=" and "==" are zero (canonical passes, a set bit is refused) */
    {
        uint8_t s32[32]; memset(s32, 7, sizeof(s32));
        char b32[64]; b64e(s32, 32, b32);
        size_t l31 = strlen(b31), l32 = strlen(b32);
        CHECK(l31 > 3 && strcmp(b31 + l31 - 2, "==") == 0 && l32 > 2 && b32[l32 - 1] == '=' && b32[l32 - 2] != '=');
        snprintf(b, sizeof(b), H13 "PrivateKey: %s\n", b32); must_pass(b, NULL, 0);                 /* canonical "=" */
        b32[l32 - 2]++;                                                                              /* 'c' -> 'd': low 2 bits set */
        snprintf(b, sizeof(b), H13 "PrivateKey: %s\n", b32); must_fail(b, strlen(b), NULL, "base64");
        b31[l31 - 3]++;                                                                              /* 'w' -> 'x': low 4 bits set */
        snprintf(b, sizeof(b), H13 "PrivateKey: %s\n", b31); must_fail(b, strlen(b), NULL, "base64");
        dns_dnssec_key_opts_t o = { DNSSEC_KEY_SIG0_COMPAT, 0, 0 };
        must_fail(b, strlen(b), &o, "base64");
    }
    /* too many lines */
    char many[4096] = "Private-key-format: v1.2\nAlgorithm: 13\n";
    for (int i = 0; i < 70; i++) strcat(many, "Created: 1\n");
    must_fail(many, strlen(many), NULL, "private key file format");
    /* Ed25519 / Ed448 lengths */
    uint8_t z[64] = { 1 }; char zb[128];
    b64e(z, 31, zb); snprintf(b, sizeof(b), "Private-key-format: v1.2\nAlgorithm: 15\nPrivateKey: %s\n", zb); must_fail(b, strlen(b), NULL, "32 octets");
    b64e(z, 56, zb); snprintf(b, sizeof(b), "Private-key-format: v1.2\nAlgorithm: 16\nPrivateKey: %s\n", zb); must_fail(b, strlen(b), NULL, "57 octets");
    b64e(z, 32, zb); snprintf(b, sizeof(b), "Private-key-format: v1.2\nAlgorithm: 15\nPrivateKey: %s\n", zb); must_pass(b, NULL, 0);
    /* ML-DSA lengths and (no) support */
    b64e(z, 16, zb); snprintf(b, sizeof(b), "Private-key-format: v1.3\nAlgorithm: 18\nPrivateKey: %s\n", zb); must_fail(b, strlen(b), NULL, "seed");
    b64e(z, 32, zb); snprintf(b, sizeof(b), "Private-key-format: v1.3\nAlgorithm: 18\nPrivateKey: %s\n", zb);
    if (g_mldsa) must_pass(b, NULL, 0); else must_fail(b, strlen(b), NULL, "OpenSSL 3.5");
    char big[4096]; uint8_t z2[2600]; memset(z2, 1, sizeof(z2));
    b64e(z2, 2561, big);
    char *bt = malloc(8192);
    snprintf(bt, 8192, "Private-key-format: v1.3\nAlgorithm: 18\nPrivateKey: %s\n", big);
    must_fail(bt, strlen(bt), NULL, "seed");
    b64e(z2, 2600, big); snprintf(bt, 8192, "Private-key-format: v1.3\nAlgorithm: 18\nPrivateKey: %s\n", big);
    must_fail(bt, strlen(bt), NULL, "base64 or is too long");
    free(bt);
}

/* RSA: sizes, consistency, the 1024-bit floor and the warnings */
static void text_of(EVP_PKEY *pk, uint8_t alg, char *out) {
    dns_dnssec_key_t k = { pk, alg, 0, 0 };
    size_t l; char e[DNSSEC_KEY_ERR_LEN];
    CHECK(dns_dnssec_key_write(&k, out, DNSSEC_KEY_TEXT_MAX, &l, e, sizeof(e)) == 0);
}

static void replace_line(const char *text, const char *name, const char *val, char *out) {
    char *w = out;
    const char *p = text;
    size_t nl = strlen(name);
    while (*p) {
        const char *e = strchr(p, '\n'); e = e ? e + 1 : p + strlen(p);
        if (strncmp(p, name, nl) == 0 && p[nl] == ':') w += sprintf(w, "%s: %s\n", name, val);
        else { memcpy(w, p, (size_t)(e - p)); w += e - p; }
        p = e;
    }
    *w = 0;
}

static void test_rsa(void) {
    printf("[TEST] RSA keys: floor, ceiling, consistency, warnings, DNSKEY forms...\n");
    char *t = malloc(DNSSEC_KEY_TEXT_MAX), *m = malloc(DNSSEC_KEY_TEXT_MAX);
    EVP_PKEY *k512 = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)512), *k1024 = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)1024);
    CHECK(k512 && k1024);
    dns_dnssec_key_opts_t compat = { DNSSEC_KEY_SIG0_COMPAT, 0, 0 };
    text_of(k512, 8, t);
    must_fail(t, strlen(t), NULL, "shorter than 1024");
    must_pass(t, &compat, DNSSEC_KEYW_RSA_SMALL);
    replace_line(t, "Modulus", "AQABAQAB", m);                                     /* 41 bits: below the 512-bit floor of the SIG(0) reading */
    must_fail(m, strlen(m), &compat, "shorter than 512");
    text_of(k1024, 8, t);
    must_pass(t, NULL, DNSSEC_KEYW_RSA_SMALL);
    text_of(k1024, 10, t);
    must_pass(t, NULL, DNSSEC_KEYW_RSA_SMALL | DNSSEC_KEYW_ALG_NOT_RECOMMENDED);
    text_of(k1024, 8, t);
    /* a damaged field: inconsistent (strict), accepted by the SIG(0) reading that never checked */
    replace_line(t, "Coefficient", "AQAB", m);
    must_fail(m, strlen(m), NULL, "inconsistent");
    must_pass(m, &compat, DNSSEC_KEYW_RSA_SMALL);
    replace_line(t, "Prime1", "AQAB", m);
    must_fail(m, strlen(m), NULL, "inconsistent");
    replace_line(t, "Exponent1", "AAAA", m);
    must_fail(m, strlen(m), NULL, "is zero");
    replace_line(t, "PublicExponent", "AAAA", m);
    must_fail(m, strlen(m), NULL, "is zero");
    replace_line(t, "PublicExponent", "AQAC", m);                   /* even exponent */
    must_fail(m, strlen(m), NULL, "odd");
    replace_line(t, "Prime2", "!!!!", m);
    must_fail(m, strlen(m), NULL, "base64");
    {                                                              /* a missing field */
        char *p = strstr(t, "Prime2:");
        size_t cut = (size_t)(p - t);
        memcpy(m, t, cut);
        char *e = strchr(p, '\n');
        strcpy(m + cut, e + 1);
        must_fail(m, strlen(m), NULL, "no \"Prime2:\"");
        must_pass(m, &compat, DNSSEC_KEYW_RSA_SMALL);          /* the SIG(0) reading: the CRT fields are optional */
    }
    /* a modulus of 4160 bits and of 640 octets */
    uint8_t big[640]; char bb[1024];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)(0x80 | (i * 37));
    b64e(big, 640, bb);
    replace_line(t, "Modulus", bb, m);
    must_fail(m, strlen(m), NULL, "longer than 4096");
    must_fail(m, strlen(m), &compat, "longer than 4096");
    b64e(big, 520, bb);
    replace_line(t, "Modulus", bb, m);
    must_fail(m, strlen(m), NULL, "longer than 4096");
    uint8_t ex[40]; memset(ex, 1, sizeof(ex)); ex[39] = 3;
    b64e(ex, 33, bb);
    replace_line(t, "PublicExponent", bb, m);
    must_fail(m, strlen(m), &compat, NULL);

    /* DNSKEY RDATA forms: a 1-octet exponent length, and the 3-octet form for an exponent longer than 255 octets */
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t rl = dns_dnssec_dnskey_rdata(k1024, 8, 256, rd, sizeof(rd));
    CHECK(rl == 4 + 1 + 3 + 128 && rd[4] == 3 && rd[0] == 1 && rd[1] == 0 && rd[3] == 8);
    CHECK(dns_dnssec_dnskey_rdata(k1024, 8, 256, rd, rl - 1) == 0);
    CHECK(dns_dnssec_dnskey_rdata(k1024, 10, 256, rd, sizeof(rd)) == rl);
    {
        RSA *r = RSA_new();
        uint8_t e300[300]; memset(e300, 0, sizeof(e300)); e300[0] = 1; e300[299] = 1;
        BIGNUM *n = BN_new(), *e = BN_bin2bn(e300, 300, NULL);
        BN_set_bit(n, 1023); BN_set_bit(n, 0);
        CHECK(RSA_set0_key(r, n, e, NULL) == 1);
        EVP_PKEY *pk = EVP_PKEY_new();
        CHECK(EVP_PKEY_assign_RSA(pk, r) == 1);
        uint8_t big_rd[DNSSEC_DNSKEY_RDATA_MAX];
        size_t bl = dns_dnssec_dnskey_rdata(pk, 8, 257, big_rd, sizeof(big_rd));
        CHECK(bl == 4 + 3 + 300 + 128 && big_rd[4] == 0 && big_rd[5] == 1 && big_rd[6] == 44);
        EVP_PKEY_free(pk);
    }
    /* RFC 3110 forms read back */
    char err[DNSSEC_KEY_ERR_LEN];
    EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, err, sizeof(err));
    CHECK(pub && EVP_PKEY_eq(pub, k1024) == 1);
    EVP_PKEY_free(pub);
    uint8_t bad[DNSSEC_DNSKEY_RDATA_MAX];
    memcpy(bad, rd, rl);
    bad[4] = 0; bad[5] = 0; bad[6] = 0;                             /* 3-octet form with exponent length 0 */
    CHECK(dns_dnssec_pubkey_from_dnskey(bad, rl, err, sizeof(err)) == NULL);
    memcpy(bad, rd, rl); bad[4] = 0; bad[5] = 0; bad[6] = 3;        /* 3-octet form, exponent length 3, modulus 1 octet shorter */
    pub = dns_dnssec_pubkey_from_dnskey(bad, rl, err, sizeof(err));
    CHECK(pub); EVP_PKEY_free(pub);
    memcpy(bad, rd, rl); bad[4] = 200;                              /* exponent longer than the key */
    CHECK(dns_dnssec_pubkey_from_dnskey(bad, rl, err, sizeof(err)) == NULL);
    memcpy(bad, rd, rl); bad[4] = 33;                               /* exponent over 32 octets */
    CHECK(dns_dnssec_pubkey_from_dnskey(bad, rl, err, sizeof(err)) == NULL);
    CHECK(dns_dnssec_pubkey_from_dnskey(rd, 4 + 20, err, sizeof(err)) == NULL);   /* too short for the algorithm */
    {
        uint8_t s2[4 + 2 + 64]; memset(s2, 0x80, sizeof(s2)); s2[0] = 1; s2[1] = 0; s2[2] = 3; s2[3] = 8; s2[4] = 1; s2[5] = 3; s2[6] = 0;
        pub = dns_dnssec_pubkey_from_dnskey(s2, sizeof(s2), err, sizeof(err));    /* 504-bit modulus is below 512 */
        CHECK(pub == NULL);
    }
    EVP_PKEY_free(k512); EVP_PKEY_free(k1024);
    free(t); free(m);
}

static void test_generate_write(void) {
    printf("[TEST] generation, text writer, sign / verify round trips for every algorithm...\n");
    static const uint8_t algs[] = { 8, 10, 13, 14, 15, 16, 18 };
    char err[DNSSEC_KEY_ERR_LEN], *text = malloc(DNSSEC_KEY_TEXT_MAX);
    for (size_t i = 0; i < sizeof(algs); i++) {
        uint8_t a = algs[i];
        dns_dnssec_key_t k;
        if (a == 18 && !g_mldsa) {
            CHECK(dns_dnssec_key_generate(18, 0, &k, err, sizeof(err)) == -1 && strstr(err, "OpenSSL 3.5") && k.pkey == NULL);
            printf("  (SKIP algorithm 18 round trip: no ML-DSA-44 in this OpenSSL)\n");
            if (getenv("KARIDNS_REQUIRE_MLDSA")) { fprintf(stderr, "FAIL: KARIDNS_REQUIRE_MLDSA is set\n"); exit(1); }
            continue;
        }
        CHECK(dns_dnssec_key_generate(a, 0, &k, err, sizeof(err)) == 0 && k.pkey && k.algorithm == a);
        CHECK(a == 10 ? k.warnings == DNSSEC_KEYW_ALG_NOT_RECOMMENDED : k.warnings == 0);
        CHECK((a == 8 || a == 10) ? k.rsa_bits == 2048 : k.rsa_bits == 0);
        size_t tl = 0;
        CHECK(dns_dnssec_key_write(&k, text, DNSSEC_KEY_TEXT_MAX, &tl, err, sizeof(err)) == 0);
        CHECK(strncmp(text, a == 18 ? "Private-key-format: v1.3\n" : "Private-key-format: v1.2\n", 25) == 0);
        CHECK(dns_dnssec_key_write(&k, text, tl, &tl, err, sizeof(err)) == -1 && strstr(err, "too short"));   /* no room for the NUL */
        CHECK(dns_dnssec_key_write(&k, text, 20, &tl, err, sizeof(err)) == -1);
        CHECK(dns_dnssec_key_write(&k, text, DNSSEC_KEY_TEXT_MAX, &tl, err, sizeof(err)) == 0);
        dns_dnssec_key_t r;
        CHECK(dns_dnssec_key_parse(text, tl, NULL, &r, err, sizeof(err)) == 0 && EVP_PKEY_eq(k.pkey, r.pkey) == 1);
        uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX], msg[300], sig[DNSSEC_SIG_MAX];
        size_t rl = dns_dnssec_dnskey_rdata(k.pkey, a, 257, rd, sizeof(rd)), sl = 0;
        CHECK(rl > 4 && dns_dnssec_dnskey_rdata(k.pkey, a, 257, rd, 3) == 0);
        const dns_dnssec_alg_t *al = dns_dnssec_alg_find(a);
        if (a != 8 && a != 10) CHECK(rl == 4u + al->pubkey_min);
        memset(msg, 0x5a, sizeof(msg));
        CHECK(dns_dnssec_sign(r.pkey, a, 0, msg, sizeof(msg), sig, sizeof(sig), &sl) == 0 && sl >= al->sig_min && sl <= al->sig_max);
        if (a != 8 && a != 10) CHECK(sl == al->sig_min);
        EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, err, sizeof(err));
        CHECK(pub && dns_dnssec_verify(pub, a, msg, sizeof(msg), sig, sl) == 1);
        CHECK(dns_dnssec_sign(r.pkey, a, 0, msg, sizeof(msg), sig, sl - 1, &sl) == -1);          /* cap too short */
        CHECK(dns_dnssec_sign(r.pkey, a, 0, msg, sizeof(msg), sig, sizeof(sig), &sl) == 0);
        /* the wrong algorithm for the key */
        uint8_t other = a == 13 ? 15 : 13;
        CHECK(dns_dnssec_sign(r.pkey, other, 0, msg, 10, sig, sizeof(sig), &sl) == -1);
        CHECK(dns_dnssec_verify(pub, other, msg, 10, sig, sl) == -1);
        /* a key whose algorithm number does not match when it is written */
        dns_dnssec_key_t lie = { k.pkey, other, 0, 0 };
        CHECK(dns_dnssec_key_write(&lie, text, DNSSEC_KEY_TEXT_MAX, &tl, err, sizeof(err)) == -1);
        EVP_PKEY_free(pub);
        dns_dnssec_key_free(&r);
        dns_dnssec_key_free(&k);
        CHECK(k.pkey == NULL);
    }
    dns_dnssec_key_t k;
    CHECK(dns_dnssec_key_generate(5, 0, &k, err, sizeof(err)) == -1 && strstr(err, "not supported"));
    CHECK(dns_dnssec_key_generate(19, 0, &k, err, sizeof(err)) == -1);
    CHECK(dns_dnssec_key_generate(8, 1024, &k, err, sizeof(err)) == -1 && strstr(err, "2048"));
    CHECK(dns_dnssec_key_generate(8, 5000, &k, err, sizeof(err)) == -1);
    CHECK(dns_dnssec_key_generate(8, 3072, &k, err, sizeof(err)) == 0 && k.rsa_bits == 3072);
    dns_dnssec_key_free(&k);
    CHECK(dns_dnssec_key_generate(13, 0, NULL, err, sizeof(err)) == -1);
    CHECK(dns_dnssec_key_write(NULL, text, 100, &(size_t){0}, err, sizeof(err)) == -1);
    dns_dnssec_key_free(NULL);
    free(text);

    /* ML-DSA-44 key read from the expanded form: accepted with a warning, cannot be written as a seed */
    if (g_mldsa) {
        dns_dnssec_key_t g, x;
        CHECK(dns_dnssec_key_generate(18, 0, &g, err, sizeof(err)) == 0);
        uint8_t priv[2600]; size_t pl = 0; char b[4096], tx[4400];
        CHECK(EVP_PKEY_get_octet_string_param(g.pkey, "priv", priv, sizeof(priv), &pl) == 1 && pl == 2560);
        b64e(priv, pl, b);
        snprintf(tx, sizeof(tx), "Private-key-format: v1.3\nAlgorithm: 18 (MLDSA44)\nPrivateKey: %s\n", b);
        CHECK(dns_dnssec_key_parse(tx, strlen(tx), NULL, &x, err, sizeof(err)) == 0 && x.warnings == DNSSEC_KEYW_MLDSA_EXPANDED);
        CHECK(EVP_PKEY_eq(g.pkey, x.pkey) == 1);
        char o[200]; size_t ol;
        CHECK(dns_dnssec_key_write(&x, o, sizeof(o), &ol, err, sizeof(err)) == -1 && strstr(err, "no seed"));
        dns_dnssec_key_free(&x);
        dns_dnssec_key_free(&g);
        printf("  -> expanded 2560-octet ML-DSA-44 key accepted with a warning\n");
    }
}

static void test_primitives_negative(void) {
    printf("[TEST] sign / verify / DS / DNSKEY / public key: refused input...\n");
    char err[DNSSEC_KEY_ERR_LEN];
    dns_dnssec_key_t k;
    CHECK(dns_dnssec_key_generate(13, 0, &k, err, sizeof(err)) == 0);
    uint8_t msg[40] = { 1 }, sig[DNSSEC_SIG_MAX], rd[DNSSEC_DNSKEY_RDATA_MAX];
    size_t sl = 0, rl = dns_dnssec_dnskey_rdata(k.pkey, 13, 256, rd, sizeof(rd));
    CHECK(rl == 68);
    CHECK(dns_dnssec_sign(NULL, 13, 0, msg, 4, sig, sizeof(sig), &sl) == -1);
    CHECK(dns_dnssec_sign(k.pkey, 5, 0, msg, 4, sig, sizeof(sig), &sl) == -1);          /* refused algorithm */
    CHECK(dns_dnssec_sign(k.pkey, 99, 0, msg, 4, sig, sizeof(sig), &sl) == -1);
    CHECK(dns_dnssec_sign(k.pkey, 13, 0, NULL, 4, sig, sizeof(sig), &sl) == -1);
    CHECK(dns_dnssec_sign(k.pkey, 13, 0, msg, 4, NULL, sizeof(sig), &sl) == -1);
    CHECK(dns_dnssec_sign(k.pkey, 13, 0, msg, 4, sig, sizeof(sig), NULL) == -1);
    CHECK(dns_dnssec_sign(k.pkey, 13, 0, msg, 4, sig, 63, &sl) == -1);
    CHECK(dns_dnssec_sign(k.pkey, 13, 0, NULL, 0, sig, sizeof(sig), &sl) == 0);         /* empty data is data */
    CHECK(dns_dnssec_sign(k.pkey, 13, 0, msg, 4, sig, sizeof(sig), &sl) == 0 && sl == 64);
    EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, err, sizeof(err));
    CHECK(pub);
    CHECK(dns_dnssec_verify(NULL, 13, msg, 4, sig, 64) == -1 && dns_dnssec_verify(pub, 5, msg, 4, sig, 64) == -1);
    CHECK(dns_dnssec_verify(pub, 13, NULL, 4, sig, 64) == -1 && dns_dnssec_verify(pub, 13, msg, 4, NULL, 64) == -1);
    CHECK(dns_dnssec_verify(pub, 13, msg, 4, sig, 63) == 0 && dns_dnssec_verify(pub, 13, msg, 4, sig, 65) == 0);
    memset(sig + 32, 0, 32);                                                              /* s = 0 */
    CHECK(dns_dnssec_verify(pub, 13, msg, 4, sig, 64) == 0);
    CHECK(dns_dnssec_verify(pub, 14, msg, 4, sig, 96) == -1);                            /* P-256 key as 14 */
    EVP_PKEY_free(pub);
    /* DNSKEY RDATA of a key that is not the algorithm's */
    CHECK(dns_dnssec_dnskey_rdata(k.pkey, 14, 256, rd, sizeof(rd)) == 0 && dns_dnssec_dnskey_rdata(k.pkey, 5, 256, rd, sizeof(rd)) == 0);
    CHECK(dns_dnssec_dnskey_rdata(NULL, 13, 256, rd, sizeof(rd)) == 0 && dns_dnssec_dnskey_rdata(k.pkey, 13, 256, NULL, 0) == 0);
    CHECK(dns_dnssec_dnskey_rdata(k.pkey, 13, 256, rd, 67) == 0);
    /* public key from DNSKEY RDATA */
    uint8_t b[DNSSEC_DNSKEY_RDATA_MAX];
    memcpy(b, rd, 68);
    CHECK(dns_dnssec_pubkey_from_dnskey(NULL, 0, err, sizeof(err)) == NULL && strstr(err, "protocol"));
    CHECK(dns_dnssec_pubkey_from_dnskey(b, 4, err, sizeof(err)) == NULL);
    b[2] = 2; CHECK(dns_dnssec_pubkey_from_dnskey(b, 68, err, sizeof(err)) == NULL); b[2] = 3;
    b[3] = 5; CHECK(dns_dnssec_pubkey_from_dnskey(b, 68, err, sizeof(err)) == NULL && strstr(err, "not supported")); b[3] = 13;
    CHECK(dns_dnssec_pubkey_from_dnskey(b, 67, err, sizeof(err)) == NULL && strstr(err, "public key of"));
    b[40] ^= 0xff;                                                                        /* a point that is not on the curve */
    CHECK(dns_dnssec_pubkey_from_dnskey(b, 68, err, sizeof(err)) == NULL && strstr(err, "not valid"));
    b[3] = 15; CHECK(dns_dnssec_pubkey_from_dnskey(b, 4 + 31, err, sizeof(err)) == NULL);
    b[3] = 18; CHECK(dns_dnssec_pubkey_from_dnskey(b, 68, err, sizeof(err)) == NULL);
    if (!g_mldsa) {
        uint8_t m[4 + 1312]; memset(m, 7, sizeof(m)); m[0] = 1; m[1] = 0; m[2] = 3; m[3] = 18;
        CHECK(dns_dnssec_pubkey_from_dnskey(m, sizeof(m), err, sizeof(err)) == NULL && strstr(err, "OpenSSL 3.5"));
    }
    dns_dnssec_key_free(&k);

    /* DS digest */
    uint8_t ow[] = { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 }, d[64];
    size_t dl = 0;
    CHECK(dns_dnssec_ds_digest(ow, sizeof(ow), rd, 68, 2, d, sizeof(d), &dl) == 0 && dl == 32);
    CHECK(dns_dnssec_ds_digest(ow, sizeof(ow), rd, 68, 4, d, sizeof(d), &dl) == 0 && dl == 48);
    CHECK(dns_dnssec_ds_digest(ow, sizeof(ow), rd, 68, 4, d, 47, &dl) == -1);
    CHECK(dns_dnssec_ds_digest(ow, sizeof(ow), rd, 68, 1, d, sizeof(d), &dl) == -1);      /* SHA-1: MUST NOT for a new DS */
    CHECK(dns_dnssec_ds_digest(ow, sizeof(ow), rd, 68, 3, d, sizeof(d), &dl) == -1);
    CHECK(dns_dnssec_ds_digest(NULL, 9, rd, 68, 2, d, sizeof(d), &dl) == -1 && dns_dnssec_ds_digest(ow, 0, rd, 68, 2, d, sizeof(d), &dl) == -1);
    CHECK(dns_dnssec_ds_digest(ow, 256, rd, 68, 2, d, sizeof(d), &dl) == -1 && dns_dnssec_ds_digest(ow, 9, rd, 3, 2, d, sizeof(d), &dl) == -1);
    CHECK(dns_dnssec_ds_digest(ow, 9, NULL, 68, 2, d, sizeof(d), &dl) == -1 && dns_dnssec_ds_digest(ow, 9, rd, 68, 2, NULL, 0, &dl) == -1);
    CHECK(dns_dnssec_ds_digest(ow, 9, rd, 68, 2, d, sizeof(d), NULL) == -1);
}

static void b32hex(const uint8_t *in, char *out) {            /* RFC 4648 section 7, 20 octets -> 32 characters, lower case */
    static const char a[] = "0123456789abcdefghijklmnopqrstuv";
    uint64_t acc = 0; int bits = 0; size_t o = 0;
    for (int i = 0; i < 20; i++) {
        acc = (acc << 8) | in[i]; bits += 8;
        while (bits >= 5) { out[o++] = a[(acc >> (bits - 5)) & 31]; bits -= 5; }
    }
    out[o] = 0;
}

static void test_nsec3(void) {
    printf("[TEST] NSEC3 hash (RFC 5155 appendix A: salt aabbccdd, 12 iterations)...\n");
    static const struct { const char *name, *hash; } v[] = {
        { "example.", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom" }, { "a.example.", "35mthgpgcu1qg68fab165klnsnk3dpvl" },
        { "ai.example.", "gjeqe526plbf1g8mklp59enfd789njgi" }, { "ns1.example.", "2t7b4g4vsa5smi47k61mv5bv1a22bojr" },
        { "ns2.example.", "q04jkcevqvmu85r014c7dkba38o0ji5r" }, { "w.example.", "k8udemvp1j2f7eg6jebps17vp3n8i58h" },
        { "*.w.example.", "r53bq7cc2uvmubfu5ocmm6pers9tk9en" }, { "x.w.example.", "b4um86eghhds6nea196smvmlo4ors995" },
        { "y.w.example.", "ji6neoaepv8b5o6k4ev33abha8ht9fgc" }, { "x.y.w.example.", "2vptu5timamqttgl4luu9kg21e0aor3s" },
        { "xx.example.", "t644ebqk9bibcna874givr6joj62mlhv" },
        { "2t7b4g4vsa5smi47k61mv5bv1a22bojr.example.", "kohar7mbb8dc2ce8a9qvl8hon4k53uhi" },
    };
    const uint8_t salt[] = { 0xaa, 0xbb, 0xcc, 0xdd };
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    for (size_t i = 0; i < sizeof(v) / sizeof(*v); i++) {
        uint8_t w[256], h[20], h2[20];
        char s[40];
        size_t wl = wire_name(v[i].name, w);
        CHECK(dns_nsec3_hash(md, w, wl, salt, 4, 12, h) == 0);               /* the context is reused */
        b32hex(h, s);
        CHECK(strcmp(s, v[i].hash) == 0);
        CHECK(dns_nsec3_hash(NULL, w, wl, salt, 4, 12, h2) == 0 && memcmp(h, h2, 20) == 0);
    }
    EVP_MD_CTX_free(md);
    uint8_t w[16], h0[20], h1[20];
    size_t wl = wire_name("example.", w);
    CHECK(dns_nsec3_hash(NULL, w, wl, NULL, 0, 0, h0) == 0 && dns_nsec3_hash(NULL, w, wl, NULL, 0, 1, h1) == 0 && memcmp(h0, h1, 20) != 0);
    CHECK(dns_nsec3_hash(NULL, NULL, 3, NULL, 0, 0, h0) == -1 && dns_nsec3_hash(NULL, w, 0, NULL, 0, 0, h0) == -1);
    CHECK(dns_nsec3_hash(NULL, w, wl, NULL, 4, 0, h0) == -1 && dns_nsec3_hash(NULL, w, wl, NULL, 0, 0, NULL) == -1);
}

/* RFC 8032 section 7.1 TEST 1 (Ed25519, empty message): the exact public key and signature through the key reader and dns_dnssec_sign() */
static void test_rfc8032(void) {
    printf("[TEST] RFC 8032 section 7.1 TEST 1 (Ed25519 exact signature)...\n");
    uint8_t sk[32], pk[32], want[64], sig[64], rd[36];
    CHECK(hexd("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", sk) == 32);
    CHECK(hexd("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", pk) == 32);
    CHECK(hexd("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", want) == 64);
    char b[64], t[200], err[DNSSEC_KEY_ERR_LEN];
    b64e(sk, 32, b);
    snprintf(t, sizeof(t), "Private-key-format: v1.2\nAlgorithm: 15 (ED25519)\nPrivateKey: %s\n", b);
    dns_dnssec_key_t k;
    CHECK(dns_dnssec_key_parse(t, strlen(t), NULL, &k, err, sizeof(err)) == 0);
    CHECK(dns_dnssec_dnskey_rdata(k.pkey, 15, 256, rd, sizeof(rd)) == 36 && memcmp(rd + 4, pk, 32) == 0);
    size_t sl = 0;
    CHECK(dns_dnssec_sign(k.pkey, 15, 0, NULL, 0, sig, sizeof(sig), &sl) == 0 && sl == 64 && memcmp(sig, want, 64) == 0);
    dns_dnssec_key_free(&k);
}

/* YYYYMMDDHHMMSS to the epoch, written down for the test (the key text carries it so; 20000101000000 is 946684800) */
static bool test_time(const char *s, uint32_t *out) {
    static const struct { const char *s; uint32_t t; } kat[] = {
        { "20000101000000", 946684800u }, { "20260102000000", 1767312000u }, { "20260501000000", 1777593600u }, { "20261201000000", 1796083200u }, { "20270101000000", 1798761600u },
        { "20260901000000", 1788220800u }, { "20260921000000", 1789948800u }, { "20260101000000", 1767225600u }, { "20260103000000", 1767398400u }, { "20260104000000", 1767484800u }, { "20260201000000", 1769904000u }, { "20260203000000", 1770076800u },
    };
    for (size_t i = 0; i < sizeof(kat) / sizeof(kat[0]); i++) if (strcmp(s, kat[i].s) == 0) { *out = kat[i].t; return true; }
    return false;
}

/* "Predecessor:" and "Successor:" (dnssec-keygen -S): key tags of 1 to 5 digits, and what BIND 9.20.31 accepts around the number (measured with dnssec-settime) */
static void test_keymeta_numbers(void) {
    printf("[TEST] the key tags of a predecessor and a successor in a key file...\n");
    static const unsigned tags[] = { 0, 7, 9, 10, 99, 100, 999, 1000, 9999, 10000, 65535 };
    static const char *const sep[] = { " ", "\t", "    " }, *const end[] = { "", "\n", "  \n", "\r\n", " 8\n" };
    for (size_t i = 0; i < sizeof(tags) / sizeof(tags[0]); i++) {
        for (size_t s = 0; s < sizeof(sep) / sizeof(sep[0]); s++) {
            for (size_t e = 0; e < sizeof(end) / sizeof(end[0]); e++) {
                char t[64];
                dns_dnssec_keymeta_t m;
                snprintf(t, sizeof(t), "Successor:%s%u%s", sep[s], tags[i], end[e]);
                dns_dnssec_keymeta_parse(t, strlen(t), &m);
                CHECK(m.has_succ && m.succ == tags[i] && !m.has_pred);
                snprintf(t, sizeof(t), "Predecessor:%s%u%s", sep[s], tags[i], end[e]);
                dns_dnssec_keymeta_parse(t, strlen(t), &m);
                CHECK(m.has_pred && m.pred == tags[i] && !m.has_succ);
            }
        }
    }
    static const struct { const char *text; bool has; unsigned v; } more[] = {
        { "  successor: 7\n", true, 7 }, { "; Successor: 7\n", true, 7 }, { "Successor: 007\n", true, 7 }, { "Successor:7\n", true, 7 }, { "Successor: 7\nSuccessor: 8\n", true, 8 }, { "Successor: 8\nSuccessor: 7\n", true, 7 }, { "Successor: 7\nSuccessor: x\n", true, 7 },
        { "Successor: 65536\n", false, 0 }, { "Successor: 4294967295\n", false, 0 }, { "Successor: 99999999999999999999\n", false, 0 }, { "Successor:\n", false, 0 }, { "Successor:   \n", false, 0 },
        { "Successor: abc\n", false, 0 }, { "Successor: 7x\n", false, 0 }, { "Successor: -1\n", false, 0 }, { "Successor: +7\n", false, 0 }, { "Successor: 0x10\n", false, 0 }, { "Successor", false, 0 },
    };
    for (size_t i = 0; i < sizeof(more) / sizeof(more[0]); i++) {
        dns_dnssec_keymeta_t m;
        dns_dnssec_keymeta_parse(more[i].text, strlen(more[i].text), &m);
        CHECK(m.has_succ == more[i].has && (!m.has_succ || m.succ == more[i].v));
    }
    /* the text ends at its length, not at a NUL: nothing behind it is read */
    dns_dnssec_keymeta_t m;
    dns_dnssec_keymeta_parse("Successor: 12345", 12, &m);
    CHECK(m.has_succ && m.succ == 1);
    dns_dnssec_keymeta_parse("Private-key-format: v1.3", 23, &m);
    CHECK(m.major == 0 || (m.major == 1 && m.minor != 3));
}

/* DNSSEC_KEY_BIND_FILE: the lines dnssec-settime 9.20.31 refuses a .private file for */
static void test_bind_file_lines(void) {
    printf("[TEST] a .private file that BIND refuses...\n");
    static const dns_dnssec_key_opts_t file = { .flags = DNSSEC_KEY_BIND_FILE };
    dns_dnssec_key_t k;
    char err[DNSSEC_KEY_ERR_LEN], good[2048], t[2300];
    size_t gl = 0;
    CHECK(dns_dnssec_key_generate(13, 0, &k, err, sizeof(err)) == 0);
    CHECK(dns_dnssec_key_write(&k, good, sizeof(good), &gl, err, sizeof(err)) == 0);
    good[gl] = '\0';
    dns_dnssec_key_free(&k);
    static const struct { const char *more; bool file_ok; } add[] = {
        { "", true }, { "Publish: 20260101000000\nPublish: 20260102000000\n", true }, { "Successor: 7\nSuccessor: 8\n", true }, { "Successor:\t7\r\n", true },
        { "Successor:7\n", false }, { "Predecessor:7\n", false }, { "Successor: abc\n", false }, { "Successor: 7x\n", false }, { "Successor: 0x7\n", false }, { "Predecessor: -1\n", false },
        { "Successor: 99999999999\n", false }, { "Successor: 4294967295\n", true }, { "Successor: 7 8\n", true }, { "Activate: 2026\n", false }, { "Activate: 20261301000000\n", false }, { "Inactive: 20260230000000\n", false },
        { "Delete: never\n", false }, { "Publish: 20260101000000x\n", false }, { "Revoke: 20260101000000 x\n", true }, { "DSPublish: 1\n", false }, { "SyncPublish: 19691231235959\n", true },
        { "Foo: bar\n", true }, { "Foo:bar\n", true }, { "Publish:20260101000000\n", false }, { "SyncDelete:20260101000000\n", false }, { "Successor:\n", false },
        { "Successor:   \n", false }, { "Successor:", false }, { "Algorithm: 13\n", false }, { "Private-key-format: v1.3\n", false }, { "PrivateKey: AAAA\n", false },
    };
    for (size_t i = 0; i < sizeof(add) / sizeof(add[0]); i++) {
        snprintf(t, sizeof(t), "%s%s", good, add[i].more);
        int rc = dns_dnssec_key_parse(t, strlen(t), &file, &k, err, sizeof(err));
        CHECK((rc == 0) == add[i].file_ok);
        if (rc == 0) dns_dnssec_key_free(&k);
        else CHECK(strstr(err, "line ") != NULL && (strstr(err, "private key is invalid") || strstr(err, "syntax error") || strstr(err, "out of range")));
    }
    snprintf(t, sizeof(t), "%sSuccessor:7\n", good);                       /* the text of a database is read as before */
    CHECK(dns_dnssec_key_parse(t, strlen(t), NULL, &k, err, sizeof(err)) == 0);
    dns_dnssec_key_free(&k);
    static const struct { const char *version; bool file_ok, db_ok; } ver[] = {          /* a file: any version of major 1, as BIND; else v1.2 and v1.3 */
        { "v1.3", true, true }, { "v1.4", true, false }, { "v1.0", true, false }, { "v1.10", true, false }, { "v2.0", false, false }, { "v1.", false, false }, { "v1.x", false, false },
    };
    char *rest = strchr(good, '\n');
    CHECK(rest != NULL);
    for (size_t i = 0; rest && i < sizeof(ver) / sizeof(ver[0]); i++) {
        snprintf(t, sizeof(t), "Private-key-format: %s%s", ver[i].version, rest);
        int rc = dns_dnssec_key_parse(t, strlen(t), &file, &k, err, sizeof(err));
        CHECK((rc == 0) == ver[i].file_ok);
        if (rc == 0) dns_dnssec_key_free(&k);
        rc = dns_dnssec_key_parse(t, strlen(t), NULL, &k, err, sizeof(err));
        CHECK((rc == 0) == ver[i].db_ok);
        if (rc == 0) dns_dnssec_key_free(&k);
    }
}

/* the timing metadata of key files and the rules of BIND 9.20 (dst_api.c dst_key_is_*(), dnssec.c dns_dnssec_keyactive(), dns_dnssec_get_hints(), syncpublish(), syncdelete()) */
static void test_keymeta(void) {
    printf("[TEST] timing metadata of a key file...\n");
    dns_dnssec_keymeta_t m;
    dns_dnssec_hints_t h;
    const uint32_t NOW = 1790000000u;                          /* 2026-09-21 */
    /* a .private file: the 1.3 format with the lines; "Name: value" in a .key file is a comment */
    const char *t = "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nCreated: 20260101000000\nPublish: 20260102000000\nActivate: 20260103000000\n"
                    "Inactive: 20260901000000\nDelete: 20261201000000\nRevoke: 20270101000000\nSyncPublish: 20260110000000\nSyncDelete: 20260915000000\nPublish: 20260102000000\n";
    dns_dnssec_keymeta_parse(t, strlen(t), &m);
    CHECK(m.major == 1 && m.minor == 3 && m.has_created && m.has_publish && m.has_activate && m.has_inactive && m.has_delete && m.has_revoke && m.has_syncpublish && m.has_syncdelete);
    uint32_t want;
    CHECK(test_time("20260102000000", &want) && m.publish == want);
    const char *twice = "Publish: 20300101000000\nPublish: 20260102000000\nPublish: never\n";
    dns_dnssec_keymeta_parse(twice, strlen(twice), &m);
    CHECK(m.has_publish && m.publish == want);                                            /* given twice: the later one (BIND); a line that is no time is not one */
    dns_dnssec_keymeta_parse(t, strlen(t), &m);
    /* inactive: the key was active until 2026-09-01; deleted on 2026-12-01 (in the future) */
    CHECK(!dns_dnssec_keymeta_active(&m, NOW));
    dns_dnssec_keymeta_hints(&m, NOW, &h);
    CHECK(h.publish && !h.sign && !h.revoke && !h.remove && h.prepublish == 0 && !h.revoke_flag);
    uint32_t t_mid;
    CHECK(test_time("20260501000000", &t_mid));
    CHECK(dns_dnssec_keymeta_active(&m, t_mid));
    dns_dnssec_keymeta_hints(&m, t_mid, &h);
    CHECK(h.publish && h.sign);
    uint32_t t_del;
    CHECK(test_time("20261201000000", &t_del));
    dns_dnssec_keymeta_hints(&m, t_del, &h);
    CHECK(h.remove && !h.publish && !h.sign);                                                              /* the delete time (not before): neither published nor signing */
    CHECK(!dns_dnssec_keymeta_active(&m, t_del));
    uint32_t t_rev;
    CHECK(test_time("20270101000000", &t_rev));
    /* a revoked key that is published signs (RFC 5011), but not when it is also to be removed */
    dns_dnssec_keymeta_t r;
    const char *tr = "Private-key-format: v1.3\nAlgorithm: 13\nPublish: 20260102000000\nRevoke: 20260201000000\n";
    dns_dnssec_keymeta_parse(tr, strlen(tr), &r);
    dns_dnssec_keymeta_hints(&r, NOW, &h);
    CHECK(h.publish && h.revoke && h.sign && h.revoke_flag && dns_dnssec_keymeta_active(&r, NOW));
    /* the activation date is set, the publication date is not: published now; activation in the future: prepublish */
    const char *tf = "Private-key-format: v1.3\nAlgorithm: 13\nActivate: 20260922000000\n";
    dns_dnssec_keymeta_t f;
    dns_dnssec_keymeta_parse(tf, strlen(tf), &f);
    dns_dnssec_keymeta_hints(&f, NOW, &h);
    CHECK(!h.sign && !h.publish && h.prepublish == 0 && !dns_dnssec_keymeta_active(&f, NOW));
    const char *tg = "Private-key-format: v1.3\nAlgorithm: 13\nPublish: 20260101000000\nActivate: 20260922000000\n";
    dns_dnssec_keymeta_t g;
    dns_dnssec_keymeta_parse(tg, strlen(tg), &g);
    dns_dnssec_keymeta_hints(&g, NOW, &h);
    CHECK(h.publish && !h.sign && h.prepublish > 0 && h.prepublish < 86400 * 2);
    /* the activation date is past and there is no publication date: published (BIND: "publish now, activate later" and "activated, so published") */
    const char *th = "Private-key-format: v1.3\nAlgorithm: 13\nActivate: 20260101000000\n";
    dns_dnssec_keymeta_t hh;
    dns_dnssec_keymeta_parse(th, strlen(th), &hh);
    dns_dnssec_keymeta_hints(&hh, NOW, &h);
    CHECK(h.publish && h.sign);
    /* 1.2 keys (and a text without a format line): every key is active, no sync records; no metadata at all (1.3): not active */
    dns_dnssec_keymeta_t o;
    const char *to = "Private-key-format: v1.2\nAlgorithm: 13\nCreated: 20260101000000\nDelete: 20260101000000\nSyncPublish: 20260101000000\n";
    dns_dnssec_keymeta_parse(to, strlen(to), &o);
    CHECK(o.major == 1 && o.minor == 2 && dns_dnssec_keymeta_active(&o, NOW) && !dns_dnssec_keymeta_syncpublish(&o, NOW) && !dns_dnssec_keymeta_syncdelete(&o, NOW));
    dns_dnssec_keymeta_t none;
    dns_dnssec_keymeta_parse("", 0, &none);
    CHECK(none.major == 0 && !dns_dnssec_keymeta_active(&none, NOW));                                      /* a key made from the DNSKEY RDATA alone (BIND: not active) */
    /* Delete in the past: removed (a key with only a Created time has none) */
    const char *tu = "Private-key-format: v1.3\nAlgorithm: 13\nCreated: 20260101000000\nDelete: 20260101000000\n";
    dns_dnssec_keymeta_t u;
    dns_dnssec_keymeta_parse(tu, strlen(tu), &u);
    dns_dnssec_keymeta_hints(&u, NOW, &h);
    CHECK(h.remove && !dns_dnssec_keymeta_active(&u, NOW));
    const char *tc = "Private-key-format: v1.3\nAlgorithm: 13\nCreated: 20260101000000\n";
    dns_dnssec_keymeta_parse(tc, strlen(tc), &u);
    dns_dnssec_keymeta_hints(&u, NOW, &h);
    CHECK(!h.remove && !h.publish && !h.sign);
    /* sync records: SyncPublish in the past and SyncDelete not before now: publish; SyncDelete is strictly before now for the first, not after for the second (BIND quirk) */
    dns_dnssec_keymeta_t s;
    const char *ts = "Private-key-format: v1.3\nAlgorithm: 13\nSyncPublish: 20260901000000\n";
    dns_dnssec_keymeta_parse(ts, strlen(ts), &s);
    CHECK(dns_dnssec_keymeta_syncpublish(&s, NOW) && !dns_dnssec_keymeta_syncdelete(&s, NOW));
    char ts2[200];
    uint32_t tn = 1790000000u;
    char timebuf[16];
    (void)tn;
    snprintf(timebuf, sizeof(timebuf), "%s", "20260921000000");
    snprintf(ts2, sizeof(ts2), "Private-key-format: v1.3\nAlgorithm: 13\nSyncPublish: 20260901000000\nSyncDelete: %s\n", timebuf);
    dns_dnssec_keymeta_parse(ts2, strlen(ts2), &s);
    uint32_t sd;
    CHECK(test_time(timebuf, &sd));
    CHECK(!dns_dnssec_keymeta_syncpublish(&s, sd + 1) && dns_dnssec_keymeta_syncpublish(&s, sd) && dns_dnssec_keymeta_syncdelete(&s, sd) && dns_dnssec_keymeta_syncdelete(&s, sd + 1) && !dns_dnssec_keymeta_syncdelete(&s, sd - 1));
    /* .key comments, bad times, long lines, text without a trailing newline */
    const char *tk = "; This is a key-signing key, keyid 1, for example.test.\n; Created: 20260101000000\n; Publish: 20260101000000\n;Activate:   20260101000000\nexample.test. IN DNSKEY 257 3 13 AA==\n";
    dns_dnssec_keymeta_parse(tk, strlen(tk), &m);
    CHECK(m.has_created && m.has_publish && m.has_activate && !m.has_inactive && m.major == 0);
    const char *tb = "Publish: 2026\nActivate: 20261301000000\nRevoke: x\nInactive: 20260101000000";
    dns_dnssec_keymeta_parse(tb, strlen(tb), &m);
    CHECK(!m.has_publish && !m.has_revoke && !m.has_activate && m.has_inactive);
}

/* a key file pair: the .private file says what it says, the .key file (its comments) what the private file does not (BIND dst_key_fromnamedfile() reads both) */
static void test_keymeta_merge(void) {
    printf("[TEST] timing metadata of a .private file and a .key file are merged...\n");
    const char *priv = "Private-key-format: v1.3\nAlgorithm: 13\nCreated: 20260101000000\nPublish: 20260102000000\n";
    const char *pubk = "; This is a key-signing key, keyid 1, for example.test.\n; Created: 20250101000000\n; Publish: 20250102000000\n; Activate: 20260103000000\n; SyncPublish: 20260104000000\n";
    dns_dnssec_keymeta_t a, b;
    dns_dnssec_keymeta_parse(priv, strlen(priv), &a);
    dns_dnssec_keymeta_parse(pubk, strlen(pubk), &b);
    CHECK(b.major == 0 && !b.has_delete);
    dns_dnssec_keymeta_merge(&a, &b);
    uint32_t want;
    CHECK(a.major == 1 && a.minor == 3);
    CHECK(test_time("20260101000000", &want) && a.has_created && a.created == want);                      /* the private file wins ... */
    CHECK(test_time("20260102000000", &want) && a.has_publish && a.publish == want);
    CHECK(test_time("20260103000000", &want) && a.has_activate && a.activate == want);                    /* ... the .key file fills what it lacks */
    CHECK(test_time("20260104000000", &want) && a.has_syncpublish && a.syncpublish == want);
    CHECK(!a.has_delete && !a.has_revoke && !a.has_inactive && !a.has_syncdelete);
    dns_dnssec_keymeta_t c;
    memset(&c, 0, sizeof(c));
    dns_dnssec_keymeta_merge(&c, &a);                                                                      /* nothing there: everything comes over, the format too */
    CHECK(c.major == 1 && c.minor == 3 && c.has_created && c.has_publish && c.has_activate && c.has_syncpublish);
    dns_dnssec_keymeta_t d;
    const char *all = "Private-key-format: v1.3\nRevoke: 20260201000000\nInactive: 20260202000000\nDelete: 20260203000000\nSyncDelete: 20260204000000\n";
    dns_dnssec_keymeta_parse(all, strlen(all), &d);
    dns_dnssec_keymeta_merge(&c, &d);
    CHECK(c.has_revoke && c.has_inactive && c.has_delete && c.has_syncdelete && c.has_publish);
    CHECK(test_time("20260203000000", &want) && c.del == want && test_time("20260201000000", &want) && c.revoke == want);
    /* dnssec-keygen -S: "Predecessor: 42124" / "Successor: 53069" (the later one counts, as BIND; a number that is no key id is no number) */
    dns_dnssec_keymeta_t pm, pn, bad;
    const char *tp = "Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\nSuccessor: 53069\nSuccessor: 7\nCreated: 20260101000000\n";
    dns_dnssec_keymeta_parse(tp, strlen(tp), &pm);
    CHECK(pm.has_succ && pm.succ == 7 && !pm.has_pred && pm.has_created);
    const char *tq = "Private-key-format: v1.3\nPredecessor: 42124\n";
    dns_dnssec_keymeta_parse(tq, strlen(tq), &pn);
    CHECK(pn.has_pred && pn.pred == 42124 && !pn.has_succ);
    const char *tb = "Private-key-format: v1.3\nPredecessor: x\nSuccessor: 70000\nPredecessor:\n";
    dns_dnssec_keymeta_parse(tb, strlen(tb), &bad);
    CHECK(!bad.has_pred && !bad.has_succ);
    dns_dnssec_keymeta_merge(&pm, &pn);                                                                    /* the one file has what the other lacks */
    CHECK(pm.has_pred && pm.pred == 42124 && pm.has_succ && pm.succ == 7);
}

int main(void) {
    printf("=== dns_dnssec_key tests ===\n");
    g_mldsa = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-44", NULL) != NULL;
    test_alg_table();
    test_key_tag();
    test_kats();
    test_rfc8032();
    test_parse_negative();
    test_rsa();
    test_generate_write();
    test_primitives_negative();
    test_nsec3();
    test_keymeta();
    test_keymeta_numbers();
    test_bind_file_lines();
    test_keymeta_merge();
    printf("=== PASSED ===\n");
    return 0;
}
