/*
 * fuzz_dnssec_key_text.c - libFuzzer harness for the ISC private key text reader and what hangs on it (dns_dnssec_key.c): an
 * arbitrary file is parsed (with and without the SIG(0) reading, with a forced / default algorithm); a key that is accepted by
 * the strict reading must give a DNSKEY RDATA, write back as text that reads again to the same DNSKEY RDATA (not an ML-DSA-44 key
 * read from the expanded form: that one is refused for writing), and sign a message that its public key verifies.  The SIG(0)
 * reading is lenient (inconsistent RSA fields are accepted), so it is only run for crashes.
 * Properties: no crash, no leak, no out-of-bounds access, abort() on an accepted key that breaks one of the above.
 */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>

#include "dns_dnssec_key.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    dns_dnssec_keymeta_t meta;                                       /* the timing lines and numbers of a key file: any octets, no NUL behind them */
    dns_dnssec_keymeta_parse((const char *)data, size, &meta);
    if (size < 2) return 0;
    const bool compat = (data[0] & 1) != 0;
    dns_dnssec_key_opts_t o = { compat ? DNSSEC_KEY_SIG0_COMPAT : 0, 0, 0 };
    static const uint8_t algs[] = { 0, 8, 10, 13, 14, 15, 16, 18 };
    o.force_alg = (data[0] & 2) ? algs[(data[0] >> 2) & 7] : 0;
    o.default_alg = (data[0] & 0x80) ? algs[(data[1]) & 7] : 0;
    dns_dnssec_key_t k;
    char err[DNSSEC_KEY_ERR_LEN];
    if (dns_dnssec_key_parse((const char *)data + 2, size - 2, &o, &k, err, sizeof(err)) != 0) return 0;

    char *text = malloc(DNSSEC_KEY_TEXT_MAX);
    uint8_t rd[DNSSEC_DNSKEY_RDATA_MAX], rd2[DNSSEC_DNSKEY_RDATA_MAX], sig[DNSSEC_SIG_MAX], msg[16] = "fuzz";
    size_t tl = 0, sl = 0;
    if (!text) abort();
    size_t rl = dns_dnssec_dnskey_rdata(k.pkey, k.algorithm, 257, rd, sizeof(rd));
    if (!compat && rl == 0) abort();                       /* an accepted key has a public key */

    if (!compat) {
        int w = dns_dnssec_key_write(&k, text, DNSSEC_KEY_TEXT_MAX, &tl, err, sizeof(err));
        if (k.warnings & DNSSEC_KEYW_MLDSA_EXPANDED) {
            if (w == 0) abort();                           /* no seed: it cannot be written as v1.3 */
        } else {
            if (w != 0) abort();
            dns_dnssec_key_t again;
            if (dns_dnssec_key_parse(text, tl, NULL, &again, err, sizeof(err)) != 0) abort();
            size_t rl2 = dns_dnssec_dnskey_rdata(again.pkey, again.algorithm, 257, rd2, sizeof(rd2));
            if (rl2 != rl || memcmp(rd, rd2, rl) != 0) abort();
            dns_dnssec_key_free(&again);
        }
    }
    if (rl) {
        EVP_PKEY *pub = dns_dnssec_pubkey_from_dnskey(rd, rl, err, sizeof(err));
        int sg = dns_dnssec_sign(k.pkey, k.algorithm, 0, msg, sizeof(msg), sig, sizeof(sig), &sl);
        if (!compat && (!pub || sg != 0 || dns_dnssec_verify(pub, k.algorithm, msg, sizeof(msg), sig, sl) != 1)) abort();
        if (compat && pub && sg == 0) (void)dns_dnssec_verify(pub, k.algorithm, msg, sizeof(msg), sig, sl);
        EVP_PKEY_free(pub);
    }
    free(text);
    dns_dnssec_key_free(&k);
    return 0;
}
