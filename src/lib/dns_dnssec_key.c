/*
 * dns_dnssec_key.c - DNSSEC keys, sign and verify, key tag, DS digest and NSEC3 hash.  See dns_dnssec_key.h.
 *
 * Specifications read for this file (the RFC is read before the code is written):
 *   RFC 3110 section 2         RSA public key: exponent length (1 octet, or 0 and 2 octets), exponent, modulus
 *   RFC 5702 sections 2, 3     RSA/SHA-256 and RSA/SHA-512: PKCS#1 v1.5 signature, the public key as RFC 3110
 *   RFC 6605 sections 4, 5     ECDSA: public key x | y and signature r | s, each 32 (P-256) or 48 (P-384) octets; DS digest type 4
 *   RFC 8080 section 3         EdDSA: the raw RFC 8032 public key (32 / 57 octets) and signature (64 / 114 octets)
 *   draft-westerbaan-dnssec-mldsa-04 sections 3, 4   ML-DSA-44: 1312-octet public key, 2420-octet signature, pure ML-DSA with an empty context
 *   RFC 4034 appendix B        key tag; section 5.1.4 DS digest
 *   RFC 5155 section 5         NSEC3 hash
 *   ISC Private-key-format v1.2 / v1.3: the text BIND 9 writes (lib/dns/dst_parse.c); the fields per algorithm are the ones the
 *   RFC 5702 / RFC 6605 / RFC 8080 examples and the draft's example show
 */
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#include <strings.h>

#include "dns_dnssec_key.h"

#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif

/* OSSL_PKEY_PARAM_ML_DSA_SEED of OpenSSL 3.5, OSSL_SIGNATURE_PARAM_DETERMINISTIC: spelled out so that the file still builds against OpenSSL 3.0 */
#define MLDSA_PARAM_SEED "seed"
#define SIGNATURE_PARAM_DETERMINISTIC "deterministic"
#define MLDSA_NAME "ML-DSA-44"
#define MSG_NO_MLDSA "this OpenSSL has no ML-DSA-44 (OpenSSL 3.5 or later is required for algorithm 18)"

#define RSA_FIELD_MAX 520          /* a 4096-bit number is 512 octets; the leading zeros are stripped after decoding */
#define RSA_EXP_MAX 32
#define RSA_CRT_MAX 264

static void set_err(char *err, size_t n, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void set_err(char *err, size_t n, const char *fmt, ...) {
    if (!err || n == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, n, fmt, ap);
    va_end(ap);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* base64 (RFC 4648 section 4), strict                                                                              */
/* ------------------------------------------------------------------------------------------------------------- */

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* A whole number of 4-character quanta, the alphabet only, '=' at the very end (at most 2).  0 and *olen; -1 when the text is not
 * base64 or the octets do not fit cap (a value longer than the buffer is refused, never cut: a cut RSA modulus is another key). */
int dns_dnssec_b64_decode(const char *v, size_t n, uint8_t *out, size_t cap, size_t *olen) {
    if (n == 0 || n % 4 != 0) return -1;
    size_t pad = 0;
    if (v[n - 1] == '=') pad++;
    if (v[n - 2] == '=') pad++;
    size_t o = 0;
    for (size_t i = 0; i < n; i += 4) {
        uint32_t w = 0;
        size_t keep = 3;
        for (size_t j = 0; j < 4; j++) {
            size_t pos = i + j;
            int c;
            if (pos >= n - pad) {
                if (v[pos] != '=') return -1;
                c = 0;
                keep--;
            } else {
                c = b64_val(v[pos]);
                if (c < 0) return -1;
            }
            w = (w << 6) | (uint32_t)c;
        }
        if (pad && i + 4 == n && (w & (pad == 1 ? 0xFFu : 0xFFFFu)) != 0) return -1;   /* RFC 4648 section 3.5: the unused bits are zero */
        for (size_t k = 0; k < keep; k++) {
            if (o >= cap) return -1;
            out[o++] = (uint8_t)(w >> (16 - 8 * k));
        }
    }
    *olen = o;
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* the lines of a private key file                                                                                  */
/* ------------------------------------------------------------------------------------------------------------- */

#define KEY_LINES_MAX 64

typedef struct { const char *name; size_t nlen; const char *val; size_t vlen; } kline_t;

static bool name_char(char c, bool first) {
    return isalpha((unsigned char)c) || (!first && (isdigit((unsigned char)c) || c == '-'));
}

/* "Name: value" lines (RFC-style blank lines are skipped, CR is dropped); false when a line is not of that form */
static bool scan_lines(const char *text, size_t len, kline_t *lines, size_t *n) {
    size_t cnt = 0, pos = 0;
    while (pos < len) {
        size_t end = pos;
        while (end < len && text[end] != '\n') end++;
        size_t b = pos, e = end;
        pos = end < len ? end + 1 : end;
        while (b < e && (text[b] == ' ' || text[b] == '\t')) b++;
        while (e > b && (text[e - 1] == ' ' || text[e - 1] == '\t' || text[e - 1] == '\r')) e--;
        if (b == e) continue;
        size_t k = b;
        while (k < e && name_char(text[k], k == b)) k++;
        if (k == b || k >= e || text[k] != ':') return false;
        if (cnt == KEY_LINES_MAX) return false;
        lines[cnt].name = text + b;
        lines[cnt].nlen = k - b;
        size_t vb = k + 1;
        while (vb < e && (text[vb] == ' ' || text[vb] == '\t')) vb++;
        lines[cnt].val = text + vb;
        lines[cnt].vlen = e - vb;
        cnt++;
    }
    *n = cnt;
    return true;
}

/* the first occurrence of a field */
static const kline_t *find_line(const kline_t *lines, size_t n, const char *name) {
    size_t nl = strlen(name);
    for (size_t i = 0; i < n; i++)
        if (lines[i].nlen == nl && memcmp(lines[i].name, name, nl) == 0) return &lines[i];
    return NULL;
}

/* the base64 value of a field as octets (no leading zeros kept when strip) */
static int field_octets(const kline_t *lines, size_t n, const char *name, uint8_t *buf, size_t cap, size_t *olen, char *err, size_t errlen) {
    const kline_t *l = find_line(lines, n, name);
    if (!l) {
        set_err(err, errlen, "the key content has no \"%s:\" line", name);
        return -1;
    }
    if (dns_dnssec_b64_decode(l->val, l->vlen, buf, cap, olen) != 0) {
        set_err(err, errlen, "\"%s:\" is not base64 or is too long", name);
        return -1;
    }
    return 0;
}

static const uint8_t *strip_zeros(const uint8_t *b, size_t *len) {
    while (*len > 0 && *b == 0) {
        b++;
        (*len)--;
    }
    return b;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* EVP_PKEY from the fields                                                                                          */
/* ------------------------------------------------------------------------------------------------------------- */

static void free_bns(BIGNUM *a[], size_t n) {
    for (size_t i = 0; i < n; i++) BN_clear_free(a[i]);
}

/* n = p q, d e = 1 modulo p - 1 and q - 1 (so also modulo their lcm), and the CRT fields agree: a damaged key text is refused here
 * instead of making signatures that do not verify */
static bool rsa_consistent(const BIGNUM *n, const BIGNUM *e, const BIGNUM *d, const BIGNUM *p, const BIGNUM *q, const BIGNUM *dp, const BIGNUM *dq, const BIGNUM *qi) {
    BN_CTX *c = BN_CTX_new();
    BIGNUM *t = BN_new(), *pm = BN_new(), *qm = BN_new();
    bool ok = c && t && pm && qm && BN_sub(pm, p, BN_value_one()) && BN_sub(qm, q, BN_value_one());
    ok = ok && BN_mul(t, p, q, c) && BN_cmp(t, n) == 0;
    ok = ok && BN_mod(t, d, pm, c) && BN_cmp(t, dp) == 0 && BN_mod(t, d, qm, c) && BN_cmp(t, dq) == 0;
    ok = ok && BN_mod_mul(t, e, dp, pm, c) && BN_is_one(t) && BN_mod_mul(t, e, dq, qm, c) && BN_is_one(t);
    ok = ok && BN_mod_mul(t, q, qi, p, c) && BN_is_one(t);
    BN_clear_free(t); BN_clear_free(pm); BN_clear_free(qm);
    BN_CTX_free(c);
    return ok;
}

static EVP_PKEY *rsa_from_fields(const kline_t *lines, size_t nl, unsigned flags, unsigned *bits_out, char *err, size_t errlen) {
    const bool compat = (flags & DNSSEC_KEY_SIG0_COMPAT) != 0;
    uint8_t buf[8][RSA_FIELD_MAX];
    size_t len[8] = {0};
    const char *names[8] = { "Modulus", "PublicExponent", "PrivateExponent", "Prime1", "Prime2", "Exponent1", "Exponent2", "Coefficient" };
    const size_t caps[8] = { RSA_FIELD_MAX, RSA_EXP_MAX + 8, RSA_FIELD_MAX, RSA_CRT_MAX, RSA_CRT_MAX, RSA_CRT_MAX, RSA_CRT_MAX, RSA_CRT_MAX };
    bool have[8] = { false };
    EVP_PKEY *pkey = NULL;
    BIGNUM *bn[8] = { NULL };
    RSA *rsa = NULL;
    int rc = -1;

    for (int i = 0; i < 8; i++) {
        const bool optional = compat && i >= 3;
        if (!find_line(lines, nl, names[i])) {
            if (optional) continue;
            set_err(err, errlen, "the key content has no \"%s:\" line", names[i]);
            goto done;
        }
        if (field_octets(lines, nl, names[i], buf[i], caps[i], &len[i], NULL, 0) != 0) {
            if (i == 0) set_err(err, errlen, "the RSA modulus is longer than %d bits", DNSSEC_RSA_MAX_BITS);
            else set_err(err, errlen, "\"%s:\" is not base64 or is too long", names[i]);
            goto done;
        }
        have[i] = true;
    }
    for (int i = 0; i < 8; i++) {
        if (!have[i]) continue;
        const uint8_t *s = strip_zeros(buf[i], &len[i]);
        if (len[i] == 0) {
            set_err(err, errlen, "\"%s:\" is zero", names[i]);
            goto done;
        }
        bn[i] = BN_bin2bn(s, (int)len[i], NULL);
        if (!bn[i]) {
            set_err(err, errlen, "out of memory");
            goto done;
        }
        if (i >= 2) BN_set_flags(bn[i], BN_FLG_CONSTTIME);
    }
    unsigned bits = (unsigned)BN_num_bits(bn[0]);
    if (bits > DNSSEC_RSA_MAX_BITS) {
        set_err(err, errlen, "the RSA modulus is longer than %d bits", DNSSEC_RSA_MAX_BITS);
        goto done;
    }
    if (bits < (compat ? DNSSEC_RSA_SIG0_MIN_BITS : DNSSEC_RSA_IMPORT_MIN_BITS)) {
        set_err(err, errlen, "the RSA modulus is shorter than %d bits", compat ? DNSSEC_RSA_SIG0_MIN_BITS : DNSSEC_RSA_IMPORT_MIN_BITS);
        goto done;
    }
    if (BN_num_bits(bn[1]) < 2 || !BN_is_odd(bn[1]) || len[1] > RSA_EXP_MAX) {
        set_err(err, errlen, "the RSA public exponent is not an odd number of at most %d octets", RSA_EXP_MAX);
        goto done;
    }
    if (!compat && !rsa_consistent(bn[0], bn[1], bn[2], bn[3], bn[4], bn[5], bn[6], bn[7])) {
        set_err(err, errlen, "the RSA key fields are inconsistent");
        goto done;
    }
    rsa = RSA_new();
    if (!rsa) {
        set_err(err, errlen, "out of memory");
        goto done;
    }
    if (RSA_set0_key(rsa, bn[0], bn[1], bn[2]) != 1) {
        set_err(err, errlen, "the RSA key is not valid");
        goto done;
    }
    bn[0] = bn[1] = bn[2] = NULL;                 /* the RSA owns them now */
    if (have[3] && have[4] && RSA_set0_factors(rsa, bn[3], bn[4]) == 1) bn[3] = bn[4] = NULL;
    if (have[5] && have[6] && have[7] && RSA_set0_crt_params(rsa, bn[5], bn[6], bn[7]) == 1) bn[5] = bn[6] = bn[7] = NULL;
    pkey = EVP_PKEY_new();
    if (!pkey || EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
        set_err(err, errlen, "out of memory");
        goto done;
    }
    rsa = NULL;
    *bits_out = bits;
    rc = 0;
done:
    free_bns(bn, 8);
    RSA_free(rsa);
    OPENSSL_cleanse(buf, sizeof(buf));
    return rc == 0 ? pkey : NULL;
}

static size_t ec_coord_len(uint8_t alg) { return alg == DNSSEC_ALG_ECDSAP256SHA256 ? 32 : (alg == DNSSEC_ALG_ECDSAP384SHA384 ? 48 : 0); }

static EVP_PKEY *ec_from_scalar(uint8_t alg, const uint8_t *priv, size_t plen, bool check, char *err, size_t errlen) {
    EC_KEY *eckey = EC_KEY_new_by_curve_name(alg == DNSSEC_ALG_ECDSAP384SHA384 ? NID_secp384r1 : NID_X9_62_prime256v1);
    BIGNUM *d = BN_bin2bn(priv, (int)plen, NULL);
    EC_POINT *pub = NULL;
    BN_CTX *ctx = BN_CTX_new();
    EVP_PKEY *pkey = NULL;
    const EC_GROUP *group = eckey ? EC_KEY_get0_group(eckey) : NULL;
    bool ok = eckey && d && ctx && group;
    if (ok) BN_set_flags(d, BN_FLG_CONSTTIME);
    if (ok && check && (BN_is_zero(d) || BN_cmp(d, EC_GROUP_get0_order(group)) >= 0)) {
        set_err(err, errlen, "the ECDSA private key is not in 1 .. n-1 of the curve");
        ok = false;
        goto done;
    }
    pub = ok ? EC_POINT_new(group) : NULL;
    ok = ok && pub && EC_KEY_set_private_key(eckey, d) == 1 && EC_POINT_mul(group, pub, d, NULL, NULL, ctx) == 1 &&
         EC_KEY_set_public_key(eckey, pub) == 1;
    if (ok) {
        pkey = EVP_PKEY_new();
        if (!pkey || EVP_PKEY_assign_EC_KEY(pkey, eckey) != 1) {
            EVP_PKEY_free(pkey);
            pkey = NULL;
        } else {
            eckey = NULL;                         /* the EVP_PKEY owns it now */
        }
    }
    if (!pkey && (!err || err[0] == '\0')) set_err(err, errlen, "the ECDSA private key is not valid");
done:
    EC_POINT_free(pub);
    BN_CTX_free(ctx);
    BN_clear_free(d);
    EC_KEY_free(eckey);
    return pkey;
}

/* ML-DSA-44 from the 32-octet FIPS 204 seed or the 2560-octet expanded private key encoding; name-based, so a library
 * without ML-DSA compiles here and fails at run time */
static EVP_PKEY *mldsa_from_octets(const uint8_t *raw, size_t rawlen, char *err, size_t errlen) {
    const char *param = rawlen == MLDSA44_SEED_LEN ? MLDSA_PARAM_SEED : OSSL_PKEY_PARAM_PRIV_KEY;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, MLDSA_NAME, NULL);
    if (!ctx) {
        set_err(err, errlen, "%s", MSG_NO_MLDSA);
        return NULL;
    }
    OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(param, (void *)raw, rawlen), OSSL_PARAM_construct_end() };
    if (EVP_PKEY_fromdata_init(ctx) != 1 || EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) != 1) {
        pkey = NULL;
        set_err(err, errlen, "the ML-DSA-44 key is not valid");
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void key_clear(dns_dnssec_key_t *k) {
    k->pkey = NULL;
    k->algorithm = 0;
    k->rsa_bits = 0;
    k->warnings = 0;
}

void dns_dnssec_key_free(dns_dnssec_key_t *k) {
    if (!k) return;
    EVP_PKEY_free(k->pkey);
    key_clear(k);
}

static bool parse_algorithm_line(const kline_t *l, uint8_t *alg) {
    size_t i = 0, v = 0;
    while (i < l->vlen && isdigit((unsigned char)l->val[i]) && i < 4) v = v * 10 + (size_t)(l->val[i++] - '0');
    if (i == 0 || i > 3 || v > 255) return false;
    if (i < l->vlen && l->val[i] != ' ' && l->val[i] != '\t') return false;
    *alg = (uint8_t)v;
    return true;
}

/* the lines of a .private file that BIND 9.20 knows and we read: a field of the key, a date, a number */
enum { KW_KEY, KW_DATE, KW_NUMBER };
static const struct { const char *name; int kind; } bind_words[] = {
    { "Private-key-format", KW_KEY }, { "Algorithm", KW_KEY }, { "PrivateKey", KW_KEY }, { "Modulus", KW_KEY }, { "PublicExponent", KW_KEY }, { "PrivateExponent", KW_KEY },
    { "Prime1", KW_KEY }, { "Prime2", KW_KEY }, { "Exponent1", KW_KEY }, { "Exponent2", KW_KEY }, { "Coefficient", KW_KEY },
    { "Created", KW_DATE }, { "Publish", KW_DATE }, { "Activate", KW_DATE }, { "Revoke", KW_DATE }, { "Inactive", KW_DATE }, { "Delete", KW_DATE },
    { "DSPublish", KW_DATE }, { "SyncPublish", KW_DATE }, { "SyncDelete", KW_DATE }, { "DSDelete", KW_DATE },
    { "Predecessor", KW_NUMBER }, { "Successor", KW_NUMBER },
};

/* the value of a date or number line as BIND reads it (the first word; what follows a blank is not looked at): NULL, or BIND's words for what is wrong */
static const char *bind_value_error(int kind, const char *v, size_t vlen) {
    size_t n = 0;
    while (n < vlen && v[n] != ' ' && v[n] != '\t' && v[n] != '\r') n++;
    uint64_t num = 0;
    for (size_t i = 0; i < n; i++) {
        if (v[i] < '0' || v[i] > '9') return kind == KW_DATE ? "syntax error" : "private key is invalid";
        if (kind == KW_NUMBER && (num = num * 10 + (uint64_t)(v[i] - '0')) > UINT32_MAX) return "out of range";
    }
    if (kind == KW_NUMBER) return n ? NULL : "private key is invalid";
    if (n != 14) return "syntax error";                                     /* YYYYMMDDHHMMSS */
    #define D2(o) ((v[o] - '0') * 10 + (v[o + 1] - '0'))
    const int y = D2(0) * 100 + D2(2), mo = D2(4), d = D2(6), hh = D2(8), mi = D2(10), ss = D2(12);
    #undef D2
    static const int mdays[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (mo < 1 || mo > 12 || d < 1 || d > mdays[mo - 1] || (mo == 2 && d == 29 && !((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)) || hh > 23 || mi > 59 || ss > 60) return "out of range";
    return NULL;
}

/* A line that BIND 9.20 does not know is not looked at here (a newer BIND may write one): BIND refuses the file for it.  Text that is not "Name: value" lines is left to dns_dnssec_key_parse(). */
bool dns_dnssec_keyfile_check(const char *text, size_t len, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    kline_t lines[KEY_LINES_MAX];
    size_t n = 0;
    if (!text || len > DNSSEC_KEY_TEXT_MAX || memchr(text, 0, len) || !scan_lines(text, len, lines, &n)) return true;
    unsigned seen = 0, number = 1;
    const char *at = text;
    for (size_t i = 0; i < n; i++) {
        for (; at < lines[i].name; at++) number += *at == '\n';
        size_t w = 0;
        while (w < sizeof(bind_words) / sizeof(bind_words[0]) && (lines[i].nlen != strlen(bind_words[w].name) || strncasecmp(lines[i].name, bind_words[w].name, lines[i].nlen) != 0)) w++;
        if (w == sizeof(bind_words) / sizeof(bind_words[0])) continue;
        const size_t after = (size_t)(lines[i].name - text) + lines[i].nlen + 1;          /* behind the colon */
        const char *why = NULL;
        if (after >= len || (text[after] != ' ' && text[after] != '\t') || lines[i].vlen == 0) why = "private key is invalid";
        else if (bind_words[w].kind != KW_KEY) why = bind_value_error(bind_words[w].kind, lines[i].val, lines[i].vlen);
        else if (seen & (1u << w)) why = "private key is invalid";                        /* a field of the key twice (the dates and numbers may be: the later one counts) */
        if (why) {                                                                          /* (the keyword, not the value: it can be the key) */
            set_err(err, errlen, "line %u (\"%s:\"): %s", number, bind_words[w].name, why);
            return false;
        }
        if (bind_words[w].kind == KW_KEY) seen |= 1u << w;
    }
    return true;
}

int dns_dnssec_key_parse(const char *text, size_t len, const dns_dnssec_key_opts_t *opts, dns_dnssec_key_t *out, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    if (!out) return -1;
    key_clear(out);
    const unsigned flags = opts ? opts->flags : 0;
    kline_t lines[KEY_LINES_MAX];
    size_t nl = 0;
    uint8_t raw[MLDSA44_PRIVKEY_LEN + 8];
    size_t rawlen = 0;
    EVP_PKEY *pkey = NULL;
    unsigned bits = 0, warnings = 0;
    int rc = -1;

    if (!text || len == 0) {
        set_err(err, errlen, "the key has no content");
        return -1;
    }
    if (len > DNSSEC_KEY_TEXT_MAX) {
        set_err(err, errlen, "the key content is too long");
        return -1;
    }
    if (memchr(text, 0, len)) {
        set_err(err, errlen, "the key content has a NUL octet");
        return -1;
    }
    if (!scan_lines(text, len, lines, &nl)) {
        set_err(err, errlen, "the key content is not in the private key file format (\"Key: value\" lines)");
        return -1;
    }
    if ((flags & DNSSEC_KEY_BIND_FILE) && !dns_dnssec_keyfile_check(text, len, err, errlen)) return -1;
    const kline_t *fmt = find_line(lines, nl, "Private-key-format");
    bool known = fmt && fmt->vlen == 4 && (memcmp(fmt->val, "v1.2", 4) == 0 || memcmp(fmt->val, "v1.3", 4) == 0);
    if (fmt && !known && (flags & DNSSEC_KEY_BIND_FILE) && fmt->vlen >= 4 && memcmp(fmt->val, "v1.", 3) == 0) {       /* BIND reads any version of major 1 */
        known = true;
        for (size_t i = 3; i < fmt->vlen; i++) if (fmt->val[i] < '0' || fmt->val[i] > '9') known = false;
    }
    if (!known) {
        set_err(err, errlen, "the key content has no \"Private-key-format: v1.2\" or \"v1.3\" line");
        return -1;
    }
    uint8_t alg = 0;
    const kline_t *al = find_line(lines, nl, "Algorithm");
    if (opts && opts->force_alg) {
        alg = opts->force_alg;
    } else if (al) {
        if (!parse_algorithm_line(al, &alg)) {
            set_err(err, errlen, "the \"Algorithm:\" line is not a number");
            return -1;
        }
    } else if (opts && opts->default_alg) {
        alg = opts->default_alg;
    } else {
        set_err(err, errlen, "the key content has no \"Algorithm:\" line");
        return -1;
    }
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(alg);
    if (!a || a->sign == DNSSEC_SIGN_REFUSE) {
        if (alg == DNSSEC_ALG_RSASHA1 || alg == DNSSEC_ALG_RSASHA1_NSEC3)
            set_err(err, errlen, "algorithm %u (RSA/SHA-1) is refused: MUST NOT sign with it (RFC 9904, RFC 9905)", alg);
        else
            set_err(err, errlen, "algorithm %u is not supported (8, 10, 13, 14, 15, 16 and 18 are)", alg);
        return -1;
    }
    if (a->sign == DNSSEC_SIGN_WARN) warnings |= DNSSEC_KEYW_ALG_NOT_RECOMMENDED;

    switch (alg) {
    case DNSSEC_ALG_RSASHA256:
    case DNSSEC_ALG_RSASHA512:
        pkey = rsa_from_fields(lines, nl, flags, &bits, err, errlen);
        if (pkey && bits < DNSSEC_RSA_NEW_MIN_BITS) warnings |= DNSSEC_KEYW_RSA_SMALL;
        break;
    case DNSSEC_ALG_ECDSAP256SHA256:
    case DNSSEC_ALG_ECDSAP384SHA384: {
        const size_t cl = ec_coord_len(alg);
        if (field_octets(lines, nl, "PrivateKey", raw, 80, &rawlen, err, errlen) != 0) break;
        if (rawlen == 0 || rawlen > cl || ((flags & DNSSEC_KEY_SIG0_COMPAT) && rawlen != cl)) {
            set_err(err, errlen, "the ECDSA private key must be %zu octets", cl);
            break;
        }
        pkey = ec_from_scalar(alg, raw, rawlen, (flags & DNSSEC_KEY_SIG0_COMPAT) == 0, err, errlen);
        break;
    }
    case DNSSEC_ALG_ED25519:
    case DNSSEC_ALG_ED448: {
        const size_t want = alg == DNSSEC_ALG_ED25519 ? 32 : 57;
        if (field_octets(lines, nl, "PrivateKey", raw, 80, &rawlen, err, errlen) != 0) break;
        if (rawlen != want) {
            set_err(err, errlen, "the %s private key must be %zu octets", a->mnemonic, want);
            break;
        }
        pkey = EVP_PKEY_new_raw_private_key(alg == DNSSEC_ALG_ED25519 ? EVP_PKEY_ED25519 : EVP_PKEY_ED448, NULL, raw, rawlen);
        if (!pkey) set_err(err, errlen, "the %s private key is not valid", a->mnemonic);
        break;
    }
    default: /* DNSSEC_ALG_MLDSA44 */
        if (field_octets(lines, nl, "PrivateKey", raw, sizeof(raw), &rawlen, err, errlen) != 0) break;
        if (rawlen != MLDSA44_SEED_LEN && rawlen != MLDSA44_PRIVKEY_LEN) {
            set_err(err, errlen, "the ML-DSA-44 private key must be the %d-octet seed (or the %d-octet expanded key)", MLDSA44_SEED_LEN, MLDSA44_PRIVKEY_LEN);
            break;
        }
        pkey = mldsa_from_octets(raw, rawlen, err, errlen);
        if (pkey && rawlen == MLDSA44_PRIVKEY_LEN) warnings |= DNSSEC_KEYW_MLDSA_EXPANDED;
        break;
    }
    if (pkey) {
        out->pkey = pkey;
        out->algorithm = alg;
        out->rsa_bits = bits;
        out->warnings = warnings;
        rc = 0;
    }
    OPENSSL_cleanse(raw, sizeof(raw));
    ERR_clear_error();
    return rc;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* generation and the text of a key                                                                                  */
/* ------------------------------------------------------------------------------------------------------------- */

int dns_dnssec_key_generate(uint8_t alg, unsigned rsa_bits, dns_dnssec_key_t *out, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    if (!out) return -1;
    key_clear(out);
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(alg);
    if (!a || a->sign == DNSSEC_SIGN_REFUSE) {
        set_err(err, errlen, "algorithm %u is not supported for new keys (8, 10, 13, 14, 15, 16 and 18 are)", alg);
        return -1;
    }
    EVP_PKEY *pkey = NULL;
    unsigned bits = 0;
    switch (alg) {
    case DNSSEC_ALG_RSASHA256:
    case DNSSEC_ALG_RSASHA512:
        bits = rsa_bits ? rsa_bits : DNSSEC_RSA_DEFAULT_BITS;
        if (bits < DNSSEC_RSA_NEW_MIN_BITS || bits > DNSSEC_RSA_MAX_BITS) {
            set_err(err, errlen, "the RSA key size must be %d to %d bits", DNSSEC_RSA_NEW_MIN_BITS, DNSSEC_RSA_MAX_BITS);
            return -1;
        }
        pkey = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits);
        break;
    case DNSSEC_ALG_ECDSAP256SHA256: pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256"); break;
    case DNSSEC_ALG_ECDSAP384SHA384: pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-384"); break;
    case DNSSEC_ALG_ED25519: pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519"); break;
    case DNSSEC_ALG_ED448: pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ED448"); break;
    default: pkey = EVP_PKEY_Q_keygen(NULL, NULL, MLDSA_NAME); break;
    }
    if (!pkey) {
        set_err(err, errlen, alg == DNSSEC_ALG_MLDSA44 ? MSG_NO_MLDSA : "key generation failed");
        ERR_clear_error();
        return -1;
    }
    out->pkey = pkey;
    out->algorithm = alg;
    out->rsa_bits = bits;
    out->warnings = a->sign == DNSSEC_SIGN_WARN ? DNSSEC_KEYW_ALG_NOT_RECOMMENDED : 0;
    return 0;
}

typedef struct { char *p; size_t cap, len; bool over; } wbuf_t;

static void w_put(wbuf_t *w, const char *s, size_t n) {
    if (w->over) return;
    if (w->len + n + 1 > w->cap) {
        w->over = true;
        return;
    }
    memcpy(w->p + w->len, s, n);
    w->len += n;
    w->p[w->len] = '\0';
}

static void w_str(wbuf_t *w, const char *s) { w_put(w, s, strlen(s)); }

/* "Name: base64\n" */
static void w_b64(wbuf_t *w, const char *name, const uint8_t *raw, size_t n) {
    char b64[4 * ((MLDSA44_PRIVKEY_LEN + 2) / 3) + 4];
    int bl = EVP_EncodeBlock((unsigned char *)b64, raw, (int)n);
    w_str(w, name);
    w_str(w, ": ");
    if (bl > 0) w_put(w, b64, (size_t)bl);
    w_str(w, "\n");
    OPENSSL_cleanse(b64, sizeof(b64));
}

static bool w_bn(wbuf_t *w, EVP_PKEY *pkey, const char *param, const char *name, size_t pad_to) {
    BIGNUM *bn = NULL;
    uint8_t raw[RSA_FIELD_MAX];
    if (EVP_PKEY_get_bn_param(pkey, param, &bn) != 1 || !bn) return false;
    int nb = BN_num_bytes(bn);
    size_t want = pad_to ? pad_to : (size_t)(nb > 0 ? nb : 1);
    bool ok = (size_t)nb <= want && want <= sizeof(raw) && BN_bn2binpad(bn, raw, (int)want) == (int)want;
    if (ok) w_b64(w, name, raw, want);
    BN_clear_free(bn);
    OPENSSL_cleanse(raw, sizeof(raw));
    return ok;
}

int dns_dnssec_key_write(const dns_dnssec_key_t *k, char *out, size_t cap, size_t *len, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    if (!k || !k->pkey || !out || cap == 0 || !len) return -1;
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(k->algorithm);
    if (!a || a->sign == DNSSEC_SIGN_REFUSE || !dns_dnssec_pkey_matches_alg(k->pkey, k->algorithm)) {
        set_err(err, errlen, "the key is not of algorithm %u", k->algorithm);
        return -1;
    }
    wbuf_t w = { out, cap, 0, false };
    out[0] = '\0';
    char head[96];
    snprintf(head, sizeof(head), "Private-key-format: v1.%d\nAlgorithm: %u (%s)\n", k->algorithm == DNSSEC_ALG_MLDSA44 ? 3 : 2, k->algorithm, a->mnemonic);
    w_str(&w, head);
    bool ok = true;
    uint8_t raw[MLDSA44_SEED_LEN + 64];
    switch (k->algorithm) {
    case DNSSEC_ALG_RSASHA256:
    case DNSSEC_ALG_RSASHA512:
        ok = w_bn(&w, k->pkey, OSSL_PKEY_PARAM_RSA_N, "Modulus", 0) && w_bn(&w, k->pkey, OSSL_PKEY_PARAM_RSA_E, "PublicExponent", 0) &&
             w_bn(&w, k->pkey, OSSL_PKEY_PARAM_RSA_D, "PrivateExponent", 0) && w_bn(&w, k->pkey, OSSL_PKEY_PARAM_RSA_FACTOR1, "Prime1", 0) &&
             w_bn(&w, k->pkey, OSSL_PKEY_PARAM_RSA_FACTOR2, "Prime2", 0) && w_bn(&w, k->pkey, OSSL_PKEY_PARAM_RSA_EXPONENT1, "Exponent1", 0) &&
             w_bn(&w, k->pkey, OSSL_PKEY_PARAM_RSA_EXPONENT2, "Exponent2", 0) && w_bn(&w, k->pkey, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, "Coefficient", 0);
        break;
    case DNSSEC_ALG_ECDSAP256SHA256:
    case DNSSEC_ALG_ECDSAP384SHA384:
        ok = w_bn(&w, k->pkey, OSSL_PKEY_PARAM_PRIV_KEY, "PrivateKey", ec_coord_len(k->algorithm));
        break;
    case DNSSEC_ALG_ED25519:
    case DNSSEC_ALG_ED448: {
        size_t rl = sizeof(raw);
        ok = EVP_PKEY_get_raw_private_key(k->pkey, raw, &rl) == 1;
        if (ok) w_b64(&w, "PrivateKey", raw, rl);
        break;
    }
    default: {
        size_t rl = 0;
        ok = EVP_PKEY_get_octet_string_param(k->pkey, MLDSA_PARAM_SEED, raw, sizeof(raw), &rl) == 1 && rl == MLDSA44_SEED_LEN;
        if (ok) w_b64(&w, "PrivateKey", raw, rl);
        else set_err(err, errlen, "the ML-DSA-44 key has no seed (it was read from the expanded form), so it cannot be written as v1.3");
        break;
    }
    }
    OPENSSL_cleanse(raw, sizeof(raw));
    ERR_clear_error();
    if (w.over) {
        OPENSSL_cleanse(out, cap);
        set_err(err, errlen, "the buffer is too short for the key text");
        return -1;
    }
    if (!ok) {
        OPENSSL_cleanse(out, cap);
        if (err && errlen && err[0] == '\0') set_err(err, errlen, "the key fields cannot be read out of the key");
        return -1;
    }
    *len = w.len;
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* public key forms                                                                                                  */
/* ------------------------------------------------------------------------------------------------------------- */

/* the curve of an EC key is the one of its algorithm number (compares the curve NID, not the bit width: secp256k1 and brainpoolP384r1 are refused) */
static bool ec_key_matches(EVP_PKEY *pkey, uint8_t alg) {
    const int want = alg == DNSSEC_ALG_ECDSAP256SHA256 ? NID_X9_62_prime256v1 : alg == DNSSEC_ALG_ECDSAP384SHA384 ? NID_secp384r1 : NID_undef;
    if (want == NID_undef || !pkey || !EVP_PKEY_is_a(pkey, "EC")) return false;
    char grp[64];
    size_t glen = 0;
    if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, grp, sizeof(grp), &glen) != 1 || glen == 0) return false;
    int nid = OBJ_sn2nid(grp);
    if (nid == NID_undef) nid = EC_curve_nist2nid(grp);
    return nid == want;
}

bool dns_dnssec_pkey_matches_alg(EVP_PKEY *pkey, uint8_t alg) {
    if (!pkey) return false;
    switch (alg) {
    case DNSSEC_ALG_RSASHA256:
    case DNSSEC_ALG_RSASHA512: return EVP_PKEY_is_a(pkey, "RSA") == 1;
    case DNSSEC_ALG_ECDSAP256SHA256:
    case DNSSEC_ALG_ECDSAP384SHA384: return ec_key_matches(pkey, alg);
    case DNSSEC_ALG_ED25519: return EVP_PKEY_is_a(pkey, "ED25519") == 1;
    case DNSSEC_ALG_ED448: return EVP_PKEY_is_a(pkey, "ED448") == 1;
    case DNSSEC_ALG_MLDSA44: return EVP_PKEY_is_a(pkey, MLDSA_NAME) == 1;
    default: return false;
    }
}

size_t dns_dnssec_dnskey_rdata(EVP_PKEY *pkey, uint8_t alg, uint16_t flags, uint8_t *out, size_t cap) {
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(alg);
    if (!pkey || !out || !a || a->sign == DNSSEC_SIGN_REFUSE || cap < 4 || !dns_dnssec_pkey_matches_alg(pkey, alg)) return 0;
    size_t pos = 0;
    out[pos++] = (uint8_t)(flags >> 8);
    out[pos++] = (uint8_t)(flags & 0xFF);
    out[pos++] = 3;                                  /* protocol 3 (RFC 4034 section 2.1.2) */
    out[pos++] = alg;
    if (alg == DNSSEC_ALG_RSASHA256 || alg == DNSSEC_ALG_RSASHA512) {          /* RFC 3110 section 2 */
        BIGNUM *n = NULL, *e = NULL;
        size_t ret = 0;
        if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) == 1 && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e) == 1) {
            const size_t el = (size_t)BN_num_bytes(e), nlen = (size_t)BN_num_bytes(n);
            const size_t head = el <= 255 ? 1 : 3;
            if (el > 0 && el <= 65535 && nlen > 0 && pos + head + el + nlen <= cap) {
                if (el <= 255) {
                    out[pos++] = (uint8_t)el;
                } else {
                    out[pos++] = 0;
                    out[pos++] = (uint8_t)(el >> 8);
                    out[pos++] = (uint8_t)(el & 0xFF);
                }
                BN_bn2bin(e, out + pos); pos += el;
                BN_bn2bin(n, out + pos); pos += nlen;
                ret = pos;
            }
        }
        BN_free(n);
        BN_free(e);
        return ret;
    }
    if (alg == DNSSEC_ALG_ECDSAP256SHA256 || alg == DNSSEC_ALG_ECDSAP384SHA384) {   /* RFC 6605 section 4: x | y, fixed width */
        const size_t cl = ec_coord_len(alg);
        if (pos + 2 * cl > cap) return 0;
        BIGNUM *qx = NULL, *qy = NULL;
        if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &qx) == 1 && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &qy) == 1) {
            const int nx = BN_bn2binpad(qx, out + pos, (int)cl);
            const int ny = BN_bn2binpad(qy, out + pos + cl, (int)cl);
            BN_free(qx);
            BN_free(qy);
            return nx == (int)cl && ny == (int)cl ? pos + 2 * cl : 0;
        }
        BN_free(qx);
        BN_free(qy);
        /* OpenSSL 3.0 legacy EVP_PKEY_assign_EC_KEY keys do not export OSSL_PKEY_PARAM_EC_PUB_X/Y */
        unsigned char *pub = NULL;
        size_t pl = EVP_PKEY_get1_encoded_public_key(pkey, &pub);
        size_t ret = 0;
        if (pub && pl == 1 + 2 * cl && pub[0] == 0x04) {
            memcpy(out + pos, pub + 1, 2 * cl);
            ret = pos + 2 * cl;
        }
        OPENSSL_free(pub);
        return ret;
    }
    /* RFC 8080 section 3 (EdDSA) and the draft's section 3 (ML-DSA-44): the raw public key */
    size_t raw = a->pubkey_max;
    if (pos + raw > cap || EVP_PKEY_get_raw_public_key(pkey, out + pos, &raw) != 1 || raw != a->pubkey_max) return 0;
    return pos + raw;
}

EVP_PKEY *dns_dnssec_pubkey_from_dnskey(const uint8_t *rdata, size_t len, char *err, size_t errlen) {
    if (err && errlen) err[0] = '\0';
    if (!rdata || len < 5 || rdata[2] != 3) {
        set_err(err, errlen, "not a DNSKEY RDATA (protocol 3)");
        return NULL;
    }
    const uint8_t alg = rdata[3];
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(alg);
    if (!a || a->sign == DNSSEC_SIGN_REFUSE) {
        set_err(err, errlen, "algorithm %u is not supported", alg);
        return NULL;
    }
    const uint8_t *pk = rdata + 4;
    const size_t pl = len - 4;
    if (pl < a->pubkey_min || pl > a->pubkey_max) {
        set_err(err, errlen, "a %s public key of %zu octets is not valid", a->mnemonic, pl);
        return NULL;
    }
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    switch (alg) {
    case DNSSEC_ALG_RSASHA256:
    case DNSSEC_ALG_RSASHA512: {                    /* RFC 3110 section 2 */
        size_t off = 1, el = pk[0];
        if (el == 0) {
            if (pl < 3) break;
            el = ((size_t)pk[1] << 8) | pk[2];
            off = 3;
        }
        if (el == 0 || el > RSA_EXP_MAX || off + el >= pl) break;
        const uint8_t *mod = pk + off + el;
        const size_t ml = pl - off - el;
        BIGNUM *n = BN_bin2bn(mod, (int)ml, NULL), *e = BN_bin2bn(pk + off, (int)el, NULL);
        RSA *rsa = RSA_new();
        if (n && e && BN_num_bits(n) >= 512 && BN_num_bits(n) <= DNSSEC_RSA_MAX_BITS && rsa && RSA_set0_key(rsa, n, e, NULL) == 1) {
            n = e = NULL;
            pkey = EVP_PKEY_new();
            if (!pkey || EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
                EVP_PKEY_free(pkey);
                pkey = NULL;
            } else {
                rsa = NULL;
            }
        }
        BN_free(n);
        BN_free(e);
        RSA_free(rsa);
        break;
    }
    case DNSSEC_ALG_ECDSAP256SHA256:
    case DNSSEC_ALG_ECDSAP384SHA384: {              /* RFC 6605 section 4 */
        uint8_t point[1 + 96];
        point[0] = 0x04;
        memcpy(point + 1, pk, pl);
        ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)(alg == DNSSEC_ALG_ECDSAP256SHA256 ? "P-256" : "P-384"), 0),
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, 1 + pl),
            OSSL_PARAM_construct_end(),
        };
        if (ctx && EVP_PKEY_fromdata_init(ctx) == 1 && EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) pkey = NULL;
        if (pkey) {
            EVP_PKEY_CTX *chk = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
            if (!chk || EVP_PKEY_public_check(chk) != 1) {     /* the point is on the curve */
                EVP_PKEY_free(pkey);
                pkey = NULL;
            }
            EVP_PKEY_CTX_free(chk);
        }
        break;
    }
    case DNSSEC_ALG_ED25519:
    case DNSSEC_ALG_ED448:                           /* RFC 8080 section 3 */
        pkey = EVP_PKEY_new_raw_public_key(alg == DNSSEC_ALG_ED25519 ? EVP_PKEY_ED25519 : EVP_PKEY_ED448, NULL, pk, pl);
        break;
    default:                                         /* ML-DSA-44 */
        ctx = EVP_PKEY_CTX_new_from_name(NULL, MLDSA_NAME, NULL);
        if (!ctx) {
            set_err(err, errlen, "%s", MSG_NO_MLDSA);
            break;
        }
        {
            OSSL_PARAM params[] = { OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pk, pl), OSSL_PARAM_construct_end() };
            if (EVP_PKEY_fromdata_init(ctx) == 1 && EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) != 1) pkey = NULL;
        }
        break;
    }
    EVP_PKEY_CTX_free(ctx);
    if (!pkey && (!err || err[0] == '\0')) set_err(err, errlen, "the %s public key is not valid", a->mnemonic);
    ERR_clear_error();
    return pkey;
}

/* BIND 9.20.30 lib/dns/dst_api.c dst_key_fromdns_ex() / frombuffer(), opensslrsa_link.c, opensslecdsa_link.c, openssleddsa_link.c opensslxxx_fromdns() */
const char *dns_dnssec_dnskey_bind_error(const uint8_t *rdata, size_t len) {
    static const char invalid[] = "public key is invalid", range[] = "out of range", crypto[] = "crypto failure";
    if (!rdata || len < 4) return invalid;
    const uint8_t alg = rdata[3];
    if (!dns_dnssec_alg_bind_reads(alg)) return NULL;
    const uint8_t *pk = rdata + 4;
    const size_t pl = len - 4;
    if (pl == 0) return NULL;
    switch (alg) {
    case DNSSEC_ALG_ECDSAP256SHA256:
    case DNSSEC_ALG_ECDSAP384SHA384: {
        if (pl != 2 * ec_coord_len(alg)) return invalid;
        uint8_t rd[4 + 96];                      /* the key with protocol 3, which BIND does not look at */
        memcpy(rd, rdata, 4 + pl);
        rd[2] = 3;
        EVP_PKEY *k = dns_dnssec_pubkey_from_dnskey(rd, 4 + pl, NULL, 0);
        if (!k) return crypto;
        EVP_PKEY_free(k);
        return NULL;
    }
    case DNSSEC_ALG_ED25519: return pl == 32 ? NULL : invalid;
    case DNSSEC_ALG_ED448: return pl == 57 ? NULL : invalid;
    default: {                                   /* 5, 7, 8, 10: RFC 3110 section 2 */
        size_t off = 1, el = pk[0];
        if (el == 0) {
            if (pl - 1 < 2) return invalid;
            el = ((size_t)pk[1] << 8) | pk[2];
            off = 3;
        }
        if (pl - off < el) return invalid;
        if (el > 5 || pl - off - el > 512) return range;
        uint64_t e = 0;                          /* at most 5 octets: no overflow */
        for (size_t i = 0; i < el; i++) e = (e << 8) | pk[off + i];
        const uint8_t *m = pk + off + el;
        size_t ml = pl - off - el;
        while (ml > 0 && m[0] == 0) { m++; ml--; }                    /* BN_num_bits(): leading zero octets are no bits */
        size_t bits = 0;
        if (ml > 0) {
            bits = (ml - 1) * 8;
            for (unsigned v = m[0]; v; v >>= 1) bits++;
        }
        if (bits < 512 || bits > DNSSEC_RSA_MAX_BITS) return range;
        if (!(e & 1) || e < 3 || e > 0x100000001ULL) return range;
        return NULL;
    }
    }
}

/* BIND 9.20.30 opensslrsa_todns(): BN_num_bytes() of e and n, the length in one octet below 256 */
size_t dns_dnssec_dnskey_bind_canon(const uint8_t *rdata, size_t len, uint8_t *out, size_t cap) {
    if (len > cap) return 0;
    const uint8_t alg = len >= 5 ? rdata[3] : 0;
    if (alg != DNSSEC_ALG_RSASHA1 && alg != DNSSEC_ALG_RSASHA1_NSEC3 && alg != DNSSEC_ALG_RSASHA256 && alg != DNSSEC_ALG_RSASHA512) {
        memcpy(out, rdata, len);
        return len;
    }
    const uint8_t *pk = rdata + 4;
    const size_t pl = len - 4;
    size_t off = 1, el = pk[0];
    if (el == 0 && pl >= 3) {
        el = ((size_t)pk[1] << 8) | pk[2];
        off = 3;
    }
    if (off + el > pl) {                         /* (not a key BIND reads) */
        memcpy(out, rdata, len);
        return len;
    }
    const uint8_t *e = pk + off, *m = pk + off + el;
    size_t ml = pl - off - el;
    while (el > 0 && e[0] == 0) { e++; el--; }
    while (ml > 0 && m[0] == 0) { m++; ml--; }
    const size_t head = el < 256 ? 1 : 3;
    memcpy(out, rdata, 4);
    if (head == 1) {
        out[4] = (uint8_t)el;
    } else {
        out[4] = 0;
        out[5] = (uint8_t)(el >> 8);
        out[6] = (uint8_t)el;
    }
    memcpy(out + 4 + head, e, el);
    memcpy(out + 4 + head + el, m, ml);
    return 4 + head + el + ml;                   /* (no longer than the RDATA: the long form is used only when it was there) */
}

uint16_t dns_dnssec_key_tag(const uint8_t *rdata, size_t rdlen) {
    if (!rdata || rdlen < 4) return 0;
    if (rdata[3] == 1) return (uint16_t)((rdata[rdlen - 3] << 8) | rdata[rdlen - 2]);   /* RFC 4034 appendix B.1: RSAMD5 */
    return dns_dnssec_key_id_bind(rdata, rdlen);
}

uint16_t dns_dnssec_key_id_bind(const uint8_t *rdata, size_t rdlen) {
    if (!rdata || rdlen < 4) return 0;
    uint32_t ac = 0;
    for (size_t i = 0; i < rdlen; i++) ac += (i & 1) ? rdata[i] : (uint32_t)(rdata[i] << 8);
    ac += (ac >> 16) & 0xFFFF;
    return (uint16_t)(ac & 0xFFFF);
}

/* ------------------------------------------------------------------------------------------------------------- */
/* DS digest, NSEC3 hash                                                                                             */
/* ------------------------------------------------------------------------------------------------------------- */

int dns_dnssec_ds_digest(const uint8_t *owner_wire, size_t owner_len, const uint8_t *dnskey_rdata, size_t rdata_len,
                         int digest_type, uint8_t *out, size_t cap, size_t *out_len) {
    const EVP_MD *md = digest_type == 2 ? EVP_sha256() : digest_type == 4 ? EVP_sha384() : NULL;
    if (!md || !owner_wire || owner_len == 0 || owner_len > 255 || !dnskey_rdata || rdata_len < 4 || !out || !out_len) return -1;
    uint8_t name[255];
    for (size_t i = 0; i < owner_len; i++) name[i] = (uint8_t)((owner_wire[i] >= 'A' && owner_wire[i] <= 'Z') ? owner_wire[i] + 32 : owner_wire[i]);
    uint8_t dg[EVP_MAX_MD_SIZE];
    unsigned dl = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = ctx && EVP_DigestInit_ex(ctx, md, NULL) == 1 && EVP_DigestUpdate(ctx, name, owner_len) == 1 &&
              EVP_DigestUpdate(ctx, dnskey_rdata, rdata_len) == 1 && EVP_DigestFinal_ex(ctx, dg, &dl) == 1 && dl <= cap;
    EVP_MD_CTX_free(ctx);
    if (!ok) return -1;
    memcpy(out, dg, dl);
    *out_len = dl;
    return 0;
}

int dns_nsec3_hash(EVP_MD_CTX *md, const uint8_t *owner_wire, size_t owner_len, const uint8_t *salt, size_t salt_len,
                   uint32_t iterations, uint8_t out[20]) {
    if (!owner_wire || owner_len == 0 || (salt_len && !salt) || !out) return -1;
    EVP_MD_CTX *own = md ? NULL : EVP_MD_CTX_new();
    EVP_MD_CTX *c = md ? md : own;
    uint8_t dg[EVP_MAX_MD_SIZE];
    unsigned dl = 0;
    bool ok = c && EVP_DigestInit_ex(c, EVP_sha1(), NULL) == 1 && EVP_DigestUpdate(c, owner_wire, owner_len) == 1 &&
              (!salt_len || EVP_DigestUpdate(c, salt, salt_len) == 1) && EVP_DigestFinal_ex(c, dg, &dl) == 1 && dl == 20;
    for (uint32_t i = 0; ok && i < iterations; i++) {
        /* (type NULL: the context starts again with the digest it has; OpenSSL 3 does not look the algorithm up at every iteration) */
        ok = EVP_DigestInit_ex(c, NULL, NULL) == 1 && EVP_DigestUpdate(c, dg, 20) == 1 &&
             (!salt_len || EVP_DigestUpdate(c, salt, salt_len) == 1) && EVP_DigestFinal_ex(c, dg, &dl) == 1 && dl == 20;
    }
    EVP_MD_CTX_free(own);
    if (!ok) return -1;
    memcpy(out, dg, 20);
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------- */
/* sign and verify                                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

static const EVP_MD *md_by_name(const char *name) {
    if (!name) return NULL;
    if (strcmp(name, "SHA256") == 0) return EVP_sha256();
    if (strcmp(name, "SHA384") == 0) return EVP_sha384();
    if (strcmp(name, "SHA512") == 0) return EVP_sha512();
    return NULL;
}

int dns_dnssec_sign(EVP_PKEY *pkey, uint8_t alg, unsigned flags, const uint8_t *data, size_t dlen, uint8_t *sig, size_t cap, size_t *siglen) {
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(alg);
    if (!pkey || !a || a->sign == DNSSEC_SIGN_REFUSE || (!data && dlen) || !sig || !siglen || !dns_dnssec_pkey_matches_alg(pkey, alg)) return -1;
    const EVP_MD *md = md_by_name(a->digest);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    uint8_t raw[DNSSEC_SIG_MAX + 32];
    size_t rl = sizeof(raw);
    int rc = -1;
    if (!ctx) return -1;
    bool init;
    if (alg == DNSSEC_ALG_MLDSA44 && (flags & DNSSEC_SIGN_DETERMINISTIC)) {
        unsigned det = 1;
        OSSL_PARAM params[] = { OSSL_PARAM_construct_uint(SIGNATURE_PARAM_DETERMINISTIC, &det), OSSL_PARAM_construct_end() };
        init = EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, pkey, params) == 1;
    } else {
        init = EVP_DigestSignInit(ctx, NULL, md, NULL, pkey) == 1;
    }
    if (!init || EVP_DigestSign(ctx, raw, &rl, data, dlen) != 1) goto done;
    if (alg == DNSSEC_ALG_ECDSAP256SHA256 || alg == DNSSEC_ALG_ECDSAP384SHA384) {     /* RFC 6605 section 4: r | s, fixed width */
        const size_t cl = ec_coord_len(alg);
        const unsigned char *p = raw;
        ECDSA_SIG *es = d2i_ECDSA_SIG(NULL, &p, (long)rl);
        const BIGNUM *r = NULL, *s = NULL;
        if (es) ECDSA_SIG_get0(es, &r, &s);
        if (r && s && cap >= 2 * cl && BN_bn2binpad(r, sig, (int)cl) == (int)cl && BN_bn2binpad(s, sig + cl, (int)cl) == (int)cl) {
            *siglen = 2 * cl;
            rc = 0;
        }
        ECDSA_SIG_free(es);
    } else if (rl >= a->sig_min && rl <= a->sig_max && rl <= cap) {
        memcpy(sig, raw, rl);
        *siglen = rl;
        rc = 0;
    }
done:
    EVP_MD_CTX_free(ctx);
    OPENSSL_cleanse(raw, sizeof(raw));
    ERR_clear_error();
    return rc;
}

int dns_dnssec_verify(EVP_PKEY *pubkey, uint8_t alg, const uint8_t *data, size_t dlen, const uint8_t *sig, size_t siglen) {
    const dns_dnssec_alg_t *a = dns_dnssec_alg_find(alg);
    if (!pubkey || !a || a->sign == DNSSEC_SIGN_REFUSE || (!data && dlen) || !sig || !dns_dnssec_pkey_matches_alg(pubkey, alg)) return -1;
    if (siglen < a->sig_min || siglen > a->sig_max) return 0;
    const unsigned char *sp = sig;
    size_t sl = siglen;
    unsigned char der[2 * 48 + 16];
    if (alg == DNSSEC_ALG_ECDSAP256SHA256 || alg == DNSSEC_ALG_ECDSAP384SHA384) {
        const size_t cl = ec_coord_len(alg);
        ECDSA_SIG *es = ECDSA_SIG_new();
        BIGNUM *r = BN_bin2bn(sig, (int)cl, NULL), *s = BN_bin2bn(sig + cl, (int)cl, NULL);
        unsigned char *dp = der;
        int dl = -1;
        if (es && r && s && ECDSA_SIG_set0(es, r, s) == 1) {
            r = s = NULL;                                  /* es owns them now */
            dl = i2d_ECDSA_SIG(es, &dp);
        }
        BN_free(r);
        BN_free(s);
        ECDSA_SIG_free(es);
        if (dl <= 0) {
            ERR_clear_error();
            return -1;
        }
        sp = der;
        sl = (size_t)dl;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int rc = -1;
    if (ctx && EVP_DigestVerifyInit(ctx, NULL, md_by_name(a->digest), NULL, pubkey) == 1) rc = EVP_DigestVerify(ctx, sp, sl, data, dlen) == 1 ? 1 : 0;
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
    return rc;
}

#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

/* ------------------------------------------------------------------------------------------------------------- */
/* timing metadata of a key file                                                                                   */
/* ------------------------------------------------------------------------------------------------------------- */

/* YYYYMMDDHHMMSS (RFC 4034 section 3.2) to seconds since the epoch (UTC; days from civil, H. Hinnant) */
static bool meta_time(const char *v, uint32_t *out) {
    while (*v == ' ' || *v == '\t') v++;
    char buf[32];
    size_t n = 0;
    while (v[n] && v[n] != '\r' && v[n] != '\n' && n < sizeof(buf) - 1) { buf[n] = v[n]; n++; }
    while (n > 0 && (buf[n - 1] == ' ' || buf[n - 1] == '\t')) n--;
    buf[n] = '\0';
    if (n != 14) return false;
    for (size_t i = 0; i < 14; i++) if (buf[i] < '0' || buf[i] > '9') return false;
    #define D2(o) ((buf[o] - '0') * 10 + (buf[o + 1] - '0'))
    long y = (buf[0] - '0') * 1000 + (buf[1] - '0') * 100 + D2(2), mo = D2(4), d = D2(6), hh = D2(8), mi = D2(10), ss = D2(12);
    #undef D2
    if (y < 1970 || mo < 1 || mo > 12 || d < 1 || d > 31 || hh > 23 || mi > 59 || ss > 60) return false;
    static const int mdays[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (d > mdays[mo - 1] || (mo == 2 && d == 29 && !((y % 4 == 0 && y % 100 != 0) || y % 400 == 0))) return false;
    y -= mo <= 2;
    long era = y / 400, yoe = y - era * 400, doy = (153 * (mo + (mo > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long days = era * 146097 + doe - 719468;
    long long t = (long long)days * 86400 + hh * 3600 + mi * 60 + ss;
    if (t < 0 || t > 0xFFFFFFFFLL) return false;
    *out = (uint32_t)t;
    return true;
}

#define META_KW(kw) (ll >= sizeof(kw) - 1 && strncasecmp(q, kw, sizeof(kw) - 1) == 0)    /* the line at q begins with the keyword */
void dns_dnssec_keymeta_parse(const char *text, size_t len, dns_dnssec_keymeta_t *m) {
    memset(m, 0, sizeof(*m));
    static const struct { const char *name; size_t has_off, val_off; } f[] = {
        { "Created", offsetof(dns_dnssec_keymeta_t, has_created), offsetof(dns_dnssec_keymeta_t, created) },
        { "Publish", offsetof(dns_dnssec_keymeta_t, has_publish), offsetof(dns_dnssec_keymeta_t, publish) },
        { "Activate", offsetof(dns_dnssec_keymeta_t, has_activate), offsetof(dns_dnssec_keymeta_t, activate) },
        { "Revoke", offsetof(dns_dnssec_keymeta_t, has_revoke), offsetof(dns_dnssec_keymeta_t, revoke) },
        { "Inactive", offsetof(dns_dnssec_keymeta_t, has_inactive), offsetof(dns_dnssec_keymeta_t, inactive) },
        { "Delete", offsetof(dns_dnssec_keymeta_t, has_delete), offsetof(dns_dnssec_keymeta_t, del) },
        { "SyncPublish", offsetof(dns_dnssec_keymeta_t, has_syncpublish), offsetof(dns_dnssec_keymeta_t, syncpublish) },
        { "SyncDelete", offsetof(dns_dnssec_keymeta_t, has_syncdelete), offsetof(dns_dnssec_keymeta_t, syncdelete) },
    };
    for (const char *p = text; p < text + len;) {
        const char *eol = memchr(p, '\n', (size_t)(text + len - p));
        size_t ll = eol ? (size_t)(eol - p) : (size_t)(text + len - p);
        const char *q = p;
        p += ll + (eol ? 1 : 0);
        if (ll > 0 && *q == ';') { q++; ll--; }                                    /* a .key file has them as comments */
        while (ll > 0 && (*q == ' ' || *q == '\t')) { q++; ll--; }
        /* each keyword is as long as it is: a length in figures left "Successor: 7" unread (a key tag of one digit) */
        if (META_KW("Private-key-format:")) {
            char vbuf[24];
            size_t nl = sizeof("Private-key-format:") - 1, vl = ll - nl < sizeof(vbuf) - 1 ? ll - nl : sizeof(vbuf) - 1;
            memcpy(vbuf, q + nl, vl);
            vbuf[vl] = '\0';
            int ma, mi;
            if (m->major == 0 && sscanf(vbuf, " v%d.%d", &ma, &mi) == 2) { m->major = ma; m->minor = mi; }
            continue;
        }
        bool pre = META_KW("Predecessor:");
        if (pre || META_KW("Successor:")) {                                         /* a number */
            /* as BIND reads it: blanks, decimal digits (no sign), and what follows a blank is not looked at.  A number above 65535 is no key tag */
            size_t i = pre ? sizeof("Predecessor:") - 1 : sizeof("Successor:") - 1;
            while (i < ll && (q[i] == ' ' || q[i] == '\t')) i++;
            size_t d = i;
            uint32_t v = 0;
            while (i < ll && q[i] >= '0' && q[i] <= '9' && v <= 65535) v = v * 10 + (uint32_t)(q[i++] - '0');
            if (i > d && v <= 65535 && (i == ll || q[i] == ' ' || q[i] == '\t' || q[i] == '\r')) {
                if (pre) { m->has_pred = true; m->pred = v; }                    /* given twice: the later one, as BIND */
                else { m->has_succ = true; m->succ = v; }
            }
            continue;
        }
        for (size_t i = 0; i < sizeof(f) / sizeof(f[0]); i++) {
            size_t nl = strlen(f[i].name);
            if (ll <= nl || strncasecmp(q, f[i].name, nl) != 0 || q[nl] != ':') continue;
            bool *has = (bool *)((char *)m + f[i].has_off);
            char vbuf[40];
            size_t vl = ll - nl - 1 < sizeof(vbuf) - 1 ? ll - nl - 1 : sizeof(vbuf) - 1;
            memcpy(vbuf, q + nl + 1, vl);
            vbuf[vl] = '\0';
            if (meta_time(vbuf, (uint32_t *)((char *)m + f[i].val_off))) *has = true;     /* given twice: the later one, as BIND */
            break;
        }
    }
}
#undef META_KW

void dns_dnssec_keymeta_hints(const dns_dnssec_keymeta_t *m, uint32_t now, dns_dnssec_hints_t *h) {
    memset(h, 0, sizeof(*h));
    h->publish = m->has_publish && m->publish <= now;                                                    /* dst_key_is_published() */
    h->sign = m->has_activate && m->activate <= now && !(m->has_inactive && m->inactive <= now);         /* dst_key_is_signing() */
    h->revoke = m->has_revoke && m->revoke <= now;                                                       /* dst_key_is_revoked() */
    h->remove = m->has_delete && m->del <= now;                                                          /* dst_key_is_removed() (a key that was never used has no Delete time) */
    if (h->sign && !m->has_publish) h->publish = true;       /* the activation date is set but not the publication date: publish now, activate when it is due */
    if (h->publish && m->has_activate && m->activate > now) h->prepublish = m->activate - now;
    if (h->publish && h->revoke) { h->sign = true; h->revoke_flag = true; }                              /* RFC 5011: a revoked key that is published signs */
    if (h->remove) { h->publish = false; h->sign = false; }
}

void dns_dnssec_keymeta_merge(dns_dnssec_keymeta_t *dst, const dns_dnssec_keymeta_t *src) {
    if (dst->major == 0 && src->major != 0) { dst->major = src->major; dst->minor = src->minor; }
#define MERGE(has, val) if (!dst->has && src->has) { dst->has = true; dst->val = src->val; }
    MERGE(has_created, created) MERGE(has_publish, publish) MERGE(has_activate, activate) MERGE(has_revoke, revoke) MERGE(has_inactive, inactive) MERGE(has_delete, del)
    MERGE(has_syncpublish, syncpublish) MERGE(has_syncdelete, syncdelete) MERGE(has_pred, pred) MERGE(has_succ, succ)
#undef MERGE
}

bool dns_dnssec_keymeta_active(const dns_dnssec_keymeta_t *m, uint32_t now) {
    if (m->major == 1 && m->minor <= 2) return true;                                                     /* before smart signing every key is active */
    bool published = m->has_publish && m->publish <= now;
    bool signing = m->has_activate && m->activate <= now && !(m->has_inactive && m->inactive <= now);
    if (m->has_delete && m->del <= now) return false;                                                    /* removed */
    if (published && m->has_revoke && m->revoke <= now) return true;
    return signing;                                                                                      /* (a zone-signing and a key-signing key are active by the same dates) */
}

bool dns_dnssec_keymeta_syncpublish(const dns_dnssec_keymeta_t *m, uint32_t now) {
    if (m->major == 1 && m->minor <= 2) return false;
    bool publish = m->has_syncpublish && m->syncpublish <= now;
    if (m->has_syncdelete && m->syncdelete < now) publish = false;
    return publish;
}

bool dns_dnssec_keymeta_syncdelete(const dns_dnssec_keymeta_t *m, uint32_t now) {
    if (m->major == 1 && m->minor <= 2) return false;
    return m->has_syncdelete && m->syncdelete <= now;
}
