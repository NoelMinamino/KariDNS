#ifndef TLS_TEST_CERTS_H
#define TLS_TEST_CERTS_H
/*
 * tls_test_certs.h - certificates for the tests of DNS over TLS (test_tls.c, test_tls_proxy.c), made by make_certs(): a and b are signed by themselves, leaf by ca, old has expired.
 * g_enc: the key of a with a passphrase.
 */
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

typedef struct { char crt[4096], key[4096]; } pem_pair_t;
static pem_pair_t g_a, g_b, g_ca, g_leaf, g_old;
static char g_enc[4096];

static void bio_text(BIO *b, char *out, size_t cap) {
  const int n = BIO_read(b, out, (int)cap - 1);
  out[n > 0 ? n : 0] = '\0';
  BIO_free(b);
}

static X509 *make_cert(EVP_PKEY *k, const char *cn, X509 *issuer, EVP_PKEY *ik, long from, long until) {
  X509 *x = X509_new();
  X509_set_version(x, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
  X509_gmtime_adj(X509_getm_notBefore(x), from);
  X509_gmtime_adj(X509_getm_notAfter(x), until);
  X509_set_pubkey(x, k);
  X509_NAME *n = X509_get_subject_name(x);
  X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
  X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : n);
  if (!issuer) {
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");
    X509_add_ext(x, e, -1);
    X509_EXTENSION_free(e);
  }
  X509_sign(x, ik ? ik : k, EVP_sha256());
  return x;
}

static void to_pem(pem_pair_t *p, X509 *x, EVP_PKEY *k) {
  BIO *b = BIO_new(BIO_s_mem());
  PEM_write_bio_X509(b, x);
  bio_text(b, p->crt, sizeof(p->crt));
  b = BIO_new(BIO_s_mem());
  PEM_write_bio_PrivateKey(b, k, NULL, NULL, 0, NULL, NULL);
  bio_text(b, p->key, sizeof(p->key));
}

static void make_certs(void) {
  static const struct { pem_pair_t *p; const char *cn; long from, until; } self[] = {
    { &g_a, "a.example.test", -60, 86400 }, { &g_b, "b.example.test", -60, 86400 }, { &g_old, "old.example.test", -86400, -3600 },
  };
  for (size_t i = 0; i < sizeof(self) / sizeof(self[0]); i++) {
    EVP_PKEY *k = EVP_EC_gen("P-256");
    X509 *x = make_cert(k, self[i].cn, NULL, NULL, self[i].from, self[i].until);
    to_pem(self[i].p, x, k);
    if (i == 0) {
      BIO *b = BIO_new(BIO_s_mem());
      PEM_write_bio_PrivateKey(b, k, EVP_aes_128_cbc(), (const unsigned char *)"pw", 2, NULL, NULL);
      bio_text(b, g_enc, sizeof(g_enc));
    }
    X509_free(x);
    EVP_PKEY_free(k);
  }
  EVP_PKEY *ck = EVP_EC_gen("P-256"), *lk = EVP_EC_gen("P-256");
  X509 *cx = make_cert(ck, "ca.example.test", NULL, NULL, -60, 86400), *lx = make_cert(lk, "leaf.example.test", cx, ck, -60, 86400);
  to_pem(&g_ca, cx, ck);
  to_pem(&g_leaf, lx, lk);
  X509_free(cx);
  X509_free(lx);
  EVP_PKEY_free(ck);
  EVP_PKEY_free(lk);
}

#endif
