/* tls_ctx.c - see tls_ctx.h */
#include "tls_ctx.h"

#include <limits.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <string.h>

const char *tls_err_text(char *buf, size_t n, const char *dflt) {
  const unsigned long e = ERR_peek_last_error();
  const char *r = e ? ERR_reason_error_string(e) : NULL;
  if (r) snprintf(buf, n, "%s", r);
  else if (e) snprintf(buf, n, "OpenSSL error %lx", e);
  else snprintf(buf, n, "%s", dflt);
  ERR_clear_error();
  return buf;
}

/* A key with a passphrase cannot be used: without a callback OpenSSL asks for it on the terminal, which would hang the process, or end it in capability mode */
static int no_passphrase(char *buf, int size, int rwflag, void *ud) {
  (void)buf;
  (void)size;
  (void)rwflag;
  if (ud) *(int *)ud = 1;
  return -1;
}

/* RFC 7858 3.2 needs no ALPN: a client that offers none is served (OpenSSL does not call this then).  RFC 7301 3.2: a client that offers protocols without "dot" gets
 * no_application_protocol. */
static int alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen, const unsigned char *in, unsigned int inlen, void *arg) {
  static const unsigned char dot[] = { 3, 'd', 'o', 't' };
  unsigned char *sel = NULL;
  (void)ssl;
  (void)arg;
  if (SSL_select_next_proto(&sel, outlen, dot, sizeof(dot), in, inlen) != OPENSSL_NPN_NEGOTIATED) return SSL_TLSEXT_ERR_ALERT_FATAL;
  *out = sel;
  return SSL_TLSEXT_ERR_OK;
}

static BIO *mem_bio(const char *p, size_t n) {
  return p && n > 0 && n <= INT_MAX ? BIO_new_mem_buf(p, (int)n) : NULL;
}

/* The end of a PEM text is an error of its own ("no start line"): expected after the last certificate, everything else is not */
static bool pem_at_end(void) {
  const unsigned long e = ERR_peek_last_error();
  const bool end = ERR_GET_LIB(e) == ERR_LIB_PEM && ERR_GET_REASON(e) == PEM_R_NO_START_LINE;
  if (end) ERR_clear_error();
  return end;
}

/* The certificate of the server and the chain behind it.  NULL when fine, else what failed */
static const char *use_chain(SSL_CTX *ctx, const tls_pem_t *pem, char *info, size_t infolen) {
  BIO *b = mem_bio(pem->cert, pem->cert_len);
  const char *bad = NULL;
  X509 *x = b ? PEM_read_bio_X509_AUX(b, NULL, no_passphrase, NULL) : NULL;
  if (!x) bad = "cert-file has no usable certificate";
  else if (SSL_CTX_use_certificate(ctx, x) != 1) bad = "the certificate cannot be used";
  if (!bad) {
    char subj[160] = "", until[64] = "?";
    X509_NAME_oneline(X509_get_subject_name(x), subj, sizeof(subj));
    BIO *t = BIO_new(BIO_s_mem());
    if (t && ASN1_TIME_print(t, X509_get0_notAfter(x)) == 1) {
      const int n = BIO_read(t, until, sizeof(until) - 1);
      until[n > 0 ? n : 0] = '\0';
    }
    BIO_free(t);
    /* an expired certificate is served all the same (as BIND does): the client decides; it is the operator's log that has to say it */
    const char *when = X509_cmp_current_time(X509_get0_notAfter(x)) < 0 ? ", EXPIRED" : X509_cmp_current_time(X509_get0_notBefore(x)) > 0 ? ", NOT YET VALID" : "";
    snprintf(info, infolen, "%s, valid until %s%s", subj, until, when);
    ERR_clear_error();
  }
  X509_free(x);
  while (!bad) {
    X509 *c = PEM_read_bio_X509(b, NULL, no_passphrase, NULL);
    if (!c) {
      if (!pem_at_end()) bad = "cert-file has a damaged certificate behind the first one";
      break;
    }
    if (SSL_CTX_add0_chain_cert(ctx, c) != 1) {
      X509_free(c);
      bad = "a certificate of the chain cannot be used";
    }
  }
  BIO_free(b);
  return bad;
}

static const char *use_key(SSL_CTX *ctx, const tls_pem_t *pem, tls_bad_t *what) {
  BIO *b = mem_bio(pem->key, pem->key_len);
  int asked = 0;
  const char *bad = NULL;
  EVP_PKEY *k = b ? PEM_read_bio_PrivateKey(b, NULL, no_passphrase, &asked) : NULL;
  if (!k) bad = asked ? "key-file is encrypted: a key with a passphrase cannot be used" : "key-file has no usable private key";
  else if (SSL_CTX_use_PrivateKey(ctx, k) != 1 || SSL_CTX_check_private_key(ctx) != 1) {
    bad = "the private key does not belong to the certificate";
    *what = TLS_BAD_MATCH;
  }
  EVP_PKEY_free(k);
  BIO_free(b);
  return bad;
}

/* The CAs of a text go into the store of ctx.  names: a client is told who they are.  *n: how many */
static const char *add_cas(SSL_CTX *ctx, const tls_pem_t *pem, bool names, int *n) {
  BIO *b = mem_bio(pem->ca, pem->ca_len);
  const char *bad = b ? NULL : "ca-file is empty";
  *n = 0;
  while (!bad) {
    X509 *c = PEM_read_bio_X509_AUX(b, NULL, no_passphrase, NULL);      /* ("BEGIN TRUSTED CERTIFICATE" too, as OpenSSL's own loader, which named uses.  One that comes twice is no error for the store) */
    if (!c) {
      if (!pem_at_end() || *n == 0) bad = "ca-file has no usable certificate, or a damaged one";
      break;
    }
    if (X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), c) != 1 || (names && SSL_CTX_add_client_CA(ctx, c) != 1)) bad = "a certificate of ca-file cannot be used";
    X509_free(c);
    ++*n;
  }
  BIO_free(b);
  return bad;
}

/* ca-file on a listener (BIND 9.20 ARM "tls"): the client must show a certificate that one of these signed.  Without session tickets, whatever `session-tickets` says: a resumed session is not
 * verified again and brings a new ticket, so a client that comes back in time would be let in long after its certificate has expired (BIND 9.20 does that).  So every connection has a whole handshake,
 * which checks the dates */
static const char *use_ca(SSL_CTX *ctx, const tls_pem_t *pem) {
  int n;
  const char *const bad = add_cas(ctx, pem, true, &n);
  if (bad) return bad;
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
  return SSL_CTX_set_num_tickets(ctx, 0) == 1 ? NULL : "session tickets cannot be switched off";
}

static const char *use_settings(SSL_CTX *ctx, const tls_ctx_msg_t *m, tls_bad_t *what) {
  const uint8_t p = m->protocols ? m->protocols : TLS_MSG_PROTO_1_2 | TLS_MSG_PROTO_1_3;
  if (SSL_CTX_set_min_proto_version(ctx, (p & TLS_MSG_PROTO_1_2) ? TLS1_2_VERSION : TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_max_proto_version(ctx, (p & TLS_MSG_PROTO_1_3) ? TLS1_3_VERSION : TLS1_2_VERSION) != 1) return "protocols cannot be set";
  /* (the texts of named-checkconf 9.20, lib/isccfg/check.c check_tls_defintion()) */
  if (m->ciphers[0] && SSL_CTX_set_cipher_list(ctx, m->ciphers) != 1) {
    *what = TLS_BAD_CIPHERS;
    return "'ciphers' is not a valid cipher list string";
  }
  if (m->cipher_suites[0] && SSL_CTX_set_ciphersuites(ctx, m->cipher_suites) != 1) {
    *what = TLS_BAD_SUITES;
    return "'cipher-suites' is not a valid cipher suites string";
  }
  /* The groups of the key exchange, and the ciphers when none are named, are OpenSSL's defaults, as in BIND 9.20 (lib/isc/tls.c): X25519MLKEM768 first where OpenSSL has it
   * (3.5), then X25519, P-256, X448, P-384, P-521.  The default ciphers of TLS 1.2 have RSA key transport behind the others, which RFC 9325 4.1 says SHOULD NOT be negotiated:
   * docs/karidns.md "DNS over TLS" says how to leave it out. */
  /* RFC 7830 6: no compression below the padding.  A TCP connection that ends without close_notify is the end of the queries, not an error: DNS messages have their own length */
  uint64_t op = SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_IGNORE_UNEXPECTED_EOF;
  if (m->prefer_server_ciphers) op |= SSL_OP_CIPHER_SERVER_PREFERENCE;
  if (!m->session_tickets) op |= SSL_OP_NO_TICKET;
  SSL_CTX_set_options(ctx, op);
  if (!m->session_tickets && SSL_CTX_set_num_tickets(ctx, 0) != 1) return "session tickets cannot be switched off";
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);      /* resumption is by tickets only (RFC 7858 3.4), no memory for a client that left */
  static const unsigned char sid[] = "karidns-dot";
  if (SSL_CTX_set_session_id_context(ctx, sid, sizeof(sid) - 1) != 1) return "the session context cannot be set";
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS);
  SSL_CTX_set_default_passwd_cb(ctx, no_passphrase);
  SSL_CTX_set_alpn_select_cb(ctx, alpn_select, NULL);
  return NULL;
}

/* RFC 9103: a client of a primary (7.1, 7.2), or of a NOTIFY target */
static const char *use_client_settings(SSL_CTX *ctx, const tls_ctx_msg_t *m, tls_bad_t *what) {
  static const unsigned char dot[] = { 3, 'd', 'o', 't' };
  if (m->protocols && !(m->protocols & TLS_MSG_PROTO_1_3)) return "protocols has no TLSv1.3, which zone transfers over TLS need (RFC 9103 section 7.2)";
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 || SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) return "protocols cannot be set";
  if (m->cipher_suites[0] && SSL_CTX_set_ciphersuites(ctx, m->cipher_suites) != 1) {
    *what = TLS_BAD_SUITES;
    return "'cipher-suites' is not a valid cipher suites string";
  }
  /* (a peer that ends the TCP connection without a close_notify: whether anything is missing is said by the DNS messages, as over TCP) */
  SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_IGNORE_UNEXPECTED_EOF);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_mode(ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS);
  SSL_CTX_set_default_passwd_cb(ctx, no_passphrase);
  return SSL_CTX_set_alpn_protos(ctx, dot, sizeof(dot)) == 0 ? NULL : "the protocol name cannot be set";      /* (0 is success here) */
}

/* m->check, and nothing that is concluded from the files.  Neither the CAs of OpenSSL's own places nor any other is looked at: this process opens no file */
static const char *use_check(SSL_CTX *ctx, const tls_ctx_msg_t *m, const tls_pem_t *pem, char *info, size_t infolen) {
  int n = 0;
  if (m->check == TLS_CHECK_NONE) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    snprintf(info, infolen, "the peers are not verified");
    return NULL;
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  if (m->check != TLS_CHECK_CA_NAME && m->check != TLS_CHECK_CA_ADDR && m->check != TLS_CHECK_SYSTEM_NAME) return "it is not said how the peers are to be verified";
  if (!pem->ca) return "there is no CA to verify the peers with";
  const char *const bad = add_cas(ctx, pem, false, &n);
  if (!bad) snprintf(info, infolen, "the peers are verified with %d CA%s%s", n, n == 1 ? "" : "s", m->check == TLS_CHECK_SYSTEM_NAME ? " of the system" : "");
  return bad;
}

static SSL_CTX *build(bool client, const tls_ctx_msg_t *m, const tls_pem_t *pem, char *info, size_t infolen, tls_bad_t *what, char *err, size_t errlen) {
  char why[160], cert[300];
  tls_bad_t w = TLS_BAD_SETTINGS;
  ERR_clear_error();
  if (infolen) info[0] = '\0';
  SSL_CTX *ctx = SSL_CTX_new(client ? TLS_client_method() : TLS_server_method());
  const char *bad = !ctx ? "out of memory" : client ? use_client_settings(ctx, m, &w) : use_settings(ctx, m, &w);
  if (!bad && pem->cert) {
    w = TLS_BAD_CERT;
    bad = use_chain(ctx, pem, client ? cert : info, client ? sizeof(cert) : infolen);
  }
  if (!bad && pem->key) {
    w = TLS_BAD_KEY;
    bad = use_key(ctx, pem, &w);
  }
  if (!bad && client) {
    w = TLS_BAD_CA;
    bad = use_check(ctx, m, pem, info, infolen);
    const size_t n = strlen(info);
    if (!bad && pem->cert) snprintf(info + n, infolen - n, "; our certificate: %s", cert);
  } else if (!bad && pem->ca) {
    w = TLS_BAD_CA;
    bad = use_ca(ctx, pem);
  }
  *what = bad ? w : TLS_BAD_NONE;
  if (!bad) {
    ERR_clear_error();
    return ctx;
  }
  snprintf(err, errlen, "%s (%s)", bad, tls_err_text(why, sizeof(why), "no detail"));
  SSL_CTX_free(ctx);
  return NULL;
}

SSL_CTX *tls_ctx_build(const tls_ctx_msg_t *m, const tls_pem_t *pem, char *info, size_t infolen, tls_bad_t *what, char *err, size_t errlen) {
  return build(false, m, pem, info, infolen, what, err, errlen);
}

SSL_CTX *tls_ctx_build_client(const tls_ctx_msg_t *m, const tls_pem_t *pem, char *info, size_t infolen, tls_bad_t *what, char *err, size_t errlen) {
  return build(true, m, pem, info, infolen, what, err, errlen);
}
