#ifndef TLS_CTX_H
#define TLS_CTX_H

/* tls_ctx.h - an SSL_CTX of a DNS-over-TLS listener, made from PEM text in memory (karidns-tls is in capability mode and opens nothing).  karicheck makes the same one to
 * find out whether karidns-tls could. */

#include <openssl/ssl.h>
#include <stddef.h>
#include "tls_msg.h"

typedef struct {
  const char *cert, *key, *ca;             /* ca NULL: no client certificate is asked for */
  size_t cert_len, key_len, ca_len;
} tls_pem_t;

/* What was wrong: `protocols`, `ciphers`, `cipher-suites` or the rest of the settings; cert-file; key-file; the two do not belong together; ca-file */
typedef enum { TLS_BAD_NONE = 0, TLS_BAD_SETTINGS, TLS_BAD_CIPHERS, TLS_BAD_SUITES, TLS_BAD_CERT, TLS_BAD_KEY, TLS_BAD_MATCH, TLS_BAD_CA } tls_bad_t;

/* pem->cert and pem->key NULL (karicheck, a tls statement for a client): only the rest is looked at.  NULL: *what and err say why (a certificate that does not fit the key, an encrypted key, a text that is no PEM, an unknown cipher ...); nothing of the process is changed.
 * info: what was loaded, for the log. */
SSL_CTX *tls_ctx_build(const tls_ctx_msg_t *m, const tls_pem_t *pem, char *info, size_t infolen, tls_bad_t *what, char *err, size_t errlen);
/* The newest OpenSSL error as text, the queue emptied; `dflt` when there is none */
const char *tls_err_text(char *buf, size_t n, const char *dflt);

#endif /* TLS_CTX_H */
