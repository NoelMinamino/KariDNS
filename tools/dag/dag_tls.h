#ifndef DAG_TLS_H
#define DAG_TLS_H

#include <stdbool.h>
#include <stddef.h>
#include <openssl/ssl.h>

/* The certificate checks of dag's TLS clients (+tls / +https and --replay with tls or doh), in one place (dag_transport.c).
 *
 * dag_tls_ctx_verify(): +tls-ca=FILE loads FILE, +tls-ca the system store (the default locations), and the context then
 * verifies the peer (SSL_VERIFY_PEER); with neither the peer is not verified (opportunistic TLS, RFC 7858 §4.1 / RFC 8310
 * §5).  false only when FILE cannot be loaded (the message is printed).
 *
 * dag_tls_ssl_peer(): the SNI (RFC 6066 §3: a host name without the trailing dot, never an address) of host, and with verify
 * the name or the address the certificate must carry, in its subjectAltName (RFC 8310 §8.1); with doh the Common Name counts when there is
 * none, as in dig.  host may be "[v6addr]".  false: verify, and there is no name to compare with (OpenSSL compares nothing with an empty name, and any certificate of a trusted CA would
 * do): the caller must not go on with ssl.
 *
 * dag_tls_value_missing(): arg is +tls-hostname, +tls-certfile or +tls-keyfile without a value; the message (dig's words) is printed. */
bool dag_tls_ctx_verify(SSL_CTX *ctx, const char *ca_file, bool default_store);
bool dag_tls_ssl_peer(SSL *ssl, const char *host, bool verify, bool doh);
bool dag_tls_value_missing(const char *arg);

/* dag_tls_end(): the end of a TLS connection (ssl may be NULL: the handshake failed): the close_notify, and our direction of the socket is closed.  The socket itself is kept for a
 * while, so that the server's close_notify is not answered with a reset (tools/common/dq_close.h says what those resets do on FreeBSD).
 * dag_tls_end_all(): closes the sockets this thread has kept, once the server has closed them; it waits for that 20 ms for each socket at most: a single query is not held up
 * noticeably by a server that does not close.  Called at the exit of dag, and by each worker of --replay at its end. */
void dag_tls_end(SSL *ssl, int sock);
void dag_tls_end_all(void);

#endif /* DAG_TLS_H */
