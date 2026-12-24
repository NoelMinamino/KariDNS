/* The certificate checks of dag's TLS clients (dag_tls.h): +tls / +https (dag_transport.c) and --replay with tls / doh (dag_replay.c). */
#include "dag_internal.h"
#include "dag_tls.h"
#include "dq_close.h"
#include <stdatomic.h>

#define KEPT 32   /* the sockets a thread keeps: dag has one connection at a time, so each is kept for the time of 32 others */
static _Thread_local dq_sock_t t_mem[KEPT];
static _Thread_local dq_closing_t t_kept;

void dag_tls_end_all(void) {
    if (!t_kept.n) return;
    fflush(stdout);   /* (the answer is not held up) */
    dq_closing_end(&t_kept, dq_now_ns() + t_kept.n * (uint64_t)20000000);
}

void dag_tls_end(SSL *ssl, int sock) {
    static atomic_flag at_exit = ATOMIC_FLAG_INIT;
    if (!atomic_flag_test_and_set(&at_exit)) atexit(dag_tls_end_all);   /* (dag ends in many places; the handler sees the sockets of the thread that calls exit(), the main one) */
    if (!t_kept.room) dq_closing_init(&t_kept, t_mem, KEPT);
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    dq_closing_add(&t_kept, (dq_sock_t)sock);
}

bool dag_tls_ctx_verify(SSL_CTX *ctx, const char *ca_file, bool default_store) {
    if (ca_file) {
        if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
            fprintf(stderr, ";; Error: could not load TLS CA file '%s'\n", ca_file);
            return false;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else if (default_store) {
        SSL_CTX_set_default_verify_paths(ctx);
        static const char *const default_ca_locations[] = {
            "/etc/ssl/cert.pem",
            KARIDNS_SYSCONFDIR "/ssl/cert.pem",
            KARIDNS_PREFIX "/share/certs/ca-root-nss.crt",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            NULL
        };
        for (int i = 0; default_ca_locations[i]; i++) {
            if (access(default_ca_locations[i], R_OK) == 0) {
                SSL_CTX_load_verify_locations(ctx, default_ca_locations[i], NULL);
                break;
            }
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }
    return true;
}

bool dag_tls_value_missing(const char *arg) {
    static const struct { const char *opt, *what; } need[] = { { "+tls-hostname", "hostname" }, { "+tls-certfile", "certificate file" }, { "+tls-keyfile", "private key file" } };
    for (size_t k = 0; k < sizeof(need) / sizeof(need[0]); k++) {
        const size_t n = strlen(need[k].opt);
        if (strncmp(arg, need[k].opt, n) != 0 || (arg[n] && strcmp(arg + n, "=") != 0)) continue;
        fprintf(stderr, ";; TLS %s is not specified\nInvalid option: %s\n", need[k].what, need[k].opt);
        return true;
    }
    return false;
}

bool dag_tls_ssl_peer(SSL *ssl, const char *raw_sni_host, bool verify, bool doh) {
    char clean_sni_host[256];
    const char *check_host = raw_sni_host;

    if (!raw_sni_host || !raw_sni_host[0]) return !verify;
    size_t slen = strlen(raw_sni_host);
    if (raw_sni_host[0] == '[' && slen > 2 && raw_sni_host[slen - 1] == ']') {
        size_t inner_len = slen - 2;
        if (inner_len < sizeof(clean_sni_host)) {
            memcpy(clean_sni_host, raw_sni_host + 1, inner_len);
            clean_sni_host[inner_len] = '\0';
            check_host = clean_sni_host;
        }
    } else if (slen > 1 && raw_sni_host[slen - 1] == '.') {
        // RFC 6066 §3: The hostname specification for SNI MUST NOT end with a trailing dot
        size_t inner_len = slen - 1;
        if (inner_len < sizeof(clean_sni_host)) {
            memcpy(clean_sni_host, raw_sni_host, inner_len);
            clean_sni_host[inner_len] = '\0';
            check_host = clean_sni_host;
        }
    }

    struct in_addr a4; struct in6_addr a6;
    bool sni_is_ip = (inet_pton(AF_INET, check_host, &a4) == 1 || inet_pton(AF_INET6, check_host, &a6) == 1);
    if (!sni_is_ip) {
        SSL_set_tlsext_host_name(ssl, check_host);
    }

    /* 証明書検証を行うモード(tls_ca_fileまたはtls_ca_set)
       のみ、ホスト名検証パラメータを明示的に設定する */
    if (verify) {
        X509_VERIFY_PARAM *vpm = SSL_get0_param(ssl);
        /* The flags of dig 9.20 (isc_tlsctx_enable_peer_verification(), get_create_tls_context()): no partial wildcards, and for DoT the name in the
         * subjectAltName only (RFC 8310 section 8.1: the client MUST NOT inspect the Subject field), where OpenSSL falls back to the Common Name of the
         * Subject for a certificate without a dNSName.  For DoH dig keeps that fallback (OpenSSL 4.1 dropped it: dig asks for it there), and so does dag;
         * RFC 9110 section 4.3.4 forbids it to an HTTPS client. */
        unsigned hostflags = X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
        if (!doh) hostflags |= X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
        else hostflags |= X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT;
#endif
        X509_VERIFY_PARAM_set_hostflags(vpm, hostflags);
        return (sni_is_ip ? X509_VERIFY_PARAM_set1_ip_asc(vpm, check_host) : X509_VERIFY_PARAM_set1_host(vpm, check_host, 0)) == 1;
    }
    return true;
}

