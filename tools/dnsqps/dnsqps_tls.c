/* dnsqps: the TLS client of DNS over TLS (dnsqps_tls.h; RFC 7858, RFC 8310).
 *   ALPN "dot" is offered (IANA, the TLS ALPN registry); a server that selects none is taken, RFC 7858 does not ask for it
 *   the certificate is verified unless --tls-insecure: against --tls-ca or the system's anchors, for the name of --tls-sni or the server as it was given
 *   resumption (RFC 7858 3.4 "SHOULD be used when reestablishing connections"): the sessions come through the new-session callback, which TLS 1.3 calls when a
 *   NewSessionTicket is read, after the handshake.  A TLS 1.3 ticket is used once (RFC 8446 C.4), the newest first; a TLS 1.2 session is used until a newer one comes
 * The socket is reached through a BIO of our own: the socket BIO of OpenSSL writes with write(2), which raises SIGPIPE on Linux when the server is gone, and
 * takes an int where a Winsock SOCKET is wider. */
#include "dnsqps_tls.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#ifdef MSG_NOSIGNAL
#define TLS_SENDFLAGS MSG_NOSIGNAL
#else
#define TLS_SENDFLAGS 0   /* (macOS: SO_NOSIGPIPE is set on the socket; Windows has no such signal) */
#endif
#define TLS_MAXTICKETS 4096u
#define TLS_RAWREADS 4      /* the reads of the socket in one call: SSL_read() goes on by itself over messages that carry no answer (NewSessionTicket, KeyUpdate), and a server that
                             * never stops sending them would keep the call for ever.  A record takes one or two; what is left in the socket is told by poll() */

struct dq_tls {
    SSL_CTX *ctx;
    BIO_METHOD *bm;
    bool resume, verify, name_is_ip;
    char name[256];             /* what the certificate must carry, and the SNI when it is a host name */
    SSL_SESSION **tick;         /* a ring of TLS 1.3 sessions, the oldest at head */
    unsigned cap, head, n;
    SSL_SESSION *s12;           /* the last TLS 1.2 session */
    char err[256];
};

struct dq_tlsc {
    dq_tls_t *t;
    SSL *ssl;
    dq_sock_t s;
    bool eof, up, broken;       /* up: the handshake is done; broken: no close_notify may be sent any more */
    int serr;                   /* the code of the socket call that failed */
    unsigned reads;             /* the reads of the socket since the call began (enter()) */
};

/* ---------------------------------------------------------------- the BIO */
static int bio_write(BIO *b, const char *p, int n) {
    dq_tlsc_t *c = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    int r = (int)send(c->s, p, (size_t)n, TLS_SENDFLAGS);
    if (r >= 0) return r;
    if (dq_sock_would_block()) BIO_set_retry_write(b);
    else c->serr = dq_sock_errno();
    return -1;
}

static int bio_read(BIO *b, char *p, int n) {
    dq_tlsc_t *c = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (c->reads >= TLS_RAWREADS) { BIO_set_retry_read(b); return -1; }   /* (as if the socket had nothing more: the caller polls it) */
    c->reads++;
    int r = (int)recv(c->s, p, (size_t)n, 0);
    if (r > 0) return r;
    if (r == 0) { c->eof = true; return 0; }
    if (dq_sock_would_block()) BIO_set_retry_read(b);
    else c->serr = dq_sock_errno();
    return -1;
}

static long bio_ctrl(BIO *b, int cmd, long num, void *ptr) {
    (void)num;
    (void)ptr;
    if (cmd == BIO_CTRL_FLUSH) return 1;
    if (cmd == BIO_CTRL_EOF) return ((const dq_tlsc_t *)BIO_get_data(b))->eof;
    return 0;
}

/* ---------------------------------------------------------------- the sessions */
static int new_session_cb(SSL *ssl, SSL_SESSION *s) {   /* 1 = the reference is kept here */
    dq_tls_t *t = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    if (SSL_SESSION_get_protocol_version(s) < TLS1_3_VERSION) {
        SSL_SESSION_free(t->s12);
        t->s12 = s;
        return 1;
    }
    if (t->n == t->cap) {   /* full: the oldest goes */
        SSL_SESSION_free(t->tick[t->head]);
        t->head = (t->head + 1) % t->cap;
        t->n--;
    }
    t->tick[(t->head + t->n++) % t->cap] = s;
    return 1;
}

static void use_session(dq_tls_t *t, SSL *ssl) {
    if (t->n) {
        SSL_SESSION *s = t->tick[(t->head + --t->n) % t->cap];
        SSL_set_session(ssl, s);   /* (takes a reference of its own) */
        SSL_SESSION_free(s);
    } else if (t->s12) {
        if (SSL_SESSION_is_resumable(t->s12)) SSL_set_session(ssl, t->s12);
        else { SSL_SESSION_free(t->s12); t->s12 = NULL; }   /* (a fatal alert ends a session, RFC 5246 7.2.2) */
    }
}

/* ---------------------------------------------------------------- the settings of a worker */
static const char *ossl_reason(void) {
    const char *r = ERR_reason_error_string(ERR_peek_error());
    return r ? r : "unknown error";
}

/* true when name is an address.  The zone of a scoped IPv6 address (RFC 4007 11: fe80::1%em0) is taken off: it means something on this host only, and no certificate has it */
static bool take_addr(char *name) {
    uint8_t ip[16];
    int fam;
    char *z = strchr(name, '%');
    if (z) *z = '\0';
    if (dq_parse_ip(name, ip, &fam) && (!z || fam == 2)) return true;
    if (z) *z = '%';
    return false;
}

/* what the certificate is checked for: a name (with SNI) or an address (RFC 6066 3: an address is never sent as SNI; no trailing dot either).  Only the subjectAltName
 * is looked at: RFC 8310 8.1, a client "MUST NOT inspect the Subject field itself", which OpenSSL does for a certificate without a dNSName unless it is told */
static int set_name(dq_tls_t *t, const char *name) {
    size_t l = strlen(name);
    if (l > 1 && name[l - 1] == '.') l--;
    if (l >= sizeof t->name) return -1;
    memcpy(t->name, name, l);
    t->name[l] = '\0';
    t->name_is_ip = take_addr(t->name);
    if (!t->verify) return 0;
    X509_VERIFY_PARAM *vp = SSL_CTX_get0_param(t->ctx);   /* (every SSL of the context inherits it) */
    X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
    return (t->name_is_ip ? X509_VERIFY_PARAM_set1_ip_asc(vp, t->name) : X509_VERIFY_PARAM_set1_host(vp, t->name, 0)) == 1 ? 0 : -1;
}

static int load_anchors(SSL_CTX *ctx, const char *ca) {
    if (ca[0]) return SSL_CTX_load_verify_locations(ctx, ca, NULL) == 1 ? 0 : -1;
#if defined(_WIN32) && OPENSSL_VERSION_NUMBER >= 0x30200000L
    SSL_CTX_load_verify_store(ctx, "org.openssl.winstore://");   /* (a static OpenSSL has no certificate directory of its own there) */
#endif
    return SSL_CTX_set_default_verify_paths(ctx) == 1 ? 0 : -1;
}

dq_tls_t *dq_tls_new(const dq_cfg_t *c, unsigned nchan, char *err, size_t errlen) {
    dq_tls_t *t = calloc(1, sizeof *t);
    if (!t) { snprintf(err, errlen, "out of memory"); return NULL; }
    ERR_clear_error();
    t->resume = !c->tls_no_resume;
    t->verify = !c->tls_insecure;
    t->cap = nchan < 2 ? 4 : nchan < TLS_MAXTICKETS / 2 ? 2 * nchan : TLS_MAXTICKETS;   /* (a server sends two tickets for a full handshake, as a rule) */
    t->tick = calloc(t->cap, sizeof(SSL_SESSION *));
    t->ctx = SSL_CTX_new(TLS_client_method());
    t->bm = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "dnsqps socket");
    if (!t->tick || !t->ctx || !t->bm) { snprintf(err, errlen, "TLS: %s", t->tick ? ossl_reason() : "out of memory"); goto fail; }
    BIO_meth_set_write(t->bm, bio_write);
    BIO_meth_set_read(t->bm, bio_read);
    BIO_meth_set_ctrl(t->bm, bio_ctrl);
    SSL_CTX_set_min_proto_version(t->ctx, c->tls_min == 13 ? TLS1_3_VERSION : TLS1_2_VERSION);
    /* RFC 7858 3.3 / RFC 7766: the server may close at any time, and a cut message is seen by its length: a FIN without close_notify is a close, no error */
    SSL_CTX_set_options(t->ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
    SSL_CTX_set_options(t->ctx, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
    /* the queue of a connection grows and moves between two tries; idle connections (thousands of them) give their record buffers back */
    SSL_CTX_set_mode(t->ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER | SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_read_ahead(t->ctx, 1);   /* (a read takes what the socket has, not a header and then its record; dq_tls_pending() knows of the rest) */
    static const unsigned char alpn[] = { 3, 'd', 'o', 't' };
    if (SSL_CTX_set_alpn_protos(t->ctx, alpn, sizeof alpn) != 0) { snprintf(err, errlen, "TLS: %s", ossl_reason()); goto fail; }
    SSL_CTX_set_app_data(t->ctx, t);
    if (t->resume) {
        SSL_CTX_set_session_cache_mode(t->ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
        SSL_CTX_sess_set_new_cb(t->ctx, new_session_cb);
    } else {
        SSL_CTX_set_session_cache_mode(t->ctx, SSL_SESS_CACHE_OFF);
        SSL_CTX_set_options(t->ctx, SSL_OP_NO_TICKET);
    }
    SSL_CTX_set_verify(t->ctx, t->verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
    if (t->verify && load_anchors(t->ctx, c->tls_ca) < 0) {
        if (c->tls_ca[0]) snprintf(err, errlen, "--tls-ca %.180s: no certificate can be read from it (%s)", c->tls_ca, ossl_reason());
        else snprintf(err, errlen, "TLS: no system trust anchors (%s): give --tls-ca FILE", ossl_reason());
        goto fail;
    }
    if (set_name(t, c->tls_sni[0] ? c->tls_sni : c->server) < 0) { snprintf(err, errlen, "--tls-sni: '%.100s' is not a name a certificate can carry", c->tls_sni[0] ? c->tls_sni : c->server); goto fail; }
    return t;
fail:
    dq_tls_free(t);
    return NULL;
}

void dq_tls_free(dq_tls_t *t) {
    if (!t) return;
    while (t->n) SSL_SESSION_free(t->tick[(t->head + --t->n) % t->cap]);
    free(t->tick);
    SSL_SESSION_free(t->s12);
    SSL_CTX_free(t->ctx);
    BIO_meth_free(t->bm);
    free(t);
}

const char *dq_tls_errstr(const dq_tls_t *t) { return t->err; }

/* ---------------------------------------------------------------- a connection */
dq_tlsc_t *dq_tls_start(dq_tls_t *t, dq_sock_t s) {
    ERR_clear_error();
    dq_tlsc_t *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->t = t;
    c->s = s;
    c->ssl = SSL_new(t->ctx);
    BIO *b = BIO_new(t->bm);
    if (!c->ssl || !b) { BIO_free(b); SSL_free(c->ssl); free(c); return NULL; }
    BIO_set_data(b, c);
    BIO_set_init(b, 1);
    SSL_set_bio(c->ssl, b, b);
    SSL_set_connect_state(c->ssl);
    if (!t->name_is_ip && SSL_set_tlsext_host_name(c->ssl, t->name) != 1) {   /* (not without it: the server would choose another certificate) */
        snprintf(t->err, sizeof t->err, "the SNI cannot be set: %s", ossl_reason());
        SSL_free(c->ssl);   /* (and the BIO) */
        free(c);
        return NULL;
    }
    if (t->resume) use_session(t, c->ssl);
    return c;
}

/* the start of every call into OpenSSL that may read */
static void enter(dq_tlsc_t *c) {
    ERR_clear_error();   /* (SSL_get_error() looks at the queue of the thread) */
    c->reads = 0;
}

/* what a call that did not return octets says */
static int outcome(dq_tlsc_t *c, int r) {
    dq_tls_t *t = c->t;
    switch (SSL_get_error(c->ssl, r)) {
    case SSL_ERROR_WANT_READ: return DQ_TLS_WANT_READ;
    case SSL_ERROR_WANT_WRITE: return DQ_TLS_WANT_WRITE;
    case SSL_ERROR_ZERO_RETURN:
        snprintf(t->err, sizeof t->err, "the server closed the connection");
        return DQ_TLS_CLOSED;
    case SSL_ERROR_SYSCALL: {
        char eb[160];
        c->broken = true;
        snprintf(t->err, sizeof t->err, "%s", c->serr ? dq_sock_strerror(c->serr, eb, sizeof eb) : "the server closed the connection");
        return c->serr ? DQ_TLS_RESET : DQ_TLS_CLOSED;
    }
    default: {
        long v = SSL_get_verify_result(c->ssl);
        c->broken = true;
        if (!c->up && t->verify && v != X509_V_OK) snprintf(t->err, sizeof t->err, "the certificate is refused: %s", X509_verify_cert_error_string(v));
        else snprintf(t->err, sizeof t->err, "%s", ossl_reason());
        return DQ_TLS_ERR;
    }
    }
}

int dq_tls_handshake(dq_tlsc_t *c) {
    enter(c);
    int r = SSL_do_handshake(c->ssl);
    if (r != 1) return outcome(c, r);
    c->up = true;
    return 1;
}

bool dq_tls_resumed(const dq_tlsc_t *c) { return SSL_session_reused(c->ssl) == 1; }

int dq_tls_read(dq_tlsc_t *c, void *buf, size_t n) {
    enter(c);
    int r = SSL_read(c->ssl, buf, n > INT_MAX ? INT_MAX : (int)n);
    return r > 0 ? r : outcome(c, r);
}

int dq_tls_write(dq_tlsc_t *c, const void *buf, size_t n) {
    enter(c);
    int r = SSL_write(c->ssl, buf, n > INT_MAX ? INT_MAX : (int)n);
    return r > 0 ? r : outcome(c, r);
}

bool dq_tls_pending(const dq_tlsc_t *c) { return SSL_has_pending(c->ssl) == 1; }

void dq_tls_describe(const dq_tlsc_t *c, char *buf, size_t n) {
    const dq_tls_t *t = c->t;
    const unsigned char *ap = NULL;
    unsigned al = 0;
    SSL_get0_alpn_selected(c->ssl, &ap, &al);
    const char *group = SSL_group_to_name(c->ssl, (int)SSL_get_negotiated_group(c->ssl));   /* (SSL_get0_group_name() is of 3.2: a program built with it does not start with 3.0) */
    snprintf(buf, n, "%s, %s%s%s, ALPN %.*s, certificate %s%.80s", SSL_get_version(c->ssl), SSL_get_cipher_name(c->ssl), group ? ", key exchange " : "", group ? group : "",
             al ? (int)al : 4, al ? (const char *)ap : "none", t->verify ? "verified for " : "NOT verified (--tls-insecure)", t->verify ? t->name : "");
}

bool dq_tls_end(dq_tlsc_t *c) {
    if (!c) return false;
    bool sound = c->up && !c->broken;
    ERR_clear_error();
    if (sound) SSL_shutdown(c->ssl);   /* one close_notify, the answer to it is not waited for (RFC 8446 6.1) */
    else if (c->serr) SSL_set_shutdown(c->ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);   /* the socket failed, the TLS 1.2 session did not: SSL_free() would end it */
    SSL_free(c->ssl);   /* (and the BIO) */
    free(c);
    return sound;
}
