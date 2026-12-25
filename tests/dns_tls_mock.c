/* dns_tls_mock: a small DNS over TLS server (RFC 7858) for tests/run_dnsqps_tls_test.sh.  Not installed, not a unit test: it stands for the servers a client may
 * meet, says on which port it listens, and at SIGTERM writes what it saw of the client on one line (key=value), so that a test asks the server's side about the
 * handshakes, the ALPN, the SNI and the padding, not only the client's own report.  A thread per connection; OpenSSL and POSIX only.
 *
 *   dns_tls_mock --certs DIR           makes DIR/ca.pem, DIR/other-ca.pem, DIR/server.pem and DIR/server.key (dns.example.test and 127.0.0.1, signed by ca.pem),
 *                                      DIR/expired.pem and DIR/expired.key (the same, over since yesterday),
 *                                      DIR/cn-only.pem and DIR/cn-only.key (the name in the Subject only, no subjectAltName)
 *   dns_tls_mock --serve DIR [options] serves on 127.0.0.1, a port of its own ("port N" on stdout)
 *     --port N           this port: for dig as the client, which can get the port of a server for itself when it is an ephemeral one (kari_port_outside() in tests/lib_proc.sh)
 *     --cert NAME        DIR/NAME.pem and DIR/NAME.key instead of server
 *     --tls12, --tls13   only that version
 *     --no-alpn          no protocol is selected            --no-tickets       no session can be resumed
 *     --stall N          the first N connections are accepted and never answered in the handshake
 *     --hold MS          the queries of a connection are answered when none has come for MS milliseconds, the last one first, in one write
 *     --dribble          an answer goes out in TLS records of 7 octets, all of them in one write to the socket
 *     --big N            an answer carries about N octets of TXT records
 *     --close-after N    a connection is closed after N answers     --abrupt   and without close_notify
 *     --cut-after N      after N answers the next one is cut in the middle, and the connection closed
 *     --garbage-after N  after N answers something that is no TLS record is written
 *     --key-update N     after every N answers the keys are changed (RFC 8446 4.6.3), and the client is asked to change its own
 *     --dup              every answer is sent twice
 *     --trace NAME       authoritative servers without recursion for dag +trace: a query for NS is answered with the name server NAME, one for A with 192.0.2.10, for SOA with an SOA
 *     --look-end         counts the connections whose client did not take the close_notify that answers its own (bad_ends): it reset the connection, or nothing acknowledged the
 *                        close within 0.2 s (FreeBSD sends a limited number of resets a second, then none)
 *     --never-close      a connection that the client has ended is neither answered with a close_notify nor closed
 *     --doh              the queries come as HTTP/1.1 POST requests (RFC 8484), and so do the answers
 *     --spout            the first connection with a query gets no answer to it but, without an end, messages that answer nothing */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#ifdef __FreeBSD__
#include <netinet/tcp_fsm.h>
#define TCP_LAST_ACK TCPS_LAST_ACK
#endif
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define NAME "dns.example.test"

static int die(const char *what) {
    fprintf(stderr, "dns_tls_mock: %s: %s\n", what, ERR_peek_error() ? ERR_reason_error_string(ERR_peek_error()) : strerror(errno));
    exit(1);
}

/* ---------------------------------------------------------------- the certificates */
static EVP_PKEY *new_key(void) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *x = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!x || EVP_PKEY_keygen_init(x) != 1 || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(x, NID_X9_62_prime256v1) != 1 || EVP_PKEY_keygen(x, &k) != 1) die("a key");
    EVP_PKEY_CTX_free(x);
    return k;
}

static void add_ext(X509 *c, X509 *issuer, int nid, const char *v) {
    X509V3_CTX x;
    X509V3_set_ctx(&x, issuer, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &x, nid, v);
    if (!e || X509_add_ext(c, e, -1) != 1) die("an extension");
    X509_EXTENSION_free(e);
}

static X509 *new_cert(const char *cn, EVP_PKEY *key, X509 *issuer, EVP_PKEY *ikey, long serial, long days, const char *san) {
    X509 *c = X509_new();
    if (!c) die("a certificate");
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), serial);
    X509_gmtime_adj(X509_getm_notBefore(c), -86400L * 3);
    X509_gmtime_adj(X509_getm_notAfter(c), 86400L * days);
    X509_NAME *n = X509_NAME_new();
    if (!n || X509_NAME_add_entry_by_txt(n, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0) != 1) die("a name");
    X509_set_subject_name(c, n);
    X509_set_issuer_name(c, issuer ? X509_get_subject_name(issuer) : n);
    X509_NAME_free(n);
    X509_set_pubkey(c, key);
    if (!issuer) {
        add_ext(c, c, NID_basic_constraints, "critical,CA:TRUE");
        add_ext(c, c, NID_key_usage, "critical,keyCertSign,cRLSign");
    } else if (san) {
        add_ext(c, issuer, NID_subject_alt_name, san);
    }
    if (!X509_sign(c, ikey, EVP_sha256())) die("a signature");
    return c;
}

static void put_pem(const char *dir, const char *name, X509 *c, EVP_PKEY *k) {
    char p[1024];
    snprintf(p, sizeof p, "%s/%s", dir, name);
    FILE *f = fopen(p, "w");
    if (!f || (c ? PEM_write_X509(f, c) : PEM_write_PrivateKey(f, k, NULL, NULL, 0, NULL, NULL)) != 1 || fclose(f) != 0) die(p);
}

static int make_certs(const char *dir) {
    static const char san[] = "DNS:" NAME ",IP:127.0.0.1";
    EVP_PKEY *ck = new_key(), *ok = new_key(), *sk = new_key();
    X509 *ca = new_cert("dnsqps test CA", ck, NULL, ck, 1, 30, NULL), *other = new_cert("another test CA", ok, NULL, ok, 2, 30, NULL);
    X509 *leaf = new_cert(NAME, sk, ca, ck, 3, 30, san), *old = new_cert(NAME, sk, ca, ck, 4, -1, san), *cn = new_cert(NAME, sk, ca, ck, 5, 30, NULL);
    put_pem(dir, "ca.pem", ca, NULL);
    put_pem(dir, "other-ca.pem", other, NULL);
    put_pem(dir, "server.pem", leaf, NULL);
    put_pem(dir, "server.key", NULL, sk);
    put_pem(dir, "expired.pem", old, NULL);
    put_pem(dir, "expired.key", NULL, sk);
    put_pem(dir, "cn-only.pem", cn, NULL);
    put_pem(dir, "cn-only.key", NULL, sk);
    X509_free(ca); X509_free(other); X509_free(leaf); X509_free(old); X509_free(cn);
    EVP_PKEY_free(ck); EVP_PKEY_free(ok); EVP_PKEY_free(sk);
    return 0;
}

/* ---------------------------------------------------------------- what was seen, and how to behave */
static atomic_ulong n_conns, n_active, n_full, n_resumed, n_failed, n_v12, n_v13, n_alpn_dot, n_alpn_none, n_sni_ok, n_sni_none, n_sni_other, n_queries, n_unpadded, n_badpad, n_noopt, n_multiopt,
    n_maxdepth, n_maxconn, n_notify, n_bad_ends;
static struct { bool tls12, tls13, no_alpn, no_tickets, dribble, abrupt, dup, spout, look_end, never_close, doh; unsigned long stall, hold, big, close_after, cut_after, garbage_after, key_update, port; const char *cert, *trace; } o = { .cert = "server" };
static SSL_CTX *g_ctx;
static atomic_flag g_spouting = ATOMIC_FLAG_INIT;
static volatile sig_atomic_t g_stop;

static void nap_ms(long ms) { nanosleep(&(struct timespec){ 0, ms * 1000000 }, NULL); }

static void on_term(int sig) { (void)sig; g_stop = 1; }

static void raise_to(atomic_ulong *m, unsigned long v) {
    unsigned long c = atomic_load(m);
    while (v > c && !atomic_compare_exchange_weak(m, &c, v)) { }
}

static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen, const unsigned char *in, unsigned inlen, void *arg) {
    (void)s;
    (void)arg;
    const char *want = o.doh ? "http/1.1" : "dot";
    const size_t wl = strlen(want);
    for (unsigned i = 0; i < inlen; i += 1u + in[i])
        if (in[i] == wl && i + 1 + wl <= inlen && !memcmp(in + i + 1, want, wl)) {
            *out = in + i + 1;
            *outlen = (unsigned char)wl;
            return SSL_TLSEXT_ERR_OK;
        }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* the SNI as it is in the ClientHello (SSL_get_servername() gives that of the session when a TLS 1.2 session is resumed) */
static int hello_cb(SSL *s, int *al, void *arg) {
    const unsigned char *e;
    size_t n;
    (void)al;
    (void)arg;
    if (SSL_client_hello_get0_ext(s, TLSEXT_TYPE_server_name, &e, &n) != 1) n_sni_none++;
    else if (n == 5 + sizeof NAME - 1 && !memcmp(e + 5, NAME, sizeof NAME - 1)) n_sni_ok++;   /* (the length of the list, the type 0, the length of the name) */
    else n_sni_other++;
    return SSL_CLIENT_HELLO_SUCCESS;
}

/* RFC 7830 and RFC 8467 as the server sees them: one OPT record, the padding option in it once, the last one, all zero, and the message a multiple of 128 octets */
static size_t look_at_query(const uint8_t *m, size_t n) {   /* the end of the question; 0 = not a query */
    if (n < 12 || (m[2] & 0x80) || m[4] || m[5] != 1) return 0;
    size_t p = 12;
    while (p < n && m[p]) p += 1u + m[p];
    p += 5;
    if (p > n) return 0;
    size_t qend = p;
    unsigned ar = (unsigned)(m[10] << 8 | m[11]), nopt = 0, npad = 0;
    bool bad = false;
    for (unsigned k = 0; k < ar; k++) {
        if (p + 11 > n || m[p]) { bad = true; break; }   /* (dnsqps sends no other record than OPT) */
        size_t rd = (size_t)(m[p + 9] << 8 | m[p + 10]), at = p + 11, end = at + rd;
        if (end > n) { bad = true; break; }
        if ((m[p + 1] << 8 | m[p + 2]) == 41) nopt++;
        while (at + 4 <= end) {
            unsigned code = (unsigned)(m[at] << 8 | m[at + 1]);
            size_t l = (size_t)(m[at + 2] << 8 | m[at + 3]);
            at += 4;
            if (at + l > end) { bad = true; break; }
            if (code == 12) {
                npad++;
                for (size_t i = 0; i < l; i++) if (m[at + i]) bad = true;
                if (at + l != end) bad = true;
            }
            at += l;
        }
        if (at != end) bad = true;
        p = end;
    }
    if (p != n || npad > 1) bad = true;
    if (bad) n_badpad++;
    if (nopt == 0) n_noopt++;
    if (nopt > 1) n_multiopt++;
    if (npad == 0 || n % 128) n_unpadded++;
    return qend;
}

/* the answer to a query, with its length in front; the octets */
static size_t make_answer(const uint8_t *q, size_t qend, uint8_t *a) {
    memcpy(a + 2, q, qend);
    a[4] |= 0x80;
    a[5] = 0;
    memset(a + 8, 0, 6);
    size_t n = 2 + qend;
    const unsigned type = (unsigned)(q[qend - 4] << 8 | q[qend - 3]);
    if (o.trace && (type == 1 || type == 2 || type == 6)) {
        uint8_t rd[300] = { 192, 0, 2, 10 };
        size_t rl = 4;
        if (type != 1) {
            rl = 0;
            for (const char *p = o.trace; *p; ) {   /* (one or more labels, no dot at the end) */
                size_t l = strcspn(p, ".");
                rd[rl++] = (uint8_t)l;
                memcpy(rd + rl, p, l);
                rl += l;
                p += l + (p[l] == '.');
            }
            rd[rl++] = 0;
        }
        if (type == 6) { memset(rd + rl, 0, 21); rd[rl + 4] = 7; rl += 21; }   /* (RNAME ".", serial 7) */
        const uint8_t rr[12] = { 0xC0, 12, 0, (uint8_t)type, 0, 1, 0, 0, 0, 60, (uint8_t)(rl >> 8), (uint8_t)rl };
        memcpy(a + n, rr, sizeof rr);
        memcpy(a + n + sizeof rr, rd, rl);
        n += sizeof rr + rl;
        a[4] |= 0x04;
        a[9] = 1;
        a[0] = (uint8_t)((n - 2) >> 8);
        a[1] = (uint8_t)(n - 2);
        return n;
    }
    unsigned k = (unsigned)((o.big + 267) / 268);
    for (unsigned i = 0; i < k; i++) {
        static const uint8_t rr[13] = { 0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 1, 0, 255 };
        memcpy(a + n, rr, sizeof rr);
        memset(a + n + sizeof rr, 'x', 255);
        n += sizeof rr + 255;
    }
    a[8] = (uint8_t)(k >> 8);
    a[9] = (uint8_t)k;
    a[0] = (uint8_t)((n - 2) >> 8);
    a[1] = (uint8_t)(n - 2);
    return n;
}

static bool put(SSL *s, const uint8_t *p, size_t n) {
    while (n) {
        size_t c = o.dribble && n > 7 ? 7 : n;
        int r = SSL_write(s, p, (int)c);
        if (r <= 0) return false;
        p += r;
        n -= (size_t)r;
    }
    return BIO_flush(SSL_get_wbio(s)) == 1;
}

/* --spout: headers with an ID that no query of a short run has, until the client is gone */
static void spout(SSL *s) {
    static const uint8_t msg[14] = { 0, 12, 0xFF, 0xFF, 0x80 };
    uint8_t rec[14 * 300];   /* (some of these records and a part of the next fit the read buffer of the client: its TLS layer is never empty) */
    for (size_t i = 0; i < sizeof rec; i++) rec[i] = msg[i % sizeof msg];
    while (!g_stop && SSL_write(s, rec, sizeof rec) > 0) { }
}

typedef struct { uint8_t *buf; size_t len; } ans_t;

/* --doh: the POST request at p (n octets, a NUL behind them), its answer; the octets it had, 0 = there is not all of it yet */
static size_t take_post(const uint8_t *p, size_t n, ans_t *a) {
    const char *t = (const char *)p, *e = strstr(t, "\r\n\r\n"), *l = strstr(t, "Content-Length: ");
    size_t body = l && e && l < e ? strtoul(l + 16, NULL, 10) : 0, head = e ? (size_t)(e + 4 - t) : 0;
    if (!e || n < head + body) return 0;
    size_t qend = look_at_query(p + head, body), cap = 200 + qend + o.big + 512;
    uint8_t *m = malloc(cap);
    a->buf = malloc(cap);
    if (!m || !a->buf) die("memory");
    size_t ml = qend ? make_answer(p + head, qend, m) - 2 : 0;   /* (without the length of DNS over TCP) */
    int h = snprintf((char *)a->buf, 200, "HTTP/1.1 %s\r\nContent-Type: application/dns-message\r\nContent-Length: %zu\r\n\r\n", qend ? "200 OK" : "400 Bad Request", ml);
    memcpy(a->buf + h, m + 2, ml);
    a->len = (size_t)h + ml;
    free(m);
    return head + body;
}
#define MAXHELD 4096

static void serve(int fd, SSL *s) {
    static const size_t cap = 1 << 20;
    uint8_t *in = malloc(cap);
    ans_t *held = calloc(MAXHELD, sizeof *held);
    size_t have = 0;
    unsigned nheld = 0;
    unsigned long answered = 0, asked = 0;
    bool over = false;
    if (!in || !held) die("memory");
    if (o.dribble) {   /* (the records are gathered, or the client would read each as it comes and have none waiting) */
        BIO *b = BIO_new(BIO_f_buffer()), *w = SSL_get_wbio(s);
        if (!b || BIO_set_write_buffer_size(b, 1 << 20) != 1) die("memory");
        BIO_up_ref(w);
        SSL_set0_wbio(s, BIO_push(b, w));
    }
    while (!over) {
        if (nheld) {   /* --hold: is there another query within the time? */
            struct pollfd pf = { fd, POLLIN, 0 };
            if (!SSL_has_pending(s) && poll(&pf, 1, (int)o.hold) == 0) goto answer;
        }
        int r = SSL_read(s, in + have, (int)(cap - 1 - have));
        if (r <= 0) {
            if (SSL_get_error(s, r) == SSL_ERROR_ZERO_RETURN) n_notify++;
            break;
        }
        have += (size_t)r;
        size_t at = 0;
        in[have] = 0;
        while (o.doh && nheld < MAXHELD) {
            size_t l = take_post(in + at, have - at, &held[nheld]);
            if (!l) break;
            at += l;
            nheld++;
            asked++;
            n_queries++;
        }
        while (!o.doh && have - at >= 2 && nheld < MAXHELD) {
            size_t ml = (size_t)(in[at] << 8 | in[at + 1]);
            if (have - at < 2 + ml) break;
            size_t qend = look_at_query(in + at + 2, ml);
            if (qend) {
                n_queries++;
                asked++;
                held[nheld].buf = malloc(2 + qend + o.big + 512);
                if (!held[nheld].buf) die("memory");
                held[nheld].len = make_answer(in + at + 2, qend, held[nheld].buf);
                nheld++;
            }
            at += 2 + ml;
        }
        memmove(in, in + at, have - at);
        have -= at;
        raise_to(&n_maxdepth, nheld);
        if (o.spout && nheld && !atomic_flag_test_and_set(&g_spouting)) { spout(s); break; }
        if (o.hold && nheld < MAXHELD) continue;
    answer:;
        size_t total = 0;
        for (unsigned i = 0; i < nheld; i++) total += held[i].len * (o.dup ? 2 : 1);
        uint8_t *out = malloc(total ? total : 1);
        size_t n = 0;
        if (!out) die("memory");
        for (unsigned i = nheld; i-- > 0 && !over; ) {   /* (RFC 7766 6.2.1.1: in any order) */
            size_t l = held[i].len;
            if (o.cut_after && answered == o.cut_after) { l /= 2; over = true; }
            memcpy(out + n, held[i].buf, l);
            n += l;
            if (o.dup && !over) { memcpy(out + n, held[i].buf, l); n += l; }
            answered++;
            if (o.close_after && answered >= o.close_after) over = true;
            if (o.key_update && answered % o.key_update == 0 && SSL_version(s) == TLS1_3_VERSION) SSL_key_update(s, SSL_KEY_UPDATE_REQUESTED);
            if (o.garbage_after && answered == o.garbage_after) {
                put(s, out, n);
                n = 0;
                if (write(fd, "this is no TLS record, nor will it be", 37) < 0) { }
                over = true;
            }
        }
        if (!put(s, out, n)) over = true;
        free(out);
        for (unsigned i = 0; i < nheld; i++) free(held[i].buf);
        nheld = 0;
    }
    raise_to(&n_maxconn, asked);
    for (unsigned i = 0; i < nheld; i++) free(held[i].buf);
    free(held);
    free(in);
    while (o.never_close && !g_stop) nap_ms(20);
    if (!o.abrupt && !o.garbage_after) SSL_shutdown(s);
    if (over) {   /* (what the client had sent is read, or the close would be a reset that takes the answers with it) */
        shutdown(fd, SHUT_WR);
        char b[4096];
        struct pollfd pf = { fd, POLLIN, 0 };
        while (poll(&pf, 1, 1000) > 0 && read(fd, b, sizeof b) > 0) { }
    }
}

typedef struct { int fd; unsigned long no; } arg_t;

/* --look-end: the close_notify has been written, and the client had closed before it */
static bool ended_badly(int fd) {
    int e = 0;
    socklen_t el = sizeof e;
    nap_ms(20);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el) == 0 && (e == ECONNRESET || e == EPIPE)) return true;   /* (EPIPE: Linux, a reset after the FIN) */
    shutdown(fd, SHUT_WR);
#if defined(__linux__) || defined(__FreeBSD__)
    for (int i = 0; i < 8; i++) {   /* (0.18 s in all: before the kernel sends it again, 0.2 s at the earliest) */
        struct tcp_info ti;
        socklen_t tl = sizeof ti;
        nap_ms(20);
        if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &tl) != 0 || ti.tcpi_state != TCP_LAST_ACK) return false;
    }
    return true;
#else
    return false;
#endif
}

static void *conn_main(void *p) {
    arg_t a = *(arg_t *)p;
    free(p);
    if (a.no <= o.stall) {   /* silent until the client gives up */
        char b[4096];
        while (read(a.fd, b, sizeof b) > 0) { }
    } else {
        SSL *s = SSL_new(g_ctx);
        SSL_set_fd(s, a.fd);
        if (SSL_accept(s) == 1) {
            const unsigned char *ap = NULL;
            unsigned al = 0;
            if (SSL_session_reused(s)) n_resumed++; else n_full++;
            if (SSL_version(s) == TLS1_3_VERSION) n_v13++; else n_v12++;
            SSL_get0_alpn_selected(s, &ap, &al);
            if (al == 3 && !memcmp(ap, "dot", 3)) n_alpn_dot++; else n_alpn_none++;
            serve(a.fd, s);
        } else {
            n_failed++;
        }
        SSL_free(s);
    }
    ERR_clear_error();
    if (o.look_end && ended_badly(a.fd)) n_bad_ends++;
    close(a.fd);
    n_active--;
    return NULL;
}

static int serve_main(const char *dir) {
    char cert[1024], key[1024];
    snprintf(cert, sizeof cert, "%s/%s.pem", dir, o.cert);
    snprintf(key, sizeof key, "%s/%s.key", dir, o.cert);
    g_ctx = SSL_CTX_new(TLS_server_method());
    if (!g_ctx || SSL_CTX_use_certificate_file(g_ctx, cert, SSL_FILETYPE_PEM) != 1 || SSL_CTX_use_PrivateKey_file(g_ctx, key, SSL_FILETYPE_PEM) != 1) die(cert);
    SSL_CTX_set_client_hello_cb(g_ctx, hello_cb, NULL);
    if (o.tls12) SSL_CTX_set_max_proto_version(g_ctx, TLS1_2_VERSION);
    if (o.tls13) SSL_CTX_set_min_proto_version(g_ctx, TLS1_3_VERSION);
    if (!o.no_alpn) SSL_CTX_set_alpn_select_cb(g_ctx, alpn_cb, NULL);
    if (o.no_tickets) { SSL_CTX_set_options(g_ctx, SSL_OP_NO_TICKET); SSL_CTX_set_num_tickets(g_ctx, 0); SSL_CTX_set_session_cache_mode(g_ctx, SSL_SESS_CACHE_OFF); }
    int ls = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons((uint16_t)o.port);
    if (o.port) setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &(int){ 1 }, sizeof(int));   /* (the connections of the run before) */
    if (ls < 0 || bind(ls, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(ls, 1024) < 0 || getsockname(ls, (struct sockaddr *)&sa, &sl) < 0) die("the listener");
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_term);
    signal(SIGINT, on_term);
    printf("port %d\n", ntohs(sa.sin_port));
    fflush(stdout);
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    while (!g_stop) {
        struct pollfd pf = { ls, POLLIN, 0 };
        if (poll(&pf, 1, 100) <= 0) continue;
        int fd = accept(ls, NULL, NULL), one = 1;
        if (fd < 0) continue;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        arg_t *a = malloc(sizeof *a);
        pthread_t th;
        if (!a) die("memory");
        a->fd = fd;
        a->no = ++n_conns;
        n_active++;
        if (pthread_create(&th, &at, conn_main, a) != 0) { n_active--; close(fd); free(a); }
    }
    close(ls);
    for (int i = 0; i < 300 && atomic_load(&n_active); i++) nanosleep(&(struct timespec){ 0, 10000000 }, NULL);   /* (the client is gone: its last closes are counted) */
    printf("conns=%lu full=%lu resumed=%lu failed=%lu tls12=%lu tls13=%lu alpn_dot=%lu alpn_none=%lu sni_ok=%lu sni_none=%lu sni_other=%lu queries=%lu unpadded=%lu bad_padding=%lu no_opt=%lu multi_opt=%lu "
           "max_depth=%lu max_per_conn=%lu close_notify=%lu bad_ends=%lu\n",
           atomic_load(&n_conns), atomic_load(&n_full), atomic_load(&n_resumed), atomic_load(&n_failed), atomic_load(&n_v12), atomic_load(&n_v13), atomic_load(&n_alpn_dot), atomic_load(&n_alpn_none),
           atomic_load(&n_sni_ok), atomic_load(&n_sni_none), atomic_load(&n_sni_other), atomic_load(&n_queries), atomic_load(&n_unpadded), atomic_load(&n_badpad), atomic_load(&n_noopt),
           atomic_load(&n_multiopt), atomic_load(&n_maxdepth), atomic_load(&n_maxconn), atomic_load(&n_notify), atomic_load(&n_bad_ends));
    fflush(stdout);
    _exit(0);   /* (a connection may still have its thread) */
}

int main(int argc, char **argv) {
    static const struct { const char *name; bool *flag; unsigned long *num; } opts[] = {
        { "--tls12", &o.tls12, NULL }, { "--tls13", &o.tls13, NULL }, { "--no-alpn", &o.no_alpn, NULL }, { "--no-tickets", &o.no_tickets, NULL }, { "--dribble", &o.dribble, NULL }, { "--abrupt", &o.abrupt, NULL },
        { "--dup", &o.dup, NULL }, { "--spout", &o.spout, NULL }, { "--look-end", &o.look_end, NULL }, { "--never-close", &o.never_close, NULL }, { "--doh", &o.doh, NULL },
        { "--stall", NULL, &o.stall }, { "--hold", NULL, &o.hold }, { "--big", NULL, &o.big }, { "--close-after", NULL, &o.close_after }, { "--cut-after", NULL, &o.cut_after },
        { "--garbage-after", NULL, &o.garbage_after }, { "--key-update", NULL, &o.key_update }, { "--port", NULL, &o.port } };
    if (argc == 3 && !strcmp(argv[1], "--certs")) return make_certs(argv[2]);
    if (argc < 3 || strcmp(argv[1], "--serve")) { fprintf(stderr, "usage: dns_tls_mock --certs DIR | --serve DIR [options]\n"); return 2; }
    for (int i = 3; i < argc; i++) {
        size_t k = 0, n = sizeof opts / sizeof opts[0];
        if (!strcmp(argv[i], "--cert") && i + 1 < argc) { o.cert = argv[++i]; continue; }
        if (!strcmp(argv[i], "--trace") && i + 1 < argc && strlen(argv[i + 1]) < 250) { o.trace = argv[++i]; continue; }
        while (k < n && strcmp(argv[i], opts[k].name)) k++;
        if (k == n || (opts[k].num && i + 1 >= argc)) { fprintf(stderr, "dns_tls_mock: bad option %s\n", argv[i]); return 2; }
        if (opts[k].flag) *opts[k].flag = true;
        else *opts[k].num = strtoul(argv[++i], NULL, 10);
    }
    if (o.big > 60000) { fprintf(stderr, "dns_tls_mock: --big: at most 60000\n"); return 2; }
    return serve_main(argv[2]);
}
