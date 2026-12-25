#include "dag_internal.h"
#include "dag_send.h"

/* T1-L1: send() on a stream socket may take only part of the buffer (POSIX send(2): a signal, a send timeout); the rest is
 * sent until all of it is out.  false = the connection failed before that (a length prefix without all of its message would
 * leave the stream out of step, RFC 7766 §8). */
bool tcp_send_all(int sock, const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = send(sock, p, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        len -= (size_t)n;
    }
    return true;
}

/* RFC 7766 §8: the two-octet length and the message (or the header and the body of an HTTP request) are handed to TCP together: written apart, the
 * second part waited (Nagle) for the acknowledgement of the first, which the peer delays by about 40 ms.  One buffer rather than writev(), for Windows;
 * what does not fit in it follows.  With ssl one SSL_write() (one TLS record up to 16 KiB).  Used by the threads of dag_replay.c too: no state. */
bool dag_send_joined(int sock, SSL *ssl, const void *head, size_t head_len, const void *body, size_t body_len) {
    uint8_t buf[16384 + 65535];
    if (head_len > sizeof(buf)) return false;
    size_t n = body_len < sizeof(buf) - head_len ? body_len : sizeof(buf) - head_len;
    memcpy(buf, head, head_len);
    if (n > 0) memcpy(buf + head_len, body, n);
    const uint8_t *rest = n < body_len ? (const uint8_t *)body + n : NULL;
    if (!ssl) return tcp_send_all(sock, buf, head_len + n) && tcp_send_all(sock, rest, body_len - n);
    /* (without SSL_MODE_ENABLE_PARTIAL_WRITE SSL_write() returns when all of it is written) */
    return SSL_write(ssl, buf, (int)(head_len + n)) > 0 && (body_len == n || SSL_write(ssl, rest, (int)(body_len - n)) > 0);
}

/* As dig 9.20 does on each of its TCP connections: a write that follows another one (the query after a PROXY header or after the TLS handshake) is not held back */
void dag_tcp_nodelay(int sock) {
    int one = 1;
    (void)setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
}

/* Can this host use the family at all? (isc_net_probeipv4(), isc_net_probeipv6()) */
static bool family_usable(int family) {
    const int s = (int)socket(family, SOCK_DGRAM, 0);
    if (s < 0) return false;
    close(s);
    return true;
}

int dag_host_addresses(const char *name, const char *port, int family, struct addrinfo **res) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    if (family == AF_UNSPEC && !family_usable(AF_INET6)) family = AF_INET;
    else if (family == AF_UNSPEC && !family_usable(AF_INET)) family = AF_INET6;
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
#ifdef AI_ADDRCONFIG
    if (family == AF_UNSPEC) hints.ai_flags = AI_ADDRCONFIG;
#endif
    *res = NULL;
    int rc = getaddrinfo(name, port, &hints, res);
    if (rc == EAI_BADFLAGS && hints.ai_flags) {   /* (a system that has the flag and does not know it) */
        hints.ai_flags = 0;
        rc = getaddrinfo(name, port, &hints, res);
    }
    return rc;
}
