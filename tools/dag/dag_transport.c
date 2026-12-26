#include "dag_transport.h"
#include "dag_internal.h"
#include "dag_http.h"
#include "dag_tls.h"

const char *dag_strcasestr(const char *haystack, const char *needle) {
    if (!haystack || !needle) return NULL;
    if (*needle == '\0') return haystack;
    size_t needle_len = strlen(needle);
    for (; *haystack; haystack++) {
        if (strncasecmp(haystack, needle, needle_len) == 0) return haystack;
    }
    return NULL;
}

bool parse_proxy_arg(const char *arg, query_opts_t *qo) {
    if (!arg || !*arg) {
        qo->proxy_use_local_cmd = true;
        return true;
    }
    char buf[256];
    strncpy(buf, arg, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *dash = strchr(buf, '-');
    if (!dash) {
        fprintf(stderr, "Invalid +proxy format '%s': expected src_addr[#src_port]-dst_addr[#dst_port]\n", arg);
        return false;
    }
    *dash = '\0';
    char *src_part = buf;
    char *dst_part = dash + 1;

    qo->proxy_src_port = 0;
    qo->proxy_dst_port = 53;

    char *src_hash = strchr(src_part, '#');
    if (src_hash) {
        *src_hash = '\0';
        qo->proxy_src_port = atoi(src_hash + 1);
    }
    char *dst_hash = strchr(dst_part, '#');
    if (dst_hash) {
        *dst_hash = '\0';
        qo->proxy_dst_port = atoi(dst_hash + 1);
    }

    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, src_part, &a4) == 1 && inet_pton(AF_INET, dst_part, &a4) == 1) {
        qo->proxy_family = AF_INET;
        snprintf(qo->proxy_src_addr, sizeof(qo->proxy_src_addr), "%.63s", src_part);
        snprintf(qo->proxy_dst_addr, sizeof(qo->proxy_dst_addr), "%.63s", dst_part);
        return true;
    }
    if (inet_pton(AF_INET6, src_part, &a6) == 1 && inet_pton(AF_INET6, dst_part, &a6) == 1) {
        qo->proxy_family = AF_INET6;
        snprintf(qo->proxy_src_addr, sizeof(qo->proxy_src_addr), "%.63s", src_part);
        snprintf(qo->proxy_dst_addr, sizeof(qo->proxy_dst_addr), "%.63s", dst_part);
        return true;
    }
    fprintf(stderr, "Invalid +proxy address format '%s': IP address parse failed\n", arg);
    return false;
}

size_t build_proxyv2_header(uint8_t *buf, size_t buf_cap, const query_opts_t *qo, bool is_tcp) {
    if (!qo->use_proxy || buf_cap < 52) return 0;
    static const uint8_t v2sig[12] = {
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A
    };
    memcpy(buf, v2sig, 12);
    size_t off = 12;

    if (qo->proxy_use_local_cmd) {
        buf[off++] = 0x20; // v2 + LOCAL command
        buf[off++] = 0x00; // AF_UNSPEC
        buf[off++] = 0x00; // len msb
        buf[off++] = 0x00; // len lsb
        return off;
    }

    buf[off++] = 0x21; // v2 + PROXY command
    if (qo->proxy_family == AF_INET6) {
        buf[off++] = is_tcp ? 0x21 : 0x22; // AF_INET6, STREAM or DGRAM
        uint16_t addr_len = 36;
        buf[off++] = addr_len >> 8;
        buf[off++] = addr_len & 0xFF;
        struct in6_addr s6, d6;
        inet_pton(AF_INET6, qo->proxy_src_addr[0] ? qo->proxy_src_addr : "::1", &s6);
        inet_pton(AF_INET6, qo->proxy_dst_addr[0] ? qo->proxy_dst_addr : "::1", &d6);
        memcpy(buf + off, &s6, 16); off += 16;
        memcpy(buf + off, &d6, 16); off += 16;
        uint16_t sp = (uint16_t)qo->proxy_src_port;
        uint16_t dp = (uint16_t)qo->proxy_dst_port;
        buf[off++] = sp >> 8; buf[off++] = sp & 0xFF;
        buf[off++] = dp >> 8; buf[off++] = dp & 0xFF;
    } else {
        buf[off++] = is_tcp ? 0x11 : 0x12; // AF_INET, STREAM or DGRAM
        uint16_t addr_len = 12;
        buf[off++] = addr_len >> 8;
        buf[off++] = addr_len & 0xFF;
        struct in_addr s4, d4;
        inet_pton(AF_INET, qo->proxy_src_addr[0] ? qo->proxy_src_addr : "127.0.0.1", &s4);
        inet_pton(AF_INET, qo->proxy_dst_addr[0] ? qo->proxy_dst_addr : "127.0.0.1", &d4);
        memcpy(buf + off, &s4, 4); off += 4;
        memcpy(buf + off, &d4, 4); off += 4;
        uint16_t sp = (uint16_t)qo->proxy_src_port;
        uint16_t dp = (uint16_t)qo->proxy_dst_port;
        buf[off++] = sp >> 8; buf[off++] = sp & 0xFF;
        buf[off++] = dp >> 8; buf[off++] = dp & 0xFF;
    }
    return off;
}

int dag_sockerr(void) {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

const char *dag_sockerr_text(int e, char *buf, size_t n) {
#ifdef _WIN32
    if (!FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, (DWORD)e, 0, buf, (DWORD)n, NULL)) snprintf(buf, n, "error %d", e);
    size_t l = strlen(buf);
    while (l > 0 && (buf[l - 1] == '\r' || buf[l - 1] == '\n' || buf[l - 1] == ' ' || buf[l - 1] == '.')) buf[--l] = '\0';
    return buf;
#else
    (void)buf; (void)n;
    return strerror(e);
#endif
}

void dag_sockerr_print(const char *what) {
    char eb[256];
    fprintf(stderr, "%s: %s\n", what, dag_sockerr_text(dag_sockerr(), eb, sizeof eb));
}

bool dag_sockerr_is_timeout(int e) {
#ifdef _WIN32
    return e == WSAETIMEDOUT || e == WSAEWOULDBLOCK;
#else
    return e == EAGAIN || e == EWOULDBLOCK;
#endif
}

bool dag_sockerr_is_refused(int e) {
#ifdef _WIN32
    return e == WSAECONNREFUSED || e == WSAECONNRESET;
#else
    return e == ECONNREFUSED;
#endif
}

void send_proxyv2_if_enabled(int sock, const query_opts_t *qo, bool is_tcp) {
    if (qo && qo->use_proxy) {
        uint8_t pbuf[64];
        size_t plen = build_proxyv2_header(pbuf, sizeof(pbuf), qo, is_tcp);
        if (plen > 0) {
            if (is_tcp) (void)tcp_send_all(sock, pbuf, plen);
            else send(sock, pbuf, plen, 0);
        }
    }
}


/* ========================================================================
 * 6. Networking
 * ==================================================================== */
int g_last_socket_family = AF_INET;
bool g_dag_no_connection;   /* the last connection (UDP, TCP or the TLS handshake) was not made */
dag_answer_check_fn g_dag_answer_check = NULL;
dag_discard_dump_fn g_dag_discard_dump = NULL;
struct timespec g_dag_query_time;
struct timespec g_dag_response_time;

/* The name after @ is looked up once, as in dig, and not for the banner, the connection and every attempt again (each 15 s at a resolver that does not answer): the names are kept,
 * also those that were not found.  *res belongs to this function. */
static int server_addresses(const char *name, int family, const struct addrinfo **res) {
    typedef struct looked_up { struct looked_up *next; int family, rc; struct addrinfo *res; char name[]; } looked_up_t;
    static looked_up_t *all;
    looked_up_t *l = all;
    while (l && (l->family != family || strcmp(l->name, name) != 0)) l = l->next;
    if (!l) {
        const size_t len = strlen(name) + 1;
        l = malloc(sizeof(*l) + len);
        *res = NULL;
        if (!l) return EAI_MEMORY;
        memcpy(l->name, name, len);
        l->family = family;
        l->rc = dag_host_addresses(name, NULL, family, &l->res);
        l->next = all;
        all = l;
    }
    *res = l->rc == 0 ? l->res : NULL;
    return l->rc;
}

/* Why the name after @ has no address, in the words of dig (isc_getaddresses()); NULL: it has one, or is an address */
const char *server_lookup_error(const char *server, int pref_family) {
    struct in6_addr a;
    const struct addrinfo *res;
    if (inet_pton(AF_INET, server, &a) == 1) return NULL;
    if (inet_pton(AF_INET6, server, &a) == 1) return pref_family == AF_INET && !IN6_IS_ADDR_V4MAPPED(&a) ? "address family not supported" : NULL;
    const int rc = server_addresses(server, pref_family, &res);
    if (rc == 0 && res) return NULL;
#ifdef EAI_NODATA
    if (rc == EAI_NODATA) return "not found";
#endif
    return rc == EAI_NONAME ? "not found" : "failure";
}

/* Which address of the name after @ is asked: the first one, and the next one when that does not answer (not when it answers with an error), as in dig */
static int g_server_addr_no;

void dag_server_first_address(void) { g_server_addr_no = 0; }

bool dag_server_next_address(const char *server, int pref_family) {
    if (g_server_addr_no + 1 >= get_server_addr_count(server, 0, pref_family)) return false;
    g_server_addr_no++;
    return true;
}

/*
 * server引数(IPv4リテラル / IPv6リテラル / FQDN)をsockaddr_storageへ解決する。
 * まずinet_pton()でIPリテラルとしての解釈を試み(DNS解決を伴わない高速パス)、
 * どちらにも一致しなければFQDNとみなしgetaddrinfo()でシステムリゾルバに問い合わせる。
 */
bool resolve_server_addr(const char *server, int port, int pref_family,
                                 struct sockaddr_storage *dest, socklen_t *dest_len,
                                 int *family_out, bool update_global_ip) {
    memset(dest, 0, sizeof(*dest));
    struct sockaddr_in *d4 = (struct sockaddr_in *)dest;
    struct sockaddr_in6 *d6 = (struct sockaddr_in6 *)dest;

    if (inet_pton(AF_INET, server, &d4->sin_addr) == 1) {
        d4->sin_family = AF_INET; d4->sin_port = htons((uint16_t)port);
        *dest_len = sizeof(*d4);
        if (family_out) *family_out = AF_INET;
        if (update_global_ip) snprintf(g_last_server_ip, sizeof(g_last_server_ip), "%s", server);
        return true;
    }
    if (inet_pton(AF_INET6, server, &d6->sin6_addr) == 1) {
        d6->sin6_family = AF_INET6; d6->sin6_port = htons((uint16_t)port);
        *dest_len = sizeof(*d6);
        if (family_out) *family_out = AF_INET6;
        if (update_global_ip) snprintf(g_last_server_ip, sizeof(g_last_server_ip), "%s", server);
        return true;
    }

    /* IPリテラルとして解釈できなかった場合はFQDNとみなし、システムリゾルバへ問い合わせる */
    const struct addrinfo *res = NULL;
    int rc = server_addresses(server, pref_family, &res);
    if (rc != 0 || !res) {
        if (update_global_ip) g_last_server_ip[0] = '\0';   /* (the messages and the row of this server show its name, not the address of the server before it) */
        fprintf(stderr, "Cannot resolve server '%s': %s\n", server,
                rc != 0 ? gai_strerror(rc) : "no addresses returned");
        return false;
    }
    if (res->ai_addrlen > sizeof(*dest)) {
        fprintf(stderr, "Resolved address for '%s' is unexpectedly large\n", server);
        return false;
    }
    if (update_global_ip) for (int i = 0; i < g_server_addr_no && res->ai_next; i++) res = res->ai_next;   /* (the order is that of the system) */
    memcpy(dest, res->ai_addr, res->ai_addrlen);
    if (res->ai_family == AF_INET) d4->sin_port = htons((uint16_t)port);
    else if (res->ai_family == AF_INET6) d6->sin6_port = htons((uint16_t)port);
    *dest_len = (socklen_t)res->ai_addrlen;
    if (family_out) *family_out = res->ai_family;
    if (update_global_ip) {
        if (res->ai_family == AF_INET) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)res->ai_addr)->sin_addr, g_last_server_ip, sizeof(g_last_server_ip));
        } else if (res->ai_family == AF_INET6) {
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)res->ai_addr)->sin6_addr, g_last_server_ip, sizeof(g_last_server_ip));
        }
    }
    return true;
}

int get_server_addr_count(const char *server, int port, int pref_family) {
    struct sockaddr_in d4;
    struct sockaddr_in6 d6;
    if (inet_pton(AF_INET, server, &d4.sin_addr) == 1) return 1;
    if (inet_pton(AF_INET6, server, &d6.sin6_addr) == 1) return 1;
    const struct addrinfo *res = NULL;
    (void)port;
    if (server_addresses(server, pref_family, &res) == 0 && res != NULL) {
        int cnt = 0;
        for (const struct addrinfo *p = res; p != NULL; p = p->ai_next) cnt++;
        return cnt > 0 ? cnt : 1;
    }
    return 1;
}

static int bind_local_source(int sock, int family, const char *server, int port,
                             const char *bind_addr, int bind_port, bool is_tcp) {
    if (!bind_addr || bind_addr[0] == '\0') return 0;
    struct sockaddr_storage baddr; socklen_t blen; int bfam = family;
    if (!resolve_server_addr(bind_addr, bind_port, AF_UNSPEC, &baddr, &blen, &bfam, false)) {
        fprintf(stderr, "Error: -b address '%s' could not be resolved\n", bind_addr);
        return -1;
    }
    if (bfam != family) {
        fprintf(stderr, "Error: -b address '%s' is %s, but destination server '%s' resolved to %s; "
                        "the source address family must match the destination\n",
                bind_addr, bfam == AF_INET6 ? "IPv6" : "IPv4",
                server, family == AF_INET6 ? "IPv6" : "IPv4");
        return -1;
    }
    if (bind(sock, (struct sockaddr *)&baddr, blen) != 0) {
        if (is_tcp) {
            dag_sockerr_print("bind (tcp)");
        } else {
            char eb[256];
            fprintf(stderr, ";; UDP setup with %s#%d(%s) failed: %s.\n", server, port, server, dag_sockerr_text(dag_sockerr(), eb, sizeof eb));
        }
        return -1;
    }
    return 0;
}

int connect_udp(const char *server, int port, int pref_family, const char *bind_addr, int bind_port, struct sockaddr_storage *dest, socklen_t *dest_len) {
    int family = AF_INET;
    g_dag_no_connection = true;
    if (!resolve_server_addr(server, port, pref_family, dest, dest_len, &family, true)) return -1;
    g_last_socket_family = family;
    int sock = socket(family, SOCK_DGRAM, 0);
    if (sock < 0) { dag_sockerr_print("socket"); return -1; }
    if (bind_local_source(sock, family, server, port, bind_addr, bind_port, false) != 0) {
        close(sock);
        return -1;
    }
    /*
     * RFC 5452 §9.1: Connect UDP socket to the destination address/port.
     * This instructs the OS kernel to automatically filter and discard any
     * incoming UDP datagrams originating from unauthorized sources/ports.
     */
    if (connect(sock, (struct sockaddr *)dest, *dest_len) != 0) {
        char eb[256];
        fprintf(stderr, ";; connect to %s#%d failed: %s\n", g_last_server_ip[0] ? g_last_server_ip : server, port, dag_sockerr_text(dag_sockerr(), eb, sizeof eb));
        close(sock);
        return -1;
    }
    g_dag_no_connection = false;
    return sock;
}

/* The time limit over TCP, TLS and HTTPS, as dig 9.20: +time, 10 s without one (UDP: 5 s).  It holds for the connection, and then for each message as a whole: a server that sends
 * one octet by octet does not start it again, and the later messages of a transfer have no more than the first (dig's code to give them four times as long is never reached) */
static int64_t g_stream_limit_ms = 5000;

static int stream_time_limit(const query_opts_t *qo, int timeout_sec) {
    const int sec = qo && qo->time_default ? 10 : timeout_sec > 0 ? timeout_sec : 5;
    g_stream_limit_ms = (int64_t)sec * 1000;
    return sec;
}

int connect_tcp(const char *server, int port, const query_opts_t *qo, int timeout_sec) {
    const char *bind_addr = (qo && qo->bind_addr[0]) ? qo->bind_addr : NULL;
    int bind_port = qo ? qo->bind_port : 0;
    int pref_family = qo ? qo->pref_family : AF_UNSPEC;
    struct sockaddr_storage dest; socklen_t dest_len; int family = AF_INET;
    g_dag_no_connection = true;
    if (!resolve_server_addr(server, port, pref_family, (struct sockaddr_storage *)&dest, &dest_len, &family, true)) return -1;
    g_last_socket_family = family;
    int sock = socket(family, SOCK_STREAM, 0);
    if (sock < 0) { dag_sockerr_print("socket"); return -1; }

    dag_tcp_nodelay(sock);
    if (qo && qo->tcp_mss > 0) {
        int mss = qo->tcp_mss;
#ifdef TCP_MAXSEG
        setsockopt(sock, IPPROTO_TCP, TCP_MAXSEG, (const char *)&mss, sizeof(mss));
#endif
    }
    if (qo && qo->tcp_window > 0) {
        int wsize = qo->tcp_window;
        setsockopt(sock, SOL_SOCKET, SO_RCVBUF, (const char *)&wsize, sizeof(wsize));
        setsockopt(sock, SOL_SOCKET, SO_SNDBUF, (const char *)&wsize, sizeof(wsize));
    }

    if (bind_local_source(sock, family, server, port, bind_addr, bind_port, true) != 0) {
        close(sock);
        return -1;
    }

#ifdef _WIN32
    u_long mode = 1;
    ioctlsocket(sock, FIONBIO, &mode);
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);
#endif

    int res = connect(sock, (struct sockaddr *)&dest, dest_len);
    if (res != 0) {
        char eb[256];
        int cerr = dag_sockerr();
        bool in_progress = false;
#ifdef _WIN32
        if (cerr == WSAEWOULDBLOCK || cerr == WSAEINPROGRESS) in_progress = true;
#else
        if (cerr == EINPROGRESS) in_progress = true;
#endif
        if (in_progress) {
            /* a connect that failed is reported by select() in the write set on POSIX and in the EXCEPT set on Windows (a refused connect used to wait the whole timeout there) */
            fd_set wfds, efds;
            FD_ZERO(&wfds); FD_SET(sock, &wfds);
            FD_ZERO(&efds); FD_SET(sock, &efds);
            struct timeval tv = { .tv_sec = (timeout_sec > 0) ? timeout_sec : 5, .tv_usec = 0 };
            int sel = select(sock + 1, NULL, &wfds, &efds, &tv);
            if (sel <= 0) {
                fprintf(stderr, ";; connection to %s#%d timed out after %ds\n", g_last_server_ip[0] ? g_last_server_ip : server, port, (timeout_sec > 0) ? timeout_sec : 5);
                close(sock); return -1;
            }
            int sock_err = 0; socklen_t err_len = sizeof(sock_err);
            if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&sock_err, &err_len) < 0) sock_err = dag_sockerr();
            if (sock_err != 0) {
                fprintf(stderr, ";; connect to %s#%d failed: %s\n", g_last_server_ip[0] ? g_last_server_ip : server, port, dag_sockerr_text(sock_err, eb, sizeof eb));
                close(sock); return -1;
            }
        } else {
            fprintf(stderr, ";; connect to %s#%d failed: %s\n", g_last_server_ip[0] ? g_last_server_ip : server, port, dag_sockerr_text(cerr, eb, sizeof eb));
            close(sock); return -1;
        }
    }

#ifdef _WIN32
    mode = 0;
    ioctlsocket(sock, FIONBIO, &mode);
#else
    if (flags >= 0) fcntl(sock, F_SETFL, flags);
#endif

    set_socket_timeouts(sock, timeout_sec);
    g_dag_no_connection = false;
    return sock;
}


ssize_t do_udp_exchange(const char *server, int port, const query_opts_t *qo,
                                const uint8_t *pkt, size_t pkt_len,
                                uint8_t *resp, size_t resp_cap, int timeout_sec) {
    struct sockaddr_storage dest; socklen_t dest_len;
    int pref_family = qo ? qo->pref_family : AF_UNSPEC;
    const char *bind_addr = (qo && qo->bind_addr[0]) ? qo->bind_addr : NULL;
    int bind_port = qo ? qo->bind_port : 0;
    int sock = connect_udp(server, port, pref_family, bind_addr, bind_port, &dest, &dest_len);
    if (sock < 0) return -1;

    uint8_t stack_buf[2048];
    uint8_t *wire_buf = stack_buf;
    size_t needed = pkt_len + 64;
    if (needed > sizeof(stack_buf)) {
        wire_buf = malloc(needed);
        if (!wire_buf) {
            close(sock);
            return -1;
        }
    }
    size_t wire_len = 0;
    if (qo && qo->use_proxy) {
        wire_len = build_proxyv2_header(wire_buf, needed, qo, false);
    }
    size_t send_len = pkt_len;
    long short_len = 3;
    if (has_break(BRK_TOO_SHORT, &short_len, NULL)) {
        if (short_len < 0) short_len = 3;
        if (send_len > (size_t)short_len) send_len = (size_t)short_len;
    }
    memcpy(wire_buf + wire_len, pkt, send_len);
    wire_len += send_len;

    ssize_t send_rc = send(sock, wire_buf, wire_len, 0);
    if (wire_buf != stack_buf) {
        free(wire_buf);
    }
    if (send_rc < 0) {
        char eb[256];
        fprintf(stderr, ";; UDP setup with %s#%d(%s) failed: %s\n", server, port, server, dag_sockerr_text(dag_sockerr(), eb, sizeof eb));
        close(sock); return -1;
    }

    int eff_timeout = (timeout_sec > 0) ? timeout_sec : 5;
    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += eff_timeout;

    uint16_t sent_id = (pkt_len >= 2) ? ((pkt[0] << 8) | pkt[1]) : 0;
    bool skip_id_check = has_break(BRK_QR_BIT, NULL, NULL) || has_break(BRK_TOO_SHORT, NULL, NULL);

    for (;;) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long remain_sec = deadline.tv_sec - now.tv_sec;
        long remain_usec = (deadline.tv_nsec - now.tv_nsec) / 1000;
        if (remain_usec < 0) {
            remain_sec -= 1;
            remain_usec += 1000000;
        }
        if (remain_sec < 0 || (remain_sec == 0 && remain_usec <= 0)) {
            close(sock);
            return DAG_EXCHANGE_TIMEOUT;
        }

#ifdef _WIN32
        DWORD dw_timeout = (DWORD)(remain_sec * 1000 + (remain_usec / 1000));
        if (dw_timeout == 0) dw_timeout = 1;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&dw_timeout, sizeof(dw_timeout));
#else
        struct timeval tv;
        tv.tv_sec = (time_t)remain_sec;
        tv.tv_usec = (long)remain_usec;
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
#endif

        ssize_t n = recv(sock, resp, resp_cap, 0);
        if (n < 0) {
            bool refused = dag_sockerr_is_refused(dag_sockerr());
            if (refused) {
                printf(";; communications error to %s#%d: connection refused\n", g_last_server_ip[0] ? g_last_server_ip : server, port);
            }
            close(sock);
            return refused ? -1 : DAG_EXCHANGE_TIMEOUT;
        }
        /* Like dig 9.20, answers that cannot belong to this query are reported and ignored, and dag keeps waiting
         * for the right one until the timeout (RFC 5452 §9.1: ID and question must match). */
        if (skip_id_check) {
            if (n < 2) continue;
        } else {
            if (n < 12) {
                printf(";; Warning: short (< header size) message received\n");
                if (g_dag_discard_dump) g_dag_discard_dump(resp, (size_t)n, "UDP", server, port);
                continue;
            }
            uint16_t resp_id = (resp[0] << 8) | resp[1];
            if (resp_id != sent_id) {
                printf(";; Warning: ID mismatch: expected ID %u, got %u\n", sent_id, resp_id);
                if (g_dag_discard_dump) g_dag_discard_dump(resp, (size_t)n, "UDP", server, port);
                continue;
            }
            /* opcode and question are checked by dag (dag_check_answer() in dag.c) */
            if (g_dag_answer_check && !g_dag_answer_check(pkt, pkt_len, resp, (size_t)n)) {
                if (g_dag_discard_dump) g_dag_discard_dump(resp, (size_t)n, "UDP", server, port);
                continue;
            }
        }

        // RFC 7873 §5.2: Client Cookie Echo Verification
        if (qo && qo->want_cookie && n >= 12 && !skip_id_check) {
            uint16_t r_qd = (resp[4] << 8) | resp[5];
            uint16_t r_an = (resp[6] << 8) | resp[7];
            uint16_t r_ns = (resp[8] << 8) | resp[9];
            uint16_t r_ar = (resp[10] << 8) | resp[11];
            edns_info_t chk_edns;
            if (parse_edns_opt(resp, (size_t)n, r_qd, r_an, r_ns, r_ar, &chk_edns) == 0 &&
                chk_edns.present && chk_edns.has_cookie) {
                if (memcmp(qo->client_cookie, chk_edns.client_cookie, 8) != 0) {
                    fprintf(stderr, ";; Warning: Client COOKIE mismatch\n");
                    if (g_dag_discard_dump) g_dag_discard_dump(resp, (size_t)n, "UDP", server, port);
                    continue; // Discard spoofed or stale response and wait for matching cookie (RFC 7873 §5.2)
                }
            }
        }

        close(sock);
        return n;
    }
}

tcp_conn_cache_t g_cached_conn = {
    .sock = -1,
    .ssl = NULL,
    .server = {0},
    .port = 0,
    .pref_family = AF_UNSPEC,
    .family = AF_INET,
    .bind_addr = {0},
    .bind_port = 0,
    .is_tls = false
};

void close_cached_tcp(void) {
    if (g_cached_conn.ssl) dag_tls_end(g_cached_conn.ssl, g_cached_conn.sock);
    else if (g_cached_conn.sock >= 0) close(g_cached_conn.sock);
    g_cached_conn.ssl = NULL;
    g_cached_conn.sock = -1;
    g_cached_conn.server[0] = '\0';
    g_cached_conn.port = 0;
    g_cached_conn.is_tls = false;
}

int do_tcp_send_request(const char *server, int port, const query_opts_t *qo, const uint8_t *pkt, size_t pkt_len, int timeout_sec) {
    timeout_sec = stream_time_limit(qo, timeout_sec);
    int sock = connect_tcp(server, port, qo, timeout_sec);
    if (sock < 0) return -1;

    send_proxyv2_if_enabled(sock, qo, true);

    long idle_secs = 20; bool idle_hold = has_break(BRK_TCP_IDLE_HOLD, &idle_secs, NULL);
    long overclaim = 0; bool overclaim_break = has_break(BRK_TCP_LENGTH_OVERCLAIM, &overclaim, NULL);
    bool zero_len_break = has_break(BRK_TCP_ZERO_LENGTH, NULL, NULL);
    long short_len = 3;
    bool too_short = has_break(BRK_TOO_SHORT, &short_len, NULL);

    size_t body_len = pkt_len;
    if (too_short) {
        if (short_len < 0) short_len = 3;
        if (body_len > (size_t)short_len) body_len = (size_t)short_len;
    }

    uint16_t prefix_value;
    if (zero_len_break) prefix_value = 0;
    else if (overclaim_break) prefix_value = (uint16_t)(body_len + overclaim);
    else prefix_value = (uint16_t)body_len;

    uint8_t len_prefix[2] = { prefix_value >> 8, prefix_value & 0xFF };
    set_socket_timeouts(sock, timeout_sec);   /* (before the sends: a peer that takes nothing does not hold dag for ever) */
    /* --break: tcp-idle-hold and tcp-zero-length send the length only */
    if (!dag_send_joined(sock, NULL, len_prefix, 2, pkt, idle_hold || zero_len_break ? 0 : body_len)) { dag_sockerr_print("send"); close(sock); return -1; }

    if (idle_hold) {
        printf(";; --break tcp-idle-hold: sent only the length prefix, holding connection open for up to %lds...\n", idle_secs);
        time_t start = time(NULL);
        while (time(NULL) - start < idle_secs) {
            fd_set rfds; FD_ZERO(&rfds); FD_SET(sock, &rfds);
            struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
            int r = select(sock + 1, &rfds, NULL, NULL, &tv);
            if (r > 0) {
                uint8_t tmp[1];
                ssize_t n = recv(sock, tmp, sizeof(tmp), MSG_PEEK);
                if (n == 0) {
                    printf(";; server closed the connection after ~%lds (idle timeout appears to work)\n",
                           (long)(time(NULL) - start));
                    close(sock);
                    return -1;
                }
            }
        }
        printf(";; connection still OPEN after %lds -- no idle timeout observed\n", idle_secs);
        close(sock);
        return -1;
    }

    return sock;
}

const char *g_dag_recv_error;

/* After a receive that brought nothing (r: 0 at the end of the stream, else -1): its reason as dig names it (isc_result_totext()) */
static const char *recv_error_text(ssize_t r) {
    const int e = dag_sockerr();
    if (r == 0) return "end of file";
    if (dag_sockerr_is_timeout(e)) return "timed out";
#ifdef _WIN32
    if (e == WSAECONNRESET || e == WSAECONNABORTED) return "connection reset";
#endif
    if (e == ECONNRESET) return "connection reset";
    static char buf[128];
    return dag_sockerr_text(e, buf, sizeof(buf));
}

/* The same for SSL_read(); a close without close_notify is an end of file too */
static void tls_recv_failed(SSL *ssl, int r) {
    const int e = dag_sockerr(), why = SSL_get_error(ssl, r);
    if (why == SSL_ERROR_ZERO_RETURN || why == SSL_ERROR_SSL || (why == SSL_ERROR_SYSCALL && e == 0)) g_dag_recv_error = "end of file";
    else if (why == SSL_ERROR_WANT_READ || why == SSL_ERROR_WANT_WRITE) g_dag_recv_error = "timed out";
    else g_dag_recv_error = recv_error_text(-1);
    ERR_clear_error();
}

/* The reason of the last receive is a timeout: a kept connection (+keepopen) is then not taken for one that the server has closed, and is not opened again (as dig) */
static bool recv_timed_out(void) { return g_dag_recv_error && strcmp(g_dag_recv_error, "timed out") == 0; }

/* SSL_read() within the time of the message; <= 0: g_dag_recv_error says why */
static int tls_read_before(SSL *ssl, void *buf, int n, int64_t end) {
    const int r = dag_tls_io(ssl, DAG_TLS_READ, buf, n, end);
    if (r <= 0) tls_recv_failed(ssl, r);
    return r;
}

static void sockerr_clear(void) {
    errno = 0;
#ifdef _WIN32
    WSASetLastError(0);
#endif
}

ssize_t do_tcp_recv_response(int sock, uint8_t *resp, size_t resp_cap) {
    g_dag_recv_error = NULL;
    sockerr_clear();
    const int64_t end = dag_now_ms() + g_stream_limit_ms;
    uint8_t rlen_buf[2];
    size_t got_len = 0;
    while (got_len < 2) {
        ssize_t n = dag_sock_ready_before(sock, false, end) ? recv(sock, rlen_buf + got_len, 2 - got_len, 0) : -1;
        if (n <= 0) { g_dag_recv_error = recv_error_text(n); return -1; }
        got_len += (size_t)n;
    }
    uint16_t rlen = (rlen_buf[0] << 8) | rlen_buf[1];
    if (rlen > resp_cap) {
        // バッファ超過時はTCPストリームの同期崩れを防ぐため直ちに切断する
        return -1;
    }

    size_t got = 0;
    while (got < rlen) {
        ssize_t r = dag_sock_ready_before(sock, false, end) ? recv(sock, resp + got, rlen - got, 0) : -1;
        if (r <= 0) {
            // 宣言された長さに満たないまま受信が終了した。
            // ストリームの同期が崩れている可能性が高いため、
            // 呼び出し元が必ず接続を破棄できるよう -1 を返す。
            g_dag_recv_error = recv_error_text(r);
            return -1;
        }
        got += r;
    }
    return (ssize_t)got;
}

/* One SSL_CTX for each set of TLS settings (the CA file or the default store, the client certificate and key), not one for the process: a context
 * shared by the lines of a "dag -f" batch kept the CA files and the certificate of the lines before (a line with +tls-ca=B was verified against A as well,
 * and a line with no certificate sent the one of the line before).  A few are kept, as dig keeps its one, so that +trace and a batch do not read the CA
 * file for every connection.  An SSL holds its own reference to its context, so a context dropped from the table lives on until its SSLs are freed. */
static char *key_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
#define TLS_CTX_CACHE 8
static struct { char *key; SSL_CTX *ctx; } g_tls_ctx[TLS_CTX_CACHE];
static unsigned g_tls_ctx_next;

static SSL_CTX *tls_ctx_for(const query_opts_t *qo) {
    char *key = key_printf("%d|%s|%s|%s", qo->tls_ca_set ? 1 : 0, qo->tls_ca_file ? qo->tls_ca_file : "",
             qo->tls_certfile ? qo->tls_certfile : "", qo->tls_keyfile ? qo->tls_keyfile : "");
    if (!key) return NULL;
    if (!qo->tls_certfile != !qo->tls_keyfile) {   /* (no query without the certificate that was asked for: dig 9.20, with its words) */
        fprintf(stderr, ";; both TLS client certificate and key file must be specified a the same time\n");
        free(key);
        return NULL;
    }
    for (int i = 0; i < TLS_CTX_CACHE; i++)
        if (g_tls_ctx[i].ctx && strcmp(g_tls_ctx[i].key, key) == 0) { free(key); return g_tls_ctx[i].ctx; }
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { free(key); return NULL; }
    if (!dag_tls_ctx_verify(ctx, qo->tls_ca_set && qo->tls_ca_file && qo->tls_ca_file[0] ? qo->tls_ca_file : NULL, qo->tls_ca_set)) { SSL_CTX_free(ctx); free(key); return NULL; }
    if (qo->tls_certfile && (SSL_CTX_use_certificate_chain_file(ctx, qo->tls_certfile) != 1 || SSL_CTX_use_PrivateKey_file(ctx, qo->tls_keyfile, SSL_FILETYPE_PEM) != 1)) {
        fprintf(stderr, ";; TLS context cannot be created: the client certificate '%s' or its key '%s' cannot be used: %s\n", qo->tls_certfile, qo->tls_keyfile, ERR_reason_error_string(ERR_peek_last_error()));
        ERR_clear_error();
        SSL_CTX_free(ctx);
        free(key);
        return NULL;
    }
    unsigned slot = g_tls_ctx_next++ % TLS_CTX_CACHE;
    if (g_tls_ctx[slot].ctx) SSL_CTX_free(g_tls_ctx[slot].ctx);
    free(g_tls_ctx[slot].key);
    g_tls_ctx[slot].key = key;
    g_tls_ctx[slot].ctx = ctx;
    return ctx;
}

static SSL *establish_tls(int tcp_sock, const query_opts_t *qo, const char *server, int port) {
    SSL_CTX *ctx = tls_ctx_for(qo);
    if (!ctx) return NULL;
    if (!qo->tls_ca_set) {
        static bool warned_no_verify = false;
        if (!warned_no_verify) {
            fprintf(stderr,
                ";; WARNING: TLS certificate verification is disabled (opportunistic TLS). "
                "Use +tls-ca[=file] to verify the server certificate.\n");
            warned_no_verify = true;
        }
    }
    SSL *ssl = SSL_new(ctx);
    if (!ssl) return NULL;
    g_dag_no_connection = true;   /* (until the handshake and the certificate are through) */
    SSL_set_fd(ssl, tcp_sock);

    // RFC 7858 §3.1: DoT クライアントは ALPN "dot" を送信する (DoH時は除く)
    if (qo && !qo->use_doh) {
        SSL_set_alpn_protos(ssl, (const unsigned char *)"\x03" "dot", 4);
    }
    if (!dag_tls_ssl_peer(ssl, qo->tls_hostname ? qo->tls_hostname : server, qo->tls_ca_set, qo->use_doh)) {
        fprintf(stderr, ";; TLS peer certificate verification for %s#%d is not possible: there is no name to verify\n", server, port);
        SSL_free(ssl);
        return NULL;
    }

    /* dig does not give a TLS handshake +time: it has the 30 s of its network manager, whatever +time says */
    const int connected = dag_tls_io(ssl, DAG_TLS_CONNECT, NULL, 0, dag_now_ms() + 30000);
    if (connected <= 0) {
        if (qo->tls_ca_set) {
            long vres = SSL_get_verify_result(ssl);
            if (vres != X509_V_OK) {
                fprintf(stderr, ";; TLS peer certificate verification for %s#%d failed: %s\n",
                        server, port, X509_verify_cert_error_string(vres));
                SSL_free(ssl);
                return NULL;
            }
        }
        // 証明書検証の有無によらず、ハンドシェイク自体の失敗理由を必ず表示する
        unsigned long ssl_err = ERR_get_error();
        if (ssl_err != 0) {
            fprintf(stderr, ";; TLS handshake with %s#%d failed: %s\n",
                    server, port, ERR_reason_error_string(ssl_err));
        } else {
            int sslerr = SSL_get_error(ssl, 0);
            fprintf(stderr, ";; TLS handshake with %s#%d failed (SSL error code %d)\n",
                    server, port, sslerr);
        }
        SSL_free(ssl);
        return NULL;
    }

    /* ハンドシェイク成功後も、検証結果を明示的に再確認する */
    if (qo->tls_ca_set &&
        SSL_get_verify_result(ssl) != X509_V_OK) {
        fprintf(stderr, ";; TLS peer certificate verification for %s#%d failed: %s\n",
                server, port, X509_verify_cert_error_string(SSL_get_verify_result(ssl)));
        SSL_shutdown(ssl);
        SSL_free(ssl);
        return NULL;
    }
    g_dag_no_connection = false;
    return ssl;
}

ssize_t do_tls_recv_response(SSL *ssl, uint8_t *resp, size_t resp_cap) {
    if (!ssl) return -1;
    g_dag_recv_error = NULL;
    sockerr_clear();
    const int64_t end = dag_now_ms() + g_stream_limit_ms;
    uint8_t rlen_buf[2];
    int got = 0;
    while (got < 2) {
        int r = tls_read_before(ssl, rlen_buf + got, 2 - got, end);
        if (r <= 0) { return -1; }
        got += r;
    }
    uint16_t rlen = (rlen_buf[0] << 8) | rlen_buf[1];
    if (rlen > resp_cap) {
        return -1;
    }
    size_t total_read = 0;
    while (total_read < rlen) {
        int r = tls_read_before(ssl, resp + total_read, (int)(rlen - total_read), end);
        if (r <= 0) { return -1; }
        total_read += r;
    }
    return (ssize_t)total_read;
}

/* What a cached connection was made with beyond the address: the kind of exchange (TCP, DoT, DoH) and the TLS settings.  A line of a "dag -f" batch
 * with +keepopen takes the connection of the line before only when all of it is the same: another +tls-ca, certificate or host name, or DoT where
 * the cache holds DoH, is another connection. */
/* A malloc'd text from a format (a key is made of file paths and names: no size is long enough, and a key cut short would equal another one); NULL when out of memory. */
static char *key_printf(const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    char *s = n < 0 ? NULL : malloc((size_t)n + 1);
    if (s) vsnprintf(s, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    return s;
}
static char *cache_key_fmt(const query_opts_t *qo, int kind) {
    return key_printf("%d|%d|%d|%s|%s|%s|%s|%d|%d|%d|%s|%d|%s|%d", kind, qo ? qo->tls_ca_set : 0, qo ? qo->doh_tls : 0,
                      qo && qo->tls_ca_file ? qo->tls_ca_file : "", qo && qo->tls_certfile ? qo->tls_certfile : "",
                      qo && qo->tls_keyfile ? qo->tls_keyfile : "", qo && qo->tls_hostname ? qo->tls_hostname : "",
                      qo ? qo->use_proxy : 0, qo ? qo->proxy_use_local_cmd : 0, qo ? qo->proxy_family : 0,
                      qo ? qo->proxy_src_addr : "", qo ? qo->proxy_src_port : 0, qo ? qo->proxy_dst_addr : "", qo ? qo->proxy_dst_port : 0);
}
static bool cache_key_matches(const query_opts_t *qo, int kind) {
    char *k = cache_key_fmt(qo, kind);
    bool same = k && g_cached_conn.key && strcmp(k, g_cached_conn.key) == 0;
    free(k);
    return same;
}
static void cache_key_set(const query_opts_t *qo, int kind) {
    free(g_cached_conn.key);
    g_cached_conn.key = cache_key_fmt(qo, kind);   /* (NULL when out of memory: the connection is not taken again) */
}

ssize_t do_tls_exchange(const char *server, int port, const query_opts_t *qo,
                               const uint8_t *pkt, size_t pkt_len,
                               uint8_t *resp, size_t resp_cap, int timeout_sec) {
    timeout_sec = stream_time_limit(qo, timeout_sec);
    g_dag_recv_error = NULL;
    sockerr_clear();
    SSL *ssl = NULL;
    int sock = -1;
    bool reused = false;

    if (qo && qo->keep_tcp_open) {
        if (g_cached_conn.sock >= 0 && g_cached_conn.is_tls && g_cached_conn.ssl &&
            strcmp(g_cached_conn.server, server) == 0 && g_cached_conn.port == port &&
            g_cached_conn.pref_family == qo->pref_family &&
            strcmp(g_cached_conn.bind_addr, qo->bind_addr) == 0 &&
            g_cached_conn.bind_port == qo->bind_port &&
            cache_key_matches(qo, 1)) {
            sock = g_cached_conn.sock;
            ssl = g_cached_conn.ssl;
            g_last_socket_family = g_cached_conn.family;
            reused = true;
        } else {
            close_cached_tcp();
        }
    } else {
        close_cached_tcp();
    }

    if (!ssl) {
        if (!tls_ctx_for(qo)) return -1;   /* (nothing is sent when the CA file or the client certificate cannot be used) */
        sock = connect_tcp(server, port, qo, timeout_sec);
        if (sock < 0) return -1;
        set_socket_timeouts(sock, timeout_sec);
        send_proxyv2_if_enabled(sock, qo, true);
        ssl = establish_tls(sock, qo, server, port);
        if (!ssl) {
            dag_tls_end(NULL, sock);
            return -1;
        }
        if (qo && qo->keep_tcp_open) {
            g_cached_conn.sock = sock;
            g_cached_conn.ssl = ssl;
            snprintf(g_cached_conn.server, sizeof(g_cached_conn.server), "%s", server);
            g_cached_conn.port = port;
            g_cached_conn.pref_family = qo->pref_family;
            g_cached_conn.family = g_last_socket_family;
            snprintf(g_cached_conn.bind_addr, sizeof(g_cached_conn.bind_addr), "%s", qo->bind_addr);
            g_cached_conn.bind_port = qo->bind_port;
            cache_key_set(qo, 1);
            g_cached_conn.is_tls = true;
        }
    }

    uint8_t len_prefix[2] = { (uint8_t)(pkt_len >> 8), (uint8_t)(pkt_len & 0xFF) };
    bool write_ok = dag_send_joined_until(sock, ssl, len_prefix, 2, pkt, pkt_len, dag_now_ms() + g_stream_limit_ms);
    if (!write_ok && reused && !dag_sockerr_is_timeout(dag_sockerr())) {
        close_cached_tcp();
        sock = connect_tcp(server, port, qo, timeout_sec);
        if (sock < 0) return -1;
        set_socket_timeouts(sock, timeout_sec);
        send_proxyv2_if_enabled(sock, qo, true);
        ssl = establish_tls(sock, qo, server, port);
        if (!ssl) { dag_tls_end(NULL, sock); return -1; }
        if (qo && qo->keep_tcp_open) {
            g_cached_conn.sock = sock;
            g_cached_conn.ssl = ssl;
            snprintf(g_cached_conn.server, sizeof(g_cached_conn.server), "%s", server);
            g_cached_conn.port = port;
            g_cached_conn.pref_family = qo->pref_family;
            g_cached_conn.family = g_last_socket_family;
            snprintf(g_cached_conn.bind_addr, sizeof(g_cached_conn.bind_addr), "%s", qo->bind_addr);
            g_cached_conn.bind_port = qo->bind_port;
            cache_key_set(qo, 1);
            g_cached_conn.is_tls = true;
        }
        if (!dag_send_joined_until(sock, ssl, len_prefix, 2, pkt, pkt_len, dag_now_ms() + g_stream_limit_ms)) {
            close_cached_tcp();
            return -1;
        }
    } else if (!write_ok) {
        close_cached_tcp();
        if (!(qo && qo->keep_tcp_open)) dag_tls_end(ssl, sock);
        return -1;
    }

    int64_t end = dag_now_ms() + g_stream_limit_ms;
    uint8_t rlen_buf[2];
    int got = 0;
    while (got < 2) {
        int r = tls_read_before(ssl, rlen_buf + got, 2 - got, end);
        if (r <= 0) { break; }
        got += r;
    }
    if (got < 2) {
        if (reused && !recv_timed_out()) {
            close_cached_tcp();
            printf(";; communications error to %s#%d: end of file\n", g_last_server_ip[0] ? g_last_server_ip : server, port);
            g_dag_recv_error = NULL;
            sock = connect_tcp(server, port, qo, timeout_sec);
            if (sock < 0) return -1;
            set_socket_timeouts(sock, timeout_sec);
            send_proxyv2_if_enabled(sock, qo, true);
            ssl = establish_tls(sock, qo, server, port);
            if (!ssl) { dag_tls_end(NULL, sock); return -1; }
            if (qo && qo->keep_tcp_open) {
                g_cached_conn.sock = sock;
                g_cached_conn.ssl = ssl;
                snprintf(g_cached_conn.server, sizeof(g_cached_conn.server), "%s", server);
                g_cached_conn.port = port;
                g_cached_conn.pref_family = qo->pref_family;
                snprintf(g_cached_conn.bind_addr, sizeof(g_cached_conn.bind_addr), "%s", qo->bind_addr);
                g_cached_conn.bind_port = qo->bind_port;
            cache_key_set(qo, 1);
                g_cached_conn.is_tls = true;
            }
            if (!dag_send_joined_until(sock, ssl, len_prefix, 2, pkt, pkt_len, dag_now_ms() + g_stream_limit_ms)) {
                close_cached_tcp();
                return -1;
            }
            end = dag_now_ms() + g_stream_limit_ms;
            got = 0;
            while (got < 2) {
                int r = tls_read_before(ssl, rlen_buf + got, 2 - got, end);
                if (r <= 0) { close_cached_tcp(); return -1; }
                got += r;
            }
        } else {
            close_cached_tcp();
            if (!(qo && qo->keep_tcp_open)) dag_tls_end(ssl, sock);
            return -1;
        }
    }
    uint16_t rlen = (rlen_buf[0] << 8) | rlen_buf[1];
    if (rlen > resp_cap) {
        // TLSストリームの同期崩れを防ぐため直ちに切断する
        close_cached_tcp();
        if (!(qo && qo->keep_tcp_open)) dag_tls_end(ssl, sock);
        return -1;
    }
    size_t total_read = 0;
    while (total_read < rlen) {
        int r = tls_read_before(ssl, resp + total_read, (int)(rlen - total_read), end);
        if (r <= 0) { break; }
        total_read += r;
    }

    if (total_read < (size_t)rlen) {
        if (reused && !recv_timed_out()) {
            close_cached_tcp();
            printf(";; communications error to %s#%d: end of file\n", g_last_server_ip[0] ? g_last_server_ip : server, port);
            g_dag_recv_error = NULL;
            sock = connect_tcp(server, port, qo, timeout_sec);
            if (sock < 0) return -1;
            set_socket_timeouts(sock, timeout_sec);
            send_proxyv2_if_enabled(sock, qo, true);
            ssl = establish_tls(sock, qo, server, port);
            if (!ssl) { dag_tls_end(NULL, sock); return -1; }
            if (qo && qo->keep_tcp_open) {
                g_cached_conn.sock = sock;
                g_cached_conn.ssl = ssl;
                snprintf(g_cached_conn.server, sizeof(g_cached_conn.server), "%s", server);
                g_cached_conn.port = port;
                g_cached_conn.pref_family = qo->pref_family;
                snprintf(g_cached_conn.bind_addr, sizeof(g_cached_conn.bind_addr), "%s", qo->bind_addr);
                g_cached_conn.bind_port = qo->bind_port;
            cache_key_set(qo, 1);
                g_cached_conn.is_tls = true;
            }
            if (!dag_send_joined_until(sock, ssl, len_prefix, 2, pkt, pkt_len, dag_now_ms() + g_stream_limit_ms)) {
                close_cached_tcp();
                return -1;
            }
            end = dag_now_ms() + g_stream_limit_ms;
            uint8_t rlen_buf2[2];
            int got2 = 0;
            while (got2 < 2) {
                int r = tls_read_before(ssl, rlen_buf2 + got2, 2 - got2, end);
                if (r <= 0) { close_cached_tcp(); return -1; }
                got2 += r;
            }
            uint16_t rlen2 = (rlen_buf2[0] << 8) | rlen_buf2[1];
            if (rlen2 > resp_cap) {
                // TLSストリームの同期崩れを防ぐため直ちに切断する
                close_cached_tcp();
                if (!(qo && qo->keep_tcp_open)) dag_tls_end(ssl, sock);
                return -1;
            }
            total_read = 0;
            while (total_read < rlen2) {
                int r = tls_read_before(ssl, resp + total_read, (int)(rlen2 - total_read), end);
                if (r <= 0) { break; }
                total_read += r;
            }
            if (total_read < (size_t)rlen2) {
                close_cached_tcp();
                return -1;
            }
        } else {
            close_cached_tcp();
            if (!(qo && qo->keep_tcp_open)) dag_tls_end(ssl, sock);
            return -1;
        }
    }

    if (!(qo && qo->keep_tcp_open)) dag_tls_end(ssl, sock);
    return (ssize_t)total_read;
}

static void base64url_encode(const uint8_t *data, size_t len, char *out, size_t out_cap) {
    if (!out || out_cap == 0) return;
    static const char b64url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t out_len = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t val = (uint32_t)data[i] << 16;
        if (i + 1 < len) val |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < len) val |= data[i + 2];

        if (out_len + 1 < out_cap) out[out_len++] = b64url[(val >> 18) & 0x3F];
        if (out_len + 1 < out_cap) out[out_len++] = b64url[(val >> 12) & 0x3F];
        if (i + 1 < len && out_len + 1 < out_cap) out[out_len++] = b64url[(val >> 6) & 0x3F];
        if (i + 2 < len && out_len + 1 < out_cap) out[out_len++] = b64url[val & 0x3F];
    }
    out[out_len] = '\0';
}

ssize_t do_doh_exchange(const char *server, int port, const query_opts_t *qo,
                               const uint8_t *pkt, size_t pkt_len,
                               uint8_t *resp, size_t resp_cap, int timeout_sec) {
    timeout_sec = stream_time_limit(qo, timeout_sec);
    int sock = -1;
    SSL *ssl = NULL;
    ssize_t ret_len = -1;
    bool reused = false;
    bool can_retry = false;
    bool framing_complete = false;
    bool timed_out = false;
    size_t http_len = 0;

    if (qo && qo->keep_tcp_open) {
        if (g_cached_conn.sock >= 0 && g_cached_conn.is_tls == qo->doh_tls &&
            (!qo->doh_tls || g_cached_conn.ssl) &&
            strcmp(g_cached_conn.server, server) == 0 && g_cached_conn.port == port &&
            g_cached_conn.pref_family == qo->pref_family &&
            strcmp(g_cached_conn.bind_addr, qo->bind_addr) == 0 &&
            g_cached_conn.bind_port == qo->bind_port &&
            cache_key_matches(qo, 2)) {
            sock = g_cached_conn.sock;
            ssl = g_cached_conn.ssl;
            g_last_socket_family = g_cached_conn.family;
            reused = true;
        } else {
            close_cached_tcp();
        }
    } else {
        close_cached_tcp();
    }

retry:
    ret_len = -1;
    can_retry = false;
    framing_complete = false;
    timed_out = false;
    http_len = 0;

    if (sock < 0) {
        if (qo->doh_tls && !tls_ctx_for(qo)) return -1;
        sock = connect_tcp(server, port, qo, timeout_sec);
        if (sock < 0) return -1;
        set_socket_timeouts(sock, timeout_sec);
        send_proxyv2_if_enabled(sock, qo, true);
        if (qo->doh_tls) {
            ssl = establish_tls(sock, qo, server, port);
            if (!ssl) { dag_tls_end(NULL, sock); return -1; }
        }
        if (qo && qo->keep_tcp_open) {
            g_cached_conn.sock = sock;
            g_cached_conn.ssl = ssl;
            snprintf(g_cached_conn.server, sizeof(g_cached_conn.server), "%s", server);
            g_cached_conn.port = port;
            g_cached_conn.pref_family = qo->pref_family;
            g_cached_conn.family = g_last_socket_family;
            snprintf(g_cached_conn.bind_addr, sizeof(g_cached_conn.bind_addr), "%s", qo->bind_addr);
            g_cached_conn.bind_port = qo->bind_port;
            cache_key_set(qo, 2);
            g_cached_conn.is_tls = qo->doh_tls;
        }
    }

    const char *path = (qo->doh_path && qo->doh_path[0]) ? qo->doh_path : "/dns-query";
    char req_hdr[16384];
    int req_hdr_len = 0;

    if (qo->doh_method == DOH_GET) {
        char b64_dns[8192];
        size_t b64_needed = ((pkt_len + 2) / 3) * 4 + 1;
        if (b64_needed > sizeof(b64_dns)) {
            fprintf(stderr, ";; Query too large for +https-get (use +https-post or +https instead)\n");
            goto cleanup;
        }
        base64url_encode(pkt, pkt_len, b64_dns, sizeof(b64_dns));
        const char *separator = strchr(path, '?') ? "&" : "?";
        req_hdr_len = snprintf(req_hdr, sizeof(req_hdr),
            "GET %s%sdns=%s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Accept: application/dns-message\r\n"
            "User-Agent: KariDNS-dag/1.0\r\n"
            "Connection: %s\r\n\r\n",
            path, separator, b64_dns, server, (qo && qo->keep_tcp_open) ? "keep-alive" : "close");
    } else {
        req_hdr_len = snprintf(req_hdr, sizeof(req_hdr),
            "POST %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Content-Type: application/dns-message\r\n"
            "Accept: application/dns-message\r\n"
            "Content-Length: %zu\r\n"
            "User-Agent: KariDNS-dag/1.0\r\n"
            "Connection: %s\r\n\r\n",
            path, server, pkt_len, (qo && qo->keep_tcp_open) ? "keep-alive" : "close");
    }
    /* snprintf() returns the length the request needed: a long +https path would have sent the bytes after req_hdr (review D-1, the same pattern) */
    if (req_hdr_len < 0 || (size_t)req_hdr_len >= sizeof(req_hdr)) {
        fprintf(stderr, ";; DoH request header too long (the path is %zu bytes)\n", strlen(path));
        goto cleanup;
    }

    can_retry = reused;
    if (!dag_send_joined_until(sock, ssl, req_hdr, (size_t)req_hdr_len, pkt, qo->doh_method == DOH_POST ? pkt_len : 0, dag_now_ms() + g_stream_limit_ms)) {
        timed_out = dag_sockerr_is_timeout(dag_sockerr());
        goto cleanup;
    }

    uint8_t http_buf[65535 + 4096];
    http_buf[0] = '\0';
    bool clean_eof = false;
    const int64_t end = dag_now_ms() + g_stream_limit_ms;   /* (the response is one message) */
    while (http_len + 1 < sizeof(http_buf)) {
        int r = 0;
        sockerr_clear();
        if (ssl) r = dag_tls_io(ssl, DAG_TLS_READ, http_buf + http_len, (int)(sizeof(http_buf) - http_len - 1), end);
        else r = dag_sock_ready_before(sock, false, end) ? (int)recv(sock, http_buf + http_len, sizeof(http_buf) - http_len - 1, 0) : -1;
        if (r <= 0) {
            /* only a clean close ends a body that has no Content-Length and is not chunked (RFC 9112 section 6.3, item 8): a timeout or an error is a failure */
            timed_out = r < 0 && dag_sockerr_is_timeout(dag_sockerr());
            clean_eof = ssl ? SSL_get_error(ssl, r) == SSL_ERROR_ZERO_RETURN : r == 0;   /* (OpenSSL 1.1.1 and LibreSSL return 0 with SSL_ERROR_SYSCALL on a truncation) */
            break;
        }
        http_len += r;
        http_buf[http_len] = '\0';

        // Content-Length または Transfer-Encoding: chunked を動的にチェックしてループを抜ける
        if (memmem(http_buf, http_len, "\r\n\r\n", 4)) {
            uint8_t *hdr_end = memmem(http_buf, http_len, "\r\n\r\n", 4);
            int status_code = parse_http_status_code(http_buf, (size_t)(hdr_end - http_buf));
            if (status_code > 0 && status_code != 200) {
                framing_complete = true;
                break;
            }
            ret_len = decode_http_response_body_partial(http_buf, http_len, resp, resp_cap);
            if (ret_len >= 0) {
                framing_complete = true;
                break;
            }
        }
    }

    if (http_len < 16) goto cleanup;
    uint8_t *hdr_end_u8 = memmem(http_buf, http_len, "\r\n\r\n", 4);
    if (!hdr_end_u8) goto cleanup;
    size_t header_len = (size_t)(hdr_end_u8 - http_buf);

    // RFC 8484 §4.2.1: HTTP 200 OK の検証
    int status_code = parse_http_status_code(http_buf, header_len);
    if (status_code != 200) {
        if (status_code > 0) {
            fprintf(stderr, ";; DoH server returned HTTP status %d (expected 200 OK)\n", status_code);
        }
        goto cleanup;
    }

    if (ret_len < 0) {
        ret_len = clean_eof ? decode_http_response_body(http_buf, http_len, resp, resp_cap)
                            : decode_http_response_body_partial(http_buf, http_len, resp, resp_cap);
        if (ret_len < 0) goto cleanup;
    }

cleanup:
    if (can_retry && ret_len <= 0 && !framing_complete && http_len == 0 && !timed_out) {
        close_cached_tcp();
        sock = -1;
        ssl = NULL;
        reused = false;
        goto retry;
    }
    if (ret_len <= 0 && timed_out) g_dag_recv_error = "timed out";   /* (dag says it then, as dig) */
    if (ret_len <= 0 || !(qo && qo->keep_tcp_open) || !framing_complete) {
        close_cached_tcp();
        if (!(qo && qo->keep_tcp_open)) {
            if (ssl) dag_tls_end(ssl, sock);
            else if (sock >= 0) close(sock);
        }
    }
    return ret_len;
}

static void cache_tcp_conn(int sock, const char *server, int port, const query_opts_t *qo) {
    if (!qo || !qo->keep_tcp_open) return;
    g_cached_conn.sock = sock;
    g_cached_conn.ssl = NULL;
    snprintf(g_cached_conn.server, sizeof(g_cached_conn.server), "%s", server);
    g_cached_conn.port = port;
    g_cached_conn.pref_family = qo->pref_family;
    g_cached_conn.family = g_last_socket_family;
    snprintf(g_cached_conn.bind_addr, sizeof(g_cached_conn.bind_addr), "%s", qo->bind_addr);
    g_cached_conn.bind_port = qo->bind_port;
    cache_key_set(qo, 0);
    g_cached_conn.is_tls = false;
}

ssize_t do_tcp_exchange(const char *server, int port, const query_opts_t *qo,
                               const uint8_t *pkt, size_t pkt_len,
                               uint8_t *resp, size_t resp_cap, int timeout_sec) {
    timeout_sec = stream_time_limit(qo, timeout_sec);
    int sock = -1;
    bool reused = false;

    if (qo && qo->keep_tcp_open) {
        if (g_cached_conn.sock >= 0 && !g_cached_conn.is_tls &&
            strcmp(g_cached_conn.server, server) == 0 && g_cached_conn.port == port &&
            g_cached_conn.pref_family == qo->pref_family &&
            strcmp(g_cached_conn.bind_addr, qo->bind_addr) == 0 &&
            g_cached_conn.bind_port == qo->bind_port &&
            cache_key_matches(qo, 0)) {
            sock = g_cached_conn.sock;
            g_last_socket_family = g_cached_conn.family;
            reused = true;
        } else {
            close_cached_tcp();
        }
    } else {
        close_cached_tcp();
    }

    if (sock < 0) {
        sock = connect_tcp(server, port, qo, timeout_sec);
        if (sock < 0) return -1;
        send_proxyv2_if_enabled(sock, qo, true);
        cache_tcp_conn(sock, server, port, qo);
    }

    set_socket_timeouts(sock, timeout_sec);

    uint16_t prefix_value = (uint16_t)pkt_len;
    uint8_t len_prefix[2] = { (uint8_t)(prefix_value >> 8), (uint8_t)(prefix_value & 0xFF) };

    bool send_ok = dag_send_joined(sock, NULL, len_prefix, 2, pkt, pkt_len);
    if (!send_ok && reused && !dag_sockerr_is_timeout(dag_sockerr())) {
        close_cached_tcp();
        sock = connect_tcp(server, port, qo, timeout_sec);
        if (sock < 0) return -1;
        send_proxyv2_if_enabled(sock, qo, true);
        set_socket_timeouts(sock, timeout_sec);
        cache_tcp_conn(sock, server, port, qo);
        if (!dag_send_joined(sock, NULL, len_prefix, 2, pkt, pkt_len)) {
            close_cached_tcp();
            return -1;
        }
    } else if (!send_ok) {
        close_cached_tcp();
        if (!(qo && qo->keep_tcp_open)) close(sock); /* without +keepopen the socket is not the cached one */
        return -1;
    }

    ssize_t n = do_tcp_recv_response(sock, resp, resp_cap);
    if (n < 0 && reused && !recv_timed_out()) {
        printf(";; communications error to %s#%d: end of file\n", g_last_server_ip[0] ? g_last_server_ip : server, port);
        g_dag_recv_error = NULL;
        close_cached_tcp();
        sock = connect_tcp(server, port, qo, timeout_sec);
        if (sock < 0) return -1;
        send_proxyv2_if_enabled(sock, qo, true);
        set_socket_timeouts(sock, timeout_sec);
        cache_tcp_conn(sock, server, port, qo);
        if (dag_send_joined(sock, NULL, len_prefix, 2, pkt, pkt_len)) {
            n = do_tcp_recv_response(sock, resp, resp_cap);
        }
    }
    if (n < 0 || !(qo && qo->keep_tcp_open)) {
        close_cached_tcp();
        if (!(qo && qo->keep_tcp_open)) close(sock);
    }
    return n;
}

ssize_t do_dns_exchange_by_transport(const char *server, int port, const query_opts_t *qo,
                                      bool use_tcp, const uint8_t *pkt, size_t pkt_len,
                                      uint8_t *resp, size_t resp_cap, int timeout_sec) {
    if (qo && qo->use_doh) {
        return do_doh_exchange(server, port, qo, pkt, pkt_len, resp, resp_cap, timeout_sec);
    } else if (qo && qo->use_tls) {
        return do_tls_exchange(server, port, qo, pkt, pkt_len, resp, resp_cap, timeout_sec);
    } else if (use_tcp) {
        return do_tcp_exchange(server, port, qo, pkt, pkt_len, resp, resp_cap, timeout_sec);
    } else {
        return do_udp_exchange(server, port, qo, pkt, pkt_len, resp, resp_cap, timeout_sec);
    }
}


ssize_t do_dns_exchange_auto(const char *server, int port, const query_opts_t *qo,
                                     const uint8_t *pkt, size_t pkt_len,
                                     uint8_t *resp, size_t resp_cap, int timeout_sec,
                                     bool force_tcp) {
    clock_gettime(CLOCK_REALTIME, &g_dag_query_time);
    ssize_t n;
    if (force_tcp || (qo && (qo->use_doh || qo->use_tls))) {
        n = do_dns_exchange_by_transport(server, port, qo, force_tcp, pkt, pkt_len, resp, resp_cap, timeout_sec);
    } else {
        n = do_udp_exchange(server, port, qo, pkt, pkt_len, resp, resp_cap, timeout_sec);
        if (n >= 4 && (resp[2] & 0x02) != 0 && (!qo || !qo->ignore_tc)) { // TC bit detected (truncation)
            ssize_t tn = do_tcp_exchange(server, port, qo, pkt, pkt_len, resp, resp_cap, timeout_sec);
            if (tn > 0) n = tn;
        }
    }
    clock_gettime(CLOCK_REALTIME, &g_dag_response_time);
    return n;
}
