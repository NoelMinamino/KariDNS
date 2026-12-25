#ifndef DAG_TRANSPORT_H
#define DAG_TRANSPORT_H

#include "dag_internal.h"
#include "dag_send.h"

bool parse_proxy_arg(const char *arg, query_opts_t *qo);
size_t build_proxyv2_header(uint8_t *buf, size_t buf_cap, const query_opts_t *qo, bool is_tcp);
void send_proxyv2_if_enabled(int sock, const query_opts_t *qo, bool is_tcp);

bool resolve_server_addr(const char *server, int port, int pref_family,
                         struct sockaddr_storage *dest, socklen_t *dest_len,
                         int *family_out, bool update_global_ip);
const char *server_lookup_error(const char *server, int pref_family);
void dag_server_first_address(void);
bool dag_server_next_address(const char *server, int pref_family);
int get_server_addr_count(const char *server, int port, int pref_family);

int connect_udp(const char *server, int port, int pref_family, const char *bind_addr, int bind_port, struct sockaddr_storage *dest, socklen_t *dest_len);
int connect_tcp(const char *server, int port, const query_opts_t *qo, int timeout_sec);
void close_cached_tcp(void);

/* The error of the last socket call and its text: errno, or on Windows the Winsock code (Winsock does not set errno, and strerror() does not know its codes) */
int dag_sockerr(void);
const char *dag_sockerr_text(int e, char *buf, size_t n);   /* buf is for the Windows message; POSIX returns strerror(e) */
void dag_sockerr_print(const char *what);                    /* perror() for a socket call */
extern const char *g_dag_recv_error;   /* why the last receive of do_tcp_recv_response(), do_tls_recv_response() and the exchanges over them failed, in dig's words; NULL: it did not */
bool dag_sockerr_is_timeout(int e);   /* the receive or send timeout ran out */
bool dag_sockerr_is_refused(int e);   /* the peer refused: ECONNREFUSED; on Windows also WSAECONNRESET, which is what an ICMP port unreachable gives a UDP socket */

int do_tcp_send_request(const char *server, int port, const query_opts_t *qo,
                        const uint8_t *pkt, size_t pkt_len, int timeout_sec);
ssize_t do_tcp_recv_response(int sock, uint8_t *resp, size_t resp_cap);
ssize_t do_tls_recv_response(SSL *ssl, uint8_t *resp, size_t resp_cap);

ssize_t do_udp_exchange(const char *server, int port, const query_opts_t *qo,
                        const uint8_t *pkt, size_t pkt_len,
                        uint8_t *resp, size_t resp_cap, int timeout_sec);
ssize_t do_tcp_exchange(const char *server, int port, const query_opts_t *qo,
                        const uint8_t *pkt, size_t pkt_len,
                        uint8_t *resp, size_t resp_cap, int timeout_sec);
ssize_t do_tls_exchange(const char *server, int port, const query_opts_t *qo,
                        const uint8_t *pkt, size_t pkt_len,
                        uint8_t *resp, size_t resp_cap, int timeout_sec);
ssize_t do_doh_exchange(const char *server, int port, const query_opts_t *qo,
                        const uint8_t *pkt, size_t pkt_len,
                        uint8_t *resp, size_t resp_cap, int timeout_sec);
ssize_t do_dns_exchange_by_transport(const char *server, int port, const query_opts_t *qo,
                                     bool use_tcp, const uint8_t *pkt, size_t pkt_len,
                                     uint8_t *resp, size_t resp_cap, int timeout_sec);
ssize_t do_dns_exchange_auto(const char *server, int port, const query_opts_t *qo,
                             const uint8_t *pkt, size_t pkt_len,
                             uint8_t *resp, size_t resp_cap, int timeout_sec,
                             bool force_tcp);

#include "dag_http.h"   /* decode_http_response_body() */

#endif /* DAG_TRANSPORT_H */
